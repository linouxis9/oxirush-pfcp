/*
   OxiRush
   Copyright 2026 Valentin D'Emmanuele

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! An SMF and a UPF on Tokio, in one process: an association, a session, and the change of its
//! downlink once the base station (gNB) has its tunnel. The UPF accepts each request, and
//! forwards no packet.
//!
//! ```sh
//! cargo run --example session --features endpoint
//! ```

use std::net::Ipv4Addr;

use oxirush_pfcp::endpoint::Endpoint;
use oxirush_pfcp::node::{Function, NodeConfig};
use oxirush_pfcp::*;

type Error = Box<dyn std::error::Error + Send + Sync>;

const IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const STARTED: NtpTime = NtpTime::from_unix(1_700_000_000);

// This example needs full success. CauseValue::accepts() also includes
// partial acceptance and a deletion with usage reports still to come.
fn require_success(response: &Message) -> Result<(), Error> {
    match response.cause() {
        Some(cause) if cause.effective() == CauseValue::RequestAccepted => Ok(()),
        Some(cause) => Err(format!("PFCP request failed with {cause}").into()),
        None => Err("missing Cause".into()),
    }
}

fn uplink_teid(response: &Message) -> Result<u32, Error> {
    require_success(response)?;
    let created = response
        .as_session_establishment_response()?
        .created_pdr()?;
    let pdr = created
        .iter()
        .find(|pdr| matches!(pdr.pdr_id(), Ok(1)))
        .ok_or("missing Created PDR 1")?;
    pdr.f_teid()?
        .first()
        .and_then(|f| f.teid)
        .ok_or_else(|| "missing uplink TEID".into())
}

// The UPF answers the requests of the SMF
async fn upf(mut endpoint: Endpoint) -> Result<(), Error> {
    let accepted = || Cause::new(CauseValue::RequestAccepted);
    let handle = endpoint.handle();
    while let Some(incoming) = endpoint.incoming().await {
        let answer: OwnedBody = match &incoming.message.body {
            Body::AssociationSetupRequest(_) => {
                let started = RecoveryTimeStamp::new(STARTED);
                let features = UpFunctionFeatures {
                    ftup: true,
                    ..Default::default()
                };
                AssociationSetupResponse::new(NodeId::Ipv4(IP), accepted(), started)
                    .with_up_function_features(features)
                    .into()
            }
            Body::SessionEstablishmentRequest(_) => {
                // The UPF chooses its SEID, and the tunnel of PDR 1
                let seid = handle.with(|node, _| node.new_session()).await?;
                let tunnel = CreatedPdr::new(PdrId::new(1)).with_f_teid(FTeid::ipv4(0x77, IP));
                SessionEstablishmentResponse::new(NodeId::Ipv4(IP), accepted())
                    .with_up_f_seid(FSeid::ipv4(seid, IP))
                    .with_created_pdr(tunnel)
                    .into()
            }
            Body::SessionModificationRequest(_) => {
                SessionModificationResponse::new(accepted()).into()
            }
            Body::SessionDeletionRequest(_) => SessionDeletionResponse::new(accepted()).into(),
            _ => continue, // No answer: the SMF sends the request again
        };
        // One failed answer does not end the loop
        if let Err(error) = incoming.respond(answer).await {
            eprintln!("no answer: {error}");
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let config = |function| NodeConfig {
        request_port: None, // For ports other than 8805
        ..NodeConfig::new(NodeId::Ipv4(IP), function, STARTED)
    };
    let user_plane = Endpoint::bind("127.0.0.1:0".parse()?, config(Function::Up)).await?;
    let address = user_plane.handle().local_addr();
    tokio::spawn(upf(user_plane));
    let endpoint = Endpoint::bind("127.0.0.1:0".parse()?, config(Function::Cp)).await?;
    let smf = endpoint.handle();

    // 1. The association
    let started = RecoveryTimeStamp::new(STARTED);
    let setup = AssociationSetupRequest::new(NodeId::Ipv4(IP), started);
    let response = smf.request(address, Message::node(0, setup)).await?;
    require_success(&response)?;

    // 2. The session. PDR 1 matches the packets from the gNB, on a tunnel that the UPF
    // chooses. PDR 2 matches the packets to the phone. FAR 2 buffers them for now
    let uplink = Pdi::new(SourceInterface::new(SourceInterfaceValue::Access))
        .with_local_f_teid(FTeid::choose_ipv4());
    let phone = UeIpAddress {
        sd: true,
        ..UeIpAddress::ipv4(Ipv4Addr::new(10, 60, 0, 1))
    };
    let downlink =
        Pdi::new(SourceInterface::new(SourceInterfaceValue::Core)).with_ue_ip_address(phone);
    let forward = ApplyAction {
        forw: true,
        ..Default::default()
    };
    let buffer = ApplyAction {
        buff: true,
        ..Default::default()
    };
    let core = DestinationInterface::new(DestinationInterfaceValue::Core);
    let pdr = |id, pdi| CreatePdr::new_n4(PdrId::new(id), Precedence::new(255), pdi);
    let far = |id, action| CreateFar::new(FarId::new(id), action);
    let seid = smf.with(|node, _| node.new_session()).await?;
    let request = SessionEstablishmentRequest::new_n4(
        NodeId::Ipv4(IP),
        FSeid::ipv4(seid, IP),
        [
            pdr(1, uplink).with_far_id(FarId::new(1)),
            pdr(2, downlink).with_far_id(FarId::new(2)),
        ],
        [
            far(1, forward.clone()).with_forwarding_parameters(ForwardingParameters::new(core)),
            far(2, buffer),
        ],
    )
    .with_pdn_type(PdnType::new(PdnTypeValue::Ipv4));
    let response = smf
        .request(address, Message::session(0, 0, request))
        .await?;
    assert_eq!(uplink_teid(&response)?, 0x77); // Give it to the gNB

    // A rejection needs no Created PDR.
    let rejected = SessionEstablishmentResponse::new(
        NodeId::Ipv4(IP),
        Cause::new(CauseValue::NoResourcesAvailable),
    );
    let rejected = Message::session(seid, response.header.sequence, rejected);
    assert!(rejected.check(Interfaces::N4).is_empty());
    assert!(
        uplink_teid(&rejected)
            .unwrap_err()
            .to_string()
            .contains("No resources available")
    );

    // 3. The gNB has its tunnel: FAR 2 forwards the packets to it
    let tunnel = OuterHeaderCreation::gtpu_ipv4(0x55, Ipv4Addr::new(192, 0, 2, 10));
    let access = DestinationInterface::new(DestinationInterfaceValue::Access);
    let to_gnb = UpdateForwardingParameters::new()
        .with_destination_interface(access)
        .with_outer_header_creation(tunnel);
    let far = UpdateFar::new(FarId::new(2))
        .with_apply_action(forward)
        .with_update_forwarding_parameters(to_gnb);
    let modification = SessionModificationRequest::default().with_update_far(far);
    let response = smf.session_request(seid, modification).await?;
    require_success(&response)?;
    Ok(())
}
