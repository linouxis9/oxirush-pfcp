# oxirush-pfcp

[![Crates.io](https://img.shields.io/crates/v/oxirush-pfcp.svg)](https://crates.io/crates/oxirush-pfcp)
[![Documentation](https://docs.rs/oxirush-pfcp/badge.svg)](https://docs.rs/oxirush-pfcp)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

PFCP in Rust (3GPP TS 29.244, Release 19), the protocol between the control plane
and the user plane of a 5G or 4G core network. The crate decodes, builds, checks
and encodes messages, and runs a PFCP node.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An SMF creates a session. PDR 1 matches the packets that come from the base
    // station, and asks the UPF to choose the tunnel endpoint (F-TEID)
    let smf = Ipv4Addr::new(10, 0, 0, 1);
    let access = SourceInterface::new(SourceInterfaceValue::Access);
    let pdi = Pdi::new(access).with_local_f_teid(FTeid::choose_ipv4());
    let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(255), pdi)
        .with_far_id(FarId::new(1));

    // FAR 1 forwards these packets to the data network
    let to_core = DestinationInterface::new(DestinationInterfaceValue::Core);
    let forward = ApplyAction { forw: true, ..Default::default() };
    let far = CreateFar::new(FarId::new(1), forward)
        .with_forwarding_parameters(ForwardingParameters::new(to_core));

    // SEID 0x1001 names the session at the SMF. The header has SEID 0, because the
    // UPF has not chosen its own yet. The sequence number is 7
    let cp_f_seid = FSeid::ipv4(0x1001, smf);
    let request = SessionEstablishmentRequest::new_n4(NodeId::Ipv4(smf), cp_f_seid, [pdr], [far]);
    let octets = Message::session(0, 7, request).encode()?;
    assert_eq!(octets.len(), 109);

    // The UPF decodes the message and reads its IEs
    let message = Message::decode(&octets)?;
    assert_eq!(message.to_string(), "PFCP Session Establishment Request (SEID 0x0, sequence 7)");
    let request = message.as_session_establishment_request()?;
    let pdr = &request.create_pdr()?[0];
    assert_eq!(pdr.pdi()?.source_interface()?, SourceInterfaceValue::Access);

    // Check this message on N4
    assert!(message.check(Interfaces::N4).is_empty());
    Ok(())
}
```

- **Messages**: every message and IE of N4, N4mb, Sxa, Sxb and Sxc, as typed structs.
- **Checks**: what breaks the specification, where, and the Cause to answer with.
- **A node**: associations, heartbeats, retransmissions and load control, in your own
  loop or on Tokio.
- **JSON**: a message as a JSON tree, with paths to read and edit values.
- `no_std`, and no `unsafe`.

## Terms

| Term | Meaning |
|------|---------|
| SMF, UPF | The control plane and the user plane of a 5G core. The SMF tells the UPF how to forward the packets of each subscriber |
| CP function, UP function | The same two roles in 5G and 4G. In 4G, they are the SGW-C, PGW-C and TDF-C, and the SGW-U, PGW-U and TDF-U |
| N4, N4mb | The interfaces between the two in 5G. N4mb is for multicast |
| Sxa, Sxb, Sxc | The interfaces in 4G, for an SGW, a PGW and a TDF |
| Association | What a CP function and a UP function set up first. Sessions need one |
| Session | The rules for one connection of a subscriber |
| SEID, F-SEID | The number of a session. Each side chooses its own. An F-SEID also has the IP address |
| PDR, FAR | Rules of a session. A PDR selects packets, and its FAR says whether to forward, buffer or drop them |
| QER, URR, BAR | Rules for the bit rates, the usage reports and the buffering |
| F-TEID | An endpoint of a GTP-U tunnel: a number (TEID) and an IP address |
| IE | An information element: one field of a message. A grouped IE contains other IEs |
| Cause | The result in a response, such as "Request accepted". `CauseValue::rejects()` returns `true` if it rejects the request |

A clause such as §6.5 is a clause of TS 29.244.

## Installation

Version 0.2 is not released yet. Until then, take it from Git:

```toml
[dependencies]
oxirush-pfcp = { git = "https://github.com/linouxis9/oxirush-pfcp", features = ["tree", "endpoint"] }
hex = "0.4" # for the examples of this page
tokio = { version = "1", features = ["macros", "rt"] }
```

Use `oxirush_pfcp::tree::Path` to parse a path once for repeated reads or edits.
The `tree` feature re-exports these types from `oxirush-utils`. If you also
depend on `oxirush-utils` directly, use the same `git` and `rev` as this crate
so that Cargo builds a single copy of the types.

The documentation on docs.rs is that of 0.1. For this version, run
`cargo doc -p oxirush-pfcp --open`.

| You want to | Use | Feature |
|-------------|-----|---------|
| Build, read and check messages | `Message` | none |
| Convert messages to JSON | `Message::to_tree`, `paths` | `tree` |
| Run a PFCP node with your own sockets and timers | `node::Node` | `node` |
| Run a PFCP node on Tokio | `endpoint::Endpoint` | `endpoint` |

No feature is enabled by default. `endpoint` needs `std`, and enables `node`. Without
it, the crate needs only an allocator. The minimum supported Rust version is 1.88.

## Read a capture

Use `framing::message_ies` to inspect the first message without decoding every value.
`Message::decode_datagram` returns a result for each message in a bundle.
For one complete, unbundled message use `Message::decode`.

The first message below removes FAR 7. The capture ends inside the next header.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = hex::decode("2534001800000000000020010000070000100008006c0004000000072136000c")?;
    let (header, kind, mut ies) = framing::message_ies(&bytes)?;
    assert_eq!((header.sequence, kind, header.follow_on), (7, 52, true));
    let Some(Ok(remove)) = ies.next() else { return Err("expected Remove FAR".into()) };
    let Some(Ok(id)) = remove.ies().next() else { return Err("expected FAR ID".into()) };
    assert_eq!((id.ie_type, id.value), (FarId::IE_TYPE, &[0, 0, 0, 7][..]));

    let messages = Message::decode_datagram(&bytes);
    assert!(matches!(&messages[..], [Ok(_), Err(Error::TooShort { octets: 4 })]));
    Ok(())
}
```

A decoded message borrows the input. Call `into_owned()` before reusing the buffer,
or decode directly with `Message::decode_owned`.

## Build a 4G session on Sxa

An SGW-C gives an SGW-U two packet detection rules (PDRs). Each matches a different
GTP-U tunnel. Both use a forwarding action rule (FAR) that drops the packets.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cp = [192, 0, 2, 1].into();
    let rule = |id, source, teid, ip| {
        let pdi = Pdi::new(SourceInterface::new(source))
            .with_local_f_teid(FTeid::ipv4(teid, ip));
        CreatePdr::new_sxa(PdrId::new(id), pdi)
            .with_outer_header_removal(OuterHeaderRemoval::default())
            .with_far_id(FarId::new(1))
    };
    let access = rule(1, SourceInterfaceValue::Access, 11, [192, 0, 2, 2].into());
    let core = rule(2, SourceInterfaceValue::Core, 12, [192, 0, 2, 3].into());
    let discard = CreateFar::new(FarId::new(1), ApplyAction { drop: true, ..Default::default() });
    let request = SessionEstablishmentRequest::new_sxa(
        NodeId::Ipv4(cp), FSeid::ipv4(0x1001, cp), [access, core], [discard],
    );
    let wire = Message::session(0, 7, request).encode()?;
    let mut kept = Message::decode(&wire)?.into_owned();
    drop(wire);
    assert!(kept.check(Interfaces::SXA).is_empty());

    // A QoS Flow Identifier (QFI) belongs on N4. Check its location on Sxa.
    let pdr = &mut kept.as_session_establishment_request_mut()?.create_pdr[0];
    pdr.pdi.as_mut().ok_or("missing PDI")?.push_qfi(Qfi::new(9));
    let problems = kept.check(Interfaces::SXA);
    assert!(problems.iter().any(|d| {
        matches!(d.kind, DeviationKind::NotOnInterface { .. })
            && d.path.starts_with("/pfcp/Create PDR/0/PDI/QFI")
    }));
    Ok(())
}
```

## Set up an association between an SMF and a UPF

A `Node` does the PFCP procedures, but no I/O. You give it the datagrams that
arrive and the current time. It gives you datagrams to send, events, and the time
at which to call it again.

| The node does | You do |
|---------------|--------|
| Assigns sequence numbers, and sends a request again if no response comes | Send and receive the datagrams |
| By default, answers heartbeats and replays cached answers | Set `answer_heartbeats: false` to handle incoming heartbeats yourself |
| Rejects a request that does not decode, or that names no association or session of the node | Check a request (`check()`), and decide what it does |
| Sends any message that encodes | Check your own messages with `check()` in your tests |
| Tracks associations, sessions, and the load and overload of its peers | Store the rules of each session |

```rust
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime};

use oxirush_pfcp::node::{Event, Function, Node, NodeConfig};
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let smf_id = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
    let upf_id = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2));
    let smf_address: SocketAddr = "10.0.0.1:8805".parse()?;
    let upf_address: SocketAddr = "10.0.0.2:8805".parse()?;
    // A node tells its peers when it started
    let unix = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
    let started = NtpTime::from_unix(unix);
    let mut smf = Node::new(NodeConfig::new(smf_id.clone(), Function::Cp, started));
    let mut upf = Node::new(NodeConfig::new(upf_id.clone(), Function::Up, started));
    let now = Duration::ZERO;

    // The SMF sets up an association. The next timer is the retransmission
    let setup = AssociationSetupRequest::new(smf_id, RecoveryTimeStamp::new(started));
    let id = smf.request(now, upf_address, Message::node(0, setup))?;
    assert_eq!(smf.sequence(id), Some(1));
    let datagram = smf.poll_transmit().ok_or("nothing to send")?;
    assert_eq!((datagram.to, datagram.octets.len()), (upf_address, 25));
    assert_eq!(smf.poll_timeout(), Some(Duration::from_secs(3)));

    // The UPF receives the datagram, and you answer the request
    upf.handle_datagram(now, smf_address, &datagram.octets);
    let Some(Event::Request { request, message }) = upf.poll_event() else { unreachable!() };
    assert_eq!(message.to_string(), "PFCP Association Setup Request (sequence 1)");
    let accepted = Cause::new(CauseValue::RequestAccepted);
    let recovery = RecoveryTimeStamp::new(started);
    let features = UpFunctionFeatures { ftup: true, ..Default::default() };
    let reply = AssociationSetupResponse::new(upf_id, accepted, recovery)
        .with_up_function_features(features);
    let preview = upf.response_header(&request);
    upf.respond(now, &request, reply)?;

    // The SMF receives the response. The association exists
    let answer = upf.poll_transmit().ok_or("no answer")?;
    assert_eq!(Message::decode(&answer.octets)?.header, preview);
    smf.handle_datagram(now, upf_address, &answer.octets);
    let mut events = Vec::new();
    while let Some(event) = smf.poll_event() {
        events.push(match event {
            Event::Associated { peer, .. } => format!("associated with {peer}"),
            Event::Response { message, .. } => message.to_string(),
            other => format!("{other:?}"),
        });
    }
    let association = "PFCP Association Setup Response (sequence 1)";
    assert_eq!(events, ["associated with 10.0.0.2:8805", association]);
    // The UPF advertises F-TEID allocation (TS 29.244 §5.5.1).
    assert!(smf.known(upf_address).and_then(|peer| peer.up_features).is_some_and(|up| up.ftup));
    assert_eq!(smf.poll_timeout(), Some(Duration::from_secs(60)));
    Ok(())
}
```

The next timer is the first heartbeat to the UPF. With the default timers the node
retries an unanswered request every three seconds, up to three times.

| When | What to do |
|---|---|
| After a call that changes the node | Drain events and datagrams. Read `poll_timeout()` again and call `handle_timeout()` when due. |
| `Event::Request` | Call `respond()` before `keep` expires, or `forget()` to allow a retry. A stale answer returns `NodeError::Forgotten`. |
| `Event::Failed` | Stop waiting for the request. `Failure::AssociationEnded` means the association ended or was replaced. The requests of a session that goes on do not end. |
| `Event::Released` | Remove the listed sessions. Check the SMF set before deleting sessions listed in `kept`. |
| `Event::Associated` with `replaced: true` | As a UP function remove the listed sessions. As a CP function reconcile the old sessions with the peer. |
| `Event::PeerRestarted` | End the affected sessions with `end_sessions_of(peer)`. |
| `Event::SessionEnded` | Remove the local state for that SEID. |

After a successful deletion, `Node::session` can still return a session.
If `Session::awaiting_usage_reports()` is true, stop forwarding and keep the
SEID for the last usage reports (§5.2.2.3.1). The node releases it after
the last exchange or when the retention period ends.

Set `heartbeat: None` to stop initiating heartbeats. This setting is independent of
`answer_heartbeats`.

## Run a node on Tokio

An `Endpoint` runs a node on a UDP socket, in a task of its own. `incoming()`
returns the requests of the peers, and `event()` the other events. A `Handle` can be
cloned: use it in any task to send requests.

This example lets the operating system choose both UDP ports. Set `request_port: None`
on both nodes so each can send requests to the port its peer used. The default is 8805.

The SMF asks the UPF to buffer packets until the base station (gNB) has its tunnel.
The example exchanges PFCP messages only. The UPF accepts each supported request.

```rust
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
    let created = response.as_session_establishment_response()?.created_pdr()?;
    let pdr = created.iter().find(|pdr| matches!(pdr.pdr_id(), Ok(1)))
        .ok_or("missing Created PDR 1")?;
    pdr.f_teid()?.first().and_then(|f| f.teid).ok_or_else(|| "missing uplink TEID".into())
}

// The UPF answers the requests of the SMF
async fn upf(mut endpoint: Endpoint) -> Result<(), Error> {
    let accepted = || Cause::new(CauseValue::RequestAccepted);
    let handle = endpoint.handle();
    while let Some(incoming) = endpoint.incoming().await {
        let answer: OwnedBody = match &incoming.message.body {
            Body::AssociationSetupRequest(_) => {
                let started = RecoveryTimeStamp::new(STARTED);
                let features = UpFunctionFeatures { ftup: true, ..Default::default() };
                AssociationSetupResponse::new(NodeId::Ipv4(IP), accepted(), started)
                    .with_up_function_features(features).into()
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
        incoming.respond(answer).await?;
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
    let phone = UeIpAddress { sd: true, ..UeIpAddress::ipv4(Ipv4Addr::new(10, 60, 0, 1)) };
    let downlink = Pdi::new(SourceInterface::new(SourceInterfaceValue::Core))
        .with_ue_ip_address(phone);
    let forward = ApplyAction { forw: true, ..Default::default() };
    let buffer = ApplyAction { buff: true, ..Default::default() };
    let core = DestinationInterface::new(DestinationInterfaceValue::Core);
    let pdr = |id, pdi| CreatePdr::new_n4(PdrId::new(id), Precedence::new(255), pdi);
    let far = |id, action| CreateFar::new(FarId::new(id), action);
    let seid = smf.with(|node, _| node.new_session()).await?;
    let request = SessionEstablishmentRequest::new_n4(
        NodeId::Ipv4(IP),
        FSeid::ipv4(seid, IP),
        [pdr(1, uplink).with_far_id(FarId::new(1)), pdr(2, downlink).with_far_id(FarId::new(2))],
        [
            far(1, forward.clone()).with_forwarding_parameters(ForwardingParameters::new(core)),
            far(2, buffer),
        ],
    )
    .with_pdn_type(PdnType::new(PdnTypeValue::Ipv4));
    let response = smf.request(address, Message::session(0, 0, request)).await?;
    assert_eq!(uplink_teid(&response)?, 0x77); // Give it to the gNB

    // A rejection needs no Created PDR.
    let rejected = SessionEstablishmentResponse::new(
        NodeId::Ipv4(IP), Cause::new(CauseValue::NoResourcesAvailable),
    );
    let rejected = Message::session(seid, response.header.sequence, rejected);
    assert!(rejected.check(Interfaces::N4).is_empty());
    assert!(uplink_teid(&rejected).unwrap_err().to_string().contains("No resources available"));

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
```

An `EndpointError::Send` reports a local UDP write failure. A successful write
does not confirm that the peer received the datagram. Check `Handle::statistics()`
for dropped incoming requests, lost events and the most recent send error.

## Read and change the IEs of a message

Each IE is a field: an `Option`, or a list if it can repeat. The method of the same
name returns its value. It fails if the IE is absent, is empty or does not decode.
`check()` says which. `set_`, `push_` and `clear_` change a message in place.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The response of a UPF, with its Node ID, a Cause and an F-SEID
    let response = "2133002b000000000000100100000700003c0005000a0000020013000101\
                    0039000d0200000000000020010a000002";
    let octets = hex::decode(response)?;
    let mut message = Message::decode(&octets)?;
    let established = "PFCP Session Establishment Response (SEID 0x1001, sequence 7)";
    assert_eq!(message.to_string(), established);
    assert_eq!(message.node_id(), Some(&NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2))));
    let response = message.as_session_establishment_response()?;
    let cause = response.cause()?;
    assert!(cause.accepts());
    assert_eq!(cause, CauseValue::RequestAccepted);
    assert_eq!((cause.to_string(), cause.value()), ("Request accepted (success)".into(), 1));
    let up_f_seid = response.up_f_seid()?;
    assert_eq!((up_f_seid.seid, up_f_seid.ipv4), (0x2001, Some(Ipv4Addr::new(10, 0, 0, 2))));

    // Turn it into a rejection, which has no F-SEID
    let response = message.as_session_establishment_response_mut()?;
    response.set_cause(Cause::new(CauseValue::NoResourcesAvailable));
    response.clear_up_f_seid();
    let encoded = message.encode()?;
    let rejected = Message::decode(&encoded)?;
    assert_eq!(rejected.cause(), Some(CauseValue::NoResourcesAvailable));
    assert!(rejected.check(Interfaces::N4).is_empty());

    // The error of a missing IE names it
    let response = message.as_session_establishment_response_mut()?;
    response.clear_cause();
    let missing = "missing mandatory Cause in PFCP Session Establishment Response \
                   (Table 7.5.3.1-1)";
    assert_eq!(response.cause().unwrap_err().to_string(), missing);
    Ok(())
}
```

The crate keeps an IE that it cannot decode as octets, at its place. Encoding a
decoded message returns the same octets.

## Change a quota without losing unknown IEs

An Update URR can leave a volume quota unchanged, set it to zero or remove it
(§5.6.3). The received rule below has an unknown IE on either side of URR ID 1.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let wire = hex::decode("7ffe0001aa00510004000000017ffd0001bb")?;
    let unchanged = UpdateUrr::decode(&wire).ok_or("invalid Update URR")?;
    assert_eq!(unchanged.urr_id()?, 1);
    assert!(unchanged.volume_quota.is_none());
    assert!(!unchanged.has_null(VolumeQuota::IE_TYPE)); // Omitted

    let mut zero = unchanged.clone();
    zero.set_volume_quota(VolumeQuota {
        tovol: true, total_volume: Some(0), ..Default::default()
    });
    let mut remove = unchanged.clone();
    remove.push_null(VolumeQuota::IE_TYPE); // Present, length 0

    let request = SessionModificationRequest::default().with_update_urr(remove.clone());
    let bytes = Message::session(0x2001, 8, request).encode()?;
    let message = Message::decode(&bytes)?;
    let rule = &message.as_session_modification_request()?.update_urr()?[0];
    assert!(rule.volume_quota().is_err() && rule.time_quota().is_err());
    assert!(rule.has_null(VolumeQuota::IE_TYPE));
    assert!(!rule.has_null(TimeQuota::IE_TYPE));

    for (update, length) in [(unchanged, None), (zero, Some(9)), (remove, Some(0))] {
        let mut bytes = Vec::new();
        update.encode(&mut bytes)?;
        let mut kept = Vec::new();
        let mut quota = None;
        for ie in framing::ies(&bytes) {
            let ie = ie.map_err(|_| "invalid IE")?;
            if ie.ie_type == VolumeQuota::IE_TYPE {
                quota = Some(ie.length);
            } else {
                kept.extend(ie.ie_type.to_be_bytes());
                kept.extend(ie.length.to_be_bytes());
                kept.extend(ie.content());
            }
        }
        assert_eq!(quota, length);
        assert_eq!(kept, wire);
    }
    Ok(())
}
```

In an `UpdatePdr`, omitting QER IDs leaves the PDR's QERs unchanged. To stop
applying all of them (§5.6.3), send a single QER ID of length zero. When
editing an existing update, use `pdr.clear_qer_id().push_null(QerId::IE_TYPE)`.
`clear_qer_id()` alone omits the list. To replace it, clear it and call
`push_qer_id` for each new ID.

On receipt, check `pdr.has_null(QerId::IE_TYPE)` first. The list
`pdr.qer_id` holds only decoded values, so it can be empty in both the
omission and removal cases. The same applies to URR IDs with
`UrrId::IE_TYPE`. In a tree the removal is `"QER ID": [{"octets": ""}]`.

## Receive datagrams into one buffer

| Use | To |
|-----|----|
| `Message::decode` | Read a message while its buffer exists. It borrows the octets |
| `Message::decode_owned` | Decode a message and keep it. It copies the octets |
| `into_owned()` | Keep a message, or a part of one, that you decoded with `decode` |

An `OwnedMessage` can go to another thread or stay in a struct.

```rust
use std::net::{Ipv4Addr, UdpSocket};

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An SMF sends a heartbeat and a Session Establishment Request to a UPF
    let upf = UdpSocket::bind("127.0.0.1:0")?;
    let smf = UdpSocket::bind("127.0.0.1:0")?;
    let smf_id = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
    let started = NtpTime::from_unix(1_700_000_000);
    let heartbeat = HeartbeatRequest::new(RecoveryTimeStamp::new(started));
    smf.send_to(&Message::node(1, heartbeat).encode()?, upf.local_addr()?)?;
    let cp_f_seid = FSeid::ipv4(0x1001, Ipv4Addr::new(10, 0, 0, 1));
    let request = SessionEstablishmentRequest::new_n4(smf_id, cp_f_seid, [], []);
    smf.send_to(&Message::session(0, 2, request).encode()?, upf.local_addr()?)?;

    // The UPF uses one buffer. It reads the heartbeat in place, and keeps the request
    let mut buffer = vec![0; 65_535];
    let mut kept: Vec<OwnedMessage> = Vec::new();
    for _ in 0..2 {
        let (length, _peer) = upf.recv_from(&mut buffer)?;
        let message = Message::decode(&buffer[..length])?;
        if let Ok(request) = message.as_session_establishment_request() {
            assert_eq!(request.cp_f_seid()?.seid, 0x1001);
            kept.push(message.into_owned());
        } else {
            assert_eq!(message.recovery_time_stamp(), Some(started));
        }
    }
    assert_eq!(kept[0].to_string(), "PFCP Session Establishment Request (SEID 0x0, sequence 2)");
    Ok(())
}
```

## Check a request and its response before updating the rules

First match the response to an outstanding request by IP address, port and sequence
number. A `Node` does this for you. Then check both messages using the negotiated
features and the session's current rules.

`SessionRules::apply` checks the message types and Cause. It assumes you have paired
the messages. For a partial acceptance it skips operations listed as failures.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cp = [192, 0, 2, 1].into();
    let up = [192, 0, 2, 2].into();
    let pdi = Pdi::new(SourceInterface::new(SourceInterfaceValue::Access));
    let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(1), pdi)
        .with_far_id(FarId::new(7));
    let far = CreateFar::new(FarId::new(7), ApplyAction { drop: true, ..Default::default() });
    let request = SessionEstablishmentRequest::new_n4(
        NodeId::Ipv4(cp), FSeid::ipv4(1, cp), [pdr], [far],
    );
    let request = Message::session(0, 7, request);
    let response = SessionEstablishmentResponse::new(
        NodeId::Ipv4(up), Cause::new(CauseValue::RequestAccepted),
    ).with_up_f_seid(FSeid::ipv4(2, up));
    let response = Message::session(1, 7, response);

    let mut rules = SessionRules::new();
    let features = UpFunctionFeatures::default();
    let known = Known::default().with_up_features(&features);
    assert!(request.check_with(Interfaces::N4, &known).is_empty());
    assert!(response.check_with(Interfaces::N4, &known.with_request(&request)).is_empty());
    assert_eq!(response.cause(), Some(CauseValue::RequestAccepted));
    rules.apply(&request, &response);

    // Remove both rules. A later request to remove them again must fail the check.
    let change = SessionModificationRequest::default()
        .with_remove_pdr(RemovePdr::new(PdrId::new(1)))
        .with_remove_far(RemoveFar::new(FarId::new(7)));
    let change = Message::session(2, 8, change);
    let reply = SessionModificationResponse::new(Cause::new(CauseValue::RequestAccepted));
    let reply = Message::session(1, 8, reply);
    let before = known.with_session(&rules);
    assert!(change.check_with(Interfaces::N4, &before).is_empty());
    assert!(reply.check_with(Interfaces::N4, &before.with_request(&change)).is_empty());
    assert_eq!(reply.cause(), Some(CauseValue::RequestAccepted));
    rules.apply(&change, &reply);
    assert!(!change.check_with(Interfaces::N4, &known.with_session(&rules)).is_empty());
    Ok(())
}
```

## Check a message, and answer a faulty one

`check()` compares a message with the specification, for one interface. Each deviation
has the path of the IE and the clause. In a request, it also has the Cause to answer
with, unless the receiver ignores the deviation. `check_with()` finds more, if you give
it one of these:

- the request, to check a response;
- the features that both functions announced (`Node::known()` returns them);
- the rules of the session (`SessionRules`). Only these show a PDR whose FAR does not
  exist.

Some mandatory IEs differ between interfaces. The struct then has one constructor for
each case, such as `CreatePdr::new_sxa()` and `CreatePdr::new_n4()`.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The request creates FAR 1, but PDR 1 names FAR 9
    let smf = Ipv4Addr::new(10, 0, 0, 1);
    let access = Pdi::new(SourceInterface::new(SourceInterfaceValue::Access));
    let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(32), access)
        .with_far_id(FarId::new(9));
    let far = CreateFar::new(FarId::new(1), ApplyAction { drop: true, ..Default::default() });
    let cp_f_seid = FSeid::ipv4(0x1001, smf);
    let request = SessionEstablishmentRequest::new_n4(NodeId::Ipv4(smf), cp_f_seid, [pdr], [far]);
    let request = Message::session(0, 7, request);

    // The UPF compares it with the rules of the session. A new session has none
    let mut rules = SessionRules::new();
    let found = request.check_with(Interfaces::N4, &Known::default().with_session(&rules));
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].to_string(),
        "the ID refers to no FAR of the session (TS 29.244 Table 7.5.2.2-1), at \
         /pfcp/Create PDR/0/FAR ID: the answer is \"Rule creation/modification Failure\"",
    );

    // Answer with the first deviation that has a Cause, and with what it names
    let accepted = Cause::new(CauseValue::RequestAccepted);
    let upf = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2));
    let mut answer = SessionEstablishmentResponse::new(upf, accepted);
    if let Some((cause, first)) = found.iter().find_map(|found| Some((found.cause?, found))) {
        answer.set_cause(Cause::new(cause));
        answer.offending_ie = first.offending_ie().map(OffendingIe::new);
        answer.failed_rule_id = first.failed_rule_id();
    }
    assert_eq!(answer.failed_rule_id, Some(FailedRuleId::pdr(1)));
    let answer = Message::session(0x1001, request.header.sequence, answer);
    assert!(answer.check(Interfaces::N4).is_empty());

    // Give the rules each request with its answer. This one rejects the request, so they stay
    rules.apply(&request, &answer);
    assert_eq!(rules, SessionRules::new());
    Ok(())
}
```

## Print and edit a message as JSON

`println!("{:#}", message.to_tree())` prints a message with all its IEs. A tree is a
JSON value with the names of the specification. This needs the `tree` feature.

A tree contains the keys and passwords of a message, such as the Tunnel Password. Do
not log it. `Debug` of a message and the errors do not show them.

```rust
use oxirush_pfcp::Message;
use oxirush_pfcp::tree;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let response = "2133002b000000000000100100000700003c0005000a0000020013000101\
                    0039000d0200000000000020010a000002";
    let octets = hex::decode(response)?;
    let tree = Message::decode(&octets)?.to_tree();
    assert_eq!(tree, tree!({
        "message": "PFCP Session Establishment Response",
        "header": {"SEID": 4097, "Sequence Number": 7},
        "ies": {
            "Node ID": "10.0.0.2",
            "Cause": "Request accepted (success)",
            "UP F-SEID": {"V4": true, "SEID": 8193, "IPv4 address": "10.0.0.2"}
        }
    }));

    // Write a tree by hand. Case, spaces and hyphens in a name do not matter
    let written = tree!({
        "message": "PFCP Heartbeat Request",
        "header": {"Sequence Number": 9},
        "ies": {"recovery time stamp": 3_900_000_000u32}
    });
    let heartbeat = Message::from_tree(&written)?;
    assert_eq!(heartbeat.to_string(), "PFCP Heartbeat Request (sequence 9)");
    assert_eq!(hex::encode(heartbeat.encode()?), "2001000c0000090000600004e8754700");
    Ok(())
}
```

A tree has the IEs in the order of the tables of the specification, and so has a message
that you read from a tree. To keep the order in which a message was received, change it
in place.

## Read and edit by path

In a path, `/pfcp` is the list of IEs. Use a number for one of several IEs, such as
`/pfcp/Create PDR/0`, and `*` for all of them. Case, spaces and hyphens in a name do not
matter.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let response = "2133002b000000000000100100000700003c0005000a0000020013000101\
                    0039000d0200000000000020010a000002";
    let octets = hex::decode(response)?;
    let mut tree = Message::decode(&octets)?.to_tree();
    assert_eq!(paths::select(&tree, "/pfcp/up f-seid/ipv4 address")?, [&tree!("10.0.0.2")]);
    paths::set(&mut tree, "/pfcp/Cause", "No resources available")?;
    let edited = Message::from_tree(&tree)?;
    assert_eq!(
        hex::encode(edited.encode()?),
        "2133002b000000000000100100000700003c0005000a000002001300014b\
         0039000d0200000000000020010a000002",
    );
    Ok(())
}
```

`ie_type_info()` describes an IE type: its name, its clause, and the members of its tree.

## Limits

- `check()` covers TS 29.244 V19.6.0. It reports an IE of a later release as unknown.
- `check()` cannot know what only the sender knows, such as what a phone supports. It
  does not check that the numbers of usage reports (UR-SEQN) increase.
- `check()` accepts a SEID of 0 if the sender may not know the SEID of its peer yet.
- `check()` does not read a DNS Query/Response Filter or the content of a container.
- `encode()` also writes malformed messages, so that you can test a peer. It returns an
  error only if the octets would not decode to the same value.
- A `Node` is one PFCP entity. If an SMF asks for the session of another SMF of its set
  (§5.22), you decide: the node sets `Received::stranger`.
- A `Node` recognizes a retransmission by its sequence number, its length and a hash. A
  sender can make two requests that the node takes for one. The second then gets the
  answer of the first.

## Performance

These historical measurements used commit `4a06bbe` for the codec and `583d295`
for node delivery. Each time is the median of ten single-core runs. The old
`read` workloads extracted different values, so their times are omitted here.

| Operation, a Session Establishment Request of 16 PDRs (2,824 octets) | This crate | go-pfcp v0.0.24 |
|---|---|---|
| `decode` | 13.5 µs | 68.1 µs |
| `decode_owned`, a message to keep | 13.3 µs | |
| `Node::handle_datagram` of a UPF | 17.2 µs | |
| `encode` | 6.9 µs | 91.0 µs |
| `check` | 30.3 µs | |
| `to_tree` | 49.4 µs | |
| `from_tree` | 191 µs | |

Rust decodes typed IEs. Go keeps IE payloads for later reads. The CPU was an
Intel Xeon E5-2680 v4 with Rust 1.100 and Go 1.27.
See [benchmark conditions and commands](benches/README.md).

## Tests

```sh
cargo test --all-features
```

[`tests/README.md`](tests/README.md) says what the tests compare with the
specification, with captures and with other implementations.
[CONTRIBUTING.md](CONTRIBUTING.md) has the fuzz targets, and
[SECURITY.md](SECURITY.md) how to report a vulnerability.

## The OxiRush family

- [oxirush-utils](https://github.com/linouxis9/oxirush-utils): 3GPP identities and JSON trees.
- [oxirush-aper](https://github.com/linouxis9/oxirush-aper): the aligned PER codec of NGAP and S1AP.
- [oxirush-nas](https://github.com/linouxis9/oxirush-nas): the NAS messages of 5G and 4G.
- [oxirush-security](https://github.com/linouxis9/oxirush-security): NAS security, AKA and key derivation.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap): NGAP, between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap): S1AP, between an eNB and an MME.
- [oxirush-gtp-u](https://github.com/linouxis9/oxirush-gtp-u): GTP-U tunnels and a test UPF.
- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp): PFCP, between an SMF and a UPF.
- [oxirush-sctp](https://github.com/linouxis9/oxirush-sctp): SCTP sockets for NGAP and S1AP.

## License

Copyright 2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).
