//! The messages and the workloads of the benchmarks.

use std::net::Ipv4Addr;

use oxirush_pfcp::*;

/// The Network Instance `internet`.
fn network_instance() -> NetworkInstance<'static> {
    NetworkInstance(b"\x08internet".to_vec().into())
}

fn far(id: u32, core: bool) -> CreateFar<'static> {
    // FAR ID, Apply Action (FORW), Forwarding Parameters: Destination Interface, Network
    // Instance and, toward the access, Outer Header Creation (GTP-U/UDP/IPv4)
    let mut forwarding = ForwardingParameters::new(DestinationInterface::new(
        DestinationInterfaceValue::from_value(u8::from(core)),
    ))
    .with_network_instance(network_instance());
    if !core {
        let creation = OuterHeaderCreation {
            gtpu_udp_ipv4: true,
            teid: Some(1),
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 2)),
            ..Default::default()
        };
        forwarding = forwarding.with_outer_header_creation(creation);
    }
    CreateFar::new(
        FarId::new(id),
        ApplyAction {
            forw: true,
            ..Default::default()
        },
    )
    .with_forwarding_parameters(forwarding)
}

fn urr(id: u32) -> CreateUrr<'static> {
    // URR ID, Measurement Method (VOLUM DURAT), Reporting Triggers (VOLTH TIMTH),
    // Volume Threshold (TOVOL), Time Threshold
    CreateUrr::new(
        UrrId::new(id),
        MeasurementMethod {
            volum: true,
            durat: true,
            ..Default::default()
        },
        ReportingTriggers {
            volth: true,
            timth: true,
            ..Default::default()
        },
    )
    .with_volume_threshold(VolumeThreshold {
        tovol: true,
        total_volume: Some(0x4000_0000),
        ..Default::default()
    })
    .with_time_threshold(TimeThreshold::new(3600))
}

fn qer(id: u32) -> CreateQer<'static> {
    // QER ID, Gate Status, MBR, QFI
    CreateQer::new(QerId::new(id), GateStatus::default())
        .with_maximum_bitrate(Mbr {
            ul_mbr: U40(1_000_000),
            dl_mbr: U40(1_000_000),
            ..Default::default()
        })
        .with_qos_flow_identifier(Qfi {
            qfi_value: 9,
            ..Default::default()
        })
}

/// Decodes the value of an IE.
fn value<'a, T: Codec<'a>>(octets: &'a [u8]) -> T {
    T::decode(octets).unwrap()
}

fn sdf_filter(text: &str) -> SdfFilter<'static> {
    // FD, then the length of the Flow Description and the description
    let mut octets = vec![0x01, 0x00];
    octets.extend_from_slice(&(text.len() as u16).to_be_bytes());
    octets.extend_from_slice(text.as_bytes());
    value::<SdfFilter>(&octets).into_owned()
}

fn pdr(id: u16, uplink: bool) -> CreatePdr<'static> {
    let pdi = if uplink {
        Pdi::new(SourceInterface::new(SourceInterfaceValue::Access))
            .with_local_f_teid(FTeid::choose_ipv4())
            .with_network_instance(network_instance())
            .with_qfi(Qfi {
                qfi_value: 9,
                ..Default::default()
            })
    } else {
        let ue = UeIpAddress {
            v4: true,
            sd: true,
            ipv4: Some(Ipv4Addr::new(10, 45, 0, 2)),
            ..Default::default()
        };
        Pdi::new(SourceInterface::new(SourceInterfaceValue::Core))
            .with_network_instance(network_instance())
            .with_ue_ip_address(ue)
            .with_sdf_filter(sdf_filter("permit out ip from any to assigned"))
    };
    let mut created = CreatePdr::new_n4(PdrId::new(id), Precedence::new(255 - u32::from(id)), pdi)
        .with_far_id(FarId::new(u32::from(id)))
        .with_urr_id(UrrId::new(u32::from(id).div_ceil(2)))
        .with_qer_id(QerId::new(1));
    if uplink {
        created = created.with_outer_header_removal(OuterHeaderRemoval::default());
    }
    created
}

/// A Session Establishment Request with `pdrs` PDRs, as many FARs, half as many URRs and one
/// QER.
pub fn establishment(pdrs: u16) -> Vec<u8> {
    let smf = Ipv4Addr::new(10, 0, 0, 1);
    let seid = FSeid::ipv4(0x1001, smf);
    let mut labels = Vec::new();
    for label in "smf.5gc.mnc093.mcc208.3gppnetwork.org".split('.') {
        labels.push(label.len() as u8);
        labels.extend_from_slice(label.as_bytes());
    }
    let mut request = SessionEstablishmentRequest::new_n4(
        NodeId::Fqdn(labels.into()),
        seid,
        [pdr(1, true)],
        [far(1, true)],
    );
    for id in 2..=pdrs {
        request = request.with_create_pdr(pdr(id, id % 2 == 1));
    }
    for id in 2..=u32::from(pdrs) {
        request = request.with_create_far(far(id, id % 2 == 1));
    }
    for id in 1..=u32::from(pdrs).div_ceil(2) {
        request = request.with_create_urr(urr(id));
    }
    request = request
        .with_create_qer(qer(1))
        .with_pdn_type(value::<PdnType>(&[0x01]))
        .with_apn_dnn(value::<ApnDnn>(b"\x08internet"))
        .with_s_nssai(value::<SNssai>(&[0x01, 0x00, 0x00, 0x01]))
        .with_user_id(value::<UserId>(&[
            0x01, 0x08, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x00, 0x00, 0xf1,
        ]));
    let message = Message::session(0, 7, request);
    message.encode().unwrap()
}

/// Two EPS rules, one for each direction. Both discard traffic.
pub fn eps(interface: Interfaces) -> Vec<u8> {
    let cp = Ipv4Addr::new(192, 0, 2, 1);
    let access = Pdi::new(SourceInterface::new(SourceInterfaceValue::Access))
        .with_local_f_teid(FTeid::ipv4(11, [192, 0, 2, 2].into()));
    let core = Pdi::new(SourceInterface::new(SourceInterfaceValue::Core));
    let core = if interface == Interfaces::SXA {
        core.with_local_f_teid(FTeid::ipv4(12, [192, 0, 2, 3].into()))
    } else {
        core.with_ue_ip_address(UeIpAddress {
            sd: true,
            ..UeIpAddress::ipv4([10, 0, 0, 9].into())
        })
    };
    let pdr = |id, pdi| {
        let id = PdrId::new(id);
        if interface == Interfaces::SXA {
            CreatePdr::new_sxa(id, pdi)
        } else {
            CreatePdr::new_sxb(id, Precedence::new(1), pdi)
        }
        .with_far_id(FarId::new(1))
    };
    let pdrs = [
        pdr(1, access).with_outer_header_removal(OuterHeaderRemoval::default()),
        pdr(2, core),
    ];
    let fars = [CreateFar::new(
        FarId::new(1),
        ApplyAction {
            drop: true,
            ..Default::default()
        },
    )];
    let id = NodeId::Ipv4(cp);
    let seid = FSeid::ipv4(0x1001, cp);
    let request = if interface == Interfaces::SXA {
        SessionEstablishmentRequest::new_sxa(id, seid, pdrs, fars)
    } else {
        SessionEstablishmentRequest::new_sxb(id, seid, pdrs, fars)
    };
    let message = Message::session(0, 7, request);
    assert!(message.check(interface).is_empty());
    message.encode().unwrap()
}

/// The UP function returns the allocated tunnels. A partial acceptance excludes PDR 1.
pub fn answer(request: &Message, partial: bool) -> OwnedMessage {
    let rules = request.as_session_establishment_request().unwrap();
    let up = Ipv4Addr::new(10, 0, 0, 2);
    let cause = if partial {
        CauseValue::RequestPartiallyAccepted
    } else {
        CauseValue::RequestAccepted
    };
    let mut response = SessionEstablishmentResponse::new(NodeId::Ipv4(up), Cause::new(cause))
        .with_up_f_seid(FSeid::ipv4(0x2001, up));
    for pdr in &rules.create_pdr {
        let id = pdr.pdr_id().unwrap();
        if partial && id == 1 {
            let offending = OffendingIeInformation {
                type_of_the_offending_ie: FTeid::IE_TYPE,
                value_of_the_offending_ie: Rest([5].into()),
                ..Default::default()
            };
            response.push_partial_failure_information(PartialFailureInformation::new(
                FailedRuleId::pdr(id),
                Cause::new(CauseValue::NoResourcesAvailable),
                [offending],
            ));
        } else if pdr
            .pdi()
            .unwrap()
            .local_f_teid
            .as_ref()
            .is_some_and(|t| t.ch)
        {
            let tunnel = FTeid::ipv4(id.into(), up);
            response.push_created_pdr(CreatedPdr::new(PdrId::new(id)).with_f_teid(tunnel));
        }
    }
    Message::session(
        rules.cp_f_seid().unwrap().seid,
        request.header.sequence,
        response,
    )
}

/// The messages, by name.
pub fn messages() -> Vec<(&'static str, Vec<u8>)> {
    let mut messages = vec![
        ("heartbeat", hex::decode("200100251122330000600004dfd52c0000c00015037f00000120010000000000000000000000000001").unwrap()),
        ("sxa", eps(Interfaces::SXA)),
        ("sxb", eps(Interfaces::SXB)),
        ("ser-4", establishment(4)),
        ("ser-16", establishment(16)),
    ];
    // The messages of the lab runs, by their run and number: `captures` measures them all.
    if let Ok(file) = std::env::var("PFCP_CAPTURES") {
        for line in std::fs::read_to_string(file)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with('#'))
        {
            let fields: Vec<&str> = line.split('\t').collect();
            let name: &'static str = format!("capture:{}:{}", fields[0], fields[1]).leak();
            messages.push((name, hex::decode(fields[5]).unwrap()));
        }
    }
    if let Ok(file) = std::env::var("PFCP_VECTORS") {
        for line in std::fs::read_to_string(file).unwrap().lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields[0] == "session-establishment-request_test.go" && fields[1] == "Multiple IEs" {
                messages.push(("go-pfcp-ser", hex::decode(fields[2]).unwrap()));
            }
        }
    }
    messages
}

/// Read the sequence, tunnel endpoints and numeric rule fields used in the comparison.
pub fn read(message: &Message) -> u64 {
    let mut sum = 0u64;
    visit(message, |_, _, value| sum = sum.wrapping_add(value));
    sum
}

/// Verify the read and encode workloads before comparing their times.
pub fn verify(octets: &[u8]) {
    let message = Message::decode(octets).unwrap();
    assert!(
        message.encode().unwrap() == octets,
        "encoding changed the input"
    );
    let mut values = Vec::new();
    visit(&message, |name, index, value| {
        values.push((name, index, value))
    });
    values.sort_by_key(|&(name, index, _)| (name, index));
    for (name, index, value) in values {
        println!("{name} {index} {value}");
    }
}

// Report each value with the occurrence of its enclosing rule. This also lets us
// compare fields when one library iterates in wire order and the other in table order.
fn visit(message: &Message, mut field: impl FnMut(&'static str, usize, u64)) {
    field("sequence", 0, message.header.sequence.into());
    if let Body::HeartbeatRequest(heartbeat) = &message.body {
        if let Some(stamp) = &heartbeat.recovery_time_stamp {
            field("heartbeat.time", 0, stamp.value.0.into());
        }
        if let Some(address) = heartbeat
            .source_ip_address
            .as_ref()
            .and_then(|s| s.ipv4_address)
        {
            field("heartbeat.ipv4", 0, address.to_bits().into());
        }
    }
    let Body::SessionEstablishmentRequest(request) = &message.body else {
        return;
    };
    if let Some(seid) = &request.cp_f_seid {
        field("cp.seid", 0, seid.seid);
        if let Some(address) = seid.ipv4 {
            field("cp.ipv4", 0, address.to_bits().into());
        }
    }
    for (i, pdr) in request.create_pdr.iter().enumerate() {
        if let Some(id) = &pdr.pdr_id {
            field("pdr.id", i, id.value.into());
        }
        if let Some(precedence) = &pdr.precedence {
            field("pdr.precedence", i, precedence.value.into());
        }
        if let Some(pdi) = &pdr.pdi {
            if let Some(source) = &pdi.source_interface {
                field("pdr.source", i, source.interface_value.value().into());
            }
            if let Some(tunnel) = &pdi.local_f_teid {
                field("pdr.choose", i, tunnel.ch.into());
                if let Some(teid) = tunnel.teid {
                    field("pdr.teid", i, teid.into());
                }
                if let Some(address) = tunnel.ipv4 {
                    field("pdr.ipv4", i, address.to_bits().into());
                }
            }
            for address in pdi.ue_ip_address.iter().filter_map(|ue| ue.ipv4) {
                field("pdr.ue", i, address.to_bits().into());
            }
            for qfi in &pdi.qfi {
                field("pdr.qfi", i, qfi.qfi_value.into());
            }
        }
        if let Some(id) = &pdr.far_id {
            field("pdr.far", i, id.value.into());
        }
        for id in &pdr.urr_id {
            field("pdr.urr", i, id.value.into());
        }
        for id in &pdr.qer_id {
            field("pdr.qer", i, id.value.into());
        }
    }
    for (i, far) in request.create_far.iter().enumerate() {
        if let Some(id) = &far.far_id {
            field("far.id", i, id.value.into());
        }
        if let Some(action) = &far.apply_action {
            field("far.forward", i, action.forw.into());
            field("far.buffer", i, action.buff.into());
        }
        if let Some(forwarding) = &far.forwarding_parameters {
            if let Some(destination) = &forwarding.destination_interface {
                field(
                    "far.destination",
                    i,
                    destination.interface_value.value().into(),
                );
            }
            if let Some(tunnel) = &forwarding.outer_header_creation {
                if let Some(teid) = tunnel.teid {
                    field("far.teid", i, teid.into());
                }
                if let Some(address) = tunnel.ipv4 {
                    field("far.ipv4", i, address.to_bits().into());
                }
            }
        }
    }
    for (i, urr) in request.create_urr.iter().enumerate() {
        if let Some(id) = &urr.urr_id {
            field("urr.id", i, id.value.into());
        }
        if let Some(method) = &urr.measurement_method {
            field("urr.volume", i, method.volum.into());
        }
        if let Some(triggers) = &urr.reporting_triggers {
            field("urr.threshold", i, triggers.volth.into());
        }
        if let Some(volume) = urr.volume_threshold.as_ref().and_then(|v| v.total_volume) {
            field("urr.octets", i, volume);
        }
        if let Some(time) = &urr.time_threshold {
            field("urr.time", i, time.value.into());
        }
    }
    for (i, qer) in request.create_qer.iter().enumerate() {
        if let Some(id) = &qer.qer_id {
            field("qer.id", i, id.value.into());
        }
        if let Some(status) = &qer.gate_status {
            field("qer.gate", i, status.ul_gate.value().into());
        }
        if let Some(mbr) = &qer.maximum_bitrate {
            field("qer.ul", i, mbr.ul_mbr.0);
            field("qer.dl", i, mbr.dl_mbr.0);
        }
        if let Some(qfi) = &qer.qos_flow_identifier {
            field("qer.qfi", i, qfi.qfi_value.into());
        }
    }
    if let Some(pdn) = &request.pdn_type {
        field("pdn", 0, pdn.pdn_type.value().into());
    }
}

/// Adds the lengths of all IEs of a message, without decoding them.
pub fn frame(octets: &[u8]) -> u64 {
    fn walk(ies: framing::Ies) -> u64 {
        let mut sum = 0;
        for ie in ies.flatten() {
            sum += u64::from(ie.length);
            if ie_type_info(ie.ie_type).is_some_and(|info| info.form == Form::Grouped) {
                sum += walk(ie.ies());
            }
        }
        sum
    }
    let (_, _, ies) = framing::message_ies(octets).unwrap();
    walk(ies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_partial_acceptance_skips_pdr_one() {
        for count in [4, 16] {
            let bytes = establishment(count);
            let request = Message::decode(&bytes).unwrap();
            for partial in [true, false] {
                let response = answer(&request, partial);
                let mut session = SessionRules::new();
                session.apply(&request, &response);
                let known = Known::default().with_session(&session);
                for id in 1..=count {
                    let remove = RemovePdr::new(PdrId::new(id));
                    let body = SessionModificationRequest::default().with_remove_pdr(remove);
                    let check =
                        Message::session(0x2001, 8, body).check_with(Interfaces::N4, &known);
                    assert_eq!(check.is_empty(), !partial || id != 1);
                }
            }
        }
    }
}
