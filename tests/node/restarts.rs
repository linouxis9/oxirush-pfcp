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

//! §6.2.2 and TS 23.007 §19A: the Recovery Time Stamp of each PFCP entity, which tells its
//! restart.

use super::*;

/// The Heartbeat Request of `stamp`.
fn beat(stamp: u32) -> HeartbeatRequest<'static> {
    HeartbeatRequest::new(RecoveryTimeStamp::new(NtpTime(stamp)))
}

/// The Heartbeat Request of `stamp` that a NAT device sends on for the peer of `address`.
fn beat_of(address: Ipv4Addr, stamp: u32) -> HeartbeatRequest<'static> {
    beat(stamp).with_source_ip_address(SourceIpAddress {
        v4: true,
        ipv4_address: Some(address),
        ..Default::default()
    })
}

/// An establishment of the SMF, with a CP F-SEID of `address` and with `stamp`.
fn establishment_of(address: Ipv4Addr, stamp: u32) -> SessionEstablishmentRequest<'static> {
    let f_seid = FSeid::ipv4(0x11, address);
    SessionEstablishmentRequest::new_n4(node_id(SMF), f_seid, [], [])
        .with_recovery_time_stamp(RecoveryTimeStamp::new(NtpTime(stamp)))
}

/// What a node does with a message: how many messages it sends at once and how many
/// requests it gives its caller, the restarts that it tells, and its violations.
type Done = (usize, usize, Vec<(SocketAddr, u32)>, Vec<ViolationKind>);

/// Taken: a heartbeat that is answered.
const ANSWERED: Done = (1, 0, Vec::new(), Vec::new());
/// Taken: an establishment that the caller has to answer.
const ASKED: Done = (0, 1, Vec::new(), Vec::new());

/// Discarded, as its stamp `received` is earlier than the one `known`.
fn discarded(received: u32, known: u32) -> Done {
    let kind = ViolationKind::EarlierRecoveryTimeStamp {
        received: NtpTime(received),
        known: NtpTime(known),
    };
    (0, 0, Vec::new(), vec![kind])
}

fn with_restart(of: Done, peer: SocketAddr, stamp: u32) -> Done {
    (of.0, of.1, vec![(peer, stamp)], of.3)
}

/// What `node` does with the message of `body` and `sequence` that `from` sends.
fn done(node: &mut Node, from: SocketAddr, sequence: u32, body: impl Into<Body<'static>>) -> Done {
    let body = body.into();
    let header = match is_node_related(body.message_type()) {
        true => Header::node(sequence),
        false => Header::session(0, sequence),
    };
    let octets = Message { header, body }.encode().unwrap();
    node.handle_datagram(at(1), from, &octets);
    let events = events(node);
    let restarts = events.iter().filter_map(|event| match event {
        Event::PeerRestarted {
            peer,
            recovery_time_stamp,
        } => Some((*peer, recovery_time_stamp.0)),
        _ => None,
    });
    let restarts: Vec<_> = restarts.collect();
    // The restart is told before the request that shows it
    if !restarts.is_empty() {
        assert!(matches!(events[0], Event::PeerRestarted { .. }));
    }
    (
        sent(node).len(),
        requests_of(&events),
        restarts,
        kinds_of(&events),
    )
}

/// The peer of `peer` sets up an association with the UPF, with `stamp`: what the UPF
/// tells of it.
fn associate(upf: &mut Node, peer: SocketAddr, sequence: u32, stamp: u32) -> Vec<Event> {
    upf.handle_datagram(at(1), peer, &setup_of(peer, sequence, stamp));
    let (received, _) = request(upf);
    upf.respond(at(1), &received, setup_answer()).unwrap();
    sent(upf);
    events(upf)
}

/// A UPF with an association of the SMF.
fn upf() -> Node {
    let mut upf = node(UPF, Function::Up);
    associate(&mut upf, SMF, 1, 1000);
    upf
}

/// "A PFCP function shall ignore the Recovery Timestamp received in PFCP Association Setup
/// Request and PFCP Association Setup Response messages" (TS 23.007 §19A, NOTE 1 of Table
/// 7.4.4.1-1): neither is a restart, earlier or later than a stamp of a heartbeat, and
/// neither is compared with the stamps of the heartbeats after it.
#[test]
fn the_stamp_of_an_association_setup_is_ignored() {
    let mut upf = upf();
    assert_eq!(done(&mut upf, SMF, 2, beat(500)), ANSWERED);
    for (sequence, stamp) in [(3, 9000), (4, 100)] {
        let told = associate(&mut upf, SMF, sequence, stamp);
        assert!(
            matches!(&told[..], [Event::Associated { replaced: true, .. }]),
            "{told:?}"
        );
        assert_eq!(done(&mut upf, SMF, sequence + 10, beat(500)), ANSWERED);
    }
    // The response of a UPF to the setup of an SMF
    let mut smf = node(SMF, Function::Cp);
    assert_eq!(done(&mut smf, UPF, 1, beat(2000)), ANSWERED);
    let setup = AssociationSetupRequest::new(node_id(SMF), RecoveryTimeStamp::new(NtpTime(1000)));
    smf.request(at(1), UPF, Message::node(0, setup)).unwrap();
    let sequence = decoded(&sent(&mut smf)[0]).header.sequence;
    let answer = AssociationSetupResponse::new(
        node_id(UPF),
        accepted(),
        RecoveryTimeStamp::new(NtpTime(3000)),
    );
    assert_eq!(
        done(&mut smf, UPF, sequence, answer),
        (0, 0, vec![], vec![])
    );
    assert_eq!(done(&mut smf, UPF, 2, beat(2000)), ANSWERED);
}

/// "If the value of a Recovery Time Stamp previously stored for a peer PFCP entity is
/// smaller than the Recovery Time Stamp value received in the Heartbeat Request or Response
/// messages or the PFCP Session Establishment Request messages, this indicates that the
/// entity ... has restarted. The received, new Recovery Time Stamp value shall be stored".
/// The first stamp of an entity and an equal one tell nothing.
#[test]
fn a_later_stamp_is_a_restart() {
    let mut upf = upf();
    assert_eq!(done(&mut upf, SMF, 2, beat(1000)), ANSWERED);
    assert_eq!(done(&mut upf, SMF, 3, beat(1000)), ANSWERED);
    let restarted = with_restart(ANSWERED, SMF, 1001);
    assert_eq!(done(&mut upf, SMF, 4, beat(1001)), restarted);
    assert_eq!(done(&mut upf, SMF, 5, beat(1001)), ANSWERED);
    // An establishment, of an entity of the address of the association
    let own = Ipv4Addr::new(10, 0, 0, 1);
    let restarted = with_restart(ASKED, SMF, 1002);
    assert_eq!(done(&mut upf, SMF, 6, establishment_of(own, 1001)), ASKED);
    assert_eq!(
        done(&mut upf, SMF, 7, establishment_of(own, 1002)),
        restarted
    );
    assert_eq!(done(&mut upf, SMF, 8, beat(1002)), ANSWERED);
    // A Heartbeat Response
    upf.request(at(1), SMF, heartbeat()).unwrap();
    let sequence = decoded(&sent(&mut upf)[0]).header.sequence;
    let response = HeartbeatResponse::new(RecoveryTimeStamp::new(NtpTime(1003)));
    let restarted = with_restart((0, 0, vec![], vec![]), SMF, 1003);
    assert_eq!(done(&mut upf, SMF, sequence, response), restarted);
}

/// "If the value of a Recovery Time Stamp previously stored for a peer PFCP entity is larger
/// than the Recovery Time Stamp value received ..., this indicates a possible race condition
/// (newer message arriving before the older one). The received Sx node related message and
/// the received new Recovery Time Stamp value shall be discarded and an error may be
/// logged": a heartbeat request is not answered, an establishment is not given, and a
/// heartbeat response leaves its request outstanding.
#[test]
fn a_message_of_an_earlier_stamp_is_discarded() {
    let mut upf = upf();
    let own = Ipv4Addr::new(10, 0, 0, 1);
    assert_eq!(done(&mut upf, SMF, 2, beat(2000)), ANSWERED);
    assert_eq!(done(&mut upf, SMF, 3, beat(1999)), discarded(1999, 2000));
    assert_eq!(
        done(&mut upf, SMF, 4, establishment_of(own, 1999)),
        discarded(1999, 2000)
    );
    // The stamp that the node knows stays
    assert_eq!(done(&mut upf, SMF, 5, beat(2000)), ANSWERED);
    assert_eq!(done(&mut upf, SMF, 6, establishment_of(own, 2000)), ASKED);
    let mut smf = Node::new(NodeConfig {
        heartbeat: Some(Duration::from_secs(60)),
        ..config(SMF, Function::Cp)
    });
    let mut upf = node(UPF, Function::Up);
    set_up(&mut smf, &mut upf, at(0), cp_features(), up_features());
    events(&mut smf);
    assert_eq!(done(&mut smf, UPF, 2, beat(2000)), ANSWERED);
    smf.handle_timeout(at(60));
    let sequence = decoded(&sent(&mut smf)[0]).header.sequence;
    let response = |stamp| HeartbeatResponse::new(RecoveryTimeStamp::new(NtpTime(stamp)));
    assert_eq!(
        done(&mut smf, UPF, sequence, response(1999)),
        discarded(1999, 2000)
    );
    // It is sent again, and a response of the stamp ends it
    smf.handle_timeout(at(60) + T1);
    assert_eq!(decoded(&sent(&mut smf)[0]).header.sequence, sequence);
    assert_eq!(
        done(&mut smf, UPF, sequence, response(2000)),
        (0, 0, vec![], vec![])
    );
}

/// A peer that restarted with a clock that went back is taken again: with its new
/// association, or when it has neither an association nor a session. "A PFCP entity shall
/// be prepared to receive a Heartbeat Request message at any time (even from unknown
/// peers), and it shall reply".
#[test]
fn a_peer_whose_clock_went_back_is_taken_again() {
    let mut upf = upf();
    assert_eq!(done(&mut upf, SMF, 2, beat(2000)), ANSWERED);
    assert_eq!(done(&mut upf, SMF, 3, beat(500)), discarded(500, 2000));
    associate(&mut upf, SMF, 4, 500);
    assert_eq!(done(&mut upf, SMF, 5, beat(500)), ANSWERED);
    assert_eq!(
        done(&mut upf, SMF, 6, beat(501)),
        with_restart(ANSWERED, SMF, 501)
    );
    // Of no association
    assert_eq!(done(&mut upf, OTHER, 1, beat(2000)), ANSWERED);
    assert_eq!(done(&mut upf, OTHER, 2, beat(500)), ANSWERED);
    assert_eq!(
        done(&mut upf, OTHER, 3, beat(501)),
        with_restart(ANSWERED, OTHER, 501)
    );
    // Of an association that ended
    assert!(upf.end_association(SMF));
    events(&mut upf);
    assert_eq!(done(&mut upf, SMF, 7, beat(400)), ANSWERED);
    // The peer of a session alone, whose association another entity holds
    let mut smf = node(SMF, Function::Cp);
    smf.adopt_session(0x55, OTHER, 0x66).unwrap();
    assert_eq!(done(&mut smf, OTHER, 1, beat(2000)), ANSWERED);
    assert_eq!(done(&mut smf, OTHER, 2, beat(500)), discarded(500, 2000));
}

/// A peer whose clock went back and that sets up no association is down for the node, which
/// discards each of its answers and says why. Its new association ends that.
#[test]
fn a_peer_whose_clock_went_back_is_down_until_its_association() {
    let mut smf = Node::new(NodeConfig {
        heartbeat: Some(Duration::from_secs(60)),
        ..config(SMF, Function::Cp)
    });
    let mut upf = node(UPF, Function::Up);
    set_up(&mut smf, &mut upf, at(0), cp_features(), up_features());
    events(&mut smf);
    assert_eq!(done(&mut smf, UPF, 2, beat(2000)), ANSWERED);
    let response = HeartbeatResponse::new(RecoveryTimeStamp::new(NtpTime(500)));
    let n1 = u32::from(smf.config().n1);
    for nth in 0..=n1 {
        smf.handle_timeout(at(60) + T1 * nth);
        let sequence = decoded(&sent(&mut smf)[0]).header.sequence;
        let answered = done(&mut smf, UPF, sequence, response.clone());
        assert_eq!(answered, discarded(500, 2000), "{nth}");
    }
    smf.handle_timeout(at(60) + T1 * (n1 + 1));
    assert_eq!(events(&mut smf), [Event::PeerDown { peer: UPF }]);
    sent(&mut smf);
    set_up(&mut smf, &mut upf, at(80), cp_features(), up_features());
    events(&mut smf);
    assert_eq!(done(&mut smf, UPF, 3, beat(500)), ANSWERED);
}

/// The Recovery Time Stamp counts the seconds since 1900 in 32 bits, which start from 0
/// again at 06:28:16 on 7 February 2036 (§8.2.65): a stamp of after it is later than one of
/// before it.
#[test]
fn a_restart_over_the_turn_of_2036() {
    let mut upf = upf();
    assert_eq!(done(&mut upf, SMF, 2, beat(0xffff_fff0)), ANSWERED);
    assert_eq!(
        done(&mut upf, SMF, 3, beat(0x10)),
        with_restart(ANSWERED, SMF, 0x10)
    );
    assert_eq!(
        done(&mut upf, SMF, 4, beat(0xffff_fff0)),
        discarded(0xffff_fff0, 0x10)
    );
    assert_eq!(done(&mut upf, SMF, 5, beat(0x10)), ANSWERED);
}

/// "The Recovery Time Stamp signalled in the PFCP Session Establishment Request messages is
/// associated with the IP address in the CP F-SEID IE": two entities of one association
/// have each their own, and the restart of one ends its sessions alone.
#[test]
fn the_stamp_of_an_establishment_is_of_its_f_seid() {
    let mut upf = upf();
    let [first, second] = [21, 22].map(|last| Ipv4Addr::new(10, 0, 0, last));
    assert_eq!(done(&mut upf, SMF, 2, beat(5000)), ANSWERED);
    let mut establish = |sequence, address: Ipv4Addr, stamp| {
        let mut request = establishment_of(address, stamp);
        request.cp_f_seid.as_mut().unwrap().seid = u64::from(sequence);
        let request = Message::session(0, sequence, request);
        upf.handle_datagram(at(1), SMF, &request.encode().unwrap());
        let events = events(&mut upf);
        let restarted = matches!(&events[0], Event::PeerRestarted { peer, .. } if *peer == address.into_socket(8805));
        let Some(Event::Request { request, .. }) = events.last() else {
            panic!("{events:?}")
        };
        let f_seid = FSeid::ipv4(sequence.into(), Ipv4Addr::new(10, 0, 0, 2));
        let answer = SessionEstablishmentResponse::new(node_id(UPF), accepted());
        upf.respond(at(1), request, answer.with_up_f_seid(f_seid))
            .unwrap();
        sent(&mut upf);
        (events.len(), restarted)
    };
    assert_eq!(establish(3, first, 1000), (1, false));
    assert_eq!(establish(4, second, 3000), (1, false));
    assert_eq!(establish(5, first, 1000), (1, false));
    assert_eq!(establish(6, first, 2000), (2, true));
    let first = first.into_socket(8805);
    assert_eq!(upf.end_sessions_of(first), [3, 5, 6]);
    // The entity's own heartbeats are of the same stamp
    assert_eq!(done(&mut upf, first, 1, beat(2000)), ANSWERED);
    assert_eq!(
        done(&mut upf, first, 2, beat(2001)),
        with_restart(ANSWERED, first, 2001)
    );
    assert!(upf.session(4).is_some());
}

/// "when the Source IP Address IE is present, the Recovery Time Stamp signalled in the
/// Heartbeat Request message shall be associated with the Source IP Address IE, instead of
/// the source IP address of the message": two entities behind a NAT device have each their
/// own.
#[test]
fn the_stamp_of_a_heartbeat_is_of_its_source_ip_address() {
    let mut upf = upf();
    let [first, second] = [21, 22].map(|last| Ipv4Addr::new(192, 168, 0, last));
    for sequence in [2, 4, 6] {
        assert_eq!(
            done(&mut upf, SMF, sequence, beat_of(first, 1000)),
            ANSWERED
        );
        assert_eq!(
            done(&mut upf, SMF, sequence + 1, beat_of(second, 3000)),
            ANSWERED
        );
    }
    let restarted = with_restart(ANSWERED, first.into_socket(8805), 2000);
    assert_eq!(done(&mut upf, SMF, 8, beat_of(first, 2000)), restarted);
    assert_eq!(
        done(&mut upf, SMF, 9, beat_of(first, 1000)),
        discarded(1000, 2000)
    );
    // One without the IE is of the address that sent it
    assert_eq!(done(&mut upf, SMF, 10, beat(100)), ANSWERED);
    // The new association starts them again
    associate(&mut upf, SMF, 11, 1000);
    assert_eq!(done(&mut upf, SMF, 12, beat_of(first, 500)), ANSWERED);
    assert_eq!(done(&mut upf, SMF, 13, beat_of(second, 4000)), ANSWERED);
}

/// A host does not tell the restart of another peer: a Source IP Address counts from a peer
/// with an association, and not of an address that has an association of its own. The
/// heartbeat is answered.
#[test]
fn a_host_does_not_speak_for_another_peer() {
    let mut upf = upf();
    let hidden = Ipv4Addr::new(192, 168, 0, 21);
    let smf = Ipv4Addr::new(10, 0, 0, 1);
    assert_eq!(done(&mut upf, SMF, 2, beat(1000)), ANSWERED);
    assert_eq!(done(&mut upf, SMF, 3, beat_of(hidden, 1000)), ANSWERED);
    for associated in [false, true] {
        if associated {
            associate(&mut upf, OTHER, 1, 1000);
        } else {
            assert_eq!(done(&mut upf, OTHER, 2, beat_of(hidden, 9000)), ANSWERED);
        }
        assert_eq!(done(&mut upf, OTHER, 3, beat_of(smf, 9000)), ANSWERED);
    }
    assert_eq!(done(&mut upf, SMF, 4, beat(1000)), ANSWERED);
    assert_eq!(done(&mut upf, SMF, 5, beat_of(hidden, 1000)), ANSWERED);
}

/// §6.4: a peer that restarted numbers its requests from the start again. An establishment
/// of the octets and the sequence number of one from before is a new request, and not the
/// retransmission of the old one, whose answer names a session that ended: after its new
/// association, and after a restart that a heartbeat tells. A retransmission of the setup
/// itself still gets its answer.
#[test]
fn a_peer_that_restarted_numbers_its_requests_from_the_start() {
    let mut upf = upf();
    let mut request = establishment_of(Ipv4Addr::new(10, 0, 0, 1), 1000);
    request.recovery_time_stamp = None;
    let request = Message::session(0, 2, request).encode().unwrap();
    let establish = |upf: &mut Node, up_seid: Option<u64>| {
        upf.handle_datagram(at(2), SMF, &request);
        let events = events(upf);
        let Some(up_seid) = up_seid else {
            let retransmission = Event::Retransmission {
                from: SMF,
                sequence: 2,
                answered: true,
            };
            assert_eq!(events, [retransmission]);
            assert_eq!(sent(upf).len(), 1);
            return;
        };
        let [Event::Request { request, .. }] = &events[..] else {
            panic!("{events:?}")
        };
        let f_seid = FSeid::ipv4(up_seid, Ipv4Addr::new(10, 0, 0, 2));
        let answer = SessionEstablishmentResponse::new(node_id(UPF), accepted());
        upf.respond(at(2), request, answer.with_up_f_seid(f_seid))
            .unwrap();
        sent(upf);
    };
    establish(&mut upf, Some(7));
    establish(&mut upf, None);
    // A peer sends its requests from any port (§4.2.2)
    let (setup, port) = (setup_of(SMF, 1, 2000), SocketAddr::new(SMF.ip(), 9000));
    upf.handle_datagram(at(3), port, &setup);
    let (received, _) = super::request(&mut upf);
    upf.respond(at(3), &received, setup_answer()).unwrap();
    let answer = sent(&mut upf);
    events(&mut upf);
    establish(&mut upf, Some(8));
    establish(&mut upf, None);
    upf.handle_datagram(at(4), port, &setup);
    assert_eq!(sent(&mut upf), answer);
    events(&mut upf);
    // The restart, told by a heartbeat
    assert_eq!(done(&mut upf, SMF, 8, beat(1000)), ANSWERED);
    let restarted = with_restart(ANSWERED, SMF, 1001);
    assert_eq!(done(&mut upf, SMF, 9, beat(1001)), restarted);
    assert_eq!(upf.end_sessions_of(SMF), [8]);
    establish(&mut upf, Some(9));
}

/// A rejection of a host without an association goes with its association too: the same
/// request is then taken.
#[test]
fn a_request_again_after_the_association_that_it_lacked() {
    let mut upf = node(UPF, Function::Up);
    let own = Ipv4Addr::new(10, 0, 0, 1);
    let rejected = (1, 0, vec![], vec![ViolationKind::SessionWithoutAssociation]);
    assert_eq!(
        done(&mut upf, SMF, 2, establishment_of(own, 1000)),
        rejected
    );
    associate(&mut upf, SMF, 1, 1000);
    assert_eq!(done(&mut upf, SMF, 2, establishment_of(own, 1000)), ASKED);
}

/// The load and the overload of a peer start again with its new association, whose sequence
/// numbers may too (§6.2.3.3.2, §6.2.4.3.2).
#[test]
fn the_controls_of_a_peer_start_again_with_its_association() {
    let (mut smf, mut upf) = associated(at(0));
    let (cp_seid, _) = established(&mut smf, &mut upf, at(0));
    modified(&mut smf, &mut upf, cp_seid, at(1), with_load(900, 30));
    let overload = with_overload(500, 20, 10, false);
    modified(&mut smf, &mut upf, cp_seid, at(1), overload);
    assert!(smf.load_control(UPF).is_some() && smf.overload_control(UPF).is_some());
    set_up(&mut smf, &mut upf, at(2), cp_features(), up_features());
    assert_eq!(smf.load_control(UPF), None);
    assert_eq!(smf.overload_control(UPF), None);
}

/// A node that starts again soon is answered anew: `apart` holds for its first sequence number
/// and that of each start before it, whose answers the peer still keeps for a retransmission
/// (§6.4). `starts` are the Recovery Time Stamps.
fn answered_anew(starts: impl IntoIterator<Item = u32>, apart: impl Fn(u32, u32) -> bool) {
    let mut upf = node(UPF, Function::Up);
    let mut firsts: Vec<u32> = Vec::new();
    for start in starts {
        let mut smf = Node::new(NodeConfig {
            recovery_time_stamp: NtpTime(start),
            ..config(SMF, Function::Cp)
        });
        let id = (smf.request(at(1), UPF, Message::node(0, beat(start)))).unwrap();
        let first = smf.sequence(id).unwrap();
        for other in &firsts {
            assert!(apart(first, *other), "{first} and {other}");
        }
        firsts.push(first);
        sent(&mut smf);
        // The UPF gives its caller the request in the place of an answer that it keeps
        set_up(&mut smf, &mut upf, at(1), cp_features(), up_features());
    }
}

/// With `std`, two starts within the same second are answered anew too.
#[cfg(feature = "std")]
#[test]
fn a_node_that_starts_again_is_not_given_an_answer_of_its_last_start() {
    answered_anew([1000, 1000], |first, other| first != other);
}

/// Without `std`, the starts of a minute are, one each second.
#[cfg(not(feature = "std"))]
#[test]
fn a_node_that_starts_again_is_not_given_an_answer_of_its_last_start() {
    answered_anew(1000..1060, |first, other| {
        let apart = first.abs_diff(other);
        apart.min((1 << 24) - apart) > 100_000
    });
}
