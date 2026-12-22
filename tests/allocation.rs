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

//! What a datagram that the node rejects or discards costs it: a few times its size,
//! counted by an allocator of this test alone, and not the size of its decoded IEs.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use oxirush_pfcp::node::*;
use oxirush_pfcp::*;

struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    /// What is allocated and not freed yet.
    static HELD: Cell<isize> = const { Cell::new(0) };
}

// SAFETY: the allocations are the system's; the count is of this thread alone.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.with(|allocated| allocated.set(allocated.get() + layout.size()));
        HELD.with(|held| held.set(held.get() + layout.size() as isize));
        // SAFETY: as the caller of alloc has it.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.with(|held| held.set(held.get() - layout.size() as isize));
        // SAFETY: as the caller of dealloc has it.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATED.with(|allocated| allocated.set(allocated.get() + size));
        HELD.with(|held| held.set(held.get() + size as isize - layout.size() as isize));
        // SAFETY: as the caller of realloc has it.
        unsafe { System.realloc(pointer, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// What `f` leaves allocated on this thread.
fn held(f: impl FnOnce()) -> isize {
    let before = HELD.with(Cell::get);
    f();
    HELD.with(Cell::get) - before
}

/// What `f` allocates on this thread.
fn allocated(f: impl FnOnce()) -> usize {
    let before = ALLOCATED.with(Cell::get);
    f();
    ALLOCATED.with(Cell::get) - before
}

const UPF: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 8805);
const HOST: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 8805);

/// A message of `message_type` and `seid`, with `ies` and as many Create PDRs of 8
/// octets as a datagram holds.
fn flooded(message_type: u8, seid: Option<u64>, ies: &[u8]) -> Vec<u8> {
    let mut octets = vec![0x20 | u8::from(seid.is_some()), message_type, 0, 0];
    if let Some(seid) = seid {
        octets.extend(seid.to_be_bytes());
    }
    octets.extend([0, 0, 1, 0]);
    octets.extend(ies);
    while octets.len() + 8 <= 65_535 {
        octets.extend([0, 1, 0, 4, 0, 0, 0, 0]);
    }
    let length = (octets.len() - 4) as u16;
    octets[2..4].copy_from_slice(&length.to_be_bytes());
    octets
}

#[test]
fn what_is_rejected_unread_costs_little() {
    let mut upf = Node::new(NodeConfig::new(
        NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
        Function::Up,
        NtpTime(1),
    ));
    let node_id = [0, 60, 0, 5, 0, 10, 9, 9, 9];
    let cp_f_seid = [0, 57, 0, 13, 2, 0, 0, 0, 0, 0, 0, 0, 1, 10, 9, 9, 9];
    let cases = [
        // An establishment of a host without an association
        flooded(50, Some(0), &[node_id.as_slice(), &cp_f_seid].concat()),
        // A modification of a SEID that the node does not have
        flooded(52, Some(77), &[]),
        // A response to no request of the node
        flooded(51, Some(0), &[]),
    ];
    for octets in cases {
        let cost = allocated(|| {
            upf.handle_datagram(Duration::ZERO, HOST, &octets);
            while upf.poll_transmit().is_some() {}
            while upf.poll_event().is_some() {}
        });
        assert!(
            cost < 4 * octets.len(),
            "message type {}: {cost} octets for a datagram of {}",
            octets[1],
            octets.len()
        );
    }
    let _ = UPF;
}

/// An Association Setup Request of a host without an association, when `strangers` of
/// them wait already, is dropped before it is decoded.
#[test]
fn a_setup_beyond_the_strangers_costs_little() {
    let mut upf = Node::new(NodeConfig {
        strangers: 1,
        ..NodeConfig::new(
            NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
            Function::Up,
            NtpTime(1),
        )
    });
    let node_id = [0, 60, 0, 5, 0, 10, 9, 9, 8];
    let stamp = [0, 96, 0, 4, 0, 0, 0, 1];
    let waiting: SocketAddr = "10.9.9.8:8805".parse().unwrap();
    // One that waits: its header, of a Message Length of 21, its Node ID and its stamp
    let header = [0x20, 5, 0, 21, 0, 0, 1, 0];
    let octets = [header.as_slice(), &node_id, &stamp].concat();
    upf.handle_datagram(Duration::ZERO, waiting, &octets);
    assert!(matches!(upf.poll_event(), Some(Event::Request { .. })));
    let flood = flooded(5, None, &[node_id.as_slice(), &stamp].concat());
    let cost = allocated(|| {
        upf.handle_datagram(Duration::ZERO, HOST, &flood);
        while upf.poll_transmit().is_some() {}
        while upf.poll_event().is_some() {}
    });
    assert!(cost < 4 * flood.len(), "{cost} octets for {}", flood.len());
    assert_eq!(upf.counters().refused, 1);
}

/// What the node keeps of the requests that it rejects, to answer their retransmissions,
/// is not their octets: 200 rejected establishments of 64 KB from a host without an
/// association leave a few kilooctets each at most.
#[test]
fn what_is_kept_of_a_rejection_is_small() {
    let mut upf = Node::new(NodeConfig::new(
        NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
        Function::Up,
        NtpTime(1),
    ));
    let node_id = [0, 60, 0, 5, 0, 10, 9, 9, 9];
    let mut octets = flooded(50, Some(0), &node_id);
    let kept = held(|| {
        for sequence in 1..=200u32 {
            octets[12..15].copy_from_slice(&sequence.to_be_bytes()[1..]);
            upf.handle_datagram(Duration::ZERO, HOST, &octets);
            while upf.poll_transmit().is_some() {}
            while upf.poll_event().is_some() {}
        }
    });
    assert!(kept < 200 * 1024, "{kept} octets kept for 200 rejections");
    // A retransmission is answered still, from what the node kept
    upf.handle_datagram(Duration::ZERO, HOST, &octets);
    assert!(upf.poll_transmit().is_some());
    assert!(matches!(
        upf.poll_event(),
        Some(Event::Retransmission { answered: true, .. })
    ));
    assert!(upf.poll_event().is_none());
}

/// The node takes its own answer as the caller gave it, and does not decode the octets that
/// it sends: an answer of 500 Created PDRs costs it its octets, and not theirs decoded.
#[test]
fn an_answer_costs_its_octets() {
    let id = |last| NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, last));
    let accepted = || Cause::new(CauseValue::RequestAccepted);
    let stamp = || RecoveryTimeStamp::new(NtpTime(1));
    let smf: SocketAddr = "10.0.0.1:8805".parse().unwrap();
    let mut upf = Node::new(NodeConfig::new(id(2), Function::Up, NtpTime(1)));
    let mut ask = |message: Message, answer: Body| {
        upf.handle_datagram(Duration::ZERO, smf, &message.encode().unwrap());
        let Some(Event::Request { request, .. }) = upf.poll_event() else {
            panic!("no request")
        };
        let cost = allocated(|| upf.respond(Duration::ZERO, &request, answer).unwrap());
        let answer = upf.poll_transmit().unwrap().octets.len();
        while upf.poll_event().is_some() {}
        (cost, answer)
    };
    let setup = AssociationSetupRequest::new(id(1), stamp());
    let answer = AssociationSetupResponse::new(id(2), accepted(), stamp());
    ask(Message::node(1, setup), answer.into());
    let f_seid = |seid, last| FSeid::ipv4(seid, Ipv4Addr::new(10, 0, 0, last));
    let request = SessionEstablishmentRequest::new_n4(id(1), f_seid(1, 1), [], []);
    let created = (1..=500).map(|pdr| {
        let f_teid = FTeid::ipv4(pdr.into(), Ipv4Addr::new(10, 0, 0, 2));
        CreatedPdr::default()
            .with_pdr_id(PdrId::new(pdr))
            .with_f_teid(f_teid)
    });
    let mut answer =
        SessionEstablishmentResponse::new(id(2), accepted()).with_up_f_seid(f_seid(2, 2));
    answer.created_pdr = created.collect();
    let (cost, octets) = ask(Message::session(0, 2, request), answer.into());
    assert!(
        octets > 10_000 && cost < 4 * octets,
        "{cost} octets for {octets}"
    );
}

/// An IE of `ie_type` and `content`.
fn ie(ie_type: u16, content: &[u8]) -> Vec<u8> {
    [
        &ie_type.to_be_bytes()[..],
        &(content.len() as u16).to_be_bytes(),
        content,
    ]
    .concat()
}

/// The tables of the content of the IE type of a row: none for an IE that is no grouped
/// IE, and each of those of one that has other content in other places.
fn tables_of(row: &Row) -> &'static [&'static Table] {
    ie_type_info(row.ie_type)
        .filter(|info| info.form == Form::Grouped)
        .map_or(&[], |info| info.tables)
}

/// The IEs of `ie_types`, each in the one before, around `content`.
fn nested(ie_types: &[u16], content: &[u8]) -> Vec<u8> {
    let inner = content.to_vec();
    ie_types
        .iter()
        .rev()
        .fold(inner, |inner, ie_type| ie(*ie_type, &inner))
}

/// A message of `message_type` whose IEs are the IEs of `outer`, each in the one before,
/// around as many `units` as a datagram of 64 KiB holds.
fn filled(message_type: u8, outer: &[u16], unit: &[u8]) -> Vec<u8> {
    let session = !is_node_related(message_type);
    let head = if session { 16 } else { 8 };
    let room = 65_535 - head - 4 * outer.len();
    let units = unit.repeat(room / unit.len());
    let mut octets = vec![0x20 | u8::from(session), message_type, 0, 0];
    if session {
        octets.extend(1u64.to_be_bytes());
    }
    octets.extend([0, 0, 1, 0]);
    octets.extend(nested(outer, &units));
    let length = (octets.len() - 4) as u16;
    octets[2..4].copy_from_slice(&length.to_be_bytes());
    octets
}

/// What a decoded message takes, per octet of its datagram, at most: the figure of
/// SECURITY.md and of `Queues::incoming_octets`, found by search. A datagram of 64 KiB is
/// filled with entries of a list of grouped IEs, the message's own or one in a grouped IE
/// of one or two levels: each entry is a struct of every row of its table, with one, two
/// or three levels of grouped IEs in it, the last empty, with an IE of a null length and
/// of no type, which it keeps, or with a value of one of its lists. Every list of grouped
/// IEs of each table is searched so, each grouped IE of its table with each of its tables.
/// The worst is an entry of 12 octets: a Create URR with an Additional Monitoring Time
/// that holds an IE of a null length.
#[test]
fn a_decoded_message_takes_at_most_196_times_its_octets() {
    let mut worst = (0.0, String::new());
    let mut measured = std::collections::BTreeSet::new();
    for info in MESSAGE_TYPES {
        // The scopes of the message: its own, and those of the grouped IEs of its rows and
        // of theirs, with the IE types that are around them.
        let mut scopes: Vec<(Vec<u16>, &'static Table)> = vec![(Vec::new(), info.table)];
        let mut at = 0;
        while let Some((outer, table)) = scopes.get(at).cloned() {
            at += 1;
            for row in table.rows {
                for inner in tables_of(row) {
                    if outer.len() < 2 {
                        scopes.push(([&outer[..], &[row.ie_type]].concat(), inner));
                    }
                    if !row.is_list() {
                        continue;
                    }
                    // The entries: the row's IE, and in it up to two levels of grouped IEs,
                    // each with the table of the last.
                    let mut chains = vec![(vec![row.ie_type], *inner)];
                    for middle in inner.rows {
                        for deeper in tables_of(middle) {
                            chains.push((vec![row.ie_type, middle.ie_type], deeper));
                            for last in deeper.rows {
                                for innermost in tables_of(last) {
                                    let chain = vec![row.ie_type, middle.ie_type, last.ie_type];
                                    chains.push((chain, innermost));
                                }
                            }
                        }
                    }
                    for (chain, last) in chains {
                        // The last empty, with an IE of a null length and of no type, or with
                        // a value of each of its lists of values, of its fixed octets.
                        let mut leaves = vec![Vec::new(), ie(0, &[])];
                        for row in last.rows.iter().filter(|row| row.is_list()) {
                            let Some(value) = ie_type_info(row.ie_type) else {
                                continue;
                            };
                            if value.form != Form::Grouped {
                                let octets = usize::from(value.fixed.unwrap_or(1));
                                leaves.push(ie(row.ie_type, &vec![0; octets]));
                            }
                        }
                        for leaf in &leaves {
                            let unit = nested(&chain, leaf);
                            if !measured.insert((table.id, unit.clone())) {
                                continue;
                            }
                            let octets = filled(info.message_type, &outer, &unit);
                            let mut message = None;
                            let taken = held(|| message = Message::decode(&octets).ok());
                            let ratio = taken as f64 / octets.len() as f64;
                            if ratio > worst.0 {
                                worst = (ratio, format!("{} {outer:?} {unit:02x?}", info.name()));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!((195.0..=196.0).contains(&worst.0), "{worst:?}");
}

/// Octets borrowed from a slice take nothing of the heap, owned octets up to 22 neither,
/// as they are held in place, and longer owned ones their length.
#[test]
fn borrowed_octets_and_short_owned_ones_take_nothing_of_the_heap() {
    let source = [1; 23];
    let mut kept = None;
    assert_eq!(held(|| kept = Some(Octets::from(&source[..]))), 0);
    assert!(kept.as_ref().unwrap().is_borrowed());
    assert_eq!(held(|| kept = kept.take().map(Octets::into_owned)), 23);
    assert_eq!(held(|| kept = Some(Octets::from(vec![1, 2, 3]))), -23);
    assert_eq!(kept.as_deref().unwrap(), [1, 2, 3]);
    assert_eq!(held(|| kept = Some(Octets::from([4, 5, 6]))), 0);
    assert_eq!(kept.as_deref().unwrap(), [4, 5, 6]);
    let short = [7; 22];
    let borrowed = Octets::from(&short[..]);
    assert_eq!(allocated(|| kept = Some(borrowed.into_owned())), 0);
    assert!(!kept.as_ref().unwrap().is_borrowed());
    kept = None;
    assert!(kept.is_none());
}
