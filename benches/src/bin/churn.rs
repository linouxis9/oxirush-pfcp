//! Replace one association while another peer has 16 requests in flight.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
#[cfg(not(feature = "heap"))]
use std::time::Instant;

use oxirush_pfcp::node::{Event, Function, Node, NodeConfig, PORT};
use oxirush_pfcp::*;

#[cfg(feature = "heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const WINDOW: usize = 16;
const CP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn peer(index: usize) -> SocketAddr {
    let ip = Ipv4Addr::from(0x0a00_0001 + index as u32);
    SocketAddr::new(ip.into(), PORT)
}

fn associate(node: &mut Node, address: SocketAddr, now: Duration, sequence: u32) {
    let stamp = RecoveryTimeStamp::new(NtpTime(1));
    let IpAddr::V4(ip) = address.ip() else {
        unreachable!()
    };
    let request = AssociationSetupRequest::new(NodeId::Ipv4(ip), stamp.clone());
    let bytes = Message::node(sequence, request).encode().unwrap();
    node.handle_datagram(now, address, &bytes);
    let Some(Event::Request { request, .. }) = node.poll_event() else {
        panic!("expected setup")
    };
    let answer = AssociationSetupResponse::new(
        NodeId::Ipv4(CP),
        Cause::new(CauseValue::RequestAccepted),
        stamp,
    );
    node.respond(now, &request, answer).unwrap();
    let reply = node.poll_transmit().unwrap();
    assert_eq!(reply.to, address);
    assert_eq!(
        Message::decode(&reply.octets).unwrap().header.sequence,
        sequence
    );
    assert!(matches!(node.poll_event(), Some(Event::Associated { peer, .. }) if peer == address));
}

struct Fleet {
    node: Node,
    peers: usize,
    sessions: usize,
}

impl Fleet {
    fn new(peers: usize, sessions: usize) -> Self {
        assert!((2..=0xff_ffff).contains(&peers));
        assert!(sessions >= WINDOW);
        let mut node = Node::new(NodeConfig {
            heartbeat: None,
            ..NodeConfig::new(NodeId::Ipv4(CP), Function::Cp, NtpTime(1))
        });
        for index in 0..peers {
            associate(&mut node, peer(index), Duration::ZERO, 1);
        }
        for index in 0..peers {
            for id in 1..=sessions {
                let seid = (index * sessions + id) as u64;
                node.adopt_session(seid, peer(index), seid).unwrap();
            }
        }
        Self {
            node,
            peers,
            sessions,
        }
    }

    fn cycle(&mut self, round: usize) {
        let offline = peer(round % self.peers);
        let online = (round + 1) % self.peers;
        let node = &mut self.node;
        let interval = node.config().t1;
        let now = interval * round as u32;
        let mut pending = Vec::with_capacity(WINDOW);
        for id in 1..=WINDOW {
            let seid = (online * self.sessions + id) as u64;
            let action = ApplyAction {
                drop: true,
                ..Default::default()
            };
            let far = UpdateFar::new(FarId::new(1)).with_apply_action(action);
            let body = SessionModificationRequest::default().with_update_far(far);
            let request = node.session_request(now, seid, body).unwrap();
            let datagram = node.poll_transmit().unwrap();
            assert_eq!(datagram.to, peer(online));
            pending.push((seid, request, datagram));
        }
        assert!(node.end_association(offline));
        let Some(Event::Released { sessions, .. }) = node.poll_event() else {
            panic!("expected release")
        };
        assert_eq!(sessions.len(), self.sessions);
        associate(node, offline, now, (round % 0xff_fffe + 2) as u32);
        for seid in sessions {
            node.adopt_session(seid, offline, seid).unwrap();
        }

        // Answer in reverse order. Lose the first response and check its retransmission.
        while let Some((seid, request, original)) = pending.pop() {
            let received = if pending.is_empty() {
                node.handle_timeout(now + interval);
                assert_eq!(node.poll_transmit().as_ref(), Some(&original));
                now + interval
            } else {
                now
            };
            let (header, _, _) = framing::message_ies(&original.octets).unwrap();
            let sequence = header.sequence;
            let answer = SessionModificationResponse::new(Cause::new(CauseValue::RequestAccepted));
            let bytes = Message::session(seid, sequence, answer).encode().unwrap();
            node.handle_datagram(received, original.to, &bytes);
            assert!(
                matches!(node.poll_event(), Some(Event::Response { request: id, message })
                if id == request && message.cause() == Some(CauseValue::RequestAccepted))
            );
        }
        assert!(node.poll_transmit().is_none() && node.poll_event().is_none());
    }
}

fn main() {
    let arguments: Vec<usize> = std::env::args()
        .skip(1)
        .map(|a| a.parse().unwrap())
        .collect();
    let [peers, sessions, cycles] = arguments[..] else {
        panic!("churn PEERS SESSIONS_PER_PEER CYCLES")
    };
    assert!((1..=u32::MAX as usize).contains(&cycles));
    #[cfg(feature = "heap")]
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut fleet = Fleet::new(peers, sessions);
    println!(
        "peers={peers} sessions_per_peer={sessions} offered={} cycles={cycles}",
        WINDOW * cycles
    );
    #[cfg(feature = "heap")]
    {
        let before = dhat::HeapStats::get();
        for round in 0..cycles {
            fleet.cycle(round);
        }
        let after = dhat::HeapStats::get();
        println!(
            "allocations={} allocated_bytes={} retained_bytes={} initial_bytes={}",
            after.total_blocks - before.total_blocks,
            after.total_bytes - before.total_bytes,
            after.curr_bytes,
            before.curr_bytes
        );
    }
    #[cfg(not(feature = "heap"))]
    {
        let mut samples = Vec::with_capacity(cycles);
        let start = Instant::now();
        for round in 0..cycles {
            let at = Instant::now();
            fleet.cycle(round);
            samples.push(at.elapsed());
        }
        let elapsed = start.elapsed().as_secs_f64();
        samples.sort_unstable();
        let percentile = |p: usize| samples[(p * cycles).div_ceil(100) - 1].as_nanos();
        println!(
            "seconds={elapsed:.6} requests_per_second={:.0} cycle_p50_ns={} cycle_p99_ns={}",
            (WINDOW * cycles) as f64 / elapsed,
            percentile(50),
            percentile(99)
        );
    }
    let counts = fleet.node.counters();
    assert_eq!(fleet.node.associations().count(), peers);
    assert_eq!(fleet.node.sessions().count(), peers * sessions);
    println!(
        "completed={} retransmissions={cycles} evicted={} refused={}",
        WINDOW * cycles,
        counts.evicted,
        counts.refused
    );
}

#[test]
fn replacing_a_peer_preserves_unrelated_requests() {
    let mut fleet = Fleet::new(3, 32);
    for round in 0..6 {
        fleet.cycle(round);
    }
    assert_eq!(fleet.node.sessions().count(), 96);
    assert_eq!(fleet.node.counters().refused, 0);
}
