//! `measure WORKLOAD MESSAGE ROUNDS`: runs a workload on a message, and prints the time of a
//! round.
//!
//! With the feature `heap`, it prints the allocations of one round instead. The README lists the
//! workloads and the messages.

use std::hint::black_box;
#[cfg(not(feature = "heap"))]
use std::time::Instant;

use oxirush_pfcp::Message;
use oxirush_pfcp_benches::{frame, messages, read};

#[cfg(feature = "heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn run(workload: &str, octets: &[u8]) -> u64 {
    match workload {
        "frame" => frame(black_box(octets)),
        "decode" => {
            let message = Message::decode(black_box(octets)).unwrap();
            black_box(&message);
            0
        }
        "read" => read(&Message::decode(black_box(octets)).unwrap()),
        // A message decoded to keep, which borrows nothing
        "owned" => {
            let message = Message::decode_owned(black_box(octets)).unwrap();
            black_box(&message);
            0
        }
        // A message that is kept after its octets: decoded, then made owned
        "keep" => {
            let message = Message::decode(black_box(octets)).unwrap().into_owned();
            black_box(&message);
            0
        }
        "encode" | "check" | "to_tree" | "from_tree" => unreachable!(),
        "sizes" => {
            use oxirush_pfcp::*;
            use std::mem::size_of;
            println!(
                "Octets {}, FTeid {}, Pdi {}, CreatePdr {}, SessionEstablishmentRequest {}, Message {}",
                size_of::<Octets>(),
                size_of::<FTeid>(),
                size_of::<Pdi>(),
                size_of::<CreatePdr>(),
                size_of::<SessionEstablishmentRequest>(),
                size_of::<Message>()
            );
            0
        }
        other => panic!("no workload {other}"),
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (workload, name) = (&arguments[1], &arguments[2]);
    // The allocations are counted for one round.
    #[cfg(not(feature = "heap"))]
    let rounds = arguments[3].parse::<std::num::NonZeroU64>().unwrap().get();
    let messages = messages();
    // `captures`: each message of PFCP_CAPTURES in a round.
    if name == "captures" {
        let captures: Vec<&Vec<u8>> = messages
            .iter()
            .filter(|(known, _)| known.starts_with("capture:"))
            .map(|(_, octets)| octets)
            .collect();
        assert!(!captures.is_empty(), "PFCP_CAPTURES names no capture");
        #[cfg(feature = "heap")]
        {
            let _profiler = dhat::Profiler::builder().testing().build();
            let before = dhat::HeapStats::get();
            for octets in &captures {
                black_box(run(workload, octets));
            }
            let after = dhat::HeapStats::get();
            println!(
                "{workload} {} captures: {} allocations, {} octets allocated",
                captures.len(),
                after.total_blocks - before.total_blocks,
                after.total_bytes - before.total_bytes
            );
            return;
        }
        #[cfg(not(feature = "heap"))]
        {
            let start = Instant::now();
            let mut sum = 0;
            for _ in 0..rounds {
                for octets in &captures {
                    sum += run(workload, octets);
                }
            }
            black_box(sum);
            eprintln!(
                "{workload} {} captures: {:.0} ns a round (a note)",
                captures.len(),
                start.elapsed().as_nanos() as f64 / rounds.max(1) as f64
            );
            return;
        }
    }
    let (_, octets) = messages
        .iter()
        .find(|(known, _)| known == name)
        .expect("no such message");
    let interface = match name.as_str() {
        "sxa" => oxirush_pfcp::Interfaces::SXA,
        "sxb" => oxirush_pfcp::Interfaces::SXB,
        _ => oxirush_pfcp::Interfaces::N4,
    };
    if workload == "hex" {
        println!("{}", hex::encode(octets));
        return;
    }
    if workload == "verify" {
        oxirush_pfcp_benches::verify(octets);
        return;
    }
    #[cfg(feature = "heap")]
    let _profiler = dhat::Profiler::builder().testing().build();
    #[cfg(feature = "heap")]
    if workload == "clone" {
        let owned = Message::decode(octets).unwrap().into_owned();
        let before = dhat::HeapStats::get();
        drop(black_box(owned.clone()));
        let after = dhat::HeapStats::get();
        println!(
            "clone {name} {} octets: {} allocations, {} octets allocated",
            octets.len(),
            after.total_blocks - before.total_blocks,
            after.total_bytes - before.total_bytes
        );
        return;
    }
    if matches!(workload.as_str(), "apply" | "apply_partial") {
        assert!(matches!(name.as_str(), "ser-4" | "ser-16"));
        let request = Message::decode(octets).unwrap();
        let reply = oxirush_pfcp_benches::answer(&request, workload == "apply_partial");
        let mut rules = oxirush_pfcp::SessionRules::new();
        let mut apply = || rules.apply(black_box(&request), black_box(&reply));
        #[cfg(feature = "heap")]
        {
            let before = dhat::HeapStats::get();
            apply();
            let after = dhat::HeapStats::get();
            println!(
                "{workload} {name}: {} allocations, {} octets allocated",
                after.total_blocks - before.total_blocks,
                after.total_bytes - before.total_bytes
            );
        }
        #[cfg(not(feature = "heap"))]
        {
            let start = Instant::now();
            for _ in 0..rounds {
                apply();
            }
            eprintln!(
                "{workload} {name}: {:.0} ns a round (a note)",
                start.elapsed().as_nanos() as f64 / rounds as f64
            );
        }
        black_box(rules);
        return;
    }
    // The allocations of one round of a UPF that took one request before it
    #[cfg(feature = "heap")]
    if workload == "node" {
        #[cfg(not(feature = "node"))]
        panic!("the workload node needs the feature node");
        #[cfg(feature = "node")]
        {
            let mut upf = Upf::new(octets);
            upf.round(0);
            let before = dhat::HeapStats::get();
            black_box(upf.round(1));
            let after = dhat::HeapStats::get();
            println!(
                "node {name} {} octets: {} allocations, {} octets allocated",
                octets.len(),
                after.total_blocks - before.total_blocks,
                after.total_bytes - before.total_bytes
            );
            return;
        }
    }
    #[cfg(feature = "heap")]
    {
        let message = Message::decode(octets).unwrap();
        let before = dhat::HeapStats::get();
        match workload.as_str() {
            "encode" => drop(black_box(message.encode().unwrap())),
            "check" => drop(black_box(message.check(interface))),
            #[cfg(feature = "tree")]
            "to_tree" => drop(black_box(message.to_tree())),
            #[cfg(feature = "tree")]
            "from_tree" => {
                let tree = message.to_tree();
                let before = dhat::HeapStats::get();
                drop(black_box(Message::from_tree(&tree).unwrap()));
                let after = dhat::HeapStats::get();
                println!(
                    "from_tree {name}: {} allocations",
                    after.total_blocks - before.total_blocks
                );
                return;
            }
            _ => drop(black_box(run(workload, octets))),
        }
        let after = dhat::HeapStats::get();
        println!(
            "{workload} {name} {} octets: {} allocations, {} octets allocated",
            octets.len(),
            after.total_blocks - before.total_blocks,
            after.total_bytes - before.total_bytes
        );
    }
    #[cfg(not(feature = "heap"))]
    {
        let start = Instant::now();
        let mut sum = 0;
        if workload == "encode" {
            let message = Message::decode(octets).unwrap();
            for _ in 0..rounds {
                sum += black_box(black_box(&message).encode().unwrap()).len() as u64;
            }
        } else if workload == "encode_into" {
            let message = Message::decode(octets).unwrap();
            let mut buffer = Vec::new();
            for _ in 0..rounds {
                buffer.clear();
                black_box(&message).encode_into(&mut buffer).unwrap();
                sum += black_box(&buffer).len() as u64;
            }
        } else if workload == "clone" {
            let owned = Message::decode(octets).unwrap().into_owned();
            for _ in 0..rounds {
                sum += u64::from(black_box(black_box(&owned).clone()).header.sequence);
            }
        } else if workload == "node" {
            #[cfg(not(feature = "node"))]
            panic!("the workload node needs the feature node");
            #[cfg(feature = "node")]
            {
                let mut upf = Upf::new(octets);
                for round in 0..rounds {
                    sum += upf.round(round);
                }
            }
        } else if workload == "check" {
            let message = Message::decode(octets).unwrap();
            for _ in 0..rounds {
                sum += black_box(black_box(&message).check(interface)).len() as u64;
            }
        } else if workload == "to_tree" || workload == "from_tree" {
            #[cfg(feature = "tree")]
            {
                let message = Message::decode(octets).unwrap();
                let tree = message.to_tree();
                for _ in 0..rounds {
                    sum += match workload.as_str() {
                        "to_tree" => black_box(black_box(&message).to_tree()).is_object() as u64,
                        _ => {
                            black_box(Message::from_tree(black_box(&tree)).unwrap())
                                .header
                                .sequence as u64
                        }
                    };
                }
            }
        } else {
            for _ in 0..rounds {
                sum += run(workload, octets);
            }
        }
        let elapsed = start.elapsed();
        black_box(sum);
        eprintln!(
            "{workload} {name}: {:.0} ns a round (a note)",
            elapsed.as_nanos() as f64 / rounds.max(1) as f64
        );
    }
}

/// A UPF with an association with an SMF, for the workload `node`.
///
/// In each round, it takes the message as a new request, returns the event, and forgets the
/// request. With `heap`, the second round counts.
#[cfg(feature = "node")]
struct Upf {
    node: oxirush_pfcp::node::Node,
    smf: std::net::SocketAddr,
    octets: Vec<u8>,
    /// Where the sequence number is in `octets`
    at: usize,
}

#[cfg(feature = "node")]
impl Upf {
    /// A UPF associated with the SMF, which will take `octets`.
    fn new(octets: &[u8]) -> Self {
        use oxirush_pfcp::node::{Event, Function, Node, NodeConfig};
        use oxirush_pfcp::*;
        use std::net::Ipv4Addr;
        use std::time::Duration;

        let smf = "10.0.0.1:8805".parse().unwrap();
        let upf_id = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2));
        let mut node = Node::new(NodeConfig::new(upf_id.clone(), Function::Up, NtpTime(1)));
        let message = Message::decode(octets).unwrap();
        let setup = AssociationSetupRequest::new(
            message.node_id().unwrap().clone(),
            RecoveryTimeStamp::new(NtpTime(7)),
        );
        node.handle_datagram(
            Duration::ZERO,
            smf,
            &Message::node(1, setup).encode().unwrap(),
        );
        let Some(Event::Request { request, .. }) = node.poll_event() else {
            panic!("no setup")
        };
        let accepted = AssociationSetupResponse::new(
            upf_id,
            Cause::new(CauseValue::RequestAccepted),
            RecoveryTimeStamp::new(NtpTime(1)),
        );
        node.respond(Duration::ZERO, &request, accepted).unwrap();
        while node.poll_transmit().is_some() {}
        while node.poll_event().is_some() {}
        let at = if octets[0] & 0x01 != 0 { 12 } else { 4 };
        Upf {
            node,
            smf,
            octets: octets.to_vec(),
            at,
        }
    }

    /// Round `round`: the message as a request of a new sequence number, its event, and
    /// the request forgotten.
    fn round(&mut self, round: u64) -> u64 {
        use oxirush_pfcp::node::Event;
        let sequence = (round % 0xff_ffff + 2) as u32;
        self.octets[self.at..self.at + 3].copy_from_slice(&sequence.to_be_bytes()[1..]);
        self.node
            .handle_datagram(std::time::Duration::ZERO, self.smf, black_box(&self.octets));
        let Some(Event::Request { request, message }) = self.node.poll_event() else {
            panic!("no request")
        };
        let sum = u64::from(black_box(&message).header.sequence);
        drop(message);
        self.node.forget(&request);
        sum
    }
}
