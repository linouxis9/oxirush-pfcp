//! `measure WORKLOAD MESSAGE ROUNDS`: a workload on a message (frame, decode, read, owned,
//! keep, clone, encode, check, with the feature `tree` to_tree and from_tree, and with the
//! feature `node` node), ROUNDS times, and the time of a round, which is a note and no
//! measurement; with the feature `heap`, the allocations of one round, by dhat.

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
        // The octets of the message, for go-pfcp
        "hex" => {
            println!("{}", hex::encode(octets));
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
    let rounds = arguments[3].parse::<u64>().unwrap();
    let messages = messages();
    // `captures`: each message of PFCP_CAPTURES in a round.
    if name == "captures" {
        let captures: Vec<&Vec<u8>> = messages.iter().filter(|(known, _)| known.starts_with("capture:")).map(|(_, octets)| octets).collect();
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
            eprintln!("{workload} {} captures: {:.0} ns a round (a note)", captures.len(), start.elapsed().as_nanos() as f64 / rounds.max(1) as f64);
            return;
        }
    }
    let (_, octets) = messages.iter().find(|(known, _)| known == name).expect("no such message");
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
    #[cfg(feature = "heap")]
    {
        let message = Message::decode(octets).unwrap();
        let before = dhat::HeapStats::get();
        match workload.as_str() {
            "encode" => drop(black_box(message.encode().unwrap())),
            "check" => drop(black_box(message.check(oxirush_pfcp::Interfaces::N4))),
            #[cfg(feature = "tree")]
            "to_tree" => drop(black_box(message.to_tree())),
            #[cfg(feature = "tree")]
            "from_tree" => {
                let tree = message.to_tree();
                let before = dhat::HeapStats::get();
                drop(black_box(Message::from_tree(&tree).unwrap()));
                let after = dhat::HeapStats::get();
                println!("from_tree {name}: {} allocations", after.total_blocks - before.total_blocks);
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
        return;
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
            #[cfg(feature = "node")]
            {
                sum += node(octets, rounds);
            }
        } else if workload == "check" {
            let message = Message::decode(octets).unwrap();
            for _ in 0..rounds {
                sum += black_box(black_box(&message).check(oxirush_pfcp::Interfaces::N4)).len() as u64;
            }
        } else if workload == "to_tree" || workload == "from_tree" {
            #[cfg(feature = "tree")]
            {
                let message = Message::decode(octets).unwrap();
                let tree = message.to_tree();
                for _ in 0..rounds {
                    sum += match workload.as_str() {
                        "to_tree" => black_box(black_box(&message).to_tree()).is_object() as u64,
                        _ => black_box(Message::from_tree(black_box(&tree)).unwrap()).header.sequence as u64,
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
        eprintln!("{workload} {name}: {:.0} ns a round (a note)", elapsed.as_nanos() as f64 / rounds.max(1) as f64);
    }
}

/// `node`: a UPF whose association with the SMF is set up takes the message, a Session
/// Establishment Request of `establishment` (`ser-4`, `ser-16`), as a request of a new
/// sequence number each round, gives it as its event, and forgets it.
#[cfg(all(feature = "node", not(feature = "heap")))]
fn node(octets: &[u8], rounds: u64) -> u64 {
    use oxirush_pfcp::node::{Event, Function, Node, NodeConfig};
    use oxirush_pfcp::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    let smf: SocketAddr = "10.0.0.1:8805".parse().unwrap();
    let upf_id = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2));
    let mut upf = Node::new(NodeConfig::new(upf_id.clone(), Function::Up, 1));
    let now = Duration::ZERO;
    // The SMF's Node ID, which the Session Establishment Requests of `establishment` carry
    let mut labels = Vec::new();
    for label in "smf.5gc.mnc093.mcc208.3gppnetwork.org".split('.') {
        labels.push(label.len() as u8);
        labels.extend_from_slice(label.as_bytes());
    }
    let setup = AssociationSetupRequest::new(NodeId::Fqdn(labels.into()), RecoveryTimeStamp::new(7));
    upf.handle_datagram(now, smf, &Message::node(1, setup).encode().unwrap());
    let Some(Event::Request { request, .. }) = upf.poll_event() else { panic!("no setup") };
    let accepted = AssociationSetupResponse::new(upf_id, Cause::new(CauseValue::RequestAccepted), RecoveryTimeStamp::new(1));
    upf.respond(now, &request, accepted).unwrap();
    while upf.poll_transmit().is_some() {}
    while upf.poll_event().is_some() {}
    let mut octets = octets.to_vec();
    let at = if octets[0] & 0x01 != 0 { 12 } else { 4 };
    let mut sum = 0;
    for round in 0..rounds {
        let sequence = (round % 0xff_ffff + 2) as u32;
        octets[at..at + 3].copy_from_slice(&sequence.to_be_bytes()[1..]);
        upf.handle_datagram(now, smf, black_box(&octets));
        let Some(Event::Request { request, message }) = upf.poll_event() else { panic!("no request") };
        sum += u64::from(black_box(&message).header.sequence);
        upf.forget(&request);
    }
    sum
}
