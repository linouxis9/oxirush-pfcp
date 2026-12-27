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
            u64::from(black_box(&message).header.sequence)
        }
        "read" => read(&Message::decode(black_box(octets)).unwrap()),
        // A message decoded to keep, which borrows nothing
        "owned" => {
            let message = Message::decode_owned(black_box(octets)).unwrap();
            u64::from(black_box(&message).header.sequence)
        }
        // A message that is kept after its octets: decoded, then made owned
        "keep" => {
            let message = Message::decode(black_box(octets)).unwrap().into_owned();
            u64::from(black_box(&message).header.sequence)
        }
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

// Both builds call the same loop. Tests check its result without either profiler.
fn measure(label: &str, rounds: u64, mut operation: impl FnMut(u64) -> u64) -> u64 {
    #[cfg(feature = "heap")]
    let before = (!cfg!(test)).then(dhat::HeapStats::get);
    #[cfg(not(feature = "heap"))]
    let start = (!cfg!(test)).then(Instant::now);

    let mut total = 0u64;
    for round in 0..rounds {
        total = total.wrapping_add(operation(round));
    }
    black_box(total);
    #[cfg(feature = "heap")]
    if let Some(before) = before {
        let after = dhat::HeapStats::get();
        println!(
            "{label}: {} allocations, {} octets allocated",
            after.total_blocks - before.total_blocks,
            after.total_bytes - before.total_bytes
        );
    }
    #[cfg(not(feature = "heap"))]
    if let Some(start) = start {
        eprintln!(
            "{label}: {:.0} ns a round (a note)",
            start.elapsed().as_nanos() as f64 / rounds as f64
        );
    }
    total
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (workload, name) = (&arguments[1], &arguments[2]);
    #[cfg(not(feature = "heap"))]
    let rounds = arguments[3].parse::<std::num::NonZeroU64>().unwrap().get();
    #[cfg(feature = "heap")]
    let rounds = 1;
    let messages = messages();
    #[cfg(feature = "heap")]
    let _profiler = dhat::Profiler::builder().testing().build();
    if name == "captures" {
        let captures: Vec<_> = messages
            .iter()
            .filter(|(known, _)| known.starts_with("capture:"))
            .map(|(_, octets)| octets)
            .collect();
        assert!(!captures.is_empty(), "PFCP_CAPTURES names no capture");
        let label = format!("{workload} {} captures", captures.len());
        measure(&label, rounds, |_| {
            let mut sum = 0u64;
            for octets in &captures {
                sum = sum.wrapping_add(run(workload, octets));
            }
            sum
        });
        return;
    }
    let (_, octets) = messages
        .iter()
        .find(|(known, _)| known == name)
        .expect("no such message");
    match workload.as_str() {
        "hex" => println!("{}", hex::encode(octets)),
        "verify" => oxirush_pfcp_benches::verify(octets),
        _ => {
            exercise(workload, name, octets, rounds);
        }
    }
}

fn exercise(workload: &str, name: &str, octets: &[u8], rounds: u64) -> u64 {
    let label = format!("{workload} {name}");
    #[cfg(feature = "heap")]
    let label = format!("{label} {} octets", octets.len());
    match workload {
        "apply" | "apply_partial" => {
            assert!(matches!(name, "ser-4" | "ser-16"));
            let request = Message::decode(octets).unwrap();
            let reply = oxirush_pfcp_benches::answer(&request, workload == "apply_partial");
            let mut rules = oxirush_pfcp::SessionRules::new();
            let sum = measure(&label, rounds, |_| {
                rules.apply(black_box(&request), black_box(&reply));
                0
            });
            #[cfg(test)]
            {
                use oxirush_pfcp::{
                    Interfaces, Known, PdrId, RemovePdr, SessionModificationRequest,
                };

                let known = Known::default().with_session(&rules);
                let remove = RemovePdr::new(PdrId::new(1));
                let body = SessionModificationRequest::default().with_remove_pdr(remove);
                let check = Message::session(0x2001, 8, body).check_with(Interfaces::N4, &known);
                assert_eq!(check.is_empty(), workload == "apply");
            }
            black_box(rules);
            sum
        }
        #[cfg(feature = "node")]
        "node" => {
            let mut upf = Upf::new(octets);
            upf.round(0);
            measure(&label, rounds, |round| upf.round(round + 1))
        }
        "encode" => {
            let message = Message::decode(octets).unwrap();
            measure(&label, rounds, |_| {
                let encoded = black_box(&message).encode().unwrap();
                #[cfg(test)]
                assert_eq!(encoded, octets);
                black_box(encoded).len() as u64
            })
        }
        "encode_into" => {
            let message = Message::decode(octets).unwrap();
            let mut buffer = Vec::with_capacity(octets.len());
            measure(&label, rounds, |_| {
                buffer.clear();
                black_box(&message).encode_into(&mut buffer).unwrap();
                #[cfg(test)]
                assert_eq!(buffer, octets);
                black_box(&buffer).len() as u64
            })
        }
        "clone" => {
            let owned = Message::decode(octets).unwrap().into_owned();
            measure(&label, rounds, |_| {
                u64::from(black_box(black_box(&owned).clone()).header.sequence)
            })
        }
        "check" => {
            let message = Message::decode(octets).unwrap();
            let interface = match name {
                "sxa" => oxirush_pfcp::Interfaces::SXA,
                "sxb" => oxirush_pfcp::Interfaces::SXB,
                _ => oxirush_pfcp::Interfaces::N4,
            };
            measure(&label, rounds, |_| {
                black_box(black_box(&message).check(interface)).len() as u64
            })
        }
        #[cfg(feature = "tree")]
        "to_tree" => {
            let message = Message::decode(octets).unwrap();
            measure(&label, rounds, |_| {
                black_box(black_box(&message).to_tree()).is_object() as u64
            })
        }
        #[cfg(feature = "tree")]
        "from_tree" => {
            let tree = Message::decode(octets).unwrap().to_tree();
            measure(&label, rounds, |_| {
                u64::from(
                    black_box(Message::from_tree(black_box(&tree)).unwrap())
                        .header
                        .sequence,
                )
            })
        }
        _ => measure(&label, rounds, |_| run(workload, octets)),
    }
}

/// A UPF with an association with an SMF, for the workload `node`.
///
/// In each round, it takes the message as a new request, returns the event, and forgets the
/// request. Both builds start measuring on the second request.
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

#[test]
fn the_same_rounds_run_with_and_without_heap() {
    use oxirush_pfcp::Interfaces;

    for (name, bytes) in messages().into_iter().take(5) {
        let message = Message::decode(&bytes).unwrap();
        let twice = |workload| exercise(workload, name, &bytes, 2);
        let sequence = u64::from(message.header.sequence);
        assert_eq!(twice("frame"), frame(&bytes) * 2);
        assert_eq!(twice("read"), read(&message).wrapping_mul(2));
        for operation in ["decode", "owned", "keep", "clone"] {
            assert_eq!(twice(operation), sequence * 2, "{operation} {name}");
        }
        // Both encoders also check each output byte inside the loop.
        for operation in ["encode", "encode_into"] {
            assert_eq!(twice(operation), bytes.len() as u64 * 2);
        }
        let interface = match name {
            "sxa" => Interfaces::SXA,
            "sxb" => Interfaces::SXB,
            _ => Interfaces::N4,
        };
        assert_eq!(twice("check"), message.check(interface).len() as u64 * 2);
        #[cfg(feature = "tree")]
        {
            assert_eq!(twice("to_tree"), 2);
            assert_eq!(twice("from_tree"), sequence * 2);
        }
        if matches!(name, "ser-4" | "ser-16") {
            #[cfg(feature = "node")]
            assert_eq!(twice("node"), 3 + 4);
            twice("apply");
            twice("apply_partial");
        }
    }
}
