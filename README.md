# oxirush-pfcp

[![Crates.io](https://img.shields.io/crates/v/oxirush-pfcp.svg)](https://crates.io/crates/oxirush-pfcp)
[![Documentation](https://docs.rs/oxirush-pfcp/badge.svg)](https://docs.rs/oxirush-pfcp)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Decode, build, check and encode every PFCP message and IE of N4, N4mb, Sxa,
Sxb and Sxc, edit them as JSON, and run a PFCP node on your own socket or on
Tokio, in Rust (3GPP TS 29.244). PFCP runs between the control plane and the
user plane of 5G and 4G cores. The crate is `no_std`.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An SMF builds a Session Establishment Request with one uplink PDR and its FAR.
    // The UPF chooses the F-TEID. `new()` takes the mandatory IEs (a list for one that
    // repeats; `new_n4()` when they differ between interfaces), and `with_*()` adds the
    // others
    let smf = Ipv4Addr::new(10, 0, 0, 1);
    let access = SourceInterface::new(SourceInterfaceValue::Access);
    let pdi = Pdi::new(access).with_local_f_teid(FTeid::choose_ipv4());
    let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(255), pdi)
        .with_far_id(FarId::new(1));
    let to = ForwardingParameters::new(DestinationInterface::new(DestinationInterfaceValue::Core));
    let forward = ApplyAction { forw: true, ..Default::default() };
    let far = CreateFar::new(FarId::new(1), forward).with_forwarding_parameters(to);
    let cp_f_seid = FSeid::ipv4(0x1001, smf);
    let request = SessionEstablishmentRequest::new_n4(NodeId::Ipv4(smf), cp_f_seid, [pdr], [far]);
    let octets = Message::session(0, 7, request).encode()?;
    assert_eq!((octets.len(), &hex::encode(&octets)[..8]), (109, "21320069"));

    // The UPF decodes it and reads its IEs. Each IE has an accessor, whose error names
    // the IE that a message lacks
    let message = Message::decode(&octets)?;
    assert_eq!(message.to_string(), "PFCP Session Establishment Request (SEID 0x0, sequence 7)");
    let request = message.as_session_establishment_request()?;
    let from = request.create_pdr()?[0].pdi()?.source_interface()?;
    assert_eq!((request.create_pdr()?.len(), from), (1, SourceInterfaceValue::Access));

    // check() reports nothing on N4. On Sxa, a Create PDR has no Precedence
    assert!(message.check(Interfaces::N4).is_empty());
    let on_sxa: Vec<_> = message.check(Interfaces::SXA).iter().map(ToString::to_string).collect();
    let precedence = "Precedence is not on this interface (TS 29.244 Table 7.5.2.2-1), \
                      at /pfcp/Create PDR/0/Precedence";
    assert_eq!(on_sxa, [precedence]);
    Ok(())
}
```

## Installation

Version 0.2 is not released yet. Until then, take it from Git:

```toml
[dependencies]
oxirush-pfcp = { git = "https://github.com/linouxis9/oxirush-pfcp", features = ["tree", "endpoint"] }
hex = "0.4" # for the examples of this page
```

The documentation on docs.rs is that of 0.1. For this version, run
`cargo doc -p oxirush-pfcp --open`.

| Feature | Adds | Needs |
|---------|------|-------|
| `tree` | Messages and IEs as JSON trees, with reads and edits by path | |
| `node` | `Node`, a PFCP node without I/O | |
| `endpoint` | `Endpoint`, a `Node` on a UDP socket | `std`, a Tokio runtime |

The crate is `no_std` with `alloc`, and is written with the fields and tables
of oxirush-utils 0.6. The minimum supported Rust version is 1.88.

## Set up an association between an SMF and a UPF

A `Node` is a PFCP node without I/O. You give it datagrams and the current
time, and it gives you datagrams to send, events and the next timer. It assigns
sequence numbers, retransmits requests, matches responses, answers heartbeats
and retransmitted requests, handles bundled messages (§6.5), and tracks
associations, sessions and the load of each peer. It rejects the requests that
the specification says to reject, such as a session request without an
association. Every other request is an event that you answer with `respond()`.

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
    // When the two started. PFCP counts from 1900, and the clock from 1970
    let unix = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
    let started = NtpTime::from_unix(unix);
    let mut smf = Node::new(NodeConfig::new(smf_id.clone(), Function::Cp, started));
    let mut upf = Node::new(NodeConfig::new(upf_id.clone(), Function::Up, started));
    let now = Duration::ZERO;

    // The SMF sets up an association. The node assigns the sequence number and starts T1
    let setup = AssociationSetupRequest::new(smf_id, RecoveryTimeStamp::new(started));
    smf.request(now, upf_address, Message::node(0, setup))?;
    let datagram = smf.poll_transmit().ok_or("nothing to send")?;
    assert_eq!((datagram.to, datagram.octets.len()), (upf_address, 25));
    assert_eq!(smf.poll_timeout(), Some(Duration::from_secs(3)));

    // The UPF receives the datagram, and the application answers the request
    upf.handle_datagram(now, smf_address, &datagram.octets);
    let Some(Event::Request { request, message }) = upf.poll_event() else { unreachable!() };
    assert_eq!(message.to_string(), "PFCP Association Setup Request (sequence 1)");
    let accepted = Cause::new(CauseValue::RequestAccepted);
    let recovery = RecoveryTimeStamp::new(started);
    upf.respond(now, &request, AssociationSetupResponse::new(upf_id, accepted, recovery))?;

    // The SMF receives the response. The request is complete and the association exists
    let answer = upf.poll_transmit().ok_or("no answer")?;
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
    assert_eq!(smf.poll_timeout(), Some(Duration::from_secs(60)));
    Ok(())
}
```

The remaining timer is the first heartbeat to the UPF. Protocol errors of a
peer are reported as events too.

## Run a node on a socket

An `Endpoint` runs a node on a UDP socket in its own task. Requests from peers
arrive through `incoming()`. A `Handle` is cheap to clone: use it from any task
to send requests and to read the state of the node (`with`). By default a node
sends requests to port 8805. With `request_port: None`, it sends them to the
port the peer sent from.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::endpoint::Endpoint;
use oxirush_pfcp::node::{Function, NodeConfig};
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let node_id = NodeId::Ipv4(Ipv4Addr::LOCALHOST);
        let started = NtpTime::from_unix(1_700_000_000);
        let config = |function| NodeConfig::new(node_id.clone(), function, started);
        let smf = Endpoint::bind("127.0.0.1:0".parse()?, config(Function::Cp)).await?;
        let upf = Endpoint::bind("127.0.0.1:0".parse()?, config(Function::Up)).await?;

        // The node of the UPF answers a heartbeat by itself
        let heartbeat = HeartbeatRequest::new(RecoveryTimeStamp::new(started));
        let message = Message::node(0, heartbeat);
        let response = smf.handle().request(upf.handle().local_addr(), message).await?;
        assert_eq!(response.to_string(), "PFCP Heartbeat Response (sequence 1)");
        Ok(())
    })
}
```

## Read and change the IEs of a message

Each IE has an accessor that names it when a message lacks it, and an IE of one
field gives its value. `set_`, `push_` and `clear_` change a message in place.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The response of a UPF: its Node ID, the Cause and the F-SEID that it chose
    let response = "2133002b000000000000100100000700003c0005000a0000020013000101\
                    0039000d0200000000000020010a000002";
    let octets = hex::decode(response)?;
    let mut message = Message::decode(&octets)?;
    let established = "PFCP Session Establishment Response (SEID 0x1001, sequence 7)";
    assert_eq!(message.to_string(), established);
    assert_eq!(message.node_id(), Some(&NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 2))));
    let response = message.as_session_establishment_response()?;
    let cause = response.cause()?;
    assert_eq!(cause, CauseValue::RequestAccepted);
    assert_eq!((cause.to_string(), cause.value()), ("Request accepted (success)".into(), 1));
    let up_f_seid = response.up_f_seid()?;
    assert_eq!((up_f_seid.seid, up_f_seid.ipv4), (0x2001, Some(Ipv4Addr::new(10, 0, 0, 2))));

    // A test changes it in place: a rejection, without the F-SEID
    let response = message.as_session_establishment_response_mut()?;
    response.set_cause(Cause::new(CauseValue::NoResourcesAvailable));
    response.clear_up_f_seid();
    let encoded = message.encode()?;
    let rejected = Message::decode(&encoded)?;
    assert_eq!(rejected.cause(), Some(CauseValue::NoResourcesAvailable));
    assert!(rejected.check(Interfaces::N4).is_empty());

    // Without its Cause, the response is refused by name
    let response = message.as_session_establishment_response_mut()?;
    response.clear_cause();
    let missing = "missing mandatory Cause in PFCP Session Establishment Response \
                   (Table 7.5.3.1-1)";
    assert_eq!(response.cause().unwrap_err().to_string(), missing);
    Ok(())
}
```

An IE that the crate cannot decode is kept as raw octets in its position, so
decoding a message and encoding it again returns the same bytes.

## Remove a parameter of a rule

An Update IE changes the parameters that it has, and leaves the others as they
are. To remove a parameter, the SMF sends its IE with length 0 (§5.6.3).
`push_null()` adds such an IE. `has_null()` finds it, as the accessor of the IE
only says that there is no value.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The SMF removes the volume quota of URR 1
    let mut urr = UpdateUrr::new_n4(UrrId::new(1));
    urr.push_null(VolumeQuota::IE_TYPE);
    let request = SessionModificationRequest::default().with_update_urr(urr);
    let octets = Message::session(0x2001, 8, request).encode()?;

    // The UPF reads the update: the volume quota goes, and the time quota stays
    let message = Message::decode(&octets)?;
    let urr = &message.as_session_modification_request()?.update_urr()?[0];
    assert!(urr.volume_quota().is_err() && urr.time_quota().is_err());
    assert!(urr.has_null(VolumeQuota::IE_TYPE));
    assert!(!urr.has_null(TimeQuota::IE_TYPE));
    Ok(())
}
```

## Receive datagrams into one buffer

`Message::decode` borrows the octets of its IEs from the buffer that it reads,
and copies none of them. `into_owned()` copies them for a message that you
keep after the buffer is reused: an `OwnedMessage` is `Send + 'static`, and
octets of up to 22 are kept in place. A program that keeps each message that it
receives, as a `Node` does, decodes it with `Message::decode_owned`, which
copies each octet value as it reads it, in one pass. A part of a message is
kept with `part.clone().into_owned()`: the clone copies no octets.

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

    // One buffer for every datagram. The UPF reads the heartbeat in place, and keeps
    // the request after the next datagram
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

## Check a message, and answer a faulty one

`check()` validates one message against TS 29.244 on an interface, or on a set
of interfaces. Each deviation has the path of the IE, the clause that is broken
and the Cause to answer with. `check_with()` also validates a response against
its request, a message against the features that the two functions announced
(`Node::known()` gives them), and a message against the state of its session.
[Limits](#limits) says what they do not cover.

When the mandatory IEs of a table differ between interfaces, the struct has one
constructor for each, such as `CreatePdr::new_sxa()` and `new_n4()`.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A modification that creates PDR 3 and also removes it, and a second Create PDR
    // without its PDR ID
    let core = Pdi::new(SourceInterface::new(SourceInterfaceValue::Core));
    let mut pdr = CreatePdr::new_n4(PdrId::new(3), Precedence::new(32), core)
        .with_far_id(FarId::new(3));
    let modification = SessionModificationRequest::default()
        .with_create_pdr(pdr.clone())
        .with_remove_pdr(RemovePdr::new(PdrId::new(3)));
    pdr.clear_pdr_id();
    let request = Message::session(0x2001, 8, modification.with_create_pdr(pdr));
    let found: Vec<_> = request.check(Interfaces::N4).iter().map(ToString::to_string).collect();
    assert_eq!(found, [
        "the mandatory PDR ID is missing (TS 29.244 Table 7.5.2.2-1), at /pfcp/Create PDR/1/PDR ID: \
         the answer is \"Conditional IE missing\"",
        "the message changes PDR 3 more than once (TS 29.244 6.3.3.2), at /pfcp",
    ]);

    // Build the response from the first deviation that has a Cause and an offending IE
    let checked = request.check(Interfaces::N4);
    let first = checked.iter().find_map(|found| Some((found.cause?, found.offending_ie()?)));
    let (cause, ie) = first.ok_or("none")?;
    let response = SessionModificationResponse::new(Cause::new(cause))
        .with_offending_ie(OffendingIe::new(ie));
    let answer = Message::session(0x1001, request.header.sequence, response);
    assert_eq!(answer.to_string(), "PFCP Session Modification Response (SEID 0x1001, sequence 8)");
    let octets = "213500170000000000001001000008000013000143002800020038";
    assert_eq!(hex::encode(answer.encode()?), octets);
    assert!(answer.check(Interfaces::N4).is_empty());
    Ok(())
}
```

## Edit a message as JSON

With the `tree` feature, a message converts to a tree that prints as JSON and
uses the names of the specification, and a tree converts back to a message.
The tree contains keys and passwords, such as the Tunnel Password. `Debug` and
the tree errors hide them, but the tree itself does not: do not log it.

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

    // A tree written by hand: names match without case or punctuation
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

A tree lists the IEs in the order of the tables of the specification. The
encoded message keeps the order in which the IEs were received.

## Read and edit by path

`paths::select` and `paths::set` read and change the tree of a message by path.
`/pfcp` is the list of IEs, a repeated IE is addressed by its position, and `*`
matches every entry. Names are not case sensitive. The documentation of `paths`
describes the syntax.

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

`ie_type_info()` gives one IE type as Table 8.1.2-1 has it, and the tree
that its value takes;
[its documentation](https://docs.rs/oxirush-pfcp/latest/oxirush_pfcp/type.IeTypeInfo.html)
has an example.

## Limits

- `check()` follows TS 29.244 V19.6.0: IEs of a later release are kept as
  octets and reported as unknown.
- `check()` does not check what only the sender knows (its intent, what the
  UE supports), nor that UR-SEQN values increase: usage reports can arrive
  out of order.
- A SEID of 0 is accepted where the sender may not know its peer's SEID yet.
- `check()` does not look into a DNS Query/Response Filter or the content
  of containers.
- `encode()` writes malformed messages on purpose, for tests: it refuses
  only a value that would not decode back to itself.
- A `Node` is one PFCP entity. A request for a session that another SMF of
  its set (§5.22) owns is not answered by the node: the application gets it
  as `Received::stranger` and decides.
- A `Node` knows a retransmission by its sequence number, its length and a
  64-bit hash of its octets, which has no key. Two requests that differ by
  accident have one hash with odds of 2^-64. A sender that knows a request
  can make another with its hash: the node takes it for a retransmission
  and sends the first answer again.

## Performance

| Operation, a Session Establishment Request of 16 PDRs (2,824 octets) | This crate | go-pfcp v0.0.24 |
|---|---|---|
| `decode` | 13.5 µs | 5.0× slower |
| `decode`, then read each value | 14.1 µs | 10.8× slower |
| `decode_owned`, a message to keep | 13.3 µs | |
| `Node::handle_datagram` of a UPF | 17.2 µs | |
| `encode` | 6.9 µs | 13× slower |
| `check` | 30.3 µs | |
| `to_tree` | 49.4 µs | |
| `from_tree` | 191 µs | |

Medians of ten rounds, the two in turns, on one core of an Intel Xeon E5-2680 v4 (a KVM
guest, Linux 7.0, Rust 1.100.0, Go 1.27.4), at 4a06bbe on 2026-12-19, and
`Node::handle_datagram` at 583d295 on 2026-12-20. The go-pfcp cell says how much slower
go-pfcp is than this crate: the medians differ by more than 10 % and the ten times of
the two do not overlap. A Heartbeat Request is slower than before the borrowed decode:
`decode` takes 99 ns and `decode` then read 102 ns, in place of 92 ns for each.
[`benches/README.md`](benches/README.md) has their ranges, the other messages, the
allocations, and the commands that reproduce each figure.

## Tests and fuzzing

```sh
cargo test --all-features
```

Each example of this page checks what it gives with `assert_eq!`, and runs
as a documentation test. [`tests/README.md`](tests/README.md) describes what
each test checks against the specification and against lab captures, and
what the crate reports in other implementations.

[CONTRIBUTING.md](CONTRIBUTING.md) has the fuzz targets and how to
contribute. [SECURITY.md](SECURITY.md) says how to report a vulnerability.

## The OxiRush family

- [oxirush-utils](https://github.com/linouxis9/oxirush-utils): the 3GPP identities, the JSON tree with its paths, and the fields and tables that the codecs are laid out on.
- [oxirush-aper](https://github.com/linouxis9/oxirush-aper): aligned PER, the runtime of the NGAP and S1AP codecs.
- [oxirush-nas](https://github.com/linouxis9/oxirush-nas): the NAS messages of 5GS and EPS.
- [oxirush-security](https://github.com/linouxis9/oxirush-security): NAS security, AKA and the derivation of keys.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap): NGAP, between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap): S1AP, between an eNB and an MME.
- [oxirush-gtp-u](https://github.com/linouxis9/oxirush-gtp-u): GTP-U tunnels, with a user-plane test peer.
- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp): PFCP, between the control plane and the user plane.
- [oxirush-sctp](https://github.com/linouxis9/oxirush-sctp): SCTP sockets, which carry NGAP and S1AP.

## License

Copyright 2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).
