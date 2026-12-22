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

    // The message follows the specification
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
| Cause | The result in a response, such as "Request accepted" |

A clause such as §6.5 is a clause of TS 29.244.

## Installation

Version 0.2 is not released yet. Until then, take it from Git:

```toml
[dependencies]
oxirush-pfcp = { git = "https://github.com/linouxis9/oxirush-pfcp", features = ["tree", "endpoint"] }
hex = "0.4" # for the examples of this page
tokio = { version = "1", features = ["rt"] }
```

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

## Set up an association between an SMF and a UPF

A `Node` does the PFCP procedures, but no I/O. You give it the datagrams that
arrive and the current time. It gives you datagrams to send, events, and the time
at which to call it again.

| The node does | You do |
|---------------|--------|
| Assigns sequence numbers, and sends a request again if no response comes | Send and receive the datagrams |
| Answers heartbeats and retransmitted requests | Answer every other request with `respond()` |
| Rejects a request that does not decode, or that names no association or session of the node | Decide what a valid request does |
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
    smf.request(now, upf_address, Message::node(0, setup))?;
    let datagram = smf.poll_transmit().ok_or("nothing to send")?;
    assert_eq!((datagram.to, datagram.octets.len()), (upf_address, 25));
    assert_eq!(smf.poll_timeout(), Some(Duration::from_secs(3)));

    // The UPF receives the datagram, and you answer the request
    upf.handle_datagram(now, smf_address, &datagram.octets);
    let Some(Event::Request { request, message }) = upf.poll_event() else { unreachable!() };
    assert_eq!(message.to_string(), "PFCP Association Setup Request (sequence 1)");
    let accepted = Cause::new(CauseValue::RequestAccepted);
    let recovery = RecoveryTimeStamp::new(started);
    upf.respond(now, &request, AssociationSetupResponse::new(upf_id, accepted, recovery))?;

    // The SMF receives the response. The association exists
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

The last timer is the first heartbeat to the UPF. If a response does not come, the
node sends the request again after 3 seconds, up to 3 times, and then reports
`Event::Failed`. An error of a peer is an `Event::Violation` or an `Event::Malformed`.

## Run a node on Tokio

An `Endpoint` runs a node on a UDP socket, in a task of its own. `incoming()`
returns the requests of the peers, and `event()` the other events. A `Handle` can be
cloned: use it in any task to send requests.

The node sends the requests of a session to port 8805 of the peer, the port of PFCP.
For tests on other ports, set `request_port: None` in the `NodeConfig`. The node then
sends them to the port that the peer used.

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

        // The node of the UPF answers a heartbeat for you
        let heartbeat = HeartbeatRequest::new(RecoveryTimeStamp::new(started));
        let message = Message::node(0, heartbeat);
        let response = smf.handle().request(upf.handle().local_addr(), message).await?;
        assert_eq!(response.to_string(), "PFCP Heartbeat Response (sequence 1)");
        Ok(())
    })
}
```

## Read and change the IEs of a message

Each IE has a method of its name. It returns the value, or an error if the message
lacks the IE. An optional IE is also a field, which is `None` if the IE is absent.
`set_`, `push_` and `clear_` change a message in place.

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

## Remove a parameter of a rule

An Update IE changes only the parameters that it contains. To remove a parameter, the
SMF sends its IE with length 0 (§5.6.3). `push_null()` adds such an IE, and `has_null()`
finds it. The method of the IE returns an error, as for an absent IE.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The SMF removes the volume quota of URR 1
    let mut urr = UpdateUrr::new_n4(UrrId::new(1));
    urr.push_null(VolumeQuota::IE_TYPE);
    let request = SessionModificationRequest::default().with_update_urr(urr);
    let octets = Message::session(0x2001, 8, request).encode()?;

    // The UPF reads the update: remove the volume quota, keep the time quota
    let message = Message::decode(&octets)?;
    let urr = &message.as_session_modification_request()?.update_urr()?[0];
    assert!(urr.volume_quota().is_err() && urr.time_quota().is_err());
    assert!(urr.has_null(VolumeQuota::IE_TYPE));
    assert!(!urr.has_null(TimeQuota::IE_TYPE));
    Ok(())
}
```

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

## Check a message, and answer a faulty one

`check()` compares a message with the specification, for one interface. Each
deviation has the path of the IE, the clause, and the Cause to answer with.
`check_with()` finds more, if you give it one of these:

- the request, to check a response;
- the features that both functions announced (`Node::known()` returns them);
- the rules of the session (`SessionRules`).

Some mandatory IEs differ between interfaces. The struct then has one constructor for
each case, such as `CreatePdr::new_sxa()` and `CreatePdr::new_n4()`.

```rust
use std::net::Ipv4Addr;

use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Two errors: the request creates and removes PDR 3, and a Create PDR has no PDR ID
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
        "the message changes PDR 3 more than once (TS 29.244 6.3.3.2), at /pfcp: \
         the answer is \"Rule creation/modification Failure\"",
    ]);

    // Answer with the first deviation that has a Cause and an IE to name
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

A tree is a JSON value with the names of the specification. This needs the `tree`
feature.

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

A tree has the IEs in the order of the tables of the specification. A message that you
encode has the order in which it was received.

## Read and edit by path

In a path, `/pfcp` is the list of IEs. Use a number for one of several IEs, such as
`/pfcp/Create PDR/0`, and `*` for all of them. Upper and lower case do not matter.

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
- A `Node` recognizes a retransmission by its sequence number, its length and a 64-bit
  hash without a key. A sender can create two requests with the same hash. The node then
  answers the second one with the first answer.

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

Measured on one core of an Intel Xeon E5-2680 v4 with Rust 1.100 and Go 1.27, at
commit 4a06bbe, and `Node::handle_datagram` at 583d295. See
[`benches/README.md`](benches/README.md) for all figures and the commands.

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
