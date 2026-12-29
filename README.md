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
    let pdi = Pdi::new(SourceInterfaceValue::Access).with_local_f_teid(FTeid::choose_ipv4());
    let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(255), pdi)
        .with_far_id(FarId::new(1));

    // FAR 1 forwards these packets to the data network
    let to_core = ForwardingParameters::new(DestinationInterfaceValue::Core);
    let forward = ApplyAction { forw: true, ..Default::default() };
    let far = CreateFar::new(FarId::new(1), forward).with_forwarding_parameters(to_core);

    // SEID 0x1001 names the session at the SMF. The header has SEID 0, because the
    // UPF has not chosen its own yet. The sequence number is 7
    let cp_f_seid = FSeid::ipv4(0x1001, smf);
    let request = SessionEstablishmentRequest::new_n4(NodeId::Ipv4(smf), cp_f_seid, [pdr], [far]);
    let octets = Message::session(0, 7, request).encode()?;
    assert_eq!(octets.len(), 109);

    // The UPF decodes the message and reads its IEs
    let message = Message::decode(&octets)?;
    assert_eq!(message.to_string(), "PFCP Session Establishment Request (SEID 0x0, sequence 7)");
    let request = message.body::<SessionEstablishmentRequest>()?;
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

## Which function to use

| You want to | Use | Feature |
|-------------|-----|---------|
| Build, read and check messages | `Message` | none |
| Convert messages to JSON | `Message::to_tree`, `paths` | `tree` |
| Run a PFCP node with your own sockets and timers | `node::Node` | `node` |
| Run a PFCP node on Tokio | `endpoint::Endpoint` | `endpoint` |

| Feature | Adds |
|---------|------|
| `std`, enabled by default | A random first sequence number for each `Node` |
| `tree` | Trees and paths |
| `node` | `Node` |
| `endpoint` | `Endpoint`, on Tokio. It enables `node` and `std` |

For `no_std`, set `default-features = false`. The crate then needs only an allocator, and the
first sequence number of a `Node` comes from its Recovery Time Stamp.

The minimum supported Rust version is 1.88.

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
        let pdi = Pdi::new(source).with_local_f_teid(FTeid::ipv4(teid, ip));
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
    let pdr = &mut kept.body_mut::<SessionEstablishmentRequest>()?.create_pdr[0];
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
    let sequence = smf.sequence(id).ok_or("no sequence number")?;
    let datagram = smf.poll_transmit().ok_or("nothing to send")?;
    assert_eq!((datagram.to, datagram.octets.len()), (upf_address, 25));
    assert_eq!(smf.poll_timeout(), Some(Duration::from_secs(3)));

    // The UPF receives the datagram, and you answer the request
    upf.handle_datagram(now, smf_address, &datagram.octets);
    let Some(Event::Request { request, message }) = upf.poll_event() else {
        return Err("expected a request".into());
    };
    let expected = format!("PFCP Association Setup Request (sequence {sequence})");
    assert_eq!(message.to_string(), expected);
    let recovery = RecoveryTimeStamp::new(started);
    let features = UpFunctionFeatures { ftup: true, ..Default::default() };
    let reply = AssociationSetupResponse::new(upf_id, CauseValue::RequestAccepted, recovery)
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
    let association = format!("PFCP Association Setup Response (sequence {sequence})");
    assert_eq!(events, ["associated with 10.0.0.2:8805", &association]);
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
| `Event::Failed` | Stop waiting for the request. `Failure::AssociationEnded` means the association ended or was replaced. The requests of a session that goes on do not end, but in a CP function a new association also ends the requests of its sessions. |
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

```rust,no_run
use oxirush_pfcp::endpoint::Endpoint;
use oxirush_pfcp::node::{Function, NodeConfig};
use oxirush_pfcp::*;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An SMF sets up an association with a UPF
    let (id, started) = (NodeId::Ipv4([10, 0, 0, 1].into()), NtpTime::from_unix(1_700_000_000));
    let config = NodeConfig::new(id.clone(), Function::Cp, started);
    let smf = Endpoint::bind("10.0.0.1:8805".parse()?, config).await?;
    let setup = AssociationSetupRequest::new(id, RecoveryTimeStamp::new(started));
    let response = smf.handle().request("10.0.0.2:8805".parse()?, Message::node(0, setup)).await?;
    // The response can be a rejection
    println!("{response}: {:?}", response.cause());
    Ok(())
}
```

[`examples/session.rs`](examples/session.rs) has both sides of an association and of a
session. Run it with `cargo run --example session --features endpoint`.

A node sends its requests to port 8805. For a peer on another port, such as in a test, set
`request_port: None`.

`EndpointError::Send` reports a datagram that the socket could not send. A datagram that
it sent can still be lost. Check `Handle::statistics()` for dropped incoming requests, lost
events and failed writes.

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
    let response = message.body::<SessionEstablishmentResponse>()?;
    let cause = response.cause()?;
    assert!(cause.accepts());
    assert_eq!(cause, CauseValue::RequestAccepted);
    assert_eq!((cause.to_string(), cause.value()), ("Request accepted (success)".into(), 1));
    let up_f_seid = response.up_f_seid()?;
    assert_eq!((up_f_seid.seid, up_f_seid.ipv4), (0x2001, Some(Ipv4Addr::new(10, 0, 0, 2))));

    // Turn it into a rejection, which has no F-SEID
    let response = message.body_mut::<SessionEstablishmentResponse>()?;
    response.set_cause(CauseValue::NoResourcesAvailable);
    response.clear_up_f_seid();
    let encoded = message.encode()?;
    let rejected = Message::decode(&encoded)?;
    assert_eq!(rejected.cause(), Some(CauseValue::NoResourcesAvailable));
    assert!(rejected.check(Interfaces::N4).is_empty());

    // The error of a missing IE names it
    let response = message.body_mut::<SessionEstablishmentResponse>()?;
    response.clear_cause();
    let missing = "missing mandatory Cause in PFCP Session Establishment Response \
                   (Table 7.5.3.1-1)";
    assert_eq!(response.cause().unwrap_err().to_string(), missing);
    Ok(())
}
```

The crate keeps an IE that it cannot decode as octets, at its place. Encoding a
decoded message returns the same octets.

## Change or remove a quota

An Update URR can leave a volume quota unchanged, set it to zero or remove it (§5.6.3).
An IE that the crate does not know stays at its place.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The rule leaves the quota out: it does not change
    let mut rule = UpdateUrr::new_n4(UrrId::new(1));
    assert!(rule.volume_quota.is_none() && !rule.has_null(VolumeQuota::IE_TYPE));

    // A quota of zero octets
    rule.set_volume_quota(VolumeQuota { tovol: true, total_volume: Some(0), ..Default::default() });
    assert_eq!(rule.volume_quota()?.total_volume, Some(0));

    // An IE of length 0 removes the quota
    rule.clear_volume_quota().push_null(VolumeQuota::IE_TYPE);
    assert!(rule.volume_quota.is_none() && rule.has_null(VolumeQuota::IE_TYPE));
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

## Report the usage of a session

A UPF reports the volume that a URR measured. A report of a volume needs a start and an end
time. Reports about the start or the stop of traffic, or about MAC addresses, have none.

```rust
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // URR 1 reached its volume threshold after one minute. This is its first report
    let start = NtpTime::from_unix(1_700_000_000);
    let end = NtpTime::from_unix(1_700_000_060);
    let trigger = UsageReportTrigger { volth: true, ..Default::default() };
    let usage = UsageReport::new(UrrId::new(1), UrSeqn::new(0), trigger)
        .with_start_time(StartTime::new(start))
        .with_end_time(EndTime::new(end))
        .with_volume_measurement(VolumeMeasurement::octets(1_000, 50_000));
    let kind = ReportType { usar: true, ..Default::default() };
    let report = SessionReportRequest::new(kind).with_usage_report(usage);
    let octets = Message::session(0x1001, 8, report).encode()?;

    // The SMF reads the report
    let message = Message::decode(&octets)?;
    assert!(message.check(Interfaces::N4).is_empty());
    let usage = &message.body::<SessionReportRequest>()?.usage_report()?[0];
    assert_eq!((usage.urr_id()?, usage.volume_measurement()?.total_volume), (1, Some(51_000)));
    assert_eq!(usage.end_time()?.unix() - usage.start_time()?.unix(), 60);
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
        if let Ok(request) = message.body::<SessionEstablishmentRequest>() {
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
use oxirush_pfcp::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // This request creates FAR 1. Its PDR 1 names the FAR `far_id`
    let (smf, upf) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
    let request = |far_id| {
        let pdi = Pdi::new(SourceInterfaceValue::Access);
        let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(32), pdi)
            .with_far_id(FarId::new(far_id));
        let discard = ApplyAction { drop: true, ..Default::default() };
        let far = CreateFar::new(FarId::new(1), discard);
        let f_seid = FSeid::ipv4(0x1001, smf);
        let body = SessionEstablishmentRequest::new_n4(NodeId::Ipv4(smf), f_seid, [pdr], [far]);
        Message::session(0, 7, body)
    };

    // The UPF compares a request with the rules of the session. A new session has none
    let mut rules = SessionRules::new();
    let features = UpFunctionFeatures::default();
    let known = Known::default().with_up_features(&features);
    let faulty = request(9);
    let found = faulty.check_with(Interfaces::N4, &known.with_session(&rules));
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].to_string(),
        "the ID refers to no FAR of the session (TS 29.244 Table 7.5.2.2-1), at \
         /pfcp/Create PDR/0/FAR ID: the answer is \"Rule creation/modification Failure\"",
    );

    // Reject it with the first deviation that has a Cause
    let rejection = found.iter().find_map(Deviation::answer).ok_or("no Cause")?;
    let mut answer = SessionEstablishmentResponse::new(NodeId::Ipv4(upf), rejection.cause);
    answer.offending_ie = rejection.offending_ie;
    answer.failed_rule_id = rejection.failed_rule_id;
    assert_eq!(answer.failed_rule_id, Some(FailedRuleId::pdr(1)));
    let answer = Message::session(0x1001, 7, answer);
    assert!(answer.check_with(Interfaces::N4, &known.with_request(&faulty)).is_empty());

    // Give the rules each request with its answer. They do not change after a rejection
    rules.apply(&faulty, &answer);
    assert_eq!(rules, SessionRules::new());
    let correct = request(1);
    assert!(correct.check_with(Interfaces::N4, &known.with_session(&rules)).is_empty());
    let accepted = CauseValue::RequestAccepted;
    let answer = SessionEstablishmentResponse::new(NodeId::Ipv4(upf), accepted)
        .with_up_f_seid(FSeid::ipv4(0x2001, upf));
    rules.apply(&correct, &Message::session(0x1001, 7, answer));

    // The session has FAR 1 now, and no FAR 9
    let update = |far_id| {
        let far = UpdateFar::new(FarId::new(far_id));
        Message::session(0x2001, 8, SessionModificationRequest::default().with_update_far(far))
    };
    let known = known.with_session(&rules);
    assert!(update(1).check_with(Interfaces::N4, &known).is_empty());
    assert!(!update(9).check_with(Interfaces::N4, &known).is_empty());
    Ok(())
}
```

`SessionRules::apply` assumes that the response answers the request. A `Node` pairs them.
Otherwise compare the IP address, the port and the sequence number. After a partial
acceptance, `apply` skips the rules that the response lists as failed.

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

## License

Copyright 2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).

## Related crates

- [oxirush-utils](https://github.com/linouxis9/oxirush-utils): 3GPP identities and JSON trees.
- [oxirush-aper](https://github.com/linouxis9/oxirush-aper): the aligned PER codec of NGAP and S1AP.
- [oxirush-nas](https://github.com/linouxis9/oxirush-nas): the NAS messages of 5G and 4G.
- [oxirush-security](https://github.com/linouxis9/oxirush-security): NAS security, AKA and key derivation.
- [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap): NGAP, between a gNB and an AMF.
- [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap): S1AP, between an eNB and an MME.
- [oxirush-gtp-u](https://github.com/linouxis9/oxirush-gtp-u): GTP-U tunnels and a test UPF.
- [oxirush-gtpv2c](https://github.com/linouxis9/oxirush-gtpv2c): GTPv2-C, between an MME, an SGW and a PGW.
- [oxirush-sctp](https://github.com/linouxis9/oxirush-sctp): SCTP sockets for NGAP and S1AP.
