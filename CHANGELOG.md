# Changelog

All notable changes to `oxirush-pfcp` are recorded here.

## 0.2.0 - unreleased

### Security

- `Debug` of an IE that has a wrong length, or that is kept as octets, shows no part of a
  key or a password. Neither does the error for a tree with a list in the place of an
  object. 0.1.0 can show one in these cases. If 0.1.0 wrote them to a log, look for keys
  and passwords in that log.

### Added

- Each row of a message or of a grouped IE has `set_<row>()`, which gives it its value
  in place, `push_<row>()`, which adds one to a list, and `clear_<row>()`, which
  removes it. A body has `as_<message>()` and `as_<message>_mut()`, the message that it
  is or `None`.
- Each row has an accessor named as its field: `request.cp_f_seid()` gives the IE, or
  its value where it has one field (`response.cause()` is the `CauseValue`), or the
  values of a list, or `Missing`, which names the IE, the message and its table, as a
  received message may lack it. `Error::Missing` holds it. The field stays for an IE
  that may be absent.
- `message.as_<message>()` and `as_<message>_mut()`: the message of a type, or
  `Error::WrongMessage`, which names the type asked for and the type of the message.
- `Message::cause()`, `node_id()` and `recovery_time_stamp()` read those IEs of any
  message.
- `request_of()`: the request that a response of Table 7.3-1 answers, which is the type
  before it, as 50, the Session Establishment Request, of 51. It is `None` for a
  request, for 11, the Version Not Supported Response, which answers a message of any
  type, and for a type that the table does not have.
- The test `go_pfcp` and the weekly workflow `go-pfcp`: go-pfcp v0.0.24 reads the
  messages of the fuzz corpora and go-pfcp's vectors out of process, and each difference
  from decode() and check() is a row of `tests/go-pfcp-differences.tsv`, with its clause
  and the side that the clause supports.
- The test `wireshark` and the weekly workflow `wireshark`: tshark 4.6.4 dissects the same
  messages, and `tests/wireshark/compare.py` compares its PDML with the crate's reading field
  by field, by the mapping of `tests/wireshark/mapping.tsv`; each difference is a row of
  `tests/wireshark/known.tsv`, with its clause.

### Changed

- Breaking: the `id` of a table, and so the `clause` of a `Deviation` that names a
  table, has the word "Table": `"Table 7.5.2.2-1"`, where 0.1 had `"7.5.2.2-1"`.
- Breaking: `IeTypeInfo` has the field `secret`: whether an IE of the type can hold a key
  or a password.
- Breaking: the trait `Check` is gone. `deviations()` is a method of `Codec`.
- Breaking: `new()` takes a mandatory row that is a list as its values, in any
  collection or iterator: `SessionEstablishmentRequest::new_n4(node, f_seid, pdr, far)`
  becomes `new_n4(node, f_seid, [pdr], [far])`.
- Breaking: a decoded message borrows the octets of its IEs from the buffer that it is
  decoded from, and copies none of them. `Message`, `Body`, `RawIe`, and each message,
  grouped IE and value that holds octets, have a lifetime: `Message<'a>`.
  `into_owned()` gives the same value of `'static`, which each such type names by an
  alias, `OwnedMessage`, `OwnedCreatePdr`, `OwnedNodeId`: it is `Send + 'static`.
  `Message::decode_owned()` decodes a message to keep in one pass, each octet value
  copied as it is read, and a `Node` decodes so.
- Breaking: `Octets` is the octets of oxirush-utils 0.6: borrowed, or owned, in place up
  to 22 octets as in 0.1. `Octets::from(&slice)` borrows the slice, where 0.1 copied it,
  and `Octets::copied` is gone.
- Breaking: `Codec` has the lifetime of the octets that `decode` reads: `T: Codec<'a>`.
  A value implements `decode_with<'i, M: MakeOctets<'i, 'a>>`, whose `M` borrows the
  octets or copies them, and `decode` is its borrowing form.
- Breaking: an `Event` of a `Node`, an `Incoming` of an `Endpoint` and the response that
  its `request()` gives hold an `OwnedMessage`, and `Message::from_tree()` gives one. A
  node's `request()`, `respond()`, `respond_as()` and `session_request()` take a message
  or a body of any lifetime, as the node keeps their octets alone, and so do those of an
  `Endpoint` and its `respond_message()`, which copy what they borrow for its task.
- Breaking: a row that is a list of values that borrow nothing (`urr_id`, `qer_id`,
  `qfi`, `ue_ip_address`, `f_teid` and the others) is a `List` of oxirush-utils, which
  holds its first value in place and reads as a slice; a list of grouped IEs, or of values
  that borrow octets, stays a `Vec`. The octets that a later release adds after the
  fields of a value, `extra`, are an `Extra`, of the size of a pointer. Owned octets of up
  to 22 are held in place, as in 0.1.
- The allocations of a Session Establishment Request with 16 PDRs (4 PDRs; the message of
  go-pfcp's tests), against 0.1: `decode` 13 (7; 38) in place of 70 (22; 60), with 45,200
  octets in place of 62,894 for 16 PDRs; `decode_owned` 22 (10; 42), and `decode` then
  `into_owned()` 23 (11; 52); `clone()` of an owned message 22 (10; 42) in place of 70
  (22; 60); `Node::handle_datagram` of a UPF 30 (18) in place of 80 (32).
- A `Node` hashes a request that it keeps for its retransmissions (§6.4) eight octets
  at a time, each word mixed in by the finalizer of MurmurHash3, where 0.1 hashed one
  octet at a time. The hash covers every octet but the FO flag. No two requests of 48
  octets that differ in two or three bits have one hash, and two that differ by accident
  have one with odds of 2^-64. The hash has no key: a sender that knows a request can
  make another with its hash, which the node takes for a retransmission. The README's
  Limits say so.
- Against e4ddce2, the last commit before the borrowed decode, medians of ten rounds on
  one core (`benches/README.md`): `Node::handle_datagram` of a UPF takes 17.2 µs for a
  request of 16 PDRs and 6.1 µs for 4, in place of 23.5 µs and 7.6 µs; `decode_owned` of
  16 PDRs takes 13.3 µs, and the `decode` of e4ddce2, which also gave a message to keep,
  16.2 µs. A Heartbeat Request is slower: `decode` takes 99 ns in place of 92 ns, and
  `decode` then read 102 ns in place of 92 ns; its `decode_owned` takes 88 ns. e4ddce2
  ran in two sets of rounds, and each figure is apart from one of them and overlaps the
  other (`benches/README.md` has the ranges). An inference, not measured: a heartbeat
  holds no octets, so its borrowed and its owned decode do the same work, and the gap
  between them and against e4ddce2 is likely the layout and inlining of the code, not
  work that the decode adds.
- `OwnedOctets`, the `Owned` forms of the octet kinds that the crate re-exports
  (`OwnedLv8`, `OwnedTextLv16` and the others), `List`, `IntoOwned`, and `MakeOctets`,
  `Borrowing` and `Copying` of `Codec::decode_with` are re-exported from oxirush-utils,
  so a program that decodes and keeps parts of a message names them without it.
- Breaking: `Event::PeerRestarted` needs a later Recovery Time Stamp, as TS 23.007 §19A
  says. 0.1 sent it for every stamp that differed. The comparison is right after 7
  February 2036 too, when the stamps start from 0 again.
- Breaking: a `Node` discards a heartbeat or an establishment with an earlier stamp, and
  reports the new `ViolationKind::EarlierRecoveryTimeStamp` with both stamps. If the clock
  of a peer went back, `Event::PeerDown` follows, until a new association.
- Breaking: an association setup no longer causes `Event::PeerRestarted`. If your CP
  function ends the sessions of a restarted peer there, end them at
  `Event::Associated { replaced: true, .. }` as well.
- Breaking: `peer` of `Event::PeerRestarted` is the address of the PFCP entity that
  restarted: the Source IP Address of a heartbeat, or the CP F-SEID of an establishment.
  0.1 did not read the stamp of an establishment.
- A new association resets the load and the overload of its peer.
- Breaking: a time is an `NtpTime`, not a `u32`. Write `NtpTime::from_unix(seconds)` for
  the seconds of your clock, which count from 1970. PFCP counts from 1900, and
  `NtpTime(seconds)` takes that number. The change is in the nine IEs of a time, such as
  `RecoveryTimeStamp` and `StartTime`, in `NodeConfig`, in `Event::PeerRestarted` and in
  `Message::recovery_time_stamp()`. The trees are the same.
- The crate takes oxirush-utils 0.6.

### Migration from 0.1

| 0.1 | 0.2 |
|-----|-----|
| `let message = Message::decode(&octets)?;`, kept after `octets` | `Message::decode_owned(&octets)?`, an `OwnedMessage` |
| a field or a return of type `Message`, `CreatePdr` | `OwnedMessage`, `OwnedCreatePdr`, or `Message<'a>` of octets `&'a [u8]` |
| `Octets::copied(slice)` | `Octets::from(slice)` to borrow, `Octets::from(slice.to_vec())` to own |
| `fn f<T: Codec>(octets: &[u8])` | `fn f<'a, T: Codec<'a>>(octets: &'a [u8])` |
| `pdi.ue_ip_address = vec![address];`, of a list of values that borrow nothing | `pdi.ue_ip_address = [address].into();` |
| `extra: Octets::default()` of a value built field by field | `extra: Extra::default()`, or `..Default::default()` |
| `SessionEstablishmentRequest::new_n4(node, f_seid, pdr, far)` | `new_n4(node, f_seid, [pdr], [far])`, a list row as its values |
| `NodeId::Fqdn(Octets::from(&labels[..]))`, kept after `labels` | `NodeId::Fqdn(Octets::from(labels.clone()))`, or `.into_owned()` of the Node ID |
| `NodeConfig::node_id`, `Received::node_id`, `Event::Associated { node_id }`, `ViolationKind::Node` of type `NodeId` | `OwnedNodeId` |
| `RecoveryTimeStamp::new(seconds)`, `NodeConfig::new(id, function, seconds)` | `RecoveryTimeStamp::new(NtpTime(seconds))`, `NodeConfig::new(id, function, NtpTime(seconds))` |
| on a CP function, `Event::PeerRestarted { peer, .. } => node.end_sessions_of(peer)` | the same, and `Event::Associated { peer, replaced: true, .. } => node.end_sessions_of(peer)` |
| a part of a received message, kept: `request.create_pdr()?[0].clone()` | `request.create_pdr()?[0].clone().into_owned()`: the clone copies the lists and boxes of a borrowed value and no octets, and `into_owned()` keeps those lists |

Every crate of a program that takes oxirush-utils moves to its 0.6 at once: with 0.5 and
0.6 in one build, two `tree::Value` types and two `identity` types do not mix.

### Removed

- The fuzz target `differential`, which compared the crate with rs-pfcp 0.5.0. It
  failed the scheduled runs on panics and strict readings of rs-pfcp, not on the crate.
  The tests compare the crate with go-pfcp.

### Fixed

- `check()` names the position of an Overload Control Information, or of a Created
  Bridge/Router Info, beside another of its row that the crate keeps as octets, in the
  path of a deviation inside it: the tree lists the two, and `paths::select` refused the
  path without the position.
- `check_with()` and `SessionRules::apply()` no longer skip a rule that keeps an IE as
  octets, such as a vendor's IE or an IE of a later release. The same holds for a usage
  report and for what a response returns, such as a Created PDR. A message can have
  deviations that 0.1 did not report.
- `SessionRules::apply()` skips the rules that the Partial Failure Information of a
  response names (§5.2.9). `check_with()` reported a request that created one again.
- `check()` reports the QFIs of a PDI if an Update Traffic Endpoint of the message has
  QFIs, and those of an Update PDR.
- `check_with()` checks the FAR IDs of an Update MAR and the URR IDs of every MAR against
  the rules of the session.
- `SessionRules::apply()` kept the SDF Filter IDs of a PDR, and the QFIs of a traffic
  endpoint, that one request creates and removes.
- `SessionModificationRequest` has the RAT Type, `rat_type`. `check()` reported the IE as
  one that Table 7.5.4.1-1 does not have.
- `Received::node_id` was `None` for a PFD Management Request, a Session Modification
  Request and a Session Deletion Request with a Node ID.
- A response that came as the future of `Handle::request()` or
  `Handle::session_request()` was dropped was lost, although the node had taken it.
  `Endpoint::event()` gives it as an `Event::Response`.
- `Node::respond()` no longer decodes its own answer, unless the answer has an IE that is
  kept as octets.
- A `Node` forgets its old answers to a peer that restarts or sets up a new association.
  Before, a request with the sequence number and the octets of an old one got the old
  answer.
- The path of an ID has its position if another ID of the same row is kept as octets:
  `/pfcp/Create PDR/0/URR ID/1`.
- `check_with()` no longer takes a time that grows with the square of the number of rules.

## 0.1.0 - 2026-11-16

The first version. It implements TS 29.244 V19.6.0 (2026-06):

- Decodes and encodes every message and IE type of N4, N4mb, Sxa, Sxb and Sxc,
  byte for byte, and builds them with `new()` and `with_*()`. `encode_into()`
  appends a message to a buffer that the caller uses again.
- `check()` validates one message against the IE tables of clause 7 and the
  values of clause 8.2 on an interface. Each deviation has its path, its clause
  and the Cause to answer with.
- `check_with()` also validates a response against its request, a message
  against the features that the two functions announced, and a message against
  the state of its session (`SessionRules`).
- With `tree`, a message converts to a tree that prints as JSON and can be read
  and edited by path. Any format of serde writes the tree. `IeTypeInfo::takes()`
  says what the tree of the value of an IE type takes, member by member
  (`tree::Takes` of oxirush-utils), and `IeTypeInfo::tree_of()` gives the tree
  of one IE from its octets.
- With `node`, `Node` is a PFCP node without I/O: delivery and retransmission,
  heartbeats, associations, sessions, load and overload control, and bundles.
- With `endpoint`, `Endpoint` runs a node on a Tokio UDP socket.
- `no_std` with an allocator, except for `endpoint`. Rust 1.88 or later.
