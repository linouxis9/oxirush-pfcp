# Changelog

## 0.2.0 - unreleased

A decoded message now borrows the received octets, so decoding copies less.

If several of your dependencies use oxirush-utils, update them together. Types of
0.5 and 0.6 do not mix.

### Security

- `Debug` and errors no longer show a part of a key or a password. 0.1.0 could show one for
  an IE with a wrong length, for an IE kept as octets, and for a tree with a list in the
  place of an object. If you logged such values, look for keys and passwords in the log.

### Added

- `Node::response_header()` returns the header that `Node::respond()` would
  use for a received request, including the peer's current SEID.
- `Session::awaiting_usage_reports()` identifies a deleted session retained for
  final usage reports.
- `EndpointError::Send` reports a request or an answer that the socket cannot send. It has the
  destination, the sequence number and the error of the socket.
- Set `NodeConfig::answer_heartbeats` to `false` to answer Heartbeat Requests yourself.
  The default is `true`. Add this field if you construct `NodeConfig` with a struct literal.
- `Node::sequence()` returns the sequence number of an outstanding request.
- `Node::reserve_sequence_at()` reserves a specific sequence number for a raw request.
- `request.cp_f_seid()`, and such a method for every IE of a message or a grouped IE. It
  returns the IE, or `Missing`, an error that names the IE and the message.
- `message.body::<HeartbeatRequest>()` and `body_mut` return the message of that type, or
  `Error::WrongMessage`.
- `MessageBody`: the trait of the message structs. `HeartbeatRequest::MESSAGE_TYPE` is 1.
- `CauseValue`, `RatTypeValue` and `RtpHeaderExtensionTypeValue` convert into their IE:
  `response.set_cause(CauseValue::RequestAccepted)`.
- `identity::Rates { uplink, downlink }` converts into an `Mbr` and a `Gbr`:
  `qer.with_maximum_bitrate(rates)`. `identity` is the module of oxirush-utils.
- `set_<ie>()`, `push_<ie>()` and `clear_<ie>()` change an IE in place.
- `cause()`, `node_id()` and `recovery_time_stamp()` on `Message`.
- `request_of()`: the request that a response answers.
- `Message::decode_owned()`: decodes a message that borrows nothing.
- `UeIpAddress::ipv4()`, `OuterHeaderCreation::gtpu_ipv4()`, `VolumeThreshold::total()`,
  `VolumeMeasurement::octets()`, `FailedRuleId::pdr()` and the like create these IEs. They set the
  flag of each field.
- `Deviation::answer()`: the Cause, the Offending IE and the Failed Rule ID of the response that
  rejects the request. `Deviation::failed_rule_id()` returns the last one.
- `FailedRuleId::id()`: the ID of the rule as a number.
- `CauseValue::accepts()` and `CauseValue::rejects()` distinguish acceptance, rejection
  and the reserved cause of 0.
- `paths::remove()` removes the value at a path from a tree.
- `NetworkInstance::name()`, `ApnDnn::from_name()` and `ApnDnn::name()` convert a name from and to
  text.

### Changed

- **Breaking:** the new feature `std` is enabled by default. For `no_std`, set
  `default-features = false`.
- **Breaking:** `Message` and the types with octets have a lifetime: `Message<'a>`. Use
  `into_owned()`, or `OwnedMessage`, `OwnedCreatePdr`, `OwnedNodeId` and so on, to keep a
  value.
- **Breaking:** a time is an `NtpTime`, not a `u32`. Write `NtpTime::from_unix(seconds)` for
  the seconds since 1970, and `NtpTime(seconds)` for those since 1900, as in PFCP.
- **Breaking:** `Event::PeerRestarted` needs a later Recovery Time Stamp (TS 23.007 §19A).
  Before, a stamp with any other value caused it. Its `peer` is the address of the PFCP entity that
  restarted.
- **Breaking:** an association setup no longer causes `Event::PeerRestarted`. In a CP
  function, also end the old sessions at `Event::Associated { replaced: true, .. }`.
- **Breaking:** a `Node` discards a heartbeat or an establishment with an earlier stamp, and
  reports `ViolationKind::EarlierRecoveryTimeStamp`. If the clock of a peer went back,
  `Event::PeerDown` follows, until a new association.
- **Breaking:** `new()` takes a collection for a mandatory list: `new_n4(node, f_seid, [pdr],
  [far])`.
- **Breaking:** a list of values that borrow nothing, such as `urr_id`, is a `List`, not a
  `Vec`. Write `[id].into()` instead of `vec![id]`.
- **Breaking:** `NetworkInstance::from_name()` returns a `Result`, not an `Option`. The error,
  `Error::Name`, says what a name can be.
- **Breaking:** `extra` is an `Extra`, not an `Octets`. Write `Extra::default()`.
- **Breaking:** `Octets::from(&slice)` borrows, and `Octets::copied` is gone. Use
  `Octets::from(slice.to_vec())` to copy.
- **Breaking:** the `id` of a `Table` and the `clause` of a `Deviation` name a table with
  the word "Table": `"Table 7.5.2.2-1"`, not `"7.5.2.2-1"`.
- **Breaking:** `IeTypeInfo` has a new field, `secret`: whether an IE of the type can hold a
  key or a password. A pattern with every field needs it.
- **Breaking:** the trait `Check` is gone. `deviations()` is a method of `Codec`.
- **Breaking:** `Codec` has a lifetime. Implement `decode_with` instead of `decode`.
- **Breaking:** `Queues::requests` limits the requests of the `Handle`s that wait for a response,
  to 65,536 by default. The next request waits. Add this field if you write every field of `Queues`.
- `Node` and `Endpoint` give an `OwnedMessage`, and accept a message that borrows.
- A new association resets the load and the overload of its peer.
- `decode` of a Session Establishment Request with 16 PDRs makes 13 allocations instead of
  70, and `Node::handle_datagram` 30 instead of 80.
- `from_tree` of a Session Establishment Request with 4 PDRs takes 60 % fewer instructions,
  and makes 58 allocations instead of 307. `check` takes half as many instructions, and
  `to_tree` about 35 % fewer.
- A `Node` hashes a request in less time. The [Limits](README.md#limits) say what the hash
  does not protect from.
- The types of oxirush-utils in the interface, such as `List` and `OwnedOctets`, can be
  imported from this crate.
- The crate uses oxirush-utils 0.6.

### Migration from 0.1

| 0.1 | 0.2 |
|-----|-----|
| `Message::decode(&octets)?`, kept after `octets` | `Message::decode_owned(&octets)?` |
| `Message` or `CreatePdr` in a struct, or passed to a function | Kept: `OwnedMessage`, `OwnedCreatePdr`. Only read: `Message<'_>`, `CreatePdr<'_>` |
| `NodeId` in `NodeConfig`, `Received` or an event | `OwnedNodeId` |
| `request.create_pdr[0].clone()`, kept after the message | `request.create_pdr[0].clone().into_owned()` |
| `RecoveryTimeStamp::new(seconds)` | `RecoveryTimeStamp::new(NtpTime(seconds))` |
| `println!("{recovery_time_stamp}")` | `println!("{}", recovery_time_stamp.unix())`, the seconds since 1970 |
| `deviation.clause == "7.5.2.2-1"`, which still compiles | `deviation.clause == "Table 7.5.2.2-1"` |
| `NodeConfig::new(id, function, seconds)` | `NodeConfig::new(id, function, NtpTime(seconds))` |
| `SessionEstablishmentRequest::new_n4(node, f_seid, pdr, far)` | `new_n4(node, f_seid, [pdr], [far])` |
| `pdi.ue_ip_address = vec![address]` | `pdi.ue_ip_address = [address].into()` |
| `NetworkInstance::from_name(name)`, an `Option` | `NetworkInstance::from_name(name)?` |
| `extra: Octets::default()` | `extra: Extra::default()`, or `..Default::default()` |
| `NodeId::Fqdn(Octets::from(&labels[..]))`, kept after `labels` | `NodeId::Fqdn(Octets::from(labels.clone()))` |
| `Octets::copied(slice)` | `Octets::from(slice)` to borrow, `Octets::from(slice.to_vec())` to copy |
| `fn f<T: Codec>(octets: &[u8])` | `fn f<'a, T: Codec<'a>>(octets: &'a [u8])` |
| `Event::PeerRestarted { peer, .. }` in a CP function | The same, and `Event::Associated { peer, replaced: true, .. }` |

### Fixed

- The first sequence number of a `Node` is random with the feature `std`, and comes from its
  Recovery Time Stamp without it. It was always 1, so a node that started again within a few
  seconds could get the answers that its peer kept for the requests of the last start.
- `Node` sends a Version Not Supported Response for ordinary responses in an
  unsupported version. Only a response matching the request type, sequence
  number and peer ends that request.
- `check()` reports a MAC address IE without a source and a destination address.
- `check()` reports malformed APN/DNN labels and encoded lengths separately
  from a missing operator identifier.
- Appending a repeated IE preserves the order of its existing values, including
  the priority of DNS servers in a Created L2TP Session.
- Crossed setup requests now establish one association. Both responses remain available for
  retries, and the second response leaves new sessions intact.
- When the incoming queue is full, the endpoint immediately frees the waiting slot for
  each dropped request. Its next retransmission can then reach the application.
- Ending or replacing an association fails its outstanding requests with
  `Failure::AssociationEnded`, except those of a session that goes on. In a CP function, a new
  association also ends the requests of its sessions. A stale answer returns `NodeError::Forgotten`.
- A late response, cancellation or timeout of a CP F-SEID change leaves a reused SEID
  with its new owner.
- `Node` and `Endpoint` now expire unanswered requests after `keep` even on an idle socket.
  A late answer cannot change the state of a new request with the same sequence number.
- `check_with()` and `SessionRules::apply()` no longer skip a rule with an unknown or a
  vendor IE. They can report deviations that 0.1 did not.
- `check_with()` gives a Cause for a request with a rule that does not fit the session, such as a
  PDR whose FAR does not exist. A UP function that answers with the first Cause accepted it.
- `check_with()` accepts an SDF Filter with only an ID that another PDR defines (§5.2.1A.3).
- `check_with()` reports a Query URR or a Query Packet Rate Status for a rule that does not exist.
- `check_with()` does not compare an IE that is not on the interface with the rules of the session.
- `check()` gives a Cause for a rule that a request changes twice, and for a request to SEID 0.
  `check_with()` gives one for an NW-TT Port Number of a bridge with more than 16 bits.
- `SessionRules::apply()` skips the rules that the UP function reported as failed (§5.2.9).
- `SessionRules::apply()` removes the PDRs of a removed traffic endpoint.
- `SessionRules::apply()` forgets the QFIs of a traffic endpoint that an update removes with a QFI
  of length 0.
- `SessionRules::apply()` forgets the SDF Filter IDs of a PDR and the QFIs of a traffic endpoint
  that one request creates and removes.
- `check_with()` checks the FAR IDs of an Update MAR, and the URR IDs of every MAR.
- `check()` reports the QFIs of a PDI if an Update Traffic Endpoint of the message has QFIs. It
  also checks the PDI of an Update PDR.
- `SessionModificationRequest` has the RAT Type.
- `Received::node_id` has the Node ID of every request.
- `Node::session_request()` returns `NodeError::NoSession` if the establishment of the session has
  no response yet. It sent a request with SEID 0.
- `Node::respond()` returns `NodeError::NoFSeid` if you accept an establishment without the F-SEID
  of the node. It sent the answer, and the node did not have the session.
- `Node::sessions()`, `Node::end_sessions_of()` and `Event::Released` list a session that moves to
  a new local SEID once. Before the response they listed both SEIDs.
- A session that moves to a new local SEID has its old one until the response. `Node::session()`,
  `Node::session_request()` and `Node::end_session()` do not accept the new one before.
- `Node::session_request()` returns `NodeError::FSeidChanging` for a change of the CP F-SEID while
  an earlier one has no response. If the first request was lost, the two sides ended with
  different SEIDs.
- `Node::respond()` does not decode its own answer again.
- If you drop the future of `Handle::request` or `Handle::session_request` just when the response
  arrives, `Endpoint::event` returns the response. It was lost before.
- A call of a `Handle` or an `Incoming` returns `EndpointError::Closed` if the endpoint ends at
  the same time. It could wait for ever.
- If you drop the future of `Incoming::respond` after its answer is queued, the endpoint sends the
  answer. It could refuse the answer.
- After a restart or a new association of a peer, a `Node` no longer answers a new request
  with an old answer.
- The path of a deviation has the position of an IE if its row has a second one:
  `/pfcp/Create PDR/0/URR ID/1`. `paths::select` rejected some paths without it.
- The text of `Error::FieldLength` is also right for a number that is too large.
- The texts of some errors and deviations are clearer, such as "no response from the peer".
- `check_with()` is faster for a message with many rules.

## 0.1.0 - 2026-11-16

The first version, for TS 29.244 V19.6.0 (2026-06):

- Decodes, encodes and builds every message and IE of Sxa, Sxb, Sxc, N4 and N4mb.
- `check()` compares a message with the specification. `check_with()` also uses its request,
  the features of both sides and the rules of the session.
- `tree`: messages as JSON, to read and edit by path.
- `node`: a PFCP node without I/O, with retransmissions, heartbeats, associations, sessions,
  and load and overload control.
- `endpoint`: a node on a Tokio UDP socket.
- `no_std` with an allocator, except for `endpoint`. Rust 1.88 or later.
