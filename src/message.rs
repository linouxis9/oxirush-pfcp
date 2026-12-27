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

//! A PFCP message: its header and its body, and the datagrams that contain messages (§7.2.1A).

use alloc::vec::Vec;

use crate::check::{Context, Deviation, DeviationKind};
use crate::enums::CauseValue;
use crate::fields::NtpTime;
use crate::header::Header;
use crate::known::Known;
use crate::macros::pfcp_messages;
use crate::registry::*;
use crate::table::{Interfaces, Presence};
use crate::values::NodeId;
use crate::{Error, OwnedFailedRuleId};
use oxirush_utils::fields::{Borrowing, Copying, MakeOctets};

pfcp_messages! {
    1 HeartbeatRequest [SXA SXB SXC N4 N4MB],
    2 HeartbeatResponse [SXA SXB SXC N4 N4MB],
    3 PfdManagementRequest [SXB SXC N4],
    4 PfdManagementResponse [SXB SXC N4],
    5 AssociationSetupRequest [SXA SXB SXC N4 N4MB],
    6 AssociationSetupResponse [SXA SXB SXC N4 N4MB],
    7 AssociationUpdateRequest [SXA SXB SXC N4 N4MB],
    8 AssociationUpdateResponse [SXA SXB SXC N4 N4MB],
    9 AssociationReleaseRequest [SXA SXB SXC N4 N4MB],
    10 AssociationReleaseResponse [SXA SXB SXC N4 N4MB],
    11 VersionNotSupportedResponse [SXA SXB SXC N4 N4MB],
    12 NodeReportRequest [SXA SXB SXC N4 N4MB],
    13 NodeReportResponse [SXA SXB SXC N4 N4MB],
    14 SessionSetDeletionRequest [SXA SXB N4],
    15 SessionSetDeletionResponse [SXA SXB N4],
    16 SessionSetModificationRequest [SXB N4],
    17 SessionSetModificationResponse [SXB N4],
    50 SessionEstablishmentRequest [SXA SXB SXC N4 N4MB],
    51 SessionEstablishmentResponse [SXA SXB SXC N4 N4MB],
    52 SessionModificationRequest [SXA SXB SXC N4 N4MB],
    53 SessionModificationResponse [SXA SXB SXC N4 N4MB],
    54 SessionDeletionRequest [SXA SXB SXC N4 N4MB],
    55 SessionDeletionResponse [SXA SXB SXC N4 N4MB],
    56 SessionReportRequest [SXA SXB SXC N4 N4MB],
    57 SessionReportResponse [SXA SXB SXC N4 N4MB],
}

/// The name of the message, its SEID and its sequence number:
///
/// ```
/// # use oxirush_pfcp::*;
/// let deletion = Message::session(0x1001, 7, SessionDeletionRequest::default());
/// assert_eq!(deletion.to_string(), "PFCP Session Deletion Request (SEID 0x1001, sequence 7)");
/// ```
impl core::fmt::Display for Message<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self.body.name() {
            Some(name) => f.write_str(name)?,
            None => write!(f, "PFCP message type {}", self.body.message_type())?,
        }
        match self.header.seid {
            Some(seid) => write!(f, " (SEID {seid:#x}, sequence {})", self.header.sequence),
            None => write!(f, " (sequence {})", self.header.sequence),
        }
    }
}

/// A message type of Table 7.3-1: its number, its name, the interfaces that have it, and the
/// table of its IEs.
pub type MessageTypeInfo = oxirush_utils::tables::MessageTypeInfo<crate::Pfcp>;

/// Returns the entry of a message type in Table 7.3-1.
pub fn message_type_info(message_type: u8) -> Option<&'static MessageTypeInfo> {
    MESSAGE_TYPES
        .iter()
        .find(|info| info.message_type == message_type)
}

/// Returns whether a message type is a node message, such as a heartbeat. Its number is from 1
/// to 49, and its header has no SEID.
pub fn is_node_related(message_type: u8) -> bool {
    (1..50).contains(&message_type)
}

/// A PFCP message.
///
/// A decoded message borrows its octets from the buffer. Use [`OwnedMessage`] to keep it.
///
/// ```
/// use oxirush_pfcp::*;
///
/// // Decode a message, and answer it
/// let octets = [0x20, 1, 0, 12, 0, 0, 7, 0, 0, 96, 0, 4, 0xe8, 0x75, 0x47, 0];
/// let request = Message::decode(&octets)?;
/// assert_eq!(request.to_string(), "PFCP Heartbeat Request (sequence 7)");
///
/// let started = RecoveryTimeStamp::new(NtpTime::from_unix(1_700_000_000));
/// let response = Message::node(request.header.sequence, HeartbeatResponse::new(started));
/// assert_eq!(response.encode()?.len(), 16);
/// # Ok::<(), Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    /// The header.
    pub header: Header,
    /// The message type and the IEs.
    pub body: Body<'a>,
}

impl oxirush_utils::fields::IntoOwned for Message<'_> {
    type Owned = Message<'static>;
    fn into_owned(self) -> Message<'static> {
        Message {
            header: self.header,
            body: self.body.into_owned(),
        }
    }
}

/// A [`Message`] that borrows nothing. You can keep it in a struct or send it to another
/// thread.
///
/// ```
/// fn kept<T: Send + 'static>() {}
/// kept::<oxirush_pfcp::OwnedMessage>();
/// ```
pub type OwnedMessage = Message<'static>;

impl Message<'static> {
    /// Decodes a message and copies its octets, so that you can keep it.
    ///
    /// This is faster than [`decode`](Message::decode) followed by
    /// [`into_owned`](Message::into_owned).
    ///
    /// ```
    /// use oxirush_pfcp::*;
    ///
    /// let started = RecoveryTimeStamp::new(NtpTime(7));
    /// let octets = Message::node(1, HeartbeatRequest::new(started)).encode()?;
    /// let kept = Message::decode_owned(&octets)?;
    /// drop(octets);
    /// assert_eq!(kept.header.sequence, 1);
    /// # Ok::<(), oxirush_pfcp::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`decode`](Message::decode).
    pub fn decode_owned(octets: &[u8]) -> Result<Self, Error> {
        Self::decode_with::<Copying>(octets)
    }
}

impl<'a> Message<'a> {
    /// Creates a node message, such as a heartbeat or an association message.
    #[cfg_attr(
        feature = "node",
        doc = "A [`Node`](crate::node::Node) replaces the sequence number of a request."
    )]
    pub fn node(sequence: u32, body: impl Into<Body<'a>>) -> Self {
        Self {
            header: Header::node(sequence),
            body: body.into(),
        }
    }

    /// Creates a session message. `seid` is the SEID that the receiver chose for the session, or 0
    /// if it is not known yet.
    #[cfg_attr(
        feature = "node",
        doc = "A [`Node`](crate::node::Node) replaces the sequence number of a request."
    )]
    pub fn session(seid: u64, sequence: u32, body: impl Into<Body<'a>>) -> Self {
        Self {
            header: Header::session(seid, sequence),
            body: body.into(),
        }
    }

    /// Copies the octets that the message borrows, so that you can keep it.
    #[doc(alias("to_owned", "owned", "keep"))]
    pub fn into_owned(self) -> OwnedMessage {
        oxirush_utils::fields::IntoOwned::into_owned(self)
    }

    /// Returns the Cause of a response.
    pub fn cause(&self) -> Option<CauseValue> {
        self.body.cause()
    }

    /// Returns the Node ID, if the message has one.
    pub fn node_id(&self) -> Option<&NodeId<'a>> {
        self.body.node_id()
    }

    /// Returns the Recovery Time Stamp, if the message has one (§8.2.65).
    pub fn recovery_time_stamp(&self) -> Option<NtpTime> {
        self.body.recovery_time_stamp()
    }

    /// Decodes one message.
    ///
    /// An IE that is unknown or that does not decode is not an error. The message keeps its octets
    /// in the field `raw`, and [`check`](Self::check) reports it. A message of another version of
    /// PFCP decodes too. `check` reports the version, which is in the [`header`](Self::header).
    ///
    /// # Errors
    ///
    /// - [`Error::TooShort`]: the octets are shorter than a header.
    /// - [`Error::MessageLength`]: the Message Length differs from the length of `octets`. Use
    ///   [`decode_datagram`](Self::decode_datagram) for several messages.
    /// - [`Error::Ies`]: the Length of an IE does not fit the message.
    pub fn decode(octets: &'a [u8]) -> Result<Self, Error> {
        Self::decode_with::<Borrowing>(octets)
    }

    fn decode_with<'i, M: MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Result<Self, Error> {
        let (message, used) = Self::decode_first::<M>(octets)?;
        if used != octets.len() {
            let (header, message_type, length) = Header::decode(octets).ok_or(Error::TooShort {
                octets: octets.len(),
            })?;
            return Err(Error::MessageLength {
                header,
                message_type,
                length,
                available: octets.len() - 4,
            });
        }
        Ok(message)
    }

    /// Decodes every message of a datagram (§6.5, §7.2.1A).
    ///
    /// Most datagrams contain one message. The FO flag in the header of a message says that another
    /// one follows. An error of one message does not affect the next one, unless its Message Length
    /// is past the end of the datagram.
    pub fn decode_datagram(octets: &'a [u8]) -> Vec<Result<Self, Error>> {
        datagram_parts(octets)
            .into_iter()
            .map(Message::decode)
            .collect()
    }

    fn decode_first<'i, M: MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Result<(Self, usize), Error> {
        let (header, message_type, length) = Header::decode(octets).ok_or(Error::TooShort {
            octets: octets.len(),
        })?;
        let end = 4 + usize::from(length);
        // A Message Length shorter than the header is a range that ends before it starts.
        let Some(content) = octets.get(header.encoded_len()..end) else {
            return Err(Error::MessageLength {
                header,
                message_type,
                length,
                available: octets.len() - 4,
            });
        };
        let body = Body::decode::<M>(message_type, content).map_err(|fault| Error::Ies {
            header,
            message_type,
            fault,
        })?;
        Ok((Self { header, body }, end))
    }

    /// Encodes the message.
    ///
    /// It also writes messages that break the specification, so that you can test a peer: reserved
    /// values, spare bits, IEs that the message must not have, and a wrong length
    /// ([`RawIe::length`](crate::RawIe::length), [`Header::length`]).
    /// [`check`](Self::check) reports all of these.
    ///
    /// # Errors
    ///
    /// The message is not encoded if it would decode to another value:
    ///
    /// - [`Error::Inconsistent`]: a field contradicts the flags or the other fields of its IE.
    /// - [`Error::FieldLength`] and [`Error::HeaderField`]: a value does not fit in its field.
    /// - [`Error::TooLong`] and [`Error::MessageTooLong`]: an IE or the message does not fit in its
    ///   16-bit length.
    ///
    /// A field contradicts its IE in one of these cases:
    ///
    /// - It is present without its flag, or absent although its flag is set.
    /// - It is absent, but a later field or unknown octets follow.
    /// - It runs to the end of the IE, but unknown octets follow.
    /// - It has another length than its flags give.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Encodes the message at the end of `out`.
    ///
    /// Clear and reuse one buffer for many messages to avoid allocations. After an error, `out` is
    /// unchanged.
    ///
    /// ```
    /// use oxirush_pfcp::*;
    ///
    /// let mut buffer = Vec::with_capacity(1500);
    /// for sequence in [1, 2] {
    ///     buffer.clear();
    ///     let request = HeartbeatRequest::new(RecoveryTimeStamp::new(NtpTime(7)));
    ///     Message::node(sequence, request).encode_into(&mut buffer)?;
    ///     assert_eq!(buffer[..4], [0x20, 1, 0, 12]);
    /// }
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`encode`](Self::encode).
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        // The IEs after room for the header, which their length then completes.
        let start = out.len();
        let header = self.header.encoded_len();
        // A buffer with room is one that the caller uses again: it grows if it must.
        if out.capacity() == start {
            out.reserve(header + self.body.encoded_len());
        }
        out.resize(start + header, 0);
        let written = self.body.encode(out).and_then(|()| {
            let body = out.len() - start - header;
            debug_assert_eq!(
                body,
                self.body.encoded_len(),
                "the encoded length of the IEs is the one that is computed"
            );
            self.header
                .encode_into(self.body.message_type(), body, &mut out[start..])
        });
        if written.is_err() {
            out.truncate(start);
        }
        written
    }

    /// Compares the message with TS 29.244 V19.6.0, and returns every deviation.
    ///
    /// `interface` is the interface that the message is sent on. For a combined SGW and PGW, use
    /// [`Interfaces::SXA_SXB`] (§5.2.6). The message can then have the IEs of both, and must have
    /// those that both need.
    ///
    /// ```
    /// use oxirush_pfcp::*;
    ///
    /// // On Sxa, a Create PDR has no Precedence
    /// let pdi = Pdi::new(SourceInterface::new(SourceInterfaceValue::Access));
    /// let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(255), pdi)
    ///     .with_far_id(FarId::new(1));
    /// let request = SessionModificationRequest::default().with_create_pdr(pdr);
    /// let message = Message::session(0x2001, 8, request);
    /// assert!(message.check(Interfaces::N4).is_empty());
    ///
    /// let found = message.check(Interfaces::SXA);
    /// assert_eq!(found[0].path, "/pfcp/Create PDR/0/Precedence");
    /// assert_eq!(found[0].clause, "Table 7.5.2.2-1");
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// The result is the same before and after the message is encoded and decoded.
    ///
    /// # What is checked
    ///
    /// | Part | Checks |
    /// |------|--------|
    /// | Header (§7.2.2) | The version, the SEID, the Message Length and the spare bits |
    /// | Lengths (§7.6) | The Length of every IE, and IEs that do not decode |
    /// | Tables of clause 7 | IEs that are missing, repeated too often, unknown, or not allowed in the message, on the interface or in a rejection |
    /// | Conditions of clause 7 | IEs whose presence depends on another IE, a flag or a Cause of the message ([`Row::checked`](crate::Row::checked)) |
    /// | Rules | A rule that is created, updated or removed more than once (§5.2.1, §6.3.3.2) |
    /// | Values of clause 8.2 | Flags that contradict each other, reserved and spare values, ranges |
    /// | Texts | UTF-8, base64, UUID, HTTP header fields, domain names, APN, digits, and the IPFilterRule of a Flow Description (TS 29.212) |
    ///
    /// # What is not checked
    ///
    /// A message without deviations can still be wrong. `check` does not know:
    ///
    /// - The state of the session, the request of a response, and the features that both sides
    ///   support. Use [`check_with`](Self::check_with).
    /// - What only the sender knows, such as "if the UE supports" or "if the SMF wants to". It
    ///   does not check requirements with "should" either.
    /// - Whether the sender knows the SEID of its peer. It accepts SEID 0, except in a Session
    ///   Modification or Deletion Request, in a Session Report Request without an Old CP F-SEID,
    ///   and in a response that accepts a request.
    /// - The content of containers and of a DNS Query/Response Filter, and names that are
    ///   configured in the UP function, such as a Network Instance.
    /// - IEs and messages of a later release. It reports them as unknown. It accepts unknown octets
    ///   at the end of a value.
    /// - The procedures of clause 6, such as retransmissions.
    #[cfg_attr(
        feature = "node",
        doc = "  See [`node`](crate::node) for delivery procedures."
    )]
    pub fn check(&self, interface: Interfaces) -> Vec<Deviation> {
        self.check_with(interface, &Known::default())
    }

    /// Does the same as [`check`](Self::check), and compares the message with what `known`
    /// contains.
    ///
    /// | In `known` | Reports |
    /// |------------|---------|
    /// | The request | A response with another type or Sequence Number than the request needs, and an establishment response with another SEID. If the Cause is "Request accepted", also an F-TEID, a UE IP address or a bridge port that the response should return and does not |
    /// | The rules of the session ([`SessionRules`](crate::SessionRules)) | A request that creates a rule that exists, or changes, queries or names one that does not. An SDF Filter that another PDR defines with the same ID (§8.2.5). A usage report for a URR that does not exist |
    /// | The features of both sides | An IE that needs a feature which was not announced |
    ///
    /// It does not report predefined rules, which are configured in the UP function. It does not
    /// check that the UR-SEQN of usage reports increases.
    ///
    /// ```
    /// use oxirush_pfcp::{Interfaces, Known, Message, UpFunctionFeatures};
    ///
    /// // A Session Report Response: Cause, then an Update BAR with a BAR ID and a
    /// // DL Buffering Duration (Table 7.5.9.2-1)
    /// let octets = [
    ///     0x21, 57, 0, 31, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, // header
    ///     0, 19, 0, 1, 1, // Cause
    ///     0, 12, 0, 10, 0, 88, 0, 1, 1, 0, 47, 0, 1, 2, // Update BAR
    /// ];
    /// let response = Message::decode(&octets)?;
    /// assert!(response.check(Interfaces::N4).is_empty());
    ///
    /// // The UP function announced its features, and DLBD is not one of them
    /// let features = UpFunctionFeatures::default();
    /// let known = Known::default().with_up_features(&features);
    /// let found = response.check_with(Interfaces::N4, &known);
    /// assert_eq!(found[0].path, "/pfcp/Update BAR/DL Buffering Duration");
    /// assert_eq!(found[0].clause, "Table 7.5.9.2-1");
    /// # Ok::<(), oxirush_pfcp::Error>(())
    /// ```
    pub fn check_with(&self, interface: Interfaces, known: &Known<'_>) -> Vec<Deviation> {
        let message_type = self.body.message_type();
        let mut found = Vec::new();
        let context = Context {
            request: is_request(message_type) && message_type != 1,
            ..Context::on(interface)
        };
        let read = self.body.as_read(context, &mut found).map(|body| Self {
            header: self.header,
            body,
        });
        found.extend(read.as_ref().unwrap_or(self).check_read(interface, known));
        // The request and the session are compared with the IEs that the message decodes,
        // so that each deviation is at a path of its tree.
        if let Some(request) = known.request {
            crate::known::against(self, request, interface, &mut found);
        }
        if let Some(session) = known.session {
            let mut of_session = Vec::new();
            crate::session::check(self, session, known.request, &mut of_session);
            crate::check::keep_received(&mut of_session, &found);
            found.extend(of_session);
        }
        found
    }

    /// The check of a message as it is.
    fn check_read(&self, interface: Interfaces, known: &Known<'_>) -> Vec<Deviation> {
        let message_type = self.body.message_type();
        let rejection = self.body.cause().filter(|cause| cause.rejects());
        let context = Context {
            interface,
            view: Presence::Mandatory,
            request: is_request(message_type) && message_type != 1,
            rejected: rejection,
            lacking: crate::known::lacking(&self.body, known),
        };
        let mut found = self.header_deviations(interface, context);
        // "This flag shall be set to "1" by the UP function, if the "Overload Control
        // Information" is included in the PFCP Session Establishment Response and the Cause
        // IE is set to a rejection cause value" (§8.2.76): AOCI, which the value of the IE
        // does not show alone.
        if let Body::SessionEstablishmentResponse(response) = &self.body
            && rejection.is_some()
            && self.body.takes(54, interface)
            && let Some(overload) = &response.overload_control_information
            && !overload
                .overload_control_information_flags
                .as_ref()
                .is_some_and(|flags| flags.aoci)
        {
            let root = crate::check::Path::Root("/pfcp");
            let overload = crate::table::value_path(&**response, &root, 54);
            let flags = crate::check::Path::Row {
                parent: &overload,
                row: "Overload Control Information Flags",
                nth: None,
            };
            found.push(Deviation::new(
                flags,
                "8.2.76",
                DeviationKind::Rule(
                    "an Overload Control Information of a rejected establishment without AOCI",
                ),
            ));
        }
        match message_type_info(message_type) {
            Some(info) if !info.interfaces.has(interface) => {
                found.push(Deviation::new(
                    "/message",
                    "7.3",
                    DeviationKind::MessageNotOnInterface { message_type },
                ));
            }
            _ => {}
        }
        self.body.check_read(context, &mut found);
        // An establishment that creates a rule twice gives two rules one Rule ID, which
        // identifies one rule of its type in the session (§5.2.1); a modification changes
        // a rule once (§6.3.3.2).
        let clause = if message_type == 50 {
            "5.2.1"
        } else {
            "6.3.3.2"
        };
        for (rule, id, failed) in self.body.rules_changed_twice(interface) {
            let kind = DeviationKind::RuleChangedTwice { rule, id };
            found.push(Deviation::of_rule("/pfcp", clause, kind, Some(failed)));
        }
        found
    }

    /// The deviations of the header (§7.2.2), and of the SEID (§7.2.2.4.2).
    fn header_deviations(&self, interface: Interfaces, context: Context) -> Vec<Deviation> {
        use DeviationKind::Rule;
        let header = &self.header;
        let message_type = self.body.message_type();
        let known = !matches!(self.body, Body::Other { .. });
        let node = known && is_node_related(message_type);
        let session = known && !node;
        let seid = header.seid;
        let cause = self.body.cause();
        // SEID 0: an establishment, a report to another SMF, or an answer to a session
        // that the node does not have, which has it, or to a request that it rejects
        // (§7.2.2.4.2).
        let seid_zero_known = seid == Some(0) && matches!(message_type, 52 | 54)
            || seid == Some(0) && cause.is_some_and(|cause| cause.accepts());
        // A Session Report Request of SEID 0 moves the session to another SMF of the set
        // and carries the Old CP F-SEID of the previous one; one of a known SEID has none
        // (§7.2.2.4.2 bullet 4, §5.22.2 bullet 4, Table 7.5.8.1-1).
        let old = match &self.body {
            Body::SessionReportRequest(request) => {
                Some(request.old_cp_f_seid.is_some() && self.body.takes(57, interface))
            }
            _ => None,
        };
        // A field of more than its bits, at its member of the tree of the message.
        let wide = header.overflow().map(|(field, _)| match field {
            "Version" => ("/header/Version", "a version of more than 3 bits"),
            "Spare" => ("/header/Spare", "spare bits of octet 1 of more than 2 bits"),
            "Sequence Number" => (
                "/header/Sequence Number",
                "a sequence number of more than 24 bits",
            ),
            "Message Priority" => (
                "/header/Message Priority",
                "a message priority of more than 4 bits",
            ),
            _ => (
                "/header/Spare octet",
                "spare bits of the last octet of more than its bits",
            ),
        });
        let (wide_field, too_wide) = wide.unwrap_or_default();
        let establishment = message_type == 50 && !interface.has(Interfaces::N4MB);
        // Whether each rule is broken, at which field of the header or IE, its clause and
        // what it is. An establishment has SEID 0, the peer's SEID being not known yet, but
        // on N4mb. The last octet is spare, or its bits after the priority are (§7.2.2.3).
        #[rustfmt::skip]
        let rules = [
            (header.version != 1, "/header/Version", "7.2.2.4.1", Rule("the version is not 1")),
            (wide.is_some(), wide_field, "7.2.2.1", Rule(too_wide)),
            (header.spare != 0, "/header/Spare", "7.2.2.1", DeviationKind::SpareBits),
            (header.spare_last != 0, "/header/Spare octet", "7.2.2.1", DeviationKind::SpareBits),
            (node && seid.is_some(), "/header/SEID", "7.2.2.2", Rule("a node related message has the S flag")),
            (session && seid.is_none(), "/header/SEID", "7.2.2.4.1", Rule("a session related message has no SEID")),
            (node && header.priority.is_some(), "/header/Message Priority", "7.2.2.2", Rule("a node related message has the MP flag")),
            (node && header.follow_on, "/header/FO", "6.5", Rule("a node related message is bundled")),
            (establishment && seid.is_some_and(|seid| seid != 0), "/header/SEID", "7.2.2.4.2",
                Rule("a Session Establishment Request with a SEID other than 0")),
            (seid_zero_known, "/header/SEID", "7.2.2.4.2", Rule("SEID 0 where the peer's SEID is known")),
            (seid.is_some_and(|seid| seid != 0) && cause == Some(CauseValue::SessionContextNotFound), "/header/SEID", "7.2.2.4.2",
                Rule("a response with the Cause Session context not found and a SEID other than 0")),
            (seid == Some(0) && old == Some(false), "/pfcp/Old CP F-SEID", "7.2.2.4.2",
                Rule("a Session Report Request with SEID 0 and without the Old CP F-SEID")),
            (seid.is_some_and(|seid| seid != 0) && old == Some(true), "/pfcp/Old CP F-SEID", "7.2.2.4.2",
                Rule("a Session Report Request with the Old CP F-SEID and a SEID other than 0")),
        ];
        let broken = rules.into_iter().filter(|(broken, ..)| *broken);
        let mut found: Vec<Deviation> = broken
            .map(|(_, path, clause, kind)| Deviation::new(path, clause, kind))
            .collect();
        // "if SEID in the PFCP header is not known, it shall respond with "Session context not
        // found"" (§7.2.2.4.2), and no session has SEID 0.
        if context.request && session && message_type != 50 && seid.unwrap_or(0) == 0 {
            for deviation in &mut found {
                if matches!(&deviation.path[..], "/header/SEID" | "/pfcp/Old CP F-SEID") {
                    deviation.cause = Some(CauseValue::SessionContextNotFound);
                }
            }
        }
        // A Message Length that is not the length of the octets after the first four: the
        // receiver of a request answers "Invalid Length" (§7.6.3).
        let after = header.encoded_len() - 4 + self.body.encoded_len();
        if header
            .length
            .is_some_and(|length| usize::from(length) != after)
        {
            let rule = Rule("a Message Length other than the octets after the first four");
            let mut deviation = Deviation::new("/header/Message Length", "7.6.3", rule);
            deviation.cause = context.invalid_length();
            found.push(deviation);
        }
        found
    }
}

/// Splits a datagram into the octets of its messages, as [`Message::decode_datagram`] does.
pub(crate) fn datagram_parts(mut octets: &[u8]) -> Vec<&[u8]> {
    let mut messages = Vec::new();
    loop {
        let Some((header, _, length)) = Header::decode(octets) else {
            messages.push(octets);
            return messages;
        };
        let end = 4 + usize::from(length);
        // An FO flag where the datagram ends follows on to nothing (§7.2.1A).
        let whole = header.follow_on && end < octets.len() && end >= header.encoded_len();
        let this = if whole { &octets[..end] } else { octets };
        messages.push(this);
        if !whole {
            return messages;
        }
        octets = &octets[end..];
    }
}

/// The IDs of the rules of one type that a message changes: on the stack while they are
/// few, as they are in a message of a lab.
#[derive(Default)]
struct Ids {
    few: [u32; 32],
    len: usize,
    many: Vec<u32>,
}

impl Ids {
    fn push(&mut self, id: u32) {
        match self.len < self.few.len() {
            true => self.few[self.len] = id,
            false => {
                if self.many.is_empty() {
                    self.many.extend_from_slice(&self.few);
                }
                self.many.push(id);
            }
        }
        self.len += 1;
    }

    fn clear(&mut self) {
        self.len = 0;
        self.many.clear();
    }

    /// Each ID that is there more than once, once.
    fn repeated(&mut self) -> Vec<u32> {
        let ids = match self.len <= self.few.len() {
            true => &mut self.few[..self.len],
            false => &mut self.many[..],
        };
        ids.sort_unstable();
        let mut repeated = Vec::new();
        for pair in ids.windows(2) {
            if pair[0] == pair[1] && repeated.last() != Some(&pair[0]) {
                repeated.push(pair[0]);
            }
        }
        repeated
    }
}

/// Returns whether a message type of Table 7.3-1 is a request.
///
/// Returns `false` for the Version Not Supported Response (11), and for a type that the table
/// does not have.
pub fn is_request(message_type: u8) -> bool {
    matches!(
        message_type,
        1 | 3 | 5 | 7 | 9 | 12 | 14 | 16 | 50 | 52 | 54 | 56
    )
}

/// Returns the request that a response answers.
///
/// Returns `None` for a request, for a type that Table 7.3-1 does not have, and for the
/// Version Not Supported Response (11), which can answer any message.
///
/// ```
/// use oxirush_pfcp::request_of;
///
/// // A Session Establishment Response answers a Session Establishment Request
/// assert_eq!(request_of(51), Some(50));
/// assert_eq!(request_of(50), None);
/// assert_eq!(request_of(11), None);
/// ```
pub fn request_of(message_type: u8) -> Option<u8> {
    match message_type {
        2 | 4 | 6 | 8 | 10 | 13 | 15 | 17 | 51 | 53 | 55 | 57 => Some(message_type - 1),
        _ => None,
    }
}

impl<'a> Body<'a> {
    /// Whether its receiver on `interface` takes the IEs of the row of `ie_type`: it
    /// discards those of a row that is not on the interface, and nothing that they hold is
    /// told (§7.6.9).
    fn takes(&self, ie_type: u16, interface: Interfaces) -> bool {
        let row = self.table().and_then(|table| table.row_of(ie_type));
        row.is_some_and(|row| row.on(interface).is_some())
    }

    /// Returns the Cause of a response.
    pub fn cause(&self) -> Option<CauseValue> {
        let cause = match self {
            Self::PfdManagementResponse(body) => &body.cause,
            Self::AssociationSetupResponse(body) => &body.cause,
            Self::AssociationUpdateResponse(body) => &body.cause,
            Self::AssociationReleaseResponse(body) => &body.cause,
            Self::NodeReportResponse(body) => &body.cause,
            Self::SessionSetDeletionResponse(body) => &body.cause,
            Self::SessionSetModificationResponse(body) => &body.cause,
            Self::SessionEstablishmentResponse(body) => &body.cause,
            Self::SessionModificationResponse(body) => &body.cause,
            Self::SessionDeletionResponse(body) => &body.cause,
            Self::SessionReportResponse(body) => &body.cause,
            _ => return None,
        };
        cause.as_ref().map(|cause| cause.value)
    }

    /// Returns the Node ID, if the message has one. It is of the sender, or of the node that the
    /// message is about.
    pub fn node_id(&self) -> Option<&NodeId<'a>> {
        match self {
            Self::PfdManagementRequest(body) => body.node_id.as_ref(),
            Self::PfdManagementResponse(body) => body.node_id.as_ref(),
            Self::AssociationSetupRequest(body) => body.node_id.as_ref(),
            Self::AssociationSetupResponse(body) => body.node_id.as_ref(),
            Self::AssociationUpdateRequest(body) => body.node_id.as_ref(),
            Self::AssociationUpdateResponse(body) => body.node_id.as_ref(),
            Self::AssociationReleaseRequest(body) => body.node_id.as_ref(),
            Self::AssociationReleaseResponse(body) => body.node_id.as_ref(),
            Self::NodeReportRequest(body) => body.node_id.as_ref(),
            Self::NodeReportResponse(body) => body.node_id.as_ref(),
            Self::SessionSetDeletionRequest(body) => body.node_id.as_ref(),
            Self::SessionSetDeletionResponse(body) => body.node_id.as_ref(),
            Self::SessionSetModificationRequest(body) => body.node_id.as_ref(),
            Self::SessionSetModificationResponse(body) => body.node_id.as_ref(),
            Self::SessionEstablishmentRequest(body) => body.node_id.as_ref(),
            Self::SessionEstablishmentResponse(body) => body.node_id.as_ref(),
            Self::SessionModificationRequest(body) => body.node_id.as_ref(),
            Self::SessionDeletionRequest(body) => body.node_id.as_ref(),
            Self::SessionReportResponse(body) => body.node_id.as_ref(),
            _ => None,
        }
    }

    /// Whether the message is a response that can change the node that sends it, and keeps no
    /// IE as octets. A receiver could read such an IE as another one, or refuse the message.
    #[cfg(feature = "node")]
    pub(crate) fn is_plain_answer(&self) -> bool {
        match self {
            Self::AssociationSetupResponse(body) => body.raw.is_empty(),
            Self::AssociationUpdateResponse(body) => body.raw.is_empty(),
            Self::AssociationReleaseResponse(body) => body.raw.is_empty(),
            Self::SessionEstablishmentResponse(body) => body.raw.is_empty(),
            Self::SessionModificationResponse(body) => body.raw.is_empty(),
            Self::SessionDeletionResponse(body) => body.raw.is_empty(),
            Self::SessionReportResponse(body) => body.raw.is_empty(),
            _ => false,
        }
    }

    /// Returns the Recovery Time Stamp, if the message has one (§8.2.65).
    pub fn recovery_time_stamp(&self) -> Option<NtpTime> {
        let stamp = match self {
            Self::HeartbeatRequest(body) => &body.recovery_time_stamp,
            Self::HeartbeatResponse(body) => &body.recovery_time_stamp,
            Self::AssociationSetupRequest(body) => &body.recovery_time_stamp,
            Self::AssociationSetupResponse(body) => &body.recovery_time_stamp,
            Self::SessionEstablishmentRequest(body) => &body.recovery_time_stamp,
            _ => return None,
        };
        stamp.as_ref().map(|stamp| stamp.value)
    }

    /// Each rule that the message creates, updates or removes more than once (§5.2.1,
    /// §6.3.3.2), by the name of its type and its ID.
    fn rules_changed_twice(
        &self,
        interface: Interfaces,
    ) -> Vec<(&'static str, u32, OwnedFailedRuleId)> {
        let mut twice = Vec::new();
        let mut ids = Ids::default();
        // The IDs of the rules of a type, of each of the lists of the message that change
        // them on the interface, and those that are there twice.
        macro_rules! rules {
            ($body:ident: $($rule:literal $new:ident [$($list:ident: $of:ident),+] $id:ident),+ $(,)?) => {{$(
                $(
                    let taken = self.takes(<$of as crate::ie::IeType>::IE_TYPE, interface);
                    for rule in $body.$list.iter().filter(|_| taken) {
                        if let Some(id) = rule.$id.as_ref() {
                            ids.push(id.value.into());
                        }
                    }
                )+
                let repeated = ids.repeated().into_iter();
                twice.extend(repeated.map(|id| ($rule, id, OwnedFailedRuleId::$new(id as _))));
                ids.clear();
            )+}};
        }
        use crate::registry::*;
        match self {
            Self::SessionEstablishmentRequest(body) => rules!(body:
                "PDR" pdr [create_pdr: CreatePdr] pdr_id,
                "FAR" far [create_far: CreateFar] far_id,
                "URR" urr [create_urr: CreateUrr] urr_id,
                "QER" qer [create_qer: CreateQer] qer_id,
                "MAR" mar [create_mar: CreateMar] mar_id,
                "SRR" srr [create_srr: CreateSrr] srr_id,
            ),
            Self::SessionModificationRequest(body) => rules!(body:
                "PDR" pdr [create_pdr: CreatePdr, update_pdr: UpdatePdr, remove_pdr: RemovePdr] pdr_id,
                "FAR" far [create_far: CreateFar, update_far: UpdateFar, remove_far: RemoveFar] far_id,
                "URR" urr [create_urr: CreateUrr, update_urr: UpdateUrr, remove_urr: RemoveUrr] urr_id,
                "QER" qer [create_qer: CreateQer, update_qer: UpdateQer, remove_qer: RemoveQer] qer_id,
                "BAR" bar [create_bar: CreateBar, update_bar: UpdateBar, remove_bar: RemoveBar] bar_id,
                "MAR" mar [create_mar: CreateMar, update_mar: UpdateMar, remove_mar: RemoveMar] mar_id,
                "SRR" srr [create_srr: CreateSrr, update_srr: UpdateSrr, remove_srr: RemoveSrr] srr_id,
            ),
            _ => {}
        }
        twice
    }
}

#[cfg(feature = "tree")]
pub(crate) mod forms {
    use oxirush_utils::tree::{self, Members, Reading, Refused, Tree, Value};

    use super::{Body, Message};
    use crate::header::Header;

    /// The members that the tree of a message may have.
    pub(crate) const NAMES: &[&str] = &["message", "header", "ies"];

    /// The members that the header of the tree of a message may have: the fields of the
    /// header (§7.2.2), and the Message Length to write in place of the message's.
    pub(crate) const HEADER: &[&str] = &[
        "Version",
        "Spare",
        "FO",
        "SEID",
        "Sequence Number",
        "Message Priority",
        "Spare octet",
        "Message Length",
    ];

    /// `{"message": NAME, "header": {"SEID": ..., "Sequence Number": ...}, "ies": {...}}`,
    /// with the other fields of the header where they are not what a sender writes.
    impl Tree for Message<'_> {
        const NAME: &'static str = "PFCP message";

        fn to_tree(&self) -> Value {
            let mut members = Members::new();
            members.put(
                "message",
                match self.body.name() {
                    Some(name) => tree::text(name),
                    None => tree::unsigned(self.body.message_type().into()),
                },
            );
            members.put("header", header_tree(&self.header));
            members.put("ies", self.body.ies_tree());
            members.finish()
        }

        fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
            let read = reading.members(value, NAMES)?;
            // A message of Table 7.3-1 by its name, and one of no table by its number.
            let kind =
                reading.member(&read, "message", |value, reading| match value.is_number() {
                    true => {
                        let code = reading.unsigned(value, 0, 255)? as u8;
                        match super::message_type_info(code) {
                            Some(info) => Err(reading.refuse(
                                tree::ErrorKind::Value,
                                alloc::format!(
                                    "message type {code} is the {}, which goes by its name",
                                    info.name()
                                ),
                            )),
                            None => Ok(Err(code)),
                        }
                    }
                    false => Ok(Ok(reading.named(value, &Body::names())?)),
                })?;
            let header = reading.member(&read, "header", read_header)?;
            let body = reading.member(&read, "ies", |value, reading| {
                Body::from_ies_tree(kind, value, reading)
            })?;
            Ok(Self { header, body })
        }
    }

    /// The tree of a header: the SEID that it has and its sequence number, and its other
    /// fields where they are not what a sender writes.
    fn header_tree(header: &Header) -> Value {
        let mut members = Members::new();
        if header.version != 1 {
            members.put("Version", tree::unsigned(header.version.into()));
        }
        if header.spare != 0 {
            members.put("Spare", tree::unsigned(header.spare.into()));
        }
        if header.follow_on {
            members.put("FO", Value::Bool(true));
        }
        members.put_optional("SEID", header.seid.map(tree::unsigned));
        members.put("Sequence Number", tree::unsigned(header.sequence.into()));
        members.put_optional(
            "Message Priority",
            header
                .priority
                .map(|priority| tree::unsigned(priority.into())),
        );
        if header.spare_last != 0 {
            members.put("Spare octet", tree::unsigned(header.spare_last.into()));
        }
        members.put_optional(
            "Message Length",
            header.length.map(|length| tree::unsigned(length.into())),
        );
        members.finish()
    }

    /// The header that the tree of a header writes: its sequence number, and each other
    /// field that it does not write as a sender writes it.
    fn read_header(value: &Value, reading: &mut Reading) -> Result<Header, Refused> {
        let read = reading.members(value, HEADER)?;
        let small = |reading: &mut Reading, name: &'static str, most: u64| {
            reading.optional(&read, name, |value, reading| {
                reading.unsigned(value, 0, most)
            })
        };
        let version = small(reading, "Version", 7)?.unwrap_or(1) as u8;
        let spare = small(reading, "Spare", 3)?.unwrap_or(0) as u8;
        let follow_on = reading
            .optional(&read, "FO", |value, reading| reading.boolean(value))?
            .unwrap_or(false);
        let seid = reading.optional(&read, "SEID", |value, reading| {
            reading.unsigned(value, 0, u64::MAX)
        })?;
        let sequence = reading.member(&read, "Sequence Number", |value, reading| {
            reading.unsigned(value, 0, 0xff_ffff)
        })? as u32;
        let priority = small(reading, "Message Priority", 15)?.map(|priority| priority as u8);
        let spare_last = small(
            reading,
            "Spare octet",
            if priority.is_some() { 15 } else { 255 },
        )?
        .unwrap_or(0) as u8;
        let length = small(reading, "Message Length", 65535)?.map(|length| length as u16);
        Ok(Header {
            version,
            spare,
            follow_on,
            seid,
            sequence,
            priority,
            spare_last,
            length,
        })
    }

    impl Message<'_> {
        /// Returns the message as a tree. See [`paths`](crate::paths) for its shape.
        pub fn to_tree(&self) -> Value {
            Tree::to_tree(self)
        }

        /// Reads a message from a tree.
        ///
        /// # Errors
        ///
        /// The tree is not a message. The error has the path of the wrong value.
        pub fn from_tree(value: &Value) -> Result<crate::OwnedMessage, tree::Error> {
            tree::from_value(value).map_err(|error| crate::paths::located(value, error))
        }
    }
}
