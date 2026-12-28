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

//! The deviations that [`Message::check`](crate::Message::check) finds.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::enums::CauseValue;
use crate::ie::{Codec, IeType, VENDOR};
use crate::registry::ie_type_info;
use crate::table::{Interfaces, Presence, Row, Table};
use crate::{Cause, OffendingIe, OwnedFailedRuleId};
use oxirush_utils::tables::TableFinding;

/// One way in which a message breaks TS 29.244.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deviation {
    /// The path of the deviation in the message.
    #[cfg_attr(
        feature = "tree",
        doc = "Pass the path to [`paths::select`](crate::paths::select) to inspect the value."
    )]
    ///
    /// | Path | Place |
    /// |------|-------|
    /// | `/pfcp/Create PDR/0/PDI` | An IE, with its position if its row is a list |
    /// | `/pfcp/Create PDR` | A row as a whole: an IE is missing, or there are too many |
    /// | `/pfcp` | All IEs of the message |
    /// | `/header/SEID` | A field of the header |
    /// | `/message` | The message type |
    ///
    /// A `/` in a name is written `~1`: `/pfcp/APN~1DNN`.
    pub path: String,
    /// The clause or the table that the message breaks.
    pub clause: &'static str,
    /// What is wrong.
    pub kind: DeviationKind,
    /// The Cause to answer a request with (§7.6, Table 8.2.1-1).
    ///
    /// It is `None` in a response, if the receiver ignores the deviation, and if the specification
    /// has no Cause for it ([`DeviationKind::Excluded`]). It is also `None` for another version of
    /// PFCP, as its answer is a Version Not Supported Response.
    pub cause: Option<CauseValue>,
    /// The IE type of the IE at `path`, if the deviation is in its value.
    pub(crate) ie_type: Option<u16>,
    /// The rule that the request cannot create or change.
    pub(crate) rule: Option<OwnedFailedRuleId>,
}

/// What is wrong in a [`Deviation`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviationKind {
    /// A mandatory IE is missing (§7.6.6).
    MandatoryMissing {
        /// The IE type.
        ie_type: u16,
    },
    /// The value of a mandatory IE does not decode (§7.6.8).
    MandatoryIncorrect {
        /// The IE type.
        ie_type: u16,
    },
    /// A conditional IE is missing, and the message shows that its condition is met (§7.6.6).
    ///
    /// [`Row::checked`](crate::Row::checked) lists the rows with such a check.
    ConditionalMissing {
        /// The IE type.
        ie_type: u16,
    },
    /// A mandatory IE, or a conditional one whose condition is met, has the length 0.
    ///
    /// The receiver does not treat this as an error (§8.1.2). In an update, an IE with the length
    /// 0 removes a parameter of a rule (§5.6.3).
    NullLength {
        /// The IE type.
        ie_type: u16,
    },
    /// The value of a conditional IE does not decode (§7.6.8).
    ///
    /// The receiver answers a request with "Mandatory IE incorrect".
    ConditionalIncorrect {
        /// The IE type.
        ie_type: u16,
    },
    /// The value of an optional IE does not decode. The receiver ignores the IE (§7.6.8).
    Incorrect {
        /// The IE type.
        ie_type: u16,
    },
    /// An IE is there more often than its table allows. The receiver uses the first ones (§7.6.10).
    Repeated {
        /// The IE type.
        ie_type: u16,
    },
    /// The table does not have the IE. The receiver discards it (§7.6.9).
    Unexpected {
        /// The IE type.
        ie_type: u16,
    },
    /// An IE is there, but its table says that it "shall not be present" in this case.
    ///
    /// The specification has no Cause for this (§7.6).
    Excluded {
        /// The IE type.
        ie_type: u16,
    },
    /// The table has the IE, but not on this interface (the Appl. columns).
    ///
    /// The receiver discards the IE (§7.6.9). The deviations inside it are not reported.
    NotOnInterface {
        /// The IE type.
        ie_type: u16,
    },
    /// A response rejects the request, and has an IE that a rejection cannot have (§7.2.3.2).
    ///
    /// It can have the Cause, the Node ID, the Offending IE, the Failed Rule ID, and the Load and
    /// Overload Control Information. If the Cause redirects the session, it can also have the
    /// address of the new SMF (§5.22.2).
    WithRejection {
        /// The IE type.
        ie_type: u16,
    },
    /// The Length of an IE is not the length of its content (§7.6.7, §8.1.1).
    ///
    /// Neither the IE nor those after it can be read. The receiver answers a request with "Invalid
    /// length". If the IE runs past the end of a grouped IE, the deviation is at the grouped IE.
    InvalidLength {
        /// The IE type.
        ie_type: u16,
    },
    /// An IE has another length than Table 8.1.2-1 gives for its type.
    FixedLength {
        /// The IE type.
        ie_type: u16,
        /// The length.
        length: usize,
    },
    /// Table 8.1.2-1 does not have the IE type (§8.1.2).
    UnknownType {
        /// The IE type.
        ie_type: u16,
    },
    /// Table 7.3-1 does not have the message type (§7.6.4).
    UnknownMessage {
        /// The message type.
        message_type: u8,
    },
    /// Table 7.3-1 does not have the message type on this interface (§7.6.5).
    MessageNotOnInterface {
        /// The message type.
        message_type: u8,
    },
    /// A message creates, updates or removes a rule more than once (§5.2.1, §6.3.3.2).
    RuleChangedTwice {
        /// The type of the rule: `PDR`, `FAR`, `URR`, `QER`, `BAR`, `MAR` or `SRR`.
        rule: &'static str,
        /// The ID.
        id: u32,
    },
    /// A vendor IE has the Enterprise ID of 3GPP, or none (§8.1.1).
    VendorId,
    /// Bits that the sender must set to 0 are not 0. The receiver ignores them.
    ///
    /// They are the spare bits of the header (§7.2.2.1) and of every IE (§8.1.2), and these:
    ///
    /// - bit 3 of Reporting Frequency (§8.2.168)
    /// - the Number of Additional Usage Reports, if AURI is set (§8.2.91)
    /// - a field of RTP Header Extension Additional Information whose flag is 0 (§8.2.241)
    /// - S/D and IPv6D of a UE IP Address, except in a PDI and in a Create or Update Traffic
    ///   Endpoint (§8.2.62)
    /// - the four bits after the NID of an MBS Session Identifier (§8.2.206)
    SpareBits,
    /// A value is spare, or its table does not have it. The receiver ignores it (§7.6.8).
    SpareValue {
        /// The value.
        value: u32,
    },
    /// A sender must not send the value, and the receiver reads it as another one (§7.6.8). A Gate
    /// of 2 means CLOSED, and a Metric of 101 means 0.
    ReadAs {
        /// The value.
        value: u32,
        /// What the receiver reads it as.
        read: u32,
    },
    /// A value is reserved, or the receiver must reject it. The IE is incorrect (§7.6.8).
    ///
    /// An example is an Outer Header Removal Description that Table 8.2.64-1 does not have (NOTE
    /// 7).
    ReservedValue {
        /// The value.
        value: u32,
    },
    /// A field contradicts the flags or the other fields of its IE.
    ///
    /// The message does not encode, as it would decode to another value. See
    /// [`Message::encode`](crate::Message::encode) for the cases.
    Inconsistent {
        /// The field.
        field: &'static str,
    },
    /// Another rule of the clause. The text says which one.
    Rule(&'static str),
}

/// What a response says to reject a request, from [`Deviation::answer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// The Cause.
    pub cause: Cause,
    /// The IE that is missing or incorrect.
    pub offending_ie: Option<OffendingIe>,
    /// The rule that the request cannot create or change. Only the responses to an establishment
    /// and a modification have this IE.
    pub failed_rule_id: Option<OwnedFailedRuleId>,
}

impl Deviation {
    /// Creates a deviation that the receiver ignores.
    pub fn new(path: impl fmt::Display, clause: &'static str, kind: DeviationKind) -> Self {
        Self {
            path: format!("{path}"),
            clause,
            kind,
            cause: None,
            ie_type: None,
            rule: None,
        }
    }

    /// Creates a deviation of a request that cannot create or change `rule`: "indicating the
    /// first Rule ID of the Rule causing the error" (§6.3.3.3).
    pub(crate) fn of_rule(
        path: impl fmt::Display,
        clause: &'static str,
        kind: DeviationKind,
        rule: Option<OwnedFailedRuleId>,
    ) -> Self {
        Self {
            cause: Some(CauseValue::RuleCreationModificationFailure),
            rule,
            ..Self::new(path, clause, kind)
        }
    }

    /// Returns the IEs of the response that rejects the request, or `None` if
    /// [`cause`](Self::cause) is `None`.
    ///
    /// ```
    /// use oxirush_pfcp::*;
    ///
    /// // A Session Establishment Request without its mandatory IEs
    /// let request = Message::session(0, 7, SessionEstablishmentRequest::default());
    /// let found = request.check(Interfaces::N4);
    /// let rejection = found.iter().find_map(Deviation::answer).ok_or("no Cause")?;
    /// let upf = NodeId::Ipv4([10, 0, 0, 2].into());
    /// let mut response = SessionEstablishmentResponse::new(upf, rejection.cause);
    /// response.offending_ie = rejection.offending_ie;
    /// response.failed_rule_id = rejection.failed_rule_id;
    /// assert_eq!(response.cause()?, CauseValue::MandatoryIeMissing);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn answer(&self) -> Option<Rejection> {
        Some(Rejection {
            cause: Cause::new(self.cause?),
            offending_ie: self.offending_ie().map(OffendingIe::new),
            failed_rule_id: self.failed_rule_id(),
        })
    }

    /// Returns the IE type to put in the Offending IE of an answer with the
    /// [`cause`](Self::cause): of the IE that is missing or incorrect (§7.6.6, §7.6.8).
    pub fn offending_ie(&self) -> Option<u16> {
        let ie_type = match self.kind {
            DeviationKind::MandatoryMissing { ie_type }
            | DeviationKind::MandatoryIncorrect { ie_type }
            | DeviationKind::ConditionalMissing { ie_type }
            | DeviationKind::ConditionalIncorrect { ie_type }
            | DeviationKind::InvalidLength { ie_type }
            | DeviationKind::FixedLength { ie_type, .. } => Some(ie_type),
            _ => self.ie_type,
        };
        self.cause.and(ie_type)
    }

    /// Returns the rule to put in the Failed Rule ID of an answer with the Cause "Rule
    /// creation/modification Failure": the rule that the request cannot create or change
    /// (Table 7.5.3.1-1). It is `None` for any other Cause.
    pub fn failed_rule_id(&self) -> Option<OwnedFailedRuleId> {
        self.rule.clone()
    }
}

/// Removes from `more` the deviations of the IEs that `found` has as not on the interface: the
/// receiver discards these, with all that they contain (§7.6.9).
pub(crate) fn keep_received(more: &mut Vec<Deviation>, found: &[Deviation]) {
    let discarded = found
        .iter()
        .filter(|deviation| matches!(deviation.kind, DeviationKind::NotOnInterface { .. }));
    let discarded: BTreeSet<&str> = discarded.map(|deviation| &deviation.path[..]).collect();
    if discarded.is_empty() {
        return;
    }
    more.retain(|Deviation { path, .. }| {
        let mut ends = path.match_indices('/').map(|(end, _)| end);
        !ends.any(|end| discarded.contains(&path[..end])) && !discarded.contains(&path[..])
    });
}

impl fmt::Display for Deviation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = |ie_type: u16| match ie_type_info(ie_type) {
            Some(info) => info.name,
            None if ie_type >= VENDOR => "a vendor IE",
            None => "an IE of no release",
        };
        match &self.kind {
            DeviationKind::MandatoryMissing { ie_type } => {
                write!(f, "the mandatory {} is missing", name(*ie_type))
            }
            DeviationKind::MandatoryIncorrect { ie_type } => {
                write!(f, "the mandatory {} does not decode", name(*ie_type))
            }
            DeviationKind::ConditionalMissing { ie_type } => {
                write!(f, "the conditional {} is missing", name(*ie_type))
            }
            DeviationKind::ConditionalIncorrect { ie_type } => {
                write!(f, "the conditional {} does not decode", name(*ie_type))
            }
            DeviationKind::NullLength { ie_type } => {
                write!(
                    f,
                    "{} has a null length where it needs its value",
                    name(*ie_type)
                )
            }
            DeviationKind::Incorrect { ie_type } => write!(
                f,
                "{} does not decode, and is taken as absent",
                name(*ie_type)
            ),
            DeviationKind::Repeated { ie_type } => write!(
                f,
                "{} is present more times than its table allows",
                name(*ie_type)
            ),
            DeviationKind::Unexpected { ie_type } => {
                write!(f, "{} is no IE of this table", name(*ie_type))
            }
            DeviationKind::NotOnInterface { ie_type } => {
                write!(f, "{} is not on this interface", name(*ie_type))
            }
            DeviationKind::Excluded { ie_type } => {
                write!(
                    f,
                    "{} is present but its condition is not met",
                    name(*ie_type)
                )
            }
            DeviationKind::WithRejection { ie_type } => {
                write!(f, "{} accompanies a rejection", name(*ie_type))
            }
            DeviationKind::InvalidLength { ie_type } => {
                write!(
                    f,
                    "{} has a Length that is not the length of its content",
                    name(*ie_type)
                )
            }
            DeviationKind::FixedLength { ie_type, length } => {
                write!(
                    f,
                    "{} has {length} octets, and its length is fixed",
                    name(*ie_type)
                )
            }
            DeviationKind::UnknownType { ie_type } => {
                write!(f, "IE type {ie_type} is in no table of Release 19")
            }
            DeviationKind::UnknownMessage { message_type } => write!(
                f,
                "message type {message_type} is in no table of Release 19"
            ),
            DeviationKind::MessageNotOnInterface { message_type } => {
                write!(f, "message type {message_type} is not on this interface")
            }
            DeviationKind::RuleChangedTwice { rule, id } => {
                write!(f, "the message changes {rule} {id} more than once")
            }
            DeviationKind::VendorId => {
                write!(f, "a vendor IE without an Enterprise ID of a vendor")
            }
            DeviationKind::SpareBits => write!(f, "spare or ignored bits are not zero"),
            DeviationKind::SpareValue { value } => write!(f, "{value} is a spare value"),
            DeviationKind::ReservedValue { value } => write!(f, "{value} is a reserved value"),
            DeviationKind::ReadAs { value, read } => {
                write!(f, "{value} is no value to send, and is read as {read}")
            }
            DeviationKind::Inconsistent { field } => {
                write!(
                    f,
                    "{field} does not match the flags or the other fields of its IE"
                )
            }
            DeviationKind::Rule(rule) => write!(f, "{rule}"),
        }?;
        write!(f, " (TS 29.244 {}), at {}", self.clause, self.path)?;
        if let Some(cause) = self.cause {
            write!(f, ": the answer is \"{cause}\"")?;
        }
        Ok(())
    }
}

/// Whether the IEs of the table `table` are of a message that the UP function sends: a
/// response to a session establishment, modification or deletion, or a session report
/// (clauses 7.5.3, 7.5.5, 7.5.7, 7.5.8).
pub(crate) fn of_the_up_function(table: &str) -> bool {
    [
        "Table 7.5.3.",
        "Table 7.5.5.",
        "Table 7.5.7.",
        "Table 7.5.8.",
    ]
    .iter()
    .any(|clause| table.starts_with(clause))
}

/// Where a check is: the interface, and the presence of the scope (§7.2.3.2).
///
/// The mandatory IEs of a conditional grouped IE count as conditional, and those of an optional
/// one as optional. This is not a part of the public interface.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub(crate) interface: Interfaces,
    pub(crate) view: Presence,
    /// In a request that the receiver answers with a Cause: not a Heartbeat Request.
    pub(crate) request: bool,
    /// The Cause of a response that rejects the request, at the message level.
    pub(crate) rejected: Option<CauseValue>,
    /// The features that are known to be missing, as [`crate::known::lacking`] returns
    /// them: 0 when no features are known.
    pub(crate) lacking: u32,
}

impl Context {
    /// The message level of a message on `interface`, which no receiver answers.
    pub(crate) fn on(interface: Interfaces) -> Self {
        Self {
            interface,
            view: Presence::Mandatory,
            request: false,
            rejected: None,
            lacking: 0,
        }
    }

    /// The context of the IEs of a grouped IE of the row of presence `presence`.
    pub(crate) fn within(self, presence: Presence) -> Self {
        let view = match (self.view, presence) {
            (_, Presence::Optional) | (Presence::Optional, _) => Presence::Optional,
            (Presence::Mandatory, Presence::Mandatory) => Presence::Mandatory,
            _ => Presence::Conditional,
        };
        Self {
            view,
            rejected: None,
            ..self
        }
    }

    /// The Cause of an answer to a mandatory IE of the scope that is missing, or that is
    /// there and incorrect.
    pub(crate) fn cause(self, missing: bool) -> Option<CauseValue> {
        match (self.request, self.view, missing) {
            (false, ..) | (_, Presence::Optional, _) => None,
            (true, Presence::Mandatory, true) => Some(CauseValue::MandatoryIeMissing),
            (true, _, true) => Some(CauseValue::ConditionalIeMissing),
            (true, _, false) => Some(CauseValue::MandatoryIeIncorrect),
        }
    }

    /// The Cause of an answer to a request of an IE or a Message Length that is not the
    /// length of what it counts (§7.6.3, §7.6.7): of any IE, as the IEs after it do not
    /// frame.
    pub(crate) fn invalid_length(self) -> Option<CauseValue> {
        self.request.then_some(CauseValue::InvalidLength)
    }

    /// The Cause of an answer to a conditional IE of the scope that is missing where its
    /// condition holds (§7.6.6).
    pub(crate) fn conditional_cause(self) -> Option<CauseValue> {
        match (self.request, self.view) {
            (true, _) if self.view != Presence::Optional => Some(CauseValue::ConditionalIeMissing),
            _ => None,
        }
    }
}

pub(crate) use oxirush_utils::fields::Path;
#[cfg(test)]
use oxirush_utils::fields::Segment;

/// A finding of a field of oxirush-utils, as a deviation that the receiver ignores: spare
/// bits by §8.1.2.
impl oxirush_utils::fields::Deviate for Deviation {
    fn found(
        path: &Path<'_>,
        clause: Option<&'static str>,
        finding: oxirush_utils::fields::Finding,
    ) -> Self {
        use oxirush_utils::fields::Finding;
        let kind = match finding {
            Finding::SpareBits => DeviationKind::SpareBits,
            Finding::SpareValue { value } => DeviationKind::SpareValue { value },
            Finding::ReservedValue { value } => DeviationKind::ReservedValue { value },
            Finding::ReadAs { value, read } => DeviationKind::ReadAs { value, read },
            Finding::Inconsistent { field } => DeviationKind::Inconsistent { field },
            Finding::Rule(rule) => DeviationKind::Rule(rule),
        };
        Deviation::new(path, clause.unwrap_or("8.1.2"), kind)
    }
}

/// Adds the IE type and the Cause to the deviations of the value of an IE, and of its parts.
///
/// A value that is semantically invalid has the Cause of a mandatory or conditional IE (§7.6.8).
/// Spare values and spare bits have none. The IEs of a grouped IE have their own rows.
#[cold]
#[inline(never)]
fn value_deviations(
    found: &mut [Deviation],
    path: &Path<'_>,
    grouped: bool,
    ie_type: u16,
    presence: Presence,
    context: Context,
) {
    let here = format!("{path}");
    let own = |at: &str| {
        let below = at.strip_prefix(&here[..]);
        below.is_some_and(|below| below.is_empty() || !grouped && below.starts_with('/'))
    };
    for deviation in found.iter_mut().filter(|deviation| own(&deviation.path)) {
        deviation.ie_type = Some(ie_type);
        let invalid = matches!(
            deviation.kind,
            DeviationKind::ReservedValue { .. }
                | DeviationKind::FixedLength { .. }
                | DeviationKind::Inconsistent { .. }
                | DeviationKind::Rule(_)
        );
        if invalid && presence != Presence::Optional {
            deviation.cause = context.cause(false);
        }
    }
}

/// The IEs that a response with a rejection Cause may have (§7.2.3.2): Cause, Node ID,
/// Offending IE, Load Control Information, Overload Control Information, Failed Rule ID.
const WITH_REJECTION: [u16; 6] = [19, 60, 40, 51, 54, 114];

/// The rows that a response with a certain rejection Cause can also have: the table, the IE
/// type, the Cause and the number of IEs.
///
/// One of the two rows of the Alternative SMF IP Address in a Session Report Response has the
/// address of the new SMF of a redirection (Table 7.5.9.1-1, §5.22.2).
const WITH_CAUSE: [(&str, u16, CauseValue, usize); 1] =
    [("Table 7.5.9.1-1", 178, CauseValue::RedirectionRequested, 1)];

/// How many IEs of a row a response with the rejection Cause `cause` may have.
fn with_rejection(table: &str, row: &Row, cause: CauseValue) -> usize {
    if WITH_REJECTION.contains(&row.key) {
        return usize::MAX;
    }
    WITH_CAUSE
        .iter()
        .find(|(id, ie_type, of, _)| *id == table && *ie_type == row.key && *of == cause)
        .map_or(0, |(.., most)| *most)
}

/// The IEs of a row that a message needs on the interface ([`Row::needed`]), in the context.
#[inline]
fn mandatory(row: &Row, context: Context) -> usize {
    let needed = row.needed(context.interface);
    match context.rejected {
        // The Cause and the Node ID follow their rows; the others may be missing.
        Some(_) => needed.min(usize::from(matches!(row.key, 19 | 60))),
        None => needed,
    }
}

/// The rules of PFCP that the checks of the tables of oxirush-utils take: the clauses and
/// the Causes of clause 7.6, the IEs of a rejection (§7.2.3.2), and the features that the
/// peers announced (`Known`).
impl oxirush_utils::tables::Checking for crate::Pfcp {
    type Deviation = Deviation;
    type Context = Context;

    fn context(interfaces: Interfaces) -> Context {
        Context::on(interfaces)
    }

    #[inline]
    fn interfaces(context: Context) -> Interfaces {
        context.interface
    }

    fn deviation(
        path: &dyn fmt::Display,
        table: &'static Table,
        finding: TableFinding<u16>,
        context: Context,
    ) -> Deviation {
        let (clause, kind, cause) = match finding {
            TableFinding::MandatoryMissing(ie_type) => (
                table.id,
                DeviationKind::MandatoryMissing { ie_type },
                context.cause(true),
            ),
            TableFinding::MandatoryIncorrect(ie_type) => (
                "7.6.8",
                DeviationKind::MandatoryIncorrect { ie_type },
                context.cause(false),
            ),
            TableFinding::ConditionalIncorrect(ie_type) => (
                "7.6.8",
                DeviationKind::ConditionalIncorrect { ie_type },
                context.cause(false),
            ),
            TableFinding::Incorrect(ie_type) => {
                ("7.6.8", DeviationKind::Incorrect { ie_type }, None)
            }
            TableFinding::ConditionalMissing(ie_type) => (
                table.id,
                DeviationKind::ConditionalMissing { ie_type },
                context.conditional_cause(),
            ),
            TableFinding::NullLength(ie_type) => {
                (table.id, DeviationKind::NullLength { ie_type }, None)
            }
            TableFinding::Repeated(ie_type) => {
                ("7.6.10", DeviationKind::Repeated { ie_type }, None)
            }
            TableFinding::Excluded(ie_type) => {
                (table.id, DeviationKind::Excluded { ie_type }, None)
            }
            TableFinding::Unexpected(ie_type) => {
                ("7.6.9", DeviationKind::Unexpected { ie_type }, None)
            }
            TableFinding::NotOnInterface(ie_type) => {
                (table.id, DeviationKind::NotOnInterface { ie_type }, None)
            }
            TableFinding::WithRejection(ie_type) => {
                ("7.2.3.2", DeviationKind::WithRejection { ie_type }, None)
            }
            TableFinding::InvalidLength(ie_type) => (
                "7.6.7",
                DeviationKind::InvalidLength { ie_type },
                context.invalid_length(),
            ),
        };
        let mut deviation = Deviation::new(path, clause, kind);
        deviation.cause = cause;
        deviation
    }

    #[inline]
    fn mandatory(row: &Row, context: Context) -> usize {
        mandatory(row, context)
    }

    #[inline]
    fn rejected(table: &'static str, row: &Row, count: usize, context: Context) -> bool {
        context
            .rejected
            .is_some_and(|cause| count.max(1) > with_rejection(table, row, cause))
    }

    #[inline]
    fn check_row_more(
        table: &'static str,
        row: &Row,
        count: usize,
        path: &Path<'_>,
        context: Context,
        found: &mut Vec<Deviation>,
    ) {
        if context.lacking != 0 {
            crate::known::check_row(table, row, count, context.lacking, path, found);
        }
    }

    /// The deviation of a message type that Table 7.3-1 does not have (§7.6.4).
    fn unknown_message(message_type: u8) -> Option<Deviation> {
        let kind = DeviationKind::UnknownMessage { message_type };
        Some(Deviation::new("/message", "7.6.4", kind))
    }

    #[inline]
    fn within(context: Context, presence: Presence) -> Context {
        context.within(presence)
    }

    /// The length of a value against Table 8.1.2-1, then the Cause of what is wrong with it.
    #[inline]
    fn check_value_more<'a, T: Codec<'a, P = Self> + IeType>(
        value: &T,
        _table: &'static Table,
        row: &'static Row,
        path: &Path<'_>,
        context: Context,
        found: &mut Vec<Deviation>,
        from: usize,
    ) {
        if let Some(fixed) = T::FIXED {
            let length = value.encoded_len();
            if length != usize::from(fixed) {
                let ie_type = T::IE_TYPE;
                let kind = DeviationKind::FixedLength { ie_type, length };
                found.push(Deviation::new(path, "8.1.2", kind));
            }
        }
        if found.len() > from {
            let grouped = T::TABLE.is_some();
            let presence = oxirush_utils::tables::presence(row, context);
            value_deviations(
                &mut found[from..],
                path,
                grouped,
                T::IE_TYPE,
                presence,
                context,
            );
        }
    }

    fn unexpected(
        path: &str,
        _table: &'static Table,
        ie: &crate::ie::RawIe,
        _context: Context,
    ) -> Option<Deviation> {
        let (clause, kind) = match ie.ie_type {
            VENDOR.. if ie.enterprise_id.is_none_or(|id| id == 10415) => {
                ("8.1.1", DeviationKind::VendorId)
            }
            VENDOR.. => return None,
            known if ie_type_info(known).is_some() => {
                ("7.6.9", DeviationKind::Unexpected { ie_type: known })
            }
            unknown => ("8.1.2", DeviationKind::UnknownType { ie_type: unknown }),
        };
        Some(Deviation::new(path, clause, kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name is written in a path as oxirush-utils' paths read it: `~0` for `~`, `~1` for
    /// `/`, the name of each row and of each IE type among them; within 10 s, as the writing
    /// steps over each `~` and `/`.
    #[test]
    fn a_name_is_a_segment_of_a_path() {
        let segment = |name: &'static str| crate::ends(move || format!("{}", Segment(name)));
        assert_eq!(segment("APN/DNN"), "APN~1DNN");
        assert_eq!(segment("a~/b/"), "a~0~1b~1");
        #[cfg(feature = "tree")]
        {
            let tables = crate::IE_TYPES.iter().flat_map(|info| info.tables.iter());
            let rows = tables.flat_map(|table| table.rows.iter().map(|row| row.name));
            let types = crate::IE_TYPES.iter().map(|info| info.name);
            for name in rows.chain(types) {
                assert_eq!(segment(name), oxirush_utils::tree::escape(name), "{name}");
            }
        }
    }
}
