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

//! What `check()` finds: each way in which a message breaks TS 29.244, with its path in
//! the tree of the message, the clause that it breaks and the Cause with which a receiver
//! answers a request for it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::enums::CauseValue;
use crate::ie::VENDOR;
use crate::registry::ie_type_info;
use crate::table::{Interfaces, Presence, Row, Scope, Table};
use oxirush_utils::tables::TableFinding;

/// One deviation: where, which clause, what, and the Cause of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deviation {
    /// Where the deviation is, as a path of the tree of the message, which `paths::select`
    /// takes: the IE, at its position in the list
    /// of its row (`/pfcp/Create PDR/0/PDI`); the row, for what the row has as a whole (a
    /// mandatory IE missing, more IEs than it allows, an interface without it); a field of
    /// the header (`/header/SEID`); `/message` for the message type; and `/pfcp` for the IEs
    /// together. A name with a `/` has it written `~1`: `/pfcp/APN~1DNN`.
    pub path: String,
    /// The clause or the table that the message breaks.
    pub clause: &'static str,
    /// What is wrong.
    pub kind: DeviationKind,
    /// The Cause with which the receiver of a request answers it (§7.6, Table 8.2.1-1):
    /// `None` for a deviation that the receiver ignores, and in a response.
    pub cause: Option<CauseValue>,
    /// The IE type of the IE at `path`, when the deviation is in its value.
    pub(crate) ie_type: Option<u16>,
}

/// What a deviation is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviationKind {
    /// A mandatory IE is not there (§7.6.6).
    MandatoryMissing {
        /// Its IE type.
        ie_type: u16,
    },
    /// A mandatory IE is there, and its value does not decode as its type (§7.6.8).
    MandatoryIncorrect {
        /// Its IE type.
        ie_type: u16,
    },
    /// A conditional IE is not there where the scope shows that its condition holds
    /// (§7.6.6): the rows that say so in [`Row::checked`](crate::Row::checked).
    ConditionalMissing {
        /// Its IE type.
        ie_type: u16,
    },
    /// A mandatory IE, or a conditional one where the scope shows that its condition
    /// holds, of a null length: the sender's deviation, which its receiver does not treat
    /// as an error (§8.1.2), as a null length removes an IE of a rule that an update
    /// changes (§5.6.3).
    NullLength {
        /// Its IE type.
        ie_type: u16,
    },
    /// A conditional IE that is there, and whose value does not decode as its type: a
    /// verifiable conditional IE of a semantically invalid value (§7.6.8), which the
    /// receiver of a request answers with "Mandatory IE incorrect".
    ConditionalIncorrect {
        /// Its IE type.
        ie_type: u16,
    },
    /// An optional IE whose value does not decode as its type: the receiver takes it as
    /// absent (§7.6.8).
    Incorrect {
        /// Its IE type.
        ie_type: u16,
    },
    /// An IE that is there more times than its table allows: the receiver handles the
    /// first ones (§7.6.10).
    Repeated {
        /// Its IE type.
        ie_type: u16,
    },
    /// An IE of a known type that its table does not have: the receiver discards it
    /// (§7.6.9).
    Unexpected {
        /// Its IE type.
        ie_type: u16,
    },
    /// An IE that is there where the condition that its table writes beside it, and that
    /// the scope shows, has it absent: "shall not be present if", "shall be absent", "shall
    /// not be present together". The receiver has no Cause for it (§7.6).
    Excluded {
        /// Its IE type.
        ie_type: u16,
    },
    /// An IE that its table has, but not on the interface (the Appl. columns): its
    /// receiver discards it whole (§7.6.9), and nothing that it holds is told.
    NotOnInterface {
        /// Its IE type.
        ie_type: u16,
    },
    /// An IE in a response with a rejection Cause, which only the Cause, the Node ID, the
    /// Offending IE, the Load and Overload Control Information and the Failed Rule ID may
    /// accompany (§7.2.3.2), and a row whose condition names that Cause: the address of
    /// the new SMF of a redirection (§5.22.2).
    WithRejection {
        /// Its IE type.
        ie_type: u16,
    },
    /// An IE whose Length is not the length of its content (§7.6.7, §8.1.1): it does not
    /// frame, nor do the IEs after it, and the receiver of a request answers "Invalid
    /// length" with its type. One that runs past the grouped IE that holds it is told at
    /// that grouped IE, which its receiver cannot read.
    InvalidLength {
        /// Its IE type.
        ie_type: u16,
    },
    /// An IE of a fixed length (Table 8.1.2-1) that has another.
    FixedLength {
        /// Its IE type.
        ie_type: u16,
        /// Its length.
        length: usize,
    },
    /// An IE type that Table 8.1.2-1 does not have (§8.1.2).
    UnknownType {
        /// Its IE type.
        ie_type: u16,
    },
    /// A message type that Table 7.3-1 does not have (§7.6.4).
    UnknownMessage {
        /// The message type.
        message_type: u8,
    },
    /// A message type that Table 7.3-1 does not have on the interface (§7.6.5).
    MessageNotOnInterface {
        /// The message type.
        message_type: u8,
    },
    /// A rule that one message creates, updates or removes more than once: two rules of one
    /// Rule ID in an establishment (§5.2.1), two changes of one rule in a modification
    /// (§6.3.3.2).
    RuleChangedTwice {
        /// The type of the rule: `PDR`, `FAR`, `URR`, `QER`, `BAR`, `MAR` or `SRR`.
        rule: &'static str,
        /// Its ID.
        id: u32,
    },
    /// A vendor IE with the Enterprise ID of 3GPP, or none (§8.1.1).
    VendorId,
    /// Spare bits that are not zero (§8.1.2), and a reserved bit or a field that its clause
    /// has the sender set to 0 and the receiver ignore, as bit 3 of Reporting Frequency
    /// (§8.2.168), the Number of Additional Usage Reports with AURI (§8.2.91), a field of
    /// RTP Header Extension Additional Information whose flag is 0 (§8.2.241), S/D and
    /// IPv6D of a UE IP Address outside a PDI, a Create and an Update Traffic Endpoint,
    /// where alone they are applicable (§8.2.62), and the four bits after the NID of an
    /// MBS Session Identifier (§8.2.206).
    SpareBits,
    /// A value that its table has as spare, or does not have: the receiver ignores it
    /// (§7.6.8).
    SpareValue {
        /// The value.
        value: u32,
    },
    /// A value that its table has a sender not send, and a receiver read as another: a
    /// Gate of 2 as CLOSED, a Metric of 101 as 0 (§7.6.8).
    ReadAs {
        /// The value.
        value: u32,
        /// The value that the receiver takes.
        read: u32,
    },
    /// A value that its table reserves: the receiver takes the IE as incorrect (§7.6.8);
    /// and one that a note of its table has the receiver reject, as an Outer Header
    /// Removal Description that Table 8.2.64-1 does not name (its NOTE 7).
    ReservedValue {
        /// The value.
        value: u32,
    },
    /// A field that is there where the flags of its IE do not have it, or the reverse, or
    /// whose octets would read as another value: one missing where a later field, or
    /// unknown octets, would read as it, or one of the length that its flags give that
    /// is longer, or shorter with octets after it.
    Inconsistent {
        /// The field.
        field: &'static str,
    },
    /// A rule of the clause, in words.
    Rule(&'static str),
}

impl Deviation {
    /// A deviation at `path`, that the receiver ignores.
    pub fn new(path: impl fmt::Display, clause: &'static str, kind: DeviationKind) -> Self {
        Self {
            path: format!("{path}"),
            clause,
            kind,
            cause: None,
            ie_type: None,
        }
    }

    /// The IE type that the Offending IE of the answer carries, with its Cause: the IE
    /// that is missing, or whose value is incorrect (§7.6.6, §7.6.8).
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
                write!(f, "{} is missing where its condition holds", name(*ie_type))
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
                    "{field} disagrees with the flags or the other fields of its IE"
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

/// What a value checks of itself, at its place in a message: what [`Check`] gives. The
/// module is private, and a caller does not name it.
pub trait Rules {
    /// Add what is wrong with the value to `found`, at `path`.
    fn check(&self, path: &Path<'_>, found: &mut Vec<Deviation>) {
        let _ = (path, found);
    }

    /// Add what is wrong with the value in a row of the table `table`, by its number
    /// (`"7.5.2.2-2"`), which the value alone does not show: a field that its clause has
    /// set in some tables alone, or by the CP function alone.
    fn check_placed(&self, table: &'static str, path: &Path<'_>, found: &mut Vec<Deviation>) {
        let _ = (table, path, found);
    }
}

/// Whether the IEs of the table `table` are of a message that the UP function sends: a
/// response to a session establishment, modification or deletion, or a session report
/// (clauses 7.5.3, 7.5.5, 7.5.7, 7.5.8).
pub(crate) fn of_the_up_function(table: &str) -> bool {
    ["7.5.3.", "7.5.5.", "7.5.7.", "7.5.8."]
        .iter()
        .any(|clause| table.starts_with(clause))
}

/// What a value checks of itself: its flags, its fields and its values. A grouped IE
/// checks its table, on its own on the interfaces of the table: the IEs that each of
/// them needs are mandatory.
pub trait Check: Rules {
    /// How the value breaks its clause: each deviation at its path below the value, `""`
    /// for the value itself.
    fn deviations(&self) -> Vec<Deviation> {
        let mut found = Vec::new();
        self.check(&Path::Root(""), &mut found);
        found
    }
}

impl<T: Rules> Check for T {}

/// Where a check is: the interface, and how the receiver takes the mandatory IEs of the
/// scope (§7.2.3.2: those of a conditional grouped IE as conditional, those of an
/// optional one as optional). The checks of the tables of oxirush-utils take it through
/// Pfcp's `Checking`; it is no part of the crate's interface.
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
            (true, Presence::Conditional, true) => Some(CauseValue::ConditionalIeMissing),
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
            (true, Presence::Mandatory | Presence::Conditional) => {
                Some(CauseValue::ConditionalIeMissing)
            }
            _ => None,
        }
    }
}

/// What the table macro writes: the check of each value of the fields of a scope.
pub(crate) trait Checked {
    fn check_values(&self, path: &Path<'_>, context: Context, found: &mut Vec<Deviation>);
}

pub(crate) use oxirush_utils::fields::Path;
#[cfg(test)]
use oxirush_utils::fields::Segment;

/// The path of the IEs of a message, which `/pfcp` names.
pub(crate) const ROOT: &str = "/pfcp";

/// The deviation of a message type that Table 7.3-1 does not have (§7.6.4).
pub(crate) fn unknown_message(message_type: u8) -> Deviation {
    Deviation::new(
        "/message",
        "7.6.4",
        DeviationKind::UnknownMessage { message_type },
    )
}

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

/// Check a value of a row of the table `table` of a scope: itself, in its place, and its
/// length against Table 8.1.2-1.
pub(crate) fn check_field<
    'v,
    T: crate::ie::Listed<'v> + crate::ie::IeType + crate::table::Content,
>(
    value: &T,
    table: &'static str,
    path: &Path<'_>,
    presence: Presence,
    context: Context,
    found: &mut Vec<Deviation>,
) {
    let from = found.len();
    value.check_in(path, context.within(presence), found);
    value.check_placed(table, path, found);
    if let Some(fixed) = T::FIXED {
        let length = value.encoded_len();
        if length != usize::from(fixed) {
            found.push(Deviation::new(
                path,
                "8.1.2",
                DeviationKind::FixedLength {
                    ie_type: T::IE_TYPE,
                    length,
                },
            ));
        }
    }
    if found.len() > from {
        let grouped = T::TABLE.is_some();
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

/// The deviations of the value of an IE itself, those of a part of it at its place below
/// it too, not those of the IEs of a grouped one, which their own rows answer: each gets
/// the IE type, and a value that is semantically
/// invalid (a reserved value, a length, fields that disagree with their flags, a rule of
/// its clause) the Cause of a mandatory or verifiable conditional IE (§7.6.8). A spare
/// value or spare bits are ignored.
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

/// Check the values of the row at `at` of a scope: the row, then each value, at its
/// position in the tree, which the IEs of the row that the scope keeps as octets share.
#[inline(always)]
pub(crate) fn check_field_values<
    'v,
    's,
    T: crate::ie::Listed<'v> + crate::ie::IeType + crate::table::Content,
    F: crate::table::FieldValues<T>,
    S: Scope<'s>,
>(
    scope: &S,
    at: usize,
    field: &F,
    path: &Path<'_>,
    context: Context,
    found: &mut Vec<Deviation>,
) {
    let table = S::table().id;
    oxirush_utils::tables::check_values(
        scope,
        at,
        field.values(),
        path,
        context,
        found,
        |value, here, presence, found| check_field(value, table, here, presence, context, found),
    );
}

/// Check a scope against its table: its mandatory IEs on the interface, the IEs that it
/// keeps as octets (repeated, incorrect, of no row of the table, of no release), then
/// each row that has values, and each value.
pub(crate) fn check_scope<'s, S: Scope<'s> + Checked>(
    scope: &S,
    path: &Path<'_>,
    context: Context,
    found: &mut Vec<Deviation>,
) {
    oxirush_utils::tables::check_scope(
        scope,
        path,
        context,
        found,
        |scope, path, context, found| scope.check_values(path, context, found),
    );
}

pub(crate) use oxirush_utils::tables::{as_read, condition_absent, condition_missing, taken};

/// The IEs that a response with a rejection Cause may have (§7.2.3.2): Cause, Node ID,
/// Offending IE, Load Control Information, Overload Control Information, Failed Rule ID.
const WITH_REJECTION: [u16; 6] = [19, 60, 40, 51, 54, 114];

/// The rows that a response with a rejection Cause may have besides, as many IEs of each
/// as there are rows of that Cause, by their table, their IE type and the Cause that their
/// condition names: the address of the new SMF of a redirection, which a row of the
/// Alternative SMF IP Address of a Session Report Response is (Table 7.5.9.1-1, §5.22.2);
/// the other is the address kept for the session.
const WITH_CAUSE: [(&str, u16, CauseValue, usize); 1] =
    [("7.5.9.1-1", 178, CauseValue::RedirectionRequested, 1)];

/// How many IEs of a row a response with the rejection Cause `cause` may have.
fn with_rejection(table: &str, row: &Row, cause: CauseValue) -> usize {
    if WITH_REJECTION.contains(&row.ie_type) {
        return usize::MAX;
    }
    WITH_CAUSE
        .iter()
        .find(|(id, ie_type, of, _)| *id == table && *ie_type == row.ie_type && *of == cause)
        .map_or(0, |(.., most)| *most)
}

/// The IEs of a row that a message needs on the interface ([`Row::on`]), in the context.
#[inline]
fn mandatory(row: &Row, context: Context) -> usize {
    let needed = row.on(context.interface).map_or(0, |on| on.needed);
    match context.rejected {
        // The Cause and the Node ID follow their rows; the others may be missing.
        Some(_) => needed.min(usize::from(matches!(row.ie_type, 19 | 60))),
        None => needed,
    }
}

/// The IE whose Length runs past the grouped IE of `row` whose content is `octets`
/// (§7.6.7): the first whose Length runs past the others, or the grouped IE itself where
/// fewer octets than an IE header are left. `None` for an IE of another row, and for IEs
/// that frame.
fn unframed_within(row: &Row, octets: &[u8]) -> Option<u16> {
    row.content?;
    crate::framing::ies(octets).find_map(|ie| match ie.err()? {
        crate::ie::IeFault::Length { ie_type, .. } => Some(ie_type),
        crate::ie::IeFault::HeaderCut { .. } => Some(row.ie_type),
    })
}

/// The rules of PFCP that the checks of the tables of oxirush-utils take: the clauses and
/// the Causes of clause 7.6, the IEs of a rejection (§7.2.3.2), and the features that the
/// peers announced (`Known`).
impl oxirush_utils::tables::Checking for crate::Pfcp {
    type Deviation = Deviation;
    type Context = Context;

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

    fn of_no_row(path: &str, _table: &'static Table, ie: &crate::ie::RawIe) -> Option<Deviation> {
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

    #[inline]
    fn is_null(ie: &crate::ie::RawIe) -> bool {
        ie.octets.is_empty()
    }

    #[inline]
    fn frames(ie: &crate::ie::RawIe) -> bool {
        ie.frames()
    }

    #[inline]
    fn clear_length(ie: &mut crate::ie::RawIe) {
        ie.length = None;
    }

    fn name_of(ie_type: u16, table: Option<&Table>) -> String {
        crate::tree_name(ie_type, table)
    }

    #[inline]
    fn unframed_within(row: &Row, ie: &crate::ie::RawIe) -> Option<u16> {
        unframed_within(row, &ie.octets)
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
