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

//! Reads and edits the tree of a message by path.
//!
//! [`select`] returns the values at a path, [`set`] changes one, and [`remove`] removes one:
//!
//! ```
//! use oxirush_pfcp::{paths, tree};
//!
//! let mut tree = tree!({
//!     "message": "PFCP Session Modification Request",
//!     "header": {"SEID": 1, "Sequence Number": 5},
//!     "ies": {"Update FAR": [{"FAR ID": 1, "Apply Action": {"FORW": true}}]}
//! });
//! let ids = paths::select(&tree, "/pfcp/Update FAR/*/FAR ID")?;
//! assert_eq!(ids, [&tree!(1)]);
//!
//! let first = tree::Path::new("/pfcp/Update FAR/0/FAR ID")?;
//! paths::set(&mut tree, &first, 2)?;
//! assert_eq!(paths::select(&tree, &first)?, [&tree!(2)]);
//!
//! paths::remove(&mut tree, "/pfcp/Update FAR/0/Apply Action")?;
//! assert_eq!(tree["ies"], tree!({"Update FAR": [{"FAR ID": 2}]}));
//! # Ok::<(), tree::Error>(())
//! ```
//!
//! # The tree
//!
//! - A message has the members `message`, `header` and `ies`.
//! - `ies` and each grouped IE are objects. Their members are the IEs, with the names of their
//!   table.
//! - A row that can repeat is a list.
//! - An IE that the message keeps as octets is `{"octets": ...}`. Its name is that of its row
//!   or its type. If it has neither, the name is its number.
//!
//! A tree has the IEs in the order of the tables, and so has a message that is read from a tree. A
//! receiver accepts any order (§8.1.2).
//!
//! # The path
//!
//! Give [`select`], [`set`], [`remove`] or [`row_at`] a path as text. To reuse a path, parse it with
//! [`tree::Path::new`] and pass a reference to it.
//!
//! - `/pfcp` is short for the IEs of the message. The paths of [`Deviation`](crate::Deviation)
//!   start with it.
//! - Case, spaces and hyphens in a name do not matter.
//! - A number selects an entry of a list, and `*` selects all entries.
//! - An IE that its table does not have goes by the name or the number of its type.
//! - A `/` in a name is written `~1`: `/pfcp/APN~1DNN`.

use alloc::vec::Vec;

use crate::Pfcp;
use crate::ie::RawIe;
use crate::registry::IeTypeInfo;
use crate::table::Row;
use crate::tree::{self, Members, Reading, Refused, Takes, Value};

/// The rules for the paths of PFCP, which `select` and `set` share.
///
/// `/pfcp` is short for the IEs of the message. Each name is compared with the tables and with
/// the members of the values ([`IeTypeInfo::members`]).
#[allow(non_upper_case_globals)]
#[cfg(test)]
const Paths: oxirush_utils::tables::Paths<Pfcp> = oxirush_utils::tables::Paths::new();

/// What the paths know of a place of the tree of a message.
#[cfg(test)]
type Of = oxirush_utils::tables::Of<Pfcp>;

/// The octets form of a raw IE.
fn raw_tree(ie: &RawIe) -> Value {
    let mut members = Members::new();
    members.put("octets", tree::octets(&ie.octets));
    members.put_optional(
        "length",
        ie.length.map(|length| tree::unsigned(length.into())),
    );
    members.put_optional(
        "Enterprise ID",
        ie.enterprise_id.map(|id| tree::unsigned(id.into())),
    );
    members.finish()
}

fn read_raw<'a>(ie_type: u16, value: &Value, reading: &mut Reading) -> Result<RawIe<'a>, Refused> {
    let read = reading.members(value, &["octets", "length", "Enterprise ID"])?;
    let octets = reading.member(&read, "octets", |value, reading| reading.octets(value))?;
    let length = reading.optional(&read, "length", |value, reading| {
        reading.unsigned(value, 0, 65535)
    })?;
    let enterprise = reading.optional(&read, "Enterprise ID", |value, reading| {
        reading.unsigned(value, 0, 65535)
    })?;
    Ok(RawIe {
        ie_type,
        enterprise_id: enterprise.map(|id| id as u16),
        length: length.map(|length| length as u16),
        octets: octets.into(),
    })
}

/// What an IE that a scope keeps as its octets takes, and each entry of a list of them.
const KEPT: Takes = Takes::Members(
    None,
    &[
        ("octets", &Takes::Octets(None)),
        ("length", &Takes::Number(u16::MAX as u64)),
        ("Enterprise ID", &Takes::Number(u16::MAX as u64)),
    ],
);

/// The trees and the paths of PFCP: `/pfcp` for the IEs of a message, an IE kept as
/// octets with its `length` and its `Enterprise ID`.
impl oxirush_utils::tables::TreeProtocol for Pfcp {
    const MESSAGE_MEMBERS: &'static [&'static str] = crate::message::forms::NAMES;
    const HEADER_MEMBERS: &'static [&'static str] = crate::message::forms::HEADER;
    const KEPT: &'static Takes = &KEPT;

    fn raw_tree(ie: &RawIe) -> Value {
        raw_tree(ie)
    }

    fn read_raw<'a>(
        ie_type: u16,
        value: &Value,
        reading: &mut Reading,
    ) -> Result<RawIe<'a>, Refused> {
        read_raw(ie_type, value, reading)
    }
}

/// The error of a message that cannot be read from `tree`, with the path of the wrong value.
pub(crate) fn located(tree: &Value, error: tree::Error) -> tree::Error {
    oxirush_utils::tables::located::<Pfcp>(tree, error)
}

/// Returns the values at `path`.
///
/// Returns an empty list if the message does not have the IE, or if the list has no such entry.
/// The names after that place are not checked.
///
/// # Errors
///
/// [`NoSuchMember`](tree::ErrorKind::NoSuchMember): the table or the value at that place does not
/// have the name.
pub fn select<'v>(
    tree: &'v Value,
    path: &(impl tree::AsPath + ?Sized),
) -> Result<Vec<&'v Value>, tree::Error> {
    oxirush_utils::tables::select::<Pfcp>(tree, path)
}

/// Returns the row and the type of the IE at `path`, also if the message does not have the IE.
///
/// Returns `None` for a path to the header, to a part of a value, or to an IE that its table
/// does not have.
///
/// ```
/// use oxirush_pfcp::{paths, tree};
///
/// let tree = tree!({
///     "message": "PFCP Heartbeat Request",
///     "header": {"Sequence Number": 1},
///     "ies": {"Recovery Time Stamp": 7}
/// });
/// let row = paths::row_at(&tree, "/pfcp/Source IP Address")?;
/// assert!(row.is_some_and(|(row, info)| (row.name, info.ie_type) == ("Source IP Address", 192)));
/// assert!(paths::row_at(&tree, "/header/Sequence Number")?.is_none());
/// # Ok::<(), tree::Error>(())
/// ```
///
/// # Errors
///
/// Those of [`select`].
pub fn row_at(
    tree: &Value,
    path: &(impl tree::AsPath + ?Sized),
) -> Result<Option<(&'static Row, &'static IeTypeInfo)>, tree::Error> {
    oxirush_utils::tables::row_at::<Pfcp>(tree, path)
}

/// Sets the value at `path`.
///
/// It adds the grouped IEs and lists that are missing on the way. A position equal to the length
/// of a list adds an entry. `null` removes the value, as [`remove`] does.
///
/// If a value is written as text or a number, a path to one of its other members turns it into an
/// object: `"minute"` becomes `{"value": "minute", "Spare": 8}`.
///
/// `set` does not check the value. [`Message::from_tree`](crate::Message::from_tree) does.
///
/// # Errors
///
/// The tree stays the same after an error.
///
/// - [`NoSuchMember`](tree::ErrorKind::NoSuchMember): the table or the value at that place does not
///   have the name.
/// - [`NothingSelected`](tree::ErrorKind::NothingSelected): the path goes into a value that the
///   message does not have. Set the whole value instead:
///   `set(&mut tree, ".../Maximum Bitrate", tree!({"UL MBR": 5, "DL MBR": 6}))`.
pub fn set(
    tree: &mut Value,
    path: &(impl tree::AsPath + ?Sized),
    value: impl Into<Value>,
) -> Result<(), tree::Error> {
    oxirush_utils::tables::set::<Pfcp>(tree, path, value)
}

/// Removes the value at `path`.
///
/// A path to a list, without a position, removes all its IEs.
///
/// # Errors
///
/// The tree stays the same after an error.
///
/// - [`NoSuchMember`](tree::ErrorKind::NoSuchMember): the table or the value at that place does not
///   have the name.
/// - [`NothingSelected`](tree::ErrorKind::NothingSelected): the message has no value at `path`.
pub fn remove(tree: &mut Value, path: &(impl tree::AsPath + ?Sized)) -> Result<(), tree::Error> {
    oxirush_utils::tables::remove::<Pfcp>(tree, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HeartbeatRequest, Message, NtpTime, RecoveryTimeStamp};
    use oxirush_utils::tree::Family;

    /// What the paths know of a place prints the names of the message, of the tables and
    /// of the IE types, not their rows.
    #[test]
    fn a_shape_prints_its_names() {
        let heartbeat = Message::node(1, HeartbeatRequest::new(RecoveryTimeStamp::new(NtpTime(7))));
        let heartbeat = heartbeat.to_tree();
        let message = Paths.start(&heartbeat, true);
        assert_eq!(
            alloc::format!("{message:?}"),
            r#"Message("PFCP Heartbeat Request")"#
        );
        let ies = Paths.member(&message, "ies", Some(&heartbeat["ies"]));
        assert_eq!(alloc::format!("{ies:?}"), r#"Ies("Table 7.4.2.1-1")"#);
        // The header is no table of IEs: its fields are scalars
        let header = Paths.member(&message, "header", Some(&heartbeat["header"]));
        assert_eq!(alloc::format!("{header:?}"), "Header");
        let sequence = Paths.member(&header, "Sequence Number", None);
        assert_eq!(
            alloc::format!("{sequence:?}"),
            "Takes(Number(18446744073709551615))"
        );
        let nothing = Paths.member(&header, "Bogus", None);
        assert_eq!(alloc::format!("{nothing:?}"), "Nothing");
        let stamp = &heartbeat["ies"]["Recovery Time Stamp"];
        let value = Paths.member(&ies, "Recovery Time Stamp", Some(stamp));
        assert_eq!(
            alloc::format!("{value:?}"),
            r#"Value("Recovery Time Stamp")"#
        );
        let empty = Value::Array(Vec::new());
        let addresses = Paths.member(&ies, "Source IP Address", Some(&empty));
        assert_eq!(
            alloc::format!("{addresses:?}"),
            r#"List("Source IP Address")"#
        );
        let nothing = Paths.member(&value, "Bogus", None);
        assert_eq!(alloc::format!("{nothing:?}"), "Nothing");
        // The name of a message is a scalar, and no header
        let name = Paths.member(&message, "message", Some(&heartbeat["message"]));
        assert_eq!(alloc::format!("{name:?}"), "Takes(Text)");
        // A member of the IEs that is no row is an IE kept as octets, or nothing yet
        let kept = Paths.member(&ies, "Bogus", None);
        assert_eq!(
            alloc::format!("{kept:?}"),
            alloc::format!("{:?}", Of::Takes(&KEPT))
        );
        // An entry of a list of IEs is of the IE of the row, and one of a list of a field
        // of the kind of the field
        let entry = Paths.entry(&addresses, None);
        assert_eq!(alloc::format!("{entry:?}"), r#"Value("Source IP Address")"#);
        let entry = Paths.entry(&Of::Takes(&Takes::List(&Takes::Ipv4)), None);
        assert_eq!(alloc::format!("{entry:?}"), "Takes(Ipv4)");
        let entry = Paths.entry(&Of::Nothing, None);
        assert_eq!(alloc::format!("{entry:?}"), "Nothing");
    }
}
