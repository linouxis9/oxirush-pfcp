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

//! An implementation of PFCP, the 3GPP protocol between the control plane and the user
//! plane (TS 29.244 V19.6.0, Release 19). It covers N4 between an SMF and a UPF, N4mb,
//! and Sxa, Sxb and Sxc in the EPC.
//!
//! - [`Message`] decodes and encodes a message, byte for byte. Its [`Body`] is a struct
//!   for each message type of Table 7.3-1, with one field for each row of its table:
//!   an `Option` of a row there once, a `Vec` of a list, the struct of a grouped IE.
//!   Each IE has its own type, with the fields of its figure in clause 8.2, and codes
//!   are named values.
//! - A message or a grouped IE is built with `new()`, which takes its mandatory IEs (a
//!   list for one that repeats), and `with_<row>()`; `set_<row>()`, `push_<row>()` and
//!   `clear_<row>()` change it in place. Each row has an accessor of its name, which
//!   gives the value of an IE of one field, or the IE, and [`Error::Missing`] where a
//!   received message lacks it; the field stays for an IE that may be absent. A message
//!   gives the message of a type with `as_<message>()`, or [`Error::WrongMessage`], and
//!   [`Message::cause`], [`Message::node_id`] and [`Message::recovery_time_stamp`] read
//!   those IEs of any message.
//! - [`Message::check`] validates one message against TS 29.244 on an interface: the
//!   IE tables of clause 7 and the values of clause 8.2. It returns each deviation with
//!   its clause and the Cause of the answer. [`Message::check_with`] also validates a
//!   response against its request, a message against the features that the two
//!   functions announced, and a message against the state of its session
//!   ([`SessionRules`]). Their documentation lists what is and is not checked.
//! - With the `tree` feature, a message converts to and from a tree that prints as JSON
//!   ([`tree`](mod@tree)), and [`paths`] reads and edits the tree by path. A tree
//!   implements `Serialize` and `Deserialize`: any format of serde writes it.
//! - [`framing`] iterates over the IEs of a message as byte slices, without decoding
//!   them.
//!
//! The values, the tables and the trees are written with the `fields` and `tables` of
//! oxirush-utils, whose tables take PFCP as [`Pfcp`].
//!
//! The [README](https://github.com/linouxis9/oxirush-pfcp#readme) has an example of
//! each.

#![no_std]
#![deny(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
// The crate documentation links to `tree` and `paths`, which only the `tree` feature has.
#![cfg_attr(not(feature = "tree"), allow(rustdoc::broken_intra_doc_links))]

extern crate alloc;
#[cfg(any(test, feature = "endpoint"))]
extern crate std;

mod across;
mod check;
#[cfg(feature = "endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "endpoint")))]
pub mod endpoint;
mod enums;
mod fields;
pub mod framing;
mod header;
mod ie;
mod known;
mod macros;
mod message;
#[cfg(feature = "node")]
#[cfg_attr(docsrs, doc(cfg(feature = "node")))]
pub mod node;
mod octets;
#[cfg(feature = "tree")]
#[cfg_attr(docsrs, doc(cfg(feature = "tree")))]
pub mod paths;
mod registry;
mod session;
mod table;
mod values;
mod values_clauses;
mod values_figures;

use alloc::string::{String, ToString};
use core::fmt;

pub use check::{Check, Deviation, DeviationKind};
pub use enums::*;
pub use fields::*;
pub use header::Header;
pub use ie::{Codec, IeFault, IeType, OwnedRawIe, Placed, RawIe, VENDOR};
pub use known::Known;
#[doc(hidden)]
#[cfg(feature = "spec")]
pub use known::ROWS as FEATURE_ROWS;
pub use message::{
    Body, MESSAGE_TYPES, Message, MessageTypeInfo, OwnedBody, OwnedMessage, is_node_related,
    is_request, message_type_info, request_of,
};
pub use octets::{Octets, OwnedOctets};
pub use registry::*;
pub use session::SessionRules;
pub use table::{Interfaces, On, Presence, Repeat, Role, Row, Table};
pub use values::*;
pub use values_clauses::*;
pub use values_figures::*;

/// The trees of oxirush-utils, of the version that this crate is built with: a message
/// and each IE as JSON whose members keep the order of the specification,
/// [`tree::Value`], and `tree!`, which writes one in the code as `serde_json::json!` does.
/// A crate that reads or writes them takes them from here; [`paths`] reads and edits them
/// by path.
#[cfg(feature = "tree")]
#[cfg_attr(docsrs, doc(cfg(feature = "tree")))]
pub use oxirush_utils::tree;

/// The examples of the README, which the documentation tests compile and run: each
/// checks what it gives with `assert_eq!`.
#[cfg(all(doctest, feature = "tree", feature = "endpoint"))]
#[doc = include_str!("../README.md")]
struct Readme;

/// PFCP as the tables of oxirush-utils take it: an IE is keyed by its IE type, framed as
/// §8.1.1 has it, and one of a null length or of a vendor is kept as octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pfcp;

impl oxirush_utils::tables::Protocol for Pfcp {
    type Key = u16;
    type Raw<'a> = RawIe<'a>;
    type Error = Error;
    type Fault = IeFault;
    type Presence = Presence;
    type Interfaces = Interfaces;

    #[inline]
    fn ies(octets: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), IeFault>> {
        framing::ies(octets).map(|ie| ie.map(|ie| (ie.ie_type, ie.content())))
    }

    #[inline]
    fn placeable(ie_type: u16, content: &[u8]) -> bool {
        !content.is_empty() && ie_type < VENDOR
    }

    #[inline]
    fn raw<'i, 'o, M: oxirush_utils::fields::MakeOctets<'i, 'o>>(
        ie_type: u16,
        content: &'i [u8],
    ) -> RawIe<'o> {
        ie::raw::<M>(ie_type, content)
    }
}

pub use oxirush_utils::tables::{Missing, WrongMessage};

/// Why a message does not decode or encode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Fewer octets than the header that their S flag says (§7.6.3).
    TooShort {
        /// How many there are.
        octets: usize,
    },
    /// A Message Length that is not the length of the octets after the first four
    /// (§7.6.3): the receiver of a request answers with the Cause "Invalid Length".
    MessageLength {
        /// The header.
        header: Header,
        /// The message type.
        message_type: u8,
        /// The Message Length.
        length: u16,
        /// The octets after the first four.
        available: usize,
    },
    /// IEs whose framing does not fit the message (§7.6.7).
    Ies {
        /// The header.
        header: Header,
        /// The message type.
        message_type: u8,
        /// Where and how.
        fault: IeFault,
    },
    /// The content of an IE longer than its Length can say.
    TooLong {
        /// The IE type.
        ie_type: u16,
        /// The length of the content.
        length: usize,
    },
    /// A message longer than its Message Length can say (§7.2.2.4.1).
    MessageTooLong {
        /// Its message type.
        message_type: u8,
        /// Its octets after the first 4, which the Message Length counts.
        length: usize,
    },
    /// A message of a version of PFCP other than 1 (§7.6.2).
    Version {
        /// The version.
        version: u8,
    },
    /// A field of the header whose value its bits cannot hold (§7.2.2).
    HeaderField {
        /// The field.
        field: &'static str,
        /// Its value.
        value: u64,
    },
    /// A field longer than its length, its number or its type can say.
    FieldLength {
        /// The IE type.
        ie: &'static str,
        /// The field.
        field: &'static str,
    },
    /// A value that [`Message::encode`] cannot write so that it decodes back to the same
    /// value. A field is present without its flag, or missing with it; a field is missing
    /// before a later field or before unknown octets, which a decoder would read as the
    /// missing field; unknown octets follow a field that runs to the end of the IE; or
    /// the length of a field differs from the length that its flags give.
    Inconsistent {
        /// The IE type.
        ie: &'static str,
        /// The field.
        field: &'static str,
        /// The clause.
        clause: &'static str,
    },
    /// An IE that a message lacks, which its accessor requires
    /// (`request.cp_f_seid()`).
    Missing(Missing),
    /// A message of another type than the one that its accessor asks for
    /// (`message.as_session_establishment_request()`).
    WrongMessage(WrongMessage),
}

impl From<WrongMessage> for Error {
    fn from(wrong: WrongMessage) -> Self {
        Self::WrongMessage(wrong)
    }
}

impl From<Missing> for Error {
    fn from(missing: Missing) -> Self {
        Self::Missing(missing)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::TooShort { octets } => write!(f, "{octets} octets are fewer than a PFCP header"),
            Self::MessageLength {
                length, available, ..
            } => {
                write!(
                    f,
                    "the Message Length is {length}, and {available} octets follow the first four (TS 29.244 7.6.3)"
                )
            }
            Self::Ies { fault, .. } => write!(
                f,
                "the IEs do not fit the message: {fault} (TS 29.244 7.6.7)"
            ),
            Self::Version { version } => write!(
                f,
                "version {version} of PFCP is not supported (TS 29.244 7.6.2)"
            ),
            Self::HeaderField { field, value } => write!(
                f,
                "{value} is more than the bits of the {field} of the header hold (TS 29.244 7.2.2)"
            ),
            Self::TooLong { ie_type, length } => write!(
                f,
                "{length} octets of IE type {ie_type} are more than a Length says"
            ),
            Self::MessageTooLong {
                message_type,
                length,
            } => write!(
                f,
                "{length} octets of message type {message_type} are more than a Message Length says (TS 29.244 7.2.2.4.1)"
            ),
            Self::FieldLength { ie, field } => {
                write!(f, "{field} of {ie} is longer than its length can say")
            }
            Self::Inconsistent { ie, field, clause } => {
                write!(
                    f,
                    "{field} of {ie} disagrees with its flags or its other fields (TS 29.244 {clause})"
                )
            }
            Self::Missing(missing) => write!(f, "{missing}"),
            Self::WrongMessage(wrong) => write!(f, "{wrong}"),
        }
    }
}

impl core::error::Error for Error {}

/// The name of an IE in the tree of a scope of `table`: the name of its row, of its type,
/// or its number.
pub(crate) fn tree_name(ie_type: u16, table: Option<&Table>) -> String {
    if let Some(row) = table.and_then(|table| table.row_of(ie_type)) {
        return row.name.to_string();
    }
    // A type whose name is that of a row of the table, for another type, goes by its
    // number: Packet Rate Status Report is the name of types 252 and of the row of 264.
    let letters = |name: &str| {
        name.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect::<String>()
    };
    match ie_type {
        VENDOR.. => ie_type.to_string(),
        known => match ie_type_info(known).map(|info| info.name) {
            Some(name)
                if !table.is_some_and(|table| {
                    table
                        .rows
                        .iter()
                        .any(|row| letters(row.name) == letters(name))
                }) =>
            {
                name.to_string()
            }
            _ => known.to_string(),
        },
    }
}

/// What `f` gives, of a thread that has 10 s to end: a loop of the crate that does not end
/// fails the test that runs it, rather than holding the tests.
#[cfg(test)]
pub(crate) fn ends<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (given, taken) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = given.send(f());
    });
    taken
        .recv_timeout(core::time::Duration::from_secs(10))
        .expect("an end within 10 s")
}
