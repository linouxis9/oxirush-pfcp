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

//! PFCP (3GPP TS 29.244 V19.6.0), the protocol between the control plane and the user
//! plane of a 5G or 4G core network.
//!
//! ```
//! use oxirush_pfcp::*;
//!
//! // Build a message, and check it for the N4 interface
//! let started = RecoveryTimeStamp::new(NtpTime::from_unix(1_700_000_000));
//! let message = Message::node(7, HeartbeatRequest::new(started));
//! assert!(message.check(Interfaces::N4).is_empty());
//!
//! // Encode it, decode it, and read an IE
//! let octets = message.encode()?;
//! let message = Message::decode(&octets)?;
//! assert_eq!(message.to_string(), "PFCP Heartbeat Request (sequence 7)");
//! let request = message.body::<HeartbeatRequest>()?;
//! assert_eq!(request.recovery_time_stamp()?.unix(), 1_700_000_000);
//! # Ok::<(), Error>(())
//! ```
//!
//! The [README](https://github.com/linouxis9/oxirush-pfcp#readme) explains the terms of
//! PFCP and has an example of each task.
//!
//! # Where to start
//!
//! | To | Use | Feature |
//! |----|-----|---------|
//! | Decode, build and encode a message | [`Message`] | none |
//! | Find what breaks the specification | [`Message::check`], [`Message::check_with`] | none |
//! | Read the IEs of a message without decoding them | [`framing`] | none |
#![cfg_attr(
    feature = "tree",
    doc = "| Convert a message to JSON and back | [`tree`](mod@tree), [`paths`] | `tree` |"
)]
#![cfg_attr(
    not(feature = "tree"),
    doc = "| Convert a message to JSON and back | `tree`, `paths` | `tree` |"
)]
#![cfg_attr(
    feature = "node",
    doc = "| Run a PFCP node with your own sockets and timers | [`node`] | `node` |"
)]
#![cfg_attr(
    not(feature = "node"),
    doc = "| Run a PFCP node with your own sockets and timers | `node` | `node` |"
)]
#![cfg_attr(
    feature = "endpoint",
    doc = "| Run a PFCP node on Tokio | [`endpoint`] | `endpoint` |"
)]
#![cfg_attr(
    not(feature = "endpoint"),
    doc = "| Run a PFCP node on Tokio | `endpoint` | `endpoint` |"
)]
//!
//! | Feature | Adds |
//! |---------|------|
//! | `std`, enabled by default | A random first sequence number for each `Node` |
//! | `tree` | Trees and paths |
//! | `node` | `Node` |
//! | `endpoint` | `Endpoint`, on Tokio. It enables `node` and `std` |
//!
//! For `no_std`, set `default-features = false`. The crate then needs only an allocator, and the
//! first sequence number of a `Node` comes from its Recovery Time Stamp.
//!
//! # Messages and IEs
//!
//! Each message type, grouped IE and IE has a struct. A message and a grouped IE have
//! these methods, here for the Create PDR:
//!
//! | Method | Does |
//! |--------|------|
//! | `CreatePdr::new_n4(..)` | Creates it from its mandatory IEs. It is `new(..)` if these are the same on every interface |
//! | `with_far_id(..)` | Adds an IE, and returns the value |
//! | `set_far_id(..)`, `clear_far_id()` | Changes or removes an IE |
//! | `push_urr_id(..)` | Adds one more of an IE that can repeat |
//! | `push_null(..)`, `has_null(..)` | Adds or detects an IE of length zero. In an [`UpdatePdr`], a null [`QerId`] or [`UrrId`] removes the corresponding list (§5.6.3) |
//! | `far_id()` | Returns an IE. It fails if the IE is absent, has length 0 or does not decode |
//! | `into_owned()` | Copies the octets that it borrows, so that you can keep it |
//!
//! The field `far_id` is an `Option`. The field of an IE that can repeat is a list.
//!
//! An IE with one value returns the value: `far_id()` a `u32`, `cause()` a [`CauseValue`]. An
//! IE that can repeat returns a slice, and any other IE a reference.
//!
//! [`Body`] lists the message types. For each type with a lifetime, `Owned...` is the form that
//! you can keep, such as [`OwnedMessage`] and [`OwnedCreatePdr`].

#![no_std]
#![deny(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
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

use core::fmt;

pub use check::{Deviation, DeviationKind, Rejection};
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

pub use oxirush_utils::identity;

/// JSON trees, re-exported from oxirush-utils.
///
/// A [`Value`](tree::Value) is a JSON value, and `tree!` creates one from a literal. Use
/// [`paths`] for the paths of a message.
#[cfg(feature = "tree")]
#[cfg_attr(docsrs, doc(cfg(feature = "tree")))]
pub use oxirush_utils::tree;

/// Compiles and runs the examples of the README.
#[cfg(all(doctest, feature = "tree", feature = "endpoint"))]
#[doc = include_str!("../README.md")]
struct Readme;

/// The type that stands for PFCP in the macros and traits of oxirush-utils.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pfcp;

impl oxirush_utils::tables::Protocol for Pfcp {
    type Key = u16;
    type Raw<'a> = RawIe<'a>;
    type Error = Error;
    type Interfaces = Interfaces;

    const HEADER: usize = 4;
    const ROOT: &'static str = "/pfcp";

    #[inline]
    fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<(u16, &'a [u8]), IeFault> {
        framing::next_ie(octets)
    }

    #[inline]
    fn write_header(ie_type: u16, ie: &mut [u8]) -> Result<(), Error> {
        ie::write_header(ie_type, ie)
    }

    #[inline]
    fn placeable(ie_type: u16, content: &[u8]) -> bool {
        !content.is_empty() && ie_type < VENDOR
    }
}

pub use oxirush_utils::message::{MessageBody, WrongMessage};
pub use oxirush_utils::tables::Missing;

/// An error of decoding, encoding or reading a message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The message is shorter than its header (§7.6.3).
    TooShort {
        /// The number of octets.
        octets: usize,
    },
    /// The Message Length differs from the length of the message (§7.6.3).
    ///
    /// The answer to such a request has the Cause "Invalid length".
    MessageLength {
        /// The header.
        header: Header,
        /// The message type.
        message_type: u8,
        /// The Message Length.
        length: u16,
        /// The number of octets after the first four, which the Message Length should be.
        available: usize,
    },
    /// The Length of an IE does not fit the message (§7.6.7).
    Ies {
        /// The header.
        header: Header,
        /// The message type.
        message_type: u8,
        /// The IE and its fault.
        fault: IeFault,
    },
    /// An IE is too long for its 16-bit Length.
    TooLong {
        /// The IE type.
        ie_type: u16,
        /// The number of octets of its content.
        length: usize,
    },
    /// A message is too long for its 16-bit Message Length.
    MessageTooLong {
        /// The message type.
        message_type: u8,
        /// The number of octets after the first four.
        length: usize,
    },
    /// The version of PFCP is not 1 (§7.6.2).
    ///
    /// [`Message::decode`] accepts every version.
    #[cfg_attr(
        feature = "node",
        doc = "Only an event of a [`Node`](crate::node::Node) has this error."
    )]
    Version {
        /// The version.
        version: u8,
    },
    /// A value does not fit in its bits of the header (§7.2.2).
    HeaderField {
        /// The field.
        field: &'static str,
        /// The value.
        value: u64,
    },
    /// A field is too long for its length field, or a number is too large for its bits.
    FieldLength {
        /// The name of the IE.
        ie: &'static str,
        /// The field.
        field: &'static str,
    },
    /// A field contradicts the flags or the other fields of its IE. The octets would
    /// decode to another value.
    ///
    /// See [`Message::encode`] for the cases.
    Inconsistent {
        /// The name of the IE.
        ie: &'static str,
        /// The field.
        field: &'static str,
        /// The clause of the IE.
        clause: &'static str,
    },
    /// A name for [`NetworkInstance::from_name`] or [`ApnDnn::from_name`] has an empty label, a label
    /// longer than 63 octets, or more than 253 octets.
    Name,
    /// The IE that you asked for is absent, as in `request.cp_f_seid()?`.
    Missing(Missing),
    /// The message has another type than the one that you asked for, as in
    /// `message.body::<HeartbeatRequest>()?`.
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
            Self::TooShort { octets } => write!(f, "{octets} octets are too few for a PFCP header"),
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
                "{value} does not fit the {field} of the header (TS 29.244 7.2.2)"
            ),
            Self::TooLong { ie_type, length } => write!(
                f,
                "{length} octets of IE type {ie_type} do not fit the Length of the IE"
            ),
            Self::MessageTooLong {
                message_type,
                length,
            } => write!(
                f,
                "{length} octets of message type {message_type} do not fit the Message Length (TS 29.244 7.2.2.4.1)"
            ),
            Self::FieldLength { ie, field } => {
                write!(f, "{field} of {ie} is too large to encode")
            }
            Self::Inconsistent { ie, field, clause } => {
                write!(
                    f,
                    "invalid {ie}: {field} does not match the flags or the other fields (TS 29.244 {clause})"
                )
            }
            Self::Name => {
                f.write_str("expected a name of at most 253 octets, with labels of 1 to 63 octets")
            }
            Self::Missing(missing) => write!(f, "{missing}"),
            Self::WrongMessage(wrong) => write!(f, "{wrong}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<fields::FieldError> for Error {
    fn from(error: fields::FieldError) -> Self {
        fields::field_error(error)
    }
}

/// Runs `f` in a thread, and fails the test if it takes more than 10 s.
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
