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

//! The information element of TS 29.244 §8.1.1, the IEs that a typed scope keeps as
//! octets, and the order of a scope on the wire.

use alloc::vec::Vec;

use crate::Error;
use crate::octets::Octets;
use oxirush_utils::fields::{Borrowing, MakeOctets};

/// The first IE type of a vendor (§8.1.1): from here an IE has an Enterprise ID.
pub const VENDOR: u16 = 0x8000;

/// What a type of the crate is as an IE: its IE type and its name in Table 8.1.2-1.
/// The registry writes it for each type.
pub trait IeType {
    /// The IE type.
    const IE_TYPE: u16;
    /// Its name in Table 8.1.2-1.
    const TYPE_NAME: &'static str;
    /// Its length, when Table 8.1.2-1 fixes it.
    const FIXED: Option<u16> = None;
}

/// How a value is read from the octets of its IE, after the Length, and written back.
pub trait Codec<'a>: Sized {
    /// The value of the octets, whose octets `M` makes: borrowed, or copied. `None` for
    /// octets that are not one: the scope keeps them as they are.
    fn decode_with<'i, M: MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<Self>;

    /// The value of the octets, which it borrows, or `None` for octets that are not one.
    #[inline]
    fn decode(octets: &'a [u8]) -> Option<Self> {
        Self::decode_with::<Borrowing>(octets)
    }

    /// Write the value.
    ///
    /// # Errors
    ///
    /// A value whose fields disagree with what its flags say, as its clause has them.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error>;

    /// How many octets [`encode`](Self::encode) writes.
    fn encoded_len(&self) -> usize;
}

/// The value of a row of a table, as the scope holds and checks it: what a grouped IE
/// does as such, and a value that is not one by default.
pub(crate) trait Listed<'a>: Codec<'a> + crate::check::Rules {
    /// Decode into the field of a row that is there once: `false`, and the field left
    /// empty, for octets that are no value. A grouped IE decodes in its place.
    #[inline]
    fn decode_into<'i, M: MakeOctets<'i, 'a>>(slot: &mut Option<Self>, octets: &'i [u8]) -> bool {
        *slot = Self::decode_with::<M>(octets);
        slot.is_some()
    }

    /// Decode at the end of the field of a row that is a list.
    fn decode_push<'i, M: MakeOctets<'i, 'a>>(
        list: &mut impl oxirush_utils::tables::Entries<Self>,
        octets: &'i [u8],
    ) -> bool;

    /// The octets that a value takes beyond its own size: those of the boxes, the lists
    /// and the kept IEs of a grouped IE, which a few octets of the wire make, and not the
    /// octets of its values, which are those of the wire.
    #[cfg(feature = "endpoint")]
    fn held(&self) -> usize {
        0
    }

    /// The check of a value in its scope, of the context of its row: a grouped IE checks
    /// its table there.
    fn check_in(
        &self,
        path: &crate::check::Path<'_>,
        context: crate::check::Context,
        found: &mut Vec<crate::check::Deviation>,
    ) {
        let _ = context;
        self.check(path, found);
    }

    /// Whether its octets read as the value: of a value that writes some, and of a
    /// grouped IE as [`Scope::plain`](oxirush_utils::tables::Scope::plain) has it.
    fn plain(&self) -> bool {
        self.encoded_len() > 0
    }
}

/// What a value that is not a grouped IE writes as its [`Listed`].
macro_rules! listed_value {
    ($($ty:ident $(<$lt:lifetime>)?),* $(,)?) => {$(
        impl<'a> crate::ie::Listed<'a> for $ty $(<$lt>)? {
            #[inline]
            fn decode_push<'i, M: oxirush_utils::fields::MakeOctets<'i, 'a>>(
                list: &mut impl oxirush_utils::tables::Entries<Self>,
                octets: &'i [u8],
            ) -> bool {
                match <Self as crate::ie::Codec<'a>>::decode_with::<M>(octets) {
                    Some(value) => {
                        list.push(value);
                        true
                    }
                    None => false,
                }
            }
        }
    )*};
}
pub(crate) use listed_value;

/// An IE that a scope keeps as its octets, in its place: one whose type the table of the
/// scope does not have (§7.6.9) or that no release has, a vendor IE, one of a null
/// length, one whose value does not decode as its type, and one that repeats an IE that
/// the table has once (§7.6.10). `Debug` does not print the octets of a key.
#[derive(Clone, PartialEq, Eq)]
pub struct RawIe<'a> {
    /// The IE type.
    pub ie_type: u16,
    /// The Enterprise ID of a vendor IE, which its octets follow.
    pub enterprise_id: Option<u16>,
    /// A Length to write in place of the one of the octets: a false length, which a test
    /// sends on purpose, or the length of the content, which is kept as `Header::length`
    /// is. A decoded IE never has one.
    pub length: Option<u16>,
    /// The content after the Length, or after the Enterprise ID of a vendor IE.
    pub octets: Octets<'a>,
}

impl oxirush_utils::fields::IntoOwned for RawIe<'_> {
    type Owned = RawIe<'static>;
    fn into_owned(self) -> RawIe<'static> {
        RawIe {
            ie_type: self.ie_type,
            enterprise_id: self.enterprise_id,
            length: self.length,
            octets: self.octets.into_owned(),
        }
    }
}

/// `RawIe` that borrows nothing; see `into_owned`.
pub type OwnedRawIe = RawIe<'static>;

#[cfg(feature = "tree")]
pub(crate) use oxirush_utils::fields::UNKNOWN_OCTETS;

/// Whether an IE of `ie_type` may hold a key: one of a key, or a grouped IE that a table
/// gives one, at any depth. No grouped IE holds one of its own type, at any depth.
pub(crate) fn holds_secret(ie_type: u16) -> bool {
    if crate::values_clauses::SECRETS.contains(&ie_type) {
        return true;
    }
    let Some(info) = crate::registry::ie_type_info(ie_type) else {
        return false;
    };
    let mut rows = info.tables.iter().flat_map(|table| table.rows.iter());
    rows.any(|row| holds_secret(row.ie_type))
}

impl core::fmt::Debug for RawIe<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let mut debug = f.debug_struct("RawIe");
        debug
            .field("ie_type", &self.ie_type)
            .field("enterprise_id", &self.enterprise_id)
            .field("length", &self.length);
        // Of a type of 3GPP whatever its Enterprise ID, which a tree may give it.
        match holds_secret(self.ie_type) {
            true => debug.field("octets", &format_args!("{} octets", self.octets.len())),
            false => debug.field("octets", &self.octets),
        };
        debug.finish()
    }
}

impl<'a> RawIe<'a> {
    /// The IE of `ie_type` whose content is `octets`, whatever they are: none for an IE
    /// of a null length.
    pub fn new(ie_type: u16, octets: impl Into<Octets<'a>>) -> Self {
        Self {
            ie_type,
            enterprise_id: None,
            length: None,
            octets: octets.into(),
        }
    }

    /// The same IE, which borrows nothing and is kept as long as it is needed: a
    /// `RawIe<'static>`, which is the type to write in a struct. What the IE borrowed from
    /// the octets that it was decoded from is copied.
    #[doc(alias("to_owned", "owned", "keep"))]
    pub fn into_owned(self) -> RawIe<'static> {
        oxirush_utils::fields::IntoOwned::into_owned(self)
    }

    /// Whether the IE has a null length.
    pub fn is_null(&self) -> bool {
        self.enterprise_id.is_none() && self.octets.is_empty()
    }

    /// Whether its Length is that of its content, its Enterprise ID and its octets: one
    /// that is not does not frame, nor do the IEs after it (§7.6.7).
    pub(crate) fn frames(&self) -> bool {
        let content = self.octets.len() + 2 * usize::from(self.enterprise_id.is_some());
        self.length
            .is_none_or(|length| usize::from(length) == content)
    }

    /// Write the IE.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let at = begin(self.ie_type, out);
        if let Some(enterprise) = self.enterprise_id {
            out.extend_from_slice(&enterprise.to_be_bytes());
        }
        out.extend_from_slice(&self.octets);
        finish(self.ie_type, at, self.length, out)
    }
}

/// An entry of the `order` of a scope, the order of the wire, which a decoded message keeps
/// when its IEs are not in the order of their tables, so that it encodes back byte for
/// byte: the next value of a field of an IE type, or the next IE of the scope's `raw`.
pub type Placed = oxirush_utils::tables::Placed<u16>;

pub(crate) use oxirush_utils::tables::Placing;

/// What the tables of oxirush-utils keep of an IE as octets.
impl oxirush_utils::tables::Raw for RawIe<'_> {
    type Key = u16;
    type Error = Error;

    #[inline]
    fn key(&self) -> u16 {
        self.ie_type
    }

    #[inline]
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        RawIe::encode(self, out)
    }

    #[inline]
    fn encoded_len(&self) -> usize {
        4 + 2 * usize::from(self.enterprise_id.is_some()) + self.octets.len()
    }

    #[inline]
    fn content(&self) -> &[u8] {
        &self.octets
    }
}

/// Why the IEs of a scope do not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IeFault {
    /// Fewer octets than the four of an IE header are left (§7.6.7).
    HeaderCut {
        /// How many there are.
        octets: usize,
    },
    /// The Length of an IE runs past its scope (§7.6.7).
    Length {
        /// The IE type.
        ie_type: u16,
        /// Its Length.
        length: u16,
        /// The octets that the scope has after the IE header.
        available: usize,
    },
}

impl core::fmt::Display for IeFault {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            Self::HeaderCut { octets } => write!(
                f,
                "{octets} octets are left, fewer than the four of an IE header"
            ),
            Self::Length {
                ie_type,
                length,
                available,
            } => {
                write!(
                    f,
                    "IE type {ie_type} has the Length {length}, and {available} octets follow its header"
                )
            }
        }
    }
}

/// The raw IE of `ie_type` and its content.
pub(crate) fn raw<'i, 'o, M: MakeOctets<'i, 'o>>(ie_type: u16, body: &'i [u8]) -> RawIe<'o> {
    match (ie_type >= VENDOR, body) {
        (true, [high, low, rest @ ..]) => RawIe {
            ie_type,
            enterprise_id: Some(u16::from_be_bytes([*high, *low])),
            length: None,
            octets: M::octets(rest),
        },
        _ => RawIe {
            ie_type,
            enterprise_id: None,
            length: None,
            octets: M::octets(body),
        },
    }
}

/// Start an IE of `ie_type`: where its Length goes.
pub(crate) fn begin(ie_type: u16, out: &mut Vec<u8>) -> usize {
    out.extend_from_slice(&ie_type.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.len() - 2
}

/// Write the Length of the IE that starts at `at`: `length`, or that of its content.
pub(crate) fn finish(
    ie_type: u16,
    at: usize,
    length: Option<u16>,
    out: &mut [u8],
) -> Result<(), Error> {
    let written = out.len() - at - 2;
    let length = match length {
        Some(length) => length,
        None => u16::try_from(written).map_err(|_| Error::TooLong {
            ie_type,
            length: written,
        })?,
    };
    out[at..at + 2].copy_from_slice(&length.to_be_bytes());
    Ok(())
}

/// Write the IE of a value.
#[inline]
pub(crate) fn encode_value<'a, T: IeType + Codec<'a>>(
    ie_type: u16,
    value: &T,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let at = begin(ie_type, out);
    value.encode(out)?;
    finish(ie_type, at, None, out)
}
