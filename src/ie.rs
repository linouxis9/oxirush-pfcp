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
use oxirush_utils::fields::MakeOctets;

/// The first IE type of a vendor (§8.1.1): from here an IE has an Enterprise ID.
pub const VENDOR: u16 = 0x8000;

pub use oxirush_utils::tables::{Codec, IeFault, IeType};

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
}

/// An entry of the `order` of a scope, the order of the wire, which a decoded message keeps
/// when its IEs are not in the order of their tables, so that it encodes back byte for
/// byte: the next value of a field of an IE type, or the next IE of the scope's `raw`.
pub type Placed = oxirush_utils::tables::Placed<u16>;

/// What the tables of oxirush-utils keep of an IE as octets.
impl<'a> oxirush_utils::tables::Raw<'a> for RawIe<'a> {
    type Key = u16;
    type Error = Error;

    fn new_with<'i, M: MakeOctets<'i, 'a>>(ie_type: u16, content: &'i [u8]) -> Self {
        let (enterprise_id, octets) = match (ie_type >= VENDOR, content) {
            (true, [high, low, rest @ ..]) => (Some(u16::from_be_bytes([*high, *low])), rest),
            _ => (None, content),
        };
        Self {
            ie_type,
            enterprise_id,
            length: None,
            octets: M::octets(octets),
        }
    }

    #[inline]
    fn key(&self) -> u16 {
        self.ie_type
    }

    #[inline]
    fn content(&self) -> &[u8] {
        &self.octets
    }

    #[inline]
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let start = out.len();
        out.resize(start + 4, 0);
        if let Some(enterprise) = self.enterprise_id {
            out.extend_from_slice(&enterprise.to_be_bytes());
        }
        out.extend_from_slice(&self.octets);
        let ie = &mut out[start..];
        match self.length {
            Some(length) => {
                ie[..2].copy_from_slice(&self.ie_type.to_be_bytes());
                ie[2..4].copy_from_slice(&length.to_be_bytes());
                Ok(())
            }
            None => write_header(self.ie_type, ie),
        }
    }

    #[inline]
    fn encoded_len(&self) -> usize {
        4 + 2 * usize::from(self.enterprise_id.is_some()) + self.octets.len()
    }

    /// Whether its Length is that of its content, its Enterprise ID and its octets: one
    /// that is not does not frame, nor do the IEs after it (§7.6.7).
    #[inline]
    fn has_true_length(&self) -> bool {
        let content = self.octets.len() + 2 * usize::from(self.enterprise_id.is_some());
        self.length
            .is_none_or(|length| usize::from(length) == content)
    }

    #[inline]
    fn correct_length(&mut self) {
        self.length = None;
    }
}

/// Write the type and the Length of an IE into its first four octets.
#[inline]
pub(crate) fn write_header(ie_type: u16, ie: &mut [u8]) -> Result<(), Error> {
    let content = ie.len() - 4;
    let length = u16::try_from(content).map_err(|_| Error::TooLong {
        ie_type,
        length: content,
    })?;
    ie[..2].copy_from_slice(&ie_type.to_be_bytes());
    ie[2..4].copy_from_slice(&length.to_be_bytes());
    Ok(())
}
