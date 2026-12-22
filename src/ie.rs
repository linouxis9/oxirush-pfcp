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

//! The information element (IE) of §8.1.1, and the IEs that a message keeps as octets.

use alloc::vec::Vec;

use crate::Error;
use crate::octets::Octets;
use oxirush_utils::fields::MakeOctets;

/// The first IE type of the vendors (§8.1.1). From here on, an IE has an Enterprise ID.
pub const VENDOR: u16 = 0x8000;

pub use oxirush_utils::tables::{Codec, IeFault, IeType};

/// An IE that a message keeps as octets, in its field `raw`.
///
/// It is one of these:
///
/// - an IE that its table does not have (§7.6.9), an unknown IE or a vendor IE
/// - an IE with the length 0, which removes a parameter of a rule (§5.6.3)
/// - an IE whose value does not decode
/// - one more IE of a row that allows only one (§7.6.10)
///
/// `Debug` does not print the octets of a key or a password.
#[derive(Clone, PartialEq, Eq)]
pub struct RawIe<'a> {
    /// The IE type.
    pub ie_type: u16,
    /// The Enterprise ID of a vendor IE.
    pub enterprise_id: Option<u16>,
    /// A Length to write instead of the right one, for tests. It is `None` in a decoded IE.
    pub length: Option<u16>,
    /// The content: the octets after the Length, or after the Enterprise ID of a vendor IE.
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

/// A [`RawIe`] that borrows nothing.
pub type OwnedRawIe = RawIe<'static>;

#[cfg(feature = "tree")]
pub(crate) use oxirush_utils::fields::UNKNOWN_OCTETS;

impl core::fmt::Debug for RawIe<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let mut debug = f.debug_struct("RawIe");
        debug
            .field("ie_type", &self.ie_type)
            .field("enterprise_id", &self.enterprise_id)
            .field("length", &self.length);
        // Of a type of 3GPP whatever its Enterprise ID, which a tree may give it.
        match oxirush_utils::tables::holds_secret::<crate::Pfcp>(self.ie_type) {
            true => debug.field("octets", &format_args!("{} octets", self.octets.len())),
            false => debug.field("octets", &self.octets),
        };
        debug.finish()
    }
}

impl<'a> RawIe<'a> {
    /// Creates an IE with any octets. Without octets, the IE has the length 0.
    pub fn new(ie_type: u16, octets: impl Into<Octets<'a>>) -> Self {
        Self {
            ie_type,
            enterprise_id: None,
            length: None,
            octets: octets.into(),
        }
    }

    /// Copies the octets that the IE borrows, so that you can keep it.
    #[doc(alias("to_owned", "owned", "keep"))]
    pub fn into_owned(self) -> RawIe<'static> {
        oxirush_utils::fields::IntoOwned::into_owned(self)
    }

    /// Returns whether the IE has the length 0.
    pub fn is_null(&self) -> bool {
        self.enterprise_id.is_none() && self.octets.is_empty()
    }
}

/// One entry of the field `order` of a message or a grouped IE.
///
/// A decoded message has this field if its IEs are not in the order of their table, so that it
/// encodes to the same octets. An entry is the next value of the field of an IE type, or the
/// next IE of `raw`.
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
