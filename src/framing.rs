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

//! The IEs of a message as slices, without decoding their values.
//!
//! Use it to read a few IEs quickly, or to forward them.
//!
//! ```
//! use oxirush_pfcp::framing;
//!
//! // The Recovery Time Stamp of a Heartbeat Request
//! let octets = [
//!     0x20, 1, 0, 12, 0, 0, 1, 0, // header
//!     0, 96, 0, 4, 0xdf, 0xd5, 0x2c, 0, // Recovery Time Stamp
//! ];
//! let (header, message_type, ies) = framing::message_ies(&octets)?;
//! assert_eq!((header.sequence, message_type), (1, 1));
//!
//! for ie in ies {
//!     let ie = ie?;
//!     if ie.ie_type == 96 {
//!         assert_eq!(ie.value, [0xdf, 0xd5, 0x2c, 0]);
//!     }
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::Error;
use crate::header::Header;
use crate::ie::{IeFault, VENDOR};

/// An IE of a buffer, whose value is not decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IeSlice<'a> {
    /// The IE type.
    pub ie_type: u16,
    /// The Length. It includes the Enterprise ID.
    pub length: u16,
    /// The Enterprise ID of a vendor IE.
    pub enterprise_id: Option<u16>,
    /// The octets after the Length, or after the Enterprise ID of a vendor IE.
    pub value: &'a [u8],
    content: &'a [u8],
}

impl<'a> IeSlice<'a> {
    /// Returns the IEs inside a grouped IE.
    pub fn ies(&self) -> Ies<'a> {
        ies(self.value)
    }

    /// Returns the octets after the Length, with the Enterprise ID.
    pub fn content(&self) -> &'a [u8] {
        self.content
    }
}

/// An iterator over the IEs of a message or a grouped IE, from [`ies`] or [`message_ies`].
///
/// It ends after the first error.
#[derive(Debug, Clone)]
pub struct Ies<'a> {
    rest: &'a [u8],
}

/// Returns the IEs of `octets`: a message after its header, or the content of a grouped IE.
pub fn ies(octets: &[u8]) -> Ies<'_> {
    Ies { rest: octets }
}

/// Returns the header, the message type and the IEs of the first message of `octets`.
///
/// # Errors
///
/// - [`Error::TooShort`]: `octets` is shorter than a header.
/// - [`Error::MessageLength`]: the Message Length is past the end of `octets` (§7.6.3).
pub fn message_ies(octets: &[u8]) -> Result<(Header, u8, Ies<'_>), Error> {
    let (header, message_type, length) = Header::decode(octets).ok_or(Error::TooShort {
        octets: octets.len(),
    })?;
    let end = 4 + usize::from(length);
    // A Message Length shorter than the header is a range that ends before it starts.
    match octets.get(header.encoded_len()..end) {
        Some(content) => Ok((header, message_type, ies(content))),
        _ => Err(Error::MessageLength {
            header,
            message_type,
            length,
            available: octets.len() - 4,
        }),
    }
}

/// Take the first IE off `octets`, which have some: its type, and its content after the
/// Length.
#[inline]
pub(crate) fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<(u16, &'a [u8]), IeFault> {
    let Some((&[t0, t1, l0, l1], rest)) = octets.split_first_chunk::<4>() else {
        return Err(IeFault::HeaderCut {
            octets: octets.len(),
        });
    };
    let ie_type = u16::from_be_bytes([t0, t1]);
    let length = u16::from_be_bytes([l0, l1]);
    let Some((content, rest)) = rest.split_at_checked(length.into()) else {
        return Err(IeFault::Length {
            key: ie_type,
            length,
            available: rest.len(),
        });
    };
    *octets = rest;
    Ok((ie_type, content))
}

impl<'a> Iterator for Ies<'a> {
    type Item = Result<IeSlice<'a>, IeFault>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let (ie_type, content) = match next_ie(&mut self.rest) {
            Ok(ie) => ie,
            Err(fault) => {
                self.rest = &[];
                return Some(Err(fault));
            }
        };
        let (enterprise_id, value) = match (ie_type >= VENDOR, content) {
            (true, [high, low, value @ ..]) => (Some(u16::from_be_bytes([*high, *low])), value),
            _ => (None, content),
        };
        Some(Ok(IeSlice {
            ie_type,
            length: content.len() as u16,
            enterprise_id,
            value,
            content,
        }))
    }
}
