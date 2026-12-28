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

//! The macros that write the types of the crate from the registry and from the values.

/// The IE types of Table 8.1.2-1.
///
/// Each line has the type, its name, its form, its fixed length, its clause or table, and the
/// types of the crate for its values.
macro_rules! pfcp_ies {
    ($($ies:tt)*) => {
        oxirush_utils::ies! { protocol: crate::Pfcp, tree: "tree"; $($ies)* }
    };
}

/// A value with a layout of clause 8.2.
///
/// It has fields that are always there, an octet of flags, and fields that are there if their
/// condition is met. The octets after them are kept, as a later release can add fields.
///
/// - `NAME[length]`: a field whose length comes from the flags.
/// - `part NAME`: a part of another value, with its own figure and a length of two octets.
/// - `check`: the rules of its clause.
/// - `placed`: the rules that depend on its table
///   ([`Codec::check_placed`](crate::ie::Codec::check_placed)).
///
/// The tree of a value with one field is that field, unless it has unknown octets.
/// [`put`](crate::fields::put) writes each field, and refuses a value that does not fit.
///
/// ```text
/// pub struct FTeid "8.2.3" {
///     flags(u8) { chid "CHID": 4, ch "CH": 3, v6 "V6": 2, v4 "V4": 1 }
///     teid "TEID": u32 if !ch,
///     ipv4 "IPv4 address": Ipv4Addr if v4 && !ch,
/// }
/// pub struct Mbr "8.2.8" { fields { ul_mbr "UL MBR": U40, dl_mbr "DL MBR": U40 } }
/// ```
macro_rules! pfcp_layout {
    ($($value:tt)*) => {
        oxirush_utils::layout! { protocol: crate::Pfcp, tree: "tree"; $($value)* }
    };
}

/// A value of flags and of fields of a few bits.
///
/// Each field has the number of its octet (from 0), its lowest bit (from 1) and its width.
/// `octets N min M` says that the value has at most `N` octets, and at least `M`. The value keeps
/// how many it had, its spare bits, and the octets that a later release adds.
///
/// A field with `if flag` is checked only if the flag is set. The rules of the clause follow in
/// `check`.
///
/// ```text
/// pub struct ApplyAction "8.2.26" octets 2 min 1 {
///     drop "DROP": 0 1 1, forw "FORW": 0 2 1, edrt "EDRT": 1 1 1,
/// }
/// check(action, path, found) { ... }
/// ```
macro_rules! pfcp_bits {
    ($($value:tt)*) => {
        oxirush_utils::bits! { protocol: crate::Pfcp, tree: "tree"; $($value)* }
    };
}

/// The messages of Table 7.3-1, one each: their type and the struct of their table. It
/// writes the body of a message, and what is done with it by its type.
macro_rules! pfcp_messages {
    ($($messages:tt)*) => {
        oxirush_utils::messages! {
            protocol: crate::Pfcp, tree: "tree";
            $($messages)*
        }
    };
}

/// A table of clause 7. A row is `field: "Name" P TYPE [INTERFACES]`.
///
/// - `P` is the presence: `M`, `C` or `O`. A `*` after it is a list, and `*N` a list of at most N.
///   `Cb` and `Ob` are a grouped IE in a box.
/// - `TYPE` is the type of the value, or `raw N` for an IE type that the crate keeps as octets.
/// - `roles` lists the rows that share one field, each with its presence and interfaces. The
///   presence of the field itself is the one that a constructor uses.
/// - `if |scope| condition`: `check()` reports the IE as missing if the condition is met.
/// - `absent(|scope| condition)`: `check()` reports the IE if the condition is met.
/// - `@ function;` at the start of a table: the function checks conditions on the IEs of the
///   grouped IEs inside ([`crate::across`]).
macro_rules! pfcp_table {
    ($($table:tt)*) => {
        oxirush_utils::table! {
            protocol: crate::Pfcp, raw: RawIe, tree: "tree";
            $($table)*
        }
    };
}

/// The values that a table of clause 8.2 names. `Other` has every other value.
///
/// - `bits`: the width of the field.
/// - `reserved [..]`: values that the table reserves.
/// - `rejected [from ..= to]`: values that a receiver must reject.
/// - `read [from ..= to as value]`: values that it reads as another one (§7.6.8).
///
/// ```text
/// pub enum Gate "Table 8.2.7-1 and Table 8.2.7-2" bits 2 {
///     0 Open "OPEN",
///     1 Closed "CLOSED",
/// }
/// ```
macro_rules! pfcp_enum {
    ($($value:tt)*) => {
        oxirush_utils::named_values! { $($value)* }
    };
}

/// The method `into_owned` and the alias `Owned...` of a value written by hand: `$value` takes it
/// apart, and `$copy` builds the one that borrows nothing.
macro_rules! owned {
    ($ty:ident, $value:pat => $copy:expr) => {
        impl oxirush_utils::fields::IntoOwned for $ty<'_> {
            type Owned = $ty<'static>;
            fn into_owned(self) -> $ty<'static> {
                let $value = self;
                $copy
            }
        }

        impl $ty<'_> {
            /// Copies the octets that the value borrows, so that you can keep it.
            #[doc(alias("to_owned", "owned", "keep"))]
            pub fn into_owned(self) -> $ty<'static> {
                oxirush_utils::fields::IntoOwned::into_owned(self)
            }
        }

        oxirush_utils::fields::__pastey::paste! {
            #[doc = concat!("A [`", stringify!($ty), "`] that borrows nothing.")]
            pub type [<Owned $ty>] = $ty<'static>;
        }
    };
}

pub(crate) use {owned, pfcp_bits, pfcp_enum, pfcp_ies, pfcp_layout, pfcp_messages, pfcp_table};
