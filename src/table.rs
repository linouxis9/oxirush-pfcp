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

//! The tables of clause 7: for a message or a grouped IE, the IEs that it can have, each
//! with its presence, how many times it may be there and the interfaces that have it;
//! and what a typed scope does with them, written once for every table.

use alloc::vec::Vec;

use crate::ie::IeType;
#[cfg(test)]
use oxirush_utils::tables::{Entry, each_entry};
pub use oxirush_utils::tables::{On, Presence, Repeat};
pub(crate) use oxirush_utils::tables::{place, value_positions};
#[cfg(test)]
use {
    crate::ie::Placed,
    oxirush_utils::tables::{capacity, on_roles},
};

/// One row of a table of clause 7: an IE that the scope can have, a field of the scope. A
/// field that several rows of one IE type share, which the wire does not tell apart, is
/// one row of those roles.
pub type Row = oxirush_utils::tables::Row<crate::Pfcp>;
/// A row of a table, as the field of a scope has it: the one of a field of its own, or one
/// of the rows that share a field, which the wire does not tell apart.
pub type Role = oxirush_utils::tables::Role<crate::Pfcp>;
/// A table of clause 7: of a message, or of the content of a grouped IE in one place.
pub type Table = oxirush_utils::tables::Table<crate::Pfcp>;
oxirush_utils::interfaces! {
    /// The interfaces of a row: its Appl. columns. One of them, or a set of them that
    /// [`BitOr`](core::ops::BitOr) makes.
    ///
    /// ```compile_fail
    /// // Not of bits of the caller's own: from_bits() refuses those of no interface.
    /// let _ = oxirush_pfcp::Interfaces(0);
    /// ```
    pub struct Interfaces(u8) {
        /// Sxa, between SGW-C and SGW-U.
        SXA,
        /// Sxb, between PGW-C and PGW-U.
        SXB,
        /// Sxc, between TDF-C and TDF-U.
        SXC,
        /// N4, between the SMF and the UPF.
        N4,
        /// N4mb, between the MB-SMF and the MB-UPF.
        N4MB,
    }
}

impl Interfaces {
    /// The combined Sxa/Sxb of a combined SGW/PGW (§5.2.6): a message may have the IEs
    /// of either, and needs those that both need.
    pub const SXA_SXB: Self = Self::SXA.with(Self::SXB);
}

/// What the table macro writes for a message or a grouped IE, which the code of every
/// scope takes, of PFCP.
pub(crate) trait Scope<'s>: oxirush_utils::tables::Scope<'s, P = crate::Pfcp> {}

impl<'s, S: oxirush_utils::tables::Scope<'s, P = crate::Pfcp>> Scope<'s> for S {}

/// The path of the first value of the row of `ie_type` of `scope`, at `path`.
pub(crate) fn value_path<'a, 's, S: Scope<'s>>(
    scope: &S,
    path: &'a crate::check::Path<'a>,
    ie_type: u16,
) -> crate::check::Path<'a> {
    path_at(scope, path, ie_type, place(scope, ie_type, 0))
}

/// The path of the value of `ie_type` at `position` in the tree of `scope`.
///
/// It has the position if the row is a list, or if the scope keeps an IE of the row as
/// octets, which the tree lists too.
pub(crate) fn path_at<'a, 's, S: Scope<'s>>(
    scope: &S,
    path: &'a crate::check::Path<'a>,
    ie_type: u16,
    position: usize,
) -> crate::check::Path<'a> {
    let row = S::TABLE.row_of(ie_type).expect("a row of the table");
    let listed = row.is_list() || keeps(scope, ie_type);
    crate::check::Path::Row {
        parent: path,
        row: row.name,
        nth: listed.then_some(position),
    }
}

/// Whether `scope` keeps an IE of `ie_type` as octets.
pub(crate) fn keeps<'s, S: Scope<'s>>(scope: &S, ie_type: u16) -> bool {
    scope.raw().iter().any(|ie| ie.ie_type == ie_type)
}

/// The values of `list`, with their positions in the tree of `scope`.
///
/// The tree also lists the IEs of the row that `scope` keeps as octets.
pub(crate) fn entries<'a, 's, S: Scope<'s>, T: IeType>(
    scope: &S,
    list: &'a [T],
) -> impl Iterator<Item = (usize, &'a T)> {
    let row = S::TABLE.row_of(T::IE_TYPE);
    let positions = row
        .filter(|_| keeps(scope, T::IE_TYPE))
        .map_or(Vec::new(), |row| value_positions(scope, row));
    let position = move |nth| positions.get(nth).copied().unwrap_or(nth);
    list.iter()
        .enumerate()
        .map(move |(nth, entry)| (position(nth), entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many IEs the roles of a row allow together: one of a role that is there once,
    /// as many as a role says, any number of a role of any, and their sum.
    #[test]
    fn the_roles_of_a_row_allow_their_sum() {
        let role = |repeat| Role {
            name: "Row",
            presence: Presence::Optional,
            repeat,
            interfaces: Interfaces::N4,
        };
        assert_eq!(capacity::<crate::Pfcp>(&[]), 0);
        assert_eq!(capacity(&[role(Repeat::Once)]), 1);
        assert_eq!(capacity(&[role(Repeat::AtMost(3))]), 3);
        assert_eq!(capacity(&[role(Repeat::Any)]), usize::MAX);
        assert_eq!(capacity(&[role(Repeat::Once), role(Repeat::AtMost(3))]), 4);
        assert_eq!(
            capacity(&[
                role(Repeat::AtMost(2)),
                role(Repeat::Once),
                role(Repeat::Once)
            ]),
            4
        );
        assert_eq!(
            capacity(&[role(Repeat::Any), role(Repeat::Once)]),
            usize::MAX
        );
    }

    /// The entries of a row, as the tree of its scope lists them: its values and the IEs
    /// that the scope keeps of it, in the order of the wire as far as the scope keeps one,
    /// which may name more values than the row has, and other rows; then the values and
    /// the kept IEs that the order does not have.
    #[test]
    fn the_entries_of_a_row_are_its_values_and_its_kept_ies() {
        use crate::{CreatePdr, RawIe, SessionEstablishmentRequest};
        let entries = |scope: &SessionEstablishmentRequest| {
            let mut entries = Vec::new();
            each_entry(scope, 1, |entry| entries.push(entry));
            entries
        };
        let mut request = SessionEstablishmentRequest {
            create_pdr: alloc::vec![CreatePdr::default(), CreatePdr::default()],
            raw: alloc::vec![
                RawIe::new(3, [1u8]),
                RawIe::new(1, [1u8]),
                RawIe::new(1, [2u8])
            ],
            ..Default::default()
        };
        // A Create FAR and a Create PDR kept, a value, a row of another type, a value, a
        // value that the row no longer has; then the Create PDR kept that the order lacks
        request.order = alloc::vec![
            Placed::Raw,
            Placed::Raw,
            Placed::Field(1),
            Placed::Field(3),
            Placed::Field(1),
            Placed::Field(1),
        ];
        assert_eq!(
            entries(&request),
            [
                Entry::Kept(1),
                Entry::Value(0),
                Entry::Value(1),
                Entry::Kept(2)
            ]
        );
        // Without an order: the values, then the kept IEs of the row
        request.order.clear();
        assert_eq!(
            entries(&request),
            [
                Entry::Value(0),
                Entry::Value(1),
                Entry::Kept(1),
                Entry::Kept(2)
            ]
        );
        // An order of fewer values than the row has: the others after them
        request.order = alloc::vec![Placed::Field(1)];
        assert_eq!(
            entries(&request),
            [
                Entry::Value(0),
                Entry::Value(1),
                Entry::Kept(1),
                Entry::Kept(2)
            ]
        );
    }

    /// A row of one role is on each set of interfaces what the walk of its roles says.
    #[test]
    fn a_row_of_one_role_is_on_each_set_of_interfaces_as_its_roles_say() {
        let mut tables: Vec<&Table> = crate::MESSAGE_TYPES.iter().map(|info| info.table).collect();
        tables.extend(
            crate::IE_TYPES
                .iter()
                .flat_map(|info| info.tables.iter().copied()),
        );
        let mut rows = 0;
        for table in tables {
            for row in table.rows.iter().filter(|row| row.roles.len() == 1) {
                rows += 1;
                for bits in 1..=Interfaces::ALL.0 {
                    let interfaces = Interfaces(bits);
                    assert_eq!(
                        row.on(interfaces),
                        on_roles(row.roles, interfaces),
                        "{}",
                        row.name
                    );
                }
            }
        }
        assert!(rows > 600, "{rows}");
    }

    /// A message read in another order than its table's keeps that order, and one of an IE
    /// of a row kept as octets has it after the values of its row: each is written once,
    /// and a value added after those of its row.
    #[test]
    fn a_message_in_the_order_of_the_wire_or_of_its_rows_is_written_once() {
        use crate::{HeartbeatRequest, Message, NtpTime, RawIe, RecoveryTimeStamp};
        let header = [0x20, 1, 0, 21, 0, 0, 5, 0];
        let stamp = [0, 96, 0, 4, 0, 0, 0, 7];
        let source = [0, 192, 0, 5, 2, 10, 0, 0, 1];
        let of_rows = [&header[..], &stamp, &source].concat();
        let wire = [&header[..], &source, &stamp].concat();
        let mut kept = HeartbeatRequest::new(RecoveryTimeStamp::new(NtpTime(7)));
        kept.raw.push(RawIe::new(192, alloc::vec![2, 10, 0, 0, 1]));
        let read = Message::decode(&wire).unwrap().into_owned();
        let written = crate::ends(move || {
            [Message::node(5, kept), read].map(|message| message.encode().unwrap())
        });
        assert_eq!(written, [of_rows, wire.clone()]);
        // A value added to a message of its own order goes after the IEs of that order
        let unknown = [11, 184, 0, 1, 7];
        let header = [0x20, 1, 0, 17, 0, 0, 5, 0];
        let encoded = [&header[..], &unknown, &stamp].concat();
        let mut added = Message::decode(&encoded).unwrap().into_owned();
        let crate::Body::HeartbeatRequest(request) = &mut added.body else {
            panic!()
        };
        request.source_ip_address = Some(crate::SourceIpAddress {
            v4: true,
            ipv4_address: Some(core::net::Ipv4Addr::new(10, 0, 0, 1)),
            ..Default::default()
        });
        let written = crate::ends(move || added.encode().unwrap());
        let header = [0x20, 1, 0, 26, 0, 0, 5, 0];
        assert_eq!(written, [&header[..], &unknown, &stamp, &source].concat());
    }

    /// A field that rows share is, on an interface, of the weakest presence of its rows
    /// there, needs an IE for each of its mandatory rows there, and takes as many as they
    /// allow; on a set of interfaces, it is of the weakest presence on each, of none where
    /// one of them lacks it, needs the
    /// fewest IEs that one of them needs, as each needs an IE of the field, which the wire
    /// does not tell apart, and takes the IEs of the rows of any of them.
    #[test]
    fn a_shared_field_on_each_interface_and_on_a_set() {
        const fn role(
            name: &'static str,
            presence: Presence,
            repeat: Repeat,
            interfaces: Interfaces,
        ) -> Role {
            Role {
                name,
                presence,
                repeat,
                interfaces,
            }
        }
        static ROLES: [Role; 4] = [
            role("on N4", Presence::Mandatory, Repeat::Once, Interfaces::N4),
            role(
                "optional on N4",
                Presence::Optional,
                Repeat::AtMost(2),
                Interfaces::N4,
            ),
            role(
                "on N4mb",
                Presence::Mandatory,
                Repeat::Once,
                Interfaces::N4MB,
            ),
            role("on Sxb", Presence::Optional, Repeat::Any, Interfaces::SXB),
        ];
        let both = Interfaces::N4 | Interfaces::N4MB;
        let row = Row {
            name: "shared",
            ie_type: 1,
            roles: &ROLES,
            content: None,
            checked: false,
        };
        let optional = Some(Presence::Optional);
        let on = |presence, needed, most| {
            Some(On {
                presence,
                needed,
                most,
            })
        };
        assert_eq!(row.on(Interfaces::N4), on(optional, 1, Repeat::AtMost(3)));
        assert_eq!(
            row.on(Interfaces::N4MB),
            on(Some(Presence::Mandatory), 1, Repeat::Once)
        );
        assert_eq!(row.on(both), on(optional, 1, Repeat::AtMost(4)));
        assert_eq!(row.on(Interfaces::SXB), on(optional, 0, Repeat::Any));
        assert_eq!(row.on(both | Interfaces::SXB), on(optional, 0, Repeat::Any));
        assert_eq!(row.on(Interfaces::SXA), None);
        assert_eq!(row.on(Interfaces::SXA_SXB), on(None, 0, Repeat::Any));
    }
}
