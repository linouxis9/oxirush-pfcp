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

//! The crate against the document that it follows, TS 29.244 V19.6.0: the fixtures of
//! `tests/spec`, which `extract.py` writes from the document, with the errata of
//! `errata.tsv` applied. Every message type, IE type, table and row of clause 7, figure of
//! clause 8.2 and table of values is compared, and each test fails on anything that is
//! missing or different, with the whole list.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use oxirush_pfcp::*;

/// The lines of a fixture, without its comments, as their cells.
fn records(text: &'static str) -> Vec<Vec<&'static str>> {
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| line.split('\t').collect())
        .collect()
}

/// A name in any case, with its letters and digits only.
fn key(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The errata of the document, each applied where it says, once.
struct Errata {
    list: Vec<(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    )>,
    used: Vec<Cell<bool>>,
}

impl Errata {
    fn new() -> Self {
        let list: Vec<_> = records(include_str!("spec/errata.tsv"))
            .into_iter()
            .map(|cells| (cells[0], cells[1], cells[2], cells[3], cells[4]))
            .collect();
        let used = list.iter().map(|_| Cell::new(false)).collect();
        Self { list, used }
    }

    /// The value that the crate takes where the document says `value`.
    fn apply<'v>(&self, kind: &str, place: &str, value: &'v str) -> &'v str
    where
        'static: 'v,
    {
        for ((_, k, at, document, taken), used) in self.list.iter().zip(&self.used) {
            if *k == kind && *at == place && *document == value {
                used.set(true);
                return taken;
            }
        }
        value
    }

    /// The errata of `kind` that add what the document does not say: where, and what the
    /// crate takes.
    fn of(&self, kind: &str) -> Vec<(&'static str, &'static str)> {
        self.list
            .iter()
            .zip(&self.used)
            .filter(|((_, k, ..), _)| *k == kind)
            .map(|((_, _, at, _, taken), used)| {
                used.set(true);
                (*at, *taken)
            })
            .collect()
    }

    /// The errata that found nothing to apply to.
    fn unused(&self, kinds: &[&str]) -> Vec<String> {
        self.list
            .iter()
            .zip(&self.used)
            .filter(|((_, kind, ..), used)| kinds.contains(kind) && !used.get())
            .map(|((name, kind, at, document, _), _)| {
                format!("erratum {name}: no {kind} at {at} says {document:?}")
            })
            .collect()
    }
}

/// How many IEs of a row may be there, as tables.tsv has it: once, several, or a number.
fn repetition(cell: &str) -> Repeat {
    match cell {
        "once" => Repeat::Once,
        "several" => Repeat::Any,
        number => Repeat::AtMost(number.parse().expect("once, several or a number")),
    }
}

/// The bits of the interfaces that `names` names: 0 for none.
fn interfaces(names: &str) -> u8 {
    names.split_whitespace().fold(0, |bits, name| {
        bits | match name {
            "Sxa" => Interfaces::SXA.bits(),
            "Sxb" => Interfaces::SXB.bits(),
            "Sxc" => Interfaces::SXC.bits(),
            "N4" => Interfaces::N4.bits(),
            "N4mb" => Interfaces::N4MB.bits(),
            other => panic!("no interface {other}"),
        }
    })
}

fn presence(letter: &str) -> Presence {
    match letter {
        "M" => Presence::Mandatory,
        "C" => Presence::Conditional,
        "O" => Presence::Optional,
        other => panic!("no presence {other}"),
    }
}

fn report(problems: Vec<String>) {
    assert!(
        problems.is_empty(),
        "{} differences from TS 29.244 V19.6.0:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// Table 7.3-1: each message type, its name and its interfaces.
#[test]
fn message_types() {
    let errata = Errata::new();
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for cells in records(include_str!("spec/message-types.tsv")) {
        let value: u8 = cells[0].parse().unwrap();
        seen.insert(value);
        let name = errata.apply("message-name", cells[0], cells[1]);
        let Some(info) = message_type_info(value) else {
            problems.push(format!("message type {value} {name}: not in the crate"));
            continue;
        };
        if info.name() != name {
            problems.push(format!(
                "message type {value}: {:?} in the crate, {name:?} in the document",
                info.name()
            ));
        }
        if info.interfaces.bits() != interfaces(cells[2]) {
            problems.push(format!(
                "message type {value}: interfaces {:?}, {} in the document",
                info.interfaces, cells[2]
            ));
        }
    }
    for info in MESSAGE_TYPES {
        if !seen.contains(&info.message_type) {
            problems.push(format!(
                "message type {}: not in the document",
                info.message_type
            ));
        }
    }
    problems.extend(errata.unused(&["message-name"]));
    report(problems);
}

/// Table 8.1.2-1: each IE type, its name, its form, its reference and its length.
#[test]
fn ie_types() {
    let errata = Errata::new();
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for cells in records(include_str!("spec/ie-types.tsv")) {
        let Ok(ie_type) = cells[0].parse::<u16>() else {
            continue;
        };
        let name = cells[1];
        if ["reserved", "spare", "can be used"]
            .iter()
            .any(|word| name.to_lowercase().starts_with(word))
        {
            if ie_type_info(ie_type).is_some() {
                problems.push(format!(
                    "IE type {ie_type}: {name} in the document, and the crate has it"
                ));
            }
            continue;
        }
        seen.insert(ie_type);
        let Some(info) = ie_type_info(ie_type) else {
            problems.push(format!("IE type {ie_type} {name}: not in the crate"));
            continue;
        };
        if info.name != name {
            problems.push(format!(
                "IE type {ie_type}: {:?} in the crate, {name:?} in the document",
                info.name
            ));
        }
        let reference = errata.apply("ie-type-reference", cells[0], cells[2]);
        let (form, places) = reference.split_once('/').unwrap_or((reference, ""));
        let place = places.split(',').next().unwrap().trim();
        // An IE type of several tables, one for each place, names each of them.
        for other in places.split(',').skip(1).map(str::trim) {
            let table = other.strip_prefix("Table ").unwrap_or(other);
            if !info.tables.iter().any(|known| number(known) == table) {
                problems.push(format!("IE type {ie_type} {name}: {other} in the document, and the crate has no such table of it"));
            }
        }
        let (grouped, clause) = match place.split_once(' ') {
            Some(("Table", _)) => (true, place),
            Some(("Clause", clause)) => (false, clause),
            _ => (false, ""),
        };
        let expected = match (grouped, form.split_whitespace().next()) {
            (true, Some("Extendable")) => Some(Form::Grouped),
            (false, Some("Extendable")) => Some(Form::Extendable),
            (false, Some("Fixed")) => Some(Form::Fixed),
            (false, Some("Variable")) => Some(Form::Variable),
            _ => None,
        };
        if expected != Some(info.form) {
            problems.push(format!(
                "IE type {ie_type} {name}: {:?} in the crate, {reference:?} in the document",
                info.form
            ));
        }
        if info.clause != clause {
            problems.push(format!(
                "IE type {ie_type} {name}: clause {} in the crate, {reference:?} in the document",
                info.clause
            ));
        }
        let length = errata.apply(
            "ie-type-length",
            cells[0],
            cells.get(3).copied().unwrap_or(""),
        );
        let fixed = length.parse::<u16>().ok();
        if info.fixed != fixed {
            problems.push(format!(
                "IE type {ie_type} {name}: length {:?} in the crate, {length:?} in the document",
                info.fixed
            ));
        }
    }
    for info in IE_TYPES {
        if !seen.contains(&info.ie_type) {
            problems.push(format!(
                "IE type {} {}: not in the document",
                info.ie_type, info.name
            ));
        }
    }
    problems.extend(errata.unused(&["ie-type-reference", "ie-type-length"]));
    report(problems);
}

/// The IE type of the cell "IE Type" of a row: its name in Table 8.1.2-1, or, for a name
/// that several IE types share with what they add ("Usage Report (Session Report
/// Request)", "TSC Management Information IE within ..."), the one whose table is
/// nearest to the table of the row.
fn ie_type_of(cell: &str, table: &str) -> Option<u16> {
    let names = || IE_TYPES.iter().filter(|info| !info.name.is_empty());
    if let Some(info) = names().find(|info| key(info.name) == key(cell)) {
        return Some(info.ie_type);
    }
    let base = |name: &str| {
        let name = name.split(" (").next().unwrap();
        let cut = [" IE within ", " within ", " in "]
            .iter()
            .filter_map(|word| name.find(word))
            .min();
        key(&name[..cut.unwrap_or(name.len())])
    };
    let common = |a: &str, b: &str| {
        a.split('.')
            .zip(b.split('.'))
            .take_while(|(x, y)| x == y)
            .count()
    };
    names()
        .filter(|info| base(info.name) == key(cell))
        .max_by_key(|info| {
            common(
                info.clause
                    .trim_start_matches("Table ")
                    .split('-')
                    .next()
                    .unwrap(),
                table.split('-').next().unwrap(),
            )
        })
        .map(|info| info.ie_type)
}

/// A table of the document: its title, the IE type that it says, and its rows (name,
/// presence, interfaces, IE type, and whether its comment lets several IEs of it be
/// there).
type DocumentTable = (
    &'static str,
    &'static str,
    Vec<(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    )>,
);

/// A row of the crate: the field that has it, its name, presence, interfaces, IE type and
/// repetition, and whether a row of the document is it.
type CrateRow = (
    usize,
    &'static str,
    Presence,
    Interfaces,
    u16,
    Repeat,
    Cell<bool>,
);

/// The number of a table, such as `7.5.2.2-1`.
fn number(table: &'static Table) -> &'static str {
    table.id.trim_start_matches("Table ")
}

/// The tables of clause 7: each row, with its name, its presence, its interfaces, its IE
/// type and how many IEs of it may be there, in the order of the table; a field that
/// rows of one IE type share has them as its roles, the strongest of their presences and
/// as many IEs as they are.
#[test]
fn tables() {
    let errata = Errata::new();
    let mut problems = Vec::new();
    // The tables of the document, after their errata, with the rows of "Same IEs" tables.
    let mut document: BTreeMap<&str, DocumentTable> = BTreeMap::new();
    let mut current = "";
    let mut same = Vec::new();
    for cells in records(include_str!("spec/tables.tsv")) {
        match cells[0] {
            "table" => {
                current = errata.apply("table-number", cells[2], cells[1]);
                if document
                    .insert(current, (cells[2], cells[4], Vec::new()))
                    .is_some()
                {
                    problems.push(format!("Table {current}: twice in the document"));
                }
            }
            "same" => same.push((cells[1], cells[2])),
            _ => {
                let rows = &mut document.get_mut(current).unwrap().2;
                let place = format!(
                    "{current}/{}",
                    if cells[2].is_empty() {
                        (rows.len() + 1).to_string()
                    } else {
                        cells[2].into()
                    }
                );
                // A cell of two lines is one name, as the document writes it: "HMAC Key
                // (STAMP)" (Table 7.4.4.1.4-2), which no "/" joins.
                if cells[2].contains(" / ") {
                    problems.push(format!("{place}: a name of two lines joined by \" / \""));
                }
                let name = errata.apply("row-name", &place, cells[2]);
                let place = format!(
                    "{current}/{}",
                    if name.is_empty() {
                        (rows.len() + 1).to_string()
                    } else {
                        name.into()
                    }
                );
                let numbered = format!("{current}/{}", rows.len() + 1);
                let ie_type = errata.apply(
                    "row-ie-type",
                    &place,
                    errata.apply("row-ie-type", &numbered, cells[5]),
                );
                let interfaces = errata.apply("row-interfaces", &place, cells[4]);
                let several = errata.apply("row-repeat", &place, cells[6]);
                let presence = errata.apply("row-presence", &place, cells[3]);
                rows.push((name, presence, interfaces, ie_type, several));
            }
        }
    }
    for (table, like) in same {
        let rows = document[like].2.clone();
        document.get_mut(table).unwrap().2 = rows;
    }
    let crate_tables: BTreeMap<&str, &Table> = MESSAGE_TYPES
        .iter()
        .map(|info| info.table)
        .chain(IE_TYPES.iter().flat_map(|info| info.tables.iter().copied()))
        .map(|table| (number(table), table))
        .collect();
    for (id, table) in &crate_tables {
        // Version Not Supported Response has no IE and no table: its clause stands for one.
        let clause_only = table.rows.is_empty() && !id.contains('-');
        if !document.contains_key(id) && !clause_only {
            problems.push(format!("Table {id} {}: not in the document", table.name));
        }
    }
    let messages: BTreeMap<&str, u8> = MESSAGE_TYPES
        .iter()
        .map(|info| (number(info.table), info.message_type))
        .collect();
    for (id, (title, ie_type, rows)) in &document {
        let Some(table) = crate_tables.get(id) else {
            problems.push(format!("Table {id} {title}: not in the crate"));
            continue;
        };
        // A table of a grouped IE says its type; that of a message ends with its name.
        match (ie_type.parse::<u16>(), messages.get(id)) {
            (Ok(ie_type), None) if ie_type == table.code => {}
            (Err(_), Some(_))
                if key(title).ends_with(&key(table.name.trim_start_matches("PFCP "))) => {}
            _ => problems.push(format!(
                "Table {id} {title} (IE type {ie_type:?}): {} {} in the crate",
                table.code, table.name
            )),
        }
        // The rows of the crate, a role each, with the field that has it.
        let mut entries: Vec<CrateRow> = Vec::new();
        for (field, row) in table.rows.iter().enumerate() {
            for role in row.roles {
                entries.push((
                    field,
                    role.name,
                    role.presence,
                    role.interfaces,
                    row.ie_type,
                    role.repeat,
                    Cell::new(false),
                ));
            }
        }
        let mut first_of_field = vec![usize::MAX; table.rows.len()];
        let mut shared: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
        for (at, (name, p, ifs, ie_type, several)) in rows.iter().enumerate() {
            let Some(entry) = entries
                .iter()
                .find(|entry| !entry.6.get() && entry.1 == *name)
            else {
                problems.push(format!("Table {id}, row {name:?}: not in the crate"));
                continue;
            };
            entry.6.set(true);
            first_of_field[entry.0] = first_of_field[entry.0].min(at);
            if entry.2 != presence(p) {
                problems.push(format!(
                    "Table {id}, row {name:?}: {:?} in the crate, {p} in the document",
                    entry.2
                ));
            }
            if entry.3.bits() != interfaces(ifs) {
                problems.push(format!("Table {id}, row {name:?}: interfaces {:?} in the crate, {ifs:?} in the document", entry.3));
            }
            // A row is a list where its comment lets several IEs be there, of the number
            // that it says; a field that rows share is a list of their IEs, as many as
            // they are, or any number where one of them is a list.
            if entry.5 != repetition(several) {
                problems.push(format!(
                    "Table {id}, row {name:?}: {:?} in the crate, {several} in the document",
                    entry.5
                ));
            }
            if table.rows[entry.0].roles.len() > 1 {
                shared.entry(entry.0).or_default().push(*several);
            }
            match ie_type_of(ie_type, id) {
                Some(number) if number == entry.4 => {}
                found => problems.push(format!(
                    "Table {id}, row {name:?}: IE type {} in the crate, {ie_type:?} ({found:?}) in the document",
                    entry.4
                )),
            }
        }
        for entry in entries.iter().filter(|entry| !entry.6.get()) {
            problems.push(format!(
                "Table {id}, row {:?}: not in the document",
                entry.1
            ));
        }
        for (field, cells) in shared {
            let expected = match cells.iter().all(|cell| *cell == "once") {
                true => Repeat::AtMost(cells.len() as u8),
                false => Repeat::Any,
            };
            let most = table.rows[field].on(Interfaces::ALL).map(|on| on.most);
            if most != Some(expected) {
                problems.push(format!(
                    "Table {id}, field {:?}: {most:?} in the crate, and its rows are {cells:?}",
                    table.rows[field].name
                ));
            }
        }
        let found: Vec<usize> = first_of_field
            .into_iter()
            .filter(|at| *at != usize::MAX)
            .collect();
        if !found.windows(2).all(|pair| pair[0] <= pair[1]) {
            problems.push(format!(
                "Table {id}: the fields are not in the order of the table"
            ));
        }
    }
    problems.extend(errata.unused(&[
        "table-number",
        "row-name",
        "row-ie-type",
        "row-interfaces",
        "row-repeat",
        "row-presence",
    ]));
    report(problems);
}

/// An enumeration of the crate: its tables, the values that they name, those that they
/// reserve, those that a receiver reads as another, and its width.
type Enumeration = (
    &'static str,
    &'static [(u8, &'static str)],
    &'static [u8],
    &'static [(u8, u8, u8)],
    u32,
);

macro_rules! enumerations {
    ($($ty:ident),* $(,)?) => {
        &[$(($ty::TABLE, $ty::NAMES, $ty::RESERVED, $ty::READ_AS, $ty::BITS)),*]
    };
}

/// The enumerations of the crate.
const ENUMERATIONS: &[Enumeration] = enumerations![
    CauseValue,
    SourceInterfaceValue,
    Gate,
    RedirectAddressType,
    DestinationInterfaceValue,
    TimerUnit,
    NodeIdType,
    NodeType,
    FlowDirection,
    TimeUnit,
    OuterHeaderRemovalDescription,
    HeaderType,
    PdnTypeValue,
    RuleIdType,
    BaseTimeIntervalType,
    InterfaceTypeValue,
    SteeringFunctionalityValue,
    SteeringModeValue,
    PriorityValue,
    AccessType,
    AvailabilityStatus,
    RatTypeValue,
    TransportModeValue,
    ReportingUrgencyValue,
    MediaTransportProtocolValue,
    RtpHeaderExtensionTypeValue,
    PayloadFormat,
    FormatField,
    JobType,
    MeasurementType,
    ActionValue,
    ConditionValue,
    SignalingMethod,
    FailureCause,
    TransferringMethod,
    RemainingDataReportingIndicationValue,
];

/// The tables of clause 8.2 that name values: each is an enumeration of the crate with
/// the same values and names, and the same values reserved, those that a note of the
/// table has its receiver reject among them; and those of bits name flags of their IE
/// type.
#[test]
fn value_tables() {
    let mut document: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for cells in records(include_str!("spec/value-tables.tsv")) {
        document
            .entry(cells[0])
            .or_default()
            .push((cells[2], cells[3]));
    }
    let mut problems = Vec::new();
    let mut covered = BTreeSet::new();
    for (tables, names, reserved, _, _) in ENUMERATIONS {
        for table in tables.split(" and ") {
            let table = table.strip_prefix("Table ").unwrap();
            covered.insert(table);
            let Some(rows) = document.get(table) else {
                problems.push(format!("Table {table}: not in the document"));
                continue;
            };
            // A row of one value, or of the values "9 to 255" that a note has rejected
            let rows: Vec<(u8, &str)> = rows
                .iter()
                .flat_map(|(value, name)| {
                    let (from, to) = value.split_once(" to ").unwrap_or((value, value));
                    let (from, to): (u8, u8) = (from.parse().unwrap(), to.parse().unwrap());
                    (from..=to).map(|value| (value, *name))
                })
                .collect();
            let is_reserved = |name: &str| ["<reserved>", "<rejected>"].contains(&name);
            let named: Vec<(u8, &str)> = rows
                .iter()
                .filter(|(_, name)| !is_reserved(name))
                .copied()
                .collect();
            let kept: Vec<u8> = rows
                .iter()
                .filter(|(_, name)| is_reserved(name))
                .map(|(value, _)| *value)
                .collect();
            if named != *names {
                problems.push(format!(
                    "Table {table}: {names:?} in the crate, {named:?} in the document"
                ));
            }
            if kept != *reserved {
                problems.push(format!(
                    "Table {table}: reserved {reserved:?} in the crate, {kept:?} in the document"
                ));
            }
        }
    }
    for (table, rows) in &document {
        if covered.contains(table) {
            continue;
        }
        // A table of bits names flags of the IE type of its clause.
        let clause = table
            .split(['-', '.'])
            .take(3)
            .collect::<Vec<_>>()
            .join(".");
        let Some(info) = IE_TYPES.iter().find(|info| info.clause == clause) else {
            problems.push(format!(
                "Table {table}: no IE type of clause {clause} in the crate"
            ));
            continue;
        };
        if !rows.iter().all(|(bit, _)| bit.contains('/')) {
            problems.push(format!("Table {table}: no enumeration in the crate"));
            continue;
        }
        for (bit, name) in rows {
            if !ie_type_layout(info.ie_type)
                .0
                .iter()
                .any(|field| key(field) == key(name))
            {
                problems.push(format!(
                    "Table {table}, bit {bit} {name:?}: no flag of {} in the crate",
                    info.name
                ));
            }
        }
    }
    report(problems);
}

/// The values of each enumeration that a sender does not send and a receiver reads as
/// another (§7.6.8), as the tables of its values say them (`read-as.tsv`): `read` of the
/// enumeration, which `effective()` gives.
#[test]
fn read_as() {
    let errata = Errata::new();
    let mut problems = Vec::new();
    let mut document: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for cells in records(include_str!("spec/read-as.tsv")) {
        let place = format!("{}/{}", cells[0], cells[1]);
        let read = errata.apply("read-as", &place, cells[2]);
        document.entry(cells[0]).or_default().push((cells[1], read));
    }
    for (place, read) in errata.of("read-as-row") {
        let (table, values) = place.split_once('/').unwrap();
        document.entry(table).or_default().push((values, read));
    }
    for (tables, names, _, read_as, bits) in ENUMERATIONS {
        let value_of = |name: &str| {
            names
                .iter()
                .find(|(_, named)| *named == name)
                .map(|(value, _)| *value)
        };
        let mut expected = BTreeMap::new();
        for table in tables.split(" and ") {
            let table = table.strip_prefix("Table ").unwrap();
            for (values, read) in document.get(table).into_iter().flatten() {
                let target = match read
                    .strip_prefix("the value \"")
                    .and_then(|rest| rest.strip_suffix('"'))
                {
                    Some(number) => number.parse().ok(),
                    None if read.chars().all(|c| c == '0' || c == '1') => {
                        u8::from_str_radix(read, 2).ok()
                    }
                    None => read
                        .strip_prefix("multiples of ")
                        .and_then(value_of)
                        .or(read.parse().ok()),
                };
                let Some(target) = target else {
                    problems.push(format!("Table {table}: no value of the crate for {read:?}"));
                    continue;
                };
                let range: Vec<u8> = match values.split_once(" to ") {
                    _ if *values == "other values" => (0..1u16 << bits)
                        .map(|value| value as u8)
                        .filter(|value| names.iter().all(|(named, _)| named != value))
                        .collect(),
                    Some((from, to)) => (from.parse().unwrap()..=to.parse().unwrap()).collect(),
                    None => values
                        .split(", ")
                        .map(|value| value.parse().unwrap())
                        .collect(),
                };
                for value in range {
                    expected.insert(value, target);
                }
            }
        }
        // As ranges of values read as one: from, to, as.
        let mut ranges: Vec<(u8, u8, u8)> = Vec::new();
        for (value, target) in expected {
            match ranges.last_mut() {
                Some((_, to, read)) if *to + 1 == value && *read == target => *to = value,
                _ => ranges.push((value, value, target)),
            }
        }
        if ranges != *read_as {
            problems.push(format!(
                "{tables}: read {read_as:?} in the crate, and {ranges:?} in the document"
            ));
        }
    }
    problems.extend(errata.unused(&["read-as", "read-as-row"]));
    report(problems);
}

/// The names of a figure that a field of the crate stands for, and whether it was found.
type Mapped = (Vec<&'static str>, Cell<bool>);

/// The figures of clause 8.2: each flag and field of a figure is one of the IE type in the
/// crate, by its name, and each of the crate is in the figure; `fields.tsv` says where a
/// field of the crate stands for several names of the figure, and which names a table of
/// bits stands for, whose bits are flags of the crate (as `value_tables` checks).
#[test]
fn layouts() {
    let errata = Errata::new();
    let mut mapping: BTreeMap<(&str, &str), Mapped> = BTreeMap::new();
    for cells in records(include_str!("spec/fields.tsv")) {
        let names = cells[2]
            .split(" | ")
            .filter(|name| !name.is_empty())
            .collect();
        if mapping
            .insert((cells[0], cells[1]), (names, Cell::new(false)))
            .is_some()
        {
            panic!("fields.tsv: {} {} twice", cells[0], cells[1]);
        }
    }
    let mut figures: BTreeMap<&str, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
    for cells in records(include_str!("spec/layouts.tsv")) {
        let entry = figures.entry(cells[0]).or_default();
        entry
            .0
            .push(errata.apply("figure-type", cells[0], cells[1]));
        for name in cells
            .get(2)
            .map_or("", |names| names)
            .split(" | ")
            .filter(|name| !name.is_empty())
        {
            entry.1.push(errata.apply("figure-field", cells[0], name));
        }
    }
    // The bits that the tables of bits of each clause name.
    let mut bits: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for cells in records(include_str!("spec/value-tables.tsv")) {
        if cells[2].contains('/') {
            let clause = cells[0]
                .split(['-', '.'])
                .take(3)
                .collect::<Vec<_>>()
                .join(".");
            bits.entry(clause).or_default().push(cells[3]);
        }
    }
    let mut problems = Vec::new();
    for info in IE_TYPES.iter().filter(|info| info.tables.is_empty()) {
        let Some((types, names)) = figures.remove(info.clause) else {
            problems.push(format!(
                "IE type {} {}: no figure of clause {} in the document",
                info.ie_type, info.name, info.clause
            ));
            continue;
        };
        if types
            .iter()
            .any(|ie_type| ie_type.parse() != Ok(info.ie_type))
        {
            problems.push(format!(
                "clause {}: the figure has type {types:?}, and the crate {}",
                info.clause, info.ie_type
            ));
        }
        let covered: Vec<Cell<bool>> = names.iter().map(|_| Cell::new(false)).collect();
        let cover = |name: &str| match names
            .iter()
            .zip(&covered)
            .find(|(known, used)| !used.get() && key(known) == key(name))
        {
            Some((_, used)) => {
                used.set(true);
                true
            }
            None => false,
        };
        let table_bits = bits.get(info.clause).map(Vec::as_slice).unwrap_or_default();
        let fields = ie_type_layout(info.ie_type)
            .0
            .iter()
            .filter(|field| {
                !field.starts_with("Spare") && !table_bits.iter().any(|bit| key(bit) == key(field))
            })
            .copied();
        for field in fields.chain(core::iter::once("*")) {
            let listed = mapping.get(&(info.clause, field));
            if let Some((_, used)) = listed {
                used.set(true);
            }
            let wanted = match listed {
                Some((names, _)) => names.clone(),
                None if field == "*" => Vec::new(),
                None => vec![field],
            };
            for name in wanted {
                if !cover(name) {
                    problems.push(format!(
                        "clause {} {}: {field:?} is {name:?}, which the figure does not have",
                        info.clause, info.name
                    ));
                }
            }
        }
        for (name, used) in names.iter().zip(&covered) {
            if !used.get() {
                problems.push(format!(
                    "clause {} {}: {name:?} of the figure is no field of the crate",
                    info.clause, info.name
                ));
            }
        }
    }
    for (clause, (types, _)) in figures {
        problems.push(format!(
            "clause {clause}: a figure of type {types:?} that no IE type of the crate has"
        ));
    }
    for ((clause, field), (_, used)) in &mapping {
        if !used.get() {
            problems.push(format!(
                "fields.tsv: {clause} {field} is no field of the crate"
            ));
        }
    }
    problems.extend(errata.unused(&["figure-type", "figure-field"]));
    report(problems);
}

/// The requirements of clause 6: each heading of the clause has its rows in
/// `requirements.tsv`, one for each sentence that says "shall" or "should", and each row
/// says what checks it; a test that it names exists.
#[test]
fn requirements() {
    let headings: Vec<(&str, usize)> = records(include_str!("spec/clause-6.tsv"))
        .into_iter()
        .map(|cells| (cells[0], cells[2].parse().unwrap()))
        .collect();
    let mut rows: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut problems = Vec::new();
    let sources = test_sources();
    for cells in records(include_str!("spec/requirements.tsv")) {
        let [clause, n, requirement, by] = cells[..] else {
            problems.push(format!("requirements.tsv: {cells:?} has not four cells"));
            continue;
        };
        rows.entry(clause).or_default().push(n.parse().unwrap());
        if requirement.is_empty() {
            problems.push(format!("requirement {clause}/{n}: no text"));
        }
        match by.split_once(' ') {
            Some(("test", name))
                if sources
                    .iter()
                    .any(|source| source.contains(&format!("fn {name}("))) => {}
            Some(("test", name)) => {
                problems.push(format!("requirement {clause}/{n}: no test {name}"))
            }
            Some(("application:" | "informative:", reason)) if !reason.is_empty() => {}
            _ => problems.push(format!(
                "requirement {clause}/{n}: {by:?} says nothing that checks it"
            )),
        }
    }
    for (clause, count) in &headings {
        let expected: Vec<usize> = if *count == 0 {
            vec![0]
        } else {
            (1..=*count).collect()
        };
        match rows.remove(clause) {
            Some(found) if found == expected => {}
            found => problems.push(format!(
                "clause {clause}: rows {found:?}, and the document has {count} requirements"
            )),
        }
    }
    for clause in rows.keys() {
        problems.push(format!(
            "requirements.tsv: clause {clause} is no heading of clause 6"
        ));
    }
    report(problems);
}

/// The sentences of clause 8.2 that say which flags of an IE are set together: each has
/// its row in `flag-rules.tsv`, in the order of `flag-sentences.tsv`, and check() answers
/// the values of each row as it says, or the row says why it cannot.
#[test]
fn flag_rules() {
    sentence_rules(
        include_str!("spec/flag-sentences.tsv"),
        include_str!("spec/flag-rules.tsv"),
        "flag-rules.tsv",
    );
}

/// The sentences of clause 8.2 that bound the value of a field: each has its row in
/// `range-rules.tsv`, in the order of `range-sentences.tsv`, with its bounds, and check()
/// answers the values of each row as it says, or the row says why no value breaks it.
#[test]
fn value_ranges() {
    sentence_rules(
        include_str!("spec/range-sentences.tsv"),
        include_str!("spec/range-rules.tsv"),
        "range-rules.tsv",
    );
}

/// The sentences of the fixture `sentences`, by their clause, their number in it and their
/// phrase, against the rows of `rules`, the fixture `name`: each sentence has its row, in
/// its order, and each row is of a sentence; check() gives a value that breaks the rule of
/// a row that deviation alone, a `Rule` of its words, or a value read as another for a
/// rule `read as N`, and a value that keeps it none.
fn sentence_rules(sentences: &'static str, rules: &'static str, name: &str) {
    let sentences: Vec<(&str, &str, &str)> = records(sentences)
        .into_iter()
        .map(|cells| (cells[0], cells[1], cells[2]))
        .collect();
    let mut listed = Vec::new();
    let mut problems = Vec::new();
    for cells in records(rules) {
        let [clause, n, phrase, rule, breaks, keeps] = cells[..] else {
            problems.push(format!("{name}: {cells:?} has not six cells"));
            continue;
        };
        listed.push((clause, n, phrase));
        if let Some(reason) = rule.strip_prefix("none: ") {
            if reason.is_empty() || breaks != "-" || keeps != "-" {
                problems.push(format!("{clause}/{n}: a rule of none has its reason alone"));
            }
            continue;
        }
        let Some(info) = IE_TYPES.iter().find(|info| info.clause == clause) else {
            problems.push(format!("{clause}/{n}: no IE type of the clause"));
            continue;
        };
        let values = breaks.split(' ').map(|octets| (octets, true));
        for (octets, broken) in values.chain(keeps.split(' ').map(|octets| (octets, false))) {
            // A sentence of the Cause of the message is checked on a message.
            let checked = match phrase {
                "with the Cause" => message_checked,
                _ => flag_checked,
            };
            let decoded = hex::decode(octets).unwrap_or_default();
            let Some(found) = checked(info.ie_type, &decoded).filter(|_| !decoded.is_empty())
            else {
                problems.push(format!(
                    "{clause}/{n}: {octets} is no value of IE type {}",
                    info.ie_type
                ));
                continue;
            };
            let read = rule
                .strip_prefix("read as ")
                .map(|read| DeviationKind::ReadAs {
                    value: decoded[0].into(),
                    read: read.parse().expect("read as a number"),
                });
            let expected = match broken {
                true => vec![(clause, read.unwrap_or(DeviationKind::Rule(rule)))],
                false => Vec::new(),
            };
            if found != expected {
                problems.push(format!("{clause}/{n}: {octets} gives {found:?}"));
            }
        }
    }
    for sentence in &sentences {
        if !listed.contains(sentence) {
            problems.push(format!("{name}: no row of the sentence {sentence:?}"));
        }
    }
    for row in &listed {
        if !sentences.contains(row) {
            problems.push(format!("{name}: {row:?} is no sentence of the document"));
        }
    }
    if problems.is_empty() && listed != sentences {
        problems.push(format!(
            "{name}: the rows are not in the order of the sentences"
        ));
    }
    report(problems);
}

/// An IE of `ie_type` and `content`.
fn ie(ie_type: u16, content: &[u8]) -> Vec<u8> {
    let length = (content.len() as u16).to_be_bytes();
    [&ie_type.to_be_bytes()[..], &length, content].concat()
}

/// The rows from a message down to the row `name` of the table `id`.
fn place(table: &'static Table, id: &str, name: &str, chain: &mut Vec<&'static Row>) -> bool {
    if let Some(row) = table
        .rows
        .iter()
        .find(|row| number(table) == id && row.name == name)
    {
        chain.push(row);
        return true;
    }
    for row in table.rows {
        if let Some(content) = row.content {
            chain.push(row);
            if place(content, id, name, chain) {
                return true;
            }
            chain.pop();
        }
    }
    false
}

/// The message of the type `info` that has the IEs `beside` at the place of the last row
/// of `chain`, each of the rows above it once.
fn message_at(info: &MessageTypeInfo, chain: &[&Row], beside: &[Vec<u8>]) -> Message<'static> {
    let mut content = beside.concat();
    for above in chain.iter().rev().skip(1) {
        content = ie(above.ie_type, &content);
    }
    let (kind, header): (u8, &[u8]) = match is_node_related(info.message_type) {
        true => (0x20, &[0, 0, 1, 0]),
        false => (0x21, &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0]),
    };
    let length = ((header.len() + content.len()) as u16).to_be_bytes();
    let octets = [&[kind, info.message_type][..], &length, header, &content].concat();
    Message::decode(&octets)
        .expect("a message of its IEs")
        .into_owned()
}

/// The first interface that has the message of the type `info` and each row of `chain`.
fn interface_of(info: &MessageTypeInfo, chain: &[&Row]) -> Option<Interfaces> {
    [
        Interfaces::N4,
        Interfaces::SXB,
        Interfaces::SXA,
        Interfaces::N4MB,
    ]
    .into_iter()
    .find(|on| info.interfaces.has(*on) && chain.iter().all(|row| row.on(*on).is_some()))
}

/// The rows of the tables of clause 7 whose comment makes the IE there by what the IEs
/// beside it show (`row-conditions.tsv`): the crate checks each (`Row::checked`), and
/// check() tells the IE where the comment has it absent, in a message that has the row at
/// its place, on an interface that has it. An IE of flags "included if at least one of
/// the flags is set" is told with no flag, and not with one; an IE that "may be present
/// if" another is, or is not, is told without the other, or with it, and not otherwise.
#[test]
fn row_conditions() {
    let mut problems = Vec::new();
    for cells in records(include_str!("spec/row-conditions.tsv")) {
        let [table, name, there] = cells[..] else {
            panic!("row-conditions.tsv: {cells:?} has not three cells");
        };
        let mut chain = Vec::new();
        let message = MESSAGE_TYPES
            .iter()
            .find(|info| place(info.table, table, name, &mut chain));
        let (Some(message), Some(row)) = (message, chain.last().copied()) else {
            problems.push(format!("Table {table}: no row {name:?} in the crate"));
            continue;
        };
        if !row.checked {
            problems.push(format!(
                "Table {table}, {name}: the crate checks no condition of the row"
            ));
            continue;
        }
        let Some(interface) = interface_of(message, &chain) else {
            problems.push(format!("Table {table}, {name}: no interface has the row"));
            continue;
        };
        // How many times check() tells the row where its condition has it absent, in a
        // message of the IEs `beside` it at its place
        let told = |beside: &[Vec<u8>]| {
            let message = message_at(message, &chain, beside);
            let excluded = DeviationKind::Excluded {
                ie_type: row.ie_type,
            };
            let found = message.check(interface).into_iter();
            found.filter(|found| found.kind == excluded).count()
        };
        let fixed = |ie_type: u16| ie_type_info(ie_type).and_then(|info| info.fixed);
        let own = vec![0u8; usize::from(fixed(row.ie_type).unwrap_or(1)).max(1)];
        let (without, with) = match there.split_once(' ') {
            Some(("a", "flag")) => {
                let mut set = own.clone();
                set[0] = 1;
                (
                    told(&[ie(row.ie_type, &own)]),
                    told(&[ie(row.ie_type, &set)]),
                )
            }
            Some((word @ ("with" | "without"), other)) => {
                let above = chain.iter().rev().nth(1).and_then(|above| above.content);
                let rows = above.unwrap_or(message.table).rows;
                let Some(other) = rows.iter().find(|row| row.name == other) else {
                    problems.push(format!("Table {table}, {name}: no row {other:?} beside it"));
                    continue;
                };
                let alone = told(&[ie(row.ie_type, &own)]);
                // The other IE, of zeros of a length that decodes as it
                let both = (1..=32).map(|length| {
                    told(&[ie(other.ie_type, &vec![0; length]), ie(row.ie_type, &own)])
                });
                match word {
                    "with" => (alone, both.min().unwrap_or(1)),
                    _ => (both.max().unwrap_or(0), alone),
                }
            }
            _ => panic!("row-conditions.tsv: {there:?}"),
        };
        if (without, with) != (1, 0) {
            problems.push(format!(
                "Table {table}, {name}, there {there}: told {without} times where the comment has it absent, and {with} where it has it"
            ));
        }
    }
    report(problems);
}

/// The rows of the tables of clause 7 whose comment has the IE there, or there more than
/// once, where a function supports a feature (`row-features.tsv`): the crate has the same
/// rows, and `check_with()` tells the IE, at its place in a message, where the function
/// announced none of the features, and not where it announced any one of them, nor where
/// what it announced is not known. The features of the CP function are those of the CP
/// Function Features of the message, an association message, and those that are known
/// where an association update has none.
#[test]
fn row_features() {
    let errata = Errata::new();
    let mut problems = Vec::new();
    let mut rows = Vec::new();
    for cells in records(include_str!("spec/row-features.tsv")) {
        let [table, name, function, features, several] = cells[..] else {
            panic!("row-features.tsv: {cells:?} has not five cells");
        };
        let said = format!("{features} {several}");
        if errata.apply("row-feature", &format!("{table}/{name}"), &said) != said {
            continue;
        }
        let features: Vec<_> = features.split(" | ").collect();
        rows.push((
            table,
            name,
            function == "CP",
            features,
            several == "several",
        ));
    }
    let crates: Vec<_> = FEATURE_ROWS
        .iter()
        .map(|(table, name, cp, features, several)| {
            let table = table.trim_start_matches("Table ");
            (table, *name, *cp, features.to_vec(), *several)
        })
        .collect();
    if rows != crates {
        problems.push(format!(
            "the rows of row-features.tsv are not those of the crate: {rows:?} and {crates:?}"
        ));
    }
    // The features of a function that announced `named` alone, from the bits of its IE
    fn features<T: Codec<'static>>(
        layout: Option<&Layout>,
        octets: usize,
        named: Option<&str>,
    ) -> T {
        let mut written = vec![0u8; octets];
        if let Some(named) = named {
            let bits = layout.expect("a layout").bits.iter();
            let bit = bits.clone().find(|bit| bit.name == named);
            let bit = bit.unwrap_or_else(|| panic!("no feature {named}"));
            written[bit.octet] |= 1 << (bit.bit - 1);
        }
        T::decode(written.leak()).expect("features")
    }
    for (table, name, cp, named, several) in rows {
        let mut chain = Vec::new();
        let info = MESSAGE_TYPES
            .iter()
            .find(|info| place(info.table, table, name, &mut chain));
        let (Some(info), Some(row)) = (info, chain.last().copied()) else {
            problems.push(format!("Table {table}: no row {name:?} in the crate"));
            continue;
        };
        let Some(interface) = interface_of(info, &chain) else {
            problems.push(format!("Table {table}, {name}: no interface has the row"));
            continue;
        };
        // How many times check_with() tells the row, of `count` IEs, where the function
        // announced `announced` alone, or where what it announced is not known: the
        // most, of the lengths of zeros that the IE decodes of
        let told = |count: usize, announced: Option<Option<&str>>, own: bool| {
            let up = announced
                .filter(|_| !cp)
                .map(|named| features::<UpFunctionFeatures>(UpFunctionFeatures::LAYOUT, 12, named));
            let cp_features = announced
                .filter(|_| cp)
                .map(|named| features::<CpFunctionFeatures>(CpFunctionFeatures::LAYOUT, 3, named));
            let mut known = Known::default();
            let mut beside = Vec::new();
            match (cp, own, &up, &cp_features) {
                (false, _, Some(up), _) => known = known.with_up_features(up),
                (true, false, _, Some(cp)) => known = known.with_cp_features(cp),
                (true, true, _, Some(cp)) => {
                    let mut octets = Vec::new();
                    cp.encode(&mut octets).expect("features");
                    beside.push(ie(89, &octets));
                }
                _ => {}
            }
            let kind = match several {
                true => DeviationKind::Repeated {
                    ie_type: row.ie_type,
                },
                false => DeviationKind::Excluded {
                    ie_type: row.ie_type,
                },
            };
            let lengths = (1..=32).map(|length| {
                let mut ies = beside.clone();
                ies.extend(vec![ie(row.ie_type, &vec![0; length]); count]);
                let found = message_at(info, &chain, &ies).check_with(interface, &known);
                let found = found.into_iter();
                found
                    .filter(|found| {
                        found.kind == kind && found.clause.trim_start_matches("Table ") == table
                    })
                    .count()
            });
            lengths.max().unwrap_or(0)
        };
        let count = 1 + usize::from(several);
        // The features of the CP function that are known, of an association update alone
        let setup = matches!(info.message_type, 5 | 6);
        for own in [true, false] {
            if !cp && own || setup && !own {
                continue;
            }
            let mut tells = vec![told(count, Some(None), own), told(count, None, own)];
            tells.extend(
                named
                    .iter()
                    .map(|feature| told(count, Some(Some(feature)), own)),
            );
            tells.push(told(count - 1, Some(None), own));
            let mut expected = vec![0; tells.len()];
            expected[0] = 1;
            // An association setup without CP Function Features announces none
            expected[1] = usize::from(setup);
            if tells != expected {
                problems.push(format!(
                    "Table {table}, {name}: told {tells:?} times with none of {named:?}, with what was announced not known, with each of them, and with one IE less, and not {expected:?}"
                ));
            }
        }
    }
    problems.extend(errata.unused(&["row-feature"]));
    report(problems);
}

/// The clauses and the kinds of what check() finds in a message of `octets`, on N4, which
/// encodes back to them: `None` for octets that do not.
fn message_checked(_: u16, octets: &[u8]) -> Option<Vec<(&'static str, DeviationKind)>> {
    let message = Message::decode(octets).ok()?;
    if message.encode().ok()? != octets {
        return None;
    }
    Some(
        message
            .check(Interfaces::N4)
            .into_iter()
            .map(|deviation| (deviation.clause, deviation.kind))
            .collect(),
    )
}

/// The clauses and the kinds of what check() finds in a value of `ie_type` of `octets`,
/// which encodes back to them: `None` for a type of no row of `flag-rules.tsv` and of
/// `range-rules.tsv`, or octets that do not.
fn flag_checked(ie_type: u16, octets: &[u8]) -> Option<Vec<(&'static str, DeviationKind)>> {
    fn of<'a, T: Codec<'a, P = Pfcp>>(
        octets: &'a [u8],
    ) -> Option<Vec<(&'static str, DeviationKind)>> {
        let value = T::decode(octets)?;
        let mut again = Vec::new();
        value.encode(&mut again).ok()?;
        if again != octets {
            return None;
        }
        Some(
            value
                .deviations()
                .into_iter()
                .map(|deviation| (deviation.clause, deviation.kind))
                .collect(),
        )
    }
    macro_rules! of_types {
        ($($ty:ident),* $(,)?) => {
            $(
                if ie_type == <$ty as IeType>::IE_TYPE {
                    return of::<$ty>(octets);
                }
            )*
        };
    }
    of_types!(
        FTeid,
        SdfFilter,
        VolumeThreshold,
        SubsequentVolumeThreshold,
        ReportingTriggers,
        ReportType,
        ApplyAction,
        PFCPSMReqFlags,
        FSeid,
        PfdContents,
        MeasurementMethod,
        UsageReportTrigger,
        VolumeMeasurement,
        VolumeQuota,
        OuterHeaderCreation,
        UeIpAddress,
        PacketRate,
        MeasurementInformation,
        NodeReportType,
        RemoteGtpUPeer,
        SubsequentVolumeQuota,
        CTag,
        STag,
        IpMulticastAddress,
        RequestedClockDriftInformation,
        RequestedAccessAvailabilityInformation,
        RequestedQoSMonitoring,
        ReportingFrequency,
        PacketDelayThresholds,
        QoSMonitoringMeasurement,
        IpVersion,
        Thresholds,
        SteeringModeIndicator,
        IpAddressAndPortNumberReplacement,
        LocalIngressTunnel,
        VendorSpecificNodeReportType,
        MpquicControlInformation,
        ReportingThresholds,
        MappedN6IpAddress,
        MeasurementEndpointAddress,
        MeasurementReportingType,
        PduSetImportance,
        ExpeditedTransferIndication,
        EthernetPduSessionInformation,
        L2tpUserAuthentication,
        AlternativeSmfIpAddress,
        CpPfcpEntityIpAddress,
        CpIpAddress,
        MoQRelayIpAddress,
        Weight,
        RtpHeaderExtensionId,
        RtpPayloadType,
        PduSetImportanceForN6UnmarkedPDUs,
    );
    None
}

/// The sources of the tests of the crate: its tests and its modules.
fn test_sources() -> Vec<String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sources = Vec::new();
    let mut directories = vec![root.join("tests"), root.join("src")];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                sources.push(std::fs::read_to_string(path).unwrap());
            }
        }
    }
    sources
}

/// The interfaces on which each table is: of a message, the Appl. columns of Table 7.3-1;
/// of a grouped IE, those of the rows of its type, on which their scopes are.
fn applicable() -> BTreeMap<&'static str, u8> {
    let mut on: BTreeMap<&'static str, u8> = MESSAGE_TYPES
        .iter()
        .map(|info| (info.table.id, info.interfaces.bits()))
        .collect();
    let tables: Vec<&'static Table> = MESSAGE_TYPES
        .iter()
        .map(|info| info.table)
        .chain(IE_TYPES.iter().flat_map(|info| info.tables.iter().copied()))
        .collect();
    loop {
        let mut changed = false;
        for table in &tables {
            let Some(&scope) = on.get(table.id) else {
                continue;
            };
            for row in table.rows {
                let Some(info) = ie_type_info(row.ie_type) else {
                    continue;
                };
                for inner in info.tables {
                    let here = on.entry(inner.id).or_insert(0);
                    let of_row = row.roles.iter().map(|role| role.interfaces.bits());
                    let more = *here | (scope & of_row.fold(0, |bits, role| bits | role));
                    if more != *here {
                        *here = more;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            return on;
        }
    }
}

/// A table whose mandatory IEs differ between the interfaces that it is on has a
/// constructor for each of them, and the others one `new()` (§4, the Appl. columns).
#[test]
fn constructors_by_interface() {
    let mut problems = Vec::new();
    let on = applicable();
    let tables: Vec<&'static Table> = MESSAGE_TYPES
        .iter()
        .map(|info| info.table)
        .chain(IE_TYPES.iter().flat_map(|info| info.tables.iter().copied()))
        .collect();
    for table in tables {
        let scope = on.get(table.id).copied().unwrap_or(0);
        let each: Vec<Interfaces> = [
            Interfaces::SXA,
            Interfaces::SXB,
            Interfaces::SXC,
            Interfaces::N4,
            Interfaces::N4MB,
        ]
        .into_iter()
        .filter(|interface| scope & interface.bits() != 0)
        .collect();
        let mandatory = |interface: Interfaces| -> Vec<&str> {
            table
                .rows
                .iter()
                .flat_map(|row| row.roles.iter())
                .filter(|role| {
                    role.presence == Presence::Mandatory && role.interfaces.has(interface)
                })
                .map(|role| role.name)
                .collect()
        };
        let differ = each
            .windows(2)
            .any(|pair| mandatory(pair[0]) != mandatory(pair[1]));
        let expected = if differ { scope } else { 0 };
        if table.constructors.bits() != expected {
            problems.push(format!(
                "{} {}: constructors {:?}, and its interfaces {:?} need {:?}",
                table.id, table.name, table.constructors, scope, expected
            ));
        }
    }
    report(problems);
}

/// How many octets a row of a figure has, by its label: `6 to 9`, `m to (m+3)`, `6-11`,
/// one octet `q`; `None` for a length that the IE gives.
fn octets_of_label(label: &str) -> Option<usize> {
    let label = label.replace(' ', "");
    if let Some((from, to)) = label.split_once("to").or_else(|| label.split_once('-')) {
        if let (Ok(from), Ok(to)) = (from.parse::<usize>(), to.parse::<usize>()) {
            return Some(to + 1 - from);
        }
        let to = to.strip_prefix('(').and_then(|to| to.strip_suffix(')'))?;
        let (base, more) = to.split_once('+')?;
        return (base == from)
            .then(|| more.parse::<usize>().ok().map(|more| more + 1))
            .flatten();
    }
    (label.parse::<usize>().is_ok()
        || label.chars().all(|c| c.is_ascii_lowercase()) && label.len() == 1)
        .then_some(1)
}

/// The figures of clause 8.2, place by place: each field of bits of the crate has the
/// octet, the lowest bit and the bits of its cell in the figure, or the octet and the bit
/// of its line in a table of bits of its clause; each field of octets of a fixed number
/// has as many as its row of the figure; the cells of a field of octets narrower than an
/// octet are those of the figure, of the same lowest bit and bits, and each cell of the
/// figure narrower than an octet is a field of bits or such a cell; and the fields of
/// octets come in the order of the rows of the figure.
#[test]
fn figure_places() {
    let errata = Errata::new();
    let mut places: BTreeMap<&str, Vec<(&str, &str, u8, u8)>> = BTreeMap::new();
    for cells in records(include_str!("spec/figures.tsv")) {
        let name = errata.apply("figure-field", cells[0], cells[2]);
        let octets = errata.apply(
            "figure-octets",
            &format!("{}/{}", cells[0], cells[1]),
            cells[1],
        );
        places.entry(cells[0]).or_default().push((
            octets,
            name,
            cells[3].parse().unwrap(),
            cells[4].parse().unwrap(),
        ));
    }
    let mut table_bits: BTreeMap<String, Vec<(usize, u8, &str)>> = BTreeMap::new();
    for cells in records(include_str!("spec/value-tables.tsv")) {
        if let Some((octet, bit)) = cells[2].split_once('/') {
            let clause = cells[0]
                .split(['-', '.'])
                .take(3)
                .collect::<Vec<_>>()
                .join(".");
            table_bits.entry(clause).or_default().push((
                octet.parse().unwrap(),
                bit.parse().unwrap(),
                cells[3],
            ));
        }
    }
    let mut mapped: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for cells in records(include_str!("spec/fields.tsv")) {
        mapped.insert((cells[0], cells[1]), cells[2].split(" | ").collect());
    }
    let mut problems = Vec::new();
    let mut checked = 0;
    let mut by_hand = Vec::new();
    for info in IE_TYPES {
        // A layout is the reader that the macro of a value writes. A value that the crate
        // reads by hand, as its figure follows a type or a number, has none, which would
        // describe its reader without being it: the test codec compares its octets with
        // its figure (`the_values_read_by_hand_have_the_places_of_their_figures`). A grouped
        // IE and an IE kept as octets have no fields.
        let (fields, layout) = ie_type_layout(info.ie_type);
        let Some(layout) = layout else {
            if info.form != Form::Grouped && !fields.is_empty() {
                by_hand.push(info.clause);
            }
            continue;
        };
        let figure = places
            .get(info.clause)
            .map(Vec::as_slice)
            .unwrap_or_default();
        // Each field of bits
        let mut names: Vec<&str> = layout.bits.iter().map(|bits| bits.name).collect();
        names.dedup();
        for name in names {
            let crate_places: Vec<(String, u8, u8)> = layout
                .bits
                .iter()
                .filter(|bits| bits.name == name)
                .map(|bits| ((bits.octet + 5).to_string(), bits.bit, bits.width))
                .collect();
            // The cells of bits are in rows of one octet; a field of octets of the same name
            // is another.
            let in_figure: Vec<(String, u8, u8)> = figure
                .iter()
                .filter(|(octets, known, _, width)| {
                    key(known) == key(name) && (*width < 8 || octets_of_label(octets) == Some(1))
                })
                .map(|(octets, _, bit, width)| (octets.to_string(), *bit, *width))
                .collect();
            let in_table: Vec<(String, u8, u8)> = table_bits
                .get(info.clause)
                .into_iter()
                .flatten()
                .filter(|(_, _, known)| key(known) == key(name))
                .map(|(octet, bit, _)| (octet.to_string(), *bit, 1))
                .collect();
            let document = if in_figure.is_empty() {
                in_table
            } else {
                in_figure
            };
            checked += 1;
            if document.is_empty() {
                problems.push(format!(
                    "clause {} {}: {name:?} is in no cell of the figure, nor in a table of bits",
                    info.clause, info.name
                ));
            } else if document != crate_places {
                problems.push(format!("clause {} {}: {name:?} at (octet, bit, bits) {crate_places:?} in the crate, {document:?} in the document", info.clause, info.name));
            }
        }
        // Each field of octets: its cells narrower than an octet, its octets, and its order
        let mut last = 0;
        let mut covered: BTreeSet<(&str, &str)> = BTreeSet::new();
        for member in layout.head.iter().chain(layout.fields) {
            let wanted: Vec<&str> = mapped
                .get(&(info.clause, member.name))
                .cloned()
                .unwrap_or_else(|| vec![member.name]);
            // A cell of the field by its name, or the field itself in the low bits of its
            // octet, which no field of bits is
            let of_bits = |known: &str| layout.bits.iter().any(|bits| key(bits.name) == key(known));
            let narrow: Vec<&(&str, &str, u8, u8)> = figure
                .iter()
                .filter(|(_, known, _, width)| {
                    *width < 8
                        && !of_bits(known)
                        && wanted.iter().any(|name| key(known) == key(name))
                })
                .collect();
            let same = |cell: &NarrowCell, (_, known, bit, width): &(&str, &str, u8, u8)| {
                cell.name.is_none_or(|name| key(name) == key(known))
                    && (cell.bit, cell.width) == (*bit, *width)
            };
            for place in &narrow {
                checked += 1;
                covered.insert((place.0, place.1));
                if !member.cells.iter().any(|cell| same(cell, place)) {
                    problems.push(format!(
                        "clause {} {}: {:?} at octet {} of bit {} and {} bits is no cell of {:?}, whose cells are {:?}",
                        info.clause, info.name, place.1, place.0, place.2, place.3, member.name, member.cells
                    ));
                }
            }
            for cell in member.cells {
                if !narrow.iter().any(|place| same(cell, place)) {
                    problems.push(format!(
                        "clause {} {}: {:?} has the cell {cell:?}, which the figure does not",
                        info.clause, info.name, member.name
                    ));
                }
            }
            let Some(row) = figure.iter().position(|(_, known, _, width)| {
                *width == 8 && wanted.iter().any(|name| key(known) == key(name))
            }) else {
                continue;
            };
            checked += 1;
            if row < last {
                problems.push(format!(
                    "clause {} {}: {:?} comes before a field that the figure has before it",
                    info.clause, info.name, member.name
                ));
            }
            last = row;
            let (label, _, _, width) = figure[row];
            if let (Some(octets), Some(rows), 8, true) = (
                member.octets,
                octets_of_label(label),
                width,
                wanted.len() == 1,
            ) && octets != rows
            {
                problems.push(format!(
                    "clause {} {}: {:?} has {octets} octets in the crate, and its row {label:?}",
                    info.clause, info.name, member.name
                ));
            }
        }
        // Each cell narrower than an octet: a field of bits, a spare one, or a cell of a
        // field of octets
        for (label, known, bit, width) in figure {
            let of_bits = layout.bits.iter().any(|bits| key(bits.name) == key(known));
            if *width < 8
                && !of_bits
                && !key(known).starts_with("spare")
                && !covered.contains(&(*label, *known))
            {
                problems.push(format!(
                    "clause {} {}: {known:?} at octet {label} of bit {bit} and {width} bits is no field of the crate",
                    info.clause, info.name
                ));
            }
        }
    }
    problems.extend(errata.unused(&["figure-octets"]));
    report(problems);
    assert!(checked > 800, "{checked} places checked");
    assert_eq!(by_hand, ["8.2.38", "8.2.43", "8.2.103", "8.2.104"]);
}

/// The conditions of the fields of clause 8.2: each sentence that makes a field there, or
/// not, as a flag is set or not (`conditions.tsv`) is a term of the condition of the
/// field in the crate, of the same sense: "If CH is set, the TEID shall not be present"
/// is `!ch` in the condition of TEID. A field that a sentence has "also present" where a
/// flag is set is one that another flag has there: the two flags are set together, which
/// a row of `flag-rules.tsv` of the clause, "also present", checks. A sentence whose flag
/// or field the crate does not have fails the test: one that names it otherwise than the
/// figure is an erratum (`sentence-flag`, `sentence-field`). The sentences of the flags of
/// the second figure of clause 8.2.5 are of the layout of a media identification, a part
/// of an SDF Filter. Those of the value of a field of bits are checked by value_conditions().
#[test]
fn figure_conditions() {
    let errata = Errata::new();
    // The clauses whose sentence of a field "also present" has its rule of flags
    let also: BTreeSet<&str> = records(include_str!("spec/flag-rules.tsv"))
        .into_iter()
        .filter(|cells| cells[2] == "also present" && !cells[3].starts_with("none: "))
        .map(|cells| cells[0])
        .collect();
    let mut sentences: BTreeMap<&str, Vec<(&str, &str, &str, &str)>> = BTreeMap::new();
    for cells in records(include_str!("spec/conditions.tsv")) {
        if cells[2].starts_with("is ") {
            continue;
        }
        sentences
            .entry(cells[0])
            .or_default()
            .push((cells[1], cells[2], cells[3], cells[4]));
    }
    let mut labels: BTreeMap<(&str, String), &str> = BTreeMap::new();
    for cells in records(include_str!("spec/figures.tsv")) {
        labels.insert((cells[0], key(cells[1])), cells[2]);
    }
    let mut mapped: BTreeMap<&str, Vec<(&str, Vec<&str>)>> = BTreeMap::new();
    for cells in records(include_str!("spec/fields.tsv")) {
        mapped
            .entry(cells[0])
            .or_default()
            .push((cells[1], cells[2].split(" | ").collect()));
    }
    let mut problems = Vec::new();
    let mut checked = 0;
    let mut clauses: BTreeSet<&str> = sentences.keys().copied().collect();
    for info in IE_TYPES {
        let Some(layout) = ie_type_layout(info.ie_type).1 else {
            continue;
        };
        clauses.remove(info.clause);
        for (flag, set, field, there) in sentences.get(info.clause).into_iter().flatten() {
            let flag = errata.apply("sentence-flag", info.clause, flag);
            let field = errata.apply("sentence-field", info.clause, field);
            let (flag, field) = (&flag, &field);
            // The layout of the sentence: that of the IE, or that of a part of it, of the
            // second figure of its clause
            let part = (info.clause == "8.2.5")
                .then_some(MediaIdentification::LAYOUT)
                .flatten();
            let has = |layout: &&Layout| layout.bits.iter().any(|bits| key(bits.name) == key(flag));
            let Some(layout) = [Some(layout), part].into_iter().flatten().find(has) else {
                problems.push(format!(
                    "clause {} {}: {flag:?}, which a sentence has {set}, is no flag of the crate",
                    info.clause, info.name
                ));
                continue;
            };
            let bits = layout.bits.iter().find(|bits| key(bits.name) == key(flag));
            let bits = bits.expect("a flag of the layout");
            // The field by its name, by the name in brackets of its octets, by the label of
            // its octets, or by a name of the figure that it stands for
            let named = field
                .split_once('(')
                .and_then(|(_, rest)| rest.strip_suffix(')'))
                .unwrap_or(field);
            let label = field
                .strip_prefix("Octets ")
                .or_else(|| field.strip_prefix("Octet "))
                .map(|label| key(label.trim_matches('"')));
            let by_label = label.and_then(|label| labels.get(&(info.clause, label)).copied());
            let member = layout.fields.iter().find(|member| {
                let names = mapped
                    .get(info.clause)
                    .into_iter()
                    .flatten()
                    .find(|(name, _)| *name == member.name)
                    .map(|(_, names)| names.clone())
                    .unwrap_or_default();
                [field, named, by_label.unwrap_or("\0")].iter().any(|name| {
                    key(member.name) == key(name)
                        || names.iter().any(|known| key(known) == key(name))
                })
            });
            let Some(member) = member else {
                problems.push(format!(
                    "clause {} {}: {field:?}, which a sentence has {there} where {flag} is {set}, is no field of the crate",
                    info.clause, info.name
                ));
                continue;
            };
            if *there == "also present" {
                checked += 1;
                if !also.contains(info.clause) {
                    problems.push(format!("clause {} {}: {:?} is also there where {flag} is {set}, and no row of flag-rules.tsv has the rule of the two flags", info.clause, info.name, member.name));
                }
                continue;
            }
            let positive = (*set == "set") == (*there == "present");
            let term = if positive {
                bits.ident.to_string()
            } else {
                format!("!{}", bits.ident)
            };
            let terms: Vec<String> = member
                .condition
                .replace(' ', "")
                .split(['&', '|', '(', ')'])
                .filter(|term| !term.is_empty())
                .map(String::from)
                .collect();
            checked += 1;
            let sense = errata.apply(
                "condition",
                &format!("{}/{}", info.clause, member.name),
                &term,
            );
            if !terms.iter().any(|known| *known == sense) {
                problems.push(format!("clause {} {}: {:?} is there `if {}`, and the document has it {there} where {flag} is {set}", info.clause, info.name, member.name, member.condition));
            }
        }
    }
    for clause in clauses {
        problems.push(format!(
            "clause {clause}: sentences of conditions, and no layout of the crate to check them with"
        ));
    }
    problems.extend(errata.unused(&["condition", "sentence-flag", "sentence-field"]));
    report(problems);
    assert_eq!(checked, 218, "conditions checked");
}

/// The values of a field of bits where a field is there, and those where it is absent.
type Presences = (BTreeSet<u32>, BTreeSet<u32>);

/// The conditions of the fields of clause 8.2 on the value of a field of bits: each
/// sentence that makes a field there, or not, as that field has values that it names
/// (`conditions.tsv`, "is" and the names of the values) is what the reader of the crate
/// does, for each value of the field of bits, of octets that hold it and zeros after it.
/// A field that a sentence has absent for some values is there for the others, as its
/// figure has it; one that sentences have present for some values alone is absent for
/// the others, as a field present "if" a flag is set is absent where it is not: "The
/// Reporting Time Info field shall be present if the Reporting Urgency indicates the event
/// report is delay tolerant". A field or a value that the sentence names otherwise than
/// the crate is an erratum (`condition-field`, `condition-value`), and so is a relation that
/// the clause says in no such sentence (`condition-row`).
#[test]
fn value_conditions() {
    let errata = Errata::new();
    let mut rows: Vec<(&str, &str, &str, &str, &str)> =
        records(include_str!("spec/conditions.tsv"))
            .into_iter()
            .filter_map(|cells| {
                let values = cells[2].strip_prefix("is ")?;
                Some((cells[0], cells[1], values, cells[3], cells[4]))
            })
            .collect();
    for (clause, row) in errata.of("condition-row") {
        let cells: Vec<&str> = row.split(" ; ").collect();
        let [cell, values, field, there] = cells[..] else {
            panic!("condition-row {clause}: {row:?} is not of four cells");
        };
        rows.push((
            clause,
            cell,
            values.strip_prefix("is ").unwrap(),
            field,
            there,
        ));
    }
    let mut names: BTreeMap<(&str, String), Vec<(u32, &str)>> = BTreeMap::new();
    for cells in records(include_str!("spec/value-tables.tsv")) {
        let clause = cells[0]
            .rsplit_once('-')
            .map_or(cells[0], |(clause, _)| clause);
        if let Ok(value) = cells[2].parse() {
            names
                .entry((clause, key(cells[1])))
                .or_default()
                .push((value, cells[3]));
        }
    }
    let mut problems = Vec::new();
    // The values of each field that the sentences have it there, and absent
    let mut fields: BTreeMap<(&str, &str, &str), Presences> = BTreeMap::new();
    for (clause, cell, values, field, there) in &rows {
        let field = errata.apply("condition-field", clause, field);
        let Some(table) = names.get(&(*clause, key(cell))) else {
            problems.push(format!(
                "clause {clause}: no table of the values of {cell:?}"
            ));
            continue;
        };
        let entry = fields.entry((*clause, *cell, field)).or_default();
        for name in values.split(" | ") {
            let name = errata.apply("condition-value", &format!("{clause}/{cell}"), name);
            let value = table.iter().find(|(_, known)| key(known) == key(name));
            let Some((value, _)) = value else {
                let problem = format!("clause {clause}: {name:?} is no value of {cell:?}");
                problems.push(problem);
                continue;
            };
            match *there {
                "present" => entry.0.insert(*value),
                _ => entry.1.insert(*value),
            };
        }
    }
    for ((clause, cell, field), (present, absent)) in &fields {
        let Some(info) = IE_TYPES.iter().find(|info| info.clause == *clause) else {
            problems.push(format!("clause {clause}: no IE type"));
            continue;
        };
        let Some(layout) = ie_type_layout(info.ie_type).1 else {
            problems.push(format!("clause {clause}: no layout"));
            continue;
        };
        let Some(bits) = layout.bits.iter().find(|bits| key(bits.name) == key(cell)) else {
            problems.push(format!(
                "clause {clause}: {cell:?} is no field of bits of the crate"
            ));
            continue;
        };
        if !layout
            .fields
            .iter()
            .any(|member| key(member.name) == key(field))
        {
            problems.push(format!(
                "clause {clause}: {field:?} is no field of the crate"
            ));
            continue;
        }
        if !present.is_disjoint(absent) {
            problems.push(format!(
                "clause {clause}: {field:?} is there and absent where {cell} is {:?}",
                present.intersection(absent).collect::<Vec<_>>()
            ));
        }
        for value in 0..1u32 << bits.width {
            let expected = match absent.is_empty() {
                true => present.contains(&value),
                false => !absent.contains(&value),
            };
            let mut octets = vec![0u8; bits.octet + 1 + 64];
            octets[bits.octet] = (value << (bits.bit - 1)) as u8;
            let read = (layout.read)(&octets);
            let there = read
                .as_ref()
                .map(|read| read.iter().any(|name| key(name) == key(field)));
            let word = |there| if there { "there" } else { "absent" };
            if there != Some(expected) {
                let read = there.map_or("not read", word);
                problems.push(format!(
                    "clause {clause} {}: {field:?} is {read} where {cell} is {value}, and the document has it {}",
                    info.name,
                    word(expected)
                ));
            }
        }
    }
    problems.extend(errata.unused(&["condition-field", "condition-value"]));
    report(problems);
    assert!(fields.len() >= 4, "{} fields checked", fields.len());
}

/// The errata that no fixture holds as the document has them, each checked for what it
/// says: the table of a caption is found, the figures of the clauses of a heading without
/// its style are found, and the row whose comment names another table is of the table
/// that the erratum gives.
#[test]
fn notes() {
    let mut problems = Vec::new();
    let tables: BTreeSet<&str> = records(include_str!("spec/tables.tsv"))
        .into_iter()
        .filter(|cells| cells[0] == "table")
        .map(|cells| cells[1])
        .collect();
    let figures: BTreeSet<&str> = records(include_str!("spec/layouts.tsv"))
        .into_iter()
        .map(|cells| cells[0])
        .collect();
    let mut checked = 0;
    for cells in records(include_str!("spec/errata.tsv")) {
        let (name, kind, at, crate_has) = (cells[0], cells[1], cells[2], cells[4]);
        match kind {
            "table-caption" => {
                if !tables.contains(at) {
                    problems.push(format!("erratum {name}: no table {at} in the fixtures"));
                }
            }
            "heading" => {
                for clause in at.split_whitespace() {
                    if !figures.contains(clause) {
                        problems.push(format!(
                            "erratum {name}: no figure of clause {clause} in the fixtures"
                        ));
                    }
                }
            }
            "row-table" => {
                let (table, row) = at.split_once('/').unwrap();
                let rows = MESSAGE_TYPES
                    .iter()
                    .map(|info| info.table)
                    .find(|known| number(known) == table)
                    .map_or(&[][..], |known| known.rows);
                let of = rows
                    .iter()
                    .find(|known| known.name == row)
                    .and_then(|known| ie_type_info(known.ie_type))
                    .map(|info| info.clause);
                if of != Some(crate_has) {
                    problems.push(format!(
                        "erratum {name}: the row {row} of Table {table} is of {of:?} in the crate"
                    ));
                }
            }
            _ => continue,
        }
        checked += 1;
    }
    assert_eq!(checked, 4);
    report(problems);
}
