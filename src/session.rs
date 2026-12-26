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

//! The state of a session that [`Message::check_with`] compares its messages with.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use crate::check::{Deviation, DeviationKind};
use crate::enums::CauseValue;
use crate::ie::IeType;
use crate::message::{Body, Message};
use crate::table::{Scope, entries, keeps, place};
use crate::{CreatePdr, FailedRuleId, OwnedFailedRuleId, Pdi, RuleIdType, UpdatePdr};

/// The kinds of rules and other objects that a session creates by ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Pdr,
    Far,
    Urr,
    Qer,
    Bar,
    TrafficEndpoint,
    Mar,
    Srr,
}

impl Kind {
    /// The row of its ID in the table of its rule.
    fn id_row(self) -> &'static str {
        match self {
            Self::Pdr => "PDR ID",
            Self::Far => "FAR ID",
            Self::Urr => "URR ID",
            Self::Qer => "QER ID",
            Self::Bar => "BAR ID",
            Self::TrafficEndpoint => "Traffic Endpoint ID",
            Self::Mar => "MAR ID",
            Self::Srr => "SRR ID",
        }
    }

    /// The Failed Rule ID of the rule `id`. A traffic endpoint is no rule, and has none.
    fn failed(self, id: u32) -> Option<OwnedFailedRuleId> {
        Some(match self {
            Self::Pdr => FailedRuleId::pdr(id as u16),
            Self::Far => FailedRuleId::far(id),
            Self::Urr => FailedRuleId::urr(id),
            Self::Qer => FailedRuleId::qer(id),
            Self::Bar => FailedRuleId::bar(id as u8),
            Self::Mar => FailedRuleId::mar(id as u16),
            Self::Srr => FailedRuleId::srr(id as u8),
            Self::TrafficEndpoint => return None,
        })
    }

    /// Whether `id` is a predefined rule (§8.2.54, §8.2.74, §8.2.75): the UP function is
    /// configured with it, so a session does not create it.
    fn predefined(self, id: u32) -> bool {
        matches!(self, Self::Far | Self::Urr | Self::Qer) && id & 0x8000_0000 != 0
    }
}

/// The rules of one session, for [`Message::check_with`].
///
/// Call [`apply`](Self::apply) with every request of the session and its response, in the order of
/// the responses.
///
/// ```
/// use oxirush_pfcp::*;
///
/// // The session has no FAR 7, so a request cannot remove it
/// let modification = SessionModificationRequest::default()
///     .with_remove_far(RemoveFar::new(FarId::new(7)));
/// let request = Message::session(0x2001, 8, modification);
///
/// let rules = SessionRules::new();
/// let found = request.check_with(Interfaces::N4, &Known::default().with_session(&rules));
/// assert_eq!(found[0].path, "/pfcp/Remove FAR/0/FAR ID");
/// assert_eq!(found[0].clause, "Table 7.5.4.7-1");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRules {
    /// The rules and traffic endpoints of the session, by kind and ID.
    rules: BTreeSet<(Kind, u32)>,
    /// The IDs of the SDF Filters that the PDRs define, with the PDR ID of each.
    filters: BTreeMap<u32, u16>,
    /// The traffic endpoints that each PDR refers to. A PDR without one is not in the map.
    pdr_endpoints: BTreeMap<u16, Vec<u8>>,
    /// The traffic endpoints that have QFIs.
    with_qfis: BTreeSet<u8>,
    /// Whether the establishment set BII in its Create Bridge/Router Info.
    bridge: bool,
}

/// The path of a value below `/pfcp`, which is written out only for a deviation.
#[derive(Clone, Copy)]
struct At {
    /// The names down to the value, with the position in a list. The SDF Filter ID in the
    /// PDI of a PDR has the most.
    steps: [(&'static str, Option<usize>); 4],
    depth: usize,
}

impl At {
    const PFCP: Self = Self {
        steps: [("", None); 4],
        depth: 0,
    };

    fn step(mut self, name: &'static str, position: Option<usize>) -> Self {
        self.steps[self.depth] = (name, position);
        self.depth += 1;
        self
    }

    /// The entry at `position` of the row `name`.
    fn entry(self, name: &'static str, position: usize) -> Self {
        self.step(name, Some(position))
    }

    /// The value of the row `name` of `scope`, which is no list.
    ///
    /// It has a position if `scope` keeps another IE of the row as octets.
    fn row<'s, S: Scope<'s>, T: IeType>(
        self,
        scope: &S,
        name: &'static str,
        _value: Option<&T>,
    ) -> Self {
        let kept = keeps(scope, T::IE_TYPE);
        self.step(name, kept.then(|| place(scope, T::IE_TYPE, 0)))
    }
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "/pfcp")?;
        for (name, position) in &self.steps[..self.depth] {
            write!(f, "/{name}")?;
            if let Some(position) = position {
                write!(f, "/{position}")?;
            }
        }
        Ok(())
    }
}

/// One rule of a request that creates, updates, removes or queries it.
struct Op {
    kind: Kind,
    id: u32,
    change: Change,
    /// The path of its ID, and the clause of its table.
    at: At,
    clause: &'static str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Create,
    Update,
    Remove,
    /// Asks for a report of the rule, and does not change it.
    Query,
}

/// The ID of a rule of the request, if the rule has it.
type Owner = (Kind, Option<u32>);

/// An ID that a rule of the request refers to.
struct Ref {
    of: Owner,
    kind: Kind,
    id: u32,
    at: At,
    clause: &'static str,
}

/// The IDs that a created or updated PDI sets.
struct PdiIds {
    pdr: u16,
    /// The IDs of the SDF Filters that it defines, with the path of each.
    filters: Vec<(u32, At)>,
    endpoints: Vec<u8>,
}

/// What a request does to the session.
#[derive(Default)]
struct Request {
    ops: Vec<Op>,
    refs: Vec<Ref>,
    /// The PDIs of the PDRs that the request creates or updates.
    pdis: Vec<PdiIds>,
    /// The traffic endpoints that the request creates or updates, and whether they have
    /// QFIs.
    qfis: Vec<(u8, bool)>,
    /// The PDIs that have QFIs and name traffic endpoints: the traffic endpoint IDs, and
    /// the path of the PDI.
    pdi_qfis: Vec<(Vec<u8>, At)>,
    bridge: bool,
}

impl Request {
    fn op(&mut self, kind: Kind, id: Option<u32>, change: Change, at: At, clause: &'static str) {
        if let Some(id) = id {
            self.ops.push(Op {
                kind,
                id,
                change,
                at,
                clause,
            });
        }
    }

    fn reference(&mut self, of: Owner, kind: Kind, id: u32, at: At, clause: &'static str) {
        if !kind.predefined(id) {
            self.refs.push(Ref {
                of,
                kind,
                id,
                at,
                clause,
            });
        }
    }

    /// Adds the SDF Filter IDs, the Traffic Endpoint IDs and the QFIs of the PDI of PDR `pdr`,
    /// at `at`.
    fn pdi(&mut self, pdr: Option<u16>, pdi: &Pdi, at: At) {
        let clause = Pdi::table().id;
        let of = (Kind::Pdr, pdr.map(u32::from));
        for (nth, endpoint) in entries(pdi, &pdi.traffic_endpoint_id) {
            let here = at.entry("Traffic Endpoint ID", nth);
            let id = endpoint.value.into();
            self.reference(of, Kind::TrafficEndpoint, id, here, clause);
        }
        let endpoints: Vec<u8> = pdi.traffic_endpoint_id.iter().map(|id| id.value).collect();
        if !pdi.qfi.is_empty() && !endpoints.is_empty() {
            self.pdi_qfis.push((endpoints.clone(), at));
        }
        let ids = entries(pdi, &pdi.sdf_filter).filter_map(|(nth, filter)| {
            // One with only its ID names the filter that another PDR defines (§5.2.1A.3)
            let defines = filter.fd || filter.ttc || filter.spi || filter.fl || filter.smmii;
            let id = filter.sdf_filter_id.filter(|_| defines)?;
            Some((id, at.entry("SDF Filter", nth).step("SDF Filter ID", None)))
        });
        if let Some(pdr) = pdr {
            let filters = ids.collect();
            self.pdis.push(PdiIds {
                pdr,
                filters,
                endpoints,
            });
        }
    }

    fn create_pdr(&mut self, nth: usize, pdr: &CreatePdr) {
        let at = At::PFCP.entry("Create PDR", nth);
        let id = pdr.pdr_id.as_ref().map(|id| id.value);
        self.op(
            Kind::Pdr,
            id.map(u32::from),
            Change::Create,
            at.row(pdr, "PDR ID", pdr.pdr_id.as_ref()),
            "5.2.1",
        );
        let of = (Kind::Pdr, id.map(u32::from));
        self.rule_refs(of, pdr, at, pdr.far_id.as_ref(), &pdr.urr_id, &pdr.qer_id);
        if let Some(mar) = &pdr.mar_id {
            let here = at.row(pdr, "MAR ID", Some(mar));
            let clause = CreatePdr::table().id;
            self.reference(of, Kind::Mar, mar.value.into(), here, clause);
        }
        if let Some(pdi) = &pdr.pdi {
            self.pdi(id, pdi, at.row(pdr, "PDI", Some(pdi)));
        }
    }

    fn update_pdr(&mut self, nth: usize, pdr: &UpdatePdr) {
        let at = At::PFCP.entry("Update PDR", nth);
        let id = pdr.pdr_id.as_ref().map(|id| id.value);
        self.op(
            Kind::Pdr,
            id.map(u32::from),
            Change::Update,
            at.row(pdr, "PDR ID", pdr.pdr_id.as_ref()),
            UpdatePdr::table().id,
        );
        let of = (Kind::Pdr, id.map(u32::from));
        self.rule_refs(of, pdr, at, pdr.far_id.as_ref(), &pdr.urr_id, &pdr.qer_id);
        if let Some(pdi) = pdr.pdi.as_deref() {
            self.pdi(id, pdi, at.row(pdr, "PDI", Some(pdi)));
        }
    }

    /// The FAR ID, the URR IDs and the QER IDs of the PDR `pdr`, at `at`.
    fn rule_refs<'s, S: Scope<'s>>(
        &mut self,
        of: Owner,
        pdr: &S,
        at: At,
        far: Option<&crate::FarId>,
        urrs: &[crate::UrrId],
        qers: &[crate::QerId],
    ) {
        let clause = S::TABLE.id;
        if let Some(far) = far {
            let here = at.row(pdr, "FAR ID", Some(far));
            self.reference(of, Kind::Far, far.value, here, clause);
        }
        for (nth, urr) in entries(pdr, urrs) {
            self.reference(of, Kind::Urr, urr.value, at.entry("URR ID", nth), clause);
        }
        for (nth, qer) in entries(pdr, qers) {
            self.reference(of, Kind::Qer, qer.value, at.entry("QER ID", nth), clause);
        }
    }
}

/// Collects what a Session Establishment or Modification Request does to the session.
fn request_of(body: &Body) -> Option<Request> {
    let mut request = Request::default();
    // The rules of a list of `$list`, of `$kind`, by the ID field `$id`
    macro_rules! ops {
        ($body:ident, $change:expr, $( $list:ident $row:literal $kind:ident $id:ident ),* $(,)?) => {$(
            for (nth, rule) in entries(&**$body, &$body.$list) {
                let at = At::PFCP.entry($row, nth);
                let at = at.row(rule, Kind::$kind.id_row(), rule.$id.as_ref());
                let id = rule.$id.as_ref().map(|id| u32::from(id.value));
                let clause = match $change {
                    Change::Create => "5.2.1",
                    _ => rule_table(rule),
                };
                request.op(Kind::$kind, id, $change, at, clause);
            }
        )*};
    }
    macro_rules! bar {
        ($body:ident, $field:ident, $row:literal, $change:expr) => {
            if let Some(rule) = $body.$field.as_deref() {
                let id = rule.bar_id.as_ref().map(|id| u32::from(id.value));
                let at = At::PFCP.row(&**$body, $row, Some(rule));
                let at = at.row(rule, "BAR ID", rule.bar_id.as_ref());
                let clause = match $change {
                    Change::Create => "5.2.1",
                    _ => rule_table(rule),
                };
                request.op(Kind::Bar, id, $change, at, clause);
            }
        };
    }
    // Adds the FAR ID and the URR IDs of each access of a list of MARs
    macro_rules! mars {
        ($body:ident, $list:ident $mar:literal, $( $access:ident $row:literal ),* $(,)?) => {
            for (nth, mar) in entries(&**$body, &$body.$list) {
                let of = (Kind::Mar, mar.mar_id.as_ref().map(|id| id.value.into()));
                $(
                if let Some(access) = mar.$access.as_deref() {
                    let at = At::PFCP.entry($mar, nth).row(mar, $row, Some(access));
                    let clause = rule_table(access);
                    if let Some(far) = &access.far_id {
                        let here = at.row(access, "FAR ID", Some(far));
                        request.reference(of, Kind::Far, far.value, here, clause);
                    }
                    for (inner, urr) in entries(access, &access.urr_id) {
                        let here = at.entry("URR ID", inner);
                        request.reference(of, Kind::Urr, urr.value, here, clause);
                    }
                }
                )*
            }
        };
    }
    match body {
        Body::SessionEstablishmentRequest(body) => {
            for (nth, pdr) in entries(&**body, &body.create_pdr) {
                request.create_pdr(nth, pdr);
            }
            ops!(body, Change::Create,
                create_far "Create FAR" Far far_id, create_urr "Create URR" Urr urr_id,
                create_qer "Create QER" Qer qer_id, create_traffic_endpoint "Create Traffic Endpoint" TrafficEndpoint traffic_endpoint_id,
                create_mar "Create MAR" Mar mar_id, create_srr "Create SRR" Srr srr_id,
            );
            bar!(body, create_bar, "Create BAR", Change::Create);
            request.bridge = body
                .create_bridge_router_info
                .as_ref()
                .is_some_and(|info| info.bii);
            far_refs(
                &mut request,
                entries(&**body, &body.create_far),
                "Create FAR",
            );
            urr_refs(
                &mut request,
                entries(&**body, &body.create_urr),
                "Create URR",
            );
            mars!(body, create_mar "Create MAR",
                n3gpp_access_forwarding_action_information "3GPP Access Forwarding Action Information",
                non_3gpp_access_forwarding_action_information "Non-3GPP Access Forwarding Action Information",
            );
            endpoints(
                &mut request,
                body.create_traffic_endpoint
                    .iter()
                    .map(|e| (&e.traffic_endpoint_id, !e.qfi.is_empty())),
            );
        }
        Body::SessionModificationRequest(body) => {
            for (nth, pdr) in entries(&**body, &body.create_pdr) {
                request.create_pdr(nth, pdr);
            }
            for (nth, pdr) in entries(&**body, &body.update_pdr) {
                request.update_pdr(nth, pdr);
            }
            ops!(body, Change::Create,
                create_far "Create FAR" Far far_id, create_urr "Create URR" Urr urr_id,
                create_qer "Create QER" Qer qer_id, create_traffic_endpoint "Create Traffic Endpoint" TrafficEndpoint traffic_endpoint_id,
                create_mar "Create MAR" Mar mar_id, create_srr "Create SRR" Srr srr_id,
            );
            ops!(body, Change::Update,
                update_far "Update FAR" Far far_id, update_urr "Update URR" Urr urr_id,
                update_qer "Update QER" Qer qer_id, update_traffic_endpoint "Update Traffic Endpoint" TrafficEndpoint traffic_endpoint_id,
                update_mar "Update MAR" Mar mar_id, update_srr "Update SRR" Srr srr_id,
            );
            ops!(body, Change::Remove,
                remove_pdr "Remove PDR" Pdr pdr_id, remove_far "Remove FAR" Far far_id,
                remove_urr "Remove URR" Urr urr_id, remove_qer "Remove QER" Qer qer_id,
                remove_traffic_endpoint "Remove Traffic Endpoint" TrafficEndpoint traffic_endpoint_id,
                remove_mar "Remove MAR" Mar mar_id, remove_srr "Remove SRR" Srr srr_id,
            );
            ops!(body, Change::Query,
                query_urr "Query URR" Urr urr_id, query_packet_rate_status "Query Packet Rate Status" Qer qer_id,
            );
            bar!(body, create_bar, "Create BAR", Change::Create);
            bar!(body, update_bar, "Update BAR", Change::Update);
            bar!(body, remove_bar, "Remove BAR", Change::Remove);
            far_refs(
                &mut request,
                entries(&**body, &body.create_far),
                "Create FAR",
            );
            far_refs(
                &mut request,
                entries(&**body, &body.update_far),
                "Update FAR",
            );
            urr_refs(
                &mut request,
                entries(&**body, &body.create_urr),
                "Create URR",
            );
            urr_refs(
                &mut request,
                entries(&**body, &body.update_urr),
                "Update URR",
            );
            mars!(body, create_mar "Create MAR",
                n3gpp_access_forwarding_action_information "3GPP Access Forwarding Action Information",
                non_3gpp_access_forwarding_action_information "Non-3GPP Access Forwarding Action Information",
            );
            mars!(body, update_mar "Update MAR",
                update_3gpp_access_forwarding_action_information "Update 3GPP Access Forwarding Action Information",
                update_non_3gpp_access_forwarding_action_information "Update Non-3GPP Access Forwarding Action Information",
                n3gpp_access_forwarding_action_information "3GPP Access Forwarding Action Information",
                non_3gpp_access_forwarding_action_information "Non-3GPP Access Forwarding Action Information",
            );
            endpoints(
                &mut request,
                body.create_traffic_endpoint
                    .iter()
                    .map(|e| (&e.traffic_endpoint_id, !e.qfi.is_empty())),
            );
            // An update without a QFI changes none, and one of length 0 removes them (§5.6.3)
            endpoints(
                &mut request,
                body.update_traffic_endpoint
                    .iter()
                    .filter(|e| !e.qfi.is_empty() || e.has_null(crate::Qfi::IE_TYPE))
                    .map(|e| (&e.traffic_endpoint_id, !e.qfi.is_empty())),
            );
        }
        _ => return None,
    }
    Some(request)
}

/// The clause of the table of a rule's group.
fn rule_table<'t, T: crate::table::Scope<'t>>(_: &T) -> &'static str {
    T::TABLE.id
}

/// The BAR ID of each FAR of a list.
fn far_refs<'a, 's, T: FarLike + Scope<'s> + 'a>(
    request: &mut Request,
    fars: impl Iterator<Item = (usize, &'a T)>,
    row: &'static str,
) {
    for (nth, far) in fars {
        if let Some(bar) = far.bar() {
            let at = At::PFCP.entry(row, nth);
            let at = at.row(far, "BAR ID", Some(bar));
            let of = (Kind::Far, far.id().map(|id| id.value));
            request.reference(of, Kind::Bar, bar.value.into(), at, T::TABLE.id);
        }
    }
}

/// The Linked URR IDs and the FAR ID for Quota Action of each URR of a list.
fn urr_refs<'a, 's, T: UrrLike + Scope<'s> + 'a>(
    request: &mut Request,
    urrs: impl Iterator<Item = (usize, &'a T)>,
    row: &'static str,
) {
    for (nth, urr) in urrs {
        let at = At::PFCP.entry(row, nth);
        let of = (Kind::Urr, urr.id().map(|id| id.value));
        for (inner, linked) in entries(urr, urr.linked()) {
            let here = at.entry("Linked URR ID", inner);
            request.reference(of, Kind::Urr, linked.value, here, T::TABLE.id);
        }
        if let Some(far) = urr.quota_far() {
            let here = at.row(urr, "FAR ID for Quota Action", Some(far));
            request.reference(of, Kind::Far, far.value, here, T::TABLE.id);
        }
    }
}

fn endpoints<'a>(
    request: &mut Request,
    endpoints: impl Iterator<Item = (&'a Option<crate::TrafficEndpointId>, bool)>,
) {
    for (id, qfis) in endpoints {
        if let Some(id) = id {
            request.qfis.push((id.value, qfis));
        }
    }
}

/// A Create FAR or an Update FAR.
trait FarLike {
    fn id(&self) -> Option<&crate::FarId>;
    fn bar(&self) -> Option<&crate::BarId>;
}

/// A Create URR or an Update URR.
trait UrrLike {
    fn id(&self) -> Option<&crate::UrrId>;
    fn linked(&self) -> &[crate::LinkedUrrId];
    fn quota_far(&self) -> Option<&crate::FarId>;
}

macro_rules! rule_like {
    ($($far:ident)*; $($urr:ident)*) => {
        $(impl FarLike for crate::$far<'_> {
            fn id(&self) -> Option<&crate::FarId> { self.far_id.as_ref() }
            fn bar(&self) -> Option<&crate::BarId> { self.bar_id.as_ref() }
        })*
        $(impl UrrLike for crate::$urr<'_> {
            fn id(&self) -> Option<&crate::UrrId> { self.urr_id.as_ref() }
            fn linked(&self) -> &[crate::LinkedUrrId] { &self.linked_urr_id }
            fn quota_far(&self) -> Option<&crate::FarId> { self.far_id_for_quota_action.as_ref() }
        })*
    };
}

rule_like!(CreateFar UpdateFar; CreateUrr UpdateUrr);

impl SessionRules {
    /// Creates the state of a session without rules.
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates the rules with a request that `response` accepted.
    ///
    /// Match the request and response first, then check both with [`Message::check_with`].
    /// This method checks the message types and Cause. It does not match the peer or sequence.
    ///
    /// A Session Establishment Request starts the state again, and a Session Modification Request
    /// changes it. Nothing changes for other messages, or if the response rejects the request.
    ///
    /// If the response has Partial Failure Information, the rules that it names are not changed, as
    /// the UP function did not create or change them (§5.2.9).
    ///
    /// A request must not change one rule more than once (§6.3.3.2). [`check`](Message::check)
    /// reports such a request. If it removes a rule and also creates or updates it, `apply` removes
    /// the rule. The specification does not say what happens then.
    pub fn apply(&mut self, request: &Message, response: &Message) {
        let accepted = response.body.cause().is_some_and(|cause| cause.accepts());
        let answers =
            request.body.message_type().checked_add(1) == Some(response.body.message_type());
        let Some(changes) = request_of(&request.body).filter(|_| accepted && answers) else {
            return;
        };
        if matches!(request.body, Body::SessionEstablishmentRequest(_)) {
            *self = Self {
                bridge: changes.bridge,
                ..Self::default()
            };
        }
        let failed = failed_rules(&response.body);
        let mut removed_endpoints = BTreeSet::new();
        for op in &changes.ops {
            if failed.contains(&(op.kind, op.id)) {
                continue;
            }
            match op.change {
                Change::Create | Change::Update => {
                    self.rules.insert((op.kind, op.id));
                }
                Change::Remove => {
                    self.rules.remove(&(op.kind, op.id));
                    if op.kind == Kind::TrafficEndpoint {
                        self.with_qfis.remove(&(op.id as u8));
                        removed_endpoints.insert(op.id as u8);
                    }
                }
                Change::Query => {}
            }
        }
        // A new PDI replaces the IDs of the old one
        let pdis: BTreeMap<u16, &PdiIds> = changes
            .pdis
            .iter()
            .filter(|pdi| !failed.contains(&(Kind::Pdr, u32::from(pdi.pdr))))
            .map(|pdi| (pdi.pdr, pdi))
            .collect();
        for (pdr, pdi) in &pdis {
            if pdi.endpoints.is_empty() {
                self.pdr_endpoints.remove(pdr);
            } else {
                self.pdr_endpoints.insert(*pdr, pdi.endpoints.clone());
            }
        }
        // "All the PDRs that refer to the removed Traffic Endpoint shall be deleted" (Table
        // 7.5.4.1-1)
        if !removed_endpoints.is_empty() {
            for (pdr, endpoints) in &self.pdr_endpoints {
                if endpoints.iter().any(|id| removed_endpoints.contains(id)) {
                    self.rules.remove(&(Kind::Pdr, u32::from(*pdr)));
                }
            }
        }
        let rules = &self.rules;
        let there = |pdr: u16| rules.contains(&(Kind::Pdr, u32::from(pdr)));
        self.pdr_endpoints.retain(|pdr, _| there(*pdr));
        self.filters
            .retain(|_, pdr| there(*pdr) && !pdis.contains_key(pdr));
        for (pdr, pdi) in pdis {
            if there(pdr) {
                self.filters
                    .extend(pdi.filters.iter().map(|(id, _)| (*id, pdr)));
            }
        }
        for (endpoint, qfis) in &changes.qfis {
            match *qfis && self.has(Kind::TrafficEndpoint, u32::from(*endpoint)) {
                true => self.with_qfis.insert(*endpoint),
                false => self.with_qfis.remove(endpoint),
            };
        }
    }

    fn has(&self, kind: Kind, id: u32) -> bool {
        self.rules.contains(&(kind, id))
    }
}

/// The rules that a response says failed, by its Partial Failure Information (§5.2.9).
fn failed_rules(response: &Body) -> BTreeSet<(Kind, u32)> {
    let failures = match response {
        Body::SessionEstablishmentResponse(body) => &body.partial_failure_information,
        Body::SessionModificationResponse(body) => &body.partial_failure_information,
        _ => return BTreeSet::new(),
    };
    let ids = failures
        .iter()
        .filter_map(|failure| failure.failed_rule_id.as_ref());
    ids.map(|failed| {
        let kind = match failed.rule_id_type.effective() {
            RuleIdType::Pdr => Kind::Pdr,
            RuleIdType::Qer => Kind::Qer,
            RuleIdType::Urr => Kind::Urr,
            RuleIdType::Bar => Kind::Bar,
            RuleIdType::Mar => Kind::Mar,
            RuleIdType::Srr => Kind::Srr,
            // Every other value is read as a FAR (Table 8.2.80-1).
            _ => Kind::Far,
        };
        (kind, failed.id())
    })
    .collect()
}

/// Reports what `message` breaks of the state of its session.
pub(crate) fn check(
    message: &Message,
    rules: &SessionRules,
    request: Option<&Message>,
    found: &mut Vec<Deviation>,
) {
    use DeviationKind::Rule;
    if let Some(changes) = request_of(&message.body) {
        // Sorted, for a binary search
        let rules_that = |change: Change| {
            let ops = changes.ops.iter().filter(|op| op.change == change);
            let mut rules: Vec<(Kind, u32)> = ops.map(|op| (op.kind, op.id)).collect();
            rules.sort_unstable();
            rules
        };
        let (created, removed) = (rules_that(Change::Create), rules_that(Change::Remove));
        let created = |rule: (Kind, u32)| created.binary_search(&rule).is_ok();
        let removed = |rule: (Kind, u32)| removed.binary_search(&rule).is_ok();
        for op in &changes.ops {
            let (broken, text) = match op.change {
                Change::Create => (rules.has(op.kind, op.id), existing(op.kind)),
                Change::Update | Change::Remove => (!rules.has(op.kind, op.id), missing(op.kind)),
                Change::Query => {
                    let there = rules.has(op.kind, op.id) || created((op.kind, op.id));
                    (!there, missing(op.kind))
                }
            };
            if broken && !op.kind.predefined(op.id) {
                let failed = op.kind.failed(op.id);
                let endpoint = failed.is_none();
                let mut deviation = Deviation::of_rule(op.at, op.clause, Rule(text), failed);
                if endpoint {
                    // A mandatory IE that "carries an invalid or unexpected value" (Table
                    // 8.2.1-1), as the answer cannot name a traffic endpoint as a rule.
                    deviation.cause = Some(CauseValue::MandatoryIeIncorrect);
                    deviation.ie_type = Some(crate::TrafficEndpointId::IE_TYPE);
                }
                found.push(deviation);
            }
        }
        // An ID refers to a rule of the session that the message does not remove, or to
        // one that the message creates.
        for reference in &changes.refs {
            let (kind, id) = (reference.kind, reference.id);
            let stays = rules.has(kind, id) && !removed((kind, id));
            if !stays && !created((kind, id)) {
                let (of, owner) = reference.of;
                found.push(Deviation::of_rule(
                    reference.at,
                    reference.clause,
                    Rule(refers_to_nothing(kind)),
                    owner.and_then(|id| of.failed(id)),
                ));
            }
        }
        // "It shall uniquely identify an SDF Filter among all the SDF Filters provisioned
        // for a given PFCP Session" (§8.2.5).
        let set: BTreeSet<u16> = changes.pdis.iter().map(|pdi| pdi.pdr).collect();
        // Whether the message removes a PDR, or a traffic endpoint of it
        let goes = |pdr: u16| {
            let endpoints = rules.pdr_endpoints.get(&pdr).into_iter().flatten();
            let mut endpoints = endpoints.map(|id| (Kind::TrafficEndpoint, u32::from(*id)));
            removed((Kind::Pdr, u32::from(pdr))) || endpoints.any(removed)
        };
        // The first PDR of the message that defines each ID, and whether another does too.
        let mut first: BTreeMap<u32, (u16, bool)> = BTreeMap::new();
        for PdiIds { pdr, filters, .. } in &changes.pdis {
            for (id, at) in filters {
                let of = rules.filters.get(id);
                let earlier = of.is_some_and(|of| of != pdr && !set.contains(of) && !goes(*of));
                let (of, several) = first.entry(*id).or_insert((*pdr, false));
                let here = *of != *pdr || *several;
                *several = here;
                if earlier || here {
                    found.push(Deviation::of_rule(
                        at,
                        "8.2.5",
                        Rule("another PDR of the session defines this SDF Filter ID"),
                        Kind::Pdr.failed((*pdr).into()),
                    ));
                }
            }
        }
        // A PDI has no QFI when its traffic endpoint has QFIs (Table 7.5.2.2-2).
        let last: BTreeMap<u8, bool> = changes.qfis.iter().copied().collect();
        let of_message = changes.qfis.iter().filter(|(_, qfis)| *qfis);
        let of_message: BTreeSet<u8> = of_message.map(|(endpoint, _)| *endpoint).collect();
        for (endpoints, at) in &changes.pdi_qfis {
            let with_qfis = |id: &u8| match last.get(id) {
                Some(qfis) => *qfis,
                None => rules.with_qfis.contains(id),
            };
            // One that the message gives QFIs is told without the session.
            let in_message = |id: &u8| of_message.contains(id);
            if endpoints.iter().any(with_qfis) && !endpoints.iter().any(in_message) {
                let kind = DeviationKind::Excluded {
                    ie_type: crate::Qfi::IE_TYPE,
                };
                found.push(Deviation::new(at.step("QFI", None), Pdi::table().id, kind));
            }
        }
    }
    // "if the BII flag was set to 1 in the Create Bridge/Router Info IE ... Octets 5 and
    // 6 shall be set to all zeros" (§8.2.142): the path of each port that is wider.
    macro_rules! wide {
        ($body:ident) => {
            entries(&**$body, &$body.tsc_management_information)
                .filter_map(|(nth, tsc)| {
                    let port = tsc.nw_tt_port_number.as_ref()?;
                    let at = At::PFCP.entry("TSC Management Information", nth);
                    let wide = port.value > 0xffff;
                    wide.then(|| at.row(tsc, "NW-TT Port Number", Some(port)))
                })
                .collect()
        };
    }
    let wide: Vec<At> = match &message.body {
        _ if !rules.bridge => Vec::new(),
        Body::SessionModificationRequest(body) => wide!(body),
        Body::SessionModificationResponse(body) => wide!(body),
        Body::SessionReportRequest(body) => wide!(body),
        _ => Vec::new(),
    };
    for at in wide {
        let rule = Rule("the NW-TT Port Number of a bridge is more than 16 bits");
        let mut deviation = Deviation::new(at, "8.2.142", rule);
        if crate::message::is_request(message.body.message_type()) {
            deviation.cause = Some(CauseValue::MandatoryIeIncorrect);
            deviation.ie_type = Some(crate::NwTtPortNumber::IE_TYPE);
        }
        found.push(deviation);
    }
    // A usage report is for a URR of the session. A modification response may report on
    // a URR that its request removes or creates.
    macro_rules! reports {
        ($body:ident) => {
            entries(&**$body, &$body.usage_report)
                .filter_map(|(nth, report)| {
                    let urr = report.urr_id.as_ref()?;
                    let there = rules.has(Kind::Urr, urr.value) || Kind::Urr.predefined(urr.value);
                    let at = At::PFCP.entry("Usage Report", nth);
                    let at = at.row(report, "URR ID", Some(urr));
                    (!there).then_some((urr.value, at, rule_table(report)))
                })
                .collect()
        };
    }
    // The reports for no URR of the session: the URR ID of each, its path and its clause
    let reports: Vec<(u32, At, &'static str)> = match &message.body {
        Body::SessionModificationResponse(body) => reports!(body),
        Body::SessionDeletionResponse(body) => reports!(body),
        Body::SessionReportRequest(body) => reports!(body),
        _ => Vec::new(),
    };
    if reports.is_empty() {
        return;
    }
    let changes = request.and_then(|request| request_of(&request.body));
    let ops = changes.iter().flat_map(|changes| &changes.ops);
    let created: BTreeSet<u32> = ops
        .filter(|op| op.kind == Kind::Urr && op.change == Change::Create)
        .map(|op| op.id)
        .collect();
    for (_, at, clause) in reports
        .into_iter()
        .filter(|(urr, ..)| !created.contains(urr))
    {
        found.push(Deviation::new(
            at,
            clause,
            Rule("the usage report is for no URR of the session"),
        ));
    }
}

/// The texts of the deviations, one per kind, as a `Rule` holds a static text.
macro_rules! texts {
    ($fn:ident, $($kind:ident $text:literal),* $(,)?) => {
        fn $fn(kind: Kind) -> &'static str {
            match kind { $(Kind::$kind => $text,)* }
        }
    };
}

texts!(existing,
    Pdr "the session already has a PDR with this ID", Far "the session already has a FAR with this ID",
    Urr "the session already has a URR with this ID", Qer "the session already has a QER with this ID",
    Bar "the session already has a BAR with this ID", TrafficEndpoint "the session already has a Traffic Endpoint with this ID",
    Mar "the session already has a MAR with this ID", Srr "the session already has an SRR with this ID",
);
texts!(missing,
    Pdr "the session has no PDR with this ID", Far "the session has no FAR with this ID",
    Urr "the session has no URR with this ID", Qer "the session has no QER with this ID",
    Bar "the session has no BAR with this ID", TrafficEndpoint "the session has no Traffic Endpoint with this ID",
    Mar "the session has no MAR with this ID", Srr "the session has no SRR with this ID",
);
texts!(refers_to_nothing,
    Pdr "the ID refers to no PDR of the session", Far "the ID refers to no FAR of the session",
    Urr "the ID refers to no URR of the session", Qer "the ID refers to no QER of the session",
    Bar "the ID refers to no BAR of the session", TrafficEndpoint "the ID refers to no Traffic Endpoint of the session",
    Mar "the ID refers to no MAR of the session", Srr "the ID refers to no SRR of the session",
);
