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

//! The peers: their associations (§6.2.6 to §6.2.8), Recovery Time Stamps and heartbeats
//! (§6.2.2), and what they announce of their functions.

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::ops::RangeInclusive;
use core::time::Duration;

use super::state::{Recovery, Whole};
use super::*;

/// When each associated peer is due a heartbeat, and the peers by when.
#[derive(Debug, Default)]
pub(crate) struct Heartbeats {
    at: BTreeMap<SocketAddr, Duration>,
    due: BTreeSet<(Duration, SocketAddr)>,
}

impl Heartbeats {
    pub(crate) fn insert(&mut self, peer: SocketAddr, at: Duration) {
        if let Some(before) = self.at.insert(peer, at) {
            self.due.remove(&(before, peer));
        }
        self.due.insert((at, peer));
    }

    pub(crate) fn remove(&mut self, peer: &SocketAddr) {
        if let Some(before) = self.at.remove(peer) {
            self.due.remove(&(before, *peer));
        }
    }

    /// When the first is due.
    pub(crate) fn first(&self) -> Option<Duration> {
        self.due.first().map(|(at, _)| *at)
    }

    /// The peers due at `now`.
    pub(crate) fn due(&self, now: Duration) -> Vec<SocketAddr> {
        self.due
            .iter()
            .take_while(|(at, _)| *at <= now)
            .map(|(_, peer)| *peer)
            .collect()
    }
}

impl Node {
    /// The association of `peer` (§4.2.2): of its address, or of its address and port for
    /// a node without `request_port`.
    pub(super) fn association_of(&self, peer: SocketAddr) -> Option<&Association> {
        self.by_peer
            .get(&self.peer_key(peer))
            .and_then(|key| self.associations.get(key))
    }

    /// The association in place when a transaction starts.
    pub(super) fn owner(&self, peer: SocketAddr, kind: u8, local: Option<u64>) -> Option<u64> {
        if kind >= 52
            && let Some(session) = local.and_then(|local| self.sessions.get(&local))
        {
            return self.associations.get(&session.node).map(|a| a.mark);
        }
        self.association_of(peer).map(|a| a.mark)
    }

    /// A peer can complete the opposite setup while this one waits. They form one association.
    pub(super) fn crossed(&self, peer: SocketAddr, id: &NodeId, before: Option<u64>) -> bool {
        self.association_of(peer)
            .is_some_and(|a| Some(a.mark) != before && a.key == key_of(id))
    }

    /// Whether two addresses belong to one peer (§4.2.2).
    ///
    /// A peer has one IP address and any port. For a node without `request_port`, it also has one
    /// port.
    pub(super) fn same_peer(&self, one: SocketAddr, other: SocketAddr) -> bool {
        self.peer_key(one) == self.peer_key(other)
    }

    /// The address of a peer as [`same_peer`](Self::same_peer) tells them apart.
    pub(super) fn peer_key(&self, peer: SocketAddr) -> SocketAddr {
        peer_key(self.config.request_port, peer)
    }

    /// The addresses of the peer of `from` ([`same_peer`](Self::same_peer)): every port, or
    /// only its own for a node without `request_port`.
    pub(super) fn addresses_of(&self, from: SocketAddr) -> RangeInclusive<SocketAddr> {
        match self.config.request_port {
            Some(_) => SocketAddr::new(from.ip(), 0)..=SocketAddr::new(from.ip(), u16::MAX),
            None => from..=from,
        }
    }

    /// Where the requests of the node to the peer of `from` go: to port 8805 (§4.2.2),
    /// or to the port of `from` for a node without `request_port`.
    pub(super) fn request_address(&self, from: SocketAddr) -> SocketAddr {
        SocketAddr::new(from.ip(), self.config.request_port.unwrap_or(from.port()))
    }

    /// Whether a request counts against [`NodeConfig::strangers`]: it comes from a host without an
    /// association.
    ///
    /// A session request does not count if the host is the peer of the session, by its F-SEID
    /// (§7.2.2.4.1 NOTE) or because the session was adopted from it.
    pub(super) fn unassociated(
        &self,
        from: SocketAddr,
        message_type: u8,
        seid: Option<u64>,
    ) -> bool {
        let of_its_session = !is_node_related(message_type)
            && seid
                .and_then(|seid| self.sessions.resolve(seid))
                .and_then(|seid| self.sessions.get(&seid))
                .is_some_and(|session| self.same_peer(session.peer, from));
        self.association_of(from).is_none() && !of_its_session
    }

    /// Whether `from` may send the bundled messages `parts` (§6.5). `None` for a host without an
    /// association or a session.
    ///
    /// - With an association: whether both sides announced BUNDL.
    /// - For a session: the same of the association of the session. The host can be another SMF of
    ///   the set.
    /// - For an adopted session without an association: whether the node last announced BUNDL.
    pub(super) fn bundling_with(&self, from: SocketAddr, parts: &[&[u8]]) -> Option<bool> {
        let agreed =
            |association: &Association| association.own.bundl && association.set.features.bundl;
        if let Some(association) = self.association_of(from) {
            return Some(agreed(association));
        }
        let session = parts.iter().find_map(|part| {
            let (header, ..) = Header::decode(part)?;
            let local = self.sessions.resolve(header.seid?)?;
            self.sessions.get(&local)
        })?;
        match self.associations.get(&session.node) {
            Some(association) => Some(agreed(association)),
            None if session.adopted && self.same_peer(session.peer, from) => {
                Some(self.features.bundl)
            }
            None => None,
        }
    }

    /// The MPAS and BUNDL that a peer says of itself: in its CP Function Features
    /// (§8.2.58) to a UP function, and in its UP Function Features (§8.2.25) to a CP
    /// function. `None` when it says none.
    pub(super) fn features_of(
        &self,
        cp: Option<&crate::CpFunctionFeatures>,
        up: Option<&crate::UpFunctionFeatures>,
    ) -> Option<Features> {
        features(self.config.function == Function::Up, cp, up)
    }

    /// What the node says of its function to the peer (§8.2.25, §8.2.58) in an association
    /// setup or update of its own, a request or an answer, which the caller writes.
    pub(super) fn announced(&self, body: &Body) -> Option<Features> {
        let (cp, up) = match body {
            Body::AssociationSetupRequest(message) => {
                (&message.cp_function_features, &message.up_function_features)
            }
            Body::AssociationUpdateRequest(message) => {
                (&message.cp_function_features, &message.up_function_features)
            }
            Body::AssociationSetupResponse(message) => {
                (&message.cp_function_features, &message.up_function_features)
            }
            Body::AssociationUpdateResponse(message) => {
                (&message.cp_function_features, &message.up_function_features)
            }
            _ => return None,
        };
        self.own_features(cp.as_ref(), up.as_ref())
    }

    /// The MPAS and BUNDL that the node says of itself, in the features of its own
    /// function, which the caller writes. `None` when it says none.
    pub(super) fn own_features(
        &self,
        cp: Option<&crate::CpFunctionFeatures>,
        up: Option<&crate::UpFunctionFeatures>,
    ) -> Option<Features> {
        features(self.config.function == Function::Cp, cp, up)
    }

    /// The SMF set that a peer says it is of in its Association Setup Request or Response.
    pub(super) fn set_of(
        &self,
        cp: Option<&crate::CpFunctionFeatures>,
        up: Option<&crate::UpFunctionFeatures>,
        id: Option<&crate::SmfSetId>,
    ) -> SetOf {
        SetOf::new(self.features_of(cp, up), id)
    }

    /// Notes the Recovery Time Stamp of a message of `from` (§6.2.2, TS 23.007 §19A). A stamp
    /// later than the last one is a restart.
    ///
    /// Returns `false` if the stamp is earlier: a newer message overtook this one, which is
    /// discarded.
    pub(super) fn note_recovery(&mut self, from: SocketAddr, octets: &[u8], body: &Body) -> bool {
        let Some((entity, stamp)) = recovery_of(from, body) else {
            return true;
        };
        let (key, sender) = (self.peer_key(entity), self.peer_key(from));
        let associated = self.by_peer.contains_key(&sender);
        // Only a peer with an association speaks for another entity, and for none that has
        // an association of its own.
        if key != sender && (!associated || self.by_peer.contains_key(&key)) {
            return true;
        }
        let known = self.recovery.get(&key).copied();
        let by = match known {
            _ if associated => sender,
            Some(known) => known.by,
            None => key,
        };
        // A stamp counts seconds in 32 bits, from 0 again on 7 February 2036 (§8.2.65): the
        // later of two is less than half of them ahead of the other.
        let ahead = known.map_or(0, |known| stamp.0.wrapping_sub(known.stamp.0) as i32);
        // An entity without an association and without sessions is taken with any stamp: its
        // clock may have gone back.
        let lives = |peer| self.by_peer.contains_key(peer);
        if let Some(Recovery { stamp: known, .. }) = known
            && ahead < 0
            && (lives(&key) || lives(&by) || self.sessions.has(key))
        {
            let received = stamp;
            let kind = ViolationKind::EarlierRecoveryTimeStamp { received, known };
            self.violation(from, kind, octets);
            return false;
        }
        // The stamps of peers without an association are bounded, the oldest first, which
        // their index gives at once.
        let turn = self.next_turn;
        self.next_turn += 1;
        let full = self.recovery.len() >= self.config.capacity.max(1);
        let known = self.recovery.insert(key, Recovery { stamp, turn, by });
        match known {
            Some(before) => {
                self.aging.remove(&before.turn);
            }
            None if full => {
                if let Some((_, oldest)) = self.aging.pop_first() {
                    self.recovery.remove(&oldest);
                }
            }
            None => {}
        }
        if !self.by_peer.contains_key(&key) {
            self.aging.insert(turn, key);
        }
        if ahead > 0 {
            // Load and overload of the peer start again (§6.2.3.3.2, §6.2.4.3.2).
            let node = self
                .association_of(from)
                .map(|association| Scope::Node(association.key.clone()));
            if let Some(node) = &node {
                self.load.remove(node);
            }
            let request_port = self.config.request_port;
            self.overload.retain(|scope, overload| {
                peer_key(request_port, overload.peer) != key && Some(scope) != node.as_ref()
            });
            let addresses = self.addresses_of(from);
            self.answers.forget_before(addresses, self.next_received);
            self.events.push_back(Event::PeerRestarted {
                peer: entity,
                recovery_time_stamp: stamp,
            });
        }
        true
    }

    /// Index the stamp of `peer`, as the node tells peers apart, among those that go first
    /// when the node is full, or not, as it has an association.
    pub(super) fn reage(&mut self, peer: SocketAddr) {
        if let Some(&Recovery { turn, .. }) = self.recovery.get(&peer) {
            match self.by_peer.contains_key(&peer) {
                true => self.aging.remove(&turn),
                false => self.aging.insert(turn, peer),
            };
        }
    }

    /// Forgets the stamps, the load and the overload of a peer with a new association
    /// (§6.2.3.3.2, §6.2.4.3.2). Its clock may have gone back.
    ///
    /// `peers` are the addresses of the new association and of the one that it replaces. The
    /// addresses of the sessions of `key`, and the entities that the peer named, go too.
    fn start_again(&mut self, peers: impl Iterator<Item = SocketAddr>, key: &[u8]) {
        let of_it = self
            .sessions
            .iter()
            .filter(|(_, session)| session.node == key);
        let addresses = peers.chain(of_it.map(|(_, session)| session.peer));
        let entities: BTreeSet<SocketAddr> = addresses.map(|peer| self.peer_key(peer)).collect();
        let aging = &mut self.aging;
        self.recovery.retain(|entity, known| {
            let stays = !entities.contains(entity) && !entities.contains(&known.by);
            if !stays {
                aging.remove(&known.turn);
            }
            stays
        });
        let node = Scope::Node(key.to_vec());
        self.load.remove(&node);
        let request_port = self.config.request_port;
        self.overload.retain(|scope, overload| {
            !entities.contains(&peer_key(request_port, overload.peer)) && *scope != node
        });
    }

    /// An association with `peer` of `node_id`. As a UP function, `retained` says which
    /// sessions of an association of the same Node ID stay (§6.2.6.2.2): `Some(None)` for
    /// none, `Some(Some([]))` for all, and those of the addresses listed.
    pub(super) fn associate(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        node_id: NodeId,
        retained: Option<Option<Vec<IpAddr>>>,
        set: SetOf,
        own: Features,
    ) {
        let node_id = node_id.into_owned();
        let key = key_of(&node_id);
        // A peer, as the node tells peers apart, has one association: that of another
        // Node ID ends.
        if let Some(other) = self
            .by_peer
            .get(&self.peer_key(peer))
            .filter(|other| **other != key)
            .cloned()
        {
            self.release(&other, Some(now));
        }
        let mark = self.mark();
        let replaced = self.associations.insert(
            key.clone(),
            Association {
                node_id: node_id.clone(),
                peer,
                key: key.clone(),
                mark,
                set,
                own,
            },
        );
        if let Some(old) = &replaced
            && self.by_peer.get(&self.peer_key(old.peer)) == Some(&key)
        {
            self.by_peer.remove(&self.peer_key(old.peer));
        }
        self.by_peer.insert(self.peer_key(peer), key.clone());
        let old = replaced.as_ref().map(|old| old.peer);
        self.start_again([peer].into_iter().chain(old), &key);
        let mut ended = Vec::new();
        if let Some(old) = &replaced {
            // The heartbeats go to the new address, also of the same peer on another port.
            if old.peer != peer {
                self.heartbeats.remove(&old.peer);
            }
            if let Some(retained) = retained {
                ended = self.end_replaced(&key, mark, retained);
            }
            let sessions_stay = self.config.function == Function::Up;
            self.retire(old.mark, Some(now), sessions_stay);
        }
        // A CP function does not know which sessions its peer still has. The requests of those that
        // it kept after a release have no association.
        if self.config.function == Function::Cp {
            self.fail_all(Some(now), |node, request| {
                request.association.is_none()
                    && node
                        .session_of(request)
                        .and_then(|local| node.sessions.get(&local))
                        .is_some_and(|session| session.node == key)
            });
        }
        if let Some(interval) = self.config.heartbeat {
            self.heartbeats.insert(peer, now.saturating_add(interval));
        }
        self.events.push_back(Event::Associated {
            peer,
            node_id,
            replaced: replaced.is_some(),
            sessions: ended,
        });
    }

    /// Ends the sessions of the association of `key` that are older than `mark`, but those that a
    /// setup asks to keep: of the addresses `retained`, or all for an empty list.
    pub(super) fn end_replaced(
        &mut self,
        key: &[u8],
        mark: u64,
        retained: Option<Vec<IpAddr>>,
    ) -> Vec<u64> {
        let keeps = |session: &Session| {
            retained.as_ref().is_some_and(|addresses| {
                addresses.is_empty() || addresses.contains(&session.peer.ip())
            })
        };
        let of_it = self
            .sessions
            .iter()
            .filter(|(_, session)| session.node == key && session.mark < mark && !keeps(session))
            .map(|(seid, _)| *seid)
            .collect();
        self.sessions.end(of_it)
    }

    pub(super) fn release(&mut self, key: &[u8], now: Option<Duration>) {
        let Some(association) = self.associations.remove(key) else {
            return;
        };
        let peer = association.peer;
        if self.by_peer.get(&self.peer_key(peer)).map(Vec::as_slice) == Some(key) {
            self.by_peer.remove(&self.peer_key(peer));
        }
        // The load and overload of its Node ID go with it; those of its address with the
        // last session of the address.
        let node = Scope::Node(association.key.clone());
        self.load.remove(&node);
        self.overload.remove(&node);
        self.orphans.insert(self.peer_key(peer));
        self.reage(self.peer_key(peer));
        // The sessions of the association: those of its key, and those of its peer's
        // address that no live association owns. A session that another association took
        // over (its node is that of a live association) stays with it (§5.22.3 bullet 3).
        // One that an outstanding request holds ends with the request.
        let of_it: Vec<u64> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                !session.reserved
                    && (session.node == key
                        || (!self.associations.contains_key(&session.node)
                            && self.same_peer(session.peer, peer)))
            })
            .map(|(seid, _)| *seid)
            .collect();
        // With MPAS, which both the node and the peer announced, the set keeps the sessions
        // while another of its associations remains (§6.2.8, §5.22.3 bullet 1): on a UP
        // function one of the same SMF Set ID, which they go to; a CP function, which does
        // not see the set's other associations, keeps them all, for its caller to end when
        // none remains.
        let mpas = association.own.mpas && association.set.features.mpas;
        let heir = match self.config.function {
            Function::Up if mpas && association.set.id.is_some() => self
                .associations
                .values()
                .find(|other| {
                    other.own.mpas && other.set.features.mpas && other.set.id == association.set.id
                })
                .map(|other| other.key.clone()),
            _ => None,
        };
        let keeps = heir.is_some() || (mpas && self.config.function == Function::Cp);
        let (kept, ended) = match keeps {
            true => (of_it, Vec::new()),
            false => (Vec::new(), self.sessions.end(of_it)),
        };
        if let Some(heir) = heir {
            for seid in &kept {
                self.sessions.set_node(*seid, heir.clone());
            }
        }
        self.retire(association.mark, now, true);
        if self.association_of(peer).is_none() {
            self.heartbeats.remove(&peer);
        }
        self.events.push_back(Event::Released {
            node_id: association.node_id,
            sessions: ended,
            kept,
        });
    }

    /// Applies an update to the association of `key` (§5.22.3, bullet 1).
    ///
    /// The features of the peer, its SMF Set ID and the features of the node change only if the
    /// update has them.
    pub(super) fn update_set(
        &mut self,
        key: &[u8],
        features: Option<Features>,
        id: Option<Vec<u8>>,
        own: Option<Features>,
    ) {
        let Some(association) = self.associations.get_mut(key) else {
            return;
        };
        if let Some(features) = features {
            association.set.features = features;
        }
        if let Some(id) = id {
            association.set.id = Some(id);
        }
        if let Some(own) = own {
            association.own = own;
        }
    }

    /// Ends the association with `peer` and its sessions, without a message to the peer.
    ///
    /// An [`Event::Released`] lists the sessions that ended and those that did not. Outstanding
    /// requests fail with [`Failure::AssociationEnded`], but not those of a session that did not
    /// end. Answers to pending requests return [`NodeError::Forgotten`].
    /// Returns `false` if there is no association.
    pub fn end_association(&mut self, peer: SocketAddr) -> bool {
        let Some(key) = self
            .association_of(canonical(peer))
            .map(|association| association.key.clone())
        else {
            return false;
        };
        self.release(&key, None);
        self.prune_controls();
        true
    }

    /// Ends every session with `peer`, without a message to the peer, and returns their local
    /// SEIDs.
    ///
    /// These are the sessions of the association with `peer`, and those with its address.
    pub fn end_sessions_of(&mut self, peer: SocketAddr) -> Vec<u64> {
        let peer = canonical(peer);
        let key = self
            .association_of(peer)
            .map(|association| association.key.clone());
        let of_it = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                self.same_peer(session.peer, peer) || key.as_ref() == Some(&session.node)
            })
            .map(|(seid, _)| *seid)
            .collect();
        let ended = self.sessions.end(of_it);
        self.prune_controls();
        ended
    }
}

/// The Recovery Time Stamp of `body`, a message of `from`, and the PFCP entity that has it
/// (TS 23.007 §19A).
///
/// | Message | Entity |
/// |---|---|
/// | Heartbeat Request | its Source IP Address, or the sender |
/// | Heartbeat Response | the sender |
/// | Session Establishment Request | the address of its CP F-SEID |
///
/// "A PFCP function shall ignore the Recovery Timestamp received in PFCP Association Setup
/// Request and PFCP Association Setup Response messages."
fn recovery_of(from: SocketAddr, body: &Body) -> Option<(SocketAddr, NtpTime)> {
    let (address, stamp) = match body {
        Body::HeartbeatRequest(message) => {
            let source = message.source_ip_address.as_ref();
            let (v4, v6) = (
                source
                    .and_then(|source| source.ipv4_address)
                    .map(IpAddr::V4),
                source
                    .and_then(|source| source.ipv6_address)
                    .map(IpAddr::V6),
            );
            let address = match from.ip() {
                IpAddr::V4(_) => v4.or(v6),
                IpAddr::V6(_) => v6.or(v4),
            };
            (address, &message.recovery_time_stamp)
        }
        Body::HeartbeatResponse(message) => (None, &message.recovery_time_stamp),
        Body::SessionEstablishmentRequest(message) => {
            let f_seid = message.cp_f_seid.as_ref()?;
            (fseid_address(from, f_seid), &message.recovery_time_stamp)
        }
        _ => return None,
    };
    let entity = SocketAddr::new(address.unwrap_or(from.ip()), from.port());
    Some((entity, stamp.as_ref()?.value))
}

/// The MPAS and BUNDL of the CP Function Features, or of the UP Function Features.
pub(super) fn features(
    of_cp: bool,
    cp: Option<&crate::CpFunctionFeatures>,
    up: Option<&crate::UpFunctionFeatures>,
) -> Option<Features> {
    match of_cp {
        true => cp.map(|features| Features {
            mpas: features.mpas,
            bundl: features.bundl,
            whole: Some(alloc::boxed::Box::new(Whole::Cp(features.clone()))),
        }),
        false => up.map(|features| Features {
            mpas: features.mpas,
            bundl: features.bundl,
            whole: Some(alloc::boxed::Box::new(Whole::Up(features.clone()))),
        }),
    }
}

/// The address of a peer: of its IP address alone, port 0, for a node of a `request_port`.
pub(super) fn peer_key(request_port: Option<u16>, peer: SocketAddr) -> SocketAddr {
    match request_port {
        Some(_) => SocketAddr::new(peer.ip(), 0),
        None => peer,
    }
}

/// The Node ID as the key of its association: as its receiver takes it, without the
/// spare bits and the octets after its value.
pub(super) fn key_of(node_id: &NodeId) -> Vec<u8> {
    let mut octets = Vec::new();
    let _ = crate::ie::Codec::encode(
        &node_id.effective().unwrap_or_else(|| node_id.clone()),
        &mut octets,
    );
    octets
}
