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

//! What a node keeps of its peers: their associations and sessions, and its answers to
//! their requests.

use crate::fields::NtpTime;
use crate::values::OwnedNodeId;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::ops::RangeInclusive;
use core::time::Duration;

/// An association with a peer (§6.2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Association {
    /// The Node ID of the peer. It identifies the association.
    pub node_id: OwnedNodeId,
    /// The address to which the node sends its requests (see [`NodeConfig::request_port`]).
    ///
    /// [`NodeConfig::request_port`]: super::NodeConfig::request_port
    pub peer: SocketAddr,
    pub(crate) key: Vec<u8>,
    pub(crate) mark: u64,
    /// What the peer announced in its setup and updates.
    pub(crate) set: SetOf,
    /// The features that the node announced to the peer.
    pub(crate) own: Features,
}

/// The Recovery Time Stamp of a PFCP entity (TS 23.007 §19A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Recovery {
    pub(crate) stamp: NtpTime,
    /// The turn in which the node last had it.
    pub(crate) turn: u64,
    /// The peer, as the node tells peers apart, that speaks for the entity: the one of the
    /// association that named it, or the entity itself.
    pub(crate) by: SocketAddr,
}

/// The features of a function that the node keeps (§8.2.25, §8.2.58): MPAS of the SMF
/// sets (§5.22.3), and BUNDL (§6.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Features {
    pub(crate) mpas: bool,
    pub(crate) bundl: bool,
    /// The whole IE, for [`Node::known`](super::Node::known). It is boxed so that a
    /// request that carries no features stays small.
    pub(crate) whole: Option<alloc::boxed::Box<Whole>>,
}

/// The features IE of a function, as it announced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Whole {
    Up(crate::UpFunctionFeatures),
    Cp(crate::CpFunctionFeatures),
}

/// What a peer says of itself in an Association Setup: the features of its function, and
/// the FQDN of its SMF Set ID (§5.22.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SetOf {
    pub(crate) features: Features,
    pub(crate) id: Option<Vec<u8>>,
}

impl SetOf {
    /// What a peer says: the features of its function, and the FQDN of its SMF Set ID.
    pub(crate) fn new(
        features: Option<Features>,
        id: Option<&crate::values_clauses::SmfSetId>,
    ) -> Self {
        Self {
            features: features.unwrap_or_default(),
            id: id.map(|id| id.fqdn.0.to_vec()),
        }
    }
}

/// A session of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The address to which the node sends the messages of the session. It comes from the F-SEID
    /// of the peer (§5.6.2).
    pub peer: SocketAddr,
    /// The SEID that the peer chose, if it is known.
    pub peer_seid: Option<u64>,
    /// The address in the F-SEID of this node, to which the peer sends.
    ///
    /// It is `None` for an adopted session, until the peer has its CP F-SEID.
    pub local_address: Option<IpAddr>,
    pub(crate) node: Vec<u8>,
    /// A request of the node will create the session or move one to it. No other may use its SEID.
    pub(crate) reserved: bool,
    /// Tells the session from a later one with the same local SEID.
    ///
    /// It stays the same when the session moves. A response acts only on the session with the mark
    /// of its request.
    pub(crate) mark: u64,
    /// The session was adopted from another SMF of the set, which has the association (§5.22).
    pub(crate) adopted: bool,
    /// The time at which the node ends a deleted session that still waits for its last usage
    /// reports (§5.2.2.3.1).
    pub(crate) until: Option<Duration>,
}

impl Session {
    /// Whether a deletion was accepted and the node keeps this session for
    /// the last usage reports (TS 29.244 §5.2.2.3.1).
    ///
    /// Forwarding has ended. The SEID still identifies the session for those
    /// reports until the last exchange completes or the retention period ends.
    pub const fn awaiting_usage_reports(&self) -> bool {
        self.until.is_some()
    }
}

/// The sessions of the node by their local SEIDs, with the peer's SEID and the mark of
/// each, and the previous local SEIDs of the sessions that moved.
#[derive(Debug, Default)]
pub(crate) struct Sessions {
    by_local: BTreeMap<u64, Session>,
    /// (peer's SEID, local SEID) of each session that has a peer's SEID.
    by_peer: BTreeSet<(u64, u64)>,
    /// The local SEID of each session by its mark, wherever it moved.
    by_mark: BTreeMap<u64, u64>,
    /// The port of the node's requests, by which it tells its peers apart.
    request_port: Option<u16>,
    /// How many sessions each peer has, as the node tells peers apart, and the peers whose
    /// last session ended since the node last took them.
    by_address: BTreeMap<SocketAddr, usize>,
    emptied: BTreeSet<SocketAddr>,
    /// A previous local SEID of a session, after a change of its CP F-SEID: the mark of
    /// the session, until when.
    aliases: BTreeMap<u64, (u64, Duration)>,
    aliasing: BTreeSet<(Duration, u64)>,
    /// The sessions whose deletion waits for their last usage reports, by when the node
    /// ends them.
    ends: BTreeSet<(Duration, u64)>,
    /// The new local SEID of each outstanding move, which the UP function may send to
    /// before the response: the mark of the session that moves, if the node has it.
    moves: BTreeMap<u64, (super::RequestId, Option<u64>)>,
    /// The marks of the sessions with an outstanding change of the CP F-SEID.
    changing: BTreeSet<u64>,
}

impl Sessions {
    /// The sessions of a node of `request_port`.
    pub(crate) fn new(request_port: Option<u16>) -> Self {
        Self {
            request_port,
            ..Self::default()
        }
    }

    pub(crate) fn get(&self, local: &u64) -> Option<&Session> {
        self.by_local.get(local)
    }

    pub(crate) fn contains_key(&self, local: &u64) -> bool {
        self.by_local.contains_key(local)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&u64, &Session)> {
        self.by_local.iter()
    }

    pub(crate) fn insert(&mut self, local: u64, session: Session) {
        if let Some(seid) = session.peer_seid {
            self.by_peer.insert((seid, local));
        }
        let mark = session.mark;
        *self
            .by_address
            .entry(super::peer_key(self.request_port, session.peer))
            .or_default() += 1;
        let until = session.until;
        self.moves.remove(&local);
        if let Some(old) = self.by_local.insert(local, session) {
            if let Some(seid) = old.peer_seid
                && self.by_local[&local].peer_seid != Some(seid)
            {
                self.by_peer.remove(&(seid, local));
            }
            if self.by_mark.get(&old.mark) == Some(&local) {
                self.by_mark.remove(&old.mark);
            }
            if let Some(until) = old.until {
                self.ends.remove(&(until, local));
            }
            self.uncount(&old);
        }
        if let Some(until) = until {
            self.ends.insert((until, local));
        }
        self.by_mark.insert(mark, local);
    }

    /// Count a session that goes no more among the sessions of its peer.
    fn uncount(&mut self, session: &Session) {
        let peer = super::peer_key(self.request_port, session.peer);
        if let Some(count) = self.by_address.get_mut(&peer) {
            *count -= 1;
            if *count == 0 {
                self.by_address.remove(&peer);
                self.emptied.insert(peer);
            }
        }
    }

    /// Whether `peer`, as the node tells peers apart, has a session.
    pub(crate) fn has(&self, peer: SocketAddr) -> bool {
        self.by_address.contains_key(&peer)
    }

    /// The peers, as the node tells them apart, whose last session ended since the last
    /// call.
    pub(crate) fn emptied(&mut self) -> BTreeSet<SocketAddr> {
        core::mem::take(&mut self.emptied)
    }

    pub(crate) fn remove(&mut self, local: &u64) -> Option<Session> {
        let session = self.by_local.remove(local)?;
        self.moves.remove(local);
        if let Some(seid) = session.peer_seid {
            self.by_peer.remove(&(seid, *local));
        }
        if self.by_mark.get(&session.mark) == Some(local) {
            self.by_mark.remove(&session.mark);
        }
        if let Some(until) = session.until {
            self.ends.remove(&(until, *local));
        }
        self.uncount(&session);
        Some(session)
    }

    /// End the session of `local` at `until`, unless something ends it before: its
    /// deletion waits for its last usage reports.
    pub(crate) fn end_at(&mut self, local: u64, until: Duration) {
        if let Some(mut session) = self.remove(&local) {
            session.until = Some(until);
            self.insert(local, session);
        }
    }

    /// When the first session whose deletion waits for its last usage reports ends.
    pub(crate) fn first_end(&self) -> Option<Duration> {
        self.ends.first().map(|(until, _)| *until)
    }

    /// End the sessions whose deletion waited for their last usage reports until `now`:
    /// their local SEIDs.
    pub(crate) fn ended(&mut self, now: Duration) -> Vec<u64> {
        let mut ended = Vec::new();
        while let Some(&(until, local)) = self.ends.first()
            && until <= now
        {
            self.ends.pop_first();
            self.remove(&local);
            ended.push(local);
        }
        ended
    }

    /// The local SEID of the session of `mark`, wherever it moved.
    pub(crate) fn of_mark(&self, mark: u64) -> Option<u64> {
        self.by_mark.get(&mark).copied()
    }

    /// The address of the node's own F-SEID of the session of `local`.
    pub(crate) fn set_local_address(&mut self, local: u64, address: IpAddr) {
        if let Some(session) = self.by_local.get_mut(&local) {
            session.local_address = Some(address);
        }
    }

    /// Change where the messages of a session go, and the peer's SEID.
    pub(crate) fn set_peer(&mut self, local: u64, peer: SocketAddr, peer_seid: Option<u64>) {
        if let Some(mut session) = self.remove(&local) {
            session.peer = peer;
            session.peer_seid = peer_seid;
            self.insert(local, session);
        }
    }

    /// Give a session to the association of `node`.
    pub(crate) fn set_node(&mut self, local: u64, node: Vec<u8>) {
        if let Some(session) = self.by_local.get_mut(&local) {
            session.node = node;
        }
    }

    pub(crate) fn reserve(&mut self, local: u64, reserved: bool) {
        if let Some(session) = self.by_local.get_mut(&local) {
            session.reserved = reserved;
        }
    }

    /// Take `new`, which an outstanding move of the session of `mark` holds, for that
    /// session, until the move ends and the session or nothing is there.
    pub(crate) fn hold_for(&mut self, new: u64, id: super::RequestId, mark: Option<u64>) {
        self.moves.insert(new, (id, mark));
    }

    /// The target may have been reassigned since the request was sent.
    pub(crate) fn held_by(&self, new: u64, id: super::RequestId) -> bool {
        self.moves.get(&new).is_some_and(|(owner, _)| *owner == id)
    }

    /// Whether a change of the CP F-SEID of the session of `mark` is outstanding.
    pub(crate) fn is_changing(&self, mark: u64) -> bool {
        self.changing.contains(&mark)
    }

    pub(crate) fn set_changing(&mut self, mark: u64, changing: bool) {
        match changing {
            true => self.changing.insert(mark),
            false => self.changing.remove(&mark),
        };
    }

    /// Whether `local` is only the new SEID of an outstanding move. The session has its old one
    /// until the response.
    pub(crate) fn is_held(&self, local: u64) -> bool {
        self.moves.contains_key(&local)
    }

    /// End the sessions of `seids`: their local SEIDs, without the new ones of moves.
    pub(crate) fn end(&mut self, mut seids: Vec<u64>) -> Vec<u64> {
        seids.retain(|seid| {
            let held = self.is_held(*seid);
            self.remove(seid);
            !held
        });
        seids
    }

    /// The local SEIDs of the sessions whose peer's SEID is `peer_seid`.
    pub(crate) fn of_peer_seid(&self, peer_seid: u64) -> impl Iterator<Item = u64> + '_ {
        self.by_peer
            .range((peer_seid, 0)..=(peer_seid, u64::MAX))
            .map(|(_, local)| *local)
    }

    /// Keep `old` as a SEID of the session of `mark` until `until`, wherever it moves.
    pub(crate) fn alias(&mut self, old: u64, mark: u64, until: Duration) {
        if let Some((_, before)) = self.aliases.insert(old, (mark, until)) {
            self.aliasing.remove(&(before, old));
        }
        self.aliasing.insert((until, old));
    }

    pub(crate) fn is_alias(&self, seid: u64) -> bool {
        self.aliases.contains_key(&seid)
    }

    /// The local SEID of the session of a SEID that a header has: its own, the one it
    /// moved to since, through any number of moves, or the one it moves from, of the new
    /// SEID of an outstanding move.
    pub(crate) fn resolve(&self, seid: u64) -> Option<u64> {
        if let Some((_, mark)) = self.moves.get(&seid) {
            return mark.and_then(|mark| self.of_mark(mark));
        }
        match self.by_local.contains_key(&seid) {
            true => Some(seid),
            false => self
                .aliases
                .get(&seid)
                .and_then(|(mark, _)| self.of_mark(*mark)),
        }
    }

    /// Forget the previous SEIDs that have outlived their time.
    pub(crate) fn prune(&mut self, now: Duration) {
        while let Some(&(until, old)) = self.aliasing.first()
            && until <= now
        {
            self.aliasing.pop_first();
            self.aliases.remove(&old);
        }
    }
}

/// What tells a retransmission of a request from another request of its sequence number
/// (§6.4): its length and a hash of its octets, the FO flag aside, as a retransmission
/// need not be bundled as the first one was (§6.5 NOTE 3). A request kept for its
/// retransmissions costs no more than this, whatever its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Digest {
    length: usize,
    hash: u64,
}

impl Digest {
    /// The digest of a request, without a key.
    ///
    /// Each word of eight octets is XORed into the hash, which the finalizer of MurmurHash3
    /// (fmix64) then mixes. Each step is a bijection, so two requests of one length that differ in
    /// one word always have different digests.
    pub(crate) fn of(octets: &[u8]) -> Self {
        let step = |hash: u64, word: u64| {
            let mut hash = hash ^ word;
            hash ^= hash >> 33;
            hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
            hash ^= hash >> 33;
            hash = hash.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
            hash ^ (hash >> 33)
        };
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let (words, rest) = octets.as_chunks::<8>();
        for (at, word) in words.iter().enumerate() {
            let mut word = u64::from_le_bytes(*word);
            if at == 0 {
                word &= !4;
            }
            hash = step(hash, word);
        }
        if !rest.is_empty() {
            let mut last = [0; 8];
            last[..rest.len()].copy_from_slice(rest);
            if words.is_empty() {
                last[0] &= !4;
            }
            hash = step(hash, u64::from_le_bytes(last));
        }
        Self {
            length: octets.len(),
            hash,
        }
    }
}

/// A request that the node received: its digest, its response once given, and when the
/// response goes.
#[derive(Clone)]
pub(crate) struct Answered {
    pub(crate) request: Digest,
    pub(crate) response: Option<Vec<u8>>,
    /// The request, as the node gave it to the caller: an answer of another is not its.
    id: u64,
    /// The request while its peer waits for its response, `None` once the peer took an
    /// answer of the node or ended it: what the answer that it takes changes.
    open: Option<alloc::boxed::Box<super::Received>>,
    expires: Duration,
    /// Its response is a rejection of the node's own.
    rejection: bool,
    /// Of a host without an association.
    stranger: bool,
}

impl core::fmt::Debug for Answered {
    /// Their lengths only: a request or its answer may hold a key.
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.debug_struct("Answered")
            .field("request", &self.request)
            .field(
                "response",
                &self.response.as_ref().map(|response| response.len()),
            )
            .field("id", &self.id)
            .field("open", &self.open.is_some())
            .field("expires", &self.expires)
            .field("rejection", &self.rejection)
            .finish()
    }
}

/// The requests of the peers that the node keeps for their retransmissions (§6.4).
///
/// - At most `capacity` of them. A rejection of the node goes first, then the oldest answer.
/// - A request without an answer stays until the caller answers or forgets it, or until `keep`
///   after it came.
/// - An answer stays until `keep` after it was given.
///
/// A request is open while its peer waits for the response. The answer that the peer accepts
/// changes the node.
#[derive(Debug, Default)]
pub(crate) struct Answers {
    entries: BTreeMap<(SocketAddr, u32), Answered>,
    /// The requests that wait for their answer, the rejections of the node and the other
    /// answers, by when they go.
    waiting: BTreeSet<(Duration, SocketAddr, u32)>,
    /// Requests that can still change their association, by association mark.
    active: BTreeMap<(u64, u64), (SocketAddr, u32)>,
    rejections: BTreeSet<(Duration, SocketAddr, u32)>,
    answers: BTreeSet<(Duration, SocketAddr, u32)>,
    /// How many requests of hosts without an association wait for their answer.
    strangers: usize,
    pub(crate) evicted: u64,
    pub(crate) refused: u64,
}

impl Answers {
    pub(crate) fn get(&self, key: &(SocketAddr, u32)) -> Option<&Answered> {
        self.entries.get(key)
    }

    pub(crate) fn first_waiting_expiry(&self) -> Option<Duration> {
        self.waiting.first().map(|(expires, ..)| *expires)
    }

    /// Whether the request `id` of `key` waits for its answer.
    pub(crate) fn waits(&self, key: &(SocketAddr, u32), id: u64) -> bool {
        self.entries
            .get(key)
            .is_some_and(|entry| entry.id == id && entry.response.is_none())
    }

    /// Whether the request `id` of `key` has its answer already: one that the node keeps,
    /// or one that ended it as its peer read it, which leaves it open no more.
    pub(crate) fn answered(&self, key: &(SocketAddr, u32), id: u64) -> bool {
        self.entries.get(key).is_some_and(|entry| {
            entry.id == id && (entry.response.is_some() || entry.open.is_none())
        })
    }

    fn index(&mut self, entry: &Answered) -> &mut BTreeSet<(Duration, SocketAddr, u32)> {
        match (&entry.response, entry.rejection) {
            (None, _) => &mut self.waiting,
            (Some(_), true) => &mut self.rejections,
            (Some(_), false) => &mut self.answers,
        }
    }

    pub(crate) fn remove(&mut self, key: &(SocketAddr, u32)) -> Option<Answered> {
        let entry = self.entries.remove(key)?;
        self.index(&entry).remove(&(entry.expires, key.0, key.1));
        if let Some(mark) = entry.open.as_ref().and_then(|r| r.association) {
            self.active.remove(&(mark, entry.id));
        }
        if entry.stranger && entry.response.is_none() {
            self.strangers -= 1;
        }
        Some(entry)
    }

    fn insert(&mut self, key: (SocketAddr, u32), entry: Answered) {
        self.index(&entry).insert((entry.expires, key.0, key.1));
        // A setup can cross the peer's setup and still needs its answer.
        if let Some(mark) = entry
            .open
            .as_ref()
            .filter(|r| r.message_type != 5)
            .and_then(|r| r.association)
        {
            self.active.insert((mark, entry.id), key);
        }
        if entry.stranger && entry.response.is_none() {
            self.strangers += 1;
        }
        self.entries.insert(key, entry);
    }

    /// How many requests of hosts without an association wait for their answer.
    pub(crate) fn strangers(&self) -> usize {
        self.strangers
    }

    /// A request dropped for a full node.
    pub(crate) fn refuse(&mut self) {
        self.refused += 1;
    }

    /// Room for one more: a rejection goes, else the oldest answer. `false` when every
    /// request waits for its answer, or for a rejection when the node is full.
    fn room(&mut self, capacity: usize, rejection: bool) -> bool {
        while self.entries.len() >= capacity.max(1) {
            let first = match rejection {
                true => None,
                false => self.rejections.first().or(self.answers.first()).copied(),
            };
            let Some((_, peer, sequence)) = first else {
                return false;
            };
            if self
                .remove(&(peer, sequence))
                .is_some_and(|entry| !entry.rejection)
            {
                self.evicted += 1;
            }
        }
        true
    }

    /// Keep the request `received` until its answer or `expires`, of a `stranger` without
    /// an association or not: `false`, and counted, when there is no room.
    pub(crate) fn wait(
        &mut self,
        request: Digest,
        received: &super::Received,
        expires: Duration,
        capacity: usize,
        stranger: bool,
    ) -> bool {
        let key = (received.from, received.sequence);
        self.remove(&key);
        if !self.room(capacity, false) {
            self.refused += 1;
            return false;
        }
        let entry = Answered {
            request,
            response: None,
            id: received.id,
            open: Some(alloc::boxed::Box::new(received.clone())),
            expires,
            rejection: false,
            stranger,
        };
        self.insert(key, entry);
        true
    }

    /// Keep an answer of the request `id` until `expires`: a later answer replaces the one
    /// kept, and one of a request that the node no longer keeps is not kept.
    pub(crate) fn answer(
        &mut self,
        key: (SocketAddr, u32),
        id: u64,
        response: Vec<u8>,
        expires: Duration,
    ) {
        let Some(entry) = self.entries.get_mut(&key).filter(|entry| entry.id == id) else {
            return;
        };
        let old = (entry.expires, key.0, key.1);
        if entry.response.replace(response).is_none() {
            self.waiting.remove(&old);
            if entry.stranger {
                self.strangers -= 1;
            }
        } else {
            self.answers.remove(&old);
        }
        entry.expires = expires;
        self.answers.insert((expires, key.0, key.1));
    }

    /// The request of `key` while its peer waits for its response.
    pub(crate) fn open(&self, key: &(SocketAddr, u32)) -> Option<&super::Received> {
        self.entries.get(key)?.open.as_deref()
    }

    /// The sequence numbers of the requests of `peer` that wait for their response.
    pub(crate) fn open_of(&self, peer: SocketAddr) -> Vec<u32> {
        let of_peer = self.entries.range((peer, 0)..=(peer, u32::MAX));
        let open = of_peer.filter(|(_, entry)| entry.open.is_some());
        open.map(|((_, sequence), _)| *sequence).collect()
    }

    /// End the request of `key` as its peer does, which takes no answer of it after: the
    /// request, as the node gave it to the caller, while it was open.
    pub(crate) fn end(&mut self, key: &(SocketAddr, u32)) -> Option<super::Received> {
        let open = self.entries.get_mut(key)?.open.take()?;
        if let Some(mark) = open.association {
            self.active.remove(&(mark, open.id));
        }
        Some(*open)
    }

    /// Keep a rejection of the node's own of `request`, when there is room.
    pub(crate) fn reject(
        &mut self,
        key: (SocketAddr, u32),
        request: Digest,
        response: Vec<u8>,
        expires: Duration,
        capacity: usize,
    ) {
        self.remove(&key);
        if self.room(capacity, true) {
            let entry = Answered {
                request,
                response: Some(response),
                id: 0,
                open: None,
                expires,
                rejection: true,
                stranger: false,
            };
            self.insert(key, entry);
        }
    }

    /// Forget the request `id` of `key`, answered or not.
    pub(crate) fn forget(&mut self, key: &(SocketAddr, u32), id: u64) {
        if self.entries.get(key).is_some_and(|entry| entry.id == id) {
            self.remove(key);
        }
    }

    /// Forget unanswered requests. Keep completed replies, including the release itself.
    pub(crate) fn forget_association(&mut self, mark: u64) {
        let range = (mark, 0)..=(mark, u64::MAX);
        while let Some((_, &key)) = self.active.range(range.clone()).next() {
            self.remove(&key);
        }
    }

    /// Forgets the answers to the requests of `peers` that came before the request `id`.
    ///
    /// A peer that restarted uses its sequence numbers again (§6.4). Its new requests are
    /// not retransmissions of the old ones.
    pub(crate) fn forget_before(&mut self, peers: RangeInclusive<SocketAddr>, id: u64) {
        let (first, last) = peers.into_inner();
        let of_peers = self.entries.range((first, 0)..=(last, u32::MAX));
        let answered = of_peers.filter(|(_, entry)| entry.response.is_some() && entry.id < id);
        let gone: Vec<(SocketAddr, u32)> = answered.map(|(key, _)| *key).collect();
        for key in gone {
            self.remove(&key);
        }
    }

    /// Forget the answers that have outlived `keep`.
    pub(crate) fn prune(&mut self, now: Duration) {
        loop {
            let first = [&self.waiting, &self.rejections, &self.answers]
                .into_iter()
                .filter_map(|index| index.first().copied())
                .filter(|(until, ..)| *until <= now)
                .min();
            let Some((_, peer, sequence)) = first else {
                return;
            };
            self.remove(&(peer, sequence));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A digest differs for two requests of one length that differ in one octet, at any place and
    /// in any bit. The FO flag does not count, as a retransmission may change it.
    #[test]
    fn a_digest_tells_apart_requests_of_one_length() {
        for length in [1, 7, 8, 9, 15, 16, 17, 41, 2824] {
            let octets: Vec<u8> = (0..length).map(|at| (at * 37 + 11) as u8).collect();
            let digest = Digest::of(&octets);
            assert_eq!(Digest::of(&octets.clone()), digest);
            for at in 0..length {
                for bit in 0..8 {
                    let mut changed = octets.clone();
                    changed[at] ^= 1 << bit;
                    let same = at == 0 && bit == 2;
                    assert_eq!(Digest::of(&changed) == digest, same, "{length} {at} {bit}");
                }
            }
        }
    }

    /// A digest tells apart two requests of one length that differ in any two or three
    /// bits, but for the FO flag: every pair and every triple of bits of a request of 48
    /// octets.
    #[test]
    fn a_digest_tells_apart_requests_that_differ_in_two_or_three_bits() {
        let octets: Vec<u8> = (0..48).map(|at| (at * 37 + 11) as u8).collect();
        let digest = Digest::of(&octets);
        let bits: Vec<usize> = (0..octets.len() * 8).filter(|bit| *bit != 2).collect();
        let flip = |changed: &mut [u8], bit: usize| changed[bit / 8] ^= 1 << (bit % 8);
        let mut same = Vec::new();
        let mut changed = octets.clone();
        for (at, &a) in bits.iter().enumerate() {
            flip(&mut changed, a);
            for (next, &b) in bits.iter().enumerate().skip(at + 1) {
                flip(&mut changed, b);
                if Digest::of(&changed) == digest {
                    same.push(alloc::vec![a, b]);
                }
                for &c in &bits[next + 1..] {
                    flip(&mut changed, c);
                    if Digest::of(&changed) == digest {
                        same.push(alloc::vec![a, b, c]);
                    }
                    flip(&mut changed, c);
                }
                flip(&mut changed, b);
            }
            flip(&mut changed, a);
        }
        assert!(
            same.is_empty(),
            "{} sets of bits with one digest, the first {:?}",
            same.len(),
            &same[..same.len().min(8)]
        );
    }

    fn session(mark: u64, adopted: bool) -> Session {
        Session {
            peer: SocketAddr::from(([10, 0, 0, 2], 8805)),
            peer_seid: Some(0x66),
            local_address: None,
            node: Vec::new(),
            reserved: false,
            mark,
            adopted,
            until: None,
        }
    }

    /// A session that another replaces at its local SEID takes its mark with it; one
    /// removed leaves the mark that another session took.
    #[test]
    fn a_replaced_session_leaves_nothing_of_its_own() {
        let mut sessions = Sessions::default();
        sessions.insert(1, session(7, true));
        sessions.insert(1, session(8, false));
        assert_eq!(sessions.of_mark(7), None);
        assert_eq!(sessions.of_mark(8), Some(1));
        // A mark that another session took stays with it.
        sessions.insert(2, session(8, false));
        sessions.remove(&1);
        assert_eq!(sessions.of_mark(8), Some(2));
        sessions.insert(3, session(9, false));
        sessions.insert(2, session(9, false));
        assert_eq!(sessions.of_mark(9), Some(2));
        sessions.insert(3, session(10, false));
        assert_eq!(sessions.of_mark(9), Some(2));
    }

    /// The peers whose last session ends are told once, whatever their sessions, and a peer
    /// has sessions while one remains, as the node tells peers apart.
    #[test]
    fn the_peers_whose_last_session_ends_are_told() {
        let mut sessions = Sessions::new(Some(8805));
        let key = SocketAddr::from(([10, 0, 0, 2], 0));
        sessions.insert(1, session(7, false));
        sessions.insert(2, session(8, true));
        assert!(sessions.has(key));
        sessions.remove(&1);
        assert!(sessions.emptied().is_empty() && sessions.has(key));
        sessions.insert(2, session(9, false));
        assert!(sessions.emptied().is_empty());
        sessions.remove(&2);
        assert_eq!(sessions.emptied().into_iter().collect::<Vec<_>>(), [key]);
        assert!(!sessions.has(key));
    }

    /// A session that another replaces at its local SEID leaves the peer's SEID of the new
    /// one: the same as before, or another.
    #[test]
    fn a_replaced_session_leaves_its_peer_seid() {
        let of_peer = |sessions: &Sessions, seid| sessions.of_peer_seid(seid).collect::<Vec<_>>();
        let mut sessions = Sessions::default();
        sessions.insert(1, session(7, false));
        sessions.insert(1, session(8, false));
        assert_eq!(of_peer(&sessions, 0x66), [1]);
        let other = Session {
            peer_seid: Some(0x67),
            ..session(9, false)
        };
        sessions.insert(1, other);
        assert_eq!(of_peer(&sessions, 0x66), Vec::<u64>::new());
        assert_eq!(of_peer(&sessions, 0x67), [1]);
    }
}
