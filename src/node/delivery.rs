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

//! The requests of the node, with their retransmissions and responses, and the answers to the
//! requests of peers (§6.4).

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use super::*;

/// What the response to a request changes, besides an association.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Change {
    /// Nothing.
    #[default]
    Nothing,
    /// The session of the request ends: a deletion, or a report of a session that the UP
    /// function deleted (PSDBU, §5.18).
    Ends,
    /// The session moves to another local SEID: a modification of the CP F-SEID.
    Moves(u64),
    /// The CP F-SEID of the session has another address, and the same SEID.
    Readdresses,
}

impl Change {
    /// Whether the request changes the CP F-SEID. A session has one such request at a time: if the
    /// first of two is lost and sent again, the UP function processes it last, and keeps its
    /// F-SEID.
    fn of_f_seid(self) -> bool {
        matches!(self, Self::Moves(_) | Self::Readdresses)
    }
}

/// What the node keeps of a request that it sends, besides its message.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pending {
    /// A heartbeat of the node itself, whose response causes no event.
    pub(crate) heartbeat: bool,
    /// The session of the request, by its local SEID.
    pub(crate) local_seid: Option<u64>,
    /// The mark of the session when the request was sent.
    pub(crate) mark: Option<u64>,
    pub(crate) change: Change,
    /// The address in the F-SEID of the node that the request sends.
    pub(crate) local_address: Option<IpAddr>,
    /// The features that an association setup or update of the node announces.
    pub(crate) features: Option<Features>,
}

/// A request of the node, until its response or its last retransmission.
#[derive(Debug, Clone)]
pub(crate) struct Outstanding {
    pub(crate) id: RequestId,
    pub(crate) association: Option<u64>,
    pub(crate) to: SocketAddr,
    pub(crate) message_type: u8,
    pub(crate) octets: super::Datagram,
    pub(crate) deadline: Duration,
    pub(crate) attempts: u8,
    pub(crate) priority: u8,
    /// A heartbeat of the node itself, whose response causes no event.
    pub(crate) heartbeat: bool,
    /// The session of the request, by its local SEID.
    pub(crate) local_seid: Option<u64>,
    /// The mark of the session when the request was sent. The response acts on that session only.
    pub(crate) mark: Option<u64>,
    pub(crate) change: Change,
    /// The address in the F-SEID of the node that the request sends, of the address family of the
    /// peer.
    pub(crate) local_address: Option<IpAddr>,
    /// The features that an association setup or update of the node announces.
    pub(crate) features: Option<Features>,
}

impl Node {
    /// Sends a request to `to`. The result comes as [`Event::Response`] or [`Event::Failed`].
    ///
    /// The node chooses the sequence number, and ignores the one in `message`.
    ///
    /// A session request needs an association with the peer. The exception is a session that you
    /// took over with [`adopt_session`](Self::adopt_session).
    ///
    /// For an establishment, the SEID in the CP F-SEID is the local SEID of the session. Take it
    /// from [`new_session`](Self::new_session), or choose your own. If a modification changes the
    /// CP F-SEID, the session has its new local SEID after the response. Use the old one until
    /// then. The node already accepts requests of the UP function to the new one.
    ///
    /// # Errors
    ///
    /// - [`NodeError::NotARequest`] and [`NodeError::WrongDirection`]: this node does not send
    ///   such a message.
    /// - [`NodeError::NoAssociation`]: a session request to a peer without an association.
    /// - [`NodeError::Throttled`]: the peer is overloaded.
    /// - [`NodeError::SeidZero`] and [`NodeError::SeidInUse`]: the local SEID of an
    ///   establishment or modification cannot be used.
    /// - [`NodeError::FSeidChanging`]: the modification changes the CP F-SEID, and an earlier one
    ///   that does so has no response yet.
    /// - [`NodeError::NoSequence`]: no sequence number is free.
    /// - [`NodeError::Encode`]: the message cannot be encoded.
    pub fn request(
        &mut self,
        now: Duration,
        to: SocketAddr,
        message: Message,
    ) -> Result<RequestId, NodeError> {
        let to = canonical(to);
        let local_seid = match &message.body {
            Body::SessionEstablishmentRequest(request) => {
                request.cp_f_seid.as_ref().map(|f_seid| f_seid.seid)
            }
            // A request of SEID 0 to another SMF of a set, with the CP F-SEID of the
            // previous one, is of the session of that F-SEID (§5.22.2, bullet 4).
            Body::SessionReportRequest(request)
                if message.header.seid == Some(0) && request.old_cp_f_seid.is_some() =>
            {
                request.old_cp_f_seid.as_ref().and_then(|old| {
                    let address = [old.ipv4.map(IpAddr::V4), old.ipv6.map(IpAddr::V6)];
                    self.sessions.of_peer_seid(old.seid).find(|local| {
                        self.sessions
                            .get(local)
                            .is_some_and(|session| address.contains(&Some(session.peer.ip())))
                    })
                })
            }
            _ => message
                .header
                .seid
                .and_then(|peer_seid| self.local_seid_of(to, peer_seid)),
        };
        self.request_of(now, to, message, local_seid)
    }

    pub(super) fn request_of(
        &mut self,
        now: Duration,
        to: SocketAddr,
        message: Message,
        local_seid: Option<u64>,
    ) -> Result<RequestId, NodeError> {
        let message_type = message.body.message_type();
        if !is_request(message_type) {
            return Err(NodeError::NotARequest);
        }
        if !sends(self.config.function, message_type) {
            return Err(NodeError::WrongDirection);
        }
        let establishment = message_type == 50;
        if establishment && local_seid == Some(0) {
            return Err(NodeError::SeidZero);
        }
        if establishment && local_seid.is_some_and(|seid| self.in_use(seid)) {
            return Err(NodeError::SeidInUse);
        }
        let change = match is_node_related(message_type) {
            true => Change::Nothing,
            false => self.session_change(to, &message, local_seid)?,
        };
        // The SEID of an establishment, even one of the caller's own, and the new SEID of a
        // move, are theirs until they end: a session of a fresh mark, made once the request
        // is sent, where none is.
        let held = match change {
            Change::Moves(new) => Some(new),
            _ => local_seid.filter(|_| establishment),
        };
        let made = held
            .filter(|seid| !self.sessions.contains_key(seid))
            .map(|seid| (seid, self.mark()));
        // The session that the request is of, which its response acts on: that of an
        // establishment is the one that it holds.
        let mark = match local_seid.and_then(|seid| self.sessions.get(&seid)) {
            Some(session) => Some(session.mark),
            None => made.filter(|_| establishment).map(|(_, mark)| mark),
        };
        // Where the peer sends the messages of the session: the CP F-SEID that the request
        // gives it (§6.5).
        let local_address = match &message.body {
            Body::SessionEstablishmentRequest(request) => request.cp_f_seid.as_ref(),
            Body::SessionModificationRequest(request) => request.cp_f_seid.as_ref(),
            _ => None,
        }
        .and_then(|f_seid| fseid_address(to, f_seid));
        let features = self.announced(&message.body);
        let pending = Pending {
            heartbeat: false,
            local_seid,
            mark,
            change,
            local_address,
            features: features.clone(),
        };
        let id = self.send(now, to, message, pending)?;
        if let Some(features) = features {
            self.features = features;
        }
        self.put_off(now, local_seid);
        self.hold(to, made, held, local_address);
        if let Change::Moves(new) = change {
            self.sessions.hold_for(new, id, mark);
        }
        Ok(id)
    }

    /// Reserves the local SEID of a request that was sent: of an establishment, or the new one of
    /// a session that moves.
    ///
    /// A moved session has its new SEID at once, as the UP function may use it before its response
    /// (Table 7.5.4.1-1, CP F-SEID).
    fn hold(
        &mut self,
        to: SocketAddr,
        made: Option<(u64, u64)>,
        held: Option<u64>,
        local_address: Option<IpAddr>,
    ) {
        if let Some((seid, mark)) = made {
            let node = self
                .association_of(to)
                .map(|association| association.key.clone())
                .unwrap_or_default();
            let session = Session {
                peer: to,
                peer_seid: None,
                local_address,
                node,
                reserved: false,
                mark,
                adopted: false,
                until: None,
            };
            self.sessions.insert(seid, session);
        }
        if let Some(seid) = held {
            self.sessions.reserve(seid, true);
        }
    }

    /// What the response to a session request will change.
    ///
    /// Fails without an association with the peer, unless the session was adopted (§5.22), and if
    /// the request is throttled.
    fn session_change(
        &mut self,
        to: SocketAddr,
        message: &Message,
        local_seid: Option<u64>,
    ) -> Result<Change, NodeError> {
        let session = local_seid.and_then(|seid| self.sessions.get(&seid));
        let of_session = session.is_some_and(|session| {
            session.adopted || self.associations.contains_key(&session.node)
        });
        let changing = session.is_some_and(|session| self.sessions.is_changing(session.mark));
        if !of_session && self.association_of(to).is_none() {
            return Err(NodeError::NoAssociation);
        }
        let priority = message
            .header
            .priority
            .unwrap_or(self.config.default_priority);
        if self.throttle(to, local_seid, priority) {
            return Err(NodeError::Throttled);
        }
        Ok(match &message.body {
            Body::SessionDeletionRequest(_) => Change::Ends,
            Body::SessionReportRequest(request)
                if request
                    .pfcpsrreq_flags
                    .as_ref()
                    .is_some_and(|flags| flags.psdbu) =>
            {
                Change::Ends
            }
            Body::SessionModificationRequest(request) => {
                match request.cp_f_seid.as_ref().map(|f_seid| f_seid.seid) {
                    None => Change::Nothing,
                    Some(0) => return Err(NodeError::SeidZero),
                    Some(_) if changing => return Err(NodeError::FSeidChanging),
                    seid if seid == local_seid => Change::Readdresses,
                    // Not to the SEID of another session; to one of new_session, yes.
                    Some(seid) if self.in_use(seid) => return Err(NodeError::SeidInUse),
                    Some(seid) => Change::Moves(seid),
                }
            }
            _ => Change::Nothing,
        })
    }

    /// Whether a local SEID is of a session, of an outstanding establishment or move, or
    /// the previous one of a session that moved.
    pub(super) fn in_use(&self, seid: u64) -> bool {
        self.sessions
            .get(&seid)
            .is_some_and(|session| session.peer_seid.is_some() || session.reserved)
            || self.sessions.is_alias(seid)
    }

    /// The local SEID of the session that a request of the node is of, by its mark, while
    /// it lasts: wherever it moved since, and not a session that took its SEID after it
    /// ended (§6.3.3, Table 7.5.4.1-1 NOTE 2).
    pub(super) fn session_of(&self, request: &Outstanding) -> Option<u64> {
        self.sessions.of_mark(request.mark?)
    }

    /// A request that ends without its response, or with a rejection: an establishment
    /// leaves no session, and a move frees its new SEID.
    pub(super) fn abandon(&mut self, request: &Outstanding) {
        let held = match request.change {
            Change::Moves(new) if self.sessions.held_by(new, request.id) => Some(new),
            _ if request.message_type == 50 => self.session_of(request),
            _ => None,
        };
        if let Some(seid) = held
            && self
                .sessions
                .get(&seid)
                .is_some_and(|session| session.peer_seid.is_none())
        {
            self.sessions.remove(&seid);
        }
    }

    /// Sends a request to the peer of a session. The node writes the header.
    ///
    /// # Errors
    ///
    /// Those of [`request`](Self::request), and [`NodeError::NoSession`] if the node does not have
    /// the session, or waits for the response that establishes it or moves it to this SEID.
    pub fn session_request<'b>(
        &mut self,
        now: Duration,
        local_seid: u64,
        body: impl Into<Body<'b>>,
    ) -> Result<RequestId, NodeError> {
        let session = self.sessions.get(&local_seid).ok_or(NodeError::NoSession)?;
        let peer_seid = session.peer_seid.ok_or(NodeError::NoSession)?;
        let peer = session.peer;
        self.request_of(
            now,
            peer,
            Message::session(peer_seid, 0, body),
            Some(local_seid),
        )
    }

    /// Returns the sequence number assigned to an outstanding request.
    ///
    /// The number stays the same on every retransmission. Once the request ends, this returns
    /// `None`.
    pub fn sequence(&self, request: RequestId) -> Option<u32> {
        self.ids.get(&request).copied()
    }

    /// Gives up a request. The node does not send it again.
    ///
    /// The peer may still execute it. For an establishment, the UP function may create the
    /// session. If a response comes, you get a [`ViolationKind::LateResponse`] instead of an
    /// [`Event::Response`].
    ///
    /// Returns `false` if the request has already ended.
    pub fn cancel(&mut self, now: Duration, request: RequestId) -> bool {
        let Some(sequence) = self.sequence(request) else {
            return false;
        };
        let outstanding = self.take(sequence).expect("outstanding");
        self.deadlines.remove(&(outstanding.deadline, sequence));
        self.finish(now, sequence, outstanding.to, true);
        self.abandon(&outstanding);
        self.prune_controls();
        true
    }

    /// Reserves a sequence number that the node does not use, for tests that send their own
    /// messages.
    ///
    /// Use [`release_sequence`](Self::release_sequence) to give it back.
    ///
    /// # Errors
    ///
    /// [`NodeError::NoSequence`] if no sequence number is free.
    pub fn reserve_sequence(&mut self) -> Result<u32, NodeError> {
        let sequence = self.next_free_sequence()?;
        self.reserved.insert(sequence);
        Ok(sequence)
    }

    /// Reserves a specific sequence number for a request sent with [`send_raw`](Self::send_raw).
    ///
    /// Returns `false` if the number exceeds 24 bits, is already reserved, or belongs to an
    /// outstanding or recently completed request. Call [`release_sequence`](Self::release_sequence)
    /// when the exchange ends.
    ///
    /// ```
    /// use oxirush_pfcp::{node::{Function, Node, NodeConfig}, NodeId, NtpTime};
    ///
    /// let id = NodeId::Ipv4([192, 0, 2, 1].into());
    /// let mut node = Node::new(NodeConfig::new(id, Function::Cp, NtpTime(1)));
    /// assert!(node.reserve_sequence_at(1));
    /// assert!(!node.reserve_sequence_at(1));
    /// assert_ne!(node.reserve_sequence()?, 1);
    /// assert!(node.release_sequence(1));
    /// # Ok::<(), oxirush_pfcp::node::NodeError>(())
    /// ```
    pub fn reserve_sequence_at(&mut self, sequence: u32) -> bool {
        sequence <= 0x00ff_ffff && self.sequence_free(sequence) && self.reserved.insert(sequence)
    }

    /// Gives a reserved sequence number back to the node.
    ///
    /// Returns `false` if it was not reserved.
    pub fn release_sequence(&mut self, sequence: u32) -> bool {
        self.reserved.remove(&sequence)
    }

    /// Sends octets as they are, for tests.
    ///
    /// The node does not send them again, and does not expect a response. A response causes an
    /// [`Event::Violation`].
    pub fn send_raw(&mut self, to: SocketAddr, priority: u8, octets: Vec<u8>) {
        self.queue(Transmit {
            to: canonical(to),
            priority,
            octets: octets.into(),
        });
    }

    /// A response that [`screen`](Self::screen) let through: of an outstanding request,
    /// from its peer, and of its type.
    pub(super) fn handle_response(
        &mut self,
        now: Duration,
        from: SocketAddr,
        octets: &[u8],
        message: OwnedMessage,
    ) {
        // A discarded response leaves its request outstanding: it is sent again.
        if !self.note_recovery(from, octets, &message.body) {
            return;
        }
        let sequence = message.header.sequence;
        let request = self.take(sequence).expect("outstanding");
        self.deadlines.remove(&(request.deadline, sequence));
        self.finish(now, sequence, from, false);
        self.note_controls(now, from, octets, &message.body, request.local_seid);
        self.response_effects(now, from, octets, &request, &message);
        if !request.heartbeat {
            self.events.push_back(Event::Response {
                request: request.id,
                message,
            });
        }
    }

    /// Send a request with the next sequence number, and keep it until its response.
    pub(super) fn send(
        &mut self,
        now: Duration,
        to: SocketAddr,
        mut message: Message,
        pending: Pending,
    ) -> Result<RequestId, NodeError> {
        let Pending {
            heartbeat,
            local_seid,
            mark,
            change,
            local_address,
            features,
        } = pending;
        let sequence = self.next_free_sequence()?;
        message.header.sequence = sequence;
        let octets = message.encode()?;
        let id = RequestId(self.next_request);
        self.next_request += 1;
        let priority = message
            .header
            .priority
            .unwrap_or(self.config.default_priority);
        let message_type = message.body.message_type();
        let deadline = now.saturating_add(self.config.t1);
        self.deadlines.insert((deadline, sequence));
        self.ids.insert(id, sequence);
        if heartbeat {
            self.beating.insert(to);
        }
        if let Some(mark) = mark.filter(|_| change.of_f_seid()) {
            self.sessions.set_changing(mark, true);
        }
        self.outstanding.insert(
            sequence,
            Outstanding {
                id,
                association: self.owner(to, message_type, local_seid),
                to,
                message_type,
                octets: octets.into(),
                deadline,
                attempts: 0,
                priority,
                heartbeat,
                local_seid,
                mark,
                change,
                local_address,
                features,
            },
        );
        self.transmits[usize::from(priority.min(15))].push_back(Queued::Request(sequence, id));
        Ok(id)
    }

    /// An old request or reply must not act on the next association at this address.
    ///
    /// With `sessions_stay`, the requests of the sessions that the node still has go on, as
    /// requests of the association that has the session now.
    pub(super) fn retire(&mut self, mark: u64, now: Option<Duration>, sessions_stay: bool) {
        self.answers.forget_association(mark);
        let retired =
            |request: &Outstanding| request.message_type != 5 && request.association == Some(mark);
        self.fail_all(now, |node, request| {
            let goes_on =
                sessions_stay && request.message_type >= 52 && node.session_of(request).is_some();
            retired(request) && !goes_on
        });
        for request in self.outstanding.values_mut().filter(|r| retired(r)) {
            let local = request.mark.and_then(|mark| self.sessions.of_mark(mark));
            let session = local.and_then(|local| self.sessions.get(&local));
            let owner = session.and_then(|session| self.associations.get(&session.node));
            request.association = owner.map(|association| association.mark);
        }
    }

    /// Ends the outstanding requests that `which` selects with [`Failure::AssociationEnded`].
    pub(super) fn fail_all(
        &mut self,
        now: Option<Duration>,
        which: impl Fn(&Self, &Outstanding) -> bool,
    ) {
        let pending: Vec<_> = self
            .outstanding
            .iter()
            .filter(|(_, request)| which(self, request))
            .map(|(sequence, _)| *sequence)
            .collect();
        for sequence in pending {
            // A local release has no timestamp. Keep the sequence through its next deadline.
            let request = &self.outstanding[&sequence];
            self.fail(
                now.unwrap_or(request.deadline),
                request.to,
                sequence,
                Failure::AssociationEnded,
            );
        }
    }

    /// The outstanding request of `sequence`, which is no longer.
    pub(super) fn take(&mut self, sequence: u32) -> Option<Outstanding> {
        let request = self.outstanding.remove(&sequence)?;
        self.ids.remove(&request.id);
        if request.heartbeat {
            self.beating.remove(&request.to);
        }
        if let Some(mark) = request.mark.filter(|_| request.change.of_f_seid()) {
            self.sessions.set_changing(mark, false);
        }
        Some(request)
    }

    fn sequence_free(&self, sequence: u32) -> bool {
        let lowest = SocketAddr::new(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED), 0);
        let recent = self
            .finished
            .range((sequence, lowest)..)
            .next()
            .is_some_and(|((finished, _), _)| *finished == sequence);
        !self.outstanding.contains_key(&sequence) && !self.reserved.contains(&sequence) && !recent
    }

    /// The next sequence number of no outstanding, reserved or recent request.
    pub(super) fn next_free_sequence(&mut self) -> Result<u32, NodeError> {
        for _ in 0..=0x00ff_ffff {
            let sequence = self.next_sequence;
            self.next_sequence = (self.next_sequence + 1) & 0x00ff_ffff;
            if self.sequence_free(sequence) {
                return Ok(sequence);
            }
        }
        Err(NodeError::NoSequence)
    }

    /// End the request of `sequence` to `from` without its response.
    pub(super) fn fail(
        &mut self,
        now: Duration,
        from: SocketAddr,
        sequence: u32,
        failure: Failure,
    ) {
        if self
            .outstanding
            .get(&sequence)
            .is_none_or(|request| request.to != from)
        {
            return;
        }
        let request = self.take(sequence).expect("outstanding");
        let (id, deadline, heartbeat) = (request.id, request.deadline, request.heartbeat);
        self.deadlines.remove(&(deadline, sequence));
        self.finish(now, sequence, from, failure == Failure::AssociationEnded);
        self.abandon(&request);
        if !heartbeat {
            self.events.push_back(Event::Failed {
                request: id,
                to: from,
                failure,
            });
        }
    }

    /// A Version Not Supported Response, whose sequence number says nothing (§7.2.2.2):
    /// every request to the peer fails.
    pub(super) fn version_not_supported(&mut self, now: Duration, from: SocketAddr, octets: &[u8]) {
        let to_peer: Vec<u32> = self
            .outstanding
            .iter()
            .filter(|(_, request)| request.to == from)
            .map(|(sequence, _)| *sequence)
            .collect();
        if to_peer.is_empty() {
            self.violation(from, ViolationKind::UnknownSequence, octets);
        }
        for sequence in to_peer {
            self.fail(now, from, sequence, Failure::VersionNotSupported);
        }
    }

    /// A request that had its response, or that the node gave up, kept until `keep`.
    pub(super) fn finish(
        &mut self,
        now: Duration,
        sequence: u32,
        peer: SocketAddr,
        given_up: bool,
    ) {
        let until = now.saturating_add(self.config.keep);
        if let Some((before, _)) = self.finished.insert((sequence, peer), (until, given_up)) {
            self.finishing.remove(&(before, sequence, peer));
        }
        self.finishing.insert((until, sequence, peer));
    }

    pub(super) fn queue(&mut self, transmit: Transmit) {
        let priority = usize::from(transmit.priority.min(15));
        self.transmits[priority].push_back(Queued::Datagram(transmit));
    }

    pub(super) fn violation(&mut self, from: SocketAddr, kind: ViolationKind, octets: &[u8]) {
        self.events.push_back(Event::Violation {
            from,
            kind,
            octets: octets.to_vec().into(),
        });
    }

    /// Answers a request.
    ///
    /// The sequence number, the SEID and the priority come from the request. The node keeps the
    /// answer and sends it again if the peer sends the request again.
    ///
    /// To accept an establishment, add the F-SEID of this node (`with_up_f_seid`), with a SEID
    /// from [`new_session`](Self::new_session).
    ///
    /// # Errors
    ///
    /// - [`NodeError::WrongResponse`]: the body is not the response of the request.
    /// - [`NodeError::Answered`] and [`NodeError::Forgotten`]: the request no longer waits.
    /// - [`NodeError::NoFSeid`]: the answer accepts an establishment, and has no F-SEID.
    /// - [`NodeError::SeidZero`] and [`NodeError::SeidInUse`]: the local SEID in the answer to
    ///   an establishment cannot be used.
    /// - [`NodeError::Encode`]: the body cannot be encoded.
    pub fn respond<'b>(
        &mut self,
        now: Duration,
        request: &Received,
        body: impl Into<Body<'b>>,
    ) -> Result<(), NodeError> {
        let body = body.into();
        if body.message_type() != request.message_type + 1 {
            return Err(NodeError::WrongResponse);
        }
        let key = (request.from, request.sequence);
        self.answers.prune(now);
        if self.answers.answered(&key, request.id) {
            return Err(NodeError::Answered);
        }
        if !self.answers.waits(&key, request.id) {
            return Err(NodeError::Forgotten);
        }
        if let Body::SessionEstablishmentResponse(response) = &body {
            match response.up_f_seid.as_ref().map(|f_seid| f_seid.seid) {
                None if super::sessions::accepts(&body) => return Err(NodeError::NoFSeid),
                Some(0) => return Err(NodeError::SeidZero),
                Some(seid) if self.in_use(seid) => return Err(NodeError::SeidInUse),
                _ => {}
            }
        }
        let plain = body.is_plain_answer();
        let header = self.response_header(request);
        self.respond_with(now, request, header, body, Delivery::Send, plain)
    }

    /// Answers a request that hands a session over from another SMF (§5.22.2).
    ///
    /// `local_seid` is the session that you created for it with
    /// [`adopt_session`](Self::adopt_session). The answer goes to the peer's SEID of that session.
    ///
    /// # Errors
    ///
    /// Those of [`respond`](Self::respond), and [`NodeError::NotAHandover`] if the request does
    /// not hand a session over.
    pub fn respond_as<'b>(
        &mut self,
        now: Duration,
        request: &Received,
        local_seid: u64,
        body: impl Into<Body<'b>>,
    ) -> Result<(), NodeError> {
        let request = request.of_session(local_seid);
        self.respond(now, &request.ok_or(NodeError::NotAHandover)?, body)
    }

    /// Returns the header [`respond`](Self::respond) would use now for a
    /// request received by this node. This leaves the send queue unchanged.
    /// Call `respond` to check that the request still awaits a reply and to send it.
    ///
    /// The response copies the request's sequence number. For a session it
    /// also copies the priority and uses the peer's SEID. An establishment
    /// supplies that SEID in its CP F-SEID. Other requests follow their
    /// original session through any moves. If the peer's SEID is unknown or
    /// that session has ended, the header has SEID zero (§7.2.2.4.2), even
    /// when a new session has the same local SEID.
    pub fn response_header(&self, request: &Received) -> Header {
        if is_node_related(request.message_type) {
            return Header::node(request.sequence);
        }
        let seid = match request.message_type {
            50 => request.peer_seid,
            _ => self
                .answered_session(request)
                .and_then(|local| self.sessions.get(&local))
                .and_then(|session| session.peer_seid),
        };
        Header {
            priority: request.priority,
            ..Header::session(seid.unwrap_or(0), request.sequence)
        }
    }

    /// Answers a request with any message, for tests.
    ///
    /// `delivery` says whether the node sends and keeps the message. You can call this more than
    /// once for a request. The last message that the node keeps is the one for retransmissions.
    ///
    /// The node changes as if it were the peer that reads the message:
    ///
    /// | Message | Effect |
    /// |---------|--------|
    /// | The response of a request that waits | It answers the request, as [`respond`](Self::respond) does |
    /// | A matching response with another version, or that does not decode | Only its request ends |
    /// | A Version Not Supported Response | Every request of the peer ends |
    /// | Any other | None |
    ///
    /// After a request has ended, a further message has no effect on the node.
    ///
    /// # Errors
    ///
    /// [`NodeError::Encode`] if the message cannot be encoded.
    pub fn respond_message(
        &mut self,
        now: Duration,
        request: &Received,
        message: Message,
        delivery: Delivery,
    ) -> Result<(), NodeError> {
        self.answers.prune(now);
        self.respond_with(now, request, message.header, message.body, delivery, false)
    }

    /// Answers a request, and keeps the answer for its retransmissions.
    ///
    /// The node changes as the peer reads the answer. The peer reads a `plain` answer as the
    /// message itself. Any other is decoded ([`peer_reads`](Self::peer_reads)).
    pub(super) fn respond_with(
        &mut self,
        now: Duration,
        request: &Received,
        header: Header,
        body: Body,
        delivery: Delivery,
        plain: bool,
    ) -> Result<(), NodeError> {
        let message = Message { header, body };
        let octets = message.encode()?;
        let key = (request.from, request.sequence);
        if delivery == Delivery::Forget {
            // A responder that lost its state: no answer kept, and nothing changed.
            self.answers.forget(&key, request.id);
            return Ok(());
        }
        let expires = now.saturating_add(self.config.keep);
        let reads = match plain {
            true => alloc::vec![Read::Takes(request.sequence, message)],
            // A forgotten request can share a sequence number with a new one.
            false
                if self
                    .answers
                    .open(&key)
                    .is_some_and(|open| open.id == request.id) =>
            {
                self.peer_reads(request.from, &octets)
            }
            false => Vec::new(),
        };
        self.answers
            .answer(key, request.id, octets.clone(), expires);
        for read in reads {
            match read {
                Read::Takes(sequence, message) => {
                    let Some(taken) = self.answers.end(&(request.from, sequence)) else {
                        continue;
                    };
                    // The caller's own, which an answer of a handover gives its session.
                    let taken = match taken.id == request.id {
                        true => request.clone(),
                        false => taken,
                    };
                    self.answered_effects(now, &taken, &message);
                }
                Read::Ends(sequence) => {
                    self.answers.end(&(request.from, sequence));
                }
                Read::EndsAll => {
                    for sequence in self.answers.open_of(request.from) {
                        self.answers.end(&(request.from, sequence));
                    }
                }
            }
        }
        self.prune_controls();
        if delivery == Delivery::Send {
            self.queue(Transmit {
                to: request.from,
                priority: self.priority_of(request),
                octets: octets.into(),
            });
        }
        Ok(())
    }

    /// What `peer` does with the octets of an answer.
    ///
    /// The peer reads them as a node reads a datagram. It accepts bundled messages if both sides
    /// announced BUNDL (§6.5).
    fn peer_reads<'o>(&self, peer: SocketAddr, octets: &'o [u8]) -> Vec<Read<'o>> {
        let parts = read_datagram(
            octets,
            |_| {
                let association = self.association_of(peer)?;
                Some(association.own.bundl && association.set.features.bundl)
            },
            |seid| {
                let local = self.local_seid_of(peer, seid)?;
                Some(self.sessions.get(&local)?.peer.ip())
            },
        );
        let mut reads = Vec::new();
        for part in parts {
            let (this, header, message_type) = match part {
                Part::Message(this, header, message_type)
                | Part::OtherVersion(this, header, message_type) => (this, header, message_type),
                Part::TooShort(_) | Part::Refused(..) => continue,
            };
            if message_type == 11 {
                reads.push(Read::EndsAll);
                continue;
            }
            let sequence = header.sequence;
            let Some(open) = self.answers.open(&(peer, sequence)) else {
                continue;
            };
            if message_type != open.message_type + 1 {
                continue;
            }
            if header.version != 1 {
                reads.push(Read::Ends(sequence));
                continue;
            }
            reads.push(match Message::decode(this) {
                Ok(message) => Read::Takes(sequence, message),
                Err(_) => Read::Ends(sequence),
            });
        }
        reads
    }

    /// Forgets a request that you do not answer.
    ///
    /// If the peer sends it again, you get it again.
    pub fn forget(&mut self, request: &Received) {
        let key = (request.from, request.sequence);
        if self.answers.waits(&key, request.id) {
            self.answers.forget(&key, request.id);
        }
    }
}

/// What the peer of the node does with a message of an answer to one of its requests: the
/// message borrows the octets of the answer, which the node reads before it sends them.
enum Read<'o> {
    /// It takes the response of its request of this sequence number.
    Takes(u32, Message<'o>),
    /// It ends the request of this sequence number unread: a response of another version
    /// (§7.6.2), or whose Message Length or IEs do not decode (§7.6.1, §7.6.3).
    Ends(u32),
    /// It ends every request to the node: a Version Not Supported Response (§7.2.1A).
    EndsAll,
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use super::*;

    /// Once the 2^24 sequence numbers wrap, the node gives none of a request that it has
    /// outstanding, that it reserved or that finished lately (§6.4, §7.2.2.2).
    #[test]
    fn a_sequence_number_in_use_is_not_given_again_once_the_numbers_wrap() {
        let at = Duration::from_secs(1);
        let smf = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
        let config = NodeConfig {
            heartbeat: None,
            ..NodeConfig::new(smf, Function::Cp, NtpTime(1))
        };
        let mut node = Node::new(config);
        let upf = SocketAddr::from(([10, 0, 0, 2], 8805));
        node.next_sequence = 0x00ff_fffd;
        let heartbeat =
            || Message::node(0, HeartbeatRequest::new(RecoveryTimeStamp::new(NtpTime(1))));
        let reserved = node.reserve_sequence().unwrap();
        let outstanding = [0, 1].map(|_| node.request(at, upf, heartbeat()).unwrap());
        node.finish(at, 1, upf, false);
        assert_eq!(reserved, 0x00ff_fffd);
        assert_eq!(
            outstanding.map(|id| node.sequence(id).unwrap()),
            [0x00ff_fffe, 0x00ff_ffff]
        );
        // The numbers wrap at 2^24: 0 is free, then each number in use is passed over
        assert_eq!(node.next_free_sequence(), Ok(0));
        node.next_sequence = 0x00ff_fffd;
        assert_eq!(node.next_free_sequence(), Ok(0));
        // A number that finished lately, and one beyond it
        node.next_sequence = 1;
        assert_eq!(node.next_free_sequence(), Ok(2));
        node.next_sequence = 0;
        node.finish(at, 5, upf, false);
        assert_eq!(node.next_free_sequence(), Ok(0));
    }
}
