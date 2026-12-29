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

//! A PFCP node without I/O, for an SMF, a UPF or a test tool.
//!
//! You give a [`Node`] the datagrams that arrive and the current time. It gives you the
//! datagrams to send, the events, and the time at which to call it again:
//!
//! ```no_run
//! use std::io::ErrorKind;
//! use std::net::UdpSocket;
//! use std::time::{Duration, Instant};
//!
//! use oxirush_pfcp::node::{Event, Function, Node, NodeConfig};
//! use oxirush_pfcp::*;
//!
//! // A UPF that accepts every association
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let id = NodeId::Ipv4([10, 0, 0, 2].into());
//!     let started = NtpTime::from_unix(1_700_000_000);
//!     let mut node = Node::new(NodeConfig::new(id.clone(), Function::Up, started));
//!     let socket = UdpSocket::bind("10.0.0.2:8805")?;
//!     let clock = Instant::now();
//!     let mut buffer = vec![0; 65_535];
//!     loop {
//!         node.handle_timeout(clock.elapsed());
//!         while let Some(event) = node.poll_event() {
//!             if let Event::Request { request, message } = event
//!                 && let Body::AssociationSetupRequest(_) = message.body
//!             {
//!                 let accepted = CauseValue::RequestAccepted;
//!                 let started = RecoveryTimeStamp::new(started);
//!                 let features = UpFunctionFeatures { ftup: true, ..Default::default() };
//!                 let answer = AssociationSetupResponse::new(id.clone(), accepted, started)
//!                     .with_up_function_features(features);
//!                 // One failed answer does not end the loop
//!                 if let Err(error) = node.respond(clock.elapsed(), &request, answer) {
//!                     eprintln!("no answer: {error}");
//!                 }
//!             }
//!         }
//!         while let Some(datagram) = node.poll_transmit() {
//!             if let Err(error) = socket.send_to(&datagram.octets, datagram.to) {
//!                 eprintln!("not sent to {}: {error}", datagram.to);
//!             }
//!         }
//!         // Wait for a datagram, or until the next timer. A socket refuses a wait of 0
//!         let wait = node.poll_timeout().map(|at| at.saturating_sub(clock.elapsed()));
//!         socket.set_read_timeout(wait.map(|wait| wait.max(Duration::from_millis(1))))?;
//!         match socket.recv_from(&mut buffer) {
//!             Ok((length, from)) => {
//!                 node.handle_datagram(clock.elapsed(), from, &buffer[..length]);
//!             }
//!             Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
//!             Err(error) => return Err(error.into()),
//!         }
//!     }
//! }
//! ```
//!
//! The current time is a [`Duration`] since a start that you choose. It must not go back.
//!
//! # What the node does
//!
//! - It assigns sequence numbers, retransmits requests, and matches responses (§6.4).
//! - It answers a retransmitted request with the first answer.
//! - By default it answers heartbeats and sends them to associated peers (§6.2.2).
//! - It tracks associations and sessions (§6.2.6 to §6.2.8, §6.3).
//! - It tracks the load and the overload of its peers, and holds requests back for an
//!   overloaded peer (§6.2.3, §6.2.4).
//! - It reads bundled messages, if both peers support them (§6.5).
//!
//! # What the node answers for you
//!
//! - A heartbeat, unless you set [`NodeConfig::answer_heartbeats`] to `false`.
//! - A request that does not decode, if its response can carry a Cause.
//! - A message in an unsupported version, if its header is complete (§7.6.2).
//!   The node sends its highest version and ends a matching request with
//!   [`Failure::Malformed`].
//!
//!   The node never answers a Version Not Supported Response. Its sequence number says nothing
//!   (§7.2.2.2), so the node ends all outstanding requests to that peer with
//!   [`Failure::VersionNotSupported`].
//! - A session request from a peer without an association, and an update or release of an
//!   association that does not exist.
//! - A request for a session that the node does not have.
//! - An establishment with SEID 0 in its CP F-SEID.
//!
//! The node drops a request that a node of its [`Function`] does not receive, and requests over the
//! limits of [`NodeConfig`]. Every other request is an [`Event::Request`]. Answer it with
//! [`Node::respond`].
//!
//! If a UP function announces a graceful shutdown in an Association Update Request,
//! stop creating sessions on it (§5.8.2). The association stays active until release.
//! As the CP function, initiate the release before the grace period expires (§6.2.7.3).

mod controls;
mod delivery;
mod inbound;
mod peers;
mod sessions;
mod state;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use crate::enums::{CauseValue, TimerUnit};
use crate::fields::NtpTime;
use crate::header::Header;
use crate::message::{
    Body, Message, OwnedMessage, datagram_parts, is_node_related, is_request, message_type_info,
};
use crate::registry::*;
use crate::values::*;
use crate::values_figures::*;

pub use controls::{LoadControl, OverloadControl};
use controls::{Overloads, Scope};
use delivery::{Change, Outstanding, Pending};
use inbound::{Effect, Part, read_datagram};
use peers::{Heartbeats, key_of, peer_key};
use state::{Answers, Digest, Features, Recovery, Sessions, SetOf};
pub use state::{Association, Session};

/// The role of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Function {
    /// A CP function, such as an SMF, SGW-C or PGW-C. It creates sessions.
    Cp,
    /// A UP function, such as a UPF, SGW-U or PGW-U.
    Up,
}

/// The configuration of a [`Node`].
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// The Node ID, for the answers that the node writes itself.
    pub node_id: OwnedNodeId,
    /// The role of the node.
    pub function: Function,
    /// The time at which the node started (§8.2.65).
    pub recovery_time_stamp: NtpTime,
    /// The time to wait for a response before the request is sent again: T1 (§6.4). At least
    /// 1 ms.
    pub t1: Duration,
    /// How often a request is sent again: N1 (§6.4).
    pub n1: u8,
    /// The time between two heartbeats to an associated peer. At least 1 ms. `None` sends none.
    pub heartbeat: Option<Duration>,
    /// Answer incoming Heartbeat Requests automatically.
    ///
    /// Set this to `false` to receive each request as an [`Event::Request`] and answer it
    /// yourself. This does not change the interval for sending heartbeats.
    pub answer_heartbeats: bool,
    /// How long the node remembers a finished exchange.
    ///
    /// It applies to an answer, for retransmissions of its request; to a request that you have
    /// not answered; to a request of the node, to recognize a late response; and to a deleted
    /// session that waits for its last usage reports ([`Event::SessionEnded`]).
    pub keep: Duration,
    /// The priority of a message that has none, from 0 (the highest) to 15 (§6.2.4.5.2).
    pub default_priority: u8,
    /// Whether the node drops some of its session requests to an overloaded peer (§6.2.4.4).
    pub throttling: bool,
    /// Throttling drops requests of priority 0 up to this one last (§6.2.4.5.1). `None` treats
    /// all priorities alike.
    pub priority_up_to: Option<u8>,
    /// How many requests of peers the node remembers.
    ///
    /// If the node is full, it forgets its oldest answers for a new request. If all requests
    /// still wait for your answer, it drops the new one. [`Node::counters`] counts both. The
    /// node also remembers the Recovery Time Stamps of this many peers without an association.
    pub capacity: usize,
    /// The port to which the node sends its requests to a peer that set up the association or the
    /// session.
    ///
    /// - `Some(8805)`, the default: this port. The node identifies a peer by its IP address.
    /// - `None`: the port that the peer used. The node identifies a peer by its address and port.
    ///   Use it for tests with other ports, or with several nodes on one address.
    ///
    /// If the node sets up the association or the session, it uses the port that you pass to
    /// [`Node::request`].
    pub request_port: Option<u16>,
    /// How many requests from hosts without an association can wait for your answer at once.
    ///
    /// The node drops the others ([`Counters::refused`]). Session requests of an existing
    /// session do not count.
    pub strangers: usize,
}

impl NodeConfig {
    /// Creates a configuration with these defaults:
    ///
    /// | Field | Default |
    /// |-------|---------|
    /// | `t1` | 3 s |
    /// | `n1` | 3 |
    /// | `heartbeat` | Every 60 s |
    /// | `answer_heartbeats` | `true` |
    /// | `keep` | 24 s |
    /// | `default_priority` | 8 |
    /// | `throttling` | `true` |
    /// | `priority_up_to` | `None` |
    /// | `capacity` | 65,536 |
    /// | `request_port` | 8805 |
    /// | `strangers` | 16 |
    ///
    /// `recovery_time_stamp` is the time at which the node started.
    pub fn new(node_id: NodeId<'_>, function: Function, recovery_time_stamp: NtpTime) -> Self {
        Self {
            node_id: node_id.into_owned(),
            function,
            recovery_time_stamp,
            t1: Duration::from_secs(3),
            n1: 3,
            heartbeat: Some(Duration::from_secs(60)),
            answer_heartbeats: true,
            keep: Duration::from_secs(24),
            default_priority: 8,
            throttling: true,
            priority_up_to: None,
            capacity: 65_536,
            request_port: Some(PORT),
            strangers: 16,
        }
    }
}

/// The UDP port of PFCP.
pub const PORT: u16 = 8805;

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// The destination. It is an IPv4 address for an IPv4 peer. An IPv6 socket needs the
    /// IPv4-mapped address ([`Ipv4Addr::to_ipv6_mapped`](core::net::Ipv4Addr::to_ipv6_mapped)).
    pub to: SocketAddr,
    /// The priority, from 0 (the highest) to 15.
    pub priority: u8,
    /// The octets.
    pub octets: Datagram,
}

/// The octets of a datagram or of a message.
///
/// They can contain a key, so `Debug` prints only their number.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Datagram(pub Vec<u8>);

impl core::fmt::Debug for Datagram {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "Datagram({} octets)", self.0.len())
    }
}

impl core::ops::Deref for Datagram {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl From<Vec<u8>> for Datagram {
    fn from(octets: Vec<u8>) -> Self {
        Self(octets)
    }
}

/// What a node dropped to limit its memory, since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Counters {
    /// Answers that the node forgot before [`NodeConfig::keep`], to make room. If the peer sends
    /// such a request again, you get it again.
    pub evicted: u64,
    /// Requests that the node dropped because too many wait for your answer. The peer sends them
    /// again.
    pub refused: u64,
}

/// Identifies a request that the node sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub u64);

/// A request that the node received. Pass it to [`Node::respond`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The sender.
    pub from: SocketAddr,
    /// The message type.
    pub message_type: u8,
    /// The sequence number. The response has the same one.
    pub sequence: u32,
    /// The priority in the header, if any (§6.2.4.5.2). The response has the same one.
    pub priority: Option<u8>,
    /// The local SEID of the session.
    ///
    /// It differs from the SEID in the header while the session moves to another SEID.
    pub seid: Option<u64>,
    /// The SEID that the peer chose, in an establishment.
    pub peer_seid: Option<u64>,
    /// The Node ID in the request, if any.
    pub node_id: Option<OwnedNodeId>,
    /// The association in place when this request arrived.
    pub(crate) association: Option<u64>,
    /// The mark of the session of `seid` when the request came.
    pub(crate) mark: Option<u64>,
    /// What changes if you accept the request.
    pub(crate) effect: Effect,
    /// Whether the request is for a session or an association of another peer (§5.22).
    ///
    /// Another SMF of an SMF set can send such a request:
    ///
    /// - a modification or deletion of a session of another peer;
    /// - an update or release of an association of another peer;
    /// - a report with SEID 0, which hands a session over ([`Node::adopt_session`]).
    ///
    /// You accept or reject it. If you accept a modification, the session moves to the
    /// association of the sender.
    pub stranger: bool,
    /// The number of the request, over all that the node gave out.
    pub(crate) id: u64,
}

impl Received {
    /// The same request with `local_seid`, if it hands a session over (§5.22.2).
    pub(crate) fn of_session(&self, local_seid: u64) -> Option<Self> {
        (self.message_type == 56 && self.seid == Some(0)).then(|| Self {
            seid: Some(local_seid),
            ..self.clone()
        })
    }
}

/// What happens to a response of [`Node::respond_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Sends it, and keeps it for retransmissions of the request.
    Send,
    /// Keeps it for retransmissions, but does not send it. This simulates a lost response.
    CacheOnly,
    /// Does nothing with it, and forgets the request. A retransmission then arrives as a new
    /// request. This simulates a peer that lost its state.
    Forget,
}

/// Why a request of the node ended without a usable response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// No response came, although the request was sent again N1 times (§6.4).
    Timeout,
    /// The association of the request ended or was replaced.
    ///
    /// A request of a session does not end if the session goes on, such as a usage report of a
    /// session that a new association setup retains. In a CP function, a new association also ends
    /// the requests of its sessions. Send them again if the UP function kept the session.
    AssociationEnded,
    /// The peer does not support version 1 of PFCP (§7.6.2). Every outstanding request to it
    /// fails.
    VersionNotSupported,
    /// The response does not decode or uses an unsupported version.
    Malformed(crate::Error),
}

impl core::fmt::Display for Failure {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            Self::Timeout => write!(f, "no response from the peer (TS 29.244 6.4)"),
            Self::AssociationEnded => write!(f, "the PFCP association ended"),
            Self::VersionNotSupported => write!(
                f,
                "the peer does not support version 1 of PFCP (TS 29.244 7.6.2)"
            ),
            Self::Malformed(error) => write!(f, "the response does not decode: {error}"),
        }
    }
}

/// How a peer broke the protocol ([`Event::Violation`]).
///
/// The node discards the message, unless the kind says something else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViolationKind {
    /// A second response to a request (§6.4).
    DuplicateResponse,
    /// A response with a sequence number that no request of the node has (§6.4).
    UnknownSequence,
    /// A response to a request that the node gave up.
    LateResponse,
    /// A response from another peer than the one that got the request.
    WrongPeer,
    /// A response of another type than the request needs (§7.6.5).
    WrongResponseType,
    /// A request with the sequence number of an earlier request, but with other octets (§6.4).
    /// The earlier one still waits for its answer.
    ///
    /// The node compares the length and a 64-bit hash without a key. A sender can create two
    /// requests with the same hash, which the node then takes for the same request.
    ChangedRetransmission,
    /// A message type that PFCP does not have (§7.6.4).
    UnknownMessage,
    /// A request that a node of this [`Function`] does not receive, such as an establishment
    /// at a CP function (§7.6.5).
    WrongDirection,
    /// A session or node request from a host without an association, or an establishment with
    /// the Node ID of another node (§6.2.6).
    ///
    /// The node answers "No established PFCP Association".
    SessionWithoutAssociation,
    /// A session request with a SEID of no session of the peer (§7.2.2.4.2).
    ///
    /// The node answers "Session context not found".
    UnknownSeid,
    /// An update or release of an association that does not exist (§6.2.7, §6.2.8).
    ///
    /// The node answers "No established PFCP Association".
    UnknownNode,
    /// Load control information with a known sequence number and other values, or with a new
    /// number and the same values (§6.2.3.3.2).
    ///
    /// The node processes the rest of the message.
    LoadControlSequence,
    /// Overload control information with a known sequence number and other values
    /// (§6.2.4.3.2.1).
    ///
    /// The node processes the rest of the message.
    OverloadControlSequence,
    /// A node message, such as a heartbeat, bundled with other messages (§6.5).
    BundledNodeMessage,
    /// A session message bundled with messages for another address of the node (§6.5).
    BundledPeers,
    /// Bundled messages from a host without an association or session (§6.5).
    BundledWithoutAssociation,
    /// Bundled messages, although one side did not announce the feature BUNDL (§6.5).
    BundlingNotAgreed,
    /// The peer chose SEID 0, which no session can have (§7.2.2.4.2).
    ///
    /// The node answers such an establishment with "Mandatory IE incorrect". You get any other
    /// message. After such a response to an establishment, the node has no session. After any
    /// other message, the session keeps the SEID that it had.
    SeidZero,
    /// A heartbeat or an establishment has an earlier Recovery Time Stamp than the last one
    /// from the same PFCP entity (TS 23.007 §19A).
    ///
    /// A single one is an old message that came late. If they go on, the peer restarted and
    /// its clock went back. The network works, but the node discards every heartbeat of the
    /// peer, and [`Event::PeerDown`] follows. A new association ends this.
    ///
    /// Only a peer with an association or a session causes this.
    EarlierRecoveryTimeStamp {
        /// The stamp in the message.
        received: NtpTime,
        /// The last stamp.
        known: NtpTime,
    },
}

/// Which part of a peer load or overload control information is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlScope {
    /// The whole peer, by its Node ID (§6.2.3.3.1).
    Node(OwnedNodeId),
    /// One address of a UP function (§6.2.4.3.1). The port is 0, unless
    /// [`NodeConfig::request_port`] is `None`.
    Address(SocketAddr),
}

/// Something that happened, from [`Node::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A request of a peer. Answer it with [`Node::respond`].
    Request {
        /// The request to pass to [`Node::respond`].
        request: Received,
        /// The message.
        message: OwnedMessage,
    },
    /// The response to a request of yours.
    Response {
        /// The request.
        request: RequestId,
        /// The response.
        message: OwnedMessage,
    },
    /// A request of yours ended without a usable response.
    ///
    /// If it was an establishment, its local SEID is free again.
    Failed {
        /// The request.
        request: RequestId,
        /// The peer.
        to: SocketAddr,
        /// The reason.
        failure: Failure,
    },
    /// A new association with a peer (§6.2.6).
    ///
    /// The node forgets the load, the overload and the Recovery Time Stamp of the peer.
    Associated {
        /// The peer.
        peer: SocketAddr,
        /// The Node ID of the peer.
        node_id: OwnedNodeId,
        /// Whether it replaces an association of the same Node ID (§6.2.6.2.2).
        ///
        /// The peer may have restarted. As a CP function, end the old sessions with
        /// [`Node::end_sessions_of`].
        replaced: bool,
        /// The local SEIDs of the sessions that ended with the old association.
        ///
        /// This is for a UP function. It does not list the sessions that the request asked to keep
        /// (PFCP Session Retention Information).
        sessions: Vec<u64>,
    },
    /// An association ended, with its sessions.
    ///
    /// The reason is an Association Release, [`Node::end_association`], or a new association of
    /// another Node ID from the same address.
    Released {
        /// The Node ID of the peer.
        node_id: OwnedNodeId,
        /// The local SEIDs of the sessions that ended (§6.2.8).
        sessions: Vec<u64>,
        /// The local SEIDs of the sessions that did not end, because the peer is part of an SMF set
        /// and both sides announced the feature MPAS (§6.2.8).
        ///
        /// - As a UP function: another association of the set has these sessions now.
        /// - As a CP function: these are all sessions of the association. End them, unless another
        ///   SMF of the set still has an association with the UP function.
        kept: Vec<u64>,
    },
    /// A peer restarted: a heartbeat or an establishment has a later Recovery Time Stamp than
    /// the last one (TS 23.007 §19A).
    ///
    /// End its sessions with [`Node::end_sessions_of`]. The node forgets its load and overload.
    ///
    /// Two cases do not cause this event:
    ///
    /// - An association setup, whatever its stamp. See `replaced` of [`Event::Associated`].
    /// - A peer whose clock went back. See [`ViolationKind::EarlierRecoveryTimeStamp`].
    PeerRestarted {
        /// The address of the PFCP entity that restarted.
        ///
        /// It is the Source IP Address of the heartbeat or the address in the CP F-SEID of the
        /// establishment, if there is one. Otherwise it is the sender. It can differ from the
        /// address of the association.
        peer: SocketAddr,
        /// The new stamp.
        recovery_time_stamp: NtpTime,
    },
    /// A peer did not answer a heartbeat, although it was sent again N1 times.
    ///
    /// The association and its sessions stay, and the node goes on with heartbeats. To give the
    /// peer up, call [`Node::end_association`].
    ///
    /// Check for a [`ViolationKind::EarlierRecoveryTimeStamp`] of the peer before this event. If
    /// there is one, the peer answers, but its clock went back at a restart. A new association
    /// ends this.
    PeerDown {
        /// The peer.
        peer: SocketAddr,
    },
    /// The overload that a peer announced is over (§6.2.4.3.2).
    OverloadEnded {
        /// The peer.
        peer: SocketAddr,
    },
    /// The node ended a session, in one of these cases:
    ///
    /// - A deleted session ended without its last usage reports. A UP function can send reports
    ///   after the response to a deletion (§5.2.2.3.1). The node keeps the session for them until
    ///   [`NodeConfig::keep`] after its last message. Call [`Node::end_session`] to end it
    ///   earlier, once you have all reports.
    /// - As a UP function, you accepted an association setup that crossed your own. The session is
    ///   older than both, and the setup does not ask to keep it (§6.2.6.2.2).
    SessionEnded {
        /// The local SEID of the session.
        local_seid: u64,
    },
    /// A peer sent a request again (§6.4).
    ///
    /// You do not get the request again. If it has an answer, the node sent the answer again.
    /// The node does not report retransmissions of heartbeats it answers automatically.
    Retransmission {
        /// The peer.
        from: SocketAddr,
        /// The sequence number of the request.
        sequence: u32,
        /// Whether the node sent the answer again.
        answered: bool,
    },
    /// A peer broke the protocol.
    Violation {
        /// The peer.
        from: SocketAddr,
        /// What it did.
        kind: ViolationKind,
        /// The message.
        octets: Datagram,
    },
    /// A message does not decode, or has another version of PFCP.
    ///
    /// The node answers such a request where the specification has an answer for it (§7.6.2,
    /// §7.6.3, §7.6.7). If it is a response, the request ends with [`Event::Failed`].
    Malformed {
        /// The peer.
        from: SocketAddr,
        /// The error.
        error: crate::Error,
    },
}

/// Why the node did not send a request or an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeError {
    /// A session request needs an association with the peer (§6.2.6.2.1).
    NoAssociation,
    /// The node does not have the session, or waits for the response that establishes it or moves it
    /// to this SEID.
    NoSession,
    /// The node dropped the request because the peer is overloaded (§6.2.4.4).
    Throttled,
    /// The message is not a request.
    NotARequest,
    /// A node of this [`Function`] does not send such a request, for example an establishment
    /// from a UP function (§7.6.5).
    WrongDirection,
    /// No sequence number is free.
    NoSequence,
    /// The request already has an answer (§6.4).
    Answered,
    /// The node no longer keeps the request.
    ///
    /// The request expired, you forgot it, its association ended, or its peer restarted.
    Forgotten,
    /// The answer has another type than the request needs.
    WrongResponse,
    /// The answer accepts an establishment, but has no UP F-SEID. The peer would have a session
    /// that this node does not have.
    NoFSeid,
    /// Another session or establishment has the local SEID.
    SeidInUse,
    /// A modification that changes the CP F-SEID of the session has no response yet. Wait for it
    /// before you change the F-SEID again: the UP function could process the two in the other order.
    FSeidChanging,
    /// The local SEID is 0, which no session can have (§7.2.2.4.2).
    SeidZero,
    /// The request does not hand a session over. Only a Session Report Request with SEID 0 does
    /// (§5.22.2).
    NotAHandover,
    /// The message cannot be encoded.
    Encode(crate::Error),
}

impl core::fmt::Display for NodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            Self::NoAssociation => write!(f, "the peer has no association (TS 29.244 6.2.6.2.1)"),
            Self::NoSession => write!(
                f,
                "the node does not have the session, or waits for the response that establishes or moves it"
            ),
            Self::Throttled => write!(
                f,
                "the peer is overloaded, and the node dropped the request (TS 29.244 6.2.4.4)"
            ),
            Self::NotARequest => write!(f, "the message is not a request"),
            Self::WrongDirection => write!(
                f,
                "a node of this function does not send this request (TS 29.244 7.6.5)"
            ),
            Self::NoSequence => write!(f, "no sequence number is free"),
            Self::Answered => write!(f, "the request already has an answer (TS 29.244 6.4)"),
            Self::Forgotten => write!(
                f,
                "the request is no longer waiting for an answer (TS 29.244 6.4)"
            ),
            Self::WrongResponse => write!(f, "the answer is not a response to the request"),
            Self::NoFSeid => write!(
                f,
                "the answer accepts an establishment, but has no UP F-SEID (TS 29.244 Table 7.5.3.1-1)"
            ),
            Self::SeidInUse => write!(f, "another session has the local SEID"),
            Self::FSeidChanging => write!(
                f,
                "an earlier change of the CP F-SEID of the session has no response yet"
            ),
            Self::SeidZero => write!(f, "no session can have the SEID 0 (TS 29.244 7.2.2.4.2)"),
            Self::NotAHandover => write!(
                f,
                "the request does not hand a session over (TS 29.244 5.22.2)"
            ),
            Self::Encode(error) => write!(f, "the message does not encode: {error}"),
        }
    }
}

impl core::error::Error for NodeError {}

impl From<crate::Error> for NodeError {
    fn from(error: crate::Error) -> Self {
        Self::Encode(error)
    }
}

/// Whether a function sends requests of `message_type` (§6.2, §6.3).
fn sends(function: Function, message_type: u8) -> bool {
    match message_type {
        1 | 5 | 7 | 14 => true,
        3 | 9 | 16 | 50 | 52 | 54 => function == Function::Cp,
        12 | 56 => function == Function::Up,
        _ => false,
    }
}

/// Turns an IPv4-mapped IPv6 address into its IPv4 address (RFC 4291 §2.5.5.2).
///
/// A socket for both families returns such addresses, but F-SEIDs and Node IDs do not have
/// them.
fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => address,
        },
        SocketAddr::V4(_) => address,
    }
}

/// The peer with the F-SEID `fseid`, on the port of `from` (§5.6.2).
fn fseid_peer(from: SocketAddr, fseid: &FSeid) -> SocketAddr {
    let address = fseid_address(from, fseid);
    SocketAddr::new(address.unwrap_or(from.ip()), from.port())
}

/// The address of `fseid` that has the address family of `peer`.
fn fseid_address(peer: SocketAddr, fseid: &FSeid) -> Option<IpAddr> {
    match peer.ip() {
        IpAddr::V4(_) => fseid.ipv4.map(IpAddr::V4),
        IpAddr::V6(_) => fseid.ipv6.map(IpAddr::V6),
    }
}

/// A PFCP node without I/O. See the [module](self) for an example.
#[derive(Debug)]
pub struct Node {
    config: NodeConfig,
    next_sequence: u32,
    next_request: u64,
    next_seid: u64,
    next_received: u64,
    next_mark: u64,
    reserved: BTreeSet<u32>,
    outstanding: BTreeMap<u32, Outstanding>,
    /// The sequence number of each outstanding request.
    ids: BTreeMap<RequestId, u32>,
    /// The peers that have not answered the last heartbeat yet.
    beating: BTreeSet<SocketAddr>,
    /// The retransmissions, by time.
    deadlines: BTreeSet<(Duration, u32)>,
    /// The requests that ended, until `keep`: when to forget them, and whether the node gave up.
    finished: BTreeMap<(u32, SocketAddr), (Duration, bool)>,
    finishing: BTreeSet<(Duration, u32, SocketAddr)>,
    answers: Answers,
    associations: BTreeMap<Vec<u8>, Association>,
    /// The association of each peer ([`Node::same_peer`]).
    by_peer: BTreeMap<SocketAddr, Vec<u8>>,
    sessions: Sessions,
    /// The Recovery Time Stamp of each PFCP entity, by its address as [`Node::same_peer`]
    /// tells peers apart.
    ///
    /// `aging` has the entities without an association by turn. The first goes first.
    recovery: BTreeMap<SocketAddr, Recovery>,
    aging: BTreeMap<u64, SocketAddr>,
    next_turn: u64,
    heartbeats: Heartbeats,
    load: BTreeMap<Scope, LoadControl>,
    overload: Overloads,
    /// Peers whose load and overload go, unless a session or an association with them remains.
    orphans: BTreeSet<SocketAddr>,
    /// The features that the node last announced, for the peers of adopted sessions.
    features: Features,
    /// What [`Node::known`] returns for a function that announced no features.
    blank: (crate::UpFunctionFeatures, crate::CpFunctionFeatures),
    transmits: [VecDeque<Queued>; 16],
    events: VecDeque<Event>,
}

/// A queued request can end before the caller drains the queue.
#[derive(Debug)]
enum Queued {
    Request(u32, RequestId),
    Datagram(Transmit),
}

/// The first sequence number of a node that started at `start`: a random one with `std`, and
/// one from `start` without it.
///
/// A peer keeps its last answers by address and sequence number, for a retransmission (§6.4).
/// A node that starts again soon must not get them. Without `std`, the numbers of two starts
/// within a minute are more than 100,000 apart, but those of two starts within the same second
/// are equal.
fn first_sequence(start: NtpTime) -> u32 {
    #[cfg(feature = "std")]
    let number = {
        use std::hash::{BuildHasher, RandomState};
        RandomState::new().hash_one(start.0) as u32
    };
    // 2^24 divided by the golden ratio: its multiples are spread evenly
    #[cfg(not(feature = "std"))]
    let number = start.0.wrapping_mul(0x9e_3779);
    number & 0x00ff_ffff
}

impl Node {
    /// Creates a node without associations or sessions.
    pub fn new(mut config: NodeConfig) -> Self {
        // A time of zero would send each retransmission, or heartbeat, at once.
        const LEAST: Duration = Duration::from_millis(1);
        config.t1 = config.t1.max(LEAST);
        config.heartbeat = config.heartbeat.map(|interval| interval.max(LEAST));
        let sessions = Sessions::new(config.request_port);
        Self {
            next_sequence: first_sequence(config.recovery_time_stamp),
            config,
            next_request: 1,
            next_seid: 1,
            next_received: 1,
            next_mark: 1,
            reserved: BTreeSet::new(),
            outstanding: BTreeMap::new(),
            ids: BTreeMap::new(),
            beating: BTreeSet::new(),
            deadlines: BTreeSet::new(),
            finished: BTreeMap::new(),
            finishing: BTreeSet::new(),
            answers: Answers::default(),
            associations: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            sessions,
            recovery: BTreeMap::new(),
            aging: BTreeMap::new(),
            next_turn: 0,
            heartbeats: Heartbeats::default(),
            load: BTreeMap::new(),
            overload: Overloads::default(),
            orphans: BTreeSet::new(),
            features: Features::default(),
            blank: Default::default(),
            transmits: Default::default(),
            events: VecDeque::new(),
        }
    }

    /// Returns the configuration.
    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    /// The priority of the answer to `request` (§6.2.4.5.2).
    fn priority_of(&self, request: &Received) -> u8 {
        request.priority.unwrap_or(self.config.default_priority)
    }

    /// Identifies one session or association, even if its number or address is reused.
    fn mark(&mut self) -> u64 {
        let mark = self.next_mark;
        self.next_mark = self.next_mark.wrapping_add(1);
        mark
    }

    /// Returns what the node dropped to limit its memory.
    pub fn counters(&self) -> Counters {
        Counters {
            evicted: self.answers.evicted,
            refused: self.answers.refused,
        }
    }

    /// Returns the next datagram to send, by priority. Call it until it returns `None`.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.next_transmit().map(|(_, transmit)| transmit)
    }

    /// The next datagram, and the request that it sends for the first time, if it does.
    pub(crate) fn next_transmit(&mut self) -> Option<(Option<RequestId>, Transmit)> {
        for queue in &mut self.transmits {
            while let Some(queued) = queue.pop_front() {
                match queued {
                    Queued::Datagram(datagram) => return Some((None, datagram)),
                    Queued::Request(sequence, id) => {
                        let Some(request) = self.outstanding.get(&sequence).filter(|r| r.id == id)
                        else {
                            continue;
                        };
                        let transmit = Transmit {
                            to: request.to,
                            priority: request.priority,
                            octets: request.octets.clone(),
                        };
                        return Some(((request.attempts == 0).then_some(id), transmit));
                    }
                }
            }
        }
        None
    }

    /// Returns the next event. Call it until it returns `None`.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Returns the time at which to call [`handle_timeout`](Self::handle_timeout).
    ///
    /// The time changes with every call that changes the node. Read it again before you wait.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let retransmission = self.deadlines.first().map(|(deadline, _)| *deadline);
        let heartbeat = self.heartbeats.first();
        let overload = self.overload.first_end();
        let session = self.sessions.first_end();
        let answer = self.answers.first_waiting_expiry();
        [retransmission, heartbeat, overload, session, answer]
            .into_iter()
            .flatten()
            .min()
    }

    /// Does what is due at `now`, such as retransmissions and heartbeats.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.prune(now);
        while let Some(&(deadline, sequence)) = self.deadlines.first()
            && deadline <= now
        {
            self.deadlines.pop_first();
            let Some(request) = self.outstanding.get_mut(&sequence) else {
                continue;
            };
            if request.attempts < self.config.n1 {
                request.attempts += 1;
                request.deadline = now.saturating_add(self.config.t1);
                self.deadlines.insert((request.deadline, sequence));
                let priority = usize::from(request.priority.min(15));
                self.transmits[priority].push_back(Queued::Request(sequence, request.id));
                continue;
            }
            let request = self.take(sequence).expect("due");
            self.finish(now, sequence, request.to, true);
            match request.heartbeat {
                true => self.events.push_back(Event::PeerDown { peer: request.to }),
                false => {
                    self.abandon(&request);
                    self.events.push_back(Event::Failed {
                        request: request.id,
                        to: request.to,
                        failure: Failure::Timeout,
                    });
                }
            }
        }
        for peer in self.heartbeats.due(now) {
            // A peer without an association has no more heartbeats.
            if self.association_of(peer).is_none() {
                self.heartbeats.remove(&peer);
                continue;
            }
            let interval = self.config.heartbeat.unwrap_or(Duration::MAX);
            self.heartbeats.insert(peer, now.saturating_add(interval));
            if !self.beating.contains(&peer) {
                let request =
                    HeartbeatRequest::new(RecoveryTimeStamp::new(self.config.recovery_time_stamp));
                let message = Message::node(0, request);
                let heartbeat = Pending {
                    heartbeat: true,
                    ..Pending::default()
                };
                let _ = self.send(now, peer, message, heartbeat);
            }
        }
        for scope in self.overload.ended(now) {
            if let Some(overload) = self.overload.remove(&scope) {
                self.events.push_back(Event::OverloadEnded {
                    peer: overload.peer,
                });
            }
        }
        self.prune_controls();
    }

    /// Returns the association with a peer.
    pub fn association(&self, peer: SocketAddr) -> Option<&Association> {
        self.association_of(canonical(peer))
    }

    /// Returns the features that both functions announced, for [`Message::check_with`].
    ///
    /// Returns `None` if the peer has no association.
    pub fn known(&self, peer: SocketAddr) -> Option<crate::Known<'_>> {
        let association = self.association(peer)?;
        let (mut up, mut cp) = (&self.blank.0, &self.blank.1);
        let wholes = [&association.own.whole, &association.set.features.whole];
        for whole in wholes.into_iter().flatten() {
            match &**whole {
                state::Whole::Up(features) => up = features,
                state::Whole::Cp(features) => cp = features,
            }
        }
        Some(
            crate::Known::default()
                .with_up_features(up)
                .with_cp_features(cp),
        )
    }

    /// Returns the session with a local SEID.
    ///
    /// As a CP function, a session is there as soon as you send its establishment. Its `peer_seid`
    /// is `None` until the response.
    pub fn session(&self, local_seid: u64) -> Option<&Session> {
        self.sessions
            .get(&local_seid)
            .filter(|_| !self.sessions.is_held(local_seid))
    }

    /// Returns all sessions with their local SEIDs, in ascending order.
    ///
    /// This includes the sessions whose establishment has no response yet. Their `peer_seid` is
    /// `None`.
    pub fn sessions(&self) -> impl Iterator<Item = (u64, &Session)> + '_ {
        let sessions = self.sessions.iter();
        sessions
            .filter(|(seid, _)| !self.sessions.is_held(**seid))
            .map(|(seid, session)| (*seid, session))
    }

    /// Returns all associations.
    pub fn associations(&self) -> impl Iterator<Item = &Association> + '_ {
        self.associations.values()
    }

    /// Forgets what is older than `keep`.
    fn prune(&mut self, now: Duration) {
        while let Some(&(until, sequence, peer)) = self.finishing.first()
            && until <= now
        {
            self.finishing.pop_first();
            self.finished.remove(&(sequence, peer));
        }
        self.answers.prune(now);
        self.sessions.prune(now);
        for local_seid in self.sessions.ended(now) {
            self.events.push_back(Event::SessionEnded { local_seid });
        }
        self.prune_controls();
    }
}
