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

//! A [`Node`] on a Tokio UDP socket, run by a task that owns both. The [`Endpoint`] gives
//! you the requests of the peers through [`incoming`](Endpoint::incoming), each with the
//! means to answer it, and the other events through [`event`](Endpoint::event). A
//! [`Handle`] is cheap to clone: any task can use it to send requests and to read the
//! state of the node, while the endpoint keeps taking the requests of the peers:
//!
//! ```no_run
//! # use oxirush_pfcp::{endpoint::Endpoint, node::{Function, NodeConfig}, *};
//! # async fn run(mut endpoint: Endpoint, smf: std::net::SocketAddr, seid: u64) {
//! let handle = endpoint.handle();
//! let report = handle.session_request(seid, SessionReportRequest::default());
//! tokio::pin!(report);
//! loop {
//!     tokio::select! {
//!         response = &mut report => break,
//!         Some(incoming) = endpoint.incoming() => { /* answer it */ }
//!     }
//! }
//! # }
//! ```
//!
//! When a queue is full, the endpoint drops what arrives and counts it in
//! [`Statistics`]. The node then forgets a request that you did not take, so that the
//! peer's retransmission arrives again when there is room; it does the same for a
//! request whose [`Incoming`] you drop without answering. Dropping the future of one of
//! your requests cancels it ([`Node::cancel`]). To batch datagrams (`recvmmsg`,
//! `sendmmsg`), drive a [`Node`] yourself.

use std::boxed::Box;
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::vec;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::message::{Body, Message, OwnedBody, OwnedMessage};
use crate::node::{Delivery, Event, Failure, Node, NodeConfig, NodeError, Received, RequestId};

/// The largest datagram that the endpoint takes.
const DATAGRAM: usize = 65_535;

/// How many entries each queue of the endpoint holds: at least one, which a queue of
/// none is taken as.
#[derive(Debug, Clone, Copy)]
pub struct Queues {
    /// The commands of the caller to the task.
    pub commands: usize,
    /// The requests of the peers to the caller.
    pub incoming: usize,
    /// The octets that the requests of the incoming queue take decoded, at most, beyond
    /// those of their values: their boxes, lists and grouped IEs, which a few octets of
    /// the wire make, up to 195.3 times as many (SECURITY.md). A request that does not fit in
    /// a queue that holds others is dropped, as for a full queue.
    pub incoming_octets: usize,
    /// The other events to the caller.
    pub events: usize,
}

impl Default for Queues {
    /// 1,024 entries each, and 64 MiB of requests.
    fn default() -> Self {
        Self {
            commands: 1024,
            incoming: 1024,
            incoming_octets: 64 << 20,
            events: 1024,
        }
    }
}

/// What the endpoint sent, received and dropped, since it started. What its node drops
/// is in [`Node::counters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Statistics {
    /// Requests of peers dropped for a full incoming queue, of entries or of octets.
    pub incoming_dropped: u64,
    /// Events dropped for a full event queue.
    pub events_dropped: u64,
    /// Datagrams that the socket did not send.
    pub send_errors: u64,
    /// Errors of the socket when it received.
    pub receive_errors: u64,
    /// Datagrams received.
    pub received: u64,
    /// Datagrams sent.
    pub sent: u64,
}

/// The counts of [`Statistics`], which the task adds to.
#[derive(Debug, Default)]
struct Counts {
    incoming_dropped: AtomicU64,
    events_dropped: AtomicU64,
    send_errors: AtomicU64,
    receive_errors: AtomicU64,
    received: AtomicU64,
    sent: AtomicU64,
}

impl Counts {
    fn snapshot(&self) -> Statistics {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        Statistics {
            incoming_dropped: read(&self.incoming_dropped),
            events_dropped: read(&self.events_dropped),
            send_errors: read(&self.send_errors),
            receive_errors: read(&self.receive_errors),
            received: read(&self.received),
            sent: read(&self.sent),
        }
    }
}

/// Why a request of the endpoint has no response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointError {
    /// The request ended without its response: after N1 retransmissions
    /// ([`Failure::Timeout`]), or as its [`Failure`] says.
    Failed(Failure),
    /// The node did not send it.
    Node(NodeError),
    /// The task of the endpoint has ended.
    Closed,
}

impl core::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            Self::Failed(failure) => write!(f, "{failure}"),
            Self::Node(error) => write!(f, "not sent: {error}"),
            Self::Closed => write!(f, "the endpoint has ended"),
        }
    }
}

impl std::error::Error for EndpointError {}

/// A request of a peer, with what answers it. It does not keep the endpoint running, and
/// one dropped unanswered is forgotten ([`Node::forget`]): its retransmission comes again.
#[derive(Debug)]
pub struct Incoming {
    /// The request.
    pub message: OwnedMessage,
    /// Who sent it, and what the answer takes from it.
    pub request: Received,
    commands: mpsc::WeakSender<Command>,
    forgets: mpsc::UnboundedSender<Received>,
    answered: bool,
    /// The octets that it takes in the incoming queue ([`Queues::incoming_octets`]).
    held: usize,
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if !self.answered {
            let _ = self.forgets.send(self.request.clone());
        }
    }
}

impl Incoming {
    /// Answer the request, once: its sequence number, priority and SEID come from it
    /// ([`Node::respond`]).
    ///
    /// # Errors
    ///
    /// A body that is not the response of the request or that does not encode, and an
    /// endpoint that has ended.
    pub async fn respond<'b>(mut self, body: impl Into<Body<'b>>) -> Result<(), EndpointError> {
        let request = self.request.clone();
        let body = body.into().into_owned();
        // Answered once the node has the answer: cancelled or failed, the Incoming
        // dropped forgets its request, which the task also does of a failed answer.
        let answered = self
            .command(move |reply| Command::Respond {
                request,
                body,
                reply,
            })
            .await;
        self.answered = answered.is_ok();
        answered
    }

    /// Answer the request as one of the session of `local_seid`, once
    /// ([`Node::respond_as`]): the request that hands a session over, whose session the
    /// caller adopted.
    ///
    /// # Errors
    ///
    /// A request that hands no session over, which is then forgotten, and those of
    /// [`respond`](Self::respond).
    pub async fn respond_as<'b>(
        mut self,
        local_seid: u64,
        body: impl Into<Body<'b>>,
    ) -> Result<(), EndpointError> {
        let request = self.request.of_session(local_seid);
        self.request = request.ok_or(EndpointError::Node(NodeError::NotAHandover))?;
        self.respond(body).await
    }

    /// Answer the request with a message as it is, for a probe, any number of times
    /// ([`Node::respond_message`]): it changes the node as the peer reads it.
    ///
    /// # Errors
    ///
    /// A message that does not encode, and an endpoint that has ended.
    pub async fn respond_message(
        &mut self,
        message: Message<'_>,
        delivery: Delivery,
    ) -> Result<(), EndpointError> {
        let request = self.request.clone();
        let message = message.into_owned();
        let answered = self
            .command(move |reply| Command::RespondMessage {
                request,
                message,
                delivery,
                reply,
            })
            .await;
        self.answered |= answered.is_ok();
        answered
    }

    async fn command(
        &self,
        command: impl FnOnce(oneshot::Sender<Result<(), NodeError>>) -> Command,
    ) -> Result<(), EndpointError> {
        let commands = self.commands.upgrade().ok_or(EndpointError::Closed)?;
        let (reply, done) = oneshot::channel();
        commands
            .send(command(reply))
            .await
            .map_err(|_| EndpointError::Closed)?;
        drop(commands);
        done.await
            .map_err(|_| EndpointError::Closed)?
            .map_err(EndpointError::Node)
    }
}

/// The response to the request of a [`Handle`], with the ID of the request.
type Answer = Result<(RequestId, OwnedMessage), EndpointError>;

type Reply = oneshot::Sender<Answer>;

/// The end of a request whose future the caller dropped.
#[derive(Debug, PartialEq)]
enum Dropped {
    /// The request of this token had no response yet.
    Waiting(u64),
    /// The request had its response, which the future did not take.
    Answered(RequestId, OwnedMessage),
}

/// What the node does for a [`Handle`], on its state, at its time.
type OnNode = Box<dyn FnOnce(&mut Node, Duration) + Send>;

enum Command {
    Request {
        to: SocketAddr,
        message: OwnedMessage,
        token: u64,
        reply: Reply,
    },
    SessionRequest {
        local_seid: u64,
        body: OwnedBody,
        token: u64,
        reply: Reply,
    },
    Respond {
        request: Received,
        body: OwnedBody,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    RespondMessage {
        request: Received,
        message: OwnedMessage,
        delivery: Delivery,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    On(OnNode),
}

impl core::fmt::Debug for Command {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str("Command")
    }
}

/// A node on a UDP socket, run by a task of its own, which the endpoint owns: dropping
/// it ends the task soon after, and [`close`](Self::close) ends it, and frees its socket,
/// before it returns. A [`Handle`] reaches the node meanwhile.
#[derive(Debug)]
pub struct Endpoint {
    handle: Handle,
    incoming: mpsc::Receiver<Incoming>,
    /// The octets that the requests of the incoming queue take.
    queued: Arc<AtomicUsize>,
    events: mpsc::Receiver<Event>,
    /// Dropped, it ends the task.
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// What reaches the node of an [`Endpoint`]: its requests and its state, from any task.
/// It clones, and does not keep the endpoint running: once the endpoint has ended, each
/// method gives [`EndpointError::Closed`].
#[derive(Debug, Clone)]
pub struct Handle {
    local: SocketAddr,
    commands: mpsc::Sender<Command>,
    cancels: mpsc::UnboundedSender<Dropped>,
    tokens: Arc<AtomicU64>,
    statistics: Arc<Counts>,
}

impl Endpoint {
    /// Bind a socket to `address` and run a node of `config` on it, with the queues of
    /// [`Queues::default`].
    ///
    /// # Errors
    ///
    /// The socket does not bind.
    pub async fn bind(address: SocketAddr, config: NodeConfig) -> io::Result<Self> {
        Self::bind_with(address, config, Queues::default()).await
    }

    /// Bind a socket to `address` and run a node of `config` on it, with `queues`.
    ///
    /// # Errors
    ///
    /// The socket does not bind.
    pub async fn bind_with(
        address: SocketAddr,
        config: NodeConfig,
        queues: Queues,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        let local = socket.local_addr()?;
        // A channel of no entry is none to tokio: one, as the node takes its zeroes.
        let (commands, command_rx) = mpsc::channel(queues.commands.max(1));
        let (incoming_tx, incoming) = mpsc::channel(queues.incoming.max(1));
        let (events_tx, events) = mpsc::channel(queues.events.max(1));
        let (forgetting, forgets) = mpsc::unbounded_channel();
        let (cancels, cancelled) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let statistics = Arc::new(Counts::default());
        let queued = Arc::new(AtomicUsize::new(0));
        let task = Task {
            socket,
            ipv6: local.is_ipv6(),
            node: Node::new(config),
            start: Instant::now(),
            commands: command_rx,
            responder: commands.downgrade(),
            forgets,
            forgetting,
            cancelled,
            incoming: incoming_tx,
            queued: queued.clone(),
            incoming_octets: queues.incoming_octets,
            events: events_tx,
            pending: BTreeMap::new(),
            tokens: BTreeMap::new(),
            statistics: statistics.clone(),
        };
        let task = tokio::spawn(task.run(stopped));
        let handle = Handle {
            local,
            commands,
            cancels,
            tokens: Arc::new(AtomicU64::new(0)),
            statistics,
        };
        Ok(Self {
            handle,
            incoming,
            queued,
            events,
            stop,
            task,
        })
    }

    /// End the task of the endpoint, and wait until it has freed its socket. A request of
    /// a [`Handle`] that waits for its response, and the answer of an [`Incoming`], end
    /// with [`EndpointError::Closed`].
    pub async fn close(self) {
        let Self { stop, task, .. } = self;
        drop(stop);
        let _ = task.await;
    }

    /// What reaches the node: its requests and its state, beside the requests of the
    /// peers that the endpoint takes.
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// The next request of a peer: `None` once the endpoint has ended.
    pub async fn incoming(&mut self) -> Option<Incoming> {
        let incoming = self.incoming.recv().await?;
        self.queued.fetch_sub(incoming.held, Ordering::Relaxed);
        Some(incoming)
    }

    /// The next other event: associations, restarts, retransmissions, violations. A
    /// caller selects over it as over [`incoming`](Self::incoming): an event that it
    /// does not take stays queued.
    pub async fn event(&mut self) -> Option<Event> {
        self.events.recv().await
    }
}

/// The wait for the response of a request. Dropped before its end, it cancels the request,
/// or gives a response that has come already back to the task.
struct Waiting<'a> {
    token: u64,
    response: oneshot::Receiver<Answer>,
    cancels: &'a mpsc::UnboundedSender<Dropped>,
    done: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Closed before the cancel is queued: whenever the task sees the cancel, the
        // command's `reply.is_closed()` is true, and the request is not sent.
        self.response.close();
        let _ = self.cancels.send(match self.response.try_recv() {
            Ok(Ok((request, message))) => Dropped::Answered(request, message),
            _ => Dropped::Waiting(self.token),
        });
    }
}

impl Handle {
    /// The address of the socket.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// What the endpoint dropped and sent.
    pub fn statistics(&self) -> Statistics {
        self.statistics.snapshot()
    }

    /// Send a request to `to`, and wait for its response ([`Node::request`]). Dropping
    /// the future cancels the request: it is sent no more. If its response has come
    /// already, [`Endpoint::event`] gives it as an [`Event::Response`].
    ///
    /// # Errors
    ///
    /// No response after N1 retransmissions, a request that ends without its response,
    /// a request that the node does not send (no association, throttled), and an
    /// endpoint that has ended.
    pub async fn request(
        &self,
        to: SocketAddr,
        message: Message<'_>,
    ) -> Result<OwnedMessage, EndpointError> {
        let message = message.into_owned();
        self.send_request(|token, reply| Command::Request {
            to,
            message,
            token,
            reply,
        })
        .await
    }

    /// Send a session request to the session of `local_seid`, and wait for its response
    /// ([`Node::session_request`]). Dropping the future cancels the request, as with
    /// [`request`](Self::request).
    ///
    /// # Errors
    ///
    /// As [`request`](Self::request), and a session that the node does not have.
    pub async fn session_request(
        &self,
        local_seid: u64,
        body: impl Into<Body<'_>>,
    ) -> Result<OwnedMessage, EndpointError> {
        let body = body.into().into_owned();
        self.send_request(|token, reply| Command::SessionRequest {
            local_seid,
            body,
            token,
            reply,
        })
        .await
    }

    async fn send_request(
        &self,
        command: impl FnOnce(u64, Reply) -> Command,
    ) -> Result<OwnedMessage, EndpointError> {
        let token = self.tokens.fetch_add(1, Ordering::Relaxed);
        let (reply, response) = oneshot::channel();
        let mut waiting = Waiting {
            token,
            response,
            cancels: &self.cancels,
            done: false,
        };
        self.commands
            .send(command(token, reply))
            .await
            .map_err(|_| EndpointError::Closed)?;
        let answer = (&mut waiting.response).await;
        waiting.done = true;
        let (_, message) = answer.map_err(|_| EndpointError::Closed)??;
        Ok(message)
    }

    /// Do `with` on the node, in the task of the endpoint, and give what it returns: its
    /// state ([`Node::sessions`], [`Node::association`], [`Node::counters`]), a new local
    /// SEID ([`Node::new_session`]), an adopted session, the end of one, a probe's
    /// sequence number or octets. `with` takes the node and its time, which the methods
    /// of the node that take a `now` take. A request that `with` sends ends with an
    /// [`Event::Response`] or an [`Event::Failed`] from
    /// [`Endpoint::event`]; [`request`](Self::request) waits for its own.
    ///
    /// ```no_run
    /// # use oxirush_pfcp::{endpoint::Handle, node::RequestId};
    /// # async fn run(handle: Handle, request: RequestId) -> Result<(), oxirush_pfcp::endpoint::EndpointError> {
    /// let seid = handle.with(|node, _| node.new_session()).await?;
    /// let sessions = handle.with(|node, _| node.sessions().count()).await?;
    /// let cancelled = handle.with(move |node, now| node.cancel(now, request)).await?;
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// The endpoint has ended.
    pub async fn with<T: Send + 'static>(
        &self,
        with: impl FnOnce(&mut Node, Duration) -> T + Send + 'static,
    ) -> Result<T, EndpointError> {
        let (reply, answer) = oneshot::channel();
        let command = Command::On(Box::new(move |node, now| {
            let _ = reply.send(with(node, now));
        }));
        self.commands
            .send(command)
            .await
            .map_err(|_| EndpointError::Closed)?;
        answer.await.map_err(|_| EndpointError::Closed)
    }
}

struct Task {
    socket: UdpSocket,
    /// The socket is of IPv6: it sends to an IPv4 peer at its IPv4-mapped address.
    ipv6: bool,
    node: Node,
    start: Instant,
    commands: mpsc::Receiver<Command>,
    /// The commands of the answers: weak, so that they do not keep the task.
    responder: mpsc::WeakSender<Command>,
    /// The requests whose Incoming the caller dropped unanswered.
    forgets: mpsc::UnboundedReceiver<Received>,
    forgetting: mpsc::UnboundedSender<Received>,
    /// The requests whose futures the caller dropped.
    cancelled: mpsc::UnboundedReceiver<Dropped>,
    incoming: mpsc::Sender<Incoming>,
    /// The octets that the requests of the incoming queue take, and how many they may.
    queued: Arc<AtomicUsize>,
    incoming_octets: usize,
    events: mpsc::Sender<Event>,
    /// The requests that wait for their responses, with their tokens, and the requests of
    /// the tokens.
    pending: BTreeMap<RequestId, (Reply, u64)>,
    tokens: BTreeMap<u64, RequestId>,
    statistics: Arc<Counts>,
}

impl Task {
    async fn run(mut self, mut stopped: oneshot::Receiver<()>) {
        let mut buffer = vec![0; DATAGRAM];
        loop {
            self.flush().await;
            // A time beyond what an Instant holds is never.
            let wake = self
                .node
                .poll_timeout()
                .and_then(|at| self.start.checked_add(at));
            tokio::select! {
                // The endpoint ended: so does the task.
                _ = &mut stopped => return,
                received = self.socket.recv_from(&mut buffer) => {
                    match received {
                        Ok((length, from)) => {
                            self.statistics.received.fetch_add(1, Ordering::Relaxed);
                            let now = self.start.elapsed();
                            self.node.handle_datagram(now, from, &buffer[..length]);
                        }
                        Err(_) => {
                            self.statistics.receive_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Some(request) = self.forgets.recv() => self.node.forget(&request),
                Some(dropped) = self.cancelled.recv() => match dropped {
                    Dropped::Waiting(token) => {
                        if let Some(id) = self.tokens.remove(&token) {
                            self.pending.remove(&id);
                            self.node.cancel(self.start.elapsed(), id);
                        }
                    }
                    Dropped::Answered(request, message) => {
                        self.event(Event::Response { request, message });
                    }
                },
                command = self.commands.recv() => {
                    let Some(command) = command else { return };
                    self.command(command);
                }
                () = sleep_until(wake) => self.node.handle_timeout(self.start.elapsed()),
            }
        }
    }

    fn command(&mut self, command: Command) {
        let now = self.start.elapsed();
        match command {
            // A future dropped once it queued its request, before the task took it: its
            // cancel came first and found nothing, and the request is not sent.
            Command::Request { reply, .. } | Command::SessionRequest { reply, .. }
                if reply.is_closed() => {}
            Command::Request {
                to,
                message,
                token,
                reply,
            } => {
                let sent = self.node.request(now, to, message);
                self.pending_or(sent, token, reply);
            }
            Command::SessionRequest {
                local_seid,
                body,
                token,
                reply,
            } => {
                let sent = self.node.session_request(now, local_seid, body);
                self.pending_or(sent, token, reply);
            }
            Command::Respond {
                request,
                body,
                reply,
            } => {
                let result = self.node.respond(now, &request, body);
                // An Incoming answered in vain is gone: its retransmission comes again.
                if result.is_err() {
                    self.node.forget(&request);
                }
                let _ = reply.send(result);
            }
            Command::RespondMessage {
                request,
                message,
                delivery,
                reply,
            } => {
                let _ = reply.send(self.node.respond_message(now, &request, message, delivery));
            }
            Command::On(on) => on(&mut self.node, now),
        }
    }

    /// A request that the node sent waits for its response; one that it did not has its
    /// error.
    fn pending_or(&mut self, sent: Result<RequestId, NodeError>, token: u64, reply: Reply) {
        match sent {
            Ok(id) => {
                self.pending.insert(id, (reply, token));
                self.tokens.insert(token, id);
            }
            Err(error) => {
                let _ = reply.send(Err(EndpointError::Node(error)));
            }
        }
    }

    /// The reply of a request that ends, which no cancel finds after.
    fn reply(&mut self, id: RequestId) -> Option<Reply> {
        let (reply, token) = self.pending.remove(&id)?;
        self.tokens.remove(&token);
        Some(reply)
    }

    /// Queues an event for the caller, or counts it when the queue is full.
    fn event(&self, event: Event) {
        if self.events.try_send(event).is_err() {
            self.statistics
                .events_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Send what the node has to send, and give its events out.
    async fn flush(&mut self) {
        while let Some(transmit) = self.node.poll_transmit() {
            let to = match transmit.to {
                SocketAddr::V4(to) if self.ipv6 => {
                    SocketAddr::new(to.ip().to_ipv6_mapped().into(), to.port())
                }
                to => to,
            };
            match self.socket.send_to(&transmit.octets, to).await {
                Ok(_) => self.statistics.sent.fetch_add(1, Ordering::Relaxed),
                Err(_) => self.statistics.send_errors.fetch_add(1, Ordering::Relaxed),
            };
        }
        while let Some(event) = self.node.poll_event() {
            // The end of a request of a Handle goes to its future; that of a request that
            // `with` sent is an event.
            let ended = match &event {
                Event::Response { request, .. } | Event::Failed { request, .. } => {
                    self.reply(*request)
                }
                _ => None,
            };
            match (event, ended) {
                (Event::Response { request, message }, Some(reply)) => {
                    // The caller dropped the future meanwhile
                    if let Err(Ok((request, message))) = reply.send(Ok((request, message))) {
                        self.event(Event::Response { request, message });
                    }
                }
                (Event::Failed { failure, .. }, Some(reply)) => {
                    let _ = reply.send(Err(EndpointError::Failed(failure)));
                }
                (Event::Request { request, message }, _) => {
                    let held = size_of::<Incoming>() + message.body.heap_size();
                    let incoming = Incoming {
                        message,
                        request,
                        commands: self.responder.clone(),
                        forgets: self.forgetting.clone(),
                        answered: false,
                        held,
                    };
                    // A request that the queue does not hold, of entries or of octets, is
                    // dropped: its retransmission comes in again, as the Incoming forgets it.
                    // Its octets are counted before the caller can take it.
                    let queued = self.queued.fetch_add(held, Ordering::Relaxed);
                    let fits = queued == 0 || queued.saturating_add(held) <= self.incoming_octets;
                    if !fits || self.incoming.try_send(incoming).is_err() {
                        self.queued.fetch_sub(held, Ordering::Relaxed);
                        self.statistics
                            .incoming_dropped
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                (other, _) => self.event(other),
            }
        }
    }
}

/// Sleep until `wake`, or for ever.
async fn sleep_until(wake: Option<Instant>) {
    match wake {
        Some(wake) => tokio::time::sleep_until(wake.into()).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::task::{Context, Wake, Waker};

    use super::*;
    use crate::{HeartbeatRequest, NtpTime, RecoveryTimeStamp};

    /// The task's timer sleeps until its instant, and for ever without one: one that
    /// ended at once would make the task's loop spin.
    #[tokio::test]
    async fn the_timer_sleeps_until_its_instant() {
        let start = Instant::now();
        sleep_until(Some(start + Duration::from_millis(20))).await;
        assert!(start.elapsed() >= Duration::from_millis(20));
        let never = tokio::time::timeout(Duration::from_millis(20), sleep_until(None)).await;
        assert!(never.is_err());
    }

    /// What a request takes in the incoming queue: its box, the entries of its lists, the
    /// boxes of its grouped IEs and its kept IEs, and nothing of the values that it holds
    /// in place or of their octets.
    #[test]
    fn what_a_request_holds() {
        use crate::*;
        use core::mem::size_of;
        let address = SourceIpAddress {
            v4: true,
            ipv4_address: Some([10, 0, 0, 1].into()),
            ..Default::default()
        };
        let heartbeat = HeartbeatRequest::new(RecoveryTimeStamp::new(NtpTime(7)))
            .with_source_ip_address(address);
        let body: Body = heartbeat.into();
        assert_eq!(body.heap_size(), size_of::<HeartbeatRequest>());
        let source = SourceInterface::new(SourceInterfaceValue::Access);
        let pdr = CreatePdr::new_n4(PdrId::new(1), Precedence::new(1), Pdi::new(source));
        let far = CreateFar::new(FarId::new(1), ApplyAction::default());
        let f_seid = FSeid::ipv4(1, [10, 0, 0, 1].into());
        let mut request = SessionEstablishmentRequest::new_n4(
            NodeId::Ipv4([10, 0, 0, 1].into()),
            f_seid,
            [pdr.clone()],
            [far],
        )
        .with_create_pdr(pdr)
        .with_create_bar(CreateBar::new(BarId::new(1)));
        request.raw.push(RawIe::new(96, [0; 4]));
        let held = size_of::<SessionEstablishmentRequest>()
            + request.create_pdr.capacity() * size_of::<CreatePdr>()
            + request.create_far.capacity() * size_of::<CreateFar>()
            + size_of::<CreateBar>()
            + request.raw.capacity() * size_of::<RawIe>();
        assert_eq!(Body::from(request).heap_size(), held);
    }

    /// What the receiver of the cancels sees when a cancel comes: whether the reply of the
    /// request is closed then. Its waker runs in the send of the cancel.
    struct Probe {
        reply: Mutex<Option<Reply>>,
        closed: Mutex<Option<bool>>,
    }

    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let closed = self.reply.lock().unwrap().as_ref().map(Reply::is_closed);
            *self.closed.lock().unwrap() = closed;
        }
    }

    /// A request whose future is dropped after it queued its command closes its reply
    /// before its cancel goes: whenever the task sees the cancel, the command that it
    /// takes after has a closed reply, and is not sent.
    #[test]
    fn a_dropped_request_closes_its_reply_before_it_cancels() {
        let (commands, mut queued) = mpsc::channel(1);
        let (cancels, mut cancelled) = mpsc::unbounded_channel();
        let handle = Handle {
            local: SocketAddr::from(([127, 0, 0, 1], 0)),
            commands,
            cancels,
            tokens: Arc::new(AtomicU64::new(0)),
            statistics: Arc::new(Counts::default()),
        };
        let heartbeat = crate::Message {
            header: crate::Header::node(0),
            body: HeartbeatRequest::new(RecoveryTimeStamp::new(NtpTime(7))).into(),
        };
        let to = SocketAddr::from(([127, 0, 0, 1], 8805));
        let mut request = Box::pin(handle.request(to, heartbeat));
        let mut context = Context::from_waker(Waker::noop());
        assert!(request.as_mut().poll(&mut context).is_pending());
        let Ok(Command::Request { reply, .. }) = queued.try_recv() else {
            panic!("no request queued");
        };
        let probe = Arc::new(Probe {
            reply: Mutex::new(Some(reply)),
            closed: Mutex::new(None),
        });
        let waker = Waker::from(probe.clone());
        assert!(
            cancelled
                .poll_recv(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(request);
        assert_eq!(cancelled.try_recv(), Ok(Dropped::Waiting(0)));
        assert_eq!(
            *probe.closed.lock().unwrap(),
            Some(true),
            "the reply was open when the cancel came"
        );
    }
}
