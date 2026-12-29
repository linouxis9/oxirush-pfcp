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

//! A PFCP node on a Tokio UDP socket.
//!
//! An [`Endpoint`] runs a [`Node`] in a task of its own. It returns the requests of the
//! peers from [`incoming`](Endpoint::incoming), and the other events from
//! [`event`](Endpoint::event).
//!
//! A [`Handle`] sends requests and reads the state of the node. You can clone it and use it
//! in any task.
//!
//! ```no_run
//! use oxirush_pfcp::{endpoint::{Endpoint, EndpointError}, *};
//!
//! // This UPF accepts deletions while waiting for a report response.
//! async fn report(mut endpoint: Endpoint, seid: u64) -> Result<Option<CauseValue>, EndpointError> {
//!     let handle = endpoint.handle();
//!     let kind = ReportType { upir: true, ..Default::default() };
//!     let report = handle.session_request(seid, SessionReportRequest::new(kind));
//!     tokio::pin!(report);
//!     loop {
//!         tokio::select! {
//!             response = &mut report => return Ok(response?.cause()),
//!             Some(incoming) = endpoint.incoming() => {
//!                 if matches!(incoming.message.body, Body::SessionDeletionRequest(_)) {
//!                     let response = SessionDeletionResponse::new(CauseValue::RequestAccepted);
//!                     // One failed answer does not end the loop
//!                     if let Err(error) = incoming.respond(response).await {
//!                         eprintln!("no answer: {error}");
//!                     }
//!                 }
//!             }
//!         }
//!     }
//! }
//! ```
//!
//! # When a queue is full
//!
//! The endpoint counts dropped requests and events in [`Statistics`]. Dropped events are lost.
//! If you drop an [`Incoming`] without an answer or its queue is full, the node forgets it.
//! You can receive that request again if the peer retries.
//!
//! A request of yours above [`Queues::requests`] waits. It is not dropped.
//!
//! # Batches
//!
//! The endpoint sends and receives one datagram per system call. To use `recvmmsg` or
//! `sendmmsg`, run a [`Node`] in your own loop.

use std::boxed::Box;
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::vec;

use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::message::{Body, Message, OwnedBody, OwnedMessage};
use crate::node::{
    Delivery, Event, Failure, Node, NodeConfig, NodeError, Received, RequestId, Transmit,
};

/// The size of the largest datagram.
const DATAGRAM: usize = 65_535;

/// The size of each queue of an [`Endpoint`], and the limit of its own requests. 0 is taken as 1.
///
/// A call waits while its queue is full, or while the limit is reached. A future that you keep
/// but do not poll can hold up the calls behind it until you drop it.
#[derive(Debug, Clone, Copy)]
pub struct Queues {
    /// Requests and other calls of the [`Handle`]s, before the node processes them.
    /// Default: 1,024.
    pub commands: usize,
    /// Requests of the [`Handle`]s that wait for their response, for all peers together. The next
    /// request waits until one of them ends. Default: 65,536.
    ///
    /// A request to a peer that does not answer keeps its place for [`NodeConfig::t1`] times
    /// [`NodeConfig::n1`] + 1. With a low limit, requests to the other peers wait for it. A request
    /// of [`Handle::with`] does not count.
    pub requests: usize,
    /// Requests of peers that wait for [`Endpoint::incoming`]. Default: 1,024.
    pub incoming: usize,
    /// The memory of the waiting requests, without their strings, in octets. Default: 64 MiB.
    ///
    /// A request can take 196 times the size of its datagram. A request that does not fit is
    /// dropped, unless the queue is empty.
    pub incoming_octets: usize,
    /// Events that wait for [`Endpoint::event`]. Default: 1,024.
    pub events: usize,
}

impl Default for Queues {
    fn default() -> Self {
        Self {
            commands: 1024,
            requests: 65_536,
            incoming: 1024,
            incoming_octets: 64 << 20,
            events: 1024,
        }
    }
}

/// A UDP write that failed locally. No datagram contents are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendError {
    /// The intended PFCP peer.
    pub to: SocketAddr,
    /// The message type, if the datagram has a PFCP header.
    pub message_type: Option<u8>,
    /// The sequence number in that header.
    pub sequence: Option<u32>,
    /// The socket error kind.
    pub kind: io::ErrorKind,
    /// The system error code, if available.
    pub raw_os_error: Option<i32>,
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "UDP send to {} failed: {}", self.to, self.kind)
    }
}

impl std::error::Error for SendError {}

/// What an [`Endpoint`] sent, received and dropped since it started.
///
/// [`Node::counters`] counts what the node dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Statistics {
    /// Requests of peers that were dropped because the queue was full.
    pub incoming_dropped: u64,
    /// Events that were dropped because the queue was full.
    pub events_dropped: u64,
    /// Datagrams that the socket did not send because of an error.
    pub send_errors: u64,
    /// Errors of the socket while receiving.
    pub receive_errors: u64,
    /// Datagrams that were received.
    pub received: u64,
    /// Datagrams that were sent.
    pub sent: u64,
}

/// The counters behind [`Statistics`].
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

/// An error of a request or of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointError {
    /// The request ended without a usable response.
    Failed(Failure),
    /// The socket failed to send an answer, or a request for the first time.
    Send(SendError),
    /// The node refused the request or the answer.
    Node(NodeError),
    /// The endpoint has ended.
    Closed,
}

impl core::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            Self::Failed(failure) => write!(f, "{failure}"),
            Self::Send(error) => write!(f, "{error}"),
            Self::Node(error) => write!(f, "not sent: {error}"),
            Self::Closed => write!(f, "the endpoint has ended"),
        }
    }
}

impl std::error::Error for EndpointError {}

/// A request of a peer, with the means to answer it.
///
/// The node forgets this request if you drop it unanswered. You can receive it again if the
/// peer retries. An `Incoming` does not keep the endpoint running.
#[derive(Debug)]
pub struct Incoming {
    /// The request.
    pub message: OwnedMessage,
    /// Who sent the request, and what the answer needs of it.
    pub request: Received,
    commands: mpsc::WeakSender<Command>,
    forgets: mpsc::UnboundedSender<Received>,
    answered: bool,
    /// The size of the request in the queue ([`Queues::incoming_octets`]).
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
    /// Answers the request and waits for the local UDP write.
    ///
    /// The node copies the request's sequence number and priority and selects the peer's SEID.
    /// A successful write does not confirm delivery. If the write fails, the node keeps the answer
    /// and its effects. It can resend the answer when the peer retries.
    ///
    /// If you drop the future, the answer can still be sent.
    ///
    /// # Errors
    ///
    /// - [`EndpointError::Send`]: the socket could not send the answer.
    /// - [`EndpointError::Node`]: the node refuses the answer, for example because it accepts an
    ///   establishment without an F-SEID. See [`Node::respond`]. The node forgets the request, and
    ///   the peer sends it again.
    /// - [`EndpointError::Closed`]: the endpoint has ended.
    pub async fn respond<'b>(mut self, body: impl Into<Body<'b>>) -> Result<(), EndpointError> {
        let request = self.request.clone();
        let body = body.into().into_owned();
        // A failed socket write leaves an answer in the retransmission cache.
        let answered = self
            .command(move |reply| Command::Respond {
                request,
                body,
                reply,
            })
            .await;
        self.answered = matches!(answered, Ok(()) | Err(EndpointError::Send(_)));
        answered
    }

    /// Answers a request that hands a session over from another SMF (§5.22.2).
    ///
    /// `local_seid` is the session that you created for it with [`Node::adopt_session`].
    ///
    /// # Errors
    ///
    /// Those of [`respond`](Self::respond), and [`NodeError::NotAHandover`] if the request does
    /// not hand a session over. The node forgets the request in this case.
    pub async fn respond_as<'b>(
        mut self,
        local_seid: u64,
        body: impl Into<Body<'b>>,
    ) -> Result<(), EndpointError> {
        let request = self.request.of_session(local_seid);
        self.request = request.ok_or(EndpointError::Node(NodeError::NotAHandover))?;
        self.respond(body).await
    }

    /// Answers the request with any message, for tests. You can call it more than once.
    ///
    /// See [`Node::respond_message`] for its effect on the node. If you drop the future, the message
    /// can still be sent.
    ///
    /// # Errors
    ///
    /// - [`EndpointError::Send`]: the socket could not send the datagram with [`Delivery::Send`].
    /// - [`EndpointError::Node`]: the message cannot be encoded.
    /// - [`EndpointError::Closed`]: the endpoint has ended.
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
        self.answered |= matches!(answered, Ok(()) | Err(EndpointError::Send(_)));
        answered
    }

    async fn command(&self, command: impl FnOnce(Sent) -> Command) -> Result<(), EndpointError> {
        let commands = self.commands.upgrade().ok_or(EndpointError::Closed)?;
        let (reply, mut done) = oneshot::channel();
        commands
            .send(command(reply))
            .await
            .map_err(|_| EndpointError::Closed)?;
        answer_to(&commands, &mut done).await?
    }
}

/// The response to a request of a [`Handle`], and the ID of the request.
type Answer = Result<(RequestId, OwnedMessage), EndpointError>;

/// The future that waits for the response to a request.
struct Caller {
    reply: oneshot::Sender<Answer>,
    /// What its cancel names.
    token: u64,
    /// Its place among the requests in progress ([`Queues::requests`]).
    _place: OwnedSemaphorePermit,
}

type Sent = oneshot::Sender<Result<(), EndpointError>>;

/// A request whose future was dropped.
#[derive(Debug, PartialEq)]
enum Dropped {
    /// The token of a request without a response.
    Waiting(u64),
    /// A request whose response arrived before the drop, and the response.
    Answered(RequestId, OwnedMessage),
}

/// Waits for the answer to a command in the queue.
///
/// A caller that has its place in the queue when the task ends can queue its command after the end.
/// Nobody takes this command, so its answer never comes: the end of the queue is the answer.
async fn answer_to<T>(
    commands: &mpsc::Sender<Command>,
    answer: &mut oneshot::Receiver<T>,
) -> Result<T, EndpointError> {
    tokio::select! {
        biased;
        answer = &mut *answer => answer.map_err(|_| EndpointError::Closed),
        // The answer can come just before the end: look at it once more
        () = commands.closed() => answer.try_recv().map_err(|_| EndpointError::Closed),
    }
}

/// A closure of [`Handle::with`].
type OnNode = Box<dyn FnOnce(&mut Node, Duration) + Send>;

enum Command {
    Request {
        to: SocketAddr,
        message: OwnedMessage,
        caller: Caller,
    },
    SessionRequest {
        local_seid: u64,
        body: OwnedBody,
        caller: Caller,
    },
    Respond {
        request: Received,
        body: OwnedBody,
        reply: Sent,
    },
    RespondMessage {
        request: Received,
        message: OwnedMessage,
        delivery: Delivery,
        reply: Sent,
    },
    On(OnNode),
}

impl core::fmt::Debug for Command {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str("Command")
    }
}

/// A PFCP node on a UDP socket, in a task of its own.
///
/// Dropping the endpoint ends the task. Use [`close`](Self::close) to wait until the socket
/// is free.
#[derive(Debug)]
pub struct Endpoint {
    handle: Handle,
    incoming: mpsc::Receiver<Incoming>,
    /// The memory of the waiting requests of peers.
    queued: Arc<AtomicUsize>,
    events: mpsc::Receiver<Event>,
    /// Dropping it ends the task.
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// Sends requests and reads the state of the node of an [`Endpoint`], from any task.
///
/// A handle does not keep the endpoint running. After the endpoint has ended, the methods
/// that need the node return [`EndpointError::Closed`].
#[derive(Debug, Clone)]
pub struct Handle {
    local: SocketAddr,
    commands: mpsc::Sender<Command>,
    cancels: mpsc::UnboundedSender<Dropped>,
    tokens: Arc<AtomicU64>,
    /// The places for requests in progress.
    places: Arc<Semaphore>,
    statistics: Arc<Counts>,
}

impl Endpoint {
    /// Binds a UDP socket to `address` and starts a node on it.
    ///
    /// # Errors
    ///
    /// The error of the socket if it does not bind.
    pub async fn bind(address: SocketAddr, config: NodeConfig) -> io::Result<Self> {
        Self::bind_with(address, config, Queues::default()).await
    }

    /// Binds a UDP socket to `address` and starts a node on it, with queues of the given size.
    ///
    /// # Errors
    ///
    /// The error of the socket if it does not bind.
    pub async fn bind_with(
        address: SocketAddr,
        config: NodeConfig,
        queues: Queues,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        let local = socket.local_addr()?;
        // Tokio accepts neither 0 nor more than this
        let size = |entries: usize| entries.clamp(1, Semaphore::MAX_PERMITS);
        let (commands, command_rx) = mpsc::channel(size(queues.commands));
        let (incoming_tx, incoming) = mpsc::channel(size(queues.incoming));
        let (events_tx, events) = mpsc::channel(size(queues.events));
        let (forgetting, forgets) = mpsc::unbounded_channel();
        let (cancels, cancelled) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let statistics = Arc::new(Counts::default());
        let queued = Arc::new(AtomicUsize::new(0));
        let places = Arc::new(Semaphore::new(size(queues.requests)));
        let task = Task {
            socket,
            places: places.clone(),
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
            places,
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

    /// Ends the endpoint, and waits until its socket is free.
    ///
    /// Requests that wait for a response end with [`EndpointError::Closed`].
    pub async fn close(self) {
        let Self { stop, task, .. } = self;
        drop(stop);
        let _ = task.await;
    }

    /// Returns a handle to the node.
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// Waits for the next request of a peer. Returns `None` after the endpoint has ended.
    pub async fn incoming(&mut self) -> Option<Incoming> {
        let incoming = self.incoming.recv().await?;
        self.queued.fetch_sub(incoming.held, Ordering::Relaxed);
        Some(incoming)
    }

    /// Waits for the next event that is not a request, such as an association, a restart or a
    /// violation. Returns `None` after the endpoint has ended.
    ///
    /// You can use it in `tokio::select!`: no event is lost if another branch completes first.
    pub async fn event(&mut self) -> Option<Event> {
        self.events.recv().await
    }
}

/// Waits for the response of a request.
///
/// If it is dropped before the response, it cancels the request. If the response has already
/// arrived, it returns the response to the task.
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
        // Close the reply before sending the cancel. Otherwise the task could see the cancel
        // first, and then still send a request that waits in the queue.
        self.response.close();
        let _ = self.cancels.send(match self.response.try_recv() {
            Ok(Ok((request, message))) => Dropped::Answered(request, message),
            _ => Dropped::Waiting(self.token),
        });
    }
}

impl Handle {
    /// Returns the address of the socket.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Returns what the endpoint sent, received and dropped.
    pub fn statistics(&self) -> Statistics {
        self.statistics.snapshot()
    }

    /// Sends a request to `to` and waits for its response.
    ///
    /// A successful result can carry a rejection. Check [`Message::cause`] before using the reply.
    ///
    /// If the socket cannot send the request the first time, the request ends. If it cannot send a
    /// retransmission, the node tries again after [`NodeConfig::t1`].
    ///
    /// Dropping the future cancels the request. If the response has already arrived,
    /// [`Endpoint::event`] returns it as an [`Event::Response`].
    ///
    /// # Errors
    ///
    /// - [`EndpointError::Failed`]: no usable response came. See [`Failure`].
    /// - [`EndpointError::Send`]: the socket could not send the request.
    /// - [`EndpointError::Node`]: the node did not send the request, for example because the peer
    ///   has no association. See [`Node::request`].
    /// - [`EndpointError::Closed`]: the endpoint has ended.
    pub async fn request(
        &self,
        to: SocketAddr,
        message: Message<'_>,
    ) -> Result<OwnedMessage, EndpointError> {
        let message = message.into_owned();
        self.send_request(|caller| Command::Request {
            to,
            message,
            caller,
        })
        .await
    }

    /// Sends a request to the peer of a session, and waits for the response.
    ///
    /// Check [`Message::cause`] before using the response. Cancellation and errors of the socket
    /// work as for [`request`](Self::request).
    ///
    /// # Errors
    ///
    /// Those of [`request`](Self::request), and [`NodeError::NoSession`] if the node does not have
    /// the session, or waits for the response that establishes it or moves it to this SEID.
    pub async fn session_request(
        &self,
        local_seid: u64,
        body: impl Into<Body<'_>>,
    ) -> Result<OwnedMessage, EndpointError> {
        let body = body.into().into_owned();
        self.send_request(|caller| Command::SessionRequest {
            local_seid,
            body,
            caller,
        })
        .await
    }

    async fn send_request(
        &self,
        command: impl FnOnce(Caller) -> Command,
    ) -> Result<OwnedMessage, EndpointError> {
        let place = self.places.clone().acquire_owned().await;
        let place = place.map_err(|_| EndpointError::Closed)?;
        let token = self.tokens.fetch_add(1, Ordering::Relaxed);
        let (reply, response) = oneshot::channel();
        let mut waiting = Waiting {
            token,
            response,
            cancels: &self.cancels,
            done: false,
        };
        self.commands
            .send(command(Caller {
                reply,
                token,
                _place: place,
            }))
            .await
            .map_err(|_| EndpointError::Closed)?;
        let answer = answer_to(&self.commands, &mut waiting.response).await;
        waiting.done = true;
        let (_, message) = answer??;
        Ok(message)
    }

    /// Runs `with` on the node, in the task of the endpoint, and returns its result.
    ///
    /// Use it for the methods of [`Node`] that the handle does not have. The second argument of
    /// the closure is the time to pass to a method that takes a `now`.
    ///
    /// If the closure sends a request, its result is an [`Event::Response`] or an
    /// [`Event::Failed`] from [`Endpoint::event`]. The closure returns before the UDP write.
    /// [`Statistics::send_errors`] counts the writes that failed.
    ///
    /// A panic in the closure ends the endpoint.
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
    /// [`EndpointError::Closed`] if the endpoint has ended.
    pub async fn with<T: Send + 'static>(
        &self,
        with: impl FnOnce(&mut Node, Duration) -> T + Send + 'static,
    ) -> Result<T, EndpointError> {
        let (reply, mut answer) = oneshot::channel();
        let command = Command::On(Box::new(move |node, now| {
            let _ = reply.send(with(node, now));
        }));
        self.commands
            .send(command)
            .await
            .map_err(|_| EndpointError::Closed)?;
        answer_to(&self.commands, &mut answer).await
    }
}

struct Task {
    socket: UdpSocket,
    /// Whether the socket is an IPv6 socket, which needs IPv4-mapped addresses.
    ipv6: bool,
    node: Node,
    start: Instant,
    commands: mpsc::Receiver<Command>,
    /// The places for requests in progress, which end with the task.
    places: Arc<Semaphore>,
    /// A weak sender for the answers, so that they do not keep the task alive.
    responder: mpsc::WeakSender<Command>,
    /// The requests whose `Incoming` was dropped without an answer.
    forgets: mpsc::UnboundedReceiver<Received>,
    forgetting: mpsc::UnboundedSender<Received>,
    /// The requests whose future was dropped.
    cancelled: mpsc::UnboundedReceiver<Dropped>,
    incoming: mpsc::Sender<Incoming>,
    /// The memory of the waiting requests of peers, and its limit.
    queued: Arc<AtomicUsize>,
    incoming_octets: usize,
    events: mpsc::Sender<Event>,
    /// The callers of the requests that wait for a response, and the requests by token.
    pending: BTreeMap<RequestId, Caller>,
    tokens: BTreeMap<u64, RequestId>,
    statistics: Arc<Counts>,
}

/// Ends the requests that wait for a place, also after a panic in a closure of [`Handle::with`].
impl Drop for Task {
    fn drop(&mut self) {
        self.places.close();
    }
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
                Some(request) = self.forgets.recv() => {
                    // An answer whose future was dropped can be in the queue, and comes first. The
                    // node forgets only a request without an answer
                    for _ in 0..self.commands.len() {
                        if let Ok(command) = self.commands.try_recv() {
                            self.command(command).await;
                            self.flush().await;
                        }
                    }
                    self.node.forget(&request);
                }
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
                    self.command(command).await;
                }
                () = sleep_until(wake) => self.node.handle_timeout(self.start.elapsed()),
            }
        }
    }

    async fn command(&mut self, command: Command) {
        let now = self.start.elapsed();
        match command {
            // A future dropped once it queued its request, before the task took it: its
            // cancel came first and found nothing, and the request is not sent.
            Command::Request { caller, .. } | Command::SessionRequest { caller, .. }
                if caller.reply.is_closed() => {}
            Command::Request {
                to,
                message,
                caller,
            } => {
                let sent = self.node.request(now, to, message);
                self.pending_or(sent, caller);
            }
            Command::SessionRequest {
                local_seid,
                body,
                caller,
            } => {
                let sent = self.node.session_request(now, local_seid, body);
                self.pending_or(sent, caller);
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
                let _ = reply.send(self.send_answer(result).await);
            }
            Command::RespondMessage {
                request,
                message,
                delivery,
                reply,
            } => {
                let result = self.node.respond_message(now, &request, message, delivery);
                let _ = reply.send(self.send_answer(result).await);
            }
            Command::On(on) => on(&mut self.node, now),
        }
    }

    /// Keeps the caller of a request that the node sent, or answers with the error.
    fn pending_or(&mut self, sent: Result<RequestId, NodeError>, caller: Caller) {
        match sent {
            Ok(id) => {
                self.tokens.insert(caller.token, id);
                self.pending.insert(id, caller);
            }
            Err(error) => {
                let _ = caller.reply.send(Err(EndpointError::Node(error)));
            }
        }
    }

    /// Takes the reply of a request that ends. A later cancel no longer finds it.
    fn reply(&mut self, id: RequestId) -> Option<oneshot::Sender<Answer>> {
        let caller = self.pending.remove(&id)?;
        self.tokens.remove(&caller.token);
        Some(caller.reply)
    }

    /// Queues an event for the caller. If the queue is full, it drops the event and counts it.
    fn event(&self, event: Event) {
        if self.events.try_send(event).is_err() {
            self.statistics
                .events_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    // The task drains the queue before each command. A response queues at most one datagram.
    async fn send_answer(&mut self, result: Result<(), NodeError>) -> Result<(), EndpointError> {
        result.map_err(EndpointError::Node)?;
        if let Some(transmit) = self.node.poll_transmit() {
            self.send(transmit).await.map_err(EndpointError::Send)?;
        }
        Ok(())
    }

    async fn send(&mut self, transmit: Transmit) -> Result<(), SendError> {
        let to = match transmit.to {
            SocketAddr::V4(to) if self.ipv6 => {
                SocketAddr::new(to.ip().to_ipv6_mapped().into(), to.port())
            }
            to => to,
        };
        if let Err(error) = self.socket.send_to(&transmit.octets, to).await {
            let header = crate::Header::decode(&transmit.octets);
            let failure = SendError {
                to: transmit.to,
                message_type: header.map(|(_, kind, _)| kind),
                sequence: header.map(|(header, ..)| header.sequence),
                kind: error.kind(),
                raw_os_error: error.raw_os_error(),
            };
            self.statistics.send_errors.fetch_add(1, Ordering::Relaxed);
            return Err(failure);
        }
        self.statistics.sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Sends the datagrams of the node, and distributes its events.
    async fn flush(&mut self) {
        while let Some((first, transmit)) = self.node.next_transmit() {
            // The peer can have a request that was sent before: only a first failure ends it.
            if let Err(error) = self.send(transmit).await
                && let Some(id) = first
                && let Some(reply) = self.reply(id)
            {
                self.node.cancel(self.start.elapsed(), id);
                let _ = reply.send(Err(EndpointError::Send(error)));
            }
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
                    // The future was dropped
                    if let Err(Ok((request, message))) = reply.send(Ok((request, message))) {
                        self.event(Event::Response { request, message });
                    }
                }
                (Event::Failed { failure, .. }, Some(reply)) => {
                    let _ = reply.send(Err(EndpointError::Failed(failure)));
                }
                (Event::Request { request, message }, _) => {
                    let held = size_of::<Incoming>() + message.body.heap_size();
                    // Count the request before the caller can take it.
                    let queued = self.queued.fetch_add(held, Ordering::Relaxed);
                    let fits = queued == 0 || queued.saturating_add(held) <= self.incoming_octets;
                    if fits && let Ok(slot) = self.incoming.try_reserve() {
                        slot.send(Incoming {
                            message,
                            request,
                            commands: self.responder.clone(),
                            forgets: self.forgetting.clone(),
                            answered: false,
                            held,
                        });
                    } else {
                        // Free the slot before the next request, including an immediate retry.
                        self.node.forget(&request);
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

    /// A caller that has its place in the queue when the task ends can queue its command after the
    /// end. It does not wait for ever, whether the endpoint was closed, a closure panicked or the
    /// runtime of the endpoint shut down.
    #[test]
    fn a_command_queued_after_the_end_does_not_wait() {
        let new = || {
            let mut builder = tokio::runtime::Builder::new_current_thread();
            builder.enable_all().build().unwrap()
        };
        let caller = new();
        for end in ["close", "panic", "shutdown"] {
            let config = {
                let id = crate::NodeId::Ipv4([127, 0, 0, 1].into());
                NodeConfig::new(id, crate::node::Function::Up, NtpTime(1))
            };
            let runtime = new();
            let any = SocketAddr::from(([127, 0, 0, 1], 0));
            let endpoint = runtime.block_on(Endpoint::bind(any, config)).unwrap();
            let handle = endpoint.handle();
            let place = caller.block_on(handle.commands.reserve()).unwrap();
            match end {
                "close" => runtime.block_on(endpoint.close()),
                "panic" => {
                    let panicked = runtime.block_on(handle.with(|_, _| panic!("on purpose")));
                    assert_eq!(panicked, Err::<(), _>(EndpointError::Closed));
                }
                _ => drop(runtime),
            }
            let (reply, mut answer) = oneshot::channel::<()>();
            place.send(Command::On(Box::new(move |_, _| drop(reply))));
            let answer = caller.block_on(async {
                let answer = answer_to(&handle.commands, &mut answer);
                tokio::time::timeout(Duration::from_secs(5), answer).await
            });
            assert_eq!(answer, Ok(Err(EndpointError::Closed)), "{end}");
        }
    }

    /// A request whose retransmission the socket refuses goes on: the peer can have the first
    /// datagram, and the node sends the request again after T1 (§6.4).
    #[tokio::test]
    async fn a_retransmission_that_the_socket_refuses_does_not_end_the_request() {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let peer = UdpSocket::bind(any).await.unwrap();
        let to = peer.local_addr().unwrap();
        let (sender, commands) = mpsc::channel(1);
        let (forgetting, forgets) = mpsc::unbounded_channel();
        let (_cancels, cancelled) = mpsc::unbounded_channel();
        let (incoming, _incoming) = mpsc::channel(1);
        let (events, _events) = mpsc::channel(1);
        let id = crate::NodeId::Ipv4([127, 0, 0, 1].into());
        let mut task = Task {
            places: Arc::new(Semaphore::new(1)),
            socket: UdpSocket::bind(any).await.unwrap(),
            ipv6: false,
            node: Node::new(NodeConfig::new(id, crate::node::Function::Cp, NtpTime(1))),
            start: Instant::now(),
            responder: sender.downgrade(),
            commands,
            forgets,
            forgetting,
            cancelled,
            incoming,
            queued: Arc::default(),
            incoming_octets: 0,
            events,
            pending: BTreeMap::new(),
            tokens: BTreeMap::new(),
            statistics: Arc::default(),
        };
        let stamp = || RecoveryTimeStamp::new(NtpTime(7));
        let (reply, mut response) = oneshot::channel();
        let place = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        task.command(Command::Request {
            to,
            message: Message::node(0, HeartbeatRequest::new(stamp())),
            caller: Caller {
                reply,
                token: 0,
                _place: place,
            },
        })
        .await;
        task.flush().await;
        let sequence = task.node.sequence(task.tokens[&0]).unwrap();
        for (refused, sent, errors) in [(true, 1, 1), (false, 2, 1)] {
            // An IPv4 socket refuses an IPv4-mapped IPv6 address
            task.ipv6 = refused;
            let due = task.node.poll_timeout().unwrap();
            task.node.handle_timeout(due);
            task.flush().await;
            let counts = task.statistics.snapshot();
            assert_eq!((counts.sent, counts.send_errors), (sent, errors));
            let waits = Err(oneshot::error::TryRecvError::Empty);
            assert_eq!(response.try_recv(), waits);
        }
        let answer = Message::node(sequence, crate::HeartbeatResponse::new(stamp()));
        let now = task.start.elapsed();
        task.node
            .handle_datagram(now, to, &answer.encode().unwrap());
        task.flush().await;
        assert!(response.try_recv().unwrap().is_ok());
    }

    /// The size of a request in the incoming queue: its box, its lists, its boxed grouped IEs
    /// and its raw IEs. Values in place, and their octets, do not count.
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
        reply: Mutex<Option<oneshot::Sender<Answer>>>,
        closed: Mutex<Option<bool>>,
    }

    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let closed = self
                .reply
                .lock()
                .unwrap()
                .as_ref()
                .map(|reply| reply.is_closed());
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
            places: Arc::new(Semaphore::new(1)),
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
        let Ok(Command::Request { caller, .. }) = queued.try_recv() else {
            panic!("no request queued");
        };
        let probe = Arc::new(Probe {
            reply: Mutex::new(Some(caller.reply)),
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
