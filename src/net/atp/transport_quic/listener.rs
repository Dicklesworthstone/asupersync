//! A listener that receives from many QUIC clients at the same time on one socket.
//!
//! ATP's data packets carry no connection ID, and every client starts its handshake with the same
//! one. So the source address tells clients apart: each sender binds a port of its own. One task
//! reads the socket and hands every datagram to the task of its client. That task sees an endpoint
//! of its own, which sends from the shared address, and runs the same receive as
//! [`native_link::receive_on_endpoint_with_options_and_outcome`].
//!
//! Clients can hold only a limited part of the process, whether they keep to the protocol or not:
//! the transfers of its [`TransferLimit`], 64 unfinished handshakes, 64 MiB of datagrams that wait
//! for their tasks, and for each transfer 16 MiB of unread stream data (more if larger
//! windows are configured). What the decoder of a transfer keeps is not part of this. Source
//! addresses can be forged until a handshake is done, so somebody who forges many can use up the
//! unfinished handshakes and keep new clients waiting. Running transfers are not affected.

use super::native_link::{self, ClientTerms};
use super::{QuicConfig, QuicReceiveOptions, QuicReceiveOutcome, QuicTransportError};
use crate::channel::mpsc;
use crate::cx::Cx;
use crate::net::atp::transport_common::admission::{
    Arrivals, Place, TransferLimit, TransferRefusal,
};
use crate::net::atp::transport_rq::erase_send;
use crate::net::quic_core::{ConnectionId, long_header_invariants, version_negotiation_answer};
use crate::net::quic_native::endpoint::{ClientDatagrams, QueuedBytes};
use crate::net::quic_native::handshake_driver::connection_refused_initial;
use crate::net::quic_native::managed_endpoint::StatelessAnswerBudget;
use crate::net::quic_native::{
    OutgoingPacket, QuicUdpEndpoint, QuicUdpEndpointError, ReceivedPacket,
};
use crate::runtime::{JoinError, TaskHandle, yield_now};
use crate::sync::atomic::{AtomicUsize, Ordering};
use crate::types::{CancelReason, Time};
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

/// Most bytes of datagrams that wait for the tasks of all clients. A datagram that finds no room
/// is dropped, and its sender repeats it like any lost one.
const QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// What a client may queue when the others have used up [`QUEUE_BYTES`].
const QUEUE_FLOOR: usize = 128 * 1024;
/// How long a client that is gone is remembered, so that a late copy of its first packet does not
/// start another receive.
const REMEMBER_ENDED: Duration = Duration::from_secs(30);
const MAX_REMEMBERED: usize = 1024;
/// How many receives may fail in a row before the socket counts as lost.
const MAX_CONSECUTIVE_RECEIVE_FAILURES: u32 = 64;
const MAX_RECEIVE_FAILURE_PAUSE: Duration = Duration::from_millis(50);
/// How long a lost socket may take to come back.
const REBIND_LIMIT: Duration = Duration::from_secs(60);
const FIRST_REBIND_PAUSE: Duration = Duration::from_millis(100);
const LAST_REBIND_PAUSE: Duration = Duration::from_secs(5);

/// How [`listen`] treats its clients, beside what [`QuicConfig`] says.
#[derive(Debug, Clone)]
pub struct QuicListenOptions {
    limit: Option<TransferLimit>,
    first_frame_timeout: Duration,
    receive: QuicReceiveOptions,
}

impl Default for QuicListenOptions {
    fn default() -> Self {
        Self {
            limit: None,
            first_frame_timeout: Duration::from_secs(30),
            receive: QuicReceiveOptions::new(),
        }
    }
}

impl QuicListenOptions {
    /// No limit but that of the configuration, 30 seconds to the first frame, default receive
    /// options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many transfers run at a time, in the place of [`QuicConfig::max_active_connections`].
    /// Other listeners may share the limit.
    #[must_use]
    pub fn with_transfer_limit(mut self, limit: TransferLimit) -> Self {
        self.limit = Some(limit);
        self
    }

    /// How long a client may take from the end of its handshake to its first frame.
    #[must_use]
    pub const fn with_first_frame_timeout(mut self, timeout: Duration) -> Self {
        self.first_frame_timeout = timeout;
        self
    }

    /// How transfers are reconstructed.
    #[must_use]
    pub const fn with_receive_options(mut self, options: QuicReceiveOptions) -> Self {
        self.receive = options;
        self
    }
}

/// A client of [`listen`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuicClient {
    /// Where its datagrams come from.
    pub address: SocketAddr,
    /// The connection ID that it chose for itself.
    pub connection_id: ConnectionId,
}

/// Why [`listen`] turned a client away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuicRefusal {
    /// The limit of transfers has no place for it.
    Limit(TransferRefusal),
    /// Another client uses the same address and port.
    AddressInUse,
}

impl QuicRefusal {
    const fn message(self) -> &'static str {
        match self {
            Self::Limit(reason) => reason.message(),
            Self::AddressInUse => "busy: another transfer uses the same address and port",
        }
    }
}

impl std::fmt::Display for QuicRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

/// What happens at a [`listen`]ing socket.
#[derive(Debug)]
#[non_exhaustive]
// One is passed by value for each transfer.
#[allow(clippy::large_enum_variant)]
pub enum QuicListenEvent {
    /// The socket is bound to this address, and clients are served.
    Listening(SocketAddr),
    /// The socket failed for this reason. Its transfers end, and no client is served until the
    /// next [`Self::Listening`].
    SocketLost(String),
    /// A client was turned away.
    Refused {
        /// Which one.
        client: QuicClient,
        /// The limit that it met.
        reason: QuicRefusal,
    },
    /// A client's transfer has ended, or its handshake has failed.
    Finished {
        /// Which one.
        client: QuicClient,
        /// The transfer's result.
        result: Result<QuicReceiveOutcome, QuicTransportError>,
    },
}

/// Receive the transfers of many clients into `dest_dir` until `cx` is cancelled.
///
/// Each client is served by a task of its own in the region of `cx`, so a slow or silent one holds
/// up nobody else. At most [`QuicConfig::max_active_connections`] transfers run at a time, or what
/// [`QuicListenOptions::with_transfer_limit`] says. A client above that is refused after its handshake, with a reason that starts with "busy", unless a
/// transfer ends within a second. When many are waiting already, it gets a QUIC
/// `CONNECTION_REFUSED` at once. [`QuicConfig::handshake_timeout`] limits a handshake, and
/// [`QuicListenOptions`] the time from there to the first frame. [`QuicConfig::accept_timeout`] has
/// no meaning here: waiting for a client is no transfer and has no end.
///
/// Transfers into the same name are published one after the other, and the last one wins whole.
///
/// If the socket fails for good, its transfers end, and it is bound again at the same port, with a
/// growing pause, for at most one minute.
///
/// After [`TransferLimit::close`] a new client is refused, and this returns once the last running
/// transfer of the limit has ended.
///
/// # Errors
///
/// Returns an error when the configuration is invalid, when `addr` cannot be bound at the start, or
/// when a lost socket does not come back. A cancellation ends all transfers, waits for their tasks,
/// reports them, and returns `Ok`.
pub async fn listen(
    cx: &Cx,
    addr: SocketAddr,
    dest_dir: PathBuf,
    config: QuicConfig,
    peer_id: String,
    options: QuicListenOptions,
    on_event: impl FnMut(QuicListenEvent),
) -> Result<(), QuicTransportError> {
    let bind = |cx: Cx, addr: SocketAddr| async move {
        native_link::bind_server_endpoint(&cx, addr).await
    };
    listen_with(cx, addr, dest_dir, config, peer_id, options, on_event, bind).await
}

async fn listen_with<F, B, Fut>(
    cx: &Cx,
    addr: SocketAddr,
    dest_dir: PathBuf,
    mut config: QuicConfig,
    peer_id: String,
    options: QuicListenOptions,
    on_event: F,
    bind: B,
) -> Result<(), QuicTransportError>
where
    F: FnMut(QuicListenEvent),
    B: Fn(Cx, SocketAddr) -> Fut,
    Fut: Future<Output = Result<QuicUdpEndpoint, QuicTransportError>>,
{
    options.receive.validate()?;
    config.validate()?;
    if config.server_tls.is_none() {
        return Err(QuicTransportError::Config(
            "an ATP-over-QUIC listener needs QuicConfig::server_tls".to_string(),
        ));
    }
    config.accept_timeout = config.handshake_timeout;
    let max_transfers = config.max_active_connections;
    let limit = options.limit.clone();
    let mut listener = Listener {
        dest_dir: dest_dir.into(),
        config: Arc::new(config),
        peer_id: peer_id.into(),
        limit: limit.unwrap_or_else(|| TransferLimit::new(max_transfers, max_transfers)),
        arrivals: Arrivals::default(),
        options,
        clients: HashMap::new(),
        started: 0,
        ended: VecDeque::new(),
        queued: Arc::default(),
        answers: StatelessAnswerBudget::default(),
        done: mpsc::unbounded_channel(),
        on_event,
    };

    let mut endpoint = bind(cx.clone(), addr).await?;
    // The system may have chosen the port. A lost socket comes back at the same one.
    let addr = endpoint.local_addr();
    let mut failing_since = None;
    loop {
        let bound_at = cx.now();
        (listener.on_event)(QuicListenEvent::Listening(addr));
        let Some(lost) = listener.serve_socket(cx, &mut endpoint).await else {
            listener.end_clients(cx, None).await;
            return Ok(());
        };
        drop(endpoint);
        let error = lost.error.to_string();
        (listener.on_event)(QuicListenEvent::SocketLost(error.clone()));
        listener.end_clients(cx, Some(&error)).await;
        if listener.limit.is_closed() {
            return Ok(());
        }

        let now = cx.now();
        if lost.worked || now >= bound_at + REBIND_LIMIT {
            failing_since = None;
        }
        let deadline = *failing_since.get_or_insert(now) + REBIND_LIMIT;
        if now >= deadline {
            return Err(QuicTransportError::Quic(format!("udp endpoint: {error}")));
        }
        endpoint = match bind_again(cx, addr, deadline, &bind).await? {
            Some(endpoint) => endpoint,
            None => return Ok(()),
        };
    }
}

/// Binds `addr` as soon as that works, or returns the last error at the deadline. `None` when `cx`
/// was cancelled.
async fn bind_again<B, Fut>(
    cx: &Cx,
    addr: SocketAddr,
    deadline: Time,
    bind: &B,
) -> Result<Option<QuicUdpEndpoint>, QuicTransportError>
where
    B: Fn(Cx, SocketAddr) -> Fut,
    Fut: Future<Output = Result<QuicUdpEndpoint, QuicTransportError>>,
{
    let mut pause = FIRST_REBIND_PAUSE;
    loop {
        let now = cx.now();
        let rest = Duration::from_nanos(deadline.duration_since(now));
        let sleep = crate::time::sleep(now, pause.min(rest));
        futures_lite::future::or(cx.cancelled(), sleep).await;
        if cx.checkpoint().is_err() {
            return Ok(None);
        }
        match bind(cx.clone(), addr).await {
            Ok(endpoint) => return Ok(Some(endpoint)),
            Err(QuicTransportError::Cancelled) => return Ok(None),
            Err(error) if cx.now() >= deadline => return Err(error),
            Err(_) => pause = (pause * 2).min(LAST_REBIND_PAUSE),
        }
    }
}

struct LostSocket {
    error: QuicUdpEndpointError,
    /// Whether anything was received on it.
    worked: bool,
}

struct Listener<F> {
    dest_dir: Arc<Path>,
    config: Arc<QuicConfig>,
    peer_id: Arc<str>,
    options: QuicListenOptions,
    limit: TransferLimit,
    /// Clients that are at their handshake, or wait after it for a transfer to end.
    arrivals: Arrivals,
    clients: HashMap<SocketAddr, Client>,
    /// How many clients were started. Numbers them.
    started: u64,
    /// Clients that were turned away or are gone, the oldest first.
    ended: VecDeque<Ended>,
    /// Datagrams that wait for all clients, in bytes.
    queued: Arc<AtomicUsize>,
    answers: StatelessAnswerBudget,
    done: (mpsc::UnboundedSender<Done>, mpsc::UnboundedReceiver<Done>),
    on_event: F,
}

type ClientResult = (
    Option<QuicRefusal>,
    Result<QuicReceiveOutcome, QuicTransportError>,
);

/// A client whose task may still run.
struct Client {
    number: u64,
    connection_id: ConnectionId,
    task: TaskHandle<ClientResult>,
    queue: mpsc::UnboundedSender<ClientDatagrams>,
    queued: QueuedBytes,
    /// Its datagrams in the batch that is being sorted.
    batch: Vec<ReceivedPacket>,
    batch_bytes: usize,
}

struct Ended {
    client: QuicClient,
    refusal: Option<QuicRefusal>,
    forget_at: Time,
}

/// The end of the client with this address and number.
struct Done(SocketAddr, u64);

/// Reports [`Done`] however the task ends, also when it is dropped.
struct ReportDone(mpsc::UnboundedSender<Done>, SocketAddr, u64);

impl Drop for ReportDone {
    fn drop(&mut self) {
        let _ = self.0.send(Done(self.1, self.2));
    }
}

enum Turn {
    Done(Done),
    /// The limit is closed, and its transfers have ended.
    Ended,
    Received(Result<Vec<ReceivedPacket>, QuicUdpEndpointError>),
}

impl<F: FnMut(QuicListenEvent)> Listener<F> {
    /// Serves clients until the socket is lost, or `None` when `cx` was cancelled or when the limit
    /// is closed and its transfers have ended.
    async fn serve_socket(
        &mut self,
        cx: &Cx,
        endpoint: &mut QuicUdpEndpoint,
    ) -> Option<LostSocket> {
        let mut cancelled = std::pin::pin!(cx.cancelled());
        let limit = self.limit.clone();
        let mut ended = std::pin::pin!(limit.ended());
        let mut has_ended = false;
        let mut failures = 0;
        let mut worked = false;
        loop {
            // The clients that are left are arrivals then, and none of them gets a transfer. One
            // that still has the end of its transfer to report is no arrival.
            if has_ended && self.arrivals.count() == self.clients.len() {
                return None;
            }
            let turn = poll_fn(|task| {
                if let Poll::Ready(Ok(done)) = self.done.1.poll_recv(cx, task) {
                    return Poll::Ready(Turn::Done(done));
                }
                if !has_ended && ended.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Turn::Ended);
                }
                let received = endpoint.poll_receive_batch(cx, task, usize::MAX);
                if received.is_pending()
                    && cancelled.as_mut().poll(task).is_ready()
                    && cx.checkpoint().is_err()
                {
                    let cancelled = Err(QuicUdpEndpointError::Cancelled);
                    return Poll::Ready(Turn::Received(cancelled));
                }
                received.map(Turn::Received)
            })
            .await;
            match turn {
                Turn::Done(Done(address, number)) => {
                    let client = self.clients.get(&address);
                    if client.is_some_and(|client| client.number == number) {
                        self.finish(cx, address, None).await;
                    }
                }
                Turn::Ended => has_ended = true,
                Turn::Received(Ok(datagrams)) => {
                    failures = 0;
                    worked = true;
                    self.sort(cx, endpoint, datagrams).await;
                    // The clients may share this thread.
                    yield_now().await;
                }
                Turn::Received(Err(_)) if cx.checkpoint().is_err() => return None,
                Turn::Received(Err(error)) => {
                    failures += 1;
                    if failures == MAX_CONSECUTIVE_RECEIVE_FAILURES {
                        return Some(LostSocket { error, worked });
                    }
                    let pause = Duration::from_millis(1 << failures.min(10));
                    let pause = pause.min(MAX_RECEIVE_FAILURE_PAUSE);
                    crate::time::sleep(cx.now(), pause).await;
                }
            }
        }
    }

    /// Hands one batch of datagrams to the clients that they belong to.
    async fn sort(
        &mut self,
        cx: &Cx,
        endpoint: &mut QuicUdpEndpoint,
        datagrams: Vec<ReceivedPacket>,
    ) {
        let mut receivers = Vec::new();
        let mut batch_bytes = 0;
        for datagram in datagrams {
            let address = datagram.src_addr;
            if let Some(answer) = version_negotiation_answer(&datagram.data) {
                if self.answers.take(Instant::now()) {
                    send(cx, endpoint, address, answer).await;
                }
                continue;
            }
            if let Some(connection_id) = first_packet_of(&datagram.data) {
                let client = QuicClient {
                    address,
                    connection_id,
                };
                let known = self.clients.get(&address).map(|known| known.connection_id);
                let belongs = match known {
                    Some(known) if known == connection_id => true,
                    Some(_) => {
                        let reason = QuicRefusal::AddressInUse;
                        self.refuse(cx, endpoint, client, &datagram, reason).await;
                        false
                    }
                    None => self.admit(cx, endpoint, client, &datagram).await,
                };
                if !belongs {
                    continue;
                }
            }
            let share = QUEUE_BYTES / (self.clients.len() + 1);
            let Some(client) = self.clients.get_mut(&address) else {
                continue;
            };
            let bytes = ClientDatagrams::cost_of(&datagram);
            let of_client = client.queued.client.load(Ordering::Relaxed) + client.batch_bytes;
            let of_all = self.queued.load(Ordering::Relaxed) + batch_bytes;
            if of_client + bytes > QUEUE_FLOOR
                && (of_client + bytes > share || of_all + bytes > QUEUE_BYTES)
            {
                continue;
            }
            if client.batch.is_empty() {
                receivers.push(address);
            }
            client.batch.push(datagram);
            client.batch_bytes += bytes;
            batch_bytes += bytes;
        }
        for address in receivers {
            if let Some(client) = self.clients.get_mut(&address) {
                let batch = std::mem::take(&mut client.batch);
                client.batch_bytes = 0;
                // A client that has just ended needs them no more.
                let _ = client
                    .queue
                    .send(ClientDatagrams::new(batch, client.queued.clone()));
            }
        }
    }

    /// Starts the task of a new client, or tells it why not. Returns whether it was started.
    async fn admit(
        &mut self,
        cx: &Cx,
        endpoint: &mut QuicUdpEndpoint,
        client: QuicClient,
        datagram: &ReceivedPacket,
    ) -> bool {
        let now = cx.now();
        while self
            .ended
            .front()
            .is_some_and(|ended| ended.forget_at <= now)
        {
            self.ended.pop_front();
        }
        if let Some(ended) = self.ended.iter().find(|ended| ended.client == client) {
            if let Some(reason) = ended.refusal {
                self.refuse(cx, endpoint, client, datagram, reason).await;
            }
            return false;
        }
        let Some(arrival) = self.arrivals.place(client.address) else {
            // Without a place, the client sends its first packet again. That is pointless when no
            // transfer could start either.
            if let Some(reason) = self.limit.refusal(client.address) {
                let reason = QuicRefusal::Limit(reason);
                self.refuse(cx, endpoint, client, datagram, reason).await;
            }
            return false;
        };
        let (queue, datagrams) = mpsc::unbounded_channel();
        let started = endpoint
            .for_client(datagrams)
            .map_err(QuicTransportError::from)
            .and_then(|endpoint| self.start(cx, client.address, arrival, endpoint));
        match started {
            Ok(task) => {
                let connection_id = client.connection_id;
                cx.trace_with_fields(
                    "atp_quic.listen.client",
                    &[
                        ("address", &client.address.to_string()),
                        ("connection_id", &format!("{connection_id:?}")),
                    ],
                );
                let client = Client {
                    number: self.started,
                    connection_id,
                    task,
                    queue,
                    queued: QueuedBytes {
                        client: Arc::default(),
                        all: Arc::clone(&self.queued),
                    },
                    batch: Vec::new(),
                    batch_bytes: 0,
                };
                self.clients.insert(datagram.src_addr, client);
                true
            }
            Err(error) => {
                let result = Err(error);
                (self.on_event)(QuicListenEvent::Finished { client, result });
                false
            }
        }
    }

    fn start(
        &mut self,
        cx: &Cx,
        address: SocketAddr,
        mut place: Place,
        endpoint: QuicUdpEndpoint,
    ) -> Result<TaskHandle<ClientResult>, QuicTransportError> {
        self.started += 1;
        let done = ReportDone(self.done.0.clone(), address, self.started);
        let dest_dir = Arc::clone(&self.dest_dir);
        let config = Arc::clone(&self.config);
        let peer_id = Arc::clone(&self.peer_id);
        let first_frame_timeout = Some(self.options.first_frame_timeout);
        let options = self.options.receive;
        let limit = self.limit.clone();
        cx.spawn(move |cx| async move {
            let _done = done;
            let mut refusal = None;
            let terms = async {
                match limit.place(&cx, address).await {
                    // Gives the place among the arrivals back.
                    Ok(transfer) => place = transfer,
                    Err(reason) => refusal = Some(QuicRefusal::Limit(reason)),
                }
                ClientTerms {
                    first_frame_timeout,
                    refusal: refusal.map(QuicRefusal::message),
                    stream_limit: Some(native_link::client_stream_limit()),
                }
            };
            let result = erase_send(native_link::receive_client(
                &cx, endpoint, &dest_dir, &config, &peer_id, options, terms,
            ))
            .await;
            drop(place);
            (refusal, result)
        })
        .map_err(|error| QuicTransportError::Quic(format!("start a receive task: {error}")))
    }

    /// Answers a first packet with a refusal, and reports it unless it is a copy.
    async fn refuse(
        &mut self,
        cx: &Cx,
        endpoint: &mut QuicUdpEndpoint,
        client: QuicClient,
        datagram: &ReceivedPacket,
        reason: QuicRefusal,
    ) {
        if !self.answers.take(Instant::now()) {
            return;
        }
        let Some(answer) = connection_refused_initial(&datagram.data) else {
            return;
        };
        send(cx, endpoint, client.address, answer).await;
        if self.ended.iter().all(|ended| ended.client != client) {
            self.remember(cx, client, Some(reason));
            (self.on_event)(QuicListenEvent::Refused { client, reason });
        }
    }

    fn remember(&mut self, cx: &Cx, client: QuicClient, refusal: Option<QuicRefusal>) {
        if self.ended.len() == MAX_REMEMBERED {
            self.ended.pop_front();
        }
        self.ended.push_back(Ended {
            client,
            refusal,
            forget_at: cx.now() + REMEMBER_ENDED,
        });
    }

    /// Waits for the task of a client and reports its end. `lost` says that it was ended because
    /// its socket failed for this reason.
    async fn finish(&mut self, cx: &Cx, address: SocketAddr, lost: Option<&str>) {
        let Some(mut ended) = self.clients.remove(&address) else {
            return;
        };
        let (refusal, result) = match ended.task.join(cx).await {
            Ok(result) => result,
            Err(JoinError::Cancelled(_)) => (None, Err(QuicTransportError::Cancelled)),
            Err(error) => {
                let error = format!("receive task failed: {error}");
                (None, Err(QuicTransportError::Quic(error)))
            }
        };
        let result = match (result, lost) {
            (Err(QuicTransportError::Cancelled), Some(lost)) => {
                Err(QuicTransportError::Quic(format!("udp endpoint: {lost}")))
            }
            (result, _) => result,
        };
        let client = QuicClient {
            address,
            connection_id: ended.connection_id,
        };
        self.remember(cx, client, refusal);
        (self.on_event)(match refusal {
            Some(reason) => QuicListenEvent::Refused { client, reason },
            None => QuicListenEvent::Finished { client, result },
        });
    }

    /// Ends all clients and waits for their tasks.
    async fn end_clients(&mut self, cx: &Cx, lost: Option<&str>) {
        for client in self.clients.values() {
            client
                .task
                .abort_with_reason(CancelReason::parent_cancelled());
        }
        let addresses: Vec<_> = self.clients.keys().copied().collect();
        for address in addresses {
            self.finish(cx, address, lost).await;
        }
    }
}

/// Sends an answer that needs no connection. If the socket has no room now, it is lost like any
/// other datagram, so nobody can hold up the listener with it.
async fn send(cx: &Cx, endpoint: &mut QuicUdpEndpoint, dst_addr: SocketAddr, data: Vec<u8>) {
    let answer = OutgoingPacket {
        dst_addr,
        data,
        send_time: None,
    };
    let _ = futures_lite::future::poll_once(endpoint.send_batch(cx, &[answer])).await;
}

/// The client's connection ID when `datagram` starts with an Initial packet of an ATP handshake.
fn first_packet_of(datagram: &[u8]) -> Option<ConnectionId> {
    let (version, dst_cid, src_cid) = long_header_invariants(datagram)?;
    if datagram[0] & 0xf0 != 0xc0 || version != 1 || dst_cid != native_link::ATP_QUIC_INITIAL_DCID {
        return None;
    }
    ConnectionId::new(src_cid).ok()
}

#[cfg(test)]
#[path = "listener_tests.rs"]
mod tests;
