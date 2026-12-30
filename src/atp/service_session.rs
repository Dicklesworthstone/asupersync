//! The session that every ATP service holds with its callers, and the listener around it.
//!
//! [`discovery_service`](crate::atp::discovery_service),
//! [`transfer_service`](crate::atp::transfer_service) and
//! [`remote_transfer_service`](crate::atp::remote_transfer_service) know their callers by a label
//! and a secret token that both sides hold. This module makes a connection out of that:
//!
//! 1. The service sends its name, its protocol version and a fresh nonce.
//! 2. The caller sends its label, a nonce of its own and a code over all of this, keyed with its
//!    token.
//! 3. Both derive one key for each direction from the token and everything said so far. The first
//!    frame of the service shows the caller that the service has the token too.
//! 4. Every frame carries a code over its number, its kind, its length and its content.
//!
//! So a recorded request is worthless on any other connection and at any other service, and an
//! answer or a piece of a file that was altered, left out, repeated or moved is refused before
//! anybody looks at it. The token itself is never sent.
//!
//! # What this does not do
//!
//! Frames are readable on the way. A service therefore listens on loopback addresses only, unless
//! it has a [`ServiceCarrier`] with TLS 1.3 and an allowlist of client certificates. A caller
//! refuses other addresses under the same rule. A token that can be guessed can be guessed from a
//! recorded connection: use random ones.
//!
//! The nonces come from the entropy source of the [`Cx`]. That is the operating system unless the
//! runtime was built with another one. With a seeded source, nonces repeat after a restart, and so
//! a recorded connection can be played back.
//!
//! # Limits
//!
//! A connection has five seconds to show who it is. Sixty-four may be at it at a time, and the
//! oldest one makes room for the next, so that connections which say nothing keep nobody out. A
//! caller may hold thirty-two. A frame has ten seconds as a whole, however its bytes are spread.

use crate::cx::{ChildRegion, ChildRegionSpec, Cx};
use crate::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use crate::net::{TcpListener, TcpStream};
use crate::runtime::{Runtime, RuntimeBuilder, TaskHandle};
use crate::sync::Notify;
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;
use zeroize::Zeroizing;

/// How long a connection may take until its caller is known, TLS included.
const HANDSHAKE_TIME: Duration = Duration::from_secs(5);
/// How long one frame may take, from its first byte to its last.
const FRAME_TIME: Duration = Duration::from_secs(10);
/// How long a caller may leave its connection idle.
pub(crate) const IDLE_TIME: Duration = Duration::from_secs(60);
/// How often a side that is still working on something says so.
const STILL_AT_IT: Duration = Duration::from_secs(2);
/// How long a service waits for its tasks when it is stopped.
const STOP_TIME: Duration = Duration::from_secs(10);
/// Connections whose caller is not known yet.
pub(crate) const MAX_ARRIVALS: usize = 64;
/// Connections of one caller.
pub(crate) const MAX_CONNECTIONS_PER_CALLER: usize = 32;
/// How long the listener rests after a failed accept, for example without a free descriptor.
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);

const MAGIC: &[u8; 8] = b"ATPSVC/1";
const NONCE_BYTES: usize = 32;
const CODE_BYTES: usize = 32;
/// Magic, version and the length of the name.
const GREETING_HEAD: usize = MAGIC.len() + 4 + 1;
/// Length, kind and code of a frame.
const FRAME_HEAD: usize = 4 + 1 + CODE_BYTES;

const KIND_MESSAGE: u8 = 1;
const KIND_DATA: u8 = 2;
/// Something is still being worked on. Has no content.
const KIND_STILL_AT_IT: u8 = 3;

const ADMITTED: u8 = 1;
const REFUSED: u8 = 2;
const BUSY: u8 = 3;

type HmacSha256 = Hmac<Sha256>;

/// A service of this crate. Name and version are part of the keys of a session, so nothing that was
/// said to one service means anything to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServiceName {
    pub(crate) name: &'static str,
    pub(crate) version: u32,
}

/// Why a session did not come about or ended.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionError {
    /// The address is on a network and the connection would be readable there.
    #[error(
        "{0} is not a loopback address, and there is no TLS identity: everybody on the way could \
         read the connection"
    )]
    Unprotected(SocketAddr),
    /// No connection came about, so the other side knows of nothing.
    #[error("could not connect: {0}")]
    Connect(io::Error),
    /// TLS did not come about.
    #[cfg(feature = "tls")]
    #[error("TLS: {0}")]
    Tls(String),
    /// Something else answers at this address.
    #[error("{0}")]
    WrongService(String),
    /// The service does not accept this caller with this token.
    #[error("the service did not accept the caller and its token")]
    Refused,
    /// The caller has too many connections already.
    #[error("too many connections of this caller")]
    Busy,
    /// A code does not fit its frame.
    #[error("a frame was altered on the way, or it belongs to another session")]
    NotAuthentic,
    /// A frame is larger than it may be here.
    #[error("a frame of {len} bytes, where {limit} are allowed")]
    TooLarge { len: usize, limit: usize },
    /// The other side does not keep to the protocol.
    #[error("{0}")]
    Protocol(String),
    /// The other side closed the connection between two frames.
    #[error("the connection was closed")]
    Closed,
    /// The other side took too long.
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    /// The task was cancelled.
    #[error("cancelled")]
    Cancelled,
    /// The connection broke.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Runs `work`, but for at most `limit`.
pub(crate) async fn within<T, E: Into<SessionError>>(
    cx: &Cx,
    limit: Duration,
    what: &'static str,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, SessionError> {
    let work = std::pin::pin!(work);
    match crate::time::timeout(cx.now(), limit, work).await {
        Ok(Ok(value)) => Ok(value),
        _ if cx.checkpoint().is_err() => Err(SessionError::Cancelled),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(SessionError::Timeout(what)),
    }
}

// ---------------------------------------------------------------------------
// Keys and codes
// ---------------------------------------------------------------------------

fn keyed(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length")
}

/// One direction of a session: its key and the number of its next frame.
struct Direction {
    key: HmacSha256,
    next: u64,
    /// Whether the last frame was read or written to its end. After a failure nobody knows where
    /// the next one starts.
    whole: bool,
}

impl Direction {
    fn new(secret: &HmacSha256, purpose: &[u8]) -> Self {
        let mut key = secret.clone();
        key.update(purpose);
        Self {
            key: keyed(&Zeroizing::new(<[u8; 32]>::from(key.finalize().into_bytes()))[..]),
            next: 0,
            whole: true,
        }
    }

    /// Goes before a frame. [`Self::whole`] has to be set again after it.
    fn begin_frame(&mut self) -> Result<(), SessionError> {
        if std::mem::replace(&mut self.whole, false) {
            Ok(())
        } else {
            Err(SessionError::Protocol(
                "the session has failed before".to_owned(),
            ))
        }
    }

    /// The code of the next frame.
    fn code(&mut self, kind: u8, body: &[u8]) -> HmacSha256 {
        let mut code = self.key.clone();
        code.update(&self.next.to_be_bytes());
        code.update(&[kind]);
        code.update(&(body.len() as u64).to_be_bytes());
        code.update(body);
        self.next += 1;
        code
    }
}

/// What the token and the beginning of a connection give.
struct SessionKeys {
    /// Shows the service that the caller has the token.
    proof: HmacSha256,
    to_service: Direction,
    to_caller: Direction,
}

impl SessionKeys {
    fn derive(token: &[u8], greeting: &[u8], caller: &[u8], nonce: &[u8]) -> Self {
        let mut transcript = keyed(token);
        for part in [
            b"asupersync/atp-service-session".as_slice(),
            greeting,
            caller,
            nonce,
        ] {
            transcript.update(&(part.len() as u64).to_be_bytes());
            transcript.update(part);
        }
        let secret = Zeroizing::new(<[u8; 32]>::from(transcript.finalize().into_bytes()));
        let secret = keyed(&secret[..]);
        let mut proof = secret.clone();
        proof.update(b"the caller has the token");
        Self {
            proof,
            to_service: Direction::new(&secret, b"caller to service"),
            to_caller: Direction::new(&secret, b"service to caller"),
        }
    }
}

fn greeting_of(service: ServiceName, nonce: &[u8; NONCE_BYTES]) -> Vec<u8> {
    let mut greeting = Vec::with_capacity(GREETING_HEAD + service.name.len() + NONCE_BYTES);
    greeting.extend_from_slice(MAGIC);
    greeting.extend_from_slice(&service.version.to_be_bytes());
    greeting.push(u8::try_from(service.name.len()).expect("the name of a service is short"));
    greeting.extend_from_slice(service.name.as_bytes());
    greeting.extend_from_slice(nonce);
    greeting
}

// ---------------------------------------------------------------------------
// Carriers
// ---------------------------------------------------------------------------

/// What a session runs over: a TCP connection, with TLS around it or without.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<S: AsyncRead + AsyncWrite + Send + Unpin> Stream for S {}

/// How a service receives its connections.
///
/// The default takes them as they come and works on loopback addresses only.
#[derive(Clone, Default)]
pub struct ServiceCarrier {
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::TlsAcceptor>,
}

impl fmt::Debug for ServiceCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceCarrier")
            .field("tls", &self.is_protected())
            .finish()
    }
}

/// The application protocol of these services in TLS.
#[cfg(feature = "tls")]
const ALPN: &[u8] = b"atp-service/1";

impl ServiceCarrier {
    /// Connections as they come, on loopback addresses only.
    #[must_use]
    pub fn loopback() -> Self {
        Self::default()
    }

    /// TLS 1.3 with certificates on both sides. A client needs one that `authorization` lists,
    /// besides the label and the token of its account.
    ///
    /// # Errors
    ///
    /// Fails when the identity does not make a TLS configuration.
    #[cfg(feature = "tls")]
    pub fn mutual_tls(
        identity: crate::net::atp::sdk::NativeTlsIdentity,
        authorization: crate::net::atp::sdk::NativeClientAuthorization,
    ) -> Result<Self, crate::net::atp::sdk::NativeAuthenticationError> {
        let tls = crate::net::atp::sdk::native_auth::tcp_acceptor(identity, authorization, ALPN)?;
        Ok(Self { tls: Some(tls) })
    }

    /// Whether nobody on the way can read the connections.
    pub(crate) const fn is_protected(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.tls.is_some()
        }
        #[cfg(not(feature = "tls"))]
        {
            false
        }
    }

    #[cfg_attr(not(feature = "tls"), allow(clippy::unused_async_trait_impl))]
    async fn accept(&self, tcp: TcpStream) -> Result<Box<dyn Stream>, SessionError> {
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            let tls = tls.accept(tcp).await;
            return tls
                .map(|stream| Box::new(stream) as Box<dyn Stream>)
                .map_err(|error| SessionError::Tls(error.to_string()));
        }
        Ok(Box::new(tcp))
    }
}

/// How a client reaches a service. The counterpart of [`ServiceCarrier`].
#[derive(Clone, Default)]
pub struct ServiceClientCarrier {
    #[cfg(feature = "tls")]
    tls: Option<(crate::tls::TlsConnector, Arc<str>)>,
}

impl fmt::Debug for ServiceClientCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceClientCarrier")
            .field("tls", &self.is_protected())
            .finish()
    }
}

impl ServiceClientCarrier {
    /// A plain connection, to loopback addresses only.
    #[must_use]
    pub fn loopback() -> Self {
        Self::default()
    }

    /// TLS 1.3 with certificates on both sides. The service has to present a certificate for
    /// `server_name` that `server_roots` vouch for.
    ///
    /// # Errors
    ///
    /// Fails when the identity or the roots do not make a TLS configuration.
    #[cfg(feature = "tls")]
    pub fn mutual_tls(
        server_name: rustls::pki_types::ServerName<'static>,
        server_roots: rustls::RootCertStore,
        identity: crate::net::atp::sdk::NativeTlsIdentity,
    ) -> Result<Self, crate::net::atp::sdk::NativeAuthenticationError> {
        use crate::net::atp::sdk::{NativeAuthenticationError, native_auth};
        let domain = native_auth::server_domain(&server_name).ok_or_else(|| {
            let error = "a server name of an unknown kind".to_owned();
            NativeAuthenticationError::Tls(rustls::Error::General(error))
        })?;
        let tls = native_auth::tcp_connector(server_name, server_roots, identity, ALPN)?;
        Ok(Self {
            tls: Some((tls, domain.into())),
        })
    }

    const fn is_protected(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.tls.is_some()
        }
        #[cfg(not(feature = "tls"))]
        {
            false
        }
    }

    #[cfg_attr(not(feature = "tls"), allow(clippy::unused_async_trait_impl))]
    async fn connect(&self, tcp: TcpStream) -> Result<Box<dyn Stream>, SessionError> {
        #[cfg(feature = "tls")]
        if let Some((tls, domain)) = &self.tls {
            let tls = tls.connect(domain, tcp).await;
            return tls
                .map(|stream| Box::new(stream) as Box<dyn Stream>)
                .map_err(|error| SessionError::Tls(error.to_string()));
        }
        Ok(Box::new(tcp))
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// What arrived.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    /// A request or an answer, as JSON.
    Message(Vec<u8>),
    /// A piece of a file.
    Data(Vec<u8>),
}

/// Most bytes that the next frame may have, by its kind.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FrameLimits {
    pub(crate) message: usize,
    pub(crate) data: usize,
}

/// A connection whose two sides know each other.
pub(crate) struct Session {
    stream: Box<dyn Stream>,
    sending: Direction,
    receiving: Direction,
    caller: String,
    peer: SocketAddr,
    id: String,
    outgoing: Vec<u8>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("caller", &self.caller)
            .field("peer", &self.peer)
            .field("id", &self.id)
            .field("sent", &self.sending.next)
            .field("received", &self.receiving.next)
            .finish_non_exhaustive()
    }
}

impl Session {
    fn new(
        stream: Box<dyn Stream>,
        sending: Direction,
        receiving: Direction,
        caller: String,
        peer: SocketAddr,
        nonce: &[u8; NONCE_BYTES],
    ) -> Self {
        Self {
            stream,
            sending,
            receiving,
            caller,
            peer,
            id: hex::encode(&nonce[..8]),
            outgoing: Vec::new(),
        }
    }

    /// The label under which the caller has shown that it holds the token.
    pub(crate) fn caller(&self) -> &str {
        &self.caller
    }

    /// Where the other side is.
    pub(crate) const fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// What both sides call this session in their logs. No secret.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    async fn send_frame(&mut self, cx: &Cx, kind: u8, body: &[u8]) -> Result<(), SessionError> {
        self.sending.begin_frame()?;
        let len = u32::try_from(body.len()).map_err(|_| SessionError::TooLarge {
            len: body.len(),
            limit: u32::MAX as usize,
        })?;
        let code = self.sending.code(kind, body).finalize().into_bytes();
        self.outgoing.clear();
        self.outgoing.extend_from_slice(&len.to_be_bytes());
        self.outgoing.push(kind);
        self.outgoing.extend_from_slice(&code);
        self.outgoing.extend_from_slice(body);
        let stream = &mut self.stream;
        let outgoing = &self.outgoing;
        within(cx, FRAME_TIME, "the other side to read a frame", async {
            stream.write_all(outgoing).await?;
            stream.flush().await
        })
        .await?;
        self.sending.whole = true;
        Ok(())
    }

    /// Sends a request or an answer.
    pub(crate) async fn send<T: Serialize + ?Sized>(
        &mut self,
        cx: &Cx,
        message: &T,
    ) -> Result<(), SessionError> {
        self.send_encoded(cx, &encode(message)?).await
    }

    /// Sends a request or an answer that [`encode`] has made.
    pub(crate) async fn send_encoded(&mut self, cx: &Cx, body: &[u8]) -> Result<(), SessionError> {
        self.send_frame(cx, KIND_MESSAGE, body).await
    }

    /// Sends a piece of a file.
    pub(crate) async fn send_data(&mut self, cx: &Cx, bytes: &[u8]) -> Result<(), SessionError> {
        self.send_frame(cx, KIND_DATA, bytes).await
    }

    /// Waits for `work`. The other side hears every two seconds that it goes on, so that its
    /// patience has to last for a silence only and not for the work.
    ///
    /// `work` is dropped when this side is cancelled or the other one is gone.
    pub(crate) async fn working<T>(
        &mut self,
        cx: &Cx,
        work: impl Future<Output = T>,
    ) -> Result<T, SessionError> {
        let mut work = std::pin::pin!(work);
        loop {
            match crate::time::timeout(cx.now(), STILL_AT_IT, work.as_mut()).await {
                Ok(done) => return Ok(done),
                Err(_) => self.send_frame(cx, KIND_STILL_AT_IT, &[]).await?,
            }
        }
    }

    /// The next message or piece. The other side may not be silent for longer than `quiet`.
    ///
    /// A frame that is larger than `limits` allow is refused from its head, before its content is
    /// read.
    pub(crate) async fn receive(
        &mut self,
        cx: &Cx,
        quiet: Duration,
        limits: FrameLimits,
    ) -> Result<Frame, SessionError> {
        loop {
            match self.receive_frame(cx, quiet, limits).await? {
                (KIND_STILL_AT_IT, _) => {}
                (KIND_DATA, body) => return Ok(Frame::Data(body)),
                (_, body) => return Ok(Frame::Message(body)),
            }
        }
    }

    async fn receive_frame(
        &mut self,
        cx: &Cx,
        quiet: Duration,
        limits: FrameLimits,
    ) -> Result<(u8, Vec<u8>), SessionError> {
        self.receiving.begin_frame()?;
        let mut head = [0; FRAME_HEAD];
        let first = self.stream.read(&mut head[..1]);
        if within(cx, quiet, "the next frame", first).await? == 0 {
            return Err(SessionError::Closed);
        }
        let stream = &mut self.stream;
        let rest = async {
            stream.read_exact(&mut head[1..]).await?;
            let limit = match head[4] {
                KIND_MESSAGE => limits.message,
                KIND_DATA => limits.data,
                KIND_STILL_AT_IT => 0,
                kind => {
                    return Err(SessionError::Protocol(format!("a frame of kind {kind}")));
                }
            };
            let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
            if len > limit {
                return Err(SessionError::TooLarge { len, limit });
            }
            let mut body = vec![0; len];
            stream.read_exact(&mut body).await?;
            Ok(body)
        };
        let body = within(cx, FRAME_TIME, "the rest of a frame", rest).await?;
        self.receiving
            .code(head[4], &body)
            .verify_slice(&head[5..])
            .map_err(|_| SessionError::NotAuthentic)?;
        self.receiving.whole = true;
        Ok((head[4], body))
    }

    /// The next frame, which has to be a message.
    pub(crate) async fn receive_message<T: DeserializeOwned>(
        &mut self,
        cx: &Cx,
        quiet: Duration,
        limit: usize,
    ) -> Result<T, SessionError> {
        let limits = FrameLimits {
            message: limit,
            data: 0,
        };
        match self.receive(cx, quiet, limits).await? {
            Frame::Message(body) => decode(&body),
            Frame::Data(_) => Err(SessionError::Protocol(
                "a piece of a file where a message belongs".to_owned(),
            )),
        }
    }
}

/// Writes a message.
pub(crate) fn encode<T: Serialize + ?Sized>(message: &T) -> Result<Vec<u8>, SessionError> {
    serde_json::to_vec(message)
        .map_err(|error| SessionError::Protocol(format!("encode a message: {error}")))
}

/// Reads a message.
pub(crate) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, SessionError> {
    serde_json::from_slice(body)
        .map_err(|error| SessionError::Protocol(format!("a message that does not fit: {error}")))
}

// ---------------------------------------------------------------------------
// The service's side
// ---------------------------------------------------------------------------

/// What answers the callers of a listener.
pub(crate) trait Service: Send + Sync + 'static {
    /// Which service this is.
    fn name(&self) -> ServiceName;

    /// The token of `caller`, if there is such a caller.
    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>>;

    /// Answers `session` until it ends. The task is the connection: when it returns, the
    /// connection closes.
    fn serve(self: Arc<Self>, cx: Cx, session: Session) -> impl Future<Output = ()> + Send;
}

/// Binds `listen` and serves its connections in the region of `cx`. Gives the bound address and
/// the task that accepts them.
pub(crate) async fn start<S: Service>(
    cx: &Cx,
    listen: SocketAddr,
    carrier: ServiceCarrier,
    service: Arc<S>,
) -> Result<(SocketAddr, TaskHandle<io::Error>), SessionError> {
    let socket = ServiceSocket::bind(listen, carrier).await?;
    let addr = socket.addr;
    Ok((addr, socket.serve(cx, service)?))
}

/// A bound listener with the carrier of its connections.
pub(crate) struct ServiceSocket {
    listener: TcpListener,
    carrier: ServiceCarrier,
    addr: SocketAddr,
}

impl ServiceSocket {
    /// Binds `addr`. One that is not on this machine needs a carrier with TLS.
    pub(crate) async fn bind(
        addr: SocketAddr,
        carrier: ServiceCarrier,
    ) -> Result<Self, SessionError> {
        if !addr.ip().is_loopback() && !carrier.is_protected() {
            return Err(SessionError::Unprotected(addr));
        }
        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        Ok(Self {
            listener,
            carrier,
            addr,
        })
    }

    /// The bound address.
    pub(crate) const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Serves the connections in the region of `cx`. Gives the task that accepts them.
    pub(crate) fn serve<S: Service>(
        self,
        cx: &Cx,
        service: Arc<S>,
    ) -> Result<TaskHandle<io::Error>, SessionError> {
        cx.spawn(move |cx| accept(cx, self, service))
            .map_err(no_runtime)
    }
}

/// The connections that each caller holds.
#[derive(Default)]
struct Callers(parking_lot::Mutex<HashMap<String, usize>>);

/// The place of one connection among those of its caller.
struct CallerPlace {
    callers: Arc<Callers>,
    caller: String,
}

impl Callers {
    fn place(self: &Arc<Self>, caller: &str) -> Option<CallerPlace> {
        let mut held = self.0.lock();
        let count = held.entry(caller.to_owned()).or_default();
        if *count == MAX_CONNECTIONS_PER_CALLER {
            return None;
        }
        *count += 1;
        drop(held);
        Some(CallerPlace {
            callers: Arc::clone(self),
            caller: caller.to_owned(),
        })
    }
}

impl Drop for CallerPlace {
    fn drop(&mut self) {
        let mut held = self.callers.0.lock();
        if let Some(count) = held.get_mut(&self.caller) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.caller);
            }
        }
    }
}

/// A connection whose caller was not known when it was last looked at.
struct Arrival {
    task: TaskHandle<()>,
    /// Set when the caller is known or the connection has ended.
    settled: Arc<AtomicBool>,
}

/// Sets [`Arrival::settled`], also when the task ends without coming that far.
struct Settle(Arc<AtomicBool>);

impl Drop for Settle {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Serves the connections of `socket`, each in a task of its own below `cx`, until `cx` is
/// cancelled or the listener is lost. Returns why it was lost.
async fn accept<S: Service>(cx: Cx, socket: ServiceSocket, service: Arc<S>) -> io::Error {
    let callers = Arc::new(Callers::default());
    let mut arrivals: VecDeque<Arrival> = VecDeque::new();
    loop {
        let (tcp, peer) = match socket.listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) if cx.checkpoint().is_err() => return error,
            Err(error) => {
                // Too few descriptors, or a client that is gone already: both pass.
                cx.trace_with_fields("atp_service.accept", &[("error", &error.to_string())]);
                if socket.listener.local_addr().is_err() {
                    return error;
                }
                crate::time::sleep(cx.now(), ACCEPT_PAUSE).await;
                continue;
            }
        };
        arrivals.retain(|arrival| !arrival.settled.load(Ordering::Acquire));
        if arrivals.len() == MAX_ARRIVALS
            && let Some(oldest) = arrivals.pop_front()
        {
            oldest.task.abort();
        }
        let settled = Arc::new(AtomicBool::new(false));
        let settle = Settle(Arc::clone(&settled));
        let service = Arc::clone(&service);
        let callers = Arc::clone(&callers);
        let carrier = socket.carrier.clone();
        let task = cx.spawn(move |cx| async move {
            let admitted = admit(
                &cx,
                tcp.without_nagle(),
                peer,
                &carrier,
                &*service,
                &callers,
            );
            let admitted = within(&cx, HANDSHAKE_TIME, "a caller to say who it is", admitted).await;
            drop(settle);
            let name = service.name().name;
            let peer = peer.to_string();
            match admitted {
                Ok((session, _place)) => {
                    let caller = session.caller().to_owned();
                    let id = session.id().to_owned();
                    let fields = [
                        ("service", name),
                        ("peer", &*peer),
                        ("caller", &*caller),
                        ("session", &*id),
                    ];
                    cx.trace_with_fields("atp_service.session", &fields);
                    service.serve(cx, session).await;
                }
                Err(error) => {
                    let error = error.to_string();
                    let fields = [("service", name), ("peer", &*peer), ("error", &*error)];
                    cx.trace_with_fields("atp_service.turned_away", &fields);
                }
            }
        });
        // Without a task, the connection is closed by now.
        if let Ok(task) = task {
            arrivals.push_back(Arrival { task, settled });
        }
    }
}

/// Finds out who is calling.
async fn admit<S: Service>(
    cx: &Cx,
    tcp: TcpStream,
    peer: SocketAddr,
    carrier: &ServiceCarrier,
    service: &S,
    callers: &Arc<Callers>,
) -> Result<(Session, CallerPlace), SessionError> {
    let mut stream = carrier.accept(tcp).await?;
    let mut nonce = [0; NONCE_BYTES];
    cx.random_bytes(&mut nonce);
    let greeting = greeting_of(service.name(), &nonce);
    stream.write_all(&greeting).await?;
    stream.flush().await?;

    let mut len = [0; 1];
    stream.read_exact(&mut len).await?;
    let mut caller = vec![0; usize::from(len[0])];
    stream.read_exact(&mut caller).await?;
    let mut caller_nonce = [0; NONCE_BYTES];
    stream.read_exact(&mut caller_nonce).await?;
    let mut code = [0; CODE_BYTES];
    stream.read_exact(&mut code).await?;

    // An unknown caller gets the same answer after the same work.
    let label = String::from_utf8(caller);
    let token = label
        .as_deref()
        .ok()
        .and_then(|caller| service.token_of(caller));
    let known = token.is_some();
    let token = token.unwrap_or_default();
    let caller = label.unwrap_or_default();
    let keys = SessionKeys::derive(
        token.as_bytes(),
        &greeting,
        caller.as_bytes(),
        &caller_nonce,
    );
    let proven = keys.proof.verify_slice(&code).is_ok();
    if !(known && proven && !token.is_empty()) {
        stream.write_all(&[REFUSED]).await?;
        stream.flush().await?;
        return Err(SessionError::Refused);
    }
    let Some(place) = callers.place(&caller) else {
        stream.write_all(&[BUSY]).await?;
        stream.flush().await?;
        return Err(SessionError::Busy);
    };
    stream.write_all(&[ADMITTED]).await?;
    let mut session = Session::new(
        stream,
        keys.to_caller,
        keys.to_service,
        caller,
        peer,
        &nonce,
    );
    // Shows the caller that this side has the token as well.
    session.send_frame(cx, KIND_MESSAGE, &[]).await?;
    Ok((session, place))
}

// ---------------------------------------------------------------------------
// The caller's side
// ---------------------------------------------------------------------------

/// A service as its caller knows it.
#[derive(Clone)]
pub(crate) struct ServiceTarget {
    pub(crate) service: ServiceName,
    /// `host:port`.
    pub(crate) endpoint: String,
    pub(crate) caller: String,
    pub(crate) token: Zeroizing<String>,
    pub(crate) carrier: ServiceClientCarrier,
}

impl fmt::Debug for ServiceTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceTarget")
            .field("service", &self.service)
            .field("endpoint", &self.endpoint)
            .field("caller", &self.caller)
            .field("token", &"[REDACTED]")
            .field("carrier", &self.carrier)
            .finish()
    }
}

impl ServiceTarget {
    /// Opens a session within `limit`.
    pub(crate) async fn open(&self, cx: &Cx, limit: Duration) -> Result<Session, SessionError> {
        within(cx, limit, "the service", self.open_at_leisure(cx)).await
    }

    async fn open_at_leisure(&self, cx: &Cx) -> Result<Session, SessionError> {
        let (tcp, peer) = self.connect().await?;
        let mut stream = self.carrier.connect(tcp.without_nagle()).await?;

        let mut head = [0; GREETING_HEAD];
        stream.read_exact(&mut head).await?;
        let (magic, rest) = head.split_at(MAGIC.len());
        if magic != MAGIC {
            return Err(SessionError::WrongService(format!(
                "no ATP service answers at {peer}, or one of another version"
            )));
        }
        let mut name = vec![0; usize::from(rest[4])];
        stream.read_exact(&mut name).await?;
        let version = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let expected = self.service;
        if name != expected.name.as_bytes() || version != expected.version {
            return Err(SessionError::WrongService(format!(
                "the service at {peer} is '{}' version {version}, not '{}' version {}",
                String::from_utf8_lossy(&name).escape_debug(),
                expected.name,
                expected.version,
            )));
        }
        let mut nonce = [0; NONCE_BYTES];
        stream.read_exact(&mut nonce).await?;
        let greeting = greeting_of(expected, &nonce);

        let Ok(caller_len) = u8::try_from(self.caller.len()) else {
            return Err(SessionError::Protocol(
                "the label of a caller has at most 255 bytes".to_owned(),
            ));
        };
        let mut caller_nonce = [0; NONCE_BYTES];
        cx.random_bytes(&mut caller_nonce);
        let caller = self.caller.as_bytes();
        let keys = SessionKeys::derive(self.token.as_bytes(), &greeting, caller, &caller_nonce);
        let mut proof = Vec::with_capacity(1 + caller.len() + NONCE_BYTES + CODE_BYTES);
        proof.push(caller_len);
        proof.extend_from_slice(caller);
        proof.extend_from_slice(&caller_nonce);
        proof.extend_from_slice(&keys.proof.finalize().into_bytes());
        stream.write_all(&proof).await?;
        stream.flush().await?;

        let mut verdict = [0; 1];
        stream.read_exact(&mut verdict).await?;
        match verdict[0] {
            ADMITTED => {}
            REFUSED => return Err(SessionError::Refused),
            BUSY => return Err(SessionError::Busy),
            other => {
                return Err(SessionError::Protocol(format!(
                    "the service answered the greeting with {other}"
                )));
            }
        }
        let caller = self.caller.clone();
        let mut session = Session::new(
            stream,
            keys.to_service,
            keys.to_caller,
            caller,
            peer,
            &nonce,
        );
        let limits = FrameLimits {
            message: 0,
            data: 0,
        };
        session.receive(cx, HANDSHAKE_TIME, limits).await?;
        Ok(session)
    }

    /// Connects to the first address that accepts: `localhost` can be two of them, with the
    /// service on one.
    async fn connect(&self) -> Result<(TcpStream, SocketAddr), SessionError> {
        let resolved = crate::net::lookup_all(self.endpoint.clone())
            .await
            .map_err(SessionError::Connect)?;
        let mut last = io::Error::other("the name has no address");
        for addr in resolved {
            if !addr.ip().is_loopback() && !self.carrier.is_protected() {
                return Err(SessionError::Unprotected(addr));
            }
            match TcpStream::connect_socket_addr(addr).await {
                Ok(tcp) => return Ok((tcp, addr)),
                Err(error) => last = error,
            }
        }
        Err(SessionError::Connect(last))
    }
}

// ---------------------------------------------------------------------------
// Work that can be withdrawn
// ---------------------------------------------------------------------------

/// What a piece of work that is running and the one who may withdraw it know of each other. `W`
/// says why it was withdrawn.
pub(crate) struct Running<W> {
    withdrawn: OnceLock<W>,
    finished: AtomicBool,
    changed: Notify,
}

impl<W> Default for Running<W> {
    fn default() -> Self {
        Self {
            withdrawn: OnceLock::new(),
            finished: AtomicBool::new(false),
            changed: Notify::new(),
        }
    }
}

impl<W: Clone> Running<W> {
    /// Tells the work to end. The first reason counts.
    pub(crate) fn withdraw(&self, why: W) {
        let _ = self.withdrawn.set(why);
        self.changed.notify_waiters();
    }

    /// Fails with the reason once the work has been withdrawn.
    pub(crate) fn check(&self) -> Result<(), W> {
        self.withdrawn.get().map_or(Ok(()), |why| Err(why.clone()))
    }

    /// Says that the work has ended, however it did.
    pub(crate) fn finish(&self) {
        self.finished.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }

    /// Waits until the work has ended.
    pub(crate) async fn finished(&self) {
        let finished = || self.finished.load(Ordering::Acquire);
        self.changed.wait_until(finished).await;
    }

    /// Runs `work`, but only for `grace` longer once it has been withdrawn.
    pub(crate) async fn unless_withdrawn<T>(
        &self,
        cx: &Cx,
        grace: Duration,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        let mut work = std::pin::pin!(work);
        let mut over = std::pin::pin!(async {
            let withdrawn = || self.withdrawn.get().is_some();
            self.changed.wait_until(withdrawn).await;
            crate::time::sleep(cx.now(), grace).await;
        });
        poll_fn(|task| match work.as_mut().poll(task) {
            Poll::Ready(done) => Poll::Ready(Some(done)),
            Poll::Pending => over.as_mut().poll(task).map(|()| None),
        })
        .await
    }
}

// ---------------------------------------------------------------------------
// For programs without a runtime
// ---------------------------------------------------------------------------

fn no_runtime(error: impl fmt::Display) -> SessionError {
    SessionError::Io(io::Error::other(format!("start a runtime: {error}")))
}

/// The context of a [`Runtime::block_on`] root.
fn root_context() -> Cx {
    Cx::current().expect("block_on installs a context")
}

/// Runs a service in a region of a runtime of its own.
pub(crate) struct OwnRuntime {
    /// Both are there until [`Self::stop`].
    running: Option<(Runtime, ChildRegion)>,
}

impl OwnRuntime {
    /// Starts a runtime, opens a region in it and hands the region's context to `start`, which
    /// binds the sockets of the service and spawns its tasks.
    pub(crate) fn start<T, E, Fut>(start: impl FnOnce(Cx) -> Fut) -> Result<(Self, T), E>
    where
        E: From<SessionError>,
        Fut: Future<Output = Result<T, E>>,
    {
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .blocking_threads(0, 64)
            .thread_name_prefix("atp-service")
            .build()
            .map_err(no_runtime)?;
        let (region, started) = runtime.block_on(async {
            let region = root_context()
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .map_err(no_runtime)?;
            let started = start(region.cx().clone()).await?;
            Ok::<_, E>((region, started))
        })?;
        let running = Some((runtime, region));
        Ok((Self { running }, started))
    }

    /// Waits for `stop`, and ends `task`, one of the service. If the task ends by itself before,
    /// this fails with what it has left.
    pub(crate) fn wait_until<T: Send + 'static>(
        &self,
        stop: impl Future<Output = ()>,
        task: &mut TaskHandle<T>,
    ) -> Result<(), Option<T>> {
        let (runtime, _) = self.running.as_ref().ok_or(None)?;
        runtime.block_on(async {
            let context = root_context();
            let mut stop = std::pin::pin!(stop);
            let mut ended = std::pin::pin!(task.join(&context));
            poll_fn(|cx| {
                if stop.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(()));
                }
                ended.as_mut().poll(cx).map(|ended| Err(ended.ok()))
            })
            .await
        })
    }

    /// Ends every task of the service, waits for them and stops the runtime.
    pub(crate) fn stop(&mut self) {
        let Some((runtime, region)) = self.running.take() else {
            return;
        };
        // A task that does not end keeps its region, and the runtime reaps both when it does.
        let _ = runtime.block_on(region.close_within(STOP_TIME));
        let _ = runtime.shutdown_timeout(STOP_TIME);
    }
}

impl Drop for OwnRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A session for callers that block. It brings the runtime that drives its socket.
pub(crate) struct BlockingSession {
    session: Session,
    runtime: Runtime,
}

impl fmt::Debug for BlockingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.session.fmt(f)
    }
}

impl BlockingSession {
    /// Opens a session within `limit`.
    pub(crate) fn open(target: &ServiceTarget, limit: Duration) -> Result<Self, SessionError> {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .map_err(no_runtime)?;
        let session = runtime.block_on(async { target.open(&root_context(), limit).await })?;
        Ok(Self { session, runtime })
    }

    /// Runs `work` on the session.
    pub(crate) fn run<T>(&mut self, work: impl AsyncFnOnce(&Cx, &mut Session) -> T) -> T {
        let session = &mut self.session;
        self.runtime
            .block_on(async { work(&root_context(), session).await })
    }
}

#[cfg(test)]
#[path = "service_session_tests.rs"]
mod tests;
