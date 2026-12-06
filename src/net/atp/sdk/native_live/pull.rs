//! Authenticated downloads initiated by the destination.
//!
//! [`LivePullClient`] opens an outbound TCP/TLS connection and receives into a
//! caller-selected sink. [`LivePullServer`] serves a reader selected locally by
//! its owner, only after authenticating an explicitly allowed client certificate.
//! No remote path, object selector, bearer token or ambient filesystem authority
//! is accepted. Each listener serves one connection attempt and then closes.
//!
//! This profile negotiates only [`LIVE_PULL_ALPN`]. The source still sends the
//! first ATP hello and the destination acknowledges it: the existing bounded
//! epoch, hash-chain, whole-stream commitment and final Proof protocol is shared
//! with live push. Neither endpoint falls back to the push or resume profile.
//! Both peers verify their configured TLS trust; early data and TLS resumption
//! remain disabled by the native authentication policy.
//!
//! Ordinary downloads flush verified prefixes, but flush alone is not a durable
//! publication contract. [`LivePullClient::download_committing`] waits for an
//! explicit application commit before sending Proof. A started commit drains on
//! cancellation/timeout, preserving any committed-without-Proof outcome. Scope
//! methods retain the real worker's [`LiveStreamReport`] after acknowledged
//! cancellation; cancellation before its first poll remains task-level failure.
//! Hard-dropping an operation offers no report or rollback guarantee. There is
//! no automatic retry, resume, directory traversal or source immutability claim.

use super::super::{
    AtpSdk, NativeClientAuthorization, NativeTlsIdentity, client_tls, server_tls,
};
use super::commit::{FlushOnly, LiveStreamCommitSink};
use super::{
    Admission, LiveStreamConfig, LiveStreamError, LiveStreamReceipt, LiveStreamReceiver,
    LiveStreamReport, LiveStreamSender, LiveStreamTask, Permit, Progress, authorize, bounded,
    configure,
};
use crate::cx::{Cx, Scope};
use crate::io::{AsyncRead, AsyncWrite};
use crate::net::{TcpListener, TcpStream};
use crate::tls::{TlsAcceptor, TlsConnector};
use crate::types::Policy;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Explicit TLS application protocol for destination-initiated live downloads.
pub const LIVE_PULL_ALPN: &[u8] = b"atp-live-pull/1";

/// An outbound, mutually authenticated live download client.
///
/// Clones share admission capacity. The configured server name and trust roots
/// remain authoritative even when the caller chooses a different remote address.
#[derive(Debug, Clone)]
pub struct LivePullClient {
    connector: TlsConnector,
    domain: String,
    config: LiveStreamConfig,
    admission: Arc<Admission>,
}

/// A source endpoint requiring WebPKI-valid, explicitly allowed client leaves.
///
/// Each bound listener reserves capacity before networking. Authorization
/// updates govern subsequent TLS handshakes, not already established streams.
#[derive(Debug, Clone)]
pub struct LivePullServer {
    acceptor: TlsAcceptor,
    config: LiveStreamConfig,
    admission: Arc<Admission>,
}

/// One retained source listener and its admission reservation.
///
/// The local owner supplies the reader to [`Self::serve_reader`]; an incoming
/// peer cannot select another source. Dropping this value closes the listener.
#[derive(Debug)]
pub struct LivePullListener {
    listener: TcpListener,
    server: LivePullServer,
    _permit: Permit,
}

impl AtpSdk {
    /// Construct an authenticated outbound download client without networking.
    ///
    /// Requires in-process SDK mode, explicit server roots and a client identity.
    /// Limits are narrowed to the SDK configuration exactly as for live push.
    pub fn live_pull_client(
        &self,
        config: LiveStreamConfig,
        server_name: ServerName<'static>,
        server_roots: RootCertStore,
        identity: NativeTlsIdentity,
    ) -> Result<LivePullClient, LiveStreamError> {
        let (config, admission) = configure(self, config)?;
        let domain = match &server_name {
            ServerName::DnsName(name) => name.as_ref().to_owned(),
            ServerName::IpAddress(address) => {
                let address: std::net::IpAddr = (*address).into();
                address.to_string()
            }
            _ => return Err(LiveStreamError::Configuration("unsupported server name")),
        };
        let tls = client_tls(server_name, server_roots, identity)?;
        let mut tls = (*tls.config).clone();
        tls.alpn_protocols = vec![LIVE_PULL_ALPN.to_vec()];
        Ok(LivePullClient {
            connector: TlsConnector::new(tls),
            domain,
            config,
            admission,
        })
    }

    /// Construct a source server with mandatory client certificate authorization.
    ///
    /// Construction grants no filesystem access. A bound listener serves only
    /// the reader its local owner subsequently supplies.
    pub fn live_pull_server(
        &self,
        config: LiveStreamConfig,
        identity: NativeTlsIdentity,
        authorization: NativeClientAuthorization,
    ) -> Result<LivePullServer, LiveStreamError> {
        let (config, admission) = configure(self, config)?;
        let tls = server_tls(identity, authorization)?;
        let mut tls = (*tls.config).clone();
        tls.alpn_protocols = vec![LIVE_PULL_ALPN.to_vec()];
        Ok(LivePullServer {
            acceptor: TlsAcceptor::new(tls),
            config,
            admission,
        })
    }
}

impl LivePullServer {
    /// Bound listeners plus active source operations across all clones.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.admission.active.load(Ordering::Relaxed)
    }

    /// Reserve capacity and bind a one-attempt source listener.
    pub async fn bind(
        &self,
        cx: &Cx,
        address: SocketAddr,
    ) -> Result<LivePullListener, LiveStreamError> {
        authorize(cx)?;
        let permit = self.admission.reserve()?;
        let listener = bounded(
            cx,
            self.config.operation_timeout,
            "bind",
            TcpListener::bind(address),
        )
        .await?;
        Ok(LivePullListener {
            listener,
            server: self.clone(),
            _permit: permit,
        })
    }
}

impl LivePullListener {
    /// Actual address of the retained listener, including an assigned port zero.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serve a locally selected reader to the next mutually authenticated peer.
    ///
    /// The source is not polled until TLS authorization, exact pull ALPN and the
    /// bounded ATP hello exchange complete. A successful report requires the
    /// destination's matching final Proof, not merely source EOF or socket write.
    pub async fn serve_reader<R: AsyncRead + Unpin>(
        self,
        cx: &Cx,
        mut reader: R,
    ) -> LiveStreamReport {
        let mut progress = Progress::default();
        let outcome = match authorize(cx) {
            Ok(()) => self.serve_inner(cx, &mut reader, &mut progress).await,
            Err(error) => Err(error),
        };
        progress.report(outcome)
    }

    /// Move the listener, source and reserved capacity into an owned child.
    /// Join it to retain completion, verified prefix or acknowledged cancellation.
    pub fn spawn_serve_reader<P: Policy, R: AsyncRead + Unpin + Send + 'static>(
        self,
        cx: &Cx,
        scope: &Scope<'_, P>,
        reader: R,
    ) -> Result<LiveStreamTask, LiveStreamError> {
        authorize(cx)?;
        cx.spawn_in(scope, move |child| {
            let future: Pin<Box<dyn Future<Output = LiveStreamReport> + Send>> =
                Box::pin(async move { self.serve_reader(&child, reader).await });
            future
        })
        .map_err(LiveStreamError::Spawn)
    }

    async fn serve_inner<R: AsyncRead + Unpin>(
        &self,
        cx: &Cx,
        reader: &mut R,
        progress: &mut Progress,
    ) -> Result<LiveStreamReceipt, LiveStreamError> {
        let timeout = self.server.config.operation_timeout;
        let (tcp, _) = bounded(cx, timeout, "accept", self.listener.accept()).await?;
        let tls = bounded(
            cx,
            timeout,
            "TLS handshake",
            self.server.acceptor.accept(tcp),
        )
        .await?;
        LiveStreamSender::send_authenticated(
            cx,
            tls,
            &self.server.config,
            reader,
            progress,
            None,
            LIVE_PULL_ALPN,
        )
        .await
    }
}

impl LivePullClient {
    /// Active and queued download operations across all clones.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.admission.active.load(Ordering::Relaxed)
    }

    /// Connect outward and receive verified epochs into a local sink.
    ///
    /// The sink is flushed per epoch and at EOF, never implicitly shut down.
    /// Errors can leave a written prefix; inspect `sink_written_bytes` separately
    /// from the last completely flushed `prefix`. Success does not assert durable
    /// publication; use [`Self::download_committing`] for that explicit boundary.
    pub async fn download_into<W: AsyncWrite + Unpin>(
        &self,
        cx: &Cx,
        remote: SocketAddr,
        sink: &mut W,
    ) -> LiveStreamReport {
        self.download(cx, remote, &mut FlushOnly(sink), false)
            .await
    }

    /// Receive, verify and finish the sink's application commit before Proof.
    ///
    /// Once commit starts, cancellation/timeout drains it before releasing this
    /// client's admission slot. A committed-without-Proof report is not rollback
    /// or authority to duplicate the destination's effects.
    pub async fn download_committing<W: LiveStreamCommitSink + Unpin>(
        &self,
        cx: &Cx,
        remote: SocketAddr,
        sink: &mut W,
    ) -> LiveStreamReport {
        self.download(cx, remote, sink, true).await
    }

    /// Reserve capacity now and move an ordinary sink into a scope-owned child.
    pub fn spawn_download_into<P: Policy, W: AsyncWrite + Unpin + Send + 'static>(
        &self,
        cx: &Cx,
        scope: &Scope<'_, P>,
        remote: SocketAddr,
        sink: W,
    ) -> Result<LiveStreamTask, LiveStreamError> {
        self.spawn_download(cx, scope, remote, FlushOnly(sink), false)
    }

    /// Own the sink through commit drain and preserve its terminal report on join.
    pub fn spawn_download_committing<
        P: Policy,
        W: LiveStreamCommitSink + Unpin + Send + 'static,
    >(
        &self,
        cx: &Cx,
        scope: &Scope<'_, P>,
        remote: SocketAddr,
        sink: W,
    ) -> Result<LiveStreamTask, LiveStreamError> {
        self.spawn_download(cx, scope, remote, sink, true)
    }

    async fn download<W: LiveStreamCommitSink + Unpin>(
        &self,
        cx: &Cx,
        remote: SocketAddr,
        sink: &mut W,
        require_commit: bool,
    ) -> LiveStreamReport {
        let mut progress = Progress::default();
        let outcome = match authorize(cx).and_then(|()| self.admission.reserve()) {
            Ok(_permit) => {
                self.download_inner(cx, remote, sink, &mut progress, require_commit)
                    .await
            }
            Err(error) => Err(error),
        };
        progress.report(outcome)
    }

    fn spawn_download<P: Policy, W: LiveStreamCommitSink + Unpin + Send + 'static>(
        &self,
        cx: &Cx,
        scope: &Scope<'_, P>,
        remote: SocketAddr,
        mut sink: W,
        require_commit: bool,
    ) -> Result<LiveStreamTask, LiveStreamError> {
        authorize(cx)?;
        let permit = self.admission.reserve()?;
        let client = self.clone();
        cx.spawn_in(scope, move |child| {
            let future: Pin<Box<dyn Future<Output = LiveStreamReport> + Send>> =
                Box::pin(async move {
                    let _permit = permit;
                    let mut progress = Progress::default();
                    let outcome = match authorize(&child) {
                        Ok(()) => {
                            client
                                .download_inner(
                                    &child,
                                    remote,
                                    &mut sink,
                                    &mut progress,
                                    require_commit,
                                )
                                .await
                        }
                        Err(error) => Err(error),
                    };
                    progress.report(outcome)
                });
            future
        })
        .map_err(LiveStreamError::Spawn)
    }

    async fn download_inner<W: LiveStreamCommitSink + Unpin>(
        &self,
        cx: &Cx,
        remote: SocketAddr,
        sink: &mut W,
        progress: &mut Progress,
        require_commit: bool,
    ) -> Result<LiveStreamReceipt, LiveStreamError> {
        let timeout = self.config.operation_timeout;
        let tcp = bounded(cx, timeout, "connect", TcpStream::connect(remote)).await?;
        let tls = bounded(
            cx,
            timeout,
            "TLS handshake",
            self.connector.connect(&self.domain, tcp),
        )
        .await?;
        LiveStreamReceiver::receive_authenticated_profile(
            cx,
            tls,
            &self.config,
            sink,
            progress,
            require_commit,
            LIVE_PULL_ALPN,
        )
        .await
    }
}
