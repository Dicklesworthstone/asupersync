//! Caller-owned discovery updates for the existing native gRPC balancer.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::channel::OwnedCancelRegistration;
use crate::cx::cap::CapMask;
use crate::grpc::Metadata;
use crate::service::Discover;
use crate::sync::Notify;
use crate::time::Sleep;

use super::{
    Arc, AsyncRead, AsyncWrite, BalancedChannel, BalancedGrpcClient, CallDeadline, Channel,
    ClientInterceptor, Codec, Cx, EndpointSet, Future, IdentityCodec, MAX_BALANCED_ENDPOINTS,
    Mutex, NativeDuplexStream, NativeServerStream, Request, Response, Routing, Status,
    check_cancellation, fmt, lock_unpoisoned, pin, poll_fn,
};

/// Result of one successfully published discovery snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcDiscoveryUpdate {
    /// Monotonic refresh generation that published this snapshot.
    pub generation: u64,
    /// Endpoints available for subsequent RPC selection.
    pub endpoint_count: usize,
    /// Keys absent from the previous snapshot whose channels were constructed.
    pub added: usize,
    /// Keys removed from the previous snapshot.
    pub removed: usize,
    /// Whether membership or endpoint order changed.
    pub changed: bool,
}

/// A discovery, channel-construction, or refresh-admission failure.
///
/// Every error preserves the last successfully published routing snapshot.
#[derive(Debug)]
pub enum GrpcDiscoveryError<E> {
    /// The discovery source refused its poll.
    Discovery(E),
    /// Invalid endpoints, a failed channel factory, cancellation, or a deadline.
    Status(Status),
    /// A newer refresh started before this one could publish.
    Superseded {
        /// Generation of the obsolete refresh.
        generation: u64,
        /// Newest refresh generation observed by it.
        newest_generation: u64,
    },
}

impl<E: fmt::Display> fmt::Display for GrpcDiscoveryError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(error) => write!(f, "gRPC discovery failed: {error}"),
            Self::Status(status) => write!(f, "gRPC discovery refresh refused: {status}"),
            Self::Superseded {
                generation,
                newest_generation,
            } => write!(
                f,
                "gRPC discovery refresh {generation} superseded by {newest_generation}"
            ),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for GrpcDiscoveryError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Discovery(error) => Some(error),
            Self::Status(status) => Some(status),
            Self::Superseded { .. } => None,
        }
    }
}

impl<E> From<Status> for GrpcDiscoveryError<E> {
    fn from(status: Status) -> Self {
        Self::Status(status)
    }
}

struct Published<K> {
    keys: Vec<K>,
    channel: BalancedChannel,
    generation: u64,
}

struct DiscoveryState<K> {
    newest_generation: u64,
    published: Arc<Published<K>>,
}

struct SharedDiscovery<K> {
    state: Mutex<DiscoveryState<K>>,
    changed: Notify,
}

// The public fixed-set constructor still refuses empty input. Its selector
// already returns UNAVAILABLE for an empty scan; discovery needs that same
// behavior before initialization and while the source publishes no endpoints.
fn empty_channel() -> BalancedChannel {
    BalancedChannel {
        inner: Arc::new(EndpointSet {
            channels: Vec::new(),
            routing: Mutex::new(Routing {
                available: Vec::new(),
                next: 0,
            }),
        }),
    }
}

/// A shared, replaceable native gRPC endpoint set keyed by discovery identity.
///
/// Refresh is explicit and caller-owned. No discovery, health, or transport
/// task is spawned. Every published set uses [`BalancedChannel`]'s selector;
/// [`DiscoveredGrpcClient`] uses the existing native RPC machinery unchanged.
/// An empty set is valid and refuses calls with `UNAVAILABLE` before encoding
/// or I/O. Real TCP loopback addresses are supported; only the deterministic
/// in-process `loopback` channel transport is refused.
///
/// Unchanged keys retain their existing channels, including shared pools,
/// admission budgets, TLS/proxy identity and connection policy. A key therefore
/// identifies configuration as well as an address: use a new key to replace
/// configuration. Removing an endpoint affects future calls only. A call that
/// selected it retains its transport, deadline and cancellation owner. Removing
/// and later reintroducing a key constructs a new channel.
///
/// The source's order determines round-robin order. An unchanged ordered
/// snapshot retains its selection cursor; a membership or order change starts
/// a new cursor at the first endpoint. Availability comes from source membership,
/// including any health-filtering discovery wrapper. The fixed balancer's manual
/// availability controls are not exposed by this type.
pub struct DiscoveredChannel<K> {
    inner: Arc<SharedDiscovery<K>>,
}

impl<K> Clone for DiscoveredChannel<K> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K> Default for DiscoveredChannel<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> DiscoveredChannel<K> {
    /// Create an empty endpoint set without network effects.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SharedDiscovery {
                state: Mutex::new(DiscoveryState {
                    newest_generation: 0,
                    published: Arc::new(Published {
                        keys: Vec::new(),
                        channel: empty_channel(),
                        generation: 0,
                    }),
                }),
                changed: Notify::new(),
            }),
        }
    }

    fn snapshot(&self) -> Arc<Published<K>> {
        Arc::clone(&lock_unpoisoned(&self.inner.state).published)
    }

    /// Number of currently published endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.snapshot().keys.len()
    }

    /// Whether calls currently have no selectable endpoint.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Generation of the last successful publication, or zero before refresh.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.snapshot().generation
    }

    fn check_generation<E>(&self, generation: u64) -> Result<(), GrpcDiscoveryError<E>> {
        let newest_generation = lock_unpoisoned(&self.inner.state).newest_generation;
        if newest_generation == generation {
            Ok(())
        } else {
            Err(GrpcDiscoveryError::Superseded {
                generation,
                newest_generation,
            })
        }
    }
}

impl<K: Clone + Eq + Hash + fmt::Debug> DiscoveredChannel<K> {
    /// Keys in current routing order. No discovery or network work is performed.
    #[must_use]
    pub fn endpoints(&self) -> Vec<K> {
        self.snapshot().keys.clone()
    }

    /// Clone one published channel, sharing its existing pools and admission.
    #[must_use]
    pub fn endpoint(&self, key: &K) -> Option<Channel> {
        let snapshot = self.snapshot();
        snapshot
            .keys
            .iter()
            .position(|candidate| candidate == key)
            .and_then(|index| snapshot.channel.endpoint(index).cloned())
    }

    /// Poll discovery, build missing channels, and atomically publish its snapshot.
    ///
    /// The caller owns the discovery change cursor. Deltas are consumed, but
    /// reconciliation uses the complete `endpoints()` snapshot, so a failed
    /// factory never loses a topology change. For async DNS or health discovery,
    /// first await its refresh, then call this method on its cached `Discover`
    /// view. A legacy source may perform synchronous work in `poll_discover`;
    /// this method cannot preempt synchronous discovery, key operations, or
    /// factory code.
    ///
    /// The factory runs once for each new key, sequentially, outside all routing
    /// locks and under the explicit caller context. It normally builds lazy
    /// [`Channel`]s. A plaintext channel has the discovered address in its URI.
    /// An `https` channel with a TLS connector can keep a logical URI and take
    /// the address through `dial_addr`, preserving the URI's HTTP authority and
    /// TLS identity; `dial_addr` on an `http` URI is refused. Retained keys never
    /// invoke the factory.
    /// At most [`MAX_BALANCED_ENDPOINTS`] unique keys are admitted. Duplicates,
    /// oversized snapshots, in-process channels and factory errors refuse the
    /// entire update. The bound covers endpoint count, not arbitrary key sizes
    /// or allocations inside a caller-supplied source/factory.
    ///
    /// Cancellation and budget deadlines of the explicit caller, initial ambient
    /// owner and subsequent polling task bound async factory waits. They are
    /// rechecked after callbacks and before publication. Factory code runs under
    /// the intersection of their runtime capabilities. Dropping the refresh
    /// drops its pending factory and unpublished channels. A newer refresh
    /// supersedes and wakes older refreshes, even if the newer one later fails;
    /// the last successful topology remains until another refresh publishes.
    /// No error or supersession publishes a partial or stale topology.
    ///
    /// ```no_run
    /// use asupersync::{Cx, grpc::{Channel, DiscoveredChannel}};
    /// use asupersync::service::{AsyncDnsDiscoveryConfig, AsyncDnsServiceDiscovery};
    /// use asupersync::net::dns::ResolverConfig;
    ///
    /// async fn refresh(cx: &Cx) -> Result<(), Box<dyn std::error::Error>> {
    ///     let resolver = ResolverConfig {
    ///         nameservers: vec!["192.0.2.53:53".parse()?], // Your authorized resolver.
    ///         ..ResolverConfig::default()
    ///     };
    ///     let discovery = AsyncDnsServiceDiscovery::new(cx,
    ///         AsyncDnsDiscoveryConfig::new("api.example.com", 50051, resolver))?;
    ///     let channels = DiscoveredChannel::new();
    ///     discovery.refresh(cx).await?;
    ///     channels.refresh_from_discover(cx, &discovery, |address| async move {
    ///         Channel::builder(format!("http://{address}"))
    ///             .reuse_connections(4).connect().await
    ///             .map_err(|error| error.into_status())
    ///     }).await?;
    ///     Ok(())
    /// }
    /// ```
    pub async fn refresh_from_discover<D, F, Fut>(
        &self,
        cx: &Cx,
        discovery: &D,
        factory: F,
    ) -> Result<GrpcDiscoveryUpdate, GrpcDiscoveryError<D::Error>>
    where
        D: Discover<Key = K>,
        F: FnMut(K) -> Fut,
        Fut: Future<Output = Result<Channel, Status>>,
    {
        let mut owner = RefreshOwner::new(cx);
        let ambient = owner
            .ambient
            .as_ref()
            .map(|context| context.cancellation.cx().clone());
        let operation = async {
            check_refresh_owners(cx, ambient.as_ref())?;
            let deadline = CallDeadline::capture(cx, &Metadata::new(), None)?;
            let mut work = pin!(self.refresh_inner(
                cx,
                ambient.as_ref(),
                discovery,
                factory,
                &deadline,
            ));
            // The outer deadline owns the timer. The inner result retains a
            // typed discovery error without converting it into an RPC status.
            deadline
                .run(poll_fn(|task| {
                    if let Err(status) = check_refresh_owners(cx, ambient.as_ref()) {
                        return Poll::Ready(Err(status));
                    }
                    work.as_mut().poll(task).map(Ok)
                }))
                .await
                .map_err(GrpcDiscoveryError::Status)?
        };
        let mut operation = pin!(operation);
        poll_fn(|task| {
            // Preserve the real polling owner's identity so a same-poll
            // cancellation remains visible after a factory returns. Its
            // narrowed view also bounds deadline and checkpoint callbacks.
            with_refresh_poll_context(cx, ambient.as_ref(), || {
                owner.check(task).map_err(GrpcDiscoveryError::Status)?;
                operation.as_mut().poll(task)
            })
        })
        .await
    }

    async fn refresh_inner<D, F, Fut>(
        &self,
        cx: &Cx,
        ambient: Option<&Cx>,
        discovery: &D,
        mut factory: F,
        deadline: &CallDeadline,
    ) -> Result<GrpcDiscoveryUpdate, GrpcDiscoveryError<D::Error>>
    where
        D: Discover<Key = K>,
        F: FnMut(K) -> Fut,
        Fut: Future<Output = Result<Channel, Status>>,
    {
        let (generation, previous) = {
            let mut state = lock_unpoisoned(&self.inner.state);
            let generation = state.newest_generation.checked_add(1).ok_or_else(|| {
                Status::resource_exhausted("gRPC discovery refresh generation exhausted")
            })?;
            state.newest_generation = generation;
            (generation, Arc::clone(&state.published))
        };
        self.inner.changed.notify_waiters();
        check_refresh_owners(cx, ambient)?;
        deadline.check()?;
        self.check_generation(generation)?;
        with_refresh_context(cx, ambient, || discovery.poll_discover())
            .map_err(GrpcDiscoveryError::Discovery)?;
        check_refresh_owners(cx, ambient)?;
        deadline.check()?;
        self.check_generation(generation)?;
        let keys = with_refresh_context(cx, ambient, || discovery.endpoints());
        check_refresh_owners(cx, ambient)?;
        deadline.check()?;
        if keys.len() > MAX_BALANCED_ENDPOINTS {
            return Err(Status::invalid_argument(format!(
                "gRPC discovery accepts at most {MAX_BALANCED_ENDPOINTS} endpoints"
            ))
            .into());
        }
        if keys.iter().collect::<HashSet<_>>().len() != keys.len() {
            return Err(Status::invalid_argument("duplicate gRPC discovery endpoint key").into());
        }
        let retained: HashMap<_, _> = previous
            .keys
            .iter()
            .zip(previous.channel.endpoints())
            .collect();
        let changed = keys != previous.keys;
        let mut added = 0;
        let channel = if !changed {
            previous.channel.clone()
        } else if keys.is_empty() {
            empty_channel()
        } else {
            let mut channels = Vec::with_capacity(keys.len());
            for key in &keys {
                check_refresh_owners(cx, ambient)?;
                deadline.check()?;
                self.check_generation(generation)?;
                if let Some(channel) = retained.get(key) {
                    channels.push(Channel::clone(channel));
                    continue;
                }
                let mut superseded = pin!(self.inner.changed.wait_until(|| {
                    lock_unpoisoned(&self.inner.state).newest_generation != generation
                }));
                let mut building = pin!(with_refresh_context(cx, ambient, || factory(key.clone())));
                let channel = poll_fn(|task| {
                    // wait_until rearms after a delayed broadcast from an
                    // older refresher. A notification alone is not evidence
                    // that this generation has actually been superseded.
                    let _ = superseded.as_mut().poll(task);
                    if let Err(status) =
                        check_refresh_owners(cx, ambient).and_then(|()| deadline.check())
                    {
                        return Poll::Ready(Err(GrpcDiscoveryError::Status(status)));
                    }
                    if let Err(error) = self.check_generation(generation) {
                        return Poll::Ready(Err(error));
                    }
                    with_refresh_context(cx, ambient, || building.as_mut().poll(task))
                        .map(|result| result.map_err(GrpcDiscoveryError::Status))
                })
                .await?;
                check_refresh_owners(cx, ambient)?;
                deadline.check()?;
                self.check_generation(generation)?;
                channels.push(channel);
                added += 1;
            }
            BalancedChannel::new(channels)?
        };
        let update = GrpcDiscoveryUpdate {
            generation,
            endpoint_count: keys.len(),
            added,
            removed: previous.keys.len() - (keys.len() - added),
            changed,
        };
        let published = Arc::new(Published {
            keys,
            channel,
            generation,
        });
        check_refresh_owners(cx, ambient)?;
        deadline.check()?;
        let retired = {
            let mut state = lock_unpoisoned(&self.inner.state);
            if state.newest_generation != generation {
                return Err(GrpcDiscoveryError::Superseded {
                    generation,
                    newest_generation: state.newest_generation,
                });
            }
            // Context and clock checks above can invoke user callbacks. The
            // publication mutex only protects generation comparison and swap;
            // it cannot serialize cancellation against those callbacks.
            std::mem::replace(&mut state.published, published)
        };
        // Closing the last idle channel may drop sockets. Keep that work out
        // of the publication lock, as with all caller-provided code above.
        drop(retired);
        Ok(update)
    }
}

impl<K: fmt::Debug> fmt::Debug for DiscoveredChannel<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snapshot = self.snapshot();
        f.debug_struct("DiscoveredChannel")
            .field("endpoints", &snapshot.keys)
            .field("generation", &snapshot.generation)
            .finish()
    }
}

fn refresh_authority(cx: &Cx, ambient: Option<&Cx>, current: Option<&Cx>) -> CapMask {
    cx.runtime_mask
        .intersect(ambient.map_or(CapMask::all(), |owner| owner.runtime_mask))
        .intersect(current.map_or(CapMask::all(), |owner| owner.runtime_mask))
}

fn with_refresh_poll_context<T>(cx: &Cx, ambient: Option<&Cx>, callback: impl FnOnce() -> T) -> T {
    let current = Cx::current();
    let mask = refresh_authority(cx, ambient, current.as_ref());
    let mut polling = current.unwrap_or_else(|| cx.clone());
    polling.runtime_mask = mask;
    let _current = polling.set_current_restricted();
    callback()
}

fn with_refresh_context<T>(cx: &Cx, ambient: Option<&Cx>, callback: impl FnOnce() -> T) -> T {
    // Installing another Cx does not intersect the surrounding TLS frame.
    // Compute the authority before switching identity to the explicit owner.
    let mut installed = cx.clone();
    installed.runtime_mask = refresh_authority(cx, ambient, Cx::current().as_ref());
    let _current = installed.set_current_restricted();
    callback()
}

fn check_refresh_context(cx: &Cx) -> Result<(), Status> {
    with_refresh_context(cx, None, || check_cancellation(cx))
}

fn check_refresh_owners(cx: &Cx, ambient: Option<&Cx>) -> Result<(), Status> {
    check_refresh_context(cx)?;
    if let Some(ambient) = ambient {
        check_refresh_context(ambient)?;
    }
    if let Some(current) = Cx::current() {
        check_refresh_context(&current)?;
    }
    Ok(())
}

struct RefreshContext {
    cancellation: OwnedCancelRegistration,
    deadline: Option<Sleep>,
}

impl RefreshContext {
    fn new(cx: Cx) -> Self {
        let deadline = cx.budget_deadline_sleep();
        Self {
            cancellation: OwnedCancelRegistration::new(cx),
            deadline,
        }
    }

    fn check(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        let cx = self.cancellation.cx().clone();
        with_refresh_context(&cx, None, || {
            self.cancellation.refresh(task.waker());
            if self
                .deadline
                .as_mut()
                .is_some_and(|deadline| Pin::new(deadline).poll_deadline(task).is_ready())
            {
                self.deadline = None;
            }
            check_cancellation(&cx)
        })
    }
}

struct RefreshOwner {
    caller: RefreshContext,
    ambient: Option<RefreshContext>,
    poller: Option<RefreshContext>,
}

impl RefreshOwner {
    fn new(cx: &Cx) -> Self {
        Self {
            caller: RefreshContext::new(cx.clone()),
            ambient: Cx::current()
                .filter(|current| {
                    !Arc::ptr_eq(&current.inner, &cx.inner)
                        || current.runtime_mask != cx.runtime_mask
                })
                .map(RefreshContext::new),
            poller: None,
        }
    }

    fn check(&mut self, task: &mut Context<'_>) -> Result<(), Status> {
        let current = Cx::current();
        if let Some(current) = &current {
            check_refresh_context(current)?;
        }
        let current = current.filter(|current| {
            !Arc::ptr_eq(&current.inner, &self.caller.cancellation.cx().inner)
                && !self.ambient.as_ref().is_some_and(|ambient| {
                    Arc::ptr_eq(&current.inner, &ambient.cancellation.cx().inner)
                })
        });
        if let Some(current) = current {
            if self.poller.as_ref().is_none_or(|poller| {
                !Arc::ptr_eq(&current.inner, &poller.cancellation.cx().inner)
                    || current.runtime_mask != poller.cancellation.cx().runtime_mask
            }) {
                self.poller = Some(RefreshContext::new(current));
            }
        } else {
            self.poller = None;
        }
        self.caller.check(task)?;
        if let Some(ambient) = &mut self.ambient {
            ambient.check(task)?;
        }
        if let Some(poller) = &mut self.poller {
            poller.check(task)?;
        }
        Ok(())
    }
}

/// Native RPCs over a caller-refreshed [`DiscoveredChannel`].
///
/// Each invocation snapshots one ordinary [`BalancedGrpcClient`], which owns
/// endpoint selection, codec/interceptor admission, deadlines, unary pools and
/// streaming transport behavior. There is no second selection or replay after
/// an admission refusal, transport error, application status, or cancellation.
/// Clones share topology and codec factory; interceptor lists remain local to
/// each clone. Returned streaming owners outlive the client borrow and topology.
pub struct DiscoveredGrpcClient<K, C = IdentityCodec> {
    channel: DiscoveredChannel<K>,
    codec_factory: Arc<dyn Fn() -> C + Send + Sync>,
    client_interceptors: Vec<Arc<dyn ClientInterceptor>>,
}

impl<K, C> Clone for DiscoveredGrpcClient<K, C> {
    fn clone(&self) -> Self {
        Self {
            channel: self.channel.clone(),
            codec_factory: Arc::clone(&self.codec_factory),
            client_interceptors: self.client_interceptors.clone(),
        }
    }
}

impl<K: fmt::Debug, C> fmt::Debug for DiscoveredGrpcClient<K, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveredGrpcClient")
            .field("channel", &self.channel)
            .field("interceptor_count", &self.client_interceptors.len())
            .finish_non_exhaustive()
    }
}

impl<K> DiscoveredGrpcClient<K, IdentityCodec> {
    /// Create a client for already-serialized messages.
    #[must_use]
    pub fn new(channel: DiscoveredChannel<K>) -> Self {
        Self::with_codec_factory(channel, || IdentityCodec)
    }
}

impl<K, C: Codec> DiscoveredGrpcClient<K, C> {
    /// Use a fresh codec for each call, after ordinary balancer admission.
    #[must_use]
    pub fn with_codec_factory(
        channel: DiscoveredChannel<K>,
        factory: impl Fn() -> C + Send + Sync + 'static,
    ) -> Self {
        Self {
            channel,
            codec_factory: Arc::new(factory),
            client_interceptors: Vec::new(),
        }
    }

    /// Shared discovery controls and current endpoint snapshots.
    #[must_use]
    pub fn channel(&self) -> &DiscoveredChannel<K> {
        &self.channel
    }

    /// Append an interceptor without changing already-created clones.
    #[must_use]
    pub fn with_interceptor<I: ClientInterceptor + 'static>(mut self, interceptor: I) -> Self {
        self.add_interceptor(interceptor);
        self
    }

    /// Append an interceptor without changing already-created clones.
    pub fn add_interceptor<I: ClientInterceptor + 'static>(&mut self, interceptor: I) {
        self.client_interceptors.push(Arc::new(interceptor));
    }

    /// Number of interceptors applied by this client.
    #[must_use]
    pub fn interceptor_count(&self) -> usize {
        self.client_interceptors.len()
    }

    fn snapshot_client(&self) -> BalancedGrpcClient<C> {
        BalancedGrpcClient {
            channel: self.channel.snapshot().channel.clone(),
            codec_factory: Arc::clone(&self.codec_factory),
            client_interceptors: self.client_interceptors.clone(),
        }
    }

    /// Make one unary call using the published endpoint set.
    pub async fn unary(
        &self,
        cx: &Cx,
        path: &str,
        request: Request<C::Encode>,
    ) -> Result<Response<C::Decode>, Status> {
        self.snapshot_client().unary(cx, path, request).await
    }

    /// Start an owned response stream using the published endpoint set.
    pub async fn server_streaming(
        &self,
        cx: &Cx,
        path: &str,
        request: Request<C::Encode>,
    ) -> Result<
        NativeServerStream<impl AsyncRead + AsyncWrite + Unpin + Send + 'static + use<K, C>, C>,
        Status,
    > {
        self.snapshot_client()
            .server_streaming(cx, path, request)
            .await
    }

    /// Start an owned client-streaming or bidirectional call.
    pub async fn duplex(
        &self,
        cx: &Cx,
        path: &str,
        request: Request<()>,
    ) -> Result<
        NativeDuplexStream<impl AsyncRead + AsyncWrite + Unpin + Send + 'static + use<K, C>, C>,
        Status,
    > {
        self.snapshot_client().duplex(cx, path, request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::RuntimeBuilder;
    use crate::service::StaticList;
    use crate::time::{TimeSource, TimerDriver, TimerDriverHandle};
    use crate::types::{Budget, Time};
    use std::sync::Weak;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct InspectingClock {
        discovery: Weak<SharedDiscovery<u16>>,
        inspections: AtomicUsize,
    }

    impl fmt::Debug for InspectingClock {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("InspectingClock").finish_non_exhaustive()
        }
    }

    impl TimeSource for InspectingClock {
        fn now(&self) -> Time {
            if let Some(inner) = self.discovery.upgrade() {
                // Fail immediately instead of deadlocking the regression if
                // a checkpoint or deadline check runs under publication lock.
                assert!(inner.state.try_lock().is_ok(), "clock called under discovery lock");
                let channel = DiscoveredChannel { inner };
                let _ = channel.endpoints();
                self.inspections.fetch_add(1, Ordering::SeqCst);
            }
            Time::from_secs(10)
        }
    }

    #[test]
    fn refresh_clock_callbacks_can_inspect_the_public_endpoint_snapshot() {
        let channel = DiscoveredChannel::<u16>::new();
        let clock = Arc::new(InspectingClock {
            discovery: Arc::downgrade(&channel.inner),
            inspections: AtomicUsize::new(0),
        });
        let driver = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(Arc::clone(&clock))));
        let runtime = RuntimeBuilder::current_thread()
            .with_timer_driver(driver.clone())
            .build()
            .unwrap();
        let owner = runtime.request_cx_with_budget(Budget::INFINITE.with_deadline(Time::from_secs(20)));
        runtime.block_on(Box::pin(async {
            let before = clock.inspections.load(Ordering::SeqCst);
            channel
                .refresh_from_discover(&owner, &StaticList::new(vec![1]), |_| async {
                    Channel::connect("http://127.0.0.1:50051")
                        .await
                        .map_err(|error| error.into_status())
                })
                .await
                .unwrap();
            assert_eq!(channel.endpoints(), vec![1]);
            assert!(clock.inspections.load(Ordering::SeqCst) > before);
            assert_eq!(driver.pending_count(), 0);
        }));
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}
