//! Service abstractions and middleware layering.
//!
//! This module provides the core service traits used for composable middleware
//! pipelines. It mirrors the conceptual structure of Tower-style services while
//! remaining runtime-agnostic and cancel-correct when used with Asupersync.
//!
//! # Middleware Layers
//!
//! The following middleware layers are provided:
//!
//! - [`timeout`]: Impose time limits on requests
//! - [`load_shed`]: Shed load when the inner service is not ready
//! - [`concurrency_limit`]: Limit concurrent in-flight requests
//! - [`rate_limit`]: Rate-limit requests using a token bucket
//! - [`retry`]: Retry failed requests according to a policy
//! - [`buffer`]: Buffer requests via a bounded channel

pub mod buffer;
mod builder;
pub mod circuit_breaker;
pub mod concurrency_limit;
pub mod discover;
pub mod filter;
pub mod hedge;
mod layer;
pub mod load_balance;
pub mod load_shed;
pub mod rate_limit;
pub mod reconnect;
pub mod retry;
mod service;
pub mod steer;
pub mod timeout;

pub use buffer::{Buffer, BufferError, BufferLayer};
pub use builder::ServiceBuilder;
pub use circuit_breaker::{
    CircuitBreaker, CircuitBreakerError, CircuitBreakerFuture, CircuitBreakerLayer,
};
pub use concurrency_limit::{ConcurrencyLimit, ConcurrencyLimitError, ConcurrencyLimitLayer};
#[cfg(not(target_arch = "wasm32"))]
pub use discover::{AsyncDnsDiscoveryConfig, AsyncDnsDiscoveryError, AsyncDnsServiceDiscovery};
#[cfg(not(target_arch = "wasm32"))]
pub use discover::{
    AsyncHealthConfig, AsyncHealthDiscovery, AsyncHealthDiscoveryError, AsyncHealthProbe,
    AsyncHealthRefresh, HealthProbeFuture, TcpHealthProbe,
};
#[cfg(all(
    not(target_arch = "wasm32"),
    any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
))]
pub use discover::{GrpcHealthProbe, HttpHealthProbe, HttpHealthProbeError};
pub use discover::{
    ActiveHealthConfig, ActiveHealthDiscovery, ActiveHealthDiscoveryError, Change, Discover,
    DnsDiscoveryConfig, DnsDiscoveryError, DnsServiceDiscovery, EndpointHealth,
    EndpointHealthStatus, HealthProbeKind, ProbeBackoff, ProbeOutcome, StaticList,
};
pub use filter::{Filter, FilterError, FilterFuture, FilterLayer};
pub use hedge::{Hedge, HedgeConfig, HedgeError, HedgeFuture, HedgeLayer};
pub use layer::{Identity, Layer, Stack};
pub use load_balance::{
    LoadBalanceError, LoadBalancedFuture, LoadBalancer, PowerOfTwoChoices, RoundRobin, Strategy,
    Weighted,
};
pub use load_shed::{LoadShed, LoadShedError, LoadShedLayer, Overloaded};
pub use rate_limit::{RateLimit, RateLimitError, RateLimitLayer};
pub use reconnect::{MakeService, Reconnect, ReconnectError, ReconnectFuture, ReconnectLayer};
pub use retry::{LimitedRetry, NoRetry, Policy, Retry, RetryError, RetryLayer};
pub use steer::{Steer, SteerError};
// Tower adapter types (available without feature flag for configuration)
pub use service::{
    AdapterConfig, CancellationMode, DefaultErrorAdapter, ErrorAdapter, TowerAdapterError,
};
#[cfg(feature = "tower")]
pub use service::{
    AsupersyncAdapter, CxProvider, FixedCxProvider, ThreadLocalCxProvider, TowerAdapter,
    TowerAdapterWithProvider,
};
pub use service::{
    AsupersyncService, AsupersyncServiceExt, MapErr, MapResponse, Oneshot, ReadinessRelease, Ready,
    Service, ServiceExt,
};
pub use timeout::{Timeout, TimeoutError, TimeoutLayer};

#[cfg(test)]
mod readiness_tests;
