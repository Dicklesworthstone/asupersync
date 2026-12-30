//! Internal utilities for the Asupersync runtime.
//!
//! These utilities are intentionally minimal and dependency-free to maintain
//! determinism in the lab runtime.

pub mod arena;
pub mod cache;
pub mod det_hash;
pub mod det_rng;
pub mod entropy;
#[cfg(feature = "full-runtime")]
pub mod entropy_replay;
#[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
pub(crate) mod locked_file;
#[cfg(feature = "full-runtime")]
pub mod path_security;
pub mod pool;
pub mod resource;
pub mod stack_trace;

pub use arena::{Arena, ArenaIndex};
pub use cache::{CACHE_LINE_SIZE, CachePadded};
pub use det_hash::{DetBuildHasher, DetHashMap, DetHashSet, DetHasher};
pub use det_rng::DetRng;
pub use entropy::{
    BrowserEntropy, DeferredFork, DetEntropy, EntropySource, OsEntropy, StrictEntropyGuard,
    ThreadLocalEntropy, check_ambient_entropy, disable_strict_entropy, enable_strict_entropy,
    strict_entropy_enabled,
};
#[cfg(feature = "full-runtime")]
pub use path_security::{PathSecurityError, SecurePath, ValidatedPath};
pub use pool::{Pool, Recyclable, RecyclingPool};
pub use resource::{
    PoolConfig, PoolExhausted, ResourceLimits, ResourceTracker, SymbolBuffer, SymbolPool,
};
pub use stack_trace::{StackTrace, capture_stack_trace};

// Alongside-incumbent FUT A3 kernel. It remains crate-private until the
// dependency-parity campaign has executable context and performance evidence.
#[allow(dead_code)]
// Keep the implementation's explicit crate-visibility contract even though
// this crate-private module already caps its effective visibility. Replacing
// those declarations with `pub` would be equivalent today but would obscure
// the intended boundary if the module is reorganized later.
#[allow(clippy::redundant_pub_crate)]
#[path = "../future.rs"]
pub(crate) mod future;
