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

/// Box a deep `async fn` future behind `dyn Future + Send`.
///
/// Before a future can be spawned, the compiler must prove that all of it is `Send`. It
/// walks one step per nested future and type, again in the crate of every caller, and that
/// crate has 128 steps by default. This function makes the proof for `future` here, and the
/// walk of the callers ends at the trait object. So a crate that spawns a transfer or a
/// call needs no `#![recursion_limit]` (br-asupersync-lf8muy, br-asupersync-bi2462.317).
///
/// It costs one allocation: use it per connection, call or round, never per packet.
#[cfg(any(
    feature = "postgres",
    all(feature = "full-runtime", not(target_arch = "wasm32"))
))]
pub(crate) fn erase_send<'a, T>(
    future: impl std::future::Future<Output = T> + Send + 'a,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>> {
    Box::pin(future)
}

/// A URL as it may stand in an error or a debug line: without user, password, query and fragment.
///
/// It takes any text, because errors need it for URLs that do not parse. Everything before the
/// last `@` counts as credentials, so a password that holds `/`, `?` or `@` stays hidden too.
pub(crate) fn url_without_secrets(url: &str) -> String {
    let is_scheme = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    };
    let scheme_len = url
        .find("://")
        .filter(|&end| is_scheme(&url[..end]))
        .map_or(0, |end| end + "://".len());
    let (scheme, rest) = url.split_at(scheme_len);
    let (credentials, rest) = rest
        .rsplit_once('@')
        .map_or(("", rest), |(_, host)| ("***@", host));
    let (shown, query) = rest
        .find(['?', '#'])
        .map_or((rest, ""), |at| (&rest[..=at], "***"));
    format!("{scheme}{credentials}{shown}{query}")
}

#[cfg(test)]
mod tests {
    use super::url_without_secrets;

    #[test]
    fn a_url_in_an_error_shows_where_it_points_and_no_secret() {
        for (url, shown) in [
            ("https://host:8080/path", "https://host:8080/path"),
            ("host:4222", "host:4222"),
            ("", ""),
            (
                "socks5h://alice:tulip@proxy:1080",
                "socks5h://***@proxy:1080",
            ),
            ("alice:tulip@proxy:3128", "***@proxy:3128"),
            ("tulip@nats:4222", "***@nats:4222"),
            ("http://alice:tu/li?p#@x@proxy/a", "http://***@proxy/a"),
            // The part before `://` is no scheme here, but the start of a password.
            ("alice:tu://lip@proxy", "***@proxy"),
            ("ftp://host/file?token=tulip", "ftp://host/file?***"),
            ("ftp://host/file#tulip", "ftp://host/file#***"),
            (
                "ftp://alice:tulip@host/file?to=a",
                "ftp://***@host/file?***",
            ),
        ] {
            assert_eq!(url_without_secrets(url), shown, "{url}");
        }
    }
}
