//! Standalone native consumer enabling `asupersync/atp-cli-core` without `tls-ring`.
//!
//! Proves that enabling `atp-cli-core` in the same dependency graph as
//! `tls-core` keeps `ring` out of the build closure and fails closed until a
//! caller injects or installs a rustls `CryptoProvider`.

#![forbid(unsafe_code)]

use asupersync::tls::{TlsError, resolve_crypto_provider};

/// Verify that `atp-cli-core` links no built-in crypto provider when `tls-ring` is absent.
pub fn assert_ring_free_before_default_provider() -> Result<(), String> {
    match resolve_crypto_provider(None) {
        Err(TlsError::Configuration(message))
            if message.contains("crypto_provider()")
                && message.contains("CryptoProvider::install_default()")
                && message.contains("tls-ring") =>
        {
            Ok(())
        }
        other => Err(format!(
            "atp-cli-core consumer unexpectedly resolved a linked crypto provider without tls-ring: {other:?}"
        )),
    }
}
