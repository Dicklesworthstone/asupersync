//! Certificate-derived channel-binding data, not certificate validation.

use super::{Certificate, TlsError};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

mod pss;

// Bound work before handing untrusted certificate bytes to the existing parser.
const MAX_CHANNEL_BINDING_CERTIFICATE_BYTES: usize = 1_048_576;

impl Certificate {
    /// Compute RFC 5929 `tls-server-end-point` data from this server certificate.
    ///
    /// Hashes the complete DER certificate, not its public key, signature, or
    /// TLS handshake transcript. The certificate's signature hash selects the
    /// digest; MD5 and SHA-1 signatures use SHA-256 instead. RSA PKCS#1, ECDSA,
    /// and DSA signatures using the supported SHA-2 hashes are recognized.
    /// RSASSA-PSS is supported when its message hash and MGF1 hash agree:
    /// SHA-1 (upgraded to SHA-256), SHA-224, SHA-256, SHA-384, or SHA-512.
    /// The result is raw digest bytes, without a binding-type prefix or base64.
    ///
    /// Both endpoints must use the *server's leaf certificate actually selected
    /// for the connection*, including with mutual TLS, SNI, or certificate
    /// rotation. This certificate-only operation performs no I/O, checks no
    /// handshake state, and does not establish peer trust. A matching binding
    /// is not a substitute for the application's normal certificate validation.
    /// It is usable with TLS 1.2 and TLS 1.3; it is not `tls-unique` or the
    /// connection-specific RFC 9266 `tls-exporter` binding.
    ///
    /// # Servers that change their certificate
    ///
    /// For a resumed session the client uses the certificate of the session's
    /// first handshake, also when the server has another one by now. The server
    /// is not told which one that was. If sessions or tickets outlive a change
    /// of the certificate, the two sides compute different bindings for them,
    /// and authentication fails until they have expired. To avoid that, switch
    /// session resumption off in the server's `rustls::ServerConfig`, or use
    /// `tls-exporter` with TLS 1.3, which does not depend on a certificate.
    ///
    /// # Errors
    ///
    /// An error must end the authentication. Do not continue without channel
    /// binding as if the peer had not offered it: that is the downgrade which
    /// the binding is there to prevent.
    ///
    /// Returns [`TlsError::Certificate`] for an empty or oversized input, an
    /// encoding that the X.509 parser refuses, bytes after the certificate, two
    /// signature algorithm fields that disagree, or malformed PSS parameters.
    /// This is no complete check of the DER rules: the parser accepts some
    /// irregular encodings inside the certificate. They are part of the hash.
    /// Returns [`TlsError::Configuration`] for unsupported signature hashes,
    /// mask generators, or EdDSA. PSS with different message and MGF1 hashes is
    /// also rejected: RFC 5929 leaves multi-hash signatures undefined.
    /// An unknown algorithm never silently falls back to SHA-256. The method
    /// does not verify the certificate signature, name, chain, or validity time.
    pub fn tls_server_end_point_channel_binding(&self) -> Result<Vec<u8>, TlsError> {
        server_end_point(self.as_der())
    }
}

pub(super) fn server_end_point(der: &[u8]) -> Result<Vec<u8>, TlsError> {
    if der.is_empty() || der.len() > MAX_CHANNEL_BINDING_CERTIFICATE_BYTES {
        return Err(TlsError::Certificate(
            "tls-server-end-point certificate is empty or exceeds the size limit".into(),
        ));
    }
    let (remaining, certificate) = x509_parser::parse_x509_certificate(der).map_err(|_| {
        TlsError::Certificate("invalid tls-server-end-point certificate DER".into())
    })?;
    if !remaining.is_empty() {
        return Err(TlsError::Certificate(
            "trailing bytes after tls-server-end-point certificate".into(),
        ));
    }
    if certificate.signature_algorithm != certificate.tbs_certificate.signature {
        return Err(TlsError::Certificate(
            "certificate signature algorithm identifiers disagree".into(),
        ));
    }
    let signature = &certificate.signature_algorithm;
    let oid = signature.algorithm.to_id_string();
    let algorithm = if oid == "1.2.840.113549.1.1.10" {
        pss::binding_hash(signature.parameters.as_ref())?
    } else {
        BindingHash::from_signature_oid(&oid)?
    };
    Ok(algorithm.digest(der))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindingHash {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512Truncated224,
    Sha512Truncated256,
}

impl BindingHash {
    fn from_signature_oid(oid: &str) -> Result<Self, TlsError> {
        // Select the certificate signature's hash, not the public-key type or
        // TLS CertificateVerify scheme. The latter can be PSS even when a CA
        // signed this certificate using ordinary RSA PKCS#1 with SHA-256.
        match oid {
            // md5WithRSAEncryption; SHA-1 with RSA, ECDSA, DSA (including OIW).
            "1.2.840.113549.1.1.4"
            | "1.2.840.113549.1.1.5"
            | "1.2.840.10045.4.1"
            | "1.2.840.10040.4.3"
            | "1.3.14.3.2.27"
            | "1.3.14.3.2.29" => Ok(Self::Sha256),
            // SHA-224 with RSA, ECDSA, DSA.
            "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" | "2.16.840.1.101.3.4.3.1" => {
                Ok(Self::Sha224)
            }
            // SHA-256 with RSA, ECDSA, DSA.
            "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" | "2.16.840.1.101.3.4.3.2" => {
                Ok(Self::Sha256)
            }
            // SHA-384 with RSA, ECDSA, DSA.
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" | "2.16.840.1.101.3.4.3.3" => {
                Ok(Self::Sha384)
            }
            // SHA-512 with RSA, ECDSA, DSA.
            "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" | "2.16.840.1.101.3.4.3.4" => {
                Ok(Self::Sha512)
            }
            "1.2.840.113549.1.1.15" => Ok(Self::Sha512Truncated224),
            "1.2.840.113549.1.1.16" => Ok(Self::Sha512Truncated256),
            _ => Err(TlsError::Configuration(
                "unsupported certificate signature hash for tls-server-end-point".into(),
            )),
        }
    }

    fn digest(self, der: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha224 => Sha224::digest(der).to_vec(),
            Self::Sha256 => Sha256::digest(der).to_vec(),
            Self::Sha384 => Sha384::digest(der).to_vec(),
            Self::Sha512 => Sha512::digest(der).to_vec(),
            Self::Sha512Truncated224 => Sha512_224::digest(der).to_vec(),
            Self::Sha512Truncated256 => Sha512_256::digest(der).to_vec(),
        }
    }
}

#[cfg(test)]
#[path = "channel_binding_inline_tests.rs"]
mod tests;
