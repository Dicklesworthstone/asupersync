//! Reproducible FrankenOS UCR-05 pure-Rust `tls-core` consumer library.
//!
//! Constructs an in-process pure-Rust `rustls::crypto::CryptoProvider` using
//! only pure-Rust primitives (`aes-gcm`, `chacha20poly1305`, `aes`, `sha2`,
//! `hmac`, `curve25519-dalek`, `ed25519-dalek`, `getrandom`) with zero `ring`
//! and `#![forbid(unsafe_code)]`, and exercises `asupersync`'s public TLS and
//! native QUIC TLS interfaces end to end.

#![forbid(unsafe_code)]

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInOut;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::quic_native::handshake_driver::{
    ATP_QUIC_ALPN, client_config, client_config_with_provider, server_config,
    server_config_with_provider,
};
use asupersync::net::quic_native::tls::{
    QuicServerIdentityVerifier, QuicTlsError, RustlsQuicCryptoProvider, RustlsQuicProviderSide,
};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::tls::{
    Certificate, CertificateChain, PrivateKey, RootCertStore, TlsAcceptorBuilder,
    TlsConnectorBuilder, TlsError, resolve_crypto_provider,
};
use chacha20poly1305::ChaCha20Poly1305;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as DalekSigner, SigningKey as DalekSigningKey,
    VerifyingKey as DalekVerifyingKey,
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, KeyProvider, SecureRandom, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms, hash as rhash, hmac as rhmac,
};
use rustls::quic::{
    Algorithm as QuicAlgorithm, HeaderProtectionKey as QuicHeaderProtectionKey,
    PacketKey as QuicPacketKey, Tag as QuicTag,
};
use rustls::sign::{Signer as RustlsSigner, SigningKey as RustlsSigningKey};
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error as RustlsError,
    NamedGroup, PeerMisbehaved, ProtocolVersion, SignatureAlgorithm, SignatureScheme,
    SupportedCipherSuite, Tls13CipherSuite,
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer,
    SignatureVerificationAlgorithm, alg_id, pem::PemObject,
};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

// Deterministic Ed25519 CA + localhost leaf public test fixtures (valid 2020-2099).
pub const TEST_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBODCB66ADAgECAgEBMAUGAytlcDAjMSEwHwYDVQQDDBhhc3VwZXJzeW5jLXVj\n\
cjA1LXRlc3QtY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMCMx\n\
ITAfBgNVBAMMGGFzdXBlcnN5bmMtdWNyMDUtdGVzdC1jYTAqMAUGAytlcAMhAPMB\n\
cBULf/htuctoGxCnylEn65oV3Iyl4aFBSlsWSGoMo0IwQDAPBgNVHRMBAf8EBTAD\n\
AQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUflNZWJEEo3kAaPr84ytuQ/lE\n\
xdUwBQYDK2VwA0EAw9EmxKhAGGeppJdxBjwxrYmw4IwIiWTy2xxVS718ZsvFTTHL\n\
19WXh94FrmpeyN9IY/mL3c0DjYfZuVO3OZqSCQ==\n\
-----END CERTIFICATE-----\n";

pub const TEST_LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBODCB66ADAgECAgECMAUGAytlcDAjMSEwHwYDVQQDDBhhc3VwZXJzeW5jLXVj\n\
cjA1LXRlc3QtY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBQx\n\
EjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhAFXjFN+UqFTra++qi192ijVl\n\
DLdeIcG7OdO+y7y2mtyvo1EwTzAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIH\n\
gDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8A\n\
AAEwBQYDK2VwA0EAn3feBHFmpEtMJ35Ob3CnMlZYC3A+E0YUw9CbAjHI5MsUmF6a\n\
YcYXovWIAOZGYLBcuIpxXEmdEu4f8o+1GY4RBg==\n\
-----END CERTIFICATE-----\n";

pub const TEST_LEAF_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIOR4S2XCJpm8KZSiG043yoQwEJ6MGB7tSbX/7NhCXiqq\n\
-----END PRIVATE KEY-----\n";

/// Compute the deterministic SHA-256 hex digest over the embedded test certificate fixture set.
pub fn fixture_sha256_hex() -> String {
    let mut hasher = Sha256::new();
    hasher.update(TEST_CA_CERT_PEM.as_bytes());
    hasher.update(TEST_LEAF_CERT_PEM.as_bytes());
    hasher.update(TEST_LEAF_KEY_PEM.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

// --- Pure-Rust Hash (SHA-256) ---

struct PureSha256;

static PURE_SHA256: PureSha256 = PureSha256;

impl rhash::Hash for PureSha256 {
    fn start(&self) -> Box<dyn rhash::Context> {
        Box::new(PureSha256Ctx(Sha256::new()))
    }

    fn hash(&self, bytes: &[u8]) -> rhash::Output {
        rhash::Output::new(&Sha256::digest(bytes))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> rhash::HashAlgorithm {
        rhash::HashAlgorithm::SHA256
    }
}

struct PureSha256Ctx(Sha256);

impl rhash::Context for PureSha256Ctx {
    fn fork_finish(&self) -> rhash::Output {
        rhash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn rhash::Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> rhash::Output {
        rhash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

// --- Pure-Rust HMAC-SHA256 + HKDF ---

type HmacSha256Impl = Hmac<Sha256>;

struct PureHmacSha256;

static PURE_HMAC_SHA256: PureHmacSha256 = PureHmacSha256;

impl rhmac::Hmac for PureHmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn rhmac::Key> {
        Box::new(PureHmacKey(key.to_vec()))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

struct PureHmacKey(Vec<u8>);

impl rhmac::Key for PureHmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rhmac::Tag {
        let mut mac = <HmacSha256Impl as HmacKeyInit>::new_from_slice(&self.0)
            .expect("HMAC accepts any key length");
        mac.update(first);
        for chunk in middle {
            mac.update(chunk);
        }
        mac.update(last);
        rhmac::Tag::new(&mac.finalize().into_bytes())
    }

    fn tag_len(&self) -> usize {
        32
    }
}

static PURE_HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&PURE_HMAC_SHA256);

// --- Pure-Rust TLS 1.3 AEADs (AES-128-GCM and ChaCha20-Poly1305) ---

#[derive(Clone, Copy)]
enum PureAeadKind {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl PureAeadKind {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::ChaCha20Poly1305 => 32,
        }
    }
}

struct PureTls13Aead(PureAeadKind);

impl Tls13AeadAlgorithm for PureTls13Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(PureTls13Encrypter {
            kind: self.0,
            key: key.as_ref().to_vec(),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(PureTls13Decrypter {
            kind: self.0,
            key: key.as_ref().to_vec(),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        match self.0 {
            PureAeadKind::Aes128Gcm => Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
            PureAeadKind::ChaCha20Poly1305 => {
                Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
            }
        }
    }
}

struct PureTls13Encrypter {
    kind: PureAeadKind,
    key: Vec<u8>,
    iv: Iv,
}

impl MessageEncrypter for PureTls13Encrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, RustlsError> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        let tag: [u8; 16] = match self.kind {
            PureAeadKind::Aes128Gcm => {
                let cipher =
                    Aes128Gcm::new_from_slice(&self.key).map_err(|_| RustlsError::EncryptError)?;
                cipher
                    .encrypt_inout_detached(&nonce.into(), &aad, payload.as_mut().into())
                    .map_err(|_| RustlsError::EncryptError)?
                    .into()
            }
            PureAeadKind::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| RustlsError::EncryptError)?;
                cipher
                    .encrypt_inout_detached(&nonce.into(), &aad, payload.as_mut().into())
                    .map_err(|_| RustlsError::EncryptError)?
                    .into()
            }
        };
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16
    }
}

struct PureTls13Decrypter {
    kind: PureAeadKind,
    key: Vec<u8>,
    iv: Iv,
}

impl MessageDecrypter for PureTls13Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, RustlsError> {
        let payload = &mut msg.payload;
        if payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let aad = make_tls13_aad(payload.len());
        let nonce = Nonce::new(&self.iv, seq).0;
        let ct_len = payload.len() - 16;
        let (ct, tag_slice) = payload.split_at_mut(ct_len);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_slice);
        match self.kind {
            PureAeadKind::Aes128Gcm => {
                let cipher =
                    Aes128Gcm::new_from_slice(&self.key).map_err(|_| RustlsError::DecryptError)?;
                cipher
                    .decrypt_inout_detached(&nonce.into(), &aad, ct.into(), &tag.into())
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            PureAeadKind::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| RustlsError::DecryptError)?;
                cipher
                    .decrypt_inout_detached(&nonce.into(), &aad, ct.into(), &tag.into())
                    .map_err(|_| RustlsError::DecryptError)?;
            }
        }
        payload.truncate(ct_len);
        msg.into_tls13_unpadded_message()
    }
}

// --- Pure-Rust QUIC v1 Packet & Header Protection (AES-128-GCM + AES-128-ECB) ---

struct PureQuicAes128GcmAlg;

static PURE_QUIC_AES_128_GCM: PureQuicAes128GcmAlg = PureQuicAes128GcmAlg;

impl QuicAlgorithm for PureQuicAes128GcmAlg {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn QuicPacketKey> {
        Box::new(PureQuicPacketKey {
            key: key.as_ref().to_vec(),
            iv,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn QuicHeaderProtectionKey> {
        Box::new(PureQuicHeaderProtectionKey(key.as_ref().to_vec()))
    }

    fn aead_key_len(&self) -> usize {
        16
    }
}

struct PureQuicHeaderProtectionKey(Vec<u8>);

impl PureQuicHeaderProtectionKey {
    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), RustlsError> {
        if sample.len() != 16 || packet_number.len() > 4 {
            return Err(RustlsError::General(
                "invalid QUIC header protection sample or packet number length".into(),
            ));
        }
        let cipher = <Aes128 as AesKeyInit>::new_from_slice(&self.0)
            .map_err(|_| RustlsError::EncryptError)?;
        let mut block = aes::Block::default();
        block.copy_from_slice(sample);
        cipher.encrypt_block(&mut block);

        let first_mask = block[0];
        let pn_mask = &block[1..5];
        let bits = if (*first & 0x80) == 0x80 { 0x0f } else { 0x1f };
        let first_plain = if masked {
            *first ^ (first_mask & bits)
        } else {
            *first
        };
        let pn_len = (first_plain & 0x03) as usize + 1;
        *first ^= first_mask & bits;
        for (dst, mask) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *dst ^= *mask;
        }
        Ok(())
    }
}

impl QuicHeaderProtectionKey for PureQuicHeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

struct PureQuicPacketKey {
    key: Vec<u8>,
    iv: Iv,
}

impl QuicPacketKey for PureQuicPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<QuicTag, RustlsError> {
        let cipher = Aes128Gcm::new_from_slice(&self.key).map_err(|_| RustlsError::EncryptError)?;
        let nonce = Nonce::new(&self.iv, packet_number).0;
        let tag = cipher
            .encrypt_inout_detached(&nonce.into(), header, payload.into())
            .map_err(|_| RustlsError::EncryptError)?;
        Ok(QuicTag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        if payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let ct_len = payload.len() - 16;
        let (ct, tag_slice) = payload.split_at_mut(ct_len);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_slice);
        let cipher = Aes128Gcm::new_from_slice(&self.key).map_err(|_| RustlsError::DecryptError)?;
        let nonce = Nonce::new(&self.iv, packet_number).0;
        cipher
            .decrypt_inout_detached(&nonce.into(), header, ct.into(), &tag.into())
            .map_err(|_| RustlsError::DecryptError)?;
        Ok(&payload[..ct_len])
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

static PURE_TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &PURE_SHA256,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &PURE_HKDF_SHA256,
        aead_alg: &PureTls13Aead(PureAeadKind::Aes128Gcm),
        quic: Some(&PURE_QUIC_AES_128_GCM),
    });

static PURE_TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &PURE_SHA256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &PURE_HKDF_SHA256,
        aead_alg: &PureTls13Aead(PureAeadKind::ChaCha20Poly1305),
        quic: None,
    });

// --- Pure-Rust X25519 Key Exchange (RFC 7748 via curve25519-dalek) ---

#[derive(Debug)]
struct PureX25519Group;

static PURE_X25519: &dyn SupportedKxGroup = &PureX25519Group;

impl SupportedKxGroup for PureX25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|_| rustls::crypto::GetRandomFailed)?;
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        Ok(Box::new(PureX25519Exchange { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct PureX25519Exchange {
    secret: [u8; 32],
    public: [u8; 32],
}

impl ActiveKeyExchange for PureX25519Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        let peer_bytes: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let shared = MontgomeryPoint(peer_bytes)
            .mul_clamped(self.secret)
            .to_bytes();
        // RFC 7748 §6.1: reject the all-zero contributory output.
        if shared.iter().all(|&b| b == 0) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        Ok(SharedSecret::from(shared.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

// --- Pure-Rust Ed25519 Signing & Verification (ed25519-dalek) ---

#[derive(Debug)]
struct PureEd25519Verify;

static PURE_ED25519_VERIFY: PureEd25519Verify = PureEd25519Verify;

impl SignatureVerificationAlgorithm for PureEd25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let sig_bytes: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        let vk = DalekVerifyingKey::from_bytes(&pk_bytes).map_err(|_| InvalidSignature)?;
        let sig = Ed25519Sig::from_bytes(&sig_bytes);
        vk.verify_strict(message, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

static ED25519_VERIFIERS: &[&dyn SignatureVerificationAlgorithm] = &[&PURE_ED25519_VERIFY];
static ED25519_SCHEME_MAP: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] =
    &[(SignatureScheme::ED25519, ED25519_VERIFIERS)];

#[derive(Debug)]
struct PureEd25519KeyProvider;

static PURE_KEY_PROVIDER: PureEd25519KeyProvider = PureEd25519KeyProvider;

/// Extract the 32-byte Ed25519 seed from an RFC 8410 PKCS#8 v1 DER PrivateKeyInfo.
fn parse_ed25519_pkcs8_seed(der: &[u8]) -> Result<[u8; 32], RustlsError> {
    const ED25519_PKCS8_V1_PREFIX: &[u8; 16] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    if der.len() == 48 && der.starts_with(ED25519_PKCS8_V1_PREFIX) {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&der[16..48]);
        return Ok(seed);
    }
    Err(RustlsError::General(
        "unsupported private key format: expected RFC 8410 Ed25519 PKCS#8 v1 DER".into(),
    ))
}

impl KeyProvider for PureEd25519KeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn RustlsSigningKey>, RustlsError> {
        let seed = match key_der {
            PrivateKeyDer::Pkcs8(pkcs8) => parse_ed25519_pkcs8_seed(pkcs8.secret_pkcs8_der())?,
            _ => {
                return Err(RustlsError::General(
                    "only PKCS#8 Ed25519 private keys are supported by pure-Rust UCR-05 provider"
                        .into(),
                ));
            }
        };
        Ok(Arc::new(PureEd25519SigningKey(
            DalekSigningKey::from_bytes(&seed),
        )))
    }
}

struct PureEd25519SigningKey(DalekSigningKey);

impl fmt::Debug for PureEd25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PureEd25519SigningKey([REDACTED])")
    }
}

impl RustlsSigningKey for PureEd25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(PureEd25519Signer(self.0.clone())))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct PureEd25519Signer(DalekSigningKey);

impl fmt::Debug for PureEd25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PureEd25519Signer([REDACTED])")
    }
}

impl RustlsSigner for PureEd25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

// --- Pure-Rust OS CSPRNG ---

#[derive(Debug)]
struct PureOsRandom;

static PURE_OS_RANDOM: PureOsRandom = PureOsRandom;

impl SecureRandom for PureOsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

/// Construct a pure-Rust `CryptoProvider` with zero `ring` dependency.
/// Pass an empty `suites` slice for both TLS 1.3 suites (AES-128-GCM and ChaCha20-Poly1305),
/// or specify an explicit subset to verify provider-driven suite selection.
pub fn pure_rust_provider(suites: &[CipherSuite]) -> Arc<CryptoProvider> {
    let all = [
        PURE_TLS13_AES_128_GCM_SHA256,
        PURE_TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let selected: Vec<SupportedCipherSuite> = if suites.is_empty() {
        all.to_vec()
    } else {
        all.into_iter()
            .filter(|candidate| suites.contains(&candidate.suite()))
            .collect()
    };
    assert!(
        !selected.is_empty(),
        "pure_rust_provider requires at least one supported TLS 1.3 suite"
    );
    Arc::new(CryptoProvider {
        cipher_suites: selected,
        kx_groups: vec![PURE_X25519],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: ED25519_VERIFIERS,
            mapping: ED25519_SCHEME_MAP,
        },
        secure_random: &PURE_OS_RANDOM,
        key_provider: &PURE_KEY_PROVIDER,
    })
}

/// Construct a pure-Rust `CryptoProvider` that refuses all signature verification
/// algorithms, used as an independent negative control.
pub fn pure_rust_provider_without_sig_verifiers() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![PURE_TLS13_AES_128_GCM_SHA256],
        kx_groups: vec![PURE_X25519],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        secure_random: &PURE_OS_RANDOM,
        key_provider: &PURE_KEY_PROVIDER,
    })
}

fn load_fixture_ca_der() -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(TEST_CA_CERT_PEM.as_bytes()).expect("parse embedded Ed25519 CA")
}

fn load_fixture_leaf_der() -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(TEST_LEAF_CERT_PEM.as_bytes())
        .expect("parse embedded Ed25519 leaf")
}

fn load_fixture_leaf_key_der() -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(TEST_LEAF_KEY_PEM.as_bytes())
        .expect("parse embedded Ed25519 leaf key")
}

fn build_connector(
    provider: Option<Arc<CryptoProvider>>,
) -> Result<asupersync::tls::TlsConnector, TlsError> {
    let mut builder = TlsConnectorBuilder::new()
        .add_root_certificates(Certificate::from_pem(TEST_CA_CERT_PEM.as_bytes())?)
        .handshake_timeout(Duration::from_secs(5));
    if let Some(p) = provider {
        builder = builder.crypto_provider(p);
    }
    builder.build()
}

fn build_acceptor(
    provider: Option<Arc<CryptoProvider>>,
) -> Result<asupersync::tls::TlsAcceptor, TlsError> {
    let mut builder = TlsAcceptorBuilder::new(
        CertificateChain::from_pem(TEST_LEAF_CERT_PEM.as_bytes())?,
        PrivateKey::from_pem(TEST_LEAF_KEY_PEM.as_bytes())?,
    )
    .handshake_timeout(Duration::from_secs(5));
    if let Some(p) = provider {
        builder = builder.crypto_provider(p);
    }
    builder.build()
}

type HandshakeSideOutcome = Result<(Option<CipherSuite>, Option<NamedGroup>, Vec<u8>), String>;

fn run_loopback_handshake(
    runtime: &Runtime,
    connector: asupersync::tls::TlsConnector,
    acceptor: asupersync::tls::TlsAcceptor,
    payload: &'static [u8],
) -> (HandshakeSideOutcome, HandshakeSideOutcome) {
    runtime.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback TLS listener");
        let addr = listener.local_addr().expect("listener local addr");
        let handle = Runtime::current_handle().expect("runtime handle");

        let server_task = handle.spawn(async move {
            let (tcp, _peer) = listener
                .accept()
                .await
                .map_err(|e| format!("accept failed: {e}"))?;
            let mut tls = acceptor
                .accept(tcp)
                .await
                .map_err(|e| format!("server accept failed: {e}"))?;
            let suite = tls.negotiated_cipher_suite();
            let group = tls.negotiated_key_exchange_group();
            let mut buf = vec![0u8; payload.len()];
            tls.read_exact(&mut buf)
                .await
                .map_err(|e| format!("server read failed: {e}"))?;
            tls.write_all(&buf)
                .await
                .map_err(|e| format!("server write failed: {e}"))?;
            tls.flush()
                .await
                .map_err(|e| format!("server flush failed: {e}"))?;
            Ok((suite, group, buf))
        });

        let client_res = async {
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("connect failed: {e}"))?;
            let mut tls = connector
                .connect("localhost", tcp)
                .await
                .map_err(|e| format!("client connect failed: {e}"))?;
            let suite = tls.negotiated_cipher_suite();
            let group = tls.negotiated_key_exchange_group();
            tls.write_all(payload)
                .await
                .map_err(|e| format!("client write failed: {e}"))?;
            tls.flush()
                .await
                .map_err(|e| format!("client flush failed: {e}"))?;
            let mut echoed = vec![0u8; payload.len()];
            tls.read_exact(&mut echoed)
                .await
                .map_err(|e| format!("client read failed: {e}"))?;
            Ok((suite, group, echoed))
        }
        .await;

        let server_res = server_task.await;
        (client_res, server_res)
    })
}

/// Structured execution receipt emitted by the standalone UCR-05 consumer.
#[derive(Debug)]
pub struct ConsumerReceipt {
    pub profile: String,
    pub fixture_sha256: String,
    pub missing_provider_checks_passed: usize,
    pub explicit_aes128_handshake_ok: bool,
    pub explicit_chacha20_handshake_ok: bool,
    pub explicit_quic_config_ok: bool,
    pub refused_disjoint_suite_rejected: bool,
    pub refused_no_verifier_rejected: bool,
    pub process_default_handshake_ok: bool,
    pub process_default_quic_ok: bool,
}

impl ConsumerReceipt {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"contract\":\"UCR-05\",\"profile\":\"{}\",\"fixture_sha256\":\"{}\",",
                "\"missing_provider_checks_passed\":{},",
                "\"explicit_aes128_handshake_ok\":{},",
                "\"explicit_chacha20_handshake_ok\":{},",
                "\"explicit_quic_config_ok\":{},",
                "\"refused_disjoint_suite_rejected\":{},",
                "\"refused_no_verifier_rejected\":{},",
                "\"process_default_handshake_ok\":{},",
                "\"process_default_quic_ok\":{}}}"
            ),
            self.profile,
            self.fixture_sha256,
            self.missing_provider_checks_passed,
            self.explicit_aes128_handshake_ok,
            self.explicit_chacha20_handshake_ok,
            self.explicit_quic_config_ok,
            self.refused_disjoint_suite_rejected,
            self.refused_no_verifier_rejected,
            self.process_default_handshake_ok,
            self.process_default_quic_ok,
        )
    }
}

/// Execute the full UCR-05 pure-Rust `tls-core` contract through `asupersync`'s public API.
///
/// Must be called once per process before any `CryptoProvider::install_default()` has run.
pub fn exercise_ring_free_tls_contract(profile: &str) -> Result<ConsumerReceipt, String> {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .map_err(|e| format!("build runtime: {e}"))?;

    // 1. Missing-provider checks BEFORE installing any process default.
    let mut missing_passed = 0_usize;

    match resolve_crypto_provider(None) {
        Err(TlsError::Configuration(msg))
            if msg.contains("crypto_provider()")
                && msg.contains("CryptoProvider::install_default()")
                && msg.contains("tls-ring") =>
        {
            missing_passed += 1;
        }
        other => {
            return Err(format!(
                "expected actionable Configuration error from resolve_crypto_provider(None), got {other:?}"
            ));
        }
    }
    match build_connector(None) {
        Err(TlsError::Configuration(msg)) if msg.contains("crypto_provider()") => {
            missing_passed += 1;
        }
        other => {
            return Err(format!(
                "expected Configuration error from TlsConnectorBuilder without provider, got {other:?}"
            ));
        }
    }
    match build_acceptor(None) {
        Err(TlsError::Configuration(msg)) if msg.contains("crypto_provider()") => {
            missing_passed += 1;
        }
        other => {
            return Err(format!(
                "expected Configuration error from TlsAcceptorBuilder without provider, got {other:?}"
            ));
        }
    }
    match client_config(vec![load_fixture_ca_der()], vec![ATP_QUIC_ALPN.to_vec()]) {
        Err(QuicTlsError::CryptoProviderFailure {
            code: "client_crypto_provider_unavailable",
            ..
        }) => {
            missing_passed += 1;
        }
        other => {
            return Err(format!(
                "expected client_crypto_provider_unavailable from QUIC client_config without provider, got {other:?}"
            ));
        }
    }
    match server_config(
        vec![load_fixture_leaf_der()],
        load_fixture_leaf_key_der(),
        vec![ATP_QUIC_ALPN.to_vec()],
    ) {
        Err(QuicTlsError::CryptoProviderFailure {
            code: "server_crypto_provider_unavailable",
            ..
        }) => {
            missing_passed += 1;
        }
        other => {
            return Err(format!(
                "expected server_crypto_provider_unavailable from QUIC server_config without provider, got {other:?}"
            ));
        }
    }

    // 2. Explicit injected-provider live TLS 1.3 handshakes (AES-128-GCM and ChaCha20-Poly1305).
    const PAYLOAD_AES: &[u8] = b"ucr05-pure-rust-injected-tls13-aes128gcm-payload";
    let aes_provider = pure_rust_provider(&[CipherSuite::TLS13_AES_128_GCM_SHA256]);
    let (c_aes, s_aes) = run_loopback_handshake(
        &runtime,
        build_connector(Some(Arc::clone(&aes_provider)))
            .map_err(|e| format!("build aes connector: {e}"))?,
        build_acceptor(Some(Arc::clone(&aes_provider)))
            .map_err(|e| format!("build aes acceptor: {e}"))?,
        PAYLOAD_AES,
    );
    let (c_suite, c_group, c_echo) = c_aes?;
    let (s_suite, s_group, s_recv) = s_aes?;
    let explicit_aes128_handshake_ok = c_suite == Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
        && s_suite == Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
        && c_group == Some(NamedGroup::X25519)
        && s_group == Some(NamedGroup::X25519)
        && c_echo == PAYLOAD_AES
        && s_recv == PAYLOAD_AES;
    if !explicit_aes128_handshake_ok {
        return Err(format!(
            "AES-128-GCM handshake mismatch: client=({c_suite:?},{c_group:?}) server=({s_suite:?},{s_group:?})"
        ));
    }

    const PAYLOAD_CHACHA: &[u8] = b"ucr05-pure-rust-injected-tls13-chacha20poly1305-payload";
    let chacha_provider = pure_rust_provider(&[CipherSuite::TLS13_CHACHA20_POLY1305_SHA256]);
    let (c_cc, s_cc) = run_loopback_handshake(
        &runtime,
        build_connector(Some(Arc::clone(&chacha_provider)))
            .map_err(|e| format!("build chacha connector: {e}"))?,
        build_acceptor(Some(Arc::clone(&chacha_provider)))
            .map_err(|e| format!("build chacha acceptor: {e}"))?,
        PAYLOAD_CHACHA,
    );
    let (c_suite, c_group, c_echo) = c_cc?;
    let (s_suite, s_group, s_recv) = s_cc?;
    let explicit_chacha20_handshake_ok = c_suite
        == Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        && s_suite == Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        && c_group == Some(NamedGroup::X25519)
        && s_group == Some(NamedGroup::X25519)
        && c_echo == PAYLOAD_CHACHA
        && s_recv == PAYLOAD_CHACHA;
    if !explicit_chacha20_handshake_ok {
        return Err(format!(
            "ChaCha20-Poly1305 handshake mismatch: client=({c_suite:?},{c_group:?}) server=({s_suite:?},{s_group:?})"
        ));
    }

    // 2c. Explicit provider injection on QUIC TLS builders and packet protection.
    let quic_client = client_config_with_provider(
        vec![load_fixture_ca_der()],
        vec![ATP_QUIC_ALPN.to_vec()],
        Some(&aes_provider),
    )
    .map_err(|e| format!("QUIC client_config_with_provider: {e:?}"))?;
    let quic_server = server_config_with_provider(
        vec![load_fixture_leaf_der()],
        load_fixture_leaf_key_der(),
        vec![ATP_QUIC_ALPN.to_vec()],
        Some(&aes_provider),
    )
    .map_err(|e| format!("QUIC server_config_with_provider: {e:?}"))?;
    let mut root_store = RootCertStore::empty();
    for cert in Certificate::from_pem(TEST_CA_CERT_PEM.as_bytes())
        .map_err(|e| format!("parse CA cert: {e}"))?
    {
        root_store
            .add(&cert)
            .map_err(|e| format!("add CA cert: {e}"))?;
    }
    let _verifier =
        QuicServerIdentityVerifier::from_root_store_with_provider(root_store, Some(&aes_provider))
            .map_err(|e| {
                format!("QuicServerIdentityVerifier::from_root_store_with_provider: {e:?}")
            })?;
    let _quic_crypto = RustlsQuicCryptoProvider::new_v1_with_provider(
        RustlsQuicProviderSide::Client,
        Some(&aes_provider),
    )
    .map_err(|e| format!("RustlsQuicCryptoProvider::new_v1_with_provider: {e:?}"))?;
    let explicit_quic_config_ok = quic_client.alpn_protocols == vec![ATP_QUIC_ALPN.to_vec()]
        && quic_server.alpn_protocols == vec![ATP_QUIC_ALPN.to_vec()];

    // 3. Refused / incompatible provider negative controls.
    let (c_disjoint, s_disjoint) = run_loopback_handshake(
        &runtime,
        build_connector(Some(Arc::clone(&chacha_provider)))
            .map_err(|e| format!("build disjoint client: {e}"))?,
        build_acceptor(Some(Arc::clone(&aes_provider)))
            .map_err(|e| format!("build disjoint server: {e}"))?,
        b"must-fail-disjoint-suites",
    );
    let refused_disjoint_suite_rejected = c_disjoint.is_err() && s_disjoint.is_err();
    if !refused_disjoint_suite_rejected {
        return Err(format!(
            "disjoint cipher-suite providers unexpectedly succeeded: client={c_disjoint:?} server={s_disjoint:?}"
        ));
    }

    let no_verify_provider = pure_rust_provider_without_sig_verifiers();
    let (c_noverify, s_noverify) = run_loopback_handshake(
        &runtime,
        build_connector(Some(no_verify_provider))
            .map_err(|e| format!("build no-verifier client: {e}"))?,
        build_acceptor(Some(Arc::clone(&aes_provider)))
            .map_err(|e| format!("build no-verifier server: {e}"))?,
        b"must-fail-unverified",
    );
    let refused_no_verifier_rejected = c_noverify.is_err() && s_noverify.is_err();
    if !refused_no_verifier_rejected {
        return Err(format!(
            "provider without signature verifiers unexpectedly authenticated server: client={c_noverify:?} server={s_noverify:?}"
        ));
    }

    // 4. Process-default provider injection via CryptoProvider::install_default().
    let full_pure = pure_rust_provider(&[]);
    (*full_pure)
        .clone()
        .install_default()
        .map_err(|_| "failed to install pure-Rust CryptoProvider as process default".to_string())?;
    let resolved = resolve_crypto_provider(None)
        .map_err(|e| format!("resolve_crypto_provider after install_default failed: {e}"))?;
    if resolved.cipher_suites.len() != 2 {
        return Err(format!(
            "unexpected cipher suite count after install_default: {}",
            resolved.cipher_suites.len()
        ));
    }

    const PAYLOAD_DEFAULT: &[u8] = b"ucr05-pure-rust-process-default-tls13-payload";
    let (c_def, s_def) = run_loopback_handshake(
        &runtime,
        build_connector(None).map_err(|e| format!("build default connector: {e}"))?,
        build_acceptor(None).map_err(|e| format!("build default acceptor: {e}"))?,
        PAYLOAD_DEFAULT,
    );
    let (c_suite, c_group, c_echo) = c_def?;
    let (s_suite, s_group, s_recv) = s_def?;
    let process_default_handshake_ok = c_suite == Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
        && s_suite == Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
        && c_group == Some(NamedGroup::X25519)
        && s_group == Some(NamedGroup::X25519)
        && c_echo == PAYLOAD_DEFAULT
        && s_recv == PAYLOAD_DEFAULT;
    if !process_default_handshake_ok {
        return Err(format!(
            "process-default handshake mismatch: client=({c_suite:?},{c_group:?}) server=({s_suite:?},{s_group:?})"
        ));
    }

    let q_client = client_config(vec![load_fixture_ca_der()], vec![ATP_QUIC_ALPN.to_vec()])
        .map_err(|e| format!("default QUIC client_config failed: {e:?}"))?;
    let q_server = server_config(
        vec![load_fixture_leaf_der()],
        load_fixture_leaf_key_der(),
        vec![ATP_QUIC_ALPN.to_vec()],
    )
    .map_err(|e| format!("default QUIC server_config failed: {e:?}"))?;
    let _q_crypto = RustlsQuicCryptoProvider::new_v1(RustlsQuicProviderSide::Server)
        .map_err(|e| format!("default RustlsQuicCryptoProvider::new_v1 failed: {e:?}"))?;
    let process_default_quic_ok = q_client.alpn_protocols == vec![ATP_QUIC_ALPN.to_vec()]
        && q_server.alpn_protocols == vec![ATP_QUIC_ALPN.to_vec()];

    Ok(ConsumerReceipt {
        profile: profile.to_string(),
        fixture_sha256: fixture_sha256_hex(),
        missing_provider_checks_passed: missing_passed,
        explicit_aes128_handshake_ok,
        explicit_chacha20_handshake_ok,
        explicit_quic_config_ok,
        refused_disjoint_suite_rejected,
        refused_no_verifier_rejected,
        process_default_handshake_ok,
        process_default_quic_ok,
    })
}
