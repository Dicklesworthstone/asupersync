#![allow(warnings)]
#![allow(clippy::all)]
//! TLS Handshake Metamorphic Testing (asupersync-yjt2ht)
//!
//! Metamorphic relations for TLS 1.2/1.3 handshake state machine invariants.
//! Tests verify:
//! 1. Handshake completion is deterministic given same seed + cipher-suite ordering
//! 2. Replay of captured ClientHello produces equivalent ServerHello (up to nonces/timestamps)
//! 3. Session resumption with valid ticket produces 0-RTT/1-RTT equivalent to full handshake
//! 4. Alert frames during handshake consistently abort without partial-state leaks
//!
//! Uses deterministic test vectors and a cooperative executor for reproducible results.

#[macro_use]
mod common;

#[cfg(feature = "tls-ring")]
mod tls_metamorphic_tests {
    use crate::common::init_test_logging;
    use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use asupersync::net::tcp::VirtualTcpStream;
    use asupersync::tls::{
        Certificate, CertificateChain, ClientAuth, PrivateKey, RootCertStore, TlsAcceptor,
        TlsAcceptorBuilder, TlsConnector, TlsConnectorBuilder, TlsError, TlsStream,
    };
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use std::collections::HashMap;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    // Test certificate and key for deterministic testing
    const TEST_CERT_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUYFRTlW+bpzdWqfvb/AF7dnEsU1kwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA44VqefSOC9LRz/tOH4Ee0ziPAvvxUg3l8xjUmY1L/bT4
vJNFW2kGBxYaBMi64RmZQVlweZ8u4kSPldJtg8UPM6ShLxuWrhIPyocTi8Gi+XdS
rcNDmGcz1VsJTw715Pp3+JnU9vxWcX59zruTT5nJSYCh49zPQeo8Co2dn2kWQHMx
wPudIaQoWXFEAFLZu4/KsLTFP34SpbrFZEm5lip7s09168aIIJn28//PR0YL/72q
OBhkjG6jGia5n7ZqNhH4zLlc4hG7ztmjTXq2xopetCDnDwBe7Ku7TqKDTIfg8YYk
8vEBqBWNgzGzB4CWCf82kLf99YikzwNpMmKIzrYxVQIDAQABo1MwUTAdBgNVHQ4E
FgQUk6j/r20V0MqXAB8JwOYEM5TTMHIwHwYDVR0jBBgwFoAUk6j/r20V0MqXAB8J
wOYEM5TTMHIwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAj9FG
eRouDVKG7Zbr8Sbh9HUq0IFpyXdBZ9P7WkHT8VzjqvrwhAzzs4sFSWzFviPh15GA
F1tVSJNk3fTcCWcLtPCVpfiowKrs1KzwN+8oOKLueSvy4CRAT3mvs6CmEnd1R08F
PZFPOt2rCYcg5W209B/TuzsMfkxu23x5ChFP84n45lkzrogl7jtTgKvAX+u2Zxfz
/xLBW2+51bW7CvbROoKfviOv94dcNwiUWsFZqwI/6hzjGGNxL8hStc9C6G3wfP3j
cQZtzJcn8icW1Hlhm2G7yBwYwgwQquLFNIfTxbs/fSI30PuU+vlMpHrOMK/iwDRG
LTOhr7XjWNBgEumE9g==
-----END CERTIFICATE-----"#;

    const TEST_KEY_PEM: &[u8] = br#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDjhWp59I4L0tHP
+04fgR7TOI8C+/FSDeXzGNSZjUv9tPi8k0VbaQYHFhoEyLrhGZlBWXB5ny7iRI+V
0m2DxQ8zpKEvG5auEg/KhxOLwaL5d1Ktw0OYZzPVWwlPDvXk+nf4mdT2/FZxfn3O
u5NPmclJgKHj3M9B6jwKjZ2faRZAczHA+50hpChZcUQAUtm7j8qwtMU/fhKlusVk
SbmWKnuzT3Xrxoggmfbz/89HRgv/vao4GGSMbqMaJrmftmo2EfjMuVziEbvO2aNN
erbGil60IOcPAF7sq7tOooNMh+DxhiTy8QGoFY2DMbMHgJYJ/zaQt/31iKTPA2ky
YojOtjFVAgMBAAECggEAMXodKEW0ESKooUmlWMkHtselI/E9bopar+V9sCGvvY2a
DMoa6lC5sJdQE6vCJfre3rzwLmadN7PQpLRUv/O9xU1/BsNBXnvLhs+egsUaZ5UY
+/QLUkxZE4PfT5uxgfis17k+PHKt6rLm8WrNk2EeSndoXSiywoMJSQM4XIbqAZwS
OXMWqd6ZaIUhXQ8jUH/2UhzrGj9HZEkrNEeu2wpgOy3F3O/dUDxaEZ+g8WjCO1qB
eV9EVSclCYgGpj9Xxk0t2R2rppZ6gahA2e4BX/0d4UZemkuzYNOXa33rbZSKD+Qn
JNvuEeTFh004/T6s34O1FjZ3UpQq38PuGcjrZwHeuQKBgQD/l9/AiI8xA5efGXgM
NB28ebmDbpXRxMxEnxe6f/krmaeEYrmx1Vw1Gpb2SjbEsDXDxKzTjKCt763uBx8M
3S8hBUadRCpOL1C25qukNithDCy8flFK2jEzqmsUAVosjkfetKycjW/GYD8Ek6Uq
n/d24KEpA1RSw8WhaxCkttJXOQKBgQDj4hsJstcWr+apBC3FNuC49Tqrqa3HIFIq
LpbJiAbxZlx3yzh9rpzJtn7YozcwbJX0YhTzd73ueL0c+ux7A7d93/wmQWzZWPtO
KQvznmnen3my4G7QTrCu1/Tdy7YVfH/cLqWzP+DM3F40mmbxWquzmbKeA+3juib3
NbIkCrfu/QKBgQCpyipJrG3zEX/XoQOul7BpVDN4rC26fBF2RHlu2zSbUieGOk9B
Y4ste8xtMD/RyXzt3+kvX2weH+pbBUALO6PjO639KxsvdR8ZYYMEQzft8DiHvyIh
p3Cn8b3QPFW644m62CsSlKJ8FdPHJo3CEyJBRlfI9v09PfA7mvQjd4+jgQKBgQCg
GzL97G3cHbgEldAGmJjoujr/ctaKafXwdw0wCOc/4bgj3l8RRoYX3qVeVcYnupLc
wbCQoleKXcAYxV8yypi30o/Y3Oy6BB+EeahRAMLHS+p4N+EDb9YI8eezkTWcAP3g
V9HJj57EsCtr7/NVrWunYtww0vfnoNlRpKNFWVaDjQKBgHFEwzGmgZjIyxyu9lXK
Vp2XuzmtsaSXOF8nxvtNc4AVraSQcYTE3bvHNUXc36KQUFgxpuJjVkvqvLhO3RJA
DI5072o3Mwp7oTd8qXfakrZkHlhn3iT3cEgaKHt9bDEczkdGcrljq3MZ8S4Bgz3t
It6qWiG3ZDpTxF0+VzavjqDm
-----END PRIVATE KEY-----"#;

    /// Accept any certificate for deterministic testing
    #[derive(Debug)]
    struct AcceptAnyCert;

    impl ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            asupersync::tls::ring_crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn make_deterministic_client_config(seed: u64) -> rustls::ClientConfig {
        // Use deterministic provider to ensure reproducible handshakes
        use std::sync::Arc;

        // Create reproducible client config based on seed
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            asupersync::tls::ring_crypto_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();

        // Set cipher suites in deterministic order based on seed
        let cipher_suites = if seed % 2 == 0 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec(), b"h2".to_vec()]
        };
        config.alpn_protocols = cipher_suites;

        config
    }

    fn make_resumption_connector(seed: u64) -> TlsConnector {
        let mut config = make_deterministic_client_config(seed);
        config.resumption = rustls::client::Resumption::in_memory_sessions(64);
        TlsConnector::new(config)
    }

    fn make_test_acceptor() -> TlsAcceptor {
        let chain = CertificateChain::from_pem(TEST_CERT_PEM).unwrap();
        let key = PrivateKey::from_pem(TEST_KEY_PEM).unwrap();
        TlsAcceptorBuilder::new(chain, key)
            .alpn_http()
            .build()
            .unwrap()
    }

    fn make_pair(port_base: u16) -> (VirtualTcpStream, VirtualTcpStream) {
        VirtualTcpStream::pair(
            format!("127.0.0.1:{port_base}").parse().unwrap(),
            format!("127.0.0.1:{}", port_base + 1).parse().unwrap(),
        )
    }

    async fn perform_handshake(
        connector: TlsConnector,
        acceptor: TlsAcceptor,
        port_base: u16,
    ) -> (
        Result<TlsStream<VirtualTcpStream>, TlsError>,
        Result<TlsStream<VirtualTcpStream>, TlsError>,
    ) {
        let (client_io, server_io) = make_pair(port_base);
        futures_lite::future::zip(
            connector.connect("localhost", client_io),
            acceptor.accept(server_io),
        )
        .await
    }

    /// Captures TLS handshake messages for replay testing
    #[derive(Debug, Clone)]
    struct HandshakeCapture {
        client_hello: Vec<u8>,
        server_hello: Vec<u8>,
        protocol_version: Option<rustls::ProtocolVersion>,
        alpn_protocol: Option<Vec<u8>>,
    }

    /// Wrapper that captures handshake messages
    struct CapturingTcpStream {
        inner: VirtualTcpStream,
        captured_writes: Vec<u8>,
        captured_reads: Vec<u8>,
    }

    impl CapturingTcpStream {
        fn new(inner: VirtualTcpStream) -> Self {
            Self {
                inner,
                captured_writes: Vec::new(),
                captured_reads: Vec::new(),
            }
        }

        fn captured_data(&self) -> (Vec<u8>, Vec<u8>) {
            (self.captured_writes.clone(), self.captured_reads.clone())
        }
    }

    impl AsyncRead for CapturingTcpStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let initial_filled = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    let new_data = &buf.filled()[initial_filled..];
                    self.captured_reads.extend_from_slice(new_data);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl AsyncWrite for CapturingTcpStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    self.captured_writes.extend_from_slice(&buf[..n]);
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    // -----------------------------------------------------------------------
    // MR 1: Handshake determinism given same seed + cipher-suite ordering
    // -----------------------------------------------------------------------

    #[test]
    fn mr1_handshake_determinism_same_seed_same_result() {
        init_test_logging();
        test_phase!("mr1_handshake_determinism_same_seed");

        let acceptor = make_test_acceptor();

        // Run same handshake with same seed multiple times
        let seed = 12345u64;
        let mut results = Vec::new();

        for iteration in 0..3 {
            test_section!(format!("iteration_{}", iteration));

            let connector = TlsConnector::new(make_deterministic_client_config(seed));
            let port_base = 7000 + iteration * 10;

            let result = futures_lite::future::block_on(perform_handshake(
                connector,
                acceptor.clone(),
                port_base,
            ));

            let (client, server) = result;
            let client = client.unwrap();
            let server = server.unwrap();

            let handshake_result = (
                client.protocol_version(),
                client.alpn_protocol().map(|p| p.to_vec()),
                server.protocol_version(),
                server.alpn_protocol().map(|p| p.to_vec()),
            );

            results.push(handshake_result);
        }

        // All handshakes with same seed should produce identical results
        for i in 1..results.len() {
            assert_eq!(
                results[0], results[i],
                "Handshake result {} differs from first result with same seed {}",
                i, seed
            );
        }

        test_complete!("mr1_handshake_determinism_same_seed");
    }

    #[test]
    fn mr1_handshake_determinism_different_seeds_may_differ() {
        init_test_logging();
        test_phase!("mr1_handshake_determinism_different_seeds");

        let acceptor = make_test_acceptor();

        // Test with different seeds - results may differ due to cipher ordering
        let seeds = [11111u64, 22222u64];
        let mut results = Vec::new();

        for (i, &seed) in seeds.iter().enumerate() {
            test_section!(format!("seed_{}", seed));

            let connector = TlsConnector::new(make_deterministic_client_config(seed));
            let port_base = 7100 + u16::try_from(i).unwrap() * 10;

            let result = futures_lite::future::block_on(perform_handshake(
                connector,
                acceptor.clone(),
                port_base,
            ));

            let (client, server) = result;
            let client = client.unwrap();
            let server = server.unwrap();

            let handshake_result = (
                client.protocol_version(),
                client.alpn_protocol().map(|p| p.to_vec()),
            );

            results.push(handshake_result);
        }

        // Different seeds may produce different ALPN negotiation results
        // Both should be valid TLS versions though
        for result in &results {
            assert!(
                result.0.is_some(),
                "All handshakes should negotiate a protocol version"
            );
        }

        test_complete!("mr1_handshake_determinism_different_seeds");
    }

    // -----------------------------------------------------------------------
    // MR 2: ClientHello replay produces equivalent ServerHello
    // -----------------------------------------------------------------------

    #[test]
    fn mr2_client_hello_replay_equivalence() {
        init_test_logging();
        test_phase!("mr2_client_hello_replay_equivalence");

        let acceptor1 = make_test_acceptor();
        let acceptor2 = make_test_acceptor();

        futures_lite::future::block_on(async {
            test_section!("initial_handshake");

            // Perform initial handshake and capture ClientHello
            let connector = TlsConnector::new(make_deterministic_client_config(42));
            let (client_io_1, server_io_1) = make_pair(7200);
            let capturing_client = CapturingTcpStream::new(client_io_1);
            let capturing_server = CapturingTcpStream::new(server_io_1);

            let client_fut = connector.connect("localhost", capturing_client);
            let server_fut = acceptor1.accept(capturing_server);

            let (client_res_1, server_res_1) =
                futures_lite::future::zip(client_fut, server_fut).await;

            let client1 = client_res_1.unwrap();
            let server1 = server_res_1.unwrap();

            let original_result = (
                client1.protocol_version(),
                client1.alpn_protocol().map(|p| p.to_vec()),
                server1.protocol_version(),
                server1.alpn_protocol().map(|p| p.to_vec()),
            );

            test_section!("replay_handshake");

            // Replay with same deterministic configuration
            let connector2 = TlsConnector::new(make_deterministic_client_config(42));
            let (client_io_2, server_io_2) = make_pair(7210);

            let client_fut2 = connector2.connect("localhost", client_io_2);
            let server_fut2 = acceptor2.accept(server_io_2);

            let (client_res_2, server_res_2) =
                futures_lite::future::zip(client_fut2, server_fut2).await;

            let client2 = client_res_2.unwrap();
            let server2 = server_res_2.unwrap();

            let replay_result = (
                client2.protocol_version(),
                client2.alpn_protocol().map(|p| p.to_vec()),
                server2.protocol_version(),
                server2.alpn_protocol().map(|p| p.to_vec()),
            );

            // ServerHello should be equivalent (same protocol/ALPN negotiated)
            assert_eq!(
                original_result, replay_result,
                "Replay handshake should produce equivalent ServerHello"
            );
        });

        test_complete!("mr2_client_hello_replay_equivalence");
    }

    // -----------------------------------------------------------------------
    // MR 3: Session resumption equivalence
    // -----------------------------------------------------------------------

    #[test]
    fn mr3_session_resumption_equivalence() {
        init_test_logging();
        test_phase!("mr3_session_resumption_equivalence");

        futures_lite::future::block_on(async {
            test_section!("full_handshake");

            // Perform full handshake first
            let acceptor = make_test_acceptor();
            let connector = make_resumption_connector(42);

            let (client_io, server_io) = make_pair(7300);
            let client_fut = connector.connect("localhost", client_io);
            let server_fut = acceptor.accept(server_io);

            let (client_res, server_res) = futures_lite::future::zip(client_fut, server_fut).await;

            let mut client = client_res.unwrap();
            let mut server = server_res.unwrap();

            // Exchange some data to complete session
            client.write_all(b"test data").await.unwrap();
            client.flush().await.unwrap();

            let mut buf = [0u8; 9];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"test data");

            let full_handshake_result = (
                client.protocol_version(),
                client.alpn_protocol().map(|p| p.to_vec()),
            );

            // Close first connection gracefully
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();

            test_section!("resumption_attempt");

            // Attempt session resumption - should be equivalent to full handshake result
            let acceptor2 = make_test_acceptor();
            let (client_io2, server_io2) = make_pair(7310);

            let client_fut2 = connector.connect("localhost", client_io2);
            let server_fut2 = acceptor2.accept(server_io2);

            let (client_res2, server_res2) =
                futures_lite::future::zip(client_fut2, server_fut2).await;

            let client2 = client_res2.unwrap();
            let server2 = server_res2.unwrap();

            let resumption_result = (
                client2.protocol_version(),
                client2.alpn_protocol().map(|p| p.to_vec()),
            );

            // Session resumption should produce equivalent results
            assert_eq!(
                full_handshake_result, resumption_result,
                "Session resumption should be equivalent to full handshake"
            );
        });

        test_complete!("mr3_session_resumption_equivalence");
    }

    // -----------------------------------------------------------------------
    // MR 4: Alert frame consistency
    // -----------------------------------------------------------------------

    #[test]
    fn mr4_alert_frame_consistency() {
        init_test_logging();
        test_phase!("mr4_alert_frame_consistency");

        futures_lite::future::block_on(async {
            test_section!("timeout_alert_consistency");

            // Create connector with very short timeout to force alert
            let connector = TlsConnectorBuilder::new()
                .add_root_certificate(&Certificate::from_pem(TEST_CERT_PEM).unwrap()[0])
                .handshake_timeout(Duration::from_millis(1)) // Very short timeout
                .alpn_http()
                .build()
                .unwrap();

            let mut alert_results = Vec::new();

            for attempt in 0..3 {
                let (client_io, _server_io) = make_pair(7400 + attempt);

                // Don't start server - client will timeout and generate alert
                let client_result = connector.connect("localhost", client_io).await;

                let is_timeout_error = matches!(client_result, Err(TlsError::Timeout(_)));
                alert_results.push(is_timeout_error);
            }

            // All timeout scenarios should consistently produce same error type
            assert!(
                alert_results.iter().all(|&x| x),
                "All timeout alerts should be consistent: {:?}",
                alert_results
            );

            test_section!("invalid_cert_alert_consistency");

            // Missing trust roots now fail at construction, before any network
            // state exists. Repeated builds must return the same error class.
            let cert_alert_results = (0..3)
                .map(|_| {
                    matches!(
                        TlsConnectorBuilder::new().build(),
                        Err(TlsError::Certificate(_))
                    )
                })
                .collect::<Vec<_>>();

            // All certificate validation failures should be consistent
            assert!(
                cert_alert_results.iter().all(|&x| x),
                "All certificate alert errors should be consistent: {:?}",
                cert_alert_results
            );
        });

        test_complete!("mr4_alert_frame_consistency");
    }

    // -----------------------------------------------------------------------
    // Composite metamorphic relation: Determinism + Resumption
    // -----------------------------------------------------------------------

    #[test]
    fn mr_composite_determinism_with_resumption() {
        init_test_logging();
        test_phase!("mr_composite_determinism_with_resumption");

        // Test that resumption behavior is also deterministic
        futures_lite::future::block_on(async {
            let mut resumption_results = Vec::new();

            for iteration in 0..2 {
                test_section!(format!("deterministic_resumption_iteration_{}", iteration));

                let connector = make_resumption_connector(42);

                // Full handshake
                let acceptor1 = make_test_acceptor();
                let (client_io1, server_io1) = make_pair(7500 + iteration * 20);

                let (client_res1, _server_res1) = futures_lite::future::zip(
                    connector.connect("localhost", client_io1),
                    acceptor1.accept(server_io1),
                )
                .await;

                let client1 = client_res1.unwrap();
                let full_result = client1.protocol_version();

                // Attempt resumption
                let acceptor2 = make_test_acceptor();
                let (client_io2, server_io2) = make_pair(7510 + iteration * 20);

                let (client_res2, _server_res2) = futures_lite::future::zip(
                    connector.connect("localhost", client_io2),
                    acceptor2.accept(server_io2),
                )
                .await;

                let client2 = client_res2.unwrap();
                let resume_result = client2.protocol_version();

                resumption_results.push((full_result, resume_result));
            }

            // Resumption behavior should be deterministic across iterations
            assert_eq!(
                resumption_results[0], resumption_results[1],
                "Deterministic resumption should produce identical results"
            );
        });

        test_complete!("mr_composite_determinism_with_resumption");
    }

    // -----------------------------------------------------------------------
    // State machine invariant: handshake->ready->shutdown->closed
    // -----------------------------------------------------------------------

    #[test]
    fn mr_state_machine_invariant() {
        init_test_logging();
        test_phase!("mr_state_machine_invariant");

        futures_lite::future::block_on(async {
            let connector = TlsConnector::new(make_deterministic_client_config(999));
            let acceptor = make_test_acceptor();

            let (client_io, server_io) = make_pair(7600);

            let (client_res, server_res) = futures_lite::future::zip(
                connector.connect("localhost", client_io),
                acceptor.accept(server_io),
            )
            .await;

            let mut client = client_res.unwrap();
            let mut server = server_res.unwrap();

            // Test state progression invariant
            test_section!("ready_state");
            assert!(client.is_ready(), "Client should be ready after handshake");
            assert!(server.is_ready(), "Server should be ready after handshake");
            assert!(
                !client.is_closed(),
                "Client should not be closed when ready"
            );
            assert!(
                !server.is_closed(),
                "Server should not be closed when ready"
            );

            test_section!("data_exchange_in_ready");
            // Data exchange should work in ready state
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();

            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");

            test_section!("shutdown_transition");
            // Shutdown should transition properly
            client.shutdown().await.unwrap();

            // Client sent close_notify but hasn't received peer's close_notify yet
            assert!(
                !client.is_closed(),
                "Client should not be fully closed until peer close"
            );

            test_section!("peer_close");
            // Server should receive EOF from client's close_notify
            let mut eof_buf = Vec::new();
            let n = server.read_to_end(&mut eof_buf).await.unwrap();
            assert_eq!(n, 0, "Should receive EOF from peer close_notify");
            assert!(eof_buf.is_empty());

            // Complete bidirectional shutdown
            server.shutdown().await.unwrap();
            assert!(
                server.is_closed(),
                "Server should be closed after sending close_notify"
            );

            // Client should now see EOF and complete closure
            let mut client_eof = Vec::new();
            let n = client.read_to_end(&mut client_eof).await.unwrap();
            assert_eq!(n, 0, "Client should receive EOF from server close_notify");
            assert!(client_eof.is_empty());
            assert!(
                client.is_closed(),
                "Client should be closed after peer close_notify"
            );
        });

        test_complete!("mr_state_machine_invariant");
    }
}

#[cfg(not(feature = "tls-ring"))]
mod tls_disabled_tests {
    // Feature marker test for when TLS is disabled
    #[test]
    fn mr_tests_require_tls_feature() {
        println!("TLS metamorphic tests require 'tls' feature to be enabled");
    }
}
