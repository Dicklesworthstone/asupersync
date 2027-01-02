//! Server name indication (RFC 6066 Section 3), as `TlsConnector` sends it and
//! `TlsAcceptor` reads it.
//!
//! Every test looks at a ClientHello that was really sent, or sends the server
//! one whose `server_name` extension was changed on the way:
//!
//! 1. what the connector sends for a name, for an IP address, and without SNI
//! 2. names that the connector refuses
//! 3. the certificate that the server chooses for a name, and names it refuses
//! 4. lists and names that RFC 6066 does not allow
//! 5. the server's own `server_name` extension, and a name that changes
//!
//! RFC 6066 also forbids to resume a session under another name. That has no
//! test here: the client of rustls keeps its sessions by name.

#[cfg(feature = "tls-ring")]
mod tls_sni_tests {
    use super::super::tls_key_share::tls_key_share_tests::{
        Answer, CERT_PEM, ILLEGAL_PARAMETER, KEY_PEM, acceptor, answer, answer_of_default_server,
        client, connect, default_server, edited_hello, flight, receive, server, split_hello,
        with_length,
    };
    use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
    use asupersync::tls::{
        Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder, TlsCertificates,
        TlsConnector, TlsConnectorBuilder, TlsError, ring_crypto_provider,
    };
    use rustls::NamedGroup::{X25519, secp384r1};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{
        ClientConfig, ClientConnection, DigitallySignedStruct, PeerMisbehaved, ProtocolVersion,
        ServerConfig, ServerConnection, SignatureScheme,
    };
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    const PEER_CERT_PEM: &[u8] = include_bytes!("../fixtures/tls/admission_peer.crt");
    const PEER_KEY_PEM: &[u8] = include_bytes!("../fixtures/tls/admission_peer.key");

    const SERVER_NAME: u16 = 0;
    const HOST_NAME: u8 = 0;
    const ACCESS_DENIED: u8 = 49;
    const DECODE_ERROR: u8 = 50;

    /// Keeps what is written, and ends where an answer should come.
    struct NoAnswer<'a>(&'a mut Vec<u8>);

    impl AsyncRead for NoAnswer<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for NoAnswer<'_> {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().0.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn connector() -> TlsConnectorBuilder {
        TlsConnectorBuilder::new().add_root_certificates(Certificate::from_pem(CERT_PEM).unwrap())
    }

    /// What `connect` has sent when no answer comes, and the error it returns.
    fn sent(connector: &TlsConnector, domain: &str) -> (Vec<u8>, TlsError) {
        let mut bytes = Vec::new();
        let result = futures_lite::future::block_on(async {
            let io = NoAnswer(&mut bytes);
            connector.connect(domain, io).await.map(drop)
        });
        (bytes, result.unwrap_err())
    }

    /// The data of each `server_name` extension of a hello.
    fn server_names(hello: &[u8]) -> Vec<Vec<u8>> {
        let (_, extensions) = split_hello(hello);
        extensions
            .into_iter()
            .filter(|(kind, _)| *kind == SERVER_NAME)
            .map(|(_, data)| data)
            .collect()
    }

    fn entry(name_type: u8, name: &[u8]) -> Vec<u8> {
        [&[name_type][..], &with_length(name)].concat()
    }

    /// The data of a `server_name` extension with these host names.
    fn list(names: &[&[u8]]) -> Vec<u8> {
        let entries: Vec<_> = names.iter().map(|name| entry(HOST_NAME, name)).collect();
        with_length(&entries.concat())
    }

    /// A ClientHello with this data in its `server_name` extension, or with no
    /// such extension.
    fn hello(config: &Arc<ClientConfig>, server_name: Option<&[u8]>) -> Vec<u8> {
        edited_hello(config, |kind, data| match kind {
            SERVER_NAME => server_name.map(<[u8]>::to_vec),
            _ => Some(data),
        })
    }

    fn config(acceptor: TlsAcceptorBuilder) -> Arc<ServerConfig> {
        Arc::clone(acceptor.build().unwrap().config())
    }

    /// The answer of a server, and the name it has for the client.
    fn answer_and_name(server: &Arc<ServerConfig>, hello: &[u8]) -> (Answer, Option<String>) {
        let mut server = ServerConnection::new(Arc::clone(server)).unwrap();
        let answer = answer(&mut server, hello);
        (answer, server.server_name().map(str::to_string))
    }

    fn peer_identity() -> (CertificateChain, PrivateKey) {
        (
            CertificateChain::from_pem(PEER_CERT_PEM).unwrap(),
            PrivateKey::from_pem(PEER_KEY_PEM).unwrap(),
        )
    }

    /// Accepts every certificate, so that a test sees which one was chosen.
    #[derive(Debug)]
    struct AcceptAny;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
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
            ring_crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Completes a handshake for `domain`. Returns the name that the server has
    /// for the client, and the certificate that the client got.
    fn name_and_certificate(server: &Arc<ServerConfig>, domain: &str) -> (Option<String>, Vec<u8>) {
        let mut config = ClientConfig::clone(&client(&[X25519]));
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(AcceptAny));
        let name = ServerName::try_from(domain.to_string()).unwrap();
        let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut server = ServerConnection::new(Arc::clone(server)).unwrap();
        for _ in 0..2 {
            receive(&mut server, &flight(&mut client)).unwrap();
            receive(&mut client, &flight(&mut server)).unwrap();
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let certificate = client.peer_certificates().unwrap()[0].to_vec();
        (server.server_name().map(str::to_string), certificate)
    }

    #[test]
    fn the_connector_sends_one_host_name() {
        let connector = connector().build().unwrap();
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", &label[..61]);
        assert_eq!(longest.len(), 253);
        for (domain, name) in [
            ("localhost", "localhost"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            // RFC 6066: "without a trailing dot"
            ("www.example.com.", "www.example.com"),
            (longest.as_str(), longest.as_str()),
        ] {
            let (hello, _) = sent(&connector, domain);
            assert_eq!(server_names(&hello), [list(&[name.as_bytes()])], "{domain}");
        }
    }

    #[test]
    fn no_name_is_sent_for_an_ip_address_or_when_sni_is_off() {
        let on = connector().build().unwrap();
        let off = connector().disable_sni().build().unwrap();
        for (connector, domain) in [(&on, "127.0.0.1"), (&on, "::1"), (&off, "localhost")] {
            let (hello, _) = sent(connector, domain);
            assert!(server_names(&hello).is_empty(), "{domain}");
        }
    }

    #[test]
    fn a_name_that_dns_does_not_allow_is_refused_before_anything_is_sent() {
        let connector = connector().build().unwrap();
        let long_label = format!("{}.example", "a".repeat(64));
        let long_name = "a.".repeat(127);
        for domain in [
            "",
            "b\u{fc}cher.example",
            "two words.example",
            ".example",
            "a..example",
            "-a.example",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            let (bytes, error) = sent(&connector, domain);
            assert!(bytes.is_empty(), "{domain:?}");
            assert!(
                matches!(&error, TlsError::InvalidDnsName(name) if name == domain),
                "{domain:?}: {error:?}"
            );
        }
    }

    #[test]
    fn the_server_shows_the_certificate_of_the_name() {
        let der = |pem| Certificate::from_pem(pem).unwrap()[0].as_der().to_vec();
        let (default, peer) = (der(CERT_PEM), der(PEER_CERT_PEM));
        let certificates = TlsCertificates::with_default(
            CertificateChain::from_pem(CERT_PEM).unwrap(),
            PrivateKey::from_pem(KEY_PEM).unwrap(),
        )
        .unwrap();
        for name in ["peer.example", "*.wild.example"] {
            let (chain, key) = peer_identity();
            certificates.insert(name, chain, key).unwrap();
        }
        let server = config(TlsAcceptorBuilder::from_certificates(certificates));
        for (domain, name, certificate) in [
            ("peer.example", Some("peer.example"), &peer),
            ("Peer.Example", Some("peer.example"), &peer),
            ("a.wild.example", Some("a.wild.example"), &peer),
            ("a.b.wild.example", Some("a.b.wild.example"), &default),
            ("other.example", Some("other.example"), &default),
            ("127.0.0.1", None, &default),
        ] {
            let (seen, shown) = name_and_certificate(&server, domain);
            assert_eq!(seen.as_deref(), name, "{domain}");
            assert!(shown == *certificate, "{domain}: the other certificate");
        }
    }

    /// RFC 6066 names the alert `unrecognized_name` (112) for this. rustls
    /// sends `access_denied`.
    #[test]
    fn a_name_without_a_certificate_is_refused() {
        let certificates = TlsCertificates::new();
        let (chain, key) = peer_identity();
        certificates.insert("peer.example", chain, key).unwrap();
        let server = config(TlsAcceptorBuilder::from_certificates(certificates));
        let client = client(&[X25519]);
        let known = hello(&client, Some(&list(&[b"peer.example"])));
        assert_eq!(
            answer_and_name(&server, &known),
            (
                Answer::Hello(u16::from(X25519)),
                Some("peer.example".to_string())
            )
        );
        for unknown in [Some(list(&[b"other.example"])), None] {
            let hello = hello(&client, unknown.as_deref());
            let (answer, _) = answer_and_name(&server, &hello);
            assert_eq!(answer, Answer::Alert(ACCESS_DENIED), "{unknown:?}");
        }
    }

    /// RFC 6066: "Literal IPv4 and IPv6 addresses are not permitted". rustls
    /// takes such a hello for one without a name.
    #[test]
    fn an_ip_address_does_not_count_as_a_name() {
        let client = client(&[X25519]);
        let strict = config(acceptor().require_sni());
        for data in [
            None,
            Some(list(&[b"127.0.0.1"])),
            Some(list(&[b"2001:db8::1"])),
        ] {
            let hello = hello(&client, data.as_deref());
            assert_eq!(
                answer_and_name(&default_server(), &hello),
                (Answer::Hello(u16::from(X25519)), None),
                "{data:?}"
            );
            assert_eq!(
                answer_and_name(&strict, &hello),
                (Answer::Alert(ACCESS_DENIED), None),
                "{data:?}"
            );
        }
        let named = hello(&client, Some(&list(&[b"localhost"])));
        let (answer, _) = answer_and_name(&strict, &named);
        assert_eq!(answer, Answer::Hello(u16::from(X25519)));
    }

    #[test]
    fn a_list_that_rfc_6066_does_not_allow_is_a_decode_error() {
        let good = list(&[b"localhost"]);
        // The list's length is in bytes 0 and 1, the name's in 3 and 4.
        let mut long_list = good.clone();
        long_list[1] += 1;
        let mut long_name = good.clone();
        long_name[4] += 1;
        let mut more_data = good.clone();
        more_data.push(0);

        let client = client(&[X25519]);
        assert_eq!(
            answer_of_default_server(&hello(&client, Some(&good))),
            Answer::Hello(u16::from(X25519))
        );
        for (what, data) in [
            ("two names", list(&[b"localhost", b"other.example"])),
            ("one name twice", list(&[b"localhost", b"localhost"])),
            ("an empty list", list(&[])),
            ("an empty name", list(&[b""])),
            ("no list", Vec::new()),
            ("a list that ends too late", long_list),
            ("a name that ends too late", long_name),
            ("data behind the list", more_data),
        ] {
            assert_eq!(
                answer_of_default_server(&hello(&client, Some(&data))),
                Answer::Alert(DECODE_ERROR),
                "{what}"
            );
        }
    }

    #[test]
    fn a_list_without_a_usable_host_name_is_an_illegal_parameter() {
        let client = client(&[X25519]);
        for data in [
            list(&[b"two words"]),
            list(&[b"a..example"]),
            list(&["b\u{fc}cher.example".as_bytes()]),
            list(&[b"\xff\xfe"]),
            // A name type that nobody has defined.
            with_length(&entry(1, b"localhost")),
        ] {
            assert_eq!(
                answer_of_default_server(&hello(&client, Some(&data))),
                Answer::Alert(ILLEGAL_PARAMETER),
                "{data:?}"
            );
        }
    }

    /// RFC 6066: a server that uses the name says so with an empty extension.
    /// TLS 1.3 encrypts it, so this client has no more than TLS 1.2.
    #[test]
    fn the_server_acknowledges_the_name() {
        let connector = || connector().max_protocol_version(ProtocolVersion::TLSv1_2);
        for (connector, acknowledged) in [
            (connector(), vec![Vec::<u8>::new()]),
            (connector().disable_sni(), Vec::new()),
        ] {
            let connector = connector.build().unwrap();
            let mut server = ServerConnection::new(default_server()).unwrap();
            receive(&mut server, &flight(&mut connect(connector.config()))).unwrap();
            assert_eq!(server_names(&flight(&mut server)), acknowledged);
        }
    }

    #[test]
    fn another_name_after_a_retry_is_refused() {
        let client = client(&[X25519, secp384r1]);
        let mut server = ServerConnection::new(server(&[secp384r1])).unwrap();
        let first = hello(&client, Some(&list(&[b"localhost"])));
        assert_eq!(
            answer(&mut server, &first),
            Answer::Retry(u16::from(secp384r1))
        );
        let second = hello(&client, Some(&list(&[b"other.example"])));
        assert_eq!(
            receive(&mut server, &second),
            Err(PeerMisbehaved::ServerNameDifferedOnRetry.into())
        );
        assert_eq!(server.server_name(), Some("localhost"));
    }
}
