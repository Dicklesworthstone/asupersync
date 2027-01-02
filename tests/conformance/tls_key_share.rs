//! TLS 1.3 key shares (RFC 8446 Section 4.2.8) against the configurations that
//! `TlsAcceptor` and `TlsConnector` build.
//!
//! Every test runs a handshake in memory, or sends the server a ClientHello
//! whose extensions were changed on the way and reads its answer:
//!
//! 1. each group of the provider completes a handshake
//! 2. which group the server chooses when it has several in common with a client
//! 3. HelloRetryRequest: when it is sent, what follows it, and what ends it
//! 4. an empty list of key shares, and no `key_share` extension at all
//! 5. groups that the server does not know
//! 6. a resumed handshake has a key exchange of its own
//!
//! Resumption behind a HelloRetryRequest is in `tls_0rtt_replay_rfc8446.rs`.
//! A client that offers only `psk_ke` is not covered: rustls has no such client.

#[cfg(feature = "tls-ring")]
pub mod tls_key_share_tests {
    use asupersync::tls::{
        Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder, TlsConnectorBuilder,
        ring_crypto_provider,
    };
    use rustls::NamedGroup::{X25519, secp256r1, secp384r1, secp521r1};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::ServerName;
    use rustls::{
        ClientConfig, ClientConnection, ConnectionCommon, HandshakeKind, NamedGroup, ServerConfig,
        ServerConnection,
    };
    use std::sync::Arc;

    pub const CERT_PEM: &[u8] = include_bytes!("../fixtures/tls/server.crt");
    pub const KEY_PEM: &[u8] = include_bytes!("../fixtures/tls/server.key");

    const RECORD_ALERT: u8 = 21;
    const RECORD_HANDSHAKE: u8 = 22;
    const CLIENT_HELLO: u8 = 1;
    const SERVER_HELLO: u8 = 2;
    const SUPPORTED_GROUPS: u16 = 10;
    const PRE_SHARED_KEY: u16 = 41;
    const KEY_SHARE: u16 = 51;
    const ALERT_FATAL: u8 = 2;
    const HANDSHAKE_FAILURE: u8 = 40;
    pub const ILLEGAL_PARAMETER: u8 = 47;

    /// A group that no TLS library knows.
    const UNKNOWN_GROUP: u16 = 0x9999;

    /// The random of a HelloRetryRequest (RFC 8446 Section 4.1.3).
    const RETRY_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];

    /// The ring provider with exactly these groups, in this order.
    fn provider(groups: &[NamedGroup]) -> Arc<CryptoProvider> {
        let mut provider = ring_crypto_provider();
        let all = std::mem::take(&mut provider.kx_groups);
        for wanted in groups {
            let group = all.iter().find(|group| group.name() == *wanted);
            provider
                .kx_groups
                .push(*group.unwrap_or_else(|| panic!("ring has no {wanted:?}")));
        }
        Arc::new(provider)
    }

    pub fn acceptor() -> TlsAcceptorBuilder {
        TlsAcceptorBuilder::new(
            CertificateChain::from_pem(CERT_PEM).unwrap(),
            PrivateKey::from_pem(KEY_PEM).unwrap(),
        )
    }

    pub fn default_server() -> Arc<ServerConfig> {
        Arc::clone(acceptor().build().unwrap().config())
    }

    pub fn server(groups: &[NamedGroup]) -> Arc<ServerConfig> {
        let acceptor = acceptor().crypto_provider(provider(groups));
        Arc::clone(acceptor.build().unwrap().config())
    }

    /// A client that lists these groups and sends a key share for the first.
    pub fn client(groups: &[NamedGroup]) -> Arc<ClientConfig> {
        let connector = TlsConnectorBuilder::new()
            .add_root_certificates(Certificate::from_pem(CERT_PEM).unwrap())
            .crypto_provider(provider(groups));
        Arc::clone(connector.build().unwrap().config())
    }

    pub fn connect(config: &Arc<ClientConfig>) -> ClientConnection {
        let name = ServerName::try_from("localhost").unwrap();
        ClientConnection::new(Arc::clone(config), name).unwrap()
    }

    /// Everything that one side has to say.
    pub fn flight<D>(from: &mut ConnectionCommon<D>) -> Vec<u8> {
        let mut bytes = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut bytes).unwrap();
        }
        bytes
    }

    pub fn receive<D>(to: &mut ConnectionCommon<D>, mut bytes: &[u8]) -> Result<(), rustls::Error> {
        while !bytes.is_empty() {
            to.read_tls(&mut bytes).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }

    /// Completes a handshake and returns what both sides report about it.
    fn handshake(
        client: &Arc<ClientConfig>,
        server: &Arc<ServerConfig>,
    ) -> Result<(HandshakeKind, NamedGroup), rustls::Error> {
        let mut client = connect(client);
        let mut server = ServerConnection::new(Arc::clone(server)).unwrap();
        // Enough for a retry, and for the tickets that follow a handshake.
        for _ in 0..4 {
            receive(&mut server, &flight(&mut client))?;
            receive(&mut client, &flight(&mut server))?;
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let kind = server.handshake_kind().unwrap();
        let group = server.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(client.handshake_kind(), Some(kind));
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            group
        );
        Ok((kind, group))
    }

    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_be_bytes([bytes[at], bytes[at + 1]])
    }

    /// `bytes` behind their length in two bytes.
    pub fn with_length(bytes: &[u8]) -> Vec<u8> {
        let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
        [&length[..], bytes].concat()
    }

    /// Splits the ClientHello or ServerHello at the start of `record` into the
    /// bytes before its extensions, headers included, and the extensions.
    pub fn split_hello(record: &[u8]) -> (&[u8], Vec<(u16, Vec<u8>)>) {
        assert_eq!(record[0], RECORD_HANDSHAKE);
        let from_client = record[5] == CLIENT_HELLO;
        // The headers of the record and of the message, version and random.
        let mut at = 5 + 4 + 2 + 32;
        at += 1 + usize::from(record[at]); // session ID
        if from_client {
            at += 2 + usize::from(u16_at(record, at)); // cipher suites
            at += 1 + usize::from(record[at]); // compression methods
        } else {
            at += 2 + 1;
        }
        let head = &record[..at];
        let end = at + 2 + usize::from(u16_at(record, at));
        at += 2;
        let mut extensions = Vec::new();
        while at < end {
            let data = at + 4;
            let next = data + usize::from(u16_at(record, at + 2));
            extensions.push((u16_at(record, at), record[data..next].to_vec()));
            at = next;
        }
        (head, extensions)
    }

    /// The first ClientHello for `config` with other data in some extensions.
    /// An extension for which `edit` returns nothing is left out.
    pub fn edited_hello(
        config: &Arc<ClientConfig>,
        edit: impl Fn(u16, Vec<u8>) -> Option<Vec<u8>>,
    ) -> Vec<u8> {
        let record = flight(&mut connect(config));
        let (head, extensions) = split_hello(&record);
        let mut list = Vec::new();
        for (kind, data) in extensions {
            if let Some(data) = edit(kind, data) {
                list.extend(kind.to_be_bytes());
                list.extend(with_length(&data));
            }
        }
        let body = [&head[5 + 4..], &with_length(&list)].concat();
        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        let message = [&[CLIENT_HELLO][..], &length[1..], &body].concat();
        [&[RECORD_HANDSHAKE, 3, 1][..], &with_length(&message)].concat()
    }

    /// The first thing that a server says to a ClientHello.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Answer {
        /// A ServerHello with a key share for this group.
        Hello(u16),
        /// A HelloRetryRequest for this group.
        Retry(u16),
        /// A fatal alert.
        Alert(u8),
    }

    pub fn answer(server: &mut ServerConnection, hello: &[u8]) -> Answer {
        let result = receive(server, hello);
        let reply = flight(server);
        if reply[0] == RECORD_ALERT {
            assert!(result.is_err());
            assert_eq!(reply[5], ALERT_FATAL);
            return Answer::Alert(reply[6]);
        }
        result.unwrap();
        assert_eq!(reply[5], SERVER_HELLO);
        let (head, extensions) = split_hello(&reply);
        let share = extensions.iter().find(|(kind, _)| *kind == KEY_SHARE);
        let group = u16_at(&share.unwrap().1, 0);
        if head[11..43] == RETRY_RANDOM {
            Answer::Retry(group)
        } else {
            Answer::Hello(group)
        }
    }

    pub fn answer_of_default_server(hello: &[u8]) -> Answer {
        answer(&mut ServerConnection::new(default_server()).unwrap(), hello)
    }

    #[test]
    fn each_group_of_the_provider_completes_a_handshake() {
        let known = [X25519, secp256r1, secp384r1];
        for group in known {
            let agreed = Ok((HandshakeKind::Full, group));
            assert_eq!(handshake(&client(&[group]), &default_server()), agreed);
        }
        // The provider has no other group, secp521r1 for one.
        for group in ring_crypto_provider().kx_groups {
            assert!(known.contains(&group.name()), "{group:?} has no test");
        }
    }

    /// rustls ranks secp384r1 before X25519 and secp256r1 since 0.23.49. Below
    /// that, the client's order counts. If this test turns red, a new rustls
    /// has changed what our servers choose, and for which clients they ask for
    /// a second ClientHello (asupersync-bi2462.330).
    #[test]
    fn the_server_chooses_by_rank_and_then_by_the_clients_order() {
        for groups in [[X25519, secp256r1], [secp256r1, X25519]] {
            let agreed = Ok((HandshakeKind::Full, groups[0]));
            assert_eq!(handshake(&client(&groups), &default_server()), agreed);
        }
        for first in [X25519, secp256r1] {
            assert_eq!(
                handshake(&client(&[first, secp384r1]), &default_server()),
                Ok((HandshakeKind::FullWithHelloRetryRequest, secp384r1))
            );
        }
    }

    #[test]
    fn a_missing_share_for_a_common_group_is_asked_for() {
        for group in [X25519, secp256r1, secp384r1] {
            let other = if group == X25519 { secp256r1 } else { X25519 };
            assert_eq!(
                handshake(&client(&[other, group]), &server(&[group])),
                Ok((HandshakeKind::FullWithHelloRetryRequest, group))
            );
        }
    }

    #[test]
    fn no_common_group_ends_the_handshake() {
        assert!(handshake(&client(&[X25519]), &server(&[secp256r1])).is_err());

        // A client that has nothing but secp521r1.
        let group = u16::from(secp521r1).to_be_bytes();
        let hello = edited_hello(&client(&[X25519]), |kind, data| match kind {
            SUPPORTED_GROUPS => Some(with_length(&group)),
            KEY_SHARE => {
                let share = [&group[..], &with_length(&[4; 133])].concat();
                Some(with_length(&share))
            }
            _ => Some(data),
        });
        assert_eq!(
            answer_of_default_server(&hello),
            Answer::Alert(HANDSHAKE_FAILURE)
        );
    }

    #[test]
    fn a_second_hello_without_the_requested_share_is_refused() {
        let hello = edited_hello(&client(&[X25519, secp384r1]), |_, data| Some(data));
        let mut server = ServerConnection::new(server(&[secp384r1])).unwrap();
        assert_eq!(
            answer(&mut server, &hello),
            Answer::Retry(u16::from(secp384r1))
        );
        assert_eq!(
            answer(&mut server, &hello),
            Answer::Alert(ILLEGAL_PARAMETER)
        );
    }

    /// An empty list is how a client asks for a HelloRetryRequest.
    #[test]
    fn an_empty_list_of_shares_is_answered_with_a_retry() {
        let hello = edited_hello(&client(&[X25519]), |kind, data| match kind {
            KEY_SHARE => Some(with_length(&[])),
            _ => Some(data),
        });
        assert_eq!(
            answer_of_default_server(&hello),
            Answer::Retry(u16::from(X25519))
        );
    }

    /// RFC 8446 Section 9.2 asks for the alert `missing_extension` (109) here.
    /// rustls refuses the client too, but calls it `handshake_failure`.
    #[test]
    fn a_hello_without_the_key_share_extension_is_refused() {
        let hello = edited_hello(&client(&[X25519]), |kind, data| {
            (kind != KEY_SHARE).then_some(data)
        });
        assert_eq!(
            answer_of_default_server(&hello),
            Answer::Alert(HANDSHAKE_FAILURE)
        );
    }

    #[test]
    fn unknown_groups_are_passed_over() {
        let unknown = UNKNOWN_GROUP.to_be_bytes();
        let unknown_share = [&unknown[..], &with_length(&[7; 32])].concat();
        // The data of both extensions is one list behind its length.
        let config = client(&[X25519]);
        let hello = edited_hello(&config, |kind, data| match kind {
            SUPPORTED_GROUPS => Some(with_length(&[&unknown[..], &data[2..]].concat())),
            KEY_SHARE => Some(with_length(&[&unknown_share[..], &data[2..]].concat())),
            _ => Some(data),
        });
        assert_eq!(
            answer_of_default_server(&hello),
            Answer::Hello(u16::from(X25519))
        );

        // With a share for the unknown group alone, the known one is asked for.
        let hello = edited_hello(&config, |kind, data| match kind {
            SUPPORTED_GROUPS => Some(with_length(&[&unknown[..], &data[2..]].concat())),
            KEY_SHARE => Some(with_length(&unknown_share)),
            _ => Some(data),
        });
        assert_eq!(
            answer_of_default_server(&hello),
            Answer::Retry(u16::from(X25519))
        );
    }

    /// The ServerHello of a resumed handshake selects the ticket and carries a
    /// key share (`psk_dhe_ke`), so the secret of the ticket alone does not open it.
    #[test]
    fn a_resumed_handshake_exchanges_keys_as_well() {
        let (client, server) = (client(&[X25519]), default_server());
        let agreed = handshake(&client, &server);
        assert_eq!(agreed, Ok((HandshakeKind::Full, X25519)));

        let hello = flight(&mut connect(&client));
        let mut resumed = ServerConnection::new(Arc::clone(&server)).unwrap();
        receive(&mut resumed, &hello).unwrap();
        let reply = flight(&mut resumed);
        let kinds: Vec<_> = split_hello(&reply)
            .1
            .iter()
            .map(|(kind, _)| *kind)
            .collect();
        assert!(kinds.contains(&PRE_SHARED_KEY) && kinds.contains(&KEY_SHARE));

        let agreed = handshake(&client, &server);
        assert_eq!(agreed, Ok((HandshakeKind::Resumed, X25519)));
    }
}
