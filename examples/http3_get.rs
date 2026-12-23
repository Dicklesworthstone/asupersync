//! One HTTP/3 GET over native QUIC.
//!
//! ```text
//! cargo run --example http3_get --features http3,tls -- HOST PORT PATH ROOTS.pem
//! cargo run --example http3_get --features http3,tls -- www.example.com 443 / /etc/ssl/cert.pem
//! ```
//!
//! `ROOTS.pem` holds the certificates of the authorities to trust. The body
//! goes to standard output, status and headers to standard error.

use std::error::Error;
use std::io::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h3::{
    H3PseudoHeaders, H3RequestHead, NativeH3Client, NativeH3ClientConfig, NativeH3ClientResponse,
};
use asupersync::net::quic_core::{ConnectionId, TransportParameters};
use asupersync::net::quic_native::handshake_driver::{QuicHandshakeDriver, client_config};
use asupersync::net::quic_native::{
    NativeQuicConnectionConfig, NativeQuicUdpConnection, QuicUdpEndpoint, QuicUdpEndpointConfig,
};
use asupersync::time::timeout;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};

type BoxError = Box<dyn Error + Send + Sync>;

/// `GET path` from `host`, which listens at `address`.
pub async fn get(
    cx: &Cx,
    address: SocketAddr,
    host: &str,
    path: &str,
    roots: Vec<CertificateDer<'static>>,
) -> Result<NativeH3ClientResponse, BoxError> {
    let limits = NativeQuicConnectionConfig::default();
    let parameters = TransportParameters {
        initial_max_data: Some(limits.connection_recv_limit),
        initial_max_stream_data_bidi_local: Some(limits.recv_window),
        initial_max_stream_data_bidi_remote: Some(limits.recv_window),
        initial_max_stream_data_uni: Some(limits.recv_window),
        initial_max_streams_bidi: Some(limits.max_local_bidi),
        initial_max_streams_uni: Some(limits.max_local_uni),
        ..TransportParameters::default()
    };

    // A standard server compares the connection ID in the transport parameters
    // with the one in the packets (RFC 9000 section 7.3): the driver and
    // `connect` must get the same one.
    let mut random = [0; 16];
    cx.random_bytes(&mut random);
    let client_id = ConnectionId::new(&random[..8])?;
    let first_server_id = ConnectionId::new(&random[8..])?;
    let driver = QuicHandshakeDriver::client_for_connection_id(
        client_config(roots, vec![b"h3".to_vec()])?,
        ServerName::try_from(host.to_owned())?,
        parameters,
        client_id,
    )?;

    let local = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let endpoint =
        QuicUdpEndpoint::bind(cx, local.parse()?, QuicUdpEndpointConfig::default()).await?;
    let connection = timeout(
        cx.now(),
        Duration::from_secs(10),
        NativeQuicUdpConnection::connect(
            cx,
            endpoint,
            address,
            driver,
            first_server_id,
            client_id,
            limits,
            b"h3",
        ),
    )
    .await??;

    let authority = match address.port() {
        443 => host.to_owned(),
        port => format!("{host}:{port}"),
    };
    let request = H3RequestHead::new(
        H3PseudoHeaders {
            method: Some("GET".to_owned()),
            scheme: Some("https".to_owned()),
            authority: Some(authority),
            path: Some(path.to_owned()),
            ..H3PseudoHeaders::default()
        },
        Vec::new(),
    )?;
    let client = NativeH3Client::new(connection, NativeH3ClientConfig::default())?;
    Ok(client.execute(cx, request, Bytes::new()).await?)
}

#[asupersync::main]
async fn main(cx: &Cx) -> Result<(), BoxError> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [host, port, path, roots] = arguments.as_slice() else {
        return Err("usage: http3_get HOST PORT PATH ROOTS.pem".into());
    };
    let address = asupersync::net::lookup_one((host.clone(), port.parse::<u16>()?)).await?;
    let roots = CertificateDer::pem_file_iter(roots)?.collect::<Result<Vec<_>, _>>()?;
    let response = get(cx, address, host, path, roots).await?;
    eprintln!("HTTP/3 {}", response.head.status);
    for (name, value) in &response.head.headers {
        eprintln!("{name}: {value}");
    }
    std::io::stdout().write_all(&response.body)?;
    Ok(())
}
