//! Typed remote calls: run a named computation in another process.
//!
//! Without arguments this program is the worker: it serves `math.add` over
//! mutual TLS and starts itself a second time as the caller. The caller gets
//! the sum and the process ID of the worker. Run with
//! `cargo run --example typed_remote_add --features tls`.
//!
//! Both sides name the computation and its types in `Add`. The worker accepts
//! only peers whose certificate it was given, and only the computations it
//! granted to them.

// The service's nested futures exceed the compiler's default depth of 128.
#![recursion_limit = "256"]

use asupersync::process::Command;
use asupersync::remote::{
    NativeRemoteRoute, NativeRemoteRuntime, NodeId, RemoteCap, RemoteComputationClient,
    RemoteComputationClientConfig, RemoteComputationRegistry, RemoteComputationService,
    RemoteComputationServiceConfig, RemotePeerAdmissionPolicy, RemoteProtocolVersion,
    TypedRemoteComputation, TypedRemoteLimits, TypedRemoteOutcome, spawn_remote_typed,
};
use asupersync::runtime::Runtime;
use asupersync::tls::{
    Certificate, CertificateChain, CertificatePin, CertificatePinSet, ClientAuth, PrivateKey,
    RootCertStore, TlsAcceptor, TlsAcceptorBuilder, TlsConnector, TlsConnectorBuilder,
};
use asupersync::{Cx, main};
use std::net::SocketAddr;
use std::sync::Arc;

struct Add;

impl TypedRemoteComputation for Add {
    const NAME: &'static str = "math.add";
    type Input = (u64, u64);
    /// The sum, and the ID of the process that computed it.
    type Output = (u64, u32);
}

/// Both processes register the same computations. The caller never runs them;
/// their schema is part of its greeting, so a mismatch is refused.
fn computations() -> RemoteComputationRegistry {
    let mut registry = RemoteComputationRegistry::new();
    registry
        .register_typed_json::<Add, _, _>(
            TypedRemoteLimits::default(),
            |_, (left, right)| async move {
                match left.checked_add(right) {
                    Some(sum) => TypedRemoteOutcome::Success((sum, std::process::id())),
                    None => TypedRemoteOutcome::Failed("the sum does not fit".to_owned()),
                }
            },
        )
        .expect("register math.add");
    registry
}

/// One test certificate for both sides. Give every real node its own.
fn tls() -> (TlsAcceptor, TlsConnector, CertificatePinSet) {
    let pem = include_bytes!("../tests/fixtures/tls/server.crt");
    let certificate = Certificate::from_pem(pem)
        .expect("read the certificate")
        .remove(0);
    let chain = CertificateChain::from_pem(pem).expect("read the certificate chain");
    let key = PrivateKey::from_pem(include_bytes!("../tests/fixtures/tls/server.key"))
        .expect("read the private key");
    let mut roots = RootCertStore::empty();
    roots.add(&certificate).expect("trust the certificate");
    let pins = CertificatePinSet::new()
        .with_pin(CertificatePin::compute_spki_sha256(&certificate).expect("pin the certificate"));
    let acceptor = TlsAcceptorBuilder::new(chain.clone(), key.clone())
        .client_auth(ClientAuth::Required(roots))
        .build()
        .expect("build the acceptor");
    let connector = TlsConnectorBuilder::new()
        .add_root_certificate(&certificate)
        .identity(chain, key)
        .with_certificate_pins(pins.clone())
        .build()
        .expect("build the connector");
    (acceptor, connector, pins)
}

fn policy(computations: &RemoteComputationRegistry) -> RemotePeerAdmissionPolicy {
    RemotePeerAdmissionPolicy::new(
        RemoteProtocolVersion::V3,
        computations.schema_registry().clone(),
    )
}

/// The worker process.
async fn serve(cx: &Cx) {
    let (acceptor, _, pins) = tls();
    let computations = computations();
    let mut policy = policy(&computations);
    policy
        .grant_tls_peer(NodeId::new("caller"), pins, [Add::NAME])
        .expect("grant math.add to the caller");
    let service = RemoteComputationService::bind(
        "127.0.0.1:0",
        acceptor,
        policy,
        computations,
        RemoteComputationServiceConfig::new(),
    )
    .await
    .expect("bind the service");
    let address = service.local_addr().expect("the bound address");
    let operator = service.handle();
    let mut serving = cx
        .spawn(move |cx| async move { service.run(&cx).await })
        .expect("spawn the service");

    let program = std::env::current_exe().expect("the path of this program");
    let caller = Command::new(program)
        .arg(address.to_string())
        .output_async(cx)
        .await
        .expect("run the caller");
    print!("{}", String::from_utf8_lossy(&caller.stdout));
    assert!(
        caller.status.success(),
        "the caller failed: {}",
        String::from_utf8_lossy(&caller.stderr)
    );

    // Accept nothing new, let running calls finish, then end the service task.
    let _ = operator.begin_drain();
    let served = serving.join(cx).await.expect("the service task ended");
    served.expect("the service drained");
    println!("worker: drained");
}

/// The caller process.
async fn call(cx: &Cx, worker: SocketAddr) {
    let (_, connector, _) = tls();
    let route = NativeRemoteRoute::new(
        NodeId::new("worker"),
        policy(&computations()).hello_for(NodeId::new("caller")),
        RemoteComputationClient::new(
            worker,
            "localhost",
            connector,
            RemoteComputationClientConfig::new(),
        )
        .expect("configure the client"),
    );
    let runtime = Arc::new(
        NativeRemoteRuntime::new(
            Runtime::current_handle().expect("a running runtime"),
            NodeId::new("caller"),
            [route],
        )
        .expect("configure the remote runtime"),
    );
    // Only code that is given this context can start work on other nodes.
    let remote = cx.clone().with_remote_cap(
        RemoteCap::new()
            .with_local_node(NodeId::new("caller"))
            .with_runtime(runtime.clone()),
    );

    for input in [(20, 22), (u64::MAX, 1)] {
        let mut handle = spawn_remote_typed::<Add>(
            &remote,
            NodeId::new("worker"),
            &input,
            TypedRemoteLimits::default(),
        )
        .expect("start the call");
        // The outer result is the transport's, the inner one the computation's.
        let answer = handle.join(cx).await.expect("an answer from the worker");
        match answer {
            TypedRemoteOutcome::Success((sum, process)) => {
                assert_ne!(process, std::process::id(), "computed in the other process");
                println!("caller: {} + {} = {sum}", input.0, input.1);
            }
            TypedRemoteOutcome::Failed(message) => {
                println!("caller: {} + {}: {message}", input.0, input.1);
            }
            TypedRemoteOutcome::Cancelled(reason) => {
                println!("caller: cancelled at the worker: {reason:?}");
            }
            TypedRemoteOutcome::Panicked(message) => {
                println!("caller: the computation panicked: {message}");
            }
        }
    }
    assert!(runtime.close(cx).await, "no call was cut off");
}

#[main]
async fn main(cx: &Cx) {
    match std::env::args().nth(1) {
        None => serve(cx).await,
        Some(worker) => call(cx, worker.parse().expect("the worker's address")).await,
    }
}
