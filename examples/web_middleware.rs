//! Middleware around routes: timeout, panic boundary, compression, request log.
//!
//! `Router::layer` wraps the routes that the router has at that moment, so the
//! layer added last sees a request first and its response last. This program
//! gives its requests to the router directly; a server passes the same router
//! to a listener, as `production_service.rs` does. Run with
//! `cargo run --example web_middleware --features compression`.

use asupersync::runtime::Runtime;
use asupersync::time::sleep_cx;
use asupersync::web::extract::Request;
use asupersync::web::middleware::{
    CatchPanicLayer, CompressionLayer, RequestLogRecord, RequestTraceLayer, RequestTracePolicy,
    TimeoutLayer,
};
use asupersync::web::{AsyncCxFnHandler, FnHandler, Router, StatusCode, get};
use asupersync::{Budget, Cx, main};
use std::sync::Arc;
use std::time::Duration;

const LINE: &str = "All work and no play makes a long page.\n";

fn page() -> String {
    LINE.repeat(100)
}

fn bug() -> &'static str {
    panic!("a bug in this route")
}

async fn slow(cx: Cx) -> &'static str {
    match sleep_cx(&cx, Duration::from_secs(60)).await {
        Ok(()) => "a minute later",
        Err(_) => "stopped",
    }
}

fn routes() -> Router {
    let log = Arc::new(|request: &RequestLogRecord| {
        println!(
            "log: {} {} {} {}",
            request.method, request.path, request.status, request.severity
        );
    });
    Router::new()
        .route("/page", get(FnHandler::new(page)))
        .route("/bug", get(FnHandler::new(bug)))
        .route("/slow", get(AsyncCxFnHandler::new(slow)))
        // At most ten seconds, and less if the request itself has less left.
        .layer(TimeoutLayer::budget_aware(Duration::from_secs(10)))
        .layer(CatchPanicLayer::new())
        .layer(CompressionLayer::default())
        .layer(RequestTraceLayer::new(RequestTracePolicy::default()).with_record_sink(log))
        // Added after the layers, so none of them sees it.
        .route("/health", get(FnHandler::new(|| "ok")))
}

#[main]
async fn main(cx: &Cx) {
    let router = routes();

    let request = Request::new("GET", "/page").with_header("accept-encoding", "gzip");
    let response = router.handle_with_cx(cx, request).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.header_value("content-encoding"), Some("gzip"));
    assert!(response.body.len() < page().len());
    println!("/page came compressed");

    // The panic ends this request and nothing else.
    let response = router.handle_with_cx(cx, Request::new("GET", "/bug")).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    println!("/bug answered: {}", String::from_utf8_lossy(&response.body));

    // A request with 50 ms left does not get the ten seconds of the layer.
    let hurried = Runtime::current_handle()
        .expect("a running runtime")
        .request_cx_with_budget(Budget::INFINITE.with_timeout(cx.now(), Duration::from_millis(50)));
    let response = router
        .handle_with_cx(&hurried, Request::new("GET", "/slow"))
        .await;
    assert_eq!(response.status, StatusCode::GATEWAY_TIMEOUT);
    println!("/slow was cut off");

    let response = router
        .handle_with_cx(cx, Request::new("GET", "/health"))
        .await;
    assert_eq!(response.status, StatusCode::OK);
    println!("/health is not in the log");
}
