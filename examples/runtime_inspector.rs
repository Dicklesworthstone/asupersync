//! Runtime inspector: see which task holds up a running program.
//!
//! A snapshot lists the tasks, the regions, the obligations that nobody has
//! settled yet, and which task waits for which. Taking one runs no task. This
//! program takes one directly and reads another over HTTP. Run with
//! `cargo run --example runtime_inspector`.

use asupersync::channel::{mpsc, oneshot};
use asupersync::http::Client;
use asupersync::main;
use asupersync::observability::{
    InspectorObligation, InspectorProfile, InspectorSnapshot, TaskInspectorConfig,
};
use asupersync::record::ObligationState;
use asupersync::runtime::{Runtime, RuntimeState, yield_now};
use asupersync::types::TaskId;
use asupersync::web::debug::DebugServer;
use std::sync::Arc;

/// The obligation that `task` has taken on and not settled.
fn held_by(snapshot: &InspectorSnapshot, task: TaskId) -> Option<&InspectorObligation> {
    snapshot
        .obligations
        .iter()
        .find(|held| held.holder == task && held.state == ObligationState::Reserved)
}

#[main]
async fn main(cx: &asupersync::Cx) {
    let runtime = Runtime::current_handle().expect("a running runtime");
    let inspector = runtime
        .task_inspector(TaskInspectorConfig::default())
        .expect("the runtime is alive");
    // `Shareable` leaves out descriptions and source locations.
    let snapshot = || inspector.runtime_snapshot(InspectorProfile::Shareable);

    // This task reserves the only place in the channel and then waits for a
    // signal. Any other sender has to wait for it.
    let (jobs, mut inbox) = mpsc::channel::<&str>(1);
    let (go, mut signal) = oneshot::channel::<()>();
    let mut worker = cx
        .spawn(move |cx| async move {
            let place = jobs.reserve(&cx).await.expect("reserve a place");
            signal.recv(&cx).await.expect("the signal");
            place.send("job 1");
        })
        .expect("spawn the worker");

    let mut now = snapshot();
    while held_by(&now, worker.task_id()).is_none() {
        yield_now().await;
        now = snapshot();
    }
    let held = held_by(&now, worker.task_id()).expect("seen above");
    println!("directly: the worker holds a {}", held.kind);

    // The debug server listens on 127.0.0.1 and has no authentication. Its
    // dashboard needs a state of its own to show; `/inspector` and `/scheduler`
    // report on the running program.
    let mut server = DebugServer::new(0, Arc::new(|| RuntimeState::new().snapshot()))
        .with_runtime_inspector(runtime);
    server.start().expect("start the debug server");
    let address = server.local_addr().expect("the bound address");
    let response = Client::default_for_runtime(cx)
        .get(&format!("http://{address}/inspector"))
        .send(cx)
        .await
        .expect("read the snapshot over HTTP");
    assert_eq!(response.status, 200);
    let remote: InspectorSnapshot = response.json().expect("a snapshot in JSON");
    let same = held_by(&remote, worker.task_id()).expect("the same obligation");
    assert_eq!(same.id, held.id);
    println!("over HTTP: the worker holds a {}", same.kind);
    server.stop();

    go.send_blocking(()).expect("let the worker go on");
    let id = worker.task_id();
    worker.join(cx).await.expect("the worker ended");
    assert_eq!(inbox.recv(cx).await.expect("the job"), "job 1");
    while held_by(&snapshot(), id).is_some() {
        yield_now().await;
    }
    println!("after the send: it holds nothing");
}
