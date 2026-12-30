use asupersync::types::{
    WASM_ABI_MAJOR_VERSION, WASM_ABI_MINOR_VERSION, WASM_ABI_SIGNATURE_FINGERPRINT_V1,
    WasmAbiErrorCode, WasmAbiFailure, WasmAbiOutcomeEnvelope, WasmAbiValue, WasmAbiVersion,
    WasmFetchRequest, WasmHandleKind, WasmHandleRef, WasmScopeEnterRequest, WasmTaskCancelRequest,
    WasmTaskSpawnRequest,
};
use asupersync_browser_core::types::{
    BROWSER_OPERATOR_SNAPSHOT_SCHEMA_VERSION, BrowserOperatorConsoleSnapshot,
    BrowserOperatorCountSummary, BrowserOperatorSnapshotKind,
};
use asupersync_browser_core::{
    abi_fingerprint, abi_version, browser_operator_snapshot, dispatcher_diagnostics_for_tests,
    fetch_request, reset_dispatcher_for_tests, runtime_close, runtime_create, scope_close,
    scope_enter, task_cancel, task_join, task_spawn, websocket_cancel, websocket_close,
    websocket_open, websocket_recv, websocket_send,
};

fn parse_json<T: serde::de::DeserializeOwned>(raw: &str) -> T {
    serde_json::from_str(raw).expect("valid JSON payload")
}

fn to_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("serialize JSON")
}

#[cfg(target_arch = "wasm32")]
fn error_message(err: wasm_bindgen::JsValue) -> String {
    err.as_string().unwrap_or_else(|| format!("{err:?}"))
}

#[cfg(not(target_arch = "wasm32"))]
const fn error_message(err: String) -> String {
    err
}

fn incompatible_consumer_version_json() -> String {
    to_json(&WasmAbiVersion {
        major: WASM_ABI_MAJOR_VERSION + 1,
        minor: WASM_ABI_MINOR_VERSION,
    })
}

fn backward_compatible_consumer_version_json() -> String {
    to_json(&WasmAbiVersion {
        major: WASM_ABI_MAJOR_VERSION,
        minor: WASM_ABI_MINOR_VERSION + 1,
    })
}

fn runtime_create_request_json(
    consumer_version_json: Option<&str>,
    allow_example_fetch: bool,
) -> String {
    let consumer_version = consumer_version_json.map(parse_json::<WasmAbiVersion>);
    let fetch_authority = if allow_example_fetch {
        serde_json::json!({
            "allowedOrigins": ["https://example.com"],
            "allowedMethods": ["GET"],
            "allowCredentials": false,
            "maxHeaderCount": 0
        })
    } else {
        serde_json::json!({})
    };
    serde_json::json!({
        "consumerVersion": consumer_version,
        "fetchAuthority": fetch_authority
    })
    .to_string()
}

/// A runtime that may open sockets to example.com, and one scope of it.
fn websocket_scope(label: &str, web_socket_authority: serde_json::Value) -> (String, String) {
    let request =
        serde_json::Value::from_iter([("webSocketAuthority", web_socket_authority)]).to_string();
    let runtime_json = runtime_create(Some(request)).expect("runtime_create succeeds");
    let scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: parse_json(&runtime_json),
            label: Some(label.to_string()),
        }),
        None,
    )
    .expect("scope_enter succeeds");
    (runtime_json, scope_json)
}

#[test]
fn runtime_create_and_close_round_trip() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(None).expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    assert_eq!(runtime.kind, WasmHandleKind::Runtime);

    let close_json = runtime_close(runtime_json.clone(), None).expect("runtime_close succeeds");
    let close: WasmAbiOutcomeEnvelope = parse_json(&close_json);
    assert!(matches!(
        close,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let err = runtime_close(runtime_json, None).expect_err("double close must fail");
    let msg = error_message(err);
    if let Ok(failure) = serde_json::from_str::<WasmAbiFailure>(&msg) {
        assert_eq!(failure.code, WasmAbiErrorCode::InvalidHandle);
    } else {
        assert!(
            msg.contains("invalid handle") || msg.contains("released") || msg.contains("handle")
        );
    }
}

#[test]
fn browser_operator_snapshot_export_projects_live_dispatcher_diagnostics() {
    reset_dispatcher_for_tests();

    let empty_json = browser_operator_snapshot().expect("empty snapshot succeeds");
    let empty: BrowserOperatorConsoleSnapshot = parse_json(&empty_json);
    assert_eq!(
        empty.schema_version,
        BROWSER_OPERATOR_SNAPSHOT_SCHEMA_VERSION
    );
    assert_eq!(empty.kind, BrowserOperatorSnapshotKind::EmptyRuntime);
    assert_eq!(empty.runtime.logical_tick, 0);
    assert_eq!(empty.regions.total, 1);
    assert_eq!(empty.tasks.total, 0);
    assert!(empty.has_fail_closed_native_omissions());

    let runtime_json = runtime_create(None).expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    let scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: runtime,
            label: Some("operator-snapshot".to_string()),
        }),
        None,
    )
    .expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);
    let task_json = task_spawn(
        to_json(&WasmTaskSpawnRequest {
            scope,
            label: Some("snapshot-worker".to_string()),
            cancel_kind: Some("operator".to_string()),
        }),
        None,
    )
    .expect("task_spawn succeeds");

    let live_json = browser_operator_snapshot().expect("live snapshot succeeds");
    let live: BrowserOperatorConsoleSnapshot = parse_json(&live_json);
    assert_eq!(live.kind, BrowserOperatorSnapshotKind::LoadedRuntime);
    assert_eq!(live.runtime.logical_tick, 3);
    assert_eq!(live.regions.total, 2);
    assert_eq!(live.tasks.total, 1);
    assert!(live.proof_status.proof_fresh);
    assert_eq!(
        live.proof_status.proof_lane.as_deref(),
        Some("browser_operator_snapshot_live_dispatcher")
    );
    assert!(live.has_fail_closed_native_omissions());

    let join_input = WasmAbiOutcomeEnvelope::Ok {
        value: WasmAbiValue::String("done".to_string()),
    };
    task_join(task_json, to_json(&join_input), None).expect("task_join succeeds");
    scope_close(scope_json, None).expect("scope_close succeeds");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");

    let closed_json = browser_operator_snapshot().expect("closed snapshot succeeds");
    let closed: BrowserOperatorConsoleSnapshot = parse_json(&closed_json);
    assert_eq!(closed.kind, BrowserOperatorSnapshotKind::EmptyRuntime);
    assert_eq!(closed.runtime.logical_tick, 6);
    assert_eq!(closed.tasks.total, 0);
}

#[test]
fn cancelled_work_is_visible_until_it_has_been_drained() {
    reset_dispatcher_for_tests();
    let task_counts = || {
        let snapshot = browser_operator_snapshot().expect("snapshot succeeds");
        parse_json::<BrowserOperatorConsoleSnapshot>(&snapshot).tasks
    };
    let cancel = |handle: &WasmHandleRef| {
        task_cancel(
            to_json(&WasmTaskCancelRequest {
                task: *handle,
                kind: "user".to_string(),
                message: None,
            }),
            None,
        )
    };

    let runtime_json = runtime_create(Some(runtime_create_request_json(None, true)))
        .expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    let spawn = || {
        task_spawn(
            to_json(&WasmTaskSpawnRequest {
                scope: runtime,
                label: None,
                cancel_kind: None,
            }),
            None,
        )
        .expect("task_spawn succeeds")
    };
    let (cancelled, untouched) = (spawn(), spawn());
    let fetch_json = fetch_request(
        to_json(&WasmFetchRequest {
            scope: runtime,
            url: "https://example.com/data".to_string(),
            method: "GET".to_string(),
            credentials: false,
            body: None,
        }),
        None,
    )
    .expect("fetch_request succeeds");
    let WasmAbiOutcomeEnvelope::Ok {
        value: WasmAbiValue::Handle(fetch),
    } = parse_json(&fetch_json)
    else {
        panic!("expected a fetch handle, got {fetch_json}");
    };
    assert_eq!(task_counts(), BrowserOperatorCountSummary::new(2, 2, 0, 0));

    // A cancelled fetch is not a cancelled task, and it can be cancelled only once.
    cancel(&fetch).expect("a running fetch can be cancelled");
    cancel(&fetch).expect_err("the fetch is already being cancelled");
    assert_eq!(task_counts(), BrowserOperatorCountSummary::new(2, 2, 0, 0));

    cancel(&parse_json(&cancelled)).expect("a running task can be cancelled");
    assert_eq!(task_counts(), BrowserOperatorCountSummary::new(2, 1, 1, 1));

    let done = to_json(&WasmAbiOutcomeEnvelope::Ok {
        value: WasmAbiValue::Unit,
    });
    task_join(cancelled, done.clone(), None).expect("the cancelled task ends");
    assert_eq!(task_counts(), BrowserOperatorCountSummary::new(1, 1, 0, 0));
    task_join(untouched, done, None).expect("the other task ends");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");
    assert!(dispatcher_diagnostics_for_tests().is_clean());
}

#[test]
fn scope_task_cancel_and_join_surface() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(None).expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);

    let scope_req = WasmScopeEnterRequest {
        parent: runtime,
        label: Some("integration".to_string()),
    };
    let scope_json = scope_enter(to_json(&scope_req), None).expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);
    assert_eq!(scope.kind, WasmHandleKind::Region);

    let spawn_req = WasmTaskSpawnRequest {
        scope,
        label: Some("worker".to_string()),
        cancel_kind: Some("user".to_string()),
    };
    let task_json = task_spawn(to_json(&spawn_req), None).expect("task_spawn succeeds");
    let task: WasmHandleRef = parse_json(&task_json);
    assert_eq!(task.kind, WasmHandleKind::Task);

    let cancel_req = WasmTaskCancelRequest {
        task,
        kind: "user".to_string(),
        message: Some("stop".to_string()),
    };
    let cancel_outcome_json =
        task_cancel(to_json(&cancel_req), None).expect("task_cancel succeeds");
    let cancel_outcome: WasmAbiOutcomeEnvelope = parse_json(&cancel_outcome_json);
    assert!(matches!(
        cancel_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let join_input = WasmAbiOutcomeEnvelope::Ok {
        value: WasmAbiValue::String("done".to_string()),
    };
    let join_json = task_join(task_json, to_json(&join_input), None).expect("task_join succeeds");
    let join: WasmAbiOutcomeEnvelope = parse_json(&join_json);
    assert_eq!(join, join_input);

    let scope_close_json = scope_close(scope_json, None).expect("scope_close succeeds");
    let scope_close_outcome: WasmAbiOutcomeEnvelope = parse_json(&scope_close_json);
    assert!(matches!(
        scope_close_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let rt_close_json = runtime_close(runtime_json, None).expect("runtime close succeeds");
    let rt_close: WasmAbiOutcomeEnvelope = parse_json(&rt_close_json);
    assert!(matches!(
        rt_close,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));
}

#[test]
fn fetch_request_surface_and_validation() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(Some(runtime_create_request_json(None, true)))
        .expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);

    let scope_req = WasmScopeEnterRequest {
        parent: runtime,
        label: None,
    };
    let scope_json = scope_enter(to_json(&scope_req), None).expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);

    let request = WasmFetchRequest {
        scope,
        url: "https://example.com/data".to_string(),
        method: "GET".to_string(),
        credentials: false,
        body: None,
    };
    let fetch_json = fetch_request(to_json(&request), None).expect("fetch_request succeeds");
    let fetch_outcome: WasmAbiOutcomeEnvelope = parse_json(&fetch_json);
    let fetch = match fetch_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected fetch_request to return handle outcome, got {other:?}"),
    };
    assert_eq!(fetch.kind, WasmHandleKind::FetchRequest);

    let bad_request = WasmFetchRequest {
        scope,
        url: String::new(),
        method: "GET".to_string(),
        credentials: false,
        body: None,
    };
    let err = fetch_request(to_json(&bad_request), None).expect_err("empty URL must fail");
    let msg = error_message(err);
    assert!(msg.contains("must not be empty"));

    let bad_method = WasmFetchRequest {
        scope,
        url: "https://example.com/data".to_string(),
        method: "TRACE".to_string(),
        credentials: false,
        body: None,
    };
    let err = fetch_request(to_json(&bad_method), None).expect_err("unsupported method must fail");
    let err = error_message(err);
    assert!(err.contains("unsupported fetch method"));

    let body_on_get = WasmFetchRequest {
        scope,
        url: "https://example.com/data".to_string(),
        method: "GET".to_string(),
        credentials: false,
        body: Some(vec![1, 2, 3]),
    };
    let err = fetch_request(to_json(&body_on_get), None).expect_err("GET body must be rejected");
    let err = error_message(err);
    assert!(err.contains("does not permit a request body"));
}

#[test]
fn fetch_request_without_runtime_authority_fails_before_handle_allocation() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(None).expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    let scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: runtime,
            label: Some("default-deny".to_string()),
        }),
        None,
    )
    .expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);
    let live_before = dispatcher_diagnostics_for_tests()
        .memory_report
        .live_handles;

    let denied = fetch_request(
        to_json(&WasmFetchRequest {
            scope,
            url: "https://evil.example/collect".to_string(),
            method: "POST".to_string(),
            credentials: false,
            body: Some(vec![1, 2, 3]),
        }),
        None,
    )
    .expect_err("default runtime authority must deny fetch");
    let failure: WasmAbiFailure = parse_json(&error_message(denied));
    assert_eq!(failure.code, WasmAbiErrorCode::CapabilityDenied);
    assert_eq!(
        dispatcher_diagnostics_for_tests()
            .memory_report
            .live_handles,
        live_before,
        "denied fetch must not allocate a handle"
    );

    runtime_close(runtime_json, None).expect("runtime_close succeeds");
}

#[test]
fn abi_metadata_exports_match_runtime_constants() {
    let version_json = abi_version().expect("abi_version succeeds");
    let version: WasmAbiVersion = parse_json(&version_json);

    assert_eq!(version.major, WASM_ABI_MAJOR_VERSION);
    assert_eq!(version.minor, WASM_ABI_MINOR_VERSION);
    assert_eq!(abi_fingerprint(), WASM_ABI_SIGNATURE_FINGERPRINT_V1);
}

#[test]
fn runtime_create_rejects_incompatible_consumer_version_at_adapter_boundary() {
    reset_dispatcher_for_tests();

    let incompatible_version = incompatible_consumer_version_json();
    let err = runtime_create(Some(runtime_create_request_json(
        Some(&incompatible_version),
        false,
    )))
    .expect_err("incompatible consumer version must fail");
    let err = error_message(err);
    let failure: WasmAbiFailure = parse_json(&err);
    assert_eq!(failure.code, WasmAbiErrorCode::CompatibilityRejected);
    assert!(failure.message.contains("ABI incompatible"));

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "compatibility rejection should not leak boundary state: {diagnostics:?}"
    );
}

#[test]
fn adapter_boundary_accepts_backward_compatible_consumer_minor() {
    reset_dispatcher_for_tests();

    let consumer_version_json = backward_compatible_consumer_version_json();
    let runtime_json = runtime_create(Some(runtime_create_request_json(
        Some(&consumer_version_json),
        true,
    )))
    .expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);

    let scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: runtime,
            label: Some("compat".to_string()),
        }),
        Some(consumer_version_json.clone()),
    )
    .expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);
    assert_eq!(scope.kind, WasmHandleKind::Region);

    let fetch_json = fetch_request(
        to_json(&WasmFetchRequest {
            scope,
            url: "https://example.com/compat".to_string(),
            method: "GET".to_string(),
            credentials: false,
            body: None,
        }),
        Some(consumer_version_json.clone()),
    )
    .expect("fetch_request succeeds");
    let fetch_outcome: WasmAbiOutcomeEnvelope = parse_json(&fetch_json);
    assert!(matches!(
        fetch_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(_)
        }
    ));

    let scope_close_json =
        scope_close(scope_json, Some(consumer_version_json.clone())).expect("scope_close succeeds");
    let scope_close_outcome: WasmAbiOutcomeEnvelope = parse_json(&scope_close_json);
    assert!(matches!(
        scope_close_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let runtime_close_json =
        runtime_close(runtime_json, Some(consumer_version_json)).expect("runtime_close succeeds");
    let runtime_close_outcome: WasmAbiOutcomeEnvelope = parse_json(&runtime_close_json);
    assert!(matches!(
        runtime_close_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "backward-compatible adapter flow should remain clean: {diagnostics:?}"
    );
}

#[test]
fn websocket_bridge_round_trip_and_cancel_surface() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws",
        serde_json::json!({
            "allowedOrigins": ["wss://example.com"],
            "allowedProtocols": ["chat.v1"]
        }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    let open_json = websocket_open(
        serde_json::json!({
            "scope": scope,
            "url": "wss://example.com/socket",
            "protocols": ["chat.v1"]
        })
        .to_string(),
        None,
    )
    .expect("websocket_open succeeds");
    let open_outcome: WasmAbiOutcomeEnvelope = parse_json(&open_json);
    let socket = match open_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected websocket_open handle outcome, got {other:?}"),
    };

    let send_json = websocket_send(
        serde_json::json!({
            "socket": socket,
            "value": {"kind": "string", "value": "hello"}
        })
        .to_string(),
        None,
    )
    .expect("websocket_send succeeds");
    let send_outcome: WasmAbiOutcomeEnvelope = parse_json(&send_json);
    assert!(matches!(
        send_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let recv_json = websocket_recv(serde_json::json!({"socket": socket}).to_string(), None)
        .expect("websocket_recv succeeds");
    let recv_outcome: WasmAbiOutcomeEnvelope = parse_json(&recv_json);
    assert!(matches!(
        recv_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::String(ref text)
        } if text == "hello"
    ));

    let cancel_json = websocket_cancel(
        serde_json::json!({
            "socket": socket,
            "kind": "user",
            "message": "stop"
        })
        .to_string(),
        None,
    )
    .expect("websocket_cancel succeeds");
    let cancel_outcome: WasmAbiOutcomeEnvelope = parse_json(&cancel_json);
    assert!(matches!(
        cancel_outcome,
        WasmAbiOutcomeEnvelope::Cancelled { .. }
    ));

    let scope_close_json = scope_close(scope_json, None).expect("scope_close succeeds");
    let scope_close_outcome: WasmAbiOutcomeEnvelope = parse_json(&scope_close_json);
    assert!(matches!(
        scope_close_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let rt_close_json = runtime_close(runtime_json, None).expect("runtime_close succeeds");
    let rt_close: WasmAbiOutcomeEnvelope = parse_json(&rt_close_json);
    assert!(matches!(
        rt_close,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));
}

#[test]
fn websocket_bridge_close_and_validation_surface() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-close",
        serde_json::json!({ "allowedOrigins": ["wss://example.com"] }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    let open_json = websocket_open(
        serde_json::json!({
            "scope": scope,
            "url": "wss://example.com/socket"
        })
        .to_string(),
        None,
    )
    .expect("websocket_open succeeds");
    let open_outcome: WasmAbiOutcomeEnvelope = parse_json(&open_json);
    let socket = match open_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected websocket_open handle outcome, got {other:?}"),
    };

    let close_json = websocket_close(
        serde_json::json!({
            "socket": socket,
            "reason": "test complete"
        })
        .to_string(),
        None,
    )
    .expect("websocket_close succeeds");
    let close_outcome: WasmAbiOutcomeEnvelope = parse_json(&close_json);
    assert!(matches!(
        close_outcome,
        WasmAbiOutcomeEnvelope::Cancelled { .. }
    ));

    let err = websocket_open(
        serde_json::json!({
            "scope": scope,
            "url": "https://example.com/socket"
        })
        .to_string(),
        None,
    )
    .expect_err("non-websocket scheme must fail");
    let err = error_message(err);
    assert!(err.contains("must start with ws:// or wss://"));

    let scope_close_json = scope_close(scope_json, None).expect("scope_close succeeds");
    let scope_close_outcome: WasmAbiOutcomeEnvelope = parse_json(&scope_close_json);
    assert!(matches!(
        scope_close_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let rt_close_json = runtime_close(runtime_json, None).expect("runtime_close succeeds");
    let rt_close: WasmAbiOutcomeEnvelope = parse_json(&rt_close_json);
    assert!(matches!(
        rt_close,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));
}

#[test]
fn websocket_close_failure_preserves_host_state_for_retry() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-close-retry",
        serde_json::json!({ "allowedOrigins": ["wss://example.com"] }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    let open_json = websocket_open(
        serde_json::json!({
            "scope": scope,
            "url": "wss://example.com/retry-close"
        })
        .to_string(),
        None,
    )
    .expect("websocket_open succeeds");
    let open_outcome: WasmAbiOutcomeEnvelope = parse_json(&open_json);
    let socket = match open_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected websocket_open handle outcome, got {other:?}"),
    };

    let err = websocket_close(
        serde_json::json!({
            "socket": socket,
            "reason": "x".repeat(124)
        })
        .to_string(),
        None,
    )
    .expect_err("oversized close reason must fail");
    let err = error_message(err);
    assert!(err.contains("exceeds 123 bytes"), "got: {err}");

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert_eq!(diagnostics.memory_report.live_handles, 3);

    websocket_send(
        serde_json::json!({
            "socket": socket,
            "value": {"kind": "string", "value": "still-live"}
        })
        .to_string(),
        None,
    )
    .expect("send after failed close preserves websocket state");
    let recv_json = websocket_recv(serde_json::json!({"socket": socket}).to_string(), None)
        .expect("recv after failed close succeeds");
    let recv_outcome: WasmAbiOutcomeEnvelope = parse_json(&recv_json);
    assert!(matches!(
        recv_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::String(ref text)
        } if text == "still-live"
    ));

    let close_json = websocket_close(serde_json::json!({"socket": socket}).to_string(), None)
        .expect("retry close succeeds");
    let close_outcome: WasmAbiOutcomeEnvelope = parse_json(&close_json);
    assert!(matches!(
        close_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    scope_close(scope_json, None).expect("scope_close succeeds");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "expected clean diagnostics: {diagnostics:?}"
    );
}

#[test]
fn websocket_cancel_failure_preserves_host_state_for_cleanup() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-cancel-retry",
        serde_json::json!({ "allowedOrigins": ["wss://example.com"] }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    let open_json = websocket_open(
        serde_json::json!({
            "scope": scope,
            "url": "wss://example.com/retry-cancel"
        })
        .to_string(),
        None,
    )
    .expect("websocket_open succeeds");
    let open_outcome: WasmAbiOutcomeEnvelope = parse_json(&open_json);
    let socket = match open_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected websocket_open handle outcome, got {other:?}"),
    };

    let err = websocket_cancel(
        serde_json::json!({
            "socket": socket,
            "kind": "user",
            "message": "x".repeat(124)
        })
        .to_string(),
        None,
    )
    .expect_err("oversized cancel message must fail");
    let err = error_message(err);
    assert!(err.contains("exceeds 123 bytes"), "got: {err}");

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert_eq!(diagnostics.memory_report.live_handles, 3);

    let close_json = websocket_close(
        serde_json::json!({
            "socket": socket,
            "reason": "cleanup"
        })
        .to_string(),
        None,
    )
    .expect("close after failed cancel succeeds");
    let close_outcome: WasmAbiOutcomeEnvelope = parse_json(&close_json);
    assert!(matches!(
        close_outcome,
        WasmAbiOutcomeEnvelope::Cancelled { .. }
    ));

    scope_close(scope_json, None).expect("scope_close succeeds");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "expected clean diagnostics: {diagnostics:?}"
    );
}

/// A server that sends faster than the page reads filled the memory without any limit
/// (asupersync-bi2462.216). The host socket of these tests receives what it sends.
#[test]
fn websocket_flood_ends_with_a_typed_failure_and_a_closed_socket() {
    const MAX_MESSAGES: usize = 4096;
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-flood",
        serde_json::json!({ "allowedOrigins": ["wss://example.com"] }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);
    let open_json = websocket_open(
        serde_json::json!({"scope": scope, "url": "wss://example.com/flood"}).to_string(),
        None,
    )
    .expect("websocket_open succeeds");
    let socket = match parse_json::<WasmAbiOutcomeEnvelope>(&open_json) {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected handle, got {other:?}"),
    };
    let send = |text: &str| {
        websocket_send(
            serde_json::json!({"socket": socket, "value": {"kind": "string", "value": text}})
                .to_string(),
            None,
        )
    };
    let recv = || -> WasmAbiOutcomeEnvelope {
        let outcome = websocket_recv(serde_json::json!({"socket": socket}).to_string(), None);
        parse_json(&outcome.expect("websocket_recv succeeds"))
    };

    // One message more than the inbox holds.
    for index in 0..=MAX_MESSAGES {
        send(&index.to_string()).expect("the socket is open until the inbox overflows");
    }
    let late = error_message(send("late").expect_err("an overflow closes the socket"));
    assert!(late.contains("already closed"), "got: {late}");

    // Nothing is lost in silence: every message that fitted, then the failure.
    for index in 0..MAX_MESSAGES {
        match recv() {
            WasmAbiOutcomeEnvelope::Ok {
                value: WasmAbiValue::String(text),
            } => assert_eq!(text, index.to_string()),
            other => panic!("message {index} was lost, got {other:?}"),
        }
    }
    match recv() {
        WasmAbiOutcomeEnvelope::Err { failure } => {
            assert_eq!(failure.code, WasmAbiErrorCode::InternalFailure);
            assert!(
                failure.message.contains("receive buffer limit exceeded"),
                "got: {}",
                failure.message
            );
        }
        other => panic!("the reader was not told about the overflow, got {other:?}"),
    }
    assert!(matches!(
        recv(),
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    websocket_close(serde_json::json!({"socket": socket}).to_string(), None)
        .expect("an overflowed socket can be released");
    scope_close(scope_json, None).expect("scope_close succeeds");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");
    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "expected clean diagnostics: {diagnostics:?}"
    );
}

#[test]
fn websocket_binary_message_round_trip() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-binary",
        serde_json::json!({ "allowedOrigins": ["wss://example.com"] }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    let open_json = websocket_open(
        serde_json::json!({
            "scope": scope,
            "url": "wss://example.com/binary"
        })
        .to_string(),
        None,
    )
    .expect("websocket_open succeeds");
    let open_outcome: WasmAbiOutcomeEnvelope = parse_json(&open_json);
    let socket = match open_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected handle, got {other:?}"),
    };

    // Send binary message
    let send_json = websocket_send(
        serde_json::json!({
            "socket": socket,
            "value": {"kind": "bytes", "value": [72, 101, 108, 108, 111]}
        })
        .to_string(),
        None,
    )
    .expect("websocket_send binary succeeds");
    let send_outcome: WasmAbiOutcomeEnvelope = parse_json(&send_json);
    assert!(matches!(
        send_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    // Recv the binary message (host adapter echoes to inbox)
    let recv_json = websocket_recv(serde_json::json!({"socket": socket}).to_string(), None)
        .expect("websocket_recv succeeds");
    let recv_outcome: WasmAbiOutcomeEnvelope = parse_json(&recv_json);
    assert!(matches!(
        recv_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Bytes(ref data)
        } if data == &[72, 101, 108, 108, 111]
    ));

    // Close and teardown
    websocket_close(serde_json::json!({"socket": socket}).to_string(), None)
        .expect("websocket_close succeeds");
    scope_close(scope_json, None).expect("scope_close succeeds");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");
}

#[test]
fn websocket_recv_empty_returns_idle() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-idle",
        serde_json::json!({
            "allowedOrigins": ["ws://example.com"],
            "allowInsecure": true
        }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    let open_json = websocket_open(
        serde_json::json!({
            "scope": scope,
            "url": "ws://example.com/idle"
        })
        .to_string(),
        None,
    )
    .expect("websocket_open succeeds");
    let open_outcome: WasmAbiOutcomeEnvelope = parse_json(&open_json);
    let socket = match open_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected handle, got {other:?}"),
    };

    // Recv from empty queue returns idle (Unit)
    let recv_json = websocket_recv(serde_json::json!({"socket": socket}).to_string(), None)
        .expect("websocket_recv succeeds");
    let recv_outcome: WasmAbiOutcomeEnvelope = parse_json(&recv_json);
    assert!(
        matches!(
            recv_outcome,
            WasmAbiOutcomeEnvelope::Ok {
                value: WasmAbiValue::Unit
            }
        ),
        "recv from empty queue should return Unit (idle), got {recv_outcome:?}"
    );

    // Teardown
    websocket_cancel(
        serde_json::json!({"socket": socket, "kind": "cleanup", "message": "test done"})
            .to_string(),
        None,
    )
    .expect("websocket_cancel succeeds");
    scope_close(scope_json, None).expect("scope_close succeeds");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");
}

#[test]
fn websocket_multiple_handles_in_same_scope() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-multi",
        serde_json::json!({ "allowedOrigins": ["wss://example.com"] }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    // Open two WebSocket connections in the same scope
    let open1_json = websocket_open(
        serde_json::json!({"scope": scope, "url": "wss://example.com/ws1"}).to_string(),
        None,
    )
    .expect("websocket_open 1 succeeds");
    let socket1 = match parse_json::<WasmAbiOutcomeEnvelope>(&open1_json) {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(h),
        } => h,
        other => panic!("expected handle, got {other:?}"),
    };

    let open2_json = websocket_open(
        serde_json::json!({"scope": scope, "url": "wss://example.com/ws2"}).to_string(),
        None,
    )
    .expect("websocket_open 2 succeeds");
    let socket2 = match parse_json::<WasmAbiOutcomeEnvelope>(&open2_json) {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(h),
        } => h,
        other => panic!("expected handle, got {other:?}"),
    };

    // Handles are distinct
    assert_ne!(
        socket1.slot, socket2.slot,
        "WebSocket handles must be distinct"
    );

    // Send on each, they don't interfere
    websocket_send(
        serde_json::json!({"socket": socket1, "value": {"kind": "string", "value": "msg1"}})
            .to_string(),
        None,
    )
    .expect("send on ws1");
    websocket_send(
        serde_json::json!({"socket": socket2, "value": {"kind": "string", "value": "msg2"}})
            .to_string(),
        None,
    )
    .expect("send on ws2");

    // Recv from each gets the right message
    let recv1: WasmAbiOutcomeEnvelope = parse_json(
        &websocket_recv(serde_json::json!({"socket": socket1}).to_string(), None).unwrap(),
    );
    assert!(
        matches!(
            recv1,
            WasmAbiOutcomeEnvelope::Ok { value: WasmAbiValue::String(ref s) } if s == "msg1"
        ),
        "ws1 recv should get msg1, got {recv1:?}"
    );

    let recv2: WasmAbiOutcomeEnvelope = parse_json(
        &websocket_recv(serde_json::json!({"socket": socket2}).to_string(), None).unwrap(),
    );
    assert!(
        matches!(
            recv2,
            WasmAbiOutcomeEnvelope::Ok { value: WasmAbiValue::String(ref s) } if s == "msg2"
        ),
        "ws2 recv should get msg2, got {recv2:?}"
    );

    // Close both and teardown
    websocket_cancel(
        serde_json::json!({"socket": socket1, "kind": "cleanup"}).to_string(),
        None,
    )
    .expect("cancel ws1");
    websocket_cancel(
        serde_json::json!({"socket": socket2, "kind": "cleanup"}).to_string(),
        None,
    )
    .expect("cancel ws2");
    scope_close(scope_json, None).expect("scope_close");
    runtime_close(runtime_json, None).expect("runtime_close");
}

#[test]
fn websocket_url_validation_rejects_empty_and_bad_schemes() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(None).expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    let scope_req = WasmScopeEnterRequest {
        parent: runtime,
        label: Some("ws-val".to_string()),
    };
    let scope_json = scope_enter(to_json(&scope_req), None).expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);

    // Empty URL
    let err = websocket_open(
        serde_json::json!({"scope": scope, "url": ""}).to_string(),
        None,
    )
    .expect_err("empty URL must fail");
    let err = error_message(err);
    assert!(err.contains("must not be empty"), "got: {err}");

    // HTTP scheme
    let err = websocket_open(
        serde_json::json!({"scope": scope, "url": "http://example.com/ws"}).to_string(),
        None,
    )
    .expect_err("http scheme must fail");
    let err = error_message(err);
    assert!(
        err.contains("must start with ws:// or wss://"),
        "got: {err}"
    );

    // HTTPS scheme
    let err = websocket_open(
        serde_json::json!({"scope": scope, "url": "https://example.com/ws"}).to_string(),
        None,
    )
    .expect_err("https scheme must fail");
    let err = error_message(err);
    assert!(
        err.contains("must start with ws:// or wss://"),
        "got: {err}"
    );

    // Teardown
    scope_close(scope_json, None).expect("scope_close");
    runtime_close(runtime_json, None).expect("runtime_close");
}

#[test]
fn websocket_open_needs_the_grant_of_its_own_runtime() {
    reset_dispatcher_for_tests();

    let open = |scope: WasmHandleRef, url: &str, protocols: &[&str]| {
        websocket_open(
            serde_json::json!({ "scope": scope, "url": url, "protocols": protocols }).to_string(),
            None,
        )
    };
    let assert_denied = |scope: WasmHandleRef, url: &str, protocols: &[&str]| {
        let error = error_message(open(scope, url, protocols).expect_err("no grant covers it"));
        let failure: WasmAbiFailure = parse_json(&error);
        assert_eq!(
            failure.code,
            WasmAbiErrorCode::CapabilityDenied,
            "{url} {protocols:?}: {failure:?}"
        );
    };

    let (bare_runtime, bare_scope) = websocket_scope("bare", serde_json::json!({}));
    let bare: WasmHandleRef = parse_json(&bare_scope);
    let (granted_runtime, granted_scope) = websocket_scope(
        "granted",
        serde_json::json!({
            "allowedOrigins": ["wss://Example.com:443", "ws://example.com"],
            "allowedProtocols": ["chat.v1"]
        }),
    );
    let granted: WasmHandleRef = parse_json(&granted_scope);
    let child_scope = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: granted,
            label: None,
        }),
        None,
    )
    .expect("scope_enter succeeds");
    let child: WasmHandleRef = parse_json(&child_scope);

    assert_denied(bare, "wss://example.com/feed", &[]);
    for scope in [granted, child] {
        assert_denied(scope, "wss://example.com:8443/feed", &[]);
        assert_denied(scope, "wss://other.example.com/feed", &[]);
        assert_denied(scope, "wss://example.com.evil.test/feed", &[]);
        assert_denied(scope, "ws://example.com/feed", &[]);
        assert_denied(scope, "wss://example.com/feed", &["chat.v1", "chat.v2"]);
    }
    // A refusal leaves no task behind: two runtimes and three scopes are all there is.
    let live_handles = || {
        dispatcher_diagnostics_for_tests()
            .memory_report
            .live_handles
    };
    assert_eq!(live_handles(), 5);
    for scope in [granted, child] {
        let opened = open(scope, "wss://example.com/feed", &["chat.v1"]).expect("granted");
        let socket = match parse_json(&opened) {
            WasmAbiOutcomeEnvelope::Ok {
                value: WasmAbiValue::Handle(handle),
            } => handle,
            other => panic!("expected a socket handle, got {other:?}"),
        };
        websocket_close(
            serde_json::json!({ "socket": socket, "reason": "done" }).to_string(),
            None,
        )
        .expect("close succeeds");
    }
    assert_eq!(live_handles(), 5);

    for scope in [child_scope, granted_scope, bare_scope] {
        scope_close(scope, None).expect("scope_close");
    }
    for runtime in [granted_runtime, bare_runtime] {
        runtime_close(runtime, None).expect("runtime_close");
    }
    assert!(dispatcher_diagnostics_for_tests().is_clean());

    // A new runtime in a reused handle slot starts without the old grant.
    let (_runtime, scope) = websocket_scope("later", serde_json::json!({}));
    assert_denied(parse_json(&scope), "wss://example.com/feed", &[]);
}

#[test]
fn runtime_create_refuses_a_websocket_grant_that_names_no_exact_origin() {
    reset_dispatcher_for_tests();

    for origin in ["*", "https://example.com", "wss://user@example.com", ""] {
        let request = serde_json::json!({ "webSocketAuthority": { "allowedOrigins": [origin] } });
        runtime_create(Some(request.to_string())).expect_err(origin);
    }
    assert!(dispatcher_diagnostics_for_tests().is_clean());
}

#[test]
fn websocket_url_validation_accepts_mixed_case_ws_schemes() {
    reset_dispatcher_for_tests();

    let (runtime_json, scope_json) = websocket_scope(
        "ws-case-insensitive",
        serde_json::json!({
            "allowedOrigins": ["wss://example.com", "ws://example.com"],
            "allowInsecure": true
        }),
    );
    let scope: WasmHandleRef = parse_json(&scope_json);

    for url in ["WSS://example.com/ws", "Ws://example.com/ws"] {
        let open_json = websocket_open(
            serde_json::json!({"scope": scope, "url": url}).to_string(),
            None,
        )
        .expect("mixed-case websocket scheme should succeed");
        let open_outcome: WasmAbiOutcomeEnvelope = parse_json(&open_json);
        let socket = match open_outcome {
            WasmAbiOutcomeEnvelope::Ok {
                value: WasmAbiValue::Handle(handle),
            } => handle,
            other => panic!("expected handle outcome for {url}, got {other:?}"),
        };

        websocket_cancel(
            serde_json::json!({
                "socket": socket,
                "kind": "cleanup",
                "message": format!("closing {url}")
            })
            .to_string(),
            None,
        )
        .expect("cleanup cancel succeeds");
    }

    scope_close(scope_json, None).expect("scope_close");
    runtime_close(runtime_json, None).expect("runtime_close");

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "expected clean diagnostics after mixed-case websocket validation: {diagnostics:?}"
    );
}

#[test]
fn runtime_close_drains_open_scope_task_and_fetch_handles() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(Some(runtime_create_request_json(None, true)))
        .expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    let scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: runtime,
            label: Some("auto-drain".to_string()),
        }),
        None,
    )
    .expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);

    let task_json = task_spawn(
        to_json(&WasmTaskSpawnRequest {
            scope,
            label: Some("worker".to_string()),
            cancel_kind: Some("user".to_string()),
        }),
        None,
    )
    .expect("task_spawn succeeds");
    let task: WasmHandleRef = parse_json(&task_json);

    let fetch_json = fetch_request(
        to_json(&WasmFetchRequest {
            scope,
            url: "https://example.com/data".to_string(),
            method: "GET".to_string(),
            credentials: false,
            body: None,
        }),
        None,
    )
    .expect("fetch_request succeeds");
    let fetch_outcome: WasmAbiOutcomeEnvelope = parse_json(&fetch_json);
    let fetch = match fetch_outcome {
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Handle(handle),
        } => handle,
        other => panic!("expected fetch handle outcome, got {other:?}"),
    };

    let close_json = runtime_close(runtime_json, None).expect("runtime_close succeeds");
    let close: WasmAbiOutcomeEnvelope = parse_json(&close_json);
    assert!(matches!(
        close,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let stale_scope = scope_close(scope_json, None).expect_err("scope handle should be stale");
    let stale_scope = error_message(stale_scope);
    assert!(stale_scope.contains("stale handle") || stale_scope.contains("released"));

    let stale_task = task_cancel(
        to_json(&WasmTaskCancelRequest {
            task,
            kind: "user".to_string(),
            message: Some("too late".to_string()),
        }),
        None,
    )
    .expect_err("task handle should be stale");
    let stale_task = error_message(stale_task);
    assert!(stale_task.contains("stale handle") || stale_task.contains("released"));

    let stale_fetch = task_join(
        to_json(&fetch),
        to_json(&WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit,
        }),
        None,
    )
    .expect_err("fetch handle should be invalid for task join");
    let stale_fetch = error_message(stale_fetch);
    assert!(stale_fetch.contains("stale handle") || stale_fetch.contains("released"));

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "expected clean diagnostics: {diagnostics:?}"
    );
}

#[test]
fn scope_close_drains_nested_task_and_preserves_runtime() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(None).expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    let outer_scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: runtime,
            label: Some("outer".to_string()),
        }),
        None,
    )
    .expect("outer scope_enter succeeds");
    let outer_scope: WasmHandleRef = parse_json(&outer_scope_json);
    let inner_scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: outer_scope,
            label: Some("inner".to_string()),
        }),
        None,
    )
    .expect("inner scope_enter succeeds");
    let inner_scope: WasmHandleRef = parse_json(&inner_scope_json);

    let nested_task_json = task_spawn(
        to_json(&WasmTaskSpawnRequest {
            scope: inner_scope,
            label: Some("nested".to_string()),
            cancel_kind: None,
        }),
        None,
    )
    .expect("task_spawn succeeds");
    let nested_task: WasmHandleRef = parse_json(&nested_task_json);

    let close_json = scope_close(outer_scope_json, None).expect("scope_close succeeds");
    let close: WasmAbiOutcomeEnvelope = parse_json(&close_json);
    assert!(matches!(
        close,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let stale_inner = scope_close(inner_scope_json, None).expect_err("inner scope should be stale");
    let stale_inner = error_message(stale_inner);
    assert!(stale_inner.contains("stale handle") || stale_inner.contains("released"));

    let stale_nested = task_join(
        nested_task_json,
        to_json(&WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit,
        }),
        None,
    )
    .expect_err("nested task should be stale");
    let stale_nested = error_message(stale_nested);
    assert!(stale_nested.contains("stale handle") || stale_nested.contains("released"));

    let runtime_close_json = runtime_close(runtime_json, None).expect("runtime_close succeeds");
    let runtime_close_outcome: WasmAbiOutcomeEnvelope = parse_json(&runtime_close_json);
    assert!(matches!(
        runtime_close_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "expected clean diagnostics: {diagnostics:?}"
    );
    let _ = nested_task;
}

#[test]
fn cancelled_task_join_preserves_cancellation_payload_and_invalidates_handle() {
    reset_dispatcher_for_tests();

    let runtime_json = runtime_create(None).expect("runtime_create succeeds");
    let runtime: WasmHandleRef = parse_json(&runtime_json);
    let scope_json = scope_enter(
        to_json(&WasmScopeEnterRequest {
            parent: runtime,
            label: Some("cancelled-join".to_string()),
        }),
        None,
    )
    .expect("scope_enter succeeds");
    let scope: WasmHandleRef = parse_json(&scope_json);

    let task_json = task_spawn(
        to_json(&WasmTaskSpawnRequest {
            scope,
            label: Some("worker".to_string()),
            cancel_kind: Some("timeout".to_string()),
        }),
        None,
    )
    .expect("task_spawn succeeds");
    let task: WasmHandleRef = parse_json(&task_json);

    let cancel_json = task_cancel(
        to_json(&WasmTaskCancelRequest {
            task,
            kind: "timeout".to_string(),
            message: Some("deadline exceeded".to_string()),
        }),
        None,
    )
    .expect("task_cancel succeeds");
    let cancel_outcome: WasmAbiOutcomeEnvelope = parse_json(&cancel_json);
    assert!(matches!(
        cancel_outcome,
        WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit
        }
    ));

    let cancelled = WasmAbiOutcomeEnvelope::Cancelled {
        cancellation: asupersync::types::WasmAbiCancellation {
            kind: "timeout".to_string(),
            phase: "completed".to_string(),
            origin_region: "browser".to_string(),
            origin_task: Some("task-1".to_string()),
            timestamp_nanos: 42,
            message: Some("deadline exceeded".to_string()),
            truncated: false,
        },
    };
    let join_json =
        task_join(task_json.clone(), to_json(&cancelled), None).expect("task_join succeeds");
    let joined: WasmAbiOutcomeEnvelope = parse_json(&join_json);
    assert_eq!(joined, cancelled);

    let stale_join = task_join(
        task_json,
        to_json(&WasmAbiOutcomeEnvelope::Ok {
            value: WasmAbiValue::Unit,
        }),
        None,
    )
    .expect_err("joined task handle should be stale");
    let stale_join = error_message(stale_join);
    assert!(stale_join.contains("stale handle") || stale_join.contains("released"));

    let stale_cancel = task_cancel(
        to_json(&WasmTaskCancelRequest {
            task,
            kind: "user".to_string(),
            message: Some("late cancel".to_string()),
        }),
        None,
    )
    .expect_err("joined task should not accept another cancel");
    let stale_cancel = error_message(stale_cancel);
    assert!(stale_cancel.contains("stale handle") || stale_cancel.contains("released"));

    scope_close(scope_json, None).expect("scope_close succeeds");
    runtime_close(runtime_json, None).expect("runtime_close succeeds");

    let diagnostics = dispatcher_diagnostics_for_tests();
    assert!(
        diagnostics.is_clean(),
        "expected clean diagnostics: {diagnostics:?}"
    );
}

#[cfg(target_arch = "wasm32")]
mod writable_stream_cancellation {
    use asupersync::io::{AsyncWrite, WasmWritableStreamSink};
    use js_sys::Promise;
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use wasm_bindgen::JsValue;
    use wasm_bindgen::prelude::wasm_bindgen;
    use wasm_bindgen_futures::JsFuture;
    use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
    use web_sys::WritableStream;

    wasm_bindgen_test_configure!(run_in_browser);

    #[wasm_bindgen(inline_js = r#"
        export function makeControlledWritableHarness() {
            const writes = [];
            const pending = [];
            const stream = new WritableStream({
                write(chunk) {
                    writes.push(Array.from(chunk));
                    return new Promise((resolve, reject) => {
                        pending.push({ resolve, reject });
                    });
                }
            });
            return { stream, writes, pending };
        }

        export function controlledWritableStream(harness) {
            return harness.stream;
        }

        export function controlledWritableWritesJson(harness) {
            return JSON.stringify(harness.writes);
        }

        export function resolveNextControlledWrite(harness) {
            const next = harness.pending.shift();
            if (next === undefined) {
                throw new Error("no controlled WritableStream write is pending");
            }
            next.resolve();
        }
    "#)]
    extern "C" {
        #[wasm_bindgen(js_name = makeControlledWritableHarness)]
        fn make_controlled_writable_harness() -> JsValue;

        #[wasm_bindgen(js_name = controlledWritableStream)]
        fn controlled_writable_stream(harness: &JsValue) -> WritableStream;

        #[wasm_bindgen(js_name = controlledWritableWritesJson)]
        fn controlled_writable_writes_json(harness: &JsValue) -> String;

        #[wasm_bindgen(js_name = resolveNextControlledWrite)]
        fn resolve_next_controlled_write(harness: &JsValue);
    }

    fn writes(harness: &JsValue) -> Vec<Vec<u8>> {
        serde_json::from_str(&controlled_writable_writes_json(harness))
            .expect("controlled write log must be valid JSON")
    }

    fn poll_write_once(
        sink: &mut WasmWritableStreamSink,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        Pin::new(sink).poll_write(&mut cx, buf)
    }

    async fn yield_microtask() {
        JsFuture::from(Promise::resolve(&JsValue::UNDEFINED))
            .await
            .expect("microtask yield must resolve");
    }

    async fn wait_for_write_count(harness: &JsValue, expected: usize) {
        for _ in 0..16 {
            if writes(harness).len() == expected {
                return;
            }
            yield_microtask().await;
        }
        panic!("WritableStream did not observe {expected} queued writes");
    }

    async fn poll_until_first_chunk_is_accepted(
        sink: &mut WasmWritableStreamSink,
        first: &[u8],
    ) -> std::io::Result<usize> {
        for _ in 0..16 {
            if let Poll::Ready(result) = poll_write_once(sink, first) {
                return result;
            }
            yield_microtask().await;
        }
        panic!("WritableStream writer.ready did not accept the first chunk");
    }

    async fn assert_cancelled_write_does_not_credit_old_chunk(first: &[u8], second: &[u8]) {
        let harness = make_controlled_writable_harness();
        let stream = controlled_writable_stream(&harness);
        let mut sink = WasmWritableStreamSink::new(&stream).expect("getWriter succeeds");

        let first_written = poll_until_first_chunk_is_accepted(&mut sink, first)
            .await
            .expect("first write succeeds");
        assert_eq!(first_written, first.len());
        wait_for_write_count(&harness, 1).await;
        assert_eq!(writes(&harness), vec![first.to_vec()]);

        // Model a second write future that is polled and then dropped while
        // the first chunk is still completing. No part of `second` may be
        // accepted or credited yet.
        assert!(poll_write_once(&mut sink, second).is_pending());
        assert_eq!(writes(&harness), vec![first.to_vec()]);

        resolve_next_controlled_write(&harness);
        yield_microtask().await;

        let second_written = poll_fn(|cx| Pin::new(&mut sink).poll_write(cx, second))
            .await
            .expect("second write succeeds");
        assert_eq!(second_written, second.len());
        wait_for_write_count(&harness, 2).await;
        assert_eq!(writes(&harness), vec![first.to_vec(), second.to_vec()]);

        resolve_next_controlled_write(&harness);
        poll_fn(|cx| Pin::new(&mut sink).poll_shutdown(cx))
            .await
            .expect("controlled stream closes cleanly");
    }

    #[wasm_bindgen_test]
    async fn cancelled_pending_write_with_unequal_lengths_enqueues_new_buffer() {
        assert_cancelled_write_does_not_credit_old_chunk(b"old", b"new-buffer").await;
    }

    #[wasm_bindgen_test]
    async fn cancelled_pending_write_with_equal_lengths_enqueues_new_buffer() {
        assert_cancelled_write_does_not_credit_old_chunk(b"old!", b"new!").await;
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm32_runtime_builder_microtask_pump {
    use asupersync::runtime::RuntimeBuilder;
    use std::cell::Cell;
    use std::rc::Rc;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    async fn wasm_runtime_builder_threadless_single_worker_resolves_local_future() {
        let runtime = RuntimeBuilder::new()
            .build()
            .expect("RuntimeBuilder::build on wasm32 succeeds with threadless BrowserHostServices");

        let probe = Rc::new(Cell::new(0u32));
        let probe_clone = Rc::clone(&probe);

        // Real Rc output regression (F::Output is !Send Rc<u32>)
        let handle = runtime.spawn_local(async move {
            probe_clone.set(probe_clone.get() + 1);
            Rc::new(probe_clone.get())
        });

        let result = handle.await.expect("local task resolves successfully");
        assert_eq!(*result, 1);
        assert_eq!(probe.get(), 1);
    }

    #[wasm_bindgen_test]
    async fn wasm_runtime_builder_self_waking_future_resolves_across_burst_yields() {
        use asupersync::runtime::BrowserHostServices;
        use js_sys::Promise;
        use std::sync::Arc;
        use wasm_bindgen::JsValue;
        use wasm_bindgen_futures::JsFuture;

        let host_services = Arc::new(BrowserHostServices::with_burst_limit(4));
        let runtime = RuntimeBuilder::new()
            .browser_host_services(host_services)
            .build()
            .expect("RuntimeBuilder::build with custom burst limit succeeds");

        let poll_count = Rc::new(Cell::new(0u32));
        let poll_count_clone = Rc::clone(&poll_count);

        struct SelfWakingCounter {
            remaining: u32,
            counter: Rc<Cell<u32>>,
        }

        impl std::future::Future for SelfWakingCounter {
            type Output = u32;

            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Self::Output> {
                self.counter.set(self.counter.get() + 1);
                if self.remaining == 0 {
                    std::task::Poll::Ready(self.counter.get())
                } else {
                    self.remaining -= 1;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            }
        }

        // Spawn a future that wakes itself 10 times. With burst limit 4,
        // it must yield to the macrotask event loop across bursts without
        // starving the browser loop or losing self-wakes.
        let handle = runtime.spawn_local(SelfWakingCounter {
            remaining: 10,
            counter: poll_count_clone,
        });

        // Await several already-resolved JS Promises (microtasks).
        // These stay within the current host microtask turn. The pump's first
        // burst executes exactly 4 steps and must yield to a macrotask.
        // On a fair pump, subsequent microtasks in the same host turn must NOT
        // advance the task beyond 4. (The broken pump would advance beyond 4
        // through microtasks).
        for _ in 0..5 {
            let _ = JsFuture::from(Promise::resolve(&JsValue::UNDEFINED)).await;
        }

        assert_eq!(
            poll_count.get(),
            4,
            "pump must not advance beyond burst limit within the same browser host turn"
        );
        assert!(
            !handle.is_finished(),
            "task must remain unfinished while waiting for macrotask yield"
        );

        let result = handle
            .await
            .expect("self-waking future resolves across burst yields");
        assert_eq!(result, 11);
        assert_eq!(poll_count.get(), 11);
    }
}

/// bi2462.217: Rust tasks that only wait for time. The pump went idle without asking
/// for the next deadline, so nothing woke them.
#[cfg(target_arch = "wasm32")]
mod wasm32_runtime_host_timer {
    use asupersync::Cx;
    use asupersync::runtime::{
        BrowserReactor, Interest, IoDriverHandle, LocalJoinHandle, Reactor, RootDrainOutcome,
        Runtime, RuntimeBuilder, yield_now,
    };
    use asupersync::time::{sleep, timeout};
    use asupersync::types::Time;
    use js_sys::Promise;
    use std::cell::{Cell, RefCell};
    use std::fmt::Debug;
    use std::future::{Future, pending, poll_fn};
    use std::pin::{Pin, pin};
    use std::rc::Rc;
    use std::sync::Arc;
    use std::task::{Poll, Waker};
    use std::time::Duration;
    use wasm_bindgen::JsValue;
    use wasm_bindgen::prelude::wasm_bindgen;
    use wasm_bindgen_futures::JsFuture;
    use wasm_bindgen_test::{console_log, wasm_bindgen_test};
    use web_sys::MessageChannel;

    // Records every timer of the page while it exists. Its own waits go past the record.
    #[wasm_bindgen(inline_js = r#"
        export class HostTimerLog {
            constructor() {
                const set = globalThis.setTimeout, clear = globalThis.clearTimeout;
                const live = new Map();
                const armed = [];
                let firedAt = 0;
                const run = id => {
                    const call = live.get(id);
                    if (!call) return;
                    live.delete(id);
                    clear(id);
                    firedAt = performance.now();
                    call();
                };
                globalThis.setTimeout = (call, ms, ...rest) => {
                    const id = set(() => run(id), ms);
                    live.set(id, () => call(...rest));
                    armed.push(ms);
                    return id;
                };
                globalThis.clearTimeout = id => { live.delete(id); clear(id); };
                this.now = () => performance.now();
                this.fired_at = () => firedAt;
                this.armed = () => armed.join(" ");
                this.live = () => live.size;
                this.fire_early = () => [...live.keys()].forEach(run);
                this.sleep = ms => new Promise(done => set(done, ms));
                const wall = Date.now;
                this.move_wall_clock = hours => {
                    Date.now = hours ? () => wall() + hours * 3_600_000 : wall;
                };
                this.restore = () => {
                    globalThis.setTimeout = set;
                    globalThis.clearTimeout = clear;
                };
            }
        }
    "#)]
    extern "C" {
        type HostTimerLog;
        #[wasm_bindgen(constructor)]
        fn new() -> HostTimerLog;
        #[wasm_bindgen(method)]
        fn now(this: &HostTimerLog) -> f64;
        #[wasm_bindgen(method)]
        fn fired_at(this: &HostTimerLog) -> f64;
        #[wasm_bindgen(method)]
        fn armed(this: &HostTimerLog) -> String;
        #[wasm_bindgen(method)]
        fn live(this: &HostTimerLog) -> u32;
        #[wasm_bindgen(method)]
        fn fire_early(this: &HostTimerLog);
        #[wasm_bindgen(method)]
        fn sleep(this: &HostTimerLog, ms: i32) -> Promise;
        #[wasm_bindgen(method)]
        fn move_wall_clock(this: &HostTimerLog, hours: i32);
        #[wasm_bindgen(method)]
        fn restore(this: &HostTimerLog);
    }

    struct Dropped(Rc<Cell<bool>>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    fn runtime() -> Runtime {
        RuntimeBuilder::new()
            .build()
            .expect("a wasm32 runtime builds")
    }

    fn now() -> Time {
        Cx::current().expect("a task has a context").now()
    }

    async fn host_sleep(timers: &HostTimerLog, ms: i32) {
        JsFuture::from(timers.sleep(ms))
            .await
            .expect("a host timer fires");
    }

    /// The task's value, or `None` when it has not ended after `ms`.
    async fn within<T, E: Debug>(
        timers: &HostTimerLog,
        ms: i32,
        task: impl Future<Output = Result<T, E>>,
    ) -> Option<T> {
        let mut task = pin!(task);
        let mut limit = pin!(host_sleep(timers, ms));
        poll_fn(|cx| {
            if let Poll::Ready(done) = task.as_mut().poll(cx) {
                return Poll::Ready(Some(done.expect("the task was not cancelled")));
            }
            limit.as_mut().poll(cx).map(|()| None)
        })
        .await
    }

    /// Checks that something due `after_ms` after `start` ended on time. The log names
    /// the host's own part of the delay, which a busy machine makes large.
    fn assert_on_time(what: &str, timers: &HostTimerLog, start: f64, after_ms: f64) {
        let late = timers.now() - start - after_ms;
        let host = timers.fired_at() - start - after_ms;
        console_log!(
            "{what}: due after {after_ms} ms, {late:.1} ms late, the host timer {host:.1} ms late, \
             armed for [{}] ms",
            timers.armed()
        );
        assert!((-2.0..50.0).contains(&late), "{what}: {late:.1} ms late");
    }

    /// One timer was armed and is waiting, for `ms` less the few that had passed by then.
    fn assert_armed_once(timers: &HostTimerLog, ms: u32) {
        let armed = timers.armed();
        let delay = armed.parse::<u32>().ok();
        assert!(
            timers.live() == 1 && delay.is_some_and(|delay| (ms - 20..=ms).contains(&delay)),
            "{} timers live, armed for [{armed}] ms instead of {ms} ms",
            timers.live()
        );
    }

    #[wasm_bindgen_test]
    async fn a_task_that_only_sleeps_is_woken() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let start = timers.now();
        let task = runtime.spawn_local(async { sleep(now(), Duration::from_millis(50)).await });
        assert_eq!(
            within(&timers, 2_000, task).await,
            Some(()),
            "a sleep of 50 ms had not ended after 2 s, host timers: [{}]",
            timers.armed()
        );
        assert_on_time("a sleep alone", &timers, start, 50.0);
        assert_eq!(timers.live(), 0);
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn sleeps_end_in_the_order_of_their_deadlines() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let ended = Rc::new(RefCell::new(Vec::new()));
        let start = timers.now();
        let [long, short] = [150_u64, 40].map(|ms| {
            let ended = Rc::clone(&ended);
            runtime.spawn_local(async move {
                sleep(now(), Duration::from_millis(ms)).await;
                ended.borrow_mut().push(ms);
            })
        });
        assert_eq!(within(&timers, 2_000, short).await, Some(()));
        assert_on_time("the shorter sleep", &timers, start, 40.0);
        assert_eq!(within(&timers, 2_000, long).await, Some(()));
        assert_on_time("the longer sleep", &timers, start, 150.0);
        assert_eq!(*ended.borrow(), [40, 150]);
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn a_timeout_ends_a_future_that_never_does() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let dropped = Rc::new(Cell::new(false));
        let held = Dropped(Rc::clone(&dropped));
        let start = timers.now();
        let task = runtime.spawn_local(async move {
            timeout(now(), Duration::from_millis(60), async move {
                let _held = held;
                pending::<()>().await;
            })
            .await
            .is_err()
        });
        assert_eq!(within(&timers, 2_000, task).await, Some(true));
        assert_on_time("a timeout", &timers, start, 60.0);
        assert!(dropped.get(), "the future was dropped");
        assert_eq!(timers.live(), 0);
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn a_deadline_shortened_during_the_sleep_moves_the_host_timer() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let shorten = Rc::new(Cell::new(false));
        let sleeper: Rc<RefCell<Option<Waker>>> = Rc::default();
        let task = {
            let (shorten, sleeper) = (Rc::clone(&shorten), Rc::clone(&sleeper));
            runtime.spawn_local(async move {
                let mut nap = sleep(now(), Duration::from_secs(600));
                poll_fn(move |cx| {
                    if shorten.take() {
                        nap.reset(now() + Duration::from_millis(50));
                    }
                    *sleeper.borrow_mut() = Some(cx.waker().clone());
                    Pin::new(&mut nap).poll(cx)
                })
                .await;
            })
        };
        host_sleep(&timers, 20).await;
        assert_armed_once(&timers, 600_000);

        shorten.set(true);
        let start = timers.now();
        let waker = sleeper.borrow_mut().take().expect("the task sleeps");
        waker.wake();
        assert_eq!(within(&timers, 2_000, task).await, Some(()));
        assert_on_time("a shortened sleep", &timers, start, 50.0);
        assert_eq!(timers.live(), 0, "the timer of ten minutes is gone");
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn a_sleep_of_thirty_days_needs_one_timer_at_a_time() {
        // The timer wheel cuts a registration to a week, and the sleep registers again.
        const WEEK_MS: f64 = 604_800_000.0;
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let task = runtime.spawn_local(async {
            sleep(now(), Duration::from_secs(30 * 24 * 3_600)).await;
        });
        host_sleep(&timers, 1_000).await;
        for fired in 0..2 {
            let armed = timers.armed();
            let delays: Vec<f64> = armed.split(' ').map(|ms| ms.parse().unwrap()).collect();
            console_log!(
                "a sleep of thirty days, fired early {fired} times: armed for [{armed}] ms"
            );
            assert_eq!((delays.len(), timers.live()), (fired + 1, 1), "[{armed}]");
            assert!(
                delays
                    .iter()
                    .all(|ms| (WEEK_MS - 10_000.0..=WEEK_MS).contains(ms)),
                "[{armed}]"
            );
            timers.fire_early();
            host_sleep(&timers, 50).await;
        }
        assert!(!task.is_finished());
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn closing_the_runtime_clears_the_host_timer() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let task = runtime.spawn_local(async { sleep(now(), Duration::from_secs(60)).await });
        host_sleep(&timers, 20).await;
        assert_armed_once(&timers, 60_000);
        drop(runtime);
        assert_eq!(timers.live(), 0);
        assert!(task.is_finished());
        timers.restore();
    }

    /// The runtime's clock took at most 250 ms per read. After an idle time a deadline
    /// was therefore set too early, and a long sleep ended late.
    #[wasm_bindgen_test]
    async fn an_idle_time_does_not_move_the_next_deadlines() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let baseline = runtime.spawn_local(async { now() });
        assert!(within(&timers, 2_000, baseline).await.is_some());
        host_sleep(&timers, 1_500).await;

        let start = timers.now();
        let task = runtime.spawn_local(async {
            let work = sleep(now(), Duration::from_millis(100));
            timeout(now(), Duration::from_millis(400), work)
                .await
                .is_ok()
        });
        assert_eq!(
            within(&timers, 3_000, task).await,
            Some(true),
            "work of 100 ms has 400 ms, and {:.0} ms are over",
            timers.now() - start
        );
        assert_on_time("work after an idle time", &timers, start, 100.0);

        let start = timers.now();
        let task = runtime.spawn_local(async { sleep(now(), Duration::from_millis(900)).await });
        assert_eq!(within(&timers, 5_000, task).await, Some(()));
        assert_on_time("a sleep above 250 ms", &timers, start, 900.0);
        timers.restore();
    }

    /// bi2462.313: the runtime's clock was `Date.now()`, which jumps when the system's
    /// clock is set. Set back by an hour, it stood still for an hour.
    #[wasm_bindgen_test]
    async fn a_sleep_ends_on_time_when_the_wall_clock_is_set_back() {
        sleep_while_the_wall_clock_moves(-1).await;
    }

    #[wasm_bindgen_test]
    async fn a_sleep_ends_on_time_when_the_wall_clock_is_set_forward() {
        sleep_while_the_wall_clock_moves(1).await;
    }

    async fn sleep_while_the_wall_clock_moves(hours: i32) {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let start = timers.now();
        let task = runtime.spawn_local(async { sleep(now(), Duration::from_millis(300)).await });
        host_sleep(&timers, 50).await;
        timers.move_wall_clock(hours);
        // Another task's turn reads the clock before the sleep is over.
        let turn = runtime.spawn_local(async { now() });
        let turned = within(&timers, 2_000, turn).await.is_some();
        let ended = within(&timers, 2_000, task).await;
        timers.move_wall_clock(0);
        assert!(turned);
        assert_eq!(ended, Some(()), "a sleep of 300 ms had not ended after 2 s");
        assert_on_time("a sleep while the wall clock moves", &timers, start, 300.0);
        timers.restore();
    }

    /// A task that sleeps for a minute, and the host timer that the runtime armed for it.
    async fn sleeping_task(timers: &HostTimerLog, runtime: &Runtime) -> LocalJoinHandle<()> {
        let task = runtime.spawn_local(async { sleep(now(), Duration::from_secs(60)).await });
        host_sleep(timers, 20).await;
        assert_armed_once(timers, 60_000);
        task
    }

    /// bi2462.313: `shutdown_timeout`, `shutdown_background` and `shutdown_drained` read
    /// `std::time::Instant`, which panics on wasm32.
    #[wasm_bindgen_test]
    async fn a_bounded_shutdown_ends_the_tasks() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let sleeper = sleeping_task(&timers, &runtime).await;
        // This task keeps its own runtime alive, as an accept loop that spawns does.
        let dropped = Rc::new(Cell::new(false));
        let held = (Dropped(Rc::clone(&dropped)), runtime.handle());
        let owner = runtime.spawn_local(async move {
            let _held = held;
            pending::<()>().await;
        });
        host_sleep(&timers, 20).await;

        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        assert!(dropped.get(), "the task let go of what it held");
        assert!(sleeper.is_finished() && owner.is_finished());
        assert_eq!(timers.live(), 0);
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn a_bounded_shutdown_reports_another_owner_at_once() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let sleeper = sleeping_task(&timers, &runtime).await;
        let other = runtime.clone();

        let start = timers.now();
        assert!(!runtime.shutdown_timeout(Duration::from_secs(20)));
        let took = timers.now() - start;
        assert!(
            took < 1_000.0,
            "nobody else could run, but it took {took:.0} ms"
        );
        assert!(other.shutdown_timeout(Duration::from_secs(20)));
        assert!(sleeper.is_finished());
        assert_eq!(timers.live(), 0);
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn a_background_shutdown_ends_the_tasks() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let sleeper = sleeping_task(&timers, &runtime).await;
        runtime.shutdown_background();
        assert!(sleeper.is_finished());
        assert_eq!(timers.live(), 0);
        timers.restore();
    }

    #[wasm_bindgen_test]
    async fn a_drained_shutdown_runs_the_cleanup_of_the_tasks() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let cleaned = Rc::new(Cell::new(false));
        let task = {
            let cleaned = Rc::clone(&cleaned);
            runtime.spawn_local(async move {
                // A sleep ends at once when its task is cancelled.
                sleep(now(), Duration::from_secs(60)).await;
                yield_now().await;
                cleaned.set(true);
            })
        };
        host_sleep(&timers, 20).await;

        let report = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(
            (report.outcome, report.live_tasks),
            (RootDrainOutcome::Quiescent, 0),
            "{report:?}"
        );
        assert!(cleaned.get() && task.is_finished());
        host_sleep(&timers, 20).await;
        assert_eq!(timers.live(), 0);
        timers.restore();
    }

    /// Only the page can finish this cleanup, and it cannot during the call.
    #[wasm_bindgen_test]
    async fn a_drained_shutdown_reports_a_cleanup_that_waits_for_the_page() {
        let timers = HostTimerLog::new();
        let runtime = runtime();
        let cleaned = Rc::new(Cell::new(false));
        let answer = JsFuture::from(timers.sleep(200));
        let task = {
            let cleaned = Rc::clone(&cleaned);
            runtime.spawn_local(async move {
                sleep(now(), Duration::from_secs(60)).await;
                answer.await.expect("the page answers");
                cleaned.set(true);
            })
        };
        host_sleep(&timers, 20).await;

        let start = timers.now();
        let report = runtime.shutdown_drained(Duration::from_secs(20));
        let took = timers.now() - start;
        assert_eq!(
            (report.outcome, report.live_tasks),
            (RootDrainOutcome::TimedOut, 1),
            "{report:?}"
        );
        assert!(
            took < 1_000.0,
            "nothing was ready, but it took {took:.0} ms"
        );
        assert!(!cleaned.get() && !task.is_finished());

        host_sleep(&timers, 400).await;
        assert!(cleaned.get() && task.is_finished());
        assert!(runtime.root_drain_progress().is_quiescent());
        timers.restore();
    }

    /// bi2462.313: a host event went into the reactor's queue, and an idle runtime
    /// never looked there.
    #[wasm_bindgen_test]
    async fn a_message_wakes_the_task_of_an_idle_runtime() {
        let timers = HostTimerLog::new();
        let reactor = Arc::new(BrowserReactor::default());
        let io = IoDriverHandle::new(Arc::clone(&reactor) as Arc<dyn Reactor>);
        let runtime = RuntimeBuilder::new()
            .with_io_driver(io.clone())
            .build()
            .expect("a wasm32 runtime builds");
        let channel = MessageChannel::new().expect("a page has message channels");
        let (port, peer) = (channel.port1(), channel.port2());
        let mut registered = None;
        let task = runtime.spawn_local(poll_fn(move |cx| {
            if let Some(token) = registered {
                return Poll::Ready(reactor.deregister(token).is_ok());
            }
            let token = io.lock().register_waker(cx.waker().clone());
            reactor
                .register_message_port(&port, token, Interest::READABLE)
                .expect("a message port registers");
            registered = Some(token);
            Poll::Pending
        }));
        host_sleep(&timers, 50).await;
        assert!(!task.is_finished(), "no message was sent");

        let start = timers.now();
        peer.post_message(&JsValue::from_str("a message"))
            .expect("the message is sent");
        assert_eq!(
            within(&timers, 2_000, task).await,
            Some(true),
            "a message had not woken its task after 2 s"
        );
        console_log!("a message: {:.1} ms", timers.now() - start);
        peer.close();
        timers.restore();
    }
}
