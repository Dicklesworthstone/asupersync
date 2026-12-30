//! Audit + regression test for `src/grpc/server.rs` handler-panic
//! recovery surface (tick #173).
//!
//! Operator's question: "verify panic in handler returns INTERNAL
//! Status, no information leak."
//!
//! Audit findings:
//!
//!   (a) **Every `catch_unwind` in src/grpc/ is known.** The
//!       server-streaming and the duplex adapter catch a panic of
//!       the handler or its stream and answer INTERNAL with a
//!       fixed text. The other catches finish cleanup and throw
//!       the same payload on with `resume_unwind`.
//!       `dispatch_unary` itself does not catch: a handler panic
//!       goes up the await chain, and the scoped request reports
//!       the region's `Panicked` outcome, again with a fixed text.
//!
//!   (b) **The gRPC layer does NOT construct a Status from a
//!       panic payload.** There is no gRPC-layer code path that
//!       does `Status::internal(format!("{:?}", panic_payload))` —
//!       which would be the canonical info-leak class
//!       (panic-payload Display can include arbitrary user
//!       data, file paths, secrets-in-locals, etc).
//!
//!   (c) **When the scheduler IS the panic-catcher** (the
//!       expected path for handlers spawned on the runtime),
//!       it produces an `Outcome::Panicked(payload)`. The
//!       transport adapter that bridges Outcome → Status
//!       MUST use a static / sanitized message
//!       (e.g. `Status::internal("internal server error")`).
//!       Pinned by ticks #161 (no stack-trace embedding) and
//!       #168 (Status.code() preservation) — both verified.
//!
//!   (d) **MAX_STATUS_MESSAGE_LEN = 8 KiB** caps even a
//!       hypothetical leak — even if a future commit added a
//!       sloppy `Status::internal(format!("{}", payload))`,
//!       the message would be truncated at 8 KiB
//!       (br-asupersync-uk2vsg, audited tick #161).
//!
//! Regression tests below pin (a) and (b) at the production
//! code surface so a future commit that adds a `catch_unwind`
//! inside `src/grpc/` (e.g. to make `dispatch_unary` panic-
//! safe in-band) will trip a test and force an intentional
//! re-audit of the message-construction path. They read source
//! text. What a caller gets after a real panic is shown in
//! src/grpc/server/ by
//! `native_service_panics_become_internal_and_the_same_connection_recovers`,
//! `native_registered_duplex_panics_become_internal_and_the_connection_recovers`
//! and `panics_override_response`.

use std::collections::BTreeMap;
use std::path::Path;

/// Every production source of src/grpc/ with its path below src/.
fn production_sources() -> BTreeMap<String, String> {
    fn collect(folder: &Path, prefix: &str, sources: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(folder).expect("read a folder of src/grpc") {
            let path = entry.expect("an entry of src/grpc").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let relative = format!("{prefix}/{name}");
            if path.is_dir() {
                if name != "tests" {
                    collect(&path, &relative, sources);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && name != "tests.rs"
                && !name.ends_with("_tests.rs")
            {
                let source = std::fs::read_to_string(&path).expect("read a gRPC source");
                sources.insert(relative, source);
            }
        }
    }

    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/grpc");
    let mut sources = BTreeMap::new();
    collect(&folder, "grpc", &mut sources);
    for known in ["grpc/server.rs", "grpc/server/duplex.rs", "grpc/status.rs"] {
        assert!(
            sources.contains_key(known),
            "the scan does not reach {known}"
        );
    }
    sources
}

fn is_comment_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("//")
}

#[test]
fn every_catch_unwind_in_grpc_production_code_is_classified() {
    // Pin (a): each catch either answers with a fixed text or
    // throws the payload on. A new catch_unwind in dispatch_unary
    // (or anywhere else in src/grpc/) trips this pin and forces
    // the new code path to be considered alongside the info-leak
    // audit — every catch_unwind that constructs a Status must
    // use a static or sanitized message.
    //
    // (file, lines with a catch, what happens to the payload)
    let classified: &[(&str, usize, &[&str])] = &[
        (
            "grpc/client.rs",
            1,
            &["            std::panic::resume_unwind(payload);\n        }\n    }\n}\n"],
        ),
        (
            "grpc/health.rs",
            2,
            &[
                "if let Some(payload) = first_panic {\n            std::panic::resume_unwind(payload);",
            ],
        ),
        (
            "grpc/protobuf_wire.rs",
            2,
            &[
                "                std::panic::resume_unwind(payload);\n            }\n        };\n",
                "            Err(payload) => std::panic::resume_unwind(payload),\n",
            ],
        ),
        (
            "grpc/server/duplex.rs",
            1,
            &["Err(_) => Err(Status::internal(\"gRPC duplex handler or stream panicked\")),"],
        ),
        (
            "grpc/server/server_streaming.rs",
            1,
            &["Err(_payload) => {\n                    \
               cx.trace(\"grpc.server_stream.panicked\");\n                    \
               Err(Status::internal(\"gRPC server stream panicked\"))\n"],
        ),
    ];

    let sources = production_sources();
    let mut hits: Vec<(&str, usize, String)> = Vec::new();

    for (relative, content) in &sources {
        for (idx, line) in content.lines().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            // Strip string literals so audit prose mentioning
            // `catch_unwind` doesn't false-positive.
            let mut stripped = String::new();
            let mut in_string = false;
            let mut prev = '\0';
            for ch in line.chars() {
                if ch == '"' && prev != '\\' {
                    in_string = !in_string;
                    prev = ch;
                    continue;
                }
                if !in_string {
                    stripped.push(ch);
                }
                prev = ch;
            }
            if ["catch_unwind", "AssertUnwindSafe", "CatchUnwind"]
                .iter()
                .any(|tok| stripped.contains(tok))
            {
                hits.push((relative.as_str(), idx + 1, stripped.trim().to_string()));
            }
        }
    }

    let mut found: BTreeMap<&str, usize> = BTreeMap::new();
    for (file, _, _) in &hits {
        *found.entry(*file).or_default() += 1;
    }
    let expected: BTreeMap<&str, usize> = classified
        .iter()
        .map(|(file, catches, _)| (*file, *catches))
        .collect();
    if found != expected {
        let mut report = String::new();
        report.push_str(
            "tick #173 audit pin: the catch_unwind / AssertUnwindSafe lines in \
             src/grpc/ production code are not the classified ones. A new catch \
             requires re-auditing the Status-message construction path to \
             ensure no panic-payload info leak. Hits:\n",
        );
        for (file, line_no, line) in &hits {
            report.push_str(&format!("  src/{file}:{line_no} — {line}\n"));
        }
        panic!("{report}");
    }

    for (file, _, dispositions) in classified {
        for disposition in *dispositions {
            assert!(
                sources[*file].contains(disposition),
                "tick #173 audit pin: src/{file} catches a panic and no longer \
                 treats its payload like this:\n{disposition}",
            );
        }
    }

    // The scoped request catches nothing itself, but it gets the text of the
    // panic from the region. The text goes to the trace, never to the peer.
    assert!(
        sources["grpc/server.rs"].contains(
            "Err(Status::internal(\"gRPC request or cleanup panicked\"))\n            }\n"
        ),
        "tick #173 audit pin: a panicked scoped request no longer answers with \
         the fixed text",
    );
}

#[test]
fn no_panic_payload_format_in_status_construction() {
    // Pin (b): the gRPC layer does NOT construct a Status from
    // a panic payload via format!("{:?}", payload) or similar.
    // We grep for a specific pattern: any line containing both
    // a Status:: constructor AND a panic-payload-shaped token.
    //
    // The grep is broader than the (a) pin because it would
    // catch a future regression that added a catch_unwind in
    // src/runtime/ and translated to a Status using a leaky
    // format string here in src/grpc/.
    const LEAK_TOKENS: &[&str] = &[
        "panic_payload",
        "PanicPayload",
        "panic_message",
        ".downcast_ref::<&str>",
        ".downcast_ref::<String>",
    ];

    let mut hits: Vec<(String, usize, String)> = Vec::new();

    for (relative, content) in &production_sources() {
        let lines: Vec<&str> = content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let opens_status = line.contains("Status::");
            if !opens_status {
                continue;
            }
            // Look ahead 5 lines for the closing `)`.
            let end = (idx + 5).min(lines.len());
            let window = lines[idx..end].join("\n");
            // Strip string literals.
            let mut stripped = String::new();
            let mut in_string = false;
            let mut prev = '\0';
            for ch in window.chars() {
                if ch == '"' && prev != '\\' {
                    in_string = !in_string;
                    prev = ch;
                    continue;
                }
                if !in_string {
                    stripped.push(ch);
                }
                prev = ch;
            }
            for tok in LEAK_TOKENS {
                if stripped.contains(tok) {
                    hits.push((
                        relative.to_string(),
                        idx + 1,
                        format!("token={tok:?} line={}", line.trim()),
                    ));
                }
            }
        }
    }

    if !hits.is_empty() {
        let mut report = String::new();
        report.push_str(
            "tick #173 audit pin: Status:: constructor argument references \
             a panic-payload-shaped token. A panic payload's Display can \
             contain arbitrary user-supplied data (file paths, secrets in \
             stack-locals, raw strings from debug-formatted errors). When \
             converting Outcome::Panicked → Status, use a STATIC message \
             ('internal server error') rather than the payload contents. \
             Hits:\n",
        );
        for (file, line_no, detail) in &hits {
            report.push_str(&format!("  src/{file}:{line_no} — {detail}\n"));
        }
        panic!("{report}");
    }
}

#[test]
fn handler_panic_outside_catch_unwind_boundary_propagates() {
    // Why the pins above matter: whoever catches a panic can
    // read the text that the handler put into it. This test
    // calls no gRPC code, so it says nothing about the gRPC
    // layer; the native tests named at the top do that.
    use std::panic::AssertUnwindSafe;

    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        // "Handler" panics with a payload that would, if
        // formatted into a Status, leak the secret.
        panic!("handler exploded: secret-token-do-not-log");
    }));

    let payload = result.expect_err("the handler must panic");
    let payload_str = if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        format!("{payload:?}")
    };
    // Pin: the panic payload IS recoverable here at the test's
    // catch_unwind boundary. The audit point is that the gRPC
    // layer must NOT construct a Status using `payload_str`.
    assert!(
        payload_str.contains("handler exploded"),
        "test sanity: panic payload contains the message",
    );
    // The audit-relevant non-property: this string MUST NOT
    // become a Status::internal message. The src/grpc/ scan
    // tests above ensure that.
}
