//! Explicit owner-bound queries of a shared receiver's current-process state.
//! Query success never substitutes for the sender's final transfer Proof.

use super::settings::{self, SendConfig, hex, invalid};
use super::{emit, receipt_json, runtime};
use asupersync::Cx;
use asupersync::net::atp::sdk::native_auth::live::LiveStreamError;
use asupersync::net::atp::sdk::native_auth::live::commit::resume::ResumeReport;
use asupersync::net::atp::sdk::native_auth::live::commit::resume::service::{
    ResumeSessionSnapshot, ResumeStatusCompletion,
};
use asupersync::net::atp::sdk::native_auth::live::commit::resume::status::{
    ResumeStatusError, ResumeStatusReport, ResumeStatusState,
};
use asupersync::runtime::{JoinError, TaskHandle};
use asupersync::types::CancelReason;
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use signal_hook::consts::signal::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const CONTROL_TICK: Duration = Duration::from_millis(50);
const STATUS_PROFILE: &str = "atp-live-status/1";

pub(super) fn parse_nonce(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err("stream nonce must contain exactly 64 hexadecimal digits".to_owned());
    }
    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => unreachable!("hexadecimal input was validated"),
        }
    }
    let mut nonce = [0; 32];
    for (output, pair) in nonce.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        *output = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Ok(nonce)
}

/// A reported prefix or retained receipt identifies an existing session; no
/// nonce is fabricated when the report predates all acknowledged state.
pub(super) fn report_nonce(report: &ResumeReport) -> Option<[u8; 32]> {
    report
        .prefix
        .as_ref()
        .map(|prefix| prefix.stream_nonce)
        .or_else(|| report.completed.as_ref().map(|receipt| receipt.prefix.stream_nonce))
        .or_else(|| report.outcome.as_ref().ok().map(|receipt| receipt.prefix.stream_nonce))
}

fn snapshot_json(snapshot: &ResumeSessionSnapshot) -> Value {
    json!({
        "flushed_prefix": snapshot.prefix.as_ref().map(|prefix| json!({
            "stream_nonce": hex(&prefix.stream_nonce), "bytes": prefix.bytes,
            "epochs": prefix.epochs, "chain": hex(&prefix.chain)
        })),
        "completed_receipt": snapshot.completed.as_ref().map(receipt_json),
        "attempts": snapshot.attempts,
        "sink_written_bytes": snapshot.sink_written_bytes,
        "local_failure": snapshot.failed
    })
}

fn report_json(report: &ResumeStatusReport) -> Value {
    let state = match report.state {
        ResumeStatusState::Unknown => "unknown",
        ResumeStatusState::Active => "active",
        ResumeStatusState::Idle => "idle",
        ResumeStatusState::Retired => "retired",
    };
    json!({"stream_nonce": hex(&report.stream_nonce), "state": state,
        "snapshot": report.snapshot.as_ref().map(snapshot_json),
        "current_process_only": true, "sender_receipt_observed": false})
}

fn error_status(error: &ResumeStatusError) -> &'static str {
    match error {
        ResumeStatusError::Denied => "denied",
        ResumeStatusError::Stopping => "stopping",
        ResumeStatusError::Protocol(_) => "protocol_refused",
        ResumeStatusError::Spawn(_) => "spawn_failed",
        ResumeStatusError::Join(_) => "join_failed",
        ResumeStatusError::Transfer(LiveStreamError::Cancelled(_)) => "cancelled",
        ResumeStatusError::Transfer(LiveStreamError::Timeout(_)) => "timeout",
        ResumeStatusError::Transfer(
            LiveStreamError::Tls(_) | LiveStreamError::Authentication(_),
        ) => "tls_failed",
        _ => "query_failed",
    }
}

pub(super) fn completion_event(completion: &ResumeStatusCompletion) -> Value {
    let status = match &completion.outcome {
        Ok(_) => "complete",
        Err(error) => error_status(error),
    };
    json!({"schema_version": 1, "event": "status_query_completion",
        "profile": STATUS_PROFILE, "connection": completion.connection,
        "address": completion.address, "read_only": true,
        "session": completion.session.map(|key| json!({
            "client_certificate_sha256": hex(key.client.as_bytes()),
            "stream_nonce": hex(&key.nonce)
        })),
        "status": status,
        "observation": completion.outcome.as_ref().ok().map(report_json)})
}

#[derive(Default)]
struct Terminal {
    outcome: Option<Result<ResumeStatusReport, ResumeStatusError>>,
    joined: Option<Result<(), JoinError>>,
}

async fn join_query(
    cx: &Cx,
    task: &mut TaskHandle<()>,
    entered: &AtomicBool,
    signals: &mut Signals,
) -> Result<(), JoinError> {
    let mut requested = false;
    let mut aborted = false;
    loop {
        for _ in signals.pending() {
            requested = true;
        }
        if requested && !aborted && entered.load(Ordering::Acquire) {
            task.abort_with_reason(CancelReason::user("authenticated status query interrupted"));
            aborted = true;
        }
        // Only the borrowing join wait is timed out. The query's real child
        // remains owned until canonical retirement, including acknowledged cancel.
        if let Ok(result) = asupersync::time::timeout(
            cx.now(),
            CONTROL_TICK,
            poll_fn(|context| task.poll_join(context)),
        )
        .await
        {
            return result;
        }
    }
}

pub(super) fn query(config: SendConfig, nonce: [u8; 32]) -> io::Result<()> {
    let profile = settings::profile(
        config.schema_version,
        config.workers,
        config.epoch_bytes,
        config.max_transfer_bytes,
        config.operation_timeout_secs,
    )?;
    if config.remote.port() == 0 {
        return Err(invalid("remote port must be nonzero"));
    }
    let server_name = ServerName::try_from(config.server_name.clone())
        .map_err(|_| invalid("invalid TLS server name"))?;
    let sender = settings::sdk(1, &profile)?
        .live_stream_sender(
            profile,
            server_name,
            settings::roots(&config.server_ca)?,
            settings::identity(&config.identity)?,
        )
        .map_err(|_| invalid("invalid authenticated status configuration"))?;
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    let terminal = Arc::new(Mutex::new(Terminal::default()));
    let owner = Arc::clone(&terminal);
    let result = runtime(config.workers, async move {
        let cx = Cx::current().ok_or_else(|| io::Error::other("missing status task context"))?;
        let entered = Arc::new(AtomicBool::new(false));
        let worker_entered = Arc::clone(&entered);
        let worker_state = Arc::clone(&owner);
        let mut task = cx
            .spawn(move |child| async move {
                worker_entered.store(true, Ordering::Release);
                let outcome = sender.query_session_status(&child, config.remote, nonce).await;
                worker_state.lock().outcome = Some(outcome);
            })
            .map_err(|_| io::Error::other("status worker admission failed"))?;
        let joined = join_query(&cx, &mut task, &entered, &mut signals).await;
        owner.lock().joined = Some(joined);
        Ok(())
    });
    let terminal = terminal.lock();
    let joined = terminal.joined.as_ref().is_some_and(Result::is_ok);
    let observed = terminal.outcome.as_ref().is_some_and(Result::is_ok);
    let succeeded = result.is_ok() && joined && observed;
    let status = match &terminal.outcome {
        Some(Ok(_)) => "complete",
        Some(Err(error)) => error_status(error),
        None => "unconfirmed",
    };
    emit(json!({"schema_version": 1, "event": "status_result",
        "profile": STATUS_PROFILE, "stream_nonce": hex(&nonce), "read_only": true,
        "succeeded": succeeded, "status": status,
        "observation": terminal.outcome.as_ref().and_then(|outcome| outcome.as_ref().ok()).map(report_json),
        "worker_retired": terminal.joined.is_some(), "worker_join_ok": joined,
        "runtime_drained": result.is_ok()}))?;
    if result.is_ok() {
        emit(json!({"schema_version": 1, "event": "stopped", "drained": true}))?;
    }
    result?;
    if succeeded {
        Ok(())
    } else {
        Err(io::Error::other("authenticated session status was not confirmed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_nonce_retains_acknowledged_or_committed_identity_without_inventing_one() {
        use asupersync::net::atp::sdk::native_auth::live::{LiveStreamPrefix, LiveStreamReceipt};
        use asupersync::net::atp::sdk::native_auth::live::commit::resume::ResumeError;

        let receipt = LiveStreamReceipt {
            prefix: LiveStreamPrefix {
                stream_nonce: [7; 32], bytes: 3, epochs: 1, chain: [8; 32],
            },
            source_sha256: [9; 32],
        };
        let mut report = ResumeReport {
            outcome: Err(ResumeError::LocalFailure), prefix: None, completed: None,
            attempts: 1, receipt_reused: false, retained_epoch_bytes: 0,
            sink_written_bytes: 0,
        };
        assert_eq!(report_nonce(&report), None);
        report.prefix = Some(receipt.prefix.clone());
        assert_eq!(report_nonce(&report), Some([7; 32]));
        report.prefix = None;
        report.completed = Some(receipt.clone());
        assert_eq!(report_nonce(&report), Some([7; 32]));
        report.completed = None;
        report.outcome = Ok(receipt);
        assert_eq!(report_nonce(&report), Some([7; 32]));
    }

    #[test]
    fn nonce_parser_accepts_exact_bytes_and_rejects_ambiguous_input() {
        assert_eq!(parse_nonce(&"00".repeat(32)).unwrap(), [0; 32]);
        assert_eq!(parse_nonce(&"aB".repeat(32)).unwrap(), [0xab; 32]);
        for invalid in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            format!(" {}", "a".repeat(63)),
            "é".repeat(32),
        ] {
            assert!(parse_nonce(&invalid).is_err());
        }
    }
}
