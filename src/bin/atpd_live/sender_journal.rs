//! Pre-EOF process recovery using the existing write-ahead sender protocol.
//!
//! A single child owns source revalidation, transmission and the journal. The
//! manager only polls joins for signals. Recovery never creates a new journal,
//! nonce or attempt budget, and never falls back to an ordinary unjournaled send.

use super::super::settings::{self, SendConfig, invalid};
use super::super::{emit, runtime};
use super::{Control, Options, authority, retryable, transfer_json};
use asupersync::Cx;
use asupersync::fs::File;
use asupersync::net::atp::sdk::native_auth::live::commit::resume::journal::SenderCheckpoint;
use asupersync::net::atp::sdk::native_auth::live::commit::resume::journal::file::{
    MAX_SENDER_JOURNAL_SNAPSHOTS, SenderJournalFile,
};
use asupersync::net::atp::sdk::native_auth::live::commit::resume::{
    ResumableSender, ResumeError, ResumeReport,
};
use asupersync::net::atp::sdk::native_auth::live::{LiveStreamError, LiveStreamSender};
use asupersync::runtime::JoinError;
use clap::Args;
use parking_lot::Mutex;
use serde_json::{Value, json};
use signal_hook::consts::signal::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Args, Clone, Copy, Debug)]
pub struct CreateOptions {
    /// Lifetime attempt ceiling once the first negotiated snapshot is saved.
    #[arg(long)]
    attempts: u32,
    /// Lifetime journal snapshots, 1..=65536; never reset or compacted on reopen.
    #[arg(long)]
    max_snapshots: u32,
    #[arg(long, default_value_t = 250)]
    retry_delay_ms: u64,
}

impl CreateOptions {
    fn validate(self) -> io::Result<Options> {
        let options = Options {
            attempts: self.attempts,
            retry_delay_ms: self.retry_delay_ms,
        };
        options.validate()?;
        if !(1..=MAX_SENDER_JOURNAL_SNAPSHOTS).contains(&self.max_snapshots) {
            return Err(invalid("sender journal requires 1..=65536 snapshots"));
        }
        Ok(options)
    }
}

struct Initial {
    authority: LiveStreamSender,
    source: File,
    remote: SocketAddr,
    saved: Option<SenderCheckpoint>,
    attempts: u32,
}

struct Work {
    initial: Option<Initial>,
    session: Option<ResumableSender<File>>,
    journal: SenderJournalFile,
    // The manager retains this observation even if cancellation wins task join.
    nonce: Arc<Mutex<Option<[u8; 32]>>>,
}

impl Work {
    async fn attempt(&mut self, cx: &Cx) -> Result<ResumeReport, ResumeError> {
        if let Some(initial) = self.initial.take() {
            self.session = Some(match initial.saved {
                Some(saved) => {
                    initial
                        .authority
                        .restore_journaled_reader(cx, initial.remote, initial.source, saved)
                        .await?
                }
                None => initial.authority.resumable_reader(
                    cx,
                    initial.remote,
                    initial.source,
                    initial.attempts,
                )?,
            });
        }
        let session = self.session.as_mut().ok_or(ResumeError::LocalFailure)?;
        *self.nonce.lock() = Some(session.stream_nonce());
        Ok(session.send_journaled(cx, &mut self.journal).await)
    }
}

pub fn send(
    config: SendConfig,
    input: PathBuf,
    path: PathBuf,
    create: CreateOptions,
) -> io::Result<()> {
    let options = create.validate()?;
    let authority = authority(&config)?;
    let source = open_source(&config, &input)?;
    let signals = Signals::new([SIGINT, SIGTERM])?;
    // Validation precedes create-only publication. Never reuse an existing
    // journal as permission to create a new operation with a new nonce.
    let journal = SenderJournalFile::create_new(&path, create.max_snapshots)?;
    execute(config, options, authority, source, journal, None, signals)
}

pub fn resume(
    config: SendConfig,
    input: PathBuf,
    path: PathBuf,
    retry_delay_ms: u64,
) -> io::Result<()> {
    Options {
        attempts: 1,
        retry_delay_ms,
    }
    .validate()?;
    let authority = authority(&config)?;
    let source = open_source(&config, &input)?;
    let signals = Signals::new([SIGINT, SIGTERM])?;
    let journal = SenderJournalFile::open_existing(&path)?;
    let saved = journal.checkpoint()?;
    let options = Options {
        attempts: saved.maximum_attempts(),
        retry_delay_ms,
    };
    options.validate()?;
    execute(
        config,
        options,
        authority,
        source,
        journal,
        Some(saved),
        signals,
    )
}

fn open_source(config: &SendConfig, input: &std::path::Path) -> io::Result<std::fs::File> {
    let file = settings::open_regular(input, false)?;
    if file.metadata()?.len() > config.max_transfer_bytes {
        return Err(invalid("source exceeds transfer limit"));
    }
    Ok(file)
}

fn execute(
    config: SendConfig,
    options: Options,
    authority: LiveStreamSender,
    source: std::fs::File,
    journal: SenderJournalFile,
    saved: Option<SenderCheckpoint>,
    signals: Signals,
) -> io::Result<()> {
    let resumed = saved.is_some();
    // Recovery already knows this identity before source revalidation. Retain
    // it even if restoration fails before constructing a live sender session.
    let saved_nonce = saved
        .as_ref()
        .map(|checkpoint| checkpoint.acknowledged_prefix().stream_nonce);
    let work = Work {
        initial: Some(Initial {
            authority,
            source: File::from_std(source),
            remote: config.remote,
            saved,
            attempts: options.attempts,
        }),
        session: None,
        journal,
        nonce: Arc::new(Mutex::new(saved_nonce)),
    };
    let result = runtime(config.workers, async move {
        let cx = Cx::current().ok_or_else(|| io::Error::other("missing journal sender context"))?;
        drive(&cx, options, work, signals, resumed).await
    })?;
    // This boundary follows canonical joins AND successful runtime drain.
    emit(
        json!({"schema_version": 1, "event": "send_result", "journaled": true,
        "resumed": resumed, "source_free": false, "journal": result.journal,
        "transfer": result.transfer, "stopping": result.stopping, "drained": true,
        "final_proof_direction": if result.received { "received" } else { "not_received" }}),
    )?;
    if result.received {
        Ok(())
    } else {
        Err(io::Error::other(
            "journaled sender did not receive final Proof; retain source and journal",
        ))
    }
}

struct ResultRecord {
    transfer: Value,
    journal: Option<Value>,
    stopping: bool,
    received: bool,
}

fn journal_json(journal: &SenderJournalFile) -> Value {
    let saved = journal.checkpoint().ok();
    json!({"persisted_snapshots": journal.persisted_snapshots(),
        "maximum_snapshots": journal.maximum_snapshots(),
        "latest_available": saved.is_some(),
        "saved_attempts": saved.as_ref().map(SenderCheckpoint::attempts),
        "maximum_attempts": saved.as_ref().map(SenderCheckpoint::maximum_attempts),
        "source_position": saved.as_ref().map(SenderCheckpoint::source_position),
        "source_eof": saved.as_ref().map(SenderCheckpoint::source_eof),
        "saved_pending_bytes": saved.as_ref().map(SenderCheckpoint::pending_bytes)})
}

fn known_nonce(nonce: &Mutex<Option<[u8; 32]>>) -> Option<String> {
    (*nonce.lock()).map(|nonce| settings::hex(&nonce))
}

fn report_json(report: &ResumeReport) -> Value {
    let mut result = transfer_json(report);
    if let Err(ResumeError::Journal(error)) = &report.outcome {
        result["status"] = json!("journal_blocked");
        result["persistence"] = json!({"stored": error.stored,
        "storage_failed": error.source.is_some(),
        "storage_full": error.source.as_ref().is_some_and(|e| e.kind() == io::ErrorKind::StorageFull),
        "interruption": match error.interruption.as_deref() {
            Some(LiveStreamError::Cancelled(_)) => Some("cancelled"),
            Some(LiveStreamError::Timeout(_)) => Some("timeout"),
            Some(_) => Some("interrupted"), None => None,
        }});
    }
    result
}

async fn drive(
    cx: &Cx,
    options: Options,
    mut work: Work,
    signals: Signals,
    resumed: bool,
) -> io::Result<ResultRecord> {
    let scope = cx.scope();
    let mut control = Control {
        signals,
        reason: None,
    };
    let nonce = Arc::clone(&work.nonce);
    let mut last = json!({"status": "cancelled", "receipt": null,
        "stream_nonce": known_nonce(&nonce)});
    loop {
        control.observe(cx);
        if control.reason.is_some() {
            return Ok(ResultRecord {
                transfer: last,
                journal: Some(journal_json(&work.journal)),
                stopping: true,
                received: false,
            });
        }
        let entered = Arc::new(AtomicBool::new(false));
        let worker_entered = Arc::clone(&entered);
        let task = cx.spawn_in(&scope, move |child| {
            let future: Pin<
                Box<dyn Future<Output = (Work, Result<ResumeReport, ResumeError>)> + Send>,
            > = Box::pin(async move {
                worker_entered.store(true, Ordering::Release);
                let result = work.attempt(&child).await;
                (work, result)
            });
            future
        });
        let mut task = match task {
            Ok(task) => task,
            Err(_) => {
                return Ok(ResultRecord {
                    transfer: json!({"status": "spawn_failed", "receipt": null, "previous_attempt": last,
                        "stream_nonce": known_nonce(&nonce)}),
                    journal: None,
                    stopping: control.reason.is_some(),
                    received: false,
                });
            }
        };
        let (returned, outcome) = match control.join(cx, &mut task, &entered).await {
            Ok(result) => result,
            Err(error) => {
                return Ok(ResultRecord {
                    transfer: json!({"status": match error {
                    JoinError::Cancelled(_) => "join_cancelled", JoinError::Panicked(_) => "join_panicked",
                    JoinError::PolledAfterCompletion => "join_failed",
                }, "receipt": null, "previous_attempt": last, "stream_nonce": known_nonce(&nonce)}),
                    journal: None,
                    stopping: control.reason.is_some(),
                    received: false,
                });
            }
        };
        work = returned;
        let report = match outcome {
            Ok(report) => report,
            Err(error) => {
                return Ok(ResultRecord {
                    transfer: json!({"status": "preparation_refused", "receipt": null,
                    "stream_nonce": known_nonce(&nonce),
                    "attempts_exhausted": matches!(error, ResumeError::AttemptsExhausted),
                    "network_attempt_started": false}),
                    journal: Some(journal_json(&work.journal)),
                    stopping: control.reason.is_some(),
                    received: false,
                });
            }
        };
        let received = report.outcome.is_ok();
        let retry = report.outcome.as_ref().err().is_some_and(retryable);
        last = report_json(&report);
        if last["stream_nonce"].is_null() {
            last["stream_nonce"] = json!(known_nonce(&nonce));
        }
        emit(
            json!({"schema_version": 1, "event": "journal_attempt", "resumed": resumed,
            "transfer": last, "journal": journal_json(&work.journal),
            "retry_eligible": retry, "stopping": control.reason.is_some()}),
        )?;
        if received || !retry || report.attempts >= options.attempts || control.reason.is_some() {
            return Ok(ResultRecord {
                transfer: last,
                journal: Some(journal_json(&work.journal)),
                stopping: control.reason.is_some(),
                received,
            });
        }
        control.delay(cx, options.retry_delay_ms).await;
    }
}

#[cfg(test)]
#[path = "sender_journal_inline_tests.rs"]
mod tests;
