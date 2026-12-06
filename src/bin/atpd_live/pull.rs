//! Outbound authenticated downloads and one locally selected source.
//!
//! The source reads only after the native pull profile authenticates the peer.
//! A downloader owns its destination and no-clobber commit sink. Each command
//! owns one attempt; signal polling never drops an admitted transfer or commit.

use super::settings::{self, SendConfig, ServeConfig, invalid};
use super::{emit, report_json, runtime};
use asupersync::Cx;
use asupersync::fs::File;
use asupersync::net::atp::sdk::NativeClientAuthorization;
use asupersync::net::atp::sdk::native_auth::live::LiveStreamReport;
use asupersync::net::atp::sdk::native_auth::live::commit::file::{
    LiveFilePublication, LiveFileSink, LiveFileState,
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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const CONTROL_TICK: Duration = Duration::from_millis(50);
const PULL_PROFILE: &str = "atp-live-pull/1";

#[derive(Default)]
struct Terminal {
    report: Option<LiveStreamReport>,
    publication: Option<LiveFilePublication>,
    joined: Option<Result<(), JoinError>>,
}

/// Observe signals while retaining the one canonical worker through retirement.
/// Cancellation may interrupt transport I/O; an admitted sink commit must still
/// return its actual publication evidence. No timeout owns/drops that future.
async fn join_owned(
    cx: &Cx,
    worker: &mut TaskHandle<()>,
    entered: &AtomicBool,
    signals: &mut Signals,
) -> Result<(), JoinError> {
    let mut cancel_requested = false;
    let mut cancelled = false;
    loop {
        for _ in signals.pending() {
            cancel_requested = true;
        }
        // A source has one listener/worker rather than a separate admission loop.
        // Cancel immediately so shutdown does not deliberately keep accepting
        // new downloads throughout a grace interval. Still join the real worker.
        if !cancelled && entered.load(Ordering::Acquire) && cancel_requested {
            worker.abort_with_reason(CancelReason::user("authenticated pull interrupted"));
            cancelled = true;
        }
        match asupersync::time::timeout(
            cx.now(),
            CONTROL_TICK,
            poll_fn(|task| worker.poll_join(task)),
        )
        .await
        {
            Ok(result) => return result,
            Err(_) => {}
        }
    }
}

fn publication_json(publication: &LiveFilePublication) -> Value {
    let status = publication.status();
    let state = match status.state {
        LiveFileState::Staged => "staged",
        LiveFileState::Committing => "committing",
        LiveFileState::Published => "published",
        LiveFileState::Durable => "durable",
    };
    json!({"state": state, "error": status.error_kind.is_some(),
        "destination": publication.destination_path(),
        "retained_staging": publication.staging_path()})
}

fn finish(
    event: &'static str,
    terminal: &Arc<Mutex<Terminal>>,
    runtime_result: io::Result<()>,
    receiving: bool,
) -> io::Result<()> {
    let terminal = terminal.lock();
    let publication_ok = !receiving
        || terminal.publication.as_ref().is_some_and(|publication| {
            let status = publication.status();
            status.state == LiveFileState::Durable && status.error_kind.is_none()
        });
    let complete = terminal
        .report
        .as_ref()
        .is_some_and(|report| report.outcome.is_ok());
    let joined = terminal.joined.as_ref().is_some_and(Result::is_ok);
    let succeeded = runtime_result.is_ok() && joined && complete && publication_ok;
    emit(json!({"schema_version": 1, "event": event, "profile": PULL_PROFILE,
        "succeeded": succeeded,
        "transfer": terminal.report.as_ref().map(report_json),
        "publication": terminal.publication.as_ref().map(publication_json),
        "worker_retired": terminal.joined.is_some(), "worker_join_ok": joined,
        "runtime_drained": runtime_result.is_ok(),
        "final_proof_direction": if receiving { "written_not_peer_acknowledged" } else { "received" }}))?;
    if runtime_result.is_ok() {
        emit(json!({"schema_version": 1, "event": "stopped", "drained": true}))?;
    }
    runtime_result?;
    if succeeded {
        Ok(())
    } else {
        Err(io::Error::other(
            "authenticated pull did not complete; inspect retained transfer and publication state",
        ))
    }
}

pub(super) fn serve_source(config: ServeConfig, input: PathBuf) -> io::Result<()> {
    let profile = settings::profile(
        config.schema_version,
        config.workers,
        config.epoch_bytes,
        config.max_transfer_bytes,
        config.operation_timeout_secs,
    )?;
    if !(1..=86400).contains(&config.shutdown_grace_secs) {
        return Err(invalid("shutdown grace must be 1..=86400 seconds"));
    }
    let ids = config
        .clients
        .iter()
        .map(|client| settings::selector(&client.certificate_sha256))
        .collect::<io::Result<Vec<_>>>()?;
    let authorization = NativeClientAuthorization::new(settings::roots(&config.client_ca)?, ids)
        .map_err(|_| invalid("invalid explicit source client authorization"))?;
    let server = settings::sdk(config.max_connections, &profile)?
        .live_pull_server(profile, settings::identity(&config.identity)?, authorization)
        .map_err(|_| invalid("invalid authenticated source configuration"))?;
    // Only the operator selects this source. Opening the retained regular-file
    // handle reads no source content; the SDK authenticates before its first read.
    let file = settings::open_regular(&input, false)?;
    if file.metadata()?.len() > config.max_transfer_bytes {
        return Err(invalid("source exceeds transfer limit"));
    }
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    let terminal = Arc::new(Mutex::new(Terminal::default()));
    let owner = Arc::clone(&terminal);
    let result = runtime(config.workers, async move {
        let cx = Cx::current().ok_or_else(|| io::Error::other("missing source task context"))?;
        let listener = server
            .bind(&cx, config.bind)
            .await
            .map_err(|_| io::Error::other("authenticated source listener could not bind"))?;
        let address = listener.local_addr()?;
        emit(json!({"schema_version": 1, "event": "ready", "profile": PULL_PROFILE,
            "address": address, "pid": std::process::id(), "one_attempt": true,
            "remote_path_selection": false, "max_transfer_bytes": config.max_transfer_bytes}))?;
        let entered = Arc::new(AtomicBool::new(false));
        let worker_entered = Arc::clone(&entered);
        let worker_state = Arc::clone(&owner);
        let mut worker = cx
            .spawn(move |child| async move {
                worker_entered.store(true, Ordering::Release);
                let report = listener.serve_reader(&child, File::from_std(file)).await;
                worker_state.lock().report = Some(report);
            })
            .map_err(|_| io::Error::other("source worker admission failed"))?;
        let joined = join_owned(&cx, &mut worker, &entered, &mut signals).await;
        owner.lock().joined = Some(joined);
        Ok(())
    });
    finish("source_result", &terminal, result, false)
}

fn output_location(output: &Path) -> io::Result<(PathBuf, String)> {
    if !output.is_absolute() {
        return Err(invalid(
            "pull output must name an absolute path in an existing private directory",
        ));
    }
    let directory = output
        .parent()
        .ok_or_else(|| invalid("pull output requires a parent directory"))?;
    let filename = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("pull output requires a UTF-8 filename"))?;
    match std::fs::symlink_metadata(output) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "pull output already exists",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok((directory.to_path_buf(), filename.to_owned()))
}

pub(super) fn pull(config: SendConfig, output: PathBuf) -> io::Result<()> {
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
    let client = settings::sdk(1, &profile)?
        .live_pull_client(
            profile,
            server_name,
            settings::roots(&config.server_ca)?,
            settings::identity(&config.identity)?,
        )
        .map_err(|_| invalid("invalid authenticated pull configuration"))?;
    let (directory, filename) = output_location(&output)?;
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    let terminal = Arc::new(Mutex::new(Terminal::default()));
    let owner = Arc::clone(&terminal);
    let result = runtime(config.workers, async move {
        let cx = Cx::current().ok_or_else(|| io::Error::other("missing pull task context"))?;
        let mut sink = LiveFileSink::create(&cx, directory, filename, config.max_transfer_bytes).await?;
        owner.lock().publication = Some(sink.publication());
        let entered = Arc::new(AtomicBool::new(false));
        let worker_entered = Arc::clone(&entered);
        let worker_state = Arc::clone(&owner);
        let mut worker = cx
            .spawn(move |child| async move {
                worker_entered.store(true, Ordering::Release);
                let report = client
                    .download_committing(&child, config.remote, &mut sink)
                    .await;
                worker_state.lock().report = Some(report);
            })
            .map_err(|_| io::Error::other("pull worker admission failed"))?;
        let joined = join_owned(&cx, &mut worker, &entered, &mut signals).await;
        owner.lock().joined = Some(joined);
        Ok(())
    });
    finish("pull_result", &terminal, result, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_refuses_existing_files_and_symlinks_without_changing_them() {
        let root = tempfile::tempdir().unwrap().keep();
        let target = root.join("result.bin");
        std::fs::write(&target, b"retain this original").unwrap();
        assert_eq!(
            output_location(&target).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let alias = root.join("alias.bin");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        assert_eq!(
            output_location(&alias).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(target).unwrap(), b"retain this original");
        assert!(output_location(Path::new("relative.bin")).is_err());
    }
}
