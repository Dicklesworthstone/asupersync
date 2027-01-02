//! Standalone entry points for the native directory commands shared with asupersync.

use asupersync::cli::{CliError, ExitCode, Output, OutputFormat};
use clap::Subcommand;
use std::io::{self, Write};

#[path = "../asupersync/atp_local_mirror.rs"]
mod atp_local_mirror;
#[path = "../asupersync/atp_local_recover.rs"]
mod atp_local_recover;
#[path = "../asupersync/atp_local_sync.rs"]
mod atp_local_sync;
#[path = "../asupersync/atp_local_watch.rs"]
mod atp_local_watch;

#[derive(Subcommand)]
pub(super) enum LocalCommand {
    /// Plan or apply persistent synchronization between two local directories.
    #[command(name = "local-sync")]
    Sync(atp_local_sync::LocalSyncArgs),
    /// Review and apply an authoritative local directory mirror with retained originals.
    #[command(name = "local-mirror")]
    Mirror(atp_local_mirror::MirrorArgs),
    /// Review and restore originals retained by local synchronization or mirroring.
    #[command(name = "local-recover")]
    Recover(atp_local_recover::RecoverArgs),
    /// Watch local directories and optionally apply a finite number of settled changes.
    #[command(name = "local-watch")]
    Watch(atp_local_watch::LocalWatchArgs),
}

pub(super) fn run(command: &LocalCommand) -> std::process::ExitCode {
    let mut output = Output::new(OutputFormat::Json);
    let result = match command {
        LocalCommand::Sync(args) => atp_local_sync::run(args, &mut output),
        LocalCommand::Mirror(args) => atp_local_mirror::run_mirror(args, &mut output),
        LocalCommand::Recover(args) => atp_local_recover::run(args, &mut output),
        LocalCommand::Watch(args) => atp_local_watch::run(args, &mut output),
    };

    // A refused or partial apply may already have emitted a recovery receipt.
    let flushed = output
        .flush()
        .map_err(output_write_error("local directory receipt"));
    match result.and(flushed) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}", error.json_format());
            std::process::ExitCode::from(
                u8::try_from(ExitCode::sanitize(error.exit_code))
                    .expect("sanitized process exit code"),
            )
        }
    }
}

fn output_write_error<E: std::fmt::Display>(context: &str) -> impl Fn(E) -> CliError + '_ {
    move |error| {
        CliError::new("output_error", format!("Failed to write {context}"))
            .detail(error.to_string())
            .exit_code(ExitCode::RUNTIME_ERROR)
    }
}
