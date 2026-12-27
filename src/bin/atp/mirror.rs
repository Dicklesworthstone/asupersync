//! `atp send --mirror`, and `--allow-mirror` with which a receiver agrees to it.

use super::{SendArgs, SendTransportFailure, send_filter};
use asupersync::net::atp::transport_common::{MirrorRequest, MirrorSummary};
use serde_json::Value;

/// What the sender asks for.
#[derive(clap::Args, Debug)]
pub(super) struct MirrorSendArgs {
    /// Also list what the destination has and SOURCE, a directory, does not.
    ///
    /// The files are sent as without this option, and the list is in the JSON
    /// report under `mirror`. Nothing is deleted without --delete. The receiver
    /// has to agree with --allow-mirror. One that this command starts over SSH
    /// does.
    #[arg(long)]
    mirror: bool,
    /// Delete what --mirror lists, after the files are in place.
    #[arg(long, requires = "mirror")]
    delete: bool,
    /// Delete nothing if --mirror lists more than this share of all files,
    /// directories and links at the destination. The receiver can have a lower
    /// limit of its own.
    #[arg(long, value_name = "PERCENT", requires = "mirror",
        default_value_t = MirrorRequest::DEFAULT_MAX_DELETE_PERCENT,
        value_parser = clap::value_parser!(u8).range(..=100))]
    max_delete_percent: u8,
}

impl MirrorSendArgs {
    /// The request for the receiver, if there is one.
    pub(super) fn request(&self) -> Option<MirrorRequest> {
        self.mirror.then(|| {
            let request = if self.delete {
                MirrorRequest::delete()
            } else {
                MirrorRequest::preview()
            };
            request.with_max_delete_percent(self.max_delete_percent)
        })
    }

    /// The option for a receiver that this sender starts over SSH. An `atp`
    /// that does not know it ends before it listens.
    pub(super) fn receiver_option(&self) -> Option<String> {
        self.request()
            .map(|request| format!("--allow-mirror={}", request.max_delete_percent()))
    }
}

/// What the receiver agrees to.
#[derive(clap::Args, Debug)]
pub(super) struct MirrorReceiveArgs {
    /// Let senders delete here what their source does not have, with `atp send
    /// --mirror --delete`. Without this option they are turned away.
    ///
    /// Each sender reaches only below the directory that it sends, and never
    /// deletes more than PERCENT of what is there (50 without a number). A
    /// receiver with an authentication key takes this only from a sender with
    /// the same key. Without a key, and always over TCP, everybody who reaches
    /// the listening port can delete.
    #[arg(long, value_name = "PERCENT", num_args = 0..=1, require_equals = true,
        default_missing_value = "50", value_parser = clap::value_parser!(u8).range(..=100))]
    pub(super) allow_mirror: Option<u8>,
}

/// Refuses what cannot be mirrored, before anything is started or connected.
pub(super) fn validate(args: &SendArgs) -> Result<(), String> {
    if args.mirror.request().is_none() {
        return Ok(());
    }
    if !send_filter(args).is_empty() {
        return Err(
            "--mirror needs the whole source: the receiver would delete what --include, --exclude \
             or a filter leaves out"
                .to_string(),
        );
    }
    if args.dry_run {
        return Err(
            "--dry-run asks no receiver, and only the receiver knows what a mirror deletes: \
             --mirror without --delete sends the files and lists the rest"
                .to_string(),
        );
    }
    let metadata = std::fs::symlink_metadata(&args.source)
        .map_err(|error| format!("inspect mirror source {}: {error}", args.source.display()))?;
    if metadata.is_dir() {
        Ok(())
    } else {
        Err("--mirror requires a directory".to_string())
    }
}

/// Whether another address or transport may be tried after `failure`.
///
/// Not once a receiver has `answered` a mirror request with a refusal. The next
/// one could be another machine, and would delete there.
pub(super) fn after_refusal(
    failure: SendTransportFailure,
    request: Option<MirrorRequest>,
    answered: bool,
) -> SendTransportFailure {
    if answered && request.is_some() {
        SendTransportFailure::fatal(failure.message)
    } else {
        failure
    }
}

/// Adds the result of a mirror to the report of either side.
pub(super) fn add_to_report(report: &mut Value, summary: Option<&MirrorSummary>) {
    if let Some(summary) = summary {
        report["mirror"] = serde_json::json!(summary);
    }
}

/// [`add_to_report`] for the sender, whose command fails if the receiver kept
/// something that it was asked to delete.
pub(super) fn finish_send_report(report: &mut Value, summary: Option<&MirrorSummary>) {
    let Some(summary) = summary else {
        return;
    };
    add_to_report(report, Some(summary));
    let MirrorSummary {
        dry_run,
        dest_entries,
        planned,
        deleted,
        refused,
        ..
    } = summary;
    eprintln!(
        "[atp] mirror dry_run={dry_run} dest_entries={dest_entries} not_in_source={planned} \
         deleted={deleted}"
    );
    if summary.is_incomplete() {
        // The reason comes from the network, so it is printed escaped.
        report["error"] = serde_json::json!(format!(
            "the files are in place, but the receiver deleted {deleted} of {planned} entries that \
             the source does not have: {:?}",
            refused.as_deref().unwrap_or_default()
        ));
    }
}

/// The error that [`finish_send_report`] has put into a report.
pub(super) fn report_error(report: &Value) -> Option<String> {
    report["error"].as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::super::{Cli, Command, Transport, append_remote_receiver_options, run_send};
    use super::*;
    use clap::Parser;

    fn send(options: &[&str]) -> Result<SendArgs, clap::Error> {
        send_from("source", options)
    }

    fn send_from(source: &str, options: &[&str]) -> Result<SendArgs, clap::Error> {
        // Nothing listens on port 1, and no test gets as far as asking it.
        let argv = ["atp", "send", source, "127.0.0.1:1"];
        let cli = Cli::try_parse_from(argv.iter().chain(options))?;
        let Command::Send(args) = cli.command else {
            unreachable!("send command");
        };
        Ok(args)
    }

    fn receive(options: &[&str]) -> Result<Option<u8>, clap::Error> {
        let argv = ["atp", "recv"];
        let cli = Cli::try_parse_from(argv.iter().chain(options).chain(&["inbox"]))?;
        let Command::Recv(args) = cli.command else {
            unreachable!("recv command");
        };
        Ok(args.mirror.allow_mirror)
    }

    fn summary(json: Value) -> MirrorSummary {
        serde_json::from_value(json).expect("mirror summary")
    }

    #[test]
    fn a_mirror_deletes_only_with_the_second_option() {
        assert_eq!(send(&[]).unwrap().mirror.request(), None);

        let listing = send(&["--mirror"]).unwrap().mirror.request().unwrap();
        assert_eq!(listing, MirrorRequest::preview());
        assert!(!listing.deletes());

        let deleting = send(&["--mirror", "--delete", "--max-delete-percent", "7"]).unwrap();
        assert_eq!(
            deleting.mirror.request(),
            Some(MirrorRequest::delete().with_max_delete_percent(7))
        );

        for alone in [&["--delete"][..], &["--max-delete-percent=7"]] {
            assert!(send(alone).is_err(), "{alone:?} without --mirror");
        }
        assert!(send(&["--mirror", "--max-delete-percent=101"]).is_err());
    }

    #[test]
    fn a_receiver_agrees_only_when_it_is_told_to() {
        assert_eq!(receive(&[]).unwrap(), None);
        // The destination after the option is not its number.
        assert_eq!(
            receive(&["--allow-mirror"]).unwrap(),
            Some(MirrorRequest::DEFAULT_MAX_DELETE_PERCENT)
        );
        assert_eq!(receive(&["--allow-mirror=0"]).unwrap(), Some(0));
        assert_eq!(receive(&["--allow-mirror=100"]).unwrap(), Some(100));
        assert!(receive(&["--allow-mirror=101"]).is_err());
    }

    #[test]
    fn a_receiver_started_over_ssh_gets_the_consent_and_the_limit() {
        let options = |options: &[&str], transport| {
            let mut args = send(options).unwrap();
            args.transport = transport;
            let mut argv = Vec::new();
            append_remote_receiver_options(&args, &mut argv);
            argv
        };
        for transport in [Transport::Tcp, Transport::Rq, Transport::Quic] {
            assert!(options(&[], transport).is_empty());
            for asked in [&["--mirror"][..], &["--mirror", "--delete"]] {
                let given = options(asked, transport);
                let given: Vec<&str> = given.iter().map(String::as_str).collect();
                assert_eq!(
                    receive(&given).unwrap(),
                    Some(50),
                    "{transport:?} {asked:?}"
                );
            }
            let given = options(&["--mirror", "--max-delete-percent=7"], transport);
            assert_eq!(given, ["--allow-mirror=7"]);
        }
    }

    #[test]
    fn what_cannot_be_mirrored_is_refused_before_a_connection() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"content").unwrap();
        let (tree, file) = (dir.path().to_str().unwrap(), file.to_str().unwrap());
        for (source, options, reason) in [
            (file, &["--mirror"][..], "requires a directory"),
            ("/no/such/source", &["--mirror"], "inspect mirror source"),
            (tree, &["--mirror", "--exclude=*.log"], "whole source"),
            (tree, &["--mirror", "--include=*.rs"], "whole source"),
            (tree, &["--mirror", "--dry-run"], "only the receiver knows"),
        ] {
            let args = send_from(source, options).unwrap();
            let error = run_send(args).expect_err(reason);
            assert!(error.contains(reason), "{options:?}: {error}");
        }
        assert!(validate(&send_from(tree, &["--mirror"]).unwrap()).is_ok());
        assert!(validate(&send_from(file, &["--exclude=*.log"]).unwrap()).is_ok());
    }

    #[test]
    fn a_refused_mirror_is_not_taken_to_another_receiver() {
        let unavailable = || SendTransportFailure::pre_transfer_fallback("no");
        let request = Some(MirrorRequest::delete());

        let refused = after_refusal(unavailable(), request, true);
        assert_eq!(refused, SendTransportFailure::fatal("no"));

        // Nobody answered, or it was no mirror: the next address may be tried.
        assert_eq!(after_refusal(unavailable(), request, false), unavailable());
        assert_eq!(after_refusal(unavailable(), None, true), unavailable());
    }

    #[test]
    fn a_deletion_that_the_receiver_refused_fails_the_command() {
        let refused = serde_json::json!({
            "dry_run": false, "dest_entries": 9, "planned": 8, "deleted": 0,
            "refused": "over the limit\u{1b}[2J", "listed": [{"path": "old", "kind": "file"}],
        });
        let mut report = serde_json::json!({"committed": true});
        finish_send_report(&mut report, Some(&summary(refused.clone())));
        assert_eq!(report["committed"], true);
        assert_eq!(report["mirror"], refused);
        let error = report_error(&report).expect("error");
        assert!(error.contains("deleted 0 of 8 entries"), "{error}");
        assert!(!error.contains('\u{1b}'), "{error:?}");

        // A preview deletes nothing either, as it was asked to.
        let mut preview = refused;
        preview["dry_run"] = true.into();
        let mut report = serde_json::json!({});
        finish_send_report(&mut report, Some(&summary(preview.clone())));
        assert_eq!(report, serde_json::json!({ "mirror": preview }));
        assert_eq!(report_error(&report), None);

        let mut report = serde_json::json!({"committed": true});
        finish_send_report(&mut report, None);
        assert_eq!(report, serde_json::json!({"committed": true}));
    }
}
