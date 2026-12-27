//! File and directory pulls over an owned SSH forward or command channel.
//!
//! The existing TCP engine owns discovery, delta negotiation, verification and
//! publication. SSH authenticates and encrypts the network hop; both ATP
//! endpoints bind/dial loopback. No public receiver or plaintext fallback is
//! introduced. (br-asupersync-bi2462.63)

#[allow(clippy::wildcard_imports)]
use super::*;

#[derive(Parser)]
pub(super) struct PullArgs {
    /// Remote source as user@host:/path or host:relative-path. Paths are literal;
    /// shell expansion of ~, variables and globs is not performed.
    source: String,
    /// Local destination directory. Receiver-only files are preserved.
    dest: PathBuf,
    /// Remote ATP executable, available through the remote SSH account.
    #[arg(long, default_value = "atp")]
    remote_atp: String,
    /// Remote command interpreter. Auto detects Windows OpenSSH.
    #[arg(long, value_enum, default_value_t = RemoteShell::Auto)]
    remote_shell: RemoteShell,
    /// Extra OpenSSH argument; repeat for multiple argv words.
    #[arg(long = "ssh-option")]
    ssh_options: Vec<String>,
    /// Remote loopback port for the reverse forward. Defaults to the locally
    /// allocated receiver port. A forwarding collision fails the pull.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    ssh_forward_port: Option<u16>,
    /// Run the transfer through one SSH command on a Unix peer. No TCP forwarding is needed.
    #[arg(long, conflicts_with = "ssh_forward_port")]
    ssh_stdio: bool,
    /// Maximum selected source bytes accepted by either endpoint.
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES,
        value_parser = clap::value_parser!(u64).range(1..))]
    max_bytes: u64,
    /// Runtime worker threads on both endpoints, from 1 to 64.
    #[arg(long, default_value_t = 4,
        value_parser = clap::value_parser!(u16).range(1..=64))]
    workers: u16,
    #[command(flatten)]
    selection: SourceSelection,
    /// Limit the remote sender's payload bytes per second.
    #[arg(long = "bwlimit", value_name = "BPS")]
    bwlimit_bps: Option<u64>,
    /// Negotiate compression with the remote sender; zstd needs codec-enabled peers.
    #[arg(long, value_enum, default_value_t = Compress::Off)]
    compress: Compress,
    /// Store long zero runs as filesystem holes on the local Unix receiver.
    #[arg(long)]
    sparse_files: bool,
    /// Disable receiver-driven delta reuse and transfer the full selection.
    #[arg(long)]
    no_delta: bool,
    /// Seconds allowed for SSH startup and remote source hashing before the
    /// sender connects. Also bounds a remote --dry-run plan. Automatic shell
    /// detection, when enabled, has its own timeout of the same duration.
    #[arg(long, default_value_t = DEFAULT_RECV_ACCEPT_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(1..))]
    accept_timeout_secs: u64,
    /// Maximum seconds between receiver protocol frames, and to wait for the
    /// remote sender to exit after the local receipt.
    #[arg(long, default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..))]
    idle_timeout_secs: u64,
    /// Read the remote source and print its plan without opening a receiver,
    /// forwarding a port, or creating the local destination.
    #[arg(long)]
    dry_run: bool,
}

fn source_target(source: &str) -> Result<RemoteTarget, String> {
    let (host, path) = split_remote_target(source)
        .ok_or_else(|| "pull source must be an SSH path such as user@host:/path".to_string())?;
    if host.is_empty()
        || path.is_empty()
        || host.starts_with('-')
        || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("pull source must name an SSH host and a nonempty remote path".to_string());
    }
    Ok(RemoteTarget {
        ssh_host: host.to_string(),
        remote_path: path.to_string(),
    })
}

fn sender_argv(args: &PullArgs, remote: &RemoteTarget, dial: Option<SocketAddr>) -> Vec<String> {
    let mut argv = vec![args.remote_atp.clone()];
    if dial.is_some() {
        argv.extend(["send".to_string(), "--transport".to_string(), "tcp".to_string()]);
    } else {
        argv.push("__send-stdio".to_string());
    }
    argv.extend([
        "--max-bytes".to_string(),
        args.max_bytes.to_string(),
        "--workers".to_string(),
        args.workers.max(1).to_string(),
        "--compress".to_string(),
        args.compress.cli_arg().to_string(),
    ]);
    args.selection.append_sender_args(&mut argv);
    if let Some(limit) = args.bwlimit_bps {
        argv.push("--bwlimit".to_string());
        argv.push(limit.to_string());
    }
    if args.no_delta {
        argv.push("--no-delta".to_string());
    }
    if args.dry_run {
        argv.push("--dry-run".to_string());
    }
    // The separator protects option-shaped source names. The remote shell
    // encoder then quotes every word, including paths and exclusion patterns.
    argv.extend(["--".to_string(), remote.remote_path.clone()]);
    if let Some(dial) = dial {
        argv.push(dial.to_string());
    }
    argv
}

struct RemoteSender {
    child: Child,
    stdout: Option<fs::File>,
    stderr: fs::File,
    status: Option<ExitStatus>,
    label: &'static str,
}

impl RemoteSender {
    fn start(
        args: &PullArgs,
        remote: &RemoteTarget,
        shell: RemoteShell,
        tunnel: Option<&BondPullSshTunnel>,
    ) -> Result<Self, String> {
        let options = tunnel.map_or_else(
            || args.ssh_options.clone(),
            |tunnel| bond_pull_ssh_forward_options(&args.ssh_options, tunnel),
        );
        let dial = tunnel.map_or_else(|| SocketAddr::from(([127, 0, 0, 1], 1)), |t| t.donor_dial);
        let mut command = ssh_base_command(&options, &remote.ssh_host);
        configure_remote_command(
            &mut command,
            &options,
            shell,
            &sender_argv(args, remote, Some(dial)),
            None,
        )?;
        Self::spawn(command, "SSH pull sender")
    }

    fn spawn(mut command: ProcessCommand, label: &'static str) -> Result<Self, String> {
        // A helper may inherit stdout/stderr beyond the SSH child's lifetime.
        // File snapshots need no pipe EOF or unbounded reader-thread join.
        let (stdout, stderr) = capture_ssh_preflight_output(&mut command, label)?;
        let child = command
            .spawn()
            .map_err(|error| format!("start {label}: {error}"))?;
        Ok(Self {
            child,
            stdout: Some(stdout),
            stderr,
            status: None,
            label,
        })
    }

    #[cfg(unix)]
    fn start_stdio(
        args: &PullArgs,
        remote: &RemoteTarget,
        endpoint: std::os::unix::net::UnixStream,
    ) -> Result<Self, String> {
        use std::os::fd::OwnedFd;
        let label = "SSH pull sender";
        let mut command = ssh_base_command(&args.ssh_options, &remote.ssh_host);
        command.arg(remote_shell_command(RemoteShell::Posix, &sender_argv(args, remote, None))?);
        let stderr = tempfile::tempfile().map_err(|error| format!("create {label} stderr: {error}"))?;
        let input = endpoint.try_clone().map_err(|error| format!("clone SSH socket: {error}"))?;
        let child = command
            .stdin(Stdio::from(OwnedFd::from(input)))
            .stdout(Stdio::from(OwnedFd::from(endpoint)))
            .stderr(stderr.try_clone().map_err(|error| format!("clone {label} stderr: {error}"))?)
            .spawn().map_err(|error| format!("start {label}: {error}"))?;
        Ok(Self { child, stdout: None, stderr, status: None, label })
    }

    fn poll(&mut self) -> Result<Option<ExitStatus>, String> {
        if self.status.is_none() {
            self.status = self
                .child
                .try_wait()
                .map_err(|error| format!("wait for {}: {error}", self.label))?;
        }
        // Bound noisy peers as well as in-memory snapshots. Polling continues
        // while the receiver runs and during the bounded post-receipt wait.
        for file in self.stdout.iter().chain(std::iter::once(&self.stderr)) {
            if file
                .metadata()
                .map_err(|error| format!("inspect {} output: {error}", self.label))?
                .len()
                > SSH_PREFLIGHT_MAX_OUTPUT_BYTES
            {
                return Err(format!("{} exceeds the output limit", self.label));
            }
        }
        Ok(self.status)
    }

    fn wait(&mut self, timeout: Duration, stop: &AtpServeStop) -> Result<ExitStatus, String> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.poll()? {
                return Ok(status);
            }
            if stop.requested() {
                return Err(format!("{} interrupted", self.label));
            }
            if start.elapsed() >= timeout {
                return Err(format!(
                    "{} timed out after {}s",
                    self.label,
                    timeout.as_secs()
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(&mut self) {
        if self.status.is_none() {
            terminate_and_reap(&mut self.child);
            self.status = self.child.try_wait().ok().flatten();
        }
    }

    fn output(&self) -> Result<(String, String), String> {
        let read = |file: &fs::File| {
            let snapshot = file
                .try_clone()
                .map_err(|error| format!("clone {} output: {error}", self.label))?;
            let bytes = read_ssh_preflight_output(snapshot, self.label)?;
            Ok::<_, String>(String::from_utf8_lossy(&bytes).into_owned())
        };
        Ok((self.stdout.as_ref().map(read).transpose()?.unwrap_or_default(), read(&self.stderr)?))
    }
}

impl Drop for RemoteSender {
    fn drop(&mut self) {
        self.stop();
    }
}

fn resolve_shell(
    args: &PullArgs,
    remote: &RemoteTarget,
    stop: &AtpServeStop,
) -> Result<RemoteShell, String> {
    if args.remote_shell != RemoteShell::Auto {
        return Ok(args.remote_shell);
    }
    let probe = powershell_encoded_command(&[
        "cmd.exe".to_string(),
        "/d".to_string(),
        "/s".to_string(),
        "/c".to_string(),
        "echo ATP_WINDOWS_POWERSHELL".to_string(),
    ])?;
    let mut command = ssh_base_command(&args.ssh_options, &remote.ssh_host);
    command.arg(probe).stdin(Stdio::null());
    let mut child = RemoteSender::spawn(command, "SSH pull shell probe")?;
    let status = child.wait(Duration::from_secs(args.accept_timeout_secs), stop)?;
    let (stdout, stderr) = child.output()?;
    if status.code() == Some(255) {
        return Err(format!(
            "SSH pull shell probe failed ({status}): {}",
            last_log_lines(&stderr, 8)
        ));
    }
    if status.success()
        && stdout
            .lines()
            .any(|line| line.trim() == "ATP_WINDOWS_POWERSHELL")
    {
        Ok(RemoteShell::Powershell)
    } else {
        Ok(RemoteShell::Posix)
    }
}

enum PullInput {
    Listen,
    #[cfg(unix)]
    Command(std::os::unix::net::UnixStream),
}

impl PullInput {
    async fn receive(
        self, cx: &Cx, dest: &Path, config: TransferConfig, ready: mpsc::Sender<SocketAddr>,
    ) -> Result<transport_tcp::ReceiveOutcome, String> {
        create_receive_destination(dest).await?;
        let announce = |bound| ready.send(bound).map_err(|_| "pull receiver owner disappeared".to_owned());
        match self {
            Self::Listen => {
                let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                    .await.map_err(|error| format!("bind pull receiver: {error}"))?;
                announce(listener.local_addr().map_err(|error| error.to_string())?)?;
                transport_tcp::receive_once_with_outcome(cx, &listener, dest, config, "atp-pull")
                    .await.map_err(|error| error.to_string())
            }
            #[cfg(unix)]
            Self::Command(stream) => {
                use asupersync::io::{AsyncBufRead, BufReader};
                use std::pin::Pin;
                let stream = asupersync::net::unix::UnixStream::from_std(stream)
                    .map_err(|error| format!("open SSH command stream: {error}"))?;
                let mut reader = BufReader::new(stream);
                // Allow the remote sender its entire preflight budget to hash the source.
                // Retain the first frame bytes for the normal ATP handshake/idle deadline.
                let peer = SocketAddr::from(([127, 0, 0, 1], 0));
                announce(peer)?;
                let first = std::future::poll_fn(|context| {
                    Pin::new(&mut reader).poll_fill_buf(context).map(|result| result.map(|bytes| !bytes.is_empty()))
                });
                let started = asupersync::time::timeout(cx.now_for_observability(), config.accept_timeout, first)
                    .await.map_err(|_| "SSH pull sender timed out before its first frame".to_owned())?
                    .map_err(|error| format!("read SSH pull sender: {error}"))?;
                if !started {
                    return Err("SSH pull sender closed before its first frame".to_owned());
                }
                transport_tcp::receive_stream_with_outcome(cx, reader, peer, dest, config, "atp-pull")
                    .await.map_err(|error| error.to_string())
            }
        }
    }
}

struct PullReceiver {
    stop: Arc<AtpServeStop>,
    join: Option<thread::JoinHandle<Result<ReceiveReport, String>>>,
    retained: Arc<Mutex<Option<ReceiveReport>>>,
}

impl PullReceiver {
    fn start(args: &PullArgs, stop: Arc<AtpServeStop>, input: PullInput) -> Result<(Self, SocketAddr), String> {
        let (ready_tx, ready_rx) = mpsc::channel();
        let dest = args.dest.clone();
        let workers = usize::from(args.workers);
        let mut config =
            tcp_receive_config(args.max_bytes, !args.no_delta, true, args.sparse_files);
        config.accept_timeout = Duration::from_secs(args.accept_timeout_secs);
        config.idle_timeout = Duration::from_secs(args.idle_timeout_secs);
        let retained = Arc::new(Mutex::new(None));
        let worker_retained = Arc::clone(&retained);
        let worker_stop = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("atp-pull-receiver".to_string())
            .spawn(move || {
                let runtime = build_runtime(workers)?;
                runtime.block_on(runtime.handle().spawn(async move {
                    let cx = Cx::current().expect("pull receiver cx");
                    let _attached = worker_stop.attach(&cx);
                    cx.checkpoint().map_err(|error| error.to_string())?;
                    let outcome = input.receive(&cx, &dest, config, ready_tx).await?;
                    // Publication and receipt delivery are separate facts.
                    // Preserve verified local publication before propagating a
                    // failed receipt write or a late SSH/cancellation failure.
                    *worker_retained
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(outcome.report.clone());
                    outcome.into_result().map_err(|error| error.to_string())
                }))
            })
            .map_err(|error| format!("start pull receiver: {error}"))?;
        let mut receiver = Self {
            stop,
            join: Some(join),
            retained,
        };
        match ready_rx.recv_timeout(Duration::from_secs(args.accept_timeout_secs)) {
            Ok(bound) => Ok((receiver, bound)),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let error = receiver
                    .finish()
                    .err()
                    .unwrap_or_else(|| "pull receiver exited before binding".to_string());
                Err(error)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err("pull receiver startup timed out".to_string())
            }
        }
    }

    fn finished(&self) -> bool {
        self.join
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished)
    }

    fn finish(&mut self) -> Result<ReceiveReport, String> {
        self.join
            .take()
            .ok_or_else(|| "pull receiver was already joined".to_string())?
            .join()
            .map_err(|_| "pull receiver thread panicked".to_string())?
    }

    fn retained_report(&self) -> Option<ReceiveReport> {
        self.retained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Drop for PullReceiver {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            self.stop.request();
            let _ = join.join();
        }
    }
}

pub(super) fn run(mut args: PullArgs) -> Result<(), String> {
    let remote = source_target(&args.source)?;
    validate_receiver_sparse_platform(args.sparse_files)?;
    args.bwlimit_bps = normalize_bwlimit_bps(args.bwlimit_bps)?;
    validate_requested_compression(Transport::Tcp, args.compress)?;
    // A detached/replaced SSH session would outlive the receiver and make
    // success unverifiable. Enforce the same ownership rules as bond-pull.
    validate_ssh_secret_stdin_options(&args.ssh_options)?;
    args.ssh_options = bond_pull_ssh_session_options(&args.ssh_options);
    let (stop, _signals) = AtpServeStop::for_receive(false)?;
    let shell = if args.ssh_stdio {
        if !cfg!(unix) || args.remote_shell == RemoteShell::Powershell {
            return Err("--ssh-stdio requires Unix endpoints and a POSIX remote shell".to_owned());
        }
        // Also apply to the one-command remote dry-run. User SSH configuration
        // can include local or remote forwards even without command-line -R.
        args.ssh_options.splice(0..0, ["-o".to_owned(), "ClearAllForwardings=yes".to_owned()]);
        RemoteShell::Posix
    } else {
        resolve_shell(&args, &remote, &stop)?
    };
    let path = if args.ssh_stdio { "ssh-stdio" } else { "ssh" };
    if shell == RemoteShell::Posix {
        validate_posix_ssh_path("remote source", &remote.remote_path)?;
        validate_posix_ssh_path("remote atp executable", &args.remote_atp)?;
    }
    if stop.requested() {
        return Err("SSH pull interrupted before startup".to_string());
    }
    if args.dry_run {
        let mut sender = RemoteSender::start(&args, &remote, shell, None)?;
        let status = sender.wait(Duration::from_secs(args.accept_timeout_secs), &stop)?;
        let (stdout, stderr) = sender.output()?;
        if !status.success() {
            return Err(format!(
                "remote pull plan failed ({status}): {}",
                last_log_lines(&stderr, 8)
            ));
        }
        let plan = stdout
            .lines()
            .rev()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|value| value.get("total_bytes").is_some())
            .ok_or_else(|| "remote sender printed no transfer plan".to_string())?;
        print_json(&serde_json::json!({
            "event": "atp_pull_plan", "path": path, "transport": "tcp",
            "source": args.source, "destination": args.dest, "plan": plan,
        }));
        return Ok(());
    }

    let start = Instant::now();
    let (mut receiver, mut sender) = if args.ssh_stdio {
        #[cfg(unix)]
        {
            let (local, endpoint) = std::os::unix::net::UnixStream::pair()
                .map_err(|error| format!("create SSH pull socket: {error}"))?;
            let (receiver, _) = PullReceiver::start(&args, Arc::clone(&stop), PullInput::Command(local))?;
            let sender = RemoteSender::start_stdio(&args, &remote, endpoint)?;
            (receiver, sender)
        }
        #[cfg(not(unix))]
        return Err("--ssh-stdio requires a Unix receiver".to_string());
    } else {
        let (receiver, bound) = PullReceiver::start(&args, Arc::clone(&stop), PullInput::Listen)?;
        let tunnel = bond_pull_ssh_tunnel_plan(bound, args.ssh_forward_port.unwrap_or(bound.port()));
        let sender = RemoteSender::start(&args, &remote, shell, Some(&tunnel))?;
        (receiver, sender)
    };
    let mut failure = None;
    while !receiver.finished() {
        match sender.poll() {
            Ok(Some(status)) if !status.success() => {
                failure = Some(format!("SSH pull sender exited unsuccessfully ({status})"));
                stop.request();
                break;
            }
            Err(error) => {
                failure = Some(error);
                stop.request();
                break;
            }
            _ => {}
        }
        if stop.requested() {
            failure = Some("SSH pull interrupted".to_string());
            sender.stop();
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let received = receiver.finish();
    let report = receiver.retained_report();
    if let Err(error) = &received {
        failure.get_or_insert_with(|| format!("pull receive failed: {error}"));
        sender.stop();
    }
    let remote_status = sender.wait(Duration::from_secs(args.idle_timeout_secs), &stop);
    match &remote_status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            failure
                .get_or_insert_with(|| format!("SSH pull sender exited unsuccessfully ({status})"));
        }
        Err(error) => {
            failure.get_or_insert_with(|| error.clone());
            sender.stop();
        }
    }
    let (stdout, stderr) = match sender.output() {
        Ok(output) => output,
        Err(error) => {
            failure.get_or_insert(error);
            (String::new(), String::new())
        }
    };
    // Binary stdout belongs to the ATP protocol in command mode. The remote
    // sender emits its JSON receipt on stderr after verifying the local Proof.
    let receipt_output = if args.ssh_stdio { &stderr } else { &stdout };
    let sender_report = receipt_output
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|value| value.get("event").and_then(serde_json::Value::as_str) == Some("atp_send"));
    let committed = report.as_ref().is_some_and(|report| report.committed);
    if args.ssh_stdio && committed {
        let matched = report.as_ref().zip(sender_report.as_ref()).is_some_and(|(local, remote)| {
            remote["transfer_id"].as_str() == Some(local.transfer_id.as_str())
                && remote["committed"].as_bool() == Some(true)
                && remote["sha_ok"].as_bool() == Some(true)
                && remote["merkle_ok"].as_bool() == Some(true)
        });
        if !matched {
            failure.get_or_insert_with(|| "missing matching verified SSH sender receipt".to_string());
        }
    }
    if !committed {
        failure.get_or_insert_with(|| "pull produced no verified local commit".to_string());
    }
    // Publication precedes the TCP receipt write. If that write fails, the
    // transport returns an error without a report even though some or all
    // files may already be published. Absence of a receipt is not proof that
    // the destination is unchanged. Keep failures conservative for retrying
    // callers, including errors that cannot identify their publication phase.
    let delivery_uncertain = received.is_err() || (committed && failure.is_some());
    print_json(&serde_json::json!({
        "event": "atp_pull", "transport": "tcp", "path": path,
        "source": args.source, "destination": args.dest,
        "committed": committed,
        "receiver": report.as_ref().map(|report| tcp_recv_json(report, Some(start.elapsed()))),
        "sender": sender_report,
        "remote_exit_ok": remote_status.as_ref().is_ok_and(ExitStatus::success),
        "delivery_uncertain": delivery_uncertain,
        "error": failure,
        "stderr_tail": last_log_lines(&stderr, 8),
    }));
    failure.map_or(Ok(()), |error| {
        Err(format!(
            "{error}; remote stderr: {}",
            last_log_lines(&stderr, 8)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pull_source_accepts_relative_and_ipv6_paths_without_shell_expansion() {
        for (source, host, path) in [
            ("host:relative tree", "host", "relative tree"),
            (
                "user@host:/a 'quoted' path",
                "user@host",
                "/a 'quoted' path",
            ),
            ("user@[::1]:./data", "user@[::1]", "./data"),
            ("h:/path", "h", "/path"),
            ("host:C:\\data", "host", "C:\\data"),
        ] {
            let parsed = source_target(source).unwrap();
            assert_eq!(parsed.ssh_host, host);
            assert_eq!(parsed.remote_path, path);
        }
        for source in [
            "local/path",
            ":/path",
            "host:",
            "-N:/path",
            "bad host:/path",
        ] {
            assert!(source_target(source).is_err(), "{source}");
        }
    }

    #[test]
    fn pull_sender_options_end_before_literal_source_and_forward_only_loopback() {
        let args = PullArgs::try_parse_from([
            "pull",
            "host:-source",
            "dest",
            "--include=/keep this file",
            "--exclude=--secret",
            "--filter=- *",
            "--no-delta",
            "--sparse-files",
            "--bwlimit=1234",
        ])
        .unwrap();
        let remote = source_target(&args.source).unwrap();
        let tunnel = bond_pull_ssh_tunnel_plan("127.0.0.1:2345".parse().unwrap(), 3456);
        let argv = sender_argv(&args, &remote, Some(tunnel.donor_dial));
        assert_eq!(&argv[argv.len() - 3..], ["--", "-source", "127.0.0.1:3456"]);
        let send_args = SendArgs::try_parse_from(&argv[1..]).unwrap();
        let filter = send_filter(&send_args);
        assert!(filter.is_path_included("keep this file"));
        assert!(!filter.is_path_included("--secret"));
        assert!(!filter.is_path_included("other"));
        assert!(args.sparse_files);
        assert!(!argv.iter().any(|arg| arg == "--sparse-files"));
        assert!(argv.iter().any(|arg| arg == "--no-delta"));
        assert!(!argv.iter().any(|arg| arg == "--allow-plaintext"));
        assert_eq!(tunnel.forward_spec, "127.0.0.1:3456:127.0.0.1:2345");
    }

    #[test]
    fn pull_worker_limits_reject_values_that_cannot_build_a_runtime() {
        for workers in ["0", "65", "65536"] {
            assert!(
                PullArgs::try_parse_from(["pull", "host:path", "dest", "--workers", workers,])
                    .is_err()
            );
        }
        assert!(
            PullArgs::try_parse_from(["pull", "host:path", "dest", "--workers", "64",]).is_ok()
        );
    }
}
