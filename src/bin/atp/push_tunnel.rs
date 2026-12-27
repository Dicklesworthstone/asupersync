//! ATP pushes through an owned SSH command channel or a loopback forward.

#[allow(clippy::wildcard_imports)]
use super::*;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

struct OwnedSsh(Child);

impl Drop for OwnedSsh {
    fn drop(&mut self) {
        terminate_and_reap(&mut self.0);
    }
}

enum Sessions {
    Command(OwnedSsh),
    Forwarded {
        receiver: OwnedSsh,
        forward: OwnedSsh,
        receiver_stderr: mpsc::Receiver<String>,
    },
}

fn open_forward(
    options: &[String],
    host: &str,
    peer: SocketAddr,
) -> io::Result<(UnixStream, OwnedSsh)> {
    let mut command = ssh_options_command(options);
    command
        .args(["-T", "-x", "-S", "none", "-W"])
        .arg(peer.to_string())
        .arg("--")
        .arg(host);
    open_ssh_stream(command)
}

fn open_ssh_stream(mut command: ProcessCommand) -> io::Result<(UnixStream, OwnedSsh)> {
    // Only these processes have descriptors for the local end. There is no
    // local TCP listen port for an unrelated process to connect to or replace.
    let (local, ssh) = UnixStream::pair()?;
    let input = OwnedFd::from(ssh.try_clone()?);
    let output = OwnedFd::from(ssh);
    let child = command
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::inherit())
        .spawn()?;
    Ok((local, OwnedSsh(child)))
}

fn start(
    mut args: SendArgs,
    remote: RemoteTarget,
) -> Result<(UnixStream, SocketAddr, Sessions), String> {
    validate_ssh_secret_stdin_options(&args.ssh_options)?;
    args.ssh_options = bond_pull_ssh_session_options(&args.ssh_options);
    if args.ssh_stdio {
        // This mode requires a Unix receiver. Avoid even a shell-probe session.
        validate_posix_ssh_bootstrap(&args, &remote)?;
        let mut argv = vec![
            args.remote_atp.clone(),
            "__recv-stdio".to_string(),
            "--peer-id".to_string(),
            format!("{}-remote", args.peer_id),
            "--workers".to_string(),
            args.workers.max(1).to_string(),
            "--max-bytes".to_string(),
            args.max_bytes.to_string(),
        ];
        if args.no_delta {
            argv.push("--no-delta".to_string());
        }
        if args.sparse_files {
            argv.push("--sparse-files".to_string());
        }
        argv.extend(args.mirror.receiver_option());
        argv.extend(["--".to_string(), remote.remote_path.clone()]);
        // Ignore forwards configured in ssh_config. This channel runs only
        // the remote receiver command, with ATP frames on its stdin/stdout.
        let mut options = vec!["-o".to_string(), "ClearAllForwardings=yes".to_string()];
        options.extend(args.ssh_options);
        let mut command = ssh_base_command(&options, &remote.ssh_host);
        command.arg(remote_shell_command(RemoteShell::Posix, &argv)?);
        let (stream, receiver) = open_ssh_stream(command)
            .map_err(|error| format!("start SSH command channel: {error}"))?;
        // No IP socket exists. The endpoint is a diagnostic label for the framing API.
        let peer = SocketAddr::from(([127, 0, 0, 1], 0));
        return Ok((stream, peer, Sessions::Command(receiver)));
    }
    args.remote_listen = SocketAddr::from(([127, 0, 0, 1], 0));
    let shell = resolve_remote_shell(args.remote_shell, &args.ssh_options, &remote.ssh_host)?;
    validate_ssh_bootstrap(shell, &args, &remote)?;
    let mut receiver = OwnedSsh(spawn_remote_receiver(&args, &remote, None, shell)?);
    let (port, receiver_stderr) = wait_for_remote_ready(
        &mut receiver.0,
        Duration::from_secs(args.ssh_ready_timeout_secs.max(1)),
        None,
        Transport::Tcp,
        0,
    )?;
    let peer = SocketAddr::from(([127, 0, 0, 1], port));
    let (stream, forward) = open_forward(&args.ssh_options, &remote.ssh_host, peer)
        .map_err(|error| format!("start SSH stdio forwarding: {error}"))?;
    Ok((
        stream,
        peer,
        Sessions::Forwarded {
            receiver,
            forward,
            receiver_stderr,
        },
    ))
}

pub(super) fn run(args: SendArgs, remote: RemoteTarget) -> Result<(), String> {
    let runtime = build_runtime(args.workers)?;
    let source = args.source.clone();
    let peer_id = args.peer_id.clone();
    let filter = send_filter(&args);
    let mirror_request = args.mirror.request();
    let cfg = tcp_config(args.max_bytes, !args.no_delta);
    let options = SendOptions::new()
        .with_compression(args.compress.mode())
        .with_bandwidth_limit(normalize_bwlimit_bps(args.bwlimit_bps)?);
    print_compression_offer(args.compress);
    let (handles, owner) = mpsc::channel();
    let started = Instant::now();
    let result = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("tunneled sender context");
        // Delay remote startup until the source manifest is ready. A large
        // local hashing pass must not consume the receiver's accept deadline.
        let connect = async move {
            let (stream, peer, sessions) =
                asupersync::runtime::spawn_blocking::spawn_blocking_io(move || {
                    start(args, remote).map_err(io::Error::other)
                })
                .await?;
            let stream = asupersync::net::unix::UnixStream::from_std(stream)?;
            handles
                .send(sessions)
                .map_err(|_| io::Error::other("SSH tunnel owner exited"))?;
            Ok((stream, peer))
        };
        let progress = move |done, total| print_tcp_send_progress(started, done, total);
        if let Some(request) = mirror_request {
            transport_tcp::send_path_mirrored_with_connector(
                &cx, connect, &source, cfg, &peer_id, options, request, progress,
            )
            .await
            .map(|sent| (sent.report, Some(sent.mirror)))
        } else {
            transport_tcp::send_path_with_connector(
                &cx, connect, &source, cfg, &peer_id, &filter, options, progress,
            )
            .await
            .map(|report| (report, None))
        }
    }));
    // On any pre-receipt error, dropping the channel also drains and reaps
    // any children handed off by the connector. No failure is auto-retried.
    let (sent, mirrored) = result.map_err(|error| format!("send through SSH: {error}"))?;
    let sessions = owner
        .try_recv()
        .map_err(|_| "missing SSH tunnel owner".to_owned())?;
    let mut report = tcp_send_json(&sent, Some(started.elapsed()));
    mirror::finish_send_report(&mut report, mirrored.as_ref());
    let (receiver_error, forward_error) = match sessions {
        Sessions::Command(mut receiver) => {
            report["path"] = serde_json::json!("ssh-stdio");
            (
                wait_after_receipt(&mut receiver, "SSH receiver command").err(),
                None,
            )
        }
        Sessions::Forwarded {
            mut receiver,
            mut forward,
            receiver_stderr,
        } => {
            report["path"] = serde_json::json!("ssh");
            let forward_error = wait_after_receipt(&mut forward, "SSH data tunnel").err();
            let finished =
                finish_ssh_send_attempt(&mut receiver.0, &receiver_stderr, Ok(report), false)
                    .map_err(|failure| failure.message)?;
            report = finished.0;
            (finished.1, forward_error)
        }
    };
    if let Some(error) = &receiver_error {
        report["ssh_receiver_error"] = serde_json::json!(error);
    }
    if let Some(error) = &forward_error {
        report["ssh_tunnel_error"] = serde_json::json!(error);
    }
    let error = receiver_error
        .or(forward_error)
        .or_else(|| mirror::report_error(&report));
    if let Some(error) = &error {
        report["error"] = serde_json::json!(error);
    }
    print_json(&report);
    error.map_or(Ok(()), Err)
}

fn wait_after_receipt(child: &mut OwnedSsh, label: &str) -> Result<(), String> {
    let status = wait_child_timeout(&mut child.0, Duration::from_secs(60), label)?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "{label} exited with {status} after local send completion"
        ))
    }
}
