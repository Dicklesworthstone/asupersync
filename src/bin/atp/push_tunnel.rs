//! A loopback-only ATP push carried by an owned OpenSSH stdio forward.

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

struct Sessions {
    receiver: OwnedSsh,
    forward: OwnedSsh,
    receiver_stderr: mpsc::Receiver<String>,
}

fn open_forward(
    options: &[String],
    host: &str,
    peer: SocketAddr,
) -> io::Result<(UnixStream, OwnedSsh)> {
    // Only these processes have descriptors for the local end. There is no
    // local TCP listen port for an unrelated process to connect to or replace.
    let (local, ssh) = UnixStream::pair()?;
    let input = OwnedFd::from(ssh.try_clone()?);
    let output = OwnedFd::from(ssh);
    let child = ssh_options_command(options)
        .args(["-T", "-x", "-S", "none", "-W"])
        .arg(peer.to_string())
        .arg("--")
        .arg(host)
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
        Sessions {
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
        transport_tcp::send_path_with_connector(
            &cx,
            connect,
            &source,
            cfg,
            &peer_id,
            &filter,
            options,
            move |done, total| print_tcp_send_progress(started, done, total),
        )
        .await
    }));
    // On any pre-receipt error, dropping the channel also drains and reaps
    // any children handed off by the connector. No failure is auto-retried.
    let sent = result.map_err(|error| format!("send through SSH: {error}"))?;
    let mut sessions = owner
        .try_recv()
        .map_err(|_| "missing SSH tunnel owner".to_owned())?;
    let mut report = tcp_send_json(&sent, Some(started.elapsed()));
    report["path"] = serde_json::json!("ssh");
    let forward = wait_child_timeout(
        &mut sessions.forward.0,
        Duration::from_secs(60),
        "SSH data tunnel",
    )
    .and_then(|status| {
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "SSH data tunnel exited with {status} after local send completion"
            ))
        }
    });
    let (mut report, receiver_error) = finish_ssh_send_attempt(
        &mut sessions.receiver.0,
        &sessions.receiver_stderr,
        Ok(report),
        false,
    )
    .map_err(|failure| failure.message)?;
    let forward_error = forward.err();
    if let Some(error) = &receiver_error {
        report["ssh_receiver_error"] = serde_json::json!(error);
    }
    if let Some(error) = &forward_error {
        report["ssh_tunnel_error"] = serde_json::json!(error);
    }
    let error = receiver_error.or(forward_error);
    if let Some(error) = &error {
        report["error"] = serde_json::json!(error);
    }
    print_json(&report);
    error.map_or(Ok(()), Err)
}
