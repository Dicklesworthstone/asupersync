//! Remote half of a one-shot ATP transfer over an authenticated SSH command.
//! Stdout is the protocol stream, including the receiver's final Proof.

use super::{
    Cx, DEFAULT_MAX_TRANSFER_BYTES, build_runtime, cli_content_delta_enabled,
    create_receive_destination, handle_post_receive_delta, mirror::MirrorReceiveArgs,
    tcp_receive_config, tcp_receive_options, transport_tcp,
};
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf, Stdin, Stdout};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

#[derive(clap::Args, Debug)]
pub(super) struct StdioReceiverArgs {
    /// Destination directory for the transferred file or tree.
    dest: PathBuf,
    #[arg(long, default_value = "atp-receiver")]
    peer_id: String,
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES)]
    max_bytes: u64,
    #[arg(long, default_value_t = 4)]
    workers: usize,
    #[arg(long)]
    no_delta: bool,
    #[arg(long)]
    sparse_files: bool,
    #[command(flatten)]
    mirror: MirrorReceiveArgs,
}

pub(super) struct StdioStream {
    reader: Stdin,
    writer: Stdout,
}

impl StdioStream {
    pub(super) fn new() -> Self {
        Self {
            reader: asupersync::io::stdin(),
            writer: asupersync::io::stdout(),
        }
    }
}

impl AsyncRead for StdioStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for StdioStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

pub(super) fn run(args: StdioReceiverArgs) -> Result<(), String> {
    if !(1..=64).contains(&args.workers) {
        return Err("--workers must be between 1 and 64".to_string());
    }
    let runtime = build_runtime(args.workers)?;
    let config = tcp_receive_config(args.max_bytes, !args.no_delta, true, args.sparse_files);
    let options = tcp_receive_options(&args.mirror);
    let result = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("stdio receiver context");
        create_receive_destination(&args.dest).await?;
        let stream = StdioStream::new();
        // SSH command channels have no ATP socket endpoint. Use port zero for
        // the diagnostic address; it grants no authority.
        let peer = SocketAddr::from(([127, 0, 0, 1], 0));
        let outcome = transport_tcp::receive_stream_with_options_and_outcome(
            &cx,
            stream,
            peer,
            &args.dest,
            config,
            &args.peer_id,
            options,
        )
        .await
        .map_err(|error| error.to_string())?;
        let transfer_id = outcome.report.transfer_id;
        if let Some(error) = outcome.receipt_error {
            return Err(format!(
                "transfer {transfer_id} committed; receipt delivery failed: {error}"
            ));
        }
        handle_post_receive_delta(
            &args.dest,
            cli_content_delta_enabled(args.no_delta),
            args.max_bytes,
        )
        .map_err(|error| {
            format!("transfer {transfer_id} committed; post-receive processing failed: {error}")
        })
    }));
    // A timed-out pipe operation can outlive its ATP future, even when the
    // Proof was delivered and only the best-effort Close timed out. The
    // protocol has finished and this one-shot command owns its stdio handles.
    runtime.shutdown_background();
    result
}
