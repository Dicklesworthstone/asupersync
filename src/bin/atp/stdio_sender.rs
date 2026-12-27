//! Send a selected tree on the authenticated SSH command's standard streams.

#[allow(clippy::wildcard_imports)]
use super::*;

#[derive(clap::Args)]
pub(super) struct StdioSenderArgs {
    source: PathBuf,
    #[command(flatten)]
    selection: SourceSelection,
    #[arg(long, default_value_t = DEFAULT_MAX_TRANSFER_BYTES, value_parser = clap::value_parser!(u64).range(1..))]
    max_bytes: u64,
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=64))]
    workers: u16,
    #[arg(long, value_enum, default_value_t = Compress::Off)]
    compress: Compress,
    #[arg(long = "bwlimit")]
    bwlimit_bps: Option<u64>,
    #[arg(long)]
    no_delta: bool,
}

pub(super) fn run(args: StdioSenderArgs) -> Result<(), String> {
    let filter = args.selection.compile();
    validate_user_transfer_namespace_filtered(&args.source, &filter)?;
    validate_requested_compression(Transport::Tcp, args.compress)?;
    let options = SendOptions::new()
        .with_compression(args.compress.mode())
        .with_bandwidth_limit(normalize_bwlimit_bps(args.bwlimit_bps)?);
    let config = tcp_config(args.max_bytes, !args.no_delta);
    let runtime = build_runtime(usize::from(args.workers))?;
    let start = Instant::now();
    let sent = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("stdio sender context");
        let connect = async {
            let peer = SocketAddr::from(([127, 0, 0, 1], 0));
            Ok((stdio_receiver::StdioStream::new(), peer))
        };
        transport_tcp::send_path_with_connector(
            &cx, connect, &args.source, config, "atp-sender", &filter, options,
            |_, _| {},
        ).await
    }));
    // This one-shot command owns its streams. The transfer has finished; a
    // blocked OS pipe must not delay exit after a protocol timeout.
    runtime.shutdown_background();
    let report = sent.map_err(|error| format!("send through SSH command: {error}"))?;
    // stdout is binary protocol only. The pull owner captures stderr and
    // presents the verified sender and receiver reports together.
    eprintln!("{}", tcp_send_json(&report, Some(start.elapsed())));
    Ok(())
}
