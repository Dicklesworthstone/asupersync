//! HTTP/2 CONNECT Method Handling Conformance Test Runner
//!
//! Drives the production `asupersync` HTTP/2 client (`Http2Client` / `Http2Tunnel`)
//! and the independent `h2` reference client through equivalent loopback HTTP/2 proxy
//! sessions per RFC 9113 §8.5 (RFC 7540 §8.3).
//!
//! Usage:
//!   cargo run --locked --manifest-path conformance/Cargo.toml --bin h2_connect_method_conformance
//!   cargo run --locked --manifest-path conformance/Cargo.toml --bin h2_connect_method_conformance -- --format json
//!   cargo run --locked --manifest-path conformance/Cargo.toml --bin h2_connect_method_conformance -- --format summary

use asupersync_conformance::{
    ConnectBackendConfig, ConnectMethodComplianceReport, ConnectMethodConformanceTester,
    ConnectMethodTestVerdict,
};
use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "h2_connect_method_conformance")]
#[command(about = "HTTP/2 CONNECT method handling conformance tester")]
struct Args {
    /// Output format for results
    #[arg(long, default_value = "markdown")]
    format: OutputFormat,

    /// Output file path (defaults to stdout)
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// Run specific test case by ID
    #[arg(long)]
    test_case: Option<String>,

    /// Disable a backend to verify fail-closed unrun reporting
    #[arg(long, value_enum)]
    disable_backend: Vec<BackendArg>,

    /// Verbose logging
    #[arg(long, short)]
    verbose: bool,

    /// Timeout in seconds for test execution
    #[arg(long, default_value = "30")]
    timeout: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Json,
    Markdown,
    Summary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendArg {
    Asupersync,
    H2,
}

fn reference_scope_line(config: &ConnectBackendConfig) -> String {
    if config.enable_asupersync && config.enable_h2 {
        "Live loopback HTTP/2 CONNECT differential suite: production asupersync vs h2 reference"
            .to_string()
    } else {
        format!(
            "Live CONNECT backend unavailable (asupersync={}, h2={}); unrun pairs fail closed",
            config.enable_asupersync, config.enable_h2
        )
    }
}

fn build_replay_command(args: &Args) -> String {
    let format_str = match args.format {
        OutputFormat::Json => "json",
        OutputFormat::Markdown => "markdown",
        OutputFormat::Summary => "summary",
    };
    let mut cmd = format!(
        "cargo run --locked --manifest-path conformance/Cargo.toml --bin h2_connect_method_conformance -- --format {format_str}"
    );
    if let Some(case_id) = &args.test_case {
        cmd.push_str(&format!(" --test-case {case_id}"));
    }
    for backend in &args.disable_backend {
        let label = match backend {
            BackendArg::Asupersync => "asupersync",
            BackendArg::H2 => "h2",
        };
        cmd.push_str(&format!(" --disable-backend {label}"));
    }
    cmd
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if args.verbose {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug")).init();
    }

    let backend_config = ConnectBackendConfig {
        enable_asupersync: !args.disable_backend.contains(&BackendArg::Asupersync),
        enable_h2: !args.disable_backend.contains(&BackendArg::H2),
        peer_response_override: None,
    };

    let mut tester = ConnectMethodConformanceTester::with_backend_config(backend_config.clone());
    tester.replay_command = build_replay_command(&args);

    if let Some(test_id) = &args.test_case {
        tester.test_cases.retain(|case| case.id == *test_id);
        if tester.test_cases.is_empty() {
            eprintln!("❌ Test case '{}' not found", test_id);
            std::process::exit(1);
        }
    }

    if args.format != OutputFormat::Json {
        println!("🔧 HTTP/2 CONNECT Method Handling Conformance Tester");
        println!("   {}", reference_scope_line(&backend_config));
        println!(
            "   Focus: Real loopback HTTP/2 proxy CONNECT sessions (production asupersync vs h2)"
        );
        println!();
    }

    let timeout_duration = std::time::Duration::from_secs(args.timeout);
    let report = match tokio::time::timeout(timeout_duration, tester.run_all_tests()).await {
        Ok(report) => report,
        Err(_) => {
            eprintln!("❌ Tests timed out after {} seconds", args.timeout);
            std::process::exit(1);
        }
    };

    let output = match args.format {
        OutputFormat::Json => serde_json::to_string_pretty(&report)?,
        OutputFormat::Markdown => tester.generate_markdown_report(&report),
        OutputFormat::Summary => generate_summary_output(&report),
    };

    match args.output {
        Some(path) => {
            std::fs::write(&path, &output)?;
            if args.format != OutputFormat::Json {
                println!("📝 Report written to: {}", path.display());
            }
        }
        None => {
            println!("{output}");
        }
    }

    print_test_summary(&report);
    std::process::exit(exit_code(&report));
}

/// Generate a concise summary output.
fn generate_summary_output(report: &ConnectMethodComplianceReport) -> String {
    let mut output = String::new();

    output.push_str("HTTP/2 CONNECT METHOD HANDLING CONFORMANCE SUMMARY\n");
    output.push_str("==================================================\n\n");

    output.push_str(&format!("Test Run: {}\n", report.test_run_id));
    output.push_str(&format!("Timestamp: {}\n", report.timestamp));
    output.push_str(&format!("Revision: {}\n", report.revision));
    output.push_str(&format!("Target: {}\n", report.target));
    output.push_str(&format!("Features: {}\n", report.features));
    output.push_str(&format!("Replay: {}\n", report.replay_command));
    output.push_str(&format!(
        "Executed Pairs: {} / {}\n\n",
        report.summary.executed_pairs, report.summary.total_pairs
    ));

    output.push_str("RESULTS:\n");
    output.push_str(&format!("  ✅ Passed: {}\n", report.summary.passed));
    output.push_str(&format!("  ❌ Failed: {}\n", report.summary.failed));
    output.push_str(&format!("  ⏭️  Unrun: {}\n", report.summary.unrun));
    output.push_str(&format!(
        "  ⚠️  Expected Failures: {}\n",
        report.summary.expected_failures
    ));
    output.push_str(&format!(
        "  🔁 Executed Pairs: {} / {}\n\n",
        report.summary.executed_pairs, report.summary.total_pairs
    ));

    output.push_str(&format!(
        "Compliance Score: {:.1}%\n",
        report.summary.compliance_score * 100.0
    ));

    if report.summary.failed > 0 {
        output.push_str("\nFAILURES:\n");
        for result in &report.results {
            if result.verdict == ConnectMethodTestVerdict::Fail {
                output.push_str(&format!(
                    "  ❌ {}: {}\n",
                    result.case_id,
                    result.error.as_deref().unwrap_or("Unknown error")
                ));
                output.push_str(&format!(
                    "     Status: asupersync={:?}, h2={:?}; Tunnel established: asupersync={}, h2={}\n",
                    result.asupersync_response_status,
                    result.h2_response_status,
                    result.asupersync_tunnel_established,
                    result.h2_tunnel_established
                ));
            }
        }
    }

    if report.summary.unrun > 0 {
        output.push_str("\nUNRUN:\n");
        for result in &report.results {
            if !result.pair_executed {
                output.push_str(&format!(
                    "  ⏭️  {}: {}\n",
                    result.case_id,
                    result.error.as_deref().unwrap_or("Backend unavailable")
                ));
            }
        }
    }

    output.push_str("\nSESSION ANALYSIS:\n");
    for result in &report.results {
        if !result.pair_executed {
            output.push_str(&format!(
                "  ⏭️  {}: unrun ({}ms)\n",
                result.case_id, result.test_duration_ms
            ));
            continue;
        }

        let asup_term = result
            .asupersync_observation
            .as_ref()
            .map(|o| format!("{:?}", o.termination))
            .unwrap_or_else(|| "None".to_string());
        let h2_term = result
            .h2_observation
            .as_ref()
            .map(|o| format!("{:?}", o.termination))
            .unwrap_or_else(|| "None".to_string());
        output.push_str(&format!(
            "  📊 {}: verdict={} status={:?}/{:?} tunnel={}/{} term={}/{} ({}ms)\n",
            result.case_id,
            result.verdict,
            result.asupersync_response_status,
            result.h2_response_status,
            result.asupersync_tunnel_established,
            result.h2_tunnel_established,
            asup_term,
            h2_term,
            result.test_duration_ms
        ));
    }

    output
}

/// Print test summary to stderr.
fn print_test_summary(report: &ConnectMethodComplianceReport) {
    eprintln!("╭─ HTTP/2 CONNECT METHOD HANDLING CONFORMANCE RESULTS ─╮");
    eprintln!("│  {}", final_status_line(report));
    eprintln!(
        "│  🔁 Executed Pairs: {} / {}",
        report.summary.executed_pairs, report.summary.total_pairs
    );
    eprintln!(
        "│  ✅ Passed: {}  ❌ Failed: {}  ⏭️ Unrun: {}",
        report.summary.passed, report.summary.failed, report.summary.unrun
    );
    eprintln!(
        "│  🔎 Revision: {}  Target: {}",
        report.revision, report.target
    );
    eprintln!("╰───────────────────────────────────────────────────────╯");
}

fn exit_code(report: &ConnectMethodComplianceReport) -> i32 {
    if report.total_cases == 0
        || report.summary.failed > 0
        || report.summary.unrun > 0
        || report.summary.executed_pairs < report.summary.total_pairs
    {
        1
    } else {
        0
    }
}

fn final_status_line(report: &ConnectMethodComplianceReport) -> String {
    if report.total_cases == 0 || report.summary.executed_pairs == 0 {
        format!(
            "⏭️  UNRUN / NO EXECUTABLE COVERAGE ({} unrun)",
            report.summary.unrun
        )
    } else if report.summary.failed > 0 {
        format!(
            "❌ {} FAILED, {} UNRUN ({} / {} pairs executed)",
            report.summary.failed,
            report.summary.unrun,
            report.summary.executed_pairs,
            report.summary.total_pairs
        )
    } else if report.summary.unrun > 0 {
        format!(
            "⚠️  INCOMPLETE COVERAGE ({} unrun, {} / {} pairs executed)",
            report.summary.unrun, report.summary.executed_pairs, report.summary.total_pairs
        )
    } else {
        format!(
            "✅ live HTTP/2 CONNECT reference matched ({} / {} pairs)",
            report.summary.executed_pairs, report.summary.total_pairs
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync_conformance::{
        ConnectBackendId, PeerResponseOverride, PeerResponseOverrideKind,
    };

    fn synthetic_report(
        total_cases: usize,
        failed: usize,
        unrun: usize,
    ) -> ConnectMethodComplianceReport {
        let executed_pairs = total_cases.saturating_sub(unrun);
        let passed = executed_pairs.saturating_sub(failed);
        ConnectMethodComplianceReport {
            test_run_id: "synthetic".to_string(),
            timestamp: "2026-12-17T00:00:00Z".to_string(),
            revision: "test-rev".to_string(),
            target: "test-target".to_string(),
            features: "default".to_string(),
            replay_command: "cargo test".to_string(),
            backends: ConnectBackendConfig::default(),
            total_cases,
            results: Vec::new(),
            summary: asupersync_conformance::ConnectMethodComplianceSummary {
                passed,
                failed,
                expected_failures: 0,
                skipped: unrun,
                unrun,
                executed_pairs,
                total_pairs: total_cases,
                total: total_cases,
                compliance_score: if total_cases > 0 && executed_pairs > 0 {
                    passed as f64 / total_cases as f64
                } else {
                    0.0
                },
            },
        }
    }

    #[test]
    fn exit_code_is_nonzero_when_any_pair_is_unrun_or_failed() {
        assert_eq!(exit_code(&synthetic_report(0, 0, 0)), 1);
        assert_eq!(exit_code(&synthetic_report(4, 0, 4)), 1);
        assert_eq!(exit_code(&synthetic_report(4, 0, 1)), 1);
        assert_eq!(exit_code(&synthetic_report(4, 1, 0)), 1);
        assert_eq!(exit_code(&synthetic_report(4, 0, 0)), 0);
    }

    #[test]
    fn final_status_does_not_claim_match_when_unrun() {
        let report = synthetic_report(4, 0, 4);
        let status = final_status_line(&report);
        assert!(status.contains("UNRUN"));
        assert!(!status.contains("matched"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_runner_passes_all_pairs_and_exits_zero() {
        let mut tester = ConnectMethodConformanceTester::new();
        let report = tester.run_all_tests().await;

        assert_eq!(exit_code(&report), 0);
        assert_eq!(report.summary.executed_pairs, report.summary.total_pairs);
        assert_eq!(report.summary.failed, 0);
        assert_eq!(report.summary.unrun, 0);

        let summary = generate_summary_output(&report);
        assert!(summary.contains("Revision:"));
        assert!(summary.contains("Target:"));
        assert!(summary.contains("Features:"));
        assert!(summary.contains("Replay:"));
        assert!(summary.contains(&format!(
            "Executed Pairs: {} / {}",
            report.summary.executed_pairs, report.summary.total_pairs
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_runner_exits_nonzero_on_peer_override_mismatch() {
        let config = ConnectBackendConfig {
            enable_asupersync: true,
            enable_h2: true,
            peer_response_override: Some(PeerResponseOverride {
                case_id: "CONNECT-001".to_string(),
                backend: ConnectBackendId::H2,
                kind: PeerResponseOverrideKind::OverrideStatus(403),
            }),
        };
        let mut tester = ConnectMethodConformanceTester::with_backend_config(config);
        tester.test_cases.retain(|c| c.id == "CONNECT-001");
        let report = tester.run_all_tests().await;

        assert_eq!(exit_code(&report), 1);
        assert_eq!(report.summary.failed, 1);
        assert_eq!(report.summary.unrun, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_runner_exits_nonzero_when_backend_removed() {
        let config = ConnectBackendConfig {
            enable_asupersync: true,
            enable_h2: false,
            peer_response_override: None,
        };
        let mut tester = ConnectMethodConformanceTester::with_backend_config(config);
        tester.test_cases.retain(|c| c.id == "CONNECT-001");
        let report = tester.run_all_tests().await;

        assert_eq!(exit_code(&report), 1);
        assert_eq!(report.summary.executed_pairs, 0);
        assert_eq!(report.summary.unrun, 1);
        assert_eq!(report.summary.failed, 0);
    }
}
