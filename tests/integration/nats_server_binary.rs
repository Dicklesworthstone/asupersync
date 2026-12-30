//! The `nats-server` that the real-server tests use with `NATS_SERVER_BIN=pinned`.
//!
//! It is downloaded once per target directory and checked against the digest of its release. A
//! machine without a pinned release fails the test, it does not skip it.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// As in `scripts/nats_jetstream_broker_parity_proof_runner.sh`.
const VERSION: &str = "v2.15.4";
const USER_AGENT: &str = "asupersync-agent (+https://github.com/Dicklesworthstone/asupersync)";

/// Operating system, architecture, platform and digest, from the `SHA256SUMS` of the release.
const RELEASES: [(&str, &str, &str, &str); 3] = [
    (
        "linux",
        "x86_64",
        "linux-amd64",
        "f18e89a0646174fef4eae3ba9f6e8bec96f277657f089f1c2e6b51d3f37b9d85",
    ),
    (
        "linux",
        "aarch64",
        "linux-arm64",
        "8ce448e40add804c5ed7be3fffe6d0e821d62afe4206c3241dad5c1266434d93",
    ),
    (
        "macos",
        "aarch64",
        "darwin-arm64",
        "d66e8400b8451259f3908b7098e3df59942de32266503c71ae04132b381de783",
    ),
];

fn digest(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let digest = Sha256::digest(bytes);
    Some(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(status.success(), "{command:?}: {status}");
}

/// The path of the pinned binary.
pub fn pinned() -> &'static str {
    static BINARY: OnceLock<String> = OnceLock::new();
    BINARY.get_or_init(|| {
        let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
        let (_, _, platform, expected) = RELEASES
            .iter()
            .find(|release| release.0 == os && release.1 == arch)
            .unwrap_or_else(|| panic!("no nats-server is pinned for {os} on {arch}"));
        let name = format!("nats-server-{VERSION}-{platform}");
        let directory = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(std::env::temp_dir, PathBuf::from)
            .join("external-fixtures")
            .join(&name);
        std::fs::create_dir_all(&directory).expect("directory for nats-server");
        let archive = directory.join("release.tar.gz");
        if digest(&archive).as_deref() != Some(*expected) {
            run(Command::new("curl")
                .args(["--fail", "--location", "--silent", "--show-error"])
                .args(["--user-agent", USER_AGENT, "--output"])
                .arg(&archive)
                .arg(format!(
                    "https://github.com/nats-io/nats-server/releases/download/{VERSION}/{name}.tar.gz"
                )));
        }
        assert_eq!(
            digest(&archive).as_deref(),
            Some(*expected),
            "the archive {name} is not the released one"
        );
        run(Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&directory)
            .args(["--strip-components=1", &format!("{name}/nats-server")]));
        directory.join("nats-server").display().to_string()
    })
}
