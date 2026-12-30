//! Containers for tests that need a real server.
//!
//! Such a test runs only when somebody asks for it. It is `#[ignore]`d, so a plain `cargo test`
//! shows it as ignored and never calls Docker, and [`Container::run`] refuses unless
//! `REAL_CONTAINER_TESTS=true`. A test that was asked for fails without its server; it never passes
//! without one. `scripts/ci/run_real_server_suite.sh` runs a target in this way.

use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// The variable that lets a test start containers on this machine.
pub const CONTAINERS: &str = "REAL_CONTAINER_TESTS";

/// Fails the test unless `variable` is `true`. `need` completes the sentence "this test …".
pub fn require(variable: &str, need: &str) {
    assert!(
        std::env::var(variable).is_ok_and(|value| value == "true"),
        "this test {need}: set {variable}=true to allow that on this machine"
    );
}

fn docker(arguments: &[&str]) -> Output {
    Command::new("docker")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("docker {}: {error}", arguments[0]))
}

/// Both streams of a command, for the message of a failed test.
pub fn text(output: &Output) -> String {
    format!(
        "{}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A container of its own name. It goes away with this value, also when the test fails.
pub struct Container {
    name: String,
}

impl Container {
    /// Starts `image`, with `options` for Docker and `command` for the container.
    pub fn run(prefix: &str, options: &[&str], image: &str, command: &[&str]) -> Self {
        require(CONTAINERS, "starts a container");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time since 1970");
        // The value comes before the command: `docker run` can fail after it has created a container.
        let container = Self {
            name: format!(
                "asupersync-{prefix}-{}-{}",
                std::process::id(),
                now.as_nanos()
            ),
        };
        let output = docker(
            &[
                &["run", "--detach", "--name", &container.name][..],
                options,
                &[image],
                command,
            ]
            .concat(),
        );
        assert!(
            output.status.success(),
            "docker run {image}: {}",
            text(&output)
        );
        container
    }

    /// The port of this machine that leads to `internal` in the container.
    #[allow(dead_code)] // a target that works only inside its container needs no port
    pub fn port(&self, internal: u16) -> u16 {
        let internal = internal.to_string();
        let started = Instant::now();
        loop {
            let output = docker(&["port", &self.name, &internal]);
            let port = String::from_utf8_lossy(&output.stdout)
                .lines()
                .find_map(|line| line.rsplit(':').next()?.trim().parse().ok());
            if let Some(port) = port {
                return port;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "{} has no port for {internal}: {}",
                self.name,
                text(&output)
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Runs `command` in the container.
    pub fn exec(&self, command: &[&str]) -> Output {
        docker(&[&["exec", &self.name][..], command].concat())
    }

    /// Waits until `probe` succeeds in the container.
    pub fn wait_until(&self, probe: &[&str], patience: Duration) {
        let started = Instant::now();
        loop {
            let output = self.exec(probe);
            if output.status.success() {
                return;
            }
            assert!(
                started.elapsed() < patience,
                "{} is not ready after {patience:?}: {}",
                self.name,
                text(&output)
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // The only thing this removes is the container that `run` has named and created.
        let _ = Command::new("docker")
            .args(["rm", "--force", "--volumes", &self.name])
            .output();
    }
}
