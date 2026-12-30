//! What a MariaDB container offers, asked with the client inside the container.
//!
//! These tests say that the image starts, which authentication plugin it uses and that it reports
//! its TLS status. They do not connect with this crate: `tests/mysql_real_server.rs` and
//! `tests/database_e2e.rs` do that.

use std::process::Output;
use std::time::Duration;

#[path = "support/containers.rs"]
mod containers;

use containers::{Container, text};

const MARIADB_IMAGE: &str = "mariadb:10.5";
const NATIVE_PASSWORD: &str = "--default-authentication-plugin=mysql_native_password";

/// Waits until the server answers over TCP. It answers a refused `user`, too.
///
/// A fresh MariaDB container initializes its system tables before it
/// listens on TCP. With this file's containers starting in parallel on a
/// loaded worker that took over 30 s (hz4, 2026-10-01), so allow 90 s.
fn wait_for_mysql(container: &Container, user: &str) {
    container.wait_until(
        &[
            "mysqladmin",
            "ping",
            "--protocol=tcp",
            "-h",
            "127.0.0.1",
            "-u",
            user,
            "-ptestpass",
        ],
        Duration::from_secs(90),
    );
}

fn query(container: &Container, user: &str, sql: &str) -> Output {
    let output = container.exec(&[
        "mysql",
        "--protocol=tcp",
        "-h",
        "127.0.0.1",
        "-u",
        user,
        "-ptestpass",
        "-e",
        sql,
    ]);
    assert!(
        output.status.success(),
        "{sql} as {user}: {}",
        text(&output)
    );
    output
}

#[test]
#[ignore = "starts containers: REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
fn a_user_of_the_container_can_log_in() {
    let container = Container::run(
        "mysql-login",
        &[
            "-e",
            "MYSQL_ROOT_PASSWORD=testpass",
            "-e",
            "MYSQL_DATABASE=asupersync_test",
            "-e",
            "MYSQL_USER=testuser",
            "-e",
            "MYSQL_PASSWORD=testpass",
        ],
        MARIADB_IMAGE,
        &[NATIVE_PASSWORD],
    );
    wait_for_mysql(&container, "testuser");

    let answer = query(&container, "testuser", "SELECT CURRENT_USER();");
    assert!(
        String::from_utf8_lossy(&answer.stdout).contains("testuser@"),
        "the server knows this client by another name: {}",
        text(&answer)
    );
}

#[test]
#[ignore = "starts containers: REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
fn root_uses_the_native_password_plugin() {
    let container = Container::run(
        "mysql-plugin",
        &["-e", "MYSQL_ROOT_PASSWORD=testpass"],
        MARIADB_IMAGE,
        &[NATIVE_PASSWORD],
    );
    wait_for_mysql(&container, "root");

    let answer = query(
        &container,
        "root",
        "SELECT plugin FROM mysql.user WHERE user='root';",
    );
    assert!(
        String::from_utf8_lossy(&answer.stdout).contains("mysql_native_password"),
        "auth plugin query did not report mysql_native_password: {}",
        text(&answer)
    );
}

#[test]
#[ignore = "starts containers: REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
fn the_server_reports_its_tls_status() {
    let container = Container::run(
        "mysql-tls",
        &["-e", "MYSQL_ROOT_PASSWORD=testpass"],
        MARIADB_IMAGE,
        &[],
    );
    wait_for_mysql(&container, "root");

    let answer = query(&container, "root", "SHOW STATUS LIKE 'Ssl%';");
    assert!(
        String::from_utf8_lossy(&answer.stdout).contains("Ssl_cipher"),
        "SSL status query did not report Ssl_cipher: {}",
        text(&answer)
    );
}
