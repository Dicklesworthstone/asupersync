# MySQL and TLS

This page used to list missing parts of TLS in the MySQL client. They have been
implemented since. It now says what the client does; the source is
`src/database/mysql.rs`.

## Turning TLS on

TLS needs the crate feature `tls` and an `ssl-mode` in the URL, or `ssl_mode` in
`MySqlConnectOptions`.

| `ssl-mode` | What happens |
| --- | --- |
| `disabled` (the default) | The connection is not encrypted. |
| `preferred` | Verified TLS. The connection fails if the server does not offer it. |
| `required` | The same as `preferred`. |

- `preferred` does not fall back to plaintext, unlike the mode of that name in
  MySQL's own clients. The server's greeting is not authenticated, so a missing
  TLS offer can come from an attacker.
- The key can also be written `ssl_mode`, `sslmode` or `sslMode`. Other keys are
  ignored: `ssl=true` or `useSSL=true` leaves the connection unencrypted.
- Without the feature `tls`, both TLS modes fail with `MySqlError::TlsRequired`.
- TLS is not used over a Unix-domain socket. A socket host with a TLS mode fails.
- `MySqlConnection::is_tls` says whether the connection uses TLS.

## Which certificates are trusted

The server's certificate must be valid for the host in the URL. The trusted roots
come from:

- the Mozilla roots, with the crate feature `tls-webpki-roots`;
- the PEM file named by the environment variable `SSL_CERT_FILE`;
- your own `TlsConnector`, passed to `MySqlConnection::connect_with_tls_connector`.
  It can also hold a client certificate. The two sources above are then not used.

With none of the three, no certificate is accepted.

## Passwords

No password or password hash is sent before TLS is established in a TLS mode.

| Account plugin | Without TLS | With TLS |
| --- | --- | --- |
| `caching_sha2_password` | Works while the server has the password in its cache. Otherwise it fails and the password is not sent. | Works |
| `sha256_password` | Fails. The RSA exchange is not implemented. | Works |
| `mysql_native_password` | Refused unless `insecure_legacy_mysql_native_password` is set. | The same |

A server on a Unix-domain socket can receive the password for
`caching_sha2_password`, as with MySQL's own client library.

## Tests

`tests/conformance_mysql_ssl_negotiation.rs` and the `tls` tests in
`src/database/mysql_tests.rs` run these cases against a scripted server on a local
socket: the TLS handshake with both SHA-2 plugins, an untrusted certificate, and a
server that does not offer TLS. They do not use a real MySQL server.

## Protocol reference

- [SSL request packet](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_ssl_request.html)
- [Connection phase](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html)
