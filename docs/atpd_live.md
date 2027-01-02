# Foreground authenticated live transfer in ATP

`atp live` connects the native live-stream sender, reusable receiver, and
application-committing file sink in the standalone ATP executable on native
Unix. The source-tree `atpd-live` binary invokes the same implementation; every
`atpd-live COMMAND` example below also works as `atp live COMMAND`. This is an
explicit foreground profile with its own configuration. It does not start
`atpd start`, its PID/RPC/diagnostics services, the legacy plaintext listener, or
the QUIC bulk-transfer listener.

The shared application is in `src/bin/atpd_live/`; its source-tree wrapper is
automatically discovered at `src/bin/atpd-live.rs`. Enable `atp-cli` on a native
Unix target; that feature already enables TLS and Clap. Use the
repository-authorized RCH build/test route. Unsupported targets do not expose
`atp live`; the separate wrapper fails explicitly when its features are absent.
This profile is experimental: its commands, its configuration and its protocol
can still change. `tests/atpd_live_cli.rs` runs the built program on Linux. This
document describes the interface and is **not release-validation evidence**.

## Commands

Once the feature-enabled binary has been built:

```sh
atp live serve --config /srv/atp/receiver.json
atp live send --config /srv/atp/sender.json --input /srv/atp/input.bin
```

`serve` stays in the foreground for an external process supervisor. A `ready`
JSON line is emitted only after credentials, inbox ownership/quota scans, and
the actual TCP bind succeed. Bind port zero is supported; use the actual address
from that line in the sender configuration. No fixed-port reservation/rebind
sequence is used.

`send` reads a regular, non-symlink file using the native asynchronous file
adapter. It does not create a whole-source spool. It exits successfully only
when the native sender receives the exact final Proof and runtime shutdown is
confirmed. There is no implicit retransmission after failure or lost Proof.
Do not edit the source while sending: the protocol commits the actual bytes
read, not a separately snapshotted source inode.

## Receiver configuration

All fields below are required. Unknown fields, unsupported schema versions,
invalid types, missing files, invalid PEM, and unsupported bounds fail startup.
There is no fallback to a default config or ambient/system certificate roots.
Replace the certificate selector placeholder with the **64 hexadecimal digits
of SHA-256 over the complete client leaf certificate's DER encoding**, not its
PEM text or just its public key.

```json
{
  "schema_version": 1,
  "bind": "127.0.0.1:9443",
  "identity": {
    "certificate": "/srv/atp/server-chain.pem",
    "private_key": "/srv/atp/server.key"
  },
  "client_ca": "/srv/atp/client-ca.pem",
  "clients": [
    {
      "certificate_sha256": "REPLACE_WITH_64_HEXADECIMAL_DIGITS",
      "directory": "/srv/atp/inbox/client-a",
      "max_retained_bytes": 107374182400,
      "max_retained_entries": 1000
    }
  ],
  "max_connections": 16,
  "workers": 4,
  "epoch_bytes": 65536,
  "max_transfer_bytes": 1073741824,
  "operation_timeout_secs": 30,
  "shutdown_grace_secs": 30
}
```

Each inbox must already exist as an absolute, private Unix directory with no
group/other permission bits. The directory itself cannot be a symlink. Its
ancestors, ACLs, and same-user processes remain trusted: mode checks and
cooperative file locks are not isolation against a hostile local account.
Do not rename, replace, mutate, or externally write inbox files while serving.

Credentials and settings must be regular non-symlink files. Private-key files
must deny group/other permissions and contain exactly one key. The loader
bounds JSON to 1 MiB, each PEM input to 256 KiB, identity chains to 32
certificates, and root bundles to 128 certificates. It never prints raw config
fragments or key material on parse failures.

Both certificate-chain verification and the exact client-leaf allowlist must
succeed before a sink factory runs. The verified certificate selects its local
inbox. The peer cannot choose a filesystem path. Each admitted sink receives a
random local `.bin` filename and uses no-overwrite publication. Renewing a
client certificate requires updating its selector; this executable does not
hot-reload policy. Gracefully restart to change credentials or settings.

## Sender configuration

The `server_name` is the expected TLS identity, independently of the numeric
routing endpoint in `remote`. Provision a matching server certificate; disabling
name or certificate verification is not supported.

```json
{
  "schema_version": 1,
  "remote": "127.0.0.1:9443",
  "server_name": "atp.example.test",
  "server_ca": "/srv/atp/server-ca.pem",
  "identity": {
    "certificate": "/srv/atp/client-chain.pem",
    "private_key": "/srv/atp/client.key"
  },
  "workers": 2,
  "epoch_bytes": 65536,
  "max_transfer_bytes": 1073741824,
  "operation_timeout_secs": 30
}
```

Worker counts are 1..=32, connection capacity is 1..=1024, epochs are
1..=65536 bytes, and operation/grace durations are 1..=86400 seconds. A zero
transfer-byte limit permits only an explicitly finalized empty stream. The
receiver may narrow the sender's epoch and total-byte limits. The protocol
keeps one epoch in flight, waiting for its sink-flush acknowledgment before the
next source read. This is bounded read-ahead, not a throughput benchmark.

## Destination-initiated authenticated download

The destination can initiate the connection and request the source that the
remote operator has explicitly selected:

```sh
# On the source host: one locally selected file and one connection attempt.
atp live serve-source --config /srv/atp/source.json --input /srv/atp/export.bin

# On the destination host: establish outbound mutual TLS and publish a new file.
atp live pull --config /srv/atp/download.json --output /srv/atp/downloads/export.bin
```

`source.json` uses the unchanged receiver configuration above: its `bind`,
server identity, client CA, and exact client certificate selectors authorize
downloads. All schema fields remain required. The client inbox paths and
retained-storage quotas are unused by this read-only source command: it does
not create, scan, lock, or publish into those inboxes. The operator's `--input`
is the sole source path. It must be a regular, non-symlink file within the
configured transfer limit. Its retained handle is opened before binding, but
source content is read only after mutual TLS, the exact pull protocol, and the
bounded stream hello exchange succeed. Do not modify it during the transfer.

`download.json` uses the unchanged sender configuration above: `remote` routes
to the source listener, `server_name` verifies its TLS identity, `server_ca`
supplies explicit trust, and the client identity must be allowed by the source.
The destination chooses `--output` locally. No wire field names a remote path,
directory, or object. `atp-live-pull/1` is a distinct TLS application protocol;
neither endpoint falls back to the push or resume listener.

The output must be an absolute, new path in an existing private Unix directory.
Its filename is 1..=200 ASCII letters, digits, `.`, `_`, or `-`; `.` and `..` and
the reserved `.atp-live-` prefix are refused. Existing files and symlinks are
rejected before connecting, and final publication is independently no-clobber
to cover races. The existing `LiveFileSink` verifies the actual staging bytes,
synchronizes the file, creates the final hard link, and synchronizes the
directory before sending the final Proof. The destination retains its private
staging alias, including on failure. Authentication refusal may leave an empty
local staging file; it cannot publish a successful destination or disclose the
source contents. Protect retained aliases as described below.

The source emits `ready` only after binding, with `one_attempt: true` and the
actual address. It serves one connection attempt, including a refused client,
and then closes. The configured operation timeout also bounds waiting for that
connection. There is no source pool, implicit reconnect, retry, resume, or
remote file-selection service. Launch another explicit source command for a
subsequent download. `max_connections` remains validated as part of the reused
configuration, but a single source command consumes only one source slot.

`source_result` and `pull_result` contain the retained `transfer` report,
`succeeded`, `worker_retired`, `worker_join_ok`, and `runtime_drained`. The pull
result also carries `publication.state`, `publication.error`, the destination,
and its retained staging path. A successful pull requires a complete verified
transfer, a durable publication, a successful worker join, and runtime drain.
The pull's `final_proof_direction: "written_not_peer_acknowledged"` identifies
its local Proof-write boundary. The source's `"received"` direction means a
successful source result requires receipt of that exact Proof. The two complete
reports carry matching stream nonce, bytes, chain, and hash. A connection failure
can leave a durable destination while the source has no final Proof; inspect
both reports before deciding what to do next.

SIGINT or SIGTERM requests immediate cancellation of the one owned attempt;
the source does not continue accepting throughout `shutdown_grace_secs`.
Both commands retain and join their actual worker before reporting retirement.
An admitted application commit is drained and its actual publication state is
preserved, so cancellation or a failed final Proof is never described as a
rollback. A failed or interrupted attempt exits nonzero even if a complete
local file remains. `stopped` with `drained: true` follows the terminal result
only after confirmed runtime shutdown.

## Authenticated retained-session status

A shared resumable receiver can explicitly enable read-only queries on its
existing authenticated listener:

```sh
atp live serve-resumable --config /srv/atp/receiver.json \
  --max-sessions 32 --max-sessions-per-client 16 \
  --max-session-keys 128 --attempts-per-session 8 --allow-status-queries

atp live status --config /srv/atp/sender.json --stream-nonce STREAM_NONCE_HEX
```

Replace `STREAM_NONCE_HEX` with the exact 64 hexadecimal digits from the
original resumable operation. `--allow-status-queries` also works with
`serve-durable` and `serve-journaled`, alongside their existing required
ledger/catalog options. It defaults to false; existing configurations and
listener defaults do not change. The status command uses the unchanged sender
configuration, including explicit server roots/name and the client identity.

The distinct `atp-live-status/1` TLS protocol shares the resume listener's bound
port and connection budget. Leave connection headroom if operators need to
query while transfer workers are active; all occupied slots can delay or time
out a query. The ordinary push, one-session receiver, and pull listeners do not
offer status, and there is no protocol fallback or additional daemon/port.

The receiver selects a key from the verified client certificate and the
requested nonce. An allowed client cannot inspect another certificate's
session by copying its nonce: it receives the same `unknown` observation as an
absent key. Current authorization and revocation policy still apply. No query
runs a sink factory, allocates a session key, consumes a transfer attempt,
opens a saved session from disk, changes a ledger/catalog, or extends a
retention deadline.

A confirmed query exits zero and emits `status_result` with
`succeeded: true`, `status: "complete"`, and an `observation`. Here
`complete` means the query received an authenticated response; it does not
mean the transfer completed. The observation states:

| State | Meaning in the current receiver process |
| --- | --- |
| `unknown` | This certificate/nonce has no loaded registry entry. It may still have durable history from another process. |
| `active` | A worker owns the session, including a terminal result not yet collected. Any snapshot is the last collected observation. |
| `idle` | The receiver retains the session between attempts. Inspect its snapshot for prefix or local commit evidence. |
| `retired` | A refusal tombstone prevents recreating this key in the current process. |

Snapshots report the acknowledged `flushed_prefix` (nonce, byte/epoch counts,
and chain), separate `sink_written_bytes`, attempt count, local failure state,
and any `completed_receipt`. An active worker may have progressed beyond its
snapshot, and a snapshot may be absent. A completed receipt is receiver-local
application-commit evidence. The observation explicitly records
`current_process_only: true` and `sender_receipt_observed: false`: a query is
not the sender's final Proof, a retry permission, or evidence that an unknown
session was never accepted. After receiver restart, read-only status does not
restore ledger or journal history. Use the original recovery workflow and
identity; do not interpret `unknown` as permission to create a duplicate.

The receiver emits `status_query_completion` separately from transfer
completions. Queries bypass transfer publication, retention, and catalog
handling, including during shutdown. The status client requests cancellation
on SIGINT/SIGTERM, joins its owned query worker, retains any actual observation,
and emits `stopped` only after confirmed runtime drain. TLS/name/policy errors,
malformed responses, cancellation, and unconfirmed joins exit nonzero.

### Finding the original stream nonce

Resumable `resume_attempt`/`send_result`, `checkpoint_attempt`, and
`journal_attempt` transfer objects now include an additive `stream_nonce`
field, as do shared transfer reports. For example, extract the last recorded
identifier from retained sender JSON lines:

```sh
jq -r 'select(.transfer.stream_nonce != null) | .transfer.stream_nonce' /srv/atp/attempts.jsonl
```

The field retains the chosen sender identity even when TLS fails before the
first acknowledged prefix. Sender cancellation/join-failure output preserves
the identifier without inventing a receipt. Final-Proof recovery reports use
the nonce from the original saved intent, and journal senders retain their
chosen nonce outside the worker through cancellation. The field is null when
that report has no known identity; never substitute a newly generated nonce.
A successful receipt also carries the same `stream_nonce`. Status applies to
shared resumable sessions, not ordinary `send` or `pull` attempts.

## Retention admission and restart

The service holds an exclusive `.atpd-live.lock` in each inbox until the
**process exits**, including an unconfirmed runtime-teardown path. A second
cooperating owner cannot start a separate quota domain over the same directory.
The lock file is retained, must be a private regular file with one link, and
counts as one directory entry. Do not remove it to bypass a live owner.

Startup scans direct entries, rejects subdirectories/symlinks/special files,
and charges each regular entry's logical length. The sum of configured entry
ceilings cannot exceed one million, bounding the startup scan. Each certificate
and each inbox ownership domain must be unique in the configuration.

Before creating a new sink, admission reserves **two entries and twice the
configured maximum transfer bytes**, covering a full staging file and its final
hard-link alias. It intentionally counts aliases twice even though they share
one inode; this is conservative logical accounting, not physical disk billing.
For example, a 1 GiB transfer ceiling requires 2 GiB of unreserved retained-byte
budget before any new upload is admitted, even for a small incoming stream.
An empty upload still reserves two entries.

Reservations are not refunded during a process lifetime, including after
failed/cancelled creation. A started filesystem operation can finish after its
awaiter disappears. Restart reconciles usage from actual retained files after
the previous process releases its lock. Restart does not delete data or reset
retained-byte usage to zero. This deliberately trades utilization for a simple,
conservative bound; it is not a multi-tenant storage billing ledger.

No staging or published file is automatically deleted. Staging aliases contain
plaintext and remain aliases of the final inode after publication. Protect both
names and never mutate either after commit. An operator must arrange any
retention maintenance while the service is stopped; no cleanup command is
provided by this profile.

## Publication and terminal observations

The receiver checks the final stream commitment and then uses `LiveFileSink`
to rehash the actual staging inode, synchronize the file, create a no-clobber
hard link at the destination, and synchronize the directory. Only after that
commit succeeds can the final Proof be written. Epoch flush acknowledgments
are not complete-file publication receipts.

Stdout is newline-delimited JSON with `schema_version: 1`:

- `ready` identifies the bound address, process, profile, and admitted limits.
- `completion` contains the canonical connection result, verified client
  selector when available, transfer status/receipt, and local publication state.
- `send_result` contains the sender's actual transfer result.
- `stopped` with `drained: true` is emitted only after service and runtime drain
  have been confirmed.

Receipt fields retain bytes, epoch count, stream nonce, chain, and SHA-256.
`flushed_prefix_bytes` and `sink_written_bytes` remain separate from completion.
Publication state is `staged`, `committing`, `published`, or `durable`; `durable`
records successful synchronization calls, not proof of power-loss behavior on
every filesystem. A directory-sync failure may leave a visible complete file.

`committed_without_proof` means the sink acknowledged local commit but final
Proof transmission was interrupted. `commit_unconfirmed` retains verified
stream metadata without asserting rollback or successful publication. A
`receipt` field on an error must therefore be interpreted with `status`.
`final_proof_direction` describes the endpoint role; it is not a separate
success flag. Receiver success records Proof write, **not** acknowledgment
that the sender received it. None of these records is exactly-once delivery,
a signed durable audit journal, or authority to retry automatically.

The output pipe must be drained by the supervisor. JSON output is synchronous;
a permanently blocked stdout sink can delay service polling and signal
observation. A returned output error stops admission and drains existing work
before failure exit. Output retention and log rotation are external concerns.

## Shutdown and remaining boundaries

For the reusable `serve` listener, the first observed SIGINT or SIGTERM closes
admission and begins graceful drain. A later observed shutdown signal or expiry of `shutdown_grace_secs`
requests attributed cancellation of remaining children. Idle signal checks use
a 50 ms timer, without a detached signal thread; OS signals may coalesce.

A commit already started is still drained to its actual result. The grace
period is **not a hard process-exit deadline**: a nonreturning user poll or
filesystem operation cannot be safely undone by abandoning its waiter. An
external hard kill forfeits terminal evidence and requires reconciliation of
retained staging/destination files on restart. There is no automatic rollback.

The basic `serve`/`send` pair does not implement legacy daemon RPC, peer
discovery, hot reload, remote-offset resume, live-stream continuation after
process failure, mailbox semantics, or exactly-once publication after a lost
acknowledgment. It is Unix-only and uses the `atp-live/1` TCP/mTLS wire profile.
The explicit pull pair uses `atp-live-pull/1`; neither uses the QUIC bulk-transfer
protocol.

## Executable test coverage (not execution evidence)

`tests/atpd_live_cli.rs` launches independent sender and receiver binaries and
checks real bytes, hashes, and inode identity. It includes current-thread and
sharded runtime configurations, repeated delivery, refused client/name checks,
retention refusal after restart, concurrent inbox-owner refusal, configuration
failure, SIGTERM drain, and a silent peer that actually receives TLS bytes.
`tests/atpd_live_cli/pull.rs` exercises the shipped `atp live pull` command,
matching source/download receipts and actual published bytes, empty files,
retained inode aliases, authorization/name refusal, no-clobber preflight,
receiver limits, ALPN separation, and cancellation after observed TLS output.
`tests/atpd_live_cli/status.rs` launches shipped status clients against all
three shared receiver modes, checks owner isolation and unchanged durable
history, rejects queries without opt-in, and retains nonce/query evidence after
cancellation witnessed by actual TLS output.
Unit tests in `src/bin/atpd_live/tests.rs` cover bounded configuration and
retention arithmetic. All fixtures/logs are retained. These tests must be run
through the authorized Rust/RCH lane before claiming runtime validation.
