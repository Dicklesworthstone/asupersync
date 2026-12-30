# Executable partial-receiver restart

`atpd-live receive-journaled` and `atpd-live resume-receiver` expose the existing
paired-file and compact receiver WAL profiles through the executable. They
compose with `send-journaled` / `resume-journaled`, so both endpoint processes can
exit before source EOF and continue using their original journals and stable
source.

This is an opt-in **single-client, single-transfer** command. It uses the existing
`atp-live-resume/1` protocol, mandatory mutual TLS, byte revalidation, persistence
barriers, and private file store. It does not change the shared receiver, its
revocation policy, the legacy commands, or the SDK wire format.

## Creation and restart

Use the existing strict receiver JSON settings with exactly one `clients` entry,
`max_connections: 1`, explicit identities/roots, and bounded runtime settings.
Every parent directory must already be a private Unix directory. The data path
must be immediately inside that client's configured inbox; the WAL must be outside
it because its growth is accounted against its own independent budget.

```sh
atpd-live receive-journaled \
  --config /srv/atp/receiver.json \
  --journal /srv/atp/state/receiver.wal \
  --data /srv/atp/inbox/transfer.data \
  --attempts 16 --max-snapshots 4096 --max-journal-bytes 16777216 \
  --retry-delay-ms 250 --proof-recovery-secs 30
```

Both files are create-only. Existing files are never overwritten or treated as
permission to begin another session. Partial creation failures retain whichever
files were created; there is no cleanup, deletion, or automatic repair. The
explicitly selected data file exists before the first authenticated transfer,
but a header-only WAL contains no recoverable negotiated session.

After the original receiver exits, restart on its original nonzero endpoint:

```sh
atpd-live resume-receiver \
  --config /srv/atp/receiver.json \
  --journal /srv/atp/state/receiver.wal \
  --data /srv/atp/inbox/transfer.data \
  --retry-delay-ms 250 --proof-recovery-secs 30
```

If the receiver exits after creating its files and before recording the first
authenticated handshake, rerun the original `receive-journaled` command with
`--reopen-unstarted`. Use the original storage limits and paths, including
`--intent` for a compact journal. This opens the original locked inodes and
requires a valid header, zero data bytes, and (for compact journals) pristine
intent slots. The supplied client authorization and `--attempts` apply afresh:
the header contains no session identity or count of pre-handshake failures.
A receiver with a recorded checkpoint continues through `resume-receiver`.

If initial binding used port zero, preserve the actual `ready.address` in the
receiver settings before restarting. The sender retains its original endpoint;
recovery does not redirect it. Ordinary restart requires a complete journal,
matching inodes, and an available attempt. Resume has no
`--attempts`, `--max-snapshots`, or `--max-journal-bytes` override.

Reprovision the same client selector and server identity with current trust policy.
The current receiver configuration must cover the saved negotiation; it cannot
renegotiate an old integrity chain. The original client must still authenticate,
and the sender retains its verified server-certificate pin. These commands do not
accept the `--revocations` option of the shared commands.

## Recover an interrupted final journal write

When an interrupted write left an incomplete last WAL record, add
`--recover-torn-tail` to `resume-receiver`. The new journal gets a fixed
`.recovered` suffix in the same private directory outside the inbox.
Supply the original data path and the original `--intent` for a compact journal.

```sh
atpd-live resume-receiver --config /srv/atp/receiver.json \
  --journal /srv/atp/state/receiver.wal --data /srv/atp/inbox/transfer.data \
  --recover-torn-tail
```

Recovery scans the checksum chain, rehashes the retained data prefix, and
compares any partially written epoch against its exact pending bytes. A complete
checkpoint whose outer checksum was cut short is retained after its embedded
checksum, transition, and surviving outer checksum bytes have been verified. A
partial checkpoint body leaves the preceding verified checkpoint in force. The
original WAL remains available for inspection. After the
`receiver_journal_recovered` event, use the new path as `--journal` on future
restarts, even when a later admission check fails. For this example the path is
`/srv/atp/state/receiver.wal.recovered`. An existing sibling always wins;
re-running the command cannot fork another history. A crash during the copy
can leave an invalid sibling with no validated header. Preserve it separately
after operator inspection before retrying from the original WAL.

A clean journal, bad complete record, inconsistent frame, unavailable original
inode, excess or mismatched data, or lack of any complete checkpoint fails
recovery. Use this option for a known interrupted append on trusted storage.
Media corruption that erases previous durable history and the rollback of all
protected files cannot be distinguished by these checks. The attempt and
storage budgets remain in force. Recovered Finalizing state still requires
`--resolve-finalizing` for this built-in file sink; Committed state permits
only final Proof replay.

## Compact journals for large files

Pass `--intent` at creation to select the existing SDK compact profile. This
keeps pending payloads in two reusable slots in a fixed **131,328-byte** private
intent file; the WAL records metadata and cryptographic commitments. Completed
historical payloads are revalidated against their original data offsets on
reopen. This avoids accumulating a second payload copy throughout WAL history.
Without `--intent` the WAL keeps that second copy, so `--max-journal-bytes` also
limits the transfer: the 16 MiB of the first example carry less than 16 MiB of data,
and the largest possible WAL, 128 MiB, about 126 MiB.

```sh
atpd-live receive-journaled \
  --config /srv/atp/receiver.json \
  --journal /srv/atp/state/receiver.wal \
  --intent /srv/atp/state/receiver.intent \
  --data /srv/atp/inbox/transfer.data \
  --attempts 16 --max-snapshots 262144 --max-journal-bytes 67108864 \
  --retry-delay-ms 250 --proof-recovery-secs 30

atpd-live resume-receiver \
  --config /srv/atp/receiver.json \
  --journal /srv/atp/state/receiver.wal \
  --intent /srv/atp/state/receiver.intent \
  --data /srv/atp/inbox/transfer.data \
  --retry-delay-ms 250 --proof-recovery-secs 30
```

With full 64 KiB epochs, the compact format needs 131,075 snapshots and
55,182,535 WAL bytes for a 4 GiB file before extra retries. Configure
`epoch_bytes`, `max_transfer_bytes`, and the client's retained-data limits to
cover the intended transfer. These are format bounds, not an executed 4 GiB
transfer measurement. Smaller epochs and reconnects consume more records.

`operation_timeout_secs` also bounds two passes over the whole data file: the
check of the retained bytes when `resume-receiver` starts, and the final check
before the commit, during which the sender waits for the Proof under its own
`operation_timeout_secs`. Set it on both sides to more than the time that
hashing the largest transfer takes on the receiver's disk. 30 seconds for 4 GiB
need 143 MB/s. If the first pass runs out of time, the restart fails and leaves
the files as they are. If the second does, the receiver still finishes the
commit, but the Proof has to go out on another attempt.

The intent path must be distinct from the WAL and data paths, outside the inbox,
and inside an already private directory. All three files are create-only and
remain pinned to their original inodes. The intent file's fixed allocation is
additional to the WAL limit and the inbox data reservation. Its slots contain
plaintext and require the same protection as the data and WAL.

Supply the same original `--intent` file on every restart. Omitting it, supplying
a copied file with a different inode, or mixing profiles refuses recovery. No
format is selected by guessing, no existing journal is migrated, and no WAL
history or persistent budget is reset. Commands without `--intent` retain the
original V1 profile and its original limits.

## Both endpoint processes can restart

The sender must retain its own in-memory session or protected sender journal and
original stable source. For a journaled sender, run `resume-journaled` after the
restored receiver emits readiness. Do not run a fresh `send-journaled` with a new
nonce against an old receiver session.

The receiver validates the complete persisted prefix and every surviving byte of
a pending epoch before binding. It appends only the missing suffix of an identical
retransmitted epoch; it never truncates the file or guesses a remote offset. The
sender independently verifies its consumed source prefix before reconnecting and
accepts only its retained acknowledgment window. No full-source network restart
or second receiver file is introduced. The source's unread suffix must remain
stable; neither journal can reconstruct an arbitrary lost producer.

`Finalizing` remains unresolved. A crash after publication intent but before its
successful durable observation is not automatically retried, even when the data
looks complete. `Committed` can restore the final-Proof exchange. Ordinary
restart refuses a torn journal. The explicit `--recover-torn-tail` operation
above is limited to an interrupted final append on the built-in file receiver.

An operator can complete such a receiver explicitly with
`resume-receiver --resolve-finalizing`. Before the runtime starts, atpd re-hashes
the retained data inode, requires its length and SHA-256 to equal the final
intent, syncs it, and appends `Committed`. It emits a `finalizing_resolved` event
with the receipt, then restores only the final-Proof exchange. Changed,
truncated, extended or replaced data is refused and the journal is left as it
was. Nothing is written to the data file. Without the flag, `Finalizing` is
refused as before.

## Disk admission remains valid after restart

The inbox is scanned under its existing process-lifetime exclusive lock. Creation
reserves one data entry and its full configured maximum size. It does not charge
the two aliases used by the separate atomic-publication profile. The lock file
itself still counts as a retained entry.

Restoring a receiving file reserves only the difference between its already
inventoried length and the current configured transfer ceiling. Existing bytes
and entries are not charged twice, and other retained files are not ignored.
This prevents both false quota refusals and a restart-based quota bypass. A
committed restore needs no data-growth reservation. A wider current ceiling may
reserve conservatively; the original file-store limit remains enforced.

Connection retries reuse the same reservation. No space is refunded for an
interrupted operation. Restart rescans actual files but cannot discard existing
usage or override the journal's immutable limits. The WAL has independent byte
and snapshot ceilings. V1 includes plaintext pending-epoch payloads; the compact
profile uses the separately budgeted intent file. Both profiles reserve room for
the durable `Committed` record before admitting `Finalizing`, so exhausted
journal capacity cannot newly authorize a commit whose receipt will not fit.
Files and history are retained on every success/failure path.

## Ownership, stopping, and observations

Preparation and every receive attempt run in scope-owned children. Preparation
rehashes the retained data before returning its bound receiver. Each attempt
returns the same paired owner and complete report through its canonical join.
Signal polling drops only temporary join waits, never a transfer or started WAL
write. No detached worker or replacement sink is introduced.

SIGINT/SIGTERM stops subsequent attempts. The currently admitted attempt, which
may still be awaiting accept, can finish within the configured shutdown grace;
a later signal or grace expiration requests attributed cancellation. Parent
cancellation also propagates. Started persistence and commit operations retain
the SDK's drain semantics. A blocked syscall or stdout consumer can delay shutdown;
there is no hard process-exit deadline.

After a committed checkpoint is observed, the process keeps a fixed-duration
final-Proof recovery window. Reconnects do not renew that process's deadline.
Restoring a committed file starts a new explicitly selected process window, but
the original cumulative attempt limit still applies and may end it sooner.
This is not a persisted wall-clock expiry policy.

`ready` is emitted after preparation, ownership, and actual binding. It reports
`mode: journaled_single`, `restored`, `attempt_limit`, and the saved checkpoint.
It does not establish delivery. `receiver_journal_attempt` separates the actual
transfer result from the durable checkpoint and independent storage interruption.
The receiver may know locally flushed bytes beyond its last persisted prefix.

`receive_result` follows canonical joins and confirmed runtime drain. Its
`durable_receipt` is the last confirmed local committed checkpoint;
`proof_write_confirmed` records whether this process completed a Proof write.
`sender_receipt_observed` is always false: writing Proof does not acknowledge its
receipt. Successful receiver exit means verified durable local completion with
no fatal operation/ownership failure, not that the sender received Proof. The
sender must independently require its exact final Proof before reporting delivery.
Unknown state after a failed join is null, not fabricated rollback.

**The data path is private and in place, not atomically published.** It exists
while incomplete. Consumers must require committed journal evidence or an exact
successful transfer receipt. No destination rename, hard-link publication,
decryption, file deletion, journal compaction, or new receiver-wide catalog is
added. Protect the paths, ancestry, ACLs and backups; checksums detect corruption,
not malicious rewriting or rollback, and synchronization does not prove power-loss
behavior for every filesystem/device.

## Several clients on one port: `serve-journaled`

`serve-journaled` keeps one journal per session and serves many clients on one
listener. A catalog records which session owns which files, so a restarted
receiver finds them again. Create the catalog once, in an empty private directory
of its own:

```sh
atpd-live init-receiver-catalog \
  --path /srv/atp/state/journals/sessions.catalog \
  --max-keys 1024 --max-total-journal-bytes 17314349056

atpd-live serve-journaled \
  --config /srv/atp/receiver.json \
  --catalog /srv/atp/state/journals/sessions.catalog \
  --max-sessions 32 --max-sessions-per-client 8 \
  --max-session-keys 1024 --attempts-per-session 16 \
  --idle-retention-secs 300 --proof-recovery-secs 60 \
  --journal-profile compact --journal-snapshots 262144 --journal-bytes 16777216
```

After a stop or a crash, run the same `serve-journaled` command again. Do not
initialize the catalog a second time. Senders use `send-resumable` or
`send-journaled` as before. The session and retention flags mean the same as for
[`serve-resumable`](./atpd_live_shared_resume.md).

**Files.** Session number N gets `transfer-N.data` in its client's inbox and
`transfer-N.wal` in the catalog's directory, with N as 16 hexadecimal digits. The
compact profile adds `transfer-N.intent` next to the WAL. Any other file in the
catalog's directory is refused. That directory and the inboxes must not contain
each other.

**Budgets.** Every new session takes one key and its full `--journal-bytes` from
the catalog, plus 131,328 bytes with the compact profile. The example has room for
1,024 sessions of 16,908,544 bytes each. Neither is given back when a session ends.
Once keys or bytes run out, new sessions are refused, while recorded ones can still
reconnect. A new catalog counts from zero again, so give it inboxes that hold no
`transfer-*.data` files.

| Flag | Bound |
| --- | --- |
| `--max-keys` | 1 through 65,536. |
| `--journal-profile` | `legacy` (default) or `compact`, for new sessions. |
| `--journal-snapshots` | 1 through 65,536; 1,048,576 with `compact`. |
| `--journal-bytes` | 96 bytes (128 with `compact`) through 128 MiB. |

**Restart.** A recorded session keeps the profile and the limits it started with,
whatever the new command line says. The receiver refuses to start if a client's
inbox is now a different directory, or if `max_transfer_bytes` is below the limit
of a recorded session. A session whose files are missing or damaged is refused;
nothing is created in their place. Unlike `resume-receiver`, this command settles
a session left in `Finalizing` by itself: it checks the data against the recorded
length and SHA-256, syncs it and records the commit.

**End of a session.** A session is retired when its attempts or its retention time
run out, when its client or the session itself is [revoked](./atpd_live_revocations.md),
or after a local failure. The catalog records this, so the key is also refused after
a restart. A normal shutdown keeps unfinished sessions for the next start. No file
is ever removed.

The command prints `ready` with `mode: shared_journaled`, a `journal_completion`
for each finished connection, `journal_session_retired` with the reason, and
`stopped`. As with the single receiver, the data file is written in place: wait for
a `journal_completion` whose checkpoint phase is `committed` before using it.

## Validation scope

Unit tests cover CLI budgets, explicit profile selection, non-renewing Proof
retention, persistence-result projection, original two-alias accounting,
single-file reservation, and remaining growth in the presence of unrelated
retained data. Executable tests cover
both peers restarting before EOF, unchanged original data inode and exact hash,
changed-data and quota refusal before readiness, ordinary/empty completion,
persistent snapshot exhaustion, missing history, and mandatory client TLS refusal.
The compact command case transfers a 512 KiB file under a 16 KiB WAL ceiling,
kills both processes at a durable receiver prefix after discarding its ACK,
resumes from the original files, and verifies exact content and all three
inode identities. Omitted/foreign intent files and invalid path placement must
refuse without rewriting retained history or creating replacement data.

The crash test uses an opaque relay, witnessed WAL/data progress, exclusive file
locks, and independently checked WAL checksums before killing its own processes.
It exercises current-thread and sharded runtime configurations. Full WAL inspection
is performed after the owner is quiescent except at the deliberately parked retry
boundary. No existing test is removed or weakened; all test artifacts are retained.

Atomic destination publication and reconciliation of an uncertain application
commit remain separate integrations.
