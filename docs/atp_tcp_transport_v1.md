# ATP-over-TCP Transport v1

Status: **active build** (br-asupersync-qk02uw,
asupersync-atp-transport-dos-hardening-abmj9q). This is the first *real* ATP
transport — it moves actual file bytes between two machines, verified, over
`asupersync::net::TcpStream` / `TcpListener`. It replaces the CLI/daemon facade
documented in `asupersync-qk02uw` (fake sleep-loop progress, no sockets).

## Why TCP first (not native QUIC)

The native QUIC stack under `src/net/atp/quic*` is largely real but depends on a
working I/O reactor; the default runtime currently has none wired by default
(`asupersync-1ajbtl`), so a UDP/QUIC path would run on the slow fallback-poll
regime and is the hardest transport to get correct. `TcpStream`/`TcpListener`
are real and have a shipped loopback lifecycle proof, and TCP already provides
reliable, ordered, flow-controlled byte delivery — exactly what a file transfer
needs. QUIC becomes an opt-in transport once the reactor lands. v1 reuses the
**real** ATP building blocks: the `AtpFrameCodec` wire format, the
`ObjectGraph`/`MerkleRoot` integrity model, and SHA-256 content hashing.

## Wire protocol (v1)

Control messages carry JSON payloads; bulk data frames use a compact binary
header. Frames are the canonical `AtpFrameCodec` frames (varint header + payload).
Large control messages can span bounded frames after the negotiation described
below; their individual payload fragments need not be complete JSON values.

```
sender                                   receiver
  | --- Handshake(Hello) ----------------> |
  | <-- HandshakeAck(HelloAck) ----------- |   (accepted? protocol ok?)
  | --- ObjectManifest(TransferManifest) -> |   (entries, sizes, sha256, merkle root)
  | --- ObjectData[index,offset]+bytes ---> |   (256 KiB chunks, sequential per entry)
  | --- ObjectData ... -------------------> |
  | --- ObjectComplete -------------------> |   (all entries streamed)
  | <-- Proof(ReceiveReceipt) ------------- |   (sha_ok && merkle_ok => committed)
  | --- Close ----------------------------> |
```

### Frames
- `Handshake` (0x0001): `Hello { protocol, role, peer_id }`
- `HandshakeAck` (0x0002): `HelloAck { accepted, peer_id, reason? }`
- `ObjectManifest` (0x0100): `TransferManifest { transfer_id, root_name, is_directory, total_bytes, merkle_root_hex, entries[] }` where each `entry = { index, rel_path, size, sha256_hex }`
- `ObjectRequest` (0x0101): the receiver's delta request, choosing full transfer, requested chunks, or already-in-sync completion before data is sent
- `ObjectData` (0x0102): payload = `index:u32 BE` ++ `offset:u64 BE` ++ chunk bytes
- `ObjectComplete` (0x0103): empty (end of stream marker)
- `Proof` (0x0402): `ReceiveReceipt { committed, bytes_received, files, sha_ok, merkle_ok, reason?, committed_paths[] }`
- `KeepAlive` (0x0203): empty; the receiver still works on its disk (see below)
- `Close` (0x0302) / `Error` (0x0301): orderly / error teardown

### Negotiated control segmentation

Directory file lists, delta requests, and final committed-path lists can exceed
one frame even when the file contents are small. Matching peers negotiate
bounded segmentation for `ObjectManifest`, `ObjectRequest`, and `Proof`, and RQ
also for `ObjectComplete`. No other frame type uses this extension, and the
canonical **1 MiB maximum encoded frame size remains unchanged**. TCP, RQ and
native QUIC use the same profile; what is special to the other two is below.

- The sender adds extension `0x0107` to `Handshake`; a supporting receiver
  answers with `0x0108` on `HandshakeAck`. Both records contain exactly
  `[1, 24, 18]`: profile version 1, a **16 MiB maximum logical JSON payload**,
  and **256 KiB fragment payloads**, with the sizes expressed as powers of two.
  These are fixed bounds, not peer-selected allocation requests.
- A message that fits one canonical frame, including its actual header and
  negotiated Merkle metadata, keeps its existing wire representation. A larger
  message is sent only after explicit acceptance of the segmentation profile.
- Each fragment retains the original frame type and repeats the same header
  metadata. Extension `0x0109` contains exactly nine bytes:
  `version:u8 = 1`, `total_json_bytes:u32 BE`, `offset:u32 BE`.
  The first offset is zero; subsequent offsets are contiguous. Every nonfinal
  fragment carries 256 KiB, and the final fragment carries the exact remainder.
  A logical message therefore needs at most **64 frames**.
- Receivers reject unnegotiated fragments, changed totals or metadata,
  overlapping or skipped offsets, wrong fragment lengths, and interleaved
  frame types. They allocate only for bytes actually received, enforce the
  aggregate limit before growth, and parse JSON only after complete assembly.
  EOF or a timeout cannot expose a partial manifest, request, or receipt.
- One existing idle deadline covers the entire logical message; receiving a
  new fragment does not renew it. A segmented final Proof also shares the
  existing receipt cancellation mask and overall two-second stop grace.

Older peers continue exchanging small messages in their original format. If a
mandatory manifest requires segmentation and the receiver does not accept it,
the sender fails before sending file data. Before accepting file data or
publishing files, the receiver also counts the successful receipt's actual
destination paths, including JSON escaping and applicable header metadata.
An oversized final path list is refused under the negotiated 16 MiB limit or
the legacy one-frame limit. Already-in-sync receipts carry no newly committed
paths and retain their existing no-op behavior.

An entry of a manifest takes about 260 bytes with a path of ordinary length. One
frame therefore lists about 4,000 files, and the 16 MiB of a logical message
about 60,000. Releases up to 0.7.0 have only the one frame, over every
transport. Send a larger directory in parts.

This profile changes framing, not trust: plaintext TCP remains unauthenticated.
Use an authenticated tunnel, such as `atp pull`'s owned SSH reverse tunnel, or
an authenticated transport when the network is not trusted.

Over RQ and native QUIC:

- With a shared key, RQ signs every fragment like any other control frame, so a
  changed, missing or exchanged fragment ends the transfer. The room for the
  signature counts towards the frame. A Merkle root and its authentication tag
  cover the whole message and are repeated on each fragment.
- When RQ sends the files over its control stream, the `ObjectComplete` behind
  them has a digest for every object and every file. The sender counts its bytes
  before the first file, and refuses a transfer whose `ObjectComplete` could not
  be sent. Over TCP and native QUIC this message does not grow with the files.
- The control stream of native QUIC is exempt from the congestion window. A
  sender keeps at most **256 KiB** of it unacknowledged, so that a long list does
  not flood the path.
- A native QUIC sender whose list takes more than one frame sends file data only
  after the receiver has acknowledged the list. A list of one frame is still
  followed by the data at once.
- Chunk lists of RQ and QUIC delta transfers still have to fit into one frame.
  A larger one is left out, and the file or directory is sent whole.
- Bonded RQ transfers do not negotiate the profile and need no manifest: each
  donor derives it from its own copy. If the final path list does not fit into
  one frame, the donors get the receipt without it.

### Negotiated compression (optional)

Compression rides in frame-header extensions, which peers that predate it
never read (`src/net/atp/transport_common/codec.rs`, br-asupersync-t1fblr.16).

- A sender built with the `zstd` feature and called with
  `SendOptions::with_compression(CompressionMode::Zstd)` adds a `CodecOffer`
  (extension `0x0101`) to its `Handshake`.
- A receiver built with the `zstd` feature answers with a `CodecAccept`
  (extension `0x0102`) on its `HandshakeAck`. It names one codec and the
  largest raw chunk (≤ 1 MiB) and window it will decode.
- Only after that accept may an `ObjectData` frame carry a compressed chunk.
  The frame then has a `ChunkCodec` extension (`0x0103`) with the codec and
  the raw length. Its payload is the usual `index` ++ `offset` header followed
  by one zstd frame. A chunk is sent raw unless compressing it saves at
  least `CHUNK_CODEC_OVERHEAD` (16) bytes, so a compressed frame is never
  larger than the raw frame for the same chunk.
- The receiver refuses a compressed chunk when no codec was negotiated, or
  when its declared raw length exceeds the accepted limit or the bytes the
  entry still lacks. Both checks happen before any decoding. It then decodes
  to exactly the declared length, and runs the size, SHA-256 and merkle
  checks on the raw bytes.
- With no offer, no accept, or an older peer on either side, the wire stays
  exactly as described above.

For full TCP transfers the receiver advertises four decode slots. Native QUIC
source-stream receivers advertise four slots when a blocking pool is available
and one otherwise. When consecutive
compressed chunks of an entry are already buffered, up to four can decode on the
runtime's blocking pool. The receiver stages and hashes their raw bytes in wire
order. A partial next frame can wait while the preceding chunk is written.
Receivers without blocking-worker capacity can decode inline.

From the command line, `atp send --transport tcp --compress zstd` makes the
offer, in an `atp` built with `--features atp-cli,zstd`. `--compress auto`
offers the same codec but sends raw the files that are already compressed.
Use `--compress=level:1` to select the greedy encoder explicitly, or
`--compress=level:3` for the double-fast encoder. These choices work for
TCP and QUIC source streams and use the same peer negotiation.
An `atp recv` from such a build accepts without a flag. `atp send` refuses
`--compress` on `--transport rq` and in a build without the codec, rather
than sending raw without saying so (br-asupersync-t1fblr.18).

### Keep-alives of a receiver that works on its disk

A sender waits for the receiver twice: for `ObjectRequest`, before which the
receiver reads and hashes what the destination already has, and for `Proof`,
before which it creates its staging directory, assembles, syncs and publishes
the files and mirrors if asked. Both can take longer than the sender's idle
timeout (br-asupersync-bi2462.326).

- The sender adds extension `0x010D` to `Handshake`. It holds five bytes:
  `version:u8 = 1`, `idle_timeout_ms:u32 BE`, the time after which this sender
  gives up on a silent receiver.
- While such a sender waits, the receiver sends an empty `KeepAlive` frame four
  times in the shorter of the two sides' idle timeouts, at most every 10 ms.
  Each one starts the sender's timeout anew.
- A sender without the offer, or with a version that the receiver does not know,
  gets no keep-alive. A receiver that does not know the extension ignores it and
  sends none. In both cases the sender gives up after its idle timeout, as
  before, although the files may still be published.
- A keep-alive never delays the receiver's work or a stop of the receiver. If the
  network does not take one, no further one is queued, and the frame that ends
  the wait follows after its last byte.

A receiver whose disk never answers therefore keeps such a sender waiting until
the sender's own `Cx` is cancelled. A receiver that is gone, or that hangs as a
whole, still ends the wait after the idle timeout. So does a disk that takes
longer than that for a single data chunk: the receiver sends no keep-alive while
it stages arriving data.

## Integrity (fail-closed)

The receiver streams entries into private staging files with bounded data
buffers. Before creating staging or publishing content it rejects manifests
whose declared total, per-entry sum, entry count, entry ordering, relative paths,
or single-file/directory shape are invalid. Large control messages have their
own aggregate memory bound; accepting a large manifest does not buffer all file
contents in memory.

After the byte stream completes it:
1. finalizes each entry's SHA-256 and compares to the manifest (`sha_ok`);
2. computes the same flat Merkle root from entry digests and compares it to
   `manifest.merkle_root_hex`, also checking the negotiated logical-file
   commitment when present (`merkle_ok`);
3. verifies the metadata commitment, syncs staged regular-file content, and
   publishes each verified file by atomic rename, syncing destination
   directories before reporting `committed = true`.

Content or manifest verification failure prevents publication. Publication is
atomic per regular file, not rollback-atomic across the entire directory:
a filesystem failure or cancellation during the commit phase can leave a
partially published tree. An error after successful publication can also mean
that the final receipt was not delivered. The additive
`receive_once_with_outcome` and `receive_connection_with_outcome` APIs retain a
complete local `ReceiveReport` separately from `receipt_error`; legacy receive
APIs continue returning the receipt error. A successful receipt write does not
prove the sender received it. Empty files, empty directories, and verified
already-in-sync transfers can legitimately complete without data frames.

These checks protect against corruption, not against an attacker. The transport
is plaintext and the manifest is unauthenticated, so an on-path attacker can
substitute the manifest and the bytes together and both checks pass. The CLIs
therefore refuse it off loopback (asupersync-bi2462.126). `atp send`, `atp
recv`/`atp serve` and `asupersync atp send`/`asupersync atp serve` reject
plaintext TCP toward or on a non-loopback address, including the receivers'
default 0.0.0.0 listen, unless `--allow-plaintext` is given. Loopback needs no flag. For transfers
between hosts, use `--transport quic` (or `auto`), which is authenticated and
encrypted.

## Bounds and timeouts

The TCP transport independently bounds data streaming and control messages:

- Bulk `ObjectData` chunks default to 256 KiB so each data frame stays below the
  canonical `MAX_FRAME_SIZE`.
- JSON controls are bounded to 16 MiB per logical message, and each encoded
  wire frame remains bounded by `MAX_FRAME_SIZE`. A mandatory manifest exceeding
  the logical limit fails before connecting. Large messages require the
  explicit negotiation above; smaller messages remain compatible with older
  peers.
- Optional fixed-chunk delta detail is admitted within the same 16 MiB logical
  manifest budget, including escaped paths and all mandatory file metadata.
  If it cannot fit, the sender omits the delta manifest and uses the verified
  full-transfer stream. Admission runs before allocating the chunk list or
  reading the source a second time. After negotiation, an older receiver that
  does not support segmentation still gets the original one-frame manifest:
  the sender drops optional delta detail when necessary, including allowance
  for negotiated header metadata. If the mandatory file list itself cannot
  fit that legacy frame, the sender fails before file data. Large files and
  small configured chunks therefore do not require `--no-delta` merely to fit
  optional control data; matching peers can use larger bounded delta plans.
- A transfer defaults to a 4 GiB total-byte ceiling. File contents stream to
  staging on disk, while data buffers stay bounded by chunk geometry. Control
  assembly grows only from actual received bytes up to its separate 16 MiB
  ceiling; it does not preallocate a peer's claimed total.
- One-shot `receive_once` applies an accept timeout. Connected peers must make
  progress within the idle timeout for handshake, manifest, data, proof, and
  close operations. Each logical segmented control shares one deadline. A
  negotiated keep-alive counts as progress; the receiver's work on its own disk
  has no time limit.
- Persistent `serve` accepts concurrently up to the configured active-connection
  limit, aborts and drains children on cancellation, and does not let one idle
  peer monopolize the listener.

These bounds are operational guardrails, not throughput claims. Matching peers
can transfer directories whose mandatory controls exceed one frame, within the
aggregate limits. Larger logical controls still require splitting the transfer.

## Determinism

The filesystem→graph builder walks entries in sorted `rel_path` order, maps each
file to `Object::file(bytes)` and directories to `Object::directory(edges)` with
`ObjectEdge::new(child_id, name)`, so the merkle root is identical on both sides
for identical content + layout. This is the integrity anchor.

## Module map
- `src/net/atp/transport_tcp/mod.rs` — wire types, `FrameTransport`, `send_path`,
  `receive_once`, `serve` accept loop, graph builder, verification, atomic writes,
  timeout handling, and manifest bounds.
- Consumed by: `atp send` / `atp get` (CLI), `atpd start` (daemon listener), and
  the standalone `atp` binary.
- Gated by: `tests/atp_tcp_loopback_e2e.rs` (two in-process endpoints transfer a
  real file + directory on 127.0.0.1 and assert byte-identical receipt + SHA +
  merkle match + fail-closed on a corrupted stream).
