# Bounded multipart form and file uploads

`multipartUpload`, exported from `@asupersync/browser/uploads`, prepares a
single-use `multipart/form-data` body for the existing scope-owned fetch API.
It supports ordered, repeated fields, UTF-8 text, buffer views, and native
Blob/File values. Files are read one bounded slice at a time under network
demand; preparing the request does not read files or start a task.

```ts
import { multipartUpload } from "@asupersync/browser/uploads";

// scope already has POST authority for this origin and at least one header.
// selectedFile is a native File supplied by the application.
// uploadBoundary is a fresh, sufficiently unique application-chosen token.
const prepared = multipartUpload([
  { name: "description", value: "Quarterly report — final" },
  { name: "tag", value: "finance" },
  { name: "tag", value: "reviewed" },
  {
    name: "attachment",
    value: selectedFile,
    filename: "report.pdf",
    contentType: "application/pdf",
  },
], {
  boundary: uploadBoundary,
  maxBytes: 64 * 1024 * 1024,
  chunkBytes: 64 * 1024,
});
if (prepared.outcome !== "ok") throw new Error("multipart preparation refused");
const upload = prepared.value;

const admitted = scope.fetch({
  url: "https://files.example.test/reports",
  method: "POST",
  headers: { "content-type": upload.contentType },
  body: upload.body,
  maxUploadBytes: upload.byteLength,
  timeoutMs: 60_000,
});
if (admitted.outcome !== "ok") {
  // Refused admission leaves ownership with the caller.
  await upload.body.cancel("request admission refused");
  throw new Error("multipart request admission refused");
}
const handle = admitted.value;
try {
  const response = await handle.response();
  if (response.outcome !== "ok") throw new Error("request failed");
  // HTTP status remains application policy. Consume any response through EOF.
  for (;;) {
    const next = await handle.read();
    if (next.outcome !== "ok") throw new Error("response read failed");
    if (next.value.done) break;
    await consumeResponseChunk(next.value.value);
  }
} finally {
  const retired = handle.retire
    ? await handle.retire("multipart operation finished")
    : await handle.cancel("multipart operation finished");
  if (retired.outcome !== "ok") reportCleanupFailure(retired);
}
const terminal = await handle.closed;
```

The Content-Type header must be explicitly admitted by the scope's fetch
authority. The helper grants no network, filesystem, timer, or random authority.
It accepts native Blob/File objects that the caller already holds; it does not
open paths. `filename` and `contentType` are explicit wire metadata. Omitting
them does not expose a File's local name or a Blob's type automatically.

## Bounds and snapshots

| Option | Default | Accepted range and meaning |
| --- | --- | --- |
| `maxBytes` | 16 MiB | Nonnegative safe integer; complete wire body, including metadata and delimiters |
| `maxParts` | 128 | 0–1,024; fields and files, including repeated names |
| `maxBufferedBytes` | 1 MiB | 0–16 MiB; aggregate copied text and buffer payloads |
| `maxHeaderBytes` | 64 KiB | 0–64 KiB; aggregate encoded headers, separators, and closing delimiter |
| `chunkBytes` | 64 KiB | 1 byte–1 MiB; maximum emitted chunk and individual Blob read |

`byteLength` is the exact complete encoded length, established before any Blob
read. The helper refuses an over-budget body at preparation. The fetch manager
independently enforces `maxUploadBytes` against actual emitted bytes, so pass an
adequate bound there as well. Buffered values are copied once during preparation;
subsequent changes to caller buffers, part descriptors, or the array do not
alter the upload. UTF-8 size is checked before allocating each text snapshot.
Detached/out-of-bounds views and shared backing stores are refused.

Blob/File data remains in the native object and is read lazily. There is at most
one pending read and one emitted chunk per pull; the output has a zero high
water mark. Mutating a returned chunk cannot mutate a later chunk. These limits
cover this adapter's retained snapshots and reads. Native Blob backing storage,
transport buffers, caller-held inputs, and downstream queues retain their own
memory costs. Native multipart parsing in the tests intentionally buffers the
test receiver; applications choose their own receiving strategy.

Names and filenames reject control characters and unpaired Unicode surrogates.
Quotes and backslashes use quoted-pair escaping. Text body values use normal
TextEncoder UTF-8 replacement semantics. Optional media types must be printable
ASCII type/subtype values and cannot inject headers. Repeated fields retain
their supplied order, following [RFC 7578](https://www.rfc-editor.org/rfc/rfc7578).

## Boundaries, ownership, and cancellation

The required boundary is 1–70 ASCII letters, digits, hyphens, or underscores.
Choose a fresh token sufficiently unique for the payload. The encoder detects
delimiter prefixes at a part's start or after CRLF: buffered collisions refuse
preparation; Blob collisions error the stream, including when a delimiter spans
two slices. It never emits the chunk that completes a detected collision.
Already-transmitted bytes cannot be recalled, so detection is a failure path,
not an automatic boundary-selection or replay mechanism.

Preparing the body leaves ownership with the caller. After successful fetch
admission, the existing fetch handle owns reads, deadlines, abort signals, and
scope cleanup. Cancellation stops future slices and joins an already-started
native Blob read before cleanup completes. A host read that never settles keeps
cleanup pending; JavaScript cannot forcibly finish that operation. Before
admission, cancel the body directly if it will no longer be used.

Bodies are single-use. Construct a new body for any separately authorized retry.
The helper does not accept arbitrary user-produced streams as individual parts;
its preflight length and bounded retirement contract rely on text, buffers, and
known-size native Blob/File data. Raw streaming uploads remain available through
the existing `scope.fetch` body option.

## Execution evidence

```sh
node --experimental-vm-modules --test scripts/test_browser_fetch_multipart.mjs scripts/test_browser_fetch_uploads.mjs scripts/test_browser_fetch_retirement.mjs scripts/test_browser_sdk_fetch_streams.mjs
```

The new multipart suite executes the actual multipart and fetch TypeScript
modules with native Streams, Blob, Request, and Response primitives. It covers
independent native multipart parsing, repeated UTF-8 fields/files, exact budgets,
snapshots, lazy bounded reads, pending-read cancellation and cleanup, malformed
native read results, boundary collisions across slices, and a real localhost
HTTP upload. The task ABI is explicitly doubled. These Node execution results
do not establish TypeScript typechecking, a packaged build, Rust/WASM execution,
or cross-browser compatibility.
