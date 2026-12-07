# Owned browser response records

`@asupersync/browser/streams` provides pull-driven response records. The
`serverSentEvents` and `jsonLines` decoders consume an **existing scope-owned
fetch**. `reconnectingServerSentEvents` can create a bounded sequence of fresh
fetches through the supplied scope, with one region-owned task supervising its
lifetime and retry waits. Fetch authority, upload handling, byte limits,
deadlines, `AbortSignal`, and scope/runtime cancellation remain in force.

## Server-Sent Events

```ts
import { serverSentEvents } from "@asupersync/browser/streams";

// `scope` belongs to a BrowserRuntime with an explicit grant for this origin,
// method and header count. The adapter adds no headers on the caller's behalf.
const started = scope.fetch({
  url: "https://api.example.test/events",
  method: "POST",
  headers: { "content-type": "application/json" },
  body: new TextEncoder().encode(JSON.stringify({ topic: "updates" })),
  timeoutMs: 60_000,
  maxResponseBytes: 16_777_216,
});
if (started.outcome !== "ok") throw new Error("fetch admission refused");

const decoded = serverSentEvents(started.value, {
  maxLineBytes: 65_536,
  maxEventChars: 1_048_576,
});
if (decoded.outcome !== "ok") {
  // Setup refusal has not acquired a record-stream owner. The existing fetch
  // is still the caller's responsibility; await its cancellation or consume it.
  await started.value.cancel("event decoder setup refused");
  throw new Error("event decoder setup refused");
}
const events = decoded.value;
try {
  const reader = events.readable.getReader();
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      console.log(next.value.type, next.value.data, next.value.lastEventId);
    }
  } finally {
    // Unlike readable.cancel(), events.cancel() also works with a locked reader.
    await events.cancel("consumer finished");
    reader.releaseLock();
  }
} finally {
  const terminal = await events.closed;
  // Check this receipt, including an ABI refusal. It covers parsing and host
  // cleanup; fetch.closed alone can precede consumption of already-read bytes.
  console.log(terminal);
}
```

The native stream also supports `pipeTo`, `pipeThrough` and asynchronous
iteration where the host exposes those APIs. Early iterator exit cancels the
fetch and awaits owned cleanup. Native consumer cancellation makes its read
side appear closed immediately; the initiating cancellation promise and
`events.closed` are the cleanup barriers, not an EOF read or a second native
cancel on an already closed stream. `events.cancel()` is idempotent and always
returns its cleanup barrier.

The decoder requires HTTP 200 and a single `text/event-stream` media type
(parameters and case variations are allowed). It implements WHATWG event-stream
wire rules: UTF-8 replacement decoding, one leading BOM, CR/LF/CRLF, multiline
data, default event types, persistent IDs, empty ID reset, NUL-ID rejection,
comments and unknown fields, and incomplete-event discard at EOF.

`lastEventId` reflects the last **blank-line dispatch boundary**, including
ID-only blocks. An ID in an unfinished EOF block is not committed. `retry` is
`null` or the exact last digit-only field as a string, retaining integers larger
than JavaScript's numeric range without truncation. This decoder does **not**
reconnect, follow redirects, synthesize `Last-Event-ID`, interpret `[DONE]`, parse
event payloads as JSON, or guarantee replay/deduplication. The caller must make
any next request explicitly through its granted scope. When resuming, use the
prior stream's `lastEventId` in the authorized request and pass that same
value as `initialLastEventId` to the new decoder. Events without an `id`
then inherit the prior cursor until a blank line commits a replacement or
an empty `id:` resets it. The initial cursor must fit `maxLineBytes` in UTF-8.

The adapter retains at most one fetch chunk, a bounded raw-byte line, one
bounded event-data buffer, and bounded ID/type/retry strings. It emits one event
per pull and does not parse the next event or prefetch the next chunk after
that emission. `maxLineBytes` excludes delimiters. `maxEventChars` counts UTF-16
code units in data values plus each appended LF, including the final LF removed
for dispatch. Defaults are 64 KiB and 1 Mi code units; configurable upper limits
are 1 MiB and 16 Mi code units. Original fetch total-response and chunk limits
still apply. Browser/network buffers and caller/downstream/tee queues are not
part of this envelope.

A protocol or parsing error cancels and drains the fetch before surfacing an
error with its typed Outcome in `error.cause`. ABI cancellation/publication
refusals are surfaced rather than converted into successful completion. Parser
failures are adapter outcomes; the existing task still reports its own fetch
cancellation or terminal outcome. A host operation that never settles cannot
be forcibly drained by JavaScript.

## Bounded reconnection and resume

Use `reconnectingServerSentEvents` when clients need to resume from the last
committed event ID after response EOF or an explicitly opted-in transport
failure. It admits
one `scope.runTask` supervisor immediately; the first fetch starts only when
the consumer asks for an event. The same task owns idle waits, each active
connection, and the delay between connections. `scope.closeAsync()` therefore
aborts and joins the session even while no fetch exists and a retry timer is
waiting.

```ts
import { reconnectingServerSentEvents } from "@asupersync/browser/streams";

const started = reconnectingServerSentEvents(scope, ({ attempt, lastEventId, signal }) => ({
  url: "https://api.example.test/events",
  method: "GET",
  // The runtime grant must permit this origin, method and header count.
  // The application chooses how its endpoint represents a resume cursor.
  headers: lastEventId ? { "Last-Event-ID": lastEventId } : undefined,
  signal,
  timeoutMs: 60_000,
  maxResponseBytes: 16_777_216,
}), {
  maxAttempts: 8,        // Required; includes the initial request.
  reconnectOnTransportError: true, // Optional; default false. Authorizes fresh requests after host failures.
  retryDelayMs: 1_000,   // Used until a valid SSE retry field is received.
  minRetryDelayMs: 100,
  maxRetryDelayMs: 30_000,
  maxLineBytes: 65_536,
  maxEventChars: 1_048_576,
});
if (started.outcome !== "ok") throw new Error("event session admission refused");

const events = started.value;
const reader = events.readable.getReader();
try {
  for (;;) {
    const next = await reader.read();
    if (next.done) break; // A server HTTP204 response explicitly stops the session.
    console.log(next.value.type, next.value.data, next.value.lastEventId);
  }
} finally {
  await events.cancel("consumer finished");
  reader.releaseLock();
  console.log(await events.closed, events.attempts, events.lastEventId);
}
```

The factory is synchronous and runs once per attempt, with a one-based
`attempt`, the last committed `lastEventId`, and the supervisor's `signal`.
Return fresh `BrowserFetchOptions` each time. The adapter always attaches its
owned signal, including when the factory omits `signal`, and combines any
additional caller signal with it. Request options still pass through the
scope's normal authority and admission checks. An asynchronous factory is
refused before fetch admission; no deferred result becomes a later request.

This API does not replay bodies or insert headers automatically. A POST
endpoint can be used by building a fresh body in each factory invocation;
the application is responsible for deciding that another POST is appropriate.
Streaming bodies need a new producer for each attempt. Cursor transmission
must fit the endpoint's encoding and the granted header authority. Server IDs
are delivered as decoded strings, including UTF-8 replacement characters.
The supervisor retains those already bounded parser cursors across attempts
without imposing a second raw-byte limit on their re-encoding. An externally
supplied `initialLastEventId` keeps the public parser's strict UTF-8 byte limit.

By default, reconnection requires **clean response EOF**, a successful parser
receipt, and a successful independent `fetch.retire()` receipt. Both receipts
settle before a timer is created or another request is admitted. HTTP204 stops
successfully after cleanup.

Set `reconnectOnTransportError: true` to also resume after a host fetch or
response-reader failure. The adapter accepts this retry permission only from
the original, unwrapped SDK fetch handle: private provenance must identify the
host failure, and independent retirement must succeed. A copied handle or an
arbitrary provider error marked `transient` does not supply that evidence.
The source and parser outcomes must agree, and any observed local parsing or
cleanup failure prevents recovery. Already received headers must pass the SSE
status and media-type checks before a body failure can be retried.

Non-200 responses other than 204, wrong media types, local byte/line/event
limits, parsing failures, request refusal, cancellation, timeouts, failed
retirement and publication failures remain terminal with this option enabled.
Earlier or third-party fetch handles without independent `retire()` are
cancelled and refused. Host fetch rejections can also reflect persistent CORS
or redirect restrictions; the option does not promise that another attempt
will succeed. The finite budget and fresh-request factory apply to every retry.
Deciding whether to resend a request and how to deduplicate resumed events
remains the application's responsibility; reconnection does not establish
exactly-once delivery.

`maxAttempts` is required and must be an integer from 1 through 64. Reaching
that limit after EOF or a retryable transport failure produces an `internal_failure` outcome with an explicit
attempt-budget message; an exhausted session cannot look like uninterrupted
success. `attempts` counts factory invocations, including an attempt refused
by fetch admission. `lastEventId` includes ID-only dispatch boundaries, retains
the previous cursor for events without an ID, and honors an empty ID reset.
An ID in an incomplete EOF block is never used for the next request. The exact
last digit-only `retry` string is retained across connections; its effective
delay is clamped between `minRetryDelayMs` and `maxRetryDelayMs` before numeric
conversion, so arbitrarily large permitted digit fields cannot overflow a
host timer. Delay options must be integers from 0 through 300,000 milliseconds,
with `minRetryDelayMs <= retryDelayMs <= maxRetryDelayMs`. Their defaults are
0, 1,000 and 30,000 milliseconds respectively. Host timer throttling still
applies.

There is no background event queue. Each downstream pull emits at most one
event; without another pull, it does not parse another event or advance to
another connection. The single-response memory bounds above apply to the
active attempt. `closed` waits for parser cleanup, independent fetch retirement
and the supervisor's task publication. A failed publication remains visible
and leaves the real task available for a subsequent `scope.closeAsync()` or
`events.cancel()` retirement attempt. `closed` preserves its first terminal
result even if a later retirement attempt repairs the retained owner.
Cancelling a locked reader through `events.cancel()` clears a pending retry
timer and prevents its callback from admitting new work. Previously emitted
events cannot be rolled back; replay and deduplication remain application
responsibilities.

## JSON-lines / NDJSON

```ts
import { jsonLines } from "@asupersync/browser/streams";

// After scope.fetch(...) returns an owned FetchStreamHandle:
const decoded = jsonLines(fetchHandle, {
  maxLineBytes: 1_048_576,
  maxRecords: 100_000,
  allowEmptyLines: true,
  allowFinalRecord: false,
});
if (decoded.outcome !== "ok") {
  await fetchHandle.cancel("JSON-lines setup refused");
  throw new Error("JSON-lines setup refused");
}
const records = decoded.value;
try {
  const reader = records.readable.getReader();
  try {
    for (;;) {
      const item = await reader.read();
      if (item.done) break;
      // value is unknown: validate against your application schema here.
      console.log(item.value.lineNumber, item.value.value);
    }
  } finally {
    await records.cancel("consumer finished");
    reader.releaseLock();
  }
} finally {
  console.log(await records.closed);
}
```

Requires HTTP 200 and `application/x-ndjson` (or the `application/ndjson`
alias). An `application/json` response is not silently reinterpreted as
NDJSON. LF and CRLF delimit records; bare CR inside a record is rejected.
UTF-8 errors are fatal rather than replacement-decoded. One leading BOM is
tolerated. Physical line numbers include empty lines, which are skipped by
default and may be rejected with `allowEmptyLines: false`. Whitespace-only
lines are not considered empty.

Every record must end in LF by default: even an apparently valid JSON value
without its final delimiter is a truncation error. `allowFinalRecord: true`
explicitly permits that one complete final value, but never invalid JSON.
This cannot detect a producer that truncates exactly at a record boundary;
it is not a completeness signature or transaction protocol. Previously emitted
records cannot be rolled back if a later record fails.

`maxLineBytes` defaults to 1 MiB and may be configured up to 16 MiB. It counts
raw bytes before LF, including the optional preceding CR. `maxRecords` defaults
to 1,000,000 and counts emitted records, not empty lines. No array of decoded
records is retained: each pull emits at most one `{ lineNumber, value }`.
The line wrapper is frozen; its parsed value belongs to the caller and is not
retained by the parser. `null`, primitives, arrays and objects are all valid
values. Parsing uses native `JSON.parse` semantics, including duplicate-key
handling and number precision; it does not promise lossless large integers or
schema validation. Parse error messages contain line numbers, not payload
excerpts that could expose credentials or application data.

The ownership, backpressure and cancellation rules above apply unchanged.
Record failure drains the original fetch before surfacing, including when
source cleanup is slow. A task-publication refusal is never converted into a
successful parsing outcome. Protocol reference: https://github.com/ndjson/ndjson-spec

## Verification

Run `node --experimental-vm-modules --test scripts/test_browser_fetch_events.mjs`
with Node 22.13 or newer. Tests load the actual SDK modules with native Streams
and include real localhost HTTP. Their task ABI is an explicit double, not a
Rust/WASM integration receipt. Reconnection coverage includes resume cursors,
bounded server retry fields, request budgets, backpressure, retirement barriers
and terminal failures. Run
`node --experimental-vm-modules --test scripts/test_browser_sdk_fetch_streams.mjs`
for actual SDK region closure while the session is idle, reading a response or
waiting on a retry timer. WHATWG parsing reference:
https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
