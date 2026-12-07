/** Actual SDK fetch + record decoders, native Streams and localhost HTTP.
 * The task ABI is an explicit double, not Rust/WASM integration evidence.
 * Run: node --experimental-vm-modules --test scripts/test_browser_fetch_events.mjs
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import { test } from "node:test";
import { createContext, SourceTextModule, SyntheticModule } from "node:vm";

const filenames = ["fetch", "fetch-records", "fetch-events"];
const sources = Object.fromEntries(filenames.map((name) => [name,
  readFileSync(name === "fetch-events" && process.env.ASUPERSYNC_FETCH_EVENTS_SOURCE
    ? process.env.ASUPERSYNC_FETCH_EVENTS_SOURCE
    : new URL(`../packages/browser/src/${name}.ts`, import.meta.url), "utf8")]));
const code = Object.fromEntries(Object.entries(sources).map(([name, source]) => [name, stripTypeScriptTypes(source, { mode: "transform" })]));
console.log(JSON.stringify({ scenario_id: "browser-owned-fetch-records", evidence_scope: "actual SDK modules, native Streams, real HTTP, task ABI double",
  source_sha256: Object.fromEntries(Object.entries(sources).map(([name, source]) => [name, createHash("sha256").update(source).digest("hex")])) }));
const ok = (value) => ({ outcome: "ok", value });
const refusal = (message) => ({ outcome: "err", failure: { code: "internal_failure", recoverability: "transient", message } });
const deferred = () => { let resolve; const promise = new Promise((done) => { resolve = done; }); return { promise, resolve }; };
const turn = () => new Promise((done) => setImmediate(done));
const encoder = new TextEncoder();
const bytes = (text) => encoder.encode(text);
function bodyOf(chunks, state = {}, cancel = () => {}) {
  let index = 0;
  return new ReadableStream({ pull(controller) {
    state.pulls = (state.pulls ?? 0) + 1;
    if (index < chunks.length) controller.enqueue(typeof chunks[index] === "string" ? bytes(chunks[index++]) : chunks[index++]);
    else controller.close();
  }, cancel(reason) { state.cancels = (state.cancels ?? 0) + 1; return cancel(reason); } }, { highWaterMark: 0 });
}
async function fixture(t, options = {}) {
  const calls = { spawn: [], cancel: [], join: [], fetch: [] };
  const handles = [], cleanups = [];
  let sequence = 0;
  class Handle { constructor(value) { this.value = value; } toJSON() { return { ...this.value }; } }
  const exports = {
    Outcome: { ok, err: (code, recoverability, message) => ({ outcome: "err", failure: { code, recoverability, message } }), cancelled: (cancellation) => ({ outcome: "cancelled", cancellation }) },
    RegionHandle: Handle,
    taskSpawn(request) { calls.spawn.push(request); return ok(new Handle({ kind: "task", slot: ++sequence, generation: 1, owner_token: "owner" })); },
    taskCancel(request) { calls.cancel.push(request); return options.cancelReceipt ?? ok(undefined); },
    taskJoin(task, outcome) { calls.join.push({ task, outcome }); return options.joinReceipt ?? outcome; },
  };
  const context = createContext({ URL, ArrayBuffer, DataView, Uint8Array, AbortController, AbortSignal, EventTarget,
    ReadableStream, ReadableStreamDefaultReader, TextDecoder, Request, Blob, setTimeout, clearTimeout, ...options.globals });
  const abi = new SyntheticModule(Object.keys(exports), function () {
    for (const [name, value] of Object.entries(exports)) this.setExport(name, value);
  }, { context });
  const modules = Object.fromEntries(filenames.map((name) => [name, new SourceTextModule(code[name], { context, identifier: name })]));
  await modules["fetch-events"].link((name) => name === "@asupersync/browser-core" ? abi : modules[name.replace("./", "").replace(".js", "")]);
  await modules["fetch-events"].evaluate();
  const { createBrowserFetchManager, prepareBrowserFetchAuthority, browserFetchHandleKey } = modules.fetch.namespace;
  const scope = new Handle({ kind: "region", slot: 1, generation: 1, owner_token: "owner" });
  const scopeKey = browserFetchHandleKey(scope.toJSON());
  const origin = options.origin ?? "https://example.test";
  const grant = { rootKey: "runtime:1", authority: prepareBrowserFetchAuthority({ allowedOrigins: [origin], allowedMethods: ["GET", "POST"], maxHeaderCount: 2 }) };
  const manager = createBrowserFetchManager({ lookup: (key) => key === scopeKey ? grant : null, isClosing: () => false,
    globalObject: () => ({ AbortController: options.Controller ?? AbortController, fetch(url, init) {
      calls.fetch.push({ url, init });
      return options.fetch ? options.fetch(url, init) : new Response(options.body ?? bodyOf(["data: test\n\n"]), {
        status: options.status ?? 200, headers: options.headers ?? { "content-type": "text/event-stream" },
      });
    } }) });
  const start = (extra = {}) => {
    const result = manager.start(scope, { url: `${origin}/events`, ...extra }, null);
    if (result.outcome === "ok") handles.push(result.value);
    return result;
  };
  t.after(async () => {
    for (const release of cleanups) release();
    manager.closeScopes(new Set([scopeKey]), "test_cleanup");
    await Promise.all(handles.map((handle) => handle.closed));
  });
  return { ...modules["fetch-events"].namespace, calls, start, cleanups, manager, scopeKey };
}
async function all(handle) { const records = []; for await (const value of handle.readable) records.push(value); return records; }
function retryClock() {
  const pending = new Map(), scheduled = [];
  let sequence = 0;
  return {
    pending, scheduled,
    setTimeout(callback, delay) { const token = ++sequence; scheduled.push(delay); pending.set(token, callback); return token; },
    clearTimeout(token) { pending.delete(token); },
    fireNext() {
      const next = pending.entries().next().value;
      assert.ok(next, "a retry timer must actually be pending");
      pending.delete(next[0]); next[1]();
    },
  };
}
// The module tests use actual fetch/record owners with this explicit runTask
// double. The sibling SDK suite exercises the real RegionHandle.runTask path.
function reconnectScope(f, admit = request => f.start(request)) {
  const owners = [], live = new Set();
  const scope = {
    fetch: admit,
    runTask(work) {
      const controller = new AbortController();
      const token = {};
      live.add(token);
      const cancelled = () => ({ outcome: "cancelled", cancellation: {
        kind: "operation_cancel", phase: "completed", origin_region: "fixture", origin_task: null,
        timestamp_nanos: 0, message: "fixture owner cancelled", truncated: false,
      } });
      const completed = Promise.resolve().then(() => work(controller.signal)).then(
        value => controller.signal.aborted ? cancelled() : ok(value),
        () => controller.signal.aborted ? cancelled() : { outcome: "panicked", message: "fixture operation rejected" },
      ).finally(() => live.delete(token));
      const owner = { completed, async cancel() { controller.abort(); await completed; return ok(undefined); } };
      owners.push(owner);
      f.cleanups.push(() => { void owner.cancel(); });
      return ok(owner);
    },
  };
  return { scope, owners, live };
}
function reconnect(f, scope, factory = () => ({ url: "https://example.test/events" }), options = {}) {
  const result = f.reconnectingServerSentEvents(scope, factory, { maxAttempts: 3, retryDelayMs: 0, ...options });
  assert.equal(result.outcome, "ok", JSON.stringify(result));
  return result.value;
}
function sse(f, fetch = f.start().value, options) {
  const result = f.serverSentEvents(fetch, options);
  assert.equal(result.outcome, "ok");
  return result.value;
}
const expectFailure = (promise, pattern, code = "decode_failure") => assert.rejects(promise, (error) => {
  assert.equal(error.cause?.outcome, "err");
  if (code) assert.equal(error.cause.failure.code, code);
  assert.match(error.message, pattern);
  return true;
});

test("SSE wire parsing is invariant across every byte split", { timeout: 10000 }, async (t) => {
  const wire = bytes("\ufeff: comment\r\nid: α\revent: update\rdata: 😀\r\ndata: second\n\n\nevent: unused\n\nid\n\ndata\n\ndata: unfinished\n");
  for (let cut = 0; cut <= wire.length; cut += 1) {
    const f = await fixture(t, { body: bodyOf([wire.slice(0, cut), wire.slice(cut)]) });
    const events = sse(f);
    const records = await all(events);
    assert.deepEqual(JSON.parse(JSON.stringify(records)), [
      { type: "update", data: "😀\nsecond", lastEventId: "α" },
      { type: "message", data: "", lastEventId: "" },
    ], `split ${cut}`);
    assert.equal((await events.closed).outcome, "ok");
    assert.equal(f.calls.spawn.length, 1);
    assert.equal(f.calls.join.length, 1);
  }
});

test("one-byte chunks preserve UTF-8, BOM, CRLF and replacement decoding", { timeout: 3000 }, async (t) => {
  const data = [...bytes("\ufeffdata: \ufeff😀"), 0xff, ...bytes("\r\n\r\n")];
  const f = await fixture(t, { body: bodyOf(data.map((byte) => new Uint8Array([byte]))) });
  const events = sse(f);
  assert.equal((await all(events))[0].data, "\ufeff😀�");
});

test("BOM is stripped only at byte-stream start, fields are case sensitive", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: bodyOf(["\n\ufeffdata: ignored\nData: ignored\nunknown: x\ndata:  keep space\ndata:\n\n"]) });
  const records = await all(sse(f));
  assert.equal(records.length, 1);
  assert.equal(records[0].data, " keep space\n");
});

test("ID persists, NUL IDs are ignored, and incomplete IDs do not commit", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: bodyOf(["id: 1\n\ndata:a\n\nid: bad\0id\ndata:b\n\nid: lost\n"]) });
  const events = sse(f), records = await all(events);
  assert.deepEqual(records.map((x) => x.lastEventId), ["1", "1"]);
  assert.equal(events.lastEventId, "1");
  assert.ok(Object.isFrozen(records[0]));
});

test("resuming an authorized HTTP request preserves its cursor until a completed ID update", { timeout: 3000 }, async (t) => {
  const received = [];
  const server = createServer((request, response) => {
    received.push(request.headers["last-event-id"]);
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end(received.length === 1 ? "id: checkpoint\ndata: first\n\n" :
      "data: inherited\n\nid: newer\ndata: update\n\nid:\ndata: reset\n\nid: incomplete\n");
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  t.after(async () => { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const f = await fixture(t, { origin, fetch: (url, init) => fetch(url, init) });
  const first = sse(f);
  await all(first);
  assert.equal(first.lastEventId, "checkpoint");
  const resumedFetch = f.start({ headers: { "Last-Event-ID": first.lastEventId } });
  assert.equal(resumedFetch.outcome, "ok");
  const resumed = sse(f, resumedFetch.value, { initialLastEventId: first.lastEventId });
  assert.equal(resumed.lastEventId, "checkpoint");
  assert.deepEqual((await all(resumed)).map(event => event.lastEventId), ["checkpoint", "newer", ""]);
  assert.equal(resumed.lastEventId, "");
  assert.deepEqual(received, [undefined, "checkpoint"]);
  assert.equal((await resumed.closed).outcome, "ok");
});

test("invalid resume cursors refuse before body transfer and count UTF-8 bytes", async (t) => {
  const f = await fixture(t, { body: bodyOf(["data:\n\nid:x\n"]) });
  const fetch = f.start().value;
  for (const id of [null, 42, "a\0b", "\r", "\n", "\ud800", "\udc00", "😀éa"]) {
    const result = f.serverSentEvents(fetch, { initialLastEventId: id, maxLineBytes: 6 });
    assert.equal(result.outcome, "err");
    assert.equal(result.failure.code, "compatibility_rejected");
  }
  const stream = sse(f, fetch, { initialLastEventId: "😀é", maxLineBytes: 6 });
  assert.deepEqual((await all(stream)).map(event => event.lastEventId), ["😀é"]);
  assert.equal(stream.lastEventId, "😀é");
});

test("retry preserves exact digit values without numeric overflow or executing timers", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: bodyOf(["retry: 009007199254740993\nretry: +5\nretry:\nretry: １２\nretry: -3\n\n"]) });
  const events = sse(f);
  assert.equal((await all(events)).length, 0);
  assert.equal(events.retry, "009007199254740993");
  assert.equal(f.calls.fetch.length, 1);
});

test("many coalesced events are parsed one per demand without advancing IDs early", { timeout: 3000 }, async (t) => {
  const counters = {};
  const f = await fixture(t, { body: bodyOf(["id:1\ndata:a\n\nid:2\ndata:b\n\n", "data:c\n\n"], counters) });
  const events = sse(f);
  await turn();
  assert.equal(counters.pulls ?? 0, 0);
  const reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "a");
  await turn();
  assert.equal(events.lastEventId, "1");
  assert.equal(counters.pulls, 1);
  assert.equal((await reader.read()).value.data, "b");
  assert.equal(counters.pulls, 1);
  await reader.cancel();
  assert.equal((await events.closed).outcome, "cancelled");
});

for (const ending of ["", "\n", "\r\n", "\r"]) {
  test(`unterminated event is discarded at EOF (${JSON.stringify(ending)})`, { timeout: 3000 }, async (t) => {
    const f = await fixture(t, { body: bodyOf(["data: incomplete" + ending]) });
    assert.equal((await all(sse(f))).length, 0);
  });
}

test("blank CR dispatches without waiting for another host chunk", { timeout: 3000 }, async (t) => {
  const state = {};
  const body = new ReadableStream({ start(c) { c.enqueue(bytes("data: now\r\r")); }, cancel() { state.cancelled = true; } });
  const f = await fixture(t, { body });
  const events = sse(f), reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "now");
  await reader.cancel();
  assert.equal(state.cancelled, true);
});

for (const bad of [0, -1, 0.5, Infinity, NaN, 1_048_577]) {
  test(`invalid line bound ${bad} leaves manual body ownership intact`, { timeout: 3000 }, async (t) => {
    const f = await fixture(t), fetch = f.start().value;
    assert.equal(f.serverSentEvents(fetch, { maxLineBytes: bad }).outcome, "err");
    assert.equal((await fetch.read()).outcome, "ok");
    await fetch.cancel();
  });
}

test("missing native decoder is a setup refusal without consuming the fetch", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { globals: { TextDecoder: undefined } }), fetch = f.start().value;
  assert.equal(f.serverSentEvents(fetch).outcome, "err");
  assert.equal((await fetch.read()).outcome, "ok");
  await fetch.cancel();
});

test("duplicate adapter refuses without interrupting the first owner", { timeout: 3000 }, async (t) => {
  const f = await fixture(t), fetch = f.start().value, first = sse(f, fetch);
  assert.equal(f.serverSentEvents(fetch).outcome, "err");
  assert.equal((await all(first))[0].data, "test");
});

for (const options of [{ status: 201 }, { status: 404 }, { headers: {} }, { headers: { "content-type": "application/json" } },
  { headers: { "content-type": "text/event-stream, text/event-stream" } }]) {
  test(`invalid response is drained without a consumer ${JSON.stringify(options)}`, { timeout: 3000 }, async (t) => {
    const gate = deferred(), counters = {};
    const f = await fixture(t, { ...options, body: bodyOf([], counters, () => gate.promise) });
    f.cleanups.push(gate.resolve);
    const events = sse(f);
    let closed = false;
    void events.closed.then(() => { closed = true; });
    await turn();
    assert.equal(closed, false);
    assert.equal(counters.cancels, 1);
    assert.equal(counters.pulls ?? 0, 0);
    assert.equal(f.calls.join.length, 0);
    gate.resolve();
    assert.equal((await events.closed).outcome, "err");
    await expectFailure(events.readable.getReader().read(), /HTTP status|Content-Type/);
  });
}

test("MIME matching accepts case and parameters", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { headers: { "Content-Type": "TEXT/EVENT-STREAM; charset=utf-8" } });
  assert.equal((await all(sse(f))).length, 1);
});

for (const [wire, options, pattern] of [
  ["data: ééé\n\n", { maxLineBytes: 10 }, /maxLineBytes/],
  [":12345678901", { maxLineBytes: 10 }, /maxLineBytes/],
  ["data: 123\ndata: 456\n\n", { maxEventChars: 7 }, /maxEventChars/],
]) {
  test(`bounded parser failure drains before rejection ${pattern}`, { timeout: 3000 }, async (t) => {
    const gate = deferred(), counters = {};
    const f = await fixture(t, { body: bodyOf([wire], counters, () => gate.promise) });
    f.cleanups.push(gate.resolve);
    const events = sse(f, f.start().value, options), read = events.readable.getReader().read();
    const rejected = expectFailure(read, pattern);
    let settled = false;
    void events.closed.then(() => { settled = true; });
    await turn();
    assert.equal(settled, false);
    assert.equal(counters.cancels, 1);
    assert.equal(f.calls.join.length, 0);
    gate.resolve();
    await rejected;
    assert.equal((await events.closed).failure.code, "decode_failure");
  });
}

test("early async iterator exit awaits source cleanup", { timeout: 3000 }, async (t) => {
  const gate = deferred(), counters = {};
  const f = await fixture(t, { body: bodyOf(["data:a\n\n", "data:b\n\n"], counters, () => gate.promise) });
  f.cleanups.push(gate.resolve);
  const events = sse(f);
  let exited = false;
  const loop = (async () => { for await (const event of events.readable) { assert.equal(event.data, "a"); break; } exited = true; })();
  await turn();
  assert.equal(exited, false);
  assert.equal(counters.pulls, 1);
  assert.equal(counters.cancels, 1);
  gate.resolve();
  await loop;
  assert.equal((await events.closed).outcome, "cancelled");
});

test("handle cancellation unblocks a locked idle consumer and is idempotent", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: new ReadableStream() }), events = sse(f);
  const read = events.readable.getReader().read();
  const rejection = assert.rejects(read, (error) => error.cause?.outcome === "cancelled");
  const first = events.cancel("done"), second = events.cancel("ignored");
  assert.equal(first, second);
  assert.equal((await first).outcome, "cancelled");
  await rejection;
  assert.equal(f.calls.cancel.length, 1);
});

test("external fetch cancellation reaches an idle event stream after cleanup", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: new ReadableStream() }), fetch = f.start().value, events = sse(f, fetch);
  const cancellation = await fetch.cancel("owner stop");
  // The record stream snapshots provider envelopes (in the module's realm):
  // equal fields, not the same object.
  const plain = (value) => JSON.parse(JSON.stringify(value));
  const closed = await events.closed;
  assert.deepEqual(plain(closed), plain(cancellation)); assert.ok(Object.isFrozen(closed) && Object.isFrozen(closed.cancellation));
  await assert.rejects(events.readable.getReader().read(), (error) => {
    assert.deepEqual(plain(error.cause), plain(cancellation)); return true;
  });
});

test("scope drain cancels a parked parser without spawning another task", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: new ReadableStream() }), events = sse(f);
  const rejection = assert.rejects(events.readable.getReader().read(), (error) => error.cause?.outcome === "cancelled");
  const drain = await f.manager.drainScopes(new Set([f.scopeKey]), "scope_close");
  assert.equal(drain.outcome, "ok");
  await rejection;
  assert.equal((await events.closed).cancellation.kind, "scope_close");
  assert.equal(f.calls.spawn.length, 1);
});

test("external cancellation survives converting the fetch body before creating its parser", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: new ReadableStream() });
  const fetch = f.start().value;
  assert.equal(fetch.toReadableStream().outcome, "ok");
  const events = sse(f, fetch);
  const cancellation = await fetch.cancel("owner stopped an already-converted body");
  assert.equal(cancellation.outcome, "cancelled");
  const plain = value => JSON.parse(JSON.stringify(value));
  assert.deepEqual(plain(await events.closed), plain(cancellation));
  await assert.rejects(events.readable.getReader().read(), error => {
    assert.deepEqual(plain(error.cause), plain(cancellation));
    return true;
  });
  assert.equal((await fetch.retire()).outcome, "ok");
  assert.equal(f.calls.join.length, 1);
});

test("an already-errored reader cannot manufacture cleanup failure before a delayed cancellation receipt", { timeout: 3000 }, async (t) => {
  const f = await fixture(t), terminal = deferred();
  const sourceError = new Error("the source was already cancelled");
  let retired = 0, cancelCallbacks = 0;
  const body = new ReadableStream({
    start(controller) { controller.error(sourceError); },
    cancel() { cancelCallbacks += 1; },
  });
  const source = {
    response: async () => ok({ status: 200, headers: [["content-type", "text/event-stream"]] }),
    toReadableStream: () => ok(body),
    closed: terminal.promise,
    retire() { retired += 1; return terminal.promise.then(() => ok(undefined)); },
  };
  const events = sse(f, source);
  let ended = false;
  void events.closed.then(() => { ended = true; });
  await turn();
  assert.equal(retired, 1, "idle reader failure starts independent retirement");
  assert.equal(ended, false, "the authoritative source receipt still owns completion");
  const cancellation = { outcome: "cancelled", cancellation: {
    kind: "scope_close", phase: "completed", origin_region: "fixture", origin_task: null,
    timestamp_nanos: 0, message: "owner stopped", truncated: false,
  } };
  terminal.resolve(cancellation);
  const plain = value => JSON.parse(JSON.stringify(value));
  assert.deepEqual(plain(await events.closed), plain(cancellation));
  assert.equal(cancelCallbacks, 0, "an errored native stream never runs its cancel callback");
  await assert.rejects(events.readable.getReader().read(), error => {
    assert.deepEqual(plain(error.cause), plain(cancellation));
    return true;
  });
});

test("a new native cancellation failure still refuses record cleanup", { timeout: 3000 }, async (t) => {
  const f = await fixture(t), terminal = deferred();
  let cancelled = 0;
  const body = new ReadableStream({ cancel() {
    cancelled += 1;
    terminal.resolve({ outcome: "cancelled", cancellation: {
      kind: "fetch_cancel", phase: "completed", origin_region: "fixture", origin_task: null,
      timestamp_nanos: 0, message: "consumer stopped", truncated: false,
    } });
    throw new Error("underlying cleanup failed");
  } });
  const source = {
    response: async () => ok({ status: 200, headers: [["content-type", "text/event-stream"]] }),
    toReadableStream: () => ok(body), closed: terminal.promise,
    retire: () => terminal.promise.then(() => ok(undefined)),
  };
  const events = sse(f, source);
  await expectFailure(events.readable.cancel(), /fetch record cleanup failed/);
  assert.equal((await events.closed).outcome, "err");
  assert.equal(cancelled, 1);
});

test("idle source failure is observed without a record pull", { timeout: 3000 }, async (t) => {
  let source;
  const f = await fixture(t, { body: new ReadableStream({ start(c) { source = c; } }) }), events = sse(f);
  source.error(new Error("disconnected"));
  const outcome = await events.closed;
  assert.equal(outcome.outcome, "err");
  await expectFailure(events.readable.getReader().read(), /disconnected/, "internal_failure");
});

test("publication refusal cannot become successful stream cancellation", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: new ReadableStream(), joinReceipt: refusal("publication refused") });
  const events = sse(f);
  await expectFailure(events.readable.cancel(), /publication refused/, "internal_failure");
  assert.equal((await events.closed).failure.message, "publication refused");
  assert.equal((await f.manager.drainScopes(new Set([f.scopeKey]), "scope_close")).outcome, "err");
});

test("cancellation refusal stops host I/O when the record consumer is gone", { timeout: 3000 }, async (t) => {
  const count = {};
  const f = await fixture(t, { body: bodyOf([], count), cancelReceipt: refusal("cancellation refused") }), events = sse(f);
  await expectFailure(events.readable.cancel(), /cancellation refused/, "internal_failure");
  assert.equal(count.cancels, 1);
});

test("real authorized POST SSE delivers before EOF and iterator exit disconnects peer", { timeout: 5000 }, async (t) => {
  const peerClosed = deferred();
  let requests = 0, uploaded = "";
  const server = createServer(async (request, response) => {
    requests += 1;
    assert.equal(request.method, "POST");
    assert.equal(request.headers.authorization, "Bearer fixture-token");
    for await (const chunk of request) uploaded += chunk.toString();
    response.on("close", peerClosed.resolve);
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.write("event: delta\ndata: streamed\n\n");
    // Keep the server response open: leaving the iterator must disconnect it.
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  t.after(async () => { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const f = await fixture(t, { origin, fetch: (url, init) => fetch(url, init) });
  const events = sse(f, f.start({ method: "POST", headers: { authorization: "Bearer fixture-token" }, body: bytes("prompt") }).value);
  for await (const event of events.readable) { assert.equal(event.data, "streamed"); assert.equal(event.type, "delta"); break; }
  await peerClosed.promise;
  assert.equal((await events.closed).outcome, "cancelled");
  assert.equal(uploaded, "prompt");
  assert.equal(requests, 1);
  assert.equal(f.calls.join.length, 1);
});

test("option getter failures cannot forge success or run error presentation hooks", { timeout: 3000 }, async (t) => {
  const f = await fixture(t), fetch = f.start().value;
  let inspected = 0;
  for (const thrown of [ { cause: ok("forged") }, Object.defineProperty({}, "cause", { get() { inspected += 1; throw new Error("bad cause"); } }) ]) {
    const result = f.serverSentEvents(fetch, { get maxLineBytes() { throw thrown; } });
    assert.equal(result.outcome, "err");
  }
  assert.equal(inspected, 0);
  assert.equal((await fetch.read()).outcome, "ok");
  await fetch.cancel();
});

test("reconnecting SSE validates finite budgets before task or fetch admission", async (t) => {
  const f = await fixture(t), owner = reconnectScope(f);
  for (const policy of [{}, { maxAttempts: 0 }, { maxAttempts: 65 }, { maxAttempts: 1.5 },
    { maxAttempts: Infinity }, { maxAttempts: 2, retryDelayMs: -1 },
    { maxAttempts: 2, maxRetryDelayMs: 300001 },
    { maxAttempts: 2, minRetryDelayMs: 5, retryDelayMs: 4 }]) {
    const result = f.reconnectingServerSentEvents(owner.scope, () => ({ url: "https://example.test/events" }), policy);
    assert.equal(result.outcome, "err", JSON.stringify(policy));
    assert.equal(result.failure.code, "compatibility_rejected");
  }
  assert.equal(owner.owners.length, 0);
  assert.equal(f.calls.fetch.length, 0);
  assert.equal(f.calls.spawn.length, 0);
});

test("reconnecting SSE owns idle time but admits and parses only on downstream demand", { timeout: 3000 }, async (t) => {
  const counts = {};
  const f = await fixture(t, { body: bodyOf(["id:one\ndata:first\n\nid:two\ndata:second\n\n"], counts) });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope);
  await turn();
  assert.equal(owner.live.size, 1);
  assert.equal(f.calls.fetch.length, 0);
  assert.equal(events.attempts, 0);
  const reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "first");
  await turn();
  assert.equal(events.attempts, 1);
  assert.equal(events.lastEventId, "one");
  assert.equal(counts.pulls, 1);
  assert.equal(f.calls.fetch.length, 1);
  assert.equal((await reader.read()).value.data, "second");
  assert.equal(events.lastEventId, "two");
  assert.equal(counts.pulls, 1, "coalesced events do not pull a second host chunk");
  await reader.cancel();
  assert.equal((await events.closed).outcome, "cancelled");
  assert.equal(owner.live.size, 0);
  assert.equal(f.calls.join.length, 1);
});

test("reconnecting SSE resumes real HTTP with explicit fresh requests and stops at its attempt budget", { timeout: 5000 }, async (t) => {
  const requests = [], contexts = [];
  const server = createServer(async (request, response) => {
    let upload = "";
    for await (const chunk of request) upload += chunk.toString();
    requests.push({ id: request.headers["last-event-id"], upload, method: request.method });
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end(`id:cursor-${requests.length}\ndata:event-${requests.length}\n\nid:uncommitted\n`);
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const f = await fixture(t, { origin, fetch: (url, init) => fetch(url, init) });
  const owner = reconnectScope(f);
  const events = reconnect(f, owner.scope, context => {
    contexts.push({ attempt: context.attempt, lastEventId: context.lastEventId });
    assert.equal(context.signal.aborted, false);
    return { url: `${origin}/events`, method: "POST", body: bytes(`attempt-${context.attempt}`),
      headers: context.lastEventId ? { "Last-Event-ID": context.lastEventId } : undefined };
  });
  const reader = events.readable.getReader(), values = [];
  for (let index = 0; index < 3; index += 1) values.push((await reader.read()).value.data);
  await assert.rejects(reader.read(), error => error.cause?.outcome === "err" && /attempt|budget/i.test(error.message));
  assert.deepEqual(values, ["event-1", "event-2", "event-3"]);
  assert.deepEqual(contexts, [
    { attempt: 1, lastEventId: "" }, { attempt: 2, lastEventId: "cursor-1" }, { attempt: 3, lastEventId: "cursor-2" },
  ]);
  assert.deepEqual(requests, [
    { id: undefined, upload: "attempt-1", method: "POST" },
    { id: "cursor-1", upload: "attempt-2", method: "POST" },
    { id: "cursor-2", upload: "attempt-3", method: "POST" },
  ]);
  assert.equal(events.lastEventId, "cursor-3", "the unterminated ID must not become a reconnect cursor");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.join.length, 3);
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE clamps exact server retry values and clears the owned retry timer on cancellation", { timeout: 3000 }, async (t) => {
  const clock = retryClock();
  let attempt = 0;
  const f = await fixture(t, { globals: clock, fetch: () => new Response(bodyOf([
    `retry:${++attempt === 1 ? "9999999999999999999999999999999999999999" : "0"}\ndata:${attempt}\n\n`,
  ]), { headers: { "content-type": "text/event-stream" } }) });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined,
    { retryDelayMs: 5, minRetryDelayMs: 2, maxRetryDelayMs: 9 });
  const reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "1");
  const second = reader.read();
  await turn();
  assert.deepEqual(clock.scheduled, [9]);
  assert.equal(clock.pending.size, 1);
  assert.equal(f.calls.join.length, 1, "previous transport is retired before the retry timer");
  clock.fireNext();
  assert.equal((await second).value.data, "2");
  const pending = reader.read();
  const rejected = assert.rejects(pending, error => error.cause?.outcome === "cancelled");
  await turn();
  assert.deepEqual(clock.scheduled, [9, 2]);
  assert.equal(events.retry, "0");
  await events.cancel("stop reconnection");
  await rejected;
  assert.equal(clock.pending.size, 0);
  assert.equal(f.calls.fetch.length, 2);
  assert.equal((await events.closed).outcome, "cancelled");
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE joins independent retirement before scheduling or admitting a replacement", { timeout: 3000 }, async (t) => {
  const gate = deferred(), clock = retryClock();
  const f = await fixture(t, { globals: clock });
  f.cleanups.push(gate.resolve);
  let retireCalls = 0;
  const owner = reconnectScope(f, request => {
    const result = f.start(request);
    if (result.outcome !== "ok") return result;
    const actual = result.value;
    return ok({ ...actual, async retire() { retireCalls += 1; await gate.promise; return actual.retire(); } });
  });
  const events = reconnect(f, owner.scope), reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "test");
  const second = reader.read();
  await turn();
  assert.ok(retireCalls > 0, "the test reached the independent retirement barrier");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(clock.pending.size, 0);
  gate.resolve();
  await turn();
  assert.equal(clock.pending.size, 1);
  clock.fireNext();
  assert.equal((await second).value.data, "test");
  await reader.cancel();
  assert.equal(owner.live.size, 0);
});

for (const response of [{ status: 503 }, { headers: { "content-type": "application/json" } }]) {
  test(`reconnecting SSE never retries protocol failure ${JSON.stringify(response)}`, { timeout: 3000 }, async (t) => {
    const clock = retryClock(), f = await fixture(t, { ...response, globals: clock });
    const owner = reconnectScope(f), events = reconnect(f, owner.scope);
    await assert.rejects(events.readable.getReader().read(), error => error.cause?.failure?.code === "decode_failure");
    assert.equal((await events.closed).outcome, "err");
    assert.equal(f.calls.fetch.length, 1);
    assert.equal(clock.scheduled.length, 0);
    assert.equal(owner.live.size, 0);
  });
}

test("reconnecting SSE cannot treat a refused retirement as transient retry permission", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), f = await fixture(t, { globals: clock });
  const owner = reconnectScope(f, request => {
    const admitted = f.start(request);
    return admitted.outcome !== "ok" ? admitted : ok({ ...admitted.value,
      retire: async () => refusal("retirement refused"),
    });
  });
  const events = reconnect(f, owner.scope), reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "test");
  await assert.rejects(reader.read(), error => error.cause?.failure?.message === "retirement refused");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE refuses asynchronous request factories without network admission", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), f = await fixture(t, { globals: clock }), owner = reconnectScope(f);
  const events = reconnect(f, owner.scope, async () => ({ url: "https://example.test/events" }));
  await assert.rejects(events.readable.getReader().read(), error => error.cause?.failure?.code === "compatibility_rejected");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.fetch.length, 0);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

for (const phase of ["headers", "body"]) {
  test(`reconnecting SSE treats a transport ${phase} failure as terminal rather than replay permission`, { timeout: 3000 }, async (t) => {
    const clock = retryClock();
    let pulls = 0;
    const f = await fixture(t, { globals: clock, fetch: () => {
      if (phase === "headers") return Promise.reject(new TypeError("connection interrupted"));
      return new Response(new ReadableStream({ pull(controller) {
        if (pulls++ === 0) controller.enqueue(bytes("id:committed\ndata:first\n\n"));
        else controller.error(new TypeError("connection interrupted"));
      } }, { highWaterMark: 0 }), { headers: { "content-type": "text/event-stream" } });
    } });
    const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined,
      { retryDelayMs: 11, initialLastEventId: "initial" });
    const reader = events.readable.getReader();
    if (phase === "body") assert.equal((await reader.read()).value.data, "first");
    await assert.rejects(reader.read(), error => error.cause?.failure?.code === "internal_failure");
    assert.equal((await events.closed).outcome, "err");
    assert.equal(events.lastEventId, phase === "body" ? "committed" : "initial");
    assert.equal(events.attempts, 1);
    assert.equal(f.calls.fetch.length, 1);
    assert.equal(f.calls.join.length, 1);
    assert.equal(clock.scheduled.length, 0);
    assert.equal(owner.live.size, 0);
  });
}

for (const phase of ["headers", "body"]) {
  test(`opted-in SSE resumes after a transport ${phase} failure with a fresh bounded request`, { timeout: 3000 }, async (t) => {
    const clock = retryClock(), contexts = [];
    let attempt = 0, pulls = 0;
    const f = await fixture(t, { globals: clock, fetch: () => {
      if (++attempt > 1) return new Response(null, { status: 204 });
      if (phase === "headers") throw new TypeError("connection interrupted");
      return new Response(new ReadableStream({ pull(controller) {
        if (pulls++ === 0) controller.enqueue(bytes("id:committed\nretry:19\ndata:first\n\n"));
        else controller.error(new TypeError("connection interrupted"));
      } }, { highWaterMark: 0 }), { headers: { "content-type": "text/event-stream" } });
    } });
    const owner = reconnectScope(f), events = reconnect(f, owner.scope, context => {
      contexts.push({ attempt: context.attempt, cursor: context.lastEventId });
      return { url: "https://example.test/events", method: "POST", body: bytes(`attempt=${context.attempt}`) };
    }, { reconnectOnTransportError: true, retryDelayMs: 11, initialLastEventId: "initial" });
    const reader = events.readable.getReader();
    if (phase === "body") assert.equal((await reader.read()).value.data, "first");
    const next = reader.read();
    await turn();
    assert.equal(f.calls.join.length, 1, "the failed fetch has published before retry scheduling");
    assert.equal(f.calls.fetch.length, 1);
    assert.deepEqual(clock.scheduled, [phase === "body" ? 19 : 11]);
    clock.fireNext();
    assert.equal((await next).done, true);
    assert.equal((await events.closed).outcome, "ok");
    assert.deepEqual(contexts, [{ attempt: 1, cursor: "initial" },
      { attempt: 2, cursor: phase === "body" ? "committed" : "initial" }]);
    assert.deepEqual(f.calls.fetch.map(call => new TextDecoder().decode(call.init.body)), ["attempt=1", "attempt=2"]);
    assert.equal(f.calls.join.length, 2);
    assert.equal(owner.live.size, 0);
  });
}

test("opted-in SSE resumes a severed real HTTP body with its committed cursor and fresh POST", { timeout: 5000 }, async (t) => {
  const requests = [];
  let firstResponse;
  const server = createServer(async (request, response) => {
    let body = "";
    for await (const chunk of request) body += chunk.toString();
    requests.push({ method: request.method, id: request.headers["last-event-id"], body });
    if (requests.length === 3) { response.writeHead(204); response.end(); return; }
    response.writeHead(200, { "content-type": "text/event-stream" });
    if (requests.length === 1) {
      firstResponse = response;
      response.write("id:checkpoint\ndata:before-loss\n\nid:uncommitted");
    } else response.end("id:resumed\ndata:after-loss\n\n");
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const f = await fixture(t, { origin, fetch: (url, init) => fetch(url, init) });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, ({ attempt, lastEventId }) => ({
    url: `${origin}/events`, method: "POST", body: bytes(`fresh-${attempt}`),
    headers: lastEventId ? { "Last-Event-ID": lastEventId } : undefined,
  }), { reconnectOnTransportError: true });
  const reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "before-loss");
  firstResponse.destroy();
  assert.equal((await reader.read()).value.data, "after-loss");
  assert.equal((await reader.read()).done, true);
  assert.equal((await events.closed).outcome, "ok");
  assert.deepEqual(requests, [
    { method: "POST", id: undefined, body: "fresh-1" },
    { method: "POST", id: "checkpoint", body: "fresh-2" },
    { method: "POST", id: "resumed", body: "fresh-3" },
  ]);
  assert.equal(events.attempts, 3);
  assert.equal(f.calls.join.length, 3);
  assert.equal(owner.live.size, 0);
});

test("transport recovery waits for actual host cleanup before a timer or replacement", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), gate = deferred();
  let aborts = 0;
  class SlowAbortController extends AbortController {
    abort(reason) { super.abort(reason); aborts += 1; return gate.promise; }
  }
  const f = await fixture(t, { globals: clock, Controller: SlowAbortController,
    fetch: () => { throw new TypeError("connection failed"); } });
  f.cleanups.push(gate.resolve);
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined, { reconnectOnTransportError: true });
  const next = events.readable.getReader().read();
  const rejected = assert.rejects(next);
  await turn();
  assert.equal(aborts, 1, "actual SDK cleanup is parked inside the host abort");
  assert.equal(f.calls.join.length, 0);
  assert.equal(clock.pending.size, 0);
  assert.equal(f.calls.fetch.length, 1);
  gate.resolve();
  await turn();
  assert.equal(f.calls.join.length, 1);
  assert.equal(clock.pending.size, 1);
  assert.equal((await events.cancel()).outcome, "cancelled");
  await rejected;
  assert.equal(clock.pending.size, 0);
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(owner.live.size, 0);
});

test("persistent transport errors exhaust the same finite attempt budget", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), f = await fixture(t, { globals: clock,
    fetch: () => { throw new TypeError("connection failed"); } });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined,
    { reconnectOnTransportError: true, maxAttempts: 2 });
  const rejected = expectFailure(events.readable.getReader().read(), /maxAttempts exhausted after 2/, "internal_failure");
  await turn();
  assert.equal(clock.pending.size, 1);
  clock.fireNext();
  await rejected;
  assert.equal((await events.closed).outcome, "err");
  assert.equal(events.attempts, 2);
  assert.equal(f.calls.fetch.length, 2);
  assert.equal(f.calls.join.length, 2);
  assert.equal(clock.pending.size, 0);
  assert.equal(clock.scheduled.length, 1);
  assert.equal(owner.live.size, 0);
});

test("idle transport loss drains without prefetching or starting a retry timer", { timeout: 3000 }, async (t) => {
  const clock = retryClock();
  let bodyController;
  const f = await fixture(t, { globals: clock, body: new ReadableStream({
    start(controller) { bodyController = controller; },
    pull(controller) { controller.enqueue(bytes("data:first\n\n")); },
  }, { highWaterMark: 0 }) });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined, { reconnectOnTransportError: true });
  const reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "first");
  bodyController.error(new TypeError("idle connection lost"));
  await turn();
  assert.equal(f.calls.join.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(owner.live.size, 1, "supervisor remains owned while waiting for demand");
  await reader.cancel();
  assert.equal((await events.closed).outcome, "cancelled");
  assert.equal(owner.live.size, 0);
});

for (const failure of ["response cap", "line cap", "event cap", "HTTP status", "media type"]) {
  test(`transport opt-in keeps ${failure} terminal`, { timeout: 3000 }, async (t) => {
    const clock = retryClock(), f = await fixture(t, { globals: clock,
      ...(failure === "HTTP status" ? { status: 503 } : {}),
      ...(failure === "media type" ? { headers: { "content-type": "application/json" } } : {}),
    });
    const owner = reconnectScope(f), events = reconnect(f, owner.scope, () => ({
      url: "https://example.test/events", ...(failure === "response cap" ? { maxResponseBytes: 1 } : {}),
    }), { reconnectOnTransportError: true,
      ...(failure === "line cap" ? { maxLineBytes: 1 } : {}),
      ...(failure === "event cap" ? { maxEventChars: 1 } : {}),
    });
    await assert.rejects(events.readable.getReader().read());
    assert.equal((await events.closed).outcome, "err");
    assert.equal(events.attempts, 1);
    assert.equal(f.calls.join.length, 1);
    assert.equal(clock.scheduled.length, 0);
    assert.equal(owner.live.size, 0);
  });
}

test("transport retry permission does not transfer to a copied provider handle", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), f = await fixture(t, { globals: clock,
    fetch: () => { throw new TypeError("connection failed"); } });
  const owner = reconnectScope(f, request => {
    const result = f.start(request);
    return result.outcome === "ok" ? ok({ ...result.value }) : result;
  });
  const events = reconnect(f, owner.scope, undefined, { reconnectOnTransportError: true });
  await expectFailure(events.readable.getReader().read(), /connection failed/, "internal_failure");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

for (const response of [{ status: 503 }, { headers: { "content-type": "application/json" } }]) {
  test(`invalid SSE headers remain terminal when an idle host error wins ${JSON.stringify(response)}`, { timeout: 3000 }, async (t) => {
    const clock = retryClock(), body = new ReadableStream({
      start(controller) { controller.error(new TypeError("early host failure")); },
    });
    const f = await fixture(t, { globals: clock, body, ...response });
    const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined, { reconnectOnTransportError: true });
    await assert.rejects(events.readable.getReader().read());
    assert.equal((await events.closed).outcome, "err");
    assert.equal(f.calls.fetch.length, 1);
    assert.equal(clock.scheduled.length, 0);
    assert.equal(owner.live.size, 0);
  });
}

test("a local parser error cannot become retryable when a host error overtakes its receipt", { timeout: 3000 }, async (t) => {
  const clock = retryClock();
  let bodyController;
  class FailingDecoder extends TextDecoder {
    decode() {
      bodyController.error(new TypeError("concurrent host failure"));
      throw new Error("local parser failure");
    }
  }
  const f = await fixture(t, { globals: { ...clock, TextDecoder: FailingDecoder },
    body: new ReadableStream({ start(controller) { bodyController = controller; },
      pull(controller) { controller.enqueue(bytes("data:first\n\n")); },
    }, { highWaterMark: 0 }),
  });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined, { reconnectOnTransportError: true });
  await assert.rejects(events.readable.getReader().read());
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

test("a malformed host reader cannot claim transport retry permission", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), readerClosed = deferred();
  const f = await fixture(t, { globals: clock, fetch: () => ({
    status: 200, statusText: "OK", url: "https://example.test/events",
    headers: new Headers({ "content-type": "text/event-stream" }),
    body: { getReader: () => ({ read: null, closed: readerClosed.promise,
      cancel() { readerClosed.resolve(); }, releaseLock() {},
    }) },
  }) });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined, { reconnectOnTransportError: true });
  await expectFailure(events.readable.getReader().read(), /reader read is unavailable/, "internal_failure");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

test("transport retry refuses failed independent host cleanup", { timeout: 3000 }, async (t) => {
  class FailedAbortController extends AbortController {
    abort(reason) { super.abort(reason); throw new Error("abort cleanup failed"); }
  }
  const clock = retryClock(), f = await fixture(t, { globals: clock, Controller: FailedAbortController,
    fetch: () => { throw new TypeError("connection failed"); } });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, undefined, { reconnectOnTransportError: true });
  await assert.rejects(events.readable.getReader().read());
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

test("transport recovery requires an explicit boolean before supervisor admission", async (t) => {
  const f = await fixture(t), owner = reconnectScope(f);
  for (const reconnectOnTransportError of [null, 1, "yes", {}]) {
    const result = f.reconnectingServerSentEvents(owner.scope, () => ({ url: "https://example.test/events" }),
      { maxAttempts: 2, reconnectOnTransportError });
    assert.equal(result.outcome, "err");
    assert.equal(result.failure.code, "compatibility_rejected");
  }
  assert.equal(owner.owners.length, 0);
  assert.equal(f.calls.spawn.length, 0);
});

test("reconnecting SSE does not replay a deterministic response byte-cap failure", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), f = await fixture(t, { globals: clock }), owner = reconnectScope(f);
  const events = reconnect(f, owner.scope, () => ({ url: "https://example.test/events", maxResponseBytes: 1 }));
  await assert.rejects(events.readable.getReader().read(), error => error.cause?.failure?.code === "internal_failure");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(events.attempts, 1);
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(f.calls.join.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE preserves a committed replacement-decoded ID within its raw line byte budget", { timeout: 3000 }, async (t) => {
  const contexts = [];
  let attempt = 0;
  const rawId = new Uint8Array([...bytes("id:"), ...Array(7).fill(0xff), 10, 10]);
  const f = await fixture(t, { fetch: () => new Response(bodyOf([
    ++attempt === 1 ? rawId : bytes("data:x\n\n"),
  ]), { headers: { "content-type": "text/event-stream" } }) });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope, context => {
    contexts.push(context.lastEventId);
    return { url: "https://example.test/events" };
  }, { maxAttempts: 2, maxLineBytes: 10 });
  const reader = events.readable.getReader(), event = (await reader.read()).value;
  assert.equal(event.data, "x");
  assert.equal(event.lastEventId, "\ufffd".repeat(7));
  assert.deepEqual(contexts, ["", "\ufffd".repeat(7)]);
  assert.equal(events.lastEventId, "\ufffd".repeat(7));
  await reader.cancel();
  assert.equal(owner.live.size, 0);
  assert.equal(f.calls.join.length, 2);
});

test("reconnecting SSE refuses transient provider failures that disagree with the transport terminal", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), f = await fixture(t, { globals: clock });
  const owner = reconnectScope(f, request => {
    const admitted = f.start(request);
    return admitted.outcome !== "ok" ? admitted : ok({ ...admitted.value,
      response: async () => refusal("response claim"), closed: Promise.resolve(refusal("different transport terminal")),
    });
  });
  const events = reconnect(f, owner.scope);
  await assert.rejects(events.readable.getReader().read(), error => error.cause?.failure?.message === "response claim");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(f.calls.join.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE cancels a legacy fetch that cannot prove independent retirement", { timeout: 3000 }, async (t) => {
  const clock = retryClock(), f = await fixture(t, { globals: clock });
  let cancelled = 0;
  const owner = reconnectScope(f, request => {
    const admitted = f.start(request);
    if (admitted.outcome !== "ok") return admitted;
    const { retire, ...legacy } = admitted.value;
    return ok({ ...legacy, cancel: async reason => { cancelled += 1; return admitted.value.cancel(reason); } });
  });
  const events = reconnect(f, owner.scope);
  await assert.rejects(events.readable.getReader().read(), error => error.cause?.failure?.code === "compatibility_rejected");
  assert.equal((await events.closed).outcome, "err");
  assert.equal(cancelled, 1);
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(f.calls.join.length, 1);
  assert.equal(clock.scheduled.length, 0);
  assert.equal(owner.live.size, 0);
});

for (const stopping of ["EOF", "consumer cancellation"]) {
  test(`reconnecting SSE preserves a fetch publication panic through ${stopping} and failed retirement`, { timeout: 3000 }, async (t) => {
    const panic = { outcome: "panicked", message: "fetch publication panicked" };
    const cleanup = deferred(), state = {};
    t.after(cleanup.resolve);
    const f = await fixture(t, { joinReceipt: panic,
      body: bodyOf(["data:test\n\n"], state, () => cleanup.promise) });
    const owner = reconnectScope(f), events = reconnect(f, owner.scope);
    const reader = events.readable.getReader();
    assert.equal((await reader.read()).value.data, "test");
    if (stopping === "EOF") {
      await assert.rejects(reader.read(), error => error.cause?.outcome === "panicked"
        && error.cause.message === panic.message);
    } else {
      let settled = false;
      const cancellation = events.cancel();
      void cancellation.then(() => { settled = true; });
      await turn();
      assert.equal(state.cancels, 1, "source cleanup is actually parked before the late panic");
      assert.equal(f.calls.join.length, 0);
      assert.equal(settled, false, "cancellation must join source cleanup and terminal publication");
      cleanup.resolve();
      const stopped = await cancellation;
      assert.equal(stopped.outcome, "panicked");
      assert.equal(stopped.message, panic.message);
    }
    const terminal = await events.closed;
    assert.equal(terminal.outcome, "panicked");
    assert.equal(terminal.message, panic.message);
    assert.equal(f.calls.join.length, 1, "the actual fetch manager reached terminal publication");
    assert.equal(f.calls.fetch.length, 1);
    assert.equal(owner.live.size, 0);
  });
}

test("reconnecting SSE preserves an independent source cancellation over weaker retirement failure", { timeout: 3000 }, async (t) => {
  const f = await fixture(t);
  let source;
  const owner = reconnectScope(f, request => {
    const admitted = f.start(request);
    if (admitted.outcome !== "ok") return admitted;
    source = admitted.value;
    return ok({ ...source, async retire() { await source.retire(); return refusal("retirement refused"); } });
  });
  const events = reconnect(f, owner.scope), reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "test");
  await source.cancel("independent source cancellation");
  const terminal = await events.closed;
  assert.equal(terminal.outcome, "cancelled");
  assert.equal(terminal.cancellation.message, "independent source cancellation");
  await assert.rejects(reader.read(), error => error.cause?.outcome === "cancelled");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE still reports failed cleanup after its own expected cancellation", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: bodyOf(["data:first\n\n"], {}, () => { throw new Error("host cleanup refused"); }) });
  const owner = reconnectScope(f), events = reconnect(f, owner.scope);
  const reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "first");
  const stopped = await events.cancel();
  assert.equal(stopped.outcome, "err");
  assert.match(stopped.failure.message, /cancellation failed/);
  assert.equal((await events.closed).outcome, "err");
  assert.equal(f.calls.join.length, 1);
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE preserves a supervisor panic after source cleanup failure", { timeout: 3000 }, async (t) => {
  const f = await fixture(t, { body: bodyOf(["data:first\n\n"], {}, () => { throw new Error("host cleanup refused"); }) });
  const owner = reconnectScope(f), runTask = owner.scope.runTask;
  owner.scope.runTask = work => {
    const admitted = runTask(work);
    return ok({ ...admitted.value, completed: admitted.value.completed.then(() => ({
      outcome: "panicked", message: "supervisor publication panicked",
    })) });
  };
  const events = reconnect(f, owner.scope), reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "first");
  const stopped = await events.cancel();
  assert.equal(stopped.outcome, "panicked");
  assert.equal(stopped.message, "supervisor publication panicked");
  assert.equal((await events.closed).outcome, "panicked");
  assert.equal(owner.live.size, 0);
});

test("reconnecting SSE ignores forged abort events but still observes real owner cancellation", { timeout: 3000 }, async (t) => {
  const f = await fixture(t), owner = reconnectScope(f);
  let signal;
  const events = reconnect(f, owner.scope, context => {
    signal = context.signal;
    signal.dispatchEvent(new Event("abort"));
    assert.equal(signal.aborted, false);
    return { url: "https://example.test/events" };
  });
  const reader = events.readable.getReader();
  assert.equal((await reader.read()).value.data, "test");
  assert.equal(f.calls.fetch.length, 1);
  assert.equal(signal.aborted, false);
  await owner.owners[0].cancel();
  assert.equal(signal.aborted, true);
  assert.equal((await events.closed).outcome, "cancelled");
  assert.equal(owner.live.size, 0);
});

// JSON-lines uses the same owner with a distinct delimiter/UTF-8/EOF policy.
async function jsonFixture(t, chunks = ['{"ok":true}\n'], extra = {}) {
  return fixture(t, { body: bodyOf(chunks), headers: { "content-type": "application/x-ndjson" }, ...extra });
}
function jsonRecords(f, fetch = f.start().value, options) {
  const result = f.jsonLines(fetch, options);
  assert.equal(result.outcome, "ok");
  return result.value;
}

test("JSON-lines decodes all JSON value kinds across every byte boundary", { timeout: 10000 }, async (t) => {
  const values = [{ text: "😀\né", list: [false, null] }, null, true, 17.5, "string", [1, 2]];
  const wire = bytes("\ufeff" + values.map((value) => JSON.stringify(value) + "\r\n").join(""));
  for (let cut = 0; cut <= wire.length; cut += 1) {
    const f = await jsonFixture(t, [wire.slice(0, cut), wire.slice(cut)]);
    const records = jsonRecords(f), actual = await all(records);
    assert.deepEqual(JSON.parse(JSON.stringify(actual)), values.map((value, index) => ({ lineNumber: index + 1, value })), `split ${cut}`);
    assert.equal((await records.closed).outcome, "ok");
  }
});

test("JSON-lines emits one record per demand without eagerly parsing coalesced errors", { timeout: 3000 }, async (t) => {
  const counters = {}, gate = deferred();
  const f = await jsonFixture(t, [], { body: bodyOf(['{"first":1}\ninvalid-secret-payload\n'], counters, () => gate.promise) });
  f.cleanups.push(gate.resolve);
  const records = jsonRecords(f);
  await turn();
  assert.equal(counters.pulls ?? 0, 0);
  const reader = records.readable.getReader();
  assert.equal((await reader.read()).value.value.first, 1);
  await turn();
  assert.equal(counters.cancels ?? 0, 0);
  assert.equal(counters.pulls, 1);
  let returned = false;
  const rejected = assert.rejects(reader.read(), (error) => {
    returned = true;
    assert.equal(error.cause.failure.code, "decode_failure");
    assert.equal(error.message, "invalid JSON record at line 2");
    assert.equal(JSON.stringify(error.cause).includes("secret"), false);
    return true;
  });
  await turn();
  assert.equal(returned, false);
  assert.equal(counters.cancels, 1);
  gate.resolve();
  await rejected;
  assert.equal((await records.closed).outcome, "err");
});

for (const wire of ['{"complete":true}', '{"partial":', 'null', '17\r']) {
  test(`strict JSON-lines EOF refuses missing final LF: ${wire}`, { timeout: 3000 }, async (t) => {
    const f = await jsonFixture(t, [wire]), records = jsonRecords(f);
    await expectFailure(all(records), /unterminated final JSON record/);
    assert.equal((await records.closed).outcome, "err");
  });
}

test("allowFinalRecord explicitly accepts a complete tail without losing null", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, ['{"a":1}\nnull']), records = jsonRecords(f, f.start().value, { allowFinalRecord: true });
  const output = await all(records);
  assert.equal(output.length, 2);
  assert.equal(output[1].value, null);
  assert.equal(output[1].lineNumber, 2);
  assert.equal((await records.closed).outcome, "ok");
});

test("allowFinalRecord does not accept truncated JSON", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, ['{"a":']), records = jsonRecords(f, f.start().value, { allowFinalRecord: true });
  await expectFailure(all(records), /invalid JSON record at line 1/);
});

for (const bad of [new Uint8Array([34, 0xff, 34, 10]), new Uint8Array([34, 0xf0, 0x9f])]) {
  test(`invalid JSON UTF-8 is fatal rather than replacement decoded (${bad.length})`, { timeout: 3000 }, async (t) => {
    const f = await jsonFixture(t, [bad]), records = jsonRecords(f, f.start().value, { allowFinalRecord: true });
    await expectFailure(all(records), /invalid UTF-8/);
  });
}

test("empty lines are configurable and count toward physical line numbers", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, ["\n\r\n1\n\nfalse\n"]), records = jsonRecords(f);
  const output = await all(records);
  assert.deepEqual(output.map((record) => record.lineNumber), [3, 5]);
  const strict = await jsonFixture(t, ["\n"]);
  await expectFailure(all(jsonRecords(strict, strict.start().value, { allowEmptyLines: false })), /invalid JSON record at line 1/);
});

for (const wire of [' \t\n', '{\r}\n', '1\r2\n', '1\n\ufeff2\n', '[\n1\n]\n']) {
  test(`JSON-lines rejects nonrecords and non-NDJSON delimiters ${JSON.stringify(wire)}`, { timeout: 3000 }, async (t) => {
    const f = await jsonFixture(t, [wire]);
    await expectFailure(all(jsonRecords(f)), /invalid JSON record|bare CR/);
  });
}

test("maxRecords rejects the next record, not empty lines or exact EOF", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, ['1\n\n2\n']), records = jsonRecords(f, f.start().value, { maxRecords: 1 });
  const reader = records.readable.getReader();
  assert.equal((await reader.read()).value.value, 1);
  await expectFailure(reader.read(), /maxRecords exceeded at line 3/);
  const exact = await jsonFixture(t, ['1\n\n']);
  assert.equal((await all(jsonRecords(exact, exact.start().value, { maxRecords: 1 }))).length, 1);
});

test("JSON-lines byte cap spans chunks and includes optional CR, without whole-body buffering", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, ['"é', 'é"\n']);
  await expectFailure(all(jsonRecords(f, f.start().value, { maxLineBytes: 5 })), /maxLineBytes/);
  const exact = await jsonFixture(t, ['null\r', '\n']);
  assert.equal((await all(jsonRecords(exact, exact.start().value, { maxLineBytes: 5 })))[0].value, null);
});

for (const policy of [{ allowEmptyLines: null }, { allowFinalRecord: "yes" }, { maxRecords: 0 }, { maxLineBytes: null }, { maxLineBytes: 16_777_217 }]) {
  test(`invalid JSON-lines policy refuses before taking body ownership ${JSON.stringify(policy)}`, { timeout: 3000 }, async (t) => {
    const f = await jsonFixture(t), fetch = f.start().value;
    assert.equal(f.jsonLines(fetch, policy).outcome, "err");
    assert.equal((await fetch.read()).outcome, "ok");
    await fetch.cancel();
  });
}

test("application/json is not silently treated as NDJSON; alias media type is accepted", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, ['{}\n'], { headers: { "content-type": "application/json" } }), records = jsonRecords(f);
  await expectFailure(all(records), /Content-Type/);
  const alias = await jsonFixture(t, ['{}\n'], { headers: { "content-type": "APPLICATION/NDJSON; charset=utf-8" } });
  assert.equal((await all(jsonRecords(alias))).length, 1);
});

test("JSON __proto__ is plain payload data, not a prototype mutation", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, ['{"__proto__":{"polluted":true}}\n']), records = await all(jsonRecords(f));
  const object = records[0].value;
  assert.equal(Object.hasOwn(object, "__proto__"), true);
  assert.equal(object.polluted, undefined);
  assert.equal({}.polluted, undefined);
});

test("scope cancellation reaches a JSON parser parked in a partial record", { timeout: 3000 }, async (t) => {
  const f = await jsonFixture(t, [], { body: new ReadableStream({ start(c) { c.enqueue(bytes('{"pending":')); } }) });
  const records = jsonRecords(f), reader = records.readable.getReader();
  const rejected = assert.rejects(reader.read(), (error) => error.cause?.outcome === "cancelled");
  await turn();
  assert.equal((await f.manager.drainScopes(new Set([f.scopeKey]), "scope_close")).outcome, "ok");
  await rejected;
  assert.equal((await records.closed).cancellation.kind, "scope_close");
});

test("real NDJSON HTTP response is incremental and early cancellation closes peer", { timeout: 5000 }, async (t) => {
  const peerClosed = deferred(), releaseSecond = deferred();
  const server = createServer(async (_request, response) => {
    response.on("close", peerClosed.resolve);
    response.writeHead(200, { "content-type": "application/x-ndjson" });
    response.write('{"sequence":1}\n');
    await releaseSecond.promise;
    if (!response.destroyed) response.write('{"sequence":2}\n');
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  t.after(async () => { releaseSecond.resolve(); server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const f = await jsonFixture(t, [], { origin, fetch: (url, init) => fetch(url, init) });
  const records = jsonRecords(f), reader = records.readable.getReader();
  assert.equal((await reader.read()).value.value.sequence, 1);
  releaseSecond.resolve();
  assert.equal((await reader.read()).value.value.sequence, 2);
  await reader.cancel();
  await peerClosed.promise;
  assert.equal((await records.closed).outcome, "cancelled");
  assert.equal(f.calls.spawn.length, 1);
  assert.equal(f.calls.join.length, 1);
});
