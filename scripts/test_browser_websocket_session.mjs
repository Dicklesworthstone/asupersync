/**
 * Real SDK and checked-in JS/WASM ledger, native Node Streams/events, plus a
 * loopback RFC6455 peer. Controlled transport/timer faults are explicit.
 * No browser-engine, Rust rebuild, or Rust executor-dispatch claim.
 * node --unhandled-rejections=strict --experimental-vm-modules --test scripts/test_browser_websocket_session.mjs
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { getEventListeners } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createContext, SourceTextModule, runInContext } from "node:vm";

const files = [
  ["sdk", "packages/browser/src/index.ts", true],
  ["core-live", "packages/browser-core/index.js", false],
  ["./fetch.js", "packages/browser/src/fetch.ts", true],
  ["./websocket.js", "packages/browser/src/websocket.ts", true],
  ["./stream-pipe.js", "packages/browser/src/stream-pipe.ts", true],
  ["./byte-pipe.js", "packages/browser/src/byte-pipe.ts", true],
  ["./asupersync.js", "packages/browser-core/asupersync.js", false],
  ["./webtransport-streams.js", "packages/browser-core/webtransport-streams.js", false],
];
const sources = new Map(), hashes = {};
for (const [name, path, typescript] of files) {
  const source = readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  sources.set(name, typescript ? stripTypeScriptTypes(source, { mode: "transform" }) : source);
  hashes[path] = createHash("sha256").update(source).digest("hex");
}
const wasmPath = "packages/browser-core/asupersync_bg.wasm";
const wasmBytes = readFileSync(new URL(`../${wasmPath}`, import.meta.url));
hashes[wasmPath] = createHash("sha256").update(wasmBytes).digest("hex");
console.log(JSON.stringify({ scenario: "browser-websocket-session-packaged-wasm", source_sha256: hashes,
  evidence: "actual SDK and packaged WASM ledger; native Node Streams/events and real localhost WebSocket peer",
  no_claim: ["browser-engine execution", "Rust rebuild", "Rust executor dispatch"] }));
const ok = value => ({ outcome: "ok", value });
const refusal = message => ({ outcome: "err", failure: { code: "internal_failure", recoverability: "transient", message } });
const unwrap = value => { assert.equal(value.outcome, "ok", JSON.stringify(value)); return value.value; };
const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };
const turn = () => new Promise(resolve => setImmediate(resolve));
const observe = promise => promise.then(value => ({ value }), error => ({ error }));
async function bounded(promise) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("WebSocket session did not settle")), 2000);
  })]); } finally { clearTimeout(timer); }
}
async function waitFor(predicate) {
  const started = Date.now();
  while (!predicate()) { assert.ok(Date.now() - started < 2000, "session progress did not arrive"); await turn(); }
}
async function pending(promise) {
  let settled = false;
  void promise.then(() => { settled = true; }, () => { settled = true; });
  await turn(); assert.equal(settled, false);
}
function timers() {
  const live = new Map(), scheduled = [];
  let next = 0;
  const controls = { refuseClear: false };
  return { live, scheduled, controls,
    setTimeout(callback, delay) { const id = ++next; live.set(id, callback); scheduled.push({ id, delay }); return id; },
    clearTimeout(id) { if (controls.refuseClear) throw new Error("injected timer cleanup refusal"); live.delete(id); },
    fire() { assert.equal(live.size, 1); const [id, callback] = live.entries().next().value; live.delete(id); callback(); },
  };
}

async function fixture(t, options = {}) {
  const sockets = [], labels = new Map(), controls = {}, calls = { spawn: [], join: [], cancel: [] };
  class FaultTarget extends EventTarget {
    removeEventListener(type, listener, settings) {
      if (this instanceof AbortSignal && controls.refuseSignalRemove?.(this, listener)) throw new Error("injected session signal cleanup failure");
      if (this.fault?.refuseRemove) throw new Error("injected socket cleanup failure");
      return super.removeEventListener(type, listener, settings);
    }
  }
  class Socket extends FaultTarget {
    constructor(url, protocols = []) {
      super(); this.url = url; this.protocols = [...protocols]; this.phase = 0; this.buffered = 0;
      this.binary = "blob"; this.sent = []; this.closes = [];
      this.fault = { autoClose: true, ...options.socketFaults };
      sockets.push(this); controls.onConstruct?.(this);
    }
    get readyState() { return this.phase; }
    get bufferedAmount() { return this.buffered; }
    get protocol() { return this.protocols[0] ?? ""; }
    get extensions() { return ""; }
    get binaryType() { return this.binary; }
    set binaryType(value) { this.binary = value; }
    send(value) { this.sent.push(typeof value === "string" ? value : Uint8Array.from(value)); }
    close(code, reason) {
      this.closes.push({ code, reason });
      if (this.fault.refuseClose) throw new Error("injected native close refusal");
      if (this.phase < 2) this.phase = 2;
      if (this.fault.autoClose) queueMicrotask(() => this.finish());
    }
    open() { this.phase = 1; this.dispatchEvent(new Event("open")); }
    message(data) { this.dispatchEvent(new MessageEvent("message", { data })); }
    finish(clean = true) {
      this.phase = 3;
      const event = new Event("close");
      Object.defineProperties(event, { wasClean: { value: clean }, code: { value: clean ? 1000 : 1006 } });
      this.dispatchEvent(event);
    }
    fail() { this.dispatchEvent(new Event("error")); }
  }
  const context = createContext({
    console, AbortController, AbortSignal, ArrayBuffer, DataView, Uint8Array, URL,
    EventTarget: options.native ? EventTarget : FaultTarget,
    MessageEvent, WebSocket: options.native ? WebSocket : Socket,
    TextEncoder, TextDecoder, ReadableStream, WritableStream, WritableStreamDefaultController,
    WebAssembly, Response, Request, structuredClone, queueMicrotask,
    setTimeout: options.timers?.setTimeout ?? setTimeout, clearTimeout: options.timers?.clearTimeout ?? clearTimeout,
    window: {}, document: {}, isSecureContext: true,
    intercept(kind, request, outcome) {
      const label = kind === "spawn" ? request.label : labels.get(JSON.stringify(kind === "cancel" ? request.task : request));
      calls[kind].push({ label, request, outcome });
      return controls[kind]?.(label, request, outcome);
    },
    spawned(request, result) {
      if (result.outcome === "ok") labels.set(JSON.stringify(result.value), request.label);
      controls.afterSpawn?.(request, result);
    },
  });
  const modules = new Map(files.map(([name, path]) => [name, new SourceTextModule(sources.get(name), {
    context, identifier: fileURLToPath(new URL(`../${path}`, import.meta.url)),
  })]));
  modules.set("@asupersync/browser-core", new SourceTextModule(`
    export * from "core-live"; export { default } from "core-live";
    import { taskSpawn as spawn, taskCancel as cancel, taskJoin as join } from "core-live";
    export function taskSpawn(request, version) {
      const refused = globalThis.intercept("spawn", request);
      const result = refused === undefined ? spawn(request, version) : refused;
      globalThis.spawned(request, result); return result;
    }
    export function taskCancel(request, version) {
      const refused = globalThis.intercept("cancel", request);
      return refused === undefined ? cancel(request, version) : refused;
    }
    export function taskJoin(handle, outcome, version) {
      const refused = globalThis.intercept("join", handle, outcome);
      return refused === undefined ? join(handle, outcome, version) : refused;
    }
  `, { context, identifier: "websocket-session-explicit-ABI-faults" }));
  modules.set("@asupersync/browser-core/webtransport-streams", modules.get("./webtransport-streams.js"));
  const entry = modules.get("sdk");
  await entry.link(specifier => { assert.ok(modules.has(specifier), specifier); return modules.get(specifier); });
  await entry.evaluate();
  context.sdk = entry.namespace; context.wasmBytes = wasmBytes;
  await runInContext("sdk.init({ module_or_path: wasmBytes })", context);
  const raw = modules.get("./asupersync.js").namespace;
  const snapshot = () => JSON.parse(raw.browser_operator_snapshot());
  const runtime = unwrap(await entry.namespace.createBrowserRuntime({ eagerInit: false,
    webSocketAuthority: options.authority ?? { allowedOrigins: ["wss://session.example.test"], allowedProtocols: ["session.v1"], maxConcurrentConnections: 1 },
  }));
  const scope = unwrap(runtime.enterScope("websocket-session-tests"));
  t.after(async () => {
    for (const key of Object.keys(controls)) controls[key] = undefined;
    if (options.timers) options.timers.controls.refuseClear = false;
    for (const socket of sockets) { socket.fault = { autoClose: true }; if (socket.readyState !== 3) socket.finish(); }
    unwrap(await bounded(runtime.closeAsync()));
    assert.equal(snapshot().tasks.total, 0);
  });
  const connect = (request = {}) => unwrap(scope.connectWebSocketSession({ url: "wss://session.example.test/live", backoffMs: [], ...request }));
  return { sdk: entry.namespace, runtime, scope, controls, calls, sockets, snapshot, connect };
}

test("session validates finite schedules before admission and preserves network authority", async t => {
  const f = await fixture(t);
  for (const options of [{ backoffMs: undefined }, { backoffMs: [Infinity] }, { backoffMs: [-1] },
    { backoffMs: Array(64).fill(0) }, { reconnectOnCleanClose: 1 }, { protocols: ["bad token"] }, { maxQueuedMessages: 0 }]) {
    assert.equal(f.scope.connectWebSocketSession({ url: "wss://session.example.test/live", backoffMs: [], ...options }).outcome, "err");
  }
  assert.equal(f.calls.spawn.length, 0);
  const refused = f.connect({ url: "wss://ungranted.example.test/", backoffMs: [0, 0] });
  assert.equal((await bounded(refused.opened)).outcome, "err");
  assert.equal((await bounded(refused.closed)).outcome, "err");
  assert.equal(f.sockets.length, 0);
  assert.equal(f.snapshot().tasks.total, 0);
});

test("eager duplex session opens without receive demand and clean closure drains queued messages", async t => {
  const f = await fixture(t), handle = f.connect({ protocols: ["session.v1"] });
  await waitFor(() => f.sockets.length === 1);
  assert.equal(f.snapshot().tasks.total, 2, "supervisor and connection are actual WASM owners");
  assert.equal(handle.send("too early").outcome, "err");
  f.sockets[0].open();
  assert.equal(unwrap(await bounded(handle.opened)).protocol, "session.v1");
  unwrap(handle.send("outbound"));
  assert.deepEqual(f.sockets[0].sent, ["outbound"]);
  f.sockets[0].message("first"); f.sockets[0].message(""); f.sockets[0].finish();
  await pending(handle.closed);
  const reader = handle.readable.getReader();
  assert.deepEqual(await bounded(reader.read()), { done: false, value: "first" });
  assert.deepEqual(await bounded(reader.read()), { done: false, value: "" });
  assert.equal((await bounded(reader.read())).done, true);
  unwrap(await handle.closed);
  assert.equal(handle.attempts, 1);
  assert.equal(f.snapshot().tasks.total, 0);
});

test("transport loss reconnects only after old retirement and a snapshotted owned backoff", async t => {
  const clock = timers(), f = await fixture(t, { timers: clock });
  const schedule = [25], protocols = ["session.v1"];
  const handle = f.connect({ backoffMs: schedule, protocols });
  schedule[0] = 999; protocols[0] = "changed";
  await waitFor(() => f.sockets.length === 1);
  f.sockets[0].open(); await handle.opened;
  unwrap(handle.send("once"));
  const reader = handle.readable.getReader(), reading = reader.read();
  f.sockets[0].finish(false);
  await waitFor(() => clock.live.size === 1);
  assert.equal(handle.state, "backoff");
  assert.equal(clock.scheduled[0].delay, 25);
  assert.equal(f.sockets.length, 1);
  assert.equal(f.calls.join.filter(call => call.label === "browser-websocket-connect").length, 1);
  assert.equal(handle.send("between").outcome, "err");
  clock.fire(); await waitFor(() => f.sockets.length === 2);
  assert.deepEqual(f.sockets[1].protocols, ["session.v1"]);
  f.sockets[1].open(); await turn();
  assert.deepEqual(f.sockets[1].sent, [], "accepted sends never replay on a replacement");
  f.sockets[1].message("after reconnect");
  assert.deepEqual(await bounded(reading), { done: false, value: "after reconnect" });
  f.sockets[1].finish();
  assert.equal((await bounded(reader.read())).done, true);
  unwrap(await handle.closed);
  assert.equal(handle.attempts, 2);
  assert.equal(f.snapshot().tasks.total, 0);
});

test("opted-in clean reconnect drains the old generation before admitting the replacement", async t => {
  const clock = timers(), f = await fixture(t, { timers: clock });
  const handle = f.connect({ backoffMs: [0], reconnectOnCleanClose: true });
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  f.sockets[0].message("old"); f.sockets[0].finish();
  await turn(); assert.equal(clock.live.size, 0);
  const reader = handle.readable.getReader();
  assert.equal((await bounded(reader.read())).value, "old");
  await waitFor(() => clock.live.size === 1); clock.fire();
  await waitFor(() => f.sockets.length === 2); f.sockets[1].open(); await turn();
  const reading = observe(reader.read());
  f.sockets[1].finish();
  const terminal = await bounded(handle.closed);
  assert.equal(terminal.outcome, "err"); assert.match(terminal.failure.message, /schedule exhausted/);
  assert.equal(handle.attempts, 2); assert.ok((await bounded(reading)).error);
});

for (const hasDemand of [false, true]) {
  test(`abnormal closure discards its unread queue and reconnects with receive demand ${hasDemand}`, async t => {
    const clock = timers(), f = await fixture(t, { timers: clock });
    const handle = f.connect({ backoffMs: [0] });
    await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
    const reader = handle.readable.getReader();
    let reading = hasDemand ? reader.read() : null;
    f.sockets[0].message("unread old one"); f.sockets[0].message("unread old two"); f.sockets[0].finish(false);
    await waitFor(() => clock.live.size === 1);
    assert.equal(handle.state, "backoff"); assert.equal(f.sockets.length, 1);
    clock.fire(); await waitFor(() => f.sockets.length === 2);
    f.sockets[1].open(); await turn();
    reading ??= reader.read();
    f.sockets[1].message("replacement only");
    assert.deepEqual(await bounded(reading), { done: false, value: "replacement only" });
    f.sockets[1].finish(); assert.equal((await bounded(reader.read())).done, true);
    unwrap(await handle.closed); assert.equal(handle.attempts, 2); assert.equal(f.snapshot().tasks.total, 0);
  });
}

test("a pending send fails on its selected socket and never migrates across reconnect", async t => {
  const clock = timers(), f = await fixture(t, { timers: clock });
  const handle = f.connect({ backoffMs: [0], maxSendBufferedBytes: 2 });
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  f.sockets[0].buffered = 2;
  const binary = Uint8Array.of(1, 2), sending = handle.sendWhenReady(binary);
  binary[0] = 99;
  await pending(sending); f.sockets[0].finish(false);
  assert.equal((await bounded(sending)).outcome, "err");
  await waitFor(() => handle.state === "backoff");
  clock.fire(); await waitFor(() => f.sockets.length === 2); f.sockets[1].open(); await turn();
  assert.deepEqual(f.sockets[0].sent, []); assert.deepEqual(f.sockets[1].sent, []);
  unwrap(await bounded(handle.close()));
});

for (const stage of ["opening", "read", "backoff"]) {
  test(`owner shutdown cancels a parked ${stage} and joins all owned tasks`, async t => {
    const clock = timers(), f = await fixture(t, { timers: clock });
    const handle = f.connect({ backoffMs: [1000] });
    await waitFor(() => f.sockets.length === 1);
    if (stage !== "opening") { f.sockets[0].open(); await handle.opened; }
    const read = observe(handle.readable.getReader().read());
    if (stage === "backoff") { f.sockets[0].finish(false); await waitFor(() => handle.state === "backoff"); }
    unwrap(await bounded(f.scope.closeAsync()));
    assert.equal((await bounded(handle.closed)).outcome, "cancelled");
    assert.ok((await bounded(read)).error);
    assert.equal(clock.live.size, 0); assert.equal(f.sockets.length, 1); assert.equal(f.snapshot().tasks.total, 0);
  });
}

test("consumer exit waits for native close and does not start a replacement", async t => {
  const f = await fixture(t, { socketFaults: { autoClose: false } }), handle = f.connect({ backoffMs: [0] });
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  const iterator = handle.readable.values(), next = iterator.next();
  f.sockets[0].message("one"); assert.equal((await bounded(next)).value, "one");
  const exiting = iterator.return(); await pending(exiting);
  assert.equal(f.snapshot().tasks.total, 2); assert.equal(f.sockets[0].closes.length, 1);
  f.sockets[0].finish(); await bounded(exiting);
  assert.equal((await handle.closed).outcome, "cancelled"); assert.equal(f.sockets.length, 1);
});

test("native close refusal reports promptly and explicit retry does not reconnect or republish closed", async t => {
  const f = await fixture(t, { socketFaults: { refuseClose: true } }), handle = f.connect({ backoffMs: [0] });
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  const reading = observe(handle.readable.getReader().read());
  const receipt = await bounded(handle.cancel());
  assert.equal(receipt.outcome, "err");
  const terminal = await bounded(handle.closed);
  assert.notEqual(terminal.outcome, "ok"); assert.ok((await bounded(reading)).error);
  assert.ok(f.snapshot().tasks.total > 0);
  f.sockets[0].fault.refuseClose = false;
  unwrap(await bounded(handle.cancel()));
  assert.strictEqual(await handle.closed, terminal); assert.equal(f.sockets.length, 1); assert.equal(f.snapshot().tasks.total, 0);
});

for (const label of ["browser-websocket-connect", "browser-websocket-session", "browser-websocket-backoff"]) {
  test(`${label} publication refusal retains cleanup and cannot become a reconnect`, async t => {
    const clock = timers(), f = await fixture(t, { timers: clock });
    const rejected = refusal("injected publication refusal");
    f.controls.join = taskLabel => taskLabel === label ? rejected : undefined;
    const handle = f.connect({ backoffMs: [0] });
    await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
    const reading = observe(handle.readable.getReader().read());
    f.sockets[0].finish(label === "browser-websocket-session");
    if (label === "browser-websocket-backoff") { await waitFor(() => clock.live.size === 1); clock.fire(); }
    const terminal = await bounded(handle.closed);
    assert.notEqual(terminal.outcome, "ok"); assert.ok((await bounded(reading)).error);
    assert.equal(f.sockets.length, 1); assert.ok(f.snapshot().tasks.total > 0);
    f.controls.join = undefined;
    unwrap(await bounded(handle.cancel()));
    assert.strictEqual(await handle.closed, terminal); assert.equal(f.sockets.length, 1); assert.equal(f.snapshot().tasks.total, 0);
  });
}

test("local receive overflow is terminal even with unused retry budget", async t => {
  const f = await fixture(t), handle = f.connect({ backoffMs: [0, 0], maxQueuedMessages: 1 });
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  f.sockets[0].message("first"); f.sockets[0].message("overflow");
  const terminal = await bounded(handle.closed);
  assert.equal(terminal.outcome, "err"); assert.match(terminal.failure.message, /buffer limit/);
  assert.equal(f.sockets.length, 1); assert.equal(f.snapshot().tasks.total, 0);
});

test("refused backoff timer cleanup is retryable without reconnecting or replacing the terminal receipt", async t => {
  const clock = timers(), f = await fixture(t, { timers: clock }), handle = f.connect({ backoffMs: [1000] });
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  f.sockets[0].finish(false); await waitFor(() => clock.live.size === 1);
  clock.controls.refuseClear = true;
  assert.equal((await bounded(handle.cancel())).outcome, "err");
  const terminal = await bounded(handle.closed);
  assert.notEqual(terminal.outcome, "ok"); assert.equal(clock.live.size, 1); assert.ok(f.snapshot().tasks.total > 0);
  clock.controls.refuseClear = false;
  unwrap(await bounded(handle.cancel()));
  assert.strictEqual(await handle.closed, terminal); assert.equal(clock.live.size, 0);
  assert.equal(f.sockets.length, 1); assert.equal(f.snapshot().tasks.total, 0);
});

test("owner close retries a retained session signal observer after its supervisor has retired", async t => {
  const f = await fixture(t), handle = f.connect();
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  let removals = 0, retainedSignal, retainedListener;
  f.controls.refuseSignalRemove = (signal, listener) => {
    removals += 1;
    if (removals === 1) return false; // The socket's own dependent signal retires first.
    retainedSignal = signal; retainedListener = listener;
    return true;
  };
  f.sockets[0].finish();
  const terminal = await bounded(handle.closed);
  assert.equal(terminal.outcome, "err"); assert.match(terminal.failure.message, /session signal cleanup/);
  assert.equal(f.snapshot().tasks.total, 0, "socket and supervisor have already published their actual terminal outcomes");
  assert.ok(getEventListeners(retainedSignal, "abort").includes(retainedListener));
  f.controls.refuseSignalRemove = undefined;
  unwrap(await bounded(f.scope.closeAsync()));
  assert.equal(getEventListeners(retainedSignal, "abort").includes(retainedListener), false, "the outer owner retained the independent cleanup obligation");
  assert.strictEqual(await handle.closed, terminal); assert.equal(f.sockets.length, 1);
});

test("borrowed signal cancels backoff and an already-aborted signal creates no socket", async t => {
  const clock = timers(), f = await fixture(t, { timers: clock });
  const cancelled = new AbortController(); cancelled.abort();
  const empty = f.connect({ backoffMs: [0], signal: cancelled.signal });
  assert.equal((await bounded(empty.closed)).outcome, "cancelled"); assert.equal(f.sockets.length, 0);
  const parent = new AbortController(), handle = f.connect({ backoffMs: [1000], signal: parent.signal });
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await handle.opened;
  f.sockets[0].finish(false); await waitFor(() => clock.live.size === 1);
  parent.abort(); assert.equal((await bounded(handle.closed)).outcome, "cancelled");
  assert.equal(clock.live.size, 0); assert.equal(f.sockets.length, 1); assert.equal(getEventListeners(parent.signal, "abort").length, 0);
});

test("reentrant scope close during socket construction owns the in-progress generation", async t => {
  const f = await fixture(t); let closing;
  f.controls.onConstruct = () => { closing = f.scope.closeAsync(); };
  const handle = f.connect({ backoffMs: [0] });
  assert.equal((await bounded(handle.closed)).outcome, "cancelled");
  unwrap(await bounded(closing)); assert.equal(f.sockets.length, 1); assert.equal(f.snapshot().tasks.total, 0);
});

test("session readable composes with bounded task mapping over real SDK ownership", async t => {
  const f = await fixture(t), session = f.connect();
  const mapped = unwrap(f.scope.mapTaskStream(session, async message => message.toUpperCase(), { concurrency: 2 }));
  const reader = mapped.readable.getReader(), first = reader.read();
  await waitFor(() => f.sockets.length === 1); f.sockets[0].open(); await session.opened;
  f.sockets[0].message("one"); f.sockets[0].message("two"); f.sockets[0].finish();
  assert.equal((await bounded(first)).value, "ONE"); assert.equal((await bounded(reader.read())).value, "TWO");
  assert.equal((await bounded(reader.read())).done, true);
  unwrap(await mapped.closed); unwrap(await session.closed); assert.equal(f.snapshot().tasks.total, 0);
});

async function peer(t) {
  const connections = [], server = createServer();
  const frame = (opcode, payload = Buffer.alloc(0)) => Buffer.concat([Buffer.from([0x80 | opcode, payload.length]), payload]);
  server.on("upgrade", (request, socket, head) => {
    const closing = deferred();
    const connection = { socket, messages: [], closing: closing.promise,
      send(text) { socket.write(frame(1, Buffer.from(text))); },
      async finish() { socket.end(frame(8, await closing.promise)); },
    };
    connections.push(connection);
    const accept = createHash("sha1").update(`${request.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    let input = head;
    socket.on("error", () => {});
    socket.on("data", chunk => {
      input = Buffer.concat([input, chunk]);
      while (input.length >= 2) {
        const length = input[1] & 127, masked = (input[1] & 128) !== 0, offset = masked ? 6 : 2;
        assert.ok(length < 126);
        if (input.length < offset + length) break;
        const opcode = input[0] & 15, payload = Buffer.from(input.subarray(offset, offset + length));
        if (masked) for (let index = 0; index < length; index += 1) payload[index] ^= input[2 + index % 4];
        input = input.subarray(offset + length);
        if (opcode === 8) closing.resolve(payload); else connection.messages.push(payload.toString());
      }
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => { for (const connection of connections) connection.socket.destroy(); await new Promise(resolve => server.close(resolve)); });
  return { connections, url: `ws://127.0.0.1:${server.address().port}/session` };
}

test("real WebSocket transport loss reconnects without replay and graceful close joins the peer handshake", { timeout: 5000 }, async t => {
  const remote = await peer(t), origin = new URL(remote.url).origin;
  const f = await fixture(t, { native: true, authority: { allowedOrigins: [origin], allowInsecure: true, maxConcurrentConnections: 1 } });
  const handle = f.connect({ url: remote.url, backoffMs: [1] }), reader = handle.readable.getReader();
  unwrap(await bounded(handle.opened)); await waitFor(() => remote.connections.length === 1);
  remote.connections[0].send("generation one"); assert.equal((await bounded(reader.read())).value, "generation one");
  unwrap(await bounded(handle.sendWhenReady("sent once")));
  await waitFor(() => remote.connections[0].messages.length === 1);
  remote.connections[0].socket.destroy();
  await waitFor(() => remote.connections.length === 2 && handle.state === "open");
  remote.connections[1].send("generation two"); assert.equal((await bounded(reader.read())).value, "generation two");
  assert.deepEqual(remote.connections[0].messages, ["sent once"]);
  assert.deepEqual(remote.connections[1].messages, [], "no application message was replayed");
  const closing = handle.close(); await bounded(remote.connections[1].closing); await pending(closing);
  assert.equal(f.snapshot().tasks.total, 2, "both owners wait for actual peer close acknowledgement");
  await remote.connections[1].finish(); unwrap(await bounded(closing));
  assert.equal((await bounded(reader.read())).done, true); unwrap(await handle.closed);
  assert.equal(handle.attempts, 2); assert.equal(f.snapshot().tasks.total, 0);
});
