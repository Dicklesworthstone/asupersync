/** Actual owned-WebSocket TypeScript, native EventTarget/Streams, and a real
 * Node WebSocket peer. Focused manager cases use explicit task doubles; SDK
 * connection cases use the checked-in WASM ownership ledger, with individual
 * admission/publication refusals injected at the core facade. This is not
 * browser-engine execution or a Rust rebuild.
 * node --experimental-vm-modules --test scripts/test_browser_websocket_ownership.mjs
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

const source = readFileSync(process.env.ASUPERSYNC_BROWSER_WEBSOCKET_SOURCE
  ?? new URL("../packages/browser/src/websocket.ts", import.meta.url), "utf8");
console.log(JSON.stringify({ scenario: "owned-browser-websocket", source_sha256: createHash("sha256").update(source).digest("hex"),
  evidence: "actual manager; native EventTarget/Streams and real Node WebSocket/HTTP-upgrade peer; explicit task receipts" }));
const ok = value => ({ outcome: "ok", value });
const err = message => ({ outcome: "err", failure: { code: "compatibility_rejected", recoverability: "transient", message } });
const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };
const turn = () => new Promise(resolve => setImmediate(resolve));
async function pending(promise) { let settled = false; void promise.then(() => { settled = true; }, () => { settled = true; }); await turn(); assert.equal(settled, false); }
function value(outcome) { assert.equal(outcome.outcome, "ok", JSON.stringify(outcome)); return outcome.value; }
function noListeners(socket) { for (const type of ["open", "message", "error", "close"]) assert.equal(getEventListeners(socket, type).length, 0, `${type} listeners retired`); }
async function load(contents = source) {
  // Absence of host WebSocket/AbortSignal/MessageEvent at module import is valid.
  const module = new SourceTextModule(stripTypeScriptTypes(contents, { mode: "transform" }), { context: createContext({}) });
  await module.link(() => assert.fail("WebSocket manager added a runtime dependency"));
  await module.evaluate(); return module.namespace;
}
const api = await load();

class FaultTarget extends EventTarget {
  addEventListener(type, listener, options) {
    if (this.fault?.refuseAddBefore === type) throw new Error("private pre-attach detail");
    super.addEventListener(type, listener, options);
    this.fault?.afterAdd?.(type);
    if (this.fault?.refuseAdd === type) throw new Error("private attach detail");
  }
  removeEventListener(type, listener, options) {
    if (this.fault?.refuseRemove === type) throw new Error("private detach detail");
    super.removeEventListener(type, listener, options);
  }
}
class Socket extends FaultTarget {
  constructor(fault = {}) { super(); this.fault = fault; this.state = fault.state ?? 0; this.buffered = 0; this.binary = "blob"; this.sent = []; this.closes = []; }
  get readyState() { return this.state; }
  get bufferedAmount() { this.fault.onBuffered?.(); return this.buffered; }
  get protocol() { return "test.v1"; }
  get extensions() { return ""; }
  get binaryType() { return this.binary; }
  set binaryType(value) { this.binary = value; }
  send(value) { this.sent.push(value); }
  close(code, reason) {
    this.closes.push({ code, reason });
    if (this.fault.refuseClose) throw new Error("private close detail");
    if (this.state < 2) this.state = 2;
    if (this.fault.autoClose) queueMicrotask(() => this.finish());
  }
  open() { this.state = 1; this.dispatchEvent(new Event("open")); }
  message(data) { this.dispatchEvent(new MessageEvent("message", { data })); }
  finish(clean = true) {
    this.state = 3;
    const event = new Event("close");
    Object.defineProperties(event, { wasClean: { value: clean }, code: { value: clean ? 1000 : 1006 } });
    this.dispatchEvent(event);
  }
  fail() { this.dispatchEvent(new Event("error")); }
}
function fixture(t, faults = {}, globals = {}) {
  const calls = { spawn: [], cancel: [], join: [] }, tasks = new Set(), sockets = [], handles = [];
  const scopes = new Set(["region:1:1:PRIVATE_AUTHORITY", "region:2:1:PRIVATE_AUTHORITY"]), closing = new Set();
  const host = { WebSocket: Socket, EventTarget: FaultTarget, MessageEvent, AbortSignal,
    ReadableStream, WritableStream, WritableStreamDefaultController, ...globals };
  const manager = api.createBrowserWebSocketManager({ globalObject: () => host,
    isTracked: key => scopes.has(key), isClosing: key => closing.has(key) });
  function adopt(socket = new Socket(), options = {}, scope = "region:1:1:PRIVATE_AUTHORITY") {
    if (!sockets.includes(socket)) sockets.push(socket);
    const result = manager.adopt(scope, () => {
      calls.spawn.push(scope);
      if (faults.refuseSpawn) return err("task admission refused");
      const key = `task:${calls.spawn.length}:1:PRIVATE_AUTHORITY`;
      tasks.add(key);
      faults.onSpawn?.();
      return ok({ key, cancel(kind, message) {
        calls.cancel.push({ key, kind, message });
        faults.onCancel?.();
        if (faults.throwCancel) throw new Error("private ABI cancellation detail");
        return faults.refuseCancel ? err("task cancellation refused") : ok(undefined);
      }, join(outcome) {
        calls.join.push({ key, outcome });
        assert.equal(socket.readyState, 3, "native close precedes task join");
        noListeners(socket);
        faults.onJoin?.();
        if (faults.throwJoin) throw new Error("private ABI publication detail");
        if (faults.refuseJoin) return err("task publication refused");
        if (faults.inconsistentJoin) return ok(undefined);
        assert.equal(tasks.delete(key), true, "task is published exactly once");
        return outcome;
      } });
    }, socket, options);
    if (result.outcome === "ok") handles.push(result.value);
    return result;
  }
  t.after(async () => {
    for (const socket of sockets) {
      socket.fault ??= {};
      socket.fault.refuseClose = false; socket.fault.refuseRemove = undefined; socket.fault.refuseAdd = undefined;
      socket.fault.refuseAddBefore = undefined;
      if (socket instanceof Socket && socket.state !== 3) socket.finish();
    }
    faults.refuseCancel = faults.throwCancel = faults.refuseJoin = faults.throwJoin = faults.inconsistentJoin = false;
    await Promise.all(handles.map(handle => handle.retire("fixture cleanup")));
  });
  return { manager, adopt, calls, tasks, scopes, closing, host };
}

function sendTimers(faults = {}) {
  const live = new Map(), scheduled = [], cleared = [];
  let next = 0;
  return { live, scheduled, cleared, host: {
    setTimeout(callback, delay) {
      const token = ++next; live.set(token, callback); scheduled.push({ token, delay });
      faults.onSchedule?.(); return token;
    },
    clearTimeout(token) {
      if (faults.refuseClear) throw new Error("private timer cleanup detail");
      cleared.push(token); live.delete(token);
    },
  }, fire() {
    assert.equal(live.size, 1, "one owned polling timer");
    const [token, callback] = live.entries().next().value;
    live.delete(token); callback();
  } };
}

test("module import needs no WebSocket globals; unavailable adoption has no effects", t => {
  const f = fixture(t, {}, { WebSocket: undefined });
  assert.equal(f.adopt(new Socket()).outcome, "err"); assert.equal(f.calls.spawn.length, 0);
});
for (const options of [null, { maxQueuedMessages: 0 }, { maxQueuedMessages: 4097 }, { maxQueuedBytes: Infinity },
  { maxMessageBytes: -1 }, { maxSendBufferedBytes: 0 }, { signal: {} }]) {
  test(`invalid options refuse before task admission (${JSON.stringify(options)})`, t => {
    const f = fixture(t), socket = new Socket();
    assert.equal(f.adopt(socket, options).outcome, "err");
    assert.equal(f.calls.spawn.length, 0); assert.equal(socket.binaryType, "blob"); assert.equal(socket.closes.length, 0); noListeners(socket);
  });
}
for (const state of [2, 3]) test(`a socket already in state ${state} stays caller-owned`, t => {
  const f = fixture(t), socket = new Socket({ state });
  assert.equal(f.adopt(socket).outcome, "err"); assert.equal(f.calls.spawn.length, 0); noListeners(socket);
});
test("adoption is exclusive across scopes and task refusal does not take the socket", async t => {
  const faults = { refuseSpawn: true }, f = fixture(t, faults), socket = new Socket();
  assert.equal(f.adopt(socket).outcome, "err"); noListeners(socket); assert.equal(socket.binary, "blob");
  faults.refuseSpawn = false; value(f.adopt(socket));
  assert.equal(f.adopt(socket, {}, "region:2:1:PRIVATE_AUTHORITY").outcome, "err");
  assert.equal(f.calls.spawn.length, 2); assert.equal(socket.binary, "arraybuffer");
});
test("opened waits for native open, and text/binary/empty messages retain FIFO order", async t => {
  const f = fixture(t), socket = new Socket(), handle = value(f.adopt(socket));
  await pending(handle.opened); socket.open(); assert.equal(value(await handle.opened).protocol, "test.v1");
  const binary = Uint8Array.of(1, 2, 3);
  socket.message("hello"); socket.message(binary.buffer); socket.message(""); binary[0] = 99;
  assert.equal(value(await handle.receive()).value, "hello");
  assert.deepEqual(Array.from(value(await handle.receive()).value), [1, 2, 3]);
  assert.equal(value(await handle.receive()).value, "");
  socket.finish(); assert.equal((await handle.closed).outcome, "ok"); assert.equal(value(await handle.receive()).done, true);
  assert.equal(f.calls.cancel.length, 0); assert.equal(f.calls.join.length, 1);
});
test("only one receive may be pending; an excess receive does not steal its message", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const first = handle.receive(); await pending(first);
  assert.equal((await handle.receive()).outcome, "err"); socket.message("first"); assert.equal(value(await first).value, "first");
  const second = handle.receive(); socket.message("second"); assert.equal(value(await second).value, "second");
});
test("manual cancellation fences ingress and awaits actual close before cleanup/task join", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const read = handle.receive(), stopped = handle.cancel("consumer stopped");
  await pending(stopped); await pending(read); assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0);
  assert.equal(f.tasks.size, 1); socket.message("late"); socket.finish();
  assert.equal((await stopped).outcome, "cancelled"); assert.equal((await read).outcome, "cancelled");
  assert.equal((await handle.retire()).outcome, "ok"); assert.equal(f.tasks.size, 0); noListeners(socket);
  assert.doesNotMatch(JSON.stringify({ closed: await handle.closed, opened: await handle.opened, closes: socket.closes }), /PRIVATE_AUTHORITY/);
});
test("native conversion is memoized and exclusive, and refuses a pending manual read", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const read = handle.receive(); assert.equal(handle.toReadableStream().outcome, "err");
  socket.message("manual"); await read;
  const stream = value(handle.toReadableStream()); assert.equal(value(handle.toReadableStream()), stream);
  assert.equal((await handle.receive()).outcome, "err");
  const reader = stream.getReader(), next = reader.read(); socket.message("stream"); assert.equal((await next).value, "stream");
  reader.releaseLock();
});
test("a final message racing native close is delivered before stream EOF", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const reader = value(handle.toReadableStream()).getReader(), next = reader.read();
  socket.message("last"); socket.finish();
  assert.deepEqual(await next, { value: "last", done: false }); assert.equal((await reader.read()).done, true);
  assert.equal((await handle.closed).outcome, "ok"); reader.releaseLock();
});
test("normal remote close preserves unread queued messages without retaining the task", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  socket.message("a"); socket.message("b"); socket.finish();
  assert.equal((await handle.closed).outcome, "ok"); assert.equal(f.tasks.size, 0);
  assert.equal(value(await handle.receive()).value, "a"); assert.equal(value(await handle.receive()).value, "b");
  assert.equal(value(await handle.receive()).done, true);
});
for (const [name, options, messages] of [
  ["message count", { maxQueuedMessages: 2 }, ["", "", ""]],
  ["UTF-8 bytes", { maxQueuedBytes: 4 }, ["é", "é", "x"]],
  ["surrogate pair bytes", { maxQueuedBytes: 3 }, ["😀"]],
  ["single message", { maxMessageBytes: 2 }, ["abc"]],
  ["binary bytes", { maxQueuedBytes: 3 }, [Uint8Array.of(1, 2).buffer, Uint8Array.of(3, 4).buffer]],
]) test(`${name} overflow stops the socket and surfaces a typed failure after close`, async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket, options));
  for (const message of messages) socket.message(message);
  await turn(); assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0);
  socket.finish(); const terminal = await handle.closed;
  assert.equal(terminal.outcome, "err"); assert.match(terminal.failure.message, /buffer limit/);
  assert.equal((await handle.receive()).outcome, "err"); assert.equal((await handle.retire()).outcome, "ok");
});
test("consumption returns byte/count credit, and unsupported Blob messages fail without conversion work", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket, { maxQueuedMessages: 1, maxQueuedBytes: 2 }));
  socket.message("é"); await handle.receive(); socket.message("é"); assert.equal(value(await handle.receive()).value, "é");
  socket.message(new Blob(["hidden"])); await turn(); socket.finish();
  assert.match((await handle.closed).failure.message, /unsupported/);
});
test("send checks native state, exact UTF-8 bytes, typed-array subviews and native buffering", async t => {
  const f = fixture(t), socket = new Socket(), handle = value(f.adopt(socket, { maxMessageBytes: 4, maxSendBufferedBytes: 5 }));
  assert.equal(handle.send("x").outcome, "err"); socket.open();
  assert.equal(handle.send("😀").outcome, "ok"); socket.buffered = 2;
  assert.equal(handle.send("😀").outcome, "err"); assert.equal(handle.send("abc").outcome, "ok");
  const bytes = Uint8Array.of(1, 2, 3, 4, 5).subarray(1, 4);
  Object.defineProperty(bytes, "byteLength", { value: 0 });
  assert.equal(handle.send(bytes).outcome, "ok"); assert.equal(socket.sent.at(-1), bytes);
  socket.buffered = 3; assert.equal(handle.send(bytes).outcome, "err");
  assert.equal(handle.send({ toString() { assert.fail("must not stringify"); } }).outcome, "err");
  assert.equal(socket.sent.length, 3);
});
test("send rechecks a close reentered from a native buffering observation", async t => {
  const socket = new Socket({ state: 1 }), f = fixture(t), handle = value(f.adopt(socket));
  socket.fault.onBuffered = () => { void handle.cancel(); };
  assert.equal(handle.send("late").outcome, "err"); assert.equal(socket.sent.length, 0);
});
test("sendWhenReady waits for bounded credit, snapshots exact views and refuses competing waits", async t => {
  const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket, { maxMessageBytes: 4, maxSendBufferedBytes: 5 }));
  socket.buffered = 3;
  const source = Uint8Array.of(9, 1, 2, 3, 8), view = source.subarray(1, 4);
  Object.defineProperties(view, { byteLength: { value: 0 }, buffer: { get() { assert.fail("shadowed buffer"); } },
    [Symbol.iterator]: { value() { assert.fail("caller iterator"); } } });
  const sent = handle.sendWhenReady(view); source.fill(99);
  await pending(sent); assert.equal(socket.sent.length, 0); assert.equal(timers.live.size, 1);
  const excess = await handle.sendWhenReady("next");
  assert.equal(excess.outcome, "err"); assert.equal(excess.failure.code, "compatibility_rejected");
  timers.fire(); await pending(sent); assert.equal(timers.live.size, 1); assert.equal(socket.sent.length, 0);
  socket.buffered = 2; timers.fire(); assert.equal((await sent).outcome, "ok");
  assert.deepEqual(Array.from(socket.sent[0]), [1, 2, 3]); assert.notEqual(socket.sent[0], view);
  assert.equal(socket.sent[0].buffer.byteLength, 3, "no retained larger backing store");
  assert.equal(timers.live.size, 0); assert.equal(f.calls.join.length, 0);
  assert.ok(timers.scheduled.every(timer => timer.delay > 0), "no microtask or zero-delay spin");
  assert.equal((await handle.sendWhenReady("x")).outcome, "ok"); assert.equal(socket.sent.length, 2);
});
test("sendWhenReady requires OPEN and only requires timers when native credit is unavailable", async t => {
  const f = fixture(t), socket = new Socket(), handle = value(f.adopt(socket, { maxSendBufferedBytes: 3 }));
  assert.equal((await handle.sendWhenReady("x")).failure.code, "compatibility_rejected");
  socket.open(); assert.equal((await handle.sendWhenReady("é")).outcome, "ok");
  socket.buffered = 2;
  assert.equal((await handle.sendWhenReady("é")).failure.code, "compatibility_rejected");
  assert.equal(handle.send("x").outcome, "ok", "missing timers does not break synchronous send");
  socket.buffered = 0; assert.equal((await handle.sendWhenReady("x")).outcome, "ok");
  assert.equal(socket.sent.length, 3); assert.equal(f.calls.cancel.length, 0);
});
test("sendWhenReady rejects impossible sizes, unsupported and detached payloads without polling", async t => {
  const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket, { maxMessageBytes: 4, maxSendBufferedBytes: 3 })); socket.buffered = 3;
  for (const payload of ["😀", "abcde", Uint8Array.of(1, 2, 3, 4)]) {
    assert.equal((await handle.sendWhenReady(payload)).failure.code, "capability_denied");
  }
  const detached = Uint8Array.of(1, 2); structuredClone(detached.buffer, { transfer: [detached.buffer] });
  for (const payload of [detached, new DataView(new ArrayBuffer(1)), { toString() { assert.fail("must not format"); } }]) {
    assert.equal((await handle.sendWhenReady(payload)).outcome, "err");
  }
  assert.equal(timers.scheduled.length, 0); assert.equal(socket.sent.length, 0);
  socket.buffered = 0; assert.equal((await handle.sendWhenReady(new Uint8Array())).outcome, "ok");
});
for (const mode of ["cancel", "close", "signal", "scope", "remote"]) {
  test(`sendWhenReady ${mode} retires polling and never sends after shutdown`, async t => {
    const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
    const parent = new AbortController(), handle = value(f.adopt(socket, { maxSendBufferedBytes: 2, signal: parent.signal }));
    socket.buffered = 2; const sent = handle.sendWhenReady("x");
    const stale = timers.live.values().next().value; await pending(sent);
    let terminal;
    if (mode === "cancel") terminal = handle.cancel();
    else if (mode === "close") terminal = handle.close();
    else if (mode === "signal") { parent.abort(); terminal = handle.closed; }
    else if (mode === "scope") terminal = f.manager.drainScopes(f.scopes, "runtime_close");
    else { socket.finish(); terminal = handle.closed; }
    const outcome = await sent;
    assert.equal(outcome.outcome, mode === "close" || mode === "remote" ? "err" : "cancelled");
    assert.equal(timers.live.size, 0); socket.buffered = 0; stale(); await turn();
    assert.equal(socket.sent.length, 0, "retired callbacks cannot admit a late message");
    if (mode !== "remote") {
      await pending(terminal); assert.equal(f.calls.join.length, 0); assert.equal(f.tasks.size, 1);
      socket.finish();
    }
    await terminal; assert.equal(f.tasks.size, 0); assert.equal(f.calls.join.length, 1);
  });
}
test("sendWhenReady rechecks cancellation during timer acquisition and native admission", async t => {
  const timerFaults = {}, timers = sendTimers(timerFaults), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket, { maxSendBufferedBytes: 2 })); socket.buffered = 2;
  timerFaults.onSchedule = () => { void handle.cancel(); };
  assert.equal((await handle.sendWhenReady("x")).outcome, "cancelled");
  assert.equal(timers.live.size, 0); assert.equal(socket.sent.length, 0);
  const other = new Socket({ state: 1 }), otherHandle = value(f.adopt(other));
  other.fault.onBuffered = () => { void otherHandle.cancel(); };
  assert.equal((await otherHandle.sendWhenReady("x")).outcome, "cancelled"); assert.equal(other.sent.length, 0);
});
test("sendWhenReady timer cleanup refusal retains ownership until retirement succeeds", async t => {
  const timerFaults = { refuseClear: true }, timers = sendTimers(timerFaults), f = fixture(t, {}, timers.host);
  const socket = new Socket({ state: 1 }), handle = value(f.adopt(socket, { maxSendBufferedBytes: 1 }));
  socket.buffered = 1; const sent = handle.sendWhenReady("x"), cancelled = handle.cancel();
  assert.equal((await sent).outcome, "cancelled"); await turn(); socket.finish();
  assert.equal((await cancelled).outcome, "err"); assert.equal(f.calls.join.length, 0); assert.equal(f.tasks.size, 1);
  assert.equal(timers.live.size, 1); timerFaults.refuseClear = false;
  assert.equal((await handle.retire()).outcome, "ok"); assert.equal(timers.live.size, 0); assert.equal(f.tasks.size, 0);
  assert.equal(socket.sent.length, 0); assert.equal(f.calls.join.length, 1);
});
test("writable conversion is memoized and exclusive without taking receive ownership", async t => {
  const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket, { maxSendBufferedBytes: 2 }));
  socket.buffered = 2;
  const manual = handle.sendWhenReady("x");
  assert.equal(handle.toWritableStream().outcome, "err", "cannot overtake a manual waiter");
  socket.buffered = 0; timers.fire(); assert.equal((await manual).outcome, "ok");
  const stream = value(handle.toWritableStream());
  assert.equal(value(handle.toWritableStream()), stream);
  assert.equal(handle.send("manual").failure.code, "compatibility_rejected");
  assert.equal((await handle.sendWhenReady("manual")).failure.code, "compatibility_rejected");
  const writer = stream.getWriter();
  void writer.closed.catch(() => {});
  await writer.write("a"); await writer.write(Uint8Array.of(3, 4));
  assert.equal(socket.sent[0], "x"); assert.equal(socket.sent[1], "a");
  assert.deepEqual(Array.from(socket.sent[2]), [3, 4]);
  const reader = value(handle.toReadableStream()).getReader();
  socket.message("duplex"); assert.equal((await reader.read()).value, "duplex");
  reader.releaseLock(); writer.releaseLock();
});

for (const missing of ["WritableStream", "WritableStreamDefaultController"]) {
  test(`writable conversion refuses missing ${missing} without taking manual ownership`, async t => {
    const f = fixture(t, {}, { [missing]: undefined }), socket = new Socket({ state: 1 });
    const handle = value(f.adopt(socket));
    assert.equal(handle.toWritableStream().outcome, "err");
    assert.equal(handle.send("still manual").outcome, "ok");
    assert.equal((await handle.sendWhenReady("still open")).outcome, "ok");
    assert.equal(socket.closes.length, 0);
  });
}

for (const afterAttach of [false, true]) {
  test(`failed writable signal installation releases its unpublished conversion (${afterAttach ? "after" : "before"} attach)`, async t => {
    let signal;
    class SignalEvents extends EventTarget {
      addEventListener(type, listener, options) {
        if (this instanceof AbortSignal) {
          signal = this;
          if (afterAttach) super.addEventListener(type, listener, options);
          throw new Error("private writable setup detail");
        }
        super.addEventListener(type, listener, options);
      }
    }
    const f = fixture(t, {}, { EventTarget: SignalEvents }), socket = new Socket({ state: 1 });
    const handle = value(f.adopt(socket));
    assert.equal(handle.toWritableStream().outcome, "err");
    assert.equal(getEventListeners(signal, "abort").length, 0);
    assert.equal(handle.send("manual ownership retained").outcome, "ok");
    assert.equal(socket.closes.length, 0); assert.equal(f.tasks.size, 1);
  });
}

test("writable conversion rechecks owner admission after native start hooks", async t => {
  let signal; let owner;
  class SignalEvents extends EventTarget {
    addEventListener(type, listener, options) {
      super.addEventListener(type, listener, options);
      if (this instanceof AbortSignal) { signal = this; owner.closing.add("region:1:1:PRIVATE_AUTHORITY"); }
    }
  }
  owner = fixture(t, {}, { EventTarget: SignalEvents });
  const socket = new Socket({ state: 1 }), handle = value(owner.adopt(socket));
  assert.equal(handle.toWritableStream().outcome, "err");
  assert.equal(getEventListeners(signal, "abort").length, 0, "unpublished conversion drops its native hook");
  const drained = owner.manager.drainScopes(owner.scopes, "scope_close");
  await pending(drained); socket.finish();
  assert.equal((await drained).outcome, "ok"); assert.equal(owner.tasks.size, 0);
});

test("native writable backpressure stalls its pipe until send credit, then joins real close", async t => {
  const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket, { maxSendBufferedBytes: 2 }));
  socket.buffered = 2;
  let pulls = 0;
  const source = new ReadableStream({ pull(controller) {
    pulls += 1;
    if (pulls === 1) controller.enqueue("a");
    else if (pulls === 2) controller.enqueue(Uint8Array.of(1, 2));
    else controller.close();
  } }, { highWaterMark: 0 });
  const pipe = source.pipeTo(value(handle.toWritableStream()));
  await pending(pipe); assert.equal(pulls, 1); assert.equal(socket.sent.length, 0);
  socket.buffered = 0; timers.fire(); await turn();
  assert.deepEqual(socket.sent.map(item => typeof item === "string" ? item : Array.from(item)), ["a", [1, 2]]);
  assert.equal(socket.closes.length, 1); await pending(pipe); assert.equal(f.calls.join.length, 0);
  socket.finish(); await pipe;
  assert.equal((await handle.closed).outcome, "ok"); assert.equal(f.calls.join.length, 1);
  assert.equal(source.locked, false); assert.equal(value(handle.toWritableStream()).locked, false);
});

test("writer.abort interrupts a blocked send immediately but awaits native cleanup", async t => {
  const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket, { maxSendBufferedBytes: 1 }));
  const writer = value(handle.toWritableStream()).getWriter();
  void writer.closed.catch(() => {});
  socket.buffered = 1;
  const writing = writer.write("x"); void writing.catch(() => {});
  await pending(writing); assert.equal(timers.live.size, 1);
  const aborted = writer.abort({ private: "do not render producer reasons" });
  await pending(aborted); await pending(writing);
  assert.equal(timers.live.size, 0, "controller.signal interrupts before sink.abort runs");
  assert.equal(socket.sent.length, 0); assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0);
  socket.finish();
  await assert.rejects(writing, error => error.cause?.outcome === "cancelled");
  await aborted;
  assert.equal((await handle.closed).outcome, "cancelled");
  assert.equal(f.calls.join.length, 1); assert.equal(f.tasks.size, 0); writer.releaseLock();
});

test("a shared adoption and pipe signal interrupts buffered writes without waiting for credit", async t => {
  const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const controller = new AbortController();
  const handle = value(f.adopt(socket, { maxSendBufferedBytes: 1, signal: controller.signal }));
  socket.buffered = 1;
  const source = new ReadableStream({
    pull(controller) { controller.enqueue("x"); },
  }, { highWaterMark: 0 });
  const stream = value(handle.toWritableStream());
  const piped = source.pipeTo(stream, { signal: controller.signal }); void piped.catch(() => {});
  await pending(piped); assert.equal(timers.live.size, 1);
  controller.abort("pipe stopped");
  await pending(piped); assert.equal(timers.live.size, 0); assert.equal(socket.sent.length, 0);
  assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0);
  socket.finish(); await assert.rejects(piped);
  // Native pipeTo owns source cancellation and rejection ordering. The adapter
  // guarantees its socket's cleanup; it does not strengthen host pipe semantics.
  assert.equal(f.tasks.size, 0);
  assert.equal(source.locked, false); assert.equal(stream.locked, false);
});

test("graceful handle.close fencing a blocked writer does not upgrade to cancellation", async t => {
  const timers = sendTimers(), f = fixture(t, {}, timers.host), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket, { maxSendBufferedBytes: 1 }));
  const writer = value(handle.toWritableStream()).getWriter();
  void writer.closed.catch(() => {});
  socket.buffered = 1;
  const writing = writer.write("x"); void writing.catch(() => {});
  await pending(writing);
  const closing = handle.close();
  await pending(writing); await pending(closing); assert.equal(timers.live.size, 0);
  socket.finish();
  await assert.rejects(writing, error => error.cause?.outcome === "err");
  assert.equal((await closing).outcome, "ok"); assert.equal((await handle.closed).outcome, "ok");
  assert.equal(f.calls.cancel.length, 0); assert.equal(f.calls.join.length, 1); writer.releaseLock();
});

test("a rejected native write retires its socket before exposing failure", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket, { maxMessageBytes: 1 }));
  const writer = value(handle.toWritableStream()).getWriter();
  void writer.closed.catch(() => {});
  const writing = writer.write("too large"); void writing.catch(() => {});
  await pending(writing); assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0);
  socket.finish();
  await assert.rejects(writing, error => error.cause?.failure?.code === "capability_denied");
  assert.equal(f.tasks.size, 0); assert.equal(socket.sent.length, 0); writer.releaseLock();
});

test("idle writer.closed observes remote close only after native task publication", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const writer = value(handle.toWritableStream()).getWriter();
  const closed = writer.closed; void closed.catch(() => {});
  await pending(closed); socket.finish();
  await assert.rejects(closed, error => error.cause?.outcome === "err");
  assert.equal((await handle.closed).outcome, "ok", "a closed writer does not rewrite clean peer closure");
  assert.equal(f.calls.join.length, 1); assert.equal(f.tasks.size, 0); writer.releaseLock();
});

test("writable signal cleanup refusal retains ownership for explicit retirement retry", async t => {
  let signal; let refuseRemove = true;
  class SignalEvents extends EventTarget {
    addEventListener(type, listener, options) {
      super.addEventListener(type, listener, options);
      if (this instanceof AbortSignal) signal = this;
    }
    removeEventListener(type, listener, options) {
      if (this instanceof AbortSignal && refuseRemove) throw new Error("private detach detail");
      super.removeEventListener(type, listener, options);
    }
  }
  const f = fixture(t, {}, { EventTarget: SignalEvents }), socket = new Socket({ state: 1 });
  const handle = value(f.adopt(socket)), writer = value(handle.toWritableStream()).getWriter();
  void writer.closed.catch(() => {});
  assert.equal(getEventListeners(signal, "abort").length, 1);
  const closing = writer.close(); void closing.catch(() => {});
  await pending(closing); socket.finish();
  await assert.rejects(closing, error => error.cause?.outcome === "err");
  assert.equal(f.calls.join.length, 0); assert.equal(f.tasks.size, 1);
  assert.equal(getEventListeners(signal, "abort").length, 1);
  refuseRemove = false; assert.equal((await handle.retire()).outcome, "ok");
  assert.equal(getEventListeners(signal, "abort").length, 0); assert.equal(f.tasks.size, 0); writer.releaseLock();
});

test("refused ABI cancellation still detaches the writable abort signal", async t => {
  let signal;
  class SignalEvents extends EventTarget {
    addEventListener(type, listener, options) {
      super.addEventListener(type, listener, options);
      if (this instanceof AbortSignal) signal = this;
    }
  }
  const faults = { refuseCancel: true }, f = fixture(t, faults, { EventTarget: SignalEvents });
  const socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const writer = value(handle.toWritableStream()).getWriter(); void writer.closed.catch(() => {});
  const aborted = writer.abort(); void aborted.catch(() => {});
  await pending(aborted); socket.finish();
  await assert.rejects(aborted, error => error.cause?.outcome === "err");
  assert.equal(getEventListeners(signal, "abort").length, 0, "host cleanup is independent of ABI refusal");
  assert.equal(f.tasks.size, 1); faults.refuseCancel = false;
  assert.equal((await handle.retire()).outcome, "ok"); assert.equal(f.tasks.size, 0); writer.releaseLock();
});

test("graceful close validates code/reason then waits for the clean handshake", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  assert.equal((await handle.close({ code: 1009 })).outcome, "err");
  assert.equal((await handle.close({ reason: "😀".repeat(31) })).outcome, "err"); assert.equal(socket.closes.length, 0);
  const closed = handle.close({ code: 4000, reason: "finished" }); await pending(closed);
  assert.deepEqual(socket.closes, [{ code: 4000, reason: "finished" }]); assert.equal(f.calls.cancel.length, 0);
  socket.finish(); assert.equal((await closed).outcome, "ok");
});
test("abnormal closure cannot turn a graceful close request into successful completion", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const closed = handle.close(); await turn(); socket.finish(false);
  assert.equal((await closed).outcome, "err"); assert.equal(f.calls.join[0].outcome.outcome, "err");
});
test("cancellation during graceful close discards queued messages and strengthens the terminal", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  socket.message("discarded"); const closing = handle.close(); await pending(closing);
  const cancellation = handle.cancel("stop graceful close"); await pending(cancellation);
  assert.equal(socket.closes.length, 1); socket.finish();
  assert.equal((await cancellation).outcome, "cancelled"); assert.equal((await closing).outcome, "cancelled");
  assert.equal((await handle.receive()).outcome, "cancelled"); assert.equal(f.calls.cancel.length, 1);
});
test("cancelling completed receive ownership discards unread output without rewriting closed", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  socket.message("discarded"); socket.finish(); assert.equal((await handle.closed).outcome, "ok");
  assert.equal((await handle.cancel()).outcome, "ok"); assert.equal(value(await handle.receive()).done, true);
});
test("error and close before open settle both waiters with sanitized failure", async t => {
  const f = fixture(t), socket = new Socket(), handle = value(f.adopt(socket));
  socket.fail(); await turn(); socket.finish(false);
  assert.equal((await handle.opened).outcome, "err"); assert.equal((await handle.closed).outcome, "err");
  assert.match((await handle.closed).failure.message, /transport failed/);
});
test("parent cancellation cannot be suppressed by an earlier listener and preserves caller ownership", async t => {
  const f = fixture(t), parent = new AbortController(), socket = new Socket({ state: 1 });
  parent.signal.addEventListener("abort", event => event.stopImmediatePropagation());
  const handle = value(f.adopt(socket, { signal: parent.signal })); parent.abort({ toString() { assert.fail("reason must not be formatted"); } });
  await turn(); assert.equal(socket.closes.length, 1); socket.finish();
  assert.equal((await handle.closed).cancellation.kind, "websocket_signal");
});
test("pre-aborted parent transfers ownership then closes without publishing an open socket", async t => {
  const f = fixture(t), parent = new AbortController(), socket = new Socket({ state: 1 }); parent.abort();
  const handle = value(f.adopt(socket, { signal: parent.signal }));
  assert.equal((await handle.opened).outcome, "cancelled"); await turn(); socket.finish();
  assert.equal((await handle.closed).outcome, "cancelled");
});
for (const fault of ["refuseCancel", "throwCancel", "refuseJoin", "throwJoin", "inconsistentJoin"]) {
  test(`${fault} retains ownership and explicit retirement retries after host close`, async t => {
    const faults = { [fault]: true }, f = fixture(t, faults), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
    const cancelled = handle.cancel("stop"); await turn();
    assert.equal(socket.closes.length, 1, "even a thrown ABI cancellation must close the host");
    assert.equal(f.calls.join.length, 0); socket.finish(); assert.equal((await cancelled).outcome, "err");
    assert.equal(f.tasks.size, 1); assert.equal(f.adopt(socket).outcome, "err");
    faults[fault] = false; assert.equal((await handle.retire()).outcome, "ok"); assert.equal(f.tasks.size, 0);
    assert.equal(socket.closes.length, 1); assert.equal((await handle.closed).outcome, "err", "first receipt remains stable");
  });
}
test("native close refusal returns failure without releasing the task; retry joins actual close", async t => {
  const socket = new Socket({ state: 1, refuseClose: true }), f = fixture(t), handle = value(f.adopt(socket));
  assert.equal((await handle.cancel()).outcome, "err"); assert.equal(f.tasks.size, 1); await pending(handle.closed);
  socket.fault.refuseClose = false; const retry = handle.retire(); await pending(retry); socket.finish();
  assert.equal((await retry).outcome, "ok"); assert.equal(f.calls.cancel.length, 1); assert.equal(f.calls.join.length, 1);
});
test("listener cleanup refusal keeps the ledger task until a successful explicit retry", async t => {
  const socket = new Socket({ state: 1, refuseRemove: "message" }), f = fixture(t), handle = value(f.adopt(socket));
  const cancelled = handle.cancel(); await turn(); socket.finish(); assert.equal((await cancelled).outcome, "err");
  assert.equal(f.calls.join.length, 0); assert.equal(f.tasks.size, 1);
  socket.fault.refuseRemove = undefined; assert.equal((await handle.retire()).outcome, "ok"); noListeners(socket);
});
for (const fault of ["refuseAddBefore", "refuseAdd"]) {
  test(`${fault} close observation retains ownership and an explicit retry recovers`, async t => {
    const socket = new Socket({ state: 1, [fault]: "close" }), f = fixture(t), handle = value(f.adopt(socket));
    assert.equal((await handle.opened).outcome, "err");
    assert.equal((await handle.retire()).outcome, "err");
    assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0); assert.equal(f.tasks.size, 1);
    socket.fault[fault] = undefined;
    const retried = handle.retire(); await pending(retried); socket.finish();
    assert.equal((await retried).outcome, "ok"); assert.equal((await handle.closed).outcome, "err");
    assert.match((await handle.closed).failure.message, /activation/); noListeners(socket);
  });
}
test("a missed close event is recovered only from positive native CLOSED state", async t => {
  const socket = new Socket({ state: 1, refuseAddBefore: "close" }), f = fixture(t), handle = value(f.adopt(socket));
  assert.equal((await handle.retire()).outcome, "err"); assert.equal(socket.readyState, 2); assert.equal(f.calls.join.length, 0);
  socket.finish(); assert.equal(f.calls.join.length, 0, "no listener observed this event");
  assert.equal((await handle.retire()).outcome, "ok"); assert.equal(f.tasks.size, 0); noListeners(socket);
});
test("native close during listener installation still detaches every later-installed hook", async t => {
  const socket = new Socket({ state: 1 }), f = fixture(t);
  socket.fault.afterAdd = type => { if (type === "close") socket.finish(); };
  const handle = value(f.adopt(socket)); assert.equal((await handle.closed).outcome, "ok");
  assert.equal((await handle.opened).outcome, "err"); noListeners(socket); assert.equal(f.calls.join.length, 1);
});
test("owner drain starts every close before waiting and retains the slow owner", async t => {
  const f = fixture(t), a = new Socket({ state: 1 }), b = new Socket({ state: 1 });
  value(f.adopt(a)); value(f.adopt(b, {}, "region:2:1:PRIVATE_AUTHORITY"));
  const drain = f.manager.drainScopes(f.scopes, "runtime_close"); await pending(drain);
  assert.equal(a.closes.length, 1); assert.equal(b.closes.length, 1); a.finish(); await pending(drain);
  assert.equal(f.tasks.size, 1); b.finish(); assert.equal((await drain).outcome, "ok"); assert.equal(f.tasks.size, 0);
});
test("external TaskHandle cancellation forwards without repeating ABI admission", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  f.manager.cancelTask("task:1:1:PRIVATE_AUTHORITY", "owner_cancel", "external stop"); await turn(); socket.finish();
  assert.equal((await handle.closed).cancellation.kind, "owner_cancel"); assert.equal(f.calls.cancel.length, 0); assert.equal(f.calls.join.length, 1);
});
test("scope closure reentered during task admission fences activation", async t => {
  const faults = {}, f = fixture(t, faults), socket = new Socket({ state: 1 });
  faults.onSpawn = () => f.closing.add("region:1:1:PRIVATE_AUTHORITY");
  const handle = value(f.adopt(socket)); assert.equal((await handle.opened).outcome, "cancelled");
  assert.equal(handle.send("late").outcome, "err"); await turn(); socket.finish(); await handle.closed;
});
test("native iterator exit is a cleanup barrier and never repeats close", async t => {
  const f = fixture(t), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const stream = value(handle.toReadableStream());
  const iterator = (async () => { for await (const message of stream) { assert.equal(message, "one"); break; } })();
  socket.message("one"); await pending(iterator); assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0);
  socket.finish(); await iterator; assert.equal((await handle.closed).outcome, "cancelled");
  await handle.retire(); assert.equal(socket.closes.length, 1);
});
test("native stream cancellation exposes retained task failure through a sanitized Outcome cause", async t => {
  const faults = { refuseJoin: true }, f = fixture(t, faults), socket = new Socket({ state: 1 }), handle = value(f.adopt(socket));
  const cancelled = value(handle.toReadableStream()).cancel();
  const observed = assert.rejects(cancelled, error => {
    assert.equal(error.cause.outcome, "err"); assert.match(error.cause.failure.message, /publication refused/);
    assert.doesNotMatch(JSON.stringify(error.cause), /PRIVATE_AUTHORITY/); return true;
  });
  await turn(); socket.finish(); await observed; assert.equal(f.tasks.size, 1);
  faults.refuseJoin = false; assert.equal((await handle.retire()).outcome, "ok");
});

// Minimal independent server peer: receives client frames and deliberately
// withholds its close response to witness the real transport cleanup barrier.
async function peer(t, options = {}) {
  const connected = deferred(), closing = deferred(), disconnected = deferred();
  const server = createServer(); let socket, input = Buffer.alloc(0); const received = [], requests = [];
  function frame(opcode, payload = Buffer.alloc(0)) {
    assert.ok(payload.length < 126); return Buffer.concat([Buffer.from([0x80 | opcode, payload.length]), payload]);
  }
  server.on("upgrade", (request, client, head) => {
    socket = client;
    requests.push({ url: request.url, protocols: request.headers["sec-websocket-protocol"] });
    const accept = createHash("sha1").update(`${request.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
    const selectedProtocol = options.protocol ? `Sec-WebSocket-Protocol: ${options.protocol}\r\n` : "";
    client.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n${selectedProtocol}\r\n`);
    client.on("close", () => disconnected.resolve()); client.on("error", () => {});
    const consume = chunk => {
      input = Buffer.concat([input, chunk]);
      while (input.length >= 2) {
        const length = input[1] & 127; assert.ok(length < 126);
        const masked = (input[1] & 128) !== 0, offset = masked ? 6 : 2;
        if (input.length < offset + length) return;
        const opcode = input[0] & 15, payload = Buffer.from(input.subarray(offset, offset + length));
        if (masked) for (let i = 0; i < payload.length; i += 1) payload[i] ^= input[2 + i % 4];
        input = input.subarray(offset + length); received.push({ opcode, payload });
        if (opcode === 8) closing.resolve(payload);
      }
    };
    client.on("data", consume); if (head.length) consume(head); connected.resolve();
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => { socket?.destroy(); await new Promise(resolve => server.close(resolve)); });
  return { url: `ws://127.0.0.1:${server.address().port}`, connected: connected.promise, closing: closing.promise,
    disconnected: disconnected.promise, received, requests,
    send: value => socket.write(frame(typeof value === "string" ? 1 : 2, Buffer.from(value))),
    finish: async () => { const payload = await closing.promise; socket.end(frame(8, payload)); },
  };
}
test("real native WebSocket exchanges exact messages and joins only after peer close response", { timeout: 5000 }, async t => {
  const remote = await peer(t), socket = new WebSocket(remote.url), calls = [], manager = api.createBrowserWebSocketManager({
    globalObject: () => ({ WebSocket, EventTarget, MessageEvent, AbortSignal, ReadableStream }), isTracked: () => true, isClosing: () => false,
  });
  const handle = value(manager.adopt("region:real:PRIVATE_AUTHORITY", () => ok({ key: "task:real", cancel: () => ok(undefined),
    join: outcome => { calls.push(outcome); assert.equal(socket.readyState, WebSocket.CLOSED); noListeners(socket); return outcome; } }), socket));
  t.after(() => handle.retire());
  assert.equal((await handle.opened).outcome, "ok"); await remote.connected;
  assert.equal(handle.send("outbound").outcome, "ok");
  remote.send("héllo"); remote.send(Uint8Array.of(0, 255, 7));
  assert.equal(value(await handle.receive()).value, "héllo"); assert.deepEqual(Array.from(value(await handle.receive()).value), [0, 255, 7]);
  const closed = handle.close(); await remote.closing; await pending(closed); assert.equal(calls.length, 0);
  await remote.finish(); assert.equal((await closed).outcome, "ok"); await remote.disconnected;
  assert.equal(calls.length, 1); assert.equal(remote.received.find(message => message.opcode === 1).payload.toString(), "outbound");
});
test("sendWhenReady pipelines ordered messages through a real native WebSocket with bounded buffering", { timeout: 5000 }, async t => {
  const remote = await peer(t), socket = new WebSocket(remote.url), calls = [], live = new Set();
  let polls = 0;
  const host = { WebSocket, EventTarget, MessageEvent, AbortSignal, ReadableStream,
    setTimeout(callback, delay) {
      polls += 1;
      const token = setTimeout(() => { live.delete(token); callback(); }, delay);
      live.add(token); assert.equal(live.size, 1); return token;
    },
    clearTimeout(token) { clearTimeout(token); live.delete(token); },
  };
  const manager = api.createBrowserWebSocketManager({ globalObject: () => host, isTracked: () => true, isClosing: () => false });
  const handle = value(manager.adopt("region:real:PRIVATE_AUTHORITY", () => ok({ key: "task:real", cancel: () => ok(undefined),
    join: outcome => { calls.push(outcome); assert.equal(socket.readyState, WebSocket.CLOSED); noListeners(socket);
      assert.equal(live.size, 0); return outcome; } }), socket, { maxMessageBytes: 4, maxSendBufferedBytes: 4 }));
  t.after(() => handle.retire());
  assert.equal((await handle.opened).outcome, "ok"); await remote.connected;
  const expected = [];
  for (let i = 0; i < 12; i += 1) {
    const payload = i % 2 ? Uint8Array.of(i, 0, 255) : `m${String(i).padStart(2, "0")}`;
    expected.push({ opcode: typeof payload === "string" ? 1 : 2, payload: Buffer.from(payload) });
    assert.equal((await handle.sendWhenReady(payload)).outcome, "ok");
    assert.ok(socket.bufferedAmount <= 4, "admitted native payload stays within configured byte credit");
  }
  assert.ok(polls > 0, "real native bufferedAmount required asynchronous credit polling");
  assert.equal(live.size, 0); assert.equal(calls.length, 0);
  const closed = handle.close(); await remote.closing; await pending(closed); assert.equal(calls.length, 0);
  await remote.finish(); assert.equal((await closed).outcome, "ok"); await remote.disconnected;
  assert.deepEqual(remote.received.filter(message => message.opcode !== 8), expected);
  assert.equal(calls.length, 1); assert.equal(live.size, 0);
});

test("owned native pipe sends exact messages to a real WebSocket peer and joins both owners", { timeout: 5000 }, async t => {
  const pipeApi = await load(readFileSync(new URL("../packages/browser/src/stream-pipe.ts", import.meta.url), "utf8"));
  const remote = await peer(t), socket = new WebSocket(remote.url), calls = [], pipeCalls = [], live = new Set();
  let polls = 0;
  const host = { WebSocket, EventTarget, MessageEvent, AbortSignal, AbortController,
    ReadableStream, WritableStream, WritableStreamDefaultController,
    setTimeout(callback, delay) {
      polls += 1;
      const token = setTimeout(() => { live.delete(token); callback(); }, delay);
      live.add(token); assert.equal(live.size, 1); return token;
    },
    clearTimeout(token) { clearTimeout(token); live.delete(token); },
  };
  const dependencies = { globalObject: () => host, isTracked: () => true, isClosing: () => false };
  const manager = api.createBrowserWebSocketManager(dependencies);
  const handle = value(manager.adopt("region:pipe:PRIVATE_AUTHORITY", () => ok({ key: "task:socket", cancel: () => ok(undefined),
    join: outcome => { calls.push(outcome); assert.equal(socket.readyState, WebSocket.CLOSED);
      noListeners(socket); assert.equal(live.size, 0); return outcome; } }), socket,
  { maxMessageBytes: 4, maxSendBufferedBytes: 4 }));
  t.after(() => handle.retire());
  assert.equal((await handle.opened).outcome, "ok"); await remote.connected;
  const expected = [];
  let index = 0;
  const source = new ReadableStream({ pull(controller) {
    if (index === 12) { controller.close(); return; }
    const payload = index % 2 ? Uint8Array.of(index, 0, 255) : `p${String(index).padStart(2, "0")}`;
    expected.push({ opcode: typeof payload === "string" ? 1 : 2, payload: Buffer.from(payload) });
    index += 1; controller.enqueue(payload);
  } }, { highWaterMark: 0 });
  const sink = value(handle.toWritableStream());
  const pipes = pipeApi.createBrowserStreamPipeManager(dependencies);
  const piped = value(pipes.start("region:pipe:PRIVATE_AUTHORITY", () => ok({ key: "task:pipe", cancel: () => ok(undefined),
    join: outcome => { pipeCalls.push(outcome); assert.equal(source.locked, false); assert.equal(sink.locked, false);
      assert.equal(calls.length, 1, "socket retirement precedes pipe publication"); return outcome; } }), source, sink));
  t.after(() => piped.retire());
  await remote.closing;
  await pending(piped.closed); assert.equal(calls.length, 0); assert.equal(pipeCalls.length, 0);
  assert.ok(polls > 0, "native pipe exercised actual WebSocket bufferedAmount backpressure");
  await remote.finish(); assert.equal((await piped.closed).outcome, "ok"); await remote.disconnected;
  assert.equal((await handle.closed).outcome, "ok");
  assert.deepEqual(remote.received.filter(message => message.opcode !== 8), expected);
  assert.equal(calls.length, 1); assert.equal(pipeCalls.length, 1); assert.equal(live.size, 0);
});

const sdkFiles = [
  ["sdk", "packages/browser/src/index.ts", true],
  ["core-live", "packages/browser-core/index.js", false],
  ["./fetch.js", "packages/browser/src/fetch.ts", true],
  ["./websocket.js", "packages/browser/src/websocket.ts", true],
  ["./stream-pipe.js", "packages/browser/src/stream-pipe.ts", true],
  ["./byte-pipe.js", "packages/browser/src/byte-pipe.ts", true],
  ["./asupersync.js", "packages/browser-core/asupersync.js", false],
  ["./webtransport-streams.js", "packages/browser-core/webtransport-streams.js", false],
];
const sdkSources = new Map();
const sdkHashes = {};
for (const [name, path, typescript] of sdkFiles) {
  const bytes = name === "./websocket.js" ? source : readFileSync(
    name === "sdk" && process.env.ASUPERSYNC_BROWSER_SDK_SOURCE
      ? process.env.ASUPERSYNC_BROWSER_SDK_SOURCE : new URL(`../${path}`, import.meta.url), "utf8");
  sdkHashes[path] = createHash("sha256").update(bytes).digest("hex");
  sdkSources.set(name, typescript ? stripTypeScriptTypes(bytes, { mode: "transform" }) : bytes);
}
const sdkWasmPath = "packages/browser-core/asupersync_bg.wasm";
const sdkWasm = readFileSync(new URL(`../${sdkWasmPath}`, import.meta.url));
sdkHashes[sdkWasmPath] = createHash("sha256").update(sdkWasm).digest("hex");
console.log(JSON.stringify({
  scenario: "sdk-connect-websocket-packaged-wasm", source_sha256: sdkHashes,
  evidence: "actual SDK/core, checked-in WASM ownership ledger, native streams and localhost WebSocket peer",
  no_claim: ["browser-engine execution", "Rust rebuild", "Rust executor dispatch"],
}));

async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("WebSocket ownership did not settle")), 2000);
    })]);
  } finally { clearTimeout(timer); }
}

async function sdkFixture(t, options = {}) {
  const calls = { runtimeCreate: [], spawn: [], cancel: [], join: [], scopeClose: [], construct: [], order: [] };
  const controls = { spawn: undefined, cancel: undefined, join: undefined, afterSpawn: undefined,
    refuseConstruct: false };
  const sockets = [], runtimes = [];
  let snapshot;
  class ConnectingSocket extends Socket {
    constructor(url, protocols = []) {
      super({ ...options.socketFaults });
      calls.order.push("construct");
      calls.construct.push({ url, protocols: [...protocols], tasks: snapshot().tasks.total });
      if (controls.refuseConstruct) throw new Error("private native constructor failure: secret-token");
      options.onConstruct?.(this);
      sockets.push(this);
    }
  }
  // Supply own intrinsic accessors, as a realm's native WebSocket prototype does.
  for (const name of ["readyState", "bufferedAmount", "protocol", "extensions", "binaryType", "send", "close"]) {
    Object.defineProperty(ConnectingSocket.prototype, name, Object.getOwnPropertyDescriptor(Socket.prototype, name));
  }
  const context = createContext({
    console, AbortController, AbortSignal, ArrayBuffer, DataView, Uint8Array, URL,
    EventTarget: options.native ? EventTarget : FaultTarget,
    MessageEvent, WebSocket: options.native ? WebSocket : ConnectingSocket,
    TextEncoder, TextDecoder, ReadableStream, WritableStream, WritableStreamDefaultController,
    WebAssembly, Response, Request, structuredClone, queueMicrotask,
    setTimeout: options.timers?.setTimeout ?? setTimeout,
    clearTimeout: options.timers?.clearTimeout ?? clearTimeout,
    window: {}, document: {}, isSecureContext: true,
    intercept(operation, args) {
      calls[operation].push(args);
      calls.order.push(operation);
      return controls[operation];
    },
    afterSpawn(result) { controls.afterSpawn?.(result); },
  });
  const modules = new Map(sdkFiles.map(([name, path]) => [name,
    new SourceTextModule(sdkSources.get(name), {
      context, identifier: fileURLToPath(new URL(`../${path}`, import.meta.url)),
    }),
  ]));
  modules.set("@asupersync/browser-core", new SourceTextModule(`
    export * from "core-live";
    export { default } from "core-live";
    import { runtimeCreate as create, taskSpawn as spawn, taskCancel as cancel, taskJoin as join,
      scopeClose as close } from "core-live";
    export function runtimeCreate(options, version) {
      globalThis.intercept("runtimeCreate", [options, version]);
      return create(options, version);
    }
    export function taskSpawn(request, version) {
      const refusal = globalThis.intercept("spawn", [request, version]);
      const result = refusal === undefined ? spawn(request, version) : refusal;
      globalThis.afterSpawn(result);
      return result;
    }
    export function taskCancel(request, version) {
      const refusal = globalThis.intercept("cancel", [request, version]);
      return refusal === undefined ? cancel(request, version) : refusal;
    }
    export function taskJoin(handle, outcome, version) {
      const refusal = globalThis.intercept("join", [handle, outcome, version]);
      return refusal === undefined ? join(handle, outcome, version) : refusal;
    }
    export function scopeClose(handle, version) {
      const refusal = globalThis.intercept("scopeClose", [handle, version]);
      return refusal === undefined ? close(handle, version) : refusal;
    }
  `, { context, identifier: "websocket-task-refusal-boundary" }));
  modules.set("@asupersync/browser-core/webtransport-streams", modules.get("./webtransport-streams.js"));
  const entry = modules.get("sdk");
  await entry.link(specifier => {
    assert.ok(modules.has(specifier), `unexpected module import ${specifier}`);
    return modules.get(specifier);
  });
  await entry.evaluate();
  context.sdk = entry.namespace;
  context.wasmBytes = sdkWasm;
  await runInContext("sdk.init({ module_or_path: wasmBytes })", context);
  const raw = modules.get("./asupersync.js").namespace;
  snapshot = () => JSON.parse(raw.browser_operator_snapshot());
  const sdk = entry.namespace;
  const authority = options.authority ?? {
    allowedOrigins: ["wss://events.example.test"], allowedProtocols: ["test.v1", "test.v2"],
  };
  async function createRuntime(runtimeOptions = { webSocketAuthority: authority }) {
    const runtime = value(await sdk.createBrowserRuntime({ eagerInit: false, ...runtimeOptions }));
    runtimes.push(runtime);
    return runtime;
  }
  t.after(async () => {
    for (const name of Object.keys(controls)) controls[name] = undefined;
    for (const socket of sockets) {
      socket.fault = { autoClose: true };
      if (socket.readyState !== 3) socket.finish();
    }
    for (const runtime of runtimes) value(await bounded(runtime.closeAsync()));
    assert.equal(snapshot().tasks.total, 0, "fixture must leave no WASM task owner");
  });
  const runtime = await createRuntime(options.defaultAuthority ? {} : undefined);
  const scope = value(runtime.enterScope("websocket-connection-regression"));
  function connect(request = {}, owner = scope) {
    return value(owner.connectWebSocket({ url: "wss://events.example.test/live", ...request }));
  }
  return { sdk, runtime, scope, authority, calls, controls, sockets, snapshot, createRuntime, connect };
}

test("SDK connect denies the default grant before task admission or host construction", async t => {
  const f = await sdkFixture(t, { defaultAuthority: true });
  const result = f.scope.connectWebSocket({ url: "wss://events.example.test/live" });
  assert.equal(result.outcome, "err"); assert.equal(result.failure.code, "capability_denied");
  assert.equal(f.calls.spawn.length, 0); assert.equal(f.calls.construct.length, 0);
  assert.equal(f.snapshot().tasks.total, 0);
});

test("SDK connect validates exact origins, secure transport and offered protocols before effects", async t => {
  const f = await sdkFixture(t);
  const denied = [
    { url: "wss://events.example.test.evil.test/live" },
    { url: "wss://other.example.test/live" },
    { url: "wss://events.example.test:8443/live" },
    { url: "ws://events.example.test/live" },
    { protocols: ["other.v1"] }, { protocols: ["TEST.v1"] },
  ];
  const malformed = [
    { url: "https://events.example.test/live" }, { url: "//events.example.test/live" },
    { url: "wss://user:secret@events.example.test/live" }, { url: "wss://events.example.test/live#fragment" },
    { protocols: ["test.v1", "test.v1"] }, { protocols: ["has space"] },
    { protocols: "test.v1" }, { maxQueuedMessages: 0 },
  ];
  for (const request of [...denied, ...malformed]) {
    const result = f.scope.connectWebSocket({ url: "wss://events.example.test/live", ...request });
    assert.equal(result.outcome, "err", JSON.stringify(request));
    if (denied.includes(request)) assert.equal(result.failure.code, "capability_denied");
  }
  assert.equal(f.calls.spawn.length, 0); assert.equal(f.calls.construct.length, 0);
  assert.equal(f.snapshot().tasks.total, 0);
  const handle = f.connect({ url: "wss://EVENTS.example.test:443/live?cursor=one", protocols: ["test.v1"] });
  assert.equal(f.calls.construct[0].url, "wss://events.example.test/live?cursor=one");
  assert.deepEqual(f.calls.construct[0].protocols, ["test.v1"]);
  f.sockets[0].open(); value(await handle.opened);
});

test("SDK rejects malformed connection grants before allocating a runtime", async t => {
  const f = await sdkFixture(t);
  const invalid = [
    { allowedOrigins: ["*"] }, { allowedOrigins: ["https://events.example.test"] },
    { allowedOrigins: ["wss://events.example.test/path"] },
    { allowedOrigins: ["wss://events.example.test?query"] },
    { allowedOrigins: ["wss://user:secret@events.example.test"] },
    { allowedOrigins: ["wss://events.example.test#fragment"] },
    { allowedOrigins: ["ws://events.example.test"] },
    { allowedProtocols: ["has space"] }, { maxConcurrentConnections: 0 },
    { maxConcurrentConnections: 65 }, { allowInsecure: "true" },
  ];
  const before = f.calls.runtimeCreate.length;
  for (const [index, authority] of invalid.entries()) {
    // Each malformed input must reach validation, independently of the lane's
    // existing repeated-failure demotion policy.
    const result = await f.sdk.createBrowserRuntime({ eagerInit: false, webSocketAuthority: authority,
      healthScopeKey: `websocket-invalid-grant-${index}` });
    assert.equal(result.outcome, "err", JSON.stringify(authority));
  }
  assert.equal(f.calls.runtimeCreate.length, before, "invalid grants must not allocate a WASM runtime");
  assert.equal(f.snapshot().tasks.total, 0); assert.equal(f.calls.construct.length, 0);
});

test("SDK snapshots grant and request arrays before owner admission can reenter", async t => {
  const authority = { allowedOrigins: ["wss://events.example.test"], allowedProtocols: ["test.v1"] };
  const f = await sdkFixture(t, { authority });
  authority.allowedOrigins.push("wss://ungranted.example.test");
  authority.allowedProtocols.push("ungranted.v1");
  const request = { url: "wss://events.example.test/live", protocols: ["test.v1"] };
  f.controls.afterSpawn = () => {
    request.url = "wss://ungranted.example.test/private";
    request.protocols[0] = "ungranted.v1";
  };
  const handle = value(f.scope.connectWebSocket(request));
  assert.equal(f.calls.construct[0].url, "wss://events.example.test/live");
  assert.deepEqual(f.calls.construct[0].protocols, ["test.v1"]);
  assert.deepEqual(f.calls.order.filter(operation => operation !== "runtimeCreate").slice(0, 2), ["spawn", "construct"]);
  assert.equal(f.calls.construct[0].tasks, 1, "native constructor sees its real WASM owner already admitted");
  assert.equal(f.snapshot().tasks.total, 1);
  f.controls.afterSpawn = undefined;
  for (const ungranted of [
    { url: "wss://ungranted.example.test/live", protocols: ["test.v1"] },
    { url: "wss://events.example.test/live", protocols: ["ungranted.v1"] },
  ]) {
    const denied = f.scope.connectWebSocket(ungranted);
    assert.equal(denied.outcome, "err"); assert.equal(denied.failure.code, "capability_denied");
  }
  assert.equal(f.calls.construct.length, 1);
  f.sockets[0].open(); value(await handle.opened);
});

test("SDK task admission refusal never constructs a host socket", async t => {
  const f = await sdkFixture(t);
  f.controls.spawn = err("injected task admission refusal");
  assert.equal(f.scope.connectWebSocket({ url: "wss://events.example.test/live" }).outcome, "err");
  assert.equal(f.calls.spawn.length, 1); assert.equal(f.calls.construct.length, 0);
  assert.equal(f.snapshot().tasks.total, 0);
});

test("SDK scope closure reentered during task admission prevents construction and releases capacity", async t => {
  const f = await sdkFixture(t, { authority: {
    allowedOrigins: ["wss://events.example.test"], maxConcurrentConnections: 1,
  } });
  const sibling = value(f.runtime.enterScope("admission-reentry-sibling"));
  let closing;
  f.controls.afterSpawn = () => {
    f.controls.afterSpawn = undefined;
    closing = f.scope.closeAsync();
  };
  const result = f.scope.connectWebSocket({ url: "wss://events.example.test/live" });
  assert.notEqual(result.outcome, "ok");
  assert.equal(f.calls.construct.length, 0);
  value(await bounded(closing)); assert.equal(f.snapshot().tasks.total, 0);
  f.connect({}, sibling); assert.equal(f.calls.construct.length, 1);
});

test("SDK scope closure reentered inside construction waits for the returned native socket", async t => {
  let f, closing;
  f = await sdkFixture(t, { onConstruct() { closing = f.scope.closeAsync(); } });
  const result = f.scope.connectWebSocket({ url: "wss://events.example.test/live" });
  await pending(closing);
  const socket = f.sockets[0];
  assert.equal(socket.closes.length, 1); assert.equal(f.calls.join.length, 0);
  assert.equal(f.snapshot().tasks.total, 1);
  socket.finish(); value(await bounded(closing));
  if (result.outcome === "ok") assert.equal((await result.value.closed).outcome, "cancelled");
  assert.equal(f.snapshot().tasks.total, 0); assert.equal(f.calls.join.length, 1); noListeners(socket);
});

test("SDK constructor failure during scope closure preserves cancellation and releases its owner", async t => {
  let f, closing;
  let interrupt = true;
  f = await sdkFixture(t, {
    authority: { allowedOrigins: ["wss://events.example.test"], maxConcurrentConnections: 1 },
    onConstruct() {
      if (!interrupt) return;
      closing = f.scope.closeAsync();
      throw new Error("private constructor failure after owner cancellation");
    },
  });
  const sibling = value(f.runtime.enterScope("construction-cancellation-sibling"));
  const result = f.scope.connectWebSocket({ url: "wss://events.example.test/live" });
  assert.equal(result.outcome, "cancelled");
  value(await bounded(closing));
  assert.equal(f.sockets.length, 0); assert.equal(f.calls.cancel.length, 1);
  assert.equal(f.calls.join.length, 1); assert.equal(f.snapshot().tasks.total, 0);
  interrupt = false;
  f.connect({}, sibling); assert.equal(f.calls.construct.length, 2);
});

test("SDK connection limits belong to a runtime across nested scopes and retire with the owner", async t => {
  const f = await sdkFixture(t, { authority: {
    allowedOrigins: ["wss://events.example.test"], maxConcurrentConnections: 1,
  } });
  const child = value(f.scope.enterScope("nested-owner"));
  const sibling = value(f.runtime.enterScope("sibling-owner"));
  const handle = f.connect({}, child);
  assert.equal(f.calls.spawn.length, 1); assert.equal(f.snapshot().tasks.total, 1);
  assert.equal(f.calls.spawn[0][0].scope.slot, child.toJSON().slot);
  assert.equal(sibling.connectWebSocket({ url: "wss://events.example.test/live" }).outcome, "err");
  assert.equal(f.calls.spawn.length, 1); assert.equal(f.calls.construct.length, 1);
  const closing = child.closeAsync();
  await pending(closing); assert.equal(f.calls.join.length, 0);
  assert.equal(sibling.connectWebSocket({ url: "wss://events.example.test/live" }).outcome, "err");
  f.sockets[0].finish(); value(await bounded(closing));
  assert.equal((await handle.closed).outcome, "cancelled");
  assert.equal(f.snapshot().tasks.total, 0); noListeners(f.sockets[0]);
  f.connect({}, sibling);
  assert.equal(f.calls.construct.length, 2); assert.equal(f.snapshot().tasks.total, 1);
});

for (const state of ["connecting", "open"]) {
  test(`SDK scope cancellation during ${state} fences late events and joins only native closure`, async t => {
    const f = await sdkFixture(t);
    const handle = f.connect();
    const socket = f.sockets[0];
    if (state === "open") { socket.open(); value(await handle.opened); }
    const receiving = handle.receive();
    const closing = f.scope.closeAsync();
    await pending(closing);
    assert.equal(socket.closes.length, 1); assert.equal(f.calls.cancel.length, 1);
    assert.equal(f.calls.join.length, 0); assert.equal(f.snapshot().tasks.total, 1);
    socket.dispatchEvent(new Event("open")); socket.message("late ingress");
    assert.notEqual(handle.send("late egress").outcome, "ok");
    assert.equal(socket.sent.length, 0);
    socket.finish(); value(await bounded(closing));
    assert.equal((await receiving).outcome, "cancelled");
    assert.equal((await handle.closed).outcome, "cancelled");
    if (state === "connecting") assert.equal((await handle.opened).outcome, "cancelled");
    assert.equal(f.calls.join.length, 1); assert.equal(f.snapshot().tasks.total, 0); noListeners(socket);
  });
}

test("SDK cancellation interrupts send backpressure without a second owner or stale sends", async t => {
  const timers = sendTimers();
  const f = await sdkFixture(t, { timers: timers.host });
  const handle = f.connect({ maxMessageBytes: 4, maxSendBufferedBytes: 4 });
  const socket = f.sockets[0]; socket.open(); value(await handle.opened);
  socket.buffered = 4;
  const sending = handle.sendWhenReady(Uint8Array.of(1, 2, 3));
  await pending(sending); assert.equal(timers.live.size, 1); assert.equal(f.calls.spawn.length, 1);
  const staleTimer = timers.live.values().next().value;
  const closing = f.scope.closeAsync(); await pending(closing);
  assert.equal(timers.live.size, 0);
  socket.buffered = 0; staleTimer(); socket.message("late"); await turn();
  assert.equal(socket.sent.length, 0); assert.equal(f.calls.join.length, 0);
  socket.finish(); value(await bounded(closing));
  assert.notEqual((await sending).outcome, "ok");
  assert.equal(f.snapshot().tasks.total, 0); assert.equal(f.calls.join.length, 1); noListeners(socket);
});

test("SDK inbound overflow terminates the same owned connection and preserves the bounded failure", async t => {
  const f = await sdkFixture(t);
  const handle = f.connect({ maxQueuedMessages: 1, maxQueuedBytes: 4, maxMessageBytes: 4 });
  const socket = f.sockets[0]; socket.open(); value(await handle.opened);
  socket.message("one"); socket.message("two");
  await turn();
  assert.equal(socket.closes.length, 1); assert.equal(f.calls.spawn.length, 1);
  assert.equal(f.calls.join.length, 0); assert.equal(f.snapshot().tasks.total, 1);
  socket.finish();
  assert.equal((await handle.closed).outcome, "err");
  assert.equal((await handle.receive()).outcome, "err");
  assert.equal(f.snapshot().tasks.total, 0); assert.equal(f.calls.join.length, 1); noListeners(socket);
});

test("SDK constructor failure publishes its admitted task and restores connection capacity", async t => {
  const f = await sdkFixture(t, { authority: {
    allowedOrigins: ["wss://events.example.test"], maxConcurrentConnections: 1,
  } });
  f.controls.refuseConstruct = true;
  const result = f.scope.connectWebSocket({ url: "wss://events.example.test/live" });
  assert.equal(result.outcome, "err"); assert.doesNotMatch(JSON.stringify(result), /secret-token/);
  assert.equal(f.calls.spawn.length, 1); assert.equal(f.calls.join.length, 1);
  assert.equal(f.snapshot().tasks.total, 0);
  f.controls.refuseConstruct = false;
  f.connect(); assert.equal(f.calls.construct.length, 2); assert.equal(f.snapshot().tasks.total, 1);
});

test("SDK constructor publication refusal retains capacity until the scope retries retirement", async t => {
  const f = await sdkFixture(t, { authority: {
    allowedOrigins: ["wss://events.example.test"], maxConcurrentConnections: 1,
  } });
  const sibling = value(f.runtime.enterScope("constructor-retry-sibling"));
  f.controls.refuseConstruct = true; f.controls.join = err("injected publication refusal");
  const result = f.scope.connectWebSocket({ url: "wss://events.example.test/live" });
  assert.equal(result.outcome, "err"); assert.equal(f.snapshot().tasks.total, 1);
  f.controls.refuseConstruct = false;
  assert.equal(sibling.connectWebSocket({ url: "wss://events.example.test/live" }).outcome, "err");
  assert.equal(f.calls.construct.length, 1);
  assert.equal((await bounded(f.scope.closeAsync())).outcome, "err");
  assert.equal(f.snapshot().tasks.total, 1, "failed publication must retain the actual ledger task");
  f.controls.join = undefined;
  value(await bounded(f.scope.closeAsync())); assert.equal(f.snapshot().tasks.total, 0);
  f.connect({}, sibling); assert.equal(f.calls.construct.length, 2);
});

for (const fault of ["close", "cancel", "join"]) {
  test(`SDK ${fault} refusal retains the connection owner until a successful retry`, async t => {
    const f = await sdkFixture(t, { authority: {
      allowedOrigins: ["wss://events.example.test"], maxConcurrentConnections: 1,
    } });
    const sibling = value(f.runtime.enterScope("retirement-retry-sibling"));
    const handle = f.connect(), socket = f.sockets[0]; socket.open(); value(await handle.opened);
    if (fault === "close") socket.fault.refuseClose = true;
    else f.controls[fault] = err(`injected ${fault} refusal`);
    const closing = f.scope.closeAsync();
    await turn();
    if (fault !== "close") socket.finish();
    assert.equal((await bounded(closing)).outcome, "err");
    assert.equal(f.snapshot().tasks.total, 1);
    assert.equal(sibling.connectWebSocket({ url: "wss://events.example.test/live" }).outcome, "err");
    assert.equal(f.calls.construct.length, 1);
    socket.fault.refuseClose = false; f.controls[fault] = undefined;
    const retried = f.scope.closeAsync();
    if (fault === "close") { await pending(retried); socket.finish(); }
    value(await bounded(retried)); assert.equal(f.snapshot().tasks.total, 0); noListeners(socket);
    f.connect({}, sibling); assert.equal(f.calls.construct.length, 2);
  });
}

test("SDK connects a real granted WebSocket and scope close waits for the peer handshake", { timeout: 5000 }, async t => {
  const remote = await peer(t, { protocol: "test.v1" });
  const f = await sdkFixture(t, { native: true, authority: {
    allowedOrigins: [remote.url], allowInsecure: true, allowedProtocols: ["test.v1"], maxConcurrentConnections: 1,
  } });
  const handle = f.connect({ url: `${remote.url}/events?cursor=3`, protocols: ["test.v1"],
    maxMessageBytes: 4, maxSendBufferedBytes: 4 });
  assert.equal(value(await handle.opened).protocol, "test.v1"); await remote.connected;
  assert.deepEqual(remote.requests, [{ url: "/events?cursor=3", protocols: "test.v1" }]);
  assert.equal(f.calls.spawn.length, 1); assert.equal(f.snapshot().tasks.total, 1);
  const writer = value(handle.toWritableStream()).getWriter();
  await writer.write("one"); await writer.write(Uint8Array.of(0, 255, 7));
  remote.send("hé"); remote.send(Uint8Array.of(4, 5));
  assert.equal(value(await handle.receive()).value, "hé");
  assert.deepEqual(Array.from(value(await handle.receive()).value), [4, 5]);
  writer.releaseLock();
  const closing = f.scope.closeAsync(); await remote.closing;
  await pending(closing); assert.equal(f.calls.join.length, 0); assert.equal(f.snapshot().tasks.total, 1);
  await remote.finish(); value(await bounded(closing)); await remote.disconnected;
  assert.equal((await handle.closed).outcome, "cancelled");
  assert.deepEqual(remote.received.filter(message => message.opcode !== 8), [
    { opcode: 1, payload: Buffer.from("one") }, { opcode: 2, payload: Buffer.from([0, 255, 7]) },
  ]);
  assert.equal(f.calls.join.length, 1); assert.equal(f.snapshot().tasks.total, 0);
});
