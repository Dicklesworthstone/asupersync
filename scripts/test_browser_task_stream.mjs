/**
 * Streaming task mapping over the actual SDK, checked-in JS/WASM ownership
 * ledger and Node's native Web Streams. Not a browser-engine run or Rust rebuild.
 * node --unhandled-rejections=strict --experimental-vm-modules --test scripts/test_browser_task_stream.mjs
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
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
const inputs = new Map(), hashes = {};
for (const [, path] of files) {
  const bytes = readFileSync(path === "packages/browser/src/index.ts" && process.env.ASUPERSYNC_BROWSER_SDK_SOURCE
    ? process.env.ASUPERSYNC_BROWSER_SDK_SOURCE : new URL(`../${path}`, import.meta.url));
  inputs.set(path, bytes.toString());
  hashes[path] = createHash("sha256").update(bytes).digest("hex");
}
const wasmPath = "packages/browser-core/asupersync_bg.wasm";
const wasmBytes = readFileSync(new URL(`../${wasmPath}`, import.meta.url));
hashes[wasmPath] = createHash("sha256").update(wasmBytes).digest("hex");
console.log(JSON.stringify({
  scenario_id: "browser-task-stream-packaged-wasm",
  evidence_scope: "actual SDK, checked-in JS/WASM ownership ledger, native Node Web Streams",
  no_claim: ["browser-engine execution", "Rust rebuild", "Rust executor dispatch"], source_sha256: hashes,
}));

async function loadSdk({ joinInterceptor, spawnInterceptor, cancelInterceptor, timers = { setTimeout, clearTimeout } } = {}) {
  const context = createContext({
    console, AbortController, AbortSignal, ArrayBuffer, DataView, Uint8Array, URL,
    EventTarget, MessageEvent, WebSocket, TextEncoder, TextDecoder,
    ReadableStream, WritableStream, WebAssembly, Response, Request, structuredClone,
    queueMicrotask, setTimeout: timers.setTimeout, clearTimeout: timers.clearTimeout,
    window: {}, document: {}, isSecureContext: true, joinInterceptor, spawnInterceptor, cancelInterceptor,
  });
  const modules = new Map();
  for (const [name, path, typescript] of files) {
    const source = inputs.get(path);
    modules.set(name, new SourceTextModule(typescript ? stripTypeScriptTypes(source, { mode: "transform" }) : source,
      { context, identifier: fileURLToPath(new URL(`../${path}`, import.meta.url)) }));
  }
  modules.set("@asupersync/browser-core", new SourceTextModule(`
    export * from "core-live";
    export { default } from "core-live";
    import { taskJoin as realTaskJoin, taskSpawn as realTaskSpawn, taskCancel as realTaskCancel } from "core-live";
    export function taskSpawn(request, version) {
      const refused = globalThis.spawnInterceptor?.(request, version);
      return refused === undefined ? realTaskSpawn(request, version) : refused;
    }
    export function taskCancel(request, version) {
      const refused = globalThis.cancelInterceptor?.(request, version);
      return refused === undefined ? realTaskCancel(request, version) : refused;
    }
    export function taskJoin(handle, outcome, version) {
      const refused = globalThis.joinInterceptor?.(handle, outcome, version);
      return refused === undefined ? realTaskJoin(handle, outcome, version) : refused;
    }
  `, { context, identifier: "task-stream-explicit-refusal-boundary" }));
  modules.set("@asupersync/browser-core/webtransport-streams", modules.get("./webtransport-streams.js"));
  const entry = modules.get("sdk");
  await entry.link(specifier => {
    assert.ok(modules.has(specifier), `unexpected module import ${specifier}`);
    return modules.get(specifier);
  });
  await entry.evaluate();
  context.sdk = entry.namespace;
  context.wasmBytes = wasmBytes;
  await runInContext("sdk.init({ module_or_path: wasmBytes })", context);
  const raw = modules.get("./asupersync.js").namespace;
  return { sdk: entry.namespace, snapshot: () => JSON.parse(raw.browser_operator_snapshot()) };
}

const ok = value => ({ outcome: "ok", value });
const failure = message => Object.freeze({ outcome: "err", failure: Object.freeze({
  code: "internal_failure", recoverability: "transient", message,
}) });
function unwrap(outcome) {
  assert.equal(outcome.outcome, "ok", JSON.stringify(outcome));
  return outcome.value;
}
function deferred() {
  let resolve, reject;
  const promise = new Promise((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}
const observe = promise => promise.then(value => ({ value }), error => ({ error }));
const nextTurn = () => new Promise(resolve => setImmediate(resolve));
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("task stream did not settle")), 2000);
    })]);
  } finally { clearTimeout(timer); }
}
async function fixture(t, options = {}) {
  const loaded = await loadSdk(options);
  const runtime = unwrap(await loaded.sdk.createBrowserRuntime({ eagerInit: false }));
  t.after(async () => {
    options.beforeCleanup?.();
    if (!options.runtimeAlreadyClosed?.()) unwrap(await bounded(runtime.closeAsync()));
  });
  return { ...loaded, runtime, scope: unwrap(runtime.enterScope("task-stream-tests")) };
}
function numbers(count = Infinity, options = {}) {
  let pulls = 0, cancellations = 0;
  const readable = new ReadableStream({
    pull(controller) {
      if (pulls === count) { controller.close(); return; }
      controller.enqueue(pulls++);
    },
    cancel() { cancellations += 1; return options.cancel?.(); },
  }, { highWaterMark: 0 });
  return { readable, pulls: () => pulls, cancellations: () => cancellations };
}
async function collect(readable) {
  const values = [];
  for await (const value of readable) values.push(value);
  return values;
}
function abortWait(signal) {
  if (signal.aborted) return Promise.resolve();
  return new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
}

test("invalid and locked input refuse before source ownership or task admission", async t => {
  let spawns = 0;
  const { scope, snapshot } = await fixture(t, { spawnInterceptor() { spawns += 1; } });
  const source = numbers(2);
  for (const options of [{ concurrency: 0 }, { concurrency: 65 }, { maxInputs: 0 }, { maxInputs: Infinity }, { label: 1 }]) {
    assert.equal(scope.mapTaskStream(source.readable, value => value, options).outcome, "err");
    assert.equal(source.readable.locked, false);
  }
  const reader = source.readable.getReader();
  assert.equal(scope.mapTaskStream(source.readable, value => value).outcome, "err");
  reader.releaseLock();
  const fake = { async *[Symbol.asyncIterator]() { yield 1; } };
  assert.equal(scope.mapTaskStream(fake, value => value).outcome, "err");
  assert.equal(scope.mapTaskStream({ readable: source.readable, closed: ok(), cancel() {} }, value => value).outcome, "err");
  assert.equal(spawns, 0);
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(source.pulls(), 0);
  assert.equal(source.cancellations(), 0);
});

test("head-of-line mapper bounds active tasks plus unread results and emits before EOF", async t => {
  const first = deferred();
  const { scope, snapshot } = await fixture(t, { beforeCleanup() { first.resolve(); } });
  const source = numbers(8);
  const called = [];
  const handle = unwrap(scope.mapTaskStream(source.readable, async (value, index) => {
    called.push(index);
    if (index === 0) await first.promise;
    return value * 10;
  }, { concurrency: 3 }));
  assert.equal(source.pulls(), 0, "construction does not consume the source");
  assert.deepEqual(called, []);
  const reader = handle.readable.getReader();
  const pending = reader.read();
  await nextTurn();
  assert.deepEqual(called, [0, 1, 2]);
  assert.equal(source.pulls(), 3);
  assert.equal(snapshot().tasks.total, 1, "the completed later mappers retired their real tasks");
  await nextTurn();
  assert.equal(source.pulls(), 3, "retired unread results still occupy window credits");
  first.resolve();
  assert.deepEqual(await bounded(pending), { done: false, value: 0 });
  await nextTurn();
  assert.equal(source.pulls(), 4, "exactly one consumed result releases one credit");
  let closed = false;
  void handle.closed.then(() => { closed = true; });
  assert.equal(closed, false, "the first value arrives while input is still live");
  const values = [0];
  for (;;) {
    const result = await bounded(reader.read());
    if (result.done) break;
    values.push(result.value);
  }
  assert.deepEqual(values, [0, 10, 20, 30, 40, 50, 60, 70]);
  unwrap(await handle.closed);
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(source.readable.locked, false);
});

test("mapping retains exact payload identity and composes owned streaming stages", async t => {
  const { scope, snapshot } = await fixture(t);
  const payloads = [undefined, Object.freeze(ok("ordinary data")), Object.freeze({ key: 3 })];
  let index = 0;
  const source = new ReadableStream({ pull(controller) {
    if (index === payloads.length) controller.close();
    else controller.enqueue(payloads[index++]);
  } }, { highWaterMark: 0 });
  const first = unwrap(scope.mapTaskStream(source, value => value, { concurrency: 2 }));
  const second = unwrap(scope.mapTaskStream(first, value => value, { concurrency: 2 }));
  const actual = await bounded(collect(second.readable));
  for (let index = 0; index < payloads.length; index += 1) assert.strictEqual(actual[index], payloads[index]);
  unwrap(await first.closed);
  unwrap(await second.closed);
  assert.equal(snapshot().tasks.total, 0);
});

test("owner shutdown cancels a parked native read and joins the independent producer", async t => {
  const terminal = deferred(), cleanup = deferred(), cancelling = deferred();
  let nativeCancels = 0, producerCancels = 0, calls = 0;
  const { scope, snapshot } = await fixture(t, { beforeCleanup() { cleanup.resolve(); terminal.resolve(ok()); } });
  const readable = new ReadableStream({ pull() { return new Promise(() => {}); }, cancel() { nativeCancels += 1; } }, { highWaterMark: 0 });
  const handle = unwrap(scope.mapTaskStream({ readable, closed: terminal.promise, async cancel() {
    producerCancels += 1;
    cancelling.resolve();
    await cleanup.promise;
    terminal.resolve(ok());
    return ok();
  } }, value => { calls += 1; return value; }));
  const reader = handle.readable.getReader();
  const pending = observe(reader.read());
  await nextTurn();
  let drained = false;
  const closing = scope.closeAsync().then(receipt => { drained = true; return receipt; });
  await bounded(cancelling.promise);
  await nextTurn();
  assert.equal(nativeCancels, 1);
  assert.equal(producerCancels, 1);
  assert.equal(drained, false);
  cleanup.resolve();
  unwrap(await bounded(closing));
  const outcome = await handle.closed;
  assert.equal(outcome.outcome, "cancelled");
  assert.strictEqual((await bounded(pending)).error.outcome, outcome);
  assert.equal(calls, 0);
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(readable.locked, false);
});

test("early iterator exit aborts every mapper and waits for asynchronous finally blocks", async t => {
  const cleanup = deferred(), started = [], stopped = [];
  const { scope, snapshot } = await fixture(t, { beforeCleanup() { cleanup.resolve(); } });
  const source = numbers();
  const handle = unwrap(scope.mapTaskStream(source.readable, async (value, index, signal) => {
    started.push(index);
    if (index === 0) return value;
    try { await abortWait(signal); throw signal.reason; }
    finally { stopped.push(index); await cleanup.promise; }
  }, { concurrency: 3 }));
  const iterator = handle.readable.values();
  assert.deepEqual(await bounded(iterator.next()), { done: false, value: 0 });
  await nextTurn();
  assert.deepEqual(started, [0, 1, 2, 3]);
  let settled = false;
  const exiting = iterator.return().then(value => { settled = true; return value; });
  await nextTurn();
  assert.deepEqual(stopped, [1, 2, 3]);
  assert.equal(settled, false);
  assert.equal(snapshot().tasks.total, 3);
  assert.equal(source.cancellations(), 1);
  cleanup.resolve();
  await bounded(exiting);
  assert.equal((await handle.closed).outcome, "cancelled");
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(source.readable.locked, false);
});

test("mapper and independent producer failures survive sibling drain in the same closed receipt", async t => {
  const crash = deferred(), producerDone = deferred(), siblingDone = deferred();
  const producerFailure = failure("independent producer failed");
  const { scope, sdk, snapshot } = await fixture(t, { beforeCleanup() { crash.resolve(); producerDone.resolve(producerFailure); siblingDone.resolve(); } });
  const source = numbers();
  const called = [], aborted = [];
  const handle = unwrap(scope.mapTaskStream({ readable: source.readable, closed: producerDone.promise,
    cancel() { producerDone.resolve(producerFailure); return Promise.resolve(ok()); },
  }, async (value, index, signal) => {
    called.push(index);
    if (index === 0) { await crash.promise; throw new Error("application panic"); }
    try { await abortWait(signal); throw signal.reason; }
    finally { aborted.push(index); await siblingDone.promise; }
  }, { concurrency: 3 }));
  const read = observe(handle.readable.getReader().read());
  await nextTurn();
  crash.resolve();
  await nextTurn();
  assert.deepEqual(called, [0, 1, 2]);
  assert.deepEqual(aborted, [1, 2]);
  let published = false;
  void handle.closed.then(() => { published = true; });
  await nextTurn();
  assert.equal(published, false, "failure does not bypass asynchronous sibling cleanup");
  siblingDone.resolve();
  const outcome = await bounded(handle.closed), result = await bounded(read);
  assert.equal(outcome.outcome, "panicked");
  assert.equal(outcome.message, "Browser operation threw or rejected.");
  assert.ok(outcome.failures.includes(producerFailure), "exact independent producer failure is retained");
  assert.ok(outcome.failures.some(value => value.outcome === "panicked"));
  assert.equal(Object.isFrozen(outcome.failures), true);
  assert.ok(result.error instanceof sdk.BrowserTaskStreamError);
  assert.strictEqual(result.error.outcome, outcome);
  assert.equal(snapshot().tasks.total, 0);
});

test("readable EOF waits for producer receipt and later producer failure errors the output", async t => {
  const terminal = deferred(), producerFailure = failure("failure after readable EOF");
  const { scope } = await fixture(t, { beforeCleanup() { terminal.resolve(producerFailure); } });
  const source = numbers(1);
  let cancels = 0;
  const handle = unwrap(scope.mapTaskStream({ readable: source.readable, closed: terminal.promise,
    cancel() { cancels += 1; return Promise.resolve(ok()); },
  }, value => value));
  const reader = handle.readable.getReader();
  assert.deepEqual(await bounded(reader.read()), { done: false, value: 0 });
  const ending = observe(reader.read());
  let settled = false;
  void handle.closed.then(() => { settled = true; });
  await nextTurn();
  assert.equal(settled, false);
  terminal.resolve(producerFailure);
  const completion = await bounded(handle.closed);
  assert.equal(completion.outcome, "err");
  assert.strictEqual(completion.failure, producerFailure.failure);
  assert.strictEqual((await bounded(ending)).error.outcome, completion);
  assert.equal(cancels, 1);
});

test("cancellation after readable EOF still interrupts an independent producer join", async t => {
  const terminal = deferred(), stopped = deferred();
  const { scope } = await fixture(t, { beforeCleanup() { terminal.resolve(ok()); } });
  const source = numbers(0);
  const handle = unwrap(scope.mapTaskStream({ readable: source.readable, closed: terminal.promise,
    cancel() { stopped.resolve(); terminal.resolve(ok()); return Promise.resolve(ok()); },
  }, value => value));
  const waiting = observe(handle.readable.getReader().read());
  await nextTurn();
  unwrap(await bounded(handle.cancel()));
  await stopped.promise;
  assert.equal((await handle.closed).outcome, "cancelled");
  assert.ok((await bounded(waiting)).error);
});

test("ABI publication refusal keeps the mapper owner and window until explicit retry", async t => {
  let refuse = true, calls = 0;
  const refused = failure("injected task publication refusal");
  const { scope, snapshot } = await fixture(t, {
    joinInterceptor() { return refuse ? refused : undefined; }, beforeCleanup() { refuse = false; },
  });
  const source = numbers(20);
  const handle = unwrap(scope.mapTaskStream(source.readable, value => { calls += 1; return value; }, { concurrency: 2 }));
  const pending = observe(handle.readable.getReader().read());
  const completion = await bounded(handle.closed);
  assert.equal(completion.outcome, "err");
  assert.ok(completion.failures.includes(refused));
  assert.ok(snapshot().tasks.total > 0, "a rejected ledger receipt never releases ownership");
  assert.ok(source.pulls() <= 2, "refused publication never recycles a window credit");
  assert.strictEqual((await bounded(pending)).error.outcome, completion);
  const before = calls;
  refuse = false;
  unwrap(await bounded(handle.cancel()));
  assert.equal(calls, before, "retirement retry must not run a mapper again");
  assert.equal(snapshot().tasks.total, 0);
  assert.strictEqual(await handle.closed, completion, "first publication remains immutable");
});

test("source error is not mistaken for a second failure of native cancellation", async t => {
  const { scope } = await fixture(t);
  let controller, cancelled = 0;
  const readable = new ReadableStream({ start(value) { controller = value; }, cancel() { cancelled += 1; } }, { highWaterMark: 0 });
  const handle = unwrap(scope.mapTaskStream(readable, value => value));
  const pending = observe(handle.readable.getReader().read());
  controller.error(undefined);
  const completion = await bounded(handle.closed);
  assert.equal(completion.outcome, "err");
  assert.equal(completion.failures.length, 1);
  assert.equal(cancelled, 0, "native cancel of an errored source does not execute its hook");
  assert.strictEqual((await bounded(pending)).error.outcome, completion);
  unwrap(await bounded(handle.cancel()));
});

test("producer cleanup refusal returns promptly while closed stays pending for explicit retry", async t => {
  const terminal = deferred(), nativeCleanup = deferred();
  let refuse = true, cancellations = 0, calls = 0;
  const refused = failure("producer cleanup needs another attempt");
  const { scope } = await fixture(t, { beforeCleanup() { refuse = false; terminal.resolve(ok()); nativeCleanup.resolve(); } });
  const readable = new ReadableStream({ cancel() { return nativeCleanup.promise; } }, { highWaterMark: 0 });
  const handle = unwrap(scope.mapTaskStream({ readable, closed: terminal.promise, cancel() {
    cancellations += 1;
    if (refuse) return Promise.resolve(refused);
    nativeCleanup.resolve();
    terminal.resolve(ok());
    return Promise.resolve(ok());
  } }, value => { calls += 1; return value; }));
  const reader = handle.readable.getReader(), reading = observe(reader.read());
  await nextTurn();
  let published = false;
  void handle.closed.then(() => { published = true; });
  assert.strictEqual(await bounded(handle.cancel()), refused);
  assert.equal(published, false, "refused cleanup does not fabricate a producer terminal receipt");
  assert.equal(readable.locked, true, "unconfirmed producer ownership remains retained");
  assert.equal(cancellations, 1);
  refuse = false;
  unwrap(await bounded(handle.cancel()));
  const outcome = await bounded(handle.closed);
  assert.equal(outcome.outcome, "cancelled");
  assert.ok(outcome.failures.includes(refused));
  assert.strictEqual((await bounded(reading)).error.outcome, outcome);
  assert.equal(cancellations, 2);
  assert.equal(calls, 0);
  assert.equal(readable.locked, false);
});

test("published producer cleanup refusal is immutable across a successful retry", async t => {
  let refuse = true, cancels = 0, calls = 0;
  const refused = failure("producer retirement refused");
  const { scope, snapshot } = await fixture(t, { beforeCleanup() { refuse = false; } });
  const source = numbers();
  const handle = unwrap(scope.mapTaskStream({ readable: source.readable, closed: Promise.resolve(ok()), cancel() {
    cancels += 1;
    return Promise.resolve(refuse ? refused : ok());
  } }, async (value, index, signal) => { calls += 1; await abortWait(signal); throw signal.reason; }, { concurrency: 2 }));
  const reading = observe(handle.readable.getReader().read());
  await nextTurn();
  assert.strictEqual(await bounded(handle.cancel()), refused);
  const completion = await bounded(handle.closed);
  assert.equal(completion.outcome, "cancelled");
  assert.ok(completion.failures.includes(refused));
  assert.strictEqual((await bounded(reading)).error.outcome, completion);
  const before = calls;
  refuse = false;
  unwrap(await bounded(handle.cancel()));
  assert.equal(cancels, 2);
  assert.equal(calls, before);
  assert.strictEqual(await handle.closed, completion);
  assert.equal(snapshot().tasks.total, 0);
});

test("repeated producer refusals retain bounded diagnostics and the first owner cancellation", async t => {
  const terminal = deferred(), nativeCleanup = deferred();
  let refuse = true, attempts = 0, firstRefusal;
  const { scope, sdk } = await fixture(t, { beforeCleanup() { refuse = false; terminal.resolve(ok()); nativeCleanup.resolve(); } });
  const readable = new ReadableStream({ cancel() { return nativeCleanup.promise; } }, { highWaterMark: 0 });
  const handle = unwrap(scope.mapTaskStream({ readable, closed: terminal.promise, cancel() {
    attempts += 1;
    if (refuse) {
      const refusal = failure(`producer cleanup refused attempt ${attempts}`);
      firstRefusal ??= refusal;
      return Promise.resolve(refusal);
    }
    nativeCleanup.resolve();
    terminal.resolve(ok());
    return Promise.resolve(ok());
  } }, value => value, { concurrency: 1 }));
  const reader = handle.readable.getReader(), reading = reader.read();
  await nextTurn();
  const first = await bounded(observe(reader.cancel()));
  assert.ok(first.error instanceof sdk.BrowserTaskStreamError);
  const firstSnapshot = first.error.outcome;
  assert.equal(firstSnapshot.failures.length, 2);
  assert.equal(firstSnapshot.cancellation.kind, "task_stream_consumer_cancel");
  const firstCancellation = firstSnapshot.failures.find(value => value.outcome === "cancelled");
  let published = false;
  void handle.closed.then(() => { published = true; });
  for (let index = 0; index < 128; index += 1) {
    const receipt = await bounded(handle.cancel());
    assert.equal(receipt.outcome, "err");
    assert.equal(published, false, "refusal retries cannot publish independent producer completion");
    assert.equal(readable.locked, true);
  }
  assert.equal(firstSnapshot.failures.length, 2, "an earlier cancellation-attempt snapshot remains immutable");
  refuse = false;
  unwrap(await bounded(handle.cancel()));
  const completion = await bounded(handle.closed);
  assert.equal(attempts, 130);
  assert.equal(completion.failures.length, 2, "retained diagnostics are bounded across fresh per-attempt receipts");
  assert.strictEqual(completion.failures[0], firstCancellation);
  assert.strictEqual(completion.failures[1], firstRefusal);
  assert.strictEqual(completion.cancellation, firstSnapshot.cancellation);
  assert.equal(completion.cancellation.kind, "task_stream_consumer_cancel", "later task_stream_cancel retries preserve the first cause");
  assert.equal((await bounded(reading)).done, true);
  assert.equal(readable.locked, false);
});

test("early consumer exit surfaces a failed native adapter even when producer cleanup succeeds", async t => {
  const { scope, sdk } = await fixture(t);
  const source = numbers(Infinity, { cancel() { return Promise.reject(new Error("native cleanup failed")); } });
  const handle = unwrap(scope.mapTaskStream({ readable: source.readable, closed: Promise.resolve(ok()), cancel() { return Promise.resolve(ok()); } }, value => value));
  const iterator = handle.readable.values();
  assert.deepEqual(await bounded(iterator.next()), { done: false, value: 0 });
  const result = await bounded(observe(iterator.return()));
  assert.ok(result.error instanceof sdk.BrowserTaskStreamError);
  const completion = await handle.closed;
  assert.strictEqual(result.error.outcome, completion);
  assert.ok(completion.failures.some(value => value.outcome === "err" && /native source cancellation/.test(value.failure.message)));
  unwrap(await bounded(handle.cancel()));
});

test("partial task admission failure cancels accepted work and joins its cleanup", async t => {
  const cleanup = deferred();
  let spawns = 0;
  const refused = failure("third mapper admission refused");
  const { scope, snapshot } = await fixture(t, {
    spawnInterceptor() { spawns += 1; return spawns === 3 ? refused : undefined; },
    beforeCleanup() { cleanup.resolve(); },
  });
  const source = numbers(), started = [], aborted = [];
  const handle = unwrap(scope.mapTaskStream(source.readable, async (value, index, signal) => {
    started.push(index);
    try { await abortWait(signal); throw signal.reason; }
    finally { aborted.push(index); await cleanup.promise; }
  }, { concurrency: 4 }));
  const reading = observe(handle.readable.getReader().read());
  await nextTurn();
  assert.equal(spawns, 3);
  assert.deepEqual(started, [0, 1]);
  assert.deepEqual(aborted, [0, 1]);
  assert.equal(snapshot().tasks.total, 2);
  cleanup.resolve();
  const completion = await bounded(handle.closed);
  assert.equal(completion.outcome, "err");
  assert.strictEqual(completion.failure, refused.failure);
  assert.strictEqual((await bounded(reading)).error.outcome, completion);
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(source.pulls(), 3);
});

test("maxInputs admits only the limit and distinguishes exact EOF from overflow", async t => {
  const { scope, snapshot } = await fixture(t);
  for (const count of [3, 4]) {
    const source = numbers(count), calls = [];
    const handle = unwrap(scope.mapTaskStream(source.readable, (value, index) => { calls.push(index); return value; },
      { concurrency: 1, maxInputs: 3 }));
    const result = await bounded(observe(collect(handle.readable)));
    assert.deepEqual(calls, [0, 1, 2]);
    assert.equal(source.pulls(), count);
    const outcome = await handle.closed;
    if (count === 3) { assert.deepEqual(result.value, [0, 1, 2]); unwrap(outcome); }
    else { assert.equal(outcome.outcome, "err"); assert.match(outcome.failure.message, /maxInputs/); assert.strictEqual(result.error.outcome, outcome); }
  }
  assert.equal(snapshot().tasks.total, 0);
});

test("ready streaming work yields after 64 admissions and cancellation disposes its timer", async t => {
  const pending = new Set();
  const timers = {
    setTimeout(callback) { const timer = { callback }; pending.add(timer); return timer; },
    clearTimeout(timer) { pending.delete(timer); },
  };
  const { scope, snapshot } = await fixture(t, { timers });
  const source = numbers();
  const handle = unwrap(scope.mapTaskStream(source.readable, value => value, { concurrency: 4 }));
  const consuming = observe(collect(handle.readable));
  await nextTurn();
  assert.equal(source.pulls(), 64);
  assert.equal(pending.size, 1);
  unwrap(await bounded(handle.cancel()));
  assert.equal(pending.size, 0);
  assert.equal(source.pulls(), 64);
  assert.equal((await handle.closed).outcome, "cancelled");
  assert.ok((await bounded(consuming)).error);
  assert.equal(snapshot().tasks.total, 0);
});

test("reentrant owner shutdown from source pull fences mapper admission", async t => {
  const { scope, snapshot } = await fixture(t);
  let closing, calls = 0, cancellations = 0;
  const readable = new ReadableStream({
    pull(controller) { closing = scope.closeAsync(); controller.enqueue(7); },
    cancel() { cancellations += 1; },
  }, { highWaterMark: 0 });
  const handle = unwrap(scope.mapTaskStream(readable, value => { calls += 1; return value; }));
  const pending = observe(handle.readable.getReader().read());
  const completion = await bounded(handle.closed);
  unwrap(await bounded(closing));
  assert.equal(completion.outcome, "cancelled");
  assert.strictEqual((await bounded(pending)).error.outcome, completion);
  assert.equal(calls, 0);
  assert.equal(cancellations, 1);
  assert.equal(snapshot().tasks.total, 0);
});

test("reentrant owner shutdown during ABI admission still joins the new task", async t => {
  let owner, closing, calls = 0, spawns = 0;
  const { scope, snapshot } = await fixture(t, { spawnInterceptor() {
    spawns += 1;
    if (owner) { closing = owner.closeAsync(); owner = null; }
  } });
  owner = scope;
  const source = numbers();
  const handle = unwrap(scope.mapTaskStream(source.readable, value => { calls += 1; return value; }));
  const reading = observe(handle.readable.getReader().read());
  const completion = await bounded(handle.closed);
  unwrap(await bounded(closing));
  assert.equal(completion.outcome, "cancelled");
  assert.strictEqual((await bounded(reading)).error.outcome, completion);
  assert.equal(calls, 0);
  assert.equal(spawns, 1);
  assert.equal(snapshot().tasks.total, 0);
});
