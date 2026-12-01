/**
 * Delayed speculative tasks over the actual SDK and checked-in JS/WASM ledger.
 * Native Node signals/timers, with explicit refusal injection at host/ABI edges.
 * node --unhandled-rejections=strict --experimental-vm-modules --test scripts/test_browser_task_hedge.mjs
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
  scenario_id: "browser-task-hedge-packaged-wasm",
  evidence_scope: "actual SDK, checked-in JS/WASM ownership ledger, Node signals and timers",
  no_claim: ["browser-engine execution", "Rust rebuild", "Rust executor dispatch"], source_sha256: hashes,
}));

async function loadSdk({ joinInterceptor, spawnInterceptor, cancelInterceptor,
  timers = { setTimeout, clearTimeout } } = {}) {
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
  `, { context, identifier: "task-hedge-explicit-refusal-boundary" }));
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

const refusal = message => Object.freeze({ outcome: "err", failure: Object.freeze({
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
const nextTurn = () => new Promise(resolve => setImmediate(resolve));
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("task hedge did not settle")), 2000);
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
  return { ...loaded, runtime, scope: unwrap(runtime.enterScope("task-hedge-tests")) };
}
function controlledTimers() {
  const scheduled = [], cleared = [], pending = new Set();
  return {
    scheduled, cleared, pending,
    setTimeout(callback, delay) {
      const handle = { callback, delay };
      scheduled.push(handle); pending.add(handle); return handle;
    },
    clearTimeout(handle) { cleared.push(handle); pending.delete(handle); },
    fire(handle = pending.values().next().value) {
      assert.ok(pending.has(handle), "expiry follows actual host registration");
      pending.delete(handle); handle.callback();
    },
  };
}
function abortWait(signal) {
  if (signal.aborted) return Promise.resolve();
  return new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
}

test("hedge validates both callbacks and bounded delay before any admission", async t => {
  const timers = controlledTimers(), labels = [];
  const { scope, snapshot } = await fixture(t, { timers, spawnInterceptor(request) { labels.push(request.label); } });
  for (const delay of [-1, 0.1, NaN, Infinity, 2_147_483_648, "1", null, undefined]) {
    assert.equal(scope.hedgeTask(delay, () => 1, () => 2).outcome, "err");
  }
  for (const [primary, backup] of [[null, () => 1], [() => 1, null]]) {
    assert.equal(scope.hedgeTask(10, primary, backup).outcome, "err");
  }
  for (const options of [{ label: 1 }, { get label() { throw new Error("options"); } }, null]) {
    assert.equal(scope.hedgeTask(10, () => 1, () => 2, options).outcome, "err");
  }
  assert.equal(labels.length, 0);
  assert.equal(timers.scheduled.length, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("fast primary cancels the owned delay without admitting backup", async t => {
  const timers = controlledTimers(), labels = [], value = { result: 42 };
  const { scope, snapshot } = await fixture(t, { timers, spawnInterceptor(request) { labels.push(request.label); } });
  let backup = 0;
  const handle = unwrap(scope.hedgeTask(2_147_483_647, () => value, () => { backup += 1; }));
  const terminal = await bounded(handle.completed), winner = unwrap(terminal);
  assert.equal(winner.index, 0); assert.strictEqual(winner.value, value);
  assert.deepEqual(labels, ["browser-task-hedge:0", "browser-task-hedge:delay"]);
  assert.equal(timers.scheduled[0].delay, 2_147_483_647);
  assert.equal(backup, 0); assert.equal(timers.pending.size, 0); assert.equal(snapshot().tasks.total, 0);
  timers.scheduled[0].callback();
  unwrap(await handle.cancel());
  await nextTurn();
  assert.equal(backup, 0); assert.strictEqual(await handle.completed, terminal);
});

test("backup admission follows timer retirement and winner waits for primary cleanup", async t => {
  const timers = controlledTimers(), cleanup = deferred(), entered = deferred(), aborted = deferred();
  let beforeBackup;
  const { scope, snapshot } = await fixture(t, {
    timers, beforeCleanup: () => cleanup.resolve(),
    spawnInterceptor(request) { if (request.label.endsWith(":1")) beforeBackup = snapshot().tasks.total; },
  });
  let backup = 0, delivered = false;
  const handle = unwrap(scope.hedgeTask(25, async signal => {
    entered.resolve(); await abortWait(signal); aborted.resolve(); await cleanup.promise; return "late primary";
  }, () => { backup += 1; return "backup"; }));
  handle.completed.then(() => { delivered = true; });
  await bounded(entered.promise);
  assert.equal(snapshot().tasks.total, 2); assert.equal(backup, 0);
  timers.fire();
  await bounded(aborted.promise);
  assert.equal(backup, 1); assert.equal(beforeBackup, 1);
  assert.equal(delivered, false); assert.equal(snapshot().tasks.total, 1);
  cleanup.resolve();
  const winner = unwrap(await bounded(handle.completed));
  assert.equal(winner.index, 1); assert.equal(winner.value, "backup");
  assert.equal(snapshot().tasks.total, 0); assert.equal(timers.pending.size, 0);
});

test("primary can win after backup entry and joins the backup's asynchronous finally", async t => {
  const timers = controlledTimers(), primary = deferred(), entered = deferred(), cleanup = deferred(), aborted = deferred();
  const { scope, snapshot } = await fixture(t, { timers, beforeCleanup: () => { primary.resolve(); cleanup.resolve(); } });
  let delivered = false;
  const handle = unwrap(scope.hedgeTask(5, () => primary.promise, async signal => {
    entered.resolve();
    try { await abortWait(signal); }
    finally { aborted.resolve(); await cleanup.promise; }
    return "late backup";
  }));
  handle.completed.then(() => { delivered = true; });
  timers.fire(); await bounded(entered.promise);
  primary.resolve("primary"); await bounded(aborted.promise);
  assert.equal(delivered, false); assert.equal(snapshot().tasks.total, 1);
  cleanup.resolve();
  const winner = unwrap(await bounded(handle.completed));
  assert.equal(winner.index, 0); assert.equal(winner.value, "primary");
  assert.equal(snapshot().tasks.total, 0);
});

test("zero hedge yields a real host turn before invoking backup", async t => {
  const { scope, snapshot } = await fixture(t);
  let hostTurn = false;
  const earlier = setTimeout(() => { hostTurn = true; }, 0);
  t.after(() => clearTimeout(earlier));
  const handle = unwrap(scope.hedgeTask(0, signal => abortWait(signal), () => {
    assert.equal(hostTurn, true); return "backup";
  }));
  const winner = unwrap(await bounded(handle.completed));
  assert.equal(winner.index, 1); assert.equal(winner.value, "backup");
  assert.equal(snapshot().tasks.total, 0);
});

test("first-terminal primary panic ends the hedge without starting a retry", async t => {
  const timers = controlledTimers();
  const { scope, snapshot } = await fixture(t, { timers });
  let backup = 0;
  const handle = unwrap(scope.hedgeTask(1, () => { throw new Error("primary failed"); }, () => { backup += 1; }));
  assert.equal((await bounded(handle.completed)).outcome, "panicked");
  timers.scheduled[0].callback(); await nextTurn();
  assert.equal(backup, 0); assert.equal(timers.pending.size, 0); assert.equal(snapshot().tasks.total, 0);
});

test("backup panic cancels and joins the already-running primary", async t => {
  const timers = controlledTimers(), entered = deferred();
  const { scope, snapshot } = await fixture(t, { timers });
  let aborted = false;
  const handle = unwrap(scope.hedgeTask(1, async signal => {
    entered.resolve(); await abortWait(signal); aborted = true;
  }, () => { throw new Error("backup failed"); }));
  await bounded(entered.promise); timers.fire();
  assert.equal((await bounded(handle.completed)).outcome, "panicked");
  assert.equal(aborted, true); assert.equal(snapshot().tasks.total, 0);
});

test("a genuine losing cleanup panic cannot become hedge success", async t => {
  const timers = controlledTimers(), entered = deferred();
  const { scope, snapshot } = await fixture(t, { timers });
  const handle = unwrap(scope.hedgeTask(1, async signal => {
    entered.resolve(); await abortWait(signal); throw new Error("cleanup panic");
  }, () => "selected backup"));
  await bounded(entered.promise); timers.fire();
  assert.equal((await bounded(handle.completed)).outcome, "panicked");
  assert.equal(snapshot().tasks.total, 0);
});

for (const owner of ["manual", "scope", "runtime"]) {
  test(`${owner} cancellation before callback entry revokes the delay and prevents backup admission`, async t => {
    const timers = controlledTimers(); let closed = false, calls = 0;
    const { scope, runtime, snapshot } = await fixture(t, { timers, runtimeAlreadyClosed: () => closed });
    const handle = unwrap(scope.hedgeTask(10, () => { calls += 1; }, () => { calls += 1; }));
    const closing = owner === "manual" ? handle.cancel() : (owner === "scope" ? scope : runtime).closeAsync();
    const outcome = await bounded(handle.completed);
    assert.equal(outcome.outcome, "cancelled");
    assert.equal(outcome.cancellation.kind, owner === "manual" ? "task_hedge_cancel" : owner + "_close");
    unwrap(await bounded(closing)); closed = owner === "runtime";
    for (const timer of timers.scheduled) timer.callback();
    await nextTurn();
    assert.equal(calls, 0); assert.equal(timers.pending.size, 0); assert.equal(snapshot().tasks.total, 0);
  });
}

test("cancellation during primary work waits for cleanup and never admits backup", async t => {
  const timers = controlledTimers(), entered = deferred(), cleanup = deferred(), aborted = deferred();
  const { scope, snapshot } = await fixture(t, { timers, beforeCleanup: () => cleanup.resolve() });
  let backup = 0, delivered = false;
  const handle = unwrap(scope.hedgeTask(100, async signal => {
    entered.resolve(); await abortWait(signal); aborted.resolve(); await cleanup.promise;
  }, () => { backup += 1; }));
  handle.completed.then(() => { delivered = true; });
  await bounded(entered.promise);
  const cancel = handle.cancel(); await bounded(aborted.promise);
  for (const timer of timers.scheduled) timer.callback();
  await nextTurn(); assert.equal(delivered, false); assert.equal(backup, 0);
  cleanup.resolve(); unwrap(await bounded(cancel));
  assert.equal((await bounded(handle.completed)).outcome, "cancelled");
  assert.equal(snapshot().tasks.total, 0);
});

test("delay admission refusal drains the primary before it enters user code", async t => {
  const timers = controlledTimers(); let calls = 0, admissions = 0;
  const { scope, snapshot } = await fixture(t, { timers, spawnInterceptor() {
    if (++admissions === 2) return refusal("delay admission refused");
  } });
  const handle = unwrap(scope.hedgeTask(10, () => { calls += 1; }, () => { calls += 1; }));
  assert.equal((await bounded(handle.completed)).outcome, "err");
  assert.equal(calls, 0); assert.equal(timers.scheduled.length, 0); assert.equal(snapshot().tasks.total, 0);
});

test("backup admission refusal drains the live primary without invoking backup", async t => {
  const timers = controlledTimers(), entered = deferred(); let backup = 0, aborted = false;
  const { scope, snapshot } = await fixture(t, { timers, spawnInterceptor(request) {
    if (request.label.endsWith(":1")) return refusal("backup admission refused");
  } });
  const handle = unwrap(scope.hedgeTask(10, async signal => {
    entered.resolve(); await abortWait(signal); aborted = true;
  }, () => { backup += 1; }));
  await bounded(entered.promise); timers.fire();
  assert.equal((await bounded(handle.completed)).outcome, "err");
  assert.equal(backup, 0); assert.equal(aborted, true); assert.equal(snapshot().tasks.total, 0);
});

for (const missing of ["setTimeout", "clearTimeout"]) {
  test(`missing ${missing} fails the hedge and retires prior admission`, async t => {
    const timers = controlledTimers(); timers[missing] = undefined;
    const { scope, snapshot } = await fixture(t, { timers });
    let calls = 0;
    const handle = unwrap(scope.hedgeTask(0, () => { calls += 1; }, () => { calls += 1; }));
    assert.equal((await bounded(handle.completed)).outcome, "err");
    assert.equal(calls, 0); assert.equal(snapshot().tasks.total, 0);
  });
}

for (const mode of ["inline", "throw"]) {
  test(`${mode} timer registration never launches backup and drains the primary`, async t => {
    const timers = controlledTimers(); let backup = 0;
    const { scope, snapshot } = await fixture(t, { timers: {
      setTimeout(callback, delay) {
        if (mode === "throw") throw new Error("scheduling refused");
        const handle = timers.setTimeout(callback, delay); timers.fire(handle); return handle;
      }, clearTimeout: timers.clearTimeout,
    } });
    const handle = unwrap(scope.hedgeTask(10, signal => abortWait(signal), () => { backup += 1; }));
    assert.equal((await bounded(handle.completed)).outcome, "err");
    assert.equal(backup, 0); assert.equal(snapshot().tasks.total, 0); assert.equal(timers.pending.size, 0);
  });
}

test("refused timer clear retains ownership for explicit retry without invoking backup", async t => {
  const timers = controlledTimers(); let blocked = true, primary = 0, backup = 0;
  const { scope, snapshot } = await fixture(t, {
    timers: { setTimeout: timers.setTimeout, clearTimeout(handle) {
      if (blocked) throw new Error("clear refused"); timers.clearTimeout(handle);
    } }, beforeCleanup: () => { blocked = false; },
  });
  const handle = unwrap(scope.hedgeTask(100, () => { primary += 1; return "winner"; }, () => { backup += 1; }));
  const first = await bounded(handle.completed);
  assert.equal(first.outcome, "err"); assert.equal(snapshot().tasks.total, 1);
  assert.equal((await bounded(handle.cancel())).outcome, "err");
  timers.scheduled[0].callback(); await nextTurn(); assert.equal(backup, 0);
  blocked = false; unwrap(await bounded(handle.cancel()));
  assert.equal(primary, 1); assert.equal(backup, 0); assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0); assert.strictEqual(await handle.completed, first);
});

test("delay publication refusal prevents backup admission and remains retryable", async t => {
  const timers = controlledTimers(), entered = deferred(); let blocked = true, backup = 0;
  const { scope, snapshot } = await fixture(t, {
    timers, beforeCleanup: () => { blocked = false; },
    joinInterceptor(_handle, outcome) {
      if (blocked && outcome.outcome === "ok" && outcome.value === undefined) return refusal("delay publication refused");
    },
  });
  const handle = unwrap(scope.hedgeTask(1, async signal => {
    entered.resolve(); await abortWait(signal); return "late primary";
  }, () => { backup += 1; }));
  await bounded(entered.promise); timers.fire();
  const first = await bounded(handle.completed);
  assert.equal(first.outcome, "err"); assert.equal(backup, 0); assert.equal(snapshot().tasks.total, 1);
  blocked = false; unwrap(await bounded(handle.cancel()));
  assert.equal(snapshot().tasks.total, 0); assert.equal(backup, 0); assert.strictEqual(await handle.completed, first);
});

test("winner publication refusal cannot launch a replacement attempt or rerun work", async t => {
  const timers = controlledTimers(); let blocked = true, calls = 0, backup = 0;
  const { scope, snapshot } = await fixture(t, {
    timers, beforeCleanup: () => { blocked = false; },
    joinInterceptor(_handle, outcome) {
      // JS values remain in the SDK; successful task publication crosses the
      // ABI as unit. The unexpired delay only publishes cancellation here.
      if (blocked && outcome.outcome === "ok") return refusal("winner publication refused");
    },
  });
  const handle = unwrap(scope.hedgeTask(100, () => { calls += 1; return "selected"; }, () => { backup += 1; }));
  const first = await bounded(handle.completed);
  assert.equal(first.outcome, "err"); assert.equal(snapshot().tasks.total, 1); assert.equal(timers.pending.size, 0);
  blocked = false; unwrap(await bounded(handle.cancel()));
  assert.equal(snapshot().tasks.total, 0); assert.equal(calls, 1); assert.equal(backup, 0);
  assert.strictEqual(await handle.completed, first);
});

test("reentrant scope close owns the timer handle returned after cancellation", async t => {
  const timers = controlledTimers(); let scope, closing, calls = 0;
  const fixtureResult = await fixture(t, { timers: {
    setTimeout(callback, delay) {
      const timer = timers.setTimeout(callback, delay);
      closing = scope.closeAsync();
      return timer;
    }, clearTimeout: timers.clearTimeout,
  } });
  scope = fixtureResult.scope;
  const handle = unwrap(scope.hedgeTask(10, () => { calls += 1; }, () => { calls += 1; }));
  const first = await bounded(handle.completed);
  assert.equal(first.outcome, "cancelled"); assert.equal(first.cancellation.kind, "scope_close");
  unwrap(await bounded(closing));
  assert.equal(timers.pending.size, 0); assert.equal(fixtureResult.snapshot().tasks.total, 0);
  for (const timer of timers.scheduled) timer.callback();
  await nextTurn(); assert.equal(calls, 0);
});
