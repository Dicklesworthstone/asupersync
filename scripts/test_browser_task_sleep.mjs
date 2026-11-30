/**
 * Region-owned sleep over the actual SDK, checked-in JS/WASM ownership ledger,
 * native Node AbortSignals, and native or explicitly controlled host timers.
 * This is not browser-engine execution or a Rust rebuild.
 * node --max-old-space-size=384 --unhandled-rejections=strict --experimental-vm-modules --test --test-concurrency=1 scripts/test_browser_task_sleep.mjs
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
const inputs = new Map();
const hashes = {};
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
  scenario_id: "browser-task-sleep-packaged-wasm",
  evidence_scope: "actual SDK, checked-in JS/WASM ownership ledger, native signals and timer boundaries",
  no_claim: ["browser-engine execution", "Rust rebuild", "Rust executor dispatch"],
  source_sha256: hashes,
}));

async function loadSdk({ closeInterceptor, joinInterceptor, spawnInterceptor, cancelInterceptor,
  timers = { setTimeout, clearTimeout }, globals = {} } = {}) {
  const context = createContext({
    console, AbortController, AbortSignal, ArrayBuffer, DataView, Uint8Array, URL,
    EventTarget, MessageEvent, WebSocket, TextEncoder, TextDecoder,
    ReadableStream, WritableStream, WebAssembly, Response, Request, structuredClone,
    queueMicrotask, setTimeout: timers.setTimeout, clearTimeout: timers.clearTimeout,
    window: {}, document: {}, isSecureContext: true,
    closeInterceptor, joinInterceptor, spawnInterceptor, cancelInterceptor, ...globals,
  });
  const modules = new Map();
  for (const [name, path, typescript] of files) {
    const source = inputs.get(path);
    modules.set(name, new SourceTextModule(
      typescript ? stripTypeScriptTypes(source, { mode: "transform" }) : source,
      { context, identifier: fileURLToPath(new URL(`../${path}`, import.meta.url)) },
    ));
  }
  // Only the explicitly selected refusal is injected. Successful ABI task
  // admission, cancellation, publication and owner close use the real ledger.
  modules.set("@asupersync/browser-core", new SourceTextModule(`
    export * from "core-live";
    export { default } from "core-live";
    import {
      scopeClose as realScopeClose, taskJoin as realTaskJoin,
      taskSpawn as realTaskSpawn, taskCancel as realTaskCancel,
    } from "core-live";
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
    export function scopeClose(handle, version) {
      const refused = globalThis.closeInterceptor?.(handle, version);
      return refused === undefined ? realScopeClose(handle, version) : refused;
    }
  `, { context, identifier: "task-sleep-refusal-boundary" }));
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

function unwrap(outcome) {
  assert.equal(outcome.outcome, "ok");
  return outcome.value;
}
function failure(outcome, code = "internal_failure") {
  assert.equal(outcome.outcome, "err");
  assert.equal(outcome.failure.code, code);
  return outcome;
}
function cancelled(outcome, kind) {
  assert.equal(outcome.outcome, "cancelled");
  if (kind !== undefined) assert.equal(outcome.cancellation.kind, kind);
  return outcome;
}
const nextTurn = () => new Promise(resolve => setImmediate(resolve));
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("task sleep operation did not settle")), 2000);
    })]);
  } finally { clearTimeout(timer); }
}
async function fixture(t, options = {}) {
  const { beforeCleanup = () => {}, runtimeAlreadyClosed = () => false, ...loadOptions } = options;
  const loaded = await loadSdk(loadOptions);
  const runtime = unwrap(await loaded.sdk.createBrowserRuntime({ eagerInit: false }));
  t.after(async () => {
    beforeCleanup();
    if (!runtimeAlreadyClosed()) unwrap(await bounded(runtime.closeAsync()));
  });
  return { ...loaded, runtime, scope: unwrap(runtime.enterScope("task-sleep-test")) };
}
function controlledTimers() {
  const scheduled = [];
  const cleared = [];
  const pending = new Set();
  return {
    scheduled, cleared, pending,
    setTimeout(callback, delay) {
      const handle = { callback, delay };
      scheduled.push(handle);
      pending.add(handle);
      return handle;
    },
    clearTimeout(handle) { cleared.push(handle); pending.delete(handle); },
    fire(handle = pending.values().next().value) {
      assert.ok(pending.has(handle), "host expiry must follow actual timer registration");
      pending.delete(handle);
      handle.callback();
    },
  };
}
function captureSignalHooks(create, hooks) {
  const descriptors = new Map();
  try {
    for (const name of ["addEventListener", "removeEventListener"]) {
      if (!hooks[name]) continue;
      const descriptor = Object.getOwnPropertyDescriptor(EventTarget.prototype, name);
      descriptors.set(name, descriptor);
      const native = descriptor.value;
      Object.defineProperty(EventTarget.prototype, name, {
        ...descriptor,
        value(type, listener, options) {
          return hooks[name](this, type, listener, options, native);
        },
      });
    }
    return create();
  } finally {
    // Only the newly created sleep retains these captured boundaries. Other
    // tests and unrelated native signal users immediately regain the original.
    for (const [name, descriptor] of descriptors) {
      Object.defineProperty(EventTarget.prototype, name, descriptor);
    }
  }
}

test("sleepTask validates duration, options and native signals before task admission", async t => {
  const timers = controlledTimers();
  let admitted = 0;
  const { scope, snapshot } = await fixture(t, {
    timers, spawnInterceptor() { admitted += 1; return undefined; },
  });
  for (const duration of [-1, 0.1, NaN, Infinity, 2_147_483_648, "1", null, undefined]) {
    failure(scope.sleepTask(duration), "compatibility_rejected");
  }
  for (const options of [{ label: 1 }, { signal: {} }, null,
    { get signal() { throw new Error("invalid signal getter"); } }]) {
    failure(scope.sleepTask(1, options), "compatibility_rejected");
  }
  const modified = new AbortController().signal;
  Object.defineProperty(modified, "aborted", { value: false });
  failure(scope.sleepTask(1, { signal: modified }), "compatibility_rejected");
  assert.equal(admitted, 0);
  assert.equal(timers.scheduled.length, 0);
  assert.equal(snapshot().tasks.total, 0);
});

for (const missing of ["setTimeout", "clearTimeout"]) {
  test(`sleepTask requires a complete timer pair even at zero duration: ${missing}`, async t => {
    let admissions = 0;
    const { scope, snapshot } = await fixture(t, {
      globals: { [missing]: undefined },
      spawnInterceptor() { admissions += 1; return undefined; },
    });
    for (const duration of [0, 1]) {
      failure(scope.sleepTask(duration), "capability_denied");
    }
    assert.equal(admissions, 0);
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("sleepTask completes successfully only after its owned timer fires", async t => {
  const timers = controlledTimers();
  const { scope, snapshot } = await fixture(t, { timers });
  for (const duration of [0, 1, 2_147_483_647]) {
    const handle = unwrap(scope.sleepTask(duration));
    let settled = false;
    handle.completed.then(() => { settled = true; });
    await nextTurn();
    assert.equal(settled, false);
    assert.equal(snapshot().tasks.total, 1);
    assert.equal(timers.pending.size, 1);
    const timer = timers.scheduled.at(-1);
    assert.equal(timer.delay, duration);
    timers.fire(timer);
    const result = await bounded(handle.completed);
    assert.strictEqual(unwrap(result), undefined);
    assert.equal(snapshot().tasks.total, 0);
    assert.equal(timers.pending.size, 0);
    timer.callback();
    unwrap(await bounded(handle.cancel()));
    assert.strictEqual(await handle.completed, result);
  }
});

test("sleepTask zero duration yields to a real host timer instead of only microtasks", async t => {
  const { scope, snapshot } = await fixture(t);
  let hostTurn = false;
  const earlier = setTimeout(() => { hostTurn = true; }, 0);
  t.after(() => clearTimeout(earlier));
  const handle = unwrap(scope.sleepTask(0));
  unwrap(await bounded(handle.completed));
  assert.equal(hostTurn, true, "zero sleep must allow previously queued native host timers to run");
  assert.equal(snapshot().tasks.total, 0);
});

test("sleepTask rejects inline host expiry and clears the returned timer handle", async t => {
  const timers = controlledTimers();
  const { scope, snapshot } = await fixture(t, { timers: {
    setTimeout(callback, delay) {
      const handle = timers.setTimeout(callback, delay);
      timers.fire(handle);
      return handle;
    },
    clearTimeout: timers.clearTimeout,
  } });
  for (const duration of [0, 10]) {
    const handle = unwrap(scope.sleepTask(duration));
    const terminal = await bounded(handle.completed);
    failure(terminal, "compatibility_rejected");
    assert.equal(timers.pending.size, 0);
    assert.equal(timers.cleared.length, timers.scheduled.length);
    assert.equal(snapshot().tasks.total, 0);
    timers.scheduled.at(-1).callback();
    assert.strictEqual(await handle.completed, terminal);
  }
});

for (const owner of ["manual", "scope", "runtime"]) {
  test(`sleepTask ${owner} cancellation before body entry clears its timer and joins retirement`, async t => {
    const timers = controlledTimers();
    let runtimeClosed = false;
    const { scope, runtime, snapshot } = await fixture(t, {
      timers, runtimeAlreadyClosed: () => runtimeClosed,
    });
    const child = unwrap(scope.enterScope("sleep-child"));
    const handle = unwrap(child.sleepTask(100_000));
    const closing = owner === "manual" ? handle.cancel()
      : (owner === "scope" ? scope : runtime).closeAsync();
    const result = await bounded(handle.completed);
    cancelled(result, owner === "manual" ? "operation_cancel" : owner + "_close");
    unwrap(await bounded(closing));
    runtimeClosed = owner === "runtime";
    assert.equal(timers.pending.size, 0);
    assert.equal(snapshot().tasks.total, 0);
    for (const timer of timers.scheduled) timer.callback();
    assert.strictEqual(await handle.completed, result);
  });
}

test("sleepTask a preaborted borrowed signal admits then cancels without scheduling a timer", async t => {
  const timers = controlledTimers();
  let admissions = 0;
  const { scope, snapshot } = await fixture(t, {
    timers, spawnInterceptor() { admissions += 1; return undefined; },
  });
  const controller = new AbortController();
  controller.abort();
  const handle = unwrap(scope.sleepTask(10, { signal: controller.signal }));
  cancelled(await bounded(handle.completed), "sleep_signal");
  assert.equal(admissions, 1);
  assert.equal(timers.scheduled.length, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("sleepTask borrowed signal cancellation survives caller propagation hooks without inspecting reason", async t => {
  const timers = controlledTimers();
  const { scope, snapshot } = await fixture(t, { timers });
  const controller = new AbortController();
  controller.signal.addEventListener("abort", event => event.stopImmediatePropagation(), { once: true });
  let inspected = 0;
  const reason = Object.defineProperties({}, Object.fromEntries(
    ["name", "message", "outcome", "then", "toJSON", "toString"].map(name => [name, {
      get() { inspected += 1; throw new Error("abort reason must stay opaque"); },
    }]),
  ));
  const handle = unwrap(scope.sleepTask(100, { signal: controller.signal }));
  await nextTurn();
  controller.abort(reason);
  cancelled(await bounded(handle.completed), "sleep_signal");
  assert.equal(inspected, 0);
  assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("sleepTask signal-first and fired-but-unsettled cancellation preserve their first cause", async t => {
  const timers = controlledTimers();
  const { scope, snapshot } = await fixture(t, { timers });
  for (const timerFirst of [false, true]) {
    const controller = new AbortController();
    const handle = unwrap(scope.sleepTask(10, { signal: controller.signal }));
    await nextTurn();
    const timer = timers.scheduled.at(-1);
    if (timerFirst) timers.fire(timer);
    controller.abort();
    if (!timerFirst) timer.callback();
    const result = await bounded(handle.completed);
    cancelled(result, "sleep_signal");
    unwrap(await bounded(handle.cancel()));
    timer.callback();
    assert.strictEqual(await handle.completed, result);
    assert.equal(timers.pending.size, 0);
    assert.equal(snapshot().tasks.total, 0);
  }
});

test("sleepTask published success survives later borrowed abort, cancellation and stale callbacks", async t => {
  const timers = controlledTimers();
  const { scope, snapshot } = await fixture(t, { timers });
  const controller = new AbortController();
  const handle = unwrap(scope.sleepTask(1, { signal: controller.signal }));
  await nextTurn();
  const timer = timers.scheduled[0];
  timers.fire(timer);
  const success = await bounded(handle.completed);
  unwrap(success);
  controller.abort();
  unwrap(await bounded(handle.cancel()));
  timer.callback();
  assert.strictEqual(await handle.completed, success);
  assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
});

for (const owner of ["scope", "runtime"]) {
  test(`sleepTask owns a timer handle returned after reentrant ${owner} close`, async t => {
    const timers = controlledTimers();
    let scope, runtime, snapshot, closing;
    let runtimeClosed = false;
    const loaded = await fixture(t, {
      runtimeAlreadyClosed: () => runtimeClosed,
      timers: {
        setTimeout(callback, delay) {
          assert.equal(snapshot().tasks.total, 1, "host scheduling must follow actual task admission");
          const handle = timers.setTimeout(callback, delay);
          closing = (owner === "scope" ? scope : runtime).closeAsync();
          return handle;
        },
        clearTimeout: timers.clearTimeout,
      },
    });
    ({ scope, runtime, snapshot } = loaded);
    const handle = unwrap(scope.sleepTask(25));
    cancelled(await bounded(handle.completed), owner + "_close");
    assert.ok(closing, "the host installation must actually reenter close");
    unwrap(await bounded(closing));
    runtimeClosed = owner === "runtime";
    assert.equal(timers.scheduled.length, 1);
    assert.equal(timers.pending.size, 0);
    assert.equal(timers.cleared.length, 1);
    timers.scheduled[0].callback();
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("sleepTask scheduling failures do not inspect arbitrary thrown values or strand a task", async t => {
  let inspected = 0;
  const thrown = Object.defineProperties({}, Object.fromEntries(
    ["name", "message", "outcome", "then", "toString"].map(name => [name, {
      get() { inspected += 1; throw new Error("unknown exception inspected"); },
    }]),
  ));
  const { scope, snapshot } = await fixture(t, { timers: {
    setTimeout() { throw thrown; }, clearTimeout() { assert.fail("no timer handle was returned"); },
  } });
  const handle = unwrap(scope.sleepTask(10));
  failure(await bounded(handle.completed));
  assert.equal(inspected, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("sleepTask treats timer handles as opaque even when they have throwing hooks", async t => {
  let callback, inspected = 0, clears = 0;
  const token = Object.defineProperties({}, Object.fromEntries(
    ["then", "outcome", "toString", "toJSON"].map(name => [name, {
      get() { inspected += 1; throw new Error("timer handle inspected"); },
    }]),
  ));
  const { scope, snapshot } = await fixture(t, { timers: {
    setTimeout(fire) { callback = fire; return token; },
    clearTimeout(handle) { assert.strictEqual(handle, token); clears += 1; },
  } });
  const handle = unwrap(scope.sleepTask(100));
  unwrap(await bounded(handle.cancel()));
  cancelled(await bounded(handle.completed), "operation_cancel");
  callback();
  assert.equal(clears, 1);
  assert.equal(inspected, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("sleepTask refused timer cleanup retains ownership for retry without rearming", async t => {
  const timers = controlledTimers();
  let refusing = true, attempts = 0;
  const { scope, snapshot } = await fixture(t, {
    beforeCleanup() { refusing = false; },
    timers: {
      setTimeout: timers.setTimeout,
      clearTimeout(handle) {
        attempts += 1;
        if (refusing) throw new Error("timer cleanup refused");
        timers.clearTimeout(handle);
      },
    },
  });
  const handle = unwrap(scope.sleepTask(100));
  failure(await bounded(handle.cancel()));
  const firstTerminal = await bounded(handle.completed);
  assert.notEqual(firstTerminal.outcome, "ok");
  assert.equal(snapshot().tasks.total, 1);
  assert.equal(timers.pending.size, 1);
  failure(await bounded(scope.closeAsync()));
  const firstAttempts = attempts;
  refusing = false;
  unwrap(await bounded(handle.cancel()));
  assert.ok(attempts > firstAttempts);
  assert.equal(timers.scheduled.length, 1);
  assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
  assert.strictEqual(await handle.completed, firstTerminal);
  unwrap(await bounded(scope.closeAsync()));
});

test("sleepTask removes a partially installed signal listener when registration throws", async t => {
  const timers = controlledTimers();
  let registrations = 0, removals = 0, inspected = 0;
  const active = new Set();
  const thrown = Object.defineProperty({}, "message", {
    get() { inspected += 1; throw new Error("listener exception inspected"); },
  });
  const { scope, snapshot } = await fixture(t, { timers });
  const controller = new AbortController();
  const handle = unwrap(captureSignalHooks(
    () => scope.sleepTask(100, { signal: controller.signal }),
    {
      addEventListener(target, type, listener, options, native) {
        Reflect.apply(native, target, [type, listener, options]);
        if (type === "abort") {
          registrations += 1;
          active.add(listener);
          assert.equal(snapshot().tasks.total, 1);
          throw thrown;
        }
      },
      removeEventListener(target, type, listener, options, native) {
        Reflect.apply(native, target, [type, listener, options]);
        if (type === "abort") { removals += 1; active.delete(listener); }
      },
    },
  ));
  failure(await bounded(handle.completed));
  controller.abort();
  assert.equal(registrations, 1);
  assert.equal(removals, 1);
  assert.equal(active.size, 0);
  assert.equal(inspected, 0);
  assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("sleepTask owns borrowed listener installation before it reenters scope close", async t => {
  const timers = controlledTimers();
  const { scope, snapshot } = await fixture(t, { timers });
  let closing, registrations = 0, removals = 0;
  const controller = new AbortController();
  const handle = unwrap(captureSignalHooks(
    () => scope.sleepTask(100, { signal: controller.signal }),
    {
      addEventListener(target, type, listener, options, native) {
        Reflect.apply(native, target, [type, listener, options]);
        if (type === "abort") {
          registrations += 1;
          assert.equal(snapshot().tasks.total, 1);
          closing = scope.closeAsync();
        }
      },
      removeEventListener(target, type, listener, options, native) {
        Reflect.apply(native, target, [type, listener, options]);
        if (type === "abort") removals += 1;
      },
    },
  ));
  cancelled(await bounded(handle.completed), "scope_close");
  assert.ok(closing);
  unwrap(await bounded(closing));
  assert.equal(registrations, 1);
  assert.equal(removals, 1);
  assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
  controller.abort();
});

test("sleepTask refused listener cleanup retains the task until explicit cleanup retry", async t => {
  const timers = controlledTimers();
  let refusing = true, removals = 0;
  const { scope, snapshot } = await fixture(t, {
    timers, beforeCleanup() { refusing = false; },
  });
  const controller = new AbortController();
  const handle = unwrap(captureSignalHooks(
    () => scope.sleepTask(100, { signal: controller.signal }),
    {
      removeEventListener(target, type, listener, options, native) {
        if (type === "abort") {
          removals += 1;
          if (refusing) throw new Error("signal removal refused");
        }
        Reflect.apply(native, target, [type, listener, options]);
      },
    },
  ));
  failure(await bounded(handle.cancel()));
  const firstTerminal = await bounded(handle.completed);
  assert.notEqual(firstTerminal.outcome, "ok");
  assert.equal(snapshot().tasks.total, 1);
  assert.equal(timers.pending.size, 0);
  failure(await bounded(scope.closeAsync()));
  const refusedRemovals = removals;
  refusing = false;
  unwrap(await bounded(handle.cancel()));
  assert.ok(removals > refusedRemovals);
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(timers.scheduled.length, 1);
  assert.strictEqual(await handle.completed, firstTerminal);
  controller.abort();
  unwrap(await bounded(scope.closeAsync()));
});

test("sleepTask attempts timer and listener cleanup independently and retains either refusal", async t => {
  const timers = controlledTimers();
  let timerRefuses = true, listenerRefuses = true;
  let timerAttempts = 0, listenerAttempts = 0;
  const activeListeners = new Set();
  const { scope, snapshot } = await fixture(t, {
    beforeCleanup() { timerRefuses = false; listenerRefuses = false; },
    timers: {
      setTimeout: timers.setTimeout,
      clearTimeout(handle) {
        timerAttempts += 1;
        if (timerRefuses) throw new Error("timer still retained");
        timers.clearTimeout(handle);
      },
    },
  });
  const controller = new AbortController();
  const handle = unwrap(captureSignalHooks(
    () => scope.sleepTask(100, { signal: controller.signal }),
    {
      addEventListener(target, type, listener, options, native) {
        Reflect.apply(native, target, [type, listener, options]);
        if (type === "abort") activeListeners.add(listener);
      },
      removeEventListener(target, type, listener, options, native) {
        if (type === "abort") {
          listenerAttempts += 1;
          if (listenerRefuses) throw new Error("listener still retained");
        }
        Reflect.apply(native, target, [type, listener, options]);
        activeListeners.delete(listener);
      },
    },
  ));
  failure(await bounded(handle.cancel()));
  const firstTerminal = await bounded(handle.completed);
  assert.ok(timerAttempts > 0 && listenerAttempts > 0,
    "one refused cleanup must not prevent attempting the independent resource");
  assert.equal(timers.pending.size, 1);
  assert.equal(activeListeners.size, 1);
  assert.equal(snapshot().tasks.total, 1);

  timerRefuses = false;
  const firstListenerAttempts = listenerAttempts;
  failure(await bounded(handle.cancel()));
  assert.equal(timers.pending.size, 0);
  assert.equal(activeListeners.size, 1);
  assert.ok(listenerAttempts > firstListenerAttempts);
  assert.equal(snapshot().tasks.total, 1, "clearing only the timer cannot certify full cleanup");

  listenerRefuses = false;
  const finishedTimerAttempts = timerAttempts;
  unwrap(await bounded(handle.cancel()));
  assert.equal(timerAttempts, finishedTimerAttempts, "a released timer must not be cleared again");
  assert.equal(activeListeners.size, 0);
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(timers.scheduled.length, 1);
  assert.strictEqual(await handle.completed, firstTerminal);
});

for (const boundary of ["cancel", "join"]) {
  test(`sleepTask refused ABI ${boundary} is retryable without rerunning its timer`, async t => {
    const timers = controlledTimers();
    let refusing = true;
    const refusal = Object.freeze({ outcome: "err", failure: Object.freeze({
      code: "internal_failure", recoverability: "transient", message: "sleep publication refused",
    }) });
    const { scope, snapshot } = await fixture(t, {
      timers, beforeCleanup() { refusing = false; },
      cancelInterceptor() { return boundary === "cancel" && refusing ? refusal : undefined; },
      joinInterceptor() { return boundary === "join" && refusing ? refusal : undefined; },
    });
    const handle = unwrap(scope.sleepTask(50));
    if (boundary === "cancel") failure(await bounded(handle.cancel()));
    else {
      await nextTurn();
      timers.fire();
    }
    const firstTerminal = await bounded(handle.completed);
    failure(firstTerminal);
    assert.equal(snapshot().tasks.total, 1);
    assert.equal(timers.pending.size, 0);
    refusing = false;
    unwrap(await bounded(handle.cancel()));
    assert.equal(snapshot().tasks.total, 0);
    assert.equal(timers.scheduled.length, 1);
    assert.strictEqual(await handle.completed, firstTerminal);
  });
}

test("sleepTask refuses task admission before registering host timers or signal listeners", async t => {
  const timers = controlledTimers();
  const refusal = Object.freeze({ outcome: "err", failure: Object.freeze({
    code: "capability_denied", recoverability: "transient", message: "sleep admission refused",
  }) });
  let refusing = true;
  const { scope, snapshot } = await fixture(t, {
    timers, spawnInterceptor() { return refusing ? refusal : undefined; },
    beforeCleanup() { refusing = false; },
  });
  const controller = new AbortController();
  assert.strictEqual(scope.sleepTask(1, { signal: controller.signal }), refusal);
  controller.abort();
  assert.equal(timers.scheduled.length, 0);
  assert.equal(snapshot().tasks.total, 0);
  refusing = false;
  const handle = unwrap(scope.sleepTask(1));
  await nextTurn();
  timers.fire();
  unwrap(await bounded(handle.completed));
  assert.equal(snapshot().tasks.total, 0);
});

test("sleepTask composes with bounded map producers and a draining task channel", async t => {
  const { scope, snapshot } = await fixture(t);
  const inputs = Array.from({ length: 12 }, (_, index) => Object.freeze({ index, marker: Symbol(index) }));
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const consumer = unwrap(scope.runTask(async signal => {
    const received = [];
    for (;;) {
      const next = unwrap(await channel.receive({ signal }));
      if (next.done) return received;
      received.push(next.value);
    }
  }));
  const producers = unwrap(scope.mapTasks(inputs, async (value, _index, signal) => {
    const sleep = unwrap(scope.sleepTask(0, { signal }));
    unwrap(await sleep.completed);
    unwrap(await channel.send(value, { signal }));
    return value;
  }, { concurrency: 3 }));
  const mapped = unwrap(await bounded(producers.completed));
  assert.equal(mapped.length, inputs.length);
  for (let index = 0; index < inputs.length; index += 1) {
    assert.strictEqual(mapped[index], inputs[index]);
  }
  unwrap(channel.closeSender());
  unwrap(await bounded(channel.completed));
  const received = unwrap(await bounded(consumer.completed));
  assert.equal(received.length, inputs.length);
  const sorted = Array.from(received).sort((left, right) => left.index - right.index);
  for (let index = 0; index < inputs.length; index += 1) {
    assert.strictEqual(sorted[index], inputs[index]);
  }
  assert.equal(snapshot().tasks.total, 0, "map workers, sleeps, consumer and channel must all retire");
});
