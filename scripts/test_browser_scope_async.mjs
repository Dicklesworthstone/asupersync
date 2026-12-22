/**
 * Async scope brackets over the actual SDK, checked-in WASM ownership ledger,
 * and Node's native Web Streams and AbortController. This is not browser-engine execution or a
 * Rust rebuild. Refusal cases intercept a single named ABI operation.
 * node --unhandled-rejections=strict --experimental-vm-modules --test scripts/test_browser_scope_async.mjs
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { setFlagsFromString } from "node:v8";
import { createContext, SourceTextModule, runInContext, runInNewContext } from "node:vm";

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
  scenario_id: "browser-async-scope-packaged-wasm",
  evidence_scope: "actual SDK, checked-in JS/WASM ownership ledger, native Node Web Streams",
  no_claim: ["browser-engine execution", "Rust rebuild", "Rust executor dispatch"],
  source_sha256: hashes,
}));

async function loadSdk(closeInterceptor, joinInterceptor, spawnInterceptor, cancelInterceptor,
  timers = { setTimeout, clearTimeout }) {
  const context = createContext({
    console, AbortController, AbortSignal, ArrayBuffer, DataView, Uint8Array, URL,
    EventTarget, MessageEvent, WebSocket, TextEncoder, TextDecoder,
    ReadableStream, WritableStream, WebAssembly, Response, Request, structuredClone,
    queueMicrotask, setTimeout: timers.setTimeout, clearTimeout: timers.clearTimeout,
    window: {}, document: {}, isSecureContext: true,
    closeInterceptor, joinInterceptor, spawnInterceptor, cancelInterceptor,
  });
  const modules = new Map();
  for (const [name, path, typescript] of files) {
    const source = inputs.get(path);
    modules.set(name, new SourceTextModule(
      typescript ? stripTypeScriptTypes(source, { mode: "transform" }) : source,
      { context, identifier: fileURLToPath(new URL(`../${path}`, import.meta.url)) },
    ));
  }
  // Every operation except an explicitly injected refusal still reaches
  // the packaged ABI. Successful closes are never fabricated by this harness.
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
      const intercepted = globalThis.closeInterceptor?.(handle, version);
      return intercepted === undefined ? realScopeClose(handle, version) : intercepted;
    }
  `, { context, identifier: "scope-and-task-refusal-boundary" }));
  modules.set("@asupersync/browser-core/webtransport-streams", modules.get("./webtransport-streams.js"));
  const entry = modules.get("sdk");
  await entry.link((specifier) => {
    assert.ok(modules.has(specifier), `unexpected module import ${specifier}`);
    return modules.get(specifier);
  });
  await entry.evaluate();
  context.sdk = entry.namespace;
  context.wasmBytes = wasmBytes;
  await runInContext("sdk.init({ module_or_path: wasmBytes })", context);
  const raw = modules.get("./asupersync.js").namespace;
  // Already loaded, so this only returns the instance the SDK runs on.
  const { memory } = await raw.default();
  return { sdk: entry.namespace, memory, snapshot: () => JSON.parse(raw.browser_operator_snapshot()) };
}

const ok = value => ({ outcome: "ok", value });
function unwrap(outcome) {
  assert.equal(outcome.outcome, "ok", JSON.stringify(outcome));
  return outcome.value;
}
function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}
const observe = promise => promise.then(
  value => ({ kind: "returned", value }), error => ({ kind: "threw", error }),
);
const nextTurn = () => new Promise(resolve => setImmediate(resolve));
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("async scope operation did not settle")), 2000);
    })]);
  } finally { clearTimeout(timer); }
}
async function fixture(t, {
  closeInterceptor, joinInterceptor, spawnInterceptor, cancelInterceptor,
  timers,
  beforeCleanup = () => {}, runtimeAlreadyClosed = () => false,
} = {}) {
  const loaded = await loadSdk(closeInterceptor, joinInterceptor, spawnInterceptor, cancelInterceptor, timers);
  const runtime = unwrap(await loaded.sdk.createBrowserRuntime({ eagerInit: false }));
  t.after(async () => {
    beforeCleanup();
    if (!runtimeAlreadyClosed()) unwrap(await bounded(runtime.closeAsync()));
  });
  return { ...loaded, runtime };
}
function quietPipe(scope) {
  const cancelled = deferred();
  const aborted = deferred();
  let cancellations = 0;
  let aborts = 0;
  const readable = new ReadableStream({
    cancel() { cancellations += 1; cancelled.resolve(); },
  }, { highWaterMark: 0 });
  const writable = new WritableStream({
    abort() { aborts += 1; aborted.resolve(); },
  });
  const handle = unwrap(scope.pipeTo(readable, writable));
  return {
    handle, readable, writable, cancelled, aborted,
    counts: () => ({ cancellations, aborts }),
  };
}

function controlledTaskTimers() {
  const scheduled = [], cleared = [], pending = new Set();
  return {
    scheduled, cleared, pending,
    setTimeout(callback, delay) {
      const handle = { callback, delay };
      scheduled.push(handle);
      pending.add(handle);
      return handle;
    },
    clearTimeout(handle) { cleared.push(handle); pending.delete(handle); },
    fire(handle = scheduled[0]) {
      assert.ok(pending.has(handle), "the deadline must actually be armed before it fires");
      pending.delete(handle);
      handle.callback();
    },
  };
}

test("refused child admission never invokes the body or closes an existing owner", async (t) => {
  let bodyCalls = 0;
  let closeCalls = 0;
  const { runtime, snapshot } = await fixture(t, {
    closeInterceptor() { closeCalls += 1; return undefined; },
  });
  const parent = unwrap(runtime.enterScope("admission-refusal-parent"));
  const existing = quietPipe(parent);
  for (const owner of [runtime, parent]) {
    const result = await bounded(owner.withScopeAsync(() => {
      bodyCalls += 1;
      return ok("must not run");
    }, { consumerVersion: { major: 65_535, minor: 0 } }));
    assert.equal(result.outcome, "err");
    assert.equal(result.failure.code, "compatibility_rejected");
  }
  assert.equal(bodyCalls, 0);
  assert.equal(closeCalls, 0, "admission refusal has no child cleanup target");
  assert.equal(snapshot().tasks.total, 1);
  assert.deepEqual(existing.counts(), { cancellations: 0, aborts: 0 });
  assert.equal(existing.readable.locked, true);
  assert.equal(existing.writable.locked, true);
  unwrap(await bounded(parent.closeAsync()));
  assert.equal(snapshot().tasks.total, 0);
});

test("withScopeAsync returns the exact callback Outcome after releasing its child", async (t) => {
  const { runtime, snapshot } = await fixture(t);
  const parent = unwrap(runtime.enterScope("parent"));
  const outcomes = [
    Object.freeze(ok({ marker: "body value" })),
    Object.freeze({ outcome: "err", failure: { code: "internal_failure", recoverability: "transient", message: "body error" } }),
    Object.freeze({ outcome: "cancelled", cancellation: {
      kind: "user", phase: "completed", origin_region: "body", origin_task: null,
      timestamp_nanos: 0, message: "body cancelled", truncated: false,
    } }),
    Object.freeze({ outcome: "panicked", message: "body panic outcome" }),
  ];
  for (const owner of [runtime, parent]) {
    for (const expected of outcomes) {
      let child;
      const actual = await bounded(owner.withScopeAsync(scope => {
        child = scope;
        return expected;
      }, { label: "exact-body-outcome" }));
      assert.strictEqual(actual, expected, "successful cleanup must preserve Outcome identity");
      assert.equal(child.close().outcome, "err", "the child's real ABI owner is already released");
      assert.equal(snapshot().tasks.total, 0);
    }
  }
  unwrap(await parent.closeAsync());
});

test("withScopeAsync rethrows exact synchronous values and rejected undefined after cleanup", async (t) => {
  const { runtime } = await fixture(t);
  let rendered = 0;
  const hostile = Object.freeze({ toString() { rendered += 1; throw new Error("must not render"); } });
  for (const { body, expected } of [
    { body: () => { throw hostile; }, expected: hostile },
    { body: () => Promise.reject(undefined), expected: undefined },
  ]) {
    let child;
    const result = await bounded(observe(runtime.withScopeAsync(scope => {
      child = scope;
      return body();
    })));
    assert.equal(result.kind, "threw");
    assert.strictEqual(result.error, expected);
    assert.equal(child.close().outcome, "err", "exception cleanup released the child before rejection");
  }
  const undefinedResult = await bounded(observe(runtime.withScopeAsync(() => { throw undefined; })));
  assert.equal(undefinedResult.kind, "threw");
  assert.strictEqual(undefinedResult.error, undefined);
  assert.equal(rendered, 0, "scope cleanup must never render a callback's thrown value");
});

for (const method of ["close", "closeAsync"]) {
  test(`a callback's successful ${method} preserves its exact result or exception`, async (t) => {
    let closeCalls = 0;
    const { runtime } = await fixture(t, {
      closeInterceptor() { closeCalls += 1; return undefined; },
    });
    const expected = Object.freeze({ outcome: "err", failure: {
      code: "internal_failure", recoverability: "transient", message: "original body outcome",
    } });
    const thrown = Object.freeze({ marker: "original body exception" });
    for (const bodyThrows of [false, true]) {
      const before = closeCalls;
      const result = await bounded(observe(runtime.withScopeAsync(async scope => {
        unwrap(await scope[method]());
        if (bodyThrows) throw thrown;
        return expected;
      })));
      assert.equal(result.kind, bodyThrows ? "threw" : "returned");
      assert.strictEqual(bodyThrows ? result.error : result.value, bodyThrows ? thrown : expected);
      assert.equal(closeCalls, before + 1, "a confirmed successful close must not be repeated");
    }
  });
}

for (const ancestorKind of ["scope", "runtime"]) {
  test(`a completed ancestor ${ancestorKind} close preserves a paused callback's completion`, async (t) => {
    const entered = deferred();
    const resume = deferred();
    let runtimeClosed = false;
    let closeCalls = 0;
    const { runtime } = await fixture(t, {
      beforeCleanup() { resume.resolve(); },
      runtimeAlreadyClosed: () => runtimeClosed,
      closeInterceptor() { closeCalls += 1; return undefined; },
    });
    const owner = ancestorKind === "runtime" ? runtime : unwrap(runtime.enterScope("ancestor"));
    const expected = Object.freeze(ok("paused body result"));
    const thrown = Object.freeze({ marker: "paused body exception" });
    const bracket = observe(owner.withScopeAsync(async () => {
      entered.resolve();
      await resume.promise;
      if (ancestorKind === "runtime") throw thrown;
      return expected;
    }));
    await bounded(entered.promise);
    unwrap(await bounded(owner.closeAsync()));
    runtimeClosed = ancestorKind === "runtime";
    const closesBeforeResume = closeCalls;
    resume.resolve();
    const result = await bounded(bracket);
    assert.equal(result.kind, ancestorKind === "runtime" ? "threw" : "returned");
    assert.strictEqual(ancestorKind === "runtime" ? result.error : result.value,
      ancestorKind === "runtime" ? thrown : expected);
    assert.equal(closeCalls, closesBeforeResume, "ancestor release is positive evidence that its child already closed");
  });
}

test("invalid_handle without successful SDK cleanup remains an exact visible refusal", async (t) => {
  const refusal = Object.freeze({ outcome: "err", failure: Object.freeze({
    code: "invalid_handle", recoverability: "permanent", message: "unconfirmed invalid handle",
  }) });
  let refuse = true;
  const { sdk, runtime } = await fixture(t, {
    closeInterceptor() {
      if (refuse) { refuse = false; return refusal; }
      return undefined;
    },
  });
  const expected = Object.freeze(ok("body succeeded"));
  const result = await bounded(observe(runtime.withScopeAsync(() => expected)));
  assert.equal(result.kind, "threw");
  assert.ok(result.error instanceof sdk.BrowserScopeCleanupError);
  assert.strictEqual(result.error.cleanupOutcome, refusal);
  assert.equal(result.error.bodyCompletion.kind, "returned");
  assert.strictEqual(result.error.bodyCompletion.outcome, expected);
  unwrap(await bounded(result.error.scope.closeAsync()));
});

for (const bodyThrows of [false, true]) {
  test(`withScopeAsync waits for native writes and asynchronous abort before ${bodyThrows ? "rethrowing" : "returning"}`, { timeout: 5000 }, async (t) => {
    const writing = deferred();
    const writeGate = deferred();
    const aborting = deferred();
    const abortGate = deferred();
    const { runtime, snapshot } = await fixture(t, {
      beforeCleanup() { writeGate.resolve(); abortGate.resolve(); },
    });
    const expected = Object.freeze(ok("body-finished"));
    const thrown = Object.freeze({ kind: "body-threw" });
    let readable;
    let writable;
    let pipe;
    let sourceCancelled = 0;
    let sent = false;
    let settled = false;
    const bracket = observe(runtime.withScopeAsync(async scope => {
      readable = new ReadableStream({
        pull(controller) {
          if (!sent) { sent = true; controller.enqueue(new Uint8Array([3, 1, 4])); }
        },
        cancel() { sourceCancelled += 1; },
      }, { highWaterMark: 0 });
      writable = new WritableStream({
        write(chunk) {
          assert.deepEqual([...chunk], [3, 1, 4]);
          writing.resolve();
          return writeGate.promise;
        },
        abort() { aborting.resolve(); return abortGate.promise; },
      });
      pipe = unwrap(scope.pipeTo(readable, writable));
      await writing.promise;
      if (bodyThrows) throw thrown;
      return expected;
    }));
    void bracket.then(() => { settled = true; });
    await bounded(writing.promise);
    await nextTurn();
    assert.equal(settled, false, "body completion cannot outrun the outstanding native write");
    assert.equal(readable.locked, true);
    assert.equal(writable.locked, true);
    assert.equal(snapshot().tasks.total, 1, "pending native write remains owned by the WASM ledger");
    writeGate.resolve();
    await bounded(aborting.promise);
    await nextTurn();
    assert.equal(settled, false, "body completion cannot outrun asynchronous sink cleanup");
    assert.equal(snapshot().tasks.total, 1);
    abortGate.resolve();
    const result = await bounded(bracket);
    if (bodyThrows) {
      assert.equal(result.kind, "threw");
      assert.strictEqual(result.error, thrown);
    } else {
      assert.equal(result.kind, "returned");
      assert.strictEqual(result.value, expected);
    }
    assert.equal((await bounded(pipe.closed)).outcome, "cancelled");
    assert.equal(sourceCancelled, 1);
    assert.equal(readable.locked, false);
    assert.equal(writable.locked, false);
    assert.equal(snapshot().tasks.total, 0);
    assert.equal(snapshot().tasks.cleanup_pending, 0);
  });
}

test("nested async scopes drain descendants while a sibling pipe remains owned", async (t) => {
  const { runtime, snapshot } = await fixture(t);
  const sibling = unwrap(runtime.enterScope("unrelated-sibling"));
  const siblingPipe = quietPipe(sibling);
  let childPipe;
  let nestedChild;
  const expected = Object.freeze(ok(73));
  const actual = await bounded(runtime.withScopeAsync(parent => parent.withScopeAsync(child => {
    nestedChild = child;
    childPipe = quietPipe(child);
    assert.equal(snapshot().tasks.total, 2);
    return expected;
  }, { label: "nested-child" }), { label: "nested-parent" }));
  assert.strictEqual(actual, expected);
  assert.equal(nestedChild.close().outcome, "err");
  assert.deepEqual(childPipe.counts(), { cancellations: 1, aborts: 1 });
  assert.equal(childPipe.readable.locked, false);
  assert.equal(childPipe.writable.locked, false);
  assert.deepEqual(siblingPipe.counts(), { cancellations: 0, aborts: 0 });
  assert.equal(siblingPipe.readable.locked, true);
  assert.equal(siblingPipe.writable.locked, true);
  assert.equal(snapshot().tasks.total, 1, "only the unrelated sibling pipe is still live");
  unwrap(await bounded(sibling.closeAsync()));
  assert.equal(snapshot().tasks.total, 0);
});

test("callback mutation cannot redirect the captured scope cleanup authority", async (t) => {
  const { sdk, runtime } = await fixture(t);
  const sibling = unwrap(runtime.enterScope("must-not-close"));
  let originalCore;
  let originalVersion;
  let forgedCloseCalls = 0;
  const requestedVersion = { ...sdk.abiVersion() };
  const expected = Object.freeze(ok("mutated callback view"));
  const actual = await bounded(runtime.withScopeAsync(scope => {
    originalCore = scope.core;
    originalVersion = { ...scope.consumerVersion };
    scope.core = sibling.core;
    scope.closeAsync = async () => { forgedCloseCalls += 1; return ok(undefined); };
    requestedVersion.major = 65_535;
    requestedVersion.minor = 65_535;
    return expected;
  }, { consumerVersion: requestedVersion }));
  assert.strictEqual(actual, expected);
  assert.equal(forgedCloseCalls, 0, "cleanup uses the captured trusted operation");
  const original = new sdk.RegionHandle(originalCore, originalVersion, runtime);
  assert.equal(original.close().outcome, "err", "original child was released");
  const liveChild = unwrap(sibling.enterScope("sibling-still-live"));
  unwrap(await liveChild.closeAsync());
  unwrap(await sibling.closeAsync());
});

test("native sink cleanup failure is visible and leaves an explicit retryable child", async (t) => {
  const { sdk, runtime, snapshot } = await fixture(t);
  const expected = Object.freeze(ok("body completed before cleanup"));
  let aborts = 0;
  const readable = new ReadableStream({}, { highWaterMark: 0 });
  const writable = new WritableStream({
    abort() { aborts += 1; throw new Error("native sink cannot confirm cleanup"); },
  });
  const result = await bounded(observe(runtime.withScopeAsync(scope => {
    unwrap(scope.pipeTo(readable, writable));
    return expected;
  })));
  assert.equal(result.kind, "threw");
  assert.ok(result.error instanceof sdk.BrowserScopeCleanupError);
  assert.equal(result.error.cleanupOutcome.outcome, "err");
  assert.equal(result.error.bodyCompletion.kind, "returned");
  assert.strictEqual(result.error.bodyCompletion.outcome, expected);
  assert.equal(aborts, 1);
  assert.equal(readable.locked, false);
  assert.equal(writable.locked, false);
  assert.equal(snapshot().tasks.total, 0, "native failure was published before owner refusal");
  unwrap(await bounded(result.error.scope.closeAsync()));
  assert.equal(aborts, 1, "explicit owner retry must not replay an already-settled native abort");
});

for (const completionKind of ["success", "failure", "threw"]) {
  test(`cleanup refusal preserves ${completionKind} and returns a retryable scope in a typed error`, async (t) => {
    const refusal = Object.freeze({
      outcome: "err", failure: Object.freeze({
        code: "internal_failure", recoverability: "transient", message: "injected owner-close refusal",
      }),
    });
    let refuse = true;
    let closes = 0;
    const { sdk, runtime } = await fixture(t, {
      closeInterceptor() {
        closes += 1;
        if (refuse) { refuse = false; return refusal; }
        return undefined;
      },
    });
    const bodyOutcome = Object.freeze(completionKind === "failure"
      ? { outcome: "err", failure: { code: "capability_denied", recoverability: "permanent", message: "body failure" } }
      : ok({ payload: "must remain inspectable, not serialized" }));
    const result = await bounded(observe(runtime.withScopeAsync(() => {
      if (completionKind === "threw") throw undefined;
      return bodyOutcome;
    })));
    assert.equal(result.kind, "threw", "cleanup failure must never look like body success");
    const error = result.error;
    assert.ok(error instanceof sdk.BrowserScopeCleanupError);
    assert.equal(error.code, "ASUPERSYNC_BROWSER_SCOPE_CLEANUP_FAILED");
    assert.strictEqual(error.cleanupOutcome, refusal);
    assert.ok(error.scope instanceof sdk.RegionHandle);
    if (completionKind === "threw") {
      assert.equal(error.bodyCompletion.kind, "threw");
      assert.strictEqual(error.bodyCompletion.error, undefined);
    } else {
      assert.equal(error.bodyCompletion.kind, "returned");
      assert.strictEqual(error.bodyCompletion.outcome, bodyOutcome);
    }
    for (const key of ["cleanupOutcome", "scope", "bodyCompletion"]) {
      const descriptor = Object.getOwnPropertyDescriptor(error, key);
      assert.equal(descriptor.enumerable, false, `${key} must not expose authority or body payloads in logs`);
      assert.equal(descriptor.writable, false, `${key} is a stable cleanup record`);
    }
    assert.equal(JSON.stringify(error).includes("owner_token"), false);
    assert.equal(JSON.stringify(error).includes("must remain inspectable"), false);
    assert.equal(closes, 1, "one refused attempt is not silently retried");
    unwrap(await bounded(error.scope.closeAsync()));
    assert.equal(closes, 2, "explicit retry reaches the actual ABI close");
    assert.equal(error.scope.close().outcome, "err", "retry released the retained real child");
  });
}

test("runTask admits once, preserves a realm-local value, and publishes thrown work", async t => {
  const { runtime, snapshot } = await fixture(t);
  const scope = unwrap(runtime.enterScope("application-operation"));
  let executions = 0;
  const value = Object.freeze({ marker: Symbol("cannot be serialized through the ABI") });
  const handle = unwrap(scope.runTask(() => { executions++; return value; }, { label: "example" }));
  assert.equal(executions, 0);
  assert.equal(snapshot().tasks.total, 1);
  const result = await bounded(handle.completed);
  assert.strictEqual(unwrap(result), value);
  assert.equal(executions, 1);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await bounded(handle.cancel()));

  let rendered = 0;
  const thrown = Object.freeze({ toString() { rendered++; throw new Error("never stringify"); } });
  for (const work of [() => { throw thrown; }, () => Promise.reject(thrown)]) {
    const failed = unwrap(scope.runTask(work));
    assert.equal((await bounded(failed.completed)).outcome, "panicked");
    assert.equal(snapshot().tasks.total, 0);
  }
  assert.equal(rendered, 0);
  unwrap(await scope.closeAsync());
});

test("runTask refuses incompatible admission and skips work cancelled before launch", async t => {
  const { runtime, snapshot } = await fixture(t);
  const scope = unwrap(runtime.enterScope("operation-admission"));
  let executions = 0;
  const run = () => ++executions;
  assert.equal(scope.runTask(run, { consumerVersion: { major: 65535, minor: 0 } }).outcome, "err");
  assert.equal(snapshot().tasks.total, 0);
  const handle = unwrap(scope.runTask(run));
  const first = handle.cancel(), second = handle.cancel();
  unwrap(await bounded(first));
  unwrap(await bounded(second));
  const result = await bounded(handle.completed);
  assert.equal(result.outcome, "cancelled");
  assert.equal(result.cancellation.kind, "operation_cancel");
  assert.equal(executions, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

for (const owner of ["scope", "runtime"]) {
  test(`runTask waits for the callback's asynchronous cleanup on ${owner} close`, async t => {
    const cleanup = deferred(), started = deferred(), sawAbort = deferred();
    let closedRuntime = false;
    const { runtime, snapshot } = await fixture(t, {
      beforeCleanup: () => cleanup.resolve(), runtimeAlreadyClosed: () => closedRuntime,
    });
    const scope = unwrap(runtime.enterScope("operation-owner"));
    const child = unwrap(scope.enterScope("operation-child"));
    let delivered;
    const handle = unwrap(child.runTask(async signal => {
      started.resolve();
      try {
        await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
        return "late result";
      } finally {
        sawAbort.resolve(signal);
        await cleanup.promise;
        delivered = true;
      }
    }));
    await bounded(started.promise);
    let closed = false;
    const closing = (owner === "runtime" ? runtime : scope).closeAsync()
      .then(result => { closed = true; return result; });
    assert.equal((await bounded(sawAbort.promise)).aborted, true);
    await nextTurn();
    assert.equal(closed, false);
    assert.equal(snapshot().tasks.total, 1, "callback is still running its finally block");
    assert.equal(child.runTask(() => assert.fail("close fence allowed launch")).outcome, "err");
    cleanup.resolve();
    const result = await bounded(handle.completed);
    assert.equal(result.outcome, "cancelled");
    assert.equal(result.cancellation.kind, owner === "scope" ? "scope_close" : "runtime_close");
    unwrap(await bounded(closing));
    closedRuntime = owner === "runtime";
    assert.equal(delivered, true);
    assert.equal(snapshot().tasks.total, 0);
  });
}


for (const owner of ["manual", "scope", "runtime"]) {
  test("runTask preserves a panic during asynchronous cleanup after " + owner + " cancellation", async t => {
    const started = deferred(), sawAbort = deferred(), cleanup = deferred();
    let closedRuntime = false, stopped = false, inspected = 0;
    const { runtime, snapshot } = await fixture(t, {
      beforeCleanup: () => cleanup.resolve(), runtimeAlreadyClosed: () => closedRuntime,
    });
    const scope = unwrap(runtime.enterScope("cancelled-operation-panic"));
    const child = unwrap(scope.enterScope("cancelled-operation-child"));
    const thrown = Object.freeze({
      get name() { inspected++; throw new Error("do not classify by exception name"); },
      get cause() { inspected++; throw new Error("do not inspect arbitrary causes"); },
      toString() { inspected++; throw new Error("do not stringify a callback failure"); },
    });
    const handle = unwrap(child.runTask(async signal => {
      started.resolve();
      try {
        await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      } finally {
        sawAbort.resolve();
        await cleanup.promise;
        throw thrown;
      }
    }));
    await bounded(started.promise);
    const stopping = (owner === "manual" ? handle.cancel()
      : (owner === "runtime" ? runtime : scope).closeAsync()).then(result => {
      stopped = true;
      if (owner === "runtime") closedRuntime = result.outcome === "ok";
      return result;
    });
    await bounded(sawAbort.promise);
    await nextTurn();
    assert.equal(stopped, false, "retirement must join the pending finally block");
    assert.equal(snapshot().tasks.total, 1, "the callback still owns its ledger entry");
    cleanup.resolve();
    const outcome = await bounded(handle.completed);
    assert.equal(outcome.outcome, "panicked");
    assert.equal(outcome.message, "Browser operation threw or rejected.");
    unwrap(await bounded(stopping));
    assert.equal(inspected, 0);
    assert.equal(snapshot().tasks.total, 0, "the panic must still retire the admitted task");
  });
}

for (const source of ["reason", "throwIfAborted"]) {
  test("runTask preserves cooperative cancellation from its native signal " + source, async t => {
    const started = deferred();
    const { runtime, snapshot } = await fixture(t);
    const scope = unwrap(runtime.enterScope("operation-signal-rejection"));
    const handle = unwrap(scope.runTask(async signal => {
      started.resolve(signal);
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      if (source === "reason") throw signal.reason;
      signal.throwIfAborted();
      assert.fail("the private signal must be aborted");
    }));
    const signal = await bounded(started.promise);
    unwrap(await bounded(handle.cancel()));
    const outcome = await bounded(handle.completed);
    assert.equal(signal.aborted, true);
    assert.equal(signal.reason.name, "AbortError", "native default abort semantics are retained");
    assert.equal(outcome.outcome, "cancelled");
    assert.equal(outcome.cancellation.kind, "operation_cancel");
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("runTask cannot disguise a cleanup panic with a shadowed signal reason", async t => {
  const started = deferred();
  let reasonReads = 0;
  const { runtime, snapshot } = await fixture(t);
  const scope = unwrap(runtime.enterScope("operation-forged-abort-reason"));
  const forged = Object.freeze({ name: "AbortError", message: "not the private signal reason" });
  const handle = unwrap(scope.runTask(async signal => {
    Object.defineProperty(signal, "reason", { get() { reasonReads++; return forged; } });
    started.resolve();
    await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    throw forged;
  }));
  await bounded(started.promise);
  unwrap(await bounded(handle.cancel()));
  assert.equal((await bounded(handle.completed)).outcome, "panicked");
  assert.equal(reasonReads, 0, "classification must use the captured native reason accessor");
  assert.equal(snapshot().tasks.total, 0);
});

test("runTask keeps typed Outcomes as values and cancellation dominates late returns", async t => {
  const { runtime, snapshot } = await fixture(t);
  const scope = unwrap(runtime.enterScope("operation-outcome-values"));
  const value = Object.freeze({ outcome: "panicked", message: "ordinary application data" });
  const ready = unwrap(scope.runTask(() => value));
  assert.strictEqual(unwrap(await bounded(ready.completed)), value);

  const started = deferred();
  const late = unwrap(scope.runTask(async signal => {
    started.resolve();
    await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    return value;
  }));
  await bounded(started.promise);
  unwrap(await bounded(late.cancel()));
  const outcome = await bounded(late.completed);
  assert.equal(outcome.outcome, "cancelled");
  assert.equal(outcome.cancellation.kind, "operation_cancel");
  assert.equal(snapshot().tasks.total, 0);
});

test("runTask retains a refused publication and retries only its ledger release", async t => {
  let attempts = 0, executions = 0;
  const { runtime, snapshot } = await fixture(t, {
    joinInterceptor() {
      if (++attempts !== 1) return undefined;
      return { outcome: "err", failure: {
        code: "internal_failure", recoverability: "transient", message: "injected join refusal",
      } };
    },
  });
  const scope = unwrap(runtime.enterScope("retry-operation"));
  const handle = unwrap(scope.runTask(() => ++executions));
  const receipt = await bounded(handle.completed);
  assert.equal(receipt.outcome, "err");
  assert.equal(receipt.failure.message, "injected join refusal");
  assert.equal(snapshot().tasks.total, 1);
  unwrap(await bounded(handle.cancel()));
  assert.strictEqual(await handle.completed, receipt, "original publication attempt remains observable");
  assert.equal(attempts, 2);
  assert.equal(executions, 1);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task timeouts validate duration, callback and admission before creating a host timer", async t => {
  const timers = controlledTaskTimers();
  const { runtime, snapshot } = await fixture(t, { timers });
  const scope = unwrap(runtime.enterScope("timeout-admission"));
  let calls = 0;
  for (const duration of [-1, 0.5, NaN, Infinity, 2_147_483_648, undefined, null, "1"]) {
    const refused = scope.timeoutTask(duration, () => ++calls);
    assert.equal(refused.outcome, "err");
    assert.equal(refused.failure.code, "compatibility_rejected");
  }
  assert.equal(scope.timeoutTask(1, null).outcome, "err");
  assert.equal(scope.timeoutTask(1, () => ++calls, { label: 1 }).outcome, "err");
  assert.equal(scope.timeoutTask(1, () => ++calls, {
    consumerVersion: { major: 65_535, minor: 0 },
  }).outcome, "err");
  assert.equal(calls, 0);
  assert.equal(timers.scheduled.length, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
  assert.equal(scope.timeoutTask(1, () => ++calls).outcome, "err");
  assert.equal(timers.scheduled.length, 0);
});

for (const missing of ["setTimeout", "clearTimeout"]) {
  test("positive task timeouts refuse a missing " + missing + " without disabling ordinary operations", async t => {
    const timers = controlledTaskTimers();
    const { runtime, snapshot } = await fixture(t, { timers: { ...timers, [missing]: undefined } });
    const scope = unwrap(runtime.enterScope("timeout-host-refusal"));
    let calls = 0;
    const refused = scope.timeoutTask(10, () => ++calls);
    assert.equal(refused.outcome, "err");
    assert.equal(refused.failure.code, "capability_denied");
    assert.equal(snapshot().tasks.total, 0);
    assert.equal(timers.scheduled.length, 0);
    assert.equal(calls, 0);
    assert.equal(unwrap(await unwrap(scope.runTask(() => 73)).completed), 73);
  });
}

test("zero task timeout admits and retires a real task without launching work or requiring timers", async t => {
  let admissions = 0;
  const { runtime, snapshot } = await fixture(t, {
    timers: {}, spawnInterceptor() { admissions++; return undefined; },
  });
  const scope = unwrap(runtime.enterScope("zero-task-timeout"));
  let calls = 0;
  const handle = unwrap(scope.timeoutTask(0, () => ++calls));
  assert.equal(admissions, 1);
  assert.equal(snapshot().tasks.total, 1);
  const result = await bounded(handle.completed);
  assert.equal(result.outcome, "cancelled");
  assert.equal(result.cancellation.kind, "timeout");
  assert.equal(calls, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await handle.cancel());
});

test("task deadline expiry waits for asynchronous finally and keeps its cause through owner close", async t => {
  const timers = controlledTaskTimers(), started = deferred(), cleaning = deferred(), cleanup = deferred();
  const { runtime, snapshot } = await fixture(t, { timers, beforeCleanup: () => cleanup.resolve() });
  const scope = unwrap(runtime.enterScope("deadline-cleanup"));
  let finished = false;
  const handle = unwrap(scope.timeoutTask(37, async signal => {
    started.resolve(signal);
    try {
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      throw signal.reason;
    } finally {
      cleaning.resolve();
      await cleanup.promise;
    }
  }));
  void handle.completed.then(() => { finished = true; });
  const signal = await bounded(started.promise);
  assert.equal(timers.scheduled[0].delay, 37);
  assert.equal(snapshot().tasks.total, 1);
  timers.fire();
  await bounded(cleaning.promise);
  let ownerClosed = false;
  const closing = scope.closeAsync().then(result => { ownerClosed = true; return result; });
  await nextTurn();
  assert.equal(signal.aborted, true);
  assert.equal(timers.pending.size, 0);
  assert.equal(timers.cleared.length, 1);
  assert.equal(finished, false, "timeout is a cancellation request, not abandonment of the callback");
  assert.equal(ownerClosed, false, "the actual scope must still own the pending finally block");
  assert.equal(snapshot().tasks.total, 1);
  cleanup.resolve();
  const result = await bounded(handle.completed);
  assert.equal(result.outcome, "cancelled");
  assert.equal(result.cancellation.kind, "timeout");
  unwrap(await bounded(closing));
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(snapshot().tasks.cleanup_pending, 0);
});

for (const owner of ["manual", "scope", "runtime"]) {
  test("task timeout disarms before " + owner + " cancellation drains the callback", async t => {
    const timers = controlledTaskTimers(), started = deferred(), cleanup = deferred();
    let runtimeClosed = false;
    const { runtime, snapshot } = await fixture(t, {
      timers, beforeCleanup: () => cleanup.resolve(), runtimeAlreadyClosed: () => runtimeClosed,
    });
    const scope = unwrap(runtime.enterScope("cancel-before-deadline"));
    const child = unwrap(scope.enterScope("timed-child"));
    const handle = unwrap(child.timeoutTask(1000, async signal => {
      started.resolve(signal);
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      await cleanup.promise;
      return "late value must stay cancelled";
    }));
    const signal = await bounded(started.promise);
    let retired = false;
    const stopping = (owner === "manual" ? handle.cancel()
      : (owner === "scope" ? scope : runtime).closeAsync()).then(result => {
      retired = true;
      if (owner === "runtime") runtimeClosed = result.outcome === "ok";
      return result;
    });
    assert.equal(signal.aborted, true);
    assert.equal(timers.pending.size, 0);
    timers.scheduled[0].callback(); // A queued stale host callback cannot change attribution.
    await nextTurn();
    assert.equal(retired, false);
    assert.equal(snapshot().tasks.total, 1);
    cleanup.resolve();
    const result = await bounded(handle.completed);
    assert.equal(result.outcome, "cancelled");
    assert.equal(result.cancellation.kind, owner === "manual" ? "operation_cancel" : owner + "_close");
    unwrap(await bounded(stopping));
    assert.equal(snapshot().tasks.total, 0);
    assert.equal(timers.cleared.length, 1);
  });
}

test("completed and pre-launch-cancelled timed tasks revoke their deadline callbacks", async t => {
  const timers = controlledTaskTimers();
  const { runtime, snapshot } = await fixture(t, { timers });
  const scope = unwrap(runtime.enterScope("deadline-revocation"));
  const value = Object.freeze({ identity: Symbol("realm-local") });
  let calls = 0;
  const ready = unwrap(scope.timeoutTask(2_147_483_647, () => { calls++; return value; }));
  assert.strictEqual(unwrap(await bounded(ready.completed)), value);
  assert.equal(timers.scheduled[0].delay, 2_147_483_647);
  assert.equal(timers.pending.size, 0);
  timers.scheduled[0].callback();
  unwrap(await ready.cancel());
  assert.strictEqual(unwrap(await ready.completed), value);
  const cancelled = unwrap(scope.timeoutTask(1, () => ++calls));
  unwrap(await bounded(cancelled.cancel()));
  timers.scheduled[1].callback();
  const result = await cancelled.completed;
  assert.equal(result.outcome, "cancelled");
  assert.equal(result.cancellation.kind, "operation_cancel");
  assert.equal(calls, 1);
  assert.equal(timers.cleared.length, 2);
  assert.equal(snapshot().tasks.total, 0);
});

test("a real task timeout preserves a genuine asynchronous cleanup panic", async t => {
  const timers = controlledTaskTimers(), started = deferred();
  const { runtime, snapshot } = await fixture(t, { timers });
  const scope = unwrap(runtime.enterScope("timed-panic"));
  let inspected = 0;
  const thrown = Object.freeze({
    get name() { inspected++; throw new Error("do not inspect"); },
    toString() { inspected++; throw new Error("do not render"); },
  });
  const handle = unwrap(scope.timeoutTask(5, async signal => {
    started.resolve();
    try { await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true })); }
    finally { await Promise.resolve(); throw thrown; }
  }));
  await bounded(started.promise);
  timers.fire();
  const result = await bounded(handle.completed);
  assert.equal(result.outcome, "panicked");
  assert.equal(result.message, "Browser operation threw or rejected.");
  assert.equal(inspected, 0);
  assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
});

for (const action of ["fire", "close", "throw", "close-then-throw"]) {
  test("task timeout owns reentrant timer scheduling: " + action, async t => {
    const timers = controlledTaskTimers();
    let scope, snapshot, closing, callback, calls = 0;
    const loaded = await fixture(t, { timers: {
      setTimeout(fire, delay) {
        callback = fire;
        assert.equal(snapshot().tasks.total, 1, "timer scheduling follows actual ABI task admission");
        if (action.startsWith("close")) closing = scope.closeAsync();
        if (action.includes("throw")) throw new Error("timer host refused scheduling");
        const handle = timers.setTimeout(fire, delay);
        if (action === "fire") timers.fire(handle);
        return handle;
      },
      clearTimeout: timers.clearTimeout,
    } });
    snapshot = loaded.snapshot;
    scope = unwrap(loaded.runtime.enterScope("reentrant-timer"));
    const handle = unwrap(scope.timeoutTask(12, () => ++calls));
    const result = await bounded(handle.completed);
    if (action === "throw") {
      assert.equal(result.outcome, "err");
      assert.equal(result.failure.message, "Browser task timer scheduling failed.");
    } else {
      assert.equal(result.outcome, "cancelled");
      assert.equal(result.cancellation.kind, action === "fire" ? "timeout" : "scope_close");
    }
    if (closing) unwrap(await bounded(closing));
    callback();
    assert.equal(calls, 0);
    assert.equal(timers.pending.size, 0);
    assert.equal(timers.cleared.length, action.includes("throw") ? 0 : 1);
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("reentrant timer cleanup cannot replace an already-requested timeout", async t => {
  const timers = controlledTaskTimers(), started = deferred();
  let scope, closing;
  const { runtime, snapshot } = await fixture(t, { timers: {
    setTimeout: timers.setTimeout,
    clearTimeout(handle) {
      timers.clearTimeout(handle);
      closing ??= scope.closeAsync();
    },
  } });
  scope = unwrap(runtime.enterScope("reentrant-deadline-clear"));
  const handle = unwrap(scope.timeoutTask(25, async signal => {
    started.resolve();
    await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    throw signal.reason;
  }));
  await bounded(started.promise);
  timers.fire();
  const result = await bounded(handle.completed);
  assert.equal(result.outcome, "cancelled");
  assert.equal(result.cancellation.kind, "timeout");
  unwrap(await bounded(closing));
  assert.equal(timers.cleared.length, 1);
  assert.equal(snapshot().tasks.total, 0);
});

for (const refusedOperation of ["cancel", "join"]) {
  test("task timeout retains refused " + refusedOperation + " publication without rearming or rerunning", async t => {
    const timers = controlledTaskTimers(), started = deferred();
    let refuse = true, calls = 0, joins = 0;
    const refusal = { outcome: "err", failure: {
      code: "internal_failure", recoverability: "transient", message: "injected timeout " + refusedOperation + " refusal",
    } };
    const { runtime, snapshot } = await fixture(t, {
      timers, beforeCleanup: () => { refuse = false; },
      cancelInterceptor() {
        if (refusedOperation === "cancel" && refuse) return refusal;
        return undefined;
      },
      joinInterceptor(_task, outcome) {
        joins++;
        assert.equal(outcome.outcome, "cancelled");
        assert.equal(outcome.cancellation.kind, "timeout");
        if (refusedOperation === "join" && refuse) return refusal;
        return undefined;
      },
    });
    const scope = unwrap(runtime.enterScope("timed-retirement-retry"));
    const handle = unwrap(scope.timeoutTask(10, async signal => {
      calls++;
      started.resolve();
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      throw signal.reason;
    }));
    await bounded(started.promise);
    timers.fire();
    const result = await bounded(handle.completed);
    assert.equal(result.outcome, "err");
    assert.equal(result.failure.message, refusal.failure.message);
    assert.equal(snapshot().tasks.total, 1, "a refused publication retains the actual task");
    assert.equal(timers.pending.size, 0);
    refuse = false;
    unwrap(await bounded(handle.cancel()));
    assert.strictEqual(await handle.completed, result);
    assert.equal(joins, refusedOperation === "join" ? 2 : 1);
    assert.equal(calls, 1);
    assert.equal(timers.scheduled.length, 1);
    assert.equal(timers.cleared.length, 1);
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("refused task timer cleanup retains ownership until an explicit retry", async t => {
  const timers = controlledTaskTimers();
  let attempts = 0, calls = 0, refuse = true;
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup: () => { refuse = false; },
    timers: {
      setTimeout: timers.setTimeout,
      clearTimeout(handle) {
        attempts++;
        if (refuse) throw new Error("timer clear refused");
        timers.clearTimeout(handle);
      },
    },
  });
  const scope = unwrap(runtime.enterScope("timer-retirement-retry"));
  const handle = unwrap(scope.timeoutTask(10, () => ++calls));
  const result = await bounded(handle.completed);
  assert.equal(result.outcome, "err");
  assert.equal(result.failure.message, "Browser task timer cleanup failed; retry cancellation or owner closeAsync.");
  assert.equal(attempts, 1, "cleanup failure is not silently retried by terminal publication");
  assert.equal(snapshot().tasks.total, 1);
  assert.equal(timers.pending.size, 1);
  timers.scheduled[0].callback();
  refuse = false;
  unwrap(await bounded(handle.cancel()));
  assert.strictEqual(await handle.completed, result);
  assert.equal(calls, 1);
  assert.equal(attempts, 2);
  assert.equal(timers.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("native host task timeout aborts a parked operation and joins its asynchronous cleanup", async t => {
  const started = deferred(), cleaning = deferred(), cleanup = deferred();
  const { runtime, snapshot } = await fixture(t, { beforeCleanup: () => cleanup.resolve() });
  const scope = unwrap(runtime.enterScope("native-timer-cleanup"));
  const handle = unwrap(scope.timeoutTask(5, async signal => {
    started.resolve(signal);
    try {
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      throw signal.reason;
    } finally { cleaning.resolve(); await cleanup.promise; }
  }));
  const signal = await bounded(started.promise);
  await bounded(cleaning.promise);
  assert.equal(signal.aborted, true);
  let finished = false;
  void handle.completed.then(() => { finished = true; });
  await nextTurn();
  assert.equal(finished, false);
  assert.equal(snapshot().tasks.total, 1);
  cleanup.resolve();
  const result = await bounded(handle.completed);
  assert.equal(result.outcome, "cancelled");
  assert.equal(result.cancellation.kind, "timeout");
  assert.equal(snapshot().tasks.total, 0);
});

test("runtime close joins an operation still cleaning up after synchronous child closure", async t => {
  const release = deferred(), started = deferred(), cleaning = deferred();
  let runtimeClosed = false;
  const { runtime } = await fixture(t, {
    beforeCleanup: () => release.resolve(), runtimeAlreadyClosed: () => runtimeClosed,
  });
  const parent = unwrap(runtime.enterScope("parent"));
  const child = unwrap(parent.enterScope("child"));
  const task = unwrap(child.runTask(async signal => {
    started.resolve();
    await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    cleaning.resolve();
    await release.promise;
  }));
  await bounded(started.promise);
  unwrap(child.close());
  await bounded(cleaning.promise);

  let observedClose = false;
  const closing = runtime.closeAsync().then(result => {
    observedClose = true;
    runtimeClosed = result.outcome === "ok";
    return result;
  });
  await nextTurn();
  assert.equal(observedClose, false, "ancestor released before the child's callback settled");
  release.resolve();
  unwrap(await bounded(closing));
  assert.equal((await bounded(task.completed)).outcome, "cancelled");
});


function parkedGroupBranch({ cleanupError, failCleanup = false } = {}) {
  const entered = deferred();
  const aborted = deferred();
  const cleanup = deferred();
  let calls = 0;
  return {
    entered, aborted, cleanup,
    calls: () => calls,
    async work(signal) {
      calls += 1;
      entered.resolve();
      try {
        await new Promise((_, reject) => {
          signal.addEventListener("abort", () => {
            aborted.resolve();
            reject(signal.reason);
          }, { once: true });
        });
      } finally {
        await cleanup.promise;
        if (failCleanup) throw cleanupError;
      }
    },
  };
}

test("task groups validate the bounded full input before admitting any callback", async (t) => {
  let admissions = 0;
  let elementReads = 0;
  let calls = 0;
  const { runtime, snapshot } = await fixture(t, {
    spawnInterceptor() { admissions += 1; },
  });
  const scope = unwrap(runtime.enterScope("group-validation"));
  const excessive = new Array(65);
  Object.defineProperty(excessive, 0, { get() { elementReads += 1; return () => {}; } });
  const invalidTail = [() => { calls += 1; }, null];
  const throwingTail = [() => { calls += 1; }, () => {}];
  Object.defineProperty(throwingTail, 1, { get() { throw new Error("invalid callback getter"); } });
  for (const method of ["joinTasks", "raceTasks"]) {
    for (const input of [null, {}, excessive, invalidTail, throwingTail]) {
      const refused = scope[method](input);
      assert.equal(refused.outcome, "err");
      assert.equal(refused.failure.code, "compatibility_rejected");
    }
    assert.equal(scope[method]([() => {}], { label: 7 }).outcome, "err");
  }
  assert.equal(scope.raceTasks([]).outcome, "err");
  const empty = unwrap(scope.joinTasks([]));
  assert.deepEqual(Array.from(unwrap(await empty.completed)), []);
  unwrap(await empty.cancel());
  assert.equal(admissions, 0);
  assert.equal(elementReads, 0, "the cap must be enforced before reading array elements");
  assert.equal(calls, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task joins preserve input order, callback values, and a snapshotted callback list", async (t) => {
  const gates = [deferred(), deferred(), deferred()];
  const values = [{ id: "first" }, { outcome: "panicked", message: "ordinary value" }, undefined];
  let calls = 0;
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { for (const gate of gates) gate.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("ordered-group"));
  const work = gates.map((gate, index) => async () => {
    calls += 1;
    await gate.promise;
    return values[index];
  });
  const group = unwrap(scope.joinTasks(work));
  work.fill(() => { throw new Error("mutated caller list must not run"); });
  assert.equal(calls, 0, "admission must not invoke callbacks synchronously");
  assert.equal(snapshot().tasks.total, 3);
  let settled = false;
  void group.completed.then(() => { settled = true; });
  gates[2].resolve();
  gates[0].resolve();
  await nextTurn();
  assert.equal(calls, 3);
  assert.equal(settled, false);
  assert.equal(snapshot().tasks.total, 1);
  gates[1].resolve();
  const result = unwrap(await bounded(group.completed));
  assert.equal(Object.isFrozen(result), true);
  assert.equal(result.length, 3);
  for (let index = 0; index < result.length; index += 1) {
    assert.strictEqual(result[index], values[index]);
  }
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await group.cancel());
  unwrap(await scope.closeAsync());
});

test("task race chooses settled order and waits for every losing finally block", async (t) => {
  const losers = [parkedGroupBranch(), parkedGroupBranch()];
  const releaseWinner = deferred();
  const selected = { outcome: "err", failure: { message: "this is a value" } };
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() {
      releaseWinner.resolve(selected);
      for (const loser of losers) loser.cleanup.resolve();
    },
  });
  const scope = unwrap(runtime.enterScope("drained-task-race"));
  const group = unwrap(scope.raceTasks([
    losers[0].work, () => releaseWinner.promise, losers[1].work,
  ]));
  await bounded(Promise.all(losers.map(loser => loser.entered.promise)));
  assert.equal(snapshot().tasks.total, 3);
  let settled = false;
  void group.completed.then(() => { settled = true; });
  releaseWinner.resolve(selected);
  await bounded(Promise.all(losers.map(loser => loser.aborted.promise)));
  assert.equal(settled, false);
  assert.equal(snapshot().tasks.total, 2);
  losers[1].cleanup.resolve();
  await nextTurn();
  assert.equal(settled, false, "one joined loser is not a race receipt");
  assert.equal(snapshot().tasks.total, 1);
  losers[0].cleanup.resolve();
  const winner = unwrap(await bounded(group.completed));
  assert.equal(winner.index, 1);
  assert.strictEqual(winner.value, selected);
  assert.equal(Object.isFrozen(winner), true);
  assert.equal(snapshot().tasks.total, 0);
  const immediate = unwrap(scope.raceTasks([() => "first", () => "second"]));
  const tied = unwrap(await bounded(immediate.completed));
  assert.equal(tied.index, 0, "input order breaks already-ready completion ties");
  assert.equal(tied.value, "first");
  unwrap(await scope.closeAsync());
});

for (const failedIndex of [0, 1, 3]) {
  test("partial group admission at index " + failedIndex + " drains rollback without callback entry", async (t) => {
    let admissions = 0;
    let calls = 0;
    const refusal = { outcome: "err", failure: {
      code: "compatibility_rejected", recoverability: "permanent", message: "group admission refused",
    } };
    const { runtime, snapshot } = await fixture(t, {
      spawnInterceptor(request) {
        if (!request.label.startsWith("partial-admission:")) return;
        const index = admissions++;
        if (index === failedIndex) return refusal;
      },
    });
    const scope = unwrap(runtime.enterScope("partial-admission-owner"));
    const group = unwrap(scope.joinTasks([
      () => { calls += 1; }, () => { calls += 1; },
      () => { calls += 1; }, () => { calls += 1; },
    ], { label: "partial-admission" }));
    assert.equal(admissions, failedIndex + 1);
    assert.equal(snapshot().tasks.total, failedIndex, "only the admitted prefix is ledger-owned");
    assert.equal(calls, 0);
    assert.strictEqual(await bounded(group.completed), refusal);
    assert.equal(calls, 0, "rollback aborts the prefix before deferred callback entry");
    assert.equal(snapshot().tasks.total, 0);
    unwrap(await group.cancel());
    unwrap(await scope.closeAsync());
  });
}

for (const refusedOperation of ["cancel", "join"]) {
  test("task group " + refusedOperation + " refusal retains real owners until an explicit retry", async (t) => {
    const loser = parkedGroupBranch();
    const winner = deferred();
    let refusing = true;
    let refusals = 0;
    const refusal = { outcome: "err", failure: {
      code: "internal_failure", recoverability: "transient", message: "group retirement refused",
    } };
    const { runtime, snapshot } = await fixture(t, {
      cancelInterceptor() {
        if (refusedOperation === "cancel" && refusing) { refusals += 1; return refusal; }
      },
      joinInterceptor(_task, outcome) {
        if (refusedOperation === "join" && refusing && outcome.outcome === "cancelled") {
          refusals += 1;
          return refusal;
        }
      },
      beforeCleanup() {
        refusing = false;
        winner.resolve("winner");
        loser.cleanup.resolve();
      },
    });
    const scope = unwrap(runtime.enterScope("group-retirement-refusal"));
    const group = unwrap(scope.raceTasks([() => winner.promise, loser.work]));
    await bounded(loser.entered.promise);
    winner.resolve("winner");
    await bounded(loser.aborted.promise);
    loser.cleanup.resolve();
    assert.strictEqual(await bounded(group.completed), refusal);
    assert.equal(refusals, 1);
    assert.equal(snapshot().tasks.total, 1, "failed publication cannot retire the real losing task");
    assert.strictEqual(await bounded(scope.closeAsync()), refusal);
    assert.equal(snapshot().tasks.total, 1, "refused owner close keeps retryable ledger ownership");
    refusing = false;
    unwrap(await bounded(group.cancel()));
    assert.equal(snapshot().tasks.total, 0);
    assert.equal(loser.calls(), 1, "retry is retirement, not callback replay");
    assert.strictEqual(await group.completed, refusal, "the first failure stays observable");
    unwrap(await scope.closeAsync());
  });
}

test("a task race preserves a loser's asynchronous cleanup panic over its winner", async (t) => {
  let inspected = 0;
  const hostile = Object.freeze({
    get name() { inspected += 1; throw new Error("must not inspect"); },
    toString() { inspected += 1; throw new Error("must not render"); },
  });
  const loser = parkedGroupBranch({ failCleanup: true, cleanupError: hostile });
  const winner = deferred();
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { winner.resolve("winner"); loser.cleanup.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("race-cleanup-panic"));
  const group = unwrap(scope.raceTasks([() => winner.promise, loser.work]));
  await bounded(loser.entered.promise);
  winner.resolve("winner");
  await bounded(loser.aborted.promise);
  assert.equal(snapshot().tasks.total, 1);
  loser.cleanup.resolve();
  const result = await bounded(group.completed);
  assert.equal(result.outcome, "panicked");
  assert.equal(result.message, "Browser operation threw or rejected.");
  assert.equal(inspected, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await group.cancel(), "the panic result is independent of successful retirement");
  unwrap(await scope.closeAsync());
});

test("task join fails fast but delivers its failure only after sibling cleanup", async (t) => {
  const sibling = parkedGroupBranch();
  const fail = deferred();
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { fail.resolve(); sibling.cleanup.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("join-failure"));
  const group = unwrap(scope.joinTasks([
    sibling.work, async () => { await fail.promise; throw new Error("branch failed"); },
  ]));
  await bounded(sibling.entered.promise);
  let settled = false;
  void group.completed.then(() => { settled = true; });
  fail.resolve();
  await bounded(sibling.aborted.promise);
  assert.equal(settled, false);
  assert.equal(snapshot().tasks.total, 1);
  sibling.cleanup.resolve();
  assert.equal((await bounded(group.completed)).outcome, "panicked");
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

for (const method of ["joinTasks", "raceTasks"]) {
  test(method + " cancellation before callback entry starts no work", async (t) => {
    let calls = 0;
    const { runtime, snapshot } = await fixture(t);
    const scope = unwrap(runtime.enterScope("pre-entry-group-cancel"));
    const group = unwrap(scope[method]([() => { calls += 1; }, () => { calls += 1; }]));
    unwrap(await bounded(group.cancel()));
    const result = await bounded(group.completed);
    assert.equal(result.outcome, "cancelled");
    assert.equal(result.cancellation.kind, method === "joinTasks" ? "task_join_cancel" : "task_race_cancel");
    assert.equal(calls, 0);
    assert.equal(snapshot().tasks.total, 0);
    unwrap(await scope.closeAsync());
  });

  test(method + " cancellation signals all parked members before joining any cleanup", async (t) => {
    const branches = [parkedGroupBranch(), parkedGroupBranch()];
    const { runtime, snapshot } = await fixture(t, {
      beforeCleanup() { for (const branch of branches) branch.cleanup.resolve(); },
    });
    const scope = unwrap(runtime.enterScope("parked-group-cancel"));
    const group = unwrap(scope[method](branches.map(branch => branch.work)));
    await bounded(Promise.all(branches.map(branch => branch.entered.promise)));
    const cancelled = group.cancel();
    assert.strictEqual(group.cancel(), cancelled, "concurrent cancellation shares one cleanup attempt");
    await bounded(Promise.all(branches.map(branch => branch.aborted.promise)));
    let drained = false;
    void cancelled.then(() => { drained = true; });
    await nextTurn();
    assert.equal(drained, false);
    assert.equal(snapshot().tasks.total, 2);
    branches[0].cleanup.resolve();
    await nextTurn();
    assert.equal(drained, false);
    branches[1].cleanup.resolve();
    unwrap(await bounded(cancelled));
    const result = await bounded(group.completed);
    assert.equal(result.outcome, "cancelled");
    assert.equal(result.cancellation.kind, method === "joinTasks" ? "task_join_cancel" : "task_race_cancel");
    assert.equal(snapshot().tasks.total, 0);
    unwrap(await scope.closeAsync());
  });
}

for (const ownerKind of ["scope", "runtime"]) {
  test(ownerKind + " close cancels a selected race while joining its still-live loser", async (t) => {
    const loser = parkedGroupBranch();
    const winner = deferred();
    let runtimeClosed = false;
    const { runtime, snapshot } = await fixture(t, {
      beforeCleanup() { winner.resolve("winner"); loser.cleanup.resolve(); },
      runtimeAlreadyClosed: () => runtimeClosed,
    });
    const scope = unwrap(runtime.enterScope("owner-cancelled-race"));
    const group = unwrap(scope.raceTasks([() => winner.promise, loser.work]));
    await bounded(loser.entered.promise);
    winner.resolve("winner");
    await bounded(loser.aborted.promise);
    const closing = ownerKind === "scope" ? scope.closeAsync() : runtime.closeAsync();
    let closed = false;
    void closing.then(() => { closed = true; });
    await nextTurn();
    assert.equal(closed, false);
    assert.equal(snapshot().tasks.total, 1);
    loser.cleanup.resolve();
    const result = await bounded(group.completed);
    assert.equal(result.outcome, "cancelled");
    assert.equal(result.cancellation.kind, ownerKind + "_close");
    unwrap(await bounded(closing));
    runtimeClosed = ownerKind === "runtime";
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("successful synchronous owner close still leaves task group JS cleanup joinable", async (t) => {
  const branch = parkedGroupBranch();
  let runtimeClosed = false;
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { branch.cleanup.resolve(); },
    runtimeAlreadyClosed: () => runtimeClosed,
  });
  const scope = unwrap(runtime.enterScope("released-group-owner"));
  const group = unwrap(scope.joinTasks([branch.work]));
  await bounded(branch.entered.promise);
  unwrap(scope.close());
  assert.equal(snapshot().tasks.total, 0, "synchronous ABI close has released the task");
  await bounded(branch.aborted.promise);
  let settled = false;
  void group.completed.then(() => { settled = true; });
  let closed = false;
  const closing = runtime.closeAsync();
  void closing.then(() => { closed = true; });
  await nextTurn();
  assert.equal(settled, false);
  assert.equal(closed, false, "ancestor close must retain the released group's JS ancestry");
  branch.cleanup.resolve();
  const result = await bounded(group.completed);
  assert.equal(result.outcome, "cancelled");
  unwrap(await bounded(closing));
  runtimeClosed = true;
});

test("task group completion and late cancel do not cancel unrelated same-scope work", async (t) => {
  const unrelated = parkedGroupBranch();
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { unrelated.cleanup.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("group-isolation"));
  const other = unwrap(scope.runTask(unrelated.work));
  await bounded(unrelated.entered.promise);
  const group = unwrap(scope.joinTasks([() => 1, () => 2]));
  const result = unwrap(await bounded(group.completed));
  assert.deepEqual(Array.from(result), [1, 2]);
  unwrap(await group.cancel());
  assert.equal(snapshot().tasks.total, 1);
  let aborted = false;
  void unrelated.aborted.promise.then(() => { aborted = true; });
  await nextTurn();
  assert.equal(aborted, false);
  const cancelling = other.cancel();
  await bounded(unrelated.aborted.promise);
  unrelated.cleanup.resolve();
  unwrap(await bounded(cancelling));
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("reentrant scope close during group admission owns the in-progress child and starts no callbacks", async (t) => {
  let scope;
  let closing;
  let calls = 0;
  const { runtime, snapshot } = await fixture(t, {
    spawnInterceptor(request) {
      if (request.label === "reentrant-group:1") closing = scope.closeAsync();
    },
  });
  scope = unwrap(runtime.enterScope("reentrant-group-owner"));
  const group = unwrap(scope.joinTasks([
    () => { calls += 1; }, () => { calls += 1; }, () => { calls += 1; },
  ], { label: "reentrant-group" }));
  assert.ok(closing, "the close actually interleaved a task admission");
  const result = await bounded(group.completed);
  assert.equal(result.outcome, "cancelled");
  assert.equal(result.cancellation.kind, "scope_close");
  unwrap(await bounded(closing));
  assert.equal(calls, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("task maps validate and snapshot the whole bounded input before task admission", async (t) => {
  let admissions = 0, calls = 0, elementReads = 0, iteratorCalls = 0;
  const { runtime, snapshot, sdk } = await fixture(t, { spawnInterceptor() { admissions += 1; } });
  const scope = unwrap(runtime.enterScope("map-validation"));
  const excessive = new Array(sdk.BROWSER_TASK_MAP_LIMITS.maxInputs + 1);
  Object.defineProperty(excessive, 0, { get() { elementReads += 1; return 1; } });
  const throwing = [1, 2];
  Object.defineProperty(throwing, 1, { get() { throw new Error("private getter failure"); } });
  const mapper = () => { calls += 1; };
  for (const input of [null, {}, excessive, throwing]) assert.equal(scope.mapTasks(input, mapper).outcome, "err");
  for (const concurrency of [0, -1, 0.5, 65, NaN, Infinity, "2", null]) {
    assert.equal(scope.mapTasks([1], mapper, { concurrency }).outcome, "err");
  }
  assert.equal(scope.mapTasks([], null).outcome, "err");
  assert.equal(scope.mapTasks([1], mapper, { label: 4 }).outcome, "err");
  assert.equal(admissions, 0);
  assert.equal(calls, 0);
  assert.equal(elementReads, 0, "reject oversized arrays before reading their elements");
  const empty = unwrap(scope.mapTasks([], mapper));
  const identity = unwrap(await bounded(empty.completed));
  assert.equal(identity.length, 0);
  assert.equal(Object.isFrozen(identity), true);
  unwrap(await empty.cancel());
  assert.equal(admissions, 0);
  const input = [4];
  input[Symbol.iterator] = () => { iteratorCalls += 1; throw new Error("must not use user iterator"); };
  assert.deepEqual(Array.from(unwrap(await unwrap(scope.mapTasks(input, value => value)).completed)), [4]);
  assert.equal(iteratorCalls, 0);
  const largest = unwrap(scope.mapTasks(new Array(sdk.BROWSER_TASK_MAP_LIMITS.maxInputs), mapper, { concurrency: 1 }));
  unwrap(await bounded(largest.cancel()));
  assert.equal(calls, 0, "max-size input can be cancelled before its first callback");
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task maps fill freed slots without a batch barrier and preserve input value identity", async (t) => {
  const gates = Array.from({ length: 5 }, deferred);
  const original = [{ id: "zero" }, { outcome: "err", failure: "ordinary value" }, undefined, null, { id: "four" }];
  const input = [...original], entered = [], signals = new Set();
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { for (const gate of gates) gate.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("map-order"));
  const map = unwrap(scope.mapTasks(input, async (value, index, signal) => {
    entered.push(index); signals.add(signal);
    assert.strictEqual(value, original[index]);
    assert.ok(snapshot().tasks.total <= 2);
    await gates[index].promise;
    return value;
  }, { concurrency: 2 }));
  input.fill("mutated");
  assert.equal(entered.length, 0, "no mapper runs during synchronous admission");
  assert.equal(snapshot().tasks.total, 2);
  await nextTurn();
  assert.deepEqual(entered, [0, 1]);
  for (const index of [1, 2, 3]) {
    gates[index].resolve();
    await nextTurn();
    assert.deepEqual(entered, Array.from({ length: index + 2 }, (_, value) => value));
  }
  gates[4].resolve();
  let complete = false;
  void map.completed.then(() => { complete = true; });
  await nextTurn();
  assert.equal(complete, false);
  assert.equal(snapshot().tasks.total, 1);
  gates[0].resolve();
  const result = unwrap(await bounded(map.completed));
  assert.equal(Object.isFrozen(result), true);
  for (let index = 0; index < result.length; index += 1) assert.strictEqual(result[index], original[index]);
  assert.equal(signals.size, 5, "every input has its own task cancellation signal");
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

for (const concurrency of [1, 4, 64]) {
  test("task maps process more than 64 inputs within " + concurrency + " live ownership slots", async (t) => {
    const { runtime, snapshot } = await fixture(t);
    const scope = unwrap(runtime.enterScope("large-map"));
    const inputs = Array.from({ length: 193 }, (_, index) => index);
    let peak = 0, calls = 0;
    const map = unwrap(scope.mapTasks(inputs, value => {
      calls += 1;
      peak = Math.max(peak, snapshot().tasks.total);
      return value * 3;
    }, { concurrency }));
    assert.equal(snapshot().tasks.total, concurrency);
    assert.deepEqual(Array.from(unwrap(await bounded(map.completed))), inputs.map(value => value * 3));
    assert.equal(calls, inputs.length);
    assert.equal(peak, concurrency);
    assert.equal(snapshot().tasks.total, 0);
    unwrap(await scope.closeAsync());
  });
}

for (const failedIndex of [0, 1, 3]) {
  test("task maps roll back initial admission refusal at " + failedIndex + " before callback entry", async (t) => {
    let admissions = 0, calls = 0;
    const refusal = { outcome: "err", failure: {
      code: "capability_denied", recoverability: "transient", message: "map admission refused",
    } };
    const { runtime, snapshot } = await fixture(t, {
      spawnInterceptor(request) {
        if (request.label.startsWith("partial-map:") && admissions++ === failedIndex) return refusal;
      },
    });
    const scope = unwrap(runtime.enterScope("partial-map-owner"));
    const map = unwrap(scope.mapTasks(new Array(10), () => { calls += 1; }, { label: "partial-map" }));
    assert.equal(admissions, failedIndex + 1);
    assert.strictEqual(await bounded(map.completed), refusal);
    assert.equal(calls, 0);
    assert.equal(snapshot().tasks.total, 0);
    unwrap(await scope.closeAsync());
  });
}

test("task maps fence later admission failure and drain the still-live original member", async (t) => {
  const parked = parkedGroupBranch();
  const refusal = { outcome: "err", failure: {
    code: "capability_denied", recoverability: "transient", message: "later map admission refused",
  } };
  const called = [];
  const { runtime, snapshot } = await fixture(t, {
    spawnInterceptor(request) { if (request.label === "late-map:2") return refusal; },
    beforeCleanup() { parked.cleanup.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("late-map-owner"));
  const map = unwrap(scope.mapTasks([0, 1, 2, 3, 4], async (value, _index, signal) => {
    called.push(value);
    return value === 0 ? parked.work(signal) : value;
  }, { concurrency: 2, label: "late-map" }));
  await bounded(parked.aborted.promise);
  assert.deepEqual(called, [0, 1]);
  let complete = false;
  void map.completed.then(() => { complete = true; });
  await nextTurn();
  assert.equal(complete, false);
  assert.equal(snapshot().tasks.total, 1);
  parked.cleanup.resolve();
  assert.strictEqual(await bounded(map.completed), refusal);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task map cancellation before callback entry starts no queued work", async (t) => {
  let calls = 0;
  const { runtime, snapshot } = await fixture(t);
  const scope = unwrap(runtime.enterScope("map-pre-entry"));
  const map = unwrap(scope.mapTasks(new Array(100), () => { calls += 1; }));
  const stopping = map.cancel();
  assert.strictEqual(map.cancel(), stopping);
  unwrap(await bounded(stopping));
  const outcome = await bounded(map.completed);
  assert.equal(outcome.outcome, "cancelled");
  assert.equal(outcome.cancellation.kind, "task_map_cancel");
  assert.equal(calls, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task maps abort all entered siblings before joining any asynchronous cleanup", async (t) => {
  const branches = [parkedGroupBranch(), parkedGroupBranch(), parkedGroupBranch()];
  const calls = [];
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { for (const branch of branches) branch.cleanup.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("map-cancel-drain"));
  const map = unwrap(scope.mapTasks([0, 1, 2, 3, 4, 5], (value, _index, signal) => {
    calls.push(value);
    return branches[value].work(signal);
  }, { concurrency: 3 }));
  await bounded(Promise.all(branches.map(branch => branch.entered.promise)));
  const stopping = map.cancel();
  await bounded(Promise.all(branches.map(branch => branch.aborted.promise)));
  assert.deepEqual(calls, [0, 1, 2]);
  let complete = false;
  void map.completed.then(() => { complete = true; });
  branches[2].cleanup.resolve();
  branches[0].cleanup.resolve();
  await nextTurn();
  assert.equal(complete, false);
  assert.equal(snapshot().tasks.total, 1);
  branches[1].cleanup.resolve();
  unwrap(await bounded(stopping));
  assert.equal((await map.completed).outcome, "cancelled");
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task map callback failure fences queued inputs and preserves a genuine sibling cleanup panic", async (t) => {
  let inspected = 0;
  const hostile = Object.freeze({ toString() { inspected += 1; throw new Error("must not inspect"); } });
  const branch = parkedGroupBranch({ failCleanup: true, cleanupError: hostile });
  const failed = deferred(), called = [];
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { failed.resolve(); branch.cleanup.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("map-panic"));
  const map = unwrap(scope.mapTasks([0, 1, 2, 3], async (value, _index, signal) => {
    called.push(value);
    if (value === 0) return branch.work(signal);
    await failed.promise;
    throw hostile;
  }, { concurrency: 2 }));
  await bounded(branch.entered.promise);
  failed.resolve();
  await bounded(branch.aborted.promise);
  let complete = false;
  void map.completed.then(() => { complete = true; });
  await nextTurn();
  assert.equal(complete, false);
  assert.deepEqual(called, [0, 1]);
  branch.cleanup.resolve();
  const outcome = await bounded(map.completed);
  assert.equal(outcome.outcome, "panicked");
  assert.equal(outcome.message, "Browser operation threw or rejected.");
  assert.equal(inspected, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task map publication refusal cannot recycle a slot and can be retried without replaying work", async (t) => {
  let refusing = true, calls = 0;
  const refusal = { outcome: "err", failure: {
    code: "internal_failure", recoverability: "transient", message: "map publication refused",
  } };
  const { runtime, snapshot } = await fixture(t, {
    joinInterceptor(_task, outcome) { if (refusing && outcome.outcome === "ok") return refusal; },
    beforeCleanup() { refusing = false; },
  });
  const scope = unwrap(runtime.enterScope("map-refusal"));
  const map = unwrap(scope.mapTasks([1, 2, 3], value => { calls += 1; return value; }, { concurrency: 1 }));
  assert.strictEqual(await bounded(map.completed), refusal);
  assert.equal(calls, 1);
  assert.equal(snapshot().tasks.total, 1);
  assert.strictEqual(await bounded(scope.closeAsync()), refusal);
  refusing = false;
  unwrap(await bounded(map.cancel()));
  assert.equal(calls, 1);
  assert.equal(snapshot().tasks.total, 0);
  assert.strictEqual(await map.completed, refusal, "the original failure remains observable after retirement retry");
  unwrap(await scope.closeAsync());
});

for (const ownerKind of ["scope", "runtime"]) {
  test(ownerKind + " close drains active task mappings and never starts queued inputs", async (t) => {
    const branch = parkedGroupBranch();
    let calls = 0, runtimeClosed = false;
    const { runtime, snapshot } = await fixture(t, {
      beforeCleanup() { branch.cleanup.resolve(); },
      runtimeAlreadyClosed: () => runtimeClosed,
    });
    const scope = unwrap(runtime.enterScope("map-owner-close"));
    const map = unwrap(scope.mapTasks([1, 2, 3], (_value, _index, signal) => {
      calls += 1;
      return branch.work(signal);
    }, { concurrency: 1 }));
    await bounded(branch.entered.promise);
    const closing = ownerKind === "scope" ? scope.closeAsync() : runtime.closeAsync();
    await bounded(branch.aborted.promise);
    let complete = false;
    void closing.then(() => { complete = true; });
    await nextTurn();
    assert.equal(complete, false);
    assert.equal(snapshot().tasks.total, 1);
    branch.cleanup.resolve();
    const outcome = await bounded(map.completed);
    assert.equal(outcome.outcome, "cancelled");
    assert.equal(outcome.cancellation.kind, ownerKind + "_close");
    unwrap(await bounded(closing));
    runtimeClosed = ownerKind === "runtime";
    assert.equal(calls, 1);
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("task map reentrant scope closure during admission retains its new child for drain", async (t) => {
  let scope, closing, calls = 0;
  const { runtime, snapshot } = await fixture(t, {
    spawnInterceptor(request) {
      if (request.label === "reentrant-map:1") closing = scope.closeAsync();
    },
  });
  scope = unwrap(runtime.enterScope("reentrant-map-owner"));
  const map = unwrap(scope.mapTasks(new Array(10), () => { calls += 1; }, { label: "reentrant-map" }));
  assert.ok(closing);
  const outcome = await bounded(map.completed);
  assert.equal(outcome.outcome, "cancelled");
  assert.equal(outcome.cancellation.kind, "scope_close");
  unwrap(await bounded(closing));
  assert.equal(calls, 0);
  assert.equal(snapshot().tasks.total, 0);
});

for (const concurrency of [1, 4, 64]) {
  test("ready task mappings yield to host cancellation with concurrency " + concurrency, async (t) => {
    let calls = 0, peak = 0, timer;
    const { runtime, snapshot } = await fixture(t);
    t.after(() => clearTimeout(timer));
    const scope = unwrap(runtime.enterScope("map-host-fairness"));
    const map = unwrap(scope.mapTasks(new Array(500), () => {
      calls += 1;
      peak = Math.max(peak, snapshot().tasks.total);
    }, { concurrency }));
    timer = setTimeout(() => { void map.cancel(); }, 0);
    const outcome = await bounded(map.completed);
    assert.equal(outcome.outcome, "cancelled");
    assert.ok(calls > 0 && calls <= 64, `host cancellation must run before queued admissions: ${calls}`);
    assert.ok(peak <= concurrency);
    assert.equal(snapshot().tasks.total, 0);
    unwrap(await scope.closeAsync());
  });
}

test("task map cancellation clears its unfired shared host turn", async (t) => {
  const timers = controlledTaskTimers();
  let calls = 0;
  const { runtime, snapshot } = await fixture(t, { timers });
  const scope = unwrap(runtime.enterScope("map-pending-turn"));
  const map = unwrap(scope.mapTasks(new Array(200), () => { calls += 1; }));
  await nextTurn();
  assert.equal(calls, 64);
  assert.equal(timers.pending.size, 1);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await bounded(map.cancel()));
  assert.equal((await map.completed).outcome, "cancelled");
  assert.equal(timers.pending.size, 0);
  assert.equal(timers.cleared.length, 1);
  for (const timer of timers.scheduled) timer.callback();
  await nextTurn();
  assert.equal(calls, 64, "stale host callbacks cannot reopen admission");
  unwrap(await scope.closeAsync());
});

test("task map retains a refused timer cleanup for explicit owner retirement retry", async (t) => {
  const timers = controlledTaskTimers();
  const clear = timers.clearTimeout;
  let refusing = true, calls = 0;
  timers.clearTimeout = token => { if (refusing) throw new Error("timer cleanup refused"); clear(token); };
  const { runtime, snapshot } = await fixture(t, { timers, beforeCleanup() { refusing = false; } });
  const scope = unwrap(runtime.enterScope("map-timer-refusal"));
  const map = unwrap(scope.mapTasks(new Array(200), () => { calls += 1; }));
  await nextTurn();
  const refused = await bounded(map.cancel());
  assert.equal(refused.outcome, "err");
  assert.match(refused.failure.message, /scheduling cleanup/);
  assert.equal((await bounded(scope.closeAsync())).outcome, "err");
  assert.equal(timers.pending.size, 1);
  assert.equal(snapshot().tasks.total, 0);
  refusing = false;
  unwrap(await bounded(map.cancel()));
  assert.equal(timers.pending.size, 0);
  assert.equal(calls, 64);
  unwrap(await scope.closeAsync());
});

test("timer-free task mapping keeps bounded admission without requiring host scheduling", async (t) => {
  const { runtime, snapshot } = await fixture(t, { timers: { setTimeout: undefined, clearTimeout: undefined } });
  const scope = unwrap(runtime.enterScope("map-no-timers"));
  const map = unwrap(scope.mapTasks(new Array(129), (_value, index) => index, { concurrency: 1 }));
  assert.deepEqual(Array.from(unwrap(await bounded(map.completed))), Array.from({ length: 129 }, (_, index) => index));
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("completed task mapping and late cancellation leave unrelated same-scope work alone", async (t) => {
  const unrelated = parkedGroupBranch();
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() { unrelated.cleanup.resolve(); },
  });
  const scope = unwrap(runtime.enterScope("map-isolation"));
  const other = unwrap(scope.runTask(unrelated.work));
  await bounded(unrelated.entered.promise);
  const map = unwrap(scope.mapTasks([1, 2, 3], value => value));
  assert.deepEqual(Array.from(unwrap(await bounded(map.completed))), [1, 2, 3]);
  unwrap(await map.cancel());
  assert.equal(snapshot().tasks.total, 1);
  let aborted = false;
  void unrelated.aborted.promise.then(() => { aborted = true; });
  await nextTurn();
  assert.equal(aborted, false);
  const stopping = other.cancel();
  await bounded(unrelated.aborted.promise);
  unrelated.cleanup.resolve();
  unwrap(await bounded(stopping));
  unwrap(await scope.closeAsync());
});

test("task quorum selects affirmative votes in observation order and drains surplus work", async (t) => {
  const votes = [deferred(), deferred(), deferred()];
  const surplus = parkedGroupBranch();
  const { runtime, snapshot } = await fixture(t, {
    beforeCleanup() {
      for (const vote of votes) vote.resolve({ accepted: false });
      surplus.cleanup.resolve();
    },
  });
  const scope = unwrap(runtime.enterScope("quorum"));
  const group = unwrap(scope.quorumTasks(2, [...votes.map(v => () => v.promise), surplus.work]));
  await bounded(surplus.entered.promise);
  const value = { outcome: "err", failure: "ordinary vote value" };
  votes[1].resolve({ accepted: false });
  votes[2].resolve({ accepted: true, value });
  await nextTurn();
  assert.equal(snapshot().tasks.total, 2);
  votes[0].resolve({ accepted: true, value: undefined });
  await bounded(surplus.aborted.promise);
  let settled = false;
  void group.completed.then(() => { settled = true; });
  await nextTurn();
  assert.equal(settled, false);
  assert.equal(snapshot().tasks.total, 1);
  surplus.cleanup.resolve();
  const report = unwrap(await bounded(group.completed));
  assert.equal(report.status, "satisfied");
  assert.equal(report.required, 2);
  assert.deepEqual(Array.from(report.votes, vote => vote.index), [2, 0]);
  assert.strictEqual(report.votes[0].value, value);
  assert.strictEqual(report.votes[1].value, undefined);
  assert.ok(Object.isFrozen(report) && Object.isFrozen(report.votes) && report.votes.every(Object.isFrozen));
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task quorum detects impossibility early and preserves partial progress", async (t) => {
  const surplus = parkedGroupBranch();
  const { runtime, snapshot } = await fixture(t, { beforeCleanup: () => surplus.cleanup.resolve() });
  const scope = unwrap(runtime.enterScope("quorum-insufficient"));
  const group = unwrap(scope.quorumTasks(3, [
    () => ({ accepted: true, value: 0 }),
    () => ({ accepted: false }),
    () => ({ accepted: false }),
    surplus.work,
  ]));
  await bounded(surplus.aborted.promise);
  assert.equal(snapshot().tasks.total, 1);
  surplus.cleanup.resolve();
  const report = unwrap(await bounded(group.completed));
  assert.equal(report.status, "insufficient");
  assert.deepEqual(Array.from(report.votes, vote => [vote.index, vote.value]), [[0, 0]]);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task quorum validates bounds before admission and surfaces malformed or panicking branches", async (t) => {
  let admissions = 0;
  const { runtime, snapshot } = await fixture(t, { spawnInterceptor() { admissions += 1; } });
  const scope = unwrap(runtime.enterScope("quorum-failures"));
  const work = [() => ({ accepted: true, value: 1 })];
  for (const threshold of [0, -1, NaN, 1.5, 2, 65]) assert.equal(scope.quorumTasks(threshold, work).outcome, "err");
  assert.equal(scope.quorumTasks(1, []).outcome, "err");
  const excess = new Array(65);
  let reads = 0;
  Object.defineProperty(excess, 0, { get() { reads += 1; } });
  assert.equal(scope.quorumTasks(1, excess).outcome, "err");
  assert.equal(admissions, 0);
  assert.equal(reads, 0);

  for (const malformed of [null, true, {}, { accepted: 1 }, { accepted: true }]) {
    const group = unwrap(scope.quorumTasks(1, [() => malformed]));
    assert.equal((await bounded(group.completed)).failure.code, "decode_failure");
  }
  const panics = unwrap(scope.quorumTasks(1, [() => { throw new Error("branch panicked"); }]));
  assert.equal((await bounded(panics.completed)).outcome, "panicked");
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("cancellation while a quorum is draining still waits for its losing callbacks", async (t) => {
  const loser = parkedGroupBranch(), selected = deferred();
  const { runtime, snapshot } = await fixture(t, { beforeCleanup() {
    selected.resolve({ accepted: false });
    loser.cleanup.resolve();
  } });
  const scope = unwrap(runtime.enterScope("cancel-draining-quorum"));
  const quorum = unwrap(scope.quorumTasks(1, [() => selected.promise, loser.work]));
  await bounded(loser.entered.promise);
  selected.resolve({ accepted: true, value: 17 });
  await bounded(loser.aborted.promise);
  const closing = scope.closeAsync();
  await nextTurn();
  assert.equal(snapshot().tasks.total, 1);
  loser.cleanup.resolve();
  unwrap(await bounded(closing));
  assert.equal((await bounded(quorum.completed)).outcome, "cancelled");
  assert.equal(snapshot().tasks.total, 0);
});

test("quorum partial admission rolls back the admitted prefix before callback entry", async (t) => {
  let calls = 0;
  const refusal = { outcome: "err", failure: {
    code: "capability_denied", recoverability: "transient", message: "quorum capacity",
  } };
  const { runtime, snapshot } = await fixture(t, {
    spawnInterceptor(request) { if (request.label === "partial-quorum:2") return refusal; },
  });
  const scope = unwrap(runtime.enterScope("partial-quorum"));
  const run = () => { calls += 1; return { accepted: true, value: 1 }; };
  const group = unwrap(scope.quorumTasks(1, [run, run, run, run], { label: "partial-quorum" }));
  assert.strictEqual(await bounded(group.completed), refusal);
  assert.equal(calls, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task retry snapshots its bounded schedule, joins attempt cleanup and preserves accepted values", async (t) => {
  const timers = controlledTaskTimers();
  const { runtime, snapshot } = await fixture(t, { timers });
  const scope = unwrap(runtime.enterScope("task-retry-schedule"));
  const cleanup = deferred(), entered = deferred();
  t.after(() => cleanup.resolve());
  const value = { outcome: "err", failure: "application value" };
  const waits = [0, 100], calls = [];
  const retry = unwrap(scope.retryTask(waits, async (attempt, signal) => {
    assert.equal(signal.aborted, false);
    calls.push(attempt);
    if (attempt === 1) {
      try { return { kind: "retry", error: "busy" }; }
      finally { entered.resolve(); await cleanup.promise; }
    }
    return attempt === 2 ? { kind: "retry", error: "again" } : { kind: "success", value };
  }));
  waits.fill(9);
  assert.deepEqual(calls, []);
  await bounded(entered.promise);
  assert.equal(timers.scheduled.length, 0);
  cleanup.resolve();
  await nextTurn();
  assert.equal(timers.scheduled[0].delay, 0);
  assert.equal(snapshot().tasks.total, 2);
  timers.fire();
  await nextTurn();
  assert.equal(timers.scheduled[1].delay, 100);
  timers.fire(timers.scheduled[1]);
  const result = unwrap(await bounded(retry.completed));
  assert.deepEqual(calls, [1, 2, 3]);
  assert.equal(result.status, "succeeded");
  assert.equal(result.attempts, 3);
  assert.strictEqual(result.value, value);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task retry distinguishes exhaustion, permanent failures, thrown callbacks and invalid decisions", async (t) => {
  const { runtime, snapshot } = await fixture(t);
  const scope = unwrap(runtime.enterScope("task-retry-terminals"));
  const error = { code: "unavailable" };
  for (const [kind, status] of [["failed", "failed"], ["retry", "exhausted"]]) {
    const task = unwrap(scope.retryTask(kind === "failed" ? [10] : [], () => ({ kind, error })));
    const result = unwrap(await task.completed);
    assert.equal(result.status, status);
    assert.equal(result.attempts, 1);
    assert.strictEqual(result.error, error);
  }
  assert.equal((await unwrap(scope.retryTask([], () => { throw error; })).completed).outcome, "panicked");
  for (const decision of [null, {}, { kind: "success" }, { kind: "retry" }]) {
    assert.equal((await unwrap(scope.retryTask([], () => decision)).completed).failure.code, "decode_failure");
  }
  const excessive = new Array(64);
  let reads = 0;
  Object.defineProperty(excessive, 0, { get() { reads += 1; } });
  for (const invalid of [excessive, [-1], [0.5], [2_147_483_648], [NaN], {}]) {
    assert.equal(scope.retryTask(invalid, () => {}).outcome, "err");
  }
  assert.equal(reads, 0);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task retry cancellation revokes the backoff and prevents another invocation", async (t) => {
  const timers = controlledTaskTimers();
  const { runtime, snapshot } = await fixture(t, { timers });
  const scope = unwrap(runtime.enterScope("task-retry-cancel"));
  let calls = 0;
  const task = unwrap(scope.retryTask([100], () => { calls += 1; return { kind: "retry", error: null }; }));
  await nextTurn();
  assert.equal(timers.pending.size, 1);
  const late = timers.scheduled[0];
  unwrap(await bounded(task.cancel()));
  assert.equal((await task.completed).outcome, "cancelled");
  assert.equal(timers.pending.size, 0);
  late.callback();
  await nextTurn();
  assert.equal(calls, 1);
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("scope close waits for an in-flight retry attempt and fences its next attempt", async (t) => {
  const timers = controlledTaskTimers(), parked = parkedGroupBranch();
  const { runtime, snapshot } = await fixture(t, { timers, beforeCleanup: () => parked.cleanup.resolve() });
  const scope = unwrap(runtime.enterScope("task-retry-owner"));
  const task = unwrap(scope.retryTask([0], async (_, signal) => {
    try { await parked.work(signal); }
    catch { return { kind: "retry", error: "aborted" }; }
  }));
  await bounded(parked.entered.promise);
  const close = scope.closeAsync();
  await bounded(parked.aborted.promise);
  assert.equal(snapshot().tasks.total, 1);
  parked.cleanup.resolve();
  unwrap(await bounded(close));
  assert.equal((await task.completed).outcome, "cancelled");
  assert.equal(timers.scheduled.length, 0);
  assert.equal(parked.calls(), 1);
});

test("task retry propagates refused backoff admission through the parent's ABI terminal", async (t) => {
  const refusal = { outcome: "err", failure: { code: "capability_denied", message: "no backoff", recoverability: "transient" } };
  const joins = [];
  const { runtime, snapshot } = await fixture(t, {
    spawnInterceptor(request) { if (request.label === "browser-task-retry-backoff") return refusal; },
    joinInterceptor(_, outcome) { joins.push(outcome); },
  });
  const scope = unwrap(runtime.enterScope("task-retry-admission"));
  const task = unwrap(scope.retryTask([0], () => ({ kind: "retry", error: 0 })));
  assert.strictEqual(await bounded(task.completed), refusal);
  assert.ok(joins.includes(refusal));
  assert.equal(snapshot().tasks.total, 0);
  unwrap(await scope.closeAsync());
});

test("task retry can retire a refused timer cleanup without repeating user work", async (t) => {
  const timers = controlledTaskTimers();
  const clear = timers.clearTimeout;
  let refusing = true, calls = 0;
  timers.clearTimeout = handle => {
    if (refusing) throw new Error("host refused timer retirement");
    clear(handle);
  };
  const { runtime, snapshot } = await fixture(t, { timers, beforeCleanup() { refusing = false; } });
  const scope = unwrap(runtime.enterScope("task-retry-retire"));
  const task = unwrap(scope.retryTask([10], () => { calls += 1; return { kind: "retry", error: 1 }; }));
  await nextTurn();
  timers.fire();
  const failure = await bounded(task.completed);
  assert.equal(failure.outcome, "err");
  assert.equal(failure.failure.code, "internal_failure");
  assert.equal(snapshot().tasks.total, 1);
  refusing = false;
  unwrap(await bounded(task.cancel()));
  assert.equal(snapshot().tasks.total, 0);
  assert.equal(calls, 1);
  assert.strictEqual(await task.completed, failure);
  unwrap(await scope.closeAsync());
});

test("100,000 finished tasks leave neither wasm memory nor JS heap behind", async (t) => {
  setFlagsFromString("--expose-gc");
  const collectGarbage = runInNewContext("gc");
  const { runtime, snapshot, memory } = await fixture(t);
  const scope = unwrap(runtime.enterScope("many-tasks"));
  const measureAfter = (count) => {
    for (let done = 0; done < count; done += 1) {
      unwrap(unwrap(scope.spawnTask({ label: "one of many" })).join(ok(undefined)));
    }
    collectGarbage();
    return { wasm: memory.buffer.byteLength, js: process.memoryUsage().heapUsed };
  };
  const first = measureAfter(5_000);
  const last = measureAfter(95_000);
  const grown = { wasm: last.wasm - first.wasm, js: last.js - first.js };
  const { tasks, pressure } = snapshot();
  t.diagnostic(JSON.stringify({ first, last, grown, kept_events: pressure.sample_count }));
  assert.equal(tasks.total, 0);
  assert.ok(grown.wasm <= 1_048_576, `wasm memory grew by ${grown.wasm} bytes`);
  assert.ok(grown.js <= 1_048_576, `the JS heap grew by ${grown.js} bytes`);
  // WasmBoundaryEventLog::CAPACITY in src/types/wasm_abi.rs.
  assert.ok(pressure.sample_count <= 4096, `${pressure.sample_count} boundary events kept`);
});
