/**
 * Bounded task channels over the actual SDK, checked-in JS/WASM ownership
 * ledger, native Node AbortSignals and host timers. This does not execute a
 * browser engine or rebuild Rust. Refusal tests intercept a named ABI boundary.
 * node --max-old-space-size=384 --unhandled-rejections=strict --experimental-vm-modules --test --test-concurrency=1 scripts/test_browser_task_channel.mjs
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
  scenario_id: "browser-task-channel-packaged-wasm",
  evidence_scope: "actual SDK, checked-in JS/WASM ownership ledger, native Node signals and host timers",
  no_claim: ["browser-engine execution", "Rust rebuild", "Rust channel ABI", "Rust executor dispatch"],
  source_sha256: hashes,
}));

async function loadSdk({ closeInterceptor, joinInterceptor, spawnInterceptor, cancelInterceptor,
  globals = {} } = {}) {
  const context = createContext({
    console, AbortController, AbortSignal, ArrayBuffer, DataView, Uint8Array, URL,
    EventTarget, MessageEvent, WebSocket, TextEncoder, TextDecoder,
    ReadableStream, WritableStream, WebAssembly, Response, Request, structuredClone,
    queueMicrotask, setTimeout, clearTimeout,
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
  // Refusal injection is limited to named ABI calls. Successful ownership
  // admission and retirement always execute the packaged WASM ledger.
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
  `, { context, identifier: "task-channel-refusal-boundary" }));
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
  return {
    sdk: entry.namespace,
    snapshot: () => JSON.parse(raw.browser_operator_snapshot()),
  };
}

function unwrap(outcome) {
  // Do not stringify successful values: inspecting payload hooks would mask
  // whether the channel itself preserves arbitrary JavaScript values.
  assert.equal(outcome.outcome, "ok");
  return outcome.value;
}
function failure(outcome, code) {
  assert.equal(outcome.outcome, "err");
  assert.equal(outcome.failure.code, code);
  return outcome;
}
function cancelled(outcome, kind) {
  assert.equal(outcome.outcome, "cancelled");
  if (kind !== undefined) assert.equal(outcome.cancellation.kind, kind);
  return outcome;
}
function value(outcome) {
  const result = unwrap(outcome);
  assert.equal(result.done, false);
  return result.value;
}
function eof(outcome) {
  assert.equal(unwrap(outcome).done, true);
}
function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}
function probe(promise) {
  const state = { settled: false };
  promise.then(() => { state.settled = true; });
  return state;
}
const nextTurn = () => new Promise(resolve => setImmediate(resolve));
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("task channel operation did not settle")), 2000);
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
  return { ...loaded, runtime, scope: unwrap(runtime.enterScope("task-channel-test")) };
}
async function finish(channel) {
  unwrap(channel.closeSender());
  eof(await bounded(channel.receive()));
  unwrap(await bounded(channel.completed));
}
function controlledTurns() {
  const scheduled = [];
  const pending = new Set();
  return {
    scheduled, pending,
    setTimeout(callback, delay) {
      const handle = { callback, delay };
      scheduled.push(handle);
      pending.add(handle);
      return handle;
    },
    clearTimeout(handle) { pending.delete(handle); },
    fire() {
      const handle = pending.values().next().value;
      assert.ok(handle, "a real owned yield must be scheduled before the host turn");
      pending.delete(handle);
      handle.callback();
    },
  };
}

test("task channel validates finite bounds before task admission", async t => {
  let admissions = 0;
  const { sdk, scope, snapshot } = await fixture(t, {
    spawnInterceptor() { admissions += 1; return undefined; },
  });
  assert.equal(sdk.BROWSER_TASK_CHANNEL_LIMITS.maxCapacity, 65_536);
  assert.equal(sdk.BROWSER_TASK_CHANNEL_LIMITS.defaultCapacity, 16);
  assert.equal(sdk.BROWSER_TASK_CHANNEL_LIMITS.maxPendingSends, 64);
  assert.equal(sdk.BROWSER_TASK_CHANNEL_LIMITS.maxPendingReceives, 64);
  for (const capacity of [0, -1, 1.5, NaN, Infinity, 65_537, "1", null]) {
    failure(scope.createTaskChannel({ capacity }), "compatibility_rejected");
  }
  for (const property of ["maxPendingSends", "maxPendingReceives"]) {
    for (const invalid of [-1, 0.5, NaN, Infinity, 65, "0", null]) {
      failure(scope.createTaskChannel({ [property]: invalid }), "compatibility_rejected");
    }
  }
  const hostile = { get capacity() { throw new Error("invalid channel option getter"); } };
  failure(scope.createTaskChannel(hostile), "compatibility_rejected");
  assert.equal(admissions, 0);
  assert.equal(snapshot().tasks.total, 0);
  for (const capacity of [1, 65_536]) {
    const channel = unwrap(scope.createTaskChannel({ capacity }));
    unwrap(await bounded(channel.send(capacity)));
    assert.equal(value(await bounded(channel.receive())), capacity);
    await finish(channel);
  }
  assert.equal(admissions, 2);
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel zero waiter limits allow immediate operations without parking", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1, maxPendingSends: 0, maxPendingReceives: 0 }));
  failure(await bounded(channel.receive()), "capability_denied");
  unwrap(await bounded(channel.send("first")));
  failure(await bounded(channel.send("refused")), "capability_denied");
  assert.equal(value(await bounded(channel.receive())), "first");
  failure(await bounded(channel.receive()), "capability_denied");
  await finish(channel);
});

test("task channel zero waiter limits recover after every host fairness turn", async t => {
  const turns = controlledTurns();
  const { scope, snapshot } = await fixture(t, { globals: {
    setTimeout: turns.setTimeout, clearTimeout: turns.clearTimeout,
  } });
  const channel = unwrap(scope.createTaskChannel({ capacity: 1, maxPendingSends: 0, maxPendingReceives: 0 }));
  let yields = 0;
  for (let index = 0; index < 128; index += 1) {
    let sent = await bounded(channel.send(index));
    if (sent.outcome !== "ok") {
      failure(sent, "capability_denied");
      assert.equal(turns.pending.size, 1, "fairness refusal must schedule progress even with zero waiter slots");
      // The receive must also return a refusal now, without secretly parking
      // despite a zero-wait budget. No value was admitted by the failed send.
      failure(await bounded(channel.receive()), "capability_denied");
      turns.fire();
      yields += 1;
      sent = await bounded(channel.send(index));
    }
    unwrap(sent);
    let received = await bounded(channel.receive());
    if (received.outcome !== "ok") {
      failure(received, "capability_denied");
      assert.equal(turns.pending.size, 1);
      failure(await bounded(channel.send("not admitted")), "capability_denied");
      turns.fire();
      yields += 1;
      received = await bounded(channel.receive());
    }
    assert.equal(value(received), index);
  }
  assert.ok(yields >= 3, "more than one fairness interval must make progress");
  await finish(channel);
  assert.equal(turns.pending.size, 0);
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel bounds 64 queued sends and preserves acceptance and delivery FIFO", async t => {
  const { scope, snapshot } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  unwrap(await bounded(channel.send("head")));
  const sends = Array.from({ length: 64 }, (_, index) => channel.send(index));
  const observations = sends.map(probe);
  await nextTurn();
  assert.ok(observations.every(state => !state.settled), "a full channel must backpressure senders");
  failure(await bounded(channel.send("outside-budget")), "capability_denied");
  assert.equal(value(await bounded(channel.receive())), "head");
  for (let index = 0; index < sends.length; index += 1) {
    unwrap(await bounded(sends[index]));
    assert.equal(value(await bounded(channel.receive())), index);
  }
  await finish(channel);
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel bounds 64 pending receivers and hands off in FIFO order", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const receives = Array.from({ length: 64 }, () => channel.receive());
  const observations = receives.map(probe);
  await nextTurn();
  assert.ok(observations.every(state => !state.settled));
  failure(await bounded(channel.receive()), "capability_denied");
  for (let index = 0; index < receives.length; index += 1) {
    unwrap(await bounded(channel.send(index)));
  }
  const results = await bounded(Promise.all(receives));
  assert.deepEqual(results.map(value), Array.from({ length: 64 }, (_, index) => index));
  await finish(channel);
});

test("task channel preserves undefined, Outcome-shaped, and thenable payload identity without hooks", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 8 }));
  let hooks = 0;
  const opaque = Object.defineProperties({}, Object.fromEntries(
    ["outcome", "then", "toJSON", "toString"].map(name => [name, {
      get() { hooks += 1; throw new Error(`payload hook inspected: ${name}`); },
    }]),
  ));
  const thenable = Object.freeze({ then() { hooks += 1; throw new Error("payload assimilated"); } });
  const outcome = Object.freeze({ outcome: "err", failure: Object.freeze({ marker: "ordinary payload" }) });
  const marker = Symbol("channel identity");
  const payloads = [undefined, null, outcome, opaque, thenable, marker, 42n];
  for (const payload of payloads) unwrap(await bounded(channel.send(payload)));
  for (const payload of payloads) assert.strictEqual(value(await bounded(channel.receive())), payload);
  assert.equal(hooks, 0);
  await finish(channel);
});

test("task channel removes aborted send and receive waiters without losing FIFO values", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  unwrap(await bounded(channel.send("head")));
  const sendAbort = new AbortController();
  const sendFirst = channel.send("first");
  const sendCancelled = channel.send("never accepted", { signal: sendAbort.signal });
  const sendLast = channel.send("last");
  sendAbort.abort();
  cancelled(await bounded(sendCancelled), "task_channel_send_signal");
  assert.equal(value(await bounded(channel.receive())), "head");
  unwrap(await bounded(sendFirst));
  assert.equal(value(await bounded(channel.receive())), "first");
  unwrap(await bounded(sendLast));
  assert.equal(value(await bounded(channel.receive())), "last");

  const receiveAbort = new AbortController();
  const receiveFirst = channel.receive();
  const receiveCancelled = channel.receive({ signal: receiveAbort.signal });
  const receiveLast = channel.receive();
  receiveAbort.abort();
  cancelled(await bounded(receiveCancelled), "task_channel_receive_signal");
  unwrap(await bounded(channel.send(undefined)));
  unwrap(await bounded(channel.send("tail")));
  assert.strictEqual(value(await bounded(receiveFirst)), undefined);
  assert.equal(value(await bounded(receiveLast)), "tail");
  await finish(channel);
});

test("task channel preaborted waits and invalid signals consume or publish nothing", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1, maxPendingReceives: 0 }));
  const controller = new AbortController();
  let reasonHooks = 0;
  const reason = Object.defineProperty({}, "toString", {
    get() { reasonHooks += 1; throw new Error("abort reason inspected"); },
  });
  controller.abort(reason);
  cancelled(await bounded(channel.send("not sent", { signal: controller.signal })), "task_channel_send_signal");
  failure(await bounded(channel.send("not sent either", { signal: {} })), "compatibility_rejected");
  unwrap(await bounded(channel.send("retained")));
  cancelled(await bounded(channel.receive({ signal: controller.signal })), "task_channel_receive_signal");
  failure(await bounded(channel.receive({ signal: {} })), "compatibility_rejected");
  assert.equal(value(await bounded(channel.receive())), "retained");
  failure(await bounded(channel.receive()), "capability_denied");
  assert.equal(reasonHooks, 0);
  await finish(channel);
});

test("task channel borrowed signal cancellation survives caller stopImmediatePropagation", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  unwrap(await bounded(channel.send("retained")));
  const controller = new AbortController();
  controller.signal.addEventListener("abort", event => event.stopImmediatePropagation(), { once: true });
  const waiting = channel.send("not accepted", { signal: controller.signal });
  controller.abort();
  cancelled(await bounded(waiting), "task_channel_send_signal");
  assert.equal(value(await bounded(channel.receive())), "retained");
  await finish(channel);
});

test("task channel committed admission and handoff survive abort before Promise observation", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const bufferedAbort = new AbortController();
  const buffered = channel.send("buffered", { signal: bufferedAbort.signal });
  bufferedAbort.abort();
  unwrap(await bounded(buffered));
  const bufferedReceiveAbort = new AbortController();
  const bufferedReceive = channel.receive({ signal: bufferedReceiveAbort.signal });
  bufferedReceiveAbort.abort();
  assert.equal(value(await bounded(bufferedReceive)), "buffered");

  const receiverAbort = new AbortController();
  const receiver = channel.receive({ signal: receiverAbort.signal });
  const direct = channel.send("handed off");
  receiverAbort.abort();
  unwrap(await bounded(direct));
  assert.equal(value(await bounded(receiver)), "handed off");

  unwrap(await bounded(channel.send("head")));
  const senderAbort = new AbortController();
  const queued = channel.send("admitted after capacity returned", { signal: senderAbort.signal });
  const head = channel.receive();
  senderAbort.abort();
  assert.equal(value(await bounded(head)), "head");
  unwrap(await bounded(queued));
  assert.equal(value(await bounded(channel.receive())), "admitted after capacity returned");
  await finish(channel);
});

for (const direction of ["send", "receive"]) {
  test(`task channel committed ${direction} survives reentrant abort and refused listener removal`, async t => {
    let refusing = true;
    let armed = false;
    let removals = 0;
    const controller = new AbortController();
    const { scope, snapshot } = await fixture(t, { beforeCleanup() { refusing = false; } });
    const descriptor = Object.getOwnPropertyDescriptor(EventTarget.prototype, "removeEventListener");
    const nativeRemove = descriptor.value;
    let channel;
    Object.defineProperty(EventTarget.prototype, "removeEventListener", {
      ...descriptor,
      value(type, listener, options) {
        if (armed && type === "abort") {
          removals += 1;
          controller.abort();
          if (refusing) throw new Error("injected native listener cleanup refusal");
        }
        return Reflect.apply(nativeRemove, this, [type, listener, options]);
      },
    });
    try {
      // The channel captures this host boundary at construction. Restore the
      // process prototype immediately; only this channel retains the wrapper.
      channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
    } finally {
      Object.defineProperty(EventTarget.prototype, "removeEventListener", descriptor);
    }
    const marker = {};
    if (direction === "receive") {
      const receiver = channel.receive({ signal: controller.signal });
      armed = true;
      const sender = channel.send(marker);
      assert.strictEqual(value(await bounded(receiver)), marker);
      unwrap(await bounded(sender));
    } else {
      unwrap(await bounded(channel.send("head")));
      const sender = channel.send(marker, { signal: controller.signal });
      armed = true;
      const receiver = channel.receive();
      assert.equal(value(await bounded(receiver)), "head");
      unwrap(await bounded(sender));
    }
    assert.ok(removals > 0, "the committed waiter must actually reach native cleanup");
    const terminal = await bounded(channel.completed);
    failure(terminal, "internal_failure");
    failure(await bounded(channel.send("after refusal")), "internal_failure");
    failure(await bounded(scope.closeAsync()), "internal_failure");
    const refusedRemovals = removals;
    refusing = false;
    unwrap(await bounded(channel.cancel()));
    assert.ok(removals > refusedRemovals, "cleanup retry must remove the retained listener");
    assert.strictEqual(await channel.completed, terminal);
    failure(await bounded(channel.receive()), "internal_failure");
    unwrap(await bounded(scope.closeAsync()));
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("task channel closeSender rejects unaccepted sends and retires only after accepted buffer drains", async t => {
  const { scope, snapshot } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 2 }));
  unwrap(await bounded(channel.send("one")));
  unwrap(await bounded(channel.send("two")));
  const blocked = channel.send("not admitted");
  const completion = probe(channel.completed);
  unwrap(channel.closeSender());
  failure(await bounded(blocked), "invalid_handle");
  failure(await bounded(channel.send("after close")), "invalid_handle");
  await nextTurn();
  assert.equal(completion.settled, false, "accepted buffered values keep their owner alive");
  assert.equal(snapshot().tasks.total, 1);
  assert.equal(value(await bounded(channel.receive())), "one");
  assert.equal(value(await bounded(channel.receive())), "two");
  eof(await bounded(channel.receive()));
  eof(await bounded(channel.receive()));
  unwrap(await bounded(channel.completed));
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel sender closure before deferred task entry wakes all EOF waits and retires", async t => {
  const { scope, snapshot } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel());
  const receives = [channel.receive(), channel.receive(), channel.receive()];
  unwrap(channel.closeSender());
  for (const outcome of await bounded(Promise.all(receives))) eof(outcome);
  unwrap(await bounded(channel.completed));
  assert.equal(snapshot().tasks.total, 0);
});

for (const ownerKind of ["scope", "runtime"]) {
  test(`task channel sender-close and ${ownerKind} owner-close overlap still acknowledges retirement`, async t => {
    let runtimeClosed = false;
    const { scope, runtime, snapshot } = await fixture(t, {
      runtimeAlreadyClosed: () => runtimeClosed,
    });
    const channel = unwrap(scope.createTaskChannel());
    unwrap(channel.closeSender());
    const owner = ownerKind === "scope" ? scope : runtime;
    // The normal channel retirement has started but is awaiting its actual
    // task terminal when owner cancellation arrives on the following microtask.
    const receipt = await bounded(Promise.resolve().then(() => owner.closeAsync()));
    unwrap(receipt);
    runtimeClosed = ownerKind === "runtime";
    const terminal = await bounded(channel.completed);
    assert.ok(terminal.outcome === "ok" || terminal.outcome === "cancelled");
    assert.equal(snapshot().tasks.total, 0);
  });

  test(`task channel ${ownerKind} owner-close overlap preserves a refused task publication for retry`, async t => {
    let runtimeClosed = false;
    let refusing = true;
    const refusal = Object.freeze({ outcome: "err", failure: Object.freeze({
      code: "internal_failure", recoverability: "transient", message: "overlapping channel retirement refused",
    }) });
    const { scope, runtime, snapshot } = await fixture(t, {
      joinInterceptor() { return refusing ? refusal : undefined; },
      beforeCleanup() { refusing = false; },
      runtimeAlreadyClosed: () => runtimeClosed,
    });
    const channel = unwrap(scope.createTaskChannel());
    unwrap(channel.closeSender());
    const owner = ownerKind === "scope" ? scope : runtime;
    const receipt = await bounded(Promise.resolve().then(() => owner.closeAsync()));
    failure(receipt, "internal_failure");
    assert.equal(snapshot().tasks.total, 1, "cancellation cannot substitute for refused ABI retirement");
    const firstTerminal = await bounded(channel.completed);
    refusing = false;
    unwrap(await bounded(owner.closeAsync()));
    runtimeClosed = ownerKind === "runtime";
    assert.equal(snapshot().tasks.total, 0);
    assert.strictEqual(await channel.completed, firstTerminal);
  });
}

test("task channel empty sender close revokes an unfired fairness turn without waiting for it", async t => {
  const turns = controlledTurns();
  const { scope, snapshot } = await fixture(t, { globals: {
    setTimeout: turns.setTimeout, clearTimeout: turns.clearTimeout,
  } });
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  for (let index = 0; index < 32; index += 1) {
    unwrap(await bounded(channel.send(index)));
    assert.equal(value(await bounded(channel.receive())), index);
  }
  const receive = channel.receive();
  const send = channel.send("not admitted before the scheduled turn");
  assert.equal(turns.pending.size, 1);
  const staleCallback = turns.scheduled.at(-1).callback;
  unwrap(channel.closeSender());
  failure(await bounded(send), "invalid_handle");
  eof(await bounded(receive));
  unwrap(await bounded(channel.completed));
  assert.equal(turns.pending.size, 0, "empty closed channel must revoke its timer");
  staleCallback();
  eof(await bounded(channel.receive()));
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel cancellation before callback entry releases waits and discards unconsumed buffer", async t => {
  const { scope, snapshot } = await fixture(t);
  const sends = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const receives = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const accepted = sends.send("discarded on owner cancellation");
  const waitingSend = sends.send("never accepted");
  const waitingReceive = receives.receive();
  const closing = [sends.cancel(), receives.cancel()];
  unwrap(await bounded(accepted));
  cancelled(await bounded(waitingSend), "task_channel_cancel");
  cancelled(await bounded(waitingReceive), "task_channel_cancel");
  for (const result of await bounded(Promise.all(closing))) unwrap(result);
  cancelled(await bounded(sends.completed), "task_channel_cancel");
  cancelled(await bounded(receives.completed), "task_channel_cancel");
  cancelled(await bounded(sends.receive()), "task_channel_cancel");
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel scope close drains its own channel without cancelling unrelated work", async t => {
  const release = deferred();
  let unrelatedSignal;
  const { scope, runtime, snapshot } = await fixture(t, { beforeCleanup: () => release.resolve() });
  const sibling = unwrap(runtime.enterScope("unrelated-sibling"));
  const unrelated = unwrap(sibling.runTask(signal => {
    unrelatedSignal = signal;
    return release.promise;
  }));
  const channel = unwrap(scope.createTaskChannel());
  const receive = channel.receive();
  unwrap(await bounded(scope.closeAsync()));
  cancelled(await bounded(receive));
  cancelled(await bounded(channel.completed));
  assert.equal(unrelatedSignal.aborted, false);
  assert.equal(snapshot().tasks.total, 1);
  release.resolve("unrelated result");
  assert.equal(unwrap(await bounded(unrelated.completed)), "unrelated result");
  unwrap(await bounded(sibling.closeAsync()));
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel refused admission returns the actual refusal and installs no lifetime task", async t => {
  const refusal = Object.freeze({ outcome: "err", failure: Object.freeze({
    code: "capability_denied", recoverability: "transient", message: "task channel admission refused",
  }) });
  let refusing = true;
  const { scope, snapshot } = await fixture(t, {
    spawnInterceptor() { return refusing ? refusal : undefined; },
    beforeCleanup() { refusing = false; },
  });
  assert.strictEqual(scope.createTaskChannel(), refusal);
  assert.equal(snapshot().tasks.total, 0);
  refusing = false;
  await finish(unwrap(scope.createTaskChannel()));
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel retains a refused publication for retry without repeating accepted delivery", async t => {
  const refusal = Object.freeze({ outcome: "err", failure: Object.freeze({
    code: "internal_failure", recoverability: "transient", message: "task channel publication refused",
  }) });
  let refusing = true;
  const { scope, snapshot } = await fixture(t, {
    joinInterceptor() { return refusing ? refusal : undefined; },
    beforeCleanup() { refusing = false; },
  });
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const marker = {};
  unwrap(await bounded(channel.send(marker)));
  unwrap(channel.closeSender());
  assert.strictEqual(value(await bounded(channel.receive())), marker);
  const terminal = await bounded(channel.completed);
  failure(terminal, "internal_failure");
  assert.equal(snapshot().tasks.total, 1, "publication refusal must retain the actual WASM owner");
  refusing = false;
  unwrap(await bounded(channel.cancel()));
  assert.equal(snapshot().tasks.total, 0);
  assert.strictEqual(await channel.completed, terminal, "retry cannot rewrite the first terminal receipt");
});

test("task channel reserves bounded capacity before constructing expensive producer values", async t => {
  const { scope, snapshot } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const retained = unwrap(await bounded(channel.reserve()));
  let constructed = 0;
  const marker = {};
  const producer = (async () => {
    const permit = unwrap(await channel.reserve());
    try {
      constructed += 1;
      return permit.commit(marker);
    } finally { unwrap(permit.release()); }
  })();
  await nextTurn();
  assert.equal(constructed, 0);
  assert.equal(snapshot().tasks.total, 1, "reservations share the real channel lifetime task");
  unwrap(retained.release());
  unwrap(await bounded(producer));
  assert.equal(constructed, 1);
  assert.strictEqual(value(await bounded(channel.receive())), marker);
  await finish(channel);
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel interleaves pending sends and reservations in one FIFO admission queue", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const first = unwrap(await bounded(channel.reserve()));
  const sendA = channel.send("send A");
  const reserveB = channel.reserve();
  const sendC = channel.send("send C");
  const reserveD = channel.reserve();
  const b = probe(reserveB), c = probe(sendC), d = probe(reserveD);
  unwrap(first.release());
  unwrap(await bounded(sendA));
  assert.equal(b.settled, false);
  assert.equal(c.settled, false);
  assert.equal(d.settled, false);
  assert.equal(value(await bounded(channel.receive())), "send A");
  const second = unwrap(await bounded(reserveB));
  assert.equal(c.settled, false);
  unwrap(second.commit("reserved B"));
  assert.equal(value(await bounded(channel.receive())), "reserved B");
  unwrap(await bounded(sendC));
  assert.equal(d.settled, false);
  assert.equal(value(await bounded(channel.receive())), "send C");
  unwrap(unwrap(await bounded(reserveD)).release());
  await finish(channel);
});

test("task channel reservation grants own credits, not delivery positions", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 3 }));
  const first = unwrap(await bounded(channel.reserve()));
  const second = unwrap(await bounded(channel.reserve()));
  unwrap(second.commit("second grant committed first"));
  unwrap(await bounded(channel.send("ordinary send committed second")));
  unwrap(first.commit("first grant committed last"));
  assert.equal(value(await bounded(channel.receive())), "second grant committed first");
  assert.equal(value(await bounded(channel.receive())), "ordinary send committed second");
  assert.equal(value(await bounded(channel.receive())), "first grant committed last");
  await finish(channel);
});

test("task channel sends and reservations exhaust the same bounded pending quota", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1, maxPendingSends: 2 }));
  const permit = unwrap(await bounded(channel.reserve()));
  const controller = new AbortController();
  const sending = channel.send("cancelled", { signal: controller.signal });
  const reserving = channel.reserve();
  failure(await bounded(channel.reserve()), "capability_denied");
  failure(await bounded(channel.send("overflow")), "capability_denied");
  controller.abort();
  cancelled(await bounded(sending), "task_channel_send_signal");
  const replacement = channel.reserve();
  failure(await bounded(channel.reserve()), "capability_denied");
  unwrap(channel.closeSender());
  failure(await bounded(reserving), "invalid_handle");
  failure(await bounded(replacement), "invalid_handle");
  unwrap(permit.release());
  eof(await bounded(channel.receive()));
  unwrap(await bounded(channel.completed));
});

test("task channel zero pending quota permits immediate reservations and refuses blocked reservations", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1, maxPendingSends: 0 }));
  const permit = unwrap(await bounded(channel.reserve()));
  failure(await bounded(channel.reserve()), "capability_denied");
  failure(await bounded(channel.send("no credit")), "capability_denied");
  unwrap(permit.release());
  const next = unwrap(await bounded(channel.reserve()));
  unwrap(next.commit(undefined));
  assert.equal(value(await bounded(channel.receive())), undefined);
  await finish(channel);
});

test("task channel aborted pending reservations return admission capacity without bypassing FIFO", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const held = unwrap(await bounded(channel.reserve()));
  const controller = new AbortController();
  controller.signal.addEventListener("abort", event => event.stopImmediatePropagation(), { once: true });
  const cancelledReserve = channel.reserve({ signal: controller.signal });
  const survivor = channel.reserve();
  const survivorState = probe(survivor);
  controller.abort();
  cancelled(await bounded(cancelledReserve), "task_channel_reserve_signal");
  assert.equal(survivorState.settled, false);
  unwrap(held.release());
  const permit = unwrap(await bounded(survivor));
  unwrap(permit.commit("survived"));
  assert.equal(value(await bounded(channel.receive())), "survived");
  await finish(channel);
});

test("task channel rejects preaborted and invalid reservation signals without claiming capacity", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1, maxPendingSends: 0 }));
  const controller = new AbortController();
  let reasonReads = 0;
  controller.abort(Object.defineProperty({}, "toString", {
    get() { reasonReads += 1; throw new Error("reason was inspected"); },
  }));
  cancelled(await bounded(channel.reserve({ signal: controller.signal })), "task_channel_reserve_signal");
  failure(await bounded(channel.reserve({ signal: {} })), "compatibility_rejected");
  failure(await bounded(channel.reserve({ get signal() { throw new Error("invalid options"); } })), "compatibility_rejected");
  unwrap(unwrap(await bounded(channel.reserve())).release());
  assert.equal(reasonReads, 0);
  await finish(channel);
});

for (const queued of [false, true]) {
  test(`task channel ${queued ? "queued" : "immediate"} reservation survives wait abort after grant before observation`, async t => {
    const { scope } = await fixture(t);
    const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
    const held = queued ? unwrap(await bounded(channel.reserve())) : null;
    const controller = new AbortController();
    const pending = channel.reserve({ signal: controller.signal });
    if (held) unwrap(held.release());
    controller.abort();
    const permit = unwrap(await bounded(pending));
    const marker = {};
    unwrap(permit.commit(marker));
    assert.strictEqual(value(await bounded(channel.receive())), marker);
    await finish(channel);
  });
}

test("task channel permit aliases commit once and release idempotently without creating extra capacity", async t => {
  const { scope } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const permit = unwrap(await bounded(channel.reserve()));
  const alias = permit;
  const marker = { outcome: "err", failure: { code: "ordinary payload" } };
  unwrap(permit.commit(marker));
  failure(alias.commit("duplicate"), "invalid_handle");
  const pending = channel.reserve();
  const state = probe(pending);
  unwrap(alias.release());
  unwrap(alias.release());
  await nextTurn();
  assert.equal(state.settled, false, "releasing an already committed permit cannot release its buffered value");
  assert.strictEqual(value(await bounded(channel.receive())), marker);
  const next = unwrap(await bounded(pending));
  unwrap(next.release());
  unwrap(next.release());
  failure(next.commit("released"), "invalid_handle");
  const reusable = unwrap(await bounded(channel.reserve()));
  unwrap(reusable.commit("exactly one returned credit"));
  assert.equal(value(await bounded(channel.receive())), "exactly one returned credit");
  await finish(channel);
});

test("task channel graceful sender close waits for granted permits before EOF and lifetime retirement", async t => {
  const { scope, snapshot } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 2 }));
  const committed = unwrap(await bounded(channel.reserve()));
  const released = unwrap(await bounded(channel.reserve()));
  const queuedReserve = channel.reserve();
  const queuedSend = channel.send("unaccepted");
  const firstRead = channel.receive();
  const lastRead = channel.receive();
  const readState = probe(lastRead), completion = probe(channel.completed);
  unwrap(channel.closeSender());
  failure(await bounded(queuedReserve), "invalid_handle");
  failure(await bounded(queuedSend), "invalid_handle");
  failure(await bounded(channel.reserve()), "invalid_handle");
  failure(await bounded(channel.send("closed")), "invalid_handle");
  await nextTurn();
  assert.equal(readState.settled, false);
  assert.equal(completion.settled, false);
  assert.equal(snapshot().tasks.total, 1);
  unwrap(committed.commit("authorized before sender close"));
  assert.equal(value(await bounded(firstRead)), "authorized before sender close");
  assert.equal(readState.settled, false);
  assert.equal(completion.settled, false);
  unwrap(released.release());
  eof(await bounded(lastRead));
  unwrap(await bounded(channel.completed));
  assert.equal(snapshot().tasks.total, 0);
});

for (const ownerKind of ["scope", "runtime"]) {
  test(`task channel ${ownerKind} close revokes all reservations and retires bounded queued work`, async t => {
    let runtimeClosed = false;
    const { scope, runtime, snapshot } = await fixture(t, { runtimeAlreadyClosed: () => runtimeClosed });
    const channel = unwrap(scope.createTaskChannel({ capacity: 2 }));
    const permit = unwrap(await bounded(channel.reserve()));
    unwrap(await bounded(channel.send({ buffered: true })));
    const queuedReserve = channel.reserve();
    const queuedSend = channel.send({ pending: true });
    const owner = ownerKind === "scope" ? scope : runtime;
    const closing = owner.closeAsync();
    cancelled(permit.commit({ forbidden: true }), `${ownerKind}_close`);
    unwrap(permit.release());
    cancelled(await bounded(queuedReserve), `${ownerKind}_close`);
    cancelled(await bounded(queuedSend), `${ownerKind}_close`);
    unwrap(await bounded(closing));
    if (ownerKind === "runtime") runtimeClosed = true;
    cancelled(await bounded(channel.receive()), `${ownerKind}_close`);
    cancelled(await bounded(channel.completed), `${ownerKind}_close`);
    assert.equal(snapshot().tasks.total, 0);
  });
}

test("task channel cancellation before callback entry revokes an unobserved granted permit", async t => {
  const { scope, snapshot } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const pending = channel.reserve();
  const reading = channel.receive();
  const cancelling = channel.cancel();
  const permit = unwrap(await bounded(pending));
  cancelled(permit.commit("after cancellation"), "task_channel_cancel");
  unwrap(permit.release());
  cancelled(await bounded(reading), "task_channel_cancel");
  unwrap(await bounded(cancelling));
  assert.equal(snapshot().tasks.total, 0);
});

test("task channel reservation shutdown retries refused ABI retirement without reviving credits", async t => {
  const refusal = Object.freeze({ outcome: "err", failure: Object.freeze({
    code: "internal_failure", recoverability: "transient", message: "reservation retirement refused",
  }) });
  let refusing = true;
  const { scope, snapshot } = await fixture(t, {
    joinInterceptor() { return refusing ? refusal : undefined; },
    beforeCleanup() { refusing = false; },
  });
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const permit = unwrap(await bounded(channel.reserve()));
  const waiting = channel.reserve();
  failure(await bounded(channel.cancel()), "internal_failure");
  cancelled(await bounded(waiting), "task_channel_cancel");
  cancelled(permit.commit("must stay revoked"), "task_channel_cancel");
  unwrap(permit.release());
  assert.equal(snapshot().tasks.total, 1);
  const terminal = await bounded(channel.completed);
  refusing = false;
  unwrap(await bounded(channel.cancel()));
  assert.equal(snapshot().tasks.total, 0);
  assert.strictEqual(await channel.completed, terminal);
  cancelled(permit.commit("still revoked after retry"), "task_channel_cancel");
});

test("task channel ready producer/consumer pipeline yields to host timer cancellation", async t => {
  const { scope, snapshot } = await fixture(t);
  const channel = unwrap(scope.createTaskChannel({ capacity: 1 }));
  const total = 1_024;
  let consumed = 0;
  let produced = 0;
  let timerObserved = -1;
  const timer = deferred();
  const timerHandle = setTimeout(() => {
    timerObserved = consumed;
    timer.resolve(channel.cancel());
  }, 0);
  t.after(() => clearTimeout(timerHandle));
  const producer = (async () => {
    for (let index = 0; index < total; index += 1) {
      const outcome = await channel.send(index);
      if (outcome.outcome !== "ok") {
        cancelled(outcome);
        return;
      }
      produced += 1;
    }
    unwrap(channel.closeSender());
  })();
  const consumer = (async () => {
    for (;;) {
      const outcome = await channel.receive();
      if (outcome.outcome !== "ok") {
        cancelled(outcome);
        return;
      }
      const read = unwrap(outcome);
      if (read.done) return;
      assert.equal(read.value, consumed, "ready pipeline duplicated or reordered an accepted value");
      consumed += 1;
    }
  })();
  const [, , stopped] = await bounded(Promise.all([producer, consumer, timer.promise]));
  unwrap(stopped);
  assert.ok(timerObserved >= 0 && timerObserved < total,
    `host timer starved until all ${timerObserved} values were consumed`);
  assert.ok(consumed <= produced && produced - consumed <= 1);
  cancelled(await bounded(channel.completed), "task_channel_cancel");
  assert.equal(snapshot().tasks.total, 0);
});
