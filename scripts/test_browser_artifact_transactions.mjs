/**
 * Actual SDK transaction tests; no generated WASM ABI is invoked.
 * Node 24+: node --experimental-vm-modules --test scripts/test_browser_artifact_transactions.mjs
 * Requires the test-only fake-indexeddb 6.2.5 reference implementation, either
 * an installed package or an explicit source checkout (no package build):
 *   git clone https://github.com/dumbmatter/fakeIndexedDB.git /tmp/fake-indexeddb-reference
 *   git -C /tmp/fake-indexeddb-reference checkout b92592fecd760b5e3dcc0d78528b0cf8f8e7ccce
 *   ASUPERSYNC_FAKE_INDEXEDDB_SOURCE=/tmp/fake-indexeddb-reference/src/index.ts \
 *     node --experimental-vm-modules --test scripts/test_browser_artifact_transactions.mjs
 * Missing reference dependencies fail the run; IndexedDB tests are never skipped.
 * These are not browser-engine or packaged-WASM tests.
 */
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createRequire, stripTypeScriptTypes } from "node:module";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { locks } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { createContext, runInNewContext, SourceTextModule, SyntheticModule } from "node:vm";

const sdkPath = process.env.ASUPERSYNC_BROWSER_SDK_SOURCE
  ?? fileURLToPath(new URL("../packages/browser/src/index.ts", import.meta.url));
const source = readFileSync(sdkPath, "utf8");
const javascript = stripTypeScriptTypes(source, { mode: "transform" });
let indexedDbSource = process.env.ASUPERSYNC_FAKE_INDEXEDDB_SOURCE;
if (!indexedDbSource) {
  try { indexedDbSource = createRequire(import.meta.url).resolve("fake-indexeddb"); }
  catch {
    throw new Error("Artifact transaction tests require fake-indexeddb 6.2.5. Set ASUPERSYNC_FAKE_INDEXEDDB_SOURCE to the pinned checkout's src/index.ts; see this script's header.");
  }
}
let packageDirectory = dirname(resolve(indexedDbSource));
let indexedDbPackage;
while (packageDirectory !== dirname(packageDirectory)) {
  const candidate = resolve(packageDirectory, "package.json");
  if (existsSync(candidate)) {
    const metadata = JSON.parse(readFileSync(candidate, "utf8"));
    if (metadata.name === "fake-indexeddb") { indexedDbPackage = metadata; break; }
  }
  packageDirectory = dirname(packageDirectory);
}
assert.equal(indexedDbPackage?.version, "6.2.5", "use the pinned fake-indexeddb reference version");
// createRequire resolves a package's CJS export. Use its ESM sibling so the
// independent implementation can share the isolated SDK host context.
if (indexedDbSource.endsWith("/build/cjs/index.js")) {
  indexedDbSource = resolve(packageDirectory, "build/esm/index.js");
}
console.log(JSON.stringify({
  scenario_id: "browser-artifact-transactions",
  sdk_source_sha256: createHash("sha256").update(source).digest("hex"),
  profiles: ["localstorage", "fake-indexeddb"],
  indexeddb_version: indexedDbPackage.version,
  indexeddb_reference_commit: "b92592fecd760b5e3dcc0d78528b0cf8f8e7ccce",
  indexeddb_source_sha256: createHash("sha256").update(readFileSync(indexedDbSource)).digest("hex"),
  no_claim: ["browser-engine execution", "Rust dispatcher", "packaged WASM", "localStorage crash atomicity"],
}));

const globals = {
  AbortController, AbortSignal, EventTarget, ArrayBuffer, DataView, Uint8Array, URL, TextEncoder, TextDecoder,
  ReadableStream, WritableStream, WebAssembly, Error, TypeError, RangeError,
  DOMException, Blob, structuredClone, queueMicrotask, setTimeout, clearTimeout, setImmediate,
  window: {}, document: {}, isSecureContext: true,
  btoa: (value) => Buffer.from(value, "binary").toString("base64"),
  atob: (value) => Buffer.from(value, "base64").toString("binary"),
};
async function sdk(host) {
  const context = createContext({ ...globals, ...host });
  const modules = new Map();
  for (const [name, path, typescript] of [
    ["@asupersync/browser-core", "../packages/browser-core/index.js", false],
    ["./fetch.js", "../packages/browser/src/fetch.ts", true],
    ["./websocket.js", "../packages/browser/src/websocket.ts", true],
    ["./stream-pipe.js", "../packages/browser/src/stream-pipe.ts", true],
    ["./byte-pipe.js", "../packages/browser/src/byte-pipe.ts", true],
    ["@asupersync/browser-core/webtransport-streams", "../packages/browser-core/webtransport-streams.js", false],
  ]) {
    const raw = readFileSync(new URL(path, import.meta.url), "utf8");
    modules.set(name, new SourceTextModule(
      typescript ? stripTypeScriptTypes(raw, { mode: "transform" }) : raw, { context },
    ));
  }
  modules.set("./webtransport-streams.js", modules.get("@asupersync/browser-core/webtransport-streams"));
  const names = ["default", "abi_fingerprint", "abi_version", "fetch_request",
    "runtime_close", "runtime_create", "scope_close", "scope_enter", "task_cancel",
    "task_join", "task_spawn", "websocket_cancel", "websocket_close", "websocket_open",
    "websocket_recv", "websocket_send"];
  modules.set("./asupersync.js", new SyntheticModule(names, function () {
    for (const name of names) this.setExport(name, () => { throw new Error(`unexpected ABI call: ${name}`); });
  }, { context }));
  const module = new SourceTextModule(javascript, { context, identifier: sdkPath });
  await module.link((specifier) => {
    assert.ok(modules.has(specifier), `unhandled SDK import ${specifier}`);
    return modules.get(specifier);
  });
  await module.evaluate();
  return module.namespace;
}

let referenceSourceReported = false;
async function independentIndexedDb() {
  const context = createContext(globals);
  const modules = new Map();
  const sources = new Map();
  function load(path) {
    if (!modules.has(path)) {
      const source = readFileSync(path, "utf8");
      sources.set(path, source);
      modules.set(path, new SourceTextModule(
        path.endsWith(".ts")
          ? stripTypeScriptTypes(source, { mode: "transform" }) : source,
        { context, identifier: path },
      ));
    }
    return modules.get(path);
  }
  const module = load(resolve(indexedDbSource));
  await module.link((specifier, parent) => {
    assert.ok(specifier.startsWith("."), `unexpected IndexedDB dependency ${specifier}`);
    const path = resolve(dirname(parent.identifier), specifier);
    return load(existsSync(path) ? path : path.replace(/\.js$/u, ".ts"));
  });
  await module.evaluate();
  if (!referenceSourceReported) {
    const hash = createHash("sha256");
    for (const [path, raw] of [...sources].sort(([left], [right]) => left.localeCompare(right))) {
      hash.update(path.slice(packageDirectory.length));
      hash.update("\0");
      hash.update(raw);
      hash.update("\0");
    }
    console.log(JSON.stringify({ indexeddb_loaded_modules: sources.size, indexeddb_loaded_source_sha256: hash.digest("hex") }));
    referenceSourceReported = true;
  }
  return module.namespace;
}

const logicalKey = (raw) => typeof raw === "string"
  ? Buffer.from(raw.split(":").at(-1), "base64url").toString("utf8") : null;
async function environment(backend) {
  const values = new Map();
  let failGet;
  let failDelete;
  let failSet;
  let mutationObserver;
  let readObserver;
  let writeObserver;
  let transactionObserver;
  let abortPut;
  let storageQuota = Infinity;
  const localStorage = {
    get length() { return values.size; },
    key(index) { return [...values.keys()][index] ?? null; },
    getItem(key) {
      if (failGet?.(logicalKey(key))) { failGet = undefined; throw new DOMException("injected read failure", "UnknownError"); }
      return values.get(key) ?? null;
    },
    setItem(key, value) {
      if (failSet?.(logicalKey(key))) { failSet = undefined; throw new DOMException("injected write failure", "QuotaExceededError"); }
      const projected = [...values].reduce((total, [raw, stored]) =>
        total + (raw === key ? 0 : raw.length + stored.length), key.length + value.length);
      if (projected > storageQuota) throw new DOMException("storage quota exceeded", "QuotaExceededError");
      values.set(key, value);
      mutationObserver?.({ operation: "set", key: logicalKey(key), values: new Map(values) });
    },
    removeItem(key) {
      if (failDelete?.(logicalKey(key))) { failDelete = undefined; throw new DOMException("injected deletion failure", "UnknownError"); }
      values.delete(key);
      mutationObserver?.({ operation: "delete", key: logicalKey(key), values: new Map(values) });
    },
  };
  const host = { ...globals, localStorage };
  if (backend === "indexeddb") {
    const idb = await independentIndexedDb();
    host.indexedDB = new idb.IDBFactory();
    host.IDBKeyRange = idb.IDBKeyRange;
    const originalTransaction = idb.IDBDatabase.prototype.transaction;
    idb.IDBDatabase.prototype.transaction = function (...arguments_) {
      const transaction = originalTransaction.apply(this, arguments_);
      transactionObserver?.(transaction, arguments_[1]);
      return transaction;
    };
    const originalGet = idb.IDBObjectStore.prototype.get;
    idb.IDBObjectStore.prototype.get = function (key) {
      if (failGet?.(logicalKey(key))) { failGet = undefined; throw new DOMException("injected read failure", "UnknownError"); }
      const request = originalGet.call(this, key);
      request.addEventListener("success", () => readObserver?.(logicalKey(key), this.transaction));
      return request;
    };
    const originalDelete = idb.IDBObjectStore.prototype.delete;
    idb.IDBObjectStore.prototype.delete = function (key) {
      if (failDelete?.(logicalKey(key))) { failDelete = undefined; throw new DOMException("injected deletion failure", "UnknownError"); }
      return originalDelete.call(this, key);
    };
    const originalPut = idb.IDBObjectStore.prototype.put;
    idb.IDBObjectStore.prototype.put = function (value, key) {
      if (failSet?.(logicalKey(key))) { failSet = undefined; throw new DOMException("injected write failure", "QuotaExceededError"); }
      const request = originalPut.call(this, value, key);
      request.addEventListener("success", () => writeObserver?.(logicalKey(key), this.transaction));
      if (abortPut?.(logicalKey(key))) {
        abortPut = undefined;
        request.addEventListener("success", () => this.transaction.abort());
      }
      return request;
    };
  }
  const api = await sdk(host);
  const store = (retention = {}, namespace = "transactions") => new api.BrowserArtifactStore({
    backend, globalObject: host, namespace, retention,
  });
  return {
    api, host, values, store,
    failGet: (predicate) => { failGet = predicate; },
    failDelete: (predicate) => { failDelete = predicate; },
    failSet: (predicate) => { failSet = predicate; },
    observeMutations: (observer) => { mutationObserver = observer; },
    observeReads: (observer) => { readObserver = observer; },
    observeWrites: (observer) => { writeObserver = observer; },
    observeTransactions: (observer) => { transactionObserver = observer; },
    abortAfterPut: (predicate) => { abortPut = predicate; },
    setStorageQuota: (quota) => { storageQuota = quota; },
  };
}

const custom = (id, value = id) => ({ kind: "custom", id, value });
const ids = (records) => Array.from(records, (record) => record.id).sort();
const bytesText = (bytes) => new TextDecoder().decode(bytes);
function artifactError(error, reason) {
  assert.equal(error.code, "ASUPERSYNC_BROWSER_ARTIFACT_OPERATION_FAILED");
  assert.equal(error.diagnostics.reason, reason);
  return true;
}
async function consistent(store) {
  const records = await store.listArtifacts();
  const archive = await store.exportArchive();
  assert.deepEqual(ids(records), ids(archive.archive.artifacts.map((entry) => entry.artifact)));
  const raw = await store.storage.listKeys(store.namespace);
  assert.equal(raw.length, records.length + (records.length ? 1 : 0), "no orphan or missing payload keys");
  for (const record of records) {
    assert.equal((await store.exportArtifact(record.id)).bytes.byteLength, record.byteLength);
  }
  return records;
}

async function corruptStoredValue(env, store, logical = "__artifact_index__") {
  if (store.storage.backend === "localstorage") {
    const rawKey = [...env.values.keys()].find((key) => logicalKey(key) === logical &&
      Buffer.from(key.split(":").at(-2), "base64url").toString("utf8") === store.namespace);
    assert.ok(rawKey, "the value must already be persisted");
    // Use the real host decoder: Buffer.from is deliberately more permissive
    // than the browser atob boundary for invalid Base64.
    env.host.atob = atob;
    env.values.set(rawKey, "invalid base64 %");
    return;
  }
  const database = await new Promise((resolve, reject) => {
    const request = env.host.indexedDB.open(store.storage.dbName, store.storage.version);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    await new Promise((resolve, reject) => {
      const transaction = database.transaction(store.storage.storeName, "readwrite");
      const objectStore = transaction.objectStore(store.storage.storeName);
      transaction.oncomplete = resolve;
      transaction.onabort = () => reject(transaction.error);
      const request = objectStore.getAllKeys();
      request.onsuccess = () => {
        const rawKey = request.result.find((key) => logicalKey(key) === logical &&
          Buffer.from(key.split(":").at(-2), "base64url").toString("utf8") === store.namespace);
        assert.ok(rawKey, "the value must already be persisted");
        // A foreign client can store structured-cloneable non-byte values.
        objectStore.put({ invalid: "not a BrowserStorage byte value" }, rawKey);
      };
    });
  } finally { database.close(); }
}

for (const backend of ["localstorage", "indexeddb"]) {
  test(`${backend}: artifact retention rejects unrepresentable bounds and unknown strategies`, async () => {
    const env = await environment(backend);
    for (const key of ["maxArtifacts", "maxArtifactBytes", "maxTotalBytes"]) {
      for (const value of [NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1, "2"]) {
        assert.throws(() => env.store({ [key]: value }), new RegExp(key));
      }
    }
    assert.throws(() => env.store({ quotaStrategy: "unknown" }), /quotaStrategy/u);
    const store = env.store({ maxArtifacts: 1.9, maxTotalBytes: 12, maxArtifactBytes: 3000 });
    assert.deepEqual({ ...store.retentionPolicy() }, {
      maxArtifacts: 1, maxTotalBytes: 1024, maxArtifactBytes: 1024, quotaStrategy: "evict_oldest",
    });
    const restored = env.store({}, "roundtrip");
    await store.persistArtifact(custom("one"));
    await restored.importArchive((await store.exportArchive()).bytes);
    assert.deepEqual(ids(await restored.listArtifacts()), ["one"]);
  });

  test(`${backend}: editing exported archive metadata cannot change live artifact retention`, async () => {
    const env = await environment(backend);
    const store = env.store({ maxArtifacts: 1, quotaStrategy: "fail" });
    await store.persistArtifact(custom("original"));
    const exported = await store.exportArchive();
    exported.archive.retention.maxArtifacts = 2;
    await assert.rejects(store.persistArtifact(custom("second")), error => artifactError(error, "quota_exceeded"));
    assert.equal(store.retentionPolicy().maxArtifacts, 1);
    assert.deepEqual(ids(await store.listArtifacts()), ["original"]);
  });

  test(`${backend}: storage.set owns accepted bytes before asynchronous host admission`, async () => {
    const env = await environment(backend);
    const storage = env.store().storage;
    const bytes = Uint8Array.of(1, 2, 3);
    const openings = [];
    if (backend === "indexeddb") {
      const open = env.host.indexedDB.open;
      env.host.indexedDB.open = function (...args) {
        const request = open.apply(this, args);
        openings.push(request);
        return request;
      };
    }
    const pending = storage.set("storage-snapshots", "value", bytes);
    if (backend === "indexeddb") {
      assert.equal(openings.length, 1, "the write must reach database admission");
      assert.equal(openings[0].readyState, "pending", "mutate before database open completes");
    }
    bytes.fill(9);
    await pending;
    assert.deepEqual(Array.from(await storage.get("storage-snapshots", "value")), [1, 2, 3]);
  });

  test(`${backend}: storage.set snapshots exact subview bytes before caller transfer`, async () => {
    const env = await environment(backend);
    const storage = env.store().storage;
    for (const [name, makeValue, expected] of [
      ["uint8", bytes => bytes.subarray(2, 6), [1, 2, 3, 4]],
      ["uint16", bytes => new Uint16Array(bytes.buffer, 2, 2), [1, 2, 3, 4]],
      ["dataview", bytes => new DataView(bytes.buffer, 2, 4), [1, 2, 3, 4]],
      ["buffer", bytes => bytes.buffer, [91, 92, 1, 2, 3, 4, 93, 94]],
    ]) {
      const bytes = Uint8Array.of(91, 92, 1, 2, 3, 4, 93, 94);
      const pending = storage.set("storage-snapshots", name, makeValue(bytes));
      bytes.fill(9);
      structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
      assert.equal(bytes.buffer.byteLength, 0, "the caller really detached its buffer");
      await pending;
      const stored = await storage.get("storage-snapshots", name);
      assert.deepEqual(Array.from(stored), expected, name);
      assert.equal(stored.byteOffset, 0, "stored values own compact buffers");
      assert.equal(stored.buffer.byteLength, expected.length, "adjacent bytes must not persist");
    }
  });

  test(`${backend}: storage.set snapshots each write when a producer reuses one buffer`, async () => {
    const env = await environment(backend);
    const storage = env.store().storage;
    const bytes = Uint8Array.of(0, 7, 8);
    const pending = [];
    for (let index = 1; index <= 4; index += 1) {
      bytes[0] = index;
      pending.push(storage.set("storage-snapshots", `chunk-${index}`, bytes));
    }
    bytes.fill(9);
    await Promise.all(pending);
    for (let index = 1; index <= 4; index += 1) {
      assert.deepEqual(Array.from(await storage.get("storage-snapshots", `chunk-${index}`)), [index, 7, 8]);
    }
  });

  test(`${backend}: storage.set refuses already detached inputs without changing persisted data`, async () => {
    const env = await environment(backend);
    const storage = env.store().storage;
    await storage.set("storage-snapshots", "value", [4, 5]);
    const bytes = Uint8Array.of(1, 2, 3);
    const view = new DataView(bytes.buffer);
    const buffer = bytes.buffer;
    structuredClone(buffer, { transfer: [buffer] });
    for (const value of [bytes, view, buffer]) {
      await assert.rejects(storage.set("storage-snapshots", "value", value), error => error.name === "TypeError");
    }
    assert.deepEqual(Array.from(await storage.get("storage-snapshots", "value")), [4, 5]);
    assert.deepEqual(Array.from(await storage.listKeys("storage-snapshots")), ["value"]);
  });

  test(`${backend}: storage.set write refusal preserves the old value and later snapshots`, async () => {
    const env = await environment(backend);
    const storage = env.store().storage;
    await storage.set("storage-snapshots", "value", [4, 5]);
    let refused = 0;
    env.failSet(key => {
      if (key !== "value") return false;
      refused += 1;
      return true;
    });
    const bytes = Uint8Array.of(1, 2, 3);
    const pending = storage.set("storage-snapshots", "value", bytes);
    structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
    await assert.rejects(pending, error => {
      assert.equal(error.code, "ASUPERSYNC_BROWSER_STORAGE_OPERATION_FAILED");
      assert.equal(error.diagnostics.operation, "set");
      return true;
    });
    assert.equal(refused, 1, "exercise the host write refusal, not a detached-buffer error");
    assert.deepEqual(Array.from(await storage.get("storage-snapshots", "value")), [4, 5]);
    const next = Uint8Array.of(6, 7);
    const retry = storage.set("storage-snapshots", "value", next);
    next.fill(9);
    await retry;
    assert.deepEqual(Array.from(await storage.get("storage-snapshots", "value")), [6, 7]);
  });

  test(`${backend}: storage.set preserves foreign-realm views and owned byte arrays`, async () => {
    const env = await environment(backend);
    const storage = env.store().storage;
    const foreign = runInNewContext("new Uint8Array([91, 1, 2, 3, 92])");
    const array = [4, 5, 6];
    const pending = [
      storage.set("storage-snapshots", "foreign", foreign.subarray(1, 4)),
      storage.set("storage-snapshots", "array", array),
    ];
    foreign.fill(9);
    array.fill(9);
    await Promise.all(pending);
    assert.deepEqual(Array.from(await storage.get("storage-snapshots", "foreign")), [1, 2, 3]);
    assert.deepEqual(Array.from(await storage.get("storage-snapshots", "array")), [4, 5, 6]);
  });

  test(`${backend}: concurrent independent writers preserve every successful artifact and sequence`, async () => {
    const env = await environment(backend);
    const first = env.store();
    const otherApi = await sdk(env.host);
    const second = new otherApi.BrowserArtifactStore({ backend, globalObject: env.host, namespace: first.namespace });
    const requests = Array.from({ length: 12 }, (_, index) => custom(`item-${index}`, `payload-${index}`));
    const results = await Promise.all(requests.map((request, index) => (index % 2 ? first : second).persistArtifact(request)));
    assert.equal(new Set(results.map((result) => result.artifact.sequence)).size, 12);
    assert.deepEqual(ids(await consistent(first)), requests.map((request) => request.id).sort());
    for (const request of requests) assert.equal(bytesText((await second.exportArtifact(request.id)).bytes), request.value);
  });

  test(`${backend}: automatic IDs preserve restored artifacts across concurrent appends`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "source");
    for (const value of ["one", "two", "three", "four"]) {
      await source.persistArtifact({ kind: "custom", value });
    }
    await source.deleteArtifact("custom-000001");
    await source.deleteArtifact("custom-000002");
    const destination = env.store();
    await destination.importArchive((await source.exportArchive()).archive);
    const appended = await Promise.all(["five", "six"].map((value) =>
      env.store().persistArtifact({ kind: "custom", value })));
    assert.deepEqual(ids(appended.map(result => result.artifact)), ["custom-000005", "custom-000006"]);
    assert.deepEqual(ids(await consistent(destination)), ["custom-000003", "custom-000004", "custom-000005", "custom-000006"]);
    assert.equal(bytesText((await destination.exportArtifact("custom-000003")).bytes), "three");
    assert.equal(bytesText((await destination.exportArtifact("custom-000004")).bytes), "four");
  });

  test(`${backend}: generated IDs obey append quotas while explicit replacement remains available`, async () => {
    const env = await environment(backend);
    const store = env.store({ maxArtifacts: 1, quotaStrategy: "fail" });
    await store.persistArtifact(custom("custom-000002", "keep"));
    await assert.rejects(store.persistArtifact({ kind: "custom", value: "append" }),
      (error) => artifactError(error, "quota_exceeded"));
    assert.equal(bytesText((await store.exportArtifact("custom-000002")).bytes), "keep");
    const replacement = await store.persistArtifact(custom("custom-000002", "updated"));
    assert.equal(replacement.artifact.sequence, 2);
    assert.equal(bytesText((await store.exportArtifact("custom-000002")).bytes), "updated");
  });

  test(`${backend}: a reserved last safe automatic ID fails without altering the index`, async () => {
    const env = await environment(backend);
    const store = env.store();
    const reserved = `custom-${Number.MAX_SAFE_INTEGER}`;
    await store.persistArtifact(custom(reserved));
    const index = JSON.parse(bytesText(await store.storage.get(store.namespace, "__artifact_index__")));
    index.nextSequence = Number.MAX_SAFE_INTEGER - 1;
    const raw = new TextEncoder().encode(JSON.stringify(index));
    await store.storage.set(store.namespace, "__artifact_index__", raw);
    await assert.rejects(store.persistArtifact({ kind: "custom", value: "append" }),
      (error) => artifactError(error, "corrupt_index"));
    assert.deepEqual(Array.from(await store.storage.get(store.namespace, "__artifact_index__")), Array.from(raw));
    assert.deepEqual(ids(await consistent(store)), [reserved]);
  });

  test(`${backend}: concurrent admission cannot exceed artifact count quota`, async () => {
    const env = await environment(backend);
    const first = env.store({ maxArtifacts: 1, quotaStrategy: "fail" });
    const second = env.store({ maxArtifacts: 1, quotaStrategy: "fail" });
    const results = await Promise.allSettled([first.persistArtifact(custom("first")), second.persistArtifact(custom("second"))]);
    assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
    const rejected = results.find((result) => result.status === "rejected");
    artifactError(rejected.reason, "quota_exceeded");
    assert.equal((await consistent(first)).length, 1);
  });

  test(`${backend}: concurrent admission cannot exceed byte quota`, async () => {
    const env = await environment(backend);
    const retention = { maxTotalBytes: 1024, maxArtifactBytes: 1024, quotaStrategy: "fail" };
    const results = await Promise.allSettled([
      env.store(retention).persistArtifact(custom("first", "a".repeat(700))),
      env.store(retention).persistArtifact(custom("second", "b".repeat(700))),
    ]);
    assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
    artifactError(results.find((result) => result.status === "rejected").reason, "quota_exceeded");
    assert.equal((await consistent(env.store(retention)))[0].byteLength, 700);
  });

  test(`${backend}: concurrent eviction retains latest committed artifacts without orphan bytes`, async () => {
    const env = await environment(backend);
    const retention = { maxArtifacts: 2, quotaStrategy: "evict_oldest" };
    const results = await Promise.all(Array.from({ length: 6 }, (_, index) =>
      env.store(retention).persistArtifact(custom(`item-${index}`))));
    const latest = results.sort((left, right) => right.artifact.sequence - left.artifact.sequence).slice(0, 2);
    assert.deepEqual(ids(await consistent(env.store(retention))), ids(latest.map((result) => result.artifact)));
  });

  test(`${backend}: delete and persist cannot resurrect a deleted index entry`, async () => {
    const env = await environment(backend);
    const first = env.store();
    const second = env.store();
    await first.persistArtifact(custom("first"));
    await first.persistArtifact(custom("second"));
    const [deleted] = await Promise.all([first.deleteArtifact("first"), second.persistArtifact(custom("third"))]);
    assert.equal(deleted, true);
    assert.deepEqual(ids(await consistent(first)), ["second", "third"]);
  });

  test(`${backend}: archive reads one consistent snapshot during deletion`, async () => {
    const env = await environment(backend);
    const first = env.store();
    await first.persistArtifact(custom("first"));
    await first.persistArtifact(custom("second"));
    const [exported] = await Promise.all([first.exportArchive(), env.store().deleteArtifact("first")]);
    const archivedIds = ids(exported.archive.artifacts.map((entry) => entry.artifact));
    assert.ok(JSON.stringify(archivedIds) === '["first","second"]' || JSON.stringify(archivedIds) === '["second"]');
    for (const entry of exported.archive.artifacts) {
      assert.equal(Buffer.from(entry.payloadBase64, "base64").toString(), entry.artifact.id);
    }
    assert.deepEqual(ids(await consistent(first)), ["second"]);
  });

  test(`${backend}: concurrent namespace clears count each artifact once`, async () => {
    const env = await environment(backend);
    const first = env.store();
    await first.persistArtifact(custom("first"));
    await first.persistArtifact(custom("second"));
    const counts = await Promise.all([first.clearArtifacts(), env.store().clearArtifacts()]);
    assert.deepEqual(counts.sort(), [0, 2]);
    assert.deepEqual(ids(await consistent(first)), []);
  });

  test(`${backend}: persist snapshots bytes before waiting for admission`, async () => {
    const env = await environment(backend);
    const store = env.store();
    const bytes = Uint8Array.of(1, 2, 3);
    const pending = store.persistArtifact(custom("snapshot", bytes));
    bytes.fill(9);
    await pending;
    assert.deepEqual(Array.from((await store.exportArtifact("snapshot")).bytes), [1, 2, 3]);
  });

  test(`${backend}: failed index publication restores original artifact and quota`, async () => {
    const env = await environment(backend);
    const store = env.store({ maxArtifacts: 1 });
    await store.persistArtifact(custom("original", "old payload"));
    env.failSet((key) => key === "__artifact_index__");
    await assert.rejects(store.persistArtifact(custom("replacement")), (error) => artifactError(error, "quota_exceeded"));
    assert.deepEqual(ids(await consistent(store)), ["original"]);
    assert.equal(bytesText((await store.exportArtifact("original")).bytes), "old payload");
    await store.persistArtifact(custom("recovered"));
    assert.deepEqual(ids(await consistent(store)), ["recovered"]);
  });

  test(`${backend}: failed eviction rolls back the entire replacement`, async () => {
    const env = await environment(backend);
    const store = env.store({ maxArtifacts: 1 });
    await store.persistArtifact(custom("original"));
    const originalPayload = (await store.storage.listKeys(store.namespace)).find((key) => key.startsWith("artifact:"));
    env.failDelete((key) => key === originalPayload);
    await assert.rejects(store.persistArtifact(custom("replacement")), (error) => artifactError(error, "storage_failed"));
    assert.deepEqual(ids(await consistent(store)), ["original"]);
    assert.equal(bytesText((await store.exportArtifact("original")).bytes), "original");
  });

  test(`${backend}: failed payload deletion retains its live index entry`, async () => {
    const env = await environment(backend);
    const store = env.store();
    await store.persistArtifact(custom("original"));
    const originalPayload = (await store.storage.listKeys(store.namespace)).find((key) => key.startsWith("artifact:"));
    env.failDelete((key) => key === originalPayload);
    await assert.rejects(store.deleteArtifact("original"), (error) => artifactError(error, "storage_failed"));
    assert.deepEqual(ids(await consistent(store)), ["original"]);
    assert.equal(await store.deleteArtifact("original"), true);
    assert.deepEqual(ids(await consistent(store)), []);
  });

  test(`${backend}: corrupt counters and payload aliases fail before mutation`, async () => {
    const env = await environment(backend);
    const store = env.store();
    await store.persistArtifact(custom("original"));
    const raw = await store.storage.get(store.namespace, "__artifact_index__");
    for (const mutate of [
      (index) => { index.nextSequence = Number.MAX_SAFE_INTEGER; },
      (index) => { index.entries[0].byteLength = -1; },
      (index) => { index.entries[0].payloadKey = "__artifact_index__"; },
      (index) => { index.entries.push({ ...index.entries[0] }); },
    ]) {
      const index = JSON.parse(bytesText(raw));
      mutate(index);
      const corrupt = new TextEncoder().encode(JSON.stringify(index));
      await store.storage.set(store.namespace, "__artifact_index__", corrupt);
      await assert.rejects(store.persistArtifact(custom("replacement")), (error) => artifactError(error, "corrupt_index"));
      assert.deepEqual(Array.from(await store.storage.get(store.namespace, "__artifact_index__")), Array.from(corrupt));
      assert.equal((await store.storage.listKeys(store.namespace)).length, 2);
    }
    await store.storage.set(store.namespace, "__artifact_index__", raw);
    assert.deepEqual(ids(await consistent(store)), ["original"]);
  });

  test(`${backend}: corrupt-index recovery clears only its namespace`, async () => {
    const env = await environment(backend);
    const store = env.store();
    const other = env.store({}, "other");
    await store.persistArtifact(custom("original"));
    await other.persistArtifact(custom("untouched"));
    await store.storage.set(store.namespace, "__artifact_index__", new TextEncoder().encode("not json"));
    assert.equal(await store.clearArtifacts(), 1);
    assert.deepEqual(ids(await consistent(store)), []);
    assert.deepEqual(ids(await consistent(other)), ["untouched"]);
  });

  test(`${backend}: corrupt stored index bytes cannot wedge explicit recovery`, async () => {
    const env = await environment(backend);
    const store = env.store();
    const other = env.store({}, "other");
    await store.persistArtifact(custom("original"));
    await other.persistArtifact(custom("untouched"));
    await corruptStoredValue(env, store);
    assert.equal(await store.clearArtifacts(), 1);
    assert.deepEqual(ids(await consistent(store)), []);
    assert.deepEqual(ids(await consistent(other)), ["untouched"]);
    await store.persistArtifact(custom("recovered"));
    assert.equal(bytesText((await store.exportArtifact("recovered")).bytes), "recovered");
  });

  test(`${backend}: corrupt stored index bytes report recovery-capable diagnostics`, async () => {
    const env = await environment(backend);
    const store = env.store();
    await store.persistArtifact(custom("original"));
    await corruptStoredValue(env, store);
    for (const operation of [
      () => store.listArtifacts(),
      () => store.exportArchive(),
      () => store.persistArtifact(custom("replacement")),
      () => store.deleteArtifact("original"),
    ]) {
      await assert.rejects(operation(), (error) => artifactError(error, "corrupt_index"));
    }
    assert.equal((await store.storage.listKeys(store.namespace)).length, 2,
      "observing corruption must not silently discard persisted artifacts");
  });

  test(`${backend}: failed index I/O cannot trigger destructive corruption recovery`, async () => {
    const env = await environment(backend);
    const store = env.store();
    await store.persistArtifact(custom("original"));
    env.failGet((key) => key === "__artifact_index__");
    await assert.rejects(store.clearArtifacts(), (error) => artifactError(error, "storage_failed"));
    assert.deepEqual(ids(await consistent(store)), ["original"]);
    assert.equal(bytesText((await store.exportArtifact("original")).bytes), "original");
  });

  test(`${backend}: truncated and oversized payloads cannot export as complete artifacts`, async () => {
    const env = await environment(backend);
    const store = env.store();
    await store.persistArtifact(custom("original", "original payload"));
    await store.persistArtifact(custom("untouched"));
    const index = JSON.parse(bytesText(await store.storage.get(store.namespace, "__artifact_index__")));
    const entry = index.entries.find((item) => item.id === "original");
    const original = await store.storage.get(store.namespace, entry.payloadKey);
    for (const damaged of [new Uint8Array(), original.slice(0, -1), new Uint8Array(original.length + 1)]) {
      await store.storage.set(store.namespace, entry.payloadKey, damaged);
      await assert.rejects(store.exportArtifact("original"), (error) => artifactError(error, "corrupt_index"));
      await assert.rejects(store.exportArchive(), (error) => artifactError(error, "corrupt_index"));
      assert.equal(bytesText((await store.exportArtifact("untouched")).bytes), "untouched");
      assert.deepEqual(Array.from(await store.storage.get(store.namespace, entry.payloadKey)), Array.from(damaged),
        "export failures must leave the damaged bytes available for explicit recovery");
      assert.deepEqual(ids(await store.listArtifacts()), ["original", "untouched"]);
    }
    await store.storage.set(store.namespace, entry.payloadKey, original);
    assert.deepEqual(ids(await consistent(store)), ["original", "untouched"]);
  });

  test(`${backend}: undecodable payloads report corruption without discarding valid artifacts`, async () => {
    const env = await environment(backend);
    const store = env.store();
    await store.persistArtifact(custom("original"));
    await store.persistArtifact(custom("untouched"));
    const index = JSON.parse(bytesText(await store.storage.get(store.namespace, "__artifact_index__")));
    const entry = index.entries.find((item) => item.id === "original");
    await corruptStoredValue(env, store, entry.payloadKey);
    await assert.rejects(store.exportArtifact("original"), (error) => artifactError(error, "corrupt_index"));
    await assert.rejects(store.exportArchive(), (error) => artifactError(error, "corrupt_index"));
    assert.equal(bytesText((await store.exportArtifact("untouched")).bytes), "untouched");
    assert.equal((await store.storage.listKeys(store.namespace)).length, 3);
    assert.equal(await store.deleteArtifact("original"), true);
    assert.deepEqual(ids(await consistent(store)), ["untouched"]);
    await store.persistArtifact(custom("original", "recovered"));
    assert.equal(bytesText((await store.exportArtifact("original")).bytes), "recovered");
  });

  test(`${backend}: payload read I/O failures remain retryable storage failures`, async () => {
    const env = await environment(backend);
    const store = env.store();
    await store.persistArtifact(custom("original"));
    for (const operation of [() => store.exportArtifact("original"), () => store.exportArchive()]) {
      env.failGet((key) => key?.startsWith("artifact:"));
      await assert.rejects(operation(), (error) => artifactError(error, "storage_failed"));
      assert.deepEqual(ids(await consistent(store)), ["original"]);
    }
  });

  test(`${backend}: exported archives restore binary, JSON, and text into a fresh namespace`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact({ kind: "custom", id: "binary", value: new Uint8Array([0, 255, 128]), filename: "frame.bin", tags: ["raw"] });
    await source.persistTraceRecord({ seed: 37, events: ["cancel", "drained"] }, { id: "trace" });
    await source.persistArtifact({ kind: "evidence", id: "text", value: "recovered \u{1f30d}", filename: "evidence.txt" });
    const exported = await source.exportArchive();
    const foreignBuffer = runInNewContext("new Uint8Array(bytes).buffer", { bytes: Array.from(exported.bytes) });
    assert.equal(foreignBuffer instanceof ArrayBuffer, false, "exercise a separate realm's buffer brand");
    for (const [name, value] of [["object", exported.archive], ["bytes", exported.bytes], ["text", bytesText(exported.bytes)], ["buffer", exported.bytes.buffer], ["foreign-buffer", foreignBuffer]]) {
      const target = env.store({}, `restored-${name}`);
      const result = await target.importArchive(value);
      assert.deepEqual(ids(result.artifacts), ["binary", "text", "trace"]);
      assert.deepEqual(Array.from(result.evictedArtifactIds), []);
      assert.equal(result.totalArtifacts, 3);
      assert.equal(result.totalBytes, exported.archive.artifacts.reduce((sum, entry) => sum + entry.artifact.byteLength, 0));
      const restored = await target.exportArchive();
      assert.deepEqual(JSON.parse(JSON.stringify(restored.archive.artifacts)), JSON.parse(JSON.stringify(exported.archive.artifacts)));
      assert.equal(restored.archive.namespace, `restored-${name}`);
      await consistent(target);
    }
    await consistent(source);
  });

  test(`${backend}: archive conflicts require an explicit replacement and rebase imported sequences`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact(custom("older", "older imported bytes"));
    await source.persistArtifact(custom("same", "replacement"));
    const archive = (await source.exportArchive()).archive;
    const target = env.store();
    await target.persistArtifact(custom("same", "original"));
    await target.persistArtifact(custom("untouched"));
    await assert.rejects(target.importArchive(archive), (error) => artifactError(error, "artifact_conflict"));
    assert.equal(bytesText((await target.exportArtifact("same")).bytes), "original");
    const result = await target.importArchive(archive, { conflict: "replace" });
    assert.deepEqual(Array.from(result.artifacts, (entry) => [entry.id, entry.sequence]), [["same", 4], ["older", 3]]);
    assert.equal(bytesText((await target.exportArtifact("same")).bytes), "replacement");
    assert.deepEqual(ids(await consistent(target)), ["older", "same", "untouched"]);
  });

  test(`${backend}: archive admission honors destination quotas without discarding imported entries`, async () => {
    const env = await environment(backend);
    const source = env.store({ maxArtifacts: 5 }, "capture");
    await source.persistArtifact(custom("first"));
    await source.persistArtifact(custom("second"));
    const archive = (await source.exportArchive()).archive;
    const target = env.store({ maxArtifacts: 2 });
    await target.persistArtifact(custom("oldest"));
    await target.persistArtifact(custom("latest"));
    const result = await target.importArchive(archive);
    assert.deepEqual(Array.from(result.evictedArtifactIds), ["oldest", "latest"]);
    assert.deepEqual(ids(await consistent(target)), ["first", "second"]);
    const tooSmall = env.store({ maxArtifacts: 1 }, "too-small");
    await tooSmall.persistArtifact(custom("kept"));
    await assert.rejects(tooSmall.importArchive(archive), (error) => artifactError(error, "quota_exceeded"));
    assert.deepEqual(ids(await consistent(tooSmall)), ["kept"]);
    const fail = env.store({ maxArtifacts: 2, quotaStrategy: "fail" }, "fail-quota");
    await fail.persistArtifact(custom("kept"));
    await assert.rejects(fail.importArchive(archive), (error) => artifactError(error, "quota_exceeded"));
    assert.deepEqual(ids(await consistent(fail)), ["kept"]);
  });

  test(`${backend}: malformed archive entries fail before any storage mutation`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact(custom("one"));
    await source.persistArtifact(custom("two"));
    const exported = (await source.exportArchive()).archive;
    const target = env.store();
    await target.persistArtifact(custom("kept"));
    const cases = [
      (archive) => { archive.schemaVersion = 2; },
      (archive) => { archive.artifacts[1].payloadBase64 = "%"; },
      (archive) => { archive.artifacts[1].payloadBase64 = "b25l="; },
      (archive) => { archive.artifacts[1].artifact.byteLength += 1; },
      (archive) => { archive.artifacts[1].artifact.id = archive.artifacts[0].artifact.id; },
      (archive) => { archive.artifacts[1].artifact.sequence = archive.artifacts[0].artifact.sequence; },
      (archive) => { archive.artifacts[1].artifact.tags = [null]; },
      (archive) => { archive.artifacts[1].artifact.kind = "unknown"; },
    ];
    for (const mutate of cases) {
      const archive = JSON.parse(JSON.stringify(exported));
      mutate(archive);
      await assert.rejects(target.importArchive(archive), (error) => artifactError(error, "invalid_archive"));
      assert.deepEqual(ids(await consistent(target)), ["kept"]);
    }
    await assert.rejects(target.importArchive("{bad-json"), (error) => artifactError(error, "invalid_archive"));
    assert.deepEqual(ids(await consistent(target)), ["kept"]);
  });

  test(`${backend}: archive payload limits are checked against the destination before decoding`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact(custom("large", "x".repeat(300)));
    const archive = (await source.exportArchive()).archive;
    const target = env.store({ maxArtifactBytes: 256 });
    await target.persistArtifact(custom("kept"));
    await assert.rejects(target.importArchive(archive), (error) => artifactError(error, "payload_too_large"));
    assert.deepEqual(ids(await consistent(target)), ["kept"]);
  });

  test(`${backend}: sparse object archives cannot publish missing records or tags`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact(custom("new"));
    const exported = (await source.exportArchive()).archive;
    const target = env.store();
    await target.persistArtifact(custom("kept"));
    for (const mutate of [
      (archive) => { archive.artifacts.length += 1; },
      (archive) => { archive.artifacts[0].artifact.tags = new Array(1); },
    ]) {
      const archive = JSON.parse(JSON.stringify(exported));
      mutate(archive);
      await assert.rejects(target.importArchive(archive), (error) => artifactError(error, "invalid_archive"));
      assert.deepEqual(ids(await consistent(target)), ["kept"]);
    }
  });

  test(`${backend}: aggregate archive bytes cannot raise destination limits through source metadata`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact(custom("first", "x".repeat(600)));
    await source.persistArtifact(custom("second", "y".repeat(600)));
    const archive = (await source.exportArchive()).archive;
    const target = env.store({ maxArtifactBytes: 1024, maxTotalBytes: 1024 });
    await target.persistArtifact(custom("kept"));
    await assert.rejects(target.importArchive(archive), (error) => artifactError(error, "quota_exceeded"));
    assert.deepEqual(ids(await consistent(target)), ["kept"]);
    assert.equal(target.retentionPolicy().maxTotalBytes, 1024);
  });

  test(`${backend}: empty archives are a no-op and exhausted sequences reject complete imports`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    const empty = (await source.exportArchive()).archive;
    const target = env.store();
    await target.persistArtifact(custom("kept"));
    const before = await target.storage.get(target.namespace, "__artifact_index__");
    const result = await target.importArchive(empty);
    assert.equal(result.artifacts.length, 0);
    assert.equal(result.totalArtifacts, 1);
    assert.deepEqual(await target.storage.get(target.namespace, "__artifact_index__"), before);
    await source.persistArtifact(custom("new"));
    const index = JSON.parse(bytesText(before));
    index.nextSequence = Number.MAX_SAFE_INTEGER;
    await target.storage.set(target.namespace, "__artifact_index__", new TextEncoder().encode(JSON.stringify(index)));
    await assert.rejects(target.importArchive((await source.exportArchive()).archive), (error) => artifactError(error, "corrupt_index"));
    assert.deepEqual(ids(await consistent(target)), ["kept"]);
  });

  test(`${backend}: a failed multi-artifact import rolls back replacement and eviction together`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact(custom("same", "replacement"));
    await source.persistArtifact(custom("new", "new payload"));
    const archive = (await source.exportArchive()).archive;
    const target = env.store({ maxArtifacts: 2 });
    await target.persistArtifact(custom("old", "retained on failure"));
    await target.persistArtifact(custom("same", "original"));
    let payloadWrites = 0;
    env.failSet((key) => key?.startsWith("artifact:") && ++payloadWrites === 2);
    await assert.rejects(target.importArchive(archive, { conflict: "replace" }), (error) => artifactError(error, "quota_exceeded"));
    assert.deepEqual(ids(await consistent(target)), ["old", "same"]);
    assert.equal(bytesText((await target.exportArtifact("same")).bytes), "original");
    const result = await target.importArchive(archive, { conflict: "replace" });
    assert.deepEqual(ids(result.artifacts), ["new", "same"]);
    assert.deepEqual(ids(await consistent(target)), ["new", "same"]);
  });

  test(`${backend}: concurrent archive and single-artifact admission share one sequence and quota frontier`, async () => {
    const env = await environment(backend);
    const source = env.store({}, "capture");
    await source.persistArtifact(custom("one"));
    await source.persistArtifact(custom("two"));
    const archive = (await source.exportArchive()).archive;
    const target = env.store({ maxArtifacts: 2, quotaStrategy: "fail" });
    const results = await Promise.allSettled([target.importArchive(archive), env.store({ maxArtifacts: 2, quotaStrategy: "fail" }).persistArtifact(custom("other"))]);
    assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
    artifactError(results.find((result) => result.status === "rejected").reason, "quota_exceeded");
    const records = await consistent(target);
    assert.ok(JSON.stringify(ids(records)) === '["one","two"]' || JSON.stringify(ids(records)) === '["other"]');
    assert.equal(new Set(records.map((record) => record.sequence)).size, records.length);
  });
}

test("localstorage: archive input is owned before waiting for the cross-tab lock", async () => {
  const env = await environment("localstorage");
  const source = env.store({}, "capture");
  await source.persistArtifact({ ...custom("original", "accepted bytes"), tags: ["accepted"] });
  const archive = (await source.exportArchive()).archive;
  let release;
  const lock = new Promise((resolve) => { release = resolve; });
  env.host.navigator = { locks: { request: (_name, _options, callback) => lock.then(callback) } };
  const target = env.store();
  const pending = target.importArchive(archive);
  archive.artifacts[0].artifact.id = "mutated";
  archive.artifacts[0].artifact.tags.push("mutated");
  archive.artifacts[0].payloadBase64 = "bXV0YXRlZA";
  archive.artifacts.length = 0;
  release();
  const result = await pending;
  assert.deepEqual(ids(result.artifacts), ["original"]);
  assert.deepEqual(Array.from(result.artifacts[0].tags), ["accepted"]);
  assert.equal(bytesText((await target.exportArtifact("original")).bytes), "accepted bytes");
  await consistent(target);
});

test("localstorage: independent SDK realms share the origin lock and snapshot request bytes", async () => {
  const env = await environment("localstorage");
  const requests = [];
  let release;
  let queue = new Promise((resolve) => { release = resolve; });
  env.host.navigator = { locks: { request(name, options, callback) {
    requests.push({ name, mode: options.mode });
    const result = queue.then(callback);
    queue = result.catch(() => undefined);
    return result;
  } } };
  const otherApi = await sdk(env.host);
  const first = env.store();
  const second = new otherApi.BrowserArtifactStore({ backend: "localstorage", globalObject: env.host, namespace: first.namespace });
  const bytes = Uint8Array.of(1, 2);
  const one = first.persistArtifact(custom("first", bytes));
  const two = second.persistArtifact(custom("second"));
  assert.equal(env.values.size, 0, "host storage must wait for granted origin lock");
  assert.equal(requests.length, 2);
  assert.equal(requests[0].name, requests[1].name);
  assert.deepEqual(requests.map((request) => request.mode), ["exclusive", "exclusive"]);
  bytes.fill(9);
  release();
  await Promise.all([one, two]);
  assert.deepEqual(ids(await consistent(first)), ["first", "second"]);
  assert.deepEqual(Array.from((await first.exportArtifact("first")).bytes), [1, 2]);
  assert.ok(requests.some((request) => request.mode === "shared"));
});


// A captured state models interruption immediately after one successful host
// mutation: restart from it without executing the original operation's rollback.
// This proves reference consistency, not multi-key atomicity or browser fsync.
async function exportableAtEveryMutation(env, operation, retainedIds = []) {
  const snapshots = [];
  env.observeMutations(snapshot => {
    if (snapshot.key === "__artifact_index__" || snapshot.key?.startsWith("artifact:")) snapshots.push(snapshot);
  });
  try { await operation(); }
  finally { env.observeMutations(undefined); }
  assert.ok(snapshots.length > 0, "the operation must reach a storage mutation");
  for (const [offset, snapshot] of snapshots.entries()) {
    const restarted = await environment("localstorage");
    for (const [key, value] of snapshot.values) restarted.values.set(key, value);
    let archive;
    try { archive = await restarted.store().exportArchive(); }
    catch (error) {
      assert.fail(`interruption after mutation ${offset + 1} (${snapshot.operation} ${snapshot.key}) left unreadable artifacts: ${error.message}`);
    }
    const visible = ids(archive.archive.artifacts.map(entry => entry.artifact));
    for (const id of retainedIds) {
      assert.ok(visible.includes(id), `retained artifact ${id} vanished after mutation ${offset + 1}`);
    }
    for (const entry of archive.archive.artifacts) {
      assert.equal(Buffer.from(entry.payloadBase64, "base64").byteLength, entry.artifact.byteLength,
        "every published record must name its complete payload");
    }
  }
  return snapshots;
}

test("localstorage: interrupted same-id replacement never publishes a missing payload", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("anchor", "keep"));
  await store.persistArtifact(custom("target", "before"));
  const snapshots = await exportableAtEveryMutation(env,
    () => store.persistArtifact(custom("target", "after")), ["anchor"]);
  assert.equal(bytesText((await store.exportArtifact("target")).bytes), "after");
  assert.deepEqual(ids(await consistent(store)), ["anchor", "target"]);
  assert.ok(snapshots.some(snapshot => snapshot.operation === "delete" && snapshot.key.startsWith("artifact:")),
    "the old payload must actually be reclaimed");
});

test("localstorage: interrupted multi-entry eviction preserves the retained artifacts", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("old-a"));
  await store.persistArtifact(custom("old-b"));
  await store.persistArtifact(custom("anchor"));
  const bounded = env.store({ maxArtifacts: 2 });
  await exportableAtEveryMutation(env,
    () => bounded.persistArtifact(custom("replacement")), ["anchor"]);
  assert.deepEqual(ids(await consistent(bounded)), ["anchor", "replacement"]);
});

test("localstorage: an empty reclamation index remains readable and reserves the new sequence", async () => {
  const env = await environment("localstorage");
  const store = env.store({ maxArtifacts: 1 });
  await store.persistArtifact(custom("original"));
  const snapshots = await exportableAtEveryMutation(env,
    () => store.persistArtifact(custom("replacement")));
  const staged = snapshots.find(snapshot => {
    const raw = [...snapshot.values].find(([key]) => logicalKey(key) === "__artifact_index__")?.[1];
    return raw && JSON.parse(Buffer.from(raw, "base64").toString("utf8")).entries.length === 0;
  });
  assert.ok(staged, "replacement must publish an empty retained set before reclamation");
  const restarted = await environment("localstorage");
  for (const [key, value] of staged.values) restarted.values.set(key, value);
  const recovered = await restarted.store().persistArtifact(custom("after-interruption"));
  assert.equal(recovered.artifact.sequence, 3, "do not reuse the interrupted replacement's sequence");
  assert.deepEqual(ids(await consistent(store)), ["replacement"]);
});

for (const last of [false, true]) {
  test(`localstorage: interrupted deletion keeps every remaining payload readable (last=${last})`, async () => {
    const env = await environment("localstorage");
    const store = env.store();
    if (!last) await store.persistArtifact(custom("anchor"));
    await store.persistArtifact(custom("target"));
    await exportableAtEveryMutation(env,
      async () => assert.equal(await store.deleteArtifact("target"), true), last ? [] : ["anchor"]);
    assert.deepEqual(ids(await consistent(store)), last ? [] : ["anchor"]);
  });
}

test("localstorage: interrupted namespace clear unpublishes its index before payload removal", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("first"));
  await store.persistArtifact(custom("second"));
  await env.store({}, "other").persistArtifact(custom("unrelated"));
  const snapshots = await exportableAtEveryMutation(env,
    async () => assert.equal(await store.clearArtifacts(), 2));
  assert.deepEqual(ids(await consistent(store)), []);
  for (const snapshot of snapshots) {
    const restarted = await environment("localstorage");
    for (const [key, value] of snapshot.values) restarted.values.set(key, value);
    assert.deepEqual(ids(await consistent(restarted.store({}, "other"))), ["unrelated"]);
  }
});

test("localstorage: replacement still succeeds without room for old plus new payloads", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("anchor", "keep"));
  await store.persistArtifact(custom("slot", "a".repeat(4096)));
  const quota = [...env.values].reduce((total, [key, value]) => total + key.length + value.length, 0);
  env.setStorageQuota(quota);
  const snapshots = await exportableAtEveryMutation(env,
    () => store.persistArtifact(custom("slot", "b".repeat(4096))), ["anchor"]);
  for (const snapshot of snapshots) {
    assert.ok([...snapshot.values].reduce((total, [key, value]) => total + key.length + value.length, 0) <= quota);
  }
  assert.equal(bytesText((await store.exportArtifact("slot")).bytes), "b".repeat(4096));
  assert.deepEqual(ids(await consistent(store)), ["anchor", "slot"]);
});

test("localstorage: interrupted rollback of final-index failure preserves readable original artifacts", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("anchor"));
  await store.persistArtifact(custom("target", "original"));
  let publications = 0;
  env.failSet(key => key === "__artifact_index__" && ++publications === 2);
  await exportableAtEveryMutation(env, () => assert.rejects(
    store.persistArtifact(custom("target", "replacement")),
    error => artifactError(error, "quota_exceeded")), ["anchor"]);
  assert.equal(bytesText((await store.exportArtifact("target")).bytes), "original");
  assert.deepEqual(ids(await consistent(store)), ["anchor", "target"]);
});

test("localstorage: interrupted rollback of payload-write failure preserves retained references", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("anchor"));
  await store.persistArtifact(custom("target", "original"));
  env.failSet(key => key?.startsWith("artifact:"));
  await exportableAtEveryMutation(env, () => assert.rejects(
    store.persistArtifact(custom("target", "replacement")),
    error => artifactError(error, "quota_exceeded")), ["anchor"]);
  assert.equal(bytesText((await store.exportArtifact("target")).bytes), "original");
  assert.deepEqual(ids(await consistent(store)), ["anchor", "target"]);
});

test("localstorage: failed rollback unpublication cannot remove any more payloads", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("anchor"));
  await store.persistArtifact(custom("target", "original"));
  let replacementFailed = false;
  env.failSet(key => {
    if (!key?.startsWith("artifact:")) return false;
    replacementFailed = true;
    return true;
  });
  // Rollback must restore its retained-only publication before deleting any
  // payload. Refuse that write after the first failure has been consumed.
  const set = env.host.localStorage.setItem;
  let blocked = false;
  env.host.localStorage.setItem = function (key, value) {
    if (replacementFailed && logicalKey(key) === "__artifact_index__" && !blocked) {
      blocked = true;
      throw new DOMException("rollback publication refused", "QuotaExceededError");
    }
    return set.call(this, key, value);
  };
  const snapshots = await exportableAtEveryMutation(env, () => assert.rejects(
    store.persistArtifact(custom("target", "replacement")),
    error => artifactError(error, "storage_failed")), ["anchor"]);
  assert.equal(blocked, true);
  assert.equal(snapshots.length, 2,
    "only the staged index and original-payload removal may precede the refused rollback publication");
  assert.equal(snapshots.at(-1).key.startsWith("artifact:"), true,
    "no mutation may follow a refused rollback publication");
  assert.deepEqual(ids(await store.listArtifacts()), ["anchor"]);
});

test("localstorage: failed original-payload restoration leaves only readable retained entries", async () => {
  const env = await environment("localstorage");
  const store = env.store();
  await store.persistArtifact(custom("anchor"));
  await store.persistArtifact(custom("target", "original"));
  const index = JSON.parse(bytesText(await store.storage.get(store.namespace, "__artifact_index__")));
  const originalPayloadKey = index.entries.find(entry => entry.id === "target").payloadKey;
  let publications = 0;
  let finalPublicationFailed = false;
  env.failSet(key => {
    if (key !== "__artifact_index__" || ++publications !== 2) return false;
    finalPublicationFailed = true;
    return true;
  });
  const set = env.host.localStorage.setItem;
  let restorationRefused = false;
  env.host.localStorage.setItem = function (key, value) {
    if (finalPublicationFailed && logicalKey(key) === originalPayloadKey) {
      restorationRefused = true;
      throw new DOMException("original payload restoration refused", "QuotaExceededError");
    }
    return set.call(this, key, value);
  };
  const snapshots = await exportableAtEveryMutation(env, () => assert.rejects(
    store.persistArtifact(custom("target", "replacement")),
    error => artifactError(error, "storage_failed")), ["anchor"]);
  assert.equal(finalPublicationFailed, true, "fail only after writing the replacement payload");
  assert.equal(restorationRefused, true, "exercise failure while restoring the old payload");
  assert.ok(snapshots.some(snapshot => snapshot.operation === "set" && snapshot.key.startsWith("artifact:")),
    "the replacement payload must be written before publication fails");
  assert.deepEqual(ids(await consistent(store)), ["anchor"]);
});

const brokerRegistration = (overrides = {}) => ({
  admission: {
    origin: "https://broker.example.test",
    registrationScope: "https://broker.example.test/app/",
    appNamespace: "broker-transactions",
    appVersionMajor: 1,
    brokerProtocolVersion: 1,
    runProfile: "restartable",
  },
  capabilityManifestVersion: "caps-v1",
  lifecycleState: "brokering",
  ...overrides,
});
const brokerWork = (overrides = {}) => ({
  artifactNamespace: "broker-evidence",
  brokerWorkId: "work-1",
  capabilityManifestVersion: "caps-v1",
  idempotencyKey: "event-1",
  leaseEpoch: 1,
  metadata: { progress: "accepted" },
  sourceEventKind: "fetch",
  ...overrides,
});
const brokerRecord = value => JSON.parse(JSON.stringify(value));
function brokerError(error, reason) {
  assert.equal(error.code, "ASUPERSYNC_BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED");
  assert.equal(error.diagnostics.reason, reason);
  return true;
}
async function brokerEnvironment(backend) {
  const env = await environment(backend);
  const host = {
    ...env.host,
    crypto: webcrypto,
    window: undefined,
    document: undefined,
    clients: { claim: async () => undefined, matchAll: async () => [] },
    location: { origin: "https://broker.example.test" },
    registration: { scope: "https://broker.example.test/app/" },
    skipWaiting: async () => undefined,
  };
  const broker = (options = {}) => new env.api.BrowserServiceWorkerBrokerStore({
    backend, globalObject: host, namespace: "broker-transactions", now: () => 1_000,
    ...options,
  });
  const first = broker();
  await first.registerBroker(brokerRegistration());
  return { ...env, brokerHost: host, broker, first };
}

for (const backend of ["indexeddb", "localstorage"]) {
  test(`${backend}: pending admission survives restart, contention and cap reductions`, async () => {
    const { first, broker, brokerHost } = await brokerEnvironment(backend);
    if (backend === "localstorage") brokerHost.navigator = { locks };
    const second = broker();
    await first.registerBroker(brokerRegistration({ maxPendingWork: 2 }));
    await second.registerBroker(brokerRegistration());
    assert.equal((await second.readRegistration()).maxPendingWork, 2);
    const work = id => brokerWork({ brokerWorkId: id, idempotencyKey: id });
    const seed = await first.persistBrokerWork(work("seed"));
    await second.persistDurableHandoff(work("handoff-only"));
    const attempts = await Promise.allSettled([
      first.persistBrokerWork(work("one")), second.persistBrokerWork(work("two")),
    ]);
    assert.equal(attempts.filter(r => r.status === "fulfilled").length, 1);
    const rejected = attempts.find(r => r.status === "rejected");
    assert.ok(brokerError(rejected.reason, "pending_capacity_exhausted"));
    await second.registerBroker(brokerRegistration({ maxPendingWork: 1 }));
    assert.equal((await second.listPendingWork()).length, 2);
    assert.equal((await second.persistBrokerWork(work("seed"))).completionRevision, seed.completionRevision);
    const claimed = await second.claimBrokerWork(seed, 2);
    assert.equal(await second.completeBrokerWork(claimed), true);
    await assert.rejects(first.persistBrokerWork(work("third")),
      error => brokerError(error, "pending_capacity_exhausted"));
    assert.equal(await first.completeBrokerWork(attempts.find(r => r.status === "fulfilled").value), true);
    assert.equal((await second.persistBrokerWork(work("third"))).brokerWorkId, "third");
    assert.equal((await first.listDurableHandoffs()).length, 1);
  });

  test(`${backend}: pending admission rejects malformed limits and preserves legacy registrations`, async () => {
    const { first } = await brokerEnvironment(backend);
    const original = brokerRecord(await first.readRegistration());
    assert.equal(original.maxPendingWork, undefined);
    for (const maxPendingWork of [0, -1, 1.5, null, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      await assert.rejects(first.registerBroker(brokerRegistration({ maxPendingWork })),
        error => brokerError(error, "serialization_failed"));
    }
    assert.deepEqual(brokerRecord(await first.readRegistration()), original);
  });

  test(`${backend}: broker claim gives exactly one contender the observed work revision`, async () => {
    const env = await brokerEnvironment(backend);
    if (backend === "localstorage") env.brokerHost.navigator = { locks };
    const first = env.first, second = env.broker();
    const original = await first.persistBrokerWork(brokerWork());
    const observed = (await second.listPendingWork())[0];
    const results = await Promise.all([
      first.claimBrokerWork(original, 2), second.claimBrokerWork(observed, 3),
    ]);
    const winners = results.filter(value => value !== null);
    assert.equal(winners.length, 1);
    const winner = winners[0];
    assert.equal(winner.leaseEpoch, results[0] ? 2 : 3);
    assert.notEqual(winner.completionRevision, original.completionRevision);
    assert.equal(winner.createdAtMs, original.createdAtMs);
    assert.deepEqual(brokerRecord(winner.metadata), brokerRecord(original.metadata));
    assert.equal(await second.completeBrokerWork(original), false);
    assert.equal(await first.completeBrokerWork(winner), true);
    assert.equal(await second.claimBrokerWork(winner, 5), null);
    const replacement = await first.persistBrokerWork(brokerWork());
    assert.equal(await first.claimBrokerWork(original, 2), null);
    assert.equal(await first.completeBrokerWork(replacement), true);
  });

  test(`${backend}: broker claim checks handoff, epoch and publication before dispatch`, async () => {
    const env = await brokerEnvironment(backend);
    if (backend === "localstorage") env.brokerHost.navigator = { locks };
    const work = await env.first.persistBrokerWork(brokerWork());
    for (const epoch of [1, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      await assert.rejects(env.first.claimBrokerWork(work, epoch),
        error => brokerError(error, "broker_restart_reconciliation_failed"));
    }
    env.failSet(key => key === "broker_work:work-1");
    await assert.rejects(env.first.claimBrokerWork(work, 2), error => brokerError(error, "storage_failed"));
    assert.deepEqual(brokerRecord((await env.first.listPendingWork())[0]), brokerRecord(work));
    delete env.brokerHost.crypto;
    await assert.rejects(env.first.claimBrokerWork(work, 2), error => brokerError(error, "serialization_failed"));
    env.brokerHost.crypto = webcrypto;
    const handoff = await env.first.persistDurableHandoff(brokerWork({ leaseEpoch: 2 }));
    assert.equal(await env.first.claimBrokerWork(work, 3), null);
    assert.deepEqual(brokerRecord((await env.first.listDurableHandoffs())[0]), brokerRecord(handoff));
  });

  test(`${backend}: completion compares the durable revision across restarts and ID reuse`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    const request = brokerWork();
    const original = await first.persistBrokerWork(request);
    assert.equal(typeof original.completionRevision, "string");
    assert.equal((await broker().listPendingWork())[0].completionRevision, original.completionRevision);
    assert.equal((await broker().persistBrokerWork(request)).completionRevision, original.completionRevision);
    await first.deleteBrokerWork(original.brokerWorkId);
    const recreated = await broker().persistBrokerWork(request);
    assert.equal(recreated.createdAtMs, original.createdAtMs, "clock and work identity deliberately repeat");
    assert.notEqual(recreated.completionRevision, original.completionRevision);
    assert.equal(await broker().completeBrokerWork(original), false);
    const updated = await broker().persistBrokerWork(brokerWork({ metadata: { progress: "updated" } }));
    assert.equal(await first.completeBrokerWork(recreated), false);
    assert.deepEqual((await Promise.all([first.completeBrokerWork(updated), broker().completeBrokerWork(updated)])).sort(),
      [false, true]);
    assert.equal((await broker().listPendingWork()).length, 0);
  });

  test(`${backend}: completion respects newer handoffs and leaves restart evidence intact`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    const work = await first.persistBrokerWork(brokerWork());
    const receipt = await first.persistDurableHandoff(brokerWork({ leaseEpoch: 2 }));
    assert.equal(await broker().completeBrokerWork(work), false);
    const current = await first.persistBrokerWork(brokerWork({ leaseEpoch: 2 }));
    assert.equal(await first.completeBrokerWork({ ...current, leaseEpoch: 1 }), false);
    assert.equal(await broker().completeBrokerWork(current), true);
    assert.deepEqual(brokerRecord((await first.listDurableHandoffs())[0]), brokerRecord(receipt));
  });

  test(`${backend}: unversioned descriptors stay readable and can be upgraded before execution`, async () => {
    const { first, broker, brokerHost } = await brokerEnvironment(backend);
    const upgraded = broker();
    delete brokerHost.crypto;
    const old = await first.persistBrokerWork(brokerWork());
    assert.equal(old.completionRevision, undefined);
    await assert.rejects(first.completeBrokerWork(old), error => brokerError(error, "broker_restart_reconciliation_failed"));
    assert.equal((await first.listPendingWork()).length, 1);
    brokerHost.crypto = webcrypto;
    const current = await upgraded.persistBrokerWork(brokerWork());
    assert.equal(current.updatedAtMs, old.updatedAtMs);
    assert.equal(typeof current.completionRevision, "string");
    assert.equal(await upgraded.completeBrokerWork(current), true);
  });

  test(`${backend}: broker rejects stale work without replacing newer durable progress`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    await first.persistBrokerWork(brokerWork({ leaseEpoch: 2, metadata: { progress: "new owner" } }));
    await assert.rejects(broker().persistBrokerWork(brokerWork()),
      error => brokerError(error, "broker_restart_reconciliation_failed"));
    const pending = await broker().listPendingWork();
    assert.equal(pending.length, 1);
    assert.equal(pending[0].leaseEpoch, 2);
    assert.equal(pending[0].metadata.progress, "new owner");
  });

  test(`${backend}: broker work and handoff share one monotonic lease fence`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    await first.persistDurableHandoff(brokerWork({ leaseEpoch: 3 }));
    await assert.rejects(broker().persistBrokerWork(brokerWork({ leaseEpoch: 2 })),
      error => brokerError(error, "broker_restart_reconciliation_failed"));
    await first.persistBrokerWork(brokerWork({ leaseEpoch: 4 }));
    await assert.rejects(broker().persistDurableHandoff(brokerWork({ leaseEpoch: 3 })),
      error => brokerError(error, "broker_restart_reconciliation_failed"));
    assert.equal((await first.listPendingWork())[0].leaseEpoch, 4);
    assert.equal((await first.listDurableHandoffs())[0].leaseEpoch, 3);
  });

  test(`${backend}: broker refuses work and handoff from a foreign capability manifest`, async () => {
    const { first } = await brokerEnvironment(backend);
    for (const operation of ["persistBrokerWork", "persistDurableHandoff"]) {
      await assert.rejects(first[operation](brokerWork({ capabilityManifestVersion: "caps-other" })),
        error => brokerError(error, "capability_manifest_mismatch_on_restart"));
    }
    assert.equal((await first.listPendingWork()).length, 0);
    assert.equal((await first.listDurableHandoffs()).length, 0);
  });

  test(`${backend}: broker re-registration cannot adopt another app's retained work`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    await first.persistBrokerWork(brokerWork());
    const registration = brokerRegistration();
    registration.admission.appNamespace = "another-app";
    await assert.rejects(broker().registerBroker(registration),
      error => brokerError(error, "app_namespace_mismatch"));
    assert.equal((await first.readRegistration()).admission.appNamespace, "broker-transactions");
    assert.equal((await first.listPendingWork())[0].idempotencyKey, "event-1");
  });

  test(`${backend}: broker same-epoch replay preserves receipts and the retained handoff workflow`, async () => {
    const env = await brokerEnvironment(backend);
    let now = 2_000;
    const store = env.broker({ now: () => ++now });
    await store.setLifecycleState("reconciling_durable_state");
    const descriptor = await store.persistBrokerWork(brokerWork());
    env.failSet(key => key === "broker_work:work-1");
    assert.deepEqual(brokerRecord(await store.persistBrokerWork(brokerWork())), brokerRecord(descriptor));
    env.failSet(undefined);
    await store.setLifecycleState("brokering");
    const request = brokerWork({ metadata: { destination: "worker" } });
    const handoff = await store.persistDurableHandoff(request);
    env.failSet(key => key === "broker_handoff:work-1");
    assert.deepEqual(brokerRecord(await store.persistDurableHandoff(request)), brokerRecord(handoff));
    env.failSet(undefined);
    await store.setLifecycleState("draining");
    await store.setLifecycleState("quiescent");
    const restarted = env.broker();
    assert.equal((await restarted.readRegistration()).lifecycleState, "quiescent");
    assert.deepEqual(brokerRecord((await restarted.listPendingWork())[0]), brokerRecord(descriptor));
    assert.deepEqual(brokerRecord((await restarted.listDurableHandoffs())[0]), brokerRecord(handoff));
    assert.equal(await restarted.clearBrokerState(), 3);
    assert.equal(await restarted.readRegistration(), null);
    assert.equal((await restarted.listPendingWork()).length, 0);
    assert.equal((await restarted.listDurableHandoffs()).length, 0);
  });

  test(`${backend}: broker replay keeps completion valid across JSON object key order`, async () => {
    const env = await brokerEnvironment(backend);
    let now = 100;
    const store = env.broker({ now: () => ++now });
    const original = { source: "cache", items: [{ a: 1, b: 2 }, "last"] };
    const reordered = { items: [{ b: 2, a: 1 }, "last"], source: "cache" };
    const descriptor = await store.persistBrokerWork(brokerWork({ metadata: original }));
    const handoff = await store.persistDurableHandoff(brokerWork({ metadata: original }));
    env.failSet(key => key.startsWith("broker_work:") || key.startsWith("broker_handoff:"));
    const replay = brokerWork({ metadata: reordered });
    assert.equal((await store.persistBrokerWork(replay)).completionRevision, descriptor.completionRevision);
    assert.equal((await store.persistDurableHandoff(replay)).recordedAtMs, handoff.recordedAtMs);
    env.failSet(undefined);
    assert.equal(await store.completeBrokerWork(descriptor), true);

    const next = await store.persistBrokerWork(replay);
    const changed = brokerWork({ metadata: { ...reordered, items: ["last", { b: 2, a: 1 }] } });
    const replacement = await store.persistBrokerWork(changed);
    assert.notEqual(replacement.completionRevision, next.completionRevision);
    assert.equal(await store.completeBrokerWork(next), false);
    assert.equal(await store.completeBrokerWork(replacement), true);
  });

  test(`${backend}: broker same-epoch conflicts cannot replace an admitted event identity`, async () => {
    const { first } = await brokerEnvironment(backend);
    const descriptor = await first.persistBrokerWork(brokerWork());
    const handoff = await first.persistDurableHandoff(brokerWork());
    for (const operation of ["persistBrokerWork", "persistDurableHandoff"]) {
      for (const change of [
        { idempotencyKey: "different-event" },
        { artifactNamespace: "other-evidence" },
        { sourceEventKind: "push" },
      ]) {
        await assert.rejects(first[operation](brokerWork(change)),
          error => brokerError(error, "broker_restart_reconciliation_failed"));
      }
    }
    assert.deepEqual(brokerRecord((await first.listPendingWork())[0]), brokerRecord(descriptor));
    assert.deepEqual(brokerRecord((await first.listDurableHandoffs())[0]), brokerRecord(handoff));
  });

  test(`${backend}: broker concurrent writers compare against the committed lease in one transaction`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    await first.persistBrokerWork(brokerWork());
    const results = await Promise.allSettled([
      first.persistBrokerWork(brokerWork({ leaseEpoch: 3 })),
      broker().persistBrokerWork(brokerWork({ leaseEpoch: 2 })),
    ]);
    assert.equal(results[0].status, "fulfilled");
    assert.equal(results[1].status, "rejected");
    brokerError(results[1].reason, "broker_restart_reconciliation_failed");
    const crossRecord = await Promise.allSettled([
      first.persistDurableHandoff(brokerWork({ leaseEpoch: 5 })),
      broker().persistBrokerWork(brokerWork({ leaseEpoch: 4 })),
    ]);
    assert.equal(crossRecord[0].status, "fulfilled");
    assert.equal(crossRecord[1].status, "rejected");
    brokerError(crossRecord[1].reason, "broker_restart_reconciliation_failed");
    assert.equal((await broker().listPendingWork())[0].leaseEpoch, 3);
    assert.equal((await broker().listDurableHandoffs())[0].leaseEpoch, 5);
  });

  test(`${backend}: broker registration changes and work admission cannot cross capability versions`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    const results = await Promise.allSettled([
      first.registerBroker(brokerRegistration({ capabilityManifestVersion: "caps-v2" })),
      broker().persistBrokerWork(brokerWork()),
    ]);
    assert.equal(results[0].status, "fulfilled");
    assert.equal(results[1].status, "rejected");
    brokerError(results[1].reason, "capability_manifest_mismatch_on_restart");
    assert.equal((await first.readRegistration()).capabilityManifestVersion, "caps-v2");
    assert.equal((await first.listPendingWork()).length, 0);
    await first.persistBrokerWork(brokerWork({ capabilityManifestVersion: "caps-v2" }));
    await assert.rejects(broker().registerBroker(brokerRegistration()),
      error => brokerError(error, "capability_manifest_mismatch_on_restart"));
    assert.equal((await first.readRegistration()).capabilityManifestVersion, "caps-v2");
  });

  test(`${backend}: broker manifest removal cannot make retained work adoptable by another app`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    await first.persistBrokerWork(brokerWork());
    assert.equal(await first.clearRegistration(), true);
    const request = brokerRegistration();
    request.admission.appNamespace = "another-app";
    await assert.rejects(broker().registerBroker(request),
      error => brokerError(error, "broker_restart_reconciliation_failed"));
    assert.equal(await first.readRegistration(), null);
    assert.equal((await first.listPendingWork())[0].idempotencyKey, "event-1");
    assert.equal(await first.clearBrokerState(), 1);
    assert.equal((await first.registerBroker(request)).admission.appNamespace, "another-app");
  });

  test(`${backend}: broker owns nested input before waiting for storage`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    const request = brokerWork({ metadata: { nested: { accepted: true } } });
    const writing = first.persistBrokerWork(request);
    request.brokerWorkId = "retargeted";
    request.leaseEpoch = 99;
    request.metadata.nested.accepted = false;
    const descriptor = await writing;
    assert.equal(descriptor.brokerWorkId, "work-1");
    assert.equal(descriptor.leaseEpoch, 1);
    assert.equal(descriptor.metadata.nested.accepted, true);
    descriptor.metadata.nested.accepted = false;
    assert.equal((await broker().listPendingWork())[0].metadata.nested.accepted, true);
  });

  test(`${backend}: broker rejects ambiguous lease epochs before mutating durable state`, async () => {
    const { first } = await brokerEnvironment(backend);
    await first.persistBrokerWork(brokerWork({ leaseEpoch: Number.MAX_SAFE_INTEGER }));
    for (const leaseEpoch of [-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      for (const operation of ["persistBrokerWork", "persistDurableHandoff"]) {
        await assert.rejects(first[operation](brokerWork({ leaseEpoch })),
          error => brokerError(error, "serialization_failed"));
      }
    }
    assert.equal((await first.listPendingWork())[0].leaseEpoch, Number.MAX_SAFE_INTEGER);
    assert.equal((await first.listDurableHandoffs()).length, 0);
  });

  test(`${backend}: broker failed publication retains the old lease and unrelated namespace records`, async () => {
    const env = await brokerEnvironment(backend);
    const artifact = env.store({}, "broker-transactions");
    await artifact.persistArtifact(custom("retained-evidence"));
    await env.first.persistBrokerWork(brokerWork());
    env.failSet(key => key === "broker_work:work-1");
    await assert.rejects(env.first.persistBrokerWork(brokerWork({ leaseEpoch: 2 })),
      error => brokerError(error, "storage_failed"));
    assert.equal((await env.first.listPendingWork())[0].leaseEpoch, 1);
    assert.equal(bytesText((await artifact.exportArtifact("retained-evidence")).bytes), "retained-evidence");
    assert.equal((await env.first.persistBrokerWork(brokerWork({ leaseEpoch: 2 }))).leaseEpoch, 2);
  });

  test(`${backend}: broker rejects persisted identity drift and permits explicit corrupt-record cleanup`, async () => {
    const env = await brokerEnvironment(backend);
    const record = await env.first.persistBrokerWork(brokerWork());
    const storage = new env.api.BrowserStorage({ backend, globalObject: env.host });
    await storage.set("broker-transactions", "broker_work:work-1",
      new TextEncoder().encode(JSON.stringify({ ...record, brokerWorkId: "another-work" })));
    await assert.rejects(env.first.listPendingWork(),
      error => brokerError(error, "broker_restart_reconciliation_failed"));
    await assert.rejects(env.first.persistDurableHandoff(brokerWork()),
      error => brokerError(error, "broker_restart_reconciliation_failed"));
    assert.equal(await env.first.deleteBrokerWork("work-1"), true);
    assert.equal((await env.first.listPendingWork()).length, 0);
    assert.equal((await env.first.persistBrokerWork(brokerWork())).brokerWorkId, "work-1");
  });

  test(`${backend}: broker rejects durable registration from another service-worker origin`, async () => {
    const { first, broker, brokerHost } = await brokerEnvironment(backend);
    const foreign = broker({ globalObject: {
      ...brokerHost, location: { origin: "https://other.example.test" },
    } });
    await assert.rejects(foreign.readRegistration(),
      error => brokerError(error, "service_worker_registration_scope_mismatch"));
    await assert.rejects(foreign.persistBrokerWork(brokerWork()),
      error => brokerError(error, "service_worker_registration_scope_mismatch"));
    assert.equal((await first.listPendingWork()).length, 0);
  });

  test(`${backend}: broker refuses malformed durable identity instead of normalizing it into authority`, async () => {
    const env = await brokerEnvironment(backend);
    const registration = brokerRecord(await env.first.readRegistration());
    const storage = new env.api.BrowserStorage({ backend, globalObject: env.host });
    for (const record of [
      { ...registration, backend: "foreign-storage" },
      { ...registration, admission: { ...registration.admission, appVersionMajor: -1 } },
      { ...registration, admission: { ...registration.admission, appVersionMajor: 1.5 } },
      { ...registration, admission: { ...registration.admission, brokerProtocolVersion: 1.5 } },
      { ...registration, admission: { ...registration.admission, brokerProtocolVersion: Number.MAX_SAFE_INTEGER + 1 } },
      { ...registration, registeredAtMs: -1 },
      { ...registration, updatedAtMs: 1.5 },
    ]) {
      const bytes = new TextEncoder().encode(JSON.stringify(record));
      await storage.set("broker-transactions", "__service_worker_broker_registration__", bytes);
      await assert.rejects(env.first.readRegistration(),
        error => brokerError(error, "broker_restart_reconciliation_failed"));
      await assert.rejects(env.first.persistBrokerWork(brokerWork()),
        error => brokerError(error, "broker_restart_reconciliation_failed"));
      assert.deepEqual(Array.from(await storage.get("broker-transactions", "__service_worker_broker_registration__")),
        Array.from(bytes));
    }
    assert.equal(await env.first.clearBrokerState(), 1);
    await env.first.registerBroker(brokerRegistration());
    assert.equal((await env.first.persistBrokerWork(brokerWork())).leaseEpoch, 1);
  });

  test(`${backend}: broker invalid clocks cannot publish unreadable durable records`, async () => {
    const { first, broker } = await brokerEnvironment(backend);
    const registration = brokerRecord(await first.readRegistration());
    for (const now of [NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      const store = broker({ now: () => now });
      for (const operation of [
        () => store.registerBroker(brokerRegistration()),
        () => store.setLifecycleState("draining"),
        () => store.persistBrokerWork(brokerWork()),
        () => store.persistDurableHandoff(brokerWork()),
      ]) {
        await assert.rejects(operation(), error => brokerError(error, "serialization_failed"));
      }
    }
    assert.deepEqual(brokerRecord(await first.readRegistration()), registration);
    assert.equal((await first.listPendingWork()).length, 0);
    assert.equal((await first.listDurableHandoffs()).length, 0);
  });
}

test("indexeddb: broker lifecycle updates cannot resurrect a concurrently cleared registration", async () => {
  const env = await brokerEnvironment("indexeddb");
  let clearing;
  let armed = true;
  env.observeReads(key => {
    if (armed && key === "__service_worker_broker_registration__") {
      armed = false;
      clearing = env.broker().clearRegistration();
    }
  });
  await env.first.setLifecycleState("draining");
  assert.ok(clearing, "start the clear while the lifecycle update is reading its registration");
  assert.equal(await clearing, true);
  assert.equal(await env.broker().readRegistration(), null);
});

test("indexeddb: storage.set awaits transaction abort without publishing its owned snapshot", async () => {
  const env = await environment("indexeddb");
  const storage = env.store().storage;
  await storage.set("storage-snapshots", "value", [4, 5]);
  let aborts = 0;
  env.abortAfterPut(key => {
    if (key !== "value") return false;
    aborts += 1;
    return true;
  });
  const bytes = Uint8Array.of(1, 2, 3);
  const pending = storage.set("storage-snapshots", "value", bytes);
  structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
  await assert.rejects(pending, error => {
    assert.equal(error.code, "ASUPERSYNC_BROWSER_STORAGE_OPERATION_FAILED");
    assert.equal(error.diagnostics.reason, "transaction_aborted");
    return true;
  });
  assert.equal(aborts, 1, "the owned write must reach the transaction's asynchronous abort");
  assert.deepEqual(Array.from(await storage.get("storage-snapshots", "value")), [4, 5]);
});

test("indexeddb: broker asynchronous transaction abort cannot publish or advance a lease", async () => {
  const env = await brokerEnvironment("indexeddb");
  await env.first.persistBrokerWork(brokerWork());
  env.abortAfterPut(key => key === "broker_work:work-1");
  await assert.rejects(env.first.persistBrokerWork(brokerWork({ leaseEpoch: 2 })),
    error => brokerError(error, "storage_failed"));
  assert.equal((await env.broker().listPendingWork())[0].leaseEpoch, 1);
  assert.equal((await env.broker().persistBrokerWork(brokerWork({ leaseEpoch: 2 }))).leaseEpoch, 2);
});

test("localstorage: broker Web Locks fence independent SDK realms and snapshot queued input", async () => {
  const env = await brokerEnvironment("localstorage");
  const secondApi = await sdk(env.host);
  let release;
  let tail = new Promise(resolve => { release = resolve; });
  const requests = [];
  env.brokerHost.navigator = { locks: { request(name, options, callback) {
    requests.push({ name, mode: options.mode });
    const pending = tail.then(callback);
    tail = pending.catch(() => undefined);
    return pending;
  } } };
  const second = new secondApi.BrowserServiceWorkerBrokerStore({
    backend: "localstorage", globalObject: env.brokerHost, namespace: "broker-transactions",
  });
  const request = brokerWork({ leaseEpoch: 3, metadata: { nested: { accepted: true } } });
  const high = env.first.persistBrokerWork(request);
  const low = second.persistBrokerWork(brokerWork({ leaseEpoch: 2 }));
  request.metadata.nested.accepted = false;
  assert.equal(requests.length, 2);
  assert.equal(requests[0].name, requests[1].name);
  assert.equal(requests[0].mode, "exclusive");
  assert.equal(requests[1].mode, "exclusive");
  release();
  const results = await Promise.allSettled([high, low]);
  assert.equal(results[0].status, "fulfilled");
  assert.equal(results[1].status, "rejected");
  brokerError(results[1].reason, "broker_restart_reconciliation_failed");
  const record = (await second.listPendingWork())[0];
  assert.equal(record.leaseEpoch, 3);
  assert.equal(record.metadata.nested.accepted, true);
  assert.equal(requests.at(-1).mode, "shared");
});


test("localstorage: a lockless tab can observe bounded work but cannot change a lease, slot or policy", async () => {
  const { first, broker, brokerHost } = await brokerEnvironment("localstorage");
  const lockless = broker({ globalObject: { ...brokerHost, navigator: {} } });
  brokerHost.navigator = { locks };
  const registered = await first.registerBroker(brokerRegistration({ maxPendingWork: 1 }));
  const refusesWrite = promise => assert.rejects(promise, error => brokerError(error, "storage_failed"));

  // With no retained work, a contract replacement would otherwise drop the bound.
  await refusesWrite(lockless.registerBroker(brokerRegistration({ capabilityManifestVersion: "caps-v2" })));
  await refusesWrite(lockless.setLifecycleState("validating_scope"));
  assert.deepEqual(brokerRecord(await first.readRegistration()), brokerRecord(registered));

  const receipt = await first.persistBrokerWork(brokerWork());
  const handoff = await first.persistDurableHandoff(brokerWork());
  assert.equal((await lockless.persistBrokerWork(brokerWork())).completionRevision, receipt.completionRevision);
  assert.deepEqual(brokerRecord(await lockless.persistDurableHandoff(brokerWork())), brokerRecord(handoff));
  await refusesWrite(lockless.persistBrokerWork(brokerWork({ leaseEpoch: 2 })));
  await refusesWrite(lockless.persistDurableHandoff(brokerWork({ leaseEpoch: 2 })));
  await refusesWrite(lockless.completeBrokerWork(receipt));
  assert.deepEqual(brokerRecord((await first.listPendingWork())[0]), brokerRecord(receipt));
  assert.deepEqual(brokerRecord((await first.listDurableHandoffs())[0]), brokerRecord(handoff));
  assert.equal(await first.completeBrokerWork(receipt), true);
  assert.equal(await lockless.completeBrokerWork(receipt), false);
});

test("localstorage: broker claim requires cross-realm exclusion before updating the lease", async () => {
  const env = await brokerEnvironment("localstorage");
  const work = await env.first.persistBrokerWork(brokerWork());
  await assert.rejects(env.first.claimBrokerWork(work, 2), error => brokerError(error, "storage_failed"));
  assert.equal((await env.first.listPendingWork())[0].completionRevision, work.completionRevision);
});


// Optional storage policies are enforced by the actual SDK transaction paths.
// These tests intentionally share hosts between independently evaluated SDK
// realms: in-process promise queues alone cannot satisfy the quota contract.
const policyOperations = ["get", "set", "delete", "list_keys", "clear_namespace"];
function storagePolicy(backend, namespaces = ["policy"], operations = policyOperations, limits = {}) {
  return {
    authority: { allowedBackends: [backend], allowedNamespaces: namespaces, allowedOperations: operations },
    limits,
  };
}
function storagePolicyError(reason) {
  return error => {
    assert.equal(error.code, "ASUPERSYNC_BROWSER_STORAGE_POLICY_DENIED");
    assert.equal(error.reason, reason);
    return true;
  };
}
function policyStorage(env, backend, policy, options = {}) {
  return new env.api.BrowserStorage({ backend, globalObject: env.host, policy, ...options });
}
function enablePolicyLocks(env, backend) {
  if (backend === "localstorage") env.host.navigator = { locks };
}

for (const backend of ["localstorage", "indexeddb"]) {
  test(backend + ": storage policy denial precedes all host probes, including derived stores", async () => {
    const { api } = await environment(backend);
    const touched = [];
    const host = {};
    for (const name of ["indexedDB", "localStorage", "navigator", "window", "document"]) {
      Object.defineProperty(host, name, { get() { touched.push(name); throw new Error("unexpected host access"); } });
    }
    const options = { backend, globalObject: host, policy: {} };
    const direct = new api.BrowserStorage(options);
    for (const operation of [
      () => direct.get("policy", "key"), () => direct.set("policy", "key", [1]),
      () => direct.delete("policy", "key"), () => direct.listKeys("policy"),
      () => direct.clearNamespace("policy"),
      () => new api.BrowserArtifactStore({ ...options, namespace: "policy" }).listArtifacts(),
      () => new api.BrowserArtifactStore({ ...options, namespace: "policy" }).persistArtifact(custom("one")),
      () => new api.BrowserServiceWorkerBrokerStore({ ...options, namespace: "policy" }).registerBroker(brokerRegistration()),
    ]) await assert.rejects(operation(), storagePolicyError("backend_denied"));
    const noNamespace = new api.BrowserStorage({
      ...options, policy: storagePolicy(backend, [], ["get"]),
    });
    await assert.rejects(noNamespace.get("policy", "key"), storagePolicyError("namespace_denied"));
    const noOperation = new api.BrowserStorage({
      ...options, policy: storagePolicy(backend, ["policy"], []),
    });
    await assert.rejects(noOperation.get("policy", "key"), storagePolicyError("operation_denied"));
    const permitted = new api.BrowserStorage({
      ...options, policy: storagePolicy(backend),
    });
    for (const key of [undefined, null, "", "   ", 42, "\ud800"]) {
      for (const operation of [
        () => permitted.get("policy", key), () => permitted.set("policy", key, [1]),
        () => permitted.delete("policy", key),
      ]) await assert.rejects(operation(), TypeError);
    }
    assert.deepEqual(touched, []);
  });

  test(backend + ": storage policies snapshot grants, limits and the actual host target", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const legacy = policyStorage(env, backend, undefined);
    await legacy.set("policy", "key", [1, 2]);
    const policy = storagePolicy(backend, ["policy"], ["get"], { maxValueBytes: 2 });
    const restricted = policyStorage(env, backend, policy);
    policy.authority.allowedOperations.push("set");
    policy.authority.allowedNamespaces.push("other");
    policy.authority.allowedBackends.push(backend === "indexeddb" ? "localstorage" : "indexeddb");
    policy.limits.maxValueBytes = 100;
    restricted.policy = storagePolicy(backend, ["*"]);
    restricted.backend = backend === "indexeddb" ? "localstorage" : "indexeddb";
    restricted.globalObject = { get indexedDB() { throw new Error("redirected host"); },
      get localStorage() { throw new Error("redirected host"); } };
    assert.deepEqual(Array.from(await restricted.get("policy", "key")), [1, 2]);
    await assert.rejects(restricted.set("policy", "key", [3]), storagePolicyError("operation_denied"));
    await assert.rejects(restricted.get("other", "key"), storagePolicyError("namespace_denied"));
    await legacy.set("policy", "key", [1, 2, 3]);
    await assert.rejects(restricted.get("policy", "key"), storagePolicyError("value_too_large"));
    assert.deepEqual(Array.from(await legacy.get("policy", "key")), [1, 2, 3]);
  });

  test(backend + ": namespace selectors include their root and colon descendants only", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const storage = policyStorage(env, backend, storagePolicy(backend, ["cache:*"]));
    for (const namespace of ["cache", "cache:images", "cache:images:thumbs"]) {
      await storage.set(namespace, "key", []);
      assert.deepEqual(Array.from(await storage.listKeys(namespace)), ["key"]);
    }
    for (const namespace of ["cacheable", "cache-other", "other:cache"]) {
      await assert.rejects(storage.get(namespace, "key"), storagePolicyError("namespace_denied"));
    }
  });

  test(backend + ": shape bounds count UTF-8 and refuse oversized arrays before reading elements", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const storage = policyStorage(env, backend, storagePolicy(backend, ["*"], policyOperations, {
      maxNamespaceBytes: 4, maxKeyBytes: 4, maxValueBytes: 3,
    }));
    let elementReads = 0;
    const oversized = new Array(4);
    Object.defineProperty(oversized, 0, { get() { elementReads += 1; throw new Error("must not copy"); } });
    await assert.rejects(storage.set("ok", "key", oversized), storagePolicyError("value_too_large"));
    assert.equal(elementReads, 0);
    await assert.rejects(storage.set("ééé", "key", [1]), storagePolicyError("namespace_too_large"));
    await assert.rejects(storage.set("ok", "💾x", [1]), storagePolicyError("key_too_large"));
    await storage.set("éé", "💾", [9, 8, 7]);
    assert.deepEqual(Array.from(await storage.get("éé", "💾")), [9, 8, 7]);
  });

  test(backend + ": logical byte quotas charge namespace, key and value per entry and roll back overwrites", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const storage = policyStorage(env, backend, storagePolicy(backend, ["é", "other"], policyOperations, {
      maxBytesPerNamespace: 11, maxEntriesPerNamespace: 10,
    }));
    // UTF-8 namespace 2 + key 4 + value 5 = 11, exactly the quota.
    await storage.set("é", "💾", [1, 2, 3, 4, 5]);
    await assert.rejects(storage.set("é", "b", []), storagePolicyError("bytes_exceeded"));
    assert.deepEqual(Array.from(await storage.listKeys("é")), ["💾"]);
    await storage.set("é", "💾", [1, 2]);
    await storage.set("é", "b", []); // (2 + 4 + 2) + (2 + 1 + 0) = 11.
    await assert.rejects(storage.set("é", "💾", [9, 9, 9]), storagePolicyError("bytes_exceeded"));
    assert.deepEqual(Array.from(await storage.get("é", "💾")), [1, 2]);
    assert.deepEqual(Array.from(await storage.get("é", "b")), []);
    await storage.set("other", "k", [1, 2, 3, 4, 5]); // Independent namespace budget.
    assert.equal(await storage.delete("é", "b"), true);
    await storage.set("é", "💾", [1, 2, 3, 4, 5]);
  });

  test(backend + ": set-only authority enforces entry quotas across independent SDK realms", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const secondApi = await sdk(env.host);
    const policy = storagePolicy(backend, ["policy"], ["set"], { maxEntriesPerNamespace: 1 });
    const first = policyStorage(env, backend, policy);
    const second = new secondApi.BrowserStorage({ backend, globalObject: env.host, policy });
    const attempts = await Promise.allSettled([
      first.set("policy", "one", [1]), second.set("policy", "two", [2]),
    ]);
    assert.equal(attempts.filter(result => result.status === "fulfilled").length, 1);
    storagePolicyError("entries_exceeded")(attempts.find(result => result.status === "rejected").reason);
    const observer = policyStorage(env, backend, undefined);
    const keys = await observer.listKeys("policy");
    assert.equal(keys.length, 1);
    assert.deepEqual(Array.from(await observer.get("policy", keys[0])), keys[0] === "one" ? [1] : [2]);
    await assert.rejects(first.get("policy", keys[0]), storagePolicyError("operation_denied"));
    await first.set("policy", keys[0], [3]); // Replacement consumes no extra entry.
    assert.deepEqual(Array.from(await observer.get("policy", keys[0])), [3]);
  });

  test(backend + ": delete and clear recover oversized namespaces without read or list authority", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const legacy = policyStorage(env, backend, undefined);
    await legacy.set("policy", "one", [1, 2, 3]);
    await legacy.set("policy", "two", [4, 5, 6]);
    const limits = { maxValueBytes: 0, maxEntriesPerNamespace: 0, maxBytesPerNamespace: 0 };
    const deleter = policyStorage(env, backend, storagePolicy(backend, ["policy"], ["delete"], limits));
    assert.equal(await deleter.delete("policy", "one"), true);
    assert.equal(await deleter.delete("policy", "missing"), false);
    const clearer = policyStorage(env, backend, storagePolicy(backend, ["policy"], ["clear_namespace"], limits));
    assert.equal(await clearer.clearNamespace("policy"), 1);
    assert.deepEqual(Array.from(await legacy.listKeys("policy")), []);
  });

  test(backend + ": artifact policy permits append with get/set but rolls back unauthorized eviction", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const namespace = "policy-artifacts";
    const policy = storagePolicy(backend, [namespace], ["get", "set"]);
    const store = new env.api.BrowserArtifactStore({
      backend, globalObject: env.host, namespace, policy, retention: { maxArtifacts: 1 },
    });
    await store.persistArtifact(custom("one"));
    assert.deepEqual(ids(await store.listArtifacts()), ["one"]);
    await assert.rejects(store.persistArtifact(custom("two")), storagePolicyError("operation_denied"));
    assert.deepEqual(ids(await store.listArtifacts()), ["one"]);
    assert.equal(bytesText((await store.exportArtifact("one")).bytes), "one");
    const keys = await policyStorage(env, backend, undefined).listKeys(namespace);
    assert.equal(keys.length, 2, "the rejected eviction must leave only the original index and payload");
  });

  test(backend + ": artifact metadata is charged and policy refusal cannot trigger corrupt-index recovery", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const namespace = "policy-artifacts";
    const options = { backend, globalObject: env.host, namespace };
    const oneSlot = new env.api.BrowserArtifactStore({
      ...options, policy: storagePolicy(backend, [namespace], policyOperations, { maxEntriesPerNamespace: 1 }),
    });
    await assert.rejects(oneSlot.persistArtifact(custom("one")), storagePolicyError("entries_exceeded"));
    const observer = policyStorage(env, backend, undefined);
    assert.deepEqual(Array.from(await observer.listKeys(namespace)), [], "payload and index abort together");
    const legacy = new env.api.BrowserArtifactStore(options);
    await legacy.persistArtifact(custom("one"));
    const before = Array.from(await observer.listKeys(namespace));
    const restricted = new env.api.BrowserArtifactStore({
      ...options, policy: storagePolicy(backend, [namespace], policyOperations, { maxValueBytes: 1 }),
    });
    await assert.rejects(restricted.clearArtifacts(), storagePolicyError("value_too_large"));
    assert.deepEqual(Array.from(await observer.listKeys(namespace)), before);
    assert.deepEqual(ids(await legacy.listArtifacts()), ["one"]);
  });

  test(backend + ": replacing a derived store's public storage cannot widen its authority", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const namespace = "policy-artifacts";
    const policy = storagePolicy(backend, [namespace], ["get"]);
    const store = new env.api.BrowserArtifactStore({ backend, globalObject: env.host, namespace, policy });
    policy.authority.allowedOperations.push("set", "delete", "clear_namespace");
    let redirectedHostAccesses = 0;
    const alienHost = {};
    for (const name of ["TextEncoder", "TextDecoder", "indexedDB", "localStorage"]) {
      Object.defineProperty(alienHost, name, { get() { redirectedHostAccesses += 1; throw new Error("redirected host"); } });
    }
    store.storage = new env.api.BrowserStorage({ backend, globalObject: alienHost });
    await assert.rejects(store.persistArtifact(custom("one")), storagePolicyError("operation_denied"));
    assert.equal(redirectedHostAccesses, 0);
    assert.deepEqual(Array.from(await policyStorage(env, backend, undefined).listKeys(namespace)), []);
  });

  test(backend + ": broker storage policy charges registration and atomically rejects work admission", async () => {
    const env = await brokerEnvironment(backend);
    if (backend === "localstorage") env.brokerHost.navigator = { locks };
    const policy = storagePolicy(backend, ["broker-transactions"], policyOperations, { maxEntriesPerNamespace: 1 });
    const limited = env.broker({ policy });
    const registration = brokerRecord(await limited.readRegistration());
    await assert.rejects(limited.persistBrokerWork(brokerWork()), storagePolicyError("entries_exceeded"));
    assert.deepEqual(brokerRecord(await limited.readRegistration()), registration);
    assert.equal((await env.first.listPendingWork()).length, 0);
    const readonlyPolicy = storagePolicy(backend, ["broker-transactions"], ["get"]);
    const observer = env.broker({ policy: readonlyPolicy });
    readonlyPolicy.authority.allowedOperations.push("set");
    observer.policy = storagePolicy(backend, ["*"]);
    observer.backend = backend === "indexeddb" ? "localstorage" : "indexeddb";
    observer.globalObject = { get indexedDB() { throw new Error("redirected broker host"); },
      get localStorage() { throw new Error("redirected broker host"); },
      get TextDecoder() { throw new Error("redirected broker codec"); } };
    assert.deepEqual(brokerRecord(await observer.readRegistration()), registration);
    await assert.rejects(observer.setLifecycleState("draining"), storagePolicyError("operation_denied"));
    assert.deepEqual(brokerRecord(await env.first.readRegistration()), registration);
  });

  test(backend + ": authorized artifact eviction validates projected keys while reducing an overquota namespace", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const namespace = "policy-artifacts";
    const legacy = env.store({ maxArtifacts: 2 }, namespace);
    await legacy.persistArtifact(custom("one"));
    await legacy.persistArtifact(custom("two"));
    assert.equal((await legacy.storage.listKeys(namespace)).length, 3);
    const limited = new env.api.BrowserArtifactStore({
      backend, globalObject: env.host, namespace, retention: { maxArtifacts: 1, quotaStrategy: "evict_oldest" },
      policy: storagePolicy(backend, [namespace], policyOperations, { maxEntriesPerNamespace: 2 }),
    });
    const result = await limited.persistArtifact(custom("three"));
    assert.deepEqual(Array.from(result.evictedArtifactIds).sort(), ["one", "two"]);
    assert.deepEqual(ids(await limited.listArtifacts()), ["three"]);
    assert.equal((await legacy.storage.listKeys(namespace)).length, 2);
    assert.equal(bytesText((await limited.exportArtifact("three")).bytes), "three");
  });

  test(backend + ": policy usage refuses noncanonical stored-key aliases instead of skipping their bytes", async () => {
    const env = await environment(backend);
    enablePolicyLocks(env, backend);
    const observer = policyStorage(env, backend, undefined);
    await observer.set("policy", "a", [1]);
    if (backend === "localstorage") {
      const rawKey = [...env.values.keys()][0];
      assert.ok(rawKey.endsWith(":YQ"));
      env.values.set(rawKey.slice(0, -1) + "R", Buffer.from([7, 8, 9]).toString("base64url"));
    } else {
      const database = await new Promise((resolve, reject) => {
        const request = env.host.indexedDB.open(observer.dbName, observer.version);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        await new Promise((resolve, reject) => {
          const transaction = database.transaction(observer.storeName, "readwrite");
          const store = transaction.objectStore(observer.storeName);
          transaction.oncomplete = resolve;
          transaction.onabort = () => reject(transaction.error);
          const request = store.getAllKeys();
          request.onsuccess = () => {
            const rawKey = request.result[0];
            assert.ok(rawKey.endsWith(":YQ"));
            store.put(Uint8Array.of(7, 8, 9), rawKey.slice(0, -1) + "R");
          };
        });
      } finally { database.close(); }
    }
    // Both YQ and YR decode to "a", but only YQ is canonical. Re-reading the
    // canonical key twice would hide the alias's larger value from accounting.
    const storage = policyStorage(env, backend, storagePolicy(backend, ["policy"], policyOperations, { maxValueBytes: 2 }));
    await assert.rejects(storage.listKeys("policy"), storagePolicyError("invalid_stored_data"));
    await assert.rejects(storage.set("policy", "b", [2]), storagePolicyError("invalid_stored_data"));
    assert.equal(await observer.get("policy", "b"), null, "the failed usage scan must roll back the new value");
    assert.deepEqual(Array.from(await observer.get("policy", "a")), [1]);
    assert.equal(await storage.clearNamespace("policy"), 2, "raw-key cleanup remains available");
  });
}

test("storage policy rejects unbounded or malformed configurations before host access", async () => {
  const api = await sdk({});
  let touched = 0;
  const host = { get indexedDB() { touched += 1; throw new Error("unexpected host access"); } };
  for (const value of [-1, 1.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, null]) {
    assert.throws(() => new api.BrowserStorage({
      globalObject: host, policy: storagePolicy("indexeddb", ["policy"], policyOperations, { maxValueBytes: value }),
    }), TypeError);
  }
  for (const authority of [{ allowedOperations: ["unknown"] }, { allowedNamespaces: ["bad\ud800"] },
    { allowedBackends: ["memory"] }, { allowedNamespaces: new Array(1025).fill("*") }]) {
    assert.throws(() => new api.BrowserStorage({ globalObject: host, policy: { authority } }), TypeError);
  }
  assert.equal(touched, 0);
});

test("localstorage: policy mutation requires namespace Web Locks without publishing data", async () => {
  const env = await environment("localstorage");
  const storage = policyStorage(env, "localstorage", storagePolicy("localstorage"));
  await assert.rejects(storage.set("policy", "key", [1]), storagePolicyError("coordination_unavailable"));
  await assert.rejects(storage.clearNamespace("policy"), storagePolicyError("coordination_unavailable"));
  assert.equal(env.values.size, 0);
  assert.equal(await storage.get("policy", "key"), null, "readonly access does not require a Web Lock");
});

test("localstorage: policy output remains bounded if ambient keys appear after the count", async () => {
  const env = await environment("localstorage");
  const legacy = policyStorage(env, "localstorage", undefined);
  await legacy.set("policy", "one", [1]);
  await legacy.set("policy", "two", [2]);
  const [first, second] = [...env.values.keys()];
  const secondValue = env.values.get(second);
  env.values.delete(second);
  const originalKey = env.host.localStorage.key;
  let keyCalls = 0, lengthCallsAfterCountKey = 0, injected = false;
  env.host.localStorage.key = function (index) {
    keyCalls += 1;
    return originalKey.call(this, index);
  };
  Object.defineProperty(env.host.localStorage, "length", { configurable: true, get() {
    const visibleLength = env.values.size;
    if (!injected && keyCalls === 1 && ++lengthCallsAfterCountKey === 1) {
      // count() has visited the first key. Return its old terminating length,
      // then add a same-origin writer's second entry before collection starts.
      env.values.set(second, secondValue);
      injected = true;
    }
    return visibleLength;
  } });
  const storage = policyStorage(env, "localstorage", storagePolicy("localstorage", ["policy"], ["list_keys"], {
    maxEntriesPerNamespace: 1,
  }));
  await assert.rejects(storage.listKeys("policy"), storagePolicyError("entries_exceeded"));
  assert.equal(injected, true, "the fixture must insert after count's last observed entry");
  assert.equal(env.values.has(first), true);
  assert.equal(env.values.has(second), true);
});

test("localstorage: oversized stored values fail before base64 decoding", async () => {
  const env = await environment("localstorage");
  await policyStorage(env, "localstorage", undefined).set("policy", "key", [1, 2, 3, 4]);
  let decoded = 0;
  env.host.atob = () => { decoded += 1; throw new Error("oversized data must not be decoded"); };
  const storage = policyStorage(env, "localstorage", storagePolicy("localstorage", ["policy"], ["get"], {
    maxValueBytes: 3,
  }));
  await assert.rejects(storage.get("policy", "key"), storagePolicyError("value_too_large"));
  assert.equal(decoded, 0);
});

function exchangeError(reason) {
  return (error) => {
    assert.equal(error.code, "ASUPERSYNC_BROWSER_STORAGE_EXCHANGE_FAILED");
    assert.equal(error.reason, reason);
    if (reason === "cancelled") assert.equal(error.name, "AbortError");
    return true;
  };
}

function exchangeStorage(env, options = {}) {
  return new env.api.BrowserStorage({ backend: "indexeddb", globalObject: env.host, ...options });
}

function openExchangeDatabase(env, storage) {
  return new Promise((resolve, reject) => {
    const request = env.host.indexedDB.open(storage.dbName, storage.version);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

test("storage exchange: one commit replaces, inserts and deletes with owned observations", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  await storage.set("exchanges", "replace", [1, 2]);
  await storage.set("exchanges", "remove", [3]);
  await storage.set("exchanges", "empty", []);
  await storage.set("unrelated", "replace", [8]);
  const result = await storage.compareExchange(" exchanges ", [
    { key: "replace", expected: [1, 2], replacement: [4] },
    { key: "insert", expected: null, replacement: [5, 6] },
    { key: "remove", expected: [3], replacement: null },
    { key: "empty", expected: [], replacement: [7] },
  ]);
  assert.equal(result.exchanged, true);
  assert.deepEqual(Array.from(result.previous, bytes => bytes === null ? null : Array.from(bytes)), [[1, 2], null, [3], []]);
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.previous), true);
  result.previous[0][0] = 99;
  assert.deepEqual(Array.from(await storage.get("exchanges", "replace")), [4]);
  assert.deepEqual(Array.from(await storage.get("exchanges", "insert")), [5, 6]);
  assert.equal(await storage.get("exchanges", "remove"), null);
  assert.deepEqual(Array.from(await storage.get("exchanges", "empty")), [7]);
  assert.deepEqual(Array.from(await storage.get("unrelated", "replace")), [8]);
});

test("storage exchange: any mismatch leaves the whole batch unchanged and absence differs from empty", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  await storage.set("exchanges", "a", [1]);
  await storage.set("exchanges", "empty", []);
  const result = await storage.compareExchange("exchanges", [
    { key: "a", expected: [1], replacement: [2] },
    { key: "empty", expected: null, replacement: [3] },
    { key: "missing", expected: [], replacement: [4] },
  ]);
  assert.equal(result.exchanged, false);
  assert.deepEqual(Array.from(result.previous, bytes => bytes === null ? null : Array.from(bytes)), [[1], [], null]);
  result.previous[0][0] = 9;
  assert.deepEqual(Array.from(await storage.get("exchanges", "a")), [1]);
  assert.deepEqual(Array.from(await storage.get("exchanges", "empty")), []);
  assert.equal(await storage.get("exchanges", "missing"), null);
});

for (const malformed of [null, undefined]) {
  test(`storage exchange: a present raw ${String(malformed)} record cannot satisfy absence`, async () => {
    const env = await environment("indexeddb");
    const storage = exchangeStorage(env);
    await storage.set("exchanges", "guard", [1]);
    await storage.set("exchanges", "malformed", [2]);
    const database = await openExchangeDatabase(env, storage);
    let malformedKey;
    try {
      await new Promise((resolve, reject) => {
        const transaction = database.transaction(storage.storeName, "readwrite");
        transaction.oncomplete = resolve;
        transaction.onabort = () => reject(transaction.error);
        const objectStore = transaction.objectStore(storage.storeName);
        const keys = objectStore.getAllKeys();
        keys.onsuccess = () => {
          malformedKey = keys.result.find(key => logicalKey(key) === "malformed");
          assert.ok(malformedKey);
          objectStore.put(malformed, malformedKey);
        };
      });
      await assert.rejects(storage.compareExchange("exchanges", [
        { key: "guard", expected: [1], replacement: [3] },
        { key: "malformed", expected: null, replacement: [4] },
      ]), exchangeError("transaction_failed"));
      assert.deepEqual(Array.from(await storage.get("exchanges", "guard")), [1]);
      await new Promise((resolve, reject) => {
        const transaction = database.transaction(storage.storeName, "readonly");
        transaction.oncomplete = resolve;
        transaction.onabort = () => reject(transaction.error);
        const objectStore = transaction.objectStore(storage.storeName);
        const presence = objectStore.getKey(malformedKey);
        presence.onsuccess = () => assert.equal(presence.result, malformedKey, "the malformed record remains present");
        const value = objectStore.get(malformedKey);
        value.onsuccess = () => assert.equal(value.result, malformed, "the failed batch must not replace malformed data");
      });
    } finally { database.close(); }
  });
}

test("storage exchange: independent SDK realms cannot both replace the same multi-key snapshot", async () => {
  const env = await environment("indexeddb");
  const first = exchangeStorage(env);
  const otherApi = await sdk(env.host);
  const second = new otherApi.BrowserStorage({ backend: "indexeddb", globalObject: env.host });
  await first.set("exchanges", "revision", [0]);
  await first.set("exchanges", "payload", [0]);
  const attempt = (storage, token) => storage.compareExchange("exchanges", [
    { key: "revision", expected: [0], replacement: [token] },
    { key: "payload", expected: [0], replacement: [token] },
  ]);
  const results = await Promise.all([attempt(first, 1), attempt(second, 2)]);
  assert.equal(results.filter(result => result.exchanged).length, 1);
  const winner = results[0].exchanged ? 1 : 2;
  const loser = results.find(result => !result.exchanged);
  assert.deepEqual(Array.from(loser.previous, value => Array.from(value)), [[winner], [winner]]);
  assert.deepEqual(Array.from(await first.get("exchanges", "revision")), [winner]);
  assert.deepEqual(Array.from(await second.get("exchanges", "payload")), [winner]);
});

test("storage exchange: invalid batches, options and duplicate normalized keys fail before host access", async () => {
  const api = await sdk({});
  let touched = 0;
  const host = new Proxy({}, { get() { touched += 1; throw new Error("unexpected host access"); } });
  const storage = new api.BrowserStorage({ globalObject: host });
  const entry = { key: "a", expected: null, replacement: [1] };
  for (const batch of [[], null, {}, new Array(65), [null], [{ ...entry, expected: undefined }],
    [{ ...entry, key: "bad\ud800" }], [{ ...entry, replacement: [256] }],
    [entry, { ...entry, key: " a " }]]) {
    await assert.rejects(storage.compareExchange("exchanges", batch), TypeError);
  }
  for (const options of [null, [], { maxExchanges: 0 }, { maxExchanges: 1025 }, { maxExchanges: 1.5 },
    { maxValueBytes: -1 }, { maxValueBytes: 16_777_217 }, { maxTotalBytes: Infinity },
    { maxTotalBytes: NaN }, { maxTotalBytes: 67_108_865 }, { signal: {} }]) {
    await assert.rejects(storage.compareExchange("exchanges", [entry], options), TypeError);
  }
  assert.equal(touched, 0);
});

test("storage exchange: batch and value lengths are captured once before bounded copying", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  let lengthReads = 0;
  const batch = new Proxy([{ key: "a", expected: null, replacement: [1] }], {
    get(target, key, receiver) {
      if (key === "length") return ++lengthReads === 1 ? 1 : Infinity;
      return Reflect.get(target, key, receiver);
    },
  });
  assert.equal((await storage.compareExchange("exchanges", batch)).exchanged, true);
  assert.equal(lengthReads, 1, "a changing Proxy length cannot enlarge the admitted batch");
  let valueLengthReads = 0;
  const value = new Proxy([2, 3], {
    get(target, key, receiver) {
      if (key === "length") return ++valueLengthReads === 1 ? 1 : 2;
      return Reflect.get(target, key, receiver);
    },
  });
  const restricted = exchangeStorage(env, { policy: storagePolicy("indexeddb", ["exchanges"], ["get", "set"], { maxValueBytes: 1 }) });
  await restricted.compareExchange("exchanges", [{ key: "b", expected: null, replacement: value }]);
  assert.equal(valueLengthReads, 1);
  assert.deepEqual(Array.from(await storage.get("exchanges", "b")), [2]);
});

test("storage exchange: value and aggregate budgets include inputs, UTF-8 names and observations", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  await storage.set("c", "a", [1]);
  const entry = { key: "a", expected: [1], replacement: [2] };
  await assert.rejects(storage.compareExchange("c", [entry], { maxTotalBytes: 4 }), exchangeError("bytes_exceeded"));
  assert.deepEqual(Array.from(await storage.get("c", "a")), [1]);
  assert.equal((await storage.compareExchange("c", [entry], { maxTotalBytes: 5 })).exchanged, true);
  await assert.rejects(storage.compareExchange("c", [{ key: "a", expected: null, replacement: null }], {
    maxValueBytes: 0,
  }), exchangeError("value_too_large"));
  await assert.rejects(storage.compareExchange("é", [{ key: "a", expected: null, replacement: [] }], {
    maxTotalBytes: 2,
  }), exchangeError("bytes_exceeded"));
  assert.equal((await storage.compareExchange("é", [{ key: "a", expected: null, replacement: [] }], {
    maxTotalBytes: 3, maxValueBytes: 0,
  })).exchanged, true);
  let readElement = false;
  const oversized = new Array(2);
  Object.defineProperty(oversized, "0", { get() { readElement = true; throw new Error("must inspect length first"); } });
  await assert.rejects(storage.compareExchange("c", [{ key: "a", expected: oversized, replacement: null }], {
    maxValueBytes: 1,
  }), exchangeError("value_too_large"));
  assert.equal(readElement, false);
});

test("storage exchange: policy preflights every read and write grant using its retained target", async () => {
  const env = await environment("indexeddb");
  let transactions = 0;
  env.observeTransactions((_transaction, mode) => { if (mode === "readwrite") transactions += 1; });
  const first = { key: "a", expected: null, replacement: [1] };
  const second = { key: "b", expected: null, replacement: null };
  for (const operations of [["get", "set"], ["set", "delete"], ["get", "delete"]]) {
    const denied = exchangeStorage(env, { policy: storagePolicy("indexeddb", ["policy"], operations) });
    await assert.rejects(denied.compareExchange("policy", [first, second]), storagePolicyError("operation_denied"));
  }
  assert.equal(transactions, 0);
  const allowed = exchangeStorage(env, { policy: storagePolicy("indexeddb", ["policy"], ["get", "set", "delete"]) });
  allowed.backend = "localstorage";
  allowed.globalObject = new Proxy({}, { get() { throw new Error("must use retained target"); } });
  allowed.policy = {};
  assert.equal((await allowed.compareExchange("policy", [first, second])).exchanged, true);
  assert.deepEqual(Array.from(await allowed.get("policy", "a")), [1]);
  await assert.rejects(allowed.compareExchange("other", [first]), storagePolicyError("namespace_denied"));
});

test("storage exchange: post-write namespace quotas abort all mutations while deletion can recover", async () => {
  const env = await environment("indexeddb");
  const observer = exchangeStorage(env);
  await observer.set("policy", "a", [1]);
  await observer.set("policy", "b", [2]);
  const limited = exchangeStorage(env, { policy: storagePolicy("indexeddb", ["policy"], ["get", "set", "delete"], {
    maxBytesPerNamespace: 17, maxEntriesPerNamespace: 2,
  }) });
  await assert.rejects(limited.compareExchange("policy", [
    { key: "a", expected: [1], replacement: [3, 3] },
    { key: "b", expected: [2], replacement: [4, 4] },
  ]), storagePolicyError("bytes_exceeded"));
  await assert.rejects(limited.compareExchange("policy", [
    { key: "a", expected: [1], replacement: [3] },
    { key: "c", expected: null, replacement: [4] },
  ]), storagePolicyError("entries_exceeded"));
  assert.deepEqual(Array.from(await observer.get("policy", "a")), [1]);
  assert.deepEqual(Array.from(await observer.get("policy", "b")), [2]);
  assert.equal(await observer.get("policy", "c"), null);
  const removal = exchangeStorage(env, { policy: storagePolicy("indexeddb", ["policy"], ["get", "delete"], {
    maxBytesPerNamespace: 0, maxEntriesPerNamespace: 0,
  }) });
  assert.equal((await removal.compareExchange("policy", [
    { key: "a", expected: [1], replacement: null },
    { key: "b", expected: [2], replacement: null },
  ])).exchanged, true);
  assert.deepEqual(Array.from(await observer.listKeys("policy")), []);
});

test("storage exchange: localStorage is explicitly unsupported even with Web Locks", async () => {
  const env = await environment("localstorage");
  env.host.navigator = { locks };
  let touched = 0;
  Object.defineProperty(env.host, "localStorage", { get() { touched += 1; throw new Error("no localStorage transaction emulation"); } });
  const storage = new env.api.BrowserStorage({ backend: "localstorage", globalObject: env.host });
  await assert.rejects(storage.compareExchange("exchanges", [{ key: "a", expected: null, replacement: [1] }]), exchangeError("unsupported_backend"));
  assert.equal(touched, 0);
});

test("storage exchange: snapshots visible input bytes and descriptors before blocked database open", async () => {
  const env = await environment("indexeddb");
  const observer = exchangeStorage(env, { dbName: "exchange-snapshot" });
  await observer.set("exchanges", "a", [1, 2]);
  const blocker = await openExchangeDatabase(env, observer);
  let notifyBlocked;
  const blocked = new Promise(resolve => { notifyBlocked = resolve; });
  const storage = exchangeStorage(env, { dbName: observer.dbName, version: 2, onIndexedDbBlocked: notifyBlocked });
  const expectedBuffer = Uint8Array.of(99, 1, 2, 99);
  const replacementBuffer = Uint8Array.of(88, 3, 4, 88);
  const entry = { key: "a", expected: new DataView(expectedBuffer.buffer, 1, 2), replacement: replacementBuffer.subarray(1, 3) };
  const batch = [entry];
  const exchange = storage.compareExchange("exchanges", batch);
  await blocked;
  expectedBuffer.fill(7);
  replacementBuffer.fill(8);
  structuredClone(replacementBuffer.buffer, { transfer: [replacementBuffer.buffer] });
  entry.key = "changed";
  entry.expected = null;
  entry.replacement = null;
  batch.length = 0;
  blocker.close();
  const result = await exchange;
  assert.equal(result.exchanged, true);
  assert.deepEqual(Array.from(result.previous[0]), [1, 2]);
  assert.equal(result.previous[0].buffer.byteLength, 2);
  assert.deepEqual(Array.from(await storage.get("exchanges", "a")), [3, 4]);
  assert.equal(await storage.get("exchanges", "changed"), null);
});

test("storage exchange: pre-cancelled native signals never touch the host", async () => {
  const api = await sdk({});
  let touched = 0;
  const host = new Proxy({}, { get() { touched += 1; throw new Error("unexpected host access"); } });
  const storage = new api.BrowserStorage({ globalObject: host });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(storage.compareExchange("exchanges", [{ key: "a", expected: null, replacement: [1] }], {
    signal: controller.signal,
  }), exchangeError("cancelled"));
  assert.equal(touched, 0);
});

test("storage exchange: cancellation owns a blocked open until its late connection closes", async () => {
  const env = await environment("indexeddb");
  const observer = exchangeStorage(env, { dbName: "exchange-cancel-open" });
  await observer.set("exchanges", "a", [1]);
  const blocker = await openExchangeDatabase(env, observer);
  let notifyBlocked;
  const blocked = new Promise(resolve => { notifyBlocked = resolve; });
  let closed = 0, transactions = 0;
  const originalOpen = env.host.indexedDB.open;
  env.host.indexedDB.open = function (...arguments_) {
    const request = originalOpen.apply(this, arguments_);
    request.addEventListener("success", () => {
      const database = request.result;
      const originalClose = database.close;
      database.close = function () { closed += 1; return originalClose.call(this); };
    });
    return request;
  };
  env.observeTransactions((_transaction, mode) => { if (mode === "readwrite") transactions += 1; });
  const storage = exchangeStorage(env, { dbName: observer.dbName, version: 2, onIndexedDbBlocked: notifyBlocked });
  const controller = new AbortController();
  let settled = false;
  const exchange = storage.compareExchange("exchanges", [{ key: "a", expected: [1], replacement: [2] }], { signal: controller.signal });
  const rejection = assert.rejects(exchange, exchangeError("cancelled")).then(() => { settled = true; });
  await blocked;
  controller.abort();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(settled, false, "an uncancellable native open remains owned while blocked");
  assert.equal(closed, 0);
  blocker.close();
  await rejection;
  assert.equal(closed, 1);
  assert.equal(transactions, 0, "the late connection never admits the cancelled exchange");
  assert.deepEqual(Array.from(await storage.get("exchanges", "a")), [1]);
});

test("storage exchange: cancellation during a read drains the native abort without publishing", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  await storage.set("exchanges", "a", [1]);
  const controller = new AbortController();
  controller.signal.addEventListener("abort", event => event.stopImmediatePropagation());
  let aborted = false, settled = false, read = false;
  env.observeTransactions(transaction => transaction.addEventListener("abort", () => { aborted = true; }));
  env.observeReads(() => {
    read = true;
    controller.abort();
    queueMicrotask(() => assert.equal(settled, false, "request success is not abort acknowledgement"));
  });
  await assert.rejects(storage.compareExchange("exchanges", [{ key: "a", expected: [1], replacement: [2] }], {
    signal: controller.signal,
  }).finally(() => { settled = true; }), exchangeError("cancelled"));
  assert.equal(read, true);
  assert.equal(aborted, true);
  env.observeReads(undefined);
  assert.deepEqual(Array.from(await storage.get("exchanges", "a")), [1]);
});

test("storage exchange: cancellation after a successful put rolls back and waits for abort", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  await storage.set("exchanges", "a", [1]);
  await storage.set("exchanges", "b", [2]);
  const controller = new AbortController();
  let wrote = false, aborted = false;
  env.observeTransactions(transaction => transaction.addEventListener("abort", () => { aborted = true; }));
  env.observeWrites(() => { wrote = true; controller.abort(); });
  await assert.rejects(storage.compareExchange("exchanges", [
    { key: "a", expected: [1], replacement: [3] },
    { key: "b", expected: [2], replacement: [4] },
  ], { signal: controller.signal }), exchangeError("cancelled"));
  assert.equal(wrote, true);
  assert.equal(aborted, true);
  assert.deepEqual(Array.from(await storage.get("exchanges", "a")), [1]);
  assert.deepEqual(Array.from(await storage.get("exchanges", "b")), [2]);
});

test("storage exchange: native commit wins over cancellation before its completion handler", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  const controller = new AbortController();
  let complete = false;
  env.observeTransactions((transaction, mode) => {
    if (mode === "readwrite") transaction.addEventListener("complete", () => {
      complete = true;
      controller.abort();
    });
  });
  const result = await storage.compareExchange("exchanges", [{ key: "a", expected: null, replacement: [1] }], {
    signal: controller.signal,
  });
  assert.equal(complete, true);
  assert.equal(controller.signal.aborted, true);
  assert.equal(result.exchanged, true, "do not report cancellation after a native commit has won");
  assert.deepEqual(Array.from(await storage.get("exchanges", "a")), [1]);
});

test("storage exchange: request failure and host abort roll back earlier successful writes", async () => {
  const env = await environment("indexeddb");
  const storage = exchangeStorage(env);
  await storage.set("exchanges", "a", [1]);
  await storage.set("exchanges", "b", [2]);
  const batch = [
    { key: "a", expected: [1], replacement: [3] },
    { key: "b", expected: [2], replacement: [4] },
  ];
  let aborted = 0;
  env.observeTransactions(transaction => transaction.addEventListener("abort", () => { aborted += 1; }));
  env.failSet(key => key === "b");
  await assert.rejects(storage.compareExchange("exchanges", batch), exchangeError("transaction_failed"));
  assert.equal(aborted, 1);
  env.abortAfterPut(key => key === "a");
  await assert.rejects(storage.compareExchange("exchanges", batch), exchangeError("transaction_failed"));
  assert.equal(aborted, 2);
  assert.deepEqual(Array.from(await storage.get("exchanges", "a")), [1]);
  assert.deepEqual(Array.from(await storage.get("exchanges", "b")), [2]);
});
