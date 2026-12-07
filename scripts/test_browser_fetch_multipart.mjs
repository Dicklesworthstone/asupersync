/** Multipart uploads against the actual SDK modules and native web primitives.
 * The task ABI is an explicit double, not Rust/WASM integration evidence.
 * Run: node --experimental-vm-modules --test scripts/test_browser_fetch_multipart.mjs
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import { test } from "node:test";
import { createContext, SourceTextModule, SyntheticModule } from "node:vm";

const multipartSource = readFileSync(process.env.ASUPERSYNC_FETCH_MULTIPART_SOURCE
  ?? new URL("../packages/browser/src/fetch-multipart.ts", import.meta.url), "utf8");
const fetchSource = readFileSync(process.env.ASUPERSYNC_FETCH_UPLOAD_SOURCE
  ?? new URL("../packages/browser/src/fetch.ts", import.meta.url), "utf8");
const multipartCode = stripTypeScriptTypes(multipartSource, { mode: "transform" });
const fetchCode = stripTypeScriptTypes(fetchSource, { mode: "transform" });
console.log(JSON.stringify({ scenario_id: "browser-fetch-multipart",
  multipart_source_sha256: createHash("sha256").update(multipartSource).digest("hex"),
  fetch_source_sha256: createHash("sha256").update(fetchSource).digest("hex"),
  evidence_scope: "actual SDK, native Streams/Blob/Response.formData, localhost HTTP, task-ABI double" }));

const ok = value => ({ outcome: "ok", value });
const deferred = () => {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
};
const turn = () => new Promise(resolve => setImmediate(resolve));
const limits = { timeout: 5000 };

async function fixture(t, options = {}) {
  const calls = { spawn: [], cancel: [], join: [], fetch: [], timers: [], chunks: [] };
  const cleanup = [], handles = [], uploads = [];
  let nextTask = 0;
  class Handle {
    constructor(raw) { this.raw = raw; }
    toJSON() { return { ...this.raw }; }
  }
  const exports = {
    Outcome: { ok,
      err: (code, recoverability, message) => ({ outcome: "err", failure: { code, recoverability, message } }),
      cancelled: cancellation => ({ outcome: "cancelled", cancellation }) },
    RegionHandle: Handle,
    taskSpawn(request) {
      calls.spawn.push(request);
      return ok(new Handle({ kind: "task", slot: ++nextTask, generation: 1, owner_token: "multipart" }));
    },
    taskCancel(request) { calls.cancel.push(request); return ok(undefined); },
    taskJoin(task, outcome) { calls.join.push({ task, outcome }); return outcome; },
  };
  const context = createContext({ URL, ArrayBuffer, DataView, Uint8Array, AbortSignal,
    EventTarget, ReadableStream, ReadableStreamDefaultReader, Request, Blob, File,
    TextEncoder, ...options.globals });
  const abi = new SyntheticModule(Object.keys(exports), function () {
    for (const [name, value] of Object.entries(exports)) this.setExport(name, value);
  }, { context });
  const fetchModule = new SourceTextModule(fetchCode, { context, identifier: "fetch.ts" });
  const multipartModule = new SourceTextModule(multipartCode, { context, identifier: "fetch-multipart.ts" });
  await multipartModule.link(name => {
    if (name === "./fetch.js") return fetchModule;
    assert.equal(name, "@asupersync/browser-core");
    return abi;
  });
  await multipartModule.evaluate();
  const { createBrowserFetchManager, prepareBrowserFetchAuthority, browserFetchHandleKey } = fetchModule.namespace;
  const scope = new Handle({ kind: "region", slot: 1, generation: 1, owner_token: "multipart" });
  const scopeKey = browserFetchHandleKey(scope.toJSON());
  const origin = options.origin ?? "https://multipart.example.test";
  const grant = { rootKey: "runtime:1", authority: prepareBrowserFetchAuthority({
    allowedOrigins: [origin], allowedMethods: ["POST"], maxHeaderCount: 4,
  }) };
  const host = {
    AbortController,
    async fetch(url, init) {
      calls.fetch.push({ url, init });
      if (options.fetch) return options.fetch(url, init);
      const reader = init.body.getReader();
      try {
        for (;;) {
          const item = await reader.read();
          if (item.done) break;
          calls.chunks.push(Buffer.from(item.value));
        }
      } finally { reader.releaseLock(); }
      return new Response(null, { status: 204 });
    },
    setTimeout(callback) { calls.timers.push(callback); return calls.timers.length; },
    clearTimeout() {},
  };
  const manager = createBrowserFetchManager({ lookup: key => key === scopeKey ? grant : null,
    isClosing: () => false, globalObject: () => host });
  const create = (parts, config) => {
    const result = multipartModule.namespace.multipartUpload(parts, config);
    if (result.outcome === "ok") uploads.push(result.value);
    return result;
  };
  const prepare = (parts, config = { boundary: "test_boundary" }) => {
    const result = create(parts, config);
    assert.equal(result.outcome, "ok", JSON.stringify(result));
    return result.value;
  };
  const admit = (upload, extra = {}) => {
    const result = manager.start(scope, { url: `${origin}/upload`, method: "POST",
      body: upload.body, headers: { "content-type": upload.contentType },
      maxUploadBytes: upload.byteLength, ...extra }, null);
    assert.equal(result.outcome, "ok", JSON.stringify(result));
    handles.push(result.value);
    return result.value;
  };
  t.after(async () => {
    for (const release of cleanup) release();
    manager.closeScopes(new Set([scopeKey]), "fixture_cleanup");
    await Promise.all(handles.map(handle => handle.closed));
    for (const upload of uploads) {
      if (!upload.body.locked) await upload.body.cancel().catch(() => {});
    }
  });
  return { calls, cleanup, manager, scopeKey, create, prepare, admit };
}

async function collect(body, onChunk) {
  const reader = body.getReader(), values = [];
  try {
    for (;;) {
      const item = await reader.read();
      if (item.done) break;
      onChunk?.(item.value);
      values.push(Buffer.from(item.value));
    }
  } finally { reader.releaseLock(); }
  return Buffer.concat(values);
}

async function parse(upload) {
  const bytes = await collect(upload.body);
  assert.equal(bytes.length, upload.byteLength);
  return new Response(bytes, { headers: { "content-type": upload.contentType } }).formData();
}

// Capture native Blob primitives before installing the per-VM fault observer.
// The test values and slices retain native Blob internal slots.
const nativeBlobSize = Object.getOwnPropertyDescriptor(Blob.prototype, "size");
const nativeBlobSlice = Blob.prototype.slice;
const nativeBlobRead = Blob.prototype.arrayBuffer;
function instrumentBlobs(options = {}) {
  const slices = [], reads = [], started = deferred();
  function HostBlob() { throw new Error("multipart must not construct Blob instances"); }
  Object.defineProperty(HostBlob.prototype, "size", nativeBlobSize);
  HostBlob.prototype.slice = function (start, end) {
    slices.push([start, end]);
    if (options.sliceError) throw new Error("slice refused");
    return Reflect.apply(nativeBlobSlice, this, [start, end]);
  };
  HostBlob.prototype.arrayBuffer = async function () {
    reads.push(Reflect.apply(nativeBlobSize.get, this, []));
    started.resolve();
    await options.wait?.promise;
    if (options.reject) throw new Error("native read failed");
    if (options.wrongType) return Uint8Array.of(1);
    const bytes = await Reflect.apply(nativeBlobRead, this, []);
    return options.truncate ? bytes.slice(0, Math.max(0, bytes.byteLength - 1)) : bytes;
  };
  return { HostBlob, slices, reads, started };
}

async function reachPendingBlob(reader, io) {
  for (;;) {
    const pending = reader.read();
    const event = await Promise.race([
      pending.then(item => ({ item })),
      io.started.promise.then(() => ({ started: true })),
    ]);
    if (event.started) return { pending };
    assert.equal(event.item.done, false, "Blob read must occur before multipart EOF");
  }
}

test("native multipart parsing preserves order, repeated names, UTF-8, and explicit file metadata", limits, async t => {
  const f = await fixture(t);
  const upload = f.prepare([
    { name: "tag", value: "first" },
    { name: "tag", value: "second" },
    { name: "message", value: "snow ☃ and λ" },
    { name: "binary", value: Uint8Array.of(0, 127, 255), filename: "chosen.bin", contentType: "application/octet-stream" },
    { name: "document", value: new File(["file body"], "private-name.secret", { type: "application/private" }),
      filename: "public.txt", contentType: "text/plain" },
  ], { boundary: "ordered_boundary", chunkBytes: 3 });
  const form = await parse(upload);
  assert.deepEqual([...form.keys()], ["tag", "tag", "message", "binary", "document"]);
  assert.deepEqual(form.getAll("tag"), ["first", "second"]);
  assert.equal(form.get("message"), "snow ☃ and λ");
  assert.equal(form.get("binary").name, "chosen.bin");
  assert.equal(form.get("binary").type, "application/octet-stream");
  assert.deepEqual(new Uint8Array(await form.get("binary").arrayBuffer()), Uint8Array.of(0, 127, 255));
  assert.equal(form.get("document").name, "public.txt");
  assert.equal(form.get("document").type, "text/plain");
  assert.equal(await form.get("document").text(), "file body");
  assert.equal(f.calls.spawn.length, 0, "preparing/reading the body starts no SDK task");
  assert.equal(f.calls.fetch.length, 0);
});

test("body, buffered-data, and aggregate-header budgets include their exact UTF-8 wire cost", limits, async t => {
  const io = instrumentBlobs();
  const f = await fixture(t, { globals: { Blob: io.HostBlob } });
  const parts = [{ name: "λ", value: "☃" }, { name: "data", value: new Blob(["blob"]) }];
  const probe = f.prepare(parts, { boundary: "budget" });
  const headerBytes = probe.byteLength - 3 - 4;
  const exact = { boundary: "budget", maxBytes: probe.byteLength, maxBufferedBytes: 3, maxHeaderBytes: headerBytes };
  f.prepare(parts, exact);
  for (const config of [
    { ...exact, maxBytes: probe.byteLength - 1 },
    { ...exact, maxBufferedBytes: 2 },
    { ...exact, maxHeaderBytes: headerBytes - 1 },
    { ...exact, maxParts: 1 },
  ]) assert.equal(f.create(parts, config).outcome, "err");
  assert.equal(io.slices.length, 0, "budget admission never reads Blob data");
  assert.equal(io.reads.length, 0);
  assert.equal(f.calls.spawn.length, 0);
  const empty = f.prepare([], { boundary: "empty", maxParts: 0, maxBufferedBytes: 0 });
  assert.equal((await collect(empty.body)).toString(), "--empty--\r\n");
  assert.equal(f.create([], { boundary: "empty", maxBytes: empty.byteLength - 1 }).outcome, "err");
});

test("metadata and buffer views are snapshotted and every emitted chunk owns bounded bytes", limits, async t => {
  const f = await fixture(t);
  const backing = Uint8Array.of(9, 1, 2, 3, 8);
  const view = new DataView(backing.buffer, 1, 3);
  const part = { name: "original", value: view, filename: "original.bin" };
  const parts = [part];
  const upload = f.prepare(parts, { boundary: "snapshot", chunkBytes: 1 });
  part.name = "mutated";
  part.filename = "mutated.bin";
  parts.push({ name: "later", value: "not included" });
  backing.fill(0);
  const chunks = [];
  const bytes = await collect(upload.body, chunk => {
    assert.equal(chunk.byteLength, 1);
    chunks.push(chunk);
  });
  assert.equal(bytes.length, upload.byteLength);
  const first = chunks[0][0];
  chunks[0][0] ^= 255;
  assert.equal(bytes[0], first, "consumer mutation cannot change previously copied output");
  assert.notEqual(chunks[0].buffer, chunks[1].buffer, "separate chunks do not share header storage");
  const form = await new Response(bytes, { headers: { "content-type": upload.contentType } }).formData();
  assert.deepEqual([...form.keys()], ["original"]);
  assert.equal(form.get("original").name, "original.bin");
  assert.deepEqual(new Uint8Array(await form.get("original").arrayBuffer()), Uint8Array.of(1, 2, 3));
});

test("native Blob reads remain lazy, bounded, and independent of instance method shadows", limits, async t => {
  const io = instrumentBlobs();
  const f = await fixture(t, { globals: { Blob: io.HostBlob } });
  const blob = new Blob(["0123456789"], { type: "application/private-type" });
  Object.defineProperties(blob, {
    size: { value: 0 },
    slice: { value() { throw new Error("shadow slice"); } },
    arrayBuffer: { value() { throw new Error("shadow read"); } },
  });
  const upload = f.prepare([{ name: "file", value: blob }], { boundary: "lazy", chunkBytes: 3 });
  await turn();
  assert.deepEqual(io.reads, []);
  const reader = upload.body.getReader();
  const chunks = [];
  while (io.reads.length === 0) {
    const item = await reader.read();
    chunks.push(Buffer.from(item.value));
  }
  assert.deepEqual(io.slices, [[0, 3]]);
  assert.deepEqual(io.reads, [3]);
  await turn();
  assert.equal(io.reads.length, 1, "there is no Blob read-ahead");
  for (;;) {
    const item = await reader.read();
    if (item.done) break;
    assert.ok(item.value.byteLength <= 3);
    chunks.push(Buffer.from(item.value));
  }
  reader.releaseLock();
  assert.deepEqual(io.slices, [[0, 3], [3, 6], [6, 9], [9, 10]]);
  assert.deepEqual(io.reads, [3, 3, 3, 1]);
  const wire = Buffer.concat(chunks);
  assert.equal(wire.length, upload.byteLength);
  assert.ok(!wire.toString().includes("application/private-type"));
  assert.ok(!wire.toString().includes("filename="));
  const form = await new Response(wire, { headers: { "content-type": upload.contentType } }).formData();
  assert.equal(form.get("file"), "0123456789");
});

test("canceling the body directly waits for a genuinely pending Blob read", limits, async t => {
  const held = deferred(), io = instrumentBlobs({ wait: held });
  const f = await fixture(t, { globals: { Blob: io.HostBlob } });
  f.cleanup.push(held.resolve);
  const upload = f.prepare([{ name: "data", value: new Blob(["pending payload"]) }], { boundary: "cancel", chunkBytes: 4 });
  const reader = upload.body.getReader();
  const { pending } = await reachPendingBlob(reader, io);
  let settled = false;
  const canceled = reader.cancel("stop direct body").then(() => { settled = true; });
  await turn();
  assert.equal(settled, false);
  assert.equal(io.reads.length, 1);
  held.resolve();
  await canceled;
  assert.equal((await pending).done, true);
  assert.equal(io.slices.length, 1);
  reader.releaseLock();
});

test("an early HTTP response waits for a pending multipart Blob read and remains readable", limits, async t => {
  const held = deferred(), io = instrumentBlobs({ wait: held });
  const returned = deferred();
  let hostRead;
  const f = await fixture(t, {
    globals: { Blob: io.HostBlob },
    async fetch(_url, init) {
      const reader = init.body.getReader();
      const { pending } = await reachPendingBlob(reader, io);
      hostRead = pending.then(item => ({ item }), error => ({ error }))
        .finally(() => reader.releaseLock());
      returned.resolve();
      return new Response("too large", { status: 413, headers: { "x-upload-result": "declined" } });
    },
  });
  f.cleanup.push(held.resolve);
  const upload = f.prepare([{ name: "file", value: new Blob(["unneeded-file-payload"]) }],
    { boundary: "early_response", chunkBytes: 8 });
  const handle = f.admit(upload);
  let headersPublished = false, closed = false;
  void handle.response().then(() => { headersPublished = true; });
  void handle.closed.then(() => { closed = true; });
  await returned.promise;
  await turn();
  assert.deepEqual(io.reads, [8], "the host response races a real pending native read");
  assert.equal(headersPublished, false, "headers wait for upload cleanup");
  assert.equal(closed, false);
  assert.equal(f.calls.join.length, 0, "the pending read still owns the task credit");
  assert.equal(upload.body.locked, true);
  held.resolve();
  const response = await handle.response();
  assert.equal(response.outcome, "ok");
  assert.equal(response.value.status, 413);
  assert.equal(Object.fromEntries(response.value.headers)["x-upload-result"], "declined");
  const responseChunks = [];
  for (;;) {
    const item = await handle.read();
    assert.equal(item.outcome, "ok");
    if (item.value.done) break;
    responseChunks.push(Buffer.from(item.value.value));
  }
  assert.equal(Buffer.concat(responseChunks).toString(), "too large");
  assert.equal((await handle.closed).outcome, "ok");
  const hostResult = await hostRead;
  assert.equal(hostResult.error, undefined);
  assert.equal(hostResult.item.done, true, "the canceled upload never supplies the late Blob bytes");
  assert.deepEqual(io.slices, [[0, 8]], "no second slice starts after the early response");
  assert.equal(upload.body.locked, false);
  assert.equal(f.calls.fetch[0].init.signal.aborted, false);
  assert.equal(f.calls.cancel.length, 0, "an accepted HTTP response is not task cancellation");
  assert.equal(f.calls.join.length, 1);
});

test("pre-aborted and zero-timeout multipart fetches start no Blob read", limits, async t => {
  for (const preempt of ["signal", "deadline"]) {
    const io = instrumentBlobs();
    const f = await fixture(t, { globals: { Blob: io.HostBlob } });
    const upload = f.prepare([{ name: "file", value: new Blob(["never read"]) }]);
    const controller = new AbortController();
    controller.abort("preempt multipart");
    const handle = f.admit(upload, preempt === "signal" ? { signal: controller.signal } : { timeoutMs: 0 });
    assert.equal((await handle.closed).outcome, "cancelled");
    assert.deepEqual(io.slices, []);
    assert.deepEqual(io.reads, []);
    assert.equal(f.calls.fetch.length, 0);
    assert.equal(upload.body.locked, false);
    assert.equal(f.calls.join.length, 1);
  }
});

for (const value of ["--needle", "prefix\r\n--needle", "\r\n--needle_suffix"]) {
  test(`buffered delimiter collision is refused before admission: ${JSON.stringify(value)}`, limits, async t => {
    const f = await fixture(t);
    const result = f.create([{ name: "data", value }], { boundary: "needle" });
    assert.equal(result.outcome, "err");
    assert.match(result.failure.message, /boundary/);
    assert.equal(f.calls.spawn.length, 0);
  });
}

test("Blob delimiter detection spans slices and stops before reading the trailing payload", limits, async t => {
  const io = instrumentBlobs();
  const f = await fixture(t, { globals: { Blob: io.HostBlob } });
  const data = "prefix\r\n--ababa--\r\n" + "trailing".repeat(30);
  const upload = f.prepare([{ name: "data", value: new Blob([data]) }], { boundary: "ababa", chunkBytes: 3 });
  await assert.rejects(collect(upload.body), /boundary appears/);
  assert.ok(io.slices.length > 1);
  assert.ok(io.slices.at(-1)[1] < data.length);
  const safe = f.prepare([{ name: "data", value: "ordinary--ababa in a line" }], { boundary: "ababa" });
  // This token is not at a delimiter's line boundary. Inspect the wire here:
  // Node's parser rejects this particular allowed in-line token itself.
  const wire = await collect(safe.body);
  assert.equal(wire.length, safe.byteLength);
  assert.ok(wire.toString().includes("\r\n\r\nordinary--ababa in a line\r\n--ababa--\r\n"));
});

for (const fault of ["sliceError", "reject", "truncate", "wrongType"]) {
  test(`malformed native Blob operation ${fault} fails the actual fetch task`, limits, async t => {
    const io = instrumentBlobs({ [fault]: true });
    const f = await fixture(t, { globals: { Blob: io.HostBlob } });
    const upload = f.prepare([{ name: "data", value: new Blob(["private payload"]) }]);
    const terminal = await f.admit(upload).closed;
    assert.equal(terminal.outcome, "err");
    assert.equal(f.calls.join.length, 1);
    assert.equal(upload.body.locked, false);
    assert.ok(!Buffer.concat(f.calls.chunks).toString().includes("private payload"));
  });
}

for (const trigger of ["caller", "signal", "deadline", "scope"]) {
  test(`${trigger} cancellation retires the multipart fetch only after its pending native read`, limits, async t => {
    const held = deferred(), io = instrumentBlobs({ wait: held, reject: trigger === "caller" });
    const f = await fixture(t, { globals: { Blob: io.HostBlob } });
    f.cleanup.push(held.resolve);
    const upload = f.prepare([{ name: "data", value: new Blob(["pending-file-payload"]) }], { boundary: "pending", chunkBytes: 8 });
    const controller = new AbortController();
    const handle = f.admit(upload, { signal: controller.signal, timeoutMs: 10 });
    await io.started.promise;
    if (trigger === "caller") void handle.cancel("first caller reason");
    if (trigger === "signal") controller.abort("stop signal");
    if (trigger === "deadline") f.calls.timers[0]();
    if (trigger === "scope") f.manager.closeScopes(new Set([f.scopeKey]), "scope_close");
    let settled = false;
    void handle.closed.then(() => { settled = true; });
    await turn();
    assert.equal(settled, false, "pending Blob work still owns the request credit");
    assert.equal(f.calls.join.length, 0);
    held.resolve();
    const terminal = await handle.closed;
    assert.equal(terminal.outcome, "cancelled");
    if (trigger === "caller") assert.equal(terminal.cancellation.message, "first caller reason");
    assert.equal(f.calls.join.length, trigger === "scope" ? 0 : 1,
      "scope-close task publication belongs to the enclosing owner");
    assert.equal(io.slices.length, 1);
    assert.equal(upload.body.locked, false);
    assert.ok(!Buffer.concat(f.calls.chunks).toString().includes("pending-file-payload"));
  });
}

test("invalid metadata, boundaries, finite limits, and unsupported buffers are refused before work", limits, async t => {
  const f = await fixture(t);
  const valid = [{ name: "field", value: "value" }];
  for (const boundary of ["", "x".repeat(71), "with space", "x\r\ny", "λ"]) {
    assert.equal(f.create(valid, { boundary }).outcome, "err");
  }
  for (const part of [
    { name: "x\r\nInjected: yes", value: "value" },
    { name: "x", filename: "bad\0file", value: "value" },
    { name: "\ud800", value: "value" },
    { name: "x", value: "value", contentType: "text/plain\r\nInjected: yes" },
    { name: "x", value: "value", contentType: "invalid type" },
  ]) assert.equal(f.create([part], { boundary: "valid" }).outcome, "err");
  for (const config of [
    { maxBytes: Infinity }, { maxBytes: NaN }, { maxParts: 1025 },
    { maxBufferedBytes: 16_777_217 }, { maxHeaderBytes: 65_537 },
    { chunkBytes: 0 }, { chunkBytes: 1_048_577 },
  ]) assert.equal(f.create(valid, { boundary: "valid", ...config }).outcome, "err");
  const detached = Uint8Array.of(1, 2);
  structuredClone(detached, { transfer: [detached.buffer] });
  for (const value of [new Uint8Array(new SharedArrayBuffer(4)), detached, {}]) {
    assert.equal(f.create([{ name: "x", value }], { boundary: "valid" }).outcome, "err");
  }
  assert.equal(f.calls.spawn.length, 0);
  assert.equal(f.calls.fetch.length, 0);
});

test("actual fetch manager enforces the total multipart budget before an offending chunk is sent", limits, async t => {
  const f = await fixture(t);
  const upload = f.prepare([{ name: "value", value: "body" }], { boundary: "manager", chunkBytes: 2 });
  const cap = upload.byteLength - 1;
  const terminal = await f.admit(upload, { maxUploadBytes: cap }).closed;
  assert.equal(terminal.outcome, "err");
  assert.ok(Buffer.concat(f.calls.chunks).length <= cap);
  assert.equal(f.calls.join.length, 1);
  assert.equal(upload.body.locked, false);
});

test("an authorized scope sends a parseable multipart request to a real HTTP peer", { timeout: 10000 }, async t => {
  const received = deferred();
  const server = createServer(async (request, response) => {
    try {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const bytes = Buffer.concat(chunks);
      const form = await new Response(bytes, { headers: { "content-type": request.headers["content-type"] } }).formData();
      received.resolve({ bytes, form, type: request.headers["content-type"] });
      response.writeHead(204);
      response.end();
    } catch (error) {
      received.resolve({ error });
      response.writeHead(500);
      response.end();
    }
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const f = await fixture(t, { origin, fetch: (url, init) => fetch(url, init) });
  const fileBytes = new Uint8Array(160_003);
  for (let index = 0; index < fileBytes.length; index += 1) fileBytes[index] = index % 251;
  const upload = f.prepare([
    { name: "tag", value: "one" }, { name: "tag", value: "two" },
    { name: "file", value: new Blob([fileBytes]), filename: "data.bin", contentType: "application/octet-stream" },
  ], { boundary: "native_http_multipart", chunkBytes: 8192 });
  const terminal = await f.admit(upload).closed;
  assert.equal(terminal.outcome, "ok");
  const peer = await received.promise;
  assert.equal(peer.error, undefined);
  assert.equal(peer.bytes.length, upload.byteLength);
  assert.equal(peer.type, upload.contentType);
  assert.deepEqual(peer.form.getAll("tag"), ["one", "two"]);
  assert.equal(peer.form.get("file").name, "data.bin");
  assert.deepEqual(new Uint8Array(await peer.form.get("file").arrayBuffer()), fileBytes);
  assert.equal(f.calls.fetch[0].init.duplex, "half");
  assert.equal(f.calls.fetch[0].init.redirect, "error");
  assert.equal(f.calls.spawn.length, 1);
  assert.equal(f.calls.join.length, 1);
});
