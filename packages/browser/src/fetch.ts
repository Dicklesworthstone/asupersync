/** Scope-owned browser fetch with explicit authority and bounded streamed bytes. */
import {
  Outcome as Outcomes, RegionHandle as CoreRegionHandle, taskCancel, taskJoin, taskSpawn,
  type AbiVersion, type FetchAuthority, type FetchMethod, type FetchRequest, type HandleRef,
  type Outcome, type RegionHandleRef, type TaskHandle,
  type WasmValue,
} from "@asupersync/browser-core";

export const BROWSER_FETCH_LIMITS = Object.freeze({
  maxRequestsPerRuntime: 64, maxRequestBytes: 1_048_576,
  maxResponseBytes: 16_777_216, maxChunkBytes: 1_048_576,
  maxResponseHeaders: 128, maxHeaderBytes: 65_536,
  maxTimeoutMs: 2_147_483_647,
  maxUploadBytes: 16_777_216,
});

export interface BrowserFetchOptions {
  url: string;
  method?: FetchMethod;
  credentials?: boolean;
  headers?: Readonly<Record<string, string>> | readonly (readonly [string, string])[];
  /**
   * Buffered bytes (at most maxRequestBytes), or a native, unlocked and
   * undisturbed ReadableStream of Uint8Array chunks. Stream consumption is
   * transferred when its reader is acquired after task admission; refusals
   * before acquisition leave the source with the caller. No adapter read-ahead.
   * Each streamed chunk is copied and limited to maxChunkBytes.
   *
   * Streaming requires native Request support for duplex: "half". Browser
   * HTTP/2-or-newer, CORS/preflight and deployment restrictions still apply;
   * this is not full duplex and streamed requests are never replayed on a
   * redirect. An early response cancels unused upload bytes before headers
   * are published. Cancellation waits for source-reader/cancel settlement,
   * not for arbitrary work hidden inside the source's underlying producer.
   *
   * A native Blob or File is sent as raw bytes through the same streaming
   * path, sliced lazily on demand (at most maxChunkBytes per file read). Its
   * known size must fit maxUploadBytes before admission. Filename, MIME type,
   * and multipart metadata are not transmitted implicitly; set permitted
   * headers explicitly. Cancellation also waits for any native slice read.
   */
  body?: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | Blob;
  /** Finite stream/Blob/File upload cap; defaults to maxUploadBytes. Buffered bodies keep their fixed cap. */
  maxUploadBytes?: number;
  /** Actual decoded response bytes, independent of Content-Length. */
  maxResponseBytes?: number;
  /**
   * Host-side deadline from admission through body EOF, in integer milliseconds.
   * Omit for no additional deadline; zero cancels before starting host I/O.
   * Expiry requests task cancellation and aborts fetch, but `closed` still waits
   * for host cleanup. Browser timer throttling can delay expiry delivery.
   */
  timeoutMs?: number;
  /**
   * Optional native AbortSignal, observed from admission through body EOF.
   * An already-aborted signal prevents host I/O. Its reason is rendered into
   * the typed cancellation message; `closed` still waits for host cleanup.
   * Requires native AbortSignal.any so other listeners cannot suppress this
   * observer. Null is equivalent to omission. Cancelling the handle never
   * aborts this caller-owned signal or its other consumers.
   */
  signal?: AbortSignal | null;
}

export interface BrowserFetchResponse {
  readonly status: number;
  readonly statusText: string;
  readonly url: string;
  readonly headers: readonly (readonly [string, string])[];
}

/** A response that was read to its end, as RegionHandle.fetchRequest() delivers it. */
export interface BrowserFetchResult extends BrowserFetchResponse {
  readonly body: Uint8Array;
}

/** Internal state behind a FetchHandle: its ledger task, its result and its cancellation. */
export interface BrowserFetchRequest {
  readonly task: HandleRef;
  readonly result: Promise<Outcome<BrowserFetchResult>>;
  cancel(reason?: string): Promise<Outcome<void>>;
}

export type BrowserFetchRead = { done: true } | { done: false; value: Uint8Array };

/**
 * One admitted host fetch. Headers do not complete its task: EOF or cancelled
 * host cleanup does. Reads pull only on demand; returned bytes belong to the
 * caller and are outside the manager's active-operation memory envelope.
 * Synchronous scope/runtime close keeps its existing ABI refusal behavior.
 * Cancel this handle and await `closed` before closing an otherwise idle owner.
 * A host that never settles cannot be forcibly drained by JavaScript.
 */
export interface FetchStreamHandle {
  readonly closed: Promise<Outcome<void>>;
  response(): Promise<Outcome<BrowserFetchResponse>>;
  read(): Promise<Outcome<BrowserFetchRead>>;
  /**
   * Transfer the remaining body to one memoized native WHATWG ReadableStream.
   * There is no adapter read-ahead: chunks are pulled only on consumer demand.
   * A pending manual read refuses transfer transiently; after transfer, use
   * the native stream instead of read(). response(), cancel(), and closed
   * remain available. Native stream support is required only for this method.
   *
   * pipeTo, async-iteration exit, and reader.cancel() drive owned cancellation.
   * The initiating cancellation/pipe/iterator promise joins independent
   * retirement and rejects failed host cleanup; closed retains the operation's
   * separate terminal Outcome. Native EOF and repeated cancel() on an already
   * closed stream do not rejoin pending cleanup. Errors have the operation or
   * cleanup Outcome in error.cause. ABI refusal rejects cancellation;
   * terminal-publication refusal still retains the owned task and its credit.
   *
   * This is a default stream of Uint8Array chunks, not a BYOB byte stream.
   * Browser, downstream, Response buffering, and tee queues are outside the
   * adapter's memory bound. A non-settling host still cannot be forcibly drained.
   */
  toReadableStream(): Outcome<ReadableStream<Uint8Array>>;
  cancel(reason?: string): Promise<Outcome<void>>;
  /**
   * One-way retirement, including while the body stream is locked. Requests
   * cancellation if needed and joins launch, reads, upload and response cleanup.
   * Unlike cancel()/closed, success describes cleanup and local admission release,
   * not HTTP/application success. Inspect closed separately for the operation.
   * Cleanup, cancellation-admission and terminal-publication failures refuse this
   * receipt. Repeated calls share one promise; an invalid reason changes nothing.
   *
   * Optional for compatibility with earlier/third-party handles. The SDK manager
   * supplies it. It does not strengthen the task ABI's identical-error-echo
   * ambiguity: actual owner close remains the independent ledger barrier.
   */
  retire?(reason?: string): Promise<Outcome<void>>;
}

type Failure = Exclude<Outcome<never>, { outcome: "ok" }>;
type Deferred<T> = { promise: Promise<T>; resolve(value: T): void };
const LOCAL_FAILURES = new WeakSet<object>();
const TRANSPORT_FAILURE_SOURCES = new WeakMap<object, () => boolean>();

/** Internal provenance for retry adapters; provider envelopes cannot grant replay permission. */
export function browserFetchFailedInTransport(source: FetchStreamHandle): boolean {
  return TRANSPORT_FAILURE_SOURCES.get(source)?.() ?? false;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function message(error: unknown): string {
  try { return String(error instanceof Error ? error.message : error); }
  catch { return "unprintable host error"; }
}

function failure(text: string, code: "capability_denied" | "compatibility_rejected" | "internal_failure" = "compatibility_rejected", transient = false): Failure {
  const outcome = Outcomes.err(code, transient ? "transient" : "permanent", text);
  if (outcome.outcome === "err") Object.freeze(outcome.failure);
  Object.freeze(outcome);
  LOCAL_FAILURES.add(outcome);
  return outcome as Failure;
}

// Native Streams reject with errors rather than Outcome envelopes. Keep the
// exact terminal envelope as a non-writable cause so it remains inspectable.
function bodyStreamError(outcome: Failure): Error {
  const text = outcome.outcome === "err" ? outcome.failure.message
    : outcome.outcome === "cancelled" ? outcome.cancellation.message ?? "fetch cancelled"
    : outcome.message;
  return Object.defineProperty(new Error(text), "cause", { value: outcome });
}

function cancelled(kind: string, reason: string | undefined, task: TaskHandle): Failure {
  const raw = task.toJSON();
  const outcome = Outcomes.cancelled({ kind, phase: "completed", origin_region: "browser-sdk",
    origin_task: `${raw.kind}:${raw.slot}:${raw.generation}`, timestamp_nanos: 0,
    message: reason ?? null, truncated: false });
  if (outcome.outcome === "cancelled") Object.freeze(outcome.cancellation);
  return Object.freeze(outcome) as Failure;
}

export function browserFetchHandleKey(raw: HandleRef): string {
  return `${raw.kind}:${raw.slot}:${raw.generation}:${raw.owner_token ?? "legacy"}`;
}

function httpUrl(value: string): URL {
  if (typeof value !== "string" || value.length === 0) throw new TypeError("fetch URL must be nonempty");
  const url = new URL(value);
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.origin === "null" || url.username || url.password) {
    throw new TypeError("fetch requires an absolute HTTP(S) URL without embedded credentials");
  }
  return url;
}

const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

/** Internal snapshot; the caller sends this same immutable grant to the ABI. */
export function prepareBrowserFetchAuthority(authority: FetchAuthority = {}): FetchAuthority {
  if (!authority || typeof authority !== "object" || Array.isArray(authority)) throw new TypeError("fetchAuthority must be an object");
  const origins = authority.allowedOrigins ?? [];
  const methods = authority.allowedMethods ?? [];
  const allowCredentials = authority.allowCredentials ?? false;
  const maxHeaderCount = authority.maxHeaderCount ?? 0;
  if (!Array.isArray(origins) || !Array.isArray(methods)) throw new TypeError("fetch authority origins and methods must be arrays");
  if (typeof allowCredentials !== "boolean" || !Number.isSafeInteger(maxHeaderCount) || maxHeaderCount < 0) throw new TypeError("invalid fetch credential/header authority");
  const allowedOrigins: string[] = [];
  const originCount = origins.length;
  const methodCount = methods.length;
  for (let index = 0; index < originCount; index += 1) {
    const origin = origins[index];
    allowedOrigins.push(origin === "*" ? "*" : httpUrl(origin).origin);
  }
  const allowedMethods: FetchMethod[] = [];
  for (let index = 0; index < methodCount; index += 1) {
    const value = methods[index];
    if (typeof value !== "string") throw new TypeError("fetch authority method must be a string");
    const method = value.trim().toUpperCase();
    if (!METHODS.has(method)) throw new TypeError("unsupported fetch authority method");
    allowedMethods.push(method as FetchMethod);
  }
  Object.freeze(allowedOrigins);
  Object.freeze(allowedMethods);
  return Object.freeze({ allowedOrigins, allowedMethods, allowCredentials, maxHeaderCount });
}

const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype) as object;
const VIEW_BUFFER = Object.getOwnPropertyDescriptor(TYPED_ARRAY, "buffer")!.get!;
const VIEW_OFFSET = Object.getOwnPropertyDescriptor(TYPED_ARRAY, "byteOffset")!.get!;
const VIEW_LENGTH = Object.getOwnPropertyDescriptor(TYPED_ARRAY, "byteLength")!.get!;
const DATA_BUFFER = Object.getOwnPropertyDescriptor(DataView.prototype, "buffer")!.get!;
const DATA_OFFSET = Object.getOwnPropertyDescriptor(DataView.prototype, "byteOffset")!.get!;
const DATA_LENGTH = Object.getOwnPropertyDescriptor(DataView.prototype, "byteLength")!.get!;
const BUFFER_LENGTH = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")!.get!;

function byteView(value: unknown): Uint8Array {
  if (ArrayBuffer.isView(value)) {
    let buffer: ArrayBufferLike;
    let offset: number;
    let length: number;
    try {
      buffer = Reflect.apply(VIEW_BUFFER, value, []);
      offset = Reflect.apply(VIEW_OFFSET, value, []);
      length = Reflect.apply(VIEW_LENGTH, value, []);
    } catch {
      buffer = Reflect.apply(DATA_BUFFER, value, []);
      offset = Reflect.apply(DATA_OFFSET, value, []);
      length = Reflect.apply(DATA_LENGTH, value, []);
    }
    return new Uint8Array(buffer, offset, length);
  }
  const length = Reflect.apply(BUFFER_LENGTH, value, []) as number;
  return new Uint8Array(value as ArrayBuffer, 0, length);
}

// Native slot reads and a private dependent signal prevent forged source
// abort events and stopImmediatePropagation from defeating cancellation.
// Capture intrinsics once; the no-signal path needs none of these host features.
const NATIVE_READABLE_STREAM = typeof ReadableStream === "undefined" ? undefined : ReadableStream;
const NATIVE_REQUEST = typeof Request === "undefined" ? undefined : Request;
const NATIVE_BLOB = typeof Blob === "undefined" ? undefined : Blob;
const UPLOAD_BLOB_SIZE = NATIVE_BLOB && Object.getOwnPropertyDescriptor(NATIVE_BLOB.prototype, "size")?.get;
const UPLOAD_BLOB_SLICE = NATIVE_BLOB?.prototype.slice;
const UPLOAD_BLOB_READ = NATIVE_BLOB?.prototype.arrayBuffer;
const UPLOAD_LOCKED = NATIVE_READABLE_STREAM && Object.getOwnPropertyDescriptor(NATIVE_READABLE_STREAM.prototype, "locked")?.get;
const UPLOAD_READER = NATIVE_READABLE_STREAM?.prototype.getReader;
const READER_CLASS = typeof ReadableStreamDefaultReader === "undefined" ? undefined : ReadableStreamDefaultReader;
const UPLOAD_READ = READER_CLASS?.prototype.read;
const UPLOAD_CANCEL = READER_CLASS?.prototype.cancel;
const UPLOAD_RELEASE = READER_CLASS?.prototype.releaseLock;
const UPLOAD_CLOSED = READER_CLASS && Object.getOwnPropertyDescriptor(READER_CLASS.prototype, "closed")?.get;
const UPLOAD_TAG = Object.getOwnPropertyDescriptor(TYPED_ARRAY, Symbol.toStringTag)!.get!;
const UPLOAD_VALUES = (TYPED_ARRAY as { values: () => unknown }).values;
const SIGNAL_CLASS = typeof AbortSignal === "undefined" ? undefined : AbortSignal;
const SIGNAL_ABORTED = SIGNAL_CLASS && Object.getOwnPropertyDescriptor(SIGNAL_CLASS.prototype, "aborted")?.get;
const SIGNAL_REASON = SIGNAL_CLASS && Object.getOwnPropertyDescriptor(SIGNAL_CLASS.prototype, "reason")?.get;
const SIGNAL_ANY = SIGNAL_CLASS?.any;
const EVENT_ADD = typeof EventTarget === "undefined" ? undefined : EventTarget.prototype.addEventListener;
const EVENT_REMOVE = typeof EventTarget === "undefined" ? undefined : EventTarget.prototype.removeEventListener;

function prepareSignal(value: AbortSignal | null | undefined): AbortSignal | undefined {
  if (value === undefined || value === null) return undefined;
  if (!SIGNAL_ABORTED || !SIGNAL_REASON || typeof SIGNAL_ANY !== "function"
      || typeof EVENT_ADD !== "function" || typeof EVENT_REMOVE !== "function") {
    throw failure("fetch signals require native AbortSignal.any and EventTarget support");
  }
  try {
    // An already-aborted source needs no event observer. Preserve its native
    // reason even on hosts whose any() consults shadowable JS properties.
    if (Reflect.apply(SIGNAL_ABORTED, value, [])) return value;
    const signal = Reflect.apply(SIGNAL_ANY, SIGNAL_CLASS, [[value]]) as AbortSignal;
    // Composition may run host code. Do not lose a source abort occurring
    // there, or accept an aborted clone of a still-live source.
    if (Reflect.apply(SIGNAL_ABORTED, value, [])) return value;
    if (Reflect.apply(SIGNAL_ABORTED, signal, [])) throw new TypeError("inconsistent signal state");
    return signal;
  } catch {
    throw failure("fetch signal must be a native AbortSignal");
  }
}

interface Prepared {
  url: string;
  method: string;
  credentials: boolean;
  headers: [string, string][];
  body?: Uint8Array;
  upload?: ReadableStream<Uint8Array>;
  maxUploadBytes: number;
  maxResponseBytes: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}

function prepare(options: BrowserFetchOptions, grant: FetchAuthority, maxRequestBytes: number): Prepared {
  if (!options || typeof options !== "object") throw new TypeError("fetch options must be an object");
  const { url: suppliedUrl, method: suppliedMethod = "GET", credentials = false,
    headers: suppliedHeaders = [], body, maxResponseBytes = BROWSER_FETCH_LIMITS.maxResponseBytes,
    timeoutMs, signal, maxUploadBytes = BROWSER_FETCH_LIMITS.maxUploadBytes } = options;
  if (typeof suppliedUrl !== "string" || suppliedUrl.length * 2 > BROWSER_FETCH_LIMITS.maxHeaderBytes) throw new RangeError("fetch request URL exceeds limit");
  const url = httpUrl(suppliedUrl);
  if (typeof suppliedMethod !== "string") throw new TypeError("fetch method must be a string");
  const method = suppliedMethod.trim().toUpperCase();
  if (!METHODS.has(method)) throw new TypeError("unsupported fetch method");
  if (typeof credentials !== "boolean") throw new TypeError("fetch credentials must be a boolean");
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 0) throw new TypeError("maxResponseBytes must be a non-negative safe integer");
  if (!Number.isSafeInteger(maxUploadBytes) || maxUploadBytes < 0) throw failure("maxUploadBytes must be a non-negative safe integer");
  if (timeoutMs !== undefined && (!Number.isInteger(timeoutMs) || timeoutMs < 0
      || timeoutMs > BROWSER_FETCH_LIMITS.maxTimeoutMs)) {
    throw failure("fetch timeoutMs must be an integer between 0 and maxTimeoutMs");
  }
  if (!(grant.allowedOrigins?.includes("*") || grant.allowedOrigins?.includes(url.origin))
      || !grant.allowedMethods?.includes(method as FetchMethod)
      || (credentials && !grant.allowCredentials)) {
    throw failure("fetch request exceeds the owning runtime's authority", "capability_denied");
  }
  const headers: [string, string][] = [];
  let headerBytes = 0;
  const addHeader = (name: unknown, value: unknown) => {
    if (headers.length >= (grant.maxHeaderCount ?? 0)) throw failure("fetch request exceeds header-count authority", "capability_denied");
    if (typeof name !== "string" || typeof value !== "string" || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) || /[\r\n\0]/.test(value)) throw new TypeError("invalid fetch header");
    headerBytes += (name.length + value.length) * 2;
    if (headerBytes > BROWSER_FETCH_LIMITS.maxHeaderBytes) throw new RangeError("fetch request header bytes exceed limit");
    headers.push([name, value]);
  };
  if (Array.isArray(suppliedHeaders)) {
    if (suppliedHeaders.length > (grant.maxHeaderCount ?? 0)) throw failure("fetch request exceeds header-count authority", "capability_denied");
    for (const pair of suppliedHeaders) {
      if (!Array.isArray(pair) || pair.length !== 2) throw new TypeError("fetch header must be a name/value pair");
      addHeader(pair[0], pair[1]);
    }
  } else {
    if (!suppliedHeaders || typeof suppliedHeaders !== "object") throw new TypeError("fetch headers must be an object or pairs");
    for (const name of Object.keys(suppliedHeaders)) addHeader(name, (suppliedHeaders as Readonly<Record<string, string>>)[name]);
  }
  let copied: Uint8Array | undefined;
  let upload: ReadableStream<Uint8Array> | undefined;
  if (body !== undefined) {
    if (method === "GET" || method === "HEAD") throw new TypeError("GET and HEAD do not permit a request body");
    const blobSize = uploadBlobSize(body);
    if (blobSize !== null) {
      if (!Number.isSafeInteger(blobSize) || blobSize < 0 || blobSize > maxUploadBytes) {
        throw failure("fetch Blob/File size exceeds maxUploadBytes or is not safely representable");
      }
      upload = blobUploadStream(body as Blob, blobSize);
      validateUploadStream(upload, url.href, method);
    } else if (isUploadStream(body)) {
      validateUploadStream(body, url.href, method);
      upload = body;
    } else {
      const view = byteView(body);
      if (view.byteLength > maxRequestBytes) throw new RangeError("fetch request body exceeds limit");
      copied = view.slice();
    }
  }
  return { url: url.href, method, credentials, headers, body: copied, upload, maxUploadBytes, maxResponseBytes, timeoutMs,
    signal: prepareSignal(signal) };
}

function asFailure(error: unknown): Failure {
  if (error && typeof error === "object" && LOCAL_FAILURES.has(error)) return error as Failure;
  return failure(`browser fetch failed: ${message(error)}`, "internal_failure", true);
}

function sameTerminal(proposed: Outcome<void>, receipt: Outcome<WasmValue>): boolean {
  if (proposed.outcome === "ok") return receipt.outcome === "ok" && receipt.value === undefined;
  if (proposed.outcome === "err") return receipt.outcome === "err"
    && proposed.failure.code === receipt.failure.code
    && proposed.failure.recoverability === receipt.failure.recoverability
    && proposed.failure.message === receipt.failure.message;
  if (proposed.outcome === "panicked") return receipt.outcome === "panicked" && proposed.message === receipt.message;
  if (receipt.outcome !== "cancelled") return false;
  const expected = proposed.cancellation;
  const actual = receipt.cancellation;
  return expected.kind === actual.kind && expected.phase === actual.phase
    && expected.origin_region === actual.origin_region && expected.origin_task === actual.origin_task
    && BigInt(expected.timestamp_nanos) === BigInt(actual.timestamp_nanos)
    && expected.message === actual.message && expected.truncated === actual.truncated;
}

async function attempt(operation: () => unknown): Promise<void> {
  try { await operation(); } catch { /* Preserve the first terminal outcome. */ }
}

function uploadBlobSize(value: unknown): number | null {
  if (!UPLOAD_BLOB_SIZE) return null;
  try { return Reflect.apply(UPLOAD_BLOB_SIZE, value, []) as number; }
  catch { return null; }
}

/**
 * Native Blob/File I/O stays demand-driven and part of the existing upload
 * owner's drain. Native reader cancellation settles read() immediately, but
 * arrayBuffer() can still be in flight: the source cancel callback joins it.
 */
function blobUploadStream(blob: Blob, size: number): ReadableStream<Uint8Array> {
  if (!NATIVE_READABLE_STREAM || !UPLOAD_BLOB_SLICE || !UPLOAD_BLOB_READ) {
    throw failure("fetch Blob/File uploads require native Blob slice/read and ReadableStream support");
  }
  let source: Blob | null = blob;
  let offset = 0;
  let stopped = false;
  let pending: Promise<void> | null = null;
  return new NATIVE_READABLE_STREAM<Uint8Array>({
    async pull(controller) {
      if (stopped) return;
      const completion = deferred<void>();
      // Publish before native I/O; cancellation must see every admitted read.
      pending = completion.promise;
      try {
        if (offset === size) {
          stopped = true;
          source = null;
          controller.close();
          return;
        }
        const length = Math.min(BROWSER_FETCH_LIMITS.maxChunkBytes, size - offset);
        const part = Reflect.apply(UPLOAD_BLOB_SLICE!, source, [offset, offset + length]) as Blob;
        if (stopped) return;
        const data = await Reflect.apply(UPLOAD_BLOB_READ!, part, []) as ArrayBuffer;
        if (stopped) return;
        if (Reflect.apply(BUFFER_LENGTH, data, []) !== length) {
          throw failure("fetch Blob/File read returned a truncated or inconsistent slice", "internal_failure");
        }
        offset += length;
        controller.enqueue(new Uint8Array(data));
      } catch (error) {
        if (!stopped) {
          stopped = true;
          source = null;
          controller.error(error);
        }
      } finally {
        pending = null;
        completion.resolve();
      }
    },
    cancel() {
      stopped = true;
      source = null;
      // No next slice is admitted; discard any result arriving after cancel.
      // A non-settling native read cannot be forced to drain by JavaScript.
      return pending ?? Promise.resolve();
    },
  }, { highWaterMark: 0 });
}

function isUploadStream(value: unknown): value is ReadableStream<Uint8Array> {
  if (!UPLOAD_LOCKED) return false;
  try { Reflect.apply(UPLOAD_LOCKED, value, []); return true; }
  catch { return false; }
}

function validateUploadStream(source: ReadableStream<Uint8Array>, url: string, method: string): void {
  if (!NATIVE_REQUEST || !UPLOAD_READER || !UPLOAD_READ || !UPLOAD_CANCEL || !UPLOAD_RELEASE || !UPLOAD_CLOSED) {
    throw failure("fetch uploads require native Request and ReadableStream reader support");
  }
  // Request construction checks the otherwise unobservable disturbed bit. It
  // neither reads nor locks the stream. Verify duplex recognition and identity
  // so an older host cannot silently stringify the stream into a request body.
  try {
    let duplexRead = false;
    const probe = new NATIVE_REQUEST(url, { method, body: source,
      get duplex() { duplexRead = true; return "half"; },
    } as RequestInit);
    if (!duplexRead || probe.body !== source) throw new TypeError("streaming requests are unsupported");
  } catch (error) {
    throw failure(`fetch upload source must be an unlocked, undisturbed native stream on a streaming-capable host: ${message(error)}`);
  }
}

/** One source reader owned by the fetch task, not a detached upload task. */
class OwnedFetchUpload {
  readonly body: ReadableStream<Uint8Array>;
  private reader: ReadableStreamDefaultReader<Uint8Array> | null;
  private controller!: ReadableStreamDefaultController<Uint8Array>;
  private readonly drained = deferred<void>();
  private pending: Promise<void> | null = null;
  private stopping = false;
  private ended = false;
  private sent = 0;
  private readerTerminal!: Promise<{ error: unknown } | undefined>;

  constructor(source: ReadableStream<Uint8Array>, private readonly maxBytes: number,
    private readonly failed: (error: unknown) => void,
    private readonly cleanupFailed: () => void) {
    // Native intrinsics ignore shadowed instance methods and accept streams
    // from another same-origin realm. If acquisition fails, no source is owned.
    this.reader = Reflect.apply(UPLOAD_READER!, source, []) as ReadableStreamDefaultReader<Uint8Array>;
    try {
      this.body = new NATIVE_READABLE_STREAM!<Uint8Array>({
        start: (controller) => { this.controller = controller; },
        pull: () => {
          const pending = deferred<void>();
          this.pending = pending.promise;
          return this.pull().finally(() => { this.pending = null; pending.resolve(); });
        },
        cancel: (reason) => this.cancel(reason),
      }, { highWaterMark: 0 });
      const closed = Reflect.apply(UPLOAD_CLOSED!, this.reader, []) as Promise<void>;
      this.readerTerminal = closed.then(() => undefined, error => ({ error }));
      void closed.catch((error) => { if (!this.stopping && !this.ended) this.failed(error); });
    } catch (error) {
      // The zero-watermark wrapper has not requested any source bytes yet.
      Reflect.apply(UPLOAD_RELEASE!, this.reader, []);
      throw error;
    }
  }

  private release(): void {
    if (!this.reader) return;
    const reader = this.reader;
    this.reader = null;
    Reflect.apply(UPLOAD_RELEASE!, reader, []);
  }

  private async pull(): Promise<void> {
    if (this.stopping || this.ended) return;
    try {
      const result = await Reflect.apply(UPLOAD_READ!, this.reader, []) as ReadableStreamReadResult<Uint8Array>;
      if (this.stopping) return;
      if (result.done) {
        this.ended = true;
        this.release();
        this.controller.close();
        this.drained.resolve();
        return;
      }
      const value = result.value;
      if (Reflect.apply(UPLOAD_TAG, value, []) !== "Uint8Array") {
        throw failure("fetch upload chunks must be Uint8Array values");
      }
      // A detached typed array reports zero byteLength; validate its slots
      // before applying limits or copying, rather than admitting silent EOF.
      Reflect.apply(UPLOAD_VALUES, value, []);
      const view = byteView(value);
      if (view.byteLength > BROWSER_FETCH_LIMITS.maxChunkBytes || view.byteLength > this.maxBytes - this.sent) {
        throw failure("fetch upload bytes exceed the configured chunk or maxUploadBytes limit");
      }
      const owned = view.slice();
      this.sent += owned.byteLength;
      this.controller.enqueue(owned);
    } catch (error) {
      // Never await the owner here: its drain waits for this admitted pull.
      // It starts cancellation synchronously and preserves the original cause.
      this.failed(error);
    }
  }

  cancel(reason: unknown, graceful = false): Promise<void> {
    if (this.stopping || this.ended) return this.drained.promise;
    this.stopping = true;
    const pending = this.pending;
    try {
      // A final response may end a request early. Close that upload rather
      // than aborting the accepted response; caller cancellation errors it.
      if (graceful) this.controller.close();
      else this.controller.error(reason);
    } catch { /* Native consumer cancellation already closes the wrapper. */ }
    // Publish stopping before native cancel invokes arbitrary source cleanup.
    // Both the cancel callback and the admitted read must settle before release.
    void (async () => {
      await Promise.all([
        attempt(async () => {
          try { await Reflect.apply(UPLOAD_CANCEL!, this.reader, [reason]); }
          catch (error) {
            // Cancelling an already errored native reader rejects with its
            // stored source error, without invoking any cleanup callback.
            const terminal = await this.readerTerminal;
            if (!terminal || terminal.error !== error) this.cleanupFailed();
            this.failed(error);
          }
        }),
        pending,
      ]);
      try { this.release(); } catch (error) { this.cleanupFailed(); this.failed(error); }
      this.drained.resolve();
    })();
    return this.drained.promise;
  }

  finishRequest(): Promise<void> {
    return this.cancel("fetch response ended the request upload", true);
  }
}

/** fetchRequest() also accepts its body as a plain array of byte values. */
function requestBytes(body: FetchRequest["body"] | null): BrowserFetchOptions["body"] {
  if (!Array.isArray(body)) return body ?? undefined;
  if (!body.every(value => Number.isInteger(value) && value >= 0 && value <= 255)) {
    throw failure("fetch request body must be Uint8Array, ArrayBuffer, ArrayBufferView, or byte[]");
  }
  return Uint8Array.from(body);
}

/**
 * Read a response to its end, whether or not anyone waits for the result: an unread
 * response would keep its task and its place in the runtime's budget. The operation
 * bounds the size by maxResponseBytes.
 */
async function collect(stream: FetchStreamHandle): Promise<Outcome<BrowserFetchResult>> {
  const chunks: Uint8Array[] = [];
  let length = 0;
  const head = await stream.response();
  while (head.outcome === "ok") {
    const read = await stream.read();
    if (read.outcome !== "ok" || read.value.done) break;
    chunks.push(read.value.value);
    length += read.value.value.byteLength;
  }
  // A failed or cancelled read is reported here too, once the host cleanup has ended.
  const closed = await stream.closed;
  if (closed.outcome !== "ok") return closed;
  if (head.outcome !== "ok") return head;
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return Object.freeze(Outcomes.ok(Object.freeze({ ...head.value, body })));
}

export interface BrowserFetchGrant { rootKey: string; authority: FetchAuthority; }

/** Internal authority resolver and ownership registry, shared by all SDK scopes. */
export function createBrowserFetchManager(dependencies: {
  lookup(scopeKey: string): BrowserFetchGrant | null;
  isClosing(scopeKey: string): boolean;
  globalObject(): Record<string, unknown> | undefined;
}) {
  const active = new Map<string, Operation>();
  const roots = new Map<string, number>();
  const releaseCredit = (rootKey: string) => {
    const count = roots.get(rootKey) ?? 1;
    if (count === 1) roots.delete(rootKey);
    else roots.set(rootKey, count - 1);
  };

  class Operation {
    readonly head = deferred<Outcome<BrowserFetchResponse>>();
    readonly closed = deferred<Outcome<void>>();
    readonly launched = deferred<void>();
    controller: AbortController | null = null;
    upload: OwnedFetchUpload | null = null;
    reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    reading: Deferred<void> | null = null;
    stopped: Failure | null = null;
    completed = false;
    ownerReleased = false;
    received = 0;
    terminalFailure: Failure | null = null;
    transportFailure: Failure | null = null;
    creditHeld = true;
    cancelling: Promise<Outcome<void>> | null = null;
    retirement: Promise<Outcome<void>> | null = null;
    cleanupFailure: Failure | null = null;
    cancelMustStopOnRefusal = false;
    clearDeadline: (() => void) | null = null;
    clearSignal: (() => void) | null = null;
    bodyStream: ReadableStream<Uint8Array> | null = null;
    bodyClaimed = false;
    readonly taskKey: string;

    constructor(readonly scopeKey: string, readonly grant: BrowserFetchGrant,
      readonly task: TaskHandle, readonly version: AbiVersion | null, readonly request: Prepared) {
      this.taskKey = browserFetchHandleKey(task.toJSON());
    }

    handle(): FetchStreamHandle {
      const handle = Object.freeze({ closed: this.closed.promise, response: () => this.head.promise,
        read: () => this.read(), toReadableStream: () => this.toReadableStream(),
        cancel: (reason?: string) => this.cancel(reason),
        retire: (reason?: string) => this.retireAndJoin(reason) });
      TRANSPORT_FAILURE_SOURCES.set(handle, () => this.completed && !this.ownerReleased
        && !this.creditHeld && !this.cleanupFailure && this.transportFailure?.outcome === "err"
        && this.terminalFailure === this.transportFailure);
      return handle;
    }

    stopTransport(error: unknown): void {
      if (this.stopped || this.completed) return;
      const outcome = asFailure(error);
      // Error presentation can re-enter cancellation. Only the first stop's
      // actual host-call provenance may authorize an explicitly chosen retry.
      if (this.stopped || this.completed) return;
      this.transportFailure = outcome;
      this.stop(outcome);
    }

    noteCleanup(text: string): void {
      // Keep diagnostics local: cleanup exceptions can carry arbitrary payloads.
      this.cleanupFailure ??= failure(text, "internal_failure");
    }

    async cleanup(operation: () => unknown, text: string): Promise<void> {
      try { await operation(); } catch { this.noteCleanup(text); }
    }

    async cancelReader(reader: ReadableStreamDefaultReader<Uint8Array>, reason: unknown): Promise<void> {
      let terminal: Promise<{ error: unknown } | undefined>;
      try { terminal = Promise.resolve(reader.closed).then(() => undefined, error => ({ error })); }
      catch { this.noteCleanup("fetch reader terminal observation failed"); terminal = Promise.resolve(undefined); }
      try { await reader.cancel(reason); }
      catch (error) {
        const ended = await terminal;
        if (!ended || ended.error !== error) this.noteCleanup("fetch response cancellation failed");
      }
    }

    retireAndJoin(reason = "fetch retired by caller"): Promise<Outcome<void>> {
      if (typeof reason !== "string") return Promise.resolve(failure("fetch retirement reason must be a string"));
      if (this.retirement) return this.retirement;
      const done = deferred<Outcome<void>>();
      this.retirement = done.promise; // Install before task/host callbacks re-enter.
      void (async () => {
        await this.requestCancel("fetch_cancel", reason, true);
        await this.closed.promise;
        await this.launched.promise;
        await this.reading?.promise;
        if (this.creditHeld) this.noteCleanup("fetch retirement retained its owned task");
        done.resolve(this.cleanupFailure ?? Object.freeze(Outcomes.ok(undefined)));
      })().catch(() => {
        this.noteCleanup("fetch retirement failed");
        done.resolve(this.cleanupFailure!);
      });
      return done.promise;
    }

    toReadableStream(): Outcome<ReadableStream<Uint8Array>> {
      if (this.bodyStream) return Outcomes.ok(this.bodyStream);
      if (this.bodyClaimed || this.reading) {
        return failure("fetch body consumption is already in progress", "compatibility_rejected", true);
      }
      if (typeof NATIVE_READABLE_STREAM !== "function") {
        return failure("fetch body conversion requires native ReadableStream support");
      }
      // Reserve before construction: a host constructor may synchronously
      // reenter the handle. Failed construction restores manual consumption.
      this.bodyClaimed = true;
      let ended = false;
      try {
        const stream = new NATIVE_READABLE_STREAM<Uint8Array>({
          start: (controller) => {
            // Observe even when no consumer is pulling. EOF and external
            // cancellation become native closure/error only after owned host
            // cleanup and terminal publication settle.
            void this.closed.promise.then((outcome) => {
              if (ended) return;
              ended = true;
              if (outcome.outcome === "ok") controller.close();
              else controller.error(bodyStreamError(outcome));
            });
          },
          pull: async (controller) => {
            if (ended) return;
            try {
              const result = await this.read(true);
              if (ended) return;
              if (result.outcome !== "ok" || result.value.done || this.stopped) {
                // The observer above owns terminal publication. A failed
                // read can precede slow host cleanup; do not report it early.
                await this.closed.promise;
                return;
              }
              controller.enqueue(result.value.value);
            } catch (error) {
              this.stop(asFailure(error));
              await this.closed.promise;
            }
          },
          cancel: async (reason: unknown) => {
            // Native cancel closes the consumer immediately, even on refusal.
            // Mark that before callbacks, and stop host I/O on ABI refusal:
            // this consumer can never resume to take responsibility for it.
            ended = true;
            // The operation may publish Cancelled even when a host cleanup
            // callback failed. Join the independent retirement receipt so
            // native cancel/iteration/pipe settlement cannot hide that failure.
            const retired = await this.retireAndJoin(
              reason === undefined ? "fetch stream cancelled by consumer" : message(reason));
            const terminal = await this.closed.promise;
            if (terminal.outcome !== "ok" && terminal.outcome !== "cancelled") {
              throw bodyStreamError(terminal);
            }
            if (retired.outcome !== "ok") throw bodyStreamError(retired);
          },
        }, { highWaterMark: 0 });
        this.bodyStream = stream;
        return Outcomes.ok(stream);
      } catch (error) {
        ended = true;
        this.bodyClaimed = false;
        return asFailure(error);
      }
    }

    finish(outcome: Outcome<void>): void {
      if (this.completed) return;
      this.completed = true;
      this.disarmSignal();
      this.disarmDeadline();
      let publicationFailed = false;
      if (!this.ownerReleased) {
        try {
          const receipt = taskJoin(this.task,
            outcome.outcome === "ok" ? Outcomes.ok(undefined) : outcome, this.version);
          // Mismatched receipts are publication failures and retain admission.
          // An identical non-ok envelope cannot distinguish a domain terminal
          // from an identical ABI refusal; actual owner close remains the
          // independent ledger barrier for that existing ABI limitation.
          if (!sameTerminal(outcome, receipt)) {
            publicationFailed = true;
            outcome = receipt.outcome === "ok"
              ? failure("fetch terminal publication returned an inconsistent success", "internal_failure")
              : receipt;
          }
        } catch (error) {
          publicationFailed = true;
          outcome = asFailure(error);
        }
      }
      if (outcome.outcome === "cancelled") Object.freeze(outcome.cancellation);
      if (outcome.outcome === "err") Object.freeze(outcome.failure);
      Object.freeze(outcome);
      if (outcome.outcome !== "ok") this.terminalFailure = outcome;
      if (publicationFailed) this.noteCleanup("fetch terminal publication failed");
      if (!publicationFailed) this.retire();
      this.closed.resolve(outcome);
    }

    retire(): void {
      active.delete(this.taskKey);
      if (this.creditHeld) {
        this.creditHeld = false;
        releaseCredit(this.grant.rootKey);
      }
    }

    stop(outcome: Failure): void {
      if (this.stopped || this.completed) return;
      // response() can publish this envelope before asynchronous cleanup ends.
      // An ABI refusal must be just as immutable as our local cancellations.
      if (outcome.outcome === "cancelled") Object.freeze(outcome.cancellation);
      if (outcome.outcome === "err") Object.freeze(outcome.failure);
      Object.freeze(outcome);
      this.stopped = outcome;
      this.disarmSignal();
      this.disarmDeadline();
      this.head.resolve(outcome);
      const reader = this.reader;
      const reading = this.reading;
      void (async () => {
        await Promise.all([
          this.cleanup(() => this.upload?.cancel(outcome), "fetch upload cleanup failed"),
          this.cleanup(() => this.controller?.abort(), "fetch host abort failed"),
          reader ? this.cancelReader(reader, outcome) : undefined,
          this.launched.promise, reading?.promise,
        ]);
        if (reader) { try { reader.releaseLock(); } catch { this.noteCleanup("fetch reader release failed"); } }
        this.reader = null;
        this.upload = null;
        this.finish(outcome);
      })();
    }

    async disposeResponse(response: Response): Promise<void> {
      await this.cleanup(() => response.body?.cancel(this.stopped), "fetch late response disposal failed");
    }

    disarmSignal(): void {
      const clear = this.clearSignal;
      this.clearSignal = null;
      this.request.signal = undefined;
      clear?.();
    }

    armSignal(): void {
      const signal = this.request.signal;
      this.request.signal = undefined;
      if (!signal || this.stopped || this.completed) return;
      if (Reflect.apply(SIGNAL_ABORTED!, signal, [])) {
        void this.requestCancel("fetch_cancel", message(Reflect.apply(SIGNAL_REASON!, signal, [])), true);
        return;
      }
      const observer: { fire: (() => void) | null } = { fire: () => {
        if (this.stopped || this.completed) return;
        try {
          if (!Reflect.apply(SIGNAL_ABORTED!, signal, [])) return;
          const reason = message(Reflect.apply(SIGNAL_REASON!, signal, []));
          void this.requestCancel("fetch_cancel", reason, true);
        } catch (error) { this.stop(asFailure(error)); }
      } };
      const listener = () => observer.fire?.();
      // Publish before registration, which can fail after acquiring the host
      // listener. Invalidating fire also makes late callbacks inert if cleanup
      // throws, without retaining the operation through the signal.
      this.clearSignal = () => {
        observer.fire = null;
        try { Reflect.apply(EVENT_REMOVE!, signal, ["abort", listener]); }
        catch { /* Preserve the first terminal outcome. */ }
      };
      Reflect.apply(EVENT_ADD!, signal, ["abort", listener, { once: true }]);
      // A source may have aborted during preparation or task admission, before
      // an observer existed. Its native state, not event delivery, is decisive.
      listener();
    }

    disarmDeadline(): void {
      const clear = this.clearDeadline;
      this.clearDeadline = null;
      clear?.();
    }

    expireDeadline(): void {
      if (this.stopped || this.completed) return;
      void this.requestCancel("deadline", `fetch deadline exceeded after ${this.request.timeoutMs} ms`, true);
    }

    armDeadline(host: Record<string, unknown> | undefined): void {
      const duration = this.request.timeoutMs;
      if (duration === undefined || this.stopped || this.completed) return;
      const schedule = host?.setTimeout;
      if (this.stopped) return;
      const clear = host?.clearTimeout;
      if (this.stopped) return;
      if (typeof schedule !== "function" || typeof clear !== "function") {
        throw failure("fetch deadlines require host setTimeout and clearTimeout");
      }
      const timer: { fire: (() => void) | null; handle: unknown; armed: boolean; disposed: boolean; cleared: boolean } = {
        fire: () => this.expireDeadline(), handle: undefined, armed: false, disposed: false, cleared: false,
      };
      const disarm = () => {
        // Invalidate the callback even if a host clear throws or a queued
        // callback arrives late. Do not retain the operation through a timer
        // that can no longer affect it.
        timer.fire = null;
        timer.disposed = true;
        if (timer.armed && !timer.cleared) {
          timer.cleared = true;
          try { Reflect.apply(clear, host, [timer.handle]); } catch { /* Preserve the terminal outcome. */ }
        }
      };
      // Publish ownership before calling the host, which may reenter or invoke
      // the callback synchronously before returning its timer handle.
      this.clearDeadline = disarm;
      try {
        timer.handle = Reflect.apply(schedule, host, [() => {
          const fire = timer.fire;
          timer.fire = null;
          fire?.();
        }, duration]);
        timer.armed = true;
        if (timer.disposed) disarm();
      } catch (error) {
        this.disarmDeadline();
        throw error;
      }
    }

    async launch(): Promise<void> {
      let response: Response | undefined;
      try {
        // Admission can reenter owner teardown before this operation reaches
        // the registry. Revalidate after registration and before host effects;
        // the owner's earlier drain snapshot cannot include this task.
        if (dependencies.lookup(this.scopeKey) !== this.grant) {
          this.ownerReleased = true;
          this.stop(cancelled("scope_close", "fetch owner closed during admission", this.task));
          return;
        }
        if (dependencies.isClosing(this.scopeKey)) {
          void this.requestCancel("scope_close", "fetch owner began closing during admission", true);
          return;
        }
        if (this.request.upload) {
          // Register ownership before signal/timer/host callbacks can cancel.
          this.upload = new OwnedFetchUpload(this.request.upload, this.request.maxUploadBytes,
            (error) => this.stop(asFailure(error)), () => this.noteCleanup("fetch upload cleanup failed"));
          this.request.upload = undefined;
        }
        this.armSignal();
        if (this.stopped) return;
        if (this.request.timeoutMs === 0) { this.expireDeadline(); return; }
        const host = dependencies.globalObject();
        this.armDeadline(host);
        if (this.stopped) return;
        const Controller = host?.AbortController;
        if (this.stopped) return;
        if (typeof Controller !== "function") throw new TypeError("AbortController is unavailable");
        this.controller = new (Controller as typeof AbortController)();
        if (this.stopped) { await this.cleanup(() => this.controller?.abort(), "fetch host abort failed"); return; }
        const fetch = host?.fetch;
        if (this.stopped) return;
        if (typeof fetch !== "function") throw new TypeError("browser fetch is unavailable");
        const signal = this.controller.signal;
        if (this.stopped) return;
        try {
          response = await Reflect.apply(fetch, host, [this.request.url, {
            method: this.request.method, headers: this.request.headers,
            body: this.upload?.body ?? this.request.body,
            ...(this.upload ? { duplex: "half" } : {}),
            credentials: this.request.credentials ? "include" : "omit",
            redirect: "error", signal,
          }]) as Response;
        } catch (error) {
          this.stopTransport(error);
          return;
        }
        this.request.body = undefined;
        // Browser fetch is half-duplex. On a host that exposes an early final
        // response, retire the remaining upload before publishing its headers.
        // A concurrent stop still owns any late response body through launch.
        if (this.upload) {
          await this.upload.finishRequest();
          this.upload = null;
        }
        if (this.stopped) { await this.disposeResponse(response); return; }
        const status = response.status;
        const statusText = response.statusText;
        const url = response.url;
        if (this.stopped) { await this.disposeResponse(response); return; }
        if (!Number.isInteger(status) || status < 100 || status > 599 || typeof statusText !== "string" || typeof url !== "string") throw new TypeError("invalid browser response metadata");
        let headerBytes = (statusText.length + url.length) * 2;
        const headers: (readonly [string, string])[] = [];
        const responseHeaders = response.headers;
        if (this.stopped) { await this.disposeResponse(response); return; }
        const entries = responseHeaders.entries;
        if (this.stopped) { await this.disposeResponse(response); return; }
        const iterator = Reflect.apply(entries, responseHeaders, []);
        if (this.stopped) { await this.disposeResponse(response); return; }
        for (;;) {
          const next = iterator.next;
          if (this.stopped) { await this.disposeResponse(response); return; }
          const item = Reflect.apply(next, iterator, []);
          if (this.stopped) { await this.disposeResponse(response); return; }
          const done = item.done;
          if (this.stopped) { await this.disposeResponse(response); return; }
          if (done === true) break;
          if (done !== false) throw new TypeError("invalid browser header iterator result");
          const [name, value] = item.value;
          if (this.stopped) { await this.disposeResponse(response); return; }
          if (typeof name !== "string" || typeof value !== "string") throw new TypeError("invalid browser response header");
          headerBytes += (name.length + value.length) * 2;
          if (headers.length >= BROWSER_FETCH_LIMITS.maxResponseHeaders || headerBytes > BROWSER_FETCH_LIMITS.maxHeaderBytes) throw new RangeError("fetch response headers exceed limits");
          headers.push(Object.freeze([name, value] as [string, string]));
        }
        if (headerBytes > BROWSER_FETCH_LIMITS.maxHeaderBytes) throw new RangeError("fetch response metadata exceeds limits");
        const body = response.body;
        if (this.stopped) { await this.disposeResponse(response); return; }
        if (body !== null) {
          const getReader = body.getReader;
          if (this.stopped) { await this.disposeResponse(response); return; }
          this.reader = Reflect.apply(getReader, body, []) as ReadableStreamDefaultReader<Uint8Array>;
          if (this.stopped) {
            await this.cancelReader(this.reader, this.stopped);
            try { this.reader?.releaseLock(); } catch { this.noteCleanup("fetch reader release failed"); }
            this.reader = null;
            return;
          }
          const readerClosed = this.reader.closed;
          void Promise.resolve(readerClosed).catch((error) => this.stopTransport(error));
          if (this.stopped) return;
        }
        this.head.resolve(Object.freeze(Outcomes.ok(Object.freeze({ status, statusText, url, headers: Object.freeze(headers) }))));
        if (body === null) this.finish(Outcomes.ok(undefined));
      } catch (error) {
        this.stop(asFailure(error));
        if (response && !this.reader) await this.disposeResponse(response);
      } finally {
        this.request.body = undefined;
        this.request.upload = undefined;
        this.launched.resolve();
      }
    }

    async read(streamConsumer = false): Promise<Outcome<BrowserFetchRead>> {
      if (this.bodyClaimed && !streamConsumer) {
        return failure("fetch body has been transferred to a ReadableStream");
      }
      if (this.completed) return this.terminalFailure ?? Outcomes.ok({ done: true });
      if (this.stopped) return this.stopped;
      if (this.reading) return failure("fetch already has a pending body read", "compatibility_rejected", true);
      const reading = deferred<void>();
      this.reading = reading;
      try {
        const head = await this.head.promise;
        if (head.outcome !== "ok") return head;
        if (this.stopped) return this.stopped;
        if (this.completed || !this.reader) return this.terminalFailure ?? Outcomes.ok({ done: true });
        const reader = this.reader;
        const read = reader.read;
        if (this.stopped) return this.stopped;
        if (typeof read !== "function") throw new TypeError("fetch response reader read is unavailable");
        let result: ReadableStreamReadResult<Uint8Array>;
        try { result = await Reflect.apply(read, reader, []); }
        catch (error) { this.stopTransport(error); throw error; }
        if (this.stopped) return this.stopped;
        const done = result.done;
        if (this.stopped) return this.stopped;
        if (typeof done !== "boolean") throw new TypeError("fetch body read result.done must be a boolean");
        if (done) {
          const release = reader.releaseLock;
          if (this.stopped) return this.stopped;
          // Keep the reader owned if its release callback requests cancel, so
          // stop() can await that cleanup before retiring the request.
          try { Reflect.apply(release, reader, []); }
          catch (error) { this.noteCleanup("fetch reader release failed"); throw error; }
          if (this.stopped) return this.stopped;
          this.reader = null;
          this.finish(Outcomes.ok(undefined));
          return this.terminalFailure ?? Outcomes.ok({ done: true });
        }
        const value = result.value;
        if (this.stopped) return this.stopped;
        const bytes = byteView(value);
        if (bytes.byteLength > BROWSER_FETCH_LIMITS.maxChunkBytes || bytes.byteLength > this.request.maxResponseBytes - this.received) throw new RangeError("fetch response bytes exceed configured limits");
        const owned = bytes.slice();
        this.received += owned.byteLength;
        return Outcomes.ok({ done: false, value: owned });
      } catch (error) {
        const outcome = asFailure(error);
        this.stop(outcome);
        return this.stopped ?? outcome;
      } finally {
        this.reading = null;
        reading.resolve();
      }
    }

    cancel(reason = "fetch cancelled by caller"): Promise<Outcome<void>> {
      if (typeof reason !== "string") return Promise.resolve(failure("fetch cancel reason must be a string"));
      return this.requestCancel("fetch_cancel", reason);
    }

    requestCancel(kind: string, reason: string, stopOnRefusal = false): Promise<Outcome<void>> {
      if (this.completed || this.stopped) return this.closed.promise;
      // Implicit cancellations have no caller to handle refusal. Latch this
      // before coalescing: an implicit request can reenter an explicit ABI
      // request, and its refusal must still stop host I/O synchronously.
      // this consumer can never resume to take responsibility for it.
      this.cancelMustStopOnRefusal ||= stopOnRefusal;
      if (this.cancelling) return this.cancelling;
      const attempt = deferred<Outcome<void>>();
      this.cancelling = attempt.promise;
      let admitted: Outcome<void>;
      try { admitted = taskCancel({ task: this.task, kind, message: reason }, this.version); }
      catch (error) { admitted = asFailure(error); }
      const mustStop = this.cancelMustStopOnRefusal;
      this.cancelMustStopOnRefusal = false;
      if (admitted.outcome !== "ok") {
        this.cancelling = null;
        if (mustStop) {
          this.noteCleanup("fetch task cancellation refused");
          this.stop(admitted);
        }
        attempt.resolve(admitted);
      } else {
        this.stop(cancelled(kind, reason, this.task));
        void this.closed.promise.then(attempt.resolve);
      }
      return attempt.promise;
    }
  }

  /** The one admission path of scope.fetch() and scope.fetchRequest(). */
  function admit(scope: CoreRegionHandle, options: BrowserFetchOptions, version: AbiVersion | null,
    maxRequestBytes: number): Outcome<Operation> {
    try {
      const supplied = scope.toJSON();
      const validated = new CoreRegionHandle({ kind: supplied.kind,
        slot: supplied.slot, generation: supplied.generation, owner_token: supplied.owner_token } as RegionHandleRef).toJSON();
      const snapshot: RegionHandleRef = Object.freeze({ ...validated, kind: "region" });
      const consumerVersion = version === null ? null : Object.freeze({ major: version.major, minor: version.minor });
      if (consumerVersion && (!Number.isInteger(consumerVersion.major) || consumerVersion.major < 0 || consumerVersion.major > 65_535
          || !Number.isInteger(consumerVersion.minor) || consumerVersion.minor < 0 || consumerVersion.minor > 65_535)) {
        throw new TypeError("fetch ABI version fields must be unsigned 16-bit integers");
      }
      const scopeKey = browserFetchHandleKey(snapshot);
      const grant = dependencies.lookup(scopeKey);
      if (!grant) return failure("fetch requires a scope with retained explicit runtime authority", "capability_denied");
      if (dependencies.isClosing(scopeKey)) return failure("fetch owner is closing", "capability_denied");
      const request = prepare(options, grant.authority, maxRequestBytes);
      if (dependencies.lookup(scopeKey) !== grant) return failure("fetch owner closed during request preparation", "capability_denied");
      if (dependencies.isClosing(scopeKey)) return failure("fetch owner is closing", "capability_denied");
      const count = roots.get(grant.rootKey) ?? 0;
      if (count >= BROWSER_FETCH_LIMITS.maxRequestsPerRuntime) return failure("fetch runtime admission capacity exhausted", "compatibility_rejected", true);
      roots.set(grant.rootKey, count + 1);
      let spawned: ReturnType<typeof taskSpawn>;
      try {
        spawned = taskSpawn({ scope: snapshot, label: "browser-fetch-stream", cancel_kind: "fetch_cancel" }, consumerVersion);
      } catch (error) {
        releaseCredit(grant.rootKey);
        throw error;
      }
      if (spawned.outcome !== "ok") { releaseCredit(grant.rootKey); return spawned; }
      const operation = new Operation(scopeKey, grant, spawned.value, consumerVersion, request);
      active.set(operation.taskKey, operation);
      // launch owns all post-spawn checks, including their failure cleanup.
      void operation.launch();
      return Outcomes.ok(operation);
    } catch (error) { return asFailure(error); }
  }

  return {
    start(scope: CoreRegionHandle, options: BrowserFetchOptions, version: AbiVersion | null): Outcome<FetchStreamHandle> {
      const admitted = admit(scope, options, version, BROWSER_FETCH_LIMITS.maxRequestBytes);
      return admitted.outcome === "ok" ? Outcomes.ok(admitted.value.handle()) : admitted;
    },
    /** A fetch whose response is read into memory at once instead of on demand. */
    request(scope: CoreRegionHandle, options: Omit<FetchRequest, "scope">, version: AbiVersion | null): Outcome<BrowserFetchRequest> {
      try {
        const { url, method, credentials, body } = options;
        // Its bodies had no limit before they came here, so they keep the larger of the two.
        const admitted = admit(scope, { url, method, credentials: credentials ?? false, body: requestBytes(body) },
          version, BROWSER_FETCH_LIMITS.maxUploadBytes);
        if (admitted.outcome !== "ok") return admitted;
        const stream = admitted.value.handle();
        return Outcomes.ok({ task: admitted.value.task.toJSON(), result: collect(stream).catch(asFailure),
          cancel: stream.cancel });
      } catch (error) { return asFailure(error); }
    },
    closeScopes(scopeKeys: Set<string>, reason: string): void {
      for (const operation of active.values()) {
        if (scopeKeys.has(operation.scopeKey)) {
          operation.ownerReleased = true;
          if (operation.completed) operation.retire();
          else operation.stop(cancelled(reason, reason, operation.task));
        }
      }
    },
    async drainScopes(scopeKeys: Set<string>, reason: string): Promise<Outcome<void>> {
      // Own this active snapshot, not the outcomes of historically retired
      // handles. Those handles keep their independent retirement receipts.
      const operations = Array.from(active.values()).filter((operation) => scopeKeys.has(operation.scopeKey));
      const receipts = await Promise.all(operations.map(async (operation) => {
        const receipt = await operation.requestCancel(reason, reason);
        // Domain errors and admitted cancellation can both finish cleanup.
        // A refused cancellation or terminal publication still owns its slot.
        // Preserve that refusal: do not turn a retryable explicit scope drain
        // into retirement's implicit, one-way stop-on-refusal operation.
        if (operation.creditHeld) {
          return receipt.outcome === "ok"
            ? failure("fetch cleanup retained its owned task", "internal_failure")
            : receipt;
        }
        // Released credit is not proof that host cleanup succeeded. Join the
        // same memoized cleanup receipt as handle.retire(), including launch
        // and admitted reads, without rewriting the original scope-close kind
        // or treating an ordinary request failure as failed cleanup.
        return operation.retireAndJoin(reason);
      }));
      return receipts.find((receipt) => receipt.outcome !== "ok") ?? Outcomes.ok(undefined);
    },
    cancelTask(taskKey: string, kind: string, reason?: string): void {
      const operation = active.get(taskKey);
      if (operation) operation.stop(cancelled(kind, reason, operation.task));
    },
  };
}
