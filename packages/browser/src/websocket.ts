/** Region-owned native WebSocket connections and bounded message streams. */
import type { Outcome } from "@asupersync/browser-core";

export const BROWSER_WEBSOCKET_LIMITS = Object.freeze({
  maxQueuedMessages: 64,
  maxQueuedBytes: 4_194_304,
  maxMessageBytes: 1_048_576,
  maxSendBufferedBytes: 1_048_576,
});

export type BrowserWebSocketMessage = string | Uint8Array;
export type BrowserWebSocketRead = { done: true } | { done: false; value: BrowserWebSocketMessage };
export interface BrowserWebSocketReady { readonly protocol: string; readonly extensions: string; }
export interface BrowserWebSocketOptions {
  /** Maximum queued messages, including empty ones. Default 64; at most 4,096. */
  maxQueuedMessages?: number;
  /** Maximum queued UTF-8/binary bytes. Default 4 MiB; at most 64 MiB. */
  maxQueuedBytes?: number;
  /** Maximum bytes in one received or sent message. Default 1 MiB; at most 16 MiB. */
  maxMessageBytes?: number;
  /** Admission cap for native bufferedAmount plus one send. Default 1 MiB. */
  maxSendBufferedBytes?: number;
  /** Borrowed unmodified same-realm native signal; no close deadline is fabricated. */
  signal?: AbortSignal | null;
}
/** Explicit authority for new browser-native connections. Adoption has its own caller-owned authority. */
export interface BrowserWebSocketAuthority {
  /** Exact ws:/wss: origins; empty by default. Wildcards and URL paths are refused. */
  allowedOrigins?: readonly string[];
  /** Permitted offered subprotocol tokens. An empty offer needs no protocol grant. */
  allowedProtocols?: readonly string[];
  /** Explicitly permit ws: URLs. Defaults to false. Native credential behavior still applies. */
  allowInsecure?: boolean;
  /** Shared across this runtime's scopes, including closing/unretired connections. Default 64. */
  maxConcurrentConnections?: number;
}
export interface BrowserWebSocketConnectOptions extends BrowserWebSocketOptions {
  url: string;
  protocols?: readonly string[];
}
/** Private runtime retention supplies this immutable grant to the connection manager. */
export interface BrowserWebSocketGrant {
  readonly rootKey: string;
  readonly authority: Readonly<Required<BrowserWebSocketAuthority>>;
}
export interface BrowserWebSocketCloseOptions { code?: number; reason?: string; }
export interface BrowserWebSocketHandle {
  readonly opened: Promise<Outcome<BrowserWebSocketReady>>;
  /** First terminal publication receipt, after native close and listener cleanup. */
  readonly closed: Promise<Outcome<void>>;
  /** At most one receive may be pending. Native stream conversion is exclusive. */
  receive(): Promise<Outcome<BrowserWebSocketRead>>;
  toReadableStream(): Outcome<ReadableStream<BrowserWebSocketMessage>>;
  /** Synchronous admission to native buffering, not delivery acknowledgement. */
  send(value: BrowserWebSocketMessage): Outcome<void>;
  /** Wait for native buffer credit on an open socket. One owned message may wait;
   * binary data is snapshotted. Success acknowledges local buffering only. */
  sendWhenReady(value: BrowserWebSocketMessage): Promise<Outcome<void>>;
  /** Transfer sending to one memoized native writable stream. Await opened
   * before writing. Each write waits for local buffer credit; it is not a
   * delivery receipt. Respect writer.ready: native caller queues are not bounded
   * by this adapter. Closing the writer closes the whole WebSocket and awaits
   * native close/task publication; abort retires that same owner.
   *
   * Native pipeTo waits for its current write before aborting a destination.
   * For prompt cancellation during a blocked pipe write, give adoption and the
   * pipe the same AbortSignal, or close their owning scope with closeAsync. */
  toWritableStream(): Outcome<WritableStream<BrowserWebSocketMessage>>;
  close(options?: BrowserWebSocketCloseOptions): Promise<Outcome<void>>;
  cancel(reason?: string): Promise<Outcome<void>>;
  /** Independent cleanup receipt; retries refused cancellation/publication. */
  retire(reason?: string): Promise<Outcome<void>>;
}

export interface BrowserWebSocketSessionOptions extends BrowserWebSocketConnectOptions {
  /** Explicit retry delays; 0..63 integers in 0..2147483647 ms. Empty means one connection. */
  backoffMs: readonly number[];
  /** Reconnect after clean peer closure as well as transport loss. Defaults to false. */
  reconnectOnCleanClose?: boolean;
  label?: string;
}

export interface BrowserWebSocketSession {
  /** First successful connection, or the session failure if no connection opens. */
  readonly opened: Promise<Outcome<BrowserWebSocketReady>>;
  /** Ordered messages across connections, without an additional receive queue. */
  readonly readable: ReadableStream<BrowserWebSocketMessage>;
  /** First supervisor terminal receipt. Failed cleanup remains retryable through cancel(). */
  readonly closed: Promise<Outcome<void>>;
  readonly attempts: number;
  readonly state: "opening" | "open" | "draining" | "backoff" | "closed";
  /** Last accepted connection terminal; a recovered transport loss is not a session failure. */
  readonly lastDisconnect: Outcome<void> | null;
  /** Admit to the currently open socket only; there is no queue or replay across connections. */
  send(value: BrowserWebSocketMessage): Outcome<void>;
  /** A waiting message belongs to the selected socket and is never retried on a replacement. */
  sendWhenReady(value: BrowserWebSocketMessage): Promise<Outcome<void>>;
  /** Stop reconnecting, close the active socket gracefully, and join retirement. */
  close(options?: BrowserWebSocketCloseOptions): Promise<Outcome<void>>;
  /** Independent cleanup receipt. Retry refused socket, timer, listener or supervisor retirement here. */
  cancel(reason?: string): Promise<Outcome<void>>;
}

interface SessionTask {
  readonly completed: Promise<Outcome<void>>;
  cancel(): Promise<Outcome<void>>;
}

interface SessionConnection {
  hasMessages(): boolean;
  /** Only actual native disconnection plus accepted retirement permits another connection. */
  retryKind(): "transport" | "clean" | "never";
  retire(close?: BrowserWebSocketCloseOptions): Promise<Outcome<void>>;
}
const SESSION_CONNECTIONS = new WeakMap<BrowserWebSocketHandle, SessionConnection>();

/** Internal SDK composition: all tasks and sockets retain their existing region ownership. */
export function createBrowserWebSocketSession(dependencies: {
  globalObject(): Record<string, unknown> | undefined;
  connect(options: BrowserWebSocketConnectOptions): Outcome<BrowserWebSocketHandle>;
  run(work: (signal: AbortSignal) => Promise<Outcome<void>>, label: string): Outcome<SessionTask>;
  sleep(durationMs: number, signal: AbortSignal): Outcome<SessionTask>;
  track(stop: () => Promise<Outcome<void>>): () => void;
}, options: BrowserWebSocketSessionOptions): Outcome<BrowserWebSocketSession> {
  let request: BrowserWebSocketConnectOptions, delays: number[], reconnectClean: boolean, label: string;
  let native: Host, Signal: typeof AbortSignal, aborted: (this: AbortSignal) => boolean;
  try {
    const host = dependencies.globalObject();
    const prepared = prepare(host, undefined, options, true);
    native = prepared.native;
    if (!native.Stream) throw new TypeError();
    Signal = host?.AbortSignal as typeof AbortSignal;
    aborted = Object.getOwnPropertyDescriptor(Signal.prototype, "aborted")?.get!;
    if (typeof Signal.any !== "function" || typeof aborted !== "function") throw new TypeError();
    const url = socketUrl(options.url).href, protocols = options.protocols ?? [];
    if (!Array.isArray(protocols)) throw new TypeError();
    const protocolCount = protocols.length;
    if (!Number.isSafeInteger(protocolCount) || protocolCount < 0 || protocolCount > 16) throw new TypeError();
    const snapshot: string[] = [];
    for (let index = 0; index < protocolCount; index += 1) {
      const protocol = protocols[index];
      if (!protocolToken(protocol) || snapshot.includes(protocol)) throw new TypeError();
      snapshot.push(protocol);
    }
    const supplied = options.backoffMs;
    if (!Array.isArray(supplied)) throw new TypeError();
    const delayCount = supplied.length;
    if (!Number.isSafeInteger(delayCount) || delayCount < 0 || delayCount > 63) throw new TypeError();
    delays = [];
    for (let index = 0; index < delayCount; index += 1) {
      const delay = supplied[index];
      if (!Number.isInteger(delay) || delay < 0 || delay > 2_147_483_647) throw new TypeError();
      delays.push(delay);
    }
    reconnectClean = options.reconnectOnCleanClose ?? false;
    label = options.label ?? "browser-websocket-session";
    if (typeof reconnectClean !== "boolean" || typeof label !== "string") throw new TypeError();
    request = Object.freeze({ url, protocols: Object.freeze(snapshot),
      maxQueuedMessages: prepared.maxQueuedMessages, maxQueuedBytes: prepared.maxQueuedBytes,
      maxMessageBytes: prepared.maxMessageBytes, maxSendBufferedBytes: prepared.maxSendBufferedBytes });
  } catch { return fail("WebSocket sessions require valid connection options, native Streams/signals and 0..63 bounded retry delays", "compatibility_rejected"); }
  interface Member {
    handle: BrowserWebSocketHandle;
    control: SessionConnection;
    opened?: Outcome<BrowserWebSocketReady>;
    terminal?: Outcome<void>;
    reading: Promise<void> | null;
    read?: Outcome<BrowserWebSocketRead>;
    cleanup: Promise<Outcome<void>> | null;
    cleanupOutcome?: Outcome<void>;
    retired: boolean;
  }
  interface Backoff {
    handle: SessionTask;
    terminal?: Outcome<void>;
    cleanup: Promise<Outcome<void>> | null;
    cleanupOutcome?: Outcome<void>;
  }
  const opened = deferred<Outcome<BrowserWebSocketReady>>(), closed = deferred<Outcome<void>>();
  const admission = deferred<void>();
  let current: Member | null = null, backoff: Backoff | null = null, parent: SessionTask | null = null;
  let observedSignal: AbortSignal | null = null, signalListener: EventListener | null = null;
  let parentAccepted = false, published = false, consumerCancelled = false;
  let stopping: "cancel" | "close" | "done" | null = null;
  let graceful: BrowserWebSocketCloseOptions | undefined;
  let failure: Failure | null = null, bodyOutcome: Outcome<void> | null = null;
  let state: BrowserWebSocketSession["state"] = "opening", attempts = 0, lastDisconnect: Outcome<void> | null = null;
  let demand = false, pullDone: (() => void) | null = null, wake: (() => void) | null = null;
  let controller!: ReadableStreamDefaultController<BrowserWebSocketMessage>;
  let untrack: (() => void) | null = null, retirement: Promise<Outcome<void>> | null = null;
  const notify = () => { const resume = wake; wake = null; resume?.(); };
  const remember = (outcome: Outcome<unknown>) => {
    if (outcome.outcome !== "ok" && (!failure || severity(outcome) > severity(failure))) failure = outcome;
  };
  const wait = () => new Promise<void>(resolve => { wake = resolve; });
  function clearSignal(): Outcome<void> {
    if (!observedSignal || !signalListener) return ok(undefined);
    try {
      Reflect.apply(native.remove, observedSignal, ["abort", signalListener]);
      signalListener = null;
      return ok(undefined);
    } catch { return fail("WebSocket session signal cleanup failed"); }
  }
  function cleanupMember(member: Member, retry = false): Promise<Outcome<void>> {
    if (member.retired) return Promise.resolve(ok(undefined));
    if (retry && member.cleanupOutcome && member.cleanupOutcome.outcome !== "ok") member.cleanup = null;
    if (member.cleanup) return member.cleanup;
    member.cleanupOutcome = undefined;
    member.cleanup = Promise.resolve().then(() => member.control.retire(stopping === "close" ? graceful : undefined))
      .then(checked, () => fail("WebSocket session connection retirement rejected")).then(async receipt => {
        member.cleanupOutcome = receipt;
        if (receipt.outcome === "ok") {
          await member.reading;
          member.terminal = checked(await member.handle.closed);
          member.retired = true;
        }
        notify();
        return receipt;
      });
    return member.cleanup;
  }
  function cleanupBackoff(value: Backoff, retry = false): Promise<Outcome<void>> {
    if (retry && value.cleanupOutcome && value.cleanupOutcome.outcome !== "ok") value.cleanup = null;
    if (value.cleanup) return value.cleanup;
    value.cleanupOutcome = undefined;
    value.cleanup = Promise.resolve().then(() => value.handle.cancel())
      .then(checked, () => fail("WebSocket session backoff retirement rejected")).then(receipt => {
        value.cleanupOutcome = receipt;
        notify();
        return receipt;
      });
    return value.cleanup;
  }
  function beginStop(kind: "cancel" | "close", reason = "WebSocket session cancelled"): void {
    const wasGraceful = stopping === "close";
    if (stopping === null || kind === "cancel" && stopping === "close") stopping = kind;
    if (!published && kind === "cancel") remember(cancellation("websocket_session_cancel", reason));
    state = published ? "closed" : "draining";
    if (current) {
      // Strengthen an already-pending graceful close without waiting for its
      // handshake. The socket shares that same independent retirement receipt.
      if (wasGraceful && kind === "cancel") void current.control.retire().catch(() => {});
      void cleanupMember(current);
    }
    if (backoff) void cleanupBackoff(backoff);
    notify();
  }
  function releaseIfRetired(): void {
    if (!published || !parentAccepted || signalListener
        || current && !current.retired || backoff && backoff.cleanupOutcome?.outcome !== "ok") return;
    current = null; backoff = null;
    untrack?.(); untrack = null;
  }
  function retireSession(retry: boolean): Promise<Outcome<void>> {
    if (retirement) return retirement;
    const pending = Promise.resolve().then(async () => {
      await admission.promise;
      const socket = current ? cleanupMember(current, retry) : Promise.resolve(ok(undefined));
      const timer = backoff ? cleanupBackoff(backoff, retry) : Promise.resolve(ok(undefined));
      const supervisor = parent ? (stopping !== "close" || retry
        ? parent.cancel().then(receipt => { if (receipt.outcome === "ok") parentAccepted = true; return receipt; })
        : parent.completed.then(receipt => parentAccepted ? ok(undefined) : receipt)) : Promise.resolve(ok(undefined));
      const receipts = await Promise.all([socket, timer, supervisor]);
      receipts.push(clearSignal());
      let refused: Failure | null = null;
      for (const receipt of receipts) {
        if (receipt.outcome !== "ok") {
          remember(receipt);
          if (!refused || severity(receipt) > severity(refused)) refused = receipt;
        }
      }
      releaseIfRetired();
      return refused ?? ok(undefined);
    }).catch(() => fail("WebSocket session retirement failed"));
    retirement = pending;
    void pending.then(() => { if (retirement === pending) retirement = null; });
    return pending;
  }
  function cancel(reason = "WebSocket session cancelled by caller"): Promise<Outcome<void>> {
    if (typeof reason !== "string") return Promise.resolve(fail("WebSocket session cancellation reason must be a string", "compatibility_rejected"));
    beginStop("cancel", reason);
    return retireSession(true);
  }
  async function run(signal: AbortSignal): Promise<Outcome<void>> {
    let outcome: Outcome<void> = ok(undefined);
    try {
      observedSignal = Reflect.apply(Signal.any, Signal, [[signal, ...(native.signal ? [native.signal] : [])]]) as AbortSignal;
      signalListener = () => {
        if (observedSignal && Reflect.apply(aborted, observedSignal, [])) beginStop("cancel");
      };
      Reflect.apply(native.add, observedSignal, ["abort", signalListener]);
      if (Reflect.apply(aborted, observedSignal, [])) beginStop("cancel");
      await admission.promise;
      while (!stopping) {
        const connected = dependencies.connect({ ...request, signal: observedSignal });
        if (connected.outcome !== "ok") { outcome = connected; break; }
        const control = SESSION_CONNECTIONS.get(connected.value);
        if (!control) { outcome = fail("WebSocket session requires an SDK-owned connection"); break; }
        const member: Member = { handle: connected.value, control, reading: null, cleanup: null, retired: false };
        current = member; attempts += 1; state = "opening";
        void member.handle.opened.then(value => { member.opened = value; notify(); });
        void member.handle.closed.then(value => { member.terminal = checked(value); notify(); });
        if (stopping) { void cleanupMember(member); break; }
        for (;;) {
          if (stopping) break;
          if (member.cleanupOutcome && member.cleanupOutcome.outcome !== "ok") { outcome = member.cleanupOutcome; break; }
          if (member.opened?.outcome === "ok") {
            opened.resolve(member.opened);
            state = member.terminal ? "draining" : "open";
          }
          if (member.read) {
            const read = member.read; member.read = undefined;
            if (read.outcome === "ok" && !read.value.done) {
              controller.enqueue(read.value.value);
              demand = false;
              const resolve = pullDone; pullDone = null; resolve?.();
            }
          }
          // Failed sockets never yield their remaining queue: receive() gives
          // the terminal failure precedence. Retire/discard that unread tail
          // before retrying; only clean closure can drain queued messages.
          if (member.terminal && !member.reading
              && (member.terminal.outcome !== "ok" || !member.control.hasMessages())) break;
          if (member.opened && member.opened.outcome !== "ok" && !member.cleanup) void cleanupMember(member);
          if (demand && !member.reading && member.opened?.outcome === "ok") {
            member.reading = member.handle.receive().then(value => { member.read = value; }, () => {
              member.read = fail("WebSocket session receive rejected");
              outcome = member.read;
              beginStop("cancel");
            }).then(() => { member.reading = null; notify(); });
          }
          await wait();
        }
        if (stopping || outcome.outcome !== "ok") break;
        state = "draining";
        const retired = await cleanupMember(member);
        if (retired.outcome !== "ok") { outcome = retired; break; }
        if (stopping) break;
        const terminal = member.terminal!, kind = member.control.retryKind();
        lastDisconnect = terminal;
        if (kind === "never") { outcome = terminal.outcome === "ok" ? fail("WebSocket session cannot retry this closure") : terminal; break; }
        current = null;
        if (kind === "clean" && !reconnectClean) break;
        if (attempts > delays.length) {
          outcome = terminal.outcome === "ok" ? fail("WebSocket session retry schedule exhausted") : terminal;
          break;
        }
        const waiting = dependencies.sleep(delays[attempts - 1]!, observedSignal);
        if (waiting.outcome !== "ok") { outcome = waiting; break; }
        const value: Backoff = { handle: waiting.value, cleanup: null };
        backoff = value; state = "backoff";
        void value.handle.completed.then(receipt => { value.terminal = checked(receipt); notify(); });
        if (stopping) void cleanupBackoff(value);
        while (!stopping && !value.terminal) await wait();
        if (stopping) break;
        if (value.terminal!.outcome !== "ok") { outcome = value.terminal!; break; }
        backoff = null;
      }
    } catch { outcome = fail("WebSocket session execution failed"); }
    finally {
      stopping ??= "done";
      state = "draining";
      remember(outcome);
      const receipts = await Promise.all([
        current ? cleanupMember(current) : Promise.resolve(ok(undefined)),
        backoff ? cleanupBackoff(backoff) : Promise.resolve(ok(undefined)),
      ]);
      for (const receipt of receipts) remember(receipt);
      remember(clearSignal());
      outcome = failure ?? outcome;
      bodyOutcome = outcome;
    }
    return outcome;
  }
  let readable: ReadableStream<BrowserWebSocketMessage>;
  try {
    readable = new native.Stream!<BrowserWebSocketMessage>({
      start(value) { controller = value; },
      pull() {
        if (published) return;
        demand = true;
        const pending = new Promise<void>(resolve => { pullDone = resolve; });
        notify();
        return pending;
      },
      async cancel() {
        consumerCancelled = true;
        const receipt = await cancel();
        if (receipt.outcome !== "ok") throw streamError(receipt);
        const terminal = await closed.promise;
        if (terminal.outcome === "err" || terminal.outcome === "panicked") throw streamError(terminal);
      },
    }, { highWaterMark: 0 });
    untrack = dependencies.track(() => cancel("WebSocket session owner is closing"));
    const admitted = dependencies.run(run, label);
    if (admitted.outcome !== "ok") {
      stopping = "done"; admission.resolve(); untrack(); untrack = null;
      return admitted;
    }
    parent = admitted.value;
    void parent.completed.then(outcome => {
      parentAccepted ||= outcome === bodyOutcome;
      remember(outcome);
      // An actual owner cancellation supplies its own identity even when the
      // session had already observed its private dependent signal.
      const terminal = failure && (outcome.outcome === "ok" || severity(failure) > severity(outcome)) ? failure : outcome;
      published = true; state = "closed";
      opened.resolve(terminal.outcome === "ok" ? fail("WebSocket session closed before opening") : terminal);
      if (!consumerCancelled) {
        if (terminal.outcome === "ok") controller.close();
        else controller.error(streamError(terminal));
      }
      const resolve = pullDone; pullDone = null; resolve?.();
      closed.resolve(terminal);
      releaseIfRetired();
    });
    admission.resolve();
    return ok(Object.freeze({
      opened: opened.promise, readable, closed: closed.promise,
      get attempts() { return attempts; }, get state() { return state; }, get lastDisconnect() { return lastDisconnect; },
      send(value: BrowserWebSocketMessage) {
        return !stopping && current?.opened?.outcome === "ok" && !current.terminal
          ? current.handle.send(value) : fail("WebSocket session has no open connection", "capability_denied", "transient");
      },
      sendWhenReady(value: BrowserWebSocketMessage) {
        return !stopping && current?.opened?.outcome === "ok" && !current.terminal
          ? current.handle.sendWhenReady(value) : Promise.resolve(fail("WebSocket session has no open connection", "capability_denied", "transient"));
      },
      close(options: BrowserWebSocketCloseOptions = {}) {
        try {
          const code = options.code ?? 1000, reason = options.reason ?? "";
          if (!Number.isInteger(code) || code !== 1000 && (code < 3000 || code > 4999)
              || typeof reason !== "string" || textBytes(reason, 123) > 123) throw new TypeError();
          graceful ??= Object.freeze({ code, reason });
          beginStop("close");
          return retireSession(published).then(receipt => receipt.outcome === "ok" ? closed.promise : receipt);
        } catch { return Promise.resolve(fail("invalid WebSocket session close options", "compatibility_rejected")); }
      },
      cancel,
    }));
  } catch {
    beginStop("cancel"); admission.resolve();
    if (!parent) { untrack?.(); untrack = null; }
    else void retireSession(true);
    return fail("WebSocket session admission failed");
  }
}

/** Internal task adapter: the existing ABI owns identity and admission. */
export interface BrowserWebSocketTask {
  readonly key: string;
  cancel(kind: string, message: string): Outcome<void>;
  join(outcome: Outcome<void>): Outcome<void>;
}

type Failure = Exclude<Outcome<never>, { outcome: "ok" }>;
const ok = <T>(value: T): Outcome<T> => Object.freeze({ outcome: "ok", value });
const fail = (message: string, code: "compatibility_rejected" | "capability_denied" | "internal_failure" = "internal_failure",
  recoverability: "permanent" | "transient" = "permanent"): Failure =>
  Object.freeze({ outcome: "err", failure: Object.freeze({ code, recoverability, message }) });
const severity = (value: Failure): number => value.outcome === "panicked" ? 3 : value.outcome === "cancelled" ? 2 : 1;
function cancellation(kind: string, reason: string): Failure {
  return Object.freeze({ outcome: "cancelled", cancellation: Object.freeze({
    kind, phase: "completed", origin_region: "browser-websocket", origin_task: null, timestamp_nanos: 0,
    message: reason.slice(0, 512), truncated: reason.length > 512,
  }) });
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}
function checked(value: unknown): Outcome<void> {
  try {
    if (!value || typeof value !== "object") return fail("invalid WebSocket task receipt");
    const receipt = value as Outcome<void>;
    switch (receipt.outcome) {
      case "ok": return receipt.value === undefined ? ok(undefined) : fail("invalid WebSocket task success");
      case "err": {
        const { code, recoverability, message } = receipt.failure;
        if (["capability_denied", "invalid_handle", "decode_failure", "compatibility_rejected", "internal_failure"].includes(code)
            && ["transient", "permanent", "unknown"].includes(recoverability) && typeof message === "string") {
          return Object.freeze({ outcome: "err", failure: Object.freeze({ code, recoverability, message }) });
        }
        break;
      }
      case "panicked": {
        const message = receipt.message;
        if (typeof message === "string") return Object.freeze({ outcome: "panicked", message });
        break;
      }
      case "cancelled": {
        const { kind, phase, origin_region, origin_task, timestamp_nanos, message, truncated } = receipt.cancellation;
        if (typeof kind === "string" && ["requested", "cancelling", "finalizing", "completed"].includes(phase)
            && typeof origin_region === "string" && (origin_task === null || typeof origin_task === "string")
            && (typeof timestamp_nanos === "bigint" || typeof timestamp_nanos === "number" && Number.isFinite(timestamp_nanos))
            && (message === null || typeof message === "string") && typeof truncated === "boolean") {
          return Object.freeze({ outcome: "cancelled", cancellation: Object.freeze({
            kind, phase, origin_region, origin_task, timestamp_nanos, message, truncated,
          }) });
        }
      }
    }
  } catch { /* Never render host exceptions or task authority. */ }
  return fail("invalid WebSocket task receipt");
}
function sameOutcome(expected: Outcome<void>, actual: Outcome<void>): boolean {
  if (expected.outcome !== actual.outcome) return false;
  switch (expected.outcome) {
    case "ok": return actual.outcome === "ok";
    case "err": return actual.outcome === "err" && expected.failure.code === actual.failure.code
      && expected.failure.recoverability === actual.failure.recoverability && expected.failure.message === actual.failure.message;
    case "panicked": return actual.outcome === "panicked" && expected.message === actual.message;
    case "cancelled": {
      if (actual.outcome !== "cancelled") return false;
      const a = expected.cancellation, b = actual.cancellation;
      return a.kind === b.kind && a.phase === b.phase && a.origin_region === b.origin_region
        && a.origin_task === b.origin_task && String(a.timestamp_nanos) === String(b.timestamp_nanos)
        && a.message === b.message && a.truncated === b.truncated;
    }
  }
}
function streamError(outcome: Failure): Error {
  const error = new Error("Owned WebSocket stream failed");
  Object.defineProperty(error, "cause", { value: outcome, configurable: true });
  return error;
}
function limit(value: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new TypeError("invalid WebSocket limit");
  return value;
}
const SOCKET_URL = typeof URL === "function" ? URL : undefined;
function socketUrl(value: string): URL {
  if (!SOCKET_URL || typeof value !== "string" || value.length === 0 || value.length > 8192) {
    throw new TypeError("WebSocket URL must be a bounded absolute ws:/wss: URL");
  }
  const url = new SOCKET_URL(value);
  if ((url.protocol !== "wss:" && url.protocol !== "ws:") || url.origin === "null" || url.username || url.password
      || value.includes("#") || url.hostname.includes("*")) {
    throw new TypeError("WebSocket URL requires ws:/wss: without credentials or a fragment");
  }
  return url;
}
function protocolToken(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 128
    && /^[-!#$%&'*+.^_\x60|~0-9A-Za-z]+$/.test(value);
}
/** Validate and snapshot once, before runtime admission. No host connection is created. */
export function prepareBrowserWebSocketAuthority(authority: BrowserWebSocketAuthority = {}): Readonly<Required<BrowserWebSocketAuthority>> {
  if (!authority || typeof authority !== "object" || Array.isArray(authority)) throw new TypeError("invalid webSocketAuthority");
  const origins = authority.allowedOrigins ?? [], protocols = authority.allowedProtocols ?? [];
  const allowInsecure = authority.allowInsecure ?? false;
  const maxConcurrentConnections = limit(authority.maxConcurrentConnections ?? 64, 64);
  if (!Array.isArray(origins) || !Array.isArray(protocols) || typeof allowInsecure !== "boolean") {
    throw new TypeError("invalid WebSocket authority limits");
  }
  const originCount = origins.length, protocolCount = protocols.length;
  if (!Number.isSafeInteger(originCount) || originCount < 0 || originCount > 64
      || !Number.isSafeInteger(protocolCount) || protocolCount < 0 || protocolCount > 64) {
    throw new TypeError("invalid WebSocket authority limits");
  }
  const allowedOrigins: string[] = [], allowedProtocols: string[] = [];
  for (let index = 0; index < originCount; index += 1) {
    const url = socketUrl(origins[index]);
    if (url.pathname !== "/" || url.search || (url.protocol === "ws:" && !allowInsecure)) {
      throw new TypeError("WebSocket authority requires exact permitted origins");
    }
    if (!allowedOrigins.includes(url.origin)) allowedOrigins.push(url.origin);
  }
  for (let index = 0; index < protocolCount; index += 1) {
    const protocol = protocols[index];
    if (!protocolToken(protocol)) throw new TypeError("invalid WebSocket authority protocol");
    if (!allowedProtocols.includes(protocol)) allowedProtocols.push(protocol);
  }
  return Object.freeze({ allowedOrigins: Object.freeze(allowedOrigins), allowedProtocols: Object.freeze(allowedProtocols),
    allowInsecure, maxConcurrentConnections });
}
/** Decide whether a grant covers one new connection. Throws on a malformed request. */
export function admitBrowserWebSocket(options: BrowserWebSocketConnectOptions, authority: BrowserWebSocketGrant["authority"]) {
  const url = socketUrl(options.url), suppliedProtocols = options.protocols ?? [];
  if (!Array.isArray(suppliedProtocols)) throw new TypeError("invalid WebSocket protocols");
  const count = suppliedProtocols.length, protocols: string[] = [];
  if (!Number.isSafeInteger(count) || count < 0 || count > 16) throw new TypeError("invalid WebSocket protocols");
  for (let index = 0; index < count; index += 1) {
    const protocol = suppliedProtocols[index];
    if (!protocolToken(protocol) || protocols.includes(protocol)) throw new TypeError("invalid or duplicate WebSocket protocol");
    protocols.push(protocol);
  }
  if (!authority.allowedOrigins.includes(url.origin) || (url.protocol === "ws:" && !authority.allowInsecure)
      || protocols.some(protocol => !authority.allowedProtocols.includes(protocol))) {
    return fail("WebSocket request exceeds the runtime connection authority", "capability_denied");
  }
  return ok(Object.freeze({ url: url.href, protocols: Object.freeze(protocols) }));
}
/** UTF-8 length with early overflow, without allocating an encoded copy. */
function textBytes(value: string, maximum: number): number {
  let bytes = 0;
  for (let i = 0; i < value.length && bytes <= maximum; i += 1) {
    const point = value.charCodeAt(i);
    if (point < 0x80) bytes += 1;
    else if (point < 0x800) bytes += 2;
    else if (point >= 0xd800 && point <= 0xdbff && i + 1 < value.length
        && value.charCodeAt(i + 1) >= 0xdc00 && value.charCodeAt(i + 1) <= 0xdfff) { bytes += 4; i += 1; }
    else bytes += 3;
  }
  return bytes;
}
const BUFFER_BYTES = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")!.get!;
const TYPED = Object.getPrototypeOf(Uint8Array.prototype);
const TYPED_BYTES = Object.getOwnPropertyDescriptor(TYPED, "byteLength")!.get!;
const TYPED_TAG = Object.getOwnPropertyDescriptor(TYPED, Symbol.toStringTag)!.get!;
const TYPED_SET = TYPED.set;

interface SendTimers {
  schedule(callback: () => void): unknown;
  clear(token: unknown): void;
}
interface PendingSend {
  value: BrowserWebSocketMessage | null;
  bytes: number;
  resolve(outcome: Outcome<void>): void;
  timers?: SendTimers;
}
interface SendTimer {
  token: unknown;
  armed: boolean;
  clearing: boolean;
  clear(token: unknown): void;
}
interface WritableSupport {
  Stream: typeof WritableStream;
  signal: (this: WritableStreamDefaultController) => AbortSignal;
}

interface Host {
  Constructor: typeof WebSocket;
  prototype: object;
  state: (this: WebSocket) => number;
  buffered: (this: WebSocket) => number;
  protocol: (this: WebSocket) => string;
  extensions: (this: WebSocket) => string;
  binary: (this: WebSocket, value: string) => void;
  send: WebSocket["send"];
  close: WebSocket["close"];
  add: EventTarget["addEventListener"];
  remove: EventTarget["removeEventListener"];
  data: (this: MessageEvent) => unknown;
  Stream: typeof ReadableStream | undefined;
  writableSupport(): WritableSupport;
  sendTimers(): SendTimers;
  signal?: AbortSignal;
  aborted?: (this: AbortSignal) => boolean;
}
function prepare(host: Record<string, unknown> | undefined, socket: WebSocket | undefined, options: BrowserWebSocketOptions,
  constructing = false) {
  const WebSocketClass = host?.WebSocket as typeof WebSocket | undefined;
  const EventTargetClass = host?.EventTarget as typeof EventTarget | undefined;
  const MessageEventClass = host?.MessageEvent as typeof MessageEvent | undefined;
  if (typeof WebSocketClass !== "function" || typeof EventTargetClass !== "function" || typeof MessageEventClass !== "function") {
    throw new TypeError("native WebSocket events are unavailable");
  }
  const prototype = WebSocketClass.prototype;
  const native: Host = {
    Constructor: WebSocketClass,
    prototype,
    state: Object.getOwnPropertyDescriptor(prototype, "readyState")?.get!,
    buffered: Object.getOwnPropertyDescriptor(prototype, "bufferedAmount")?.get!,
    protocol: Object.getOwnPropertyDescriptor(prototype, "protocol")?.get!,
    extensions: Object.getOwnPropertyDescriptor(prototype, "extensions")?.get!,
    binary: Object.getOwnPropertyDescriptor(prototype, "binaryType")?.set!,
    send: prototype.send, close: prototype.close,
    add: EventTargetClass.prototype.addEventListener, remove: EventTargetClass.prototype.removeEventListener,
    data: Object.getOwnPropertyDescriptor(MessageEventClass.prototype, "data")?.get!,
    Stream: typeof host?.ReadableStream === "function" ? host.ReadableStream as typeof ReadableStream : undefined,
    writableSupport() {
      const Stream = host?.WritableStream as typeof WritableStream | undefined;
      const Controller = host?.WritableStreamDefaultController as typeof WritableStreamDefaultController | undefined;
      const signal = Controller && Object.getOwnPropertyDescriptor(Controller.prototype, "signal")?.get;
      if (typeof Stream !== "function" || typeof signal !== "function") {
        throw new TypeError("native writable stream cancellation is unavailable");
      }
      return { Stream, signal };
    },
    sendTimers() {
      // Only backpressured sends need timers. Import, adoption and synchronous
      // sends remain available in hosts without this optional capability.
      const schedule = host?.setTimeout, clear = host?.clearTimeout;
      if (typeof schedule !== "function" || typeof clear !== "function") throw new TypeError("native timers are unavailable");
      return { schedule: callback => Reflect.apply(schedule, host, [callback, 8]),
        clear: token => { Reflect.apply(clear, host, [token]); } };
    },
  };
  if ((!constructing && Object.getPrototypeOf(socket) !== prototype) || [native.state, native.buffered, native.protocol, native.extensions,
    native.binary, native.send, native.close, native.add, native.remove, native.data].some(fn => typeof fn !== "function")) {
    throw new TypeError("expected a same-realm native WebSocket");
  }
  if (!constructing && ![0, 1].includes(Reflect.apply(native.state, socket, []))) {
    throw new TypeError("WebSocket must be connecting or open");
  }
  const maxQueuedMessages = limit(options.maxQueuedMessages ?? BROWSER_WEBSOCKET_LIMITS.maxQueuedMessages, 4096);
  const maxQueuedBytes = limit(options.maxQueuedBytes ?? BROWSER_WEBSOCKET_LIMITS.maxQueuedBytes, 67_108_864);
  const maxMessageBytes = limit(options.maxMessageBytes ?? BROWSER_WEBSOCKET_LIMITS.maxMessageBytes, 16_777_216);
  const maxSendBufferedBytes = limit(options.maxSendBufferedBytes ?? BROWSER_WEBSOCKET_LIMITS.maxSendBufferedBytes, 67_108_864);
  const suppliedSignal = options.signal;
  if (suppliedSignal != null) {
    const Signal = host?.AbortSignal as typeof AbortSignal | undefined;
    const aborted = Signal && Object.getOwnPropertyDescriptor(Signal.prototype, "aborted")?.get;
    if (!Signal || !aborted || typeof Signal.any !== "function" || Object.getPrototypeOf(suppliedSignal) !== Signal.prototype
        || Object.getOwnPropertyDescriptor(suppliedSignal, "aborted") || Object.getOwnPropertyDescriptor(suppliedSignal, "reason")) {
      throw new TypeError("expected an unmodified same-realm native AbortSignal");
    }
    Reflect.apply(aborted, suppliedSignal, []);
    native.signal = Reflect.apply(Signal.any, Signal, [[suppliedSignal]]) as AbortSignal;
    native.aborted = aborted;
    Reflect.apply(aborted, native.signal, []);
  }
  if (!constructing && ![0, 1].includes(Reflect.apply(native.state, socket, []))) throw new TypeError("WebSocket closed during preflight");
  return { native, maxQueuedMessages, maxQueuedBytes, maxMessageBytes, maxSendBufferedBytes };
}

/** Shared by SDK scopes. New connections require a separately retained runtime grant. */
export function createBrowserWebSocketManager(dependencies: {
  globalObject(): Record<string, unknown> | undefined;
  isTracked(scopeKey: string): boolean;
  isClosing(scopeKey: string): boolean;
  lookup?(scopeKey: string): BrowserWebSocketGrant | null;
}) {
  const active = new Map<string, Operation>();
  const adopted = new WeakSet<object>();
  const connectionCounts = new Map<string, number>();
  type RefusedConnection = { scopeKey: string; task: BrowserWebSocketTask; terminal: Failure;
    release(): void; ownerReleased: boolean; cancelAccepted: boolean; retiring: boolean };
  type PendingConnection = { scopeKey: string; task: BrowserWebSocketTask; ready: ReturnType<typeof deferred<void>>;
    ownerReleased: boolean; cancelAccepted: boolean; cancellation?: { kind: string; reason: string };
    operation?: Operation; refused?: RefusedConnection };
  const refusedConnections = new Map<string, RefusedConnection>();
  const pendingConnections = new Map<string, PendingConnection>();
  type Prepared = ReturnType<typeof prepare>;

  function retireRefused(connection: RefusedConnection): Outcome<void> {
    if (!refusedConnections.has(connection.task.key)) return ok(undefined);
    if (connection.retiring) return fail("WebSocket task retirement is already in progress", "internal_failure", "transient");
    connection.retiring = true;
    try {
      if (!connection.ownerReleased) {
        if (connection.terminal.outcome === "cancelled" && !connection.cancelAccepted) {
          const admitted = checked(connection.task.cancel(connection.terminal.cancellation.kind,
            connection.terminal.cancellation.message ?? "WebSocket connection cancelled"));
          if (admitted.outcome !== "ok") return admitted;
          connection.cancelAccepted = true;
        }
        const published = checked(connection.task.join(connection.terminal));
        if (!sameOutcome(connection.terminal, published)) return published.outcome === "ok"
          ? fail("WebSocket task publication returned inconsistent success") : published;
      }
      refusedConnections.delete(connection.task.key);
      connection.release();
      return ok(undefined);
    } catch { return fail("WebSocket connection task retirement failed"); }
    finally { connection.retiring = false; }
  }
  function refuseConnection(scopeKey: string, task: BrowserWebSocketTask, terminal: Failure,
    release: () => void, ownerReleased = false, cancelAccepted = false): RefusedConnection {
    const pending = pendingConnections.get(task.key);
    if (pending?.cancellation && severity(terminal) < 2) {
      terminal = cancellation(pending.cancellation.kind, pending.cancellation.reason);
    }
    ownerReleased ||= pending?.ownerReleased ?? false;
    cancelAccepted ||= pending?.cancelAccepted ?? false;
    const connection = { scopeKey, task, terminal, release, ownerReleased, cancelAccepted, retiring: false };
    refusedConnections.set(task.key, connection);
    return connection;
  }
  async function retirePending(connection: PendingConnection, kind: string): Promise<Outcome<void>> {
    connection.cancellation ??= { kind, reason: "WebSocket owner is closing" };
    await connection.ready.promise;
    if (connection.operation) return connection.operation.retire("WebSocket owner is closing", kind);
    return connection.refused ? retireRefused(connection.refused) : fail("WebSocket connection admission did not settle");
  }

  class Operation {
    readonly opened = deferred<Outcome<BrowserWebSocketReady>>();
    readonly closed = deferred<Outcome<void>>();
    readonly nativeClosed = deferred<void>();
    readonly activated = deferred<void>();
    readonly listeners = new Map<string, EventListener>();
    readonly queue: { value: BrowserWebSocketMessage; bytes: number }[] = [];
    queuedBytes = 0;
    wake: (() => void) | null = null;
    receiving = false;
    pendingSend: PendingSend | null = null;
    sendTimer: SendTimer | null = null;
    converted = false;
    stream: ReadableStream<BrowserWebSocketMessage> | null = null;
    streamController: ReadableStreamDefaultController<BrowserWebSocketMessage> | null = null;
    streamEnded = false;
    nativePulling = false;
    writableConverting = false;
    writable: WritableStream<BrowserWebSocketMessage> | null = null;
    writableController: WritableStreamDefaultController | null = null;
    writableSignal: AbortSignal | null = null;
    writableAbortListener: EventListener | null = null;
    writableClosing = false;
    writableEnded = false;
    operation: Outcome<void> | null = null;
    publicationFailure: Failure | null = null;
    closing = false;
    closeSent = false;
    closeObserverReady = false;
    hostClosed = false;
    ownerReleased = false;
    released = false;
    needsCancel = false;
    cancelAccepted = false;
    kind = "websocket_cancel";
    reason = "WebSocket cancelled by caller";
    closeCode = 1000;
    closeReason = "";
    disconnected: "transport" | "clean" | null = null;
    signalListener: EventListener | null = null;
    attempt: Promise<Outcome<void>> | null = null;
    constructor(readonly scopeKey: string, readonly task: BrowserWebSocketTask,
      readonly socket: WebSocket, readonly prepared: Prepared, readonly releaseConnection?: () => void) {}

    handle(): BrowserWebSocketHandle {
      const handle: BrowserWebSocketHandle = Object.freeze({
        opened: this.opened.promise, closed: this.closed.promise,
        receive: () => this.receive(false), toReadableStream: () => this.toReadableStream(),
        send: (value: BrowserWebSocketMessage) => this.send(value),
        sendWhenReady: (value: BrowserWebSocketMessage) => this.sendWhenReady(value),
        toWritableStream: () => this.toWritableStream(),
        close: (options?: BrowserWebSocketCloseOptions) => this.close(options),
        cancel: (reason?: string) => this.cancel(reason), retire: (reason?: string) => this.retire(reason),
      });
      SESSION_CONNECTIONS.set(handle, {
        hasMessages: () => this.queue.length !== 0,
        retryKind: () => this.released && !this.publicationFailure ? this.disconnected ?? "never" : "never",
        retire: close => {
          if (close) return this.closeForRetirement(close);
          this.clearQueue();
          return this.retire("WebSocket session connection retired");
        },
      });
      return handle;
    }
    notify(): void { this.wake?.(); this.wake = null; }
    clearQueue(): void { this.queue.length = 0; this.queuedBytes = 0; }
    add(type: string, listener: EventListener): void {
      // Keep the cleanup obligation even if a host throws after attaching.
      this.listeners.set(type, listener);
      Reflect.apply(this.prepared.native.add, this.socket, [type, listener]);
      if (type === "close") this.closeObserverReady = true;
    }
    activate(): void {
      try {
        this.add("close", event => this.onClose(event));
        this.add("error", () => {
          if (!this.closing && !this.hostClosed && !this.operation) this.disconnected = "transport";
          this.stop(fail("WebSocket transport failed"), "websocket_error");
        });
        this.add("message", event => this.onMessage(event as MessageEvent));
        this.add("open", () => this.onOpen());
        Reflect.apply(this.prepared.native.binary, this.socket, ["arraybuffer"]);
        const native = this.prepared.native;
        if (native.signal) {
          this.signalListener = () => this.stop(cancellation("websocket_signal", "WebSocket cancelled by caller signal"), "websocket_signal");
          Reflect.apply(native.add, native.signal, ["abort", this.signalListener, { once: true }]);
          if (Reflect.apply(native.aborted!, native.signal, [])) {
            this.stop(cancellation("websocket_signal", "WebSocket cancelled by caller signal"), "websocket_signal");
          }
        }
        if (dependencies.isClosing(this.scopeKey) || !dependencies.isTracked(this.scopeKey)) {
          this.stop(cancellation("scope_close", "WebSocket owner is closing"), "scope_close");
        }
        const state = Reflect.apply(native.state, this.socket, []);
        if (state === 1) this.onOpen();
        else if (state === 3 && !this.hostClosed) {
          // A host can close during listener installation. CLOSED is native
          // state, not a caller-provided completion receipt.
          this.onClose();
        }
      } catch { this.stop(fail("WebSocket listener activation failed"), "websocket_setup"); }
      finally { this.activated.resolve(); }
    }
    onOpen(): void {
      if (this.closing || this.hostClosed) return;
      try {
        const native = this.prepared.native;
        if (Reflect.apply(native.state, this.socket, []) !== 1) return;
        this.opened.resolve(ok(Object.freeze({ protocol: Reflect.apply(native.protocol, this.socket, []),
          extensions: Reflect.apply(native.extensions, this.socket, []) })));
      } catch { this.stop(fail("WebSocket opening observation failed"), "websocket_error"); }
    }
    onMessage(event: MessageEvent): void {
      if (this.closing || this.hostClosed) return;
      try {
        const data = Reflect.apply(this.prepared.native.data, event, []);
        let value: BrowserWebSocketMessage, bytes: number;
        if (typeof data === "string") { value = data; bytes = textBytes(data, this.prepared.maxMessageBytes); }
        else {
          bytes = Reflect.apply(BUFFER_BYTES, data, []);
          if (bytes > this.prepared.maxMessageBytes || bytes > this.prepared.maxQueuedBytes - this.queuedBytes
              || this.queue.length >= this.prepared.maxQueuedMessages) {
            this.stop(fail("WebSocket receive buffer limit exceeded"), "websocket_overflow"); return;
          }
          value = new Uint8Array(new Uint8Array(data as ArrayBuffer));
        }
        if (bytes > this.prepared.maxMessageBytes || bytes > this.prepared.maxQueuedBytes - this.queuedBytes
            || this.queue.length >= this.prepared.maxQueuedMessages) {
          this.stop(fail("WebSocket receive buffer limit exceeded"), "websocket_overflow"); return;
        }
        this.queue.push({ value, bytes }); this.queuedBytes += bytes; this.notify();
      } catch { this.stop(fail("WebSocket message payload is unsupported"), "websocket_error"); }
    }
    onClose(event?: Event): void {
      if (this.hostClosed) return;
      try { if (Reflect.apply(this.prepared.native.state, this.socket, []) !== 3) return; }
      catch { return; }
      this.hostClosed = true;
      this.closing = true;
      if (!this.operation || this.operation.outcome === "ok") {
        let clean = false;
        try { clean = (event as CloseEvent | undefined)?.wasClean === true; } catch { /* Sanitized below. */ }
        if (!this.operation) this.disconnected = clean ? "clean" : "transport";
        this.operation = clean ? ok(undefined) : fail("WebSocket closed abnormally");
      }
      this.opened.resolve(this.operation.outcome === "ok" ? fail("WebSocket closed before opening") : this.operation);
      this.stopSending();
      this.nativeClosed.resolve(); this.notify();
      void this.joinRetirement();
    }
    finishStream(): void {
      this.finishWritable();
      if (!this.streamController || this.streamEnded) return;
      const failure = this.publicationFailure ?? (this.operation?.outcome !== "ok" ? this.operation : null);
      if (failure) { this.streamEnded = true; this.streamController.error(streamError(failure)); }
      else if (this.released && this.queue.length === 0 && !this.nativePulling) { this.streamEnded = true; this.streamController.close(); }
    }
    stop(outcome: Failure, kind: string): void {
      if (this.released || this.hostClosed) return;
      if (!this.operation || this.operation.outcome === "ok" || severity(outcome) > severity(this.operation)) {
        this.operation = outcome; this.kind = kind;
      }
      this.closing = true; this.needsCancel = true;
      this.reason = this.operation.outcome === "cancelled" ? this.operation.cancellation.message ?? "WebSocket cancelled" : "WebSocket failed";
      this.stopSending();
      this.clearQueue(); this.opened.resolve(this.operation as Failure); this.notify();
      void this.joinRetirement();
    }
    async receive(nativeConsumer: boolean): Promise<Outcome<BrowserWebSocketRead>> {
      if (this.converted && !nativeConsumer) return fail("WebSocket receive ownership was transferred", "compatibility_rejected");
      if (this.receiving) return fail("WebSocket already has a pending receive", "compatibility_rejected");
      this.receiving = true;
      try {
        for (;;) {
          if (this.publicationFailure) return this.publicationFailure;
          if (this.operation && this.operation.outcome !== "ok") {
            const terminal = await this.closed.promise;
            return terminal.outcome === "ok" ? this.operation as Failure : terminal;
          }
          const entry = this.queue.shift();
          if (entry) { this.queuedBytes -= entry.bytes; return ok({ done: false, value: entry.value }); }
          if (this.hostClosed) {
            const terminal = await this.closed.promise;
            return terminal.outcome === "ok" ? ok({ done: true }) : terminal;
          }
          await new Promise<void>(resolve => { this.wake = resolve; });
        }
      } finally { this.receiving = false; }
    }
    toReadableStream(): Outcome<ReadableStream<BrowserWebSocketMessage>> {
      if (this.stream) return ok(this.stream);
      if (this.receiving) return fail("WebSocket has a pending manual receive", "compatibility_rejected");
      const Stream = this.prepared.native.Stream;
      if (!Stream) return fail("WebSocket stream conversion requires native ReadableStream", "compatibility_rejected");
      try {
        const stream = new Stream<BrowserWebSocketMessage>({
          start: controller => { this.streamController = controller; },
          pull: async controller => {
            this.nativePulling = true;
            try {
              const next = await this.receive(true);
              if (this.streamEnded) return;
              if (next.outcome !== "ok") { this.streamEnded = true; controller.error(streamError(next)); }
              else if (next.value.done) { this.streamEnded = true; controller.close(); }
              else controller.enqueue(next.value.value);
            } finally { this.nativePulling = false; if (this.released || this.publicationFailure) this.finishStream(); }
          },
          cancel: async () => {
            this.streamEnded = true; this.clearQueue();
            const retired = await this.retire("WebSocket stream consumer exited");
            if (retired.outcome !== "ok") throw streamError(retired);
            const terminal = await this.closed.promise;
            if (terminal.outcome === "err" || terminal.outcome === "panicked") throw streamError(terminal);
          },
        }, { highWaterMark: 0 });
        this.converted = true; this.stream = stream;
        if (this.released || this.publicationFailure) this.finishStream();
        return ok(stream);
      } catch { return fail("WebSocket stream conversion failed", "compatibility_rejected"); }
    }
    toWritableStream(): Outcome<WritableStream<BrowserWebSocketMessage>> {
      if (this.writable) return ok(this.writable);
      if (this.writableConverting || this.pendingSend || this.sendTimer) {
        return fail("WebSocket has a pending manual send or conversion", "compatibility_rejected");
      }
      if (this.closing || this.hostClosed || this.released) {
        return fail("WebSocket is closing", "compatibility_rejected");
      }
      // Host capability access and construction may reenter the handle. Reserve
      // this direction before either, without taking receive ownership.
      this.writableConverting = true;
      try {
        const native = this.prepared.native;
        const { Stream, signal } = native.writableSupport();
        if (this.closing || this.hostClosed || this.released || dependencies.isClosing(this.scopeKey)
            || !dependencies.isTracked(this.scopeKey)) {
          return fail("WebSocket owner is closing", "capability_denied");
        }
        let setupFailure: Failure | null = null;
        const stream = new Stream<BrowserWebSocketMessage>({
          start: controller => {
            this.writableController = controller;
            try {
              this.writableSignal = Reflect.apply(signal, controller, []);
              this.writableAbortListener = () => {
                // Native sink.abort waits for an in-flight write. Its controller
                // signal fires immediately, so interrupt our bounded waiter now.
                void this.retire("WebSocket writable stream aborted", "websocket_stream_abort");
              };
              Reflect.apply(native.add, this.writableSignal, ["abort", this.writableAbortListener]);
            } catch { setupFailure = fail("WebSocket writable cancellation setup failed"); }
          },
          write: async chunk => {
            const sent = await this.sendWhenReady(chunk, true);
            if (sent.outcome === "ok") return;
            // A failed native stream cannot be reused. Join the same socket's
            // cleanup before rejecting; a local send refusal is not retirement.
            // An explicit graceful close may have fenced this unsent write.
            // Preserve that already established outcome instead of escalating it.
            const retired = await (this.closing ? this.joinRetirement()
              : this.retire("WebSocket writable stream failed"));
            throw streamError(retired.outcome === "ok" ? sent : retired);
          },
          close: async () => {
            this.writableClosing = true;
            const terminal = await this.close();
            this.writableEnded = true;
            if (terminal.outcome !== "ok") throw streamError(terminal);
          },
          abort: async () => {
            const retired = await this.retire("WebSocket writable stream aborted", "websocket_stream_abort");
            this.writableEnded = true;
            if (retired.outcome !== "ok") throw streamError(retired);
            const terminal = await this.closed.promise;
            if (terminal.outcome === "err" || terminal.outcome === "panicked") throw streamError(terminal);
          },
        }, { highWaterMark: 1 });
        if (setupFailure || this.closing || this.hostClosed || this.released
            || dependencies.isClosing(this.scopeKey) || !dependencies.isTracked(this.scopeKey)) {
          return this.refuseWritableConversion(setupFailure ?? fail("WebSocket closed during writable conversion"));
        }
        this.writable = stream;
        return ok(stream);
      } catch {
        return this.refuseWritableConversion(fail("WebSocket writable conversion requires native cancellation support", "compatibility_rejected"));
      } finally { this.writableConverting = false; }
    }
    refuseWritableConversion(failure: Failure): Failure {
      try { this.writableController?.error(streamError(failure)); } catch { /* No stream was published. */ }
      this.writableController = null;
      const cleanup = this.clearWritableSignal();
      if (cleanup) this.stop(cleanup, "websocket_stream_setup");
      return cleanup ?? failure;
    }
    clearWritableSignal(): Failure | null {
      if (!this.writableAbortListener || !this.writableSignal) return null;
      try {
        Reflect.apply(this.prepared.native.remove, this.writableSignal, ["abort", this.writableAbortListener]);
        this.writableAbortListener = null; this.writableSignal = null;
        return null;
      } catch { return fail("WebSocket writable signal cleanup failed"); }
    }
    finishWritable(): void {
      if (!this.writableController || this.writableEnded || this.writableClosing) return;
      const failure = this.publicationFailure ?? (this.operation?.outcome !== "ok" ? this.operation : null)
        ?? (this.released ? fail("WebSocket closed before its writable stream", "compatibility_rejected") : null);
      if (failure) {
        this.writableEnded = true;
        this.writableController.error(streamError(failure));
      }
    }
    send(value: BrowserWebSocketMessage): Outcome<void> {
      if (this.writable || this.writableConverting) return fail("WebSocket send ownership was transferred", "compatibility_rejected");
      if (this.closing || this.hostClosed || this.released) return fail("WebSocket is closing", "compatibility_rejected");
      try {
        const native = this.prepared.native;
        if (Reflect.apply(native.state, this.socket, []) !== 1) return fail("WebSocket is not open", "compatibility_rejected");
        let bytes: number;
        if (typeof value === "string") bytes = textBytes(value, this.prepared.maxMessageBytes);
        else {
          if (Reflect.apply(TYPED_TAG, value, []) !== "Uint8Array") return fail("WebSocket send requires string or Uint8Array", "compatibility_rejected");
          bytes = Reflect.apply(TYPED_BYTES, value, []);
        }
        const buffered = Reflect.apply(native.buffered, this.socket, []);
        if (!Number.isSafeInteger(buffered) || buffered < 0 || bytes > this.prepared.maxMessageBytes
            || bytes > this.prepared.maxSendBufferedBytes - buffered) return fail("WebSocket send buffer limit exceeded", "capability_denied");
        if (this.closing || this.hostClosed || dependencies.isClosing(this.scopeKey)
            || Reflect.apply(native.state, this.socket, []) !== 1) return fail("WebSocket owner is closing", "capability_denied");
        Reflect.apply(native.send, this.socket, [value]); return ok(undefined);
      } catch { return fail("WebSocket send failed"); }
    }
    sendWhenReady(value: BrowserWebSocketMessage, nativeConsumer = false): Promise<Outcome<void>> {
      if (!nativeConsumer && (this.writable || this.writableConverting)) {
        return Promise.resolve(fail("WebSocket send ownership was transferred", "compatibility_rejected"));
      }
      if (this.pendingSend || this.sendTimer) return Promise.resolve(fail("WebSocket already has a pending send", "compatibility_rejected"));
      if (this.closing || this.hostClosed || this.released) return Promise.resolve(this.unsentOutcome());
      const receipt = deferred<Outcome<void>>();
      const entry: PendingSend = { value: null, bytes: 0, resolve: receipt.resolve };
      // Reserve before calling host accessors, which can reenter cancellation
      // or another send. Only the private bounded snapshot survives this call.
      this.pendingSend = entry;
      try {
        const state = Reflect.apply(this.prepared.native.state, this.socket, []);
        if (this.pendingSend !== entry) return receipt.promise;
        if (state !== 1) this.finishSend(entry, fail("WebSocket is not open", "compatibility_rejected"));
        else {
          if (typeof value === "string") entry.bytes = textBytes(value, this.prepared.maxMessageBytes);
          else {
            if (Reflect.apply(TYPED_TAG, value, []) !== "Uint8Array") throw new TypeError("unsupported send payload");
            entry.bytes = Reflect.apply(TYPED_BYTES, value, []);
          }
          if (entry.bytes > this.prepared.maxMessageBytes || entry.bytes > this.prepared.maxSendBufferedBytes) {
            this.finishSend(entry, fail("WebSocket send buffer limit exceeded", "capability_denied"));
          } else {
            if (typeof value === "string") entry.value = value;
            else {
              const snapshot = new Uint8Array(entry.bytes);
              // The intrinsic validates detached/out-of-bounds views and copies
              // their actual range, ignoring caller iterators and shadowed fields.
              Reflect.apply(TYPED_SET, snapshot, [value]); entry.value = snapshot;
            }
            this.pumpSend(entry);
          }
        }
      } catch { this.finishSend(entry, fail("WebSocket send payload is unsupported", "compatibility_rejected")); }
      return receipt.promise;
    }
    unsentOutcome(): Failure {
      return this.operation && this.operation.outcome !== "ok" ? this.operation
        : fail("WebSocket closed before the waiting message was sent", "compatibility_rejected");
    }
    finishSend(entry: PendingSend, outcome: Outcome<void>): void {
      if (this.pendingSend !== entry) return;
      this.pendingSend = null; entry.value = null;
      this.clearSendTimer(); entry.resolve(outcome);
    }
    stopSending(): void {
      if (this.pendingSend) this.finishSend(this.pendingSend, this.unsentOutcome());
      else this.clearSendTimer();
    }
    clearSendTimer(): Failure | null {
      const timer = this.sendTimer;
      if (!timer || !timer.armed || timer.clearing) return null;
      timer.clearing = true;
      try {
        timer.clear(timer.token);
        if (this.sendTimer === timer) this.sendTimer = null;
        return null;
      } catch { return fail("WebSocket send timer cleanup failed"); }
      finally { timer.clearing = false; }
    }
    pumpSend(entry: PendingSend): void {
      if (this.pendingSend !== entry) return;
      try {
        const native = this.prepared.native;
        const buffered = Reflect.apply(native.buffered, this.socket, []);
        const state = Reflect.apply(native.state, this.socket, []);
        const ownerClosing = dependencies.isClosing(this.scopeKey) || !dependencies.isTracked(this.scopeKey);
        if (this.pendingSend !== entry) return;
        if (this.closing || this.hostClosed || this.released || state !== 1 || ownerClosing) {
          this.finishSend(entry, this.unsentOutcome()); return;
        }
        if (!Number.isSafeInteger(buffered) || buffered < 0) {
          this.finishSend(entry, fail("WebSocket send buffering observation failed")); return;
        }
        if (entry.bytes <= this.prepared.maxSendBufferedBytes - buffered) {
          Reflect.apply(native.send, this.socket, [entry.value]);
          this.finishSend(entry, ok(undefined)); return;
        }
        try { entry.timers ??= native.sendTimers(); }
        catch { this.finishSend(entry, fail("WebSocket waiting send requires native timers", "compatibility_rejected")); return; }
        if (this.pendingSend !== entry) return;
        const timer: SendTimer = { token: undefined, armed: false, clearing: false, clear: entry.timers.clear };
        this.sendTimer = timer;
        let scheduling = true, firedInline = false;
        try {
          timer.token = entry.timers.schedule(() => {
            if (scheduling) { firedInline = true; return; }
            if (this.sendTimer !== timer) return;
            this.sendTimer = null;
            this.pumpSend(entry);
          });
          timer.armed = true; scheduling = false;
          if (firedInline) this.finishSend(entry, fail("WebSocket send timer did not defer polling", "compatibility_rejected"));
          // Cancellation may run inside timer installation before its token is
          // returned. Retire that token without retaining the cancelled payload.
          if (this.pendingSend !== entry) this.clearSendTimer();
        } catch {
          scheduling = false;
          if (this.sendTimer === timer) this.sendTimer = null;
          this.finishSend(entry, fail("WebSocket send timer scheduling failed"));
        }
      } catch { this.finishSend(entry, fail("WebSocket send failed")); }
    }
    close(options: BrowserWebSocketCloseOptions = {}): Promise<Outcome<void>> {
      return this.closeForRetirement(options).then(receipt => receipt.outcome === "ok" ? this.closed.promise : receipt);
    }
    closeForRetirement(options: BrowserWebSocketCloseOptions = {}): Promise<Outcome<void>> {
      try {
        const code = options.code ?? 1000, reason = options.reason ?? "";
        if (!Number.isInteger(code) || code !== 1000 && (code < 3000 || code > 4999)
            || typeof reason !== "string" || textBytes(reason, 123) > 123) return Promise.resolve(fail("invalid WebSocket close options", "compatibility_rejected"));
        if (!this.closing && !this.hostClosed) {
          this.closeCode = code; this.closeReason = reason; this.closing = true;
          this.operation = ok(undefined);
          this.opened.resolve(fail("WebSocket closed before opening"));
          this.stopSending();
        }
        return this.joinRetirement();
      } catch { return Promise.resolve(fail("invalid WebSocket close options", "compatibility_rejected")); }
    }
    cancel(reason = "WebSocket cancelled by caller"): Promise<Outcome<void>> {
      if (typeof reason !== "string") return Promise.resolve(fail("WebSocket cancellation reason must be a string", "compatibility_rejected"));
      this.clearQueue();
      if (this.released || this.publicationFailure) this.finishStream();
      return this.retire(reason).then(receipt => receipt.outcome === "ok" ? this.closed.promise : receipt);
    }
    retire(reason = "WebSocket retired by caller", kind = "websocket_cancel"): Promise<Outcome<void>> {
      if (typeof reason !== "string") return Promise.resolve(fail("WebSocket cancellation reason must be a string", "compatibility_rejected"));
      if (!this.hostClosed && (!this.closing || this.operation?.outcome === "ok")) this.stop(cancellation(kind, reason), kind);
      return this.joinRetirement();
    }
    joinRetirement(): Promise<Outcome<void>> {
      if (this.released) return Promise.resolve(ok(undefined));
      if (this.attempt) return this.attempt;
      const receipt = deferred<Outcome<void>>();
      this.attempt = receipt.promise;
      void (async () => {
        let issue: Failure | null = null;
        let attemptedCancel = false;
        const admitCancellation = (): void => {
          if (!this.needsCancel || this.cancelAccepted || this.ownerReleased || attemptedCancel) return;
          attemptedCancel = true;
          try {
            const admitted = checked(this.task.cancel(this.kind, this.reason));
            if (admitted.outcome === "ok") this.cancelAccepted = true;
            else issue ??= admitted;
          } catch { issue ??= fail("WebSocket cancellation admission failed"); }
        };
        try {
          await this.activated.promise;
          let observingClose = this.closeObserverReady;
          if (!this.hostClosed && !observingClose) {
            // Installation may have failed before OR after attaching. Reusing
            // the same listener is idempotent for EventTarget, and a positive
            // native CLOSED observation recovers an event already missed.
            try {
              if (Reflect.apply(this.prepared.native.state, this.socket, []) === 3) this.onClose();
              else {
                const listener = this.listeners.get("close");
                if (!listener) throw new TypeError("missing close observer");
                Reflect.apply(this.prepared.native.add, this.socket, ["close", listener]);
                this.closeObserverReady = observingClose = true;
              }
            } catch { issue = fail("WebSocket close observation failed"); }
          }
          admitCancellation();
          if (!this.hostClosed && !this.closeSent) {
            try { Reflect.apply(this.prepared.native.close, this.socket, [this.closeCode, this.closeReason]); this.closeSent = true; }
            catch { issue ??= fail("WebSocket native close failed"); receipt.resolve(issue); return; }
          }
          if (!this.hostClosed && !observingClose) {
            try { if (Reflect.apply(this.prepared.native.state, this.socket, []) === 3) this.onClose(); }
            catch { /* Retained ownership is reported below. */ }
            if (!this.hostClosed) {
              // Neither a close request nor a missing observer proves host
              // quiescence. An explicit retry can attach or observe CLOSED.
              receipt.resolve(issue ?? fail("WebSocket close observation is unavailable")); return;
            }
          }
          await this.nativeClosed.promise;
          // A caller/owner may cancel while a graceful handshake is pending.
          // Observe that strengthening before publishing Cancelled to the ABI.
          admitCancellation();
          issue ??= this.clearSendTimer();
          for (const [type, listener] of this.listeners) {
            try { Reflect.apply(this.prepared.native.remove, this.socket, [type, listener]); this.listeners.delete(type); }
            catch { issue ??= fail("WebSocket listener cleanup failed"); }
          }
          if (this.signalListener && this.prepared.native.signal) {
            try {
              Reflect.apply(this.prepared.native.remove, this.prepared.native.signal, ["abort", this.signalListener]);
              this.signalListener = null;
            } catch { issue ??= fail("WebSocket signal cleanup failed"); }
          }
          const writableCleanup = this.clearWritableSignal();
          issue ??= writableCleanup;
          const terminal = this.operation ?? ok(undefined);
          if (!issue && !this.ownerReleased) {
            const published = checked(this.task.join(terminal));
            if (!sameOutcome(terminal, published)) issue = published.outcome === "ok"
              ? fail("WebSocket terminal publication returned inconsistent success") : published;
          }
          if (issue) {
            this.publicationFailure ??= issue; this.clearQueue(); this.closed.resolve(issue); this.notify(); this.finishStream();
          } else {
            this.released = true; active.delete(this.task.key); adopted.delete(this.socket);
            this.releaseConnection?.();
            this.closed.resolve(terminal); this.notify(); this.finishStream();
          }
          receipt.resolve(issue ?? ok(undefined));
        } catch {
          const issue = fail("WebSocket retirement failed");
          if (this.hostClosed) { this.publicationFailure ??= issue; this.closed.resolve(issue); this.notify(); this.finishStream(); }
          receipt.resolve(issue);
        } finally { if (this.attempt === receipt.promise) this.attempt = null; }
      })();
      return receipt.promise;
    }
  }

  return {
    connect(scopeKey: string, spawn: () => Outcome<BrowserWebSocketTask>,
      options: BrowserWebSocketConnectOptions): Outcome<BrowserWebSocketHandle> {
      let prepared: Prepared, grant: BrowserWebSocketGrant;
      let request: { readonly url: string; readonly protocols: readonly string[] };
      try {
        if (!dependencies.isTracked(scopeKey) || dependencies.isClosing(scopeKey)) {
          return fail("WebSocket owner is unavailable", "capability_denied");
        }
        const found = dependencies.lookup?.(scopeKey);
        if (!found) return fail("WebSocket connection authority is unavailable", "capability_denied");
        grant = found;
        const checkedRequest = admitBrowserWebSocket(options, grant.authority);
        if (checkedRequest.outcome !== "ok") return checkedRequest;
        request = checkedRequest.value;
        prepared = prepare(dependencies.globalObject(), undefined, options, true);
        if (prepared.native.signal && Reflect.apply(prepared.native.aborted!, prepared.native.signal, [])) {
          return cancellation("websocket_signal", "WebSocket cancelled before connection admission");
        }
        if (!dependencies.isTracked(scopeKey) || dependencies.isClosing(scopeKey)) {
          return fail("WebSocket owner is closing", "capability_denied");
        }
      } catch { return fail("WebSocket connection requires valid native support, URL, protocols and options", "compatibility_rejected"); }
      const count = connectionCounts.get(grant.rootKey) ?? 0;
      if (count >= grant.authority.maxConcurrentConnections) {
        return fail("WebSocket runtime connection capacity is exhausted", "capability_denied", "transient");
      }
      // Reserve before ABI admission can reenter a sibling scope's connect.
      connectionCounts.set(grant.rootKey, count + 1);
      let reserved = true;
      const release = () => {
        if (!reserved) return;
        reserved = false;
        const remaining = (connectionCounts.get(grant.rootKey) ?? 1) - 1;
        if (remaining > 0) connectionCounts.set(grant.rootKey, remaining);
        else connectionCounts.delete(grant.rootKey);
      };
      let spawned: Outcome<BrowserWebSocketTask>;
      try { spawned = spawn(); }
      catch { release(); return fail("WebSocket task admission failed"); }
      if (spawned.outcome !== "ok") { release(); return spawned; }
      const pending: PendingConnection = { scopeKey, task: spawned.value, ready: deferred<void>(),
        ownerReleased: false, cancelAccepted: false };
      pendingConnections.set(spawned.value.key, pending);
      try {
        let terminal: Failure | undefined;
        const ownerReleased = !dependencies.isTracked(scopeKey);
        if (ownerReleased || dependencies.isClosing(scopeKey)) terminal = cancellation("scope_close", "WebSocket owner closed during admission");
        else if (prepared.native.signal && Reflect.apply(prepared.native.aborted!, prepared.native.signal, [])) {
          terminal = cancellation("websocket_signal", "WebSocket cancelled during admission");
        }
        if (terminal) {
          pending.refused = refuseConnection(scopeKey, spawned.value, terminal, release, ownerReleased);
          const receipt = retireRefused(pending.refused);
          return receipt.outcome === "ok" ? pending.refused.terminal : receipt;
        }
        // Native construction is the first network effect, after the real
        // owner task and its capacity/cleanup reservation already exist.
        let socket: WebSocket;
        try { socket = Reflect.construct(prepared.native.Constructor, [request.url, request.protocols]) as WebSocket; }
        catch {
          const failed = fail("WebSocket native construction failed");
          pending.refused = refuseConnection(scopeKey, spawned.value, failed, release,
            pending.ownerReleased || !dependencies.isTracked(scopeKey));
          const receipt = retireRefused(pending.refused);
          return receipt.outcome === "ok" ? pending.refused.terminal : receipt;
        }
        const operation = new Operation(scopeKey, spawned.value, socket, prepared, release);
        pending.operation = operation;
        adopted.add(socket);
        active.set(spawned.value.key, operation);
        operation.ownerReleased = pending.ownerReleased || !dependencies.isTracked(scopeKey);
        if (pending.cancellation) {
          operation.cancelAccepted = pending.cancelAccepted;
          operation.stop(cancellation(pending.cancellation.kind, pending.cancellation.reason), pending.cancellation.kind);
        }
        if (Object.getPrototypeOf(socket) !== prepared.native.prototype) {
          operation.stop(fail("WebSocket constructor returned a non-native socket"), "websocket_setup");
        }
        operation.activate();
        return ok(operation.handle());
      } catch {
        const failed = fail("WebSocket connection setup failed");
        if (pending.operation) {
          // A constructed socket must retain its real close obligation even
          // if a later provider/owner check fails during synchronous setup.
          pending.operation.stop(failed, "websocket_setup");
          pending.operation.activate();
          return ok(pending.operation.handle());
        }
        pending.refused = refuseConnection(scopeKey, spawned.value, failed, release,
          pending.ownerReleased || !dependencies.isTracked(scopeKey));
        const receipt = retireRefused(pending.refused);
        return receipt.outcome === "ok" ? pending.refused.terminal : receipt;
      } finally {
        pendingConnections.delete(spawned.value.key);
        pending.ready.resolve();
      }
    },
    adopt(scopeKey: string, spawn: () => Outcome<BrowserWebSocketTask>, socket: WebSocket,
      options: BrowserWebSocketOptions = {}): Outcome<BrowserWebSocketHandle> {
      let prepared: Prepared;
      try {
        if (!dependencies.isTracked(scopeKey) || dependencies.isClosing(scopeKey)) return fail("WebSocket owner is unavailable", "capability_denied");
        prepared = prepare(dependencies.globalObject(), socket, options);
        if (adopted.has(socket)) return fail("WebSocket already has an SDK owner", "compatibility_rejected");
        if (!dependencies.isTracked(scopeKey) || dependencies.isClosing(scopeKey)) return fail("WebSocket owner is closing", "capability_denied");
      } catch { return fail("WebSocket adoption requires a connecting/open native socket and valid options", "compatibility_rejected"); }
      // Reserve before task admission, which may reenter another adoption.
      adopted.add(socket);
      let spawned: Outcome<BrowserWebSocketTask>;
      try { spawned = spawn(); }
      catch { adopted.delete(socket); return fail("WebSocket task admission failed"); }
      if (spawned.outcome !== "ok") { adopted.delete(socket); return spawned; }
      const operation = new Operation(scopeKey, spawned.value, socket, prepared);
      active.set(spawned.value.key, operation);
      operation.activate();
      return ok(operation.handle());
    },
    cancelTask(taskKey: string, kind: string, reason = "WebSocket task cancelled"): void {
      const pending = pendingConnections.get(taskKey);
      if (pending) { pending.cancellation = { kind, reason }; pending.cancelAccepted = true; }
      const refused = refusedConnections.get(taskKey);
      if (refused) {
        refused.cancelAccepted = true;
        if (severity(refused.terminal) < 2) refused.terminal = cancellation(kind, reason);
        retireRefused(refused);
      }
      const operation = active.get(taskKey);
      if (!operation) return;
      operation.cancelAccepted = true;
      operation.stop(cancellation(kind, reason), kind);
    },
    async drainScopes(scopeKeys: Set<string>, kind: string): Promise<Outcome<void>> {
      const receipts = await Promise.all([
        ...[...pendingConnections.values()].filter(connection => scopeKeys.has(connection.scopeKey))
          .map(connection => retirePending(connection, kind)),
        ...[...refusedConnections.values()].filter(connection => scopeKeys.has(connection.scopeKey)
          && !pendingConnections.has(connection.task.key)).map(connection => retireRefused(connection)),
        ...[...active.values()].filter(operation => scopeKeys.has(operation.scopeKey)
          && !pendingConnections.has(operation.task.key)).map(operation => operation.retire("WebSocket owner is closing", kind)),
      ]);
      return receipts.find(receipt => receipt.outcome !== "ok") ?? ok(undefined);
    },
    closeScopes(scopeKeys: Set<string>, kind: string): void {
      for (const connection of pendingConnections.values()) {
        if (scopeKeys.has(connection.scopeKey)) {
          connection.ownerReleased = true;
          connection.cancellation = { kind, reason: "WebSocket owner was closed" };
        }
      }
      for (const connection of refusedConnections.values()) {
        if (scopeKeys.has(connection.scopeKey)) { connection.ownerReleased = true; retireRefused(connection); }
      }
      for (const operation of active.values()) {
        if (!scopeKeys.has(operation.scopeKey)) continue;
        operation.ownerReleased = true;
        operation.stop(cancellation(kind, "WebSocket owner was closed"), kind);
        void operation.joinRetirement();
      }
    },
  };
}
