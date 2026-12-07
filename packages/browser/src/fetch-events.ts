/** Structured response decoding for an already-authorized, scope-owned fetch. */
import type { Outcome } from "@asupersync/browser-core";
import { browserFetchFailedInTransport, type BrowserFetchOptions, type BrowserFetchResponse, type FetchStreamHandle } from "./fetch.js";
import type { BrowserOperationHandle } from "./index.js";
import { createFetchRecordStream, positiveLimit, recordError, recordException, recordFailure, requireMediaType,
  type FetchRecordStream } from "./fetch-records.js";
export type { FetchRecordStream } from "./fetch-records.js";

export const SERVER_SENT_EVENT_LIMITS = Object.freeze({
  maxLineBytes: 65_536,
  maxEventChars: 1_048_576,
  maxConfiguredLineBytes: 1_048_576,
  maxConfiguredEventChars: 16_777_216,
});

export interface ServerSentEvent {
  readonly type: string;
  readonly data: string;
  readonly lastEventId: string;
}

export interface ServerSentEventOptions {
  /** Previously committed cursor for this response. Does not set request headers. */
  initialLastEventId?: string;
  /** Raw UTF-8 bytes in a line, excluding its delimiter. */
  maxLineBytes?: number;
  /** Decoded UTF-16 code units in accumulated data, including appended LFs. */
  maxEventChars?: number;
}

export interface ServerSentEventStream extends FetchRecordStream<ServerSentEvent> {
  /** Last ID committed by a blank-line dispatch boundary, including ID-only blocks. */
  readonly lastEventId: string;
  /** Last valid retry field. Decimal text avoids truncating unbounded integers. */
  readonly retry: string | null;
}

export const SERVER_SENT_EVENT_RECONNECT_LIMITS = Object.freeze({
  maxAttempts: 64,
  retryDelayMs: 1_000,
  minRetryDelayMs: 0,
  maxRetryDelayMs: 30_000,
  maxConfiguredRetryDelayMs: 300_000,
});

/** A real region supplies both authorities; the supervisor belongs to that region. */
export interface ServerSentEventScope {
  fetch(options: BrowserFetchOptions): Outcome<FetchStreamHandle>;
  runTask<T>(work: (signal: AbortSignal) => T | PromiseLike<T>): Outcome<BrowserOperationHandle<T>>;
}

export interface ServerSentEventRequestContext {
  /** One-based request attempt, including the initial connection. */
  readonly attempt: number;
  /** Last committed dispatch cursor; an empty string also represents an ID reset. */
  readonly lastEventId: string;
  /** The session's owned cancellation signal. Always attached to the next fetch. */
  readonly signal: AbortSignal;
}

export interface ReconnectingServerSentEventOptions extends ServerSentEventOptions {
  /** Required finite request budget, including the initial request: 1..64. */
  maxAttempts: number;
  /** Initial delay between connections, before a valid SSE retry field. Default 1000. */
  retryDelayMs?: number;
  /** Clamp server retry fields to at least this many milliseconds. Default 0. */
  minRetryDelayMs?: number;
  /** Clamp server retry fields to at most this many milliseconds. Default 30000. */
  maxRetryDelayMs?: number;
  /**
   * Opt into retrying host fetch/response-reader failures from an unwrapped SDK
   * fetch handle after successful retirement. Default false. Local limits,
   * protocol/parsing failures, admission refusal and cancellation stay terminal.
   * The fresh-request factory and finite maxAttempts budget still apply.
   */
  reconnectOnTransportError?: boolean;
}

export interface ReconnectingServerSentEventStream extends ServerSentEventStream {
  /** Number of factory invocations, including an attempt whose admission was refused. */
  readonly attempts: number;
}

type ReconnectFailure = Exclude<Outcome<never>, { outcome: "ok" }>;
const reconnectSeverity = (outcome: ReconnectFailure): number => outcome.outcome === "panicked" ? 3
  : outcome.outcome === "cancelled" ? 2 : 1;
const reconnectOk = <T>(value: T): Outcome<T> => Object.freeze({ outcome: "ok", value });
const reconnectFailure = (message: string): ReconnectFailure => recordFailure(message, "compatibility_rejected");
function sameReconnectError(left: Outcome<unknown> | undefined, right: Outcome<unknown>): boolean {
  return left?.outcome === "err" && right.outcome === "err"
    && left.failure.code === right.failure.code
    && left.failure.recoverability === right.failure.recoverability
    && left.failure.message === right.failure.message;
}
const reconnectCancelled = (): ReconnectFailure => Object.freeze({ outcome: "cancelled", cancellation: Object.freeze({
  kind: "server_sent_event_cancel", phase: "completed", origin_region: "browser-server-sent-events",
  origin_task: null, timestamp_nanos: 0, message: "Server-sent event session cancelled.", truncated: false,
}) });
const EVENT_STREAM = typeof ReadableStream === "undefined" ? undefined : ReadableStream;
const EVENT_GET_READER = EVENT_STREAM?.prototype.getReader;
const EVENT_READER = typeof ReadableStreamDefaultReader === "undefined" ? undefined : ReadableStreamDefaultReader;
const EVENT_READ = EVENT_READER?.prototype.read;
const EVENT_RELEASE = EVENT_READER?.prototype.releaseLock;
const EVENT_SIGNAL = typeof AbortSignal === "undefined" ? undefined : AbortSignal;
const EVENT_ANY_SIGNAL = EVENT_SIGNAL?.any;
const EVENT_ABORTED = EVENT_SIGNAL && Object.getOwnPropertyDescriptor(EVENT_SIGNAL.prototype, "aborted")?.get;
const EVENT_TARGET = typeof EventTarget === "undefined" ? undefined : EventTarget;
const EVENT_ADD_LISTENER = EVENT_TARGET?.prototype.addEventListener;
const EVENT_REMOVE_LISTENER = EVENT_TARGET?.prototype.removeEventListener;
const EVENT_SCHEDULE = typeof setTimeout === "function" ? setTimeout : undefined;
const EVENT_UNSCHEDULE = typeof clearTimeout === "function" ? clearTimeout : undefined;

function reconnectChecked<T>(value: unknown): Outcome<T> {
  try {
    if (value && typeof value === "object") {
      const result = value as Outcome<T>;
      if (result.outcome === "ok") return reconnectOk(result.value);
      if (result.outcome === "panicked" && typeof result.message === "string") {
        return Object.freeze({ outcome: "panicked", message: result.message });
      }
      if (result.outcome === "err") {
        const { code, recoverability, message } = result.failure;
        if (["capability_denied", "invalid_handle", "decode_failure", "compatibility_rejected", "internal_failure"].includes(code)
            && ["transient", "permanent", "unknown"].includes(recoverability) && typeof message === "string") {
          return Object.freeze({ outcome: "err", failure: Object.freeze({ code, recoverability, message }) });
        }
      }
      if (result.outcome === "cancelled") {
        const { kind, phase, origin_region, origin_task, timestamp_nanos, message, truncated } = result.cancellation;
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
  } catch { /* Provider envelopes must not execute exception presentation hooks. */ }
  return reconnectFailure("invalid server-sent event ownership outcome");
}

function reconnectUnit(value: unknown): Outcome<void> {
  const receipt = reconnectChecked<void>(value);
  return receipt.outcome === "ok" && receipt.value !== undefined
    ? reconnectFailure("invalid server-sent event retirement receipt") : receipt;
}

function reconnectThenable(value: unknown): boolean {
  return value !== null && (typeof value === "object" || typeof value === "function")
    && typeof (value as { then?: unknown }).then === "function";
}

function validateEventCursor(initialLastEventId: string, maxLineBytes: number): void {
  if (typeof initialLastEventId !== "string" || initialLastEventId.length > maxLineBytes) {
    throw recordError(recordFailure("invalid initialLastEventId", "compatibility_rejected"));
  }
  let cursorBytes = 0;
  for (const character of initialLastEventId) {
    const scalar = character.codePointAt(0)!;
    if (scalar === 0 || scalar === 10 || scalar === 13 || (scalar >= 0xd800 && scalar <= 0xdfff)) {
      throw recordError(recordFailure("invalid initialLastEventId", "compatibility_rejected"));
    }
    cursorBytes += scalar <= 0x7f ? 1 : scalar <= 0x7ff ? 2 : scalar <= 0xffff ? 3 : 4;
    if (cursorBytes > maxLineBytes) {
      throw recordError(recordFailure("initialLastEventId exceeds maxLineBytes", "compatibility_rejected"));
    }
  }
}

/**
 * Reconnect a pull-driven SSE session within an existing region's authority.
 *
 * One runTask owns the whole session, including idle demand and retry waits.
 * Each attempt asks a synchronous factory for fresh options and passes them to
 * scope.fetch. No URL, credentials, header or request body is replayed for the
 * caller. The factory must explicitly set any permitted Last-Event-ID header.
 * Its optional signal is combined with the supervisor's signal, never replaced.
 *
 * Clean EOF reconnects after successful parser and independent fetch retire()
 * receipts. reconnectOnTransportError additionally permits SDK-observed host
 * fetch/reader failures, after the failed attempt has fully retired. Parser or
 * protocol failures, local limits, admission refusals, cancellation and failed
 * retirement are terminal. A provider's transient classification cannot grant
 * retry permission. HTTP204 ends successfully. Exhausting maxAttempts is an
 * error, not silent successful completion.
 * This is not an exactly-once delivery or replay protocol.
 *
 * There is no event prefetch: first connection, reads, delay and reconnection
 * require consumer demand. closed joins the supervisor's publication as well as
 * each fetch cleanup. cancel also works with a locked reader; repeated calls
 * can retry a refused supervisor retirement while closed preserves its first
 * terminal result. A nonsettling host cannot be forcibly drained.
 * Independent failures retain panicked > cancelled > err severity, preserving
 * the first cause at equal severity. Expected shutdown cancellation cannot
 * replace a failed cleanup or erase a stronger source/supervisor failure.
 */
export function reconnectingServerSentEvents(
  scope: ServerSentEventScope,
  requestFactory: (context: ServerSentEventRequestContext) => BrowserFetchOptions,
  options: ReconnectingServerSentEventOptions,
): Outcome<ReconnectingServerSentEventStream> {
  try {
    if (!EVENT_STREAM || !EVENT_GET_READER || !EVENT_READ || !EVENT_RELEASE || !EVENT_ANY_SIGNAL || !EVENT_ABORTED
        || !EVENT_ADD_LISTENER || !EVENT_REMOVE_LISTENER || !EVENT_SCHEDULE || !EVENT_UNSCHEDULE) {
      return reconnectFailure("reconnecting server-sent events require native Streams, AbortSignal.any and timers");
    }
    const fetchMethod = scope.fetch, runTask = scope.runTask;
    if (typeof fetchMethod !== "function" || typeof runTask !== "function" || typeof requestFactory !== "function") {
      return reconnectFailure("reconnecting server-sent events require a fetch scope, runTask and request factory");
    }
    const maxAttempts = positiveLimit(options.maxAttempts, SERVER_SENT_EVENT_RECONNECT_LIMITS.maxAttempts, "maxAttempts");
    const { reconnectOnTransportError = false } = options;
    if (typeof reconnectOnTransportError !== "boolean") {
      return reconnectFailure("reconnectOnTransportError must be a boolean");
    }
    const maxLineBytes = positiveLimit(options.maxLineBytes ?? SERVER_SENT_EVENT_LIMITS.maxLineBytes,
      SERVER_SENT_EVENT_LIMITS.maxConfiguredLineBytes, "maxLineBytes");
    const maxEventChars = positiveLimit(options.maxEventChars ?? SERVER_SENT_EVENT_LIMITS.maxEventChars,
      SERVER_SENT_EVENT_LIMITS.maxConfiguredEventChars, "maxEventChars");
    const { initialLastEventId = "" } = options;
    validateEventCursor(initialLastEventId, maxLineBytes);
    const delayOption = (value: number, name: string) => {
      if (!Number.isSafeInteger(value) || value < 0 || value > SERVER_SENT_EVENT_RECONNECT_LIMITS.maxConfiguredRetryDelayMs) {
        throw recordError(reconnectFailure(`${name} must be an integer between 0 and 300000`));
      }
      return value;
    };
    const retryDelayMs = delayOption(options.retryDelayMs ?? SERVER_SENT_EVENT_RECONNECT_LIMITS.retryDelayMs, "retryDelayMs");
    const minRetryDelayMs = delayOption(options.minRetryDelayMs ?? SERVER_SENT_EVENT_RECONNECT_LIMITS.minRetryDelayMs, "minRetryDelayMs");
    const maxRetryDelayMs = delayOption(options.maxRetryDelayMs ?? SERVER_SENT_EVENT_RECONNECT_LIMITS.maxRetryDelayMs, "maxRetryDelayMs");
    if (minRetryDelayMs > maxRetryDelayMs || retryDelayMs < minRetryDelayMs || retryDelayMs > maxRetryDelayMs) {
      return reconnectFailure("retryDelayMs must be within minRetryDelayMs and maxRetryDelayMs");
    }

    type Attempt = {
      source: FetchStreamHandle;
      terminal: Promise<Outcome<void>>;
      retire: (() => Promise<Outcome<void>>) | undefined;
      cancel: FetchStreamHandle["cancel"] | undefined;
      response: (() => Promise<Outcome<BrowserFetchResponse>>) | undefined;
      convert: FetchStreamHandle["toReadableStream"] | undefined;
      invalid: boolean;
      parser?: ServerSentEventStream;
      reader?: ReadableStreamDefaultReader<ServerSentEvent>;
      parserTerminal?: Outcome<void>;
      parserFailure?: { localFailure: boolean };
      protocolAccepted?: boolean;
      retryTransport?: boolean;
      cleanup?: Promise<Outcome<void>>;
    };
    let current: Attempt | undefined;
    let attempts = 0, lastEventId = initialLastEventId;
    let retry: string | null = null;
    let stopped = false, finished = false, consumerCancelled = false;
    let demand = false;
    let wake: (() => void) | undefined, resolvePull: (() => void) | undefined;
    let controller!: ReadableStreamDefaultController<ServerSentEvent>;
    let resolveClosed!: (value: Outcome<void>) => void;
    const closed = new Promise<Outcome<void>>(resolve => { resolveClosed = resolve; });
    let timer: { handle?: ReturnType<typeof setTimeout>; resume(): void } | undefined;
    let observedFailure: ReconnectFailure | undefined;
    const sessionCancellation = reconnectCancelled();
    let bodyOutcome: Outcome<void> | undefined;
    let ownerCancel: BrowserOperationHandle<Outcome<void>>["cancel"] | undefined;
    let owner: BrowserOperationHandle<Outcome<void>> | undefined;
    let cancellation: Promise<Outcome<void>> | undefined;
    let admitted = false;
    let releaseAdmission!: () => void;
    const admissionReady = new Promise<void>(resolve => { releaseAdmission = resolve; });

    function rememberFailure(outcome: Outcome<unknown>) {
      if (outcome.outcome !== "ok" && (!observedFailure
          || reconnectSeverity(outcome) > reconnectSeverity(observedFailure))) observedFailure = outcome;
    }
    function notify() { const resume = wake; wake = undefined; resume?.(); }
    function clearTimer() {
      const waiting = timer;
      timer = undefined;
      if (!waiting) return;
      try { if (waiting.handle !== undefined) Reflect.apply(EVENT_UNSCHEDULE!, globalThis, [waiting.handle]); }
      catch { rememberFailure(reconnectFailure("server-sent event retry timer cleanup failed")); }
      finally { waiting.resume(); }
    }
    function rememberParser(attempt: Attempt) {
      if (!attempt.parser) return;
      lastEventId = attempt.parser.lastEventId;
      if (attempt.parser.retry !== null) retry = attempt.parser.retry;
    }
    function cleanup(attempt: Attempt, connectionOutcome?: Outcome<void>): Promise<Outcome<void>> {
      return attempt.cleanup ??= Promise.resolve().then(async () => {
        // Initiate both independently: either provider can need the other path
        // to start before a pending read or its cleanup can settle.
        const retiring = attempt.retire ? attempt.retire() : Promise.resolve(reconnectFailure("reconnecting SSE requires fetch retire()"));
        const cancelling = Promise.resolve().then(() => attempt.parser
          ? attempt.parser.cancel("server-sent event connection retired")
          : attempt.retire ? reconnectOk(undefined)
          : attempt.cancel ? Reflect.apply(attempt.cancel, attempt.source, ["server-sent event connection retired"])
          : reconnectFailure("invalid server-sent event fetch cancellation"));
        const [retirement, cancellationResult, terminal] = await Promise.all([
          retiring.catch(() => reconnectFailure("server-sent event fetch retirement rejected")),
          cancelling.then(value => ({ rejected: false, outcome: reconnectUnit(value) }),
            () => ({ rejected: true, outcome: reconnectFailure("server-sent event parser cancellation rejected") })),
          attempt.terminal,
        ]);
        rememberParser(attempt);
        if (attempt.reader) {
          try { Reflect.apply(EVENT_RELEASE!, attempt.reader, []); } catch { /* Already released. */ }
        }
        const outcome = retirement.outcome !== "ok" ? retirement
          : cancellationResult.rejected ? cancellationResult.outcome : reconnectOk(undefined);
        const retryTransport = reconnectOnTransportError && !stopped && outcome.outcome === "ok"
          && (!attempt.parser || attempt.protocolAccepted === true)
          && !attempt.parserFailure?.localFailure
          && browserFetchFailedInTransport(attempt.source)
          && sameReconnectError(connectionOutcome, terminal)
          && (cancellationResult.outcome.outcome === "ok"
            || sameReconnectError(cancellationResult.outcome, terminal));
        attempt.retryTransport = retryTransport;
        if (connectionOutcome && !retryTransport) rememberFailure(connectionOutcome);
        rememberFailure(outcome);
        // Expected cancellation is merely an acknowledgement of this cleanup.
        // Failed publication/parsing remains authoritative even if it arrives
        // after stop, or a weaker retirement receipt settles first.
        if (!retryTransport && (cancellationResult.outcome.outcome === "err" || cancellationResult.outcome.outcome === "panicked")) {
          rememberFailure(cancellationResult.outcome);
        }
        if (!retryTransport && (terminal.outcome === "err" || terminal.outcome === "panicked")) rememberFailure(terminal);
        return outcome;
      });
    }
    function stop() {
      if (finished) return;
      stopped = true;
      clearTimer();
      notify();
      if (current) void cleanup(current);
    }
    function adopt(source: FetchStreamHandle): Attempt {
      const attempt: Attempt = { source, terminal: Promise.resolve(reconnectFailure("invalid fetch terminal")),
        retire: undefined, cancel: undefined, response: undefined, convert: undefined, invalid: false };
      current = attempt;
      // Inspect cleanup capabilities independently. One hostile getter must
      // not prevent an available cancellation/retirement path being retained.
      try {
        const retireMethod = source.retire;
        if (typeof retireMethod === "function") {
          let receipt: Promise<Outcome<void>> | undefined;
          attempt.retire = () => receipt ??= Promise.resolve().then(() => Reflect.apply(retireMethod, source,
            ["server-sent event connection retired"])).then(reconnectUnit,
            () => reconnectFailure("server-sent event fetch retirement rejected"));
        }
      } catch { attempt.invalid = true; }
      try { const method = source.cancel; if (typeof method === "function") attempt.cancel = method; }
      catch { attempt.invalid = true; }
      try {
        attempt.terminal = Promise.resolve(source.closed).then(reconnectUnit,
          () => reconnectFailure("server-sent event fetch terminal rejected"));
      } catch { attempt.invalid = true; }
      try {
        const response = source.response;
        if (typeof response === "function") {
          let headers: Promise<Outcome<BrowserFetchResponse>> | undefined;
          attempt.response = () => headers ??= Promise.resolve().then(() => Reflect.apply(response, source, []))
            .then(value => reconnectChecked<BrowserFetchResponse>(value), () => reconnectFailure("server-sent event response rejected"));
        }
      } catch { attempt.invalid = true; }
      try { const method = source.toReadableStream; if (typeof method === "function") attempt.convert = method; }
      catch { attempt.invalid = true; }
      return attempt;
    }
    function nextDelay(): number {
      if (retry === null) return retryDelayMs;
      // Compare bounded decimal text before numeric conversion. A million-digit
      // retry must clamp, not overflow to Infinity or wrap the host timer.
      let start = 0;
      while (start < retry.length - 1 && retry.charCodeAt(start) === 48) start += 1;
      const digits = retry.slice(start), maximum = String(maxRetryDelayMs);
      if (digits.length > maximum.length || digits.length === maximum.length && digits > maximum) return maxRetryDelayMs;
      return Math.max(minRetryDelayMs, Number(digits));
    }
    function delay(): Promise<void> {
      return new Promise<void>((resolve, reject) => {
        const waiting = { handle: undefined as ReturnType<typeof setTimeout> | undefined, resume: resolve };
        timer = waiting;
        try {
          const handle = Reflect.apply(EVENT_SCHEDULE!, globalThis, [() => {
            if (timer !== waiting) return;
            timer = undefined;
            resolve();
          }, nextDelay()]) as ReturnType<typeof setTimeout>;
          if (timer === waiting) waiting.handle = handle;
          else Reflect.apply(EVENT_UNSCHEDULE!, globalThis, [handle]);
        } catch { timer = undefined; reject(recordError(reconnectFailure("server-sent event retry scheduling failed"))); }
      });
    }
    async function awaitDemand(attempt?: Attempt): Promise<void> {
      while (!stopped && !demand && !attempt?.parserTerminal) await new Promise<void>(resolve => { wake = resolve; });
    }
    async function run(signal: AbortSignal): Promise<Outcome<void>> {
      let observedSignal: AbortSignal | undefined;
      const onAbort = () => {
        // The request factory can observe this signal and dispatch events.
        // Only its native aborted state proves supervisor cancellation.
        if (observedSignal && Reflect.apply(EVENT_ABORTED!, observedSignal, [])) stop();
      };
      let outcome: Outcome<void> = reconnectOk(undefined);
      try {
        observedSignal = Reflect.apply(EVENT_ANY_SIGNAL!, EVENT_SIGNAL, [[signal]]) as AbortSignal;
        Reflect.apply(EVENT_ADD_LISTENER!, observedSignal, ["abort", onAbort]);
        if (Reflect.apply(EVENT_ABORTED!, observedSignal, [])) stop();
        await admissionReady;
        if (!admitted) { outcome = reconnectFailure("server-sent event supervisor admission refused"); return outcome; }
        let reconnect = false;
        for (;;) {
          await awaitDemand();
          if (stopped) { outcome = sessionCancellation; break; }
          if (reconnect) {
            await delay();
            if (stopped) { outcome = sessionCancellation; break; }
          }
          attempts += 1;
          const supplied = requestFactory(Object.freeze({ attempt: attempts, lastEventId, signal: observedSignal }));
          if (reconnectThenable(supplied)) {
            void Promise.resolve(supplied).catch(() => {});
            outcome = reconnectFailure("server-sent event request factory must return options synchronously"); break;
          }
          if (!supplied || typeof supplied !== "object") { outcome = reconnectFailure("invalid server-sent event request options"); break; }
          const { url, method, credentials, headers, body, maxUploadBytes, maxResponseBytes, timeoutMs, signal: callerSignal } = supplied;
          const requestSignal = callerSignal == null ? observedSignal
            : Reflect.apply(EVENT_ANY_SIGNAL!, EVENT_SIGNAL, [[observedSignal, callerSignal]]) as AbortSignal;
          if (stopped) { outcome = sessionCancellation; break; }
          const raw = Reflect.apply(fetchMethod, scope, [{ url, method, credentials, headers, body,
            maxUploadBytes, maxResponseBytes, timeoutMs, signal: requestSignal }]);
          const asynchronous = reconnectThenable(raw);
          const started = reconnectChecked<FetchStreamHandle>(asynchronous ? await raw : raw);
          if (started.outcome !== "ok") { outcome = started; break; }
          const lateHandle = reconnectThenable(started.value);
          const attempt = adopt(lateHandle ? await started.value : started.value);
          if (asynchronous || lateHandle) { outcome = reconnectFailure("server-sent event fetch admission must be synchronous"); break; }
          if (attempt.invalid || !attempt.retire || !attempt.response || !attempt.convert || !attempt.cancel) {
            outcome = reconnectFailure("reconnecting SSE requires a fetch handle with independent retire()"); break;
          }
          if (stopped) { outcome = sessionCancellation; break; }
          let connectionOutcome: Outcome<void>;
          const response = await attempt.response();
          if (stopped) { outcome = sessionCancellation; break; }
          if (response.outcome !== "ok") connectionOutcome = response;
          else if (response.value.status === 204) {
            // HTTP204 explicitly tells an event client to stop reconnecting.
            const retired = await cleanup(attempt), terminal = await attempt.terminal;
            outcome = retired.outcome !== "ok" ? retired
              : terminal.outcome === "err" || terminal.outcome === "panicked" ? terminal : reconnectOk(undefined);
            current = undefined; break;
          } else {
            if (reconnectOnTransportError) {
              // Validate independently for retry eligibility: an idle source
              // error can settle the parser before its async header check.
              try { requireMediaType(response.value, ["text/event-stream"]); attempt.protocolAccepted = true; }
              catch { /* The normal decoder retains its existing terminal policy. */ }
            }
            attempt.parserFailure = { localFailure: false };
            const decoded = decodeServerSentEvents({
              closed: attempt.terminal, response: attempt.response,
              toReadableStream: () => Reflect.apply(attempt.convert!, attempt.source, []),
              read: () => attempt.source.read(), cancel: reason => Reflect.apply(attempt.cancel!, attempt.source, [reason]),
              retire: attempt.retire,
            }, { initialLastEventId: lastEventId, maxLineBytes, maxEventChars }, true, attempt.parserFailure);
            if (decoded.outcome !== "ok") { outcome = decoded; break; }
            attempt.parser = decoded.value;
            attempt.reader = Reflect.apply(EVENT_GET_READER!, decoded.value.readable, []) as ReadableStreamDefaultReader<ServerSentEvent>;
            void decoded.value.closed.then(terminal => { attempt.parserTerminal = terminal; notify(); });
            for (;;) {
              await awaitDemand(attempt);
              if (stopped || attempt.parserTerminal) break;
              try {
                const next = await Reflect.apply(EVENT_READ!, attempt.reader, []) as ReadableStreamReadResult<ServerSentEvent>;
                rememberParser(attempt);
                if (stopped || next.done) break;
                controller.enqueue(next.value);
                demand = false;
                const complete = resolvePull; resolvePull = undefined; complete?.();
              } catch { break; /* The owned parser receipt, not exception.cause, is authoritative. */ }
            }
            if (stopped) { outcome = sessionCancellation; break; }
            connectionOutcome = await decoded.value.closed;
          }
          if (!reconnectOnTransportError) rememberFailure(connectionOutcome);
          const retired = await cleanup(attempt, connectionOutcome), terminal = await attempt.terminal;
          if (!attempt.retryTransport) rememberFailure(connectionOutcome);
          current = undefined;
          if (stopped) { outcome = sessionCancellation; break; }
          if (retired.outcome !== "ok") { outcome = retired; break; }
          if (connectionOutcome.outcome !== "ok" && !attempt.retryTransport) { outcome = connectionOutcome; break; }
          if (terminal.outcome !== "ok" && !attempt.retryTransport) { outcome = terminal; break; }
          if (attempts >= maxAttempts) {
            outcome = Object.freeze({ outcome: "err", failure: Object.freeze({
              code: "internal_failure", recoverability: "permanent", message: `Server-sent event maxAttempts exhausted after ${attempts} attempts.`,
            }) });
            break;
          }
          reconnect = true;
        }
      } catch (error) {
        outcome = recordException(error, "server-sent event request factory or provider failed");
      } finally {
        if (outcome !== sessionCancellation) rememberFailure(outcome);
        clearTimer();
        if (current) await cleanup(current);
        current = undefined;
        if (observedSignal) {
          try { Reflect.apply(EVENT_REMOVE_LISTENER!, observedSignal, ["abort", onAbort]); }
          catch { rememberFailure(reconnectFailure("server-sent event abort observer cleanup failed")); }
        }
        if (observedFailure) outcome = observedFailure;
        bodyOutcome = outcome;
      }
      return outcome;
    }
    function cancel(reason = "server-sent event session cancelled by caller"): Promise<Outcome<void>> {
      if (typeof reason !== "string") return Promise.resolve(reconnectFailure("server-sent event cancellation reason must be a string"));
      stop();
      // The operation retains its real owner after a refused publication. Keep
      // cancel callable after closed so callers can retry that retirement.
      const attempt = cancellation ??= Promise.resolve().then(() => Reflect.apply(ownerCancel!, owner, [])).then(reconnectUnit,
        () => reconnectFailure("server-sent event supervisor cancellation rejected"));
      void attempt.then(receipt => { if (receipt.outcome !== "ok") cancellation = undefined; });
      return attempt.then(async receipt => receipt.outcome !== "ok" ? receipt : closed);
    }
    const readable = new EVENT_STREAM<ServerSentEvent>({
      start(value) { controller = value; },
      pull() {
        if (finished) return;
        demand = true;
        const pending = new Promise<void>(resolve => { resolvePull = resolve; });
        notify();
        return pending;
      },
      async cancel(reason) {
        consumerCancelled = true;
        const result = await cancel(typeof reason === "string" ? reason : undefined);
        if (result.outcome !== "ok" && result.outcome !== "cancelled") throw recordError(result);
      },
    }, { highWaterMark: 0 });
    let completed: Promise<Outcome<Outcome<void>>>;
    try {
      const rawOwner = Reflect.apply(runTask, scope, [run]);
      if (reconnectThenable(rawOwner)) {
        stop(); releaseAdmission();
        void Promise.resolve(rawOwner).then(async value => {
          const result = reconnectChecked<BrowserOperationHandle<Outcome<void>>>(value);
          if (result.outcome === "ok") await result.value.cancel();
        }).catch(() => {});
        return reconnectFailure("server-sent event supervisor admission must be synchronous");
      }
      const startedOwner = reconnectChecked<BrowserOperationHandle<Outcome<void>>>(rawOwner);
      if (startedOwner.outcome !== "ok") { stop(); releaseAdmission(); return startedOwner; }
      owner = startedOwner.value;
      ownerCancel = owner.cancel;
      completed = owner.completed;
      if (typeof ownerCancel !== "function" || !reconnectThenable(completed)) {
        throw recordError(reconnectFailure("invalid server-sent event supervisor handle"));
      }
    } catch (error) {
      // A real runTask can already own the callback even when a wrapper's
      // handle getter throws. Release its admission wait before any cleanup.
      stop(); releaseAdmission();
      if (typeof ownerCancel === "function") void Promise.resolve().then(() => Reflect.apply(ownerCancel!, owner, [])).catch(() => {});
      return recordException(error, "invalid server-sent event supervisor handle");
    }
    admitted = true; releaseAdmission();
    void Promise.resolve(completed).then(value => reconnectChecked<Outcome<void>>(value),
      () => reconnectFailure("server-sent event supervisor completion rejected")).then(async terminal => {
      let result = terminal.outcome === "ok" ? reconnectUnit(terminal.value) : terminal;
      const expectedCancellation = stopped && result.outcome === "cancelled";
      const premature = bodyOutcome === undefined;
      if (premature) {
        // A provider's completion thenable can reject after the synchronous
        // admission check, or settle before the real callback. Do not leave
        // that callback parked on demand after reporting a terminal receipt.
        stop();
        if (terminal.outcome === "ok") result = reconnectFailure("server-sent event supervisor completed before its callback");
        cancellation ??= Promise.resolve().then(() => Reflect.apply(ownerCancel!, owner, [])).then(reconnectUnit,
          () => reconnectFailure("server-sent event supervisor cancellation rejected"));
      }
      if (!expectedCancellation) rememberFailure(result);
      if (bodyOutcome && bodyOutcome !== sessionCancellation) rememberFailure(bodyOutcome);
      const cancelling = cancellation;
      if (cancelling) rememberFailure(await cancelling);
      finished = true;
      clearTimer(); notify();
      if (observedFailure) result = observedFailure;
      if (!consumerCancelled) {
        if (result.outcome === "ok") controller.close();
        else controller.error(recordError(result));
      }
      const complete = resolvePull; resolvePull = undefined; complete?.();
      resolveClosed(result);
    });
    return reconnectOk(Object.freeze({ readable, closed, cancel,
      get lastEventId() { if (current) rememberParser(current); return lastEventId; },
      get retry() { if (current) rememberParser(current); return retry; },
      get attempts() { return attempts; },
    }));
  } catch (error) { return recordException(error, "invalid reconnecting server-sent event options or scope"); }
}

/**
 * Transfer an owned fetch body into pull-driven Server-Sent Events.
 *
 * HTTP 200 and text/event-stream are required. Follows WHATWG SSE wire parsing:
 * UTF-8 replacement, one leading BOM, CR/LF/CRLF, data folding, default event
 * types, persistent/resettable IDs, ignored NUL IDs, and digit-only retry.
 * Incomplete events are discarded at EOF, never dispatched speculatively.
 * https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
 *
 * This is NOT a browser EventSource: no ambient connection, automatic retry,
 * redirect, Last-Event-ID header, event callback or task-ABI owner is created.
 * GET/POST, credentials, request headers, deadlines, signals, total response
 * bytes and scope closure stay governed by the original fetch. A caller may
 * explicitly use lastEventId/retry for a separately authorized next request and
 * pass that cursor as initialLastEventId when decoding the resumed response.
 *
 * At most one fetch chunk, one bounded line and one bounded event are retained.
 * There is no parsed-event backlog or read-ahead after producing one event.
 * Ready input yields to the host after bounded scanning/line work, including
 * comments and empty chunks, so it cannot indefinitely starve host cancellation.
 * One zero-delay timer is owned only while yielding, and cleared on stop.
 * This requires native setTimeout/clearTimeout; minimal timer-free embedders
 * retain microtask-only scheduling. Timer throttling and a synchronous record
 * decode are not preempted; this is not a wall-clock deadline guarantee.
 * Caller/downstream/tee buffers are outside that bound. Consumer cancellation
 * and parse/protocol errors await host cleanup; error.cause is the Outcome.
 * Await this handle's closed for parser completion, not just fetch.closed.
 * Native cancellation closes the consumer immediately; its initiating promise
 * and this handle's closed are the cleanup barriers. A nonsettling host cannot
 * be forcibly drained. Setup refusal leaves cleanup with the fetch's caller.
 */
export function serverSentEvents(fetch: FetchStreamHandle, options: ServerSentEventOptions = {}): Outcome<ServerSentEventStream> {
  return decodeServerSentEvents(fetch, options, false);
}

/** Only the reconnect owner may pass a cursor committed by this parser. */
function decodeServerSentEvents(fetch: FetchStreamHandle, options: ServerSentEventOptions, trustedCursor: boolean,
  failureWitness?: { localFailure: boolean }): Outcome<ServerSentEventStream> {
  try {
    const maxLineBytes = positiveLimit(options.maxLineBytes ?? SERVER_SENT_EVENT_LIMITS.maxLineBytes,
      SERVER_SENT_EVENT_LIMITS.maxConfiguredLineBytes, "maxLineBytes");
    const maxEventChars = positiveLimit(options.maxEventChars ?? SERVER_SENT_EVENT_LIMITS.maxEventChars,
      SERVER_SENT_EVENT_LIMITS.maxConfiguredEventChars, "maxEventChars");
    let data: string[] = [];
    let chars = 0;
    let type = "";
    const { initialLastEventId = "" } = options;
    // Public cursors must fit the configured UTF-8 byte limit. A committed
    // parser cursor already obeyed that raw-wire limit; replacement decoding
    // can expand its re-encoded size without increasing retained code units.
    if (!trustedCursor) validateEventCursor(initialLastEventId, maxLineBytes);
    let id = initialLastEventId;
    let lastEventId = initialLastEventId;
    let retry: string | null = null;
    const clearEvent = () => { data = []; chars = 0; type = ""; };
    const result = createFetchRecordStream<ServerSentEvent>(fetch, {
      maxLineBytes, crLines: true, fatalUtf8: false,
      failureWitness,
      validate: (head) => requireMediaType(head, ["text/event-stream"]),
      parser: {
        line(line) {
          if (!line) {
            lastEventId = id;
            const event = data.length ? Object.freeze({ type: type || "message", data: data.join("\n"), lastEventId }) : null;
            clearEvent();
            return event;
          }
          if (line[0] === ":") return null;
          const colon = line.indexOf(":");
          const field = colon === -1 ? line : line.slice(0, colon);
          let value = colon === -1 ? "" : line.slice(colon + 1);
          if (value[0] === " ") value = value.slice(1);
          if (field === "data") {
            if (value.length + 1 > maxEventChars - chars) throw recordError(recordFailure("server-sent event exceeds maxEventChars"));
            chars += value.length + 1;
            data.push(value);
          } else if (field === "event") type = value;
          else if (field === "id" && !value.includes("\0")) id = value;
          else if (field === "retry" && /^[0-9]+$/.test(value)) retry = value;
          return null;
        },
        end() { clearEvent(); return null; },
        clear() { clearEvent(); id = lastEventId; },
      },
    });
    if (result.outcome !== "ok") return result;
    return { outcome: "ok", value: Object.freeze({ ...result.value,
      get lastEventId() { return lastEventId; }, get retry() { return retry; },
    }) };
  } catch (error) {
    return recordException(error, "invalid server-sent event options");
  }
}

export const JSON_LINE_LIMITS = Object.freeze({
  maxLineBytes: 1_048_576,
  maxConfiguredLineBytes: 16_777_216,
  maxRecords: 1_000_000,
});

export interface JsonLine {
  /** One-based physical line, including ignored empty lines. */
  readonly lineNumber: number;
  /** Native JSON.parse semantics. Validate/narrow unknown before using it. */
  readonly value: unknown;
}

export interface JsonLinesOptions {
  /** Raw bytes before LF, including the optional CR of CRLF. */
  maxLineBytes?: number;
  /** Maximum emitted records; empty lines do not count. */
  maxRecords?: number;
  /** Ignore truly empty lines (not whitespace-only lines). Default true. */
  allowEmptyLines?: boolean;
  /** Accept a valid final JSON value without LF. Default false to detect truncation. */
  allowFinalRecord?: boolean;
}

const PARSE_JSON = JSON.parse;

/**
 * Transfer an owned HTTP 200 application/x-ndjson (or application/ndjson)
 * response into individually decoded JSON records with physical line numbers.
 * Each pull emits at most one record; one input chunk and one bounded line are
 * retained, not a whole response or parsed-record queue. UTF-8 is strict, one
 * leading BOM is tolerated, and CRLF/LF delimiters are accepted. Bare CR inside
 * a record is rejected. Payloads are never echoed into parse-error messages.
 *
 * Default EOF policy requires every record to end in LF. allowFinalRecord is
 * an explicit opt-in for JSON-lines producers that omit the final delimiter;
 * it does not accept invalid/truncated JSON. Parsing uses native JSON.parse,
 * including its number precision and duplicate-key semantics, not a schema or
 * lossless-number codec. The caller owns validation and downstream buffering.
 *
 * Shares serverSentEvents' exclusive body ownership, cancellation and cleanup
 * barriers and bounded host yielding, even when every empty line is ignored or
 * a consumer immediately requests each next record. It does not retry, issue
 * another fetch or change fetch authority.
 * https://github.com/ndjson/ndjson-spec
 */
export function jsonLines(fetch: FetchStreamHandle, options: JsonLinesOptions = {}): Outcome<FetchRecordStream<JsonLine>> {
  try {
    const { maxLineBytes: suppliedBytes = JSON_LINE_LIMITS.maxLineBytes,
      maxRecords: suppliedRecords = JSON_LINE_LIMITS.maxRecords,
      allowEmptyLines = true, allowFinalRecord = false } = options;
    const maxLineBytes = positiveLimit(suppliedBytes, JSON_LINE_LIMITS.maxConfiguredLineBytes, "maxLineBytes");
    const maxRecords = positiveLimit(suppliedRecords, Number.MAX_SAFE_INTEGER, "maxRecords");
    if (typeof allowEmptyLines !== "boolean" || typeof allowFinalRecord !== "boolean") {
      throw recordError(recordFailure("JSON-lines policy options must be booleans", "compatibility_rejected"));
    }
    let lineNumber = 0;
    let emitted = 0;
    function line(text: string): JsonLine | null {
      lineNumber += 1;
      if (!Number.isSafeInteger(lineNumber)) throw recordError(recordFailure("JSON-lines line number exceeds safe range"));
      if (text === "" && allowEmptyLines) return null;
      if (text.includes("\r")) throw recordError(recordFailure(`bare CR in JSON record at line ${lineNumber}`));
      if (emitted >= maxRecords) throw recordError(recordFailure(`JSON-lines maxRecords exceeded at line ${lineNumber}`));
      let value: unknown;
      try { value = PARSE_JSON(text); }
      catch { throw recordError(recordFailure(`invalid JSON record at line ${lineNumber}`)); }
      emitted += 1;
      return Object.freeze({ lineNumber, value });
    }
    return createFetchRecordStream<JsonLine>(fetch, {
      maxLineBytes, crLines: false, fatalUtf8: true,
      validate: (head) => requireMediaType(head, ["application/x-ndjson", "application/ndjson"]),
      parser: {
        line,
        end(tail) {
          if (tail === undefined) return null;
          if (!allowFinalRecord) throw recordError(recordFailure(`unterminated final JSON record at line ${lineNumber + 1}`));
          return line(tail);
        },
        clear() { /* No record payload is retained across lines. */ },
      },
    });
  } catch (error) {
    return recordException(error, "invalid JSON-lines options");
  }
}
