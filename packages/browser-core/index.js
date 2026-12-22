import initWasm, {
  abi_fingerprint as rawAbiFingerprint,
  abi_version as rawAbiVersion,
  fetch_request as rawFetchRequest,
  runtime_close as rawRuntimeClose,
  runtime_create as rawRuntimeCreate,
  scope_close as rawScopeClose,
  scope_enter as rawScopeEnter,
  task_cancel as rawTaskCancel,
  task_join as rawTaskJoin,
  task_spawn as rawTaskSpawn,
  websocket_cancel as rawWebSocketCancel,
  websocket_close as rawWebSocketClose,
  websocket_open as rawWebSocketOpen,
  websocket_recv as rawWebSocketRecv,
  websocket_send as rawWebSocketSend,
} from "./asupersync.js";
import { createReliableStreamManager } from "./webtransport-streams.js";
export { WEBTRANSPORT_STREAM_LIMITS } from "./webtransport-streams.js";

const HANDLE_KINDS = new Set(["runtime", "region", "task", "cancel_token", "fetch_request"]);

const HANDLE_OWNER_TOKEN = Symbol("asupersync.handleOwnerToken");
const MIN_I64 = -(1n << 63n);
const MAX_I64 = (1n << 63n) - 1n;
const MAX_U64 = (1n << 64n) - 1n;
const MAX_U32 = 0xffff_ffff;
const MIN_SAFE_INTEGER_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);
const MAX_SAFE_INTEGER_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const REGION_PARENTS = new Map();
/** The WebTransport origins granted to each live runtime. Sessions are opened here, not in WASM. */
const WEBTRANSPORT_GRANTS = new Map();
const INFLIGHT_WEBTRANSPORTS = new Map();
const reliableStreams = createReliableStreamManager({
  lookup: (session) => lookupWebTransportState(session).state,
  ok: (value) => Outcome.ok(value),
  fail: failOut,
  cancelled: (reason, origin) => cancelOut("webtransport_stream_cancel", "completed", reason, origin),
});
const WEBTRANSPORT_TASK_LABEL = "browser-webtransport";
const WEBTRANSPORT_CANCEL_KIND = "abort_signal";
const WEBTRANSPORT_CLOSE_KIND = "webtransport_close";
// Per-session, per-direction bounds on facade-owned payloads, not host buffers.
// Send admission includes the in-flight write and any reserved input copy.
// The receive terminal outcome has a reserved slot beyond the count limit.
const WEBTRANSPORT_DATAGRAM_LIMITS = Object.freeze({
  maxDatagramBytes: 65_536,
  maxQueuedDatagrams: 256,
  maxQueuedBytes: 1_048_576,
});

const CANCELLATION_PHASE_ORDER = Object.freeze([
  "requested",
  "cancelling",
  "finalizing",
  "completed",
]);

const ERROR_CODES = Object.freeze([
  "capability_denied",
  "invalid_handle",
  "decode_failure",
  "compatibility_rejected",
  "internal_failure",
]);

const RECOVERABILITY_LEVELS = Object.freeze(["transient", "permanent", "unknown"]);

const FETCH_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

export const abiMetadata = Object.freeze({
  abi_version: Object.freeze({
    major: 1,
    minor: 1,
  }),
  abi_signature_fingerprint_v1: "4558451663113424898",
  profile: "prod",
});

const BUDGET_BOUNDS = Object.freeze({
  pollQuota: Object.freeze({ min: 1, max: 1_000_000 }),
  deadlineMs: Object.freeze({ min: 0, max: 86_400_000 }),
  priority: Object.freeze({ min: 0, max: 255 }),
  cleanupQuota: Object.freeze({ min: 0, max: 1_000_000 }),
});

function parseJson(raw, label) {
  if (typeof raw !== "string") {
    throw new TypeError(`${label} must be a JSON string`);
  }
  try {
    return JSON.parse(raw);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`${label} returned invalid JSON: ${message}`);
  }
}

function vjson(consumerVersion) {
  return consumerVersion === null || consumerVersion === undefined
    ? undefined
    : JSON.stringify(consumerVersion);
}

function errorMessage(error) {
  if (error instanceof Error) {
    return error.message;
  }
  if (typeof error === "string") {
    return error;
  }
  return String(error);
}

function normalizeFailure(error, label) {
  const message = errorMessage(error);
  try {
    const failure = JSON.parse(message);
    if (
      failure &&
      typeof failure === "object" &&
      typeof failure.code === "string" &&
      typeof failure.recoverability === "string" &&
      typeof failure.message === "string"
    ) {
      return failure;
    }
  } catch {
    // Fall through to the generic failure shape below.
  }
  return {
    code: "internal_failure",
    recoverability: "unknown",
    message: `${label} failed: ${message}`,
  };
}

function normalizeByteArray(bytes, label) {
  if (bytes instanceof Uint8Array) {
    return Array.from(bytes);
  }
  if (bytes instanceof ArrayBuffer) {
    return Array.from(new Uint8Array(bytes));
  }
  if (ArrayBuffer.isView(bytes)) {
    return Array.from(new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength));
  }
  if (
    Array.isArray(bytes) &&
    bytes.every((value) => Number.isInteger(value) && value >= 0 && value <= 255)
  ) {
    return [...bytes];
  }
  throw new TypeError(`${label} must be Uint8Array, ArrayBuffer, ArrayBufferView, or byte[]`);
}

function normalizeFetchAuthority(authority = {}) {
  if (!authority || typeof authority !== "object" || Array.isArray(authority)) {
    throw new TypeError("RuntimeCreateOptions.fetchAuthority must be an object");
  }
  const allowedOrigins = authority.allowedOrigins ?? [];
  const allowedMethods = authority.allowedMethods ?? [];
  if (
    !Array.isArray(allowedOrigins) ||
    allowedOrigins.some((origin) => typeof origin !== "string" || origin.length === 0)
  ) {
    throw new TypeError(
      "FetchAuthority.allowedOrigins must be an array of non-empty absolute origins",
    );
  }
  if (!Array.isArray(allowedMethods)) {
    throw new TypeError("FetchAuthority.allowedMethods must be an array");
  }
  const normalizedMethods = allowedMethods.map((method) => {
    if (typeof method !== "string") {
      throw new TypeError("FetchAuthority.allowedMethods entries must be strings");
    }
    const normalized = method.trim().toUpperCase();
    if (!FETCH_METHODS.has(normalized)) {
      throw new TypeError(`FetchAuthority contains unsupported method ${normalized}`);
    }
    return normalized;
  });
  const allowCredentials = authority.allowCredentials ?? false;
  if (typeof allowCredentials !== "boolean") {
    throw new TypeError("FetchAuthority.allowCredentials must be a boolean");
  }
  const maxHeaderCount = authority.maxHeaderCount ?? 0;
  if (!Number.isSafeInteger(maxHeaderCount) || maxHeaderCount < 0) {
    throw new TypeError("FetchAuthority.maxHeaderCount must be a non-negative safe integer");
  }
  return {
    allowedOrigins: [...new Set(allowedOrigins)],
    allowedMethods: [...new Set(normalizedMethods)],
    allowCredentials,
    maxHeaderCount,
  };
}

function normalizeStringList(value, label) {
  const list = value ?? [];
  if (
    !Array.isArray(list) ||
    list.some((entry) => typeof entry !== "string" || entry.length === 0)
  ) {
    throw new TypeError(`${label} must be an array of non-empty strings`);
  }
  return [...new Set(list)];
}

function normalizeWebSocketAuthority(authority = {}) {
  if (!authority || typeof authority !== "object" || Array.isArray(authority)) {
    throw new TypeError("RuntimeCreateOptions.webSocketAuthority must be an object");
  }
  const allowInsecure = authority.allowInsecure ?? false;
  if (typeof allowInsecure !== "boolean") {
    throw new TypeError("WebSocketAuthority.allowInsecure must be a boolean");
  }
  return {
    allowedOrigins: normalizeStringList(
      authority.allowedOrigins,
      "WebSocketAuthority.allowedOrigins",
    ),
    allowedProtocols: normalizeStringList(
      authority.allowedProtocols,
      "WebSocketAuthority.allowedProtocols",
    ),
    allowInsecure,
  };
}

function normalizeWebTransportAuthority(authority = {}) {
  if (!authority || typeof authority !== "object" || Array.isArray(authority)) {
    throw new TypeError("RuntimeCreateOptions.webTransportAuthority must be an object");
  }
  const origins = normalizeStringList(
    authority.allowedOrigins,
    "WebTransportAuthority.allowedOrigins",
  );
  return new Set(
    origins.map((origin) => {
      const url = new URL(normalizeWebTransportUrl(origin));
      if (
        url.pathname !== "/" ||
        url.search ||
        url.hash ||
        url.username ||
        url.password ||
        url.hostname.includes("*")
      ) {
        throw new TypeError("WebTransportAuthority.allowedOrigins requires exact https:// origins");
      }
      return url.origin;
    }),
  );
}

/** The part of the options that the WASM core enforces itself. */
function normalizeRuntimeCreateOptions(options) {
  return {
    fetchAuthority: normalizeFetchAuthority(options.fetchAuthority),
    webSocketAuthority: normalizeWebSocketAuthority(options.webSocketAuthority),
  };
}

function normalizeBudgetNumber(name, value) {
  if (!Number.isInteger(value)) {
    throw new TypeError(`Budget.${name} must be an integer`);
  }
  const bounds = BUDGET_BOUNDS[name];
  if (value < bounds.min || value > bounds.max) {
    throw new RangeError(
      `Budget.${name} must be between ${bounds.min} and ${bounds.max}; received ${value}`,
    );
  }
  return value;
}

export function createBudget(input = {}) {
  return {
    pollQuota: normalizeBudgetNumber("pollQuota", input.pollQuota ?? 1_024),
    deadlineMs: normalizeBudgetNumber("deadlineMs", input.deadlineMs ?? 30_000),
    priority: normalizeBudgetNumber("priority", input.priority ?? 100),
    cleanupQuota: normalizeBudgetNumber("cleanupQuota", input.cleanupQuota ?? 256),
  };
}

function isRawHandle(value) {
  return (
    Boolean(value) &&
    typeof value === "object" &&
    typeof value.kind === "string" &&
    HANDLE_KINDS.has(value.kind) &&
    Number.isSafeInteger(value.slot) &&
    value.slot >= 0 &&
    value.slot <= MAX_U32 &&
    Number.isSafeInteger(value.generation) &&
    value.generation >= 0 &&
    value.generation <= MAX_U32
  );
}

function normalizeOwnerToken(value, label) {
  if (value === null || value === undefined) {
    return null;
  }

  let token;
  if (typeof value === "bigint") {
    token = value;
  } else if (typeof value === "string" && /^[0-9]{1,20}$/.test(value)) {
    token = BigInt(value);
  } else if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    token = BigInt(value);
  } else {
    throw new TypeError(label + " must be a non-negative bigint, decimal string, or safe integer");
  }

  if (token < 0n || token > MAX_U64) {
    throw new RangeError(label + " must fit in an unsigned 64-bit integer");
  }
  return token.toString();
}

function ownerTokenOf(handle, label) {
  if (handle instanceof BaseHandle) {
    return handle[HANDLE_OWNER_TOKEN];
  }
  return normalizeOwnerToken(handle?.owner_token, label + ".owner_token");
}

function handleJson(handle, label, expectedKind) {
  const normalized = normHandle(handle, label, expectedKind);
  const ownerToken = ownerTokenOf(handle, label);
  const base = JSON.stringify(normalized);
  return ownerToken === null ? base : base.slice(0, -1) + ',"owner_token":' + ownerToken + "}";
}

function requestJsonWithHandle(key, handle, label, expectedKind, fields = {}) {
  const tail = JSON.stringify(fields);
  return (
    '{"' +
    key +
    '":' +
    handleJson(handle, label, expectedKind) +
    (tail === "{}" ? "}" : "," + tail.slice(1))
  );
}

function exactOwnerTokenFromJson(raw) {
  const match = /"owner_token"\s*:\s*([0-9]+)/.exec(raw);
  return match ? match[1] : null;
}

function parseHandleJson(raw, label) {
  const handle = parseJson(raw, label);
  const ownerToken = exactOwnerTokenFromJson(raw);
  if (ownerToken !== null) {
    handle.owner_token = ownerToken;
  }
  return handle;
}

function exactAbiIntegerFromJson(raw) {
  const match = /"kind"\s*:\s*"(i64|u64)"\s*,\s*"value"\s*:\s*(-?[0-9]+)/.exec(raw);
  return match ? { kind: match[1], value: match[2] } : null;
}

function exactCancellationTimestampFromJson(raw) {
  const match = /"timestamp_nanos"\s*:\s*([0-9]+)/.exec(raw);
  return match ? match[1] : null;
}

function normalizeAbiInteger(value, label) {
  let integer;
  if (typeof value === "bigint") {
    integer = value;
  } else if (typeof value === "number" && Number.isSafeInteger(value)) {
    integer = BigInt(value);
  } else {
    throw new TypeError(`${label} must be a bigint or safe integer`);
  }
  if (integer < MIN_I64 || integer > MAX_U64) {
    throw new RangeError(`${label} must fit in a signed or unsigned 64-bit integer`);
  }
  return {
    kind: integer < 0 ? "i64" : "u64",
    value: integer,
  };
}

function normalizeUnsignedAbiInteger(value, label) {
  const normalized = normalizeAbiInteger(value, label);
  if (normalized.value < 0n) {
    throw new RangeError(`${label} must fit in an unsigned 64-bit integer`);
  }
  return normalized.value;
}

function reviveAbiInteger(rawValue) {
  let integer;
  if (typeof rawValue.value === "bigint") {
    integer = rawValue.value;
  } else if (typeof rawValue.value === "string" && /^-?[0-9]+$/.test(rawValue.value)) {
    integer = BigInt(rawValue.value);
  } else if (typeof rawValue.value === "number" && Number.isSafeInteger(rawValue.value)) {
    integer = BigInt(rawValue.value);
  } else {
    throw new TypeError(`Outcome ${rawValue.kind} value must be an exact integer`);
  }

  const inRange =
    rawValue.kind === "i64"
      ? integer >= MIN_I64 && integer <= MAX_I64
      : integer >= 0n && integer <= MAX_U64;
  if (!inRange) {
    throw new RangeError(`Outcome ${rawValue.kind} value is outside its 64-bit range`);
  }
  if (integer >= MIN_SAFE_INTEGER_BIGINT && integer <= MAX_SAFE_INTEGER_BIGINT) {
    return Number(integer);
  }
  return integer;
}

function normHandle(handle, label, expectedKind) {
  const raw = handle instanceof BaseHandle ? handle.toJSON() : handle;
  if (!isRawHandle(raw)) {
    throw new TypeError(`${label} must be a browser-core handle`);
  }
  if (expectedKind && raw.kind !== expectedKind) {
    throw new TypeError(`${label} must be a ${expectedKind} handle; received ${raw.kind}`);
  }
  return {
    kind: raw.kind,
    slot: raw.slot,
    generation: raw.generation,
  };
}

function wrapHandle(rawHandle) {
  const handle = normHandle(rawHandle, "value");
  switch (handle.kind) {
    case "runtime":
      return new RuntimeHandle(rawHandle);
    case "region":
      return new RegionHandle(rawHandle);
    case "task":
      return new TaskHandle(rawHandle);
    case "cancel_token":
      return new CancellationToken(rawHandle);
    case "fetch_request":
      return new FetchHandle(rawHandle);
    default:
      throw new TypeError(`Unsupported handle kind ${handle.kind}`);
  }
}

function parseHandleResult(rawHandle, label, expectedKind) {
  const handle = parseHandleJson(rawHandle, label);
  normHandle(handle, label, expectedKind);
  return wrapHandle(handle);
}

function reviveValue(rawValue) {
  if (!rawValue || typeof rawValue !== "object" || typeof rawValue.kind !== "string") {
    throw new TypeError("Outcome value must use the WASM ABI tagged-value shape");
  }
  switch (rawValue.kind) {
    case "unit":
      return undefined;
    case "bool":
      if (typeof rawValue.value !== "boolean") {
        throw new TypeError("Outcome bool value must be a boolean");
      }
      return rawValue.value;
    case "i64":
    case "u64":
      return reviveAbiInteger(rawValue);
    case "string":
      return rawValue.value;
    case "bytes":
      return Uint8Array.from(rawValue.value ?? []);
    case "handle":
      return wrapHandle(rawValue.value);
    default:
      throw new TypeError(`Unsupported ABI value kind ${rawValue.kind}`);
  }
}

function encodeValue(value, label) {
  if (value === undefined) {
    return { kind: "unit" };
  }
  if (typeof value === "boolean") {
    return { kind: "bool", value };
  }
  if (typeof value === "number" || typeof value === "bigint") {
    return normalizeAbiInteger(value, label);
  }
  if (typeof value === "string") {
    return { kind: "string", value };
  }
  if (
    value instanceof Uint8Array ||
    value instanceof ArrayBuffer ||
    ArrayBuffer.isView(value) ||
    Array.isArray(value)
  ) {
    return { kind: "bytes", value: normalizeByteArray(value, label) };
  }
  if (value instanceof BaseHandle || isRawHandle(value)) {
    return { kind: "handle", value: normHandle(value, label) };
  }
  if (value && typeof value === "object" && typeof value.kind === "string") {
    return value;
  }
  throw new TypeError(`${label} is not encodable across the WASM ABI boundary`);
}

function reviveOutcomeEnvelope(rawOutcome, label) {
  const outcome = parseJson(rawOutcome, label);
  if (!outcome || typeof outcome !== "object" || typeof outcome.outcome !== "string") {
    throw new TypeError(`${label} must decode to a tagged outcome envelope`);
  }
  if (outcome.outcome === "ok") {
    const exactInteger = exactAbiIntegerFromJson(rawOutcome);
    if (exactInteger && outcome.value?.kind === exactInteger.kind) {
      outcome.value.value = exactInteger.value;
    }
    if (outcome.value?.kind === "handle" && outcome.value.value) {
      const ownerToken = exactOwnerTokenFromJson(rawOutcome);
      if (ownerToken !== null) {
        outcome.value.value.owner_token = ownerToken;
      }
    }
    return {
      outcome: "ok",
      value: reviveValue(outcome.value),
    };
  }
  if (outcome.outcome === "cancelled") {
    if (!outcome.cancellation || typeof outcome.cancellation !== "object") {
      throw new TypeError(`${label} cancelled outcome must include cancellation details`);
    }
    const exactTimestamp = exactCancellationTimestampFromJson(rawOutcome);
    if (exactTimestamp !== null) {
      outcome.cancellation.timestamp_nanos = exactTimestamp;
    }
    outcome.cancellation.timestamp_nanos = reviveAbiInteger({
      kind: "u64",
      value: outcome.cancellation.timestamp_nanos,
    });
  }
  return outcome;
}

function encodeOutcomeEnvelope(outcome, label) {
  if (!outcome || typeof outcome !== "object" || typeof outcome.outcome !== "string") {
    throw new TypeError(`${label} must be a tagged outcome envelope`);
  }
  if (outcome.outcome === "ok") {
    return {
      outcome: "ok",
      value: encodeValue(outcome.value, `${label}.value`),
    };
  }
  return outcome;
}

function encodeValueJson(value, label) {
  if (value instanceof BaseHandle || isRawHandle(value)) {
    return '{"kind":"handle","value":' + handleJson(value, label) + "}";
  }
  const encoded = encodeValue(value, label);
  if (encoded.kind === "i64" || encoded.kind === "u64") {
    return `{"kind":"${encoded.kind}","value":${encoded.value.toString()}}`;
  }
  return JSON.stringify(encoded);
}

function encodeOutcomeEnvelopeJson(outcome, label) {
  const encoded = encodeOutcomeEnvelope(outcome, label);
  if (outcome.outcome === "ok") {
    return '{"outcome":"ok","value":' + encodeValueJson(outcome.value, label + ".value") + "}";
  }
  if (outcome.outcome === "cancelled") {
    if (!outcome.cancellation || typeof outcome.cancellation !== "object") {
      throw new TypeError(`${label} cancelled outcome must include cancellation details`);
    }
    const timestamp = normalizeUnsignedAbiInteger(
      outcome.cancellation.timestamp_nanos,
      `${label}.cancellation.timestamp_nanos`,
    );
    const cancellationJson = JSON.stringify({
      ...outcome.cancellation,
      timestamp_nanos: 0,
    }).replace('"timestamp_nanos":0', `"timestamp_nanos":${timestamp.toString()}`);
    return `{"outcome":"cancelled","cancellation":${cancellationJson}}`;
  }
  return JSON.stringify(encoded);
}

function invokeHandleOperation(label, expectedKind, fn) {
  try {
    return Outcome.ok(parseHandleResult(fn(), `${label}.response`, expectedKind));
  } catch (error) {
    return {
      outcome: "err",
      failure: normalizeFailure(error, label),
    };
  }
}

function invokeOutcomeOperation(label, fn) {
  try {
    return reviveOutcomeEnvelope(fn(), `${label}.response`);
  } catch (error) {
    return {
      outcome: "err",
      failure: normalizeFailure(error, label),
    };
  }
}

export const Outcome = Object.freeze({
  ok(value) {
    return { outcome: "ok", value };
  },
  err(code, recoverability, message) {
    return {
      outcome: "err",
      failure: { code, recoverability, message },
    };
  },
  cancelled(cancellation) {
    return { outcome: "cancelled", cancellation };
  },
  panicked(message) {
    return { outcome: "panicked", message };
  },
});

function failOut(code, recoverability, message) {
  return Outcome.err(code, recoverability, message);
}

function cancelOut(kind, phase, message, originTask = null) {
  return Outcome.cancelled({
    kind,
    phase,
    origin_region: "browser",
    origin_task: originTask,
    timestamp_nanos: 0,
    message,
    truncated: false,
  });
}

function keyOf(handle, label = "handle", expectedKind = undefined) {
  const normalized = normHandle(handle, label, expectedKind);
  const ownerToken = ownerTokenOf(handle, label) ?? "legacy";
  return `${normalized.kind}:${normalized.slot}:${normalized.generation}:${ownerToken}`;
}

function displayKeyOf(handle, label = "handle", expectedKind = undefined) {
  const normalized = normHandle(handle, label, expectedKind);
  return `${normalized.kind}:${normalized.slot}:${normalized.generation}`;
}

function recordRegionParent(parentHandle, regionHandle) {
  REGION_PARENTS.set(
    keyOf(regionHandle, "regionHandle", "region"),
    keyOf(parentHandle, "parentHandle"),
  );
}

function collectOwnedRegionKeys(rootKey) {
  const owned = new Set([rootKey]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const [regionKey, parentKey] of REGION_PARENTS) {
      if (owned.has(parentKey) && !owned.has(regionKey)) {
        owned.add(regionKey);
        changed = true;
      }
    }
  }
  return owned;
}

function deleteOwnedRegionKeys(rootKey) {
  const owned = collectOwnedRegionKeys(rootKey);
  for (const regionKey of owned) {
    REGION_PARENTS.delete(regionKey);
  }
  return owned;
}

function closeOwnedWebTransports(ownerKeys, reason) {
  for (const [sessionKey, state] of INFLIGHT_WEBTRANSPORTS) {
    if (!ownerKeys.has(state.scopeKey)) {
      continue;
    }
    state.settled = true;
    closeHostWebTransportState(state, reason);
    INFLIGHT_WEBTRANSPORTS.delete(sessionKey);
  }
}

function cleanupScopeOwnedHostState(regionHandle) {
  const ownerKeys = deleteOwnedRegionKeys(keyOf(regionHandle, "regionHandle", "region"));
  closeOwnedWebTransports(ownerKeys, "scope_close");
}

function cleanupRuntimeOwnedHostState(runtimeHandle) {
  const runtimeKey = keyOf(runtimeHandle, "runtimeHandle", "runtime");
  const ownerKeys = deleteOwnedRegionKeys(runtimeKey);
  WEBTRANSPORT_GRANTS.delete(runtimeKey);
  closeOwnedWebTransports(ownerKeys, "runtime_close");
}

/** Whether the runtime that owns this scope may contact the origin. An unknown scope may not. */
function webTransportOriginIsGranted(scopeKey, origin) {
  // A parent exists before its child, so this chain cannot contain a cycle.
  let ownerKey = scopeKey;
  while (REGION_PARENTS.has(ownerKey)) {
    ownerKey = REGION_PARENTS.get(ownerKey);
  }
  return WEBTRANSPORT_GRANTS.get(ownerKey)?.has(origin) ?? false;
}

function normalizeWebTransportUrl(url) {
  if (typeof url !== "string") {
    throw new TypeError("webtransport URL must be a string");
  }
  const trimmed = url.trim();
  if (!trimmed) {
    throw new TypeError("webtransport URL must not be empty");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (error) {
    throw new TypeError(
      `webtransport URL must be an absolute https:// URL: ${errorMessage(error)}`,
    );
  }
  if (parsed.protocol !== "https:") {
    throw new TypeError(`webtransport URL must start with https://: ${parsed.href}`);
  }
  return parsed.href;
}

function resolveWebTransportConstructor() {
  const globalObject =
    typeof globalThis === "object" && globalThis !== null ? globalThis : undefined;
  if (!globalObject) {
    return failOut(
      "compatibility_rejected",
      "permanent",
      "WebTransport requires a browser-like globalThis. Use fetch or WebSocket in server, SSR, and edge contexts.",
    );
  }
  if (typeof globalObject.WebTransport !== "function") {
    return failOut(
      "compatibility_rejected",
      "permanent",
      "WebTransport is unavailable in this runtime. Use fetch or WebSocket unless the browser exposes globalThis.WebTransport over HTTPS.",
    );
  }
  return globalObject.WebTransport;
}

function checkWebTransportDatagramLength(length, label) {
  if (!Number.isSafeInteger(length) || length < 0
    || length > WEBTRANSPORT_DATAGRAM_LIMITS.maxDatagramBytes) {
    throw new RangeError(`${label} exceeds the WebTransport datagram byte limit`);
  }
}

function prepareWebTransportDatagram(value, label) {
  let view;
  if (ArrayBuffer.isView(value)) {
    const length = value.byteLength;
    checkWebTransportDatagramLength(length, label);
    view = new Uint8Array(value.buffer, value.byteOffset, length);
  } else if (value instanceof ArrayBuffer) {
    const length = value.byteLength;
    checkWebTransportDatagramLength(length, label);
    view = new Uint8Array(value, 0, length);
  } else if (Array.isArray(value)) {
    const length = value.length;
    checkWebTransportDatagramLength(length, label);
    return {
      byteLength: length,
      copy() {
        const bytes = new Uint8Array(length);
        // Cache the bounded length; never invoke arbitrary input iterators or
        // let an element getter expand the allocation after admission.
        for (let i = 0; i < length; i += 1) {
          const byte = value[i];
          if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
            throw new TypeError(`${label} must contain only integer bytes`);
          }
          bytes[i] = byte;
        }
        return bytes;
      },
    };
  } else {
    throw new TypeError(`${label} must be Uint8Array, ArrayBuffer, ArrayBufferView, or byte[]`);
  }
  // Freeze the view before admission, then copy only its admitted bytes.
  // The queued payload never retains an arbitrarily large backing buffer.
  return { byteLength: view.byteLength, copy: () => new Uint8Array(view) };
}

function copyWebTransportDatagram(value, label) {
  return prepareWebTransportDatagram(value, label).copy();
}

function prepareWebTransportWrite(value, label) {
  if (typeof value === "string") {
    if (typeof TextEncoder !== "function") {
      throw new TypeError("webtransport string datagrams require TextEncoder support");
    }
    // UTF-8 is at least as long as UTF-16 code units. Refuse obviously large
    // strings first, then measure exactly without allocating an encoded copy.
    checkWebTransportDatagramLength(value.length, label);
    let byteLength = 0;
    for (let i = 0; i < value.length; i += 1) {
      const unit = value.charCodeAt(i);
      if (unit <= 0x7f) byteLength += 1;
      else if (unit <= 0x7ff) byteLength += 2;
      else if (unit >= 0xd800 && unit <= 0xdbff
        && value.charCodeAt(i + 1) >= 0xdc00 && value.charCodeAt(i + 1) <= 0xdfff) {
        byteLength += 4;
        i += 1;
      } else {
        // Unpaired surrogates become the three-byte replacement character.
        byteLength += 3;
      }
      checkWebTransportDatagramLength(byteLength, label);
    }
    return { byteLength, copy: () => new TextEncoder().encode(value) };
  }
  return prepareWebTransportDatagram(value, label);
}

function releaseWebTransportWrite(state, byteLength) {
  // Closing the owner releases all reservations, including a parked write.
  // Its eventual completion or rejection must not subtract that credit twice.
  if (!state.closed) {
    state.pendingWriteCount -= 1;
    state.pendingWriteBytes -= byteLength;
  }
}

function queueWebTransportOutcome(state, outcome, { terminal = false } = {}) {
  if (state.terminalQueued) {
    return;
  }
  if (terminal) {
    state.terminalQueued = true;
  } else {
    // Input accessors can close the owner while the datagram is being copied.
    if (state.closed) return;
    const bytes = outcome.value.byteLength;
    if (state.inbox.length >= WEBTRANSPORT_DATAGRAM_LIMITS.maxQueuedDatagrams
      || bytes > WEBTRANSPORT_DATAGRAM_LIMITS.maxQueuedBytes - state.inboxBytes) {
      settleHostWebTransportState(
        state,
        failOut("compatibility_rejected", "transient", "webtransport receive queue capacity exhausted"),
        "receive_overflow",
      );
      return;
    }
    state.inboxBytes += bytes;
  }
  state.inbox.push(outcome);
}

function isTerminalOutcome(outcome) {
  return Boolean(outcome) && typeof outcome === "object" && outcome.outcome !== "ok";
}

function settleHostWebTransportState(state, outcome, closeReason = undefined) {
  if (state.settled) {
    return;
  }
  state.settled = true;
  closeHostWebTransportState(state, closeReason, outcome);
  // Release the task immediately, but retain its inbox until the caller drains
  // accepted datagrams and the canonical terminal outcome (or closes its owner).
  state.terminalOutcome = task_join(state.taskHandle, outcome, state.consumerVersion);
  queueWebTransportOutcome(state, state.terminalOutcome, { terminal: true });
}

function closeHostWebTransportState(state, reason = undefined, outcome = undefined) {
  if (state.closed) {
    return;
  }
  state.closed = true;
  reliableStreams.closeSession(
    state,
    outcome ?? cancelOut(WEBTRANSPORT_CLOSE_KIND, "completed", reason ?? "session closed", state.sessionOrigin),
  );
  state.pendingWrites.length = 0;
  state.pendingWriteCount = 0;
  state.pendingWriteBytes = 0;
  // Each host operation may throw synchronously as well as reject. A failed
  // cleanup must not skip the remaining resources or the task's terminal join.
  try {
    if (typeof state.reader?.cancel === "function") {
      Promise.resolve(state.reader.cancel(reason ?? WEBTRANSPORT_CLOSE_KIND)).catch(() => {});
    }
  } catch {}
  try {
    if (typeof state.reader?.releaseLock === "function") {
      state.reader.releaseLock();
    }
  } catch {}
  try {
    if (typeof state.writer?.close === "function") {
      Promise.resolve(state.writer.close()).catch(() => {});
    }
  } catch {}
  try {
    if (typeof state.writer?.releaseLock === "function") {
      state.writer.releaseLock();
    }
  } catch {}
  try {
    if (typeof state.transport?.close === "function") {
      if (reason) {
        state.transport.close({ reason });
      } else {
        state.transport.close();
      }
    }
  } catch {
    try {
      state.transport?.close();
    } catch {}
  }
}

function flushPendingWebTransportWrites(state, sessionOrigin) {
  if (state.flushPromise || state.closed || !state.ready || !state.writer) {
    return;
  }
  state.flushPromise = Promise.resolve()
    .then(async () => {
      while (!state.closed && state.pendingWrites.length > 0) {
        let datagram = state.pendingWrites.shift();
        const byteLength = datagram.byteLength;
        try {
          const writer = state.writer;
          const write = writer.write;
          if (state.closed) break;
          const written = write.call(writer, datagram);
          // The host may retain its write, but the facade's parked future need
          // not retain the payload after close releases the owner's budget.
          datagram = null;
          await written;
        } catch (error) {
          settleHostWebTransportState(
            state,
            failOut(
              "internal_failure",
              "transient",
              `webtransport datagram write failed: ${errorMessage(error)}`,
            ),
            "write_failure",
          );
          break;
        } finally {
          releaseWebTransportWrite(state, byteLength);
        }
      }
    })
    .catch((error) => {
      if (!state.closed) {
        settleHostWebTransportState(
          state,
          failOut(
            "internal_failure",
            "transient",
            `webtransport write queue failed: ${errorMessage(error)}`,
          ),
          "write_queue_failure",
        );
      }
    })
    .finally(() => {
      state.flushPromise = null;
      if (!state.closed && state.ready && state.pendingWrites.length > 0) {
        flushPendingWebTransportWrites(state, sessionOrigin);
      }
    });
}

async function pumpWebTransportReads(state, sessionOrigin) {
  while (!state.closed && state.reader) {
    try {
      const { value, done } = await state.reader.read();
      if (state.closed) {
        return;
      }
      if (done) {
        settleHostWebTransportState(
          state,
          cancelOut(
            WEBTRANSPORT_CLOSE_KIND,
            "completed",
            "webtransport datagram reader closed",
            sessionOrigin,
          ),
          "read_closed",
        );
        return;
      }
      if (value !== undefined) {
        queueWebTransportOutcome(
          state,
          Outcome.ok(copyWebTransportDatagram(value, "webtransport datagram")),
        );
      }
    } catch (error) {
      if (!state.closed) {
        settleHostWebTransportState(
          state,
          failOut(
            "internal_failure",
            "transient",
            `webtransport datagram read failed: ${errorMessage(error)}`,
          ),
          "read_failure",
        );
      }
      return;
    }
  }
}

function monitorWebTransportClosure(state, sessionOrigin) {
  Promise.resolve(state.transport.closed).then(
    (closeInfo) => {
      if (state.closed) {
        return;
      }
      const reason =
        closeInfo && typeof closeInfo.reason === "string" && closeInfo.reason
          ? closeInfo.reason
          : "webtransport session closed";
      settleHostWebTransportState(
        state,
        cancelOut(WEBTRANSPORT_CLOSE_KIND, "completed", reason, sessionOrigin),
        reason,
      );
    },
    (error) => {
      if (state.closed) {
        return;
      }
      settleHostWebTransportState(
        state,
        failOut(
          "internal_failure",
          "transient",
          `webtransport session closed with error: ${errorMessage(error)}`,
        ),
        "session_closed_error",
      );
    },
  );
}

async function initializeWebTransportState(state, sessionOrigin) {
  try {
    // Observe closure before waiting for readiness: failure or owner teardown
    // can reject `closed` without ever reaching the connected datagram lane.
    monitorWebTransportClosure(state, sessionOrigin);
    await state.transport.ready;
    if (state.closed) {
      return;
    }
    const datagrams = state.transport.datagrams;
    const readable = datagrams?.readable;
    const writable = datagrams?.writable;
    if (
      !readable ||
      typeof readable.getReader !== "function" ||
      !writable ||
      typeof writable.getWriter !== "function"
    ) {
      throw new Error(
        "WebTransport datagrams are unavailable in this host.",
      );
    }
    state.reader = readable.getReader();
    state.writer = writable.getWriter();
    state.ready = true;
    flushPendingWebTransportWrites(state, sessionOrigin);
    void pumpWebTransportReads(state, sessionOrigin);
  } catch (error) {
    if (state.closed) {
      return;
    }
    settleHostWebTransportState(
      state,
      failOut(
        "compatibility_rejected",
        "permanent",
        `webtransport handshake failed: ${errorMessage(error)}. Ensure the endpoint serves WebTransport over HTTPS/HTTP3 and that this browser exposes the WebTransport API.`,
      ),
      "handshake_failure",
    );
  }
}

function lookupWebTransportState(sessionHandle) {
  const sessionKey = keyOf(sessionHandle, "sessionHandle", "task");
  const state = INFLIGHT_WEBTRANSPORTS.get(sessionKey);
  if (!state) {
    return { sessionKey, state: null };
  }
  return { sessionKey, state };
}

export class BaseHandle {
  constructor(rawHandle, expectedKind) {
    const handle = normHandle(rawHandle, "handle", expectedKind);
    this.kind = handle.kind;
    this.slot = handle.slot;
    this.generation = handle.generation;
    Object.defineProperty(this, HANDLE_OWNER_TOKEN, {
      value: ownerTokenOf(rawHandle, "handle"),
    });
    Object.freeze(this);
  }

  toJSON() {
    const handle = {
      kind: this.kind,
      slot: this.slot,
      generation: this.generation,
    };
    const ownerToken = this[HANDLE_OWNER_TOKEN];
    return ownerToken === null ? handle : { ...handle, owner_token: ownerToken };
  }
}

export class RuntimeHandle extends BaseHandle {
  constructor(rawHandle) {
    super(rawHandle, "runtime");
  }

  close(consumerVersion = null) {
    return runtime_close(this, consumerVersion);
  }

  enterScope(label = undefined, consumerVersion = null) {
    return scope_enter({ parent: this, label }, consumerVersion);
  }
}

export class RegionHandle extends BaseHandle {
  constructor(rawHandle) {
    super(rawHandle, "region");
  }

  close(consumerVersion = null) {
    return scope_close(this, consumerVersion);
  }

  enterScope(label = undefined, consumerVersion = null) {
    return scope_enter({ parent: this, label }, consumerVersion);
  }

  spawnTask(options = {}, consumerVersion = null) {
    return task_spawn({ scope: this, ...options }, consumerVersion);
  }

  fetchRequest(options, consumerVersion = null) {
    return fetch_request({ scope: this, ...options }, consumerVersion);
  }

  openWebSocket(url, protocols = undefined, consumerVersion = null) {
    return websocket_open({ scope: this, url, protocols }, consumerVersion);
  }

  openWebTransport(url, options = undefined, consumerVersion = null) {
    return webtransport_open({ scope: this, url, options }, consumerVersion);
  }
}

export class TaskHandle extends BaseHandle {
  constructor(rawHandle) {
    super(rawHandle, "task");
  }

  join(outcome, consumerVersion = null) {
    return task_join(this, outcome, consumerVersion);
  }

  cancel(kind, message = undefined, consumerVersion = null) {
    return task_cancel({ task: this, kind, message }, consumerVersion);
  }
}

export class CancellationToken extends BaseHandle {
  constructor(rawHandle) {
    super(rawHandle, "cancel_token");
  }
}

export class FetchHandle extends BaseHandle {
  constructor(rawHandle) {
    super(rawHandle, "fetch_request");
  }

  cancel(kind, message = undefined, consumerVersion = null) {
    return task_cancel({ task: this, kind, message }, consumerVersion);
  }
}

let initializing = null;

/**
 * Instantiate the WASM module once. The generated loader only remembers a finished
 * start: a second call during the first one would replace the instance and strand
 * every handle that the first caller already holds.
 */
async function init(input) {
  initializing ??= (async () => initWasm(input))().catch((error) => {
    initializing = null;
    throw error;
  });
  return initializing;
}

export default init;
export { init };

export function runtime_create(options = {}, consumerVersion = null) {
  let webTransportOrigins;
  const outcome = invokeHandleOperation("runtime_create", "runtime", () => {
    if (!options || typeof options !== "object" || Array.isArray(options)) {
      throw new TypeError("RuntimeCreateOptions must be an object");
    }
    webTransportOrigins = normalizeWebTransportAuthority(options.webTransportAuthority);
    return rawRuntimeCreate(
      JSON.stringify({
        ...normalizeRuntimeCreateOptions(options),
        consumerVersion: consumerVersion ?? undefined,
      }),
    );
  });
  if (outcome.outcome === "ok") {
    WEBTRANSPORT_GRANTS.set(keyOf(outcome.value, "runtimeHandle", "runtime"), webTransportOrigins);
  }
  return outcome;
}

export function runtime_close(runtimeHandle, consumerVersion = null) {
  const outcome = invokeOutcomeOperation("runtime_close", () =>
    rawRuntimeClose(handleJson(runtimeHandle, "runtimeHandle", "runtime"), vjson(consumerVersion)),
  );
  if (outcome.outcome === "ok") {
    cleanupRuntimeOwnedHostState(runtimeHandle);
  }
  return outcome;
}

export function scope_enter(request, consumerVersion = null) {
  const outcome = invokeHandleOperation("scope_enter", "region", () =>
    rawScopeEnter(
      requestJsonWithHandle("parent", request.parent, "request.parent", undefined, {
        label: request.label ?? undefined,
      }),
      vjson(consumerVersion),
    ),
  );
  if (outcome.outcome === "ok") {
    recordRegionParent(request.parent, outcome.value);
  }
  return outcome;
}

export function scope_close(regionHandle, consumerVersion = null) {
  const outcome = invokeOutcomeOperation("scope_close", () =>
    rawScopeClose(handleJson(regionHandle, "regionHandle", "region"), vjson(consumerVersion)),
  );
  if (outcome.outcome === "ok") {
    cleanupScopeOwnedHostState(regionHandle);
  }
  return outcome;
}

export function task_spawn(request, consumerVersion = null) {
  return invokeHandleOperation("task_spawn", "task", () =>
    rawTaskSpawn(
      requestJsonWithHandle("scope", request.scope, "request.scope", "region", {
        label: request.label ?? undefined,
        cancel_kind: request.cancel_kind ?? undefined,
      }),
      vjson(consumerVersion),
    ),
  );
}

export function task_join(taskHandle, outcome, consumerVersion = null) {
  return invokeOutcomeOperation("task_join", () =>
    rawTaskJoin(
      handleJson(taskHandle, "taskHandle", "task"),
      encodeOutcomeEnvelopeJson(outcome, "outcome"),
      vjson(consumerVersion),
    ),
  );
}

export function task_cancel(request, consumerVersion = null) {
  return invokeOutcomeOperation("task_cancel", () => {
    const handleKind = request.task?.kind === "fetch_request" ? "fetch_request" : "task";
    return rawTaskCancel(
      requestJsonWithHandle("task", request.task, "request.task", handleKind, {
        kind: request.kind,
        message: request.message ?? undefined,
      }),
      vjson(consumerVersion),
    );
  });
}

export function fetch_request(request, consumerVersion = null) {
  const credentials = request.credentials ?? false;
  if (typeof credentials !== "boolean") {
    throw new TypeError("request.credentials must be a boolean");
  }
  return invokeOutcomeOperation("fetch_request", () =>
    rawFetchRequest(
      requestJsonWithHandle("scope", request.scope, "request.scope", "region", {
        url: request.url,
        method: request.method,
        credentials,
        body:
          request.body === null || request.body === undefined
            ? undefined
            : normalizeByteArray(request.body, "request.body"),
      }),
      vjson(consumerVersion),
    ),
  );
}

export function websocket_open(request, consumerVersion = null) {
  return invokeOutcomeOperation("websocket_open", () =>
    rawWebSocketOpen(
      requestJsonWithHandle("scope", request.scope, "request.scope", "region", {
        url: request.url,
        protocols: request.protocols ?? undefined,
      }),
      vjson(consumerVersion),
    ),
  );
}

export function websocket_send(request, consumerVersion = null) {
  return invokeOutcomeOperation("websocket_send", () =>
    rawWebSocketSend(
      '{"socket":' +
        handleJson(request.socket, "request.socket", "task") +
        ',"value":' +
        encodeValueJson(request.value, "request.value") +
        "}",
      vjson(consumerVersion),
    ),
  );
}

export function websocket_recv(request, consumerVersion = null) {
  return invokeOutcomeOperation("websocket_recv", () =>
    rawWebSocketRecv(
      requestJsonWithHandle("socket", request.socket, "request.socket", "task"),
      vjson(consumerVersion),
    ),
  );
}

export function websocket_close(request, consumerVersion = null) {
  return invokeOutcomeOperation("websocket_close", () =>
    rawWebSocketClose(
      requestJsonWithHandle("socket", request.socket, "request.socket", "task", {
        reason: request.reason ?? undefined,
      }),
      vjson(consumerVersion),
    ),
  );
}

export function websocket_cancel(request, consumerVersion = null) {
  return invokeOutcomeOperation("websocket_cancel", () =>
    rawWebSocketCancel(
      requestJsonWithHandle("socket", request.socket, "request.socket", "task", {
        kind: request.kind,
        message: request.message ?? undefined,
      }),
      vjson(consumerVersion),
    ),
  );
}

export function webtransport_open(request, consumerVersion = null) {
  let normalizedUrl;
  try {
    normalizedUrl = normalizeWebTransportUrl(request.url);
  } catch (error) {
    return failOut(
      "compatibility_rejected",
      "permanent",
      `webtransport_open rejected: ${errorMessage(error)}. Use fetch or WebSocket when a valid HTTPS WebTransport endpoint is unavailable.`,
    );
  }
  let granted;
  try {
    granted = webTransportOriginIsGranted(
      keyOf(request.scope, "request.scope", "region"),
      new URL(normalizedUrl).origin,
    );
  } catch (error) {
    return failOut(
      "invalid_handle",
      "permanent",
      `webtransport_open rejected: ${errorMessage(error)}`,
    );
  }
  if (!granted) {
    return failOut(
      "capability_denied",
      "permanent",
      "webtransport_open exceeds the runtime's webTransportAuthority",
    );
  }
  const WebTransportConstructor = resolveWebTransportConstructor();
  if (typeof WebTransportConstructor !== "function") {
    return WebTransportConstructor;
  }
  const spawned = task_spawn(
    {
      scope: request.scope,
      label: WEBTRANSPORT_TASK_LABEL,
      cancel_kind: WEBTRANSPORT_CANCEL_KIND,
    },
    consumerVersion,
  );
  if (spawned.outcome !== "ok") {
    return spawned;
  }
  const session = spawned.value;
  const sessionKey = keyOf(session, "session", "task");
  const sessionOrigin = displayKeyOf(session, "session", "task");
  try {
    const transport = new WebTransportConstructor(normalizedUrl, request.options ?? undefined);
    const state = {
      consumerVersion,
      taskHandle: session,
      transport,
      sessionKey,
      sessionOrigin,
      scopeKey: keyOf(request.scope, "request.scope", "region"),
      inbox: [],
      inboxBytes: 0,
      pendingWrites: [],
      pendingWriteCount: 0,
      pendingWriteBytes: 0,
      ready: false,
      closed: false,
      settled: false,
      terminalQueued: false,
      terminalOutcome: null,
      reader: null,
      writer: null,
      flushPromise: null,
    };
    INFLIGHT_WEBTRANSPORTS.set(sessionKey, state);
    void initializeWebTransportState(state, sessionOrigin);
    return Outcome.ok(session);
  } catch (error) {
    const failure = failOut(
      "compatibility_rejected",
      "permanent",
      `webtransport_open failed: ${errorMessage(error)}. Use fetch or WebSocket when this browser rejects WebTransport construction.`,
    );
    void task_join(session, failure, consumerVersion);
    return failure;
  }
}

export function webtransport_send(request, _consumerVersion = null) {
  let state;
  try {
    state = INFLIGHT_WEBTRANSPORTS.get(keyOf(request.session, "request.session", "task"));
  } catch (error) {
    return failOut(
      "invalid_handle",
      "permanent",
      `webtransport_send rejected: ${errorMessage(error)}`,
    );
  }
  if (!state) {
    return failOut(
      "invalid_handle",
      "permanent",
      "webtransport_send rejected: unknown WebTransport session handle",
    );
  }
  if (state.closed) {
    return failOut(
      "invalid_handle",
      "permanent",
      "webtransport_send rejected: WebTransport session is already closed",
    );
  }
  let input;
  try {
    input = prepareWebTransportWrite(request.value, "request.value");
  } catch (error) {
    return failOut(
      "compatibility_rejected",
      "permanent",
      `webtransport_send rejected: ${errorMessage(error)}`,
    );
  }
  if (state.closed) {
    return failOut(
      "invalid_handle", "permanent",
      "webtransport_send rejected: session closed during request processing",
    );
  }
  if (state.pendingWriteCount >= WEBTRANSPORT_DATAGRAM_LIMITS.maxQueuedDatagrams
    || input.byteLength > WEBTRANSPORT_DATAGRAM_LIMITS.maxQueuedBytes - state.pendingWriteBytes) {
    return failOut(
      "compatibility_rejected", "transient",
      "webtransport_send rejected: send queue capacity exhausted; retry after pending writes drain",
    );
  }
  // Reserve before allocating or invoking array element getters. A getter can
  // reenter send(), so checking only after normalization would over-admit.
  state.pendingWriteCount += 1;
  state.pendingWriteBytes += input.byteLength;
  let datagram;
  try {
    datagram = input.copy();
  } catch (error) {
    releaseWebTransportWrite(state, input.byteLength);
    return failOut(
      "compatibility_rejected", "permanent",
      `webtransport_send rejected: ${errorMessage(error)}`,
    );
  }
  if (state.closed) {
    return failOut(
      "invalid_handle", "permanent",
      "webtransport_send rejected: session closed during request processing",
    );
  }
  state.pendingWrites.push(datagram);
  flushPendingWebTransportWrites(state, state.sessionOrigin);
  return Outcome.ok(undefined);
}

export function webtransport_recv(request, _consumerVersion = null) {
  let sessionKey;
  let state;
  try {
    sessionKey = keyOf(request.session, "request.session", "task");
    state = INFLIGHT_WEBTRANSPORTS.get(sessionKey);
  } catch (error) {
    return failOut(
      "invalid_handle",
      "permanent",
      `webtransport_recv rejected: ${errorMessage(error)}`,
    );
  }
  if (!state) {
    return failOut(
      "invalid_handle",
      "permanent",
      "webtransport_recv rejected: unknown WebTransport session handle",
    );
  }
  const result = state.inbox.shift() ?? Outcome.ok(undefined);
  if (result.outcome === "ok" && result.value !== undefined) {
    state.inboxBytes -= result.value.byteLength;
  }
  if (isTerminalOutcome(result)) {
    INFLIGHT_WEBTRANSPORTS.delete(sessionKey);
  }
  return result;
}

export function webtransport_close(request, consumerVersion = null) {
  let found;
  try {
    found = lookupWebTransportState(request.session);
  } catch (error) {
    return failOut(
      "invalid_handle",
      "permanent",
      `webtransport_close rejected: ${errorMessage(error)}`,
    );
  }
  if (!found.state) {
    return failOut(
      "invalid_handle",
      "permanent",
      "webtransport_close rejected: unknown WebTransport session handle",
    );
  }
  const { sessionKey, state } = found;
  if (state.settled) {
    INFLIGHT_WEBTRANSPORTS.delete(sessionKey);
    return state.terminalOutcome;
  }
  let reason;
  try {
    reason = request.reason;
    if (reason !== undefined && reason !== null && typeof reason !== "string") {
      throw new TypeError("request.reason must be a string when provided");
    }
  } catch (error) {
    return failOut(
      "compatibility_rejected",
      "permanent",
      `webtransport_close rejected: ${errorMessage(error)}`,
    );
  }
  // An option getter can reenter the API and close this session or its owner.
  if (INFLIGHT_WEBTRANSPORTS.get(sessionKey) !== state) {
    return failOut(
      "invalid_handle",
      "permanent",
      "webtransport_close rejected: session closed during request processing",
    );
  }
  INFLIGHT_WEBTRANSPORTS.delete(sessionKey);
  if (state.settled) {
    return state.terminalOutcome;
  }
  state.settled = true;
  const outcome = cancelOut(
    WEBTRANSPORT_CLOSE_KIND,
    "completed",
    reason ?? "webtransport session closed by caller",
    state.sessionOrigin,
  );
  closeHostWebTransportState(state, reason, outcome);
  return task_join(state.taskHandle, outcome, consumerVersion);
}

export function webtransport_cancel(request, consumerVersion = null) {
  let found;
  try {
    found = lookupWebTransportState(request.session);
  } catch (error) {
    return failOut(
      "invalid_handle",
      "permanent",
      `webtransport_cancel rejected: ${errorMessage(error)}`,
    );
  }
  if (!found.state) {
    return failOut(
      "invalid_handle",
      "permanent",
      "webtransport_cancel rejected: unknown WebTransport session handle",
    );
  }
  const { sessionKey, state } = found;
  // Background completion has already released the task. Consume its retained
  // result without sending another cancellation or join through a stale handle.
  if (state.settled) {
    INFLIGHT_WEBTRANSPORTS.delete(sessionKey);
    return state.terminalOutcome;
  }
  let kind;
  let message;
  try {
    kind = request.kind;
    message = request.message ?? undefined;
  } catch (error) {
    return failOut(
      "compatibility_rejected",
      "permanent",
      `webtransport_cancel rejected: ${errorMessage(error)}`,
    );
  }
  if (INFLIGHT_WEBTRANSPORTS.get(sessionKey) !== state) {
    return failOut(
      "invalid_handle",
      "permanent",
      "webtransport_cancel rejected: session closed during request processing",
    );
  }
  if (state.settled) {
    INFLIGHT_WEBTRANSPORTS.delete(sessionKey);
    return state.terminalOutcome;
  }
  const cancelled = task_cancel(
    { task: state.taskHandle, kind, message },
    consumerVersion,
  );
  if (cancelled.outcome !== "ok") {
    return cancelled;
  }
  INFLIGHT_WEBTRANSPORTS.delete(sessionKey);
  state.settled = true;
  const outcome = cancelOut(
    kind,
    "cancelling",
    message ?? null,
    state.sessionOrigin,
  );
  closeHostWebTransportState(state, message, outcome);
  return task_join(state.taskHandle, outcome, consumerVersion);
}

export function abi_version() {
  return parseJson(rawAbiVersion(), "abi_version");
}

export function abi_fingerprint() {
  return rawAbiFingerprint().toString();
}

// Reliable stream effects inherit the authority and lifetime of this session.
// Creation waits for host admission; stream.cancel()/closed drain host I/O.
export function webtransport_open_stream(request) {
  return reliableStreams.open(request);
}

export function webtransport_open_unidirectional_stream(request) {
  return reliableStreams.open(request, "unidirectional");
}

export function webtransport_accept_bidirectional_stream(request) {
  return reliableStreams.accept(request, "bidirectional");
}

export function webtransport_accept_unidirectional_stream(request) {
  return reliableStreams.accept(request, "unidirectional");
}

export const webtransportOpenStream = webtransport_open_stream;
export const webtransportOpenUnidirectionalStream = webtransport_open_unidirectional_stream;
export const webtransportAcceptBidirectionalStream = webtransport_accept_bidirectional_stream;
export const webtransportAcceptUnidirectionalStream = webtransport_accept_unidirectional_stream;

// Capture before an owner-close operation invalidates the session handle.
// This observes reliable streams only; it does not drain datagram or fetch I/O.
export function webtransport_streams_closed(request) {
  try {
    const { state } = lookupWebTransportState(request.session);
    if (state) return reliableStreams.whenClosed(state);
    return Promise.resolve(failOut("invalid_handle", "permanent", "webtransport_streams_closed requires a known session"));
  } catch (error) {
    let detail = "unreadable session handle";
    try { detail = errorMessage(error); } catch {}
    return Promise.resolve(failOut("invalid_handle", "permanent", `webtransport_streams_closed rejected: ${detail}`));
  }
}

export const webtransportStreamsClosed = webtransport_streams_closed;

export const runtimeCreate = runtime_create;
export const runtimeClose = runtime_close;
export const scopeEnter = scope_enter;
export const scopeClose = scope_close;
export const taskSpawn = task_spawn;
export const taskJoin = task_join;
export const taskCancel = task_cancel;
export const fetchRequest = fetch_request;
export const websocketOpen = websocket_open;
export const websocketSend = websocket_send;
export const websocketRecv = websocket_recv;
export const websocketClose = websocket_close;
export const websocketCancel = websocket_cancel;
export const webtransportOpen = webtransport_open;
export const webtransportSend = webtransport_send;
export const webtransportRecv = webtransport_recv;
export const webtransportClose = webtransport_close;
export const webtransportCancel = webtransport_cancel;
export const abiVersion = abi_version;
export const abiFingerprint = abi_fingerprint;

export const rawBindings = Object.freeze({
  init,
  runtime_create: rawRuntimeCreate,
  runtime_close: rawRuntimeClose,
  scope_enter: rawScopeEnter,
  scope_close: rawScopeClose,
  task_spawn: rawTaskSpawn,
  task_join: rawTaskJoin,
  task_cancel: rawTaskCancel,
  fetch_request: rawFetchRequest,
  websocket_open: rawWebSocketOpen,
  websocket_send: rawWebSocketSend,
  websocket_recv: rawWebSocketRecv,
  websocket_close: rawWebSocketClose,
  websocket_cancel: rawWebSocketCancel,
  abi_version: rawAbiVersion,
  abi_fingerprint: rawAbiFingerprint,
});

export { BUDGET_BOUNDS, CANCELLATION_PHASE_ORDER, ERROR_CODES, RECOVERABILITY_LEVELS };
