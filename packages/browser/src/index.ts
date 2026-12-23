/**
 * @asupersync/browser — High-level Browser Edition SDK surface.
 *
 * Wraps the low-level runtime bindings from @asupersync/browser-core with a
 * deterministic, diagnostics-friendly package API for ordinary browser users.
 */

import initWasm, {
  type AbiCancellation,
  type AbiFailure,
  type AbiVersion,
  abiFingerprint,
  abiMetadata,
  abiVersion,
  BaseHandle,
  BUDGET_BOUNDS,
  type Budget,
  CANCELLATION_PHASE_ORDER,
  CancellationToken as CoreCancellationToken,
  FetchHandle as CoreFetchHandle,
  RegionHandle as CoreRegionHandle,
  RuntimeHandle as CoreRuntimeHandle,
  TaskHandle as CoreTaskHandle,
  createBudget,
  ERROR_CODES,
  type ErrorCode,
  type FetchAuthority,
  type FetchRequest,
  fetchRequest,
  type HandleKind,
  type HandleRef,
  type InitInput,
  Outcome as OutcomeFactory,
  RECOVERABILITY_LEVELS,
  type Recoverability,
  rawBindings,
  runtimeClose,
  runtimeCreate,
  type ScopeEnterRequest,
  scopeClose,
  scopeEnter,
  type TaskCancelRequest,
  type TaskSpawnRequest,
  taskCancel,
  taskJoin,
  taskSpawn,
  type WasmValue,
  type WebSocketCancelRequest,
  type WebSocketCloseRequest,
  type WebSocketOpenRequest,
  type WebSocketRecvRequest,
  type WebSocketSendRequest,
  type WebTransportCancelRequest,
  type WebTransportBidirectionalStream,
  type WebTransportByteStream,
  type WebTransportCloseRequest,
  type WebTransportOpenRequest,
  type WebTransportReadableStream,
  type WebTransportRecvRequest,
  type WebTransportSendRequest,
  type WebTransportStreamAcceptRequest,
  type WebTransportStreamOpenRequest,
  type WebTransportStreamRead,
  type WebTransportWritableStream,
  websocketClose,
  websocketOpen,
  websocketRecv,
  websocketSend,
  webtransportCancel,
  webtransportClose,
  webtransportOpen,
  webtransportRecv,
  webtransportSend,
} from "@asupersync/browser-core";
import { createReliableStreamManager } from "@asupersync/browser-core/webtransport-streams";
import {
  createBrowserFetchManager,
  prepareBrowserFetchAuthority,
  type BrowserFetchGrant,
  type BrowserFetchOptions,
  type FetchStreamHandle,
  type BrowserFetchRequest,
  type BrowserFetchResult,
} from "./fetch.js";
import { admitBrowserWebSocket, createBrowserWebSocketManager, createBrowserWebSocketSession, prepareBrowserWebSocketAuthority, type BrowserWebSocketAuthority,
  type BrowserWebSocketGrant, type BrowserWebSocketConnectOptions,
  type BrowserWebSocketHandle, type BrowserWebSocketOptions,
  type BrowserWebSocketSession, type BrowserWebSocketSessionOptions } from "./websocket.js";
import { createBrowserStreamPipeManager, type BrowserStreamPipeHandle, type BrowserStreamPipeOptions } from "./stream-pipe.js";
import { createBrowserBytePipeManager, type BrowserBytePipeHandle, type BrowserBytePipeOptions } from "./byte-pipe.js";
export { BROWSER_FETCH_LIMITS } from "./fetch.js";
export type {
  BrowserFetchOptions, BrowserFetchResponse, BrowserFetchRead, BrowserFetchResult, FetchStreamHandle,
} from "./fetch.js";
export { BROWSER_WEBSOCKET_LIMITS } from "./websocket.js";
export type {
  BrowserWebSocketHandle, BrowserWebSocketOptions, BrowserWebSocketMessage,
  BrowserWebSocketRead, BrowserWebSocketReady, BrowserWebSocketCloseOptions,
  BrowserWebSocketAuthority, BrowserWebSocketConnectOptions,
  BrowserWebSocketSession, BrowserWebSocketSessionOptions,
} from "./websocket.js";
export type { BrowserStreamPipeHandle, BrowserStreamPipeOptions } from "./stream-pipe.js";
export { BROWSER_BYTE_PIPE_LIMITS } from "./byte-pipe.js";
export type { BrowserBytePipeHandle, BrowserBytePipeOptions, BrowserBytePipeProgress } from "./byte-pipe.js";
import type { BrowserTraceRecord } from "./tracing.js";

export type {
  AbiCancellation,
  AbiFailure,
  AbiVersion,
  Budget,
  ErrorCode,
  FetchAuthority,
  FetchRequest,
  HandleKind,
  HandleRef,
  InitInput,
  Recoverability,
  ScopeEnterRequest,
  TaskCancelRequest,
  TaskSpawnRequest,
  WasmValue,
  WebSocketCancelRequest,
  WebSocketCloseRequest,
  WebSocketOpenRequest,
  WebSocketRecvRequest,
  WebSocketSendRequest,
  WebTransportCancelRequest,
  WebTransportBidirectionalStream,
  WebTransportByteStream,
  WebTransportCloseRequest,
  WebTransportOpenRequest,
  WebTransportReadableStream,
  WebTransportRecvRequest,
  WebTransportSendRequest,
  WebTransportStreamAcceptRequest,
  WebTransportStreamOpenRequest,
  WebTransportStreamRead,
  WebTransportWritableStream,
};
export {
  abiFingerprint,
  abiMetadata,
  abiVersion,
  BaseHandle,
  BUDGET_BOUNDS,
  CANCELLATION_PHASE_ORDER,
  CoreCancellationToken,
  CoreFetchHandle,
  CoreRegionHandle,
  CoreRuntimeHandle,
  CoreTaskHandle,
  createBudget,
  ERROR_CODES,
  fetchRequest,
  initWasm as init,
  OutcomeFactory as Outcome,
  RECOVERABILITY_LEVELS,
  rawBindings,
  runtimeClose,
  runtimeCreate,
  scopeClose,
  scopeEnter,
  taskCancel,
  taskJoin,
  taskSpawn,
  websocketClose,
  websocketOpen,
  websocketRecv,
  websocketSend,
  webtransportCancel,
  webtransportClose,
  webtransportOpen,
  webtransportRecv,
  webtransportSend,
};

export type BrowserAbiMetadata = typeof abiMetadata;
type BrowserOutcome<T = unknown> = import("@asupersync/browser-core").Outcome<T, AbiFailure>;

export interface BrowserRuntimeOptions {
  wasmInput?: InitInput;
  consumerVersion?: AbiVersion | null;
  eagerInit?: boolean;
  /** Default-deny grant for RegionHandle.fetch and fetchRequest. */
  fetchAuthority?: FetchAuthority;
  /** Default-deny grant for RegionHandle.connectWebSocket, connectWebSocketSession and openWebSocket. */
  webSocketAuthority?: BrowserWebSocketAuthority;
  /** Default-deny grant for RegionHandle.openWebTransport. */
  webTransportAuthority?: BrowserWebTransportAuthority;
  globalObject?: Record<string, unknown>;
  preferredLane?: BrowserExecutionLane | null;
  healthPolicy?: Partial<BrowserLaneHealthPolicy>;
  healthScopeKey?: string | null;
  now?: () => number;
}

export interface BrowserScopeOptions {
  label?: string;
  consumerVersion?: AbiVersion | null;
}

/** A JavaScript operation whose lifetime belongs to a browser region. */
export interface BrowserOperationHandle<T> {
  /** First terminal result, after callback settlement and ABI publication. */
  readonly completed: Promise<BrowserOutcome<T>>;
  /** Abort the operation and join its retirement. Retry a refused ledger publication here. */
  cancel(): Promise<BrowserOutcome<void>>;
}

/** Return every asynchronous effect that this task group must join. */
export type BrowserTaskWork<T> = (signal: AbortSignal) => T | PromiseLike<T>;

/** Only a returned retry decision permits another invocation. */
export type BrowserRetryDecision<T, E> =
  | { readonly kind: "success"; readonly value: T }
  | { readonly kind: "failed"; readonly error: E }
  | { readonly kind: "retry"; readonly error: E };

export type BrowserRetryResult<T, E> =
  | { readonly status: "succeeded"; readonly attempts: number; readonly value: T }
  | { readonly status: "failed" | "exhausted"; readonly attempts: number; readonly error: E };

export interface BrowserSleepOptions extends BrowserScopeOptions {
  /** Borrowed, unmodified same-realm native signal. Its reason is not inspected. */
  signal?: AbortSignal | null;
}

export const BROWSER_TASK_MAP_LIMITS = Object.freeze({
  maxInputs: 65_536,
  maxConcurrency: 64,
  defaultConcurrency: 4,
});

export interface BrowserTaskMapOptions extends BrowserScopeOptions {
  /** Maximum admitted, not-yet-retired mapper tasks. Default 4; integer in 1..64. */
  concurrency?: number;
}

export type BrowserTaskMapper<T, R> = (value: T, index: number, signal: AbortSignal) => R | PromiseLike<R>;

/** A producer whose terminal receipt also joins work outside its readable. */
export interface BrowserTaskStreamSource<T> {
  readonly readable: ReadableStream<T>;
  readonly closed: Promise<BrowserOutcome<void>>;
  /** Join producer cleanup; a failed receipt must remain retryable here. */
  cancel(reason?: string): Promise<BrowserOutcome<void>>;
}

export interface BrowserTaskStreamOptions extends BrowserTaskMapOptions {
  /** Maximum admitted values, default Number.MAX_SAFE_INTEGER. An extra read may discover overflow or EOF. */
  maxInputs?: number;
}

export type BrowserTaskStreamFailure = Exclude<BrowserOutcome<never>, { outcome: "ok" }>;

/** The strongest terminal outcome, with all observed independent failures. */
export type BrowserTaskStreamCompletion = BrowserOutcome<void> & {
  readonly failures: readonly BrowserTaskStreamFailure[];
};

export interface BrowserTaskStreamHandle<T> extends BrowserTaskStreamSource<T> {
  readonly closed: Promise<BrowserTaskStreamCompletion>;
}

/** A failed stream read or consumer cancellation attempt, with its receipt. */
export class BrowserTaskStreamError extends Error {
  readonly code = "ASUPERSYNC_BROWSER_TASK_STREAM_FAILED";
  declare readonly outcome: BrowserTaskStreamCompletion;

  constructor(outcome: BrowserTaskStreamCompletion) {
    super("Browser task stream failed; inspect outcome and retry cancel() after a retirement refusal.");
    this.name = "BrowserTaskStreamError";
    Object.defineProperty(this, "outcome", { value: outcome });
  }
}

export const BROWSER_TASK_CHANNEL_LIMITS = Object.freeze({
  maxCapacity: 65_536,
  defaultCapacity: 16,
  maxPendingSends: 64,
  maxPendingReceives: 64,
});

export interface BrowserTaskChannelOptions extends BrowserScopeOptions {
  /** Buffered values plus granted reservations, from 1 through 65,536. Defaults to 16. */
  capacity?: number;
  /** Shared pending send/reserve waits, from 0 through 64. Defaults to 64. */
  maxPendingSends?: number;
  /** Pending receive waits, from 0 through 64. Defaults to 64. */
  maxPendingReceives?: number;
}

export interface BrowserTaskChannelWaitOptions {
  /** Borrowed, unmodified same-realm native signal. Its reason is not inspected. */
  signal?: AbortSignal | null;
}

export type BrowserTaskChannelRead<T> = { readonly done: true }
  | { readonly done: false; readonly value: T };

/** One host-side capacity credit. Aliases share one commit/release state. */
export interface BrowserTaskChannelPermit<T> {
  /** Accept a value synchronously, at most once; later cancellation cannot retract it. */
  commit(value: T): BrowserOutcome<void>;
  /** Return unused capacity. Idempotent, including after commit or owner cancellation. */
  release(): BrowserOutcome<void>;
}

/** A JavaScript queue owned by an SDK task; not a Rust-channel or obligation ABI. */
export interface BrowserTaskChannel<T> extends BrowserOperationHandle<void> {
  /** Wait for FIFO buffer admission. Success does not imply the value was consumed. */
  send(value: T, options?: BrowserTaskChannelWaitOptions): Promise<BrowserOutcome<void>>;
  /** Wait for capacity before producing a value. The signal cancels only the wait, not a granted permit. */
  reserve(options?: BrowserTaskChannelWaitOptions): Promise<BrowserOutcome<BrowserTaskChannelPermit<T>>>;
  /** Receive once, or observe EOF after sender close, permit retirement and buffered-value drain. */
  receive(options?: BrowserTaskChannelWaitOptions): Promise<BrowserOutcome<BrowserTaskChannelRead<T>>>;
  /** Fence sends/reservations and reject pending admission; granted permits can still commit or release. */
  closeSender(): BrowserOutcome<void>;
}

export interface BrowserTaskRaceWinner<T> {
  /** Input index of the first observed successful completion. */
  readonly index: number;
  /** The exact callback value; Outcome-shaped values remain ordinary values. */
  readonly value: T;
}

/** A branch may decline to contribute a value without failing its task. */
export type BrowserTaskVote<T> =
  | { readonly accepted: true; readonly value: T }
  | { readonly accepted: false };

export interface BrowserTaskQuorumResult<T> {
  readonly status: "satisfied" | "insufficient";
  readonly required: number;
  /** Accepted votes observed before selection stopped, in observed order. */
  readonly votes: readonly { readonly index: number; readonly value: T }[];
}

export type BrowserScopeBodyCompletion<T = unknown> =
  | { readonly kind: "returned"; readonly outcome: BrowserOutcome<T> }
  | { readonly kind: "threw"; readonly error: unknown };

/** A failed asynchronous owner-close attempt, with its original body result. */
export class BrowserScopeCleanupError<T = unknown> extends Error {
  readonly code = "ASUPERSYNC_BROWSER_SCOPE_CLEANUP_FAILED";
  declare readonly cleanupOutcome: Exclude<BrowserOutcome<void>, { outcome: "ok" }>;
  declare readonly scope: RegionHandle;
  declare readonly bodyCompletion: BrowserScopeBodyCompletion<T>;

  constructor(
    scope: RegionHandle,
    cleanupOutcome: Exclude<BrowserOutcome<void>, { outcome: "ok" }>,
    bodyCompletion: BrowserScopeBodyCompletion<T>,
  ) {
    super("Browser scope cleanup failed; inspect cleanupOutcome and retry scope.closeAsync().");
    this.name = "BrowserScopeCleanupError";
    // Keep authority tokens and arbitrary application payloads out of ordinary
    // error serialization. Preserve the exact objects for explicit inspection.
    Object.defineProperties(this, {
      cleanupOutcome: { value: cleanupOutcome },
      scope: { value: scope },
      bodyCompletion: { value: Object.freeze(bodyCompletion) },
    });
  }
}

export interface BrowserSdkDiagnostics {
  abiVersion: AbiVersion;
  abiFingerprint: string;
  abiMetadata: BrowserAbiMetadata;
  consumerVersion: AbiVersion | null;
  executionLadder: BrowserExecutionLadderDiagnostics;
}

export interface CancellationTokenOptions {
  kind: string;
  message?: string;
  consumerVersion?: AbiVersion | null;
}

export interface BrowserCapabilitySnapshot {
  hasAbortController: boolean;
  hasBroadcastChannel: boolean;
  hasDocument: boolean;
  hasFetch: boolean;
  hasIndexedDb: boolean;
  hasLocalStorage: boolean;
  hasMessageChannel: boolean;
  hasReadableStream: boolean;
  hasWebAssembly: boolean;
  hasWebTransport: boolean;
  hasWebSocket: boolean;
  hasWindow: boolean;
  hasWritableStream: boolean;
}

export type BrowserRuntimeSupportClass = "direct_runtime_supported" | "unsupported";

export type BrowserRuntimeContext =
  | "browser_main_thread"
  | "dedicated_worker"
  | "service_worker"
  | "shared_worker"
  | "unknown";

export type BrowserRuntimeSupportReason =
  | "missing_global_this"
  | "service_worker_not_yet_shipped"
  | "shared_worker_not_yet_shipped"
  | "unsupported_runtime_context"
  | "missing_webassembly"
  | "supported";

export interface BrowserRuntimeSupportDiagnostics {
  supported: boolean;
  packageName: "@asupersync/browser";
  supportClass: BrowserRuntimeSupportClass;
  runtimeContext: BrowserRuntimeContext;
  reason: BrowserRuntimeSupportReason;
  message: string;
  guidance: string[];
  capabilities: BrowserCapabilitySnapshot;
}

export const BROWSER_EXECUTION_POLICY_SCHEMA_VERSION = "wasm-browser-execution-ladder-v1";
export const BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE = "lane.browser.main_thread.direct_runtime";
export const BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE =
  "lane.browser.dedicated_worker.direct_runtime";
export const BROWSER_UNSUPPORTED_LANE = "lane.unsupported";

export type BrowserExecutionHostRole =
  | "browser_main_thread"
  | "dedicated_worker"
  | "service_worker"
  | "shared_worker"
  | "non_browser_or_unknown";

export type BrowserExecutionLane =
  | typeof BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE
  | typeof BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE
  | typeof BROWSER_UNSUPPORTED_LANE;

export type BrowserExecutionLaneKind = "direct_runtime" | "unsupported";

export type BrowserExecutionReasonCode =
  | "supported"
  | "candidate_host_role_mismatch"
  | "candidate_prerequisite_missing"
  | "candidate_lane_unhealthy"
  | "demote_due_to_lane_health"
  | "downgrade_to_server_bridge"
  | "downgrade_to_edge_bridge"
  | "downgrade_to_websocket_or_fetch"
  | "downgrade_to_export_bytes_for_download"
  | "service_worker_direct_runtime_not_shipped"
  | "shared_worker_direct_runtime_not_shipped"
  | "shared_array_buffer_requires_cross_origin_isolation"
  | "missing_global_this"
  | "missing_webassembly"
  | "unsupported_runtime_context"
  | "non_browser_runtime";

export type BrowserExecutionLaneReason = BrowserExecutionReasonCode;

export type BrowserLaneHealthStatus = "healthy" | "retrying" | "demoted";

export type BrowserLaneHealthTrigger =
  | "runtime_init_failure"
  | "worker_bootstrap_timeout"
  | "worker_crash"
  | "replay_integrity_failure"
  | "prerequisite_drift"
  | "overload_instability"
  | "manual_reset";

export interface BrowserLaneHealthPolicy {
  maxConsecutiveFailures: number;
  cooldownMs: number;
}

export interface BrowserLaneHealthSnapshot {
  laneId: BrowserExecutionLane;
  status: BrowserLaneHealthStatus;
  failureCount: number;
  retryBudgetRemaining: number;
  cooldownMs: number;
  cooldownUntilMs: number | null;
  lastTrigger: BrowserLaneHealthTrigger | null;
  lastMessage: string | null;
  lastTransitionAtMs: number | null;
  demotedToLaneId: BrowserExecutionLane | null;
}

export interface BrowserLaneHealthDiagnostics extends BrowserLaneHealthSnapshot {
  scopeKey: string;
}

export interface BrowserLaneHealthOptions {
  globalObject?: Record<string, unknown>;
  laneId?: BrowserExecutionLane;
  healthPolicy?: Partial<BrowserLaneHealthPolicy>;
  healthScopeKey?: string | null;
  now?: () => number;
}

export interface BrowserLaneHealthEventOptions extends BrowserLaneHealthOptions {
  trigger: Exclude<BrowserLaneHealthTrigger, "manual_reset">;
  message?: string;
}

export interface BrowserExecutionLaneCandidate {
  laneId: BrowserExecutionLane;
  laneKind: BrowserExecutionLaneKind;
  laneRank: number;
  hostRole: BrowserExecutionHostRole;
  supportClass: BrowserRuntimeSupportClass;
  fallbackLaneId: BrowserExecutionLane | null;
  available: boolean;
  selected: boolean;
  reasonCode: BrowserExecutionReasonCode;
  message: string;
  guidance: string[];
}

export interface BrowserExecutionLadderDiagnostics {
  supported: boolean;
  preferredLane: BrowserExecutionLane | null;
  selectedLane: BrowserExecutionLane;
  laneId: BrowserExecutionLane;
  laneKind: BrowserExecutionLaneKind;
  laneRank: number;
  hostRole: BrowserExecutionHostRole;
  supportClass: BrowserRuntimeSupportClass;
  runtimeContext: BrowserRuntimeContext;
  reason: BrowserExecutionReasonCode;
  reasonCode: BrowserExecutionReasonCode;
  message: string;
  guidance: string[];
  fallbackLaneId: BrowserExecutionLane | null;
  downgradeOrder: BrowserExecutionLane[];
  policySchemaVersion: typeof BROWSER_EXECUTION_POLICY_SCHEMA_VERSION;
  reproCommand: string;
  candidates: BrowserExecutionLaneCandidate[];
  health: BrowserLaneHealthDiagnostics;
  runtimeSupport: BrowserRuntimeSupportDiagnostics;
  capabilities: BrowserCapabilitySnapshot;
}

export interface BrowserRuntimeSelectionResult {
  executionLadder: BrowserExecutionLadderDiagnostics;
  runtime: BrowserRuntime | null;
  outcome: BrowserOutcome<BrowserRuntime> | null;
}

export interface BrowserScopeSelectionResult {
  executionLadder: BrowserExecutionLadderDiagnostics;
  runtime: BrowserRuntime | null;
  scope: RegionHandle | null;
  outcome: BrowserOutcome<RegionHandle> | null;
}

export const BROWSER_UNSUPPORTED_RUNTIME_CODE = "ASUPERSYNC_BROWSER_UNSUPPORTED_RUNTIME";
export const BROWSER_WEBTRANSPORT_UNSUPPORTED_CODE = "ASUPERSYNC_BROWSER_WEBTRANSPORT_UNSUPPORTED";
export const BROWSER_STORAGE_UNSUPPORTED_CODE = "ASUPERSYNC_BROWSER_STORAGE_UNSUPPORTED";
export const BROWSER_STORAGE_OPERATION_FAILED_CODE = "ASUPERSYNC_BROWSER_STORAGE_OPERATION_FAILED";
export const BROWSER_ARTIFACT_OPERATION_FAILED_CODE =
  "ASUPERSYNC_BROWSER_ARTIFACT_OPERATION_FAILED";
export const BROWSER_ARTIFACT_DOWNLOAD_UNSUPPORTED_CODE =
  "ASUPERSYNC_BROWSER_ARTIFACT_DOWNLOAD_UNSUPPORTED";

export type BrowserWebTransportSupportReason =
  | BrowserRuntimeSupportReason
  | "missing_webtransport"
  | "missing_datagrams";

export interface BrowserWebTransportSupportDiagnostics {
  supported: boolean;
  runtimeContext: BrowserRuntimeContext;
  reason: BrowserWebTransportSupportReason;
  message: string;
  guidance: string[];
  capabilities: BrowserCapabilitySnapshot;
}

/** Explicit authority for new browser-native WebTransport sessions. */
export interface BrowserWebTransportAuthority {
  /** Exact https: origins; empty by default. Wildcards and URL paths are refused. */
  allowedOrigins?: readonly string[];
}

export interface BrowserWebTransportOpenOptions {
  allowPooling?: boolean;
  cancelKind?: string;
  closeCode?: number;
  congestionControl?: "default" | "low-latency" | "throughput";
  label?: string;
  requireUnreliableDatagrams?: boolean;
}

export interface BrowserWebTransportCloseOptions {
  closeCode?: number;
  reason?: string;
}

export type BrowserWebTransportPayload = Uint8Array | ArrayBuffer | ArrayBufferView | number[];

export type BrowserStorageBackend = "indexeddb" | "localstorage";

export type BrowserStorageSupportReason =
  | BrowserRuntimeSupportReason
  | "missing_indexeddb"
  | "missing_local_storage";

export interface BrowserStorageSupportDiagnostics {
  supported: boolean;
  backend: BrowserStorageBackend;
  runtimeContext: BrowserRuntimeContext;
  reason: BrowserStorageSupportReason;
  message: string;
  guidance: string[];
  capabilities: BrowserCapabilitySnapshot;
}

export interface BrowserIndexedDbBlockedProgress {
  backend: "indexeddb";
  dbName: string;
  reason: "blocked_upgrade";
  storeName: string;
  version: number;
}

export interface BrowserStorageAuthority {
  /** Missing or empty grants deny access when a policy is supplied. */
  readonly allowedBackends?: readonly BrowserStorageBackend[];
  /** Exact namespace, prefix:* (including prefix itself), or *. */
  readonly allowedNamespaces?: readonly string[];
  readonly allowedOperations?: readonly BrowserStorageOperation[];
}

export interface BrowserStoragePolicyLimits {
  readonly maxNamespaceBytes: number;
  readonly maxKeyBytes: number;
  readonly maxValueBytes: number;
  readonly maxEntriesPerNamespace: number;
  /** UTF-8 namespace + UTF-8 key + value bytes, charged once per entry. */
  readonly maxBytesPerNamespace: number;
}

export interface BrowserStoragePolicy {
  readonly authority?: BrowserStorageAuthority;
  readonly limits?: Partial<BrowserStoragePolicyLimits>;
}

export const BROWSER_STORAGE_POLICY_DEFAULTS: Readonly<BrowserStoragePolicyLimits> = Object.freeze({
  maxNamespaceBytes: 128,
  maxKeyBytes: 256,
  maxValueBytes: 1_048_576,
  maxEntriesPerNamespace: 10_000,
  maxBytesPerNamespace: 5_242_880,
});

export type BrowserStoragePolicyFailureReason =
  | "backend_denied" | "namespace_denied" | "operation_denied"
  | "namespace_too_large" | "key_too_large" | "value_too_large"
  | "entries_exceeded" | "bytes_exceeded" | "coordination_unavailable"
  | "invalid_stored_data" | "transaction_finished";

export class BrowserStoragePolicyError extends Error {
  readonly code = "ASUPERSYNC_BROWSER_STORAGE_POLICY_DENIED";
  constructor(readonly reason: BrowserStoragePolicyFailureReason) {
    super("Browser storage policy denied the operation: " + reason + ".");
    this.name = "BrowserStoragePolicyError";
    BROWSER_STORAGE_POLICY_ERRORS.add(this);
  }
}

export interface BrowserStorageOptions {
  /** Omit to preserve legacy behavior. A supplied policy is snapshotted and defaults to deny. */
  policy?: BrowserStoragePolicy;
  backend?: BrowserStorageBackend;
  dbName?: string;
  globalObject?: Record<string, unknown>;
  onIndexedDbBlocked?: (progress: BrowserIndexedDbBlockedProgress) => void;
  storeName?: string;
  version?: number;
}

export type BrowserStorageValue = Uint8Array | ArrayBuffer | ArrayBufferView | number[];

export interface BrowserStorageExchange {
  readonly key: string;
  /** null requires an absent key; an empty byte value requires a present key. */
  readonly expected: BrowserStorageValue | null;
  /** null deletes the key after every expectation in the batch matches. */
  readonly replacement: BrowserStorageValue | null;
}

export interface BrowserStorageExchangeOptions {
  readonly signal?: AbortSignal | null;
  /** 1..1024 exchanges; defaults to 64. Empty batches are rejected. */
  readonly maxExchanges?: number;
  /** 0..16 MiB for each expected, replacement and observed value; defaults to 1 MiB. */
  readonly maxValueBytes?: number;
  /**
   * 1..64 MiB for input/observed bytes plus UTF-8 namespace and key per exchange;
   * defaults to 8 MiB. Namespace policy checks have their own retained limits.
   */
  readonly maxTotalBytes?: number;
}

export const BROWSER_STORAGE_EXCHANGE_DEFAULTS = Object.freeze({
  maxExchanges: 64,
  maxValueBytes: 1_048_576,
  maxTotalBytes: 8_388_608,
});

export interface BrowserStorageExchangeResult {
  /** True only after the native transaction commits every replacement. */
  readonly exchanged: boolean;
  /** Owned observations in input order, also returned when a predicate mismatches. */
  readonly previous: readonly (Uint8Array | null)[];
}

export type BrowserStorageExchangeFailureReason =
  | "unsupported_backend" | "value_too_large" | "bytes_exceeded"
  | "cancelled" | "transaction_failed";

export class BrowserStorageExchangeError extends Error {
  readonly code = "ASUPERSYNC_BROWSER_STORAGE_EXCHANGE_FAILED";
  constructor(readonly reason: BrowserStorageExchangeFailureReason, cause?: unknown) {
    super("Browser storage exchange failed: " + reason + ".");
    this.name = reason === "cancelled" ? "AbortError" : "BrowserStorageExchangeError";
    if (cause !== undefined) Object.defineProperty(this, "cause", { value: cause, configurable: true });
  }
}

export type BrowserStorageOperation = "get" | "set" | "delete" | "list_keys" | "clear_namespace";

export type BrowserStorageOperationFailureReason =
  | "unsupported_environment"
  | "blocked_upgrade"
  | "access_denied"
  | "quota_exceeded"
  | "transaction_failed"
  | "transaction_aborted"
  | "request_failed";

export interface BrowserStorageOperationDiagnostics {
  backend: BrowserStorageBackend;
  operation: BrowserStorageOperation;
  namespace: string;
  key?: string;
  reason: BrowserStorageOperationFailureReason;
  message: string;
  guidance: string[];
  runtimeContext: BrowserRuntimeContext;
  capabilities: BrowserCapabilitySnapshot;
}

export type BrowserArtifactKind = "trace" | "crashpack" | "evidence" | "custom";

export type BrowserArtifactFormat = "binary" | "json" | "text";

export type BrowserArtifactOperation =
  | "persist"
  | "list"
  | "export"
  | "export_archive"
  | "import_archive"
  | "delete"
  | "clear"
  | "download"
  | "download_archive";

export type BrowserArtifactFailureReason =
  | "unsupported_environment"
  | "payload_too_large"
  | "quota_exceeded"
  | "artifact_not_found"
  | "artifact_conflict"
  | "invalid_archive"
  | "storage_failed"
  | "serialization_failed"
  | "corrupt_index"
  | "download_unavailable";

export interface BrowserArtifactRetentionPolicy {
  maxArtifacts: number;
  maxTotalBytes: number;
  maxArtifactBytes: number;
  quotaStrategy: "evict_oldest" | "fail";
}

export interface BrowserArtifactStoreOptions extends BrowserStorageOptions {
  namespace?: string;
  retention?: Partial<BrowserArtifactRetentionPolicy>;
}

export type BrowserArtifactValue = BrowserStorageValue | string | object | number | boolean | null;

export interface BrowserArtifactPersistRequest {
  kind: BrowserArtifactKind;
  value: BrowserArtifactValue;
  id?: string;
  filename?: string;
  format?: BrowserArtifactFormat;
  contentType?: string;
  tags?: string[];
}

export interface BrowserArtifactRecord {
  id: string;
  kind: BrowserArtifactKind;
  format: BrowserArtifactFormat;
  filename: string;
  contentType: string;
  byteLength: number;
  sequence: number;
  tags: string[];
}

export interface BrowserArtifactPersistResult {
  artifact: BrowserArtifactRecord;
  evictedArtifactIds: string[];
  totalArtifacts: number;
  totalBytes: number;
}

export interface BrowserArtifactExport {
  artifact: BrowserArtifactRecord;
  bytes: Uint8Array;
  blob: Blob | null;
  contentType: string;
  filename: string;
}

export interface BrowserArtifactArchiveEntry {
  artifact: BrowserArtifactRecord;
  payloadBase64: string;
}

export interface BrowserArtifactArchive {
  schemaVersion: 1;
  namespace: string;
  retention: BrowserArtifactRetentionPolicy;
  artifacts: BrowserArtifactArchiveEntry[];
}

export interface BrowserArtifactArchiveExport {
  archive: BrowserArtifactArchive;
  bytes: Uint8Array;
  blob: Blob | null;
  contentType: "application/json";
  filename: string;
}

export interface BrowserArtifactArchiveImportOptions {
  /** Existing IDs are rejected unless replacement is explicitly selected. */
  conflict?: "fail" | "replace";
}

export interface BrowserArtifactArchiveImportResult {
  /** Imported records, newest first, with sequences allocated by this store. */
  artifacts: BrowserArtifactRecord[];
  evictedArtifactIds: string[];
  totalArtifacts: number;
  totalBytes: number;
}

export interface BrowserArtifactOperationDiagnostics {
  backend: BrowserStorageBackend;
  namespace: string;
  operation: BrowserArtifactOperation;
  artifactId?: string;
  reason: BrowserArtifactFailureReason;
  message: string;
  guidance: string[];
  runtimeContext: BrowserRuntimeContext;
  capabilities: BrowserCapabilitySnapshot;
}

export const BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID = "wasm-service-worker-broker-contract-v1";
export const BROWSER_SERVICE_WORKER_BROKER_LANE = "lane.browser.service_worker.broker";
export const BROWSER_BRIDGE_ONLY_FALLBACK_TARGET = "bridge_fallback";
export const BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID =
  "wasm-shared-worker-tenancy-lifecycle-v1";
export const BROWSER_SHARED_WORKER_COORDINATOR_LANE = "lane.browser.shared_worker.coordinator";
export const BROWSER_SHARED_WORKER_COORDINATOR_PROTOCOL =
  "asupersync.browser.shared_worker.handshake.v1";
export const BROWSER_SERVICE_WORKER_BROKER_UNSUPPORTED_CODE =
  "ASUPERSYNC_BROWSER_SERVICE_WORKER_BROKER_UNSUPPORTED";
export const BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED_CODE =
  "ASUPERSYNC_BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED";
export const BROWSER_SHARED_WORKER_COORDINATOR_UNSUPPORTED_CODE =
  "ASUPERSYNC_BROWSER_SHARED_WORKER_COORDINATOR_UNSUPPORTED";

export type BrowserServiceWorkerBrokerRequestedLane = typeof BROWSER_SERVICE_WORKER_BROKER_LANE;

export type BrowserServiceWorkerBrokerFallbackTarget =
  | typeof BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE
  | typeof BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE
  | typeof BROWSER_BRIDGE_ONLY_FALLBACK_TARGET;

export type BrowserServiceWorkerBrokerLifecycleState =
  | "cold_start"
  | "validating_scope"
  | "reconciling_durable_state"
  | "brokering"
  | "draining"
  | "quiescent"
  | "terminated";

export type BrowserServiceWorkerBrokerSupportReason =
  | "supported"
  | "service_worker_api_missing"
  | "service_worker_registration_scope_mismatch"
  | "service_worker_controller_missing_when_required"
  | "app_namespace_mismatch"
  | "app_version_major_mismatch"
  | "broker_protocol_version_mismatch"
  | "durable_store_unavailable_for_restartable_profile"
  | "capability_manifest_mismatch_on_restart"
  | "background_event_kind_outside_broker_contract"
  | "broker_bootstrap_failure"
  | "broker_restart_reconciliation_failed"
  | "worker_reclaimed_by_browser"
  | "lane_health_demoted";

export type BrowserServiceWorkerBrokerOperation =
  | "read_registration"
  | "write_registration"
  | "clear_registration"
  | "set_lifecycle"
  | "list_work"
  | "persist_work"
  | "complete_work"
  | "claim_work"
  | "delete_work"
  | "list_handoffs"
  | "persist_handoff"
  | "clear_state";

export type BrowserServiceWorkerBrokerFailureReason =
  | BrowserServiceWorkerBrokerSupportReason
  | "pending_capacity_exhausted"
  | "storage_failed"
  | "serialization_failed";

export interface BrowserServiceWorkerBrokerAdmissionTuple {
  origin: string;
  registrationScope: string;
  appNamespace: string;
  appVersionMajor: number;
  brokerProtocolVersion: number;
  runProfile: string;
}

export interface BrowserServiceWorkerBrokerSupportOptions {
  allowBrowserMainThreadFallback?: boolean;
  allowDedicatedWorkerFallback?: boolean;
  appNamespace?: string | null;
  appVersionMajor?: number | null;
  backend?: BrowserStorageBackend;
  brokerProtocolVersion?: number | null;
  controllerPresent?: boolean;
  expectedAppNamespace?: string | null;
  expectedAppVersionMajor?: number | null;
  expectedBrokerProtocolVersion?: number | null;
  expectedRegistrationScope?: string | null;
  globalObject?: Record<string, unknown>;
  origin?: string | null;
  registrationScope?: string | null;
  requireController?: boolean;
  runProfile?: string | null;
}

export interface BrowserServiceWorkerBrokerSupportDiagnostics {
  supported: boolean;
  contractId: typeof BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID;
  requestedLane: BrowserServiceWorkerBrokerRequestedLane;
  fallbackTarget: BrowserServiceWorkerBrokerFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
  downgradeOrder: BrowserServiceWorkerBrokerFallbackTarget[];
  backend: BrowserStorageBackend;
  hostRole: BrowserExecutionHostRole;
  runtimeContext: BrowserRuntimeContext;
  reason: BrowserServiceWorkerBrokerSupportReason;
  message: string;
  guidance: string[];
  origin: string | null;
  registrationScope: string | null;
  controllerPresent: boolean;
  appNamespace: string | null;
  appVersionMajor: number | null;
  brokerProtocolVersion: number | null;
  runProfile: string;
  directRuntimeReason: BrowserRuntimeSupportReason;
  directExecutionReasonCode: BrowserExecutionReasonCode;
  runtimeSupport: BrowserRuntimeSupportDiagnostics;
  capabilities: BrowserCapabilitySnapshot;
}

export interface BrowserServiceWorkerBrokerStoreOptions extends BrowserStorageOptions {
  allowBrowserMainThreadFallback?: boolean;
  allowDedicatedWorkerFallback?: boolean;
  now?: () => number;
  namespace?: string;
}

export interface BrowserServiceWorkerBrokerRegistrationRequest {
  /** Maximum pending work IDs. Omit to retain an existing registration's policy. */
  maxPendingWork?: number;
  admission: BrowserServiceWorkerBrokerAdmissionTuple;
  capabilityManifestVersion: string;
  controllerPresent?: boolean;
  lifecycleState?: BrowserServiceWorkerBrokerLifecycleState;
}

export interface BrowserServiceWorkerBrokerRegistration {
  /** Persisted admission limit, absent on registrations without a configured limit. */
  maxPendingWork?: number;
  contractId: typeof BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID;
  requestedLane: BrowserServiceWorkerBrokerRequestedLane;
  fallbackTarget: BrowserServiceWorkerBrokerFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
  downgradeOrder: BrowserServiceWorkerBrokerFallbackTarget[];
  backend: BrowserStorageBackend;
  admission: BrowserServiceWorkerBrokerAdmissionTuple;
  capabilityManifestVersion: string;
  lifecycleState: BrowserServiceWorkerBrokerLifecycleState;
  controllerPresent: boolean;
  directExecutionReasonCode: BrowserExecutionReasonCode;
  registeredAtMs: number;
  updatedAtMs: number;
}

export interface BrowserServiceWorkerBrokerDescriptorRequest {
  artifactNamespace: string;
  brokerWorkId: string;
  capabilityManifestVersion: string;
  fallbackTarget?: BrowserServiceWorkerBrokerFallbackTarget | null;
  idempotencyKey: string;
  leaseEpoch: number;
  metadata?: Record<string, unknown> | null;
  sourceEventKind: string;
}

export interface BrowserServiceWorkerBrokerDescriptor {
  /** Opaque version for conditional completion, when the host provides crypto.randomUUID(). */
  completionRevision?: string;
  artifactNamespace: string;
  brokerWorkId: string;
  capabilityManifestVersion: string;
  createdAtMs: number;
  fallbackTarget: BrowserServiceWorkerBrokerFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
  idempotencyKey: string;
  leaseEpoch: number;
  metadata: Record<string, unknown> | null;
  requestedLane: BrowserServiceWorkerBrokerRequestedLane;
  sourceEventKind: string;
  updatedAtMs: number;
}

/** A durable work observation, returned by listing, persisting or claiming work. */
export type BrowserServiceWorkerBrokerWorkReceipt = Pick<
  BrowserServiceWorkerBrokerDescriptor, "brokerWorkId" | "leaseEpoch" | "completionRevision"
>;

export interface BrowserServiceWorkerBrokerHandoffRequest {
  artifactNamespace: string;
  brokerWorkId: string;
  capabilityManifestVersion: string;
  fallbackTarget?: BrowserServiceWorkerBrokerFallbackTarget | null;
  idempotencyKey: string;
  leaseEpoch: number;
  metadata?: Record<string, unknown> | null;
  reason?: BrowserServiceWorkerBrokerSupportReason | BrowserExecutionReasonCode;
  sourceEventKind: string;
  targetLane?: BrowserServiceWorkerBrokerFallbackTarget | null;
}

export interface BrowserServiceWorkerBrokerHandoffRecord {
  artifactNamespace: string;
  brokerWorkId: string;
  capabilityManifestVersion: string;
  fallbackTarget: BrowserServiceWorkerBrokerFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
  idempotencyKey: string;
  leaseEpoch: number;
  metadata: Record<string, unknown> | null;
  reason: BrowserServiceWorkerBrokerSupportReason | BrowserExecutionReasonCode;
  recordedAtMs: number;
  requestedLane: BrowserServiceWorkerBrokerRequestedLane;
  sourceEventKind: string;
  targetLane: BrowserServiceWorkerBrokerFallbackTarget;
  targetLaneId: BrowserExecutionLane | null;
}

export interface BrowserServiceWorkerBrokerOperationDiagnostics {
  backend: BrowserStorageBackend;
  namespace: string;
  operation: BrowserServiceWorkerBrokerOperation;
  brokerWorkId?: string;
  reason: BrowserServiceWorkerBrokerFailureReason;
  message: string;
  guidance: string[];
  fallbackTarget: BrowserServiceWorkerBrokerFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
  directExecutionReasonCode: BrowserExecutionReasonCode;
  runtimeContext: BrowserRuntimeContext;
  capabilities: BrowserCapabilitySnapshot;
}

export type BrowserSharedWorkerCoordinatorRequestedLane =
  typeof BROWSER_SHARED_WORKER_COORDINATOR_LANE;

export type BrowserSharedWorkerCoordinatorFallbackTarget =
  | typeof BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE
  | typeof BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE
  | typeof BROWSER_BRIDGE_ONLY_FALLBACK_TARGET;

export type BrowserSharedWorkerCoordinatorLifecycleState =
  | "bootstrapping"
  | "joining"
  | "active"
  | "draining"
  | "quiescent"
  | "terminated";

export type BrowserSharedWorkerCoordinatorSupportReason =
  | "supported"
  | "shared_worker_api_missing"
  | "origin_not_same_origin_or_opaque"
  | "app_namespace_mismatch"
  | "app_version_major_mismatch"
  | "coordinator_protocol_version_mismatch"
  | "durable_store_unavailable_for_recovery_required_profile"
  | "registration_schema_mismatch"
  | "coordinator_bootstrap_failure"
  | "coordinator_crash_or_browser_reclaim"
  | "operator_policy_disabled_shared_worker_lane"
  | "lane_health_demoted";

export interface BrowserSharedWorkerCoordinatorAdmissionTuple {
  origin: string;
  appNamespace: string;
  appVersionMajor: number;
  coordinatorProtocolVersion: number;
  runProfile: string;
}

export interface BrowserSharedWorkerClientRegistration {
  clientInstanceId: string;
  clientEpoch: number;
  clientKind: string;
  clientStartedAtMs: number;
  clientCapabilitySummary: Record<string, unknown> | null;
  clientArtifactNamespace: string;
}

export interface BrowserSharedWorkerCoordinatorFeatureRequest {
  required: string[];
  optional: string[];
}

export type BrowserSharedWorkerFactory = (
  scriptUrl: string,
  workerName: string | null,
) => BrowserSharedWorkerLike;

export interface BrowserSharedWorkerCoordinatorSupportOptions {
  allowBrowserMainThreadFallback?: boolean;
  allowDedicatedWorkerFallback?: boolean;
  appNamespace?: string | null;
  appVersionMajor?: number | null;
  backend?: BrowserStorageBackend;
  coordinatorProtocolVersion?: number | null;
  globalObject?: Record<string, unknown>;
  operatorEnabled?: boolean;
  origin?: string | null;
  runProfile?: string | null;
  scriptUrl?: string | URL | null;
  workerFactory?: BrowserSharedWorkerFactory | null;
  workerName?: string | null;
}

export interface BrowserSharedWorkerCoordinatorSelectionOptions
  extends BrowserRuntimeOptions,
    BrowserSharedWorkerCoordinatorSupportOptions {
  clientArtifactNamespace: string;
  clientCapabilitySummary?: Record<string, unknown> | null;
  clientEpoch?: number;
  clientInstanceId?: string | null;
  clientKind?: string | null;
  clientStartedAtMs?: number;
  handshakeTimeoutMs?: number;
  optionalCoordinatorFeatures?: string[];
  requiredCoordinatorFeatures?: string[];
}

export interface BrowserSharedWorkerCoordinatorSupportDiagnostics {
  supported: boolean;
  contractId: typeof BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID;
  requestedLane: BrowserSharedWorkerCoordinatorRequestedLane;
  fallbackTarget: BrowserSharedWorkerCoordinatorFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
  downgradeOrder: BrowserSharedWorkerCoordinatorFallbackTarget[];
  backend: BrowserStorageBackend;
  hostRole: BrowserExecutionHostRole;
  runtimeContext: BrowserRuntimeContext;
  reason: BrowserSharedWorkerCoordinatorSupportReason;
  message: string;
  guidance: string[];
  origin: string | null;
  appNamespace: string | null;
  appVersionMajor: number | null;
  coordinatorProtocolVersion: number | null;
  runProfile: string;
  scriptUrl: string | null;
  workerName: string | null;
  directRuntimeReason: BrowserRuntimeSupportReason;
  directExecutionReasonCode: BrowserExecutionReasonCode;
  runtimeSupport: BrowserRuntimeSupportDiagnostics;
  capabilities: BrowserCapabilitySnapshot;
}

export interface BrowserSharedWorkerCoordinatorAttachDiagnostics {
  contractId: typeof BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID;
  requestedLane: BrowserSharedWorkerCoordinatorRequestedLane;
  fallbackTarget: BrowserSharedWorkerCoordinatorFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
  admission: BrowserSharedWorkerCoordinatorAdmissionTuple;
  client: BrowserSharedWorkerClientRegistration;
  directExecutionLadder: BrowserExecutionLadderDiagnostics;
  lifecycleState: BrowserSharedWorkerCoordinatorLifecycleState;
  coordinatorFeatures: string[];
  scriptUrl: string;
  workerName: string | null;
}

export interface BrowserSharedWorkerCoordinatorHandshakeRequest {
  type: "asupersync.browser.shared_worker.handshake.request";
  protocol: typeof BROWSER_SHARED_WORKER_COORDINATOR_PROTOCOL;
  contractId: typeof BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID;
  admission: BrowserSharedWorkerCoordinatorAdmissionTuple;
  client: BrowserSharedWorkerClientRegistration;
  requestedFeatures: BrowserSharedWorkerCoordinatorFeatureRequest;
}

export interface BrowserSharedWorkerCoordinatorHandshakeResponse {
  type: "asupersync.browser.shared_worker.handshake.response";
  protocol: typeof BROWSER_SHARED_WORKER_COORDINATOR_PROTOCOL;
  contractId: typeof BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID;
  accepted: boolean;
  reason?: BrowserSharedWorkerCoordinatorSupportReason;
  message?: string;
  guidance?: string[];
  coordinatorFeatures?: string[];
  coordinatorProtocolVersion?: number;
  lifecycleState?: BrowserSharedWorkerCoordinatorLifecycleState;
}

export interface BrowserSharedWorkerCoordinatorSelectionResult {
  selectedMode: "shared_worker" | "fallback";
  support: BrowserSharedWorkerCoordinatorSupportDiagnostics;
  executionLadder: BrowserExecutionLadderDiagnostics;
  reason: BrowserSharedWorkerCoordinatorSupportReason | BrowserExecutionReasonCode;
  message: string;
  guidance: string[];
  coordinator: BrowserSharedWorkerCoordinatorClient | null;
  runtimeSelection: BrowserRuntimeSelectionResult | null;
  fallbackTarget: BrowserSharedWorkerCoordinatorFallbackTarget;
  fallbackLaneId: BrowserExecutionLane | null;
}

export const BROWSER_NATIVE_MESSAGING_CONTRACT_ID = "browser-native-messaging-api-v1";
export const BROWSER_NATIVE_MESSAGING_UNSUPPORTED_CODE =
  "ASUPERSYNC_BROWSER_NATIVE_MESSAGING_UNSUPPORTED";
export const BROWSER_NATIVE_MESSAGING_OPERATION_FAILED_CODE =
  "ASUPERSYNC_BROWSER_NATIVE_MESSAGING_OPERATION_FAILED";
export const BROWSER_NATIVE_STREAM_CONTRACT_ID = "browser-native-stream-api-v1";
export const BROWSER_NATIVE_STREAM_UNSUPPORTED_CODE =
  "ASUPERSYNC_BROWSER_NATIVE_STREAM_UNSUPPORTED";
export const BROWSER_NATIVE_STREAM_OPERATION_FAILED_CODE =
  "ASUPERSYNC_BROWSER_NATIVE_STREAM_OPERATION_FAILED";

export type BrowserNativeMessagingSurface =
  | "message_channel"
  | "message_port"
  | "broadcast_channel";

export type BrowserNativeMessagingSupportClass = "direct_runtime_supported" | "unsupported";

export type BrowserNativeMessagingReason =
  | BrowserRuntimeSupportReason
  | "capability_not_granted"
  | "degraded_mode_denied"
  | "missing_message_channel"
  | "missing_broadcast_channel";

export type BrowserNativeMessagingState = "open" | "closed" | "aborted" | "detached" | "errored";

export type BrowserNativeMessagingRedactionPolicy = "metadata_only" | "omit_payloads";

export interface BrowserNativeMessagingCapability {
  capabilityGranted: boolean;
  degradedMode?: boolean;
  redactionPolicy?: BrowserNativeMessagingRedactionPolicy;
}

export interface BrowserNativeMessagingSupportOptions {
  capability?: BrowserNativeMessagingCapability | null;
  globalObject?: Record<string, unknown>;
}

export interface BrowserNativeMessagingSupportDiagnostics {
  supported: boolean;
  contractId: typeof BROWSER_NATIVE_MESSAGING_CONTRACT_ID;
  surface: BrowserNativeMessagingSurface;
  runtimeContext: BrowserRuntimeContext;
  capabilityGranted: boolean;
  degradedMode: boolean;
  supportClass: BrowserNativeMessagingSupportClass;
  reason: BrowserNativeMessagingReason;
  reasonCode: BrowserNativeMessagingReason;
  message: string;
  guidance: string[];
  redactionPolicy: BrowserNativeMessagingRedactionPolicy;
  capabilities: BrowserCapabilitySnapshot;
}

export interface BrowserNativeMessagingOperationDiagnostics {
  surface: BrowserNativeMessagingSurface;
  operation: string;
  state: BrowserNativeMessagingState;
  reason: "closed" | "aborted" | "detached" | "errored" | "messageerror";
  message: string;
  guidance: string[];
  runtimeContext: BrowserRuntimeContext;
  firstFailure: string | null;
}

export interface BrowserMessagePortOptions extends BrowserNativeMessagingSupportOptions {
  support?: BrowserNativeMessagingSupportDiagnostics | null;
  start?: boolean;
}

export interface BrowserMessageChannelOptions extends BrowserNativeMessagingSupportOptions {
  support?: BrowserNativeMessagingSupportDiagnostics | null;
  startPorts?: boolean;
}

export interface BrowserBroadcastChannelOptions extends BrowserNativeMessagingSupportOptions {
  support?: BrowserNativeMessagingSupportDiagnostics | null;
}

export type BrowserNativeMessageHandler = (message: unknown) => void;

export type BrowserNativeMessageErrorHandler = (
  diagnostics: BrowserNativeMessagingOperationDiagnostics,
) => void;

export const BROWSER_MESSAGE_STREAM_ERROR_CODE = "ASUPERSYNC_BROWSER_MESSAGE_STREAM_FAILED";
export const BROWSER_MESSAGE_STREAM_LIMITS = Object.freeze({
  defaultQueuedMessages: 64,
  maxQueuedMessages: 65_536,
});

export type BrowserMessageStreamFailureReason =
  | "receiver_in_use"
  | "legacy_messages_pending"
  | "message_callback_registered"
  | "receive_in_progress"
  | "message_limit_exceeded"
  | "aborted"
  | "messageerror"
  | "cleanup_failed"
  | "terminal_publication_failed";

export interface BrowserMessageStreamError extends Error {
  code: typeof BROWSER_MESSAGE_STREAM_ERROR_CODE;
  reason: BrowserMessageStreamFailureReason;
}

export interface BrowserMessageStreamOptions {
  /** SDK queue capacity in messages, from 1 to 65,536. Defaults to 64. */
  maxQueuedMessages?: number;
  signal?: AbortSignal;
}

/**
 * Exclusive, FIFO consumption of one browser-native messaging endpoint.
 * At most one next() may wait at a time. Overflow fails and closes the endpoint;
 * the count limit does not bound arbitrary payload bytes or the host's queue.
 * Returning, cancelling, or closing discards queued messages and removes hooks.
 * These are browser-native messages, not Rust executor tasks or flow control.
 */
export interface BrowserMessageStream extends AsyncIterableIterator<unknown> {
  readonly state: "open" | "closed" | "cancelled" | "errored";
  readonly queuedMessages: number;
  readonly maxQueuedMessages: number;
  /** Resolves on close/return, rejects on abort, overflow, or host failure. */
  readonly closed: Promise<void>;
  return(): Promise<IteratorResult<unknown>>;
  /** Stops delivery, closes the endpoint, and waits for cleanup. */
  cancel(reason?: string): Promise<void>;
}

export type BrowserNativeStreamSurface = "readable_stream" | "writable_stream";

export type BrowserNativeStreamSupportClass = "direct_runtime_supported" | "unsupported";

export type BrowserNativeStreamReason =
  | BrowserRuntimeSupportReason
  | "capability_not_granted"
  | "degraded_mode_denied"
  | "missing_readable_stream"
  | "missing_writable_stream";

export type BrowserNativeStreamState =
  | "open"
  | "closed"
  | "cancelled"
  | "aborted"
  | "released"
  | "errored";

export type BrowserNativeStreamRedactionPolicy = "metadata_only" | "omit_payloads";

export type BrowserNativeStreamChunk =
  | Uint8Array
  | ArrayBuffer
  | ArrayBufferView
  | number[]
  | string;

export interface BrowserNativeStreamCapability {
  capabilityGranted: boolean;
  degradedMode?: boolean;
  redactionPolicy?: BrowserNativeStreamRedactionPolicy;
}

export interface BrowserNativeStreamSupportOptions {
  capability?: BrowserNativeStreamCapability | null;
  globalObject?: Record<string, unknown>;
}

export interface BrowserNativeStreamSupportDiagnostics {
  supported: boolean;
  contractId: typeof BROWSER_NATIVE_STREAM_CONTRACT_ID;
  surface: BrowserNativeStreamSurface;
  runtimeContext: BrowserRuntimeContext;
  capabilityGranted: boolean;
  degradedMode: boolean;
  supportClass: BrowserNativeStreamSupportClass;
  reason: BrowserNativeStreamReason;
  reasonCode: BrowserNativeStreamReason;
  message: string;
  guidance: string[];
  redactionPolicy: BrowserNativeStreamRedactionPolicy;
  capabilities: BrowserCapabilitySnapshot;
  rustAsyncReadWriteBridge: "substrate_only";
}

export interface BrowserNativeStreamOperationDiagnostics {
  surface: BrowserNativeStreamSurface;
  operation: string;
  state: BrowserNativeStreamState;
  reason:
    | "closed"
    | "cancelled"
    | "aborted"
    | "released"
    | "errored"
    | "read_limit_exceeded"
    | "write_limit_exceeded"
    | "unsupported_chunk";
  message: string;
  guidance: string[];
  runtimeContext: BrowserRuntimeContext;
  firstFailure: string | null;
  bytesRead: number;
  bytesWritten: number;
}

export interface BrowserReadableStreamOptions extends BrowserNativeStreamSupportOptions {
  support?: BrowserNativeStreamSupportDiagnostics | null;
  maxBytes?: number | null;
  autoReleaseLock?: boolean;
}

export interface BrowserWritableStreamOptions extends BrowserNativeStreamSupportOptions {
  support?: BrowserNativeStreamSupportDiagnostics | null;
  maxBytes?: number | null;
  autoReleaseLock?: boolean;
}

const DEDICATED_WORKER_GLOBAL_SCOPE_TAG = "[object DedicatedWorkerGlobalScope]";
const INDEXEDDB_STORAGE_KEY_PREFIX = "asupersync:indexeddb:v1:";
const LOCAL_STORAGE_KEY_PREFIX = "asupersync:storage:v1:";
const DEFAULT_INDEXEDDB_NAME = "asupersync_storage_v1";
const DEFAULT_INDEXEDDB_STORE = "entries";
const DEFAULT_INDEXEDDB_VERSION = 1;
const BROWSER_ARTIFACT_INDEX_KEY = "__artifact_index__";
const BROWSER_ARTIFACT_INDEX_SCHEMA_VERSION = 1;
const DEFAULT_BROWSER_ARTIFACT_NAMESPACE = "runtime_artifacts_v1";
const BROWSER_SERVICE_WORKER_BROKER_REGISTRATION_KEY = "__service_worker_broker_registration__";
const BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX = "broker_work:";
const BROWSER_SERVICE_WORKER_BROKER_HANDOFF_PREFIX = "broker_handoff:";
const DEFAULT_BROWSER_SERVICE_WORKER_BROKER_NAMESPACE = "service_worker_broker_v1";
const DEFAULT_BROWSER_LANE_HEALTH_SCOPE_KEY = "@asupersync/browser::default";
const DEFAULT_BROWSER_LANE_HEALTH_POLICY: BrowserLaneHealthPolicy = {
  maxConsecutiveFailures: 2,
  cooldownMs: 30_000,
};
const DEFAULT_BROWSER_ARTIFACT_RETENTION: BrowserArtifactRetentionPolicy = {
  maxArtifacts: 32,
  maxTotalBytes: 4 * 1024 * 1024,
  maxArtifactBytes: 512 * 1024,
  quotaStrategy: "evict_oldest",
};

interface BrowserArtifactIndexEntry extends BrowserArtifactRecord {
  payloadKey: string;
}

interface BrowserArtifactIndex {
  schemaVersion: number;
  nextSequence: number;
  retention: BrowserArtifactRetentionPolicy;
  entries: BrowserArtifactIndexEntry[];
}

interface BrowserSharedWorkerPortLike {
  addEventListener(type: string, listener: (event: { data?: unknown }) => void): void;
  close?(): void;
  postMessage(message: unknown): void;
  removeEventListener(type: string, listener: (event: { data?: unknown }) => void): void;
  start?(): void;
}

interface BrowserSharedWorkerLike {
  port: BrowserSharedWorkerPortLike;
}

interface BrowserSharedWorkerConstructorLike {
  new (scriptUrl: string, options?: string | { name?: string }): BrowserSharedWorkerLike;
}

interface BrowserSharedWorkerCoordinatorSelectionFailure {
  reason: BrowserSharedWorkerCoordinatorSupportReason;
  message: string;
  guidance: string[];
}

export interface BrowserNativeMessageEventLike {
  data?: unknown;
}

export interface BrowserNativeMessagePortLike {
  addEventListener?(
    type: "message" | "messageerror" | "close",
    listener: (event: BrowserNativeMessageEventLike) => void,
  ): void;
  close?(): void;
  onmessage?: ((event: BrowserNativeMessageEventLike) => void) | null;
  onmessageerror?: ((event: BrowserNativeMessageEventLike) => void) | null;
  onclose?: ((event: BrowserNativeMessageEventLike) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
  removeEventListener?(
    type: "message" | "messageerror" | "close",
    listener: (event: BrowserNativeMessageEventLike) => void,
  ): void;
  start?(): void;
}

export interface BrowserNativeMessageChannelLike {
  port1: BrowserNativeMessagePortLike;
  port2: BrowserNativeMessagePortLike;
}

type BrowserNativeMessageChannelConstructorLike = new () => BrowserNativeMessageChannelLike;

export interface BrowserNativeBroadcastChannelLike {
  addEventListener?(
    type: "message" | "messageerror",
    listener: (event: BrowserNativeMessageEventLike) => void,
  ): void;
  close(): void;
  name: string;
  onmessage?: ((event: BrowserNativeMessageEventLike) => void) | null;
  onmessageerror?: ((event: BrowserNativeMessageEventLike) => void) | null;
  postMessage(message: unknown): void;
  removeEventListener?(
    type: "message" | "messageerror",
    listener: (event: BrowserNativeMessageEventLike) => void,
  ): void;
}

type BrowserNativeBroadcastChannelConstructorLike = new (
  name: string,
) => BrowserNativeBroadcastChannelLike;

interface BrowserNativeMessagingGlobalLike extends Record<string, unknown> {
  BroadcastChannel?: BrowserNativeBroadcastChannelConstructorLike;
  MessageChannel?: BrowserNativeMessageChannelConstructorLike;
}

export interface BrowserNativeReadableStreamReadResultLike {
  done?: boolean;
  value?: unknown;
}

export interface BrowserNativeReadableStreamReaderLike {
  cancel?(reason?: unknown): Promise<void> | void;
  closed?: Promise<unknown>;
  read(): Promise<BrowserNativeReadableStreamReadResultLike>;
  releaseLock?(): void;
}

export interface BrowserNativeReadableStreamLike {
  getReader(): BrowserNativeReadableStreamReaderLike;
}

export interface BrowserNativeWritableStreamWriterLike {
  abort?(reason?: unknown): Promise<void> | void;
  close?(): Promise<void> | void;
  closed?: Promise<unknown>;
  ready?: Promise<unknown>;
  releaseLock?(): void;
  write(chunk: Uint8Array): Promise<void> | void;
}

export interface BrowserNativeWritableStreamLike {
  getWriter(): BrowserNativeWritableStreamWriterLike;
}

interface BrowserNativeStreamGlobalLike extends Record<string, unknown> {
  ReadableStream?: unknown;
  WritableStream?: unknown;
}

interface BrowserWebTransportReadableLike {
  getReader(): BrowserWebTransportReaderLike;
}

interface BrowserWebTransportWritableLike {
  getWriter(): BrowserWebTransportWriterLike;
}

interface BrowserWebTransportReaderLike {
  cancel?(reason?: unknown): Promise<void>;
  read(): Promise<{ done: boolean; value?: Uint8Array | ArrayBuffer }>;
  releaseLock?(): void;
}

interface BrowserWebTransportWriterLike {
  abort?(reason?: unknown): Promise<void>;
  close?(): Promise<void>;
  releaseLock?(): void;
  write(chunk: Uint8Array): Promise<void>;
}

interface BrowserWebTransportSessionLike {
  close(options?: BrowserWebTransportCloseOptions): void;
  closed: Promise<unknown>;
  datagrams?: {
    readable?: BrowserWebTransportReadableLike;
    writable?: BrowserWebTransportWritableLike;
  };
  ready: Promise<unknown>;
}

type BrowserWebTransportConstructorLike = new (
  url: string,
  options?: Record<string, unknown>,
) => BrowserWebTransportSessionLike;

interface BrowserWebTransportState {
  task: CoreTaskHandle;
  ownerKeys: Set<string>;
  ownerReleased: boolean;
  published: boolean;
  cancelAccepted: boolean;
  asyncClosing: boolean;
  asyncAttempt: Promise<BrowserOutcome<void>> | null;
  connectionClosed: Promise<void>;
  stopHandshake: () => void;
  readerLock: BrowserWebTransportReaderLike | null;
  writerLock: BrowserWebTransportWriterLike | null;
  datagramOperations: Set<Promise<void>>;
  unconfirmedFailure: BrowserOutcome<never> | null;
  cleanup: {
    done: Promise<void>;
    receipt: Promise<BrowserOutcome<void>>;
    failure: BrowserOutcome<void> | null;
    reported: boolean;
  } | null;
  consumerVersion: AbiVersion | null;
  pendingDatagramCount: number;
  pendingDatagramBytes: number;
  datagramTerminal: BrowserOutcome<void> | null;
  datagramWaiters: Set<(outcome: BrowserOutcome<void>) => void>;
  reader: Promise<BrowserWebTransportReaderLike | null>;
  ready: Promise<void>;
  session: BrowserWebTransportSessionLike;
  streamSession: {
    transport: BrowserWebTransportSessionLike;
    sessionOrigin: string;
    closed: boolean;
  };
  settled: boolean;
  termination: {
    outcome: BrowserOutcome<WasmValue>;
    receipt: BrowserOutcome<WasmValue> | null;
    busy: boolean;
    closeHost: (() => void) | null;
  } | null;
  scopeKey: string;
  writer: Promise<BrowserWebTransportWriterLike | null>;
}

interface BrowserWebTransportTerminalState {
  outcome: BrowserOutcome<WasmValue>;
  scopeKey: string;
  ownerKeys: Set<string>;
}

type BrowserHandleLike = {
  toJSON(): HandleRef;
};

interface BrowserStorageGlobalLike {
  IDBKeyRange?: typeof IDBKeyRange;
  TextDecoder?: typeof TextDecoder;
  TextEncoder?: typeof TextEncoder;
  atob?: (value: string) => string;
  btoa?: (value: string) => string;
  indexedDB?: IDBFactory | null;
  localStorage?: Storage;
}

const REGION_PARENTS = new Map<string, string>();
/** Every network grant of one live runtime, fixed when the runtime is created. */
interface RuntimeNetworkGrants {
  readonly fetch: BrowserFetchGrant;
  readonly webSocket: BrowserWebSocketGrant;
  readonly webTransport: Readonly<Required<BrowserWebTransportAuthority>>;
}
const RUNTIME_NETWORK_GRANTS = new Map<string, RuntimeNetworkGrants>();
const FETCH_OWNER_CLOSES = new Map<string, Promise<BrowserOutcome<void>>>();
// Only live callback brackets retain this evidence. A missing/stale handle is
// not itself proof that an SDK owner successfully completed its cleanup.
const ASYNC_SCOPE_BRACKETS = new Map<string, { closed: boolean; closedOwners: Set<string> | null }>();
const RELEASED_SCOPE_CLEANUP_RETRIES = new WeakMap<RegionHandle, Set<string>>();
const INFLIGHT_WEBTRANSPORTS = new Map<string, BrowserWebTransportState>();
// Native cleanup can outlive a legacy synchronous task publication or scope
// close. Keep its captured ancestry until an asynchronous retirement accepts it.
const OWNED_WEBTRANSPORTS = new Map<string, BrowserWebTransportState>();
const TERMINAL_WEBTRANSPORTS = new Map<string, BrowserWebTransportTerminalState>();
const WEBTRANSPORT_READER_CANCEL = typeof ReadableStreamDefaultReader === "undefined"
  ? undefined : ReadableStreamDefaultReader.prototype.cancel;
const WEBTRANSPORT_READER_CLOSED = typeof ReadableStreamDefaultReader === "undefined"
  ? undefined : Object.getOwnPropertyDescriptor(ReadableStreamDefaultReader.prototype, "closed")?.get;
// Match browser-core's facade-owned send bounds, including readiness waiters
// and writes queued in or currently held by the host writer.
const WEBTRANSPORT_DATAGRAM_LIMITS = Object.freeze({
  maxDatagramBytes: 65_536,
  maxQueuedDatagrams: 256,
  maxQueuedBytes: 1_048_576,
});
const BROWSER_LANE_HEALTH_REGISTRY = new Map<
  string,
  Map<BrowserExecutionLane, BrowserLaneHealthSnapshot>
>();
let BROWSER_SHARED_WORKER_CLIENT_SEQUENCE = 0;

function browserCapabilitySnapshot(
  globalObject: Record<string, unknown> | undefined,
): BrowserCapabilitySnapshot {
  return {
    hasAbortController: typeof globalObject?.AbortController === "function",
    hasBroadcastChannel: typeof globalObject?.BroadcastChannel === "function",
    hasDocument: typeof globalObject?.document === "object",
    hasFetch: typeof globalObject?.fetch === "function",
    hasIndexedDb: browserIndexedDbFactory(globalObject) !== null,
    hasLocalStorage: browserLocalStorage(globalObject) !== null,
    hasMessageChannel: typeof globalObject?.MessageChannel === "function",
    hasReadableStream: typeof globalObject?.ReadableStream === "function",
    hasWebAssembly: typeof globalObject?.WebAssembly === "object",
    hasWebTransport: typeof globalObject?.WebTransport === "function",
    hasWebSocket: typeof globalObject?.WebSocket === "function",
    hasWindow: typeof globalObject?.window === "object",
    hasWritableStream: typeof globalObject?.WritableStream === "function",
  };
}

function isDedicatedWorkerGlobal(globalObject: Record<string, unknown> | undefined): boolean {
  return (
    globalObject !== undefined &&
    Object.prototype.toString.call(globalObject) === DEDICATED_WORKER_GLOBAL_SCOPE_TAG
  );
}

function isServiceWorkerLikeGlobal(globalObject: Record<string, unknown> | undefined): boolean {
  return (
    globalObject !== undefined &&
    !isDedicatedWorkerGlobal(globalObject) &&
    typeof globalObject.skipWaiting === "function" &&
    typeof globalObject.clients === "object" &&
    typeof globalObject.registration === "object"
  );
}

function isSharedWorkerLikeGlobal(globalObject: Record<string, unknown> | undefined): boolean {
  return (
    globalObject !== undefined &&
    !isDedicatedWorkerGlobal(globalObject) &&
    "onconnect" in globalObject &&
    typeof globalObject.importScripts === "function"
  );
}

function deferredBrowserHostDiagnostics(
  globalObject: Record<string, unknown> | undefined,
): Pick<BrowserRuntimeSupportDiagnostics, "reason" | "message" | "guidance"> | null {
  if (isServiceWorkerLikeGlobal(globalObject)) {
    return {
      reason: "service_worker_not_yet_shipped",
      message:
        "@asupersync/browser does not yet ship direct runtime APIs for service-worker hosts.",
      guidance: [
        "Use a dedicated worker bootstrap today if you need shipped direct Browser Edition execution.",
        "Keep service-worker orchestration at the application boundary until this host is promoted.",
      ],
    };
  }

  if (isSharedWorkerLikeGlobal(globalObject)) {
    return {
      reason: "shared_worker_not_yet_shipped",
      message: "@asupersync/browser does not yet ship direct runtime APIs for shared-worker hosts.",
      guidance: [
        "Use a dedicated worker bootstrap today if you need shipped direct Browser Edition execution.",
        "Keep shared-worker coordination at the application boundary until this host is promoted.",
      ],
    };
  }

  return null;
}

function browserExecutionHostRole(
  globalObject: Record<string, unknown> | undefined,
  capabilities: BrowserCapabilitySnapshot,
): BrowserExecutionHostRole {
  if (isServiceWorkerLikeGlobal(globalObject)) {
    return "service_worker";
  }
  if (isSharedWorkerLikeGlobal(globalObject)) {
    return "shared_worker";
  }
  if (isDedicatedWorkerGlobal(globalObject)) {
    return "dedicated_worker";
  }
  if (capabilities.hasWindow && capabilities.hasDocument) {
    return "browser_main_thread";
  }
  return "non_browser_or_unknown";
}

function browserRuntimeContext(
  globalObject: Record<string, unknown> | undefined,
  capabilities: BrowserCapabilitySnapshot,
): BrowserRuntimeContext {
  const hostRole = browserExecutionHostRole(globalObject, capabilities);
  if (hostRole === "service_worker") {
    return "service_worker";
  }
  if (hostRole === "shared_worker") {
    return "shared_worker";
  }
  if (hostRole === "dedicated_worker") {
    return "dedicated_worker";
  }
  if (hostRole === "browser_main_thread") {
    return "browser_main_thread";
  }
  return "unknown";
}

export function detectBrowserRuntimeSupport(
  globalObject: Record<string, unknown> | undefined = typeof globalThis === "object" &&
  globalThis !== null
    ? (globalThis as unknown as Record<string, unknown>)
    : undefined,
): BrowserRuntimeSupportDiagnostics {
  const capabilities = browserCapabilitySnapshot(globalObject);
  const runtimeContext = browserRuntimeContext(globalObject, capabilities);
  const sharedGuidance = [
    "Load @asupersync/browser only in browser main-thread or dedicated-worker boundaries.",
    "For Next.js server or edge code, prefer @asupersync/next bridge-only adapters instead of direct BrowserRuntime creation.",
  ];

  if (!globalObject) {
    return {
      supported: false,
      packageName: "@asupersync/browser",
      supportClass: "unsupported",
      runtimeContext,
      reason: "missing_global_this",
      message:
        "@asupersync/browser requires a browser-like globalThis to create or enter runtime scopes.",
      guidance: sharedGuidance,
      capabilities,
    };
  }

  const deferredHost = deferredBrowserHostDiagnostics(globalObject);
  if (deferredHost) {
    return {
      supported: false,
      packageName: "@asupersync/browser",
      supportClass: "unsupported",
      runtimeContext,
      reason: deferredHost.reason,
      message: deferredHost.message,
      guidance: [...deferredHost.guidance, ...sharedGuidance],
      capabilities,
    };
  }

  if (runtimeContext === "unknown") {
    return {
      supported: false,
      packageName: "@asupersync/browser",
      supportClass: "unsupported",
      runtimeContext,
      reason: "unsupported_runtime_context",
      message:
        "@asupersync/browser direct runtime APIs are unsupported outside a browser main-thread or dedicated worker environment.",
      guidance: [
        "Move BrowserRuntime creation into a browser main-thread entrypoint or a dedicated worker bootstrap module.",
        ...sharedGuidance,
      ],
      capabilities,
    };
  }

  if (!capabilities.hasWebAssembly) {
    return {
      supported: false,
      packageName: "@asupersync/browser",
      supportClass: "unsupported",
      runtimeContext,
      reason: "missing_webassembly",
      message: "@asupersync/browser requires WebAssembly support in the current browser runtime.",
      guidance: [
        "Use a browser/runtime with WebAssembly enabled before initializing Browser Edition.",
        ...sharedGuidance,
      ],
      capabilities,
    };
  }

  return {
    supported: true,
    packageName: "@asupersync/browser",
    supportClass: "direct_runtime_supported",
    runtimeContext,
    reason: "supported",
    message:
      runtimeContext === "dedicated_worker"
        ? "@asupersync/browser dedicated-worker runtime prerequisites are available."
        : "@asupersync/browser browser main-thread runtime prerequisites are available.",
    guidance: [],
    capabilities,
  };
}

export function createUnsupportedRuntimeError(
  diagnostics: BrowserRuntimeSupportDiagnostics,
): Error & {
  code: typeof BROWSER_UNSUPPORTED_RUNTIME_CODE;
  diagnostics: BrowserRuntimeSupportDiagnostics;
} {
  const error = new Error(
    `${diagnostics.packageName}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_UNSUPPORTED_RUNTIME_CODE;
    diagnostics: BrowserRuntimeSupportDiagnostics;
  };
  error.code = BROWSER_UNSUPPORTED_RUNTIME_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function assertBrowserRuntimeSupport(
  diagnostics: BrowserRuntimeSupportDiagnostics = detectBrowserRuntimeSupport(),
): BrowserRuntimeSupportDiagnostics {
  if (!diagnostics.supported) {
    throw createUnsupportedRuntimeError(diagnostics);
  }
  return diagnostics;
}

function nativeMessagingGuidance(
  surface: BrowserNativeMessagingSurface,
  reason: BrowserNativeMessagingReason,
): string[] {
  const shared = [
    "Call detectBrowserNativeMessagingSupport() before constructing browser-native messaging helpers.",
    "Pass an explicit BrowserNativeMessagingCapability with capabilityGranted: true from your application policy.",
    "Keep browser-native messaging at the browser application boundary; it is not an asupersync channel, raw transport, or cross-origin bridge.",
  ];
  switch (reason) {
    case "capability_not_granted":
      return [
        "Grant HostApiSurface.MessageChannel, HostApiSurface.MessagePort, or HostApiSurface.BroadcastChannel authority explicitly before construction.",
        ...shared,
      ];
    case "degraded_mode_denied":
      return [
        "Do not construct native messaging helpers while the host API capability is in degraded mode.",
        "Use a supported browser main-thread or dedicated-worker runtime with native MessageChannel/BroadcastChannel support.",
        ...shared,
      ];
    case "missing_message_channel":
      return [
        "Use a browser/runtime that exposes globalThis.MessageChannel before creating MessageChannel or transferred MessagePort helpers.",
        ...shared,
      ];
    case "missing_broadcast_channel":
      return [
        "Use a browser/runtime that exposes globalThis.BroadcastChannel before creating BroadcastChannel helpers.",
        ...shared,
      ];
    default:
      return surface === "broadcast_channel"
        ? [
            "Use BroadcastChannel only for same-origin browser coordination and keep payload redaction at the application boundary.",
            ...shared,
          ]
        : shared;
  }
}

function nativeMessagingMissingReason(
  surface: BrowserNativeMessagingSurface,
): BrowserNativeMessagingReason {
  return surface === "broadcast_channel" ? "missing_broadcast_channel" : "missing_message_channel";
}

function browserNativeMessagingGlobals(
  globalObject: Record<string, unknown> | undefined,
): BrowserNativeMessagingGlobalLike | undefined {
  return globalObject as BrowserNativeMessagingGlobalLike | undefined;
}

function browserNativeMessagingSurfaceAvailable(
  surface: BrowserNativeMessagingSurface,
  globalObject: Record<string, unknown> | undefined,
): boolean {
  const globals = browserNativeMessagingGlobals(globalObject);
  if (surface === "broadcast_channel") {
    return typeof globals?.BroadcastChannel === "function";
  }
  return typeof globals?.MessageChannel === "function";
}

export function detectBrowserNativeMessagingSupport(
  surface: BrowserNativeMessagingSurface,
  options: BrowserNativeMessagingSupportOptions = {},
): BrowserNativeMessagingSupportDiagnostics {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtime = detectBrowserRuntimeSupport(globalObject);
  const capability = options.capability ?? null;
  const capabilityGranted = capability?.capabilityGranted === true;
  const degradedMode = capability?.degradedMode === true;
  const redactionPolicy = capability?.redactionPolicy ?? "metadata_only";
  let reason: BrowserNativeMessagingReason = "supported";
  let message = `${surface} browser-native messaging prerequisites are available.`;

  if (!runtime.supported) {
    reason = runtime.reason;
    message = runtime.message;
  } else if (!capabilityGranted) {
    reason = "capability_not_granted";
    message = `${surface} construction requires explicit browser-native messaging capability authority.`;
  } else if (degradedMode) {
    reason = "degraded_mode_denied";
    message = `${surface} construction is denied because the host API capability is degraded.`;
  } else if (!browserNativeMessagingSurfaceAvailable(surface, globalObject)) {
    reason = nativeMessagingMissingReason(surface);
    message =
      surface === "broadcast_channel"
        ? "BroadcastChannel is unavailable in this browser/runtime."
        : "MessageChannel is unavailable in this browser/runtime.";
  }

  const supported = reason === "supported";
  return {
    supported,
    contractId: BROWSER_NATIVE_MESSAGING_CONTRACT_ID,
    surface,
    runtimeContext: runtime.runtimeContext,
    capabilityGranted,
    degradedMode,
    supportClass: supported ? "direct_runtime_supported" : "unsupported",
    reason,
    reasonCode: reason,
    message,
    guidance: supported ? [] : nativeMessagingGuidance(surface, reason),
    redactionPolicy,
    capabilities: runtime.capabilities,
  };
}

export function createBrowserNativeMessagingUnsupportedError(
  diagnostics: BrowserNativeMessagingSupportDiagnostics,
): Error & {
  code: typeof BROWSER_NATIVE_MESSAGING_UNSUPPORTED_CODE;
  diagnostics: BrowserNativeMessagingSupportDiagnostics;
} {
  const error = new Error(
    `${BROWSER_NATIVE_MESSAGING_UNSUPPORTED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_NATIVE_MESSAGING_UNSUPPORTED_CODE;
    diagnostics: BrowserNativeMessagingSupportDiagnostics;
  };
  error.code = BROWSER_NATIVE_MESSAGING_UNSUPPORTED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function assertBrowserNativeMessagingSupport(
  diagnostics: BrowserNativeMessagingSupportDiagnostics,
): BrowserNativeMessagingSupportDiagnostics {
  if (!diagnostics.supported) {
    throw createBrowserNativeMessagingUnsupportedError(diagnostics);
  }
  return diagnostics;
}

export function createBrowserNativeMessagingOperationError(
  diagnostics: BrowserNativeMessagingOperationDiagnostics,
): Error & {
  code: typeof BROWSER_NATIVE_MESSAGING_OPERATION_FAILED_CODE;
  diagnostics: BrowserNativeMessagingOperationDiagnostics;
} {
  const error = new Error(
    `${BROWSER_NATIVE_MESSAGING_OPERATION_FAILED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_NATIVE_MESSAGING_OPERATION_FAILED_CODE;
    diagnostics: BrowserNativeMessagingOperationDiagnostics;
  };
  error.code = BROWSER_NATIVE_MESSAGING_OPERATION_FAILED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

function supportForNativeMessagingConstruction(
  surface: BrowserNativeMessagingSurface,
  options:
    | BrowserMessagePortOptions
    | BrowserMessageChannelOptions
    | BrowserBroadcastChannelOptions,
): BrowserNativeMessagingSupportDiagnostics {
  const diagnostics = options.support ?? detectBrowserNativeMessagingSupport(surface, options);
  if (diagnostics.surface !== surface) {
    throw createBrowserNativeMessagingUnsupportedError({
      ...diagnostics,
      supported: false,
      surface,
      supportClass: "unsupported",
      reason: "capability_not_granted",
      reasonCode: "capability_not_granted",
      message: `Expected ${surface} support diagnostics, received ${diagnostics.surface}.`,
      guidance: nativeMessagingGuidance(surface, "capability_not_granted"),
    });
  }
  return assertBrowserNativeMessagingSupport(diagnostics);
}

function nativeMessagingOperationDiagnostics(
  support: BrowserNativeMessagingSupportDiagnostics,
  operation: string,
  state: BrowserNativeMessagingState,
  reason: BrowserNativeMessagingOperationDiagnostics["reason"],
  firstFailure: string | null,
): BrowserNativeMessagingOperationDiagnostics {
  return {
    surface: support.surface,
    operation,
    state,
    reason,
    message: `${operation} is not allowed while ${support.surface} is ${state}.`,
    guidance: [
      "Create a fresh browser-native messaging helper after close, abort, detach, or messageerror.",
      "Keep browser-native messaging lifecycle outside asupersync structured channels and pass only serialized data into runtime scopes.",
    ],
    runtimeContext: support.runtimeContext,
    firstFailure,
  };
}

function nativeMessagingStartPort(
  port: BrowserNativeMessagePortLike,
  enabled: boolean | undefined,
): void {
  if (enabled !== false) {
    port.start?.();
  }
}

function nativeMessagingAddPortListener(
  port: BrowserNativeMessagePortLike,
  type: "message" | "messageerror" | "close",
  listener: (event: BrowserNativeMessageEventLike) => void,
): void {
  if (typeof port.addEventListener === "function") {
    port.addEventListener(type, listener);
    return;
  }
  if (type === "message") {
    port.onmessage = listener;
  } else if (type === "messageerror") {
    port.onmessageerror = listener;
  } else {
    port.onclose = listener;
  }
}

function nativeMessagingRemovePortListener(
  port: BrowserNativeMessagePortLike,
  type: "message" | "messageerror" | "close",
  listener: (event: BrowserNativeMessageEventLike) => void,
  ownedEventListeners?: boolean,
): void {
  if (ownedEventListeners !== false && typeof port.removeEventListener === "function") {
    port.removeEventListener(type, listener);
    if (ownedEventListeners === undefined) return;
  } else if (ownedEventListeners === true) {
    throw new TypeError("The message endpoint lost its required removeEventListener().");
  }
  if (type === "message" && port.onmessage === listener) {
    port.onmessage = null;
  }
  if (type === "messageerror" && port.onmessageerror === listener) {
    port.onmessageerror = null;
  }
  if (type === "close" && port.onclose === listener) {
    port.onclose = null;
  }
}

function browserMessageStreamError(
  reason: BrowserMessageStreamFailureReason,
  message: string,
): BrowserMessageStreamError {
  const error = new Error(`${BROWSER_MESSAGE_STREAM_ERROR_CODE}: ${message}`) as BrowserMessageStreamError;
  error.code = BROWSER_MESSAGE_STREAM_ERROR_CODE;
  error.reason = reason;
  if (reason === "aborted") error.name = "AbortError";
  return error;
}

function prepareBrowserMessageStreamOptions(options: BrowserMessageStreamOptions): {
  capacity: number;
  signal: AbortSignal | undefined;
} {
  const capacity = options.maxQueuedMessages ?? BROWSER_MESSAGE_STREAM_LIMITS.defaultQueuedMessages;
  const signal = options.signal;
  if (!Number.isSafeInteger(capacity) || capacity < 1
    || capacity > BROWSER_MESSAGE_STREAM_LIMITS.maxQueuedMessages) {
    throw new RangeError("Browser message stream capacity must be an integer from 1 to 65,536.");
  }
  if (signal !== undefined) {
    if (typeof signal.aborted !== "boolean" || typeof signal.addEventListener !== "function"
      || typeof signal.removeEventListener !== "function") {
      throw new TypeError("Browser message stream signal must be an AbortSignal.");
    }
    if (signal.aborted) throw browserMessageStreamError("aborted", "Message receive was cancelled before admission.");
  }
  return { capacity, signal };
}

type PreparedBrowserMessageStreamOptions = ReturnType<typeof prepareBrowserMessageStreamOptions>;
type BrowserMessageStreamTerminalHook = (
  failure: BrowserMessageStreamError | null,
  cleanupComplete: boolean,
) => BrowserMessageStreamError | null;

interface BrowserMessageStreamFactory {
  validate(): void;
  start(
    options: PreparedBrowserMessageStreamOptions,
    terminal?: BrowserMessageStreamTerminalHook,
    admit?: () => void,
  ): BrowserMessageStreamReceiver;
}

const BROWSER_MESSAGE_STREAM_FACTORIES = new WeakMap<object, BrowserMessageStreamFactory>();

class BrowserMessageStreamReceiver implements BrowserMessageStream {
  readonly closed: Promise<void>;
  readonly maxQueuedMessages: number;
  private readonly queue: unknown[] = [];
  private queueHead = 0;
  private stateValue: BrowserMessageStream["state"] = "open";
  private failure: BrowserMessageStreamError | null = null;
  private cleanupFailure: BrowserMessageStreamError | null = null;
  private cleanupComplete = false;
  private sourceCleanupFailureReported = false;
  private pending: {
    resolve: (value: IteratorResult<unknown>) => void;
    reject: (error: unknown) => void;
  } | null = null;
  private resolveClosed!: () => void;
  private rejectClosed!: (error: unknown) => void;
  private signal: AbortSignal | undefined;
  private readonly abortListener = (): void => {
    this.fail("aborted", "Message receive was cancelled by its AbortSignal.");
  };

  constructor(
    capacity: number,
    private readonly closeSource: () => void,
    private readonly terminal?: BrowserMessageStreamTerminalHook,
  ) {
    this.maxQueuedMessages = capacity;
    this.closed = new Promise<void>((resolve, reject) => {
      this.resolveClosed = resolve;
      this.rejectClosed = reject;
    });
    // A consumer may observe failure through next() alone. The public promise
    // still rejects when awaited, without an unrelated unhandled rejection.
    void this.closed.catch(() => {});
  }

  get state(): BrowserMessageStream["state"] { return this.stateValue; }
  get queuedMessages(): number { return this.queue.length - this.queueHead; }

  [Symbol.asyncIterator](): BrowserMessageStream { return this; }

  next(): Promise<IteratorResult<unknown>> {
    if (this.stateValue !== "open") {
      // The state fences reentrant host delivery immediately, but only the
      // shared receipt can prove cleanup and owned ABI publication completed.
      return this.closed.then(() => ({ done: true, value: undefined }));
    }
    if (this.pending) return Promise.reject(browserMessageStreamError(
      "receive_in_progress", "Only one message receive may wait at a time.",
    ));
    if (this.queuedMessages !== 0) {
      const value = this.queue[this.queueHead];
      this.queue[this.queueHead++] = undefined;
      if (this.queueHead === this.queue.length) {
        this.queue.length = 0;
        this.queueHead = 0;
      } else if (this.queueHead >= 1024 && this.queueHead * 2 >= this.queue.length) {
        this.queue.splice(0, this.queueHead);
        this.queueHead = 0;
      }
      return Promise.resolve({ done: false, value });
    }
    return new Promise<IteratorResult<unknown>>((resolve, reject) => {
      this.pending = { resolve, reject };
    });
  }

  async return(): Promise<IteratorResult<unknown>> {
    this.finish(null);
    await this.closed.catch(() => {});
    if (this.cleanupFailure) throw this.cleanupFailure;
    return { done: true, value: undefined };
  }

  async cancel(reason = "cancelled"): Promise<void> {
    this.fail("aborted", reason);
    await this.closed.catch(() => {});
    if (this.cleanupFailure) throw this.cleanupFailure;
  }

  attachSignal(signal: AbortSignal | undefined): void {
    if (!signal || this.stateValue !== "open") return;
    this.signal = signal;
    try {
      signal.addEventListener("abort", this.abortListener, { once: true });
      // Covers cancellation between option validation and hook registration.
      if (signal.aborted) this.abortListener();
    } catch {
      this.fail("cleanup_failed", "Could not attach the message receiver cancellation hook.");
    }
  }

  push(value: unknown): void {
    if (this.stateValue !== "open") return;
    const pending = this.pending;
    if (pending) {
      this.pending = null;
      pending.resolve({ done: false, value });
      return;
    }
    if (this.queuedMessages === this.maxQueuedMessages) {
      this.fail("message_limit_exceeded", "The SDK message queue exceeded its configured capacity.");
      return;
    }
    this.queue.push(value);
  }

  sourceClosed(): void { this.finish(null); }

  closeFromSource(): void {
    this.finish(null);
    if (this.cleanupFailure) throw this.cleanupFailure;
  }

  sourceCleanupFailed(): void {
    this.sourceCleanupFailureReported = true;
    this.fail("cleanup_failed", "Could not close the message receiver endpoint.");
  }

  /** Retry retained cleanup without changing the original terminal receipt. */
  retryCleanup(): BrowserMessageStreamError | null {
    if (this.cleanupComplete) return null;
    this.sourceCleanupFailureReported = false;
    return this.cleanSource();
  }

  fail(reason: BrowserMessageStreamFailureReason, message: string): void {
    this.finish(browserMessageStreamError(reason, message));
  }

  private cleanSource(): BrowserMessageStreamError | null {
    let failure: BrowserMessageStreamError | null = null;
    try {
      this.signal?.removeEventListener("abort", this.abortListener);
      this.signal = undefined;
    } catch {
      failure = browserMessageStreamError("cleanup_failed", "Could not remove the message receiver cancellation hook.");
    }
    try { this.closeSource(); }
    catch { failure ??= browserMessageStreamError("cleanup_failed", "Could not close the message receiver endpoint."); }
    if (this.sourceCleanupFailureReported) {
      failure ??= browserMessageStreamError("cleanup_failed", "Could not close the message receiver endpoint.");
    }
    this.cleanupComplete = failure === null;
    return failure;
  }

  private finish(failure: BrowserMessageStreamError | null): void {
    if (this.stateValue !== "open") return;
    this.stateValue = failure?.reason === "aborted" ? "cancelled" : failure ? "errored" : "closed";
    this.failure = failure;
    if (failure?.reason === "cleanup_failed") this.cleanupFailure = failure;
    this.queue.length = 0;
    this.queueHead = 0;
    const pending = this.pending;
    this.pending = null;
    // Remove all ownership hooks before resolving user continuations. A close
    // may synchronously deliver another event; the terminal state fences it.
    const cleanupFailure = this.cleanSource();
    this.cleanupFailure ??= cleanupFailure;
    this.failure ??= this.cleanupFailure;
    try {
      const publicationFailure = this.terminal?.(this.failure, this.cleanupComplete);
      if (publicationFailure) {
        this.failure = publicationFailure;
        this.cleanupFailure = publicationFailure;
      }
    } catch {
      this.failure = browserMessageStreamError("terminal_publication_failed", "Could not publish the owned message receiver terminal outcome.");
      this.cleanupFailure = this.failure;
    }
    if (this.failure) {
      if (this.failure.reason !== "aborted") this.stateValue = "errored";
      pending?.reject(this.failure);
      this.rejectClosed(this.failure);
    } else {
      pending?.resolve({ done: true, value: undefined });
      this.resolveClosed();
    }
  }
}

function cleanupBrowserMessageEndpoint(operations: readonly (() => void)[], pending?: Set<number>): void {
  let failed = false;
  for (const [index, operation] of operations.entries()) {
    if (pending && !pending.has(index)) continue;
    try { operation(); pending?.delete(index); }
    catch { failed = true; }
  }
  if (failed) throw browserMessageStreamError(
    "cleanup_failed", "Could not remove every message endpoint hook or close the endpoint.",
  );
}

// Raw endpoint aliases must not create a second, unbounded SDK inbox beside an
// exclusive receiver. Legacy wrappers may coexist until one claims ownership.
const BROWSER_MESSAGE_WRAPPERS = new WeakMap<object, Set<object>>();
const BROWSER_MESSAGE_RECEIVER_OWNERS = new WeakMap<object, object>();

function registerBrowserMessageWrapper(endpoint: object, wrapper: object): void {
  if (BROWSER_MESSAGE_RECEIVER_OWNERS.has(endpoint)) throw browserMessageStreamError(
    "receiver_in_use", "This native endpoint already belongs to an exclusive SDK message receiver.",
  );
  let wrappers = BROWSER_MESSAGE_WRAPPERS.get(endpoint);
  if (!wrappers) {
    wrappers = new Set();
    BROWSER_MESSAGE_WRAPPERS.set(endpoint, wrappers);
  }
  wrappers.add(wrapper);
}

function unregisterBrowserMessageWrapper(endpoint: object, wrapper: object): void {
  const wrappers = BROWSER_MESSAGE_WRAPPERS.get(endpoint);
  wrappers?.delete(wrapper);
  if (wrappers?.size === 0) BROWSER_MESSAGE_WRAPPERS.delete(endpoint);
  if (BROWSER_MESSAGE_RECEIVER_OWNERS.get(endpoint) === wrapper) {
    BROWSER_MESSAGE_RECEIVER_OWNERS.delete(endpoint);
  }
}

function validateBrowserMessageReceiver(
  endpoint: BrowserNativeMessagePortLike | BrowserNativeBroadcastChannelLike,
  wrapper: object,
): void {
  if (typeof endpoint.close !== "function") {
    throw new TypeError("A message stream requires an endpoint with close().");
  }
  if (typeof endpoint.addEventListener === "function"
    && typeof endpoint.removeEventListener !== "function") {
    throw new TypeError("A message stream requires removeEventListener() when addEventListener() is used.");
  }
  const wrappers = BROWSER_MESSAGE_WRAPPERS.get(endpoint);
  if (BROWSER_MESSAGE_RECEIVER_OWNERS.has(endpoint)
    || wrappers?.size !== 1 || !wrappers.has(wrapper)) {
    throw browserMessageStreamError("receiver_in_use", "Another live SDK wrapper owns this native endpoint; detach it before receiving exclusively.");
  }
}

function claimBrowserMessageReceiver(
  endpoint: BrowserNativeMessagePortLike | BrowserNativeBroadcastChannelLike,
  wrapper: object,
): void {
  validateBrowserMessageReceiver(endpoint, wrapper);
  BROWSER_MESSAGE_RECEIVER_OWNERS.set(endpoint, wrapper);
}

export class BrowserMessagePort {
  private readonly eventListenersUsed: boolean;
  private readonly messageHandlers = new Set<BrowserNativeMessageHandler>();
  private readonly errorHandlers = new Set<BrowserNativeMessageErrorHandler>();
  private readonly messages: unknown[] = [];
  private firstFailure: string | null = null;
  private stateValue: BrowserNativeMessagingState = "open";
  private receiver: BrowserMessageStreamReceiver | null = null;
  private receiverCloseAttempted = false;
  private readonly receiverCleanupPending = new Set([0, 1, 2, 3]);

  private readonly closeListener = (): void => {
    this.receiver?.sourceClosed();
  };

  private readonly messageListener = (event: BrowserNativeMessageEventLike): void => {
    if (this.stateValue !== "open") {
      return;
    }
    if (this.receiver) {
      this.receiver.push(event.data);
      return;
    }
    this.messages.push(event.data);
    for (const handler of this.messageHandlers) {
      handler(event.data);
    }
  };

  private readonly messageErrorListener = (): void => {
    if (this.stateValue !== "open") {
      return;
    }
    this.stateValue = "errored";
    this.firstFailure = "messageerror";
    if (this.receiver) {
      this.receiver.fail("messageerror", "The host could not deserialize an incoming message.");
      return;
    }
    const diagnostics = nativeMessagingOperationDiagnostics(
      this.support,
      "messageerror",
      this.stateValue,
      "messageerror",
      this.firstFailure,
    );
    for (const handler of this.errorHandlers) {
      handler(diagnostics);
    }
    this.detachListeners();
  };

  constructor(
    private readonly port: BrowserNativeMessagePortLike,
    private readonly support: BrowserNativeMessagingSupportDiagnostics,
    options: { start?: boolean } = {},
  ) {
    this.eventListenersUsed = typeof this.port.addEventListener === "function";
    registerBrowserMessageWrapper(this.port, this);
    try {
      nativeMessagingAddPortListener(this.port, "message", this.messageListener);
      nativeMessagingAddPortListener(this.port, "messageerror", this.messageErrorListener);
      nativeMessagingStartPort(this.port, options.start);
    } catch (error) {
      this.stateValue = "errored";
      this.firstFailure = "initialization_failed";
      try {
        cleanupBrowserMessageEndpoint([
          () => nativeMessagingRemovePortListener(this.port, "message", this.messageListener),
          () => nativeMessagingRemovePortListener(this.port, "messageerror", this.messageErrorListener),
        ]);
      } catch {
        // Preserve the construction failure after attempting every hook. The
        // borrowed endpoint may still belong to another legacy wrapper.
      } finally {
        unregisterBrowserMessageWrapper(this.port, this);
      }
      throw error;
    }
    BROWSER_MESSAGE_STREAM_FACTORIES.set(this, {
      validate: () => this.validateReceiveStream(),
      start: (prepared, terminal, admit) => this.startReceiver(prepared, terminal, admit),
    });
  }

  get state(): BrowserNativeMessagingState {
    return this.stateValue;
  }

  diagnostics(): BrowserNativeMessagingSupportDiagnostics {
    return this.support;
  }

  onMessage(handler: BrowserNativeMessageHandler): () => void {
    this.ensureLegacyReceiver();
    this.messageHandlers.add(handler);
    return () => {
      this.messageHandlers.delete(handler);
    };
  }

  onMessageError(handler: BrowserNativeMessageErrorHandler): () => void {
    this.ensureLegacyReceiver();
    this.errorHandlers.add(handler);
    return () => {
      this.errorHandlers.delete(handler);
    };
  }

  takeMessages(): unknown[] {
    this.ensureLegacyReceiver();
    const drained = [...this.messages];
    this.messages.length = 0;
    return drained;
  }

  /** Start this port and transfer receive ownership to a bounded stream that closes it. */
  receiveStream(options: BrowserMessageStreamOptions = {}): BrowserMessageStream {
    return this.startReceiver(prepareBrowserMessageStreamOptions(options));
  }

  private validateReceiveStream(): void {
    this.ensureOpen("receiveStream");
    this.ensureLegacyReceiver();
    if (this.messageHandlers.size !== 0 || this.errorHandlers.size !== 0) {
      throw browserMessageStreamError("message_callback_registered", "Unsubscribe legacy message callbacks before acquiring a receiver.");
    }
    if (this.messages.length !== 0) {
      throw browserMessageStreamError("legacy_messages_pending", "Drain legacy messages before acquiring a receiver.");
    }
    if ((typeof this.port.addEventListener === "function") !== this.eventListenersUsed) {
      throw new TypeError("Message endpoint listener capabilities changed after wrapper construction.");
    }
    validateBrowserMessageReceiver(this.port, this);
  }

  private startReceiver(
    prepared: PreparedBrowserMessageStreamOptions,
    terminal?: BrowserMessageStreamTerminalHook,
    admit?: () => void,
  ): BrowserMessageStreamReceiver {
    this.validateReceiveStream();
    claimBrowserMessageReceiver(this.port, this);
    try {
      admit?.();
      this.ensureOpen("receiveStream");
      this.ensureLegacyReceiver();
      if (BROWSER_MESSAGE_RECEIVER_OWNERS.get(this.port) !== this
        || this.messageHandlers.size !== 0 || this.errorHandlers.size !== 0 || this.messages.length !== 0) {
        throw browserMessageStreamError("receiver_in_use", "Message endpoint ownership changed during admission.");
      }
    } catch (error) {
      if (BROWSER_MESSAGE_RECEIVER_OWNERS.get(this.port) === this) BROWSER_MESSAGE_RECEIVER_OWNERS.delete(this.port);
      throw error;
    }
    const receiver = new BrowserMessageStreamReceiver(prepared.capacity, () => this.close(), terminal);
    this.receiver = receiver;
    try { nativeMessagingAddPortListener(this.port, "close", this.closeListener); }
    catch { receiver.fail("cleanup_failed", "Could not attach the message port close hook."); }
    receiver.attachSignal(prepared.signal);
    if (receiver.state === "open") {
      try { nativeMessagingStartPort(this.port, true); }
      catch { receiver.fail("cleanup_failed", "Could not start the message receiver endpoint."); }
    }
    return receiver;
  }

  send(message: unknown, transfer: Transferable[] = []): void {
    this.ensureOpen("send");
    this.port.postMessage(message, transfer);
  }

  close(): void {
    if (this.receiver) {
      if (this.receiver.state === "open") {
        // Establish the receiver's terminal barrier before native cleanup can
        // call back into return()/next(). finish reenters this method once the
        // receive state is fenced, and that inner call performs host cleanup.
        this.receiver.closeFromSource();
        return;
      }
      if (this.receiverCloseAttempted) return;
      this.receiverCloseAttempted = true;
      if (this.stateValue === "open") this.stateValue = "closed";
      this.messageHandlers.clear();
      this.errorHandlers.clear();
      try {
        cleanupBrowserMessageEndpoint([
          () => nativeMessagingRemovePortListener(this.port, "message", this.messageListener, this.eventListenersUsed),
          () => nativeMessagingRemovePortListener(this.port, "messageerror", this.messageErrorListener, this.eventListenersUsed),
          () => nativeMessagingRemovePortListener(this.port, "close", this.closeListener, this.eventListenersUsed),
          () => {
            const close = this.port.close;
            if (typeof close !== "function") throw new TypeError("The message endpoint lost its required close().");
            close.call(this.port);
          },
        ], this.receiverCleanupPending);
      } catch (error) {
        this.receiver.sourceCleanupFailed();
        this.receiverCloseAttempted = false;
        throw error;
      } finally {
        if (this.receiverCleanupPending.size === 0) unregisterBrowserMessageWrapper(this.port, this);
      }
      this.receiver.sourceClosed();
      return;
    }
    if (this.stateValue === "closed") {
      return;
    }
    if (this.stateValue === "open") {
      this.stateValue = "closed";
    }
    this.detachListeners();
    this.port.close?.();
  }

  abort(reason = "aborted"): void {
    if (this.stateValue === "aborted") {
      return;
    }
    this.stateValue = "aborted";
    this.firstFailure = reason;
    if (this.receiver) {
      this.receiver.fail("aborted", reason);
      return;
    }
    this.detachListeners();
    this.port.close?.();
  }

  detach(): BrowserNativeMessagePortLike {
    this.ensureLegacyReceiver();
    if (this.stateValue === "open") {
      this.stateValue = "detached";
    }
    this.detachListeners();
    return this.port;
  }

  private ensureLegacyReceiver(): void {
    if (this.receiver) throw browserMessageStreamError("receiver_in_use", "This endpoint belongs to its exclusive message stream.");
  }

  private ensureOpen(operation: string): void {
    if (this.stateValue === "open") {
      return;
    }
    const reason =
      this.stateValue === "aborted"
        ? "aborted"
        : this.stateValue === "detached"
          ? "detached"
          : this.stateValue === "errored"
            ? "errored"
            : "closed";
    throw createBrowserNativeMessagingOperationError(
      nativeMessagingOperationDiagnostics(
        this.support,
        operation,
        this.stateValue,
        reason,
        this.firstFailure,
      ),
    );
  }

  private detachListeners(): void {
    nativeMessagingRemovePortListener(this.port, "message", this.messageListener);
    nativeMessagingRemovePortListener(this.port, "messageerror", this.messageErrorListener);
    if (this.receiver) nativeMessagingRemovePortListener(this.port, "close", this.closeListener);
    this.messageHandlers.clear();
    this.errorHandlers.clear();
    unregisterBrowserMessageWrapper(this.port, this);
  }
}

export class BrowserMessageChannel {
  readonly port1: BrowserMessagePort;
  readonly port2: BrowserMessagePort;

  constructor(
    channel: BrowserNativeMessageChannelLike,
    support: BrowserNativeMessagingSupportDiagnostics,
    options: { startPorts?: boolean } = {},
  ) {
    this.port1 = new BrowserMessagePort(channel.port1, support, {
      start: options.startPorts,
    });
    this.port2 = new BrowserMessagePort(channel.port2, support, {
      start: options.startPorts,
    });
  }

  close(): void {
    this.port1.close();
    this.port2.close();
  }

  abort(reason = "aborted"): void {
    this.port1.abort(reason);
    this.port2.abort(reason);
  }
}

export class BrowserBroadcastChannel {
  private readonly eventListenersUsed: boolean;
  private readonly messageHandlers = new Set<BrowserNativeMessageHandler>();
  private readonly errorHandlers = new Set<BrowserNativeMessageErrorHandler>();
  private readonly messages: unknown[] = [];
  private firstFailure: string | null = null;
  private stateValue: BrowserNativeMessagingState = "open";
  private receiver: BrowserMessageStreamReceiver | null = null;
  private receiverCloseAttempted = false;
  private readonly receiverCleanupPending = new Set([0, 1, 2, 3, 4]);

  private readonly messageListener = (event: BrowserNativeMessageEventLike): void => {
    if (this.stateValue !== "open") {
      return;
    }
    if (this.receiver) {
      this.receiver.push(event.data);
      return;
    }
    this.messages.push(event.data);
    for (const handler of this.messageHandlers) {
      handler(event.data);
    }
  };

  private readonly messageErrorListener = (): void => {
    if (this.stateValue !== "open") {
      return;
    }
    this.stateValue = "errored";
    this.firstFailure = "messageerror";
    if (this.receiver) {
      this.receiver.fail("messageerror", "The host could not deserialize an incoming message.");
      return;
    }
    const diagnostics = nativeMessagingOperationDiagnostics(
      this.support,
      "messageerror",
      this.stateValue,
      "messageerror",
      this.firstFailure,
    );
    for (const handler of this.errorHandlers) {
      handler(diagnostics);
    }
    this.detachListeners();
  };

  constructor(
    private readonly channel: BrowserNativeBroadcastChannelLike,
    private readonly support: BrowserNativeMessagingSupportDiagnostics,
  ) {
    this.eventListenersUsed = typeof this.channel.addEventListener === "function";
    registerBrowserMessageWrapper(this.channel, this);
    try {
      this.attachListeners();
    } catch (error) {
      this.stateValue = "errored";
      this.firstFailure = "initialization_failed";
      try {
        cleanupBrowserMessageEndpoint([
          () => this.channel.removeEventListener?.("message", this.messageListener),
          () => this.channel.removeEventListener?.("messageerror", this.messageErrorListener),
          () => { if (this.channel.onmessage === this.messageListener) this.channel.onmessage = null; },
          () => { if (this.channel.onmessageerror === this.messageErrorListener) this.channel.onmessageerror = null; },
        ]);
      } catch {
        // Preserve the original failure without closing a borrowed endpoint.
      } finally {
        unregisterBrowserMessageWrapper(this.channel, this);
      }
      throw error;
    }
    BROWSER_MESSAGE_STREAM_FACTORIES.set(this, {
      validate: () => this.validateReceiveStream(),
      start: (prepared, terminal, admit) => this.startReceiver(prepared, terminal, admit),
    });
  }

  get name(): string {
    return this.channel.name;
  }

  get state(): BrowserNativeMessagingState {
    return this.stateValue;
  }

  diagnostics(): BrowserNativeMessagingSupportDiagnostics {
    return this.support;
  }

  onMessage(handler: BrowserNativeMessageHandler): () => void {
    this.ensureLegacyReceiver();
    this.messageHandlers.add(handler);
    return () => {
      this.messageHandlers.delete(handler);
    };
  }

  onMessageError(handler: BrowserNativeMessageErrorHandler): () => void {
    this.ensureLegacyReceiver();
    this.errorHandlers.add(handler);
    return () => {
      this.errorHandlers.delete(handler);
    };
  }

  takeMessages(): unknown[] {
    this.ensureLegacyReceiver();
    const drained = [...this.messages];
    this.messages.length = 0;
    return drained;
  }

  /** Transfer receive ownership to a bounded stream; the stream closes this channel. */
  receiveStream(options: BrowserMessageStreamOptions = {}): BrowserMessageStream {
    return this.startReceiver(prepareBrowserMessageStreamOptions(options));
  }

  private validateReceiveStream(): void {
    this.ensureOpen("receiveStream");
    this.ensureLegacyReceiver();
    if (this.messageHandlers.size !== 0 || this.errorHandlers.size !== 0) {
      throw browserMessageStreamError("message_callback_registered", "Unsubscribe legacy message callbacks before acquiring a receiver.");
    }
    if (this.messages.length !== 0) {
      throw browserMessageStreamError("legacy_messages_pending", "Drain legacy messages before acquiring a receiver.");
    }
    if ((typeof this.channel.addEventListener === "function") !== this.eventListenersUsed) {
      throw new TypeError("Message endpoint listener capabilities changed after wrapper construction.");
    }
    validateBrowserMessageReceiver(this.channel, this);
  }

  private startReceiver(
    prepared: PreparedBrowserMessageStreamOptions,
    terminal?: BrowserMessageStreamTerminalHook,
    admit?: () => void,
  ): BrowserMessageStreamReceiver {
    this.validateReceiveStream();
    claimBrowserMessageReceiver(this.channel, this);
    try {
      admit?.();
      this.ensureOpen("receiveStream");
      this.ensureLegacyReceiver();
      if (BROWSER_MESSAGE_RECEIVER_OWNERS.get(this.channel) !== this
        || this.messageHandlers.size !== 0 || this.errorHandlers.size !== 0 || this.messages.length !== 0) {
        throw browserMessageStreamError("receiver_in_use", "Message endpoint ownership changed during admission.");
      }
    } catch (error) {
      if (BROWSER_MESSAGE_RECEIVER_OWNERS.get(this.channel) === this) BROWSER_MESSAGE_RECEIVER_OWNERS.delete(this.channel);
      throw error;
    }
    const receiver = new BrowserMessageStreamReceiver(prepared.capacity, () => this.close(), terminal);
    this.receiver = receiver;
    receiver.attachSignal(prepared.signal);
    return receiver;
  }

  post(message: unknown): void {
    this.ensureOpen("post");
    this.channel.postMessage(message);
  }

  close(): void {
    if (this.receiver) {
      if (this.receiver.state === "open") {
        this.receiver.closeFromSource();
        return;
      }
      if (this.receiverCloseAttempted) return;
      this.receiverCloseAttempted = true;
      if (this.stateValue === "open") this.stateValue = "closed";
      this.messageHandlers.clear();
      this.errorHandlers.clear();
      try {
        cleanupBrowserMessageEndpoint([
          () => this.removeReceiverListener("message", this.messageListener),
          () => this.removeReceiverListener("messageerror", this.messageErrorListener),
          () => { if (this.channel.onmessage === this.messageListener) this.channel.onmessage = null; },
          () => { if (this.channel.onmessageerror === this.messageErrorListener) this.channel.onmessageerror = null; },
          () => this.channel.close(),
        ], this.receiverCleanupPending);
      } catch (error) {
        this.receiver.sourceCleanupFailed();
        this.receiverCloseAttempted = false;
        throw error;
      } finally {
        if (this.receiverCleanupPending.size === 0) unregisterBrowserMessageWrapper(this.channel, this);
      }
      this.receiver.sourceClosed();
      return;
    }
    if (this.stateValue === "closed") {
      return;
    }
    if (this.stateValue === "open") {
      this.stateValue = "closed";
    }
    this.detachListeners();
    this.channel.close();
  }

  abort(reason = "aborted"): void {
    if (this.stateValue === "aborted") {
      return;
    }
    this.stateValue = "aborted";
    this.firstFailure = reason;
    if (this.receiver) {
      this.receiver.fail("aborted", reason);
      return;
    }
    this.detachListeners();
    this.channel.close();
  }

  private ensureLegacyReceiver(): void {
    if (this.receiver) throw browserMessageStreamError("receiver_in_use", "This endpoint belongs to its exclusive message stream.");
  }

  private ensureOpen(operation: string): void {
    if (this.stateValue === "open") {
      return;
    }
    const reason =
      this.stateValue === "aborted"
        ? "aborted"
        : this.stateValue === "errored"
          ? "errored"
          : "closed";
    throw createBrowserNativeMessagingOperationError(
      nativeMessagingOperationDiagnostics(
        this.support,
        operation,
        this.stateValue,
        reason,
        this.firstFailure,
      ),
    );
  }

  private attachListeners(): void {
    if (typeof this.channel.addEventListener === "function") {
      this.channel.addEventListener("message", this.messageListener);
      this.channel.addEventListener("messageerror", this.messageErrorListener);
      return;
    }
    this.channel.onmessage = this.messageListener;
    this.channel.onmessageerror = this.messageErrorListener;
  }

  private removeReceiverListener(type: "message" | "messageerror", listener: (event: BrowserNativeMessageEventLike) => void): void {
    if (!this.eventListenersUsed) return;
    const remove = this.channel.removeEventListener;
    if (typeof remove !== "function") throw new TypeError("The message endpoint lost its required removeEventListener().");
    remove.call(this.channel, type, listener);
  }

  private detachListeners(): void {
    if (typeof this.channel.removeEventListener === "function") {
      this.channel.removeEventListener("message", this.messageListener);
      this.channel.removeEventListener("messageerror", this.messageErrorListener);
    }
    if (this.channel.onmessage === this.messageListener) {
      this.channel.onmessage = null;
    }
    if (this.channel.onmessageerror === this.messageErrorListener) {
      this.channel.onmessageerror = null;
    }
    this.messageHandlers.clear();
    this.errorHandlers.clear();
    unregisterBrowserMessageWrapper(this.channel, this);
  }
}

export function createBrowserMessagePort(
  port: BrowserNativeMessagePortLike,
  options: BrowserMessagePortOptions,
): BrowserMessagePort {
  const support = supportForNativeMessagingConstruction("message_port", options);
  return new BrowserMessagePort(port, support, { start: options.start });
}

export function createBrowserMessageChannel(
  options: BrowserMessageChannelOptions,
): BrowserMessageChannel {
  const support = supportForNativeMessagingConstruction("message_channel", options);
  const globals = browserNativeMessagingGlobals(options.globalObject ?? defaultGlobalObject());
  const MessageChannelConstructor = globals?.MessageChannel;
  if (typeof MessageChannelConstructor !== "function") {
    throw createBrowserNativeMessagingUnsupportedError({
      ...support,
      supported: false,
      supportClass: "unsupported",
      reason: "missing_message_channel",
      reasonCode: "missing_message_channel",
      message: "MessageChannel is unavailable in this browser/runtime.",
      guidance: nativeMessagingGuidance("message_channel", "missing_message_channel"),
    });
  }
  return new BrowserMessageChannel(new MessageChannelConstructor(), support, {
    startPorts: options.startPorts,
  });
}

export function createBrowserBroadcastChannel(
  name: string,
  options: BrowserBroadcastChannelOptions,
): BrowserBroadcastChannel {
  const support = supportForNativeMessagingConstruction("broadcast_channel", options);
  const globals = browserNativeMessagingGlobals(options.globalObject ?? defaultGlobalObject());
  const BroadcastChannelConstructor = globals?.BroadcastChannel;
  if (typeof BroadcastChannelConstructor !== "function") {
    throw createBrowserNativeMessagingUnsupportedError({
      ...support,
      supported: false,
      supportClass: "unsupported",
      reason: "missing_broadcast_channel",
      reasonCode: "missing_broadcast_channel",
      message: "BroadcastChannel is unavailable in this browser/runtime.",
      guidance: nativeMessagingGuidance("broadcast_channel", "missing_broadcast_channel"),
    });
  }
  return new BrowserBroadcastChannel(new BroadcastChannelConstructor(name), support);
}

function nativeStreamGuidance(
  surface: BrowserNativeStreamSurface,
  reason: BrowserNativeStreamReason,
): string[] {
  const shared = [
    "Call detectBrowserNativeStreamSupport() before constructing browser-native stream helpers.",
    "Pass an explicit BrowserNativeStreamCapability with capabilityGranted: true from your application policy.",
    "These BrowserReadableStream and BrowserWritableStream helpers are browser-native WHATWG stream wrappers; they do not promote the Rust AsyncRead/AsyncWrite wasm ABI.",
  ];
  switch (reason) {
    case "capability_not_granted":
      return [
        "Grant ReadableStream or WritableStream host API authority explicitly before construction.",
        ...shared,
      ];
    case "degraded_mode_denied":
      return [
        "Do not construct native stream helpers while the host API capability is in degraded mode.",
        "Use a supported browser main-thread or dedicated-worker runtime with native WHATWG Streams support.",
        ...shared,
      ];
    case "missing_readable_stream":
      return [
        "Use a browser/runtime that exposes globalThis.ReadableStream before creating readable stream helpers.",
        ...shared,
      ];
    case "missing_writable_stream":
      return [
        "Use a browser/runtime that exposes globalThis.WritableStream before creating writable stream helpers.",
        ...shared,
      ];
    default:
      return surface === "readable_stream"
        ? [
            "Use BrowserReadableStream for byte-oriented browser application boundaries and pass bytes into asupersync scopes explicitly.",
            ...shared,
          ]
        : [
            "Use BrowserWritableStream for byte-oriented browser application boundaries and pass bytes out of asupersync scopes explicitly.",
            ...shared,
          ];
  }
}

function nativeStreamMissingReason(surface: BrowserNativeStreamSurface): BrowserNativeStreamReason {
  return surface === "readable_stream" ? "missing_readable_stream" : "missing_writable_stream";
}

function browserNativeStreamGlobals(
  globalObject: Record<string, unknown> | undefined,
): BrowserNativeStreamGlobalLike | undefined {
  return globalObject as BrowserNativeStreamGlobalLike | undefined;
}

function browserNativeStreamSurfaceAvailable(
  surface: BrowserNativeStreamSurface,
  globalObject: Record<string, unknown> | undefined,
): boolean {
  const globals = browserNativeStreamGlobals(globalObject);
  return surface === "readable_stream"
    ? typeof globals?.ReadableStream === "function"
    : typeof globals?.WritableStream === "function";
}

export function detectBrowserNativeStreamSupport(
  surface: BrowserNativeStreamSurface,
  options: BrowserNativeStreamSupportOptions = {},
): BrowserNativeStreamSupportDiagnostics {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtime = detectBrowserRuntimeSupport(globalObject);
  const capability = options.capability ?? null;
  const capabilityGranted = capability?.capabilityGranted === true;
  const degradedMode = capability?.degradedMode === true;
  const redactionPolicy = capability?.redactionPolicy ?? "metadata_only";
  let reason: BrowserNativeStreamReason = "supported";
  let message = `${surface} browser-native WHATWG stream prerequisites are available.`;

  if (!runtime.supported) {
    reason = runtime.reason;
    message = runtime.message;
  } else if (!capabilityGranted) {
    reason = "capability_not_granted";
    message = `${surface} construction requires explicit browser-native stream capability authority.`;
  } else if (degradedMode) {
    reason = "degraded_mode_denied";
    message = `${surface} construction is denied because the host API capability is degraded.`;
  } else if (!browserNativeStreamSurfaceAvailable(surface, globalObject)) {
    reason = nativeStreamMissingReason(surface);
    message =
      surface === "readable_stream"
        ? "ReadableStream is unavailable in this browser/runtime."
        : "WritableStream is unavailable in this browser/runtime.";
  }

  const supported = reason === "supported";
  return {
    supported,
    contractId: BROWSER_NATIVE_STREAM_CONTRACT_ID,
    surface,
    runtimeContext: runtime.runtimeContext,
    capabilityGranted,
    degradedMode,
    supportClass: supported ? "direct_runtime_supported" : "unsupported",
    reason,
    reasonCode: reason,
    message,
    guidance: supported ? [] : nativeStreamGuidance(surface, reason),
    redactionPolicy,
    capabilities: runtime.capabilities,
    rustAsyncReadWriteBridge: "substrate_only",
  };
}

export function createBrowserNativeStreamUnsupportedError(
  diagnostics: BrowserNativeStreamSupportDiagnostics,
): Error & {
  code: typeof BROWSER_NATIVE_STREAM_UNSUPPORTED_CODE;
  diagnostics: BrowserNativeStreamSupportDiagnostics;
} {
  const error = new Error(
    `${BROWSER_NATIVE_STREAM_UNSUPPORTED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_NATIVE_STREAM_UNSUPPORTED_CODE;
    diagnostics: BrowserNativeStreamSupportDiagnostics;
  };
  error.code = BROWSER_NATIVE_STREAM_UNSUPPORTED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function assertBrowserNativeStreamSupport(
  diagnostics: BrowserNativeStreamSupportDiagnostics,
): BrowserNativeStreamSupportDiagnostics {
  if (!diagnostics.supported) {
    throw createBrowserNativeStreamUnsupportedError(diagnostics);
  }
  return diagnostics;
}

export function createBrowserNativeStreamOperationError(
  diagnostics: BrowserNativeStreamOperationDiagnostics,
): Error & {
  code: typeof BROWSER_NATIVE_STREAM_OPERATION_FAILED_CODE;
  diagnostics: BrowserNativeStreamOperationDiagnostics;
} {
  const error = new Error(
    `${BROWSER_NATIVE_STREAM_OPERATION_FAILED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_NATIVE_STREAM_OPERATION_FAILED_CODE;
    diagnostics: BrowserNativeStreamOperationDiagnostics;
  };
  error.code = BROWSER_NATIVE_STREAM_OPERATION_FAILED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

function supportForNativeStreamConstruction(
  surface: BrowserNativeStreamSurface,
  options: BrowserReadableStreamOptions | BrowserWritableStreamOptions,
): BrowserNativeStreamSupportDiagnostics {
  const diagnostics = options.support ?? detectBrowserNativeStreamSupport(surface, options);
  if (diagnostics.surface !== surface) {
    throw createBrowserNativeStreamUnsupportedError({
      ...diagnostics,
      supported: false,
      surface,
      supportClass: "unsupported",
      reason: "capability_not_granted",
      reasonCode: "capability_not_granted",
      message: `Expected ${surface} support diagnostics, received ${diagnostics.surface}.`,
      guidance: nativeStreamGuidance(surface, "capability_not_granted"),
      rustAsyncReadWriteBridge: "substrate_only",
    });
  }
  return assertBrowserNativeStreamSupport(diagnostics);
}

function nativeStreamOperationDiagnostics(
  support: BrowserNativeStreamSupportDiagnostics,
  operation: string,
  state: BrowserNativeStreamState,
  reason: BrowserNativeStreamOperationDiagnostics["reason"],
  firstFailure: string | null,
  bytesRead: number,
  bytesWritten: number,
): BrowserNativeStreamOperationDiagnostics {
  return {
    surface: support.surface,
    operation,
    state,
    reason,
    message: `${operation} is not allowed while ${support.surface} is ${state}.`,
    guidance: [
      "Create a fresh browser-native stream helper after close, cancel, abort, release, or stream error.",
      "Keep WHATWG streams at the browser application boundary; serialize bytes explicitly before handing data to runtime scopes.",
      "This API does not claim Rust AsyncRead/AsyncWrite browser-core ABI support.",
    ],
    runtimeContext: support.runtimeContext,
    firstFailure,
    bytesRead,
    bytesWritten,
  };
}

function normalizeBrowserNativeStreamByteLimit(
  value: number | null | undefined,
  label: string,
): number | null {
  if (value == null) {
    return null;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${label} must be a non-negative safe integer.`);
  }
  return value;
}

// Unlike Promise.race with a shared terminal promise, settled operations leave
// no permanent reaction behind. A host promise may never settle after abort;
// clear its callbacks so it does not retain the stream helper or its payload.
function observeBrowserNativeStreamPromise<T>(
  value: T | PromiseLike<T>,
  callbacks: { fulfilled: ((value: T) => void) | null; rejected: ((error: unknown) => void) | null },
): void {
  // This separate closure captures only the detachable callback record.
  Promise.resolve(value).then(
    (result) => callbacks.fulfilled?.(result),
    (error: unknown) => callbacks.rejected?.(error),
  );
}

class BrowserNativeStreamWaiters {
  private readonly pending = new Set<() => void>();

  wait<T>(value: T | PromiseLike<T>, interruption: () => Error | null): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const callbacks: Parameters<typeof observeBrowserNativeStreamPromise<T>>[1] = {
        fulfilled: null, rejected: null,
      };
      let complete: ((failed: boolean, value: unknown) => void) | null = (failed, result) => {
        complete = null;
        callbacks.fulfilled = null;
        callbacks.rejected = null;
        this.pending.delete(interrupt);
        if (failed) reject(result);
        else resolve(result as T);
      };
      const interrupt = () => {
        const error = interruption();
        if (error) complete?.(true, error);
      };
      callbacks.fulfilled = (result) => {
        interrupt();
        complete?.(false, result);
      };
      callbacks.rejected = (error) => complete?.(true, error);
      this.pending.add(interrupt);
      interrupt();
      observeBrowserNativeStreamPromise(value, callbacks);
    });
  }

  interrupt(): void {
    for (const interrupt of Array.from(this.pending)) interrupt();
  }
}

function beginBrowserNativeStreamCleanup(
  start: () => void | Promise<void>,
  release: () => void,
  retain: (promise: Promise<void>) => void,
): Promise<void> {
  let resolve!: () => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<void>((res, rej) => { resolve = res; reject = rej; });
  retain(promise);
  const finish = (failed: boolean, error?: unknown) => {
    try { release(); }
    catch (releaseError) {
      if (!failed) { failed = true; error = releaseError; }
    }
    if (failed) reject(error);
    else resolve();
  };
  // Initiate cancellation before returning control to a caller that might
  // explicitly transfer the host lock. Retain first for reentrant cleanup.
  try { Promise.resolve(start()).then(() => finish(false), (error: unknown) => finish(true, error)); }
  catch (error) { finish(true, error); }
  return promise;
}

function prepareBrowserNativeStreamChunk(value: unknown): {
  byteLength: number;
  copy: () => Uint8Array;
  view: () => Uint8Array;
} {
  if (typeof value === "string") {
    let byteLength = 0;
    for (let index = 0; index < value.length; index += 1) {
      const unit = value.charCodeAt(index);
      if (unit < 0x80) byteLength += 1;
      else if (unit < 0x800) byteLength += 2;
      else if (unit >= 0xd800 && unit <= 0xdbff
        && value.charCodeAt(index + 1) >= 0xdc00 && value.charCodeAt(index + 1) <= 0xdfff) {
        byteLength += 4;
        index += 1;
      } else byteLength += 3;
    }
    const encode = () => new TextEncoder().encode(value);
    return { byteLength, copy: encode, view: encode };
  }
  if (ARRAY_BUFFER_IS_VIEW(value)) {
    // A detached or out-of-bounds TypedArray reports length zero. Validate its
    // internal slots before treating that as an empty chunk. DataView getters
    // perform their own equivalent validation in browserStorageViewParts.
    if (Reflect.apply(TYPED_ARRAY_TAG_GETTER!, value, []) !== undefined) {
      Reflect.apply(TYPED_ARRAY_VALUES, value, []);
    }
    const { buffer, byteLength, byteOffset } = browserStorageViewParts(value);
    const view = () => new Uint8Array(buffer, byteOffset, byteLength);
    return { byteLength, view, copy: () => new Uint8Array(view()) };
  }
  if (Array.isArray(value)) {
    const byteLength = value.length;
    if (!Number.isSafeInteger(byteLength) || byteLength < 0) {
      throw new TypeError("Browser-native stream byte arrays must have a non-negative safe length.");
    }
    const copy = () => {
      const bytes = new Uint8Array(byteLength);
      for (let index = 0; index < byteLength; index += 1) bytes[index] = value[index];
      return bytes;
    };
    return { byteLength, copy, view: copy };
  }
  // The intrinsic brand check accepts cross-realm buffers without evaluating
  // user-supplied constructors, iterators or shadowed storage properties.
  try {
    const byteLength = Reflect.apply(ARRAY_BUFFER_BYTE_LENGTH_GETTER!, value, []) as number;
    const view = () => new Uint8Array(value as ArrayBuffer, 0, byteLength);
    return { byteLength, view, copy: () => new Uint8Array(view()) };
  } catch {
    // Fall through to the explicit supported-chunk diagnostic.
  }
  throw new TypeError("Browser-native stream chunks must be Uint8Array, ArrayBuffer, ArrayBufferView, byte[], or string.");
}

export class BrowserReadableStream {
  private readonly reader: BrowserNativeReadableStreamReaderLike;
  private readonly support: BrowserNativeStreamSupportDiagnostics;
  private readonly maxBytes: number | null;
  private readonly autoReleaseLock: boolean;
  private bytesReadValue = 0;
  private bytesWrittenValue = 0;
  private firstFailure: string | null = null;
  private stateValue: BrowserNativeStreamState = "open";
  private readonly waiters = new BrowserNativeStreamWaiters();
  private cancelPromise: Promise<void> | null = null;
  private lockReleased = false;

  constructor(
    stream: BrowserNativeReadableStreamLike,
    support: BrowserNativeStreamSupportDiagnostics,
    options: BrowserReadableStreamOptions = {},
  ) {
    this.support = supportForNativeStreamConstruction("readable_stream", {
      ...options,
      support,
    });
    this.maxBytes = normalizeBrowserNativeStreamByteLimit(
      options.maxBytes,
      "BrowserReadableStream maxBytes",
    );
    this.autoReleaseLock = options.autoReleaseLock !== false;
    this.reader = stream.getReader();
  }

  get state(): BrowserNativeStreamState {
    return this.stateValue;
  }

  get bytesRead(): number {
    return this.bytesReadValue;
  }

  diagnostics(): BrowserNativeStreamSupportDiagnostics {
    return this.support;
  }

  async read(): Promise<Uint8Array | null> {
    this.ensureOpen("read");
    let result: BrowserNativeReadableStreamReadResultLike;
    try {
      result = await this.waiters.wait(this.reader.read(), () =>
        this.stateValue === "open" || this.stateValue === "closed" || this.stateValue === "released"
          ? null : this.operationError("read", this.stateReason()));
    } catch (error) {
      if (this.stateValue !== "open") throw this.operationError("read", this.stateReason());
      this.markErrored("errored");
      throw this.operationError("read", "errored", errorMessage(error));
    }
    if (result.done === true) {
      if (this.stateValue !== "open" && this.stateValue !== "closed" && this.stateValue !== "released") {
        this.ensureOpen("read");
      }
      if (this.stateValue === "open") this.stateValue = "closed";
      this.releaseReaderLock();
      return null;
    }
    if (this.stateValue !== "released") this.ensureOpen("read");
    let prepared: ReturnType<typeof prepareBrowserNativeStreamChunk>;
    try {
      prepared = prepareBrowserNativeStreamChunk(result.value);
    } catch (error) {
      if (this.stateValue !== "open") throw this.operationError("read", this.stateReason());
      this.markErrored("unsupported_chunk");
      throw this.operationError("read", "unsupported_chunk", errorMessage(error));
    }
    if (this.stateValue !== "released") this.ensureOpen("read");
    // Refuse before copying array elements or encoding strings. Canonical
    // views retain zero-copy reads without trusting instance byteLength.
    this.ensureReadBudget(prepared.byteLength);
    let chunk: Uint8Array;
    try {
      chunk = prepared.view();
    } catch (error) {
      if (this.stateValue !== "open") throw this.operationError("read", this.stateReason());
      this.markErrored("unsupported_chunk");
      throw this.operationError("read", "unsupported_chunk", errorMessage(error));
    }
    if (this.stateValue !== "released") this.ensureOpen("read");
    this.recordRead(prepared.byteLength);
    return chunk;
  }

  async readAll(): Promise<Uint8Array> {
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const chunk = await this.read();
      if (chunk === null) {
        break;
      }
      chunks.push(new Uint8Array(chunk));
      total += chunk.byteLength;
    }
    const joined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      joined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return joined;
  }

  async cancel(reason = "cancelled"): Promise<void> {
    if (this.cancelPromise) return this.cancelPromise;
    if (this.stateValue === "closed" || this.stateValue === "released") {
      return;
    }
    this.stateValue = "cancelled";
    this.firstFailure = reason;
    this.waiters.interrupt();
    return beginBrowserNativeStreamCleanup(
      () => this.reader.cancel?.(reason), () => this.releaseReaderLock(),
      (promise) => { this.cancelPromise = promise; },
    );
  }

  /**
   * Transfer the underlying reader lock. Native pending reads reject on release;
   * a chunk already consumed by a read remains deliverable to its original caller.
   */
  releaseLock(): void {
    if (this.stateValue === "open") {
      this.stateValue = "released";
      this.firstFailure = "released";
    }
    this.waiters.interrupt();
    this.releaseReaderLock(true);
  }

  private ensureReadBudget(bytes: number): void {
    const next = this.bytesReadValue + bytes;
    if (!Number.isSafeInteger(next) || (this.maxBytes !== null && next > this.maxBytes)) {
      this.markErrored("read_limit_exceeded");
      throw createBrowserNativeStreamOperationError(
        nativeStreamOperationDiagnostics(
          this.support,
          "read",
          this.stateValue,
          "read_limit_exceeded",
          this.firstFailure,
          this.bytesReadValue,
          this.bytesWrittenValue,
        ),
      );
    }
  }

  private recordRead(bytes: number): void {
    this.ensureReadBudget(bytes);
    this.bytesReadValue += bytes;
  }

  private ensureOpen(operation: string): void {
    if (this.stateValue === "open") {
      return;
    }
    throw this.operationError(operation, this.stateReason());
  }

  private stateReason(): BrowserNativeStreamOperationDiagnostics["reason"] {
    switch (this.stateValue) {
      case "cancelled":
        return "cancelled";
      case "aborted":
        return "aborted";
      case "released":
        return "released";
      case "errored":
        return "errored";
      default:
        return "closed";
    }
  }

  private markErrored(firstFailure: string): void {
    if (this.stateValue !== "open") {
      return;
    }
    this.stateValue = "errored";
    this.firstFailure = firstFailure;
    this.waiters.interrupt();
    // Stop unread upstream work even when the caller only observes the error.
    // Cleanup rejection must not replace the original operation failure.
    void beginBrowserNativeStreamCleanup(
      () => this.reader.cancel?.(firstFailure), () => this.releaseReaderLock(),
      (promise) => { this.cancelPromise = promise; },
    ).catch(() => {});
  }

  private operationError(
    operation: string,
    reason: BrowserNativeStreamOperationDiagnostics["reason"],
    firstFailure = this.firstFailure,
  ): Error & {
    code: typeof BROWSER_NATIVE_STREAM_OPERATION_FAILED_CODE;
    diagnostics: BrowserNativeStreamOperationDiagnostics;
  } {
    return createBrowserNativeStreamOperationError(
      nativeStreamOperationDiagnostics(
        this.support,
        operation,
        this.stateValue,
        reason,
        firstFailure,
        this.bytesReadValue,
        this.bytesWrittenValue,
      ),
    );
  }

  private releaseReaderLock(explicit = false): void {
    if ((explicit || this.autoReleaseLock) && !this.lockReleased) {
      this.lockReleased = true;
      this.reader.releaseLock?.();
    }
  }
}

export class BrowserWritableStream {
  private readonly writer: BrowserNativeWritableStreamWriterLike;
  private readonly support: BrowserNativeStreamSupportDiagnostics;
  private readonly maxBytes: number | null;
  private readonly autoReleaseLock: boolean;
  private bytesReadValue = 0;
  private bytesWrittenValue = 0;
  private firstFailure: string | null = null;
  private stateValue: BrowserNativeStreamState = "open";
  private readonly waiters = new BrowserNativeStreamWaiters();
  private readonly pendingWrites = new Set<Promise<void>>();
  private reservedBytes = 0;
  private closing = false;
  private closePromise: Promise<void> | null = null;
  private abortPromise: Promise<void> | null = null;
  private lockReleased = false;

  constructor(
    stream: BrowserNativeWritableStreamLike,
    support: BrowserNativeStreamSupportDiagnostics,
    options: BrowserWritableStreamOptions = {},
  ) {
    this.support = supportForNativeStreamConstruction("writable_stream", {
      ...options,
      support,
    });
    this.maxBytes = normalizeBrowserNativeStreamByteLimit(
      options.maxBytes,
      "BrowserWritableStream maxBytes",
    );
    this.autoReleaseLock = options.autoReleaseLock !== false;
    this.writer = stream.getWriter();
  }

  get state(): BrowserNativeStreamState {
    return this.stateValue;
  }

  get bytesWritten(): number {
    return this.bytesWrittenValue;
  }

  diagnostics(): BrowserNativeStreamSupportDiagnostics {
    return this.support;
  }

  async write(chunk: BrowserNativeStreamChunk): Promise<number> {
    this.ensureOpen("write");
    if (this.closing) throw this.operationError("write", "closed");
    let prepared: ReturnType<typeof prepareBrowserNativeStreamChunk> | null;
    try {
      prepared = prepareBrowserNativeStreamChunk(chunk);
    } catch (error) {
      if (this.stateValue !== "open") throw this.operationError("write", this.stateReason());
      this.markErrored("unsupported_chunk");
      throw this.operationError("write", "unsupported_chunk", errorMessage(error));
    }
    this.ensureOpen("write");
    if (this.closing) throw this.operationError("write", "closed");
    const byteLength = prepared.byteLength;
    this.ensureWriteBudget(byteLength);
    this.reservedBytes += byteLength;
    let finish!: () => void;
    const finished = new Promise<void>((resolve) => { finish = resolve; });
    this.pendingWrites.add(finished);
    let submitted = false;
    try {
      const bytes = prepared.copy();
      prepared = null;
      chunk = bytes;
      this.ensureOpen("write");
      await this.waiters.wait(this.writer.ready, () =>
        this.stateValue === "open" ? null : this.operationError("write", this.stateReason()));
      this.ensureOpen("write");
      submitted = true;
      await this.waiters.wait(this.writer.write(bytes), () =>
        this.stateValue === "open" || this.stateValue === "released"
          ? null : this.operationError("write", this.stateReason()));
      this.bytesWrittenValue += byteLength;
      return byteLength;
    } catch (error) {
      if (submitted && this.stateValue === "released") {
        throw this.operationError("write", "errored", errorMessage(error));
      }
      if (this.stateValue !== "open") throw this.operationError("write", this.stateReason());
      this.markErrored("errored");
      throw this.operationError("write", "errored", errorMessage(error));
    } finally {
      this.reservedBytes -= byteLength;
      this.pendingWrites.delete(finished);
      finish();
    }
  }

  async close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    if (this.stateValue === "closed") {
      return;
    }
    this.ensureOpen("close");
    this.closing = true;
    this.closePromise = (async () => {
      let submitted = false;
      try {
        await Promise.all(this.pendingWrites);
        this.ensureOpen("close");
        submitted = true;
        await this.waiters.wait(this.writer.close?.(), () =>
          this.stateValue === "open" || this.stateValue === "released"
            ? null : this.operationError("close", this.stateReason()));
        if (this.stateValue === "open") this.stateValue = "closed";
        this.releaseWriterLock();
      } catch (error) {
        if (submitted && this.stateValue === "released") {
          throw this.operationError("close", "errored", errorMessage(error));
        }
        if (this.stateValue !== "open") throw this.operationError("close", this.stateReason());
        this.markErrored("errored");
        throw this.operationError("close", "errored", errorMessage(error));
      }
    })();
    return this.closePromise;
  }

  async abort(reason = "aborted"): Promise<void> {
    if (this.abortPromise) return this.abortPromise;
    if (this.stateValue === "closed" || this.stateValue === "released") {
      return;
    }
    this.stateValue = "aborted";
    this.firstFailure = reason;
    this.waiters.interrupt();
    return beginBrowserNativeStreamCleanup(
      () => this.writer.abort?.(reason), () => this.releaseWriterLock(),
      (promise) => { this.abortPromise = promise; },
    );
  }

  /**
   * Transfer the underlying lock without aborting its sink. Writes still waiting
   * for readiness are refused; already-submitted writes retain their actual
   * host completion and byte accounting. Use abort() to cancel queued writes.
   */
  releaseLock(): void {
    if (this.stateValue === "open") {
      this.stateValue = "released";
      this.firstFailure = "released";
    }
    this.waiters.interrupt();
    this.releaseWriterLock(true);
  }

  private ensureWriteBudget(bytes: number): void {
    const next = this.bytesWrittenValue + this.reservedBytes + bytes;
    if (!Number.isSafeInteger(next) || (this.maxBytes !== null && next > this.maxBytes)) {
      this.markErrored("write_limit_exceeded");
      throw createBrowserNativeStreamOperationError(
        nativeStreamOperationDiagnostics(
          this.support,
          "write",
          this.stateValue,
          "write_limit_exceeded",
          this.firstFailure,
          this.bytesReadValue,
          this.bytesWrittenValue,
        ),
      );
    }
  }

  private ensureOpen(operation: string): void {
    if (this.stateValue === "open") {
      return;
    }
    throw this.operationError(operation, this.stateReason());
  }

  private stateReason(): BrowserNativeStreamOperationDiagnostics["reason"] {
    switch (this.stateValue) {
      case "cancelled":
        return "cancelled";
      case "aborted":
        return "aborted";
      case "released":
        return "released";
      case "errored":
        return "errored";
      default:
        return "closed";
    }
  }

  private markErrored(firstFailure: string): void {
    if (this.stateValue !== "open") {
      return;
    }
    this.stateValue = "errored";
    this.firstFailure = firstFailure;
    this.waiters.interrupt();
    void beginBrowserNativeStreamCleanup(
      () => this.writer.abort?.(firstFailure), () => this.releaseWriterLock(),
      (promise) => { this.abortPromise = promise; },
    ).catch(() => {});
  }

  private operationError(
    operation: string,
    reason: BrowserNativeStreamOperationDiagnostics["reason"],
    firstFailure = this.firstFailure,
  ): Error & {
    code: typeof BROWSER_NATIVE_STREAM_OPERATION_FAILED_CODE;
    diagnostics: BrowserNativeStreamOperationDiagnostics;
  } {
    return createBrowserNativeStreamOperationError(
      nativeStreamOperationDiagnostics(
        this.support,
        operation,
        this.stateValue,
        reason,
        firstFailure,
        this.bytesReadValue,
        this.bytesWrittenValue,
      ),
    );
  }

  private releaseWriterLock(explicit = false): void {
    if ((explicit || this.autoReleaseLock) && !this.lockReleased) {
      this.lockReleased = true;
      this.writer.releaseLock?.();
    }
  }
}

export function createBrowserReadableStream(
  stream: BrowserNativeReadableStreamLike,
  options: BrowserReadableStreamOptions,
): BrowserReadableStream {
  const support = supportForNativeStreamConstruction("readable_stream", options);
  return new BrowserReadableStream(stream, support, options);
}

export function createBrowserWritableStream(
  stream: BrowserNativeWritableStreamLike,
  options: BrowserWritableStreamOptions,
): BrowserWritableStream {
  const support = supportForNativeStreamConstruction("writable_stream", options);
  return new BrowserWritableStream(stream, support, options);
}

function browserExecutionReasonCodeFromRuntimeSupport(
  reason: BrowserRuntimeSupportReason,
): BrowserExecutionReasonCode {
  switch (reason) {
    case "service_worker_not_yet_shipped":
      return "service_worker_direct_runtime_not_shipped";
    case "shared_worker_not_yet_shipped":
      return "shared_worker_direct_runtime_not_shipped";
    default:
      return reason;
  }
}

function browserExecutionLaneKind(laneId: BrowserExecutionLane): BrowserExecutionLaneKind {
  return laneId === BROWSER_UNSUPPORTED_LANE ? "unsupported" : "direct_runtime";
}

function browserExecutionLaneRank(laneId: BrowserExecutionLane): number {
  switch (laneId) {
    case BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE:
      return 10;
    case BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE:
      return 20;
    case BROWSER_UNSUPPORTED_LANE:
      return 99;
  }
}

function browserLaneHealthScopeKey(healthScopeKey: string | null | undefined): string {
  const normalized = healthScopeKey?.trim() ?? "";
  return normalized || DEFAULT_BROWSER_LANE_HEALTH_SCOPE_KEY;
}

function browserLaneHealthPolicy(
  healthPolicy: Partial<BrowserLaneHealthPolicy> | undefined,
): BrowserLaneHealthPolicy {
  return {
    maxConsecutiveFailures: Math.max(
      1,
      healthPolicy?.maxConsecutiveFailures ??
        DEFAULT_BROWSER_LANE_HEALTH_POLICY.maxConsecutiveFailures,
    ),
    cooldownMs: Math.max(
      0,
      healthPolicy?.cooldownMs ?? DEFAULT_BROWSER_LANE_HEALTH_POLICY.cooldownMs,
    ),
  };
}

function createHealthyBrowserLaneHealthSnapshot(
  laneId: BrowserExecutionLane,
  policy: BrowserLaneHealthPolicy,
  lastTrigger: BrowserLaneHealthTrigger | null = null,
  lastMessage: string | null = null,
  lastTransitionAtMs: number | null = null,
): BrowserLaneHealthSnapshot {
  return {
    laneId,
    status: "healthy",
    failureCount: 0,
    retryBudgetRemaining: policy.maxConsecutiveFailures,
    cooldownMs: policy.cooldownMs,
    cooldownUntilMs: null,
    lastTrigger,
    lastMessage,
    lastTransitionAtMs,
    demotedToLaneId: null,
  };
}

function browserLaneHealthRegistry(
  scopeKey: string,
): Map<BrowserExecutionLane, BrowserLaneHealthSnapshot> {
  let registry = BROWSER_LANE_HEALTH_REGISTRY.get(scopeKey);
  if (!registry) {
    registry = new Map();
    BROWSER_LANE_HEALTH_REGISTRY.set(scopeKey, registry);
  }
  return registry;
}

function refreshBrowserLaneHealthSnapshot(
  snapshot: BrowserLaneHealthSnapshot,
  policy: BrowserLaneHealthPolicy,
  nowMs: number,
): BrowserLaneHealthSnapshot {
  if (
    snapshot.status === "demoted" &&
    snapshot.cooldownUntilMs !== null &&
    nowMs >= snapshot.cooldownUntilMs
  ) {
    return createHealthyBrowserLaneHealthSnapshot(
      snapshot.laneId,
      policy,
      snapshot.lastTrigger,
      snapshot.lastMessage,
      nowMs,
    );
  }
  return snapshot;
}

function readBrowserLaneHealthSnapshot(
  laneId: BrowserExecutionLane,
  healthScopeKey: string | null | undefined,
  healthPolicy: Partial<BrowserLaneHealthPolicy> | undefined,
  now: (() => number) | undefined,
): BrowserLaneHealthDiagnostics {
  const policy = browserLaneHealthPolicy(healthPolicy);
  const scopeKey = browserLaneHealthScopeKey(healthScopeKey);
  const nowMs = (now ?? Date.now)();
  const registry = browserLaneHealthRegistry(scopeKey);
  const stored = registry.get(laneId) ?? createHealthyBrowserLaneHealthSnapshot(laneId, policy);
  const refreshed = refreshBrowserLaneHealthSnapshot(stored, policy, nowMs);
  if (refreshed !== stored) {
    registry.set(laneId, refreshed);
  }
  return {
    scopeKey,
    ...refreshed,
  };
}

function writeBrowserLaneHealthSnapshot(
  laneId: BrowserExecutionLane,
  snapshot: BrowserLaneHealthSnapshot,
  healthScopeKey: string | null | undefined,
): BrowserLaneHealthDiagnostics {
  const scopeKey = browserLaneHealthScopeKey(healthScopeKey);
  browserLaneHealthRegistry(scopeKey).set(laneId, snapshot);
  return {
    scopeKey,
    ...snapshot,
  };
}

function recordBrowserLaneHealthEvent(
  laneId: BrowserExecutionLane,
  trigger: BrowserLaneHealthTrigger,
  message: string | undefined,
  healthScopeKey: string | null | undefined,
  healthPolicy: Partial<BrowserLaneHealthPolicy> | undefined,
  now: (() => number) | undefined,
): BrowserLaneHealthDiagnostics {
  const policy = browserLaneHealthPolicy(healthPolicy);
  const nowMs = (now ?? Date.now)();
  const current = readBrowserLaneHealthSnapshot(laneId, healthScopeKey, healthPolicy, now);
  const base = refreshBrowserLaneHealthSnapshot(current, policy, nowMs);

  if (trigger === "manual_reset") {
    return writeBrowserLaneHealthSnapshot(
      laneId,
      createHealthyBrowserLaneHealthSnapshot(laneId, policy, trigger, message ?? null, nowMs),
      healthScopeKey,
    );
  }

  const failureCount = base.failureCount + 1;
  const retryBudgetRemaining = Math.max(0, policy.maxConsecutiveFailures - failureCount);
  const demoted = retryBudgetRemaining === 0;
  return writeBrowserLaneHealthSnapshot(
    laneId,
    {
      laneId,
      status: demoted ? "demoted" : "retrying",
      failureCount,
      retryBudgetRemaining,
      cooldownMs: policy.cooldownMs,
      cooldownUntilMs: demoted ? nowMs + policy.cooldownMs : null,
      lastTrigger: trigger,
      lastMessage: message ?? null,
      lastTransitionAtMs: nowMs,
      demotedToLaneId: demoted ? browserExecutionFallbackLane(laneId) : null,
    },
    healthScopeKey,
  );
}

function clearBrowserLaneHealth(
  laneId: BrowserExecutionLane,
  healthScopeKey: string | null | undefined,
  healthPolicy: Partial<BrowserLaneHealthPolicy> | undefined,
  now: (() => number) | undefined,
): BrowserLaneHealthDiagnostics {
  const policy = browserLaneHealthPolicy(healthPolicy);
  const current = readBrowserLaneHealthSnapshot(laneId, healthScopeKey, healthPolicy, now);
  if (current.status === "healthy" && current.failureCount === 0) {
    return current;
  }
  return writeBrowserLaneHealthSnapshot(
    laneId,
    createHealthyBrowserLaneHealthSnapshot(
      laneId,
      policy,
      current.lastTrigger,
      current.lastMessage,
      (now ?? Date.now)(),
    ),
    healthScopeKey,
  );
}

function browserLaneHealthMessageFragment(health: BrowserLaneHealthDiagnostics): string {
  const cooldown =
    health.cooldownUntilMs === null
      ? "lane_health_cooldown_until_ms=null"
      : `lane_health_cooldown_until_ms=${health.cooldownUntilMs}`;
  const trigger = health.lastTrigger ?? "runtime_init_failure";
  const demotedLaneId = health.demotedToLaneId ?? "null";
  return `lane_health_status=${health.status}; lane_health_failure_count=${health.failureCount}; lane_health_retry_budget_remaining=${health.retryBudgetRemaining}; ${cooldown}; lane_health_last_trigger=${trigger}; demoted_lane_id=${demotedLaneId}`;
}

function browserExecutionLaneUnhealthyMessage(
  laneId: BrowserExecutionLane,
  health: BrowserLaneHealthDiagnostics,
): string {
  return `${laneId} is temporarily unavailable because ${browserLaneHealthMessageFragment(health)}.`;
}

function browserExecutionLaneUnhealthyGuidance(
  laneId: BrowserExecutionLane,
  health: BrowserLaneHealthDiagnostics,
): string[] {
  const guidance = [
    `Wait for the cooldown window to elapse or call resetBrowserLaneHealth({ laneId: "${laneId}" }) after the host is stable again.`,
  ];
  if (health.lastMessage) {
    guidance.push(`Latest health event detail: ${health.lastMessage}`);
  }
  return guidance;
}

function browserExecutionHealthDemotionMessage(
  laneId: BrowserExecutionLane,
  health: BrowserLaneHealthDiagnostics,
): string {
  return `Browser Edition demoted from ${laneId} to ${BROWSER_UNSUPPORTED_LANE} because ${browserLaneHealthMessageFragment(health)}.`;
}

function browserExecutionHealthDemotionGuidance(
  laneId: BrowserExecutionLane,
  health: BrowserLaneHealthDiagnostics,
): string[] {
  return [
    `Treat ${BROWSER_UNSUPPORTED_LANE} as the fail-closed circuit-breaker lane until ${laneId} becomes healthy again.`,
    ...browserExecutionLaneUnhealthyGuidance(laneId, health),
  ];
}

function browserExecutionFallbackLane(laneId: BrowserExecutionLane): BrowserExecutionLane | null {
  return laneId === BROWSER_UNSUPPORTED_LANE ? null : BROWSER_UNSUPPORTED_LANE;
}

function browserExecutionDirectLaneForHostRole(
  hostRole: BrowserExecutionHostRole,
): BrowserExecutionLane | null {
  switch (hostRole) {
    case "browser_main_thread":
      return BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE;
    case "dedicated_worker":
      return BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE;
    default:
      return null;
  }
}

function browserExecutionDowngradeOrder(
  hostRole: BrowserExecutionHostRole,
): BrowserExecutionLane[] {
  const directLane = browserExecutionDirectLaneForHostRole(hostRole);
  return directLane === null ? [BROWSER_UNSUPPORTED_LANE] : [directLane, BROWSER_UNSUPPORTED_LANE];
}

function browserExecutionSelectedLane(
  hostRole: BrowserExecutionHostRole,
  runtimeSupport: BrowserRuntimeSupportDiagnostics,
): BrowserExecutionLane {
  if (!runtimeSupport.supported) {
    return BROWSER_UNSUPPORTED_LANE;
  }
  return browserExecutionDirectLaneForHostRole(hostRole) ?? BROWSER_UNSUPPORTED_LANE;
}

function browserExecutionReproCommand(
  laneId: BrowserExecutionLane,
  hostRole: BrowserExecutionHostRole,
  reasonCode: BrowserExecutionReasonCode,
): string {
  return `pnpm --filter @asupersync/browser test:e2e -- --lane ${laneId} --host-role ${hostRole} --reason ${reasonCode}`;
}

function createBrowserExecutionLaneCandidate(
  laneId: BrowserExecutionLane,
  hostRole: BrowserExecutionHostRole,
  supportClass: BrowserRuntimeSupportClass,
  available: boolean,
  selected: boolean,
  reasonCode: BrowserExecutionReasonCode,
  message: string,
  guidance: string[],
): BrowserExecutionLaneCandidate {
  return {
    laneId,
    laneKind: browserExecutionLaneKind(laneId),
    laneRank: browserExecutionLaneRank(laneId),
    hostRole,
    supportClass,
    fallbackLaneId: browserExecutionFallbackLane(laneId),
    available,
    selected,
    reasonCode,
    message,
    guidance,
  };
}

function browserExecutionHostMismatchMessage(laneId: BrowserExecutionLane): string {
  switch (laneId) {
    case BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE:
      return `${laneId} only applies when Browser Edition is running on the browser main thread.`;
    case BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE:
      return `${laneId} only applies when Browser Edition is already executing inside a dedicated worker bootstrap.`;
    case BROWSER_UNSUPPORTED_LANE:
      return `${laneId} is the terminal fail-closed lane and is only selected after a truthful downgrade.`;
  }
}

function browserExecutionHostMismatchGuidance(laneId: BrowserExecutionLane): string[] {
  switch (laneId) {
    case BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE:
      return [
        "Initialize Browser Edition from a browser main-thread entrypoint before pinning this lane.",
      ];
    case BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE:
      return [
        "Move Browser Edition creation into a dedicated worker bootstrap before pinning this lane.",
      ];
    case BROWSER_UNSUPPORTED_LANE:
      return [
        "Treat lane.unsupported as the terminal fail-closed lane when no truthful runtime lane remains.",
      ];
  }
}

function browserExecutionMissingPrerequisiteMessage(laneId: BrowserExecutionLane): string {
  if (laneId === BROWSER_UNSUPPORTED_LANE) {
    return "lane.unsupported remains the terminal fail-closed fallback if the current direct-runtime lane loses truthful prerequisites.";
  }
  return `${laneId} matches the current host role but is unavailable until the required Browser Edition prerequisites are restored.`;
}

function browserExecutionMissingPrerequisiteGuidance(laneId: BrowserExecutionLane): string[] {
  if (laneId === BROWSER_UNSUPPORTED_LANE) {
    return [
      "Expect Browser Edition to demote here instead of throwing when direct-runtime prerequisites disappear.",
    ];
  }
  return ["Restore the missing Browser Edition prerequisites before pinning this lane again."];
}

function browserExecutionPreferredLaneMismatch(
  preferredLane: BrowserExecutionLane,
  selectedLane: BrowserExecutionLane,
  hostRole: BrowserExecutionHostRole,
  directLaneForHost: BrowserExecutionLane | null,
  reasonCode: BrowserExecutionReasonCode,
): { message: string; guidance: string[] } {
  if (preferredLane !== BROWSER_UNSUPPORTED_LANE && preferredLane !== directLaneForHost) {
    return {
      message: `Preferred lane ${preferredLane} is not truthful for host role ${hostRole}, so Browser Edition stayed on ${selectedLane}.`,
      guidance: [
        `Use ${selectedLane} for this host role, or switch entrypoints before pinning ${preferredLane}.`,
      ],
    };
  }

  if (reasonCode === "demote_due_to_lane_health") {
    return {
      message: `Preferred lane ${preferredLane} is temporarily unavailable because lane health demoted Browser Edition to ${selectedLane}.`,
      guidance: [
        `Wait for lane-health recovery or call resetBrowserLaneHealth() before pinning ${preferredLane} again.`,
      ],
    };
  }

  if (selectedLane === BROWSER_UNSUPPORTED_LANE) {
    return {
      message: `Preferred lane ${preferredLane} could not be selected because Browser Edition currently reports ${reasonCode} and stayed on ${selectedLane}.`,
      guidance: [
        `Restore the reported Browser Edition prerequisites before pinning ${preferredLane} again.`,
      ],
    };
  }

  return {
    message: `Preferred lane ${preferredLane} is a lower-priority fail-closed fallback, so Browser Edition stayed on ${selectedLane}.`,
    guidance: [
      `Only pin ${preferredLane} when you intentionally want the fail-closed fallback lane.`,
    ],
  };
}

function browserExecutionCandidates(
  selectedLane: BrowserExecutionLane,
  hostRole: BrowserExecutionHostRole,
  supportClass: BrowserRuntimeSupportClass,
  selectedReasonCode: BrowserExecutionReasonCode,
  selectedMessage: string,
  selectedGuidance: string[],
  laneHealth: BrowserLaneHealthDiagnostics,
): BrowserExecutionLaneCandidate[] {
  const directLaneForHost = browserExecutionDirectLaneForHostRole(hostRole);

  const laneIds: BrowserExecutionLane[] = [
    BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE,
    BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE,
    BROWSER_UNSUPPORTED_LANE,
  ];

  return laneIds.map((laneId) => {
    if (laneId === selectedLane) {
      return createBrowserExecutionLaneCandidate(
        laneId,
        hostRole,
        supportClass,
        true,
        true,
        selectedReasonCode,
        selectedMessage,
        selectedGuidance,
      );
    }

    // Only surface lane-health as the candidate rejection reason when the
    // current ladder decision is an actual health-driven demotion. Hard
    // prerequisite failures such as missing WebAssembly must remain visible
    // even if the lane-health registry is still carrying older demotion state.
    const laneUnhealthy =
      selectedReasonCode === "demote_due_to_lane_health" &&
      directLaneForHost === laneId &&
      laneHealth.status === "demoted";
    if (laneUnhealthy) {
      return createBrowserExecutionLaneCandidate(
        laneId,
        hostRole,
        supportClass,
        false,
        false,
        "candidate_lane_unhealthy",
        browserExecutionLaneUnhealthyMessage(laneId, laneHealth),
        browserExecutionLaneUnhealthyGuidance(laneId, laneHealth),
      );
    }

    const prerequisiteMissing =
      laneId === BROWSER_UNSUPPORTED_LANE
        ? selectedLane !== BROWSER_UNSUPPORTED_LANE &&
          selectedReasonCode !== "demote_due_to_lane_health"
        : directLaneForHost === laneId && selectedLane === BROWSER_UNSUPPORTED_LANE;

    if (prerequisiteMissing) {
      return createBrowserExecutionLaneCandidate(
        laneId,
        hostRole,
        supportClass,
        false,
        false,
        "candidate_prerequisite_missing",
        browserExecutionMissingPrerequisiteMessage(laneId),
        browserExecutionMissingPrerequisiteGuidance(laneId),
      );
    }

    return createBrowserExecutionLaneCandidate(
      laneId,
      hostRole,
      supportClass,
      false,
      false,
      "candidate_host_role_mismatch",
      browserExecutionHostMismatchMessage(laneId),
      browserExecutionHostMismatchGuidance(laneId),
    );
  });
}

function buildBrowserExecutionLadder(
  runtimeSupport: BrowserRuntimeSupportDiagnostics,
  preferredLane: BrowserExecutionLane | null,
  globalObject: Record<string, unknown> | undefined,
  healthPolicy: Partial<BrowserLaneHealthPolicy> | undefined,
  healthScopeKey: string | null | undefined,
  now: (() => number) | undefined,
): BrowserExecutionLadderDiagnostics {
  const hostRole = browserExecutionHostRole(globalObject, runtimeSupport.capabilities);
  const directLaneForHost = browserExecutionDirectLaneForHostRole(hostRole);
  const nominalLane = browserExecutionSelectedLane(hostRole, runtimeSupport);
  const supportedHostWithoutDirectLane = runtimeSupport.supported && directLaneForHost === null;
  const laneHealth = readBrowserLaneHealthSnapshot(
    directLaneForHost ?? nominalLane,
    healthScopeKey,
    healthPolicy,
    now,
  );
  const healthDemotion =
    runtimeSupport.supported &&
    !supportedHostWithoutDirectLane &&
    directLaneForHost !== null &&
    laneHealth.status === "demoted";
  const selectedLane = healthDemotion
    ? (laneHealth.demotedToLaneId ?? BROWSER_UNSUPPORTED_LANE)
    : nominalLane;
  const supportClass = runtimeSupport.supportClass;
  const fallbackLaneId = browserExecutionFallbackLane(selectedLane);
  const reasonCode = healthDemotion
    ? "demote_due_to_lane_health"
    : supportedHostWithoutDirectLane
      ? "unsupported_runtime_context"
      : runtimeSupport.supported
        ? "supported"
        : browserExecutionReasonCodeFromRuntimeSupport(runtimeSupport.reason);
  let message = runtimeSupport.message;
  let guidance = [...runtimeSupport.guidance];

  if (healthDemotion && directLaneForHost !== null) {
    message = browserExecutionHealthDemotionMessage(directLaneForHost, laneHealth);
    guidance = browserExecutionHealthDemotionGuidance(directLaneForHost, laneHealth);
  } else if (supportedHostWithoutDirectLane) {
    message = `Browser Edition detected ${hostRole} prerequisites but found no truthful direct-runtime lane mapping, so it fail-closed to ${BROWSER_UNSUPPORTED_LANE}.`;
    guidance = [
      "Treat lane.unsupported as the truthful terminal fallback until the host role gains an explicit direct-runtime lane mapping.",
      "Do not silently remap service-worker or shared-worker hosts onto the browser main-thread lane.",
    ];
  } else if (runtimeSupport.supported) {
    message =
      selectedLane === BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE
        ? `Browser Edition selected ${BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE} for the dedicated-worker host role.`
        : `Browser Edition selected ${BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE} for the browser main-thread host role.`;
    guidance = [
      selectedLane === BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE
        ? "Keep Browser Edition inside the dedicated worker bootstrap to preserve the direct-runtime lane."
        : "Keep Browser Edition inside the browser main-thread entrypoint while worker/offload lanes remain separate follow-on work.",
    ];
  }

  if (preferredLane !== null && preferredLane !== selectedLane) {
    const preferredLaneMismatch = browserExecutionPreferredLaneMismatch(
      preferredLane,
      selectedLane,
      hostRole,
      directLaneForHost,
      reasonCode,
    );
    message = `${message} ${preferredLaneMismatch.message}`;
    guidance = [...guidance, ...preferredLaneMismatch.guidance];
  }

  return {
    supported: runtimeSupport.supported && selectedLane !== BROWSER_UNSUPPORTED_LANE,
    preferredLane,
    selectedLane,
    laneId: selectedLane,
    laneKind: browserExecutionLaneKind(selectedLane),
    laneRank: browserExecutionLaneRank(selectedLane),
    hostRole,
    supportClass,
    runtimeContext: runtimeSupport.runtimeContext,
    reason: reasonCode,
    reasonCode,
    message,
    guidance,
    fallbackLaneId,
    downgradeOrder: browserExecutionDowngradeOrder(hostRole),
    policySchemaVersion: BROWSER_EXECUTION_POLICY_SCHEMA_VERSION,
    reproCommand: browserExecutionReproCommand(selectedLane, hostRole, reasonCode),
    candidates: browserExecutionCandidates(
      selectedLane,
      hostRole,
      supportClass,
      reasonCode,
      message,
      guidance,
      laneHealth,
    ),
    health: laneHealth,
    runtimeSupport,
    capabilities: runtimeSupport.capabilities,
  };
}

export function detectBrowserExecutionLadder(
  options: {
    globalObject?: Record<string, unknown>;
    preferredLane?: BrowserExecutionLane | null;
    healthPolicy?: Partial<BrowserLaneHealthPolicy>;
    healthScopeKey?: string | null;
    now?: () => number;
  } = {},
): BrowserExecutionLadderDiagnostics {
  const preferredLane = options.preferredLane ?? null;
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtimeSupport = detectBrowserRuntimeSupport(globalObject);
  return buildBrowserExecutionLadder(
    runtimeSupport,
    preferredLane,
    globalObject,
    options.healthPolicy,
    options.healthScopeKey,
    options.now,
  );
}

export function inspectBrowserLaneHealth(
  options: BrowserLaneHealthOptions = {},
): BrowserLaneHealthDiagnostics {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtimeSupport = detectBrowserRuntimeSupport(globalObject);
  const hostRole = browserExecutionHostRole(globalObject, runtimeSupport.capabilities);
  const laneId =
    options.laneId ?? browserExecutionDirectLaneForHostRole(hostRole) ?? BROWSER_UNSUPPORTED_LANE;
  return readBrowserLaneHealthSnapshot(
    laneId,
    options.healthScopeKey,
    options.healthPolicy,
    options.now,
  );
}

export function reportBrowserLaneUnhealthy(
  options: BrowserLaneHealthEventOptions,
): BrowserLaneHealthDiagnostics {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtimeSupport = detectBrowserRuntimeSupport(globalObject);
  const hostRole = browserExecutionHostRole(globalObject, runtimeSupport.capabilities);
  const laneId =
    options.laneId ?? browserExecutionDirectLaneForHostRole(hostRole) ?? BROWSER_UNSUPPORTED_LANE;
  return recordBrowserLaneHealthEvent(
    laneId,
    options.trigger,
    options.message,
    options.healthScopeKey,
    options.healthPolicy,
    options.now,
  );
}

export function resetBrowserLaneHealth(
  options: BrowserLaneHealthOptions = {},
): BrowserLaneHealthDiagnostics {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtimeSupport = detectBrowserRuntimeSupport(globalObject);
  const hostRole = browserExecutionHostRole(globalObject, runtimeSupport.capabilities);
  const laneId =
    options.laneId ?? browserExecutionDirectLaneForHostRole(hostRole) ?? BROWSER_UNSUPPORTED_LANE;
  return recordBrowserLaneHealthEvent(
    laneId,
    "manual_reset",
    "manual lane-health reset",
    options.healthScopeKey,
    options.healthPolicy,
    options.now,
  );
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  if (typeof error === "string") {
    return error;
  }
  return String(error);
}

function defaultGlobalObject(): Record<string, unknown> | undefined {
  return typeof globalThis === "object" && globalThis !== null
    ? (globalThis as unknown as Record<string, unknown>)
    : undefined;
}

function browserWebTransportConstructor(
  globalObject: Record<string, unknown> | undefined,
): BrowserWebTransportConstructorLike | null {
  if (typeof globalObject?.WebTransport !== "function") {
    return null;
  }
  return globalObject.WebTransport as BrowserWebTransportConstructorLike;
}

export function detectWebTransportSupport(
  globalObject: Record<string, unknown> | undefined = defaultGlobalObject(),
): BrowserWebTransportSupportDiagnostics {
  const runtime = detectBrowserRuntimeSupport(globalObject);
  if (!runtime.supported) {
    return {
      supported: false,
      runtimeContext: runtime.runtimeContext,
      reason: runtime.reason,
      message: runtime.message,
      guidance: runtime.guidance,
      capabilities: runtime.capabilities,
    };
  }

  if (!runtime.capabilities.hasWebTransport) {
    return {
      supported: false,
      runtimeContext: runtime.runtimeContext,
      reason: "missing_webtransport",
      message: "WebTransport is unavailable in this browser/runtime.",
      guidance: [
        "Use HTTPS on a browser/runtime that exposes globalThis.WebTransport.",
        "Use WebSocket or fetch when WebTransport support is unavailable.",
      ],
      capabilities: runtime.capabilities,
    };
  }

  return {
    supported: true,
    runtimeContext: runtime.runtimeContext,
    reason: "supported",
    message:
      runtime.runtimeContext === "dedicated_worker"
        ? "@asupersync/browser WebTransport prerequisites are available in this dedicated worker."
        : "@asupersync/browser WebTransport prerequisites are available on the browser main thread.",
    guidance: [],
    capabilities: runtime.capabilities,
  };
}

export function createWebTransportUnsupportedError(
  diagnostics: BrowserWebTransportSupportDiagnostics,
): Error & {
  code: typeof BROWSER_WEBTRANSPORT_UNSUPPORTED_CODE;
  diagnostics: BrowserWebTransportSupportDiagnostics;
} {
  const error = new Error(
    `${BROWSER_WEBTRANSPORT_UNSUPPORTED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_WEBTRANSPORT_UNSUPPORTED_CODE;
    diagnostics: BrowserWebTransportSupportDiagnostics;
  };
  error.code = BROWSER_WEBTRANSPORT_UNSUPPORTED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function assertWebTransportSupport(
  diagnostics: BrowserWebTransportSupportDiagnostics = detectWebTransportSupport(),
): BrowserWebTransportSupportDiagnostics {
  if (!diagnostics.supported) {
    throw createWebTransportUnsupportedError(diagnostics);
  }
  return diagnostics;
}

function browserStorageGlobals(
  globalObject: Record<string, unknown> | undefined,
): BrowserStorageGlobalLike | undefined {
  return globalObject as BrowserStorageGlobalLike | undefined;
}

function browserIndexedDbFactory(
  globalObject: Record<string, unknown> | undefined,
): IDBFactory | null {
  try {
    return browserStorageGlobals(globalObject)?.indexedDB ?? null;
  } catch {
    return null;
  }
}

function browserIndexedDbKeyRange(
  globalObject: Record<string, unknown> | undefined,
): typeof IDBKeyRange | null {
  const candidate = browserStorageGlobals(globalObject)?.IDBKeyRange;
  if (typeof candidate === "function") {
    return candidate;
  }
  if (typeof IDBKeyRange === "function") {
    return IDBKeyRange;
  }
  return null;
}

function browserLocalStorage(globalObject: Record<string, unknown> | undefined): Storage | null {
  try {
    return browserStorageGlobals(globalObject)?.localStorage ?? null;
  } catch {
    return null;
  }
}

function browserTextEncoder(globalObject: Record<string, unknown> | undefined): TextEncoder {
  const ctor = browserStorageGlobals(globalObject)?.TextEncoder ?? TextEncoder;
  return new ctor();
}

function browserTextDecoder(globalObject: Record<string, unknown> | undefined): TextDecoder {
  const ctor = browserStorageGlobals(globalObject)?.TextDecoder ?? TextDecoder;
  return new ctor();
}

function browserBtoa(
  globalObject: Record<string, unknown> | undefined,
): ((value: string) => string) | null {
  const candidate = browserStorageGlobals(globalObject)?.btoa;
  if (typeof candidate === "function") {
    return candidate.bind(globalObject);
  }
  if (typeof btoa === "function") {
    return btoa;
  }
  return null;
}

function browserAtob(
  globalObject: Record<string, unknown> | undefined,
): ((value: string) => string) | null {
  const candidate = browserStorageGlobals(globalObject)?.atob;
  if (typeof candidate === "function") {
    return candidate.bind(globalObject);
  }
  if (typeof atob === "function") {
    return atob;
  }
  return null;
}

function assertWellFormedBrowserStorageString(
  value: string,
  label: "key" | "namespace" | "segment",
): void {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const trailing = value.charCodeAt(index + 1);
      if (index + 1 >= value.length || trailing < 0xdc00 || trailing > 0xdfff) {
        throw new TypeError(`browser storage ${label} must contain well-formed UTF-16`);
      }
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw new TypeError(`browser storage ${label} must contain well-formed UTF-16`);
    }
  }
}

function encodeBrowserStorageSegment(
  value: string,
  globalObject: Record<string, unknown> | undefined,
): string {
  assertWellFormedBrowserStorageString(value, "segment");
  return encodeBrowserStorageBytes(browserTextEncoder(globalObject).encode(value), globalObject);
}

function encodeBrowserStorageBytes(
  value: Uint8Array,
  globalObject: Record<string, unknown> | undefined,
): string {
  const btoaImpl = browserBtoa(globalObject);
  if (!btoaImpl) {
    throw new Error("browser storage key encoding requires base64 support in the current runtime");
  }

  let binary = "";
  for (const byte of value) {
    binary += String.fromCharCode(byte);
  }
  return btoaImpl(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function decodeBrowserStorageSegment(
  value: string,
  globalObject: Record<string, unknown> | undefined,
): string | null {
  try {
    const decoded = decodeBrowserStorageBytes(value, globalObject);
    if (decoded === null) {
      return null;
    }
    const ctor = browserStorageGlobals(globalObject)?.TextDecoder ?? TextDecoder;
    const logicalKey = new ctor("utf-8", { fatal: true }).decode(decoded);
    return normalizeBrowserStorageKey(logicalKey) === logicalKey &&
      encodeBrowserStorageSegment(logicalKey, globalObject) === value
      ? logicalKey
      : null;
  } catch {
    return null;
  }
}

function decodeBrowserStorageBytes(
  value: string,
  globalObject: Record<string, unknown> | undefined,
): Uint8Array | null {
  const atobImpl = browserAtob(globalObject);
  if (!atobImpl) {
    return null;
  }

  const padded = value.replace(/-/gu, "+").replace(/_/gu, "/");
  const withPadding = padded.padEnd(Math.ceil(padded.length / 4) * 4, "=");
  const binary = atobImpl(withPadding);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function normalizeBrowserStorageNamespace(namespace: string): string {
  assertWellFormedBrowserStorageString(namespace, "namespace");
  const normalized = namespace.trim();
  if (!normalized) {
    throw new TypeError("browser storage namespace must not be empty");
  }
  return normalized;
}

function normalizeBrowserStorageKey(key: string): string {
  assertWellFormedBrowserStorageString(key, "key");
  const normalized = key.trim();
  if (!normalized) {
    throw new TypeError("browser storage key must not be empty");
  }
  return normalized;
}

function normalizeBrowserStorageValue(value: BrowserStorageValue): Uint8Array {
  if (ARRAY_BUFFER_IS_VIEW(value)) {
    const { buffer, byteLength, byteOffset } = browserStorageViewParts(value);
    return new Uint8Array(buffer, byteOffset, byteLength);
  }

  if (ARRAY_BUFFER_BYTE_LENGTH_GETTER) {
    try {
      Reflect.apply(ARRAY_BUFFER_BYTE_LENGTH_GETTER, value, []);
      return new Uint8Array(value as ArrayBuffer);
    } catch {
      // Fall through to the explicit byte-array case.
    }
  }

  if (
    Array.isArray(value) &&
    value.every((entry) => Number.isInteger(entry) && entry >= 0 && entry <= 255)
  ) {
    return Uint8Array.from(value);
  }

  throw new TypeError(
    "browser storage values must be Uint8Array, ArrayBuffer, ArrayBufferView, or byte[]",
  );
}

const TYPED_ARRAY_PROTOTYPE = Object.getPrototypeOf(Uint8Array.prototype) as object;
const TYPED_ARRAY_TAG_GETTER = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTOTYPE,
  Symbol.toStringTag,
)?.get;
const TYPED_ARRAY_VALUES = Uint8Array.prototype.values;
const TYPED_ARRAY_BUFFER_GETTER = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTOTYPE,
  "buffer",
)?.get;
const TYPED_ARRAY_BYTE_OFFSET_GETTER = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTOTYPE,
  "byteOffset",
)?.get;
const TYPED_ARRAY_BYTE_LENGTH_GETTER = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTOTYPE,
  "byteLength",
)?.get;
const DATA_VIEW_BUFFER_GETTER = Object.getOwnPropertyDescriptor(DataView.prototype, "buffer")?.get;
const DATA_VIEW_BYTE_OFFSET_GETTER = Object.getOwnPropertyDescriptor(
  DataView.prototype,
  "byteOffset",
)?.get;
const DATA_VIEW_BYTE_LENGTH_GETTER = Object.getOwnPropertyDescriptor(
  DataView.prototype,
  "byteLength",
)?.get;
const ARRAY_BUFFER_BYTE_LENGTH_GETTER = Object.getOwnPropertyDescriptor(
  ArrayBuffer.prototype,
  "byteLength",
)?.get;
const ARRAY_BUFFER_IS_VIEW = ArrayBuffer.isView;
const UINT8_ARRAY_SET = Uint8Array.prototype.set;

function browserStorageViewParts(value: ArrayBufferView): {
  buffer: ArrayBufferLike;
  byteLength: number;
  byteOffset: number;
} {
  if (
    TYPED_ARRAY_BUFFER_GETTER &&
    TYPED_ARRAY_BYTE_OFFSET_GETTER &&
    TYPED_ARRAY_BYTE_LENGTH_GETTER
  ) {
    try {
      return {
        buffer: Reflect.apply(TYPED_ARRAY_BUFFER_GETTER, value, []) as ArrayBufferLike,
        byteLength: Reflect.apply(TYPED_ARRAY_BYTE_LENGTH_GETTER, value, []) as number,
        byteOffset: Reflect.apply(TYPED_ARRAY_BYTE_OFFSET_GETTER, value, []) as number,
      };
    } catch {
      // DataView is an ArrayBuffer view but not a TypedArray.
    }
  }

  if (DATA_VIEW_BUFFER_GETTER && DATA_VIEW_BYTE_OFFSET_GETTER && DATA_VIEW_BYTE_LENGTH_GETTER) {
    try {
      return {
        buffer: Reflect.apply(DATA_VIEW_BUFFER_GETTER, value, []) as ArrayBufferLike,
        byteLength: Reflect.apply(DATA_VIEW_BYTE_LENGTH_GETTER, value, []) as number,
        byteOffset: Reflect.apply(DATA_VIEW_BYTE_OFFSET_GETTER, value, []) as number,
      };
    } catch {
      // Fall through to the branded-view rejection below.
    }
  }

  throw new TypeError("browser storage value has an unsupported ArrayBuffer view brand");
}

function compactIndexedDbBytes(value: Uint8Array): Uint8Array {
  if (
    !ARRAY_BUFFER_IS_VIEW(value) ||
    !TYPED_ARRAY_BUFFER_GETTER ||
    !TYPED_ARRAY_BYTE_OFFSET_GETTER ||
    !TYPED_ARRAY_BYTE_LENGTH_GETTER ||
    !ARRAY_BUFFER_BYTE_LENGTH_GETTER
  ) {
    throw new TypeError("IndexedDB byte value must be a genuine typed-array view");
  }

  const buffer = Reflect.apply(TYPED_ARRAY_BUFFER_GETTER, value, []) as ArrayBufferLike;
  const byteOffset = Reflect.apply(TYPED_ARRAY_BYTE_OFFSET_GETTER, value, []) as number;
  const byteLength = Reflect.apply(TYPED_ARRAY_BYTE_LENGTH_GETTER, value, []) as number;
  let arrayBufferByteLength: number | null = null;
  try {
    arrayBufferByteLength = Reflect.apply(ARRAY_BUFFER_BYTE_LENGTH_GETTER, buffer, []) as number;
  } catch {
    // SharedArrayBuffer is not an IndexedDB-storage value. Copy its visible
    // bytes into an ordinary ArrayBuffer rather than retaining shared backing.
  }

  if (byteOffset === 0 && byteLength === arrayBufferByteLength) {
    return value;
  }

  // IndexedDB structured cloning retains a typed-array view's entire backing
  // buffer. Copy subviews so bytes outside the logical value are never stored.
  const compacted = new Uint8Array(byteLength);
  Reflect.apply(UINT8_ARRAY_SET, compacted, [value]);
  return compacted;
}

function encodeIndexedDbStorageKey(
  namespace: string,
  key: string,
  globalObject: Record<string, unknown> | undefined,
): string {
  return `${INDEXEDDB_STORAGE_KEY_PREFIX}${encodeBrowserStorageSegment(namespace, globalObject)}:${encodeBrowserStorageSegment(key, globalObject)}`;
}

function indexedDbNamespacePrefix(
  namespace: string,
  globalObject: Record<string, unknown> | undefined,
): string {
  return `${INDEXEDDB_STORAGE_KEY_PREFIX}${encodeBrowserStorageSegment(namespace, globalObject)}:`;
}

function indexedDbNamespaceRange(
  namespace: string,
  globalObject: Record<string, unknown> | undefined,
): IDBKeyRange {
  const keyRange = browserIndexedDbKeyRange(globalObject);
  if (!keyRange) {
    throw new Error("IndexedDB namespace operations require IDBKeyRange");
  }
  const prefix = indexedDbNamespacePrefix(namespace, globalObject);
  const upperBound = `${prefix.slice(0, -1)};`;
  return keyRange.bound(prefix, upperBound, false, true);
}

function decodeIndexedDbStorageKey(
  encoded: string,
  namespace: string,
  globalObject: Record<string, unknown> | undefined,
): string | null {
  const prefix = indexedDbNamespacePrefix(namespace, globalObject);
  if (!encoded.startsWith(prefix)) {
    return null;
  }
  return decodeBrowserStorageSegment(encoded.slice(prefix.length), globalObject);
}

function encodeLocalStorageKey(
  namespace: string,
  key: string,
  globalObject: Record<string, unknown> | undefined,
): string {
  return `${LOCAL_STORAGE_KEY_PREFIX}${encodeBrowserStorageSegment(namespace, globalObject)}:${encodeBrowserStorageSegment(key, globalObject)}`;
}

function localStorageNamespacePrefix(
  namespace: string,
  globalObject: Record<string, unknown> | undefined,
): string {
  return `${LOCAL_STORAGE_KEY_PREFIX}${encodeBrowserStorageSegment(namespace, globalObject)}:`;
}

function decodeLocalStorageKey(
  encoded: string,
  namespace: string,
  globalObject: Record<string, unknown> | undefined,
): string | null {
  const prefix = localStorageNamespacePrefix(namespace, globalObject);
  if (!encoded.startsWith(prefix)) {
    return null;
  }
  return decodeBrowserStorageSegment(encoded.slice(prefix.length), globalObject);
}

function clearLocalStorageNamespace(
  storage: Storage,
  namespace: string,
  globalObject: Record<string, unknown> | undefined,
): number {
  const prefix = localStorageNamespacePrefix(namespace, globalObject);
  const rawKeys: string[] = [];
  for (let index = 0; index < storage.length; index += 1) {
    const key = storage.key(index);
    if (key !== null && key.startsWith(prefix)) {
      rawKeys.push(key);
    }
  }

  // Recovery must remove the actual persisted keys, including corrupt and
  // noncanonical encodings. Deleting logical re-encodings leaves those behind.
  // Keep enumeration and deletion synchronous so same-turn clears cannot
  // both report a stale snapshot; other browser contexts remain independent.
  let removed = 0;
  for (const key of rawKeys) {
    if (storage.getItem(key) !== null) {
      storage.removeItem(key);
      removed += 1;
    }
  }
  return removed;
}

function browserStorageLabel(backend: BrowserStorageBackend): string {
  return backend === "indexeddb" ? "IndexedDB" : "localStorage";
}

function browserStorageSupportGuidance(
  backend: BrowserStorageBackend,
  reason: BrowserStorageSupportReason,
): string[] {
  switch (reason) {
    case "missing_indexeddb":
      return [
        "Use a browser main thread or dedicated worker that exposes globalThis.indexedDB.",
        "Fall back to localStorage only for small, non-durable preference-style data.",
      ];
    case "missing_local_storage":
      return [
        "Use localStorage only on the browser main thread where window.localStorage is available.",
        "Prefer IndexedDB for durable storage in dedicated workers.",
      ];
    default:
      return [
        "Load @asupersync/browser only in browser main-thread or dedicated-worker boundaries.",
        "Use detectBrowserStorageSupport() before constructing durable storage flows in uncertain runtimes.",
      ];
  }
}

export function detectBrowserStorageSupport(
  backend: BrowserStorageBackend = "indexeddb",
  globalObject: Record<string, unknown> | undefined = defaultGlobalObject(),
): BrowserStorageSupportDiagnostics {
  const runtime = detectBrowserRuntimeSupport(globalObject);
  if (!runtime.supported) {
    return {
      supported: false,
      backend,
      runtimeContext: runtime.runtimeContext,
      reason: runtime.reason,
      message: runtime.message,
      guidance: runtime.guidance,
      capabilities: runtime.capabilities,
    };
  }

  if (backend === "indexeddb" && !runtime.capabilities.hasIndexedDb) {
    return {
      supported: false,
      backend,
      runtimeContext: runtime.runtimeContext,
      reason: "missing_indexeddb",
      message: "IndexedDB is unavailable in this browser/runtime.",
      guidance: browserStorageSupportGuidance(backend, "missing_indexeddb"),
      capabilities: runtime.capabilities,
    };
  }

  if (backend === "localstorage" && !runtime.capabilities.hasLocalStorage) {
    return {
      supported: false,
      backend,
      runtimeContext: runtime.runtimeContext,
      reason: "missing_local_storage",
      message: "localStorage is unavailable in this browser/runtime.",
      guidance: browserStorageSupportGuidance(backend, "missing_local_storage"),
      capabilities: runtime.capabilities,
    };
  }

  return {
    supported: true,
    backend,
    runtimeContext: runtime.runtimeContext,
    reason: "supported",
    message:
      backend === "indexeddb"
        ? `${browserStorageLabel(backend)} storage prerequisites are available in this browser/runtime.`
        : `${browserStorageLabel(backend)} support is available on this browser main-thread runtime.`,
    guidance: [],
    capabilities: runtime.capabilities,
  };
}

export function createBrowserStorageUnsupportedError(
  diagnostics: BrowserStorageSupportDiagnostics,
): Error & {
  code: typeof BROWSER_STORAGE_UNSUPPORTED_CODE;
  diagnostics: BrowserStorageSupportDiagnostics;
} {
  const error = new Error(
    `${BROWSER_STORAGE_UNSUPPORTED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_STORAGE_UNSUPPORTED_CODE;
    diagnostics: BrowserStorageSupportDiagnostics;
  };
  error.code = BROWSER_STORAGE_UNSUPPORTED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function assertBrowserStorageSupport(
  diagnostics: BrowserStorageSupportDiagnostics,
): BrowserStorageSupportDiagnostics {
  if (!diagnostics.supported) {
    throw createBrowserStorageUnsupportedError(diagnostics);
  }
  return diagnostics;
}

function browserServiceWorkerBrokerFallbackTargets(
  allowDedicatedWorkerFallback: boolean | undefined,
  allowBrowserMainThreadFallback: boolean | undefined,
): BrowserServiceWorkerBrokerFallbackTarget[] {
  const targets: BrowserServiceWorkerBrokerFallbackTarget[] = [];
  if (allowDedicatedWorkerFallback !== false) {
    targets.push(BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE);
  }
  if (allowBrowserMainThreadFallback !== false) {
    targets.push(BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE);
  }
  targets.push(BROWSER_BRIDGE_ONLY_FALLBACK_TARGET);
  return Array.from(new Set(targets));
}

function browserServiceWorkerBrokerFallbackLaneId(
  target: BrowserServiceWorkerBrokerFallbackTarget,
): BrowserExecutionLane | null {
  return target === BROWSER_BRIDGE_ONLY_FALLBACK_TARGET ? null : target;
}

function normalizeBrowserServiceWorkerBrokerString(value: string, label: string): string {
  const normalized = value.trim();
  if (!normalized) {
    throw new TypeError(`${label} must not be empty`);
  }
  return normalized;
}

function normalizeOptionalBrowserServiceWorkerBrokerString(
  value: string | null | undefined,
): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  const normalized = value.trim();
  return normalized.length === 0 ? null : normalized;
}

function normalizeOptionalBrowserServiceWorkerBrokerVersion(
  value: number | null | undefined,
): number | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (!Number.isFinite(value)) {
    throw new TypeError("service-worker broker version fields must be finite numbers");
  }
  return Math.max(0, Math.trunc(value));
}

function browserServiceWorkerBrokerOrigin(
  globalObject: Record<string, unknown> | undefined,
): string | null {
  const candidate = (globalObject as { location?: { origin?: unknown } } | undefined)?.location
    ?.origin;
  return typeof candidate === "string" ? candidate : null;
}

function browserServiceWorkerBrokerRegistrationScope(
  globalObject: Record<string, unknown> | undefined,
): string | null {
  const candidate = (
    globalObject as
      | {
          registration?: { scope?: unknown };
        }
      | undefined
  )?.registration?.scope;
  return typeof candidate === "string" ? candidate : null;
}

function browserServiceWorkerBrokerControllerPresent(
  globalObject: Record<string, unknown> | undefined,
): boolean {
  const navigatorController = (
    globalObject as
      | {
          navigator?: {
            serviceWorker?: { controller?: unknown };
          };
        }
      | undefined
  )?.navigator?.serviceWorker?.controller;
  return navigatorController !== null && navigatorController !== undefined;
}

function browserServiceWorkerBrokerGuidance(
  reason: BrowserServiceWorkerBrokerSupportReason,
): string[] {
  switch (reason) {
    case "service_worker_api_missing":
      return [
        "Call the bounded broker API only from a service-worker-like host.",
        "Keep direct BrowserRuntime creation on dedicated-worker or browser main-thread lanes.",
      ];
    case "service_worker_registration_scope_mismatch":
      return [
        "Persist a broker registration manifest whose registration_scope exactly matches the active service-worker registration.",
        "Fail closed and downgrade instead of replaying durable broker state against a drifted scope.",
      ];
    case "service_worker_controller_missing_when_required":
      return [
        "Require a controlling service worker only for flows that explicitly depend on controlled clients.",
        "Downgrade to a dedicated worker, browser main thread, or bridge-only handoff when no controller is present.",
      ];
    case "app_namespace_mismatch":
      return [
        "Keep the durable broker manifest scoped to one app_namespace and fail closed on drift.",
        "Write a fresh registration manifest before resuming restartable broker work after an app namespace change.",
      ];
    case "app_version_major_mismatch":
      return [
        "Treat app_version_major drift as a restart boundary and re-register the broker explicitly.",
        "Do not guess forward across major-version changes when reconciling durable broker work.",
      ];
    case "broker_protocol_version_mismatch":
      return [
        "Re-register the broker when the protocol contract changes instead of replaying older durable state.",
        "Keep the admission tuple's broker_protocol_version exact so downgrade decisions stay mechanical.",
      ];
    case "durable_store_unavailable_for_restartable_profile":
      return [
        "Use IndexedDB-backed durable storage before claiming restartable broker progress.",
        "If no durable store is available, downgrade immediately rather than pretending restartability.",
      ];
    case "capability_manifest_mismatch_on_restart":
      return [
        "Compare durable broker descriptors against the new capability manifest and fail closed on mismatch.",
        "Persist a new registration and handoff record instead of reviving stale authority.",
      ];
    case "background_event_kind_outside_broker_contract":
      return [
        "Restrict broker work to fetch, push, sync, or notification-style ingress that the contract admits explicitly.",
        "Route unsupported event kinds through an application-owned bridge instead of widening the broker surface.",
      ];
    case "broker_bootstrap_failure":
      return [
        "Register the broker before claiming restartable work or durable handoff.",
        "Persist the admission tuple and capability manifest before writing work descriptors.",
      ];
    case "broker_restart_reconciliation_failed":
      return [
        "Treat unreadable or schema-drifted durable broker state as an explicit restart reconciliation failure.",
        "Clear or re-register the broker state instead of guessing through corrupted durable records.",
      ];
    case "worker_reclaimed_by_browser":
      return [
        "Persist handoff metadata before browser reclaim becomes observable.",
        "Resume only through explicit downgrade or re-registration after worker reclaim.",
      ];
    case "lane_health_demoted":
      return [
        "Honor lane-health demotion by handing off to the next truthful fallback target.",
        "Do not keep brokering work in a host that the current health policy already demoted.",
      ];
    default:
      return [
        "Call registerBroker() before persistBrokerWork() so durable restart state is explicit.",
        "Keep BrowserRuntime creation fail-closed in service workers and hand execution off through the fallback target.",
      ];
  }
}

export function detectBrowserServiceWorkerBrokerSupport(
  options: BrowserServiceWorkerBrokerSupportOptions = {},
): BrowserServiceWorkerBrokerSupportDiagnostics {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtimeSupport = detectBrowserRuntimeSupport(globalObject);
  const fallbackTargets = browserServiceWorkerBrokerFallbackTargets(
    options.allowDedicatedWorkerFallback,
    options.allowBrowserMainThreadFallback,
  );
  const fallbackTarget = fallbackTargets[0];
  const fallbackLaneId = browserServiceWorkerBrokerFallbackLaneId(fallbackTarget);
  const hostRole = browserExecutionHostRole(globalObject, runtimeSupport.capabilities);
  const origin = normalizeOptionalBrowserServiceWorkerBrokerString(
    options.origin ?? browserServiceWorkerBrokerOrigin(globalObject),
  );
  const registrationScope = normalizeOptionalBrowserServiceWorkerBrokerString(
    options.registrationScope ?? browserServiceWorkerBrokerRegistrationScope(globalObject),
  );
  const appNamespace = normalizeOptionalBrowserServiceWorkerBrokerString(options.appNamespace);
  const appVersionMajor = normalizeOptionalBrowserServiceWorkerBrokerVersion(
    options.appVersionMajor,
  );
  const brokerProtocolVersion = normalizeOptionalBrowserServiceWorkerBrokerVersion(
    options.brokerProtocolVersion,
  );
  const expectedRegistrationScope = normalizeOptionalBrowserServiceWorkerBrokerString(
    options.expectedRegistrationScope,
  );
  const expectedAppNamespace = normalizeOptionalBrowserServiceWorkerBrokerString(
    options.expectedAppNamespace,
  );
  const expectedAppVersionMajor = normalizeOptionalBrowserServiceWorkerBrokerVersion(
    options.expectedAppVersionMajor,
  );
  const expectedBrokerProtocolVersion = normalizeOptionalBrowserServiceWorkerBrokerVersion(
    options.expectedBrokerProtocolVersion,
  );
  const controllerPresent =
    options.controllerPresent ?? browserServiceWorkerBrokerControllerPresent(globalObject);
  const runProfile =
    normalizeOptionalBrowserServiceWorkerBrokerString(options.runProfile) ?? "restartable";
  const backend = options.backend ?? "indexeddb";

  let reason: BrowserServiceWorkerBrokerSupportReason = "supported";
  if (!isServiceWorkerLikeGlobal(globalObject)) {
    reason = "service_worker_api_missing";
  } else if (
    expectedRegistrationScope !== null &&
    registrationScope !== expectedRegistrationScope
  ) {
    reason = "service_worker_registration_scope_mismatch";
  } else if (options.requireController && !controllerPresent) {
    reason = "service_worker_controller_missing_when_required";
  } else if (expectedAppNamespace !== null && appNamespace !== expectedAppNamespace) {
    reason = "app_namespace_mismatch";
  } else if (expectedAppVersionMajor !== null && appVersionMajor !== expectedAppVersionMajor) {
    reason = "app_version_major_mismatch";
  } else if (
    expectedBrokerProtocolVersion !== null &&
    brokerProtocolVersion !== expectedBrokerProtocolVersion
  ) {
    reason = "broker_protocol_version_mismatch";
  } else if (
    runProfile !== "ephemeral" &&
    ((backend === "indexeddb" && browserIndexedDbFactory(globalObject) === null) ||
      (backend === "localstorage" && browserLocalStorage(globalObject) === null))
  ) {
    reason = "durable_store_unavailable_for_restartable_profile";
  }

  const directExecutionReasonCode = browserExecutionReasonCodeFromRuntimeSupport(
    runtimeSupport.reason,
  );
  const guidance = browserServiceWorkerBrokerGuidance(reason);
  const message =
    reason === "supported"
      ? "@asupersync/browser service-worker broker prerequisites are available; direct BrowserRuntime creation remains fail-closed and all work must hand off explicitly."
      : `@asupersync/browser service-worker broker prerequisites are not satisfied: ${reason}.`;

  return {
    supported: reason === "supported",
    contractId: BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID,
    requestedLane: BROWSER_SERVICE_WORKER_BROKER_LANE,
    fallbackTarget,
    fallbackLaneId,
    downgradeOrder: fallbackTargets,
    backend,
    hostRole,
    runtimeContext: runtimeSupport.runtimeContext,
    reason,
    message,
    guidance,
    origin,
    registrationScope,
    controllerPresent,
    appNamespace,
    appVersionMajor,
    brokerProtocolVersion,
    runProfile,
    directRuntimeReason: runtimeSupport.reason,
    directExecutionReasonCode,
    runtimeSupport,
    capabilities: runtimeSupport.capabilities,
  };
}

export function createBrowserServiceWorkerBrokerUnsupportedError(
  diagnostics: BrowserServiceWorkerBrokerSupportDiagnostics,
): Error & {
  code: typeof BROWSER_SERVICE_WORKER_BROKER_UNSUPPORTED_CODE;
  diagnostics: BrowserServiceWorkerBrokerSupportDiagnostics;
} {
  const error = new Error(
    `${BROWSER_SERVICE_WORKER_BROKER_UNSUPPORTED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_SERVICE_WORKER_BROKER_UNSUPPORTED_CODE;
    diagnostics: BrowserServiceWorkerBrokerSupportDiagnostics;
  };
  error.code = BROWSER_SERVICE_WORKER_BROKER_UNSUPPORTED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function assertBrowserServiceWorkerBrokerSupport(
  diagnostics: BrowserServiceWorkerBrokerSupportDiagnostics = detectBrowserServiceWorkerBrokerSupport(),
): BrowserServiceWorkerBrokerSupportDiagnostics {
  if (!diagnostics.supported) {
    throw createBrowserServiceWorkerBrokerUnsupportedError(diagnostics);
  }
  return diagnostics;
}

function browserServiceWorkerBrokerOperationGuidance(
  reason: BrowserServiceWorkerBrokerFailureReason,
): string[] {
  if (reason === "pending_capacity_exhausted") {
    return ["Complete pending work before retrying admission, or explicitly increase maxPendingWork on the registration."];
  }
  if (reason === "storage_failed") {
    return [
      "Inspect the underlying IndexedDB or localStorage error and retry only after the durable substrate is healthy.",
      "Do not claim restartable broker progress until the durable handoff write succeeds.",
    ];
  }
  if (reason === "serialization_failed") {
    return [
      "Persist only JSON-serializable broker metadata and explicit string identifiers.",
      "Keep durable broker descriptors small, mechanical, and replay-friendly.",
    ];
  }
  return browserServiceWorkerBrokerGuidance(reason);
}

export function createBrowserServiceWorkerBrokerOperationError(
  diagnostics: BrowserServiceWorkerBrokerOperationDiagnostics,
): Error & {
  code: typeof BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED_CODE;
  diagnostics: BrowserServiceWorkerBrokerOperationDiagnostics;
} {
  const error = new Error(
    `${BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED_CODE;
    diagnostics: BrowserServiceWorkerBrokerOperationDiagnostics;
  };
  error.code = BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

function browserSharedWorkerCoordinatorFallbackTargets(
  hostRole: BrowserExecutionHostRole,
  allowDedicatedWorkerFallback: boolean | undefined,
  allowBrowserMainThreadFallback: boolean | undefined,
): BrowserSharedWorkerCoordinatorFallbackTarget[] {
  const targets: BrowserSharedWorkerCoordinatorFallbackTarget[] = [];
  if (hostRole === "dedicated_worker") {
    targets.push(BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE);
  }
  if (hostRole === "browser_main_thread") {
    targets.push(BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE);
  }
  if (allowDedicatedWorkerFallback !== false) {
    targets.push(BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE);
  }
  if (allowBrowserMainThreadFallback !== false) {
    targets.push(BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE);
  }
  targets.push(BROWSER_BRIDGE_ONLY_FALLBACK_TARGET);
  return Array.from(new Set(targets));
}

function browserSharedWorkerCoordinatorFallbackLaneId(
  target: BrowserSharedWorkerCoordinatorFallbackTarget,
): BrowserExecutionLane | null {
  return target === BROWSER_BRIDGE_ONLY_FALLBACK_TARGET ? null : target;
}

function normalizeBrowserSharedWorkerCoordinatorString(value: string, label: string): string {
  const normalized = value.trim();
  if (!normalized) {
    throw new TypeError(`${label} must not be empty`);
  }
  return normalized;
}

function normalizeOptionalBrowserSharedWorkerCoordinatorString(
  value: string | null | undefined,
): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  const normalized = value.trim();
  return normalized.length === 0 ? null : normalized;
}

function normalizeOptionalBrowserSharedWorkerCoordinatorVersion(
  value: number | null | undefined,
): number | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (!Number.isFinite(value)) {
    throw new TypeError("shared-worker coordinator version fields must be finite numbers");
  }
  return Math.max(0, Math.trunc(value));
}

function normalizeBrowserSharedWorkerCoordinatorFeatures(
  values: string[] | null | undefined,
): string[] {
  if (!Array.isArray(values)) {
    return [];
  }
  return Array.from(
    new Set(values.map((value) => value.trim()).filter((value) => value.length > 0)),
  ).sort();
}

function normalizeBrowserSharedWorkerCoordinatorLifecycleState(
  value: string,
): BrowserSharedWorkerCoordinatorLifecycleState {
  switch (value) {
    case "bootstrapping":
    case "joining":
    case "active":
    case "draining":
    case "quiescent":
    case "terminated":
      return value;
    default:
      throw new TypeError("shared-worker coordinator lifecycle_state is invalid");
  }
}

function browserSharedWorkerConstructor(
  globalObject: Record<string, unknown> | undefined,
): BrowserSharedWorkerConstructorLike | null {
  if (typeof globalObject?.SharedWorker !== "function") {
    return null;
  }
  return globalObject.SharedWorker as BrowserSharedWorkerConstructorLike;
}

function browserSharedWorkerCoordinatorOrigin(
  globalObject: Record<string, unknown> | undefined,
): string | null {
  return browserServiceWorkerBrokerOrigin(globalObject);
}

function browserSharedWorkerCoordinatorResolvedScriptUrl(
  scriptUrl: string | URL | null | undefined,
  globalObject: Record<string, unknown> | undefined,
): string | null {
  if (scriptUrl === null || scriptUrl === undefined) {
    return null;
  }
  const raw = scriptUrl instanceof URL ? scriptUrl.toString() : scriptUrl.trim();
  if (!raw) {
    return null;
  }
  const hrefCandidate = (
    globalObject as
      | {
          location?: {
            href?: unknown;
          };
        }
      | undefined
  )?.location?.href;
  try {
    if (typeof hrefCandidate === "string" && hrefCandidate.length > 0) {
      return new URL(raw, hrefCandidate).toString();
    }
    return new URL(raw).toString();
  } catch {
    return null;
  }
}

function browserSharedWorkerCoordinatorScriptOrigin(scriptUrl: string | null): string | null {
  if (scriptUrl === null) {
    return null;
  }
  try {
    return new URL(scriptUrl).origin;
  } catch {
    return null;
  }
}

function browserSharedWorkerCoordinatorGuidance(
  reason: BrowserSharedWorkerCoordinatorSupportReason,
  fallbackTarget: BrowserSharedWorkerCoordinatorFallbackTarget,
): string[] {
  switch (reason) {
    case "shared_worker_api_missing":
      return [
        "Call the bounded SharedWorker coordinator helper only from a browser main-thread or dedicated-worker host that exposes globalThis.SharedWorker.",
        "Fall back to the current truthful direct-runtime lane when the coordinator surface is unavailable.",
      ];
    case "origin_not_same_origin_or_opaque":
      return [
        "Keep the SharedWorker script same-origin with the calling page or worker and avoid opaque origins.",
        "Downgrade immediately instead of guessing across cross-origin or opaque-origin boundaries.",
      ];
    case "app_namespace_mismatch":
      return [
        "Keep the coordinator admission tuple scoped to one app_namespace and fail closed on drift.",
        "Start a fresh coordinator or downgrade instead of mixing tenants under one worker name.",
      ];
    case "app_version_major_mismatch":
      return [
        "Treat app_version_major drift as a restart boundary and attach a new coordinator explicitly.",
        "Do not guess forward across major-version changes when joining a shared coordinator.",
      ];
    case "coordinator_protocol_version_mismatch":
      return [
        "Keep the coordinator_protocol_version exact on both sides of the handshake.",
        "Downgrade instead of attaching to a coordinator that reports a different protocol contract.",
      ];
    case "durable_store_unavailable_for_recovery_required_profile":
      return [
        "Use IndexedDB-backed or localStorage-backed durability before claiming recovery-required SharedWorker reuse.",
        "Switch to the ephemeral profile or downgrade immediately when no durable substrate is available.",
      ];
    case "registration_schema_mismatch":
      return [
        "Send a complete admission tuple plus client registration record before treating a SharedWorker attach as admitted.",
        "Fail closed when required handshake fields or features drift.",
      ];
    case "coordinator_bootstrap_failure":
      return [
        "Provide a same-origin SharedWorker script URL or a custom workerFactory before attempting attach.",
        "Treat coordinator creation failure as a downgrade trigger, not as partial success.",
      ];
    case "coordinator_crash_or_browser_reclaim":
      return [
        "Downgrade immediately when the SharedWorker crashes or the browser reclaims it.",
        "Re-establish any capability-bearing handles explicitly after coordinator loss.",
      ];
    case "operator_policy_disabled_shared_worker_lane":
      return [
        "Leave the SharedWorker lane opt-in and policy-controlled rather than silently widening Browser Edition behavior.",
        "Keep runtime creation on the fallback lane while this policy flag is disabled.",
      ];
    case "lane_health_demoted":
      return [
        "Honor the current lane-health demotion and stay on the truthful fallback lane until it is reset.",
        "Do not keep attempting SharedWorker attach while the fallback lane is already in a fail-closed state.",
      ];
    default:
      return [
        `Use ${fallbackTarget} as the next truthful downgrade target when SharedWorker attach is denied or lost.`,
        "Keep direct BrowserRuntime creation fail-closed inside the shared-worker host itself.",
      ];
  }
}

export function detectBrowserSharedWorkerCoordinatorSupport(
  options: BrowserSharedWorkerCoordinatorSupportOptions = {},
): BrowserSharedWorkerCoordinatorSupportDiagnostics {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const runtimeSupport = detectBrowserRuntimeSupport(globalObject);
  const hostRole = browserExecutionHostRole(globalObject, runtimeSupport.capabilities);
  const fallbackTargets = browserSharedWorkerCoordinatorFallbackTargets(
    hostRole,
    options.allowDedicatedWorkerFallback,
    options.allowBrowserMainThreadFallback,
  );
  const fallbackTarget = fallbackTargets[0];
  const fallbackLaneId = browserSharedWorkerCoordinatorFallbackLaneId(fallbackTarget);
  const origin = normalizeOptionalBrowserSharedWorkerCoordinatorString(
    options.origin ?? browserSharedWorkerCoordinatorOrigin(globalObject),
  );
  const appNamespace = normalizeOptionalBrowserSharedWorkerCoordinatorString(options.appNamespace);
  const appVersionMajor = normalizeOptionalBrowserSharedWorkerCoordinatorVersion(
    options.appVersionMajor,
  );
  const coordinatorProtocolVersion = normalizeOptionalBrowserSharedWorkerCoordinatorVersion(
    options.coordinatorProtocolVersion,
  );
  const runProfile =
    normalizeOptionalBrowserSharedWorkerCoordinatorString(options.runProfile) ?? "ephemeral";
  const backend = options.backend ?? "indexeddb";
  const workerName = normalizeOptionalBrowserSharedWorkerCoordinatorString(options.workerName);
  const scriptUrl = browserSharedWorkerCoordinatorResolvedScriptUrl(
    options.scriptUrl,
    globalObject,
  );
  const scriptOrigin = browserSharedWorkerCoordinatorScriptOrigin(scriptUrl);
  const sharedWorkerCtor = options.workerFactory
    ? null
    : browserSharedWorkerConstructor(globalObject);

  let reason: BrowserSharedWorkerCoordinatorSupportReason = "supported";
  if (options.operatorEnabled === false) {
    reason = "operator_policy_disabled_shared_worker_lane";
  } else if (hostRole !== "browser_main_thread" && hostRole !== "dedicated_worker") {
    reason = "shared_worker_api_missing";
  } else if (!options.workerFactory && sharedWorkerCtor === null) {
    reason = "shared_worker_api_missing";
  } else if (!options.workerFactory && scriptUrl === null) {
    reason = "coordinator_bootstrap_failure";
  } else if (origin === null || origin === "null") {
    reason = "origin_not_same_origin_or_opaque";
  } else if (scriptOrigin !== null && scriptOrigin !== origin) {
    reason = "origin_not_same_origin_or_opaque";
  } else if (
    appNamespace === null ||
    appVersionMajor === null ||
    coordinatorProtocolVersion === null
  ) {
    reason = "registration_schema_mismatch";
  } else if (
    runProfile !== "ephemeral" &&
    ((backend === "indexeddb" && browserIndexedDbFactory(globalObject) === null) ||
      (backend === "localstorage" && browserLocalStorage(globalObject) === null))
  ) {
    reason = "durable_store_unavailable_for_recovery_required_profile";
  }

  const guidance = browserSharedWorkerCoordinatorGuidance(reason, fallbackTarget);
  const directRuntimeReason: BrowserRuntimeSupportReason = "shared_worker_not_yet_shipped";
  const directExecutionReasonCode =
    browserExecutionReasonCodeFromRuntimeSupport(directRuntimeReason);
  const message =
    reason === "supported"
      ? "@asupersync/browser shared-worker coordinator prerequisites are available; direct BrowserRuntime creation remains fail-closed inside the shared-worker host and attach must downgrade explicitly on denial or loss."
      : `@asupersync/browser shared-worker coordinator prerequisites are not satisfied: ${reason}.`;

  return {
    supported: reason === "supported",
    contractId: BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID,
    requestedLane: BROWSER_SHARED_WORKER_COORDINATOR_LANE,
    fallbackTarget,
    fallbackLaneId,
    downgradeOrder: fallbackTargets,
    backend,
    hostRole,
    runtimeContext: runtimeSupport.runtimeContext,
    reason,
    message,
    guidance,
    origin,
    appNamespace,
    appVersionMajor,
    coordinatorProtocolVersion,
    runProfile,
    scriptUrl,
    workerName,
    directRuntimeReason,
    directExecutionReasonCode,
    runtimeSupport,
    capabilities: runtimeSupport.capabilities,
  };
}

export function createBrowserSharedWorkerCoordinatorUnsupportedError(
  diagnostics: BrowserSharedWorkerCoordinatorSupportDiagnostics,
): Error & {
  code: typeof BROWSER_SHARED_WORKER_COORDINATOR_UNSUPPORTED_CODE;
  diagnostics: BrowserSharedWorkerCoordinatorSupportDiagnostics;
} {
  const error = new Error(
    `${BROWSER_SHARED_WORKER_COORDINATOR_UNSUPPORTED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_SHARED_WORKER_COORDINATOR_UNSUPPORTED_CODE;
    diagnostics: BrowserSharedWorkerCoordinatorSupportDiagnostics;
  };
  error.code = BROWSER_SHARED_WORKER_COORDINATOR_UNSUPPORTED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function assertBrowserSharedWorkerCoordinatorSupport(
  diagnostics: BrowserSharedWorkerCoordinatorSupportDiagnostics = detectBrowserSharedWorkerCoordinatorSupport(),
): BrowserSharedWorkerCoordinatorSupportDiagnostics {
  if (!diagnostics.supported) {
    throw createBrowserSharedWorkerCoordinatorUnsupportedError(diagnostics);
  }
  return diagnostics;
}

function browserStorageFailureReason(message: string): BrowserStorageOperationFailureReason {
  const normalized = message.toLowerCase();
  if (normalized.includes("blocked")) {
    return "blocked_upgrade";
  }
  if (normalized.includes("quota")) {
    return "quota_exceeded";
  }
  if (
    normalized.includes("securityerror") ||
    normalized.includes("denied") ||
    normalized.includes("notallowed")
  ) {
    return "access_denied";
  }
  if (normalized.includes("aborted")) {
    return "transaction_aborted";
  }
  if (normalized.includes("transaction")) {
    return "transaction_failed";
  }
  return "request_failed";
}

function browserStorageFailureGuidance(
  backend: BrowserStorageBackend,
  reason: BrowserStorageOperationFailureReason,
): string[] {
  switch (reason) {
    case "blocked_upgrade":
      return [
        `Close other tabs or workers that still hold the ${browserStorageLabel(backend)} database open.`,
        "Retry after the upgrade lock is released.",
      ];
    case "quota_exceeded":
      return [
        "Free site storage space or reduce the payload size before retrying.",
        `Consider clearing older ${browserStorageLabel(backend)} entries for this origin.`,
      ];
    case "access_denied":
      return [
        "Check browser privacy mode and site-storage permissions before retrying.",
        "Retry in a standard browser profile if the current mode denies durable storage.",
      ];
    case "transaction_aborted":
    case "transaction_failed":
      return [
        `Retry the ${browserStorageLabel(backend)} operation after the current transaction settles.`,
        "Inspect the operation diagnostics message for the browser-reported failure.",
      ];
    default:
      return [
        "Inspect the storage diagnostics message for the browser-reported failure.",
        "Retry in a supported browser main-thread or dedicated-worker environment.",
      ];
  }
}

function createBrowserStorageOperationDiagnostics(
  backend: BrowserStorageBackend,
  operation: BrowserStorageOperation,
  namespace: string,
  key: string | undefined,
  message: string,
  globalObject: Record<string, unknown> | undefined,
): BrowserStorageOperationDiagnostics {
  const support = detectBrowserStorageSupport(backend, globalObject);
  const reason = browserStorageFailureReason(message);
  return {
    backend,
    operation,
    namespace,
    key,
    reason,
    message,
    guidance: browserStorageFailureGuidance(backend, reason),
    runtimeContext: support.runtimeContext,
    capabilities: support.capabilities,
  };
}

export function createBrowserStorageOperationError(
  diagnostics: BrowserStorageOperationDiagnostics,
): Error & {
  code: typeof BROWSER_STORAGE_OPERATION_FAILED_CODE;
  diagnostics: BrowserStorageOperationDiagnostics;
} {
  const error = new Error(
    `${BROWSER_STORAGE_OPERATION_FAILED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_STORAGE_OPERATION_FAILED_CODE;
    diagnostics: BrowserStorageOperationDiagnostics;
  };
  error.code = BROWSER_STORAGE_OPERATION_FAILED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

async function awaitIndexedDbRequest(request: IDBRequest): Promise<unknown> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed"));
  });
}

async function awaitIndexedDbTransaction(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(new Error("IndexedDB transaction failed"));
    transaction.onabort = () => reject(new Error("IndexedDB transaction aborted"));
  });
}

async function openIndexedDbDatabase(
  globalObject: Record<string, unknown> | undefined,
  dbName: string,
  storeName: string,
  version: number,
  onBlocked?: (progress: BrowserIndexedDbBlockedProgress) => void,
): Promise<IDBDatabase> {
  const factory = browserIndexedDbFactory(globalObject);
  if (!factory) {
    throw createBrowserStorageUnsupportedError(
      detectBrowserStorageSupport("indexeddb", globalObject),
    );
  }

  return new Promise((resolve, reject) => {
    const request = factory.open(dbName, version);

    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(storeName)) {
        database.createObjectStore(storeName);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB open failed"));
    request.onblocked = () => {
      // `blocked` is a progress event: the request remains queued and will
      // upgrade/error/succeed after older connections close.
      if (onBlocked) {
        try {
          onBlocked({
            backend: "indexeddb",
            dbName,
            reason: "blocked_upgrade",
            storeName,
            version,
          });
        } catch {
          // Diagnostic observers must not turn nonterminal progress into an
          // operation failure or detach the terminal request handlers.
        }
      }
    };
  });
}

function openIndexedDbStore(
  database: IDBDatabase,
  storeName: string,
  mode: IDBTransactionMode,
): { transaction: IDBTransaction; store: IDBObjectStore } {
  const transaction = database.transaction(storeName, mode);
  return {
    transaction,
    store: transaction.objectStore(storeName),
  };
}

function mapOutcome<T, U>(outcome: BrowserOutcome<T>, map: (value: T) => U): BrowserOutcome<U> {
  if (outcome.outcome === "ok") {
    return OutcomeFactory.ok(map(outcome.value));
  }
  return outcome as BrowserOutcome<U>;
}

function requireHandleKind<K extends HandleKind>(
  handle: HandleRef,
  expectedKind: K,
): asserts handle is HandleRef & { kind: K } {
  if (handle.kind !== expectedKind) {
    throw new TypeError(`Expected ${expectedKind} handle; received ${handle.kind}`);
  }
}

function asCoreRegionHandle(handle: RegionHandle | CoreRegionHandle | HandleRef): CoreRegionHandle {
  if (handle instanceof RegionHandle) {
    return handle.core;
  }
  if (handle instanceof CoreRegionHandle) {
    return handle;
  }
  requireHandleKind(handle, "region");
  return new CoreRegionHandle(handle);
}

function snapshotRuntimeHandle(handle: CoreRuntimeHandle): CoreRuntimeHandle {
  const raw = handle.toJSON();
  return new CoreRuntimeHandle({ kind: raw.kind, slot: raw.slot,
    generation: raw.generation, owner_token: raw.owner_token } as import("@asupersync/browser-core").RuntimeHandleRef);
}

function snapshotRegionHandle(handle: CoreRegionHandle): CoreRegionHandle {
  const raw = handle.toJSON();
  return new CoreRegionHandle({ kind: raw.kind, slot: raw.slot,
    generation: raw.generation, owner_token: raw.owner_token } as import("@asupersync/browser-core").RegionHandleRef);
}

function snapshotTaskHandle(handle: CoreTaskHandle): CoreTaskHandle {
  const raw = handle.toJSON();
  return new CoreTaskHandle({ kind: raw.kind, slot: raw.slot,
    generation: raw.generation, owner_token: raw.owner_token } as import("@asupersync/browser-core").TaskHandleRef);
}

function snapshotOwnerCloseVersion(version: AbiVersion | null): AbiVersion | null {
  if (version === null) return null;
  const snapshot = { major: version.major, minor: version.minor };
  if (!Number.isInteger(snapshot.major) || snapshot.major < 0 || snapshot.major > 65_535
      || !Number.isInteger(snapshot.minor) || snapshot.minor < 0 || snapshot.minor > 65_535) {
    throw new TypeError("closeAsync ABI version fields must be unsigned 16-bit integers");
  }
  return Object.freeze(snapshot);
}

function ownerCloseFailure(operation: string, error: unknown): BrowserOutcome<never> {
  let detail: string;
  try { detail = String(errorMessage(error)); }
  catch { detail = "unprintable host error"; }
  return OutcomeFactory.err("internal_failure", "unknown", `${operation} failed: ${detail}`);
}

function asCoreTaskHandle(handle: TaskHandle | CoreTaskHandle | HandleRef): CoreTaskHandle {
  if (handle instanceof TaskHandle) {
    return handle.core;
  }
  if (handle instanceof CoreTaskHandle) {
    return handle;
  }
  requireHandleKind(handle, "task");
  return new CoreTaskHandle(handle);
}

function asCoreFetchHandle(handle: FetchHandle | CoreFetchHandle | HandleRef): CoreFetchHandle {
  if (handle instanceof FetchHandle) {
    return handle.core;
  }
  if (handle instanceof CoreFetchHandle) {
    return handle;
  }
  requireHandleKind(handle, "fetch_request");
  return new CoreFetchHandle(handle);
}

/** Validate and snapshot the grant before runtime admission, like the fetch and WebSocket grants. */
function prepareBrowserWebTransportAuthority(
  authority: BrowserWebTransportAuthority = {},
): Readonly<Required<BrowserWebTransportAuthority>> {
  if (!authority || typeof authority !== "object" || Array.isArray(authority)) {
    throw new TypeError("webTransportAuthority must be an object");
  }
  const origins = authority.allowedOrigins ?? [];
  if (!Array.isArray(origins) || origins.length > 64) {
    throw new TypeError("webTransportAuthority.allowedOrigins must be an array of at most 64 origins");
  }
  const allowedOrigins = Array.from(origins as readonly string[], origin => {
    const url = new URL(normalizeBrowserWebTransportUrl(origin));
    if (url.pathname !== "/" || url.search || url.hash || url.username || url.password
        || url.hostname.includes("*")) {
      throw new TypeError("WebTransport authority requires exact https:// origins");
    }
    return url.origin;
  });
  return Object.freeze({ allowedOrigins: Object.freeze(allowedOrigins) });
}

function normalizeBrowserWebTransportUrl(url: string): string {
  const trimmed = url.trim();
  if (!trimmed) {
    throw new TypeError("WebTransport requires a non-empty absolute https:// URL.");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (error) {
    throw new TypeError(`WebTransport requires an absolute https:// URL: ${errorMessage(error)}`);
  }

  if (parsed.protocol !== "https:") {
    throw new TypeError(`WebTransport requires an https:// URL; received ${parsed.href}`);
  }

  return parsed.href;
}

function prepareWebTransportPayload(value: BrowserWebTransportPayload): {
  byteLength: number;
  copy(): Uint8Array;
} {
  const checkLength = (length: number): void => {
    if (!Number.isSafeInteger(length) || length < 0
      || length > WEBTRANSPORT_DATAGRAM_LIMITS.maxDatagramBytes) {
      throw new RangeError("WebTransport datagram byte limit is 65,536 bytes.");
    }
  };
  let view: Uint8Array;
  if (ArrayBuffer.isView(value)) {
    const length = value.byteLength;
    checkLength(length);
    view = new Uint8Array(value.buffer, value.byteOffset, length);
  } else if (value instanceof ArrayBuffer) {
    const length = value.byteLength;
    checkLength(length);
    view = new Uint8Array(value, 0, length);
  } else if (Array.isArray(value)) {
    const length = value.length;
    checkLength(length);
    return {
      byteLength: length,
      copy() {
        const bytes = new Uint8Array(length);
        // Capture length once and bypass arbitrary iterators. A getter may
        // reenter sendDatagram(), so the caller reserves before copying.
        for (let i = 0; i < length; i += 1) {
          const byte = value[i];
          if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
            throw new TypeError("WebTransport datagrams must contain integer bytes.");
          }
          bytes[i] = byte;
        }
        return bytes;
      },
    };
  } else {
    throw new TypeError(
      "WebTransport datagrams must be Uint8Array, ArrayBuffer, ArrayBufferView, or byte[].",
    );
  }
  return { byteLength: view.byteLength, copy: () => new Uint8Array(view) };
}

function browserWebTransportStateKey(handle: BrowserHandleLike): string {
  const raw = handle.toJSON();
  return `${raw.kind}:${raw.slot}:${raw.generation}:${raw.owner_token ?? "legacy"}`;
}

function recordRegionParent(parent: BrowserHandleLike, region: CoreRegionHandle): void {
  REGION_PARENTS.set(browserWebTransportStateKey(region), browserWebTransportStateKey(parent));
}

function collectOwnedRegionKeys(rootKey: string): Set<string> {
  const owned = new Set<string>([rootKey]);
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

function deleteOwnedRegionKeys(rootKey: string): Set<string> {
  const owned = collectOwnedRegionKeys(rootKey);
  for (const regionKey of owned) {
    REGION_PARENTS.delete(regionKey);
  }
  return owned;
}

function lookupWebTransportState(handle: CoreTaskHandle): BrowserWebTransportState | null {
  return INFLIGHT_WEBTRANSPORTS.get(browserWebTransportStateKey(handle)) ?? null;
}

function browserOwnerIsClosing(scopeKey: string): boolean {
  const visited = new Set<string>();
  let current: string | undefined = scopeKey;
  while (current !== undefined && !visited.has(current)) {
    if (FETCH_OWNER_CLOSES.has(current)) return true;
    visited.add(current);
    current = REGION_PARENTS.get(current);
  }
  return false;
}

function browserOwnerAncestry(scopeKey: string): Set<string> {
  const owners = new Set<string>();
  let current: string | undefined = scopeKey;
  while (current !== undefined && !owners.has(current)) {
    owners.add(current);
    current = REGION_PARENTS.get(current);
  }
  return owners;
}

function browserMessageScopeIsTracked(scopeKey: string): boolean {
  const visited = new Set<string>();
  let current: string | undefined = scopeKey;
  while (current !== undefined && !visited.has(current)) {
    if (current.startsWith("runtime:")) return true;
    visited.add(current);
    current = REGION_PARENTS.get(current);
  }
  return false;
}

interface BrowserOwnedMessageStream {
  readonly scopeKey: string;
  readonly task: CoreTaskHandle;
  readonly version: AbiVersion | null;
  readonly ready: Promise<void>;
  receiver: BrowserMessageStreamReceiver | null;
  terminal: BrowserOutcome<WasmValue> | null;
  receipt: BrowserOutcome<void> | null;
  cancelKind: string;
  cancelAdmitted: boolean;
  cleanupComplete: boolean;
  publishing: boolean;
  released: boolean;
}

const OWNED_BROWSER_MESSAGE_STREAMS = new Map<string, BrowserOwnedMessageStream>();
class BrowserMessageOwnerClosingError extends Error {}

function messageReceiveAdmissionFailure(error: unknown): BrowserOutcome<never> {
  try {
    if (error instanceof BrowserMessageOwnerClosingError) {
      return OutcomeFactory.err("compatibility_rejected", "transient", "Message receiver owner is closing.");
    }
    if (error && typeof error === "object"
      && "code" in error && error.code === BROWSER_MESSAGE_STREAM_ERROR_CODE
      && "reason" in error && error.reason === "aborted") {
      return webTransportCancellationOutcome("message_receive_cancel", "Message receive was cancelled before admission.");
    }
  } catch {
    // Host getters may throw arbitrary proxies or objects whose error fields
    // also throw. Classification must never strand an already-admitted task.
  }
  return OutcomeFactory.err("compatibility_rejected", "permanent", "Message receive admission requires an open, exclusive SDK endpoint, valid options, and a tracked SDK region.");
}

function messageReceiveTerminal(
  failure: BrowserMessageStreamError | null,
  kind: string,
): BrowserOutcome<WasmValue> {
  const terminal = failure === null ? OutcomeFactory.ok(undefined)
    : failure.reason === "aborted"
      ? webTransportCancellationOutcome(kind, "Owned message receive was cancelled.")
      : OutcomeFactory.err("internal_failure", "permanent", `Owned message receive failed: ${failure.reason}.`);
  // The public Error object can be changed by consumers after rejection.
  // Retries publish this independently copied, immutable domain terminal.
  return snapshotWebTransportTerminal(terminal);
}

function publishOwnedBrowserMessageStream(state: BrowserOwnedMessageStream): BrowserOutcome<void> {
  if (state.released) return OutcomeFactory.ok(undefined);
  if (state.publishing) return OutcomeFactory.err("compatibility_rejected", "transient", "Message receiver terminal publication is already in progress.");
  if (!state.cleanupComplete || state.terminal === null) {
    state.receipt = OutcomeFactory.err("internal_failure", "transient", "Message receiver cleanup has not completed; retry owner closeAsync after the host can release its hooks.");
    return state.receipt;
  }
  state.publishing = true;
  try {
    const terminal = state.terminal;
    if (terminal.outcome === "cancelled" && !state.cancelAdmitted) {
      const cancelled = taskCancel({
        task: state.task, kind: terminal.cancellation.kind,
        message: terminal.cancellation.message ?? undefined,
      }, state.version);
      if (cancelled.outcome !== "ok") {
        state.receipt = snapshotWebTransportTerminal(cancelled) as BrowserOutcome<void>;
        return state.receipt;
      }
      // The ABI refuses a second cancellation after Active -> Cancelling.
      // Publication retries must only repeat the original taskJoin.
      state.cancelAdmitted = true;
    }
    const receipt = snapshotWebTransportTerminal(taskJoin(state.task, terminal, state.version), true);
    if (sameWebTransportTerminal(terminal, receipt)) {
      state.released = true;
      OWNED_BROWSER_MESSAGE_STREAMS.delete(browserWebTransportStateKey(state.task));
      state.receipt = OutcomeFactory.ok(undefined);
    } else {
      state.receipt = receipt.outcome === "ok"
        ? OutcomeFactory.err("internal_failure", "transient", "Message receiver terminal publication returned an inconsistent success.")
        : receipt as BrowserOutcome<void>;
    }
  } catch {
    state.receipt = OutcomeFactory.err("internal_failure", "transient", "Message receiver terminal publication failed; retry owner closeAsync.");
  } finally {
    state.publishing = false;
  }
  return state.receipt;
}

function finishOwnedBrowserMessageStream(
  state: BrowserOwnedMessageStream,
  failure: BrowserMessageStreamError | null,
  cleanupComplete: boolean,
): BrowserMessageStreamError | null {
  state.terminal ??= messageReceiveTerminal(failure, state.cancelKind);
  state.cleanupComplete = cleanupComplete;
  const receipt = publishOwnedBrowserMessageStream(state);
  return receipt.outcome === "ok" ? null : browserMessageStreamError(
    cleanupComplete ? "terminal_publication_failed" : "cleanup_failed",
    cleanupComplete
      ? "Could not publish the owned message receiver terminal outcome; retry owner closeAsync."
      : "Message receiver cleanup is incomplete; retry owner closeAsync after the host can release its hooks.",
  );
}

function startOwnedBrowserMessageStream(
  scope: CoreRegionHandle,
  source: BrowserMessagePort | BrowserBroadcastChannel,
  options: BrowserMessageStreamOptions,
  consumerVersion: AbiVersion | null,
): BrowserOutcome<BrowserMessageStream> {
  let ownedScope: CoreRegionHandle;
  let version: AbiVersion | null;
  let prepared: PreparedBrowserMessageStreamOptions;
  let factory: BrowserMessageStreamFactory;
  let scopeKey: string;
  let admittedState: BrowserOwnedMessageStream | null = null;
  const assertAdmission = (): void => {
    const aborted = prepared.signal?.aborted;
    if (browserOwnerIsClosing(scopeKey) || !browserMessageScopeIsTracked(scopeKey) || admittedState?.released) {
      throw new BrowserMessageOwnerClosingError("Message receiver owner is closing.");
    }
    if (aborted) {
      throw browserMessageStreamError("aborted", "Message receive was cancelled before admission.");
    }
  };
  try {
    ownedScope = snapshotRegionHandle(scope);
    version = snapshotOwnerCloseVersion(consumerVersion);
    scopeKey = browserWebTransportStateKey(ownedScope);
    if (!browserMessageScopeIsTracked(scopeKey)) throw new TypeError("Untracked message receiver region.");
    prepared = prepareBrowserMessageStreamOptions(options);
    const candidate = BROWSER_MESSAGE_STREAM_FACTORIES.get(source);
    if (!candidate) throw new TypeError("Expected an SDK messaging endpoint.");
    factory = candidate;
    factory.validate();
    assertAdmission();
  } catch (error) { return messageReceiveAdmissionFailure(error); }

  const spawned = taskSpawn({ scope: ownedScope, label: "browser-message-receive", cancel_kind: "message_receive_cancel" }, version);
  if (spawned.outcome !== "ok") return spawned;
  let ready!: () => void;
  const state: BrowserOwnedMessageStream = {
    scopeKey, task: snapshotTaskHandle(spawned.value), version,
    ready: new Promise<void>((resolve) => { ready = resolve; }),
    receiver: null, terminal: null, receipt: null, cancelKind: "message_receive_cancel",
    cancelAdmitted: false, cleanupComplete: false, publishing: false, released: false,
  };
  admittedState = state;
  OWNED_BROWSER_MESSAGE_STREAMS.set(browserWebTransportStateKey(state.task), state);
  try {
    assertAdmission();
    state.receiver = factory.start(prepared,
      (failure, cleanupComplete) => finishOwnedBrowserMessageStream(state, failure, cleanupComplete),
      assertAdmission);
    if (state.released) state.receiver.fail("aborted", "Message receiver owner was closed during activation.");
    return OutcomeFactory.ok(state.receiver);
  } catch (error) {
    // No receiver was activated when preflight loses an admission race. The
    // borrowed source remains usable, but the already-admitted task must retire.
    const failure = messageReceiveAdmissionFailure(error);
    state.terminal = snapshotWebTransportTerminal(failure);
    state.cleanupComplete = true;
    const receipt = publishOwnedBrowserMessageStream(state);
    return receipt.outcome === "ok" ? failure : receipt as BrowserOutcome<BrowserMessageStream>;
  } finally {
    ready();
  }
}

async function drainOwnedBrowserMessageStreams(ownerKeys: Set<string>, kind: string): Promise<BrowserOutcome<void>> {
  const pending = [...OWNED_BROWSER_MESSAGE_STREAMS.values()].filter((state) => ownerKeys.has(state.scopeKey));
  const receipts = await Promise.all(pending.map(async (state): Promise<BrowserOutcome<void>> => {
    // Host callbacks can begin owner close before factory.start has returned.
    await state.ready;
    if (state.released) return OutcomeFactory.ok(undefined);
    const first = state.terminal === null;
    if (first) {
      state.cancelKind = kind;
      state.receiver?.fail("aborted", "Message receiver owner is closing.");
    }
    await state.receiver?.closed.catch(() => {});
    if (state.released) return OutcomeFactory.ok(undefined);
    // A refusal belongs to this close attempt. Retry it on the next explicit
    // closeAsync call rather than hiding it with an immediate duplicate join.
    if (first && state.receipt !== null) return state.receipt;
    if (!state.cleanupComplete) {
      const cleanupFailure = state.receiver?.retryCleanup();
      if (cleanupFailure) return OutcomeFactory.err("internal_failure", "transient", "Message receiver host cleanup still failed.");
      state.cleanupComplete = true;
    }
    return publishOwnedBrowserMessageStream(state);
  }));
  return receipts.find((receipt) => receipt.outcome !== "ok") ?? OutcomeFactory.ok(undefined);
}

function releaseOwnedBrowserMessageStreams(ownerKeys: Set<string>, kind: string): void {
  for (const [key, state] of OWNED_BROWSER_MESSAGE_STREAMS) {
    if (!ownerKeys.has(state.scopeKey)) continue;
    // Only called after the real ABI owner-close barrier has accepted release.
    state.released = true;
    OWNED_BROWSER_MESSAGE_STREAMS.delete(key);
    state.cancelKind = kind;
    state.receiver?.fail("aborted", "Message receiver owner was closed.");
  }
}

/** The grants of the runtime that owns this scope; null for an unknown or released scope. */
function lookupRuntimeNetworkGrants(scopeKey: string): RuntimeNetworkGrants | null {
  const visited = new Set<string>();
  let current: string | undefined = scopeKey;
  while (current !== undefined && !visited.has(current)) {
    visited.add(current);
    const grants = RUNTIME_NETWORK_GRANTS.get(current);
    if (grants) return grants;
    current = REGION_PARENTS.get(current);
  }
  return null;
}

const SDK_FETCHES = createBrowserFetchManager({
  globalObject: defaultGlobalObject,
  isClosing: browserOwnerIsClosing,
  lookup: scopeKey => lookupRuntimeNetworkGrants(scopeKey)?.fetch ?? null,
});

const SDK_WEBSOCKETS = createBrowserWebSocketManager({
  globalObject: defaultGlobalObject,
  isClosing: browserOwnerIsClosing,
  isTracked: browserMessageScopeIsTracked,
  lookup: scopeKey => lookupRuntimeNetworkGrants(scopeKey)?.webSocket ?? null,
});

// Both adapters retain exclusive reservations through failed publication even
// after the native reader/writer locks have been released.
const SDK_PIPE_ENDPOINTS = new WeakSet<object>();

const SDK_STREAM_PIPES = createBrowserStreamPipeManager({
  globalObject: defaultGlobalObject,
  isClosing: browserOwnerIsClosing,
  isTracked: browserMessageScopeIsTracked,
  endpoints: SDK_PIPE_ENDPOINTS,
});

const SDK_BYTE_PIPES = createBrowserBytePipeManager({
  globalObject: defaultGlobalObject,
  isClosing: browserOwnerIsClosing,
  isTracked: browserMessageScopeIsTracked,
  endpoints: SDK_PIPE_ENDPOINTS,
});

// Reliable streams share the existing SDK session and its task/region owner.
// This stable adapter is the shared manager's identity; it creates no transport
// or additional runtime task and never exposes the handle's authority token.
const SDK_WEBTRANSPORT_STREAMS = createReliableStreamManager({
  lookup: (session: unknown) =>
    lookupWebTransportState(session as CoreTaskHandle)?.streamSession ?? null,
  ok: OutcomeFactory.ok,
  fail: OutcomeFactory.err,
  cancelled: (reason: string, origin: string | null) =>
    webTransportCancellationOutcome("webtransport_stream_cancel", reason, "completed", origin),
});

function stopWebTransportStreams(
  state: BrowserWebTransportState,
  outcome: BrowserOutcome<WasmValue>,
): void {
  if (state.datagramTerminal === null) {
    state.datagramTerminal = outcome.outcome === "ok"
      ? webTransportCancellationOutcome("webtransport_close", "WebTransport session completed.")
      : collapseTaskOutcome(outcome);
    for (const wake of state.datagramWaiters) wake(state.datagramTerminal);
    state.datagramWaiters.clear();
  }
  state.streamSession.closed = true;
  // A completed owner cannot admit a new stream. Preserve error/cancellation
  // detail, while preventing an owner's unrelated success payload from being
  // mistaken for successful stream admission or a readable byte chunk.
  SDK_WEBTRANSPORT_STREAMS.closeSession(
    state.streamSession,
    outcome.outcome === "ok"
      ? webTransportCancellationOutcome("webtransport_close", "WebTransport session completed.")
      : outcome,
  );
}

function takeTerminalWebTransportOutcome(
  handle: BrowserHandleLike,
): BrowserOutcome<WasmValue> | null {
  const key = browserWebTransportStateKey(handle);
  const terminal = TERMINAL_WEBTRANSPORTS.get(key);
  if (!terminal) {
    return null;
  }
  TERMINAL_WEBTRANSPORTS.delete(key);
  return terminal.outcome;
}

function invalidHandleOutcome(message: string): BrowserOutcome<never> {
  return OutcomeFactory.err("invalid_handle", "permanent", message);
}

function webTransportFailureOutcome(
  message: string,
  recoverability: Recoverability = "transient",
): BrowserOutcome<never> {
  return OutcomeFactory.err("internal_failure", recoverability, message);
}

function webTransportCapabilityDenied(
  diagnostics: BrowserWebTransportSupportDiagnostics,
): BrowserOutcome<never> {
  return OutcomeFactory.err(
    "capability_denied",
    "permanent",
    `${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  );
}

function webTransportCancellationOutcome(
  kind: string,
  message?: string,
  phase: AbiCancellation["phase"] = "completed",
  originTask: string | null = null,
): BrowserOutcome<never> {
  return OutcomeFactory.cancelled({
    kind,
    phase,
    origin_region: "browser-sdk",
    origin_task: originTask,
    timestamp_nanos: 0,
    message: message ?? null,
    truncated: false,
  });
}

function collapseTaskOutcome(outcome: BrowserOutcome<WasmValue>): BrowserOutcome<void> {
  if (outcome.outcome === "ok") {
    return OutcomeFactory.ok(undefined);
  }
  return outcome as BrowserOutcome<void>;
}

function webTransportOperationTerminal(outcome: BrowserOutcome<unknown>): BrowserOutcome<never> {
  return outcome.outcome === "ok"
    ? webTransportCancellationOutcome("webtransport_close", "WebTransport session completed.")
    : outcome;
}

function currentWebTransportTerminal(state: BrowserWebTransportState): BrowserOutcome<never> | null {
  const outcome = state.termination?.receipt ?? state.datagramTerminal;
  return outcome === null ? null : webTransportOperationTerminal(outcome);
}

function sameWebTransportValue(expected: WasmValue, actual: WasmValue): boolean {
  if (expected === actual) return true;
  if ((typeof expected === "bigint" || typeof expected === "number" && Number.isSafeInteger(expected))
    && (typeof actual === "bigint" || typeof actual === "number" && Number.isSafeInteger(actual))) {
    return BigInt(expected) === BigInt(actual);
  }
  if (expected instanceof Uint8Array && actual instanceof Uint8Array) {
    if (expected.byteLength !== actual.byteLength) return false;
    for (let index = 0; index < expected.byteLength; index += 1) if (expected[index] !== actual[index]) return false;
    return true;
  }
  // The request owns a copied record; the receipt preserves core handle wrappers.
  if (expected && actual && typeof expected === "object" && typeof actual === "object"
    && !(expected instanceof Uint8Array) && !(actual instanceof Uint8Array)) {
    const left = expected instanceof BaseHandle ? expected.toJSON() : expected as HandleRef;
    const right = actual instanceof BaseHandle ? actual.toJSON() : actual as HandleRef;
    return left.kind === right.kind && left.slot === right.slot && left.generation === right.generation
      && (left.owner_token == null || right.owner_token == null
        ? left.owner_token === right.owner_token
        : BigInt(left.owner_token) === BigInt(right.owner_token));
  }
  return false;
}

function sameWebTransportTerminal(
  proposed: BrowserOutcome<WasmValue>, receipt: BrowserOutcome<WasmValue>,
): boolean {
  // Successful explicit TaskHandle.join values are revived by the core (bytes,
  // handles and safe bigint values need not retain JS identity or representation).
  if (proposed.outcome === "ok") return receipt.outcome === "ok" && sameWebTransportValue(proposed.value, receipt.value);
  if (proposed.outcome === "err") return receipt.outcome === "err"
    && proposed.failure.code === receipt.failure.code
    && proposed.failure.recoverability === receipt.failure.recoverability
    && proposed.failure.message === receipt.failure.message;
  if (proposed.outcome === "panicked") return receipt.outcome === "panicked" && proposed.message === receipt.message;
  if (receipt.outcome !== "cancelled") return false;
  const expected = proposed.cancellation, actual = receipt.cancellation;
  return expected.kind === actual.kind && expected.phase === actual.phase
    && expected.origin_region === actual.origin_region && expected.origin_task === actual.origin_task
    && BigInt(expected.timestamp_nanos) === BigInt(actual.timestamp_nanos)
    && expected.message === actual.message && expected.truncated === actual.truncated;
}

function snapshotWebTransportHandle(handle: HandleRef): WasmValue {
  // Read caller-owned properties once before selecting a concrete ABI handle kind.
  const { kind, slot, generation, owner_token } = handle;
  switch (kind) {
    case "runtime":
      return Object.freeze({ kind, slot, generation, owner_token });
    case "region":
      return Object.freeze({ kind, slot, generation, owner_token });
    case "task":
      return Object.freeze({ kind, slot, generation, owner_token });
    case "cancel_token":
      return Object.freeze({ kind, slot, generation, owner_token });
    case "fetch_request":
      return Object.freeze({ kind, slot, generation, owner_token });
    default:
      throw new TypeError("unsupported WebTransport terminal handle kind");
  }
}

function snapshotWebTransportTerminal(
  outcome: BrowserOutcome<WasmValue>,
  preserveCoreHandle = false,
): BrowserOutcome<WasmValue> {
  switch (outcome.outcome) {
    case "ok": {
      let value = outcome.value;
      if (ArrayBuffer.isView(value)) {
        const { buffer, byteOffset, byteLength } = browserStorageViewParts(value);
        value = new Uint8Array(new Uint8Array(buffer, byteOffset, byteLength));
      }
      else if (value && typeof value === "object" && !(preserveCoreHandle && value instanceof BaseHandle)) {
        const raw = value instanceof BaseHandle ? value.toJSON() : value;
        value = snapshotWebTransportHandle(raw);
      }
      return Object.freeze({ outcome: "ok", value });
    }
    case "err": return Object.freeze({ outcome: "err", failure: Object.freeze({ ...outcome.failure }) });
    case "cancelled": return Object.freeze({ outcome: "cancelled", cancellation: Object.freeze({ ...outcome.cancellation }) });
    case "panicked": return Object.freeze({ outcome: "panicked", message: outcome.message });
  }
}

function waitForWebTransportDatagramHost<T>(
  state: BrowserWebTransportState,
  operation: Promise<T>,
): Promise<{ value: T } | { terminal: BrowserOutcome<void> }> {
  if (state.datagramTerminal !== null) {
    // Even an already-closed owner must observe a host rejection.
    void Promise.resolve(operation).catch(() => undefined);
    return Promise.resolve({ terminal: state.datagramTerminal });
  }
  return new Promise((resolve, reject) => {
    const stopped = (terminal: BrowserOutcome<void>): void => {
      state.datagramWaiters.delete(stopped);
      resolve({ terminal });
    };
    state.datagramWaiters.add(stopped);
    // Remove each waiter when its operation settles. Racing every write with
    // one never-resolving close promise would itself accumulate unbounded
    // promise reactions across a long-lived, otherwise healthy session.
    void Promise.resolve(operation).then(
      (value) => {
        state.datagramWaiters.delete(stopped);
        resolve(state.datagramTerminal === null ? { value } : { terminal: state.datagramTerminal });
      },
      (error: unknown) => {
        state.datagramWaiters.delete(stopped);
        if (state.datagramTerminal === null) reject(error);
        else resolve({ terminal: state.datagramTerminal });
      },
    );
  });
}

function trackWebTransportDatagramOperation<T>(state: BrowserWebTransportState, operation: Promise<T>): Promise<T> {
  const observed = Promise.resolve(operation);
  const settled = observed.then(() => undefined, () => undefined);
  state.datagramOperations.add(settled);
  void settled.then(() => { state.datagramOperations.delete(settled); });
  return observed;
}

async function sendAdmittedWebTransportDatagram(
  handle: CoreTaskHandle,
  state: BrowserWebTransportState,
  payload: Uint8Array | null,
  byteLength: number,
): Promise<BrowserOutcome<void>> {
  try {
    const terminal = currentWebTransportTerminal(state);
    if (terminal) return terminal;
    const ready = await waitForWebTransportDatagramHost(state, state.writer);
    if ("terminal" in ready) return currentWebTransportTerminal(state) ?? ready.terminal;
    const writer = ready.value;
    if (!writer) return currentWebTransportTerminal(state) ?? webTransportFailureOutcome("WebTransport writer was not acquired");
    const write = writer.write;
    // Host method lookup can reenter owner close before invocation.
    if (state.datagramTerminal !== null) return currentWebTransportTerminal(state)!;
    const writing = write.call(writer, payload!);
    payload = null;
    const sent = await waitForWebTransportDatagramHost(state, trackWebTransportDatagramOperation(state, writing));
    if (state.datagramTerminal !== null) return currentWebTransportTerminal(state)!;
    return "terminal" in sent ? sent.terminal : OutcomeFactory.ok(undefined);
  } catch (error) {
    if (state.datagramTerminal !== null) return currentWebTransportTerminal(state)!;
    takeTerminalWebTransportOutcome(handle);
    return webTransportFailureOutcome(
      `browser WebTransport datagram send failed: ${errorMessage(error)}`,
    );
  } finally {
    state.pendingDatagramCount -= 1;
    state.pendingDatagramBytes -= byteLength;
  }
}

function settleWebTransportTask(
  handle: CoreTaskHandle,
  outcome: BrowserOutcome<WasmValue>,
  consumerVersion: AbiVersion | null,
  closeHost: (() => void) | null = null,
  drained = false,
): BrowserOutcome<WasmValue> {
  const key = browserWebTransportStateKey(handle);
  const state = lookupWebTransportState(handle);
  if (!state) {
    const terminal = TERMINAL_WEBTRANSPORTS.get(key);
    if (terminal) {
      return terminal.outcome;
    }
    return taskJoin(handle, outcome, consumerVersion);
  }
  if (state.asyncClosing && !drained) {
    return OutcomeFactory.err("compatibility_rejected", "transient", "WebTransport asynchronous cleanup is still pending; await or retry closeAsync");
  }
  if (state.termination?.busy) {
    return OutcomeFactory.err("compatibility_rejected", "transient", "WebTransport terminal publication is already in progress");
  }
  const first = state.termination === null;
  if (first) {
    // Generic task completion accepts caller-owned values/getters. Guard before
    // snapshotting them so a reentrant close cannot publish a second terminal.
    state.termination = { outcome: OutcomeFactory.ok(undefined), receipt: null, busy: true, closeHost };
    try {
      state.termination.outcome = snapshotWebTransportTerminal(outcome);
      if (INFLIGHT_WEBTRANSPORTS.get(key) !== state) {
        state.termination = null;
        return invalidHandleOutcome("WebTransport owner closed during terminal preparation");
      }
    } catch (error) {
      state.termination = null;
      return ownerCloseFailure("webtransport_terminal", error);
    }
    state.settled = true;
  }
  const termination = state.termination!;
  termination.busy = true;
  try {
    if (first) cleanupWebTransportState(state,
      termination.outcome.outcome === "cancelled" ? termination.outcome.cancellation.message ?? undefined : undefined,
      termination.outcome);
    if (termination.closeHost) {
      termination.closeHost();
      termination.closeHost = null;
    }
    // Owner close is an independent ledger barrier and may reenter host close.
    // Never publish a stale task or recreate ownership after that barrier.
    if (INFLIGHT_WEBTRANSPORTS.get(key) !== state) {
      return invalidHandleOutcome("WebTransport owner closed during terminal publication");
    }
    if (state.unconfirmedFailure) {
      termination.receipt = state.unconfirmedFailure;
      return termination.receipt;
    }
    const receipt = snapshotWebTransportTerminal(taskJoin(handle, termination.outcome, consumerVersion), true);
    const accepted = sameWebTransportTerminal(termination.outcome, receipt);
    termination.receipt = !accepted && receipt.outcome === "ok"
      ? webTransportFailureOutcome("WebTransport terminal publication returned an inconsistent success")
      : receipt;
    if (accepted && INFLIGHT_WEBTRANSPORTS.get(key) === state) {
      state.published = true;
      TERMINAL_WEBTRANSPORTS.set(key, { outcome: receipt, scopeKey: state.scopeKey, ownerKeys: state.ownerKeys });
      INFLIGHT_WEBTRANSPORTS.delete(key);
    }
    return termination.receipt;
  } catch (error) {
    termination.receipt = webTransportFailureOutcome(`browser WebTransport terminal publication failed: ${errorMessage(error)}`);
    return termination.receipt;
  } finally {
    termination.busy = false;
  }
}

function cleanupWebTransportState(
  state: BrowserWebTransportState,
  reason?: string,
  outcome: BrowserOutcome<WasmValue> = webTransportCancellationOutcome(
    "webtransport_close",
    reason ?? "WebTransport session closed.",
  ),
): void {
  if (state.cleanup) return;
  let finish!: () => void;
  let report!: (receipt: BrowserOutcome<void>) => void;
  const cleanup = {
    done: new Promise<void>(resolve => { finish = resolve; }),
    receipt: new Promise<BrowserOutcome<void>>(resolve => { report = resolve; }),
    failure: null as BrowserOutcome<void> | null,
    reported: false,
  };
  // Publish the barrier before native cancellation can reenter a public close.
  state.cleanup = cleanup;
  stopWebTransportStreams(state, outcome);
  state.stopHandshake();
  const failed = (operation: string, error: unknown): void => {
    cleanup.failure ??= ownerCloseFailure(operation, error);
  };
  const cancelReader = async (): Promise<void> => {
    await state.reader.catch(() => null);
    const reader = state.readerLock;
    if (!reader) return;
    try {
      const cancel = reader.cancel;
      if (typeof cancel !== "function") throw new TypeError("datagram reader cannot be cancelled");
      let terminal: Promise<{ cause: unknown } | null> | null = null;
      if (cancel === WEBTRANSPORT_READER_CANCEL && WEBTRANSPORT_READER_CLOSED) {
        try {
          terminal = Promise.resolve(Reflect.apply(WEBTRANSPORT_READER_CLOSED, reader, []))
            .then(() => null, cause => ({ cause }));
        } catch { /* A custom reader supplies no native terminal evidence. */ }
      }
      try { await Reflect.apply(cancel, reader, [reason]); }
      catch (error) {
        // An already errored native reader rejects cancel with its stored
        // source error without invoking a cleanup hook. A rejecting cancel
        // hook instead leaves the intrinsic closed promise fulfilled.
        const ended = terminal && await terminal;
        if (!ended || !Object.is(ended.cause, error)) throw error;
      }
    } catch (error) { failed("webtransport_datagram_cancel", error); }
  };
  const abortWriter = async (): Promise<void> => {
    await state.writer.catch(() => null);
    const writer = state.writerLock;
    if (!writer) return;
    try {
      if (typeof writer.abort !== "function") throw new TypeError("datagram writer cannot be aborted");
      await writer.abort(reason ?? "WebTransport session closed.");
    } catch (error) { failed("webtransport_datagram_abort", error); }
  };
  void Promise.all([cancelReader(), abortWriter()]).then(async () => {
    // Caller-facing cancellation can settle before the actual read/write. The
    // native operation remains owned until it finishes and its lock releases.
    await Promise.all([...state.datagramOperations]);
    releaseWebTransportDatagramLocks(state);
    finish();
  }).catch(error => { failed("webtransport_datagram_cleanup", error); finish(); });
  void Promise.all([
    cleanup.done,
    SDK_WEBTRANSPORT_STREAMS.drainCleanup(state.streamSession),
    state.connectionClosed,
  ]).then(([, reliable]) => {
    const receipt = state.unconfirmedFailure ?? cleanup.failure ?? reliable;
    report(receipt);
    // Completed legacy synchronous sessions need no permanent extra registry
    // entry. A failed receipt stays available to an explicit owner retry.
    if (receipt.outcome === "ok" && (state.published || state.ownerReleased) && !state.asyncClosing) {
      const key = browserWebTransportStateKey(state.task);
      if (OWNED_WEBTRANSPORTS.get(key) === state) OWNED_WEBTRANSPORTS.delete(key);
    }
  }, error => { failed("webtransport_cleanup", error); report(cleanup.failure!); });
}

function releaseWebTransportDatagramLocks(state: BrowserWebTransportState): void {
  for (const side of ["readerLock", "writerLock"] as const) {
    const lock = state[side];
    if (!lock) continue;
    try {
      if (typeof lock.releaseLock !== "function") throw new TypeError("datagram lock cannot be released");
      lock.releaseLock();
      state[side] = null;
    } catch (error) { state.cleanup!.failure ??= ownerCloseFailure("webtransport_datagram_release", error); }
  }
}

function closeTrackedWebTransportState(state: BrowserWebTransportState, reason?: string): void {
  state.ownerReleased = true;
  state.settled = true;
  state.termination ??= {
    outcome: webTransportCancellationOutcome("webtransport_close", reason), receipt: null, busy: false,
    closeHost: () => state.session.close(reason === undefined ? undefined : { reason }),
  };
  cleanupWebTransportState(state, reason, state.termination.outcome);
  try {
    state.termination.closeHost?.();
    state.termination.closeHost = null;
  } catch {
    // Preserve the callable for an explicit asynchronous cleanup retry.
  }
}

function retireWebTransportAsync(
  state: BrowserWebTransportState,
  version: AbiVersion | null,
  kind: string,
  message: string | undefined,
  options: BrowserWebTransportCloseOptions,
): Promise<BrowserOutcome<void>> {
  if (state.asyncAttempt) return state.asyncAttempt;
  let resolve!: (receipt: BrowserOutcome<void>) => void;
  const attempt = new Promise<BrowserOutcome<void>>(done => { resolve = done; });
  state.asyncAttempt = attempt;
  void (async () => {
    try {
      if (!state.ownerReleased && !state.published && !state.termination && !state.cancelAccepted) {
        const cancelled = taskCancel({ task: state.task, kind, message }, version);
        if (cancelled.outcome !== "ok") { resolve(cancelled); return; }
        state.cancelAccepted = true;
      }
      state.asyncClosing = true;
      state.settled = true;
      state.termination ??= {
        outcome: snapshotWebTransportTerminal(webTransportCancellationOutcome(kind, message)),
        receipt: null, busy: false,
        closeHost: () => state.session.close(options),
      };
      cleanupWebTransportState(state, message, state.termination.outcome);
      if (state.termination.closeHost) {
        state.termination.closeHost();
        state.termination.closeHost = null;
      }
      const cleanup = state.cleanup!;
      let receipt: BrowserOutcome<void>;
      if (!cleanup.reported) {
        receipt = await cleanup.receipt;
        cleanup.reported = true;
      } else {
        // The first failed cleanup remains observable. An explicit retry can
        // release retained locks without replaying settled cancel/abort calls.
        cleanup.failure = null;
        releaseWebTransportDatagramLocks(state);
        const reliable = await SDK_WEBTRANSPORT_STREAMS.drainCleanup(state.streamSession);
        receipt = state.unconfirmedFailure ?? cleanup.failure ?? reliable;
      }
      if (receipt.outcome !== "ok") { resolve(receipt); return; }
      if (!state.ownerReleased && !state.published) {
        const published = settleWebTransportTask(state.task, state.termination.outcome, version, null, true);
        if (!sameWebTransportTerminal(state.termination.outcome, published)) {
          resolve(collapseTaskOutcome(published)); return;
        }
      }
      const key = browserWebTransportStateKey(state.task);
      if (OWNED_WEBTRANSPORTS.get(key) === state) OWNED_WEBTRANSPORTS.delete(key);
      resolve(OutcomeFactory.ok(undefined));
    } catch (error) { resolve(ownerCloseFailure("webtransport_close_async", error)); }
    finally { if (state.asyncAttempt === attempt) state.asyncAttempt = null; }
  })();
  return attempt;
}

async function drainOwnedWebTransports(ownerKeys: Set<string>, kind: string): Promise<BrowserOutcome<void>> {
  const receipts = await Promise.all([...OWNED_WEBTRANSPORTS.values()]
    .filter(state => [...ownerKeys].some(key => state.ownerKeys.has(key)))
    .map(state => retireWebTransportAsync(state, state.consumerVersion, kind,
      "WebTransport owner is closing.", Object.freeze({ reason: "WebTransport owner is closing." }))));
  return receipts.find(receipt => receipt.outcome !== "ok") ?? OutcomeFactory.ok(undefined);
}

function cancelBrowserTask(
  task: CoreTaskHandle,
  kind: string,
  message: string | undefined,
  consumerVersion: AbiVersion | null,
): BrowserOutcome<void> {
  let ownedTask: CoreTaskHandle;
  let version: AbiVersion | null;
  try { ownedTask = snapshotTaskHandle(task); version = snapshotOwnerCloseVersion(consumerVersion); }
  catch (error) { return ownerCloseFailure("task_cancel", error); }
  const state = lookupWebTransportState(ownedTask);
  if (state?.termination) {
    const receipt = settleWebTransportTask(ownedTask, state.termination.outcome, version);
    return sameWebTransportTerminal(state.termination.outcome, receipt) ? OutcomeFactory.ok(undefined) : collapseTaskOutcome(receipt);
  }
  const requested = taskCancel({ task: ownedTask, kind, message }, version);
  if (requested.outcome !== "ok") {
    return requested;
  }
  SDK_FETCHES.cancelTask(browserWebTransportStateKey(ownedTask), kind, message);
  SDK_WEBSOCKETS.cancelTask(browserWebTransportStateKey(ownedTask), kind, message);
  SDK_STREAM_PIPES.cancelTask(browserWebTransportStateKey(ownedTask), kind, message);
  SDK_BYTE_PIPES.cancelTask(browserWebTransportStateKey(ownedTask), kind, message);
  if (state && !state.settled) {
    const terminal = webTransportCancellationOutcome(kind, message, "cancelling");
    const receipt = settleWebTransportTask(ownedTask, terminal, version,
      () => state.session.close(message === undefined ? undefined : { reason: message }));
    if (!sameWebTransportTerminal(terminal, receipt)) return collapseTaskOutcome(receipt);
  }
  return requested;
}

function closeOwnedWebTransports(ownerKeys: Set<string>, reason?: string): void {
  for (const [taskKey, state] of OWNED_WEBTRANSPORTS) {
    if (![...ownerKeys].some(key => state.ownerKeys.has(key))) {
      continue;
    }
    closeTrackedWebTransportState(state, reason);
    if (INFLIGHT_WEBTRANSPORTS.get(taskKey) === state) INFLIGHT_WEBTRANSPORTS.delete(taskKey);
  }
  for (const [taskKey, terminal] of TERMINAL_WEBTRANSPORTS) {
    if ([...ownerKeys].some(key => terminal.ownerKeys.has(key))) {
      TERMINAL_WEBTRANSPORTS.delete(taskKey);
    }
  }
}

function cleanupScopeOwnedWebTransports(handle: CoreRegionHandle): void {
  const ownerKeys = deleteOwnedRegionKeys(browserWebTransportStateKey(handle));
  SDK_FETCHES.closeScopes(ownerKeys, "scope_close");
  SDK_WEBSOCKETS.closeScopes(ownerKeys, "scope_close");
  SDK_STREAM_PIPES.closeScopes(ownerKeys, "scope_close");
  SDK_BYTE_PIPES.closeScopes(ownerKeys, "scope_close");
  void stopBrowserOperations(ownerKeys, "scope_close", true);
  releaseOwnedBrowserMessageStreams(ownerKeys, "scope_close");
  closeOwnedWebTransports(ownerKeys, "scope_close");
  recordClosedAsyncScopeBrackets(ownerKeys);
}

function cleanupRuntimeOwnedWebTransports(handle: CoreRuntimeHandle): void {
  const rootKey = browserWebTransportStateKey(handle);
  const ownerKeys = deleteOwnedRegionKeys(rootKey);
  RUNTIME_NETWORK_GRANTS.delete(rootKey);
  SDK_FETCHES.closeScopes(ownerKeys, "runtime_close");
  SDK_WEBSOCKETS.closeScopes(ownerKeys, "runtime_close");
  SDK_STREAM_PIPES.closeScopes(ownerKeys, "runtime_close");
  SDK_BYTE_PIPES.closeScopes(ownerKeys, "runtime_close");
  void stopBrowserOperations(ownerKeys, "runtime_close", true);
  releaseOwnedBrowserMessageStreams(ownerKeys, "runtime_close");
  closeOwnedWebTransports(ownerKeys, "runtime_close");
  recordClosedAsyncScopeBrackets(ownerKeys);
}

function recordClosedAsyncScopeBrackets(ownerKeys: Set<string>): void {
  for (const key of ownerKeys) {
    const bracket = ASYNC_SCOPE_BRACKETS.get(key);
    if (bracket) {
      bracket.closed = true;
      bracket.closedOwners = new Set(ownerKeys);
    }
  }
}

interface BrowserOperationOwner {
  ancestry: Set<string>;
  stop(kind: string, released?: boolean): Promise<BrowserOutcome<void>>;
}

const BROWSER_OPERATIONS = new Set<BrowserOperationOwner>();

type BrowserOperationTiming = { readonly kind: "timeout"; readonly durationMs: number }
  | { readonly kind: "sleep"; readonly durationMs: number; readonly wake: () => void; readonly signal?: AbortSignal | null };

function startBrowserOperation<T>(
  scope: CoreRegionHandle,
  version: AbiVersion | null,
  work: (signal: AbortSignal) => T | PromiseLike<T>,
  label: string | undefined,
  timing?: BrowserOperationTiming,
): BrowserOutcome<BrowserOperationHandle<T>> {
  if (typeof work !== "function") {
    return OutcomeFactory.err("compatibility_rejected", "permanent", "Expected an operation function and an optional string label.");
  }
  return startBrowserOperationWithResult<T, T>(scope, version, signal => work(signal), label, timing, OutcomeFactory.ok);
}

// Internal operations can return an infrastructure failure from owned work.
// The public runTask path wraps every user value with OutcomeFactory.ok.
function startBrowserOperationWithResult<T, R>(
  scope: CoreRegionHandle,
  version: AbiVersion | null,
  work: (signal: AbortSignal, stopping: () => boolean) => T | PromiseLike<T>,
  label: string | undefined,
  timing: BrowserOperationTiming | undefined,
  terminal: (value: T) => BrowserOutcome<R>,
): BrowserOutcome<BrowserOperationHandle<R>> {
  type Failure = Exclude<BrowserOutcome<never>, { outcome: "ok" }>;
  const scopeKey = browserWebTransportStateKey(scope);
  const unavailable = () => !browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey);
  if (label !== undefined && typeof label !== "string") {
    return OutcomeFactory.err("compatibility_rejected", "permanent", "Expected an operation function and an optional string label.");
  }
  if (unavailable()) return OutcomeFactory.err("capability_denied", "transient", "Operation owner is closing or unavailable.");
  const duration = timing?.durationMs;
  const sleep = timing?.kind === "sleep" ? timing : null;
  const signalClass = sleep?.signal != null && typeof AbortSignal === "function" ? AbortSignal : null;
  const anySignal = signalClass?.any;
  const borrowedAborted = signalClass && Object.getOwnPropertyDescriptor(signalClass.prototype, "aborted")?.get;
  const targetClass = sleep?.signal != null && typeof EventTarget === "function" ? EventTarget : null;
  const addListener = targetClass?.prototype.addEventListener;
  const removeListener = targetClass?.prototype.removeEventListener;
  let borrowedSignal: AbortSignal | null = null;
  if (sleep?.signal != null) {
    try {
      const supplied = sleep.signal;
      if (!signalClass || typeof anySignal !== "function" || !borrowedAborted || !addListener || !removeListener
          || Object.getPrototypeOf(supplied) !== signalClass.prototype
          || Object.getOwnPropertyDescriptor(supplied, "aborted") || Object.getOwnPropertyDescriptor(supplied, "reason")) {
        throw new TypeError();
      }
      Reflect.apply(borrowedAborted, supplied, []);
      borrowedSignal = Reflect.apply(anySignal, signalClass, [[supplied]]) as AbortSignal;
      Reflect.apply(borrowedAborted, borrowedSignal, []);
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task sleeps require an unmodified same-realm native AbortSignal.");
    }
  }
  let scheduleTimer: ((callback: () => void) => unknown) | null = null;
  let cancelTimer: ((handle: unknown) => void) | null = null;
  if (timing !== undefined) {
    if (typeof duration !== "number" || !Number.isInteger(duration) || duration < 0 || duration > 2_147_483_647) {
      return OutcomeFactory.err("compatibility_rejected", "permanent", sleep
        ? "Task sleep must be an integer between 0 and 2147483647 milliseconds."
        : "Task timeout must be an integer between 0 and 2147483647 milliseconds.");
    }
    // Timeout zero expires before callback entry. Sleep zero still owns a
    // deferred host turn, so even continuously ready sleep loops can yield.
    if (duration > 0 || sleep !== null) {
      const host = defaultGlobalObject();
      const schedule = host?.setTimeout;
      const clear = host?.clearTimeout;
      if (typeof schedule !== "function" || typeof clear !== "function") {
        return OutcomeFactory.err("capability_denied", "permanent", sleep
          ? "Task sleeps require host setTimeout and clearTimeout."
          : "Task timeouts require host setTimeout and clearTimeout.");
      }
      scheduleTimer = callback => Reflect.apply(schedule, host, [callback, duration]);
      cancelTimer = handle => { Reflect.apply(clear, host, [handle]); };
    }
  }
  if (typeof AbortController !== "function") {
    return OutcomeFactory.err("capability_denied", "permanent", "Region-owned operations require AbortController.");
  }
  const controller = new AbortController();
  const signal = controller.signal;
  const abort = controller.abort.bind(controller);
  // Capture native accessors before work can shadow signal.reason. A matching
  // name or cause on an arbitrary exception is not proof of cancellation.
  const signalPrototype = typeof AbortSignal === "function" ? AbortSignal.prototype : null;
  const readSignalAborted = signalPrototype === null ? undefined
    : Object.getOwnPropertyDescriptor(signalPrototype, "aborted")?.get?.bind(signal);
  const readSignalReason = signalPrototype === null ? undefined
    : Object.getOwnPropertyDescriptor(signalPrototype, "reason")?.get?.bind(signal);
  if (unavailable()) return OutcomeFactory.err("capability_denied", "transient", "Operation owner is closing or unavailable.");
  // A synchronous ABI close can remove the child's live lineage before its
  // JavaScript callback finishes. Ancestors must still be able to join it.
  const ancestry = browserOwnerAncestry(scopeKey);
  const spawned = taskSpawn({ scope, label: label ?? "browser-operation", cancel_kind: "operation_cancel" }, version);
  if (spawned.outcome !== "ok") return spawned;
  const task = snapshotTaskHandle(spawned.value);
  let cancelKind: string | null = null;
  let cancelAccepted = false;
  let released = false;
  let finished = false;
  let bodyDone = false;
  let abortRequested = false;
  let startupFailure: Failure | null = null;
  let clearDeadline: ((retry: boolean) => Failure | null) | null = null;
  let attempt: Promise<BrowserOutcome<void>> | null = null;
  let publish!: (outcome: BrowserOutcome<R>) => void;
  const completed = new Promise<BrowserOutcome<R>>(resolve => { publish = resolve; });

  // Defer invoking application code until the task and its cancellation hook
  // are discoverable by both the caller and a reentrant scope/runtime close.
  const body = Promise.resolve().then(async (): Promise<BrowserOutcome<R>> => {
    try {
      if (cancelKind === null) {
        if (startupFailure !== null) return startupFailure;
        const result = terminal(await work(signal, () => cancelKind !== null));
        if (cancelKind === null || result.outcome === "err" || result.outcome === "panicked") return result;
      }
    } catch (error) {
      let ownCancellation = false;
      if (cancelKind !== null && readSignalAborted && readSignalReason) {
        try {
          ownCancellation = readSignalAborted() === true && error === readSignalReason();
        } catch {
          // An unverifiable rejection must not hide a callback panic.
        }
      }
      if (!ownCancellation) return { outcome: "panicked", message: "Browser operation threw or rejected." };
    } finally {
      bodyDone = true;
      clearDeadline?.(false);
    }
    return webTransportCancellationOutcome(cancelKind ?? "operation_cancel", "Browser operation cancelled.");
  });

  function retire(): Promise<BrowserOutcome<void>> {
    if (finished) return Promise.resolve(OutcomeFactory.ok(undefined));
    if (attempt) return attempt;
    // Publish the shared attempt before calling any host or ABI function.
    attempt = Promise.resolve().then(async () => {
      try {
        let refused: Exclude<BrowserOutcome<void>, { outcome: "ok" }> | null = null;
        if (!released && cancelKind !== null && !cancelAccepted) {
          const admitted = taskCancel({ task, kind: cancelKind, message: "Browser operation cancelled." }, version);
          if (admitted.outcome === "ok") cancelAccepted = true;
          else refused = admitted;
        }
        const outcome = await body;
        const timerRefusal = clearDeadline?.(false);
        if (timerRefusal) { publish(timerRefusal); return timerRefusal; }
        if (!released && refused !== null) { publish(refused); return refused; }
        if (!released) {
          // The JS result stays in this realm. Only a unit success or a typed
          // terminal failure crosses the ABI; arbitrary JS values need no codec.
          const terminal = outcome.outcome === "ok" ? OutcomeFactory.ok(undefined) : outcome;
          const receipt = taskJoin(task, terminal, version);
          if (!sameWebTransportTerminal(terminal, receipt)) {
            const failure = receipt.outcome === "ok"
              ? OutcomeFactory.err("internal_failure", "unknown", "Unexpected browser operation publication receipt.")
              : receipt;
            publish(failure);
            return failure;
          }
        }
        finished = true;
        BROWSER_OPERATIONS.delete(owner);
        publish(outcome);
        return OutcomeFactory.ok(undefined);
      } catch {
        await body;
        const failure = OutcomeFactory.err("internal_failure", "unknown", "Browser operation retirement failed.");
        publish(failure);
        return failure;
      } finally {
        attempt = null;
      }
    });
    return attempt;
  }

  const owner: BrowserOperationOwner = {
    ancestry,
    stop(kind, ownerReleased = false) {
      released ||= ownerReleased;
      if (!bodyDone) {
        cancelKind ??= kind;
        // Releasing the internal wait cannot run user code synchronously and
        // prevents cancellation from joining an unresolved sleep promise.
        sleep?.wake();
      }
      // Revoke the callback before either host cleanup or abort listeners can
      // reenter. An explicit later cancellation retries a refused timer clear.
      clearDeadline?.(true);
      if (!bodyDone) {
        if (!abortRequested) {
          abortRequested = true;
          try { abort(); }
          catch {
            abortRequested = false;
            return Promise.resolve(OutcomeFactory.err("internal_failure", "unknown", "Browser operation abort failed."));
          }
        }
      }
      return retire();
    },
  };
  BROWSER_OPERATIONS.add(owner);
  if (unavailable()) {
    void owner.stop("scope_close", !browserMessageScopeIsTracked(scopeKey));
  } else if (duration === 0 && sleep === null) {
    void owner.stop("timeout");
  } else if (scheduleTimer !== null) {
    const timer: {
      fire: (() => void) | null; handle: unknown; armed: boolean;
      disposed: boolean; cleared: boolean; clearing: boolean; refusal: Failure | null;
      signalFire: (() => void) | null; signalListener: (() => void) | null;
      signalBound: boolean; signalInstalling: boolean; signalClearing: boolean; signalRefusal: Failure | null;
    } = {
      fire: () => {
        if (!bodyDone && cancelKind === null) {
          if (sleep) sleep.wake();
          else void owner.stop("timeout");
        }
      },
      handle: undefined, armed: false, disposed: false, cleared: false, clearing: false, refusal: null,
      signalFire: null, signalListener: null, signalBound: false, signalInstalling: false,
      signalClearing: false, signalRefusal: null,
    };
    clearDeadline = retry => {
      timer.fire = null;
      timer.signalFire = null;
      timer.disposed = true;
      if (timer.armed && !timer.cleared && !timer.clearing && (timer.refusal === null || retry)) {
        timer.clearing = true;
        try {
          cancelTimer!(timer.handle);
          timer.cleared = true;
          timer.refusal = null;
        } catch {
          timer.refusal = OutcomeFactory.err("internal_failure", "transient",
            "Browser task timer cleanup failed; retry cancellation or owner closeAsync.") as Failure;
        } finally { timer.clearing = false; }
      }
      // Both resources are attempted independently. A refused timer clear
      // must not leave the borrowed signal listener active, or vice versa.
      if (timer.signalBound && !timer.signalInstalling && !timer.signalClearing
          && (timer.signalRefusal === null || retry)) {
        timer.signalClearing = true;
        try {
          Reflect.apply(removeListener!, borrowedSignal, ["abort", timer.signalListener]);
          timer.signalBound = false;
          timer.signalRefusal = null;
        } catch {
          timer.signalRefusal = OutcomeFactory.err("internal_failure", "transient",
            "Task sleep signal cleanup failed; retry cancellation or owner closeAsync.") as Failure;
        } finally { timer.signalClearing = false; }
      }
      return timer.refusal ?? timer.signalRefusal;
    };
    // Publish listener ownership before registration: a host may reenter
    // close/abort before addEventListener returns and before a timer exists.
    if (borrowedSignal) {
      timer.signalFire = () => { if (!bodyDone && cancelKind === null) void owner.stop("sleep_signal"); };
      timer.signalListener = () => {
        const fire = timer.signalFire;
        timer.signalFire = null;
        fire?.();
      };
      timer.signalBound = true;
      timer.signalInstalling = true;
      try { Reflect.apply(addListener!, borrowedSignal, ["abort", timer.signalListener, { once: true }]); }
      catch {
        startupFailure = OutcomeFactory.err("internal_failure", "transient", "Task sleep signal registration failed.") as Failure;
      } finally { timer.signalInstalling = false; }
      if (timer.disposed || startupFailure !== null) { clearDeadline(false); sleep?.wake(); }
      else if (Reflect.apply(borrowedAborted!, borrowedSignal, [])) void owner.stop("sleep_signal");
    }
    // Registration and cleanup ownership precede the host call. Cancellation
    // during installation revokes the callback and clears its late handle.
    if (!timer.disposed && startupFailure === null) {
      let installing = true, firedInline = false;
      try {
        timer.handle = scheduleTimer(() => {
          if (sleep && installing) { firedInline = true; return; }
          const fire = timer.fire;
          timer.fire = null;
          fire?.();
        });
        timer.armed = true;
        installing = false;
        if (firedInline) {
          startupFailure = OutcomeFactory.err("compatibility_rejected", "permanent",
            "Task sleep host timers must defer callbacks.") as Failure;
          clearDeadline(false);
          sleep?.wake();
        }
        if (timer.disposed) clearDeadline(false);
      } catch {
        installing = false;
        clearDeadline(false);
        startupFailure = OutcomeFactory.err("internal_failure", "transient",
          "Browser task timer scheduling failed.") as Failure;
        sleep?.wake();
      }
    }
  }
  void body.then(retire);
  return OutcomeFactory.ok(Object.freeze({ completed, cancel: () => owner.stop("operation_cancel") }));
}

interface BrowserTaskGroupSelection<T, R> {
  kind: "race" | "join" | "quorum" | "hedge";
  /** Minimum number of inputs for this operation. */
  minimum: number;
  /** Observe a successful task. Return true to stop and drain the group. */
  observe(index: number, value: T, remaining: number): boolean;
  result(): R;
}

function startBrowserTaskGroup<T, R>(
  scope: CoreRegionHandle, version: AbiVersion | null,
  work: readonly BrowserTaskWork<T>[], label: string | undefined,
  selection: BrowserTaskGroupSelection<T, R>,
  hedgeDelayMs?: number,
): BrowserOutcome<BrowserOperationHandle<R>> {
  type Failure = Exclude<BrowserOutcome<never>, { outcome: "ok" }>;
  const callbacks: BrowserTaskWork<T>[] = [];
  try {
    if (!Array.isArray(work)) throw new TypeError();
    const count = work.length;
    // Bound the snapshot before touching any caller-controlled array element.
    if (!Number.isInteger(count) || count < selection.minimum || count > 64
        || (label !== undefined && typeof label !== "string")) throw new TypeError();
    if (selection.kind === "hedge" && (count !== 2 || !Number.isInteger(hedgeDelayMs)
        || hedgeDelayMs! < 0 || hedgeDelayMs! > 2_147_483_647)) throw new TypeError();
    for (let index = 0; index < count; index += 1) {
      const callback = work[index];
      if (typeof callback !== "function") throw new TypeError();
      callbacks.push(callback);
    }
  } catch {
    return OutcomeFactory.err("compatibility_rejected", "permanent",
      "Task groups require an array of " + selection.minimum + "..64 functions and an optional string label.");
  }
  const scopeKey = browserWebTransportStateKey(scope);
  if (!browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey)) {
    return OutcomeFactory.err("capability_denied", "transient", "Task group owner is closing or unavailable.");
  }
  if (callbacks.length === 0) {
    return OutcomeFactory.ok(Object.freeze({
      completed: Promise.resolve(OutcomeFactory.ok(selection.result())),
      cancel: () => Promise.resolve(OutcomeFactory.ok(undefined)),
    }));
  }

  interface Member<V> {
    handle: BrowserOperationHandle<V>;
    terminal: Promise<BrowserOutcome<V>>;
    outcome?: BrowserOutcome<V>;
    expectedCancellation: boolean;
    cleanup: Promise<BrowserOutcome<void>> | null;
  }
  const members: Member<T>[] = [];
  let hedgeTimer: Member<void> | null = null;
  const rank = (outcome: Failure) => outcome.outcome === "panicked" ? 3
    : outcome.outcome === "cancelled" ? 2 : 1;
  let failure: Failure | null = null;
  let remaining = callbacks.length;
  let stopping = false;
  let finished = false;
  let published = false;
  let attempt: Promise<BrowserOutcome<void>> | null = null;
  let publish!: (outcome: BrowserOutcome<R>) => void;
  const completed = new Promise<BrowserOutcome<R>>(resolve => { publish = resolve; });
  const internalFailure = () => OutcomeFactory.err("internal_failure", "unknown",
    "Browser task group completion or retirement failed.") as Failure;
  const observeFailure = (outcome: Failure) => {
    if (failure === null || rank(outcome) > rank(failure)) failure = outcome;
  };
  const observeMember = <V>(member: Member<V>, outcome: BrowserOutcome<V>) => {
    member.outcome = outcome;
    if (outcome.outcome !== "ok"
        && !(member.expectedCancellation && outcome.outcome === "cancelled"
          && outcome.cancellation.kind === "operation_cancel")) {
      observeFailure(outcome);
    }
  };
  const cancelMember = <V>(member: Member<V>): Promise<BrowserOutcome<void>> => {
    if (member.cleanup) return member.cleanup;
    // Only cancellation requested by this group is expected loser cleanup.
    // Scope/runtime cancellation and genuine callback failures stay visible.
    member.expectedCancellation ||= member.outcome === undefined;
    try {
      member.cleanup = Promise.resolve(member.handle.cancel()).catch(internalFailure);
    } catch {
      member.cleanup = Promise.resolve(internalFailure());
    }
    return member.cleanup;
  };

  function retire(): Promise<BrowserOutcome<void>> {
    if (finished) return Promise.resolve(OutcomeFactory.ok(undefined));
    if (attempt) return attempt;
    stopping = true;
    let resolve!: (outcome: BrowserOutcome<void>) => void;
    const current = new Promise<BrowserOutcome<void>>(done => { resolve = done; });
    // An abort listener may reenter group or owner cancellation.
    attempt = current;
    for (const member of members) cancelMember(member);
    if (hedgeTimer) cancelMember(hedgeTimer);
    void (async () => {
      // Admission is synchronous. Include a member whose taskSpawn reentered
      // owner close before that newly admitted handle reached this array.
      await Promise.resolve();
      let receipt: BrowserOutcome<void>;
      try {
        const receipts = await Promise.all([
          ...members.map(cancelMember),
          ...(hedgeTimer ? [cancelMember(hedgeTimer)] : []),
        ]);
        const outcomes = await Promise.all(members.map(member => member.terminal));
        for (let index = 0; index < members.length; index += 1) {
          observeMember(members[index]!, outcomes[index]!);
        }
        if (hedgeTimer) observeMember(hedgeTimer, await hedgeTimer.terminal);
        let refused: Failure | null = null;
        for (const result of receipts) {
          if (result.outcome !== "ok") {
            observeFailure(result);
            if (refused === null || rank(result) > rank(refused)) refused = result;
          }
        }
        receipt = refused ?? OutcomeFactory.ok(undefined);
        if (receipt.outcome === "ok") {
          finished = true;
          BROWSER_OPERATIONS.delete(owner);
        }
        if (!published) {
          const result = failure ?? OutcomeFactory.ok(selection.result());
          published = true;
          publish(result);
        }
      } catch {
        receipt = internalFailure();
        observeFailure(receipt as Failure);
        if (!published) {
          published = true;
          publish(failure!);
        }
      } finally {
        for (const member of members) member.cleanup = null;
        if (hedgeTimer) hedgeTimer.cleanup = null;
        if (attempt === current) attempt = null;
      }
      resolve(receipt);
    })();
    return current;
  }

  const owner: BrowserOperationOwner = {
    ancestry: browserOwnerAncestry(scopeKey),
    stop(kind) {
      if (!finished && !published) {
        observeFailure(OutcomeFactory.cancelled({
          kind, phase: "completed", origin_region: scopeKey, origin_task: null,
          timestamp_nanos: 0, message: "Browser task group cancelled.", truncated: false,
        }) as Failure);
      }
      return retire();
    },
  };
  function admit(index: number): void {
    if (stopping) return;
    const admitted = startBrowserOperation(scope, version, callbacks[index]!,
      (label ?? ("browser-task-" + selection.kind)) + ":" + index);
    if (admitted.outcome !== "ok") {
      observeFailure(admitted);
      // Abort before deferred callback entry, then expose rollback through
      // completed. Returning an error here would abandon asynchronous drain.
      void retire();
      return;
    }
    const member: Member<T> = {
      handle: admitted.value,
      terminal: admitted.value.completed.catch(internalFailure),
      expectedCancellation: false,
      cleanup: null,
    };
    members.push(member);
    if (stopping) cancelMember(member);
    void member.terminal.then(outcome => {
      observeMember(member, outcome);
      if (stopping) return;
      remaining -= 1;
      if (outcome.outcome !== "ok") {
        void retire();
        return;
      }
      try {
        if (selection.observe(index, outcome.value, remaining)) void retire();
      } catch {
        observeFailure(OutcomeFactory.err("decode_failure", "permanent",
          "Browser task quorum branch returned an invalid vote.") as Failure);
        void retire();
      }
    });
  }
  // Register before admitting children so even reentrant owner close sees the
  // group. Individual operations retain their own independent ABI ownership.
  BROWSER_OPERATIONS.add(owner);
  try {
    if (selection.kind !== "hedge") {
      for (let index = 0; index < callbacks.length && !stopping; index += 1) admit(index);
    } else {
      admit(0);
      if (!stopping) {
        let wake!: () => void;
        const wait = new Promise<void>(resolve => { wake = resolve; });
        const delayed = startBrowserOperation(scope, version, () => wait,
          (label ?? "browser-task-hedge") + ":delay",
          { kind: "sleep", durationMs: hedgeDelayMs!, wake });
        if (delayed.outcome !== "ok") {
          observeFailure(delayed);
          void retire();
        } else {
          const timer: Member<void> = {
            handle: delayed.value, terminal: delayed.value.completed.catch(internalFailure),
            expectedCancellation: false, cleanup: null,
          };
          hedgeTimer = timer;
          if (stopping) cancelMember(timer);
          void timer.terminal.then(outcome => {
            observeMember(timer, outcome);
            if (stopping) return;
            if (outcome.outcome !== "ok") { void retire(); return; }
            // The delay's host cleanup and ABI retirement are accepted before
            // a backup can consume capacity or enter application code.
            try { admit(1); }
            catch { observeFailure(internalFailure()); void retire(); }
          });
        }
      }
    }
  } catch {
    observeFailure(internalFailure());
    void retire();
  }
  return OutcomeFactory.ok(Object.freeze({
    completed,
    cancel: () => owner.stop("task_" + selection.kind + "_cancel"),
  }));
}

function startBrowserTaskMap<T, R>(
  scope: CoreRegionHandle, version: AbiVersion | null,
  input: readonly T[], mapper: BrowserTaskMapper<T, R>, label: string | undefined, concurrency: number,
): BrowserOutcome<BrowserOperationHandle<readonly R[]>> {
  type Failure = Exclude<BrowserOutcome<never>, { outcome: "ok" }>;
  const inputs: T[] = [];
  try {
    if (!Array.isArray(input) || typeof mapper !== "function"
        || (label !== undefined && typeof label !== "string")
        || !Number.isInteger(concurrency) || concurrency < 1
        || concurrency > BROWSER_TASK_MAP_LIMITS.maxConcurrency) throw new TypeError();
    const count = input.length;
    if (!Number.isSafeInteger(count) || count < 0 || count > BROWSER_TASK_MAP_LIMITS.maxInputs) throw new TypeError();
    // Snapshot before the first task admission. Do not invoke an overridden
    // iterator or leave a throwing array getter to fail after work has started.
    for (let index = 0; index < count; index += 1) inputs.push(input[index]!);
  } catch {
    return OutcomeFactory.err("compatibility_rejected", "permanent",
      "Task mapping requires at most 65536 array values, a mapper, concurrency in 1..64 and an optional string label.");
  }
  const scopeKey = browserWebTransportStateKey(scope);
  if (!browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey)) {
    return OutcomeFactory.err("capability_denied", "transient", "Task map owner is closing or unavailable.");
  }
  const count = inputs.length;
  if (count === 0) {
    return OutcomeFactory.ok(Object.freeze({
      completed: Promise.resolve(OutcomeFactory.ok(Object.freeze([]) as readonly R[])),
      cancel: () => Promise.resolve(OutcomeFactory.ok(undefined)),
    }));
  }
  let scheduleTurn: ((callback: () => void) => unknown) | null = null;
  let clearTurn: ((handle: unknown) => void) | null = null;
  try {
    const host = defaultGlobalObject();
    const schedule = host?.setTimeout, clear = host?.clearTimeout;
    if (typeof schedule === "function" && typeof clear === "function") {
      scheduleTurn = callback => Reflect.apply(schedule, host, [callback, 0]);
      clearTurn = handle => { Reflect.apply(clear, host, [handle]); };
    }
  } catch {
    return OutcomeFactory.err("compatibility_rejected", "permanent", "Task mapping host scheduling is unavailable.");
  }
  interface Member {
    handle: BrowserOperationHandle<R>;
    terminal: Promise<BrowserOutcome<R>>;
    outcome?: BrowserOutcome<R>;
    expectedCancellation: boolean;
    cleanup: Promise<BrowserOutcome<void>> | null;
  }
  interface AdmissionTurn {
    handle: unknown;
    armed: boolean;
    disposed: boolean;
    clearing: boolean;
    refusal: Failure | null;
  }
  const members = new Map<number, Member>();
  const values: R[] = new Array(count);
  const rank = (outcome: Failure) => outcome.outcome === "panicked" ? 3
    : outcome.outcome === "cancelled" ? 2 : 1;
  let nextIndex = 0, settledCount = 0, readyAdmissions = 0;
  let pumping = false, stopping = false, finished = false, published = false;
  let failure: Failure | null = null;
  let hostTurn: AdmissionTurn | null = null;
  let attempt: Promise<BrowserOutcome<void>> | null = null;
  let publish!: (outcome: BrowserOutcome<readonly R[]>) => void;
  const completed = new Promise<BrowserOutcome<readonly R[]>>(resolve => { publish = resolve; });
  const internalFailure = () => OutcomeFactory.err("internal_failure", "unknown",
    "Browser task map completion or retirement failed.") as Failure;
  const observeFailure = (outcome: Failure) => {
    if (failure === null || rank(outcome) > rank(failure)) failure = outcome;
  };
  const observeMember = (member: Member, outcome: BrowserOutcome<R>) => {
    member.outcome = outcome;
    if (outcome.outcome !== "ok"
        && !(member.expectedCancellation && outcome.outcome === "cancelled"
          && outcome.cancellation.kind === "operation_cancel")) observeFailure(outcome);
  };
  const cancelMember = (member: Member): Promise<BrowserOutcome<void>> => {
    if (member.cleanup) return member.cleanup;
    member.expectedCancellation ||= member.outcome === undefined;
    try { member.cleanup = Promise.resolve(member.handle.cancel()).catch(internalFailure); }
    catch { member.cleanup = Promise.resolve(internalFailure()); }
    return member.cleanup;
  };
  function disposeHostTurn(retry = false): Failure | null {
    const turn = hostTurn;
    if (!turn) return null;
    turn.disposed = true;
    if (turn.armed && !turn.clearing && (turn.refusal === null || retry)) {
      turn.clearing = true;
      try {
        clearTurn!(turn.handle);
        turn.refusal = null;
        if (hostTurn === turn) hostTurn = null;
      } catch {
        turn.refusal = OutcomeFactory.err("internal_failure", "transient",
          "Task map scheduling cleanup failed; retry cancellation or owner closeAsync.") as Failure;
      } finally { turn.clearing = false; }
    }
    return turn.refusal;
  }
  function retire(retry = false): Promise<BrowserOutcome<void>> {
    if (finished) return Promise.resolve(OutcomeFactory.ok(undefined));
    if (attempt) return attempt;
    stopping = true;
    // Queued values never become tasks after the admission fence closes.
    inputs.length = 0;
    let resolve!: (outcome: BrowserOutcome<void>) => void;
    const current = new Promise<BrowserOutcome<void>>(done => { resolve = done; });
    attempt = current;
    const timerRefusal = disposeHostTurn(retry);
    if (timerRefusal) observeFailure(timerRefusal);
    for (const member of members.values()) cancelMember(member);
    void (async () => {
      // Include the child whose synchronous admission reentered owner close.
      await Promise.resolve();
      let receipt: BrowserOutcome<void>;
      try {
        const pending = [...members.values()];
        const receipts = await Promise.all(pending.map(cancelMember));
        const outcomes = await Promise.all(pending.map(member => member.terminal));
        for (let index = 0; index < pending.length; index += 1) observeMember(pending[index]!, outcomes[index]!);
        let refused: Failure | null = hostTurn?.refusal ?? null;
        for (const result of receipts) {
          if (result.outcome !== "ok") {
            observeFailure(result);
            if (refused === null || rank(result) > rank(refused)) refused = result;
          }
        }
        if (refused) observeFailure(refused);
        receipt = refused ?? OutcomeFactory.ok(undefined);
        if (receipt.outcome === "ok") {
          finished = true;
          members.clear();
          BROWSER_OPERATIONS.delete(owner);
        }
        if (!published) {
          published = true;
          if (failure !== null) { values.length = 0; publish(failure); }
          else publish(settledCount === count ? OutcomeFactory.ok(Object.freeze(values)) : internalFailure());
        }
      } catch {
        receipt = internalFailure();
        observeFailure(receipt as Failure);
        if (!published) { published = true; values.length = 0; publish(failure!); }
      } finally {
        for (const member of members.values()) member.cleanup = null;
        if (attempt === current) attempt = null;
      }
      resolve(receipt);
    })();
    return current;
  }
  function yieldToHost(): void {
    const turn: AdmissionTurn = { handle: undefined, armed: false, disposed: false, clearing: false, refusal: null };
    hostTurn = turn;
    let installing = true, firedInline = false;
    try {
      turn.handle = scheduleTurn!(() => {
        if (installing) { firedInline = true; return; }
        if (hostTurn !== turn || turn.disposed) return;
        hostTurn = null;
        readyAdmissions = 0;
        admit();
      });
      turn.armed = true;
      installing = false;
      if (firedInline) {
        observeFailure(OutcomeFactory.err("compatibility_rejected", "permanent",
          "Task map host scheduling must defer callbacks.") as Failure);
        void retire();
      }
      // Cancellation can occur inside installation, before its token exists.
      if (turn.disposed) {
        const refused = disposeHostTurn();
        if (refused) observeFailure(refused);
      }
    } catch {
      installing = false;
      turn.disposed = true;
      if (hostTurn === turn) hostTurn = null;
      observeFailure(internalFailure());
      void retire();
    }
  }
  function admit(): void {
    if (pumping || stopping || hostTurn) return;
    pumping = true;
    try {
      while (nextIndex < count && members.size < concurrency && !stopping) {
        if (scheduleTurn && readyAdmissions >= 64) { yieldToHost(); break; }
        const index = nextIndex++, value = inputs[index]!;
        // Retain the input only in its live callback, not the entire batch.
        inputs[index] = undefined as T;
        readyAdmissions += 1;
        const admitted = startBrowserOperation(scope, version, signal => mapper(value, index, signal),
          (label ?? "browser-task-map") + ":" + index);
        if (admitted.outcome !== "ok") { observeFailure(admitted); void retire(); break; }
        const member: Member = {
          handle: admitted.value, terminal: admitted.value.completed.catch(internalFailure),
          expectedCancellation: false, cleanup: null,
        };
        members.set(index, member);
        if (stopping) cancelMember(member);
        void member.terminal.then(outcome => {
          observeMember(member, outcome);
          if (stopping) return;
          if (outcome.outcome !== "ok") { void retire(); return; }
          // A fulfilled callback alone is not a slot: completed includes its
          // accepted ABI publication, so failed retirement cannot recycle it.
          values[index] = outcome.value;
          settledCount += 1;
          members.delete(index);
          admit();
        });
      }
      if (!stopping && settledCount === count) void retire();
    } catch { observeFailure(internalFailure()); void retire(); }
    finally { pumping = false; }
  }
  const owner: BrowserOperationOwner = {
    ancestry: browserOwnerAncestry(scopeKey),
    stop(kind) {
      if (!finished && !published) observeFailure(OutcomeFactory.cancelled({
        kind, phase: "completed", origin_region: scopeKey, origin_task: null,
        timestamp_nanos: 0, message: "Browser task map cancelled.", truncated: false,
      }) as Failure);
      return retire(true);
    },
  };
  BROWSER_OPERATIONS.add(owner);
  admit();
  return OutcomeFactory.ok(Object.freeze({ completed, cancel: () => owner.stop("task_map_cancel") }));
}

function startBrowserTaskStream<T, R>(
  scope: CoreRegionHandle, version: AbiVersion | null,
  source: ReadableStream<T> | BrowserTaskStreamSource<T>, mapper: BrowserTaskMapper<T, R>,
  label: string | undefined, concurrency: number, maxInputs: number,
): BrowserOutcome<BrowserTaskStreamHandle<R>> {
  type Failure = BrowserTaskStreamFailure;
  const invalid = (message: string) => OutcomeFactory.err("compatibility_rejected", "permanent", message) as Failure;
  const internal = (message: string) => OutcomeFactory.err("internal_failure", "unknown", message) as Failure;
  if (typeof mapper !== "function" || (label !== undefined && typeof label !== "string")
      || !Number.isInteger(concurrency) || concurrency < 1 || concurrency > BROWSER_TASK_MAP_LIMITS.maxConcurrency
      || !Number.isSafeInteger(maxInputs) || maxInputs < 1) {
    return invalid("Task stream mapping requires a mapper, concurrency in 1..64, a positive safe maxInputs and an optional string label.");
  }
  const scopeKey = browserWebTransportStateKey(scope);
  const unavailable = () => !browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey);
  if (unavailable()) return OutcomeFactory.err("capability_denied", "transient", "Task stream owner is closing or unavailable.");
  const streamClass = typeof ReadableStream === "function" ? ReadableStream : null;
  const getReader = streamClass?.prototype.getReader;
  const locked = streamClass && Object.getOwnPropertyDescriptor(streamClass.prototype, "locked")?.get;
  if (!streamClass || !getReader || !locked) return invalid("Task stream mapping requires native ReadableStream support.");
  let input: ReadableStream<T>, producer: BrowserTaskStreamSource<T> | null = null;
  let producerClosed: Promise<BrowserOutcome<void>> | null = null;
  let cancelProducer: ((reason?: string) => Promise<BrowserOutcome<void>>) | null = null;
  let reader: ReadableStreamDefaultReader<T> | null = null;
  let read!: () => Promise<ReadableStreamReadResult<T>>;
  let cancelReader!: () => Promise<void>;
  let releaseReader!: () => void;
  let readerTerminal!: Promise<{ readonly error: unknown } | null>;
  let scheduleTurn: ((callback: () => void) => unknown) | null = null;
  let clearTurn: ((handle: unknown) => void) | null = null;
  // Producer receipts remain exact objects, but malformed providers may not
  // turn arbitrary values (or a non-unit success) into accepted retirement.
  function checked(value: BrowserOutcome<void>): BrowserOutcome<void> {
    try {
      if (value?.outcome === "ok" && value.value === undefined) return value;
      if (value?.outcome === "panicked" && typeof value.message === "string") return value;
      if (value?.outcome === "err" && typeof value.failure?.code === "string"
          && typeof value.failure.message === "string" && typeof value.failure.recoverability === "string") return value;
      if (value?.outcome === "cancelled" && typeof value.cancellation?.kind === "string") return value;
    } catch { /* A provider getter is not a trusted terminal receipt. */ }
    return invalid("Task stream producer returned an invalid terminal or cleanup receipt.");
  }
  try {
    let native = false;
    try { Reflect.apply(locked, source, []); native = true; } catch { /* Check the explicit producer contract below. */ }
    if (native) input = source as ReadableStream<T>;
    else {
      producer = source as BrowserTaskStreamSource<T>;
      input = producer.readable;
      const terminal = producer.closed, cancel = producer.cancel;
      if (!terminal || typeof terminal.then !== "function" || typeof cancel !== "function") throw new TypeError();
      producerClosed = Promise.resolve(terminal).then(checked,
        () => internal("Task stream producer completion rejected."));
      cancelProducer = reason => Reflect.apply(cancel, producer, [reason]) as Promise<BrowserOutcome<void>>;
    }
    if (Reflect.apply(locked, input, [])) throw new TypeError();
    const host = defaultGlobalObject(), schedule = host?.setTimeout, clear = host?.clearTimeout;
    if (typeof schedule === "function" && typeof clear === "function") {
      scheduleTurn = callback => Reflect.apply(schedule, host, [callback, 0]);
      clearTurn = handle => { Reflect.apply(clear, host, [handle]); };
    }
    if (unavailable()) return OutcomeFactory.err("capability_denied", "transient", "Task stream owner is closing or unavailable.");
    reader = Reflect.apply(getReader, input, []) as ReadableStreamDefaultReader<T>;
    const prototype = Object.getPrototypeOf(reader) as ReadableStreamDefaultReader<T>;
    const nativeRead = prototype.read, nativeCancel = prototype.cancel, nativeRelease = prototype.releaseLock;
    const nativeClosed = Object.getOwnPropertyDescriptor(prototype, "closed")?.get;
    releaseReader = () => { Reflect.apply(nativeRelease, reader, []); };
    if (!nativeClosed || typeof nativeRead !== "function" || typeof nativeCancel !== "function"
        || typeof nativeRelease !== "function") throw new TypeError();
    read = () => Reflect.apply(nativeRead, reader, []) as Promise<ReadableStreamReadResult<T>>;
    cancelReader = () => Reflect.apply(nativeCancel, reader, ["Browser task stream retired."]) as Promise<void>;
    readerTerminal = Promise.resolve(Reflect.apply(nativeClosed, reader, []) as Promise<void>)
      .then(() => null, error => ({ error }));
  } catch {
    try { releaseReader?.(); } catch { /* No task or producer callback was admitted. */ }
    return invalid("Task stream mapping requires an unlocked native ReadableStream or an explicit readable/closed/cancel producer.");
  }
  interface Member {
    handle: BrowserOperationHandle<R>;
    terminal: Promise<BrowserOutcome<R>>;
    outcome?: BrowserOutcome<R>;
    expectedCancellation: boolean;
    cleanup: Promise<BrowserOutcome<void>> | null;
  }
  interface AdmissionTurn {
    handle: unknown;
    armed: boolean;
    disposed: boolean;
    clearing: boolean;
    refusal: Failure | null;
  }
  const members = new Map<number, Member>();
  const failures: Failure[] = [];
  const failureOrigins = new Set<unknown>();
  const rank = (outcome: Failure) => outcome.outcome === "panicked" ? 3 : outcome.outcome === "cancelled" ? 2 : 1;
  let failure: Failure | null = null;
  let nextIndex = 0, nextOutput = 0, readyAdmissions = 0;
  let started = false, sourceDone = false, stopping = false, finished = false, published = false;
  let pumping = false, consumerCancelled = false, readerReleased = false;
  let pendingRead: Promise<void> | null = null;
  let nativeCancellation: Promise<Failure | null> | null = null;
  let producerCancellation: Promise<BrowserOutcome<void>> | null = null;
  let producerOutcome: BrowserOutcome<void> | null = null;
  let producerCancelOutcome: BrowserOutcome<void> | null = null;
  let producerWake: (() => void) | null = null;
  let hostTurn: AdmissionTurn | null = null;
  let attempt: Promise<BrowserOutcome<void>> | null = null;
  let demand: (() => void) | null = null;
  let controller!: ReadableStreamDefaultController<R>;
  let publish!: (outcome: BrowserTaskStreamCompletion) => void;
  const closed = new Promise<BrowserTaskStreamCompletion>(resolve => { publish = resolve; });
  function note(outcome: Failure, prefer = false, origin: unknown = outcome): void {
    if (published) return;
    // Repeated refusal attempts at the same resource do not grow retained
    // diagnostics without bound while an independent producer is still live.
    if (!failureOrigins.has(origin)) {
      failureOrigins.add(origin);
      if (!failures.includes(outcome)) failures.push(outcome);
    }
    if (!failure || rank(outcome) > rank(failure) || prefer && rank(outcome) === rank(failure)) failure = outcome;
  }
  function observeMember(member: Member, outcome: BrowserOutcome<R>): void {
    member.outcome = outcome;
    if (outcome.outcome !== "ok" && !(member.expectedCancellation && outcome.outcome === "cancelled"
        && outcome.cancellation.kind === "operation_cancel")) note(outcome);
  }
  function cancelMember(member: Member): Promise<BrowserOutcome<void>> {
    if (member.cleanup) return member.cleanup;
    member.expectedCancellation ||= member.outcome === undefined;
    let resolve!: (outcome: BrowserOutcome<void>) => void;
    member.cleanup = new Promise(done => { resolve = done; });
    try { void Promise.resolve(member.handle.cancel()).then(resolve, () => resolve(internal("Task stream mapper retirement rejected."))); }
    catch { resolve(internal("Task stream mapper retirement threw.")); }
    return member.cleanup;
  }
  function disposeHostTurn(retry = false): Failure | null {
    const turn = hostTurn;
    if (!turn) return null;
    turn.disposed = true;
    if (turn.armed && !turn.clearing && (turn.refusal === null || retry)) {
      turn.clearing = true;
      try {
        clearTurn!(turn.handle);
        turn.refusal = null;
        if (hostTurn === turn) hostTurn = null;
      } catch {
        turn.refusal = internal("Task stream scheduling cleanup failed; retry cancellation or owner closeAsync.");
      } finally { turn.clearing = false; }
    }
    return turn.refusal;
  }
  function beginCancellation(retry: boolean): void {
    stopping = true;
    const timerRefusal = disposeHostTurn(retry);
    if (timerRefusal) note(timerRefusal, false, "scheduler");
    // Publish both receipts before invoking either provider. A producer may
    // require native cancellation to start before its independent join resolves.
    nativeCancellation ??= Promise.resolve().then(cancelReader).then(() => null, async error => {
      const terminal = await readerTerminal;
      // Native cancellation of an already-errored stream only rethrows that
      // stored source error. It is not a new failure of a cleanup callback.
      return terminal && Object.is(terminal.error, error) ? null : internal("Task stream native source cancellation rejected.");
    });
    if (cancelProducer && producerCancellation === null) {
      producerCancelOutcome = null;
      producerCancellation = Promise.resolve().then(() => cancelProducer!("Browser task stream retired."))
        .then(checked, () => internal("Task stream producer cancellation rejected.")).then(outcome => {
          producerCancelOutcome = outcome;
          wakeProducer();
          return outcome;
        });
    }
    for (const member of members.values()) cancelMember(member);
  }
  function wakeProducer(): void {
    const wake = producerWake;
    producerWake = null;
    wake?.();
  }
  async function joinProducer(): Promise<BrowserOutcome<void> | null> {
    if (!producerClosed) return OutcomeFactory.ok(undefined);
    for (;;) {
      if (producerOutcome) return producerOutcome;
      // A refused cancellation is actionable even if the producer cannot
      // publish closed until its next cleanup attempt. Keep the owner and the
      // terminal promise pending, but do not make cancel()/closeAsync() hang.
      if (stopping && producerCancelOutcome && producerCancelOutcome.outcome !== "ok"
          && producerCancelOutcome.outcome !== "cancelled") return null;
      await new Promise<void>(resolve => { producerWake = resolve; });
    }
  }
  function completionSnapshot(): BrowserTaskStreamCompletion {
    return Object.freeze(Object.defineProperty({ ...(failure ?? OutcomeFactory.ok(undefined)) }, "failures", {
      value: Object.freeze(failures.slice()), enumerable: false,
    })) as BrowserTaskStreamCompletion;
  }
  function publishTerminal(): void {
    if (published) return;
    published = true;
    const outcome = completionSnapshot();
    if (!consumerCancelled) {
      if (outcome.outcome === "ok") controller.close();
      else controller.error(new BrowserTaskStreamError(outcome));
    }
    const wake = demand;
    demand = null;
    wake?.();
    publish(outcome);
  }
  function retire(cancel = false, retry = false): Promise<BrowserOutcome<void>> {
    if (finished) return Promise.resolve(OutcomeFactory.ok(undefined));
    // Even an EOF drain waiting for producer.closed must remain cancellable.
    if (attempt) {
      if (cancel) beginCancellation(retry);
      return attempt;
    }
    let resolve!: (outcome: BrowserOutcome<void>) => void;
    const current = new Promise<BrowserOutcome<void>>(done => { resolve = done; });
    attempt = current;
    if (cancel) beginCancellation(retry);
    void (async () => {
      await Promise.resolve(); // Include a task whose admission reentered owner close.
      let receipt: BrowserOutcome<void>;
      try {
        const terminal = await joinProducer();
        if (terminal && terminal.outcome !== "ok" && !(stopping && terminal.outcome === "cancelled")) note(terminal, true);
        // Source closure or callback failure may have started cancellation
        // while the independent producer receipt was pending.
        await pendingRead;
        const pending = [...members.values()];
        const cancellations = stopping ? await Promise.all(pending.map(cancelMember)) : [];
        const outcomes = await Promise.all(pending.map(member => member.terminal));
        for (let index = 0; index < pending.length; index += 1) observeMember(pending[index]!, outcomes[index]!);
        const producerReceipt = producerCancellation ? await producerCancellation : OutcomeFactory.ok(undefined);
        let refused: Failure | null = disposeHostTurn(false);
        const refuse = (outcome: Failure, origin: unknown = outcome) => {
          note(outcome, false, origin);
          if (!refused || rank(outcome) > rank(refused)) refused = outcome;
        };
        if (refused) note(refused, false, "scheduler");
        for (let index = 0; index < cancellations.length; index += 1) {
          const result = cancellations[index]!;
          if (result.outcome !== "ok") refuse(result, pending[index]);
        }
        if (producerReceipt.outcome !== "ok" && producerReceipt.outcome !== "cancelled") refuse(producerReceipt, "producer_cleanup");
        if (terminal === null) {
          receipt = refused ?? internal("Task stream producer has not confirmed retirement.");
        } else {
          const nativeRefusal = nativeCancellation ? await nativeCancellation : null;
          if (nativeRefusal) {
            note(nativeRefusal);
            // An explicit producer's accepted cleanup receipt can prove its
            // independent work retired even if the native adapter rejected.
            if (!cancelProducer || producerReceipt.outcome !== "ok") refuse(nativeRefusal);
          }
          if (!readerReleased) {
            try { releaseReader(); readerReleased = true; }
            catch { refuse(internal("Task stream input lock release failed."), "reader_release"); }
          }
          receipt = refused ?? OutcomeFactory.ok(undefined);
          if (receipt.outcome === "ok") {
            finished = true;
            members.clear();
            BROWSER_OPERATIONS.delete(owner);
          }
          publishTerminal();
        }
      } catch {
        receipt = internal("Task stream completion or retirement failed.");
        note(receipt as Failure, false, "retirement");
        publishTerminal();
      } finally {
        for (const member of members.values()) member.cleanup = null;
        producerCancellation = null;
        if (attempt === current) attempt = null;
      }
      resolve(receipt);
    })();
    return current;
  }
  function yieldToHost(): void {
    const turn: AdmissionTurn = { handle: undefined, armed: false, disposed: false, clearing: false, refusal: null };
    hostTurn = turn;
    let installing = true, firedInline = false;
    try {
      turn.handle = scheduleTurn!(() => {
        if (installing) { firedInline = true; return; }
        if (hostTurn !== turn || turn.disposed) return;
        hostTurn = null;
        readyAdmissions = 0;
        pump();
      });
      turn.armed = true;
      installing = false;
      if (firedInline) {
        note(invalid("Task stream host scheduling must defer callbacks."));
        void retire(true);
      }
      if (turn.disposed) {
        const refused = disposeHostTurn();
        if (refused) note(refused, false, "scheduler");
      }
    } catch {
      installing = false;
      turn.disposed = true;
      if (hostTurn === turn) hostTurn = null;
      note(internal("Task stream host scheduling failed."));
      void retire(true);
    }
  }
  function pump(): void {
    if (pumping || stopping || finished) return;
    pumping = true;
    try {
      const member = members.get(nextOutput);
      if (demand && member?.outcome?.outcome === "ok") {
        const wake = demand;
        demand = null;
        members.delete(nextOutput++);
        controller.enqueue(member.outcome.value);
        wake();
      }
      if (sourceDone && members.size === 0) { void retire(); return; }
      // One pending read owns one window credit. Retired but unread mapper
      // results retain their credits, including behind a slow first mapper.
      if (!started || sourceDone || pendingRead || hostTurn || members.size >= concurrency) return;
      if (scheduleTurn && readyAdmissions >= 64) { yieldToHost(); return; }
      const current = Promise.resolve().then(() => stopping ? { done: true as const, value: undefined } : read()).then(result => {
        if (stopping || finished) return;
        if (result.done) { sourceDone = true; return; }
        if (nextIndex >= maxInputs) { note(invalid("Task stream source exceeded maxInputs; the extra value was not admitted.")); void retire(true); return; }
        const index = nextIndex++, value = result.value;
        readyAdmissions += 1;
        const admitted = startBrowserOperation(scope, version, signal => mapper(value, index, signal),
          (label ?? "browser-task-stream") + ":" + index);
        if (admitted.outcome !== "ok") { note(admitted); void retire(true); return; }
        const member: Member = {
          handle: admitted.value, terminal: admitted.value.completed.catch(() => internal("Task stream mapper completion rejected.")),
          expectedCancellation: false, cleanup: null,
        };
        members.set(index, member);
        if (stopping) cancelMember(member);
        void member.terminal.then(outcome => {
          observeMember(member, outcome);
          if (stopping) return;
          if (outcome.outcome !== "ok") { void retire(true); return; }
          pump();
        });
      }, () => {
        if (!stopping && !finished) {
          note(internal("Task stream source read failed."));
          void retire(true);
        }
      }).finally(() => {
        if (pendingRead === current) pendingRead = null;
        pump();
      });
      pendingRead = current;
    } catch {
      note(internal("Task stream input admission or output delivery failed."));
      void retire(true);
    } finally { pumping = false; }
  }
  const owner: BrowserOperationOwner = {
    ancestry: browserOwnerAncestry(scopeKey),
    stop(kind) {
      if (!finished && !published) note(OutcomeFactory.cancelled({
        kind, phase: "completed", origin_region: scopeKey, origin_task: null,
        timestamp_nanos: 0, message: "Browser task stream cancelled.", truncated: false,
      }) as Failure, false, "owner");
      return retire(true, true);
    },
  };
  const readable = new streamClass<R>({
    start(value) { controller = value; },
    pull() {
      started = true;
      return new Promise<void>(resolve => { demand = resolve; pump(); });
    },
    async cancel() {
      consumerCancelled = true;
      const receipt = await owner.stop("task_stream_consumer_cancel");
      if (receipt.outcome !== "ok" && !published) throw new BrowserTaskStreamError(completionSnapshot());
      const outcome = await closed;
      if (receipt.outcome !== "ok" || outcome.failures.some(value => value.outcome === "err" || value.outcome === "panicked")) {
        throw new BrowserTaskStreamError(outcome);
      }
    },
  }, { highWaterMark: 0 });
  BROWSER_OPERATIONS.add(owner);
  void readerTerminal.then(terminal => {
    if (terminal && !readerReleased && !stopping && !finished) {
      note(internal("Task stream source read failed."));
      void retire(true);
    }
  });
  if (producerClosed) void producerClosed.then(outcome => {
    producerOutcome = outcome;
    wakeProducer();
    if (outcome.outcome !== "ok") {
      if (!(stopping && outcome.outcome === "cancelled")) note(outcome, true);
      if (!stopping && !finished) void retire(true);
    }
  });
  if (unavailable()) void owner.stop("scope_close");
  return OutcomeFactory.ok(Object.freeze({ readable, closed, cancel: () => owner.stop("task_stream_cancel") }));
}

function startBrowserTaskChannel<T>(
  scope: CoreRegionHandle, version: AbiVersion | null, label: string | undefined,
  capacity: number, maxPendingSends: number, maxPendingReceives: number,
): BrowserOutcome<BrowserTaskChannel<T>> {
  type Failure = Exclude<BrowserOutcome<never>, { outcome: "ok" }>;
  type Read = BrowserTaskChannelRead<T>;
  type Permit = BrowserTaskChannelPermit<T>;
  const invalid = (message: string) => OutcomeFactory.err("compatibility_rejected", "permanent", message) as Failure;
  const internal = () => OutcomeFactory.err("internal_failure", "unknown", "Task channel completion or cleanup failed.") as Failure;
  if ((label !== undefined && typeof label !== "string")
      || !Number.isInteger(capacity) || capacity < 1 || capacity > BROWSER_TASK_CHANNEL_LIMITS.maxCapacity
      || !Number.isInteger(maxPendingSends) || maxPendingSends < 0 || maxPendingSends > BROWSER_TASK_CHANNEL_LIMITS.maxPendingSends
      || !Number.isInteger(maxPendingReceives) || maxPendingReceives < 0 || maxPendingReceives > BROWSER_TASK_CHANNEL_LIMITS.maxPendingReceives) {
    return invalid("Task channels require capacity in 1..65536, pending wait limits in 0..64 and an optional string label.");
  }
  const scopeKey = browserWebTransportStateKey(scope);
  const unavailable = () => !browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey);
  if (unavailable()) return OutcomeFactory.err("capability_denied", "transient", "Task channel owner is closing or unavailable.");
  const signalClass = typeof AbortSignal === "function" ? AbortSignal : null;
  const anySignal = signalClass?.any;
  const aborted = signalClass && Object.getOwnPropertyDescriptor(signalClass.prototype, "aborted")?.get;
  const targetClass = typeof EventTarget === "function" ? EventTarget : null;
  const addListener = targetClass?.prototype.addEventListener;
  const removeListener = targetClass?.prototype.removeEventListener;
  let scheduleTurn: ((callback: () => void) => unknown) | null = null;
  let clearTurn: ((handle: unknown) => void) | null = null;
  try {
    const host = defaultGlobalObject();
    const schedule = host?.setTimeout, clear = host?.clearTimeout;
    if (typeof schedule === "function" && typeof clear === "function") {
      scheduleTurn = callback => Reflect.apply(schedule, host, [callback, 0]);
      clearTurn = handle => { Reflect.apply(clear, host, [handle]); };
    }
  } catch { return invalid("Task channel host scheduling is unavailable."); }
  interface Binding {
    done: boolean; installing: boolean; cleaning: boolean; released: boolean;
    signal: AbortSignal | null; listener: (() => void) | null; refusal: Failure | null;
    forget(): void;
    release(): void;
  }
  interface Waiter<R> extends Binding { resolve(outcome: BrowserOutcome<R>): void; }
  type Sender = { kind: "send"; waiter: Waiter<void>; value: T | undefined }
    | { kind: "reserve"; waiter: Waiter<Permit> };
  interface Reservation { active: boolean; revoked: Failure | null; }
  interface Turn {
    handle: unknown; armed: boolean; disposed: boolean; clearing: boolean; refusal: Failure | null;
  }
  const buffer: (T | undefined)[] = new Array(capacity);
  let head = 0, size = 0;
  const sends = new Set<Sender>();
  const reservations = new Set<Reservation>();
  const receives = new Set<Waiter<Read>>();
  const bindings = new Set<Binding>();
  let sendSlots = 0, receiveSlots = 0, readyCommits = 0;
  let senderClosed = false, aborting = false, ended = false, pumping = false, cancellationRequested = false;
  let finished = false, published = false, admissionFailed = false;
  let operation: BrowserOperationHandle<void> | null = null;
  let failure: Failure | null = null, turn: Turn | null = null;
  let attempt: Promise<BrowserOutcome<void>> | null = null;
  let finishBody!: () => void, publish!: (outcome: BrowserOutcome<void>) => void;
  const body = new Promise<void>(resolve => { finishBody = resolve; });
  const completed = new Promise<BrowserOutcome<void>>(resolve => { publish = resolve; });
  const rank = (outcome: Failure) => outcome.outcome === "panicked" ? 3 : outcome.outcome === "cancelled" ? 2 : 1;
  const observe = (outcome: Failure) => { if (failure === null || rank(outcome) > rank(failure)) failure = outcome; };
  const cancellation = (kind: string) => OutcomeFactory.cancelled({
    kind, phase: "completed", origin_region: scopeKey, origin_task: null,
    timestamp_nanos: 0, message: "Browser task channel operation cancelled.", truncated: false,
  }) as Failure;
  const senderClosedFailure = () => OutcomeFactory.err("invalid_handle", "permanent", "Task channel sender is closed.") as Failure;
  const eof = () => OutcomeFactory.ok(Object.freeze({ done: true }) as Read);
  const take = (): T => {
    const value = buffer[head] as T;
    buffer[head] = undefined;
    head = (head + 1) % capacity;
    size -= 1;
    return value;
  };
  const put = (value: T) => { buffer[(head + size) % capacity] = value; size += 1; };
  const hasCapacity = () => size + reservations.size < capacity;
  function grant(): Permit {
    const reservation: Reservation = { active: true, revoked: null };
    reservations.add(reservation);
    return Object.freeze({
      commit(value: T): BrowserOutcome<void> {
        if (!reservation.active) return reservation.revoked ?? OutcomeFactory.err(
          "invalid_handle", "permanent", "Task channel reservation was already committed or released.");
        const refused = waitFailure(null, "task_channel_cancel");
        if (refused) return refused;
        // This already-owned credit becomes buffered data before any host
        // cleanup or delivery can reenter. Sender closure does not revoke it.
        reservation.active = false;
        reservations.delete(reservation);
        put(value);
        pump();
        return OutcomeFactory.ok(undefined);
      },
      release(): BrowserOutcome<void> {
        if (!reservation.active) return OutcomeFactory.ok(undefined);
        waitFailure(null, "task_channel_cancel");
        if (reservation.active) {
          reservation.active = false;
          reservations.delete(reservation);
          pump();
        }
        return OutcomeFactory.ok(undefined);
      },
    });
  }
  function release(binding: Binding): void {
    if (binding.released) return;
    binding.released = true;
    binding.release();
    bindings.delete(binding);
  }
  function cleanup(binding: Binding, retry = false): Failure | null {
    if (binding.released || binding.installing || binding.cleaning) return binding.refusal;
    if (binding.refusal && !retry) return binding.refusal;
    if (!binding.listener) { release(binding); return null; }
    binding.cleaning = true;
    try {
      Reflect.apply(removeListener!, binding.signal, ["abort", binding.listener]);
      binding.refusal = null;
      release(binding);
    } catch {
      binding.refusal = OutcomeFactory.err("internal_failure", "transient",
        "Task channel signal cleanup failed; retry cancellation or owner closeAsync.") as Failure;
    } finally { binding.cleaning = false; }
    return binding.refusal;
  }
  function settle<R>(waiter: Waiter<R>, outcome: BrowserOutcome<R>): void {
    if (waiter.done) return;
    // Delivery/admission linearizes before any host cleanup can reenter. A late
    // abort or refused listener removal cannot retract this exact result.
    waiter.done = true;
    waiter.forget();
    waiter.resolve(outcome);
    const refused = cleanup(waiter);
    if (refused) stopWithFailure(refused);
  }
  function rejectSender(sender: Sender, outcome: Failure): void {
    if (sender.kind === "send") settle(sender.waiter, outcome);
    else settle(sender.waiter, outcome);
  }
  function disposeTurn(retry = false): Failure | null {
    const current = turn;
    if (!current) return null;
    current.disposed = true;
    if (current.armed && !current.clearing && (current.refusal === null || retry)) {
      current.clearing = true;
      try {
        clearTurn!(current.handle);
        current.refusal = null;
        if (turn === current) turn = null;
      } catch {
        current.refusal = OutcomeFactory.err("internal_failure", "transient",
          "Task channel scheduling cleanup failed; retry cancellation or owner closeAsync.") as Failure;
      } finally { current.clearing = false; }
    }
    return current.refusal;
  }
  function stopWithFailure(outcome: Failure): void {
    observe(outcome);
    if (!aborting) {
      aborting = true;
      senderClosed = true;
      ended = true;
      buffer.length = 0;
      head = 0; size = 0;
      for (const reservation of reservations) {
        reservation.active = false;
        reservation.revoked = failure!;
      }
      reservations.clear();
      const refused = disposeTurn();
      if (refused) observe(refused);
      for (const sender of [...sends]) rejectSender(sender, failure!);
      for (const waiter of [...receives]) settle(waiter, failure!);
      finishBody();
    }
    void retire();
  }
  function retire(retry = false): Promise<BrowserOutcome<void>> {
    if (finished) return Promise.resolve(OutcomeFactory.ok(undefined));
    if (attempt) return attempt;
    // Also covers close reentered synchronously by task admission or listener
    // registration: their late handles exist before this snapshot runs.
    const current = Promise.resolve().then(async (): Promise<BrowserOutcome<void>> => {
      let receipt: BrowserOutcome<void> = OutcomeFactory.ok(undefined);
      try {
        if (admissionFailed) return receipt;
        const timerRefusal = disposeTurn(retry);
        if (timerRefusal) observe(timerRefusal);
        for (const binding of bindings) {
          if (binding.done) {
            const refused = cleanup(binding, retry);
            if (refused) observe(refused);
          }
        }
        const live = operation;
        if (!live) throw new Error();
        const joinCleanup = aborting || retry;
        if (joinCleanup) receipt = await live.cancel();
        const terminal = await live.completed;
        if (terminal.outcome !== "ok"
            && !(aborting && terminal.outcome === "cancelled" && terminal.cancellation.kind === "operation_cancel")) observe(terminal);
        // Owner cancellation may race a graceful drain after its initial
        // snapshot. Join the actual cleanup receipt; a cancelled terminal
        // alone says nothing about whether ABI retirement was accepted.
        if (!joinCleanup && cancellationRequested) receipt = await live.cancel();
        else if (!joinCleanup && terminal.outcome !== "ok") receipt = terminal;
        const refusals = [...bindings].map(binding => binding.refusal).filter((value): value is Failure => value !== null);
        if (turn?.refusal) refusals.push(turn.refusal);
        if (bindings.size && refusals.length === 0) refusals.push(internal());
        for (const refused of refusals) {
          observe(refused);
          if (receipt.outcome === "ok" || rank(refused) > rank(receipt)) receipt = refused;
        }
        if (receipt.outcome !== "ok") observe(receipt);
        else { finished = true; BROWSER_OPERATIONS.delete(owner); }
        if (!published) { published = true; publish(failure ?? OutcomeFactory.ok(undefined)); }
        return receipt;
      } catch {
        const refused = internal();
        observe(refused);
        if (!published) { published = true; publish(failure!); }
        return refused;
      } finally { if (attempt === current) attempt = null; }
    });
    attempt = current;
    return current;
  }
  function yieldToHost(): void {
    const current: Turn = { handle: undefined, armed: false, disposed: false, clearing: false, refusal: null };
    turn = current;
    let installing = true, inline = false;
    try {
      current.handle = scheduleTurn!(() => {
        if (installing) { inline = true; return; }
        if (turn !== current || current.disposed) return;
        turn = null;
        readyCommits = 0;
        pump();
      });
      current.armed = true;
      installing = false;
      if (inline) stopWithFailure(invalid("Task channel host scheduling must defer callbacks."));
      if (current.disposed) {
        const refused = disposeTurn();
        if (refused) stopWithFailure(refused);
      }
    } catch {
      installing = false;
      current.disposed = true;
      if (turn === current) turn = null;
      stopWithFailure(internal());
    }
  }
  function pump(): void {
    if (pumping || aborting) return;
    pumping = true;
    try {
      while (!aborting && !turn) {
        const receiver = receives.values().next().value as Waiter<Read> | undefined;
        const sender = sends.values().next().value as Sender | undefined;
        const canReceive = receiver && !receiver.installing && size > 0;
        const canSend = sender && !sender.waiter.installing && !senderClosed && hasCapacity();
        if (!canReceive && !canSend) break;
        if (scheduleTurn && readyCommits >= 64) { yieldToHost(); break; }
        readyCommits += 1;
        if (canReceive) settle(receiver!, OutcomeFactory.ok(Object.freeze({ done: false, value: take() }) as Read));
        else if (sender) {
          if (sender.kind === "send") {
            put(sender.value as T);
            settle(sender.waiter, OutcomeFactory.ok(undefined));
          } else settle(sender.waiter, OutcomeFactory.ok(grant()));
        }
      }
      if (!aborting && senderClosed && size === 0 && reservations.size === 0) {
        for (const receiver of [...receives]) settle(receiver, eof());
        if (!aborting && !ended) {
          ended = true;
          const refused = disposeTurn();
          if (refused) stopWithFailure(refused);
          finishBody();
          void retire();
        }
      }
    } finally { pumping = false; }
  }
  function checkedSignal(options: BrowserTaskChannelWaitOptions): BrowserOutcome<AbortSignal | null> {
    try {
      const supplied = options.signal;
      if (supplied == null) return OutcomeFactory.ok(null);
      if (!signalClass || typeof anySignal !== "function" || !aborted || !addListener || !removeListener
          || Object.getPrototypeOf(supplied) !== signalClass.prototype
          || Object.getOwnPropertyDescriptor(supplied, "aborted") || Object.getOwnPropertyDescriptor(supplied, "reason")) {
        return invalid("Task channel waits require an unmodified same-realm native AbortSignal.");
      }
      Reflect.apply(aborted, supplied, []);
      return OutcomeFactory.ok(Reflect.apply(anySignal, signalClass, [[supplied]]) as AbortSignal);
    } catch { return invalid("Invalid task channel wait options or signal."); }
  }
  function waitFailure(signal: AbortSignal | null, kind: string): Failure | null {
    if (!finished && unavailable()) void owner.stop("scope_close");
    if (failure) return failure;
    if (signal && Reflect.apply(aborted!, signal, [])) return cancellation(kind);
    return null;
  }
  function park<R>(signal: AbortSignal | null, kind: string,
    enqueue: (waiter: Waiter<R>) => void, forget: (waiter: Waiter<R>) => void, releaseSlot: () => void,
  ): Promise<BrowserOutcome<R>> {
    let resolve!: (outcome: BrowserOutcome<R>) => void;
    const promise = new Promise<BrowserOutcome<R>>(done => { resolve = done; });
    const waiter: Waiter<R> = {
      done: false, installing: signal !== null, cleaning: false, released: false,
      signal, listener: null, refusal: null, resolve,
      forget: () => forget(waiter), release: releaseSlot,
    };
    enqueue(waiter);
    if (signal) {
      waiter.listener = () => { settle(waiter, cancellation(kind)); pump(); };
      bindings.add(waiter);
      try { Reflect.apply(addListener!, signal, ["abort", waiter.listener, { once: true }]); }
      catch { settle(waiter, internal()); }
      finally { waiter.installing = false; }
      if (waiter.done) {
        const refused = cleanup(waiter);
        if (refused) stopWithFailure(refused);
      } else if (Reflect.apply(aborted!, signal, [])) waiter.listener();
    }
    pump();
    return promise;
  }
  const owner: BrowserOperationOwner = {
    ancestry: browserOwnerAncestry(scopeKey),
    stop(kind) {
      cancellationRequested = true;
      if (!finished && !published) stopWithFailure(cancellation(kind));
      return retire(true);
    },
  };
  BROWSER_OPERATIONS.add(owner);
  let admitted: BrowserOutcome<BrowserOperationHandle<void>>;
  try { admitted = startBrowserOperation(scope, version, () => body, label ?? "browser-task-channel"); }
  catch { admitted = internal(); }
  if (admitted.outcome !== "ok") {
    admissionFailed = true;
    finished = true;
    BROWSER_OPERATIONS.delete(owner);
    finishBody();
    return admitted;
  }
  operation = admitted.value;
  void operation.completed.then(outcome => {
    if (outcome.outcome !== "ok" && !aborting) stopWithFailure(outcome);
    else if (ended) void retire();
  }, () => stopWithFailure(internal()));
  if (unavailable()) void owner.stop("scope_close");
  return OutcomeFactory.ok(Object.freeze({
    completed,
    cancel: () => owner.stop("task_channel_cancel"),
    closeSender(): BrowserOutcome<void> {
      const refused = waitFailure(null, "task_channel_cancel");
      if (refused) return refused;
      senderClosed = true;
      for (const sender of [...sends]) rejectSender(sender, senderClosedFailure());
      pump();
      return failure ?? OutcomeFactory.ok(undefined);
    },
    send(value: T, options: BrowserTaskChannelWaitOptions = {}): Promise<BrowserOutcome<void>> {
      const checked = checkedSignal(options);
      if (checked.outcome !== "ok") return Promise.resolve(checked);
      const signal = checked.value;
      const refused = waitFailure(signal, "task_channel_send_signal");
      if (refused) return Promise.resolve(refused);
      if (senderClosed) return Promise.resolve(senderClosedFailure());
      if (!pumping && !turn && sends.size === 0 && hasCapacity() && (!scheduleTurn || readyCommits < 64)) {
        put(value); readyCommits += 1; pump();
        return Promise.resolve(OutcomeFactory.ok(undefined));
      }
      // A zero wait limit must not strand an exhausted fairness budget. Own
      // the host turn even when this call cannot park and must be retried.
      if (!pumping && !turn && sends.size === 0 && hasCapacity() && scheduleTurn && readyCommits >= 64) yieldToHost();
      const afterYield = waitFailure(signal, "task_channel_send_signal");
      if (afterYield) return Promise.resolve(afterYield);
      if (senderClosed) return Promise.resolve(senderClosedFailure());
      if (sendSlots >= maxPendingSends) return Promise.resolve(OutcomeFactory.err(
        "capability_denied", "transient", "Task channel pending send/reserve limit reached."));
      sendSlots += 1;
      let pending!: Sender;
      return park<void>(signal, "task_channel_send_signal", waiter => {
        pending = { kind: "send", waiter, value }; sends.add(pending);
      }, () => {
        // Retried listener cleanup may retain the waiter, never its payload.
        if (pending.kind === "send") pending.value = undefined;
        sends.delete(pending);
      }, () => { sendSlots -= 1; });
    },
    reserve(options: BrowserTaskChannelWaitOptions = {}): Promise<BrowserOutcome<Permit>> {
      const checked = checkedSignal(options);
      if (checked.outcome !== "ok") return Promise.resolve(checked);
      const signal = checked.value;
      const refused = waitFailure(signal, "task_channel_reserve_signal");
      if (refused) return Promise.resolve(refused);
      if (senderClosed) return Promise.resolve(senderClosedFailure());
      if (!pumping && !turn && sends.size === 0 && hasCapacity() && (!scheduleTurn || readyCommits < 64)) {
        const permit = grant(); readyCommits += 1;
        return Promise.resolve(OutcomeFactory.ok(permit));
      }
      if (!pumping && !turn && sends.size === 0 && hasCapacity() && scheduleTurn && readyCommits >= 64) yieldToHost();
      const afterYield = waitFailure(signal, "task_channel_reserve_signal");
      if (afterYield) return Promise.resolve(afterYield);
      if (senderClosed) return Promise.resolve(senderClosedFailure());
      if (sendSlots >= maxPendingSends) return Promise.resolve(OutcomeFactory.err(
        "capability_denied", "transient", "Task channel pending send/reserve limit reached."));
      sendSlots += 1;
      let pending!: Sender;
      return park<Permit>(signal, "task_channel_reserve_signal", waiter => {
        pending = { kind: "reserve", waiter }; sends.add(pending);
      }, () => { sends.delete(pending); }, () => { sendSlots -= 1; });
    },
    receive(options: BrowserTaskChannelWaitOptions = {}): Promise<BrowserOutcome<Read>> {
      const checked = checkedSignal(options);
      if (checked.outcome !== "ok") return Promise.resolve(checked);
      const signal = checked.value;
      const refused = waitFailure(signal, "task_channel_receive_signal");
      if (refused) return Promise.resolve(refused);
      if (!pumping && !turn && receives.size === 0 && size > 0 && (!scheduleTurn || readyCommits < 64)) {
        const value = take(); readyCommits += 1; pump();
        return Promise.resolve(OutcomeFactory.ok(Object.freeze({ done: false, value }) as Read));
      }
      if (senderClosed && size === 0 && reservations.size === 0) return Promise.resolve(eof());
      if (!pumping && !turn && receives.size === 0 && size > 0 && scheduleTurn && readyCommits >= 64) yieldToHost();
      const afterYield = waitFailure(signal, "task_channel_receive_signal");
      if (afterYield) return Promise.resolve(afterYield);
      if (senderClosed && size === 0 && reservations.size === 0) return Promise.resolve(eof());
      if (receiveSlots >= maxPendingReceives) return Promise.resolve(OutcomeFactory.err(
        "capability_denied", "transient", "Task channel pending receive limit reached."));
      receiveSlots += 1;
      return park<Read>(signal, "task_channel_receive_signal", waiter => { receives.add(waiter); },
        waiter => { receives.delete(waiter); }, () => { receiveSlots -= 1; });
    },
  }));
}

async function stopBrowserOperations(
  owners: Set<string>, kind: string, released = false,
): Promise<BrowserOutcome<void>> {
  const receipts = await Promise.all([...BROWSER_OPERATIONS]
    .filter(operation => {
      for (const key of operation.ancestry) if (owners.has(key)) return true;
      return false;
    })
    .map(operation => operation.stop(kind, released)));
  return receipts.find(receipt => receipt.outcome !== "ok") ?? OutcomeFactory.ok(undefined);
}

async function drainBrowserOwnerResources(ownerKeys: Set<string>, kind: string): Promise<BrowserOutcome<void>> {
  // Start all cancellations before waiting on a host. Fetch cleanup may
  // itself depend on a message endpoint reaching its terminal state. Pipes
  // enter native shutdown before their independently owned sources are stopped.
  const receipts = await Promise.all([
    stopBrowserOperations(ownerKeys, kind),
    SDK_STREAM_PIPES.drainScopes(ownerKeys, kind),
    SDK_BYTE_PIPES.drainScopes(ownerKeys, kind),
    drainOwnedWebTransports(ownerKeys, kind),
    SDK_FETCHES.drainScopes(ownerKeys, kind),
    SDK_WEBSOCKETS.drainScopes(ownerKeys, kind),
    drainOwnedBrowserMessageStreams(ownerKeys, kind),
  ]);
  return receipts.find((receipt) => receipt.outcome !== "ok") ?? OutcomeFactory.ok(undefined);
}

function closeFetchOwnerAsync(
  owner: CoreRegionHandle | CoreRuntimeHandle,
  version: AbiVersion | null,
  kind: "scope_close" | "runtime_close",
): Promise<BrowserOutcome<void>> {
  const ownerKey = browserWebTransportStateKey(owner);
  const pending = FETCH_OWNER_CLOSES.get(ownerKey);
  if (pending) return pending;
  let resolve!: (outcome: BrowserOutcome<void>) => void;
  const attempt = new Promise<BrowserOutcome<void>>((done) => { resolve = done; });
  // Publish the ancestry fence and shared receipt before cancellation can
  // invoke host callbacks. New descendant scopes inherit this same fence.
  FETCH_OWNER_CLOSES.set(ownerKey, attempt);
  void (async () => {
    try {
      let drained = await drainBrowserOwnerResources(collectOwnedRegionKeys(ownerKey), kind);
      if (drained.outcome !== "ok") { resolve(drained); return; }
      // An already-admitted task can reenter close while taskSpawn is still
      // returning, before its JS ownership record exists. That stack has now
      // unwound; sweep it before consulting the actual ABI ledger barrier.
      drained = await drainBrowserOwnerResources(collectOwnedRegionKeys(ownerKey), kind);
      if (drained.outcome !== "ok") { resolve(drained); return; }
      const closed = kind === "runtime_close"
        ? runtimeClose(owner as CoreRuntimeHandle, version)
        : scopeClose(owner as CoreRegionHandle, version);
      if (closed.outcome === "ok") {
        if (kind === "runtime_close") cleanupRuntimeOwnedWebTransports(owner as CoreRuntimeHandle);
        else cleanupScopeOwnedWebTransports(owner as CoreRegionHandle);
      }
      resolve(closed);
    } catch (error) {
      resolve(ownerCloseFailure(`${kind}_async`, error));
    } finally {
      // Other owners can still be draining ancestors or descendants. Remove
      // only this attempt; a refused close leaves authority/lineage intact.
      if (FETCH_OWNER_CLOSES.get(ownerKey) === attempt) FETCH_OWNER_CLOSES.delete(ownerKey);
    }
  })();
  return attempt;
}

function createBrowserWebTransportState(
  handle: CoreTaskHandle,
  consumerVersion: AbiVersion | null,
  session: BrowserWebTransportSessionLike,
  scopeKey: string,
  ownerKeys: Set<string>,
  initiallyStopped = false,
): BrowserWebTransportState {
  let acceptReady!: (value: unknown) => void;
  let rejectReady!: (error: unknown) => void;
  let acceptClosed!: (value: unknown) => void;
  let rejectClosed!: (error: unknown) => void;
  const handshakeReady = new Promise<unknown>((resolve, reject) => { acceptReady = resolve; rejectReady = reject; });
  const connectionClosed = new Promise<unknown>((resolve, reject) => { acceptClosed = resolve; rejectClosed = reject; });
  let stopHandshake!: () => void;
  const stoppedHandshake = new Promise<null>(resolve => { stopHandshake = () => resolve(null); });
  const origin = handle.toJSON();

  const state: BrowserWebTransportState = {
    task: snapshotTaskHandle(handle),
    ownerKeys,
    ownerReleased: false,
    published: false,
    cancelAccepted: false,
    asyncClosing: false,
    asyncAttempt: null,
    connectionClosed: connectionClosed.then(() => undefined, () => undefined),
    stopHandshake,
    readerLock: null,
    writerLock: null,
    datagramOperations: new Set(),
    unconfirmedFailure: null,
    cleanup: null,
    consumerVersion,
    pendingDatagramCount: 0,
    pendingDatagramBytes: 0,
    datagramTerminal: null,
    datagramWaiters: new Set(),
    reader: Promise.resolve(null),
    ready: Promise.resolve(),
    session,
    streamSession: {
      transport: session,
      sessionOrigin: `${origin.kind}:${origin.slot}:${origin.generation}`,
      closed: false,
    },
    settled: initiallyStopped,
    termination: null,
    scopeKey,
    writer: Promise.resolve(null),
  };
  // Host accessors can throw or reenter owner closure. The admitted task and
  // actual connection must already be discoverable before any such access.
  const taskKey = browserWebTransportStateKey(state.task);
  INFLIGHT_WEBTRANSPORTS.set(taskKey, state);
  OWNED_WEBTRANSPORTS.set(taskKey, state);

  state.reader = Promise.race([handshakeReady.then(() => {
    if (state.settled) return null;
    const readable = session.datagrams?.readable;
    if (state.settled) return null;
    if (!readable) throw new Error("WebTransport datagram readable stream is unavailable.");
    try {
      const acquire = readable.getReader;
      if (state.settled) return null;
      state.readerLock = acquire.call(readable);
      return state.readerLock;
    } catch (error) {
      state.unconfirmedFailure ??= webTransportFailureOutcome("WebTransport datagram reader acquisition threw; native lock ownership cannot be confirmed.", "permanent");
      throw error;
    }
  }), stoppedHandshake]);
  state.writer = Promise.race([handshakeReady.then(() => {
    if (state.settled) return null;
    const writable = session.datagrams?.writable;
    if (state.settled) return null;
    if (!writable) throw new Error("WebTransport datagram writable stream is unavailable.");
    try {
      const acquire = writable.getWriter;
      if (state.settled) return null;
      state.writerLock = acquire.call(writable);
      return state.writerLock;
    } catch (error) {
      state.unconfirmedFailure ??= webTransportFailureOutcome("WebTransport datagram writer acquisition threw; native lock ownership cannot be confirmed.", "permanent");
      throw error;
    }
  }), stoppedHandshake]);
  state.ready = Promise.all([state.reader, state.writer]).then(([reader, writer]) => {
    if (!reader || !writer) throw new Error("WebTransport closed before datagram readiness.");
  });

  state.ready.catch((error) => {
    if (state.settled) {
      return;
    }
    const failure = webTransportFailureOutcome(
      `browser WebTransport failed during ready(): ${errorMessage(error)}`,
    );
    settleWebTransportTask(
      handle,
      failure,
      consumerVersion,
      () => state.session.close({ reason: "WebTransport readiness failed." }),
    );
  });

  void connectionClosed
    .then(() => {
      if (state.settled) {
        return;
      }
      settleWebTransportTask(
        handle,
        webTransportCancellationOutcome("webtransport_close", "WebTransport session closed."),
        consumerVersion,
      );
    })
    .catch((error) => {
      if (state.settled) {
        return;
      }
      const failure = webTransportFailureOutcome(
        `browser WebTransport closed with error: ${errorMessage(error)}`,
      );
      settleWebTransportTask(
        handle,
        failure,
        consumerVersion,
        // A broken closed accessor is not evidence that the connection ended.
        // Attempt shutdown while retaining the permanent observation failure.
        state.unconfirmedFailure
          ? () => state.session.close({ reason: "WebTransport closure could not be observed." })
          : null,
      );
    });

  try {
    const ready = session.ready;
    if (!ready || typeof ready.then !== "function") throw new TypeError("WebTransport ready promise is unavailable");
    void Promise.resolve(ready).then(acceptReady, rejectReady);
  } catch (error) { rejectReady(error); }
  try {
    const closed = session.closed;
    if (!closed || typeof closed.then !== "function") throw new TypeError("WebTransport closed promise is unavailable");
    void Promise.resolve(closed).then(acceptClosed, rejectClosed);
  } catch (error) {
    state.unconfirmedFailure ??= webTransportFailureOutcome("WebTransport connection closure cannot be observed.", "permanent");
    rejectClosed(error);
  }

  return state;
}

export function createBrowserSdkDiagnostics(
  consumerVersion: AbiVersion | null = null,
  executionLadder: BrowserExecutionLadderDiagnostics = detectBrowserExecutionLadder(),
): BrowserSdkDiagnostics {
  return {
    abiVersion: abiVersion(),
    abiFingerprint: abiFingerprint(),
    abiMetadata,
    consumerVersion,
    executionLadder,
  };
}

export function formatOutcomeFailure(outcome: Exclude<BrowserOutcome, { outcome: "ok" }>): string {
  switch (outcome.outcome) {
    case "err":
      return `${outcome.failure.code}: ${outcome.failure.message}`;
    case "cancelled":
      return `${outcome.cancellation.kind}: ${outcome.cancellation.message ?? "cancelled"}`;
    case "panicked":
      return `panicked: ${outcome.message}`;
  }

  return "unknown outcome failure";
}

export function unwrapOutcome<T>(outcome: BrowserOutcome<T>): T {
  if (outcome.outcome === "ok") {
    return outcome.value;
  }
  throw new Error(formatOutcomeFailure(outcome));
}

async function withBrowserScopeAsync<T>(
  owner: BrowserRuntime | RegionHandle,
  fn: (scope: RegionHandle) => Promise<BrowserOutcome<T>> | BrowserOutcome<T>,
  options: BrowserScopeOptions,
): Promise<BrowserOutcome<T>> {
  // Snapshot caller-owned options before admission. Keep the version frozen
  // and the independent cleanup handle private from the body callback.
  const version = snapshotOwnerCloseVersion(options.consumerVersion ?? owner.consumerVersion);
  const entered = owner.enterScope(options.label, version);
  if (entered.outcome !== "ok") return entered;
  const scope = entered.value;
  const ownedCore = snapshotRegionHandle(scope.core);
  const runtime = scope.runtime;
  const ownerKey = browserWebTransportStateKey(ownedCore);
  const bracket = { closed: false, closedOwners: null as Set<string> | null };
  ASYNC_SCOPE_BRACKETS.set(ownerKey, bracket);
  try {
    let completion: BrowserScopeBodyCompletion<T>;
    try {
      completion = { kind: "returned", outcome: await fn(scope) };
    } catch (error) {
      completion = { kind: "threw", error };
    }

    // Use the captured owner and trusted close function, even if user code
    // overwrote the callback's public scope.core or scope.closeAsync fields.
    if (!bracket.closed) {
      const cleanup = await closeFetchOwnerAsync(ownedCore, version, "scope_close");
      // Another successful SDK close may win while this attempt drains. Only
      // its positive receipt can explain an invalid handle; preserve every
      // other refusal, including host cleanup failures, without auto-retry.
      const closedConcurrently = bracket.closed && cleanup.outcome === "err"
        && cleanup.failure.code === "invalid_handle";
      if (cleanup.outcome !== "ok" && !closedConcurrently) {
        throw new BrowserScopeCleanupError(
          new RegionHandle(ownedCore, version, runtime), cleanup, completion,
        );
      }
    }
    // A successful synchronous ABI close proves release of the handle, not
    // settlement of native work. Retain the released subtree's cleanup target
    // even after SDK ancestry was removed by that earlier close.
    if (bracket.closedOwners) {
      const cleanup = await drainBrowserOwnerResources(bracket.closedOwners, "scope_close");
      if (cleanup.outcome !== "ok") {
        const retryScope = new RegionHandle(ownedCore, version, runtime);
        RELEASED_SCOPE_CLEANUP_RETRIES.set(retryScope, bracket.closedOwners);
        throw new BrowserScopeCleanupError(retryScope, cleanup, completion);
      }
    }
    if (completion.kind === "threw") throw completion.error;
    return completion.outcome;
  } finally {
    if (ASYNC_SCOPE_BRACKETS.get(ownerKey) === bracket) ASYNC_SCOPE_BRACKETS.delete(ownerKey);
  }
}

export class BrowserRuntime {
  diagnostics: BrowserSdkDiagnostics;
  private readonly globalObject: Record<string, unknown> | undefined;
  private readonly healthPolicy: Partial<BrowserLaneHealthPolicy> | undefined;
  private readonly healthScopeKey: string | null;
  private readonly now: () => number;

  constructor(
    readonly core: CoreRuntimeHandle,
    readonly consumerVersion: AbiVersion | null = null,
    executionLadder: BrowserExecutionLadderDiagnostics | undefined = undefined,
    options: BrowserLaneHealthOptions = {},
  ) {
    this.globalObject = options.globalObject;
    this.healthPolicy = options.healthPolicy;
    this.healthScopeKey = options.healthScopeKey ?? null;
    this.now = options.now ?? Date.now;
    const initialExecutionLadder =
      executionLadder ??
      detectBrowserExecutionLadder({
        globalObject: this.globalObject,
        healthPolicy: this.healthPolicy,
        healthScopeKey: this.healthScopeKey,
        now: this.now,
      });
    this.diagnostics = createBrowserSdkDiagnostics(consumerVersion, initialExecutionLadder);
  }

  private currentExecutionLadder(): BrowserExecutionLadderDiagnostics {
    return detectBrowserExecutionLadder({
      globalObject: this.globalObject,
      preferredLane: this.diagnostics.executionLadder.preferredLane,
      healthPolicy: this.healthPolicy,
      healthScopeKey: this.healthScopeKey,
      now: this.now,
    });
  }

  private refreshDiagnostics(): BrowserExecutionLadderDiagnostics {
    const ladder = this.currentExecutionLadder();
    this.diagnostics = createBrowserSdkDiagnostics(this.consumerVersion, ladder);
    return ladder;
  }

  laneAvailabilityOutcome(operation: string): BrowserOutcome<never> | null {
    const ladder = this.refreshDiagnostics();
    if (ladder.supported) {
      return null;
    }
    const recoverability: Recoverability =
      ladder.reasonCode === "demote_due_to_lane_health" ? "transient" : "permanent";
    return OutcomeFactory.err(
      "capability_denied",
      recoverability,
      `Cannot ${operation}: ${ladder.message} ${ladder.guidance.join(" ")}`.trim(),
    );
  }

  laneHealth(): BrowserLaneHealthDiagnostics {
    return this.refreshDiagnostics().health;
  }

  reportLaneUnhealthy(
    trigger: Exclude<BrowserLaneHealthTrigger, "manual_reset">,
    message?: string,
  ): BrowserLaneHealthDiagnostics {
    const laneId = this.refreshDiagnostics().health.laneId;
    const diagnostics = recordBrowserLaneHealthEvent(
      laneId,
      trigger,
      message,
      this.healthScopeKey,
      this.healthPolicy,
      this.now,
    );
    this.refreshDiagnostics();
    return diagnostics;
  }

  resetLaneHealth(message = "manual lane-health reset"): BrowserLaneHealthDiagnostics {
    const laneId = this.refreshDiagnostics().health.laneId;
    const diagnostics = recordBrowserLaneHealthEvent(
      laneId,
      "manual_reset",
      message,
      this.healthScopeKey,
      this.healthPolicy,
      this.now,
    );
    this.refreshDiagnostics();
    return diagnostics;
  }

  toJSON(): HandleRef {
    return this.core.toJSON();
  }

  close(consumerVersion: AbiVersion | null = this.consumerVersion): BrowserOutcome<void> {
    let core: CoreRuntimeHandle;
    try { core = snapshotRuntimeHandle(this.core); }
    catch (error) { return OutcomeFactory.err("internal_failure", "unknown", `runtime_close failed: ${errorMessage(error)}`); }
    const closed = runtimeClose(core, consumerVersion);
    if (closed.outcome === "ok") {
      cleanupRuntimeOwnedWebTransports(core);
    }
    return closed;
  }

  /**
   * Cancel and await owned fetches, stream pipes, WebSockets and message receivers, then close the runtime through
   * the ABI. Other ABI close restrictions still apply. Failed attempts
   * restore fetch admission; a host that never settles keeps cleanup pending.
   */
  closeAsync(consumerVersion: AbiVersion | null = this.consumerVersion): Promise<BrowserOutcome<void>> {
    try {
      const core = snapshotRuntimeHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      return closeFetchOwnerAsync(core, version, "runtime_close");
    } catch (error) { return Promise.resolve(ownerCloseFailure("runtime_close_async", error)); }
  }

  enterScope(
    label?: string,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<RegionHandle> {
    const laneOutcome = this.laneAvailabilityOutcome("enter a Browser Edition scope");
    if (laneOutcome) {
      return laneOutcome;
    }
    let core: CoreRuntimeHandle;
    try { core = snapshotRuntimeHandle(this.core); }
    catch (error) { return OutcomeFactory.err("internal_failure", "unknown", `scope_enter failed: ${errorMessage(error)}`); }
    const entered = scopeEnter({ parent: core, label }, consumerVersion);
    if (entered.outcome !== "ok") {
      return entered;
    }
    recordRegionParent(core, entered.value);
    return OutcomeFactory.ok(new RegionHandle(entered.value, consumerVersion, this));
  }

  async withScope<T>(
    fn: (scope: RegionHandle) => Promise<BrowserOutcome<T>> | BrowserOutcome<T>,
    options: BrowserScopeOptions = {},
  ): Promise<BrowserOutcome<T>> {
    const consumerVersion = options.consumerVersion ?? this.consumerVersion;
    const entered = this.enterScope(options.label, consumerVersion);
    if (entered.outcome !== "ok") {
      return entered;
    }
    const scope = entered.value;
    try {
      return await fn(scope);
    } finally {
      scope.close(consumerVersion);
    }
  }

  /**
   * Run a callback in a child region and await owned host cleanup before
   * returning its exact Outcome or rethrowing its exact rejection. A cleanup
   * refusal rejects with BrowserScopeCleanupError, retaining both the body
   * completion and an independent scope handle for an explicit close retry.
   */
  withScopeAsync<T>(
    fn: (scope: RegionHandle) => Promise<BrowserOutcome<T>> | BrowserOutcome<T>,
    options: BrowserScopeOptions = {},
  ): Promise<BrowserOutcome<T>> {
    return withBrowserScopeAsync(this, fn, options);
  }
}

export class RegionHandle {
  constructor(
    readonly core: CoreRegionHandle,
    readonly consumerVersion: AbiVersion | null = null,
    readonly runtime: BrowserRuntime | null = null,
  ) {}

  toJSON(): HandleRef {
    return this.core.toJSON();
  }

  close(consumerVersion: AbiVersion | null = this.consumerVersion): BrowserOutcome<void> {
    let core: CoreRegionHandle;
    try { core = snapshotRegionHandle(this.core); }
    catch (error) { return OutcomeFactory.err("internal_failure", "unknown", `scope_close failed: ${errorMessage(error)}`); }
    const closed = scopeClose(core, consumerVersion);
    if (closed.outcome === "ok") {
      cleanupScopeOwnedWebTransports(core);
    }
    return closed;
  }

  /**
   * Drain fetches, stream pipes, WebSockets and message receivers in this scope and its descendants before the ABI
   * close. Admission is fenced while draining. ABI close errors propagate
   * unchanged; synchronous close and withScope keep their existing behavior.
   */
  closeAsync(consumerVersion: AbiVersion | null = this.consumerVersion): Promise<BrowserOutcome<void>> {
    try {
      const releasedOwners = RELEASED_SCOPE_CLEANUP_RETRIES.get(this);
      if (releasedOwners) return drainBrowserOwnerResources(releasedOwners, "scope_close");
      const core = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      return closeFetchOwnerAsync(core, version, "scope_close");
    } catch (error) { return Promise.resolve(ownerCloseFailure("scope_close_async", error)); }
  }

  /** Asynchronously bracket a nested child with the same cleanup contract as BrowserRuntime.withScopeAsync. */
  withScopeAsync<T>(
    fn: (scope: RegionHandle) => Promise<BrowserOutcome<T>> | BrowserOutcome<T>,
    options: BrowserScopeOptions = {},
  ): Promise<BrowserOutcome<T>> {
    return withBrowserScopeAsync(this, fn, options);
  }

  enterScope(
    label?: string,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<RegionHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome(
      "enter a nested Browser Edition scope",
    );
    if (laneOutcome) {
      return laneOutcome;
    }
    let core: CoreRegionHandle;
    try { core = snapshotRegionHandle(this.core); }
    catch (error) { return OutcomeFactory.err("internal_failure", "unknown", `scope_enter failed: ${errorMessage(error)}`); }
    const entered = scopeEnter({ parent: core, label }, consumerVersion);
    if (entered.outcome !== "ok") {
      return entered;
    }
    recordRegionParent(core, entered.value);
    return OutcomeFactory.ok(new RegionHandle(entered.value, consumerVersion, this.runtime));
  }

  /**
   * Run a JavaScript operation as a child task in this region. The callback
   * receives a private AbortSignal and starts on a microtask after admission.
   * Manual cancellation and asynchronous owner close signal it and wait for
   * its returned promise (including finally blocks) before retiring the task.
   * Return all work that needs to be joined. A callback that ignores abort
   * can keep closeAsync pending, as can awaiting its own owner's closeAsync.
   * Cancellation dominates a late returned value. A thrown or rejected value,
   * including an asynchronous cleanup failure, remains Panicked unless it is
   * the exact reason from this operation's own AbortSignal.
   * Synchronous close requests cancellation without waiting for JS cleanup.
   */
  runTask<T>(
    work: (signal: AbortSignal) => T | PromiseLike<T>,
    options: BrowserScopeOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<T>> {
    const lane = this.runtime?.laneAvailabilityOutcome("run a region-owned browser operation");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      return startBrowserOperation(scope, version, work, options.label);
    } catch (error) { return ownerCloseFailure("run_task", error); }
  }

  /**
   * Run one region-owned operation with a cooperative timeout. The duration
   * must be an integer from 0 through 2,147,483,647 milliseconds. Zero admits
   * the task but cancels it before the callback starts. A positive host timer
   * starts only after task admission and cancellation ownership are installed.
   *
   * Expiry aborts the callback's private signal and reports cancellation kind
   * "timeout" only after its returned promise and asynchronous finally blocks
   * settle. The first cancellation cause is preserved; callback/cleanup panics
   * retain runTask's panic semantics. Work already settled before expiry keeps
   * its result. This cannot preempt synchronous code or an abort-insensitive
   * promise, and host timer scheduling can delay the cancellation request.
   *
   * Timer callbacks are revoked on completion and every cancellation path.
   * A refused timer clear or ABI publication retains the real owner for an
   * explicit cancel() or enclosing closeAsync() retry, without rerunning work.
   * The callback must return all asynchronous work that needs to be joined.
   */
  timeoutTask<T>(
    timeoutMs: number,
    work: BrowserTaskWork<T>,
    options: BrowserScopeOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<T>> {
    const lane = this.runtime?.laneAvailabilityOutcome("run a region-owned browser operation with a timeout");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      return startBrowserOperation(scope, version, work, options.label, { kind: "timeout", durationMs: timeoutMs });
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task timeout requires a valid SDK region, duration, callback and options.");
    }
  }

  /**
   * Wait for a host timer as a real region-owned task. Expiry returns Ok(void);
   * even a zero delay takes a deferred host turn. The duration must be an
   * integer from 0 through 2,147,483,647 milliseconds, and a complete host
   * setTimeout/clearTimeout pair is required before task admission.
   *
   * Manual cancellation, owner close and an optional borrowed native signal
   * revoke the timer, release the internal wait and join task retirement.
   * An already-aborted signal prevents host timer registration. Caller signals
   * are not mutated and their reasons are not inspected. Failed timer/listener
   * cleanup or ABI publication retains the owner for an explicit retry.
   *
   * Arbitration follows runTask: a cancellation request before the returned
   * wait settles may win even after the timer callback fired. Already completed
   * success remains success. Host scheduling may delay expiry; this is a live
   * SDK timer, not a Rust timer-wheel or deterministic virtual-clock API.
   */
  sleepTask(
    durationMs: number,
    options: BrowserSleepOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<void>> {
    const lane = this.runtime?.laneAvailabilityOutcome("wait on a region-owned browser timer");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      const label = options.label, signal = options.signal;
      let wake!: () => void;
      const waiting = new Promise<void>(resolve => { wake = resolve; });
      return startBrowserOperation(scope, version, () => waiting,
        label === undefined ? "browser-task-sleep" : label,
        { kind: "sleep", durationMs, wake, signal });
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task sleeps require a valid SDK region, duration and options.");
    }
  }

  /**
   * Run one operation with an explicit backoff schedule. For example,
   * `[50, 200]` allows at most three attempts, waiting 50 then 200 ms after
   * a retryable result. Zero still yields a host timer turn. The schedule
   * is snapshotted before admission, with at most 63 delays.
   *
   * The callback receives a one-based attempt number and the operation's
   * AbortSignal. Return a success, a permanent application failure, or a
   * retry decision. Exhaustion preserves the last retry's error. Exceptions
   * and ledger or timer failures stop the operation. Return all work that
   * belongs to the attempt, including cleanup, and retry only operations
   * whose effects can safely be repeated.
   *
   * At most one attempt runs at a time. Owner close or cancel() revokes the
   * current wait and joins the active callback. Refused timer retirement is
   * retryable through cancel() or closeAsync() without replaying user work.
   */
  retryTask<T, E>(
    delaysMs: readonly number[],
    work: (attempt: number, signal: AbortSignal) => BrowserRetryDecision<T, E> | PromiseLike<BrowserRetryDecision<T, E>>,
    options: BrowserScopeOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<BrowserRetryResult<T, E>>> {
    const lane = this.runtime?.laneAvailabilityOutcome("retry a region-owned browser operation");
    if (lane) return lane;
    try {
      if (!Array.isArray(delaysMs) || typeof work !== "function") throw new TypeError();
      const count = delaysMs.length;
      if (!Number.isInteger(count) || count < 0 || count > 63) throw new TypeError();
      const delays: number[] = [];
      for (let i = 0; i < count; i += 1) {
        const delay = delaysMs[i];
        if (!Number.isInteger(delay) || delay < 0 || delay > 2_147_483_647) throw new TypeError();
        delays.push(delay);
      }
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      const label = options.label;
      let pendingSleep: BrowserOperationHandle<void> | null = null;
      const run = async (signal: AbortSignal, stopping: () => boolean): Promise<BrowserOutcome<BrowserRetryResult<T, E>>> => {
        for (let attempt = 1; !stopping(); attempt += 1) {
          const decision = await work(attempt, signal);
          if (stopping()) break;
          const kind = decision?.kind;
          if (kind === "success" && "value" in decision) {
            return OutcomeFactory.ok(Object.freeze({ status: "succeeded", attempts: attempt, value: decision.value }));
          }
          if ((kind !== "retry" && kind !== "failed") || !("error" in decision)) {
            return OutcomeFactory.err("decode_failure", "permanent", "Browser retry callback returned an invalid decision.");
          }
          if (kind === "failed" || attempt > count) {
            return OutcomeFactory.ok(Object.freeze({
              status: kind === "failed" ? "failed" : "exhausted", attempts: attempt, error: decision.error,
            }));
          }
          if (stopping()) break;
          let wake!: () => void;
          const wait = new Promise<void>(resolve => { wake = resolve; });
          const sleep = startBrowserOperation(scope, version, () => wait, "browser-task-retry-backoff",
            { kind: "sleep", durationMs: delays[attempt - 1]!, wake, signal });
          if (sleep.outcome !== "ok") return sleep;
          pendingSleep = sleep.value;
          const elapsed = await pendingSleep.completed;
          if (elapsed.outcome !== "ok") return elapsed;
          pendingSleep = null;
        }
        // The owner publishes its actual cancellation kind after the body exits.
        return webTransportCancellationOutcome("operation_cancel", "Browser retry cancelled.");
      };
      const parent = startBrowserOperationWithResult(scope, version, run,
        label === undefined ? "browser-task-retry" : label, undefined, value => value);
      if (parent.outcome !== "ok") return parent;
      return OutcomeFactory.ok(Object.freeze({
        completed: parent.value.completed,
        async cancel() {
          // A failed backoff publication may still own a ledger task after
          // the parent has reported the failure and retired.
          const [operation, backoff] = await Promise.all([parent.value.cancel(), pendingSleep?.cancel()]);
          if (backoff?.outcome === "ok") pendingSleep = null;
          return backoff && backoff.outcome !== "ok" ? backoff : operation;
        },
      }));
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task retries require a function, a valid region and 0..63 integer delays from 0 through 2147483647 ms.");
    }
  }

  /**
   * Race 1..64 callbacks admitted as independent tasks in this region.
   *
   * The first observed terminal result selects the race; already-settled
   * completions are observed in input order. A successful result contains its
   * input index and exact callback value. Every loser is aborted and joined,
   * including asynchronous finally blocks, before completed resolves. Genuine
   * loser panics and refused retirement remain failures; expected loser
   * cancellation does not replace a winner. Failure severity is
   * Panicked > Cancelled > Err. An owner/group cancellation before delivery
   * cancels the whole race, including a winner awaiting loser cleanup.
   *
   * All functions are snapshotted and checked before any task is admitted.
   * Synchronous Ok transfers ownership to the returned group handle; it does
   * not promise that every branch was admitted. A later admission refusal
   * aborts all earlier tasks before callback entry and resolves completed with
   * the failure only after their cleanup attempt. A refused cleanup retains
   * real owners for an explicit cancel() or enclosing closeAsync() retry.
   *
   * Like runTask, callbacks must return all asynchronous work to be joined
   * and observe their private signal. Work started outside that returned
   * promise is outside group draining and keeps its original scope owner.
   * No new scope, timer, retry, or host authority is created.
   */
  raceTasks<T>(
    work: readonly BrowserTaskWork<T>[],
    options: BrowserScopeOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<BrowserTaskRaceWinner<T>>> {
    const lane = this.runtime?.laneAvailabilityOutcome("race region-owned browser operations");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      let winner!: BrowserTaskRaceWinner<T>;
      return startBrowserTaskGroup(scope, version, work, options.label, {
        kind: "race", minimum: 1,
        observe(index, value) {
          winner = Object.freeze({ index, value });
          return true;
        },
        result: () => winner,
      });
    } catch (error) { return ownerCloseFailure("race_tasks", error); }
  }

  /**
   * Start a primary operation now and admit one backup only if an owned host
   * timer expires first. The delay is an integer in 0..2147483647 milliseconds;
   * zero still defers backup admission to a host timer turn. A fast primary
   * never admits or invokes the backup. At most two ledger tasks are live:
   * primary plus delay, then primary plus backup after the delay retires.
   *
   * This is a first-terminal hedge, matching raceTasks: a primary failure
   * before the delay ends the operation instead of launching a retry. The
   * first successful terminal value carries index 0 (primary) or 1 (backup).
   * Every started loser and the timer are cancelled and joined before delivery,
   * including returned asynchronous cleanup. Genuine loser panics, owner
   * cancellation, and timer/admission/publication failures remain failures.
   * Refused retirement retains ownership for cancel()/closeAsync() retry.
   *
   * Both callbacks must return all work to join. Use hedging only when duplicate
   * effects are safe: cancellation cannot undo an effect already committed by
   * a losing attempt. No message replay, rollback or exactly-once claim is made.
   */
  hedgeTask<T>(
    delayMs: number,
    primary: BrowserTaskWork<T>, backup: BrowserTaskWork<T>,
    options: BrowserScopeOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<BrowserTaskRaceWinner<T>>> {
    const lane = this.runtime?.laneAvailabilityOutcome("hedge region-owned browser operations");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      let winner!: BrowserTaskRaceWinner<T>;
      return startBrowserTaskGroup(scope, version, [primary, backup], options.label, {
        kind: "hedge", minimum: 2,
        observe(index, value) { winner = Object.freeze({ index, value }); return true; },
        result: () => winner,
      }, delayMs);
    } catch (error) { return ownerCloseFailure("hedge_task", error); }
  }

  /**
   * Join 0..64 callbacks, returning exact values in input order. Empty input
   * is a successful identity in a live scope. The first failure cancels all
   * remaining work and joins cleanup before delivery. Shares raceTasks'
   * admission, cancellation, ownership and retryable-retirement contract.
   * Outcome-shaped callback values are ordinary values, not group failures.
   */
  joinTasks<T>(
    work: readonly BrowserTaskWork<T>[],
    options: BrowserScopeOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<readonly T[]>> {
    const lane = this.runtime?.laneAvailabilityOutcome("join region-owned browser operations");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      const values: T[] = [];
      return startBrowserTaskGroup(scope, version, work, options.label, {
        kind: "join", minimum: 0,
        observe(index, value, remaining) {
          values[index] = value;
          return remaining === 0;
        },
        result: () => Object.freeze(values),
      });
    } catch (error) { return ownerCloseFailure("join_tasks", error); }
  }

  /**
   * Collect exactly `required` affirmative votes from 1..64 independent
   * region-owned tasks. A branch returns `{ accepted: true, value }` or
   * `{ accepted: false }`. Declining a vote is ordinary application data.
   * Selection stops as soon as the threshold is reached or too few candidates
   * remain. The report retains indexed votes in observation order, including
   * partial progress when the threshold became impossible.
   *
   * Like raceTasks, every surplus task is cancelled and its returned promise
   * and cleanup are joined before delivery. Late votes do not change the
   * selection. Panics, owner cancellation and refused retirement propagate.
   * A malformed vote observed during selection fails the operation.
   */
  quorumTasks<T>(
    required: number,
    work: readonly BrowserTaskWork<BrowserTaskVote<T>>[],
    options: BrowserScopeOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<BrowserTaskQuorumResult<T>>> {
    const lane = this.runtime?.laneAvailabilityOutcome("collect a quorum of region-owned browser operations");
    if (lane) return lane;
    if (!Number.isInteger(required) || required < 1 || required > 64) {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task quorum requires an integer threshold from 1 through 64.");
    }
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      const votes: { readonly index: number; readonly value: T }[] = [];
      return startBrowserTaskGroup(scope, version, work, options.label, {
        kind: "quorum", minimum: required,
        observe(index, vote, remaining) {
          const accepted = vote.accepted;
          if (accepted === true) {
            if (!("value" in vote)) throw new TypeError();
            votes.push(Object.freeze({ index, value: vote.value }));
          } else if (accepted !== false) throw new TypeError();
          return votes.length === required || votes.length + remaining < required;
        },
        result: () => Object.freeze({
          status: votes.length === required ? "satisfied" : "insufficient",
          required, votes: Object.freeze(votes),
        }),
      });
    } catch (error) { return ownerCloseFailure("quorum_tasks", error); }
  }

  /**
   * Map a finite array through independently owned tasks, keeping at most
   * concurrency (default 4, maximum 64) admitted until their callbacks and ABI
   * retirement complete. Arrays may contain up to 65,536 values. The input
   * list is snapshotted before admission; values retain their exact identity.
   * Results are frozen and input-ordered, regardless of completion order.
   * Outcome-shaped mapper returns remain ordinary values, as with runTask.
   *
   * The first observed admission, callback or publication failure fences queued
   * work, aborts active siblings and joins every asynchronous finally block.
   * Failure severity is Panicked > Cancelled > Err. cancel() and owner close
   * use the same drain; failed retirement retains real owners for an explicit
   * retry without rerunning callbacks. Queued inputs never receive a task or
   * callback after cancellation. No mapper runs synchronously during admission.
   *
   * Ready work yields after at most 64 admissions through one owned host timer
   * when a complete timer pair is available. Timer-free embedders retain
   * microtask scheduling. Input/result payload sizes are the caller's concern.
   * The mapper must return all asynchronous work to be joined and observe its
   * private signal; an abort-insensitive promise cannot be forcibly drained.
   */
  mapTasks<T, R>(
    values: readonly T[],
    mapper: BrowserTaskMapper<T, R>,
    options: BrowserTaskMapOptions = {},
  ): BrowserOutcome<BrowserOperationHandle<readonly R[]>> {
    const lane = this.runtime?.laneAvailabilityOutcome("map bounded region-owned browser operations");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      const concurrency = options.concurrency;
      return startBrowserTaskMap(scope, version, values, mapper, options.label,
        concurrency === undefined ? BROWSER_TASK_MAP_LIMITS.defaultConcurrency : concurrency);
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task mapping requires a valid SDK region, input array, mapper and options.");
    }
  }

  /**
   * Map a live native stream through independently owned tasks, yielding
   * results incrementally in input order. The first consumer pull starts
   * admission. A pending source read, active mapper and unread result each
   * retain one of concurrency credits (default 4, maximum 64); a slow first
   * mapper therefore bounds the entire reorder window. Output has no extra
   * internal queue. Ordinary values retain their identity, including undefined
   * and Outcome-shaped payloads. No mapper runs during this method call.
   *
   * The source can also be { readable, closed, cancel }: its closed receipt
   * must join independent producer work, and cancel must join cleanup, with
   * refused cleanup retryable. EOF alone never overrides that receipt. A raw
   * ReadableStream joins only its native read/cancel hooks, not hidden producer
   * work. Arbitrary async iterators are not accepted: an uncooperative next()
   * cannot be interrupted by iterator.return(). Mapper work must observe its
   * private AbortSignal and return all asynchronous work that must be joined.
   *
   * Cancellation, consumer exit, mapper/source failure and owner close fence
   * admission, cancel the input and all active mappers, and join their cleanup.
   * closed publishes after those joins; output reads reject with
   * BrowserTaskStreamError exposing the same receipt. Failure severity follows
   * Panicked > Cancelled > Err, with independent failures retained in failures.
   * Refused retirement retains ownership for cancel()/closeAsync() retry and
   * never reruns a mapper. Already consumed results cannot be rolled back.
   * If independent producer cleanup refuses before closed settles, cancel()
   * returns that refusal while closed remains pending until retirement joins.
   *
   * maxInputs limits admitted values (default Number.MAX_SAFE_INTEGER); one
   * extra source read can distinguish EOF from overflow, but its extra value
   * never receives a task or mapper invocation. Continuously ready admission
   * yields through one owned host timer every 64 inputs when timers exist.
   * Value byte sizes and buffering inside the supplied source remain the
   * caller's responsibility.
   */
  mapTaskStream<T, R>(
    source: ReadableStream<T> | BrowserTaskStreamSource<T>,
    mapper: BrowserTaskMapper<T, R>,
    options: BrowserTaskStreamOptions = {},
  ): BrowserOutcome<BrowserTaskStreamHandle<R>> {
    const lane = this.runtime?.laneAvailabilityOutcome("map a stream of region-owned browser operations");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      const concurrency = options.concurrency, maxInputs = options.maxInputs;
      return startBrowserTaskStream(scope, version, source, mapper, options.label,
        concurrency === undefined ? BROWSER_TASK_MAP_LIMITS.defaultConcurrency : concurrency,
        maxInputs === undefined ? Number.MAX_SAFE_INTEGER : maxInputs);
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task stream mapping requires a valid SDK region, source, mapper and options.");
    }
  }

  /**
   * Create a bounded JavaScript task channel owned by this region. Producers
   * await FIFO buffer admission; receive() returns either { done: false, value }
   * or EOF { done: true }, so undefined and Outcome-shaped payloads remain data.
   * Payloads retain their exact identity and never cross the WASM ABI.
   *
   * reserve() claims one capacity credit before expensive producer work. Its
   * granted permit can synchronously commit(value) once or release() unused
   * capacity. Release is idempotent; JavaScript aliases share the same permit.
   * The wait's signal cannot revoke an already granted permit. Release unused
   * permits in finally: JavaScript garbage collection is not a close protocol.
   * Sends and reservations share FIFO admission and the pending-send budget.
   * Permits do not reserve delivery positions: values arrive in commit order.
   *
   * closeSender() fences new sends/reservations and rejects pending admission
   * while preserving the buffer and granted permits. EOF waits for every permit
   * to commit/release and the buffer to drain; completed also joins lifetime
   * task retirement. cancel() and owner close revoke all uncommitted permits,
   * discard the unread buffer, settle all waits and join retirement. A committed
   * send or receive cannot be retracted by later abort/listener-cleanup failure.
   * Cleanup refusals retain bounded owners for an explicit cancellation retry.
   *
   * Capacity counts buffered values plus granted reservations and defaults to
   * 16 (maximum 65,536); each pending-wait limit defaults to 64 (maximum 64).
   * Zero permits immediate operations but refuses parking.
   * Continuously ready work yields after 64 send/receive commits through one
   * owned host timer when a complete timer pair exists; timer-free embedders
   * keep microtask execution. A host yield may require an otherwise-ready wait
   * to park. Payload byte sizes remain the caller's responsibility.
   *
   * This SDK queue is owned through the existing task ledger. It does not
   * expose native Rust channel semantics or a WASM obligation/reservation ABI.
   */
  createTaskChannel<T>(
    options: BrowserTaskChannelOptions = {},
  ): BrowserOutcome<BrowserTaskChannel<T>> {
    const lane = this.runtime?.laneAvailabilityOutcome("create a bounded region-owned task channel");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(options.consumerVersion ?? this.consumerVersion);
      const capacity = options.capacity, maxSends = options.maxPendingSends, maxReceives = options.maxPendingReceives;
      return startBrowserTaskChannel<T>(scope, version, options.label,
        capacity === undefined ? BROWSER_TASK_CHANNEL_LIMITS.defaultCapacity : capacity,
        maxSends === undefined ? BROWSER_TASK_CHANNEL_LIMITS.maxPendingSends : maxSends,
        maxReceives === undefined ? BROWSER_TASK_CHANNEL_LIMITS.maxPendingReceives : maxReceives);
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "Task channels require a valid SDK region and options.");
    }
  }

  spawnTask(
    options: Omit<TaskSpawnRequest, "scope"> = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<TaskHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome(
      "spawn work on a demoted Browser Edition runtime",
    );
    if (laneOutcome) {
      return laneOutcome;
    }
    return mapOutcome(
      taskSpawn({ scope: this.core, ...options }, consumerVersion),
      (handle) => new TaskHandle(handle, consumerVersion),
    );
  }

  /**
   * Send one request and read its whole response into memory. `join()` on the
   * returned handle delivers status, headers and body; `cancel()` aborts the
   * request. It uses the same grant, budget and refusal of redirects as `fetch()`,
   * which is the choice for large or streamed bodies, headers and deadlines.
   * The request body and the response body may each have 16 MiB.
   */
  fetchRequest(
    options: Omit<FetchRequest, "scope">,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<FetchHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome(
      "issue fetch work on a demoted Browser Edition runtime",
    );
    if (laneOutcome) {
      return laneOutcome;
    }
    return mapOutcome(
      SDK_FETCHES.request(this.core, options, consumerVersion),
      (request) => {
        const core = new CoreFetchHandle({ ...request.task, kind: "fetch_request" });
        const handle = new FetchHandle(core, consumerVersion);
        FETCH_REQUESTS.set(handle, request);
        return handle;
      },
    );
  }

  /**
   * Admit one host fetch using this scope's retained runtime authority.
   * The returned handle exposes headers and bounded, on-demand response bytes.
   * Redirects are refused. Use closeAsync to await response cleanup before
   * owner release; synchronous close preserves its existing ABI behavior.
   */
  fetch(
    options: BrowserFetchOptions,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<FetchStreamHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome("issue streamed fetch work");
    if (laneOutcome) return laneOutcome;
    return SDK_FETCHES.start(this.core, options, consumerVersion);
  }

  /**
   * Own an exclusive native message receiver through this region's ABI task
   * ledger. Delivery remains browser-native. closeAsync cancels and drains it
   * before releasing the owner; failed cleanup/publication can be retried.
   */
  receiveMessages(
    source: BrowserMessagePort | BrowserBroadcastChannel,
    options: BrowserMessageStreamOptions = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<BrowserMessageStream> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome("receive browser-native messages");
    if (laneOutcome) return laneOutcome;
    return startOwnedBrowserMessageStream(this.core, source, options, consumerVersion);
  }

  /**
   * Transfer existing native stream endpoints to one region-owned pipeline.
   * Native pipeTo preserves chunks and backpressure, closes the destination on
   * source EOF, and cancels/aborts both endpoints on failure or cancellation.
   * closeAsync joins that cleanup and lock release before releasing this owner.
   * No network authority, byte conversion, queue bound, or Rust I/O bridge is
   * created. The caller must stop using both endpoints after admission succeeds.
   */
  pipeTo<T>(
    readable: ReadableStream<T>,
    writable: WritableStream<T>,
    options: BrowserStreamPipeOptions = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<BrowserStreamPipeHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome("pipe browser-native streams");
    if (laneOutcome) return laneOutcome;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      return SDK_STREAM_PIPES.start(browserWebTransportStateKey(scope), () => {
        const spawned = taskSpawn({ scope, label: "browser-stream-pipe", cancel_kind: "stream_pipe_cancel" }, version);
        if (spawned.outcome !== "ok") return spawned;
        const task = snapshotTaskHandle(spawned.value);
        return OutcomeFactory.ok({
          key: browserWebTransportStateKey(task),
          cancel: (kind: string, message: string) => taskCancel({ task, kind, message }, version),
          join: (outcome: BrowserOutcome<void>) => taskJoin(task,
            outcome.outcome === "ok" ? OutcomeFactory.ok(undefined) : outcome, version) as BrowserOutcome<void>,
        });
      }, readable, writable, options);
    } catch { return OutcomeFactory.err("compatibility_rejected", "permanent", "Stream piping requires a valid SDK region and native endpoints."); }
  }

  /**
   * Transfer native Uint8Array streams with byte limits and write progress.
   * One bounded, owned chunk copy is written at a time; the destination's
   * readiness controls source consumption. Both endpoints transfer to this
   * region on successful admission. closeAsync joins cleanup and task
   * retirement. A rejected native cleanup remains owned, including on retry.
   * Existing source/sink queues and host authority remain the caller's concern.
   */
  pipeBytesTo(
    readable: ReadableStream<Uint8Array>,
    writable: WritableStream<Uint8Array>,
    options: BrowserBytePipeOptions = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<BrowserBytePipeHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome("pipe bounded browser-native bytes");
    if (laneOutcome) return laneOutcome;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      return SDK_BYTE_PIPES.start(browserWebTransportStateKey(scope), () => {
        const spawned = taskSpawn({ scope, label: "browser-byte-pipe", cancel_kind: "byte_pipe_cancel" }, version);
        if (spawned.outcome !== "ok") return spawned;
        const task = snapshotTaskHandle(spawned.value);
        return OutcomeFactory.ok({
          key: browserWebTransportStateKey(task),
          cancel: (kind: string, message: string) => taskCancel({ task, kind, message }, version),
          join: (outcome: BrowserOutcome<void>) => taskJoin(task,
            outcome.outcome === "ok" ? OutcomeFactory.ok(undefined) : outcome, version) as BrowserOutcome<void>,
        });
      }, readable, writable, options);
    } catch { return OutcomeFactory.err("compatibility_rejected", "permanent", "Byte piping requires a valid SDK region and native endpoints."); }
  }

  /**
   * Create a bounded native WebSocket under this runtime's explicit connection
   * grant. URL, offered protocols, limits and signal are checked before task
   * admission; the native constructor runs only after this region owns the task.
   * The grant covers browser-managed credentials for the endpoint. Native
   * WebSocket does not offer credential omission or custom handshake headers.
   *
   * The runtime's connection capacity stays reserved through native close and
   * accepted task retirement. closeAsync joins connecting and open sockets,
   * including a constructor reentering owner closure. Constructor failures
   * retain refused task publication for a later owner-close retry.
   */
  connectWebSocket(
    options: BrowserWebSocketConnectOptions,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<BrowserWebSocketHandle> {
    const lane = this.runtime?.laneAvailabilityOutcome("connect an authorized browser-native WebSocket");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      return SDK_WEBSOCKETS.connect(browserWebTransportStateKey(scope), () => {
        const spawned = taskSpawn({ scope, label: "browser-websocket-connect", cancel_kind: "websocket_cancel" }, version);
        if (spawned.outcome !== "ok") return spawned;
        const task = snapshotTaskHandle(spawned.value);
        return OutcomeFactory.ok({
          key: browserWebTransportStateKey(task),
          cancel: (kind: string, message: string) => taskCancel({ task, kind, message }, version),
          join: (outcome: BrowserOutcome<void>) => taskJoin(task,
            outcome.outcome === "ok" ? OutcomeFactory.ok(undefined) : outcome, version) as BrowserOutcome<void>,
        });
      }, options);
    } catch { return OutcomeFactory.err("compatibility_rejected", "permanent", "WebSocket connection requires a valid SDK region."); }
  }

  /**
   * Open an owned duplex WebSocket session with an explicit finite reconnect
   * schedule. For example, backoffMs: [100, 500] permits three connection
   * attempts. Only native transport loss reconnects by default; clean peer
   * closure ends the session unless reconnectOnCleanClose is explicitly true.
   * Admission, local overflow/decoding/setup and cleanup/publication failures
   * are terminal. A replacement never starts before the previous socket's
   * native closure, listener cleanup and task retirement are accepted.
   *
   * Connection starts eagerly so sending does not depend on a receive pull.
   * readable carries ordered messages across generations with no extra queue;
   * clean closure drains unread messages before any replacement. Existing
   * per-socket message/byte caps apply. send/sendWhenReady select the currently
   * open socket; a waiting write never migrates to a new connection. There is
   * no message replay, delivery acknowledgement or exactly-once guarantee.
   *
   * One region-owned supervisor covers connecting, idle reads and backoff.
   * close() fences reconnects and joins a graceful close; cancel(), consumer
   * exit and owner shutdown cancel the socket and backoff and join retirement.
   * Refused cleanup retains ownership for an explicit cancel()/closeAsync()
   * retry, without reconnecting or republishing the first closed receipt.
   * A host that never completes its close handshake remains owned.
   */
  connectWebSocketSession(
    options: BrowserWebSocketSessionOptions,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<BrowserWebSocketSession> {
    const lane = this.runtime?.laneAvailabilityOutcome("open a reconnecting browser-native WebSocket session");
    if (lane) return lane;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      const scopeKey = browserWebTransportStateKey(scope);
      return createBrowserWebSocketSession({
        globalObject: defaultGlobalObject,
        connect: request => SDK_WEBSOCKETS.connect(scopeKey, () => {
          const admitted = taskSpawn({ scope, label: "browser-websocket-connect", cancel_kind: "websocket_cancel" }, version);
          if (admitted.outcome !== "ok") return admitted;
          const task = snapshotTaskHandle(admitted.value);
          return OutcomeFactory.ok({ key: browserWebTransportStateKey(task),
            cancel: (kind: string, message: string) => taskCancel({ task, kind, message }, version),
            join: (outcome: BrowserOutcome<void>) => taskJoin(task,
              outcome.outcome === "ok" ? OutcomeFactory.ok(undefined) : outcome, version) as BrowserOutcome<void>,
          });
        }, request),
        run: (work, label) => startBrowserOperationWithResult(scope, version, work, label, undefined, value => value),
        sleep: (durationMs, signal) => {
          let wake!: () => void;
          const waiting = new Promise<void>(resolve => { wake = resolve; });
          return startBrowserOperation(scope, version, () => waiting, "browser-websocket-backoff",
            { kind: "sleep", durationMs, wake, signal });
        },
        track: stop => {
          const owner: BrowserOperationOwner = { ancestry: browserOwnerAncestry(scopeKey), stop };
          BROWSER_OPERATIONS.add(owner);
          return () => { BROWSER_OPERATIONS.delete(owner); };
        },
      }, options);
    } catch {
      return OutcomeFactory.err("compatibility_rejected", "permanent", "WebSocket session requires a valid SDK region and connection options.");
    }
  }

  /**
   * Transfer a connecting/open native socket into this region. The caller must
   * stop using the native socket after success. No connection or network grant
   * is created. closeAsync waits for native close and task retirement; a host
   * that never closes remains owned rather than producing false quiescence.
   */
  adoptWebSocket(
    socket: WebSocket,
    options: BrowserWebSocketOptions = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<BrowserWebSocketHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome("adopt a browser-native WebSocket");
    if (laneOutcome) return laneOutcome;
    try {
      const scope = snapshotRegionHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      return SDK_WEBSOCKETS.adopt(browserWebTransportStateKey(scope), () => {
        const spawned = taskSpawn({ scope, label: "browser-websocket", cancel_kind: "websocket_cancel" }, version);
        if (spawned.outcome !== "ok") return spawned;
        const task = snapshotTaskHandle(spawned.value);
        return OutcomeFactory.ok({
          key: browserWebTransportStateKey(task),
          cancel: (kind: string, message: string) => taskCancel({ task, kind, message }, version),
          join: (outcome: BrowserOutcome<void>) => taskJoin(task,
            outcome.outcome === "ok" ? OutcomeFactory.ok(undefined) : outcome, version) as BrowserOutcome<void>,
        });
      }, socket, options);
    } catch { return OutcomeFactory.err("compatibility_rejected", "permanent", "WebSocket adoption requires a valid SDK region."); }
  }

  /**
   * Open a WebSocket through the low-level ABI, under the same webSocketAuthority
   * as connectWebSocket: origin, protocols and allowInsecure. These sockets do not
   * count towards maxConcurrentConnections. Prefer connectWebSocket, which adds
   * awaitable opening, bounded receiving and joined cleanup.
   */
  openWebSocket(
    url: string,
    protocols?: string[],
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<TaskHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome(
      "open a WebSocket on a demoted Browser Edition runtime",
    );
    if (laneOutcome) {
      return laneOutcome;
    }
    let request: { readonly url: string; readonly protocols: readonly string[] };
    try {
      const grants = lookupRuntimeNetworkGrants(browserWebTransportStateKey(snapshotRegionHandle(this.core)));
      if (!grants) {
        return OutcomeFactory.err("capability_denied", "permanent", "WebSocket connection authority is unavailable");
      }
      const admitted = admitBrowserWebSocket({ url, protocols }, grants.webSocket.authority);
      if (admitted.outcome !== "ok") return admitted;
      request = admitted.value;
    } catch (error) {
      return OutcomeFactory.err("compatibility_rejected", "permanent", errorMessage(error));
    }
    return mapOutcome(
      websocketOpen({
        scope: this.core,
        url: request.url,
        protocols: request.protocols.length > 0 ? [...request.protocols] : undefined,
      }, consumerVersion),
      (handle) => new TaskHandle(handle, consumerVersion),
    );
  }

  /**
   * Open a native WebTransport session. The runtime's webTransportAuthority must
   * name the URL's origin; without that grant no task and no session are created.
   */
  openWebTransport(
    url: string,
    options: BrowserWebTransportOpenOptions = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<WebTransportHandle> {
    const laneOutcome = this.runtime?.laneAvailabilityOutcome(
      "open WebTransport on a demoted Browser Edition runtime",
    );
    if (laneOutcome) {
      return laneOutcome;
    }
    const diagnostics = detectWebTransportSupport();
    if (!diagnostics.supported) {
      return webTransportCapabilityDenied(diagnostics);
    }

    let normalizedUrl: string;
    let core: CoreRegionHandle;
    let version: AbiVersion | null;
    let scopeKey: string;
    let ownerKeys: Set<string>;
    let prepared: BrowserWebTransportOpenOptions;
    try {
      core = snapshotRegionHandle(this.core);
      version = snapshotOwnerCloseVersion(consumerVersion);
      scopeKey = browserWebTransportStateKey(core);
      ownerKeys = browserOwnerAncestry(scopeKey);
      if (!browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey)) {
        return OutcomeFactory.err("capability_denied", "transient", "WebTransport owner is closing or unavailable.");
      }
      normalizedUrl = normalizeBrowserWebTransportUrl(url);
      const grants = lookupRuntimeNetworkGrants(scopeKey);
      if (!grants?.webTransport.allowedOrigins.includes(new URL(normalizedUrl).origin)) {
        return OutcomeFactory.err("capability_denied", "permanent",
          "WebTransport request exceeds the runtime connection authority");
      }
      prepared = Object.freeze({ label: options.label, cancelKind: options.cancelKind,
        allowPooling: options.allowPooling, congestionControl: options.congestionControl,
        requireUnreliableDatagrams: options.requireUnreliableDatagrams });
    } catch (error) {
      return webTransportFailureOutcome(errorMessage(error), "permanent");
    }

    const globalObject = defaultGlobalObject();
    const WebTransportCtor = browserWebTransportConstructor(globalObject);
    if (!WebTransportCtor) {
      return webTransportCapabilityDenied(detectWebTransportSupport(globalObject));
    }
    if (!browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey)) {
      return OutcomeFactory.err("capability_denied", "transient", "WebTransport owner is closing or unavailable.");
    }

    const spawned = taskSpawn(
      {
        scope: core,
        label: prepared.label ?? "browser-webtransport",
        cancel_kind: prepared.cancelKind ?? "abort_signal",
      },
      version,
    );
    if (spawned.outcome !== "ok") {
      return spawned;
    }
    if (!browserMessageScopeIsTracked(scopeKey) || browserOwnerIsClosing(scopeKey)) {
      const cancelled = webTransportCancellationOutcome("scope_close", "WebTransport owner closed during admission.");
      // No host connection has been constructed, but terminal publication can
      // still be refused. Retain this admitted task for the owner's next drain.
      const state = createBrowserWebTransportState(spawned.value, version,
        { ready: Promise.resolve(), closed: Promise.resolve(), close() {} }, scopeKey, ownerKeys, true);
      if (!browserMessageScopeIsTracked(scopeKey)) {
        state.ownerReleased = true;
        INFLIGHT_WEBTRANSPORTS.delete(browserWebTransportStateKey(state.task));
      }
      void retireWebTransportAsync(state, version, "scope_close", "WebTransport owner closed during admission.", {});
      return cancelled;
    }

    try {
      const session = new WebTransportCtor(normalizedUrl, {
        allowPooling: prepared.allowPooling ?? false,
        congestionControl: prepared.congestionControl,
        requireUnreliable: prepared.requireUnreliableDatagrams ?? false,
      });
      const state = createBrowserWebTransportState(
        spawned.value,
        version,
        session,
        scopeKey,
        ownerKeys,
      );
      const taskKey = browserWebTransportStateKey(state.task);
      if (!browserMessageScopeIsTracked(scopeKey)) {
        closeTrackedWebTransportState(state, "WebTransport owner closed during construction.");
        INFLIGHT_WEBTRANSPORTS.delete(taskKey);
        return webTransportCancellationOutcome("scope_close", "WebTransport owner closed during construction.");
      }
      if (browserOwnerIsClosing(scopeKey)) {
        void retireWebTransportAsync(state, version, "scope_close", "WebTransport owner is closing.",
          Object.freeze({ reason: "WebTransport owner is closing." }));
        return webTransportCancellationOutcome("scope_close", "WebTransport owner is closing.");
      }
    } catch (error) {
      const failure = webTransportFailureOutcome(
        `failed to construct browser WebTransport: ${errorMessage(error)}`,
        "permanent",
      );
      return settleWebTransportTask(spawned.value, failure, version) as BrowserOutcome<WebTransportHandle>;
    }

    return OutcomeFactory.ok(new WebTransportHandle(spawned.value, version));
  }
}

export class TaskHandle {
  constructor(
    readonly core: CoreTaskHandle,
    readonly consumerVersion: AbiVersion | null = null,
  ) {}

  toJSON(): HandleRef {
    return this.core.toJSON();
  }

  join(
    outcome: BrowserOutcome<WasmValue>,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<WasmValue> {
    let core: CoreTaskHandle;
    let version: AbiVersion | null;
    try { core = snapshotTaskHandle(this.core); version = snapshotOwnerCloseVersion(consumerVersion); }
    catch (error) { return ownerCloseFailure("task_join", error); }
    const state = lookupWebTransportState(core);
    if (!state) return taskJoin(core, outcome, version);
    return settleWebTransportTask(core, outcome, version,
      () => state.session.close({ reason: "WebTransport task completed." }));
  }

  cancel(
    tokenOrKind: CancellationToken | string,
    message?: string,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<void> {
    if (tokenOrKind instanceof CancellationToken) {
      return tokenOrKind.cancel(this, consumerVersion);
    }
    return cancelBrowserTask(this.core, tokenOrKind, message, consumerVersion);
  }
}

/** The running request of each handle that RegionHandle.fetchRequest() issued. */
const FETCH_REQUESTS = new WeakMap<FetchHandle, BrowserFetchRequest>();

/** A handle around a request of the low-level core, which keeps no response. */
function foreignFetchHandle(): BrowserOutcome<never> {
  return OutcomeFactory.err(
    "compatibility_rejected",
    "permanent",
    "this fetch handle was not issued by RegionHandle.fetchRequest()",
  );
}

export class FetchHandle {
  constructor(
    readonly core: CoreFetchHandle,
    readonly consumerVersion: AbiVersion | null = null,
  ) {}

  /**
   * The response with its whole body, once the request has ended and its host
   * cleanup is done. An HTTP error status is an ordinary response. A failed,
   * refused or oversized response is `err`, a cancelled request `cancelled`.
   * The request runs to its end even if nobody calls this. Repeated calls
   * return the same result.
   */
  join(): Promise<BrowserOutcome<BrowserFetchResult>> {
    return FETCH_REQUESTS.get(this)?.result ?? Promise.resolve(foreignFetchHandle());
  }

  /**
   * Abort the request before this call returns. The promise settles with the
   * outcome of the request when its host cleanup is done; for a request that
   * has already ended this is its original outcome.
   */
  cancel(reason?: string): Promise<BrowserOutcome<void>> {
    return FETCH_REQUESTS.get(this)?.cancel(reason) ?? Promise.resolve(foreignFetchHandle());
  }

  toJSON(): HandleRef {
    return this.core.toJSON();
  }
}

export class WebTransportHandle {
  constructor(
    readonly core: CoreTaskHandle,
    readonly consumerVersion: AbiVersion | null = null,
  ) {}

  toJSON(): HandleRef {
    return this.core.toJSON();
  }

  /**
   * Open a reliable bidirectional byte stream on this admitted session.
   * All open streams and pending admissions share the core's bounded session
   * capacity. Await a stream's `closed` promise to observe cleanup settlement
   * after the synchronous session, scope, or runtime close methods.
   */
  openStream(): Promise<BrowserOutcome<WebTransportBidirectionalStream>> {
    return SDK_WEBTRANSPORT_STREAMS.open({ session: this.core }, "bidirectional");
  }

  /** Open a reliable send-only stream; `finish()` sends its final byte boundary. */
  openUnidirectionalStream(): Promise<BrowserOutcome<WebTransportWritableStream>> {
    return SDK_WEBTRANSPORT_STREAMS.open({ session: this.core }, "unidirectional");
  }

  /**
   * Wait for a peer-created bidirectional stream. `ok(null)` means the host's
   * incoming collection reached EOF. Only one accept per direction may wait.
   */
  acceptBidirectionalStream(): Promise<BrowserOutcome<WebTransportBidirectionalStream | null>> {
    return SDK_WEBTRANSPORT_STREAMS.accept({ session: this.core }, "bidirectional");
  }

  /** Wait for a peer-created receive-only stream, or `ok(null)` at collection EOF. */
  acceptUnidirectionalStream(): Promise<BrowserOutcome<WebTransportReadableStream | null>> {
    return SDK_WEBTRANSPORT_STREAMS.accept({ session: this.core }, "unidirectional");
  }

  async ready(
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): Promise<BrowserOutcome<void>> {
    let core: CoreTaskHandle;
    try { core = snapshotTaskHandle(this.core); }
    catch (error) { return ownerCloseFailure("webtransport_ready", error); }
    const state = lookupWebTransportState(core);
    if (!state) {
      const terminal = takeTerminalWebTransportOutcome(core);
      if (terminal) {
        return webTransportOperationTerminal(terminal);
      }
      return invalidHandleOutcome("unknown WebTransport handle; the session may already be closed");
    }

    try {
      const ready = await waitForWebTransportDatagramHost(state, state.ready);
      return currentWebTransportTerminal(state) ?? ("terminal" in ready ? ready.terminal : OutcomeFactory.ok(undefined));
    } catch (error) {
      const terminal = currentWebTransportTerminal(state);
      if (terminal) return terminal;
      takeTerminalWebTransportOutcome(core);
      return webTransportFailureOutcome(
        `browser WebTransport readiness failed: ${errorMessage(error)}`,
      );
    }
  }

  /**
   * Copy and send one datagram, waiting for the host write to settle. Admission
   * is limited to 65,536 bytes per datagram and 256 sends / 1,048,576 bytes per
   * session, including readiness and in-flight waits. Queue exhaustion returns
   * a transient `compatibility_rejected` outcome before copying or host I/O;
   * retry after earlier sends settle. Owner closure cancels pending sends.
   * Successful host write completion is not a peer-delivery acknowledgement.
   */
  async sendDatagram(
    value: BrowserWebTransportPayload,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): Promise<BrowserOutcome<void>> {
    const state = lookupWebTransportState(this.core);
    if (!state) {
      const terminal = takeTerminalWebTransportOutcome(this.core);
      if (terminal) {
        return webTransportOperationTerminal(terminal);
      }
      return invalidHandleOutcome("unknown WebTransport handle; the session may already be closed");
    }

    let input: ReturnType<typeof prepareWebTransportPayload>;
    try {
      input = prepareWebTransportPayload(value);
    } catch (error) {
      return OutcomeFactory.err(
        "compatibility_rejected", "permanent",
        `browser WebTransport datagram send rejected: ${errorMessage(error)}`,
      );
    }
    if (state.datagramTerminal !== null) return currentWebTransportTerminal(state)!;
    if (state.pendingDatagramCount >= WEBTRANSPORT_DATAGRAM_LIMITS.maxQueuedDatagrams
      || input.byteLength > WEBTRANSPORT_DATAGRAM_LIMITS.maxQueuedBytes - state.pendingDatagramBytes) {
      return OutcomeFactory.err(
        "compatibility_rejected", "transient",
        "browser WebTransport send queue capacity exhausted; retry after pending sends settle",
      );
    }
    state.pendingDatagramCount += 1;
    state.pendingDatagramBytes += input.byteLength;
    try {
      // Hand off only the admitted copy. The asynchronous helper never retains
      // the original payload, its iterator, or an oversized backing buffer.
      return sendAdmittedWebTransportDatagram(this.core, state, input.copy(), input.byteLength);
    } catch (error) {
      state.pendingDatagramCount -= 1;
      state.pendingDatagramBytes -= input.byteLength;
      if (state.datagramTerminal !== null) return currentWebTransportTerminal(state)!;
      return OutcomeFactory.err(
        "compatibility_rejected", "permanent",
        `browser WebTransport datagram send rejected: ${errorMessage(error)}`,
      );
    }
  }

  async recvDatagram(
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): Promise<BrowserOutcome<Uint8Array>> {
    let core: CoreTaskHandle;
    let version: AbiVersion | null;
    try { core = snapshotTaskHandle(this.core); version = snapshotOwnerCloseVersion(consumerVersion); }
    catch (error) { return ownerCloseFailure("webtransport_recv", error); }
    const state = lookupWebTransportState(core);
    if (!state) {
      const terminal = takeTerminalWebTransportOutcome(core);
      if (terminal) {
        return webTransportOperationTerminal(terminal);
      }
      return invalidHandleOutcome("unknown WebTransport handle; the session may already be closed");
    }

    try {
      const ready = await waitForWebTransportDatagramHost(state, state.reader);
      if ("terminal" in ready) return currentWebTransportTerminal(state) ?? webTransportOperationTerminal(ready.terminal);
      let terminal = currentWebTransportTerminal(state);
      if (terminal) return terminal;
      const reader = ready.value;
      if (!reader) return currentWebTransportTerminal(state) ?? webTransportFailureOutcome("WebTransport reader was not acquired");
      const read = reader.read;
      terminal = currentWebTransportTerminal(state);
      if (terminal) return terminal;
      const readResult = await waitForWebTransportDatagramHost(state,
        trackWebTransportDatagramOperation(state, read.call(reader)));
      terminal = currentWebTransportTerminal(state);
      if (terminal) return terminal;
      if ("terminal" in readResult) return webTransportOperationTerminal(readResult.terminal);
      const done = readResult.value.done, value = readResult.value.value;
      terminal = currentWebTransportTerminal(state);
      if (terminal) return terminal;
      if (done || value === undefined) {
        const cancelled = webTransportCancellationOutcome(
          "webtransport_close",
          "WebTransport datagram reader reached end-of-stream.",
        );
        return webTransportOperationTerminal(settleWebTransportTask(core, cancelled, version,
          () => state.session.close({ reason: "WebTransport datagram reader reached end-of-stream." })));
      }
      const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
      return currentWebTransportTerminal(state) ?? OutcomeFactory.ok(bytes);
    } catch (error) {
      const terminal = currentWebTransportTerminal(state);
      if (terminal) return terminal;
      takeTerminalWebTransportOutcome(core);
      return webTransportFailureOutcome(
        `browser WebTransport datagram receive failed: ${errorMessage(error)}`,
      );
    }
  }

  /**
   * Close the connection and await datagrams, reliable streams, pending host
   * admissions, lock release, and terminal task publication. The result is a
   * cleanup receipt; successful cancellation returns ok. Failed attempts retain
   * ownership for an explicit retry without repeating settled native cleanup.
   */
  closeAsync(
    options: BrowserWebTransportCloseOptions = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): Promise<BrowserOutcome<void>> {
    try {
      const core = snapshotTaskHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      const reason = options.reason;
      const closeOptions = Object.freeze({ reason, closeCode: options.closeCode });
      const key = browserWebTransportStateKey(core);
      const state = OWNED_WEBTRANSPORTS.get(key);
      if (!state) return Promise.resolve(TERMINAL_WEBTRANSPORTS.has(key)
        ? OutcomeFactory.ok(undefined) : invalidHandleOutcome("unknown WebTransport cleanup owner"));
      return retireWebTransportAsync(state, version, "webtransport_close",
        reason ?? "WebTransport session closed by caller.", closeOptions);
    } catch (error) { return Promise.resolve(ownerCloseFailure("webtransport_close_async", error)); }
  }

  /** Cancel with an explicit kind/token, then await the same cleanup barrier. */
  cancelAsync(
    tokenOrKind: CancellationToken | string,
    message?: string,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): Promise<BrowserOutcome<void>> {
    try {
      const core = snapshotTaskHandle(this.core);
      const version = snapshotOwnerCloseVersion(consumerVersion);
      const kind = tokenOrKind instanceof CancellationToken ? tokenOrKind.kind : tokenOrKind;
      const reason = tokenOrKind instanceof CancellationToken ? tokenOrKind.message : message;
      const key = browserWebTransportStateKey(core);
      const state = OWNED_WEBTRANSPORTS.get(key);
      if (!state) return Promise.resolve(TERMINAL_WEBTRANSPORTS.has(key)
        ? OutcomeFactory.ok(undefined) : invalidHandleOutcome("unknown WebTransport cleanup owner"));
      return retireWebTransportAsync(state, version, kind, reason, Object.freeze({ reason }));
    } catch (error) { return Promise.resolve(ownerCloseFailure("webtransport_cancel_async", error)); }
  }

  close(
    options: BrowserWebTransportCloseOptions = {},
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<void> {
    let core: CoreTaskHandle;
    let version: AbiVersion | null;
    try { core = snapshotTaskHandle(this.core); version = snapshotOwnerCloseVersion(consumerVersion); }
    catch (error) { return ownerCloseFailure("webtransport_close", error); }
    const state = lookupWebTransportState(core);
    if (!state) {
      const terminal = takeTerminalWebTransportOutcome(core);
      if (terminal) {
        return collapseTaskOutcome(terminal);
      }
      return invalidHandleOutcome("unknown WebTransport handle; the session may already be closed");
    }

    try {
      if (state.termination) return collapseTaskOutcome(settleWebTransportTask(core, state.termination.outcome, version));
      const reason = options.reason;
      const closeOptions = Object.freeze({ reason, closeCode: options.closeCode });
      if (lookupWebTransportState(core) !== state) return invalidHandleOutcome("WebTransport owner closed while reading close options");
      const terminal = webTransportCancellationOutcome(
        "webtransport_close",
        reason ?? "WebTransport session closed by caller.",
      );
      return collapseTaskOutcome(
        settleWebTransportTask(
          core,
          terminal,
          version,
          () => state.session.close(closeOptions),
        ),
      );
    } catch (error) {
      return webTransportFailureOutcome(
        `browser WebTransport close failed: ${errorMessage(error)}`,
      );
    }
  }

  cancel(
    tokenOrKind: CancellationToken | string,
    message?: string,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<void> {
    let core: CoreTaskHandle;
    let version: AbiVersion | null;
    try { core = snapshotTaskHandle(this.core); version = snapshotOwnerCloseVersion(consumerVersion); }
    catch (error) { return ownerCloseFailure("webtransport_cancel", error); }
    const token =
      tokenOrKind instanceof CancellationToken
        ? tokenOrKind
        : new CancellationToken(tokenOrKind, message, consumerVersion);
    const state = lookupWebTransportState(core);
    if (!state) {
      const terminal = takeTerminalWebTransportOutcome(core);
      if (terminal) {
        return collapseTaskOutcome(terminal);
      }
      return invalidHandleOutcome("unknown WebTransport handle; the session may already be closed");
    }

    if (state.termination) return collapseTaskOutcome(settleWebTransportTask(core, state.termination.outcome, version));
    const kind = token.kind, cancellationMessage = token.message;
    // Token getters may begin termination, so inspect a fresh state reference.
    const currentState = lookupWebTransportState(core);
    if (currentState !== state) return invalidHandleOutcome("WebTransport owner closed while reading cancellation options");
    if (currentState.termination) return collapseTaskOutcome(settleWebTransportTask(core, currentState.termination.outcome, version));
    const cancelOutcome = taskCancel(
      {
        task: core,
        kind,
        message: cancellationMessage,
      },
      version,
    );
    if (cancelOutcome.outcome !== "ok") {
      return cancelOutcome;
    }

    const terminal = webTransportCancellationOutcome(kind, cancellationMessage, "cancelling");
    return collapseTaskOutcome(
      settleWebTransportTask(
        core,
        terminal,
        version,
        () => state.session.close(cancellationMessage === undefined ? undefined : { reason: cancellationMessage }),
      ),
    );
  }
}

type BrowserStorageTarget = Pick<BrowserStorage,
  "backend" | "globalObject" | "dbName" | "storeName" | "version" | "onIndexedDbBlocked">;
type ResolvedBrowserStoragePolicy = Readonly<{
  authority: Readonly<{
    allowedBackends: readonly BrowserStorageBackend[];
    allowedNamespaces: readonly string[];
    allowedOperations: readonly BrowserStorageOperation[];
  }>;
  limits: Readonly<BrowserStoragePolicyLimits>;
}>;
type BrowserStoragePolicyBinding = Readonly<{
  policy: ResolvedBrowserStoragePolicy;
  target: Readonly<BrowserStorageTarget>;
}>;
const BROWSER_STORAGE_POLICY_BINDINGS = new WeakMap<object, BrowserStoragePolicyBinding>();
const BROWSER_STORAGE_POLICY_ERRORS = new WeakSet<object>();
const STORAGE_POLICY_CHAR_CODE = String.prototype.charCodeAt;
const STORAGE_POLICY_TRIM = String.prototype.trim;

function isBrowserStoragePolicyError(error: unknown): error is BrowserStoragePolicyError {
  return error !== null && typeof error === "object" && BROWSER_STORAGE_POLICY_ERRORS.has(error);
}

function storagePolicyBytes(value: string): number {
  if (typeof value !== "string") throw new TypeError("storage policy names must be strings");
  let bytes = 0;
  for (let index = 0; index < value.length; index += 1) {
    const unit = Reflect.apply(STORAGE_POLICY_CHAR_CODE, value, [index]) as number;
    if (unit < 0x80) bytes += 1;
    else if (unit < 0x800) bytes += 2;
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      const trailing = Reflect.apply(STORAGE_POLICY_CHAR_CODE, value, [++index]) as number;
      if (!(trailing >= 0xdc00 && trailing <= 0xdfff)) throw new TypeError("storage policy names require well-formed UTF-16");
      bytes += 4;
    } else {
      if (unit >= 0xdc00 && unit <= 0xdfff) throw new TypeError("storage policy names require well-formed UTF-16");
      bytes += 3;
    }
  }
  return bytes;
}

function storagePolicyName(value: string): string {
  storagePolicyBytes(value);
  const normalized = Reflect.apply(STORAGE_POLICY_TRIM, value, []) as string;
  if (!normalized) throw new TypeError("storage policy names must not be empty");
  return normalized;
}

function storagePolicyIncludes<T>(values: readonly T[], value: T): boolean {
  for (let index = 0; index < values.length; index += 1) if (values[index] === value) return true;
  return false;
}

function prepareBrowserStoragePolicy(policy: BrowserStoragePolicy | undefined): ResolvedBrowserStoragePolicy | undefined {
  if (policy === undefined) return undefined;
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) throw new TypeError("storage policy must be an object");
  const authority = policy.authority;
  if (authority !== undefined && (!authority || typeof authority !== "object" || Array.isArray(authority))) {
    throw new TypeError("storage policy authority must be an object");
  }
  const limits = policy.limits;
  if (limits !== undefined && (!limits || typeof limits !== "object" || Array.isArray(limits))) {
    throw new TypeError("storage policy limits must be an object");
  }
  const limit = (name: keyof BrowserStoragePolicyLimits, minimum: number): number => {
    const supplied = limits?.[name];
    const value = supplied === undefined ? BROWSER_STORAGE_POLICY_DEFAULTS[name] : supplied;
    if (!Number.isSafeInteger(value) || value < minimum) throw new TypeError("storage policy " + name + " must be a finite safe integer");
    return value;
  };
  const preparedLimits = Object.freeze({
    maxNamespaceBytes: limit("maxNamespaceBytes", 1),
    maxKeyBytes: limit("maxKeyBytes", 1),
    maxValueBytes: limit("maxValueBytes", 0),
    maxEntriesPerNamespace: limit("maxEntriesPerNamespace", 0),
    maxBytesPerNamespace: limit("maxBytesPerNamespace", 0),
  });
  const grants = <T extends string>(raw: readonly T[] | undefined, accepts: (value: T) => boolean): readonly T[] => {
    if (raw === undefined) return Object.freeze([]);
    if (!Array.isArray(raw)) throw new TypeError("storage policy grants must be arrays");
    const length = raw.length;
    if (!Number.isSafeInteger(length) || length < 0 || length > 1024) throw new TypeError("storage policy grant lists must contain at most 1024 entries");
    const copy: T[] = [];
    for (let index = 0; index < length; index += 1) {
      const value: T = raw[index]!;
      if (typeof value !== "string" || !accepts(value)) throw new TypeError("invalid storage policy grant");
      if (!storagePolicyIncludes(copy, value)) copy[copy.length] = value;
    }
    return Object.freeze(copy);
  };
  return Object.freeze({
    authority: Object.freeze({
      allowedBackends: grants(authority?.allowedBackends, value => value === "indexeddb" || value === "localstorage"),
      allowedNamespaces: grants(authority?.allowedNamespaces, value =>
        storagePolicyName(value) === value && storagePolicyBytes(value) <= preparedLimits.maxNamespaceBytes + 2),
      allowedOperations: grants(authority?.allowedOperations, value =>
        value === "get" || value === "set" || value === "delete" || value === "list_keys" || value === "clear_namespace"),
    }),
    limits: preparedLimits,
  });
}

function bindBrowserStoragePolicy(owner: object, target: BrowserStorageTarget, policy: ResolvedBrowserStoragePolicy | undefined): void {
  if (!policy) return;
  const snapshot = Object.freeze({
    backend: target.backend, globalObject: target.globalObject, dbName: target.dbName,
    storeName: target.storeName, version: target.version, onIndexedDbBlocked: target.onIndexedDbBlocked,
  });
  const binding = Object.freeze({ policy, target: snapshot });
  BROWSER_STORAGE_POLICY_BINDINGS.set(owner, binding);
  BROWSER_STORAGE_POLICY_BINDINGS.set(snapshot, binding);
}

function storagePolicyTarget(owner: object, fallback: BrowserStorageTarget): BrowserStorageTarget {
  return BROWSER_STORAGE_POLICY_BINDINGS.get(owner)?.target ?? fallback;
}

function authorizeBrowserStoragePolicy(
  policy: ResolvedBrowserStoragePolicy,
  backend: BrowserStorageBackend,
  namespace: string,
  operations: readonly BrowserStorageOperation[],
  key?: string,
): void {
  if (!storagePolicyIncludes(policy.authority.allowedBackends, backend)) throw new BrowserStoragePolicyError("backend_denied");
  let namespaceAllowed = false;
  const selectors = policy.authority.allowedNamespaces;
  for (let selectorIndex = 0; selectorIndex < selectors.length; selectorIndex += 1) {
    const selector = selectors[selectorIndex]!;
    if (selector === "*" || selector === namespace) { namespaceAllowed = true; break; }
    if (selector.length >= 2 && selector[selector.length - 2] === ":" && selector[selector.length - 1] === "*") {
      const length = selector.length - 2;
      if (namespace.length < length || namespace.length > length && namespace[length] !== ":") continue;
      let matches = true;
      for (let index = 0; index < length; index += 1) if (namespace[index] !== selector[index]) { matches = false; break; }
      if (matches) { namespaceAllowed = true; break; }
    }
  }
  if (!namespaceAllowed) throw new BrowserStoragePolicyError("namespace_denied");
  for (let index = 0; index < operations.length; index += 1) {
    if (!storagePolicyIncludes(policy.authority.allowedOperations, operations[index]!)) throw new BrowserStoragePolicyError("operation_denied");
  }
  if (storagePolicyBytes(namespace) > policy.limits.maxNamespaceBytes) throw new BrowserStoragePolicyError("namespace_too_large");
  if (key !== undefined && storagePolicyBytes(key) > policy.limits.maxKeyBytes) throw new BrowserStoragePolicyError("key_too_large");
}

function preflightBrowserStoragePolicy(owner: object, namespace: string, operations: readonly BrowserStorageOperation[]): void {
  const binding = BROWSER_STORAGE_POLICY_BINDINGS.get(owner);
  if (binding) authorizeBrowserStoragePolicy(binding.policy, binding.target.backend, storagePolicyName(namespace), operations);
}

function storagePolicyValueLength(value: BrowserStorageValue): number {
  if (ARRAY_BUFFER_IS_VIEW(value)) return browserStorageViewParts(value).byteLength;
  if (Array.isArray(value)) return value.length;
  if (ARRAY_BUFFER_BYTE_LENGTH_GETTER) {
    try { return Reflect.apply(ARRAY_BUFFER_BYTE_LENGTH_GETTER, value, []) as number; } catch { /* Reject below. */ }
  }
  throw new TypeError("browser storage requires byte values");
}

function checkStoragePolicyValue(policy: ResolvedBrowserStoragePolicy, value: BrowserStorageValue): number {
  const length = storagePolicyValueLength(value);
  if (!Number.isSafeInteger(length) || length < 0) throw new TypeError("browser storage requires a finite byte length");
  if (length > policy.limits.maxValueBytes) throw new BrowserStoragePolicyError("value_too_large");
  return length;
}

function snapshotStoragePolicyValue(
  policy: ResolvedBrowserStoragePolicy, value: BrowserStorageValue, remainingBytes = Number.MAX_SAFE_INTEGER,
): Uint8Array {
  const length = checkStoragePolicyValue(policy, value);
  if (length > remainingBytes) throw new BrowserStoragePolicyError("bytes_exceeded");
  if (Array.isArray(value)) {
    const bytes = new Uint8Array(length);
    for (let index = 0; index < bytes.length; index += 1) {
      const byte = value[index];
      if (!Number.isInteger(byte) || byte! < 0 || byte! > 255) throw new TypeError("browser storage requires byte values");
      bytes[index] = byte!;
    }
    return bytes;
  }
  const normalized = normalizeBrowserStorageValue(value);
  checkStoragePolicyValue(policy, normalized);
  if (normalized.byteLength > remainingBytes) throw new BrowserStoragePolicyError("bytes_exceeded");
  return new Uint8Array(normalized);
}

function checkStoragePolicyEncodedValue(policy: ResolvedBrowserStoragePolicy | undefined, value: string): void {
  if (!policy) return;
  // BrowserStorage writes unpadded base64url. Refuse before padding, atob or a
  // Uint8Array allocation; stored data may predate this handle's policy.
  if (Math.floor(value.length * 3 / 4) > policy.limits.maxValueBytes) throw new BrowserStoragePolicyError("value_too_large");
  if (value.length % 4 === 1 || !/^[A-Za-z0-9_-]*$/u.test(value)) throw new BrowserStoragePolicyError("invalid_stored_data");
}

function decodeStoragePolicyKey(
  policy: ResolvedBrowserStoragePolicy | undefined, raw: unknown, prefix: string,
  decode: (raw: string) => string | null,
): string | null {
  if (!policy) return typeof raw === "string" ? decode(raw) : null;
  if (typeof raw !== "string" || raw.length - prefix.length > Math.ceil(policy.limits.maxKeyBytes * 4 / 3)) {
    throw new BrowserStoragePolicyError("key_too_large");
  }
  const key = decode(raw);
  if (key === null) throw new BrowserStoragePolicyError("invalid_stored_data");
  if (storagePolicyBytes(key) > policy.limits.maxKeyBytes) throw new BrowserStoragePolicyError("key_too_large");
  return key;
}

function checkStoragePolicyCount(policy: ResolvedBrowserStoragePolicy, count: number): void {
  if (!Number.isSafeInteger(count) || count < 0) throw new BrowserStoragePolicyError("invalid_stored_data");
  if (count > policy.limits.maxEntriesPerNamespace) throw new BrowserStoragePolicyError("entries_exceeded");
}

interface BrowserStorageExchangeReadLimits {
  readonly maxValueBytes: number;
  readonly remainingBytes: number;
}

function snapshotStorageExchangeValue(
  value: BrowserStorageValue, limits: BrowserStorageExchangeReadLimits,
  policy?: ResolvedBrowserStoragePolicy, policyRemainingBytes = Number.MAX_SAFE_INTEGER,
): Uint8Array {
  // Inspect native byte lengths before copying, including subviews and foreign
  // realm buffers. Plain arrays are copied by bounded index, without iterators.
  const length = storagePolicyValueLength(value);
  if (!Number.isSafeInteger(length) || length < 0) throw new TypeError("storage exchange requires a finite byte length");
  if (policy && length > policy.limits.maxValueBytes) throw new BrowserStoragePolicyError("value_too_large");
  if (length > policyRemainingBytes) throw new BrowserStoragePolicyError("bytes_exceeded");
  if (length > limits.maxValueBytes) throw new BrowserStorageExchangeError("value_too_large");
  if (length > limits.remainingBytes) throw new BrowserStorageExchangeError("bytes_exceeded");
  if (Array.isArray(value)) {
    const bytes = new Uint8Array(length);
    for (let index = 0; index < length; index += 1) {
      const byte = value[index];
      if (!Number.isInteger(byte) || byte! < 0 || byte! > 255) throw new TypeError("storage exchange requires byte values");
      bytes[index] = byte!;
    }
    return bytes;
  }
  const normalized = normalizeBrowserStorageValue(value);
  // A resizable buffer must not enlarge the admitted copy between inspection
  // and normalization. The owned result never exposes its backing prefix/tail.
  if (normalized.byteLength !== length) throw new TypeError("storage exchange value changed byte length");
  return new Uint8Array(normalized);
}

interface BrowserStorageTransactionCancellation {
  cancelled: boolean;
  abort: (() => void) | undefined;
  readonly error: BrowserStorageExchangeError;
  check(): boolean;
  dispose(): void;
}

function storageExchangeCancellation(signal: AbortSignal | null | undefined): BrowserStorageTransactionCancellation {
  const state: BrowserStorageTransactionCancellation = {
    cancelled: false, abort: undefined,
    error: new BrowserStorageExchangeError("cancelled"),
    check: () => state.cancelled,
    dispose() {},
  };
  if (signal === undefined || signal === null) return state;
  const signalClass = typeof AbortSignal === "function" ? AbortSignal : null;
  const aborted = signalClass && Object.getOwnPropertyDescriptor(signalClass.prototype, "aborted")?.get;
  const target = typeof EventTarget === "function" ? EventTarget.prototype : null;
  if (!signalClass || !aborted || !target) throw new TypeError("storage exchange signal requires a native AbortSignal");
  // Use native brand checks and event methods, never caller-supplied accessors.
  Reflect.apply(aborted, signal, []);
  const observed = typeof signalClass.any === "function"
    ? Reflect.apply(signalClass.any, signalClass, [[signal]]) as AbortSignal : signal;
  const add = target.addEventListener, remove = target.removeEventListener;
  state.check = () => {
    if (!state.cancelled && (Reflect.apply(aborted, signal, []) || Reflect.apply(aborted, observed, []))) {
      state.cancelled = true;
      state.abort?.();
    }
    return state.cancelled;
  };
  const cancel = (): void => { state.check(); };
  // A derived signal also observes native cancellation when another listener
  // on the supplied signal stops immediate propagation.
  Reflect.apply(add, observed, ["abort", cancel, { once: true }]);
  state.dispose = () => { Reflect.apply(remove, observed, ["abort", cancel]); };
  state.check();
  return state;
}

export class BrowserStorage {
  readonly policy: BrowserStoragePolicy | undefined;
  readonly backend: BrowserStorageBackend;
  readonly dbName: string;
  readonly globalObject: Record<string, unknown> | undefined;
  readonly onIndexedDbBlocked: ((progress: BrowserIndexedDbBlockedProgress) => void) | undefined;
  readonly storeName: string;
  readonly version: number;

  constructor(options: BrowserStorageOptions = {}) {
    const policy = prepareBrowserStoragePolicy(options.policy);
    this.policy = policy;
    this.backend = options.backend ?? "indexeddb";
    this.dbName = options.dbName ?? DEFAULT_INDEXEDDB_NAME;
    this.globalObject = options.globalObject ?? defaultGlobalObject();
    this.onIndexedDbBlocked = options.onIndexedDbBlocked;
    this.storeName = options.storeName ?? DEFAULT_INDEXEDDB_STORE;
    this.version = options.version ?? DEFAULT_INDEXEDDB_VERSION;
    bindBrowserStoragePolicy(this, this, policy);
  }

  diagnostics(): BrowserStorageSupportDiagnostics {
    const target = storagePolicyTarget(this, this);
    return detectBrowserStorageSupport(target.backend, target.globalObject);
  }

  /**
   * Atomically compare and replace a bounded batch in one IndexedDB namespace.
   * All predicates observe one readwrite transaction; a mismatch writes nothing.
   * Requires get plus set/delete policy grants for every specified replacement.
   * Cancellation waits for open cleanup and native abort/completion. If commit
   * already won, the committed result wins. localStorage is unsupported.
   */
  async compareExchange(
    namespace: string, exchanges: readonly BrowserStorageExchange[], options: BrowserStorageExchangeOptions = {},
  ): Promise<BrowserStorageExchangeResult> {
    if (!options || typeof options !== "object" || Array.isArray(options)) throw new TypeError("storage exchange options must be an object");
    const limit = (name: keyof typeof BROWSER_STORAGE_EXCHANGE_DEFAULTS, minimum: number, maximum: number): number => {
      const supplied = options[name];
      const value = supplied === undefined ? BROWSER_STORAGE_EXCHANGE_DEFAULTS[name] : supplied;
      if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new TypeError("invalid storage exchange " + name);
      return value;
    };
    const maxExchanges = limit("maxExchanges", 1, 1024);
    const maxValueBytes = limit("maxValueBytes", 0, 16_777_216);
    const maxTotalBytes = limit("maxTotalBytes", 1, 67_108_864);
    if (!Array.isArray(exchanges)) throw new TypeError("storage exchange batch must be an array");
    const count = exchanges.length;
    if (!Number.isSafeInteger(count) || count < 1 || count > maxExchanges) {
      throw new TypeError("storage exchange batch must be a nonempty bounded array");
    }
    const name = (value: string): string => {
      if (typeof value !== "string") throw new TypeError("storage exchange names must be strings");
      if (value.length > maxTotalBytes) throw new BrowserStorageExchangeError("bytes_exceeded");
      return storagePolicyName(value);
    };
    const normalizedNamespace = name(namespace);
    const namespaceBytes = storagePolicyBytes(normalizedNamespace);
    const binding = BROWSER_STORAGE_POLICY_BINDINGS.get(this);
    const target: BrowserStorageTarget = binding?.target ?? Object.freeze({
      backend: this.backend, globalObject: this.globalObject, dbName: this.dbName,
      storeName: this.storeName, version: this.version, onIndexedDbBlocked: this.onIndexedDbBlocked,
    });
    const owned: { key: string; expected: Uint8Array | null; replacement: Uint8Array | null }[] = [];
    const keys = new Set<string>();
    let totalBytes = 0;
    for (let index = 0; index < count; index += 1) {
      const exchange = exchanges[index];
      if (!exchange || typeof exchange !== "object" || Array.isArray(exchange)) throw new TypeError("invalid storage exchange entry");
      const key = name(exchange.key);
      if (keys.has(key)) throw new TypeError("storage exchange keys must be distinct after normalization");
      keys.add(key);
      const expected = exchange.expected, replacement = exchange.replacement;
      if (binding) authorizeBrowserStoragePolicy(binding.policy, target.backend, normalizedNamespace,
        ["get", replacement === null ? "delete" : "set"], key);
      const namesBytes = namespaceBytes + storagePolicyBytes(key);
      if (namesBytes > maxTotalBytes - totalBytes) throw new BrowserStorageExchangeError("bytes_exceeded");
      totalBytes += namesBytes;
      const snapshot = (value: BrowserStorageValue | null, writing: boolean): Uint8Array | null => {
        if (value === null) return null;
        const bytes = snapshotStorageExchangeValue(value, { maxValueBytes, remainingBytes: maxTotalBytes - totalBytes },
          binding?.policy, binding && writing ? binding.policy.limits.maxBytesPerNamespace - namesBytes : undefined);
        totalBytes += bytes.byteLength;
        return bytes;
      };
      owned.push({ key, expected: snapshot(expected, false), replacement: snapshot(replacement, true) });
    }
    if (target.backend !== "indexeddb") throw new BrowserStorageExchangeError("unsupported_backend");
    const cancellation = storageExchangeCancellation(options.signal);
    try {
      if (cancellation.check()) throw cancellation.error;
      assertBrowserStorageSupport(detectBrowserStorageSupport(target.backend, target.globalObject));
      return await runBrowserStorageTransaction<BrowserStorageExchangeResult>(target, normalizedNamespace, "readwrite", (transaction, finish) => {
        const previous: (Uint8Array | null)[] = [];
        let index = 0, matches = true;
        const advance = (): void => {
          if (index === owned.length) {
            if (matches) {
              for (const exchange of owned) {
                if (exchange.replacement === null) transaction.delete(exchange.key);
                else transaction.set(exchange.key, exchange.replacement);
              }
            }
            finish(Object.freeze({ exchanged: matches, previous: Object.freeze(previous) }));
            return;
          }
          const exchange = owned[index++]!;
          const consume = (bytes: Uint8Array | null): void => {
            previous.push(bytes);
            if (bytes !== null) totalBytes += bytes.byteLength;
            if (bytes === null || exchange.expected === null) {
              if (bytes !== exchange.expected) matches = false;
            } else if (bytes.byteLength !== exchange.expected.byteLength) matches = false;
            else {
              for (let offset = 0; offset < bytes.byteLength; offset += 1) {
                if (bytes[offset] !== exchange.expected[offset]) { matches = false; break; }
              }
            }
            advance();
          };
          // get() preserves legacy null/undefined decoding. A conditional
          // absence predicate instead needs actual record presence, including
          // malformed values written outside this SDK. Both requests remain
          // in the same serialized transaction.
          transaction.has(exchange.key, (exists) => {
            if (!exists) { consume(null); return; }
            transaction.get(exchange.key, (bytes) => {
              if (bytes === null) throw new TypeError("storage exchange found a present non-byte value");
              consume(bytes);
            }, undefined, { maxValueBytes, remainingBytes: maxTotalBytes - totalBytes });
          });
        };
        advance();
      }, false, [], cancellation);
    } catch (error) {
      if (error instanceof BrowserStorageExchangeError || isBrowserStoragePolicyError(error)) throw error;
      throw new BrowserStorageExchangeError("transaction_failed", error);
    } finally { cancellation.dispose(); }
  }

  async get(namespace: string, key: string): Promise<Uint8Array | null> {
    if (BROWSER_STORAGE_POLICY_BINDINGS.has(this)) return runBrowserStoragePolicyOperation<Uint8Array | null>(this, "get", namespace, key);
    const normalizedNamespace = normalizeBrowserStorageNamespace(namespace);
    const normalizedKey = normalizeBrowserStorageKey(key);
    assertBrowserStorageSupport(this.diagnostics());

    try {
      if (this.backend === "indexeddb") {
        const database = await openIndexedDbDatabase(
          this.globalObject,
          this.dbName,
          this.storeName,
          this.version,
          this.onIndexedDbBlocked,
        );
        try {
          const { store } = openIndexedDbStore(database, this.storeName, "readonly");
          const request = store.get(
            encodeIndexedDbStorageKey(normalizedNamespace, normalizedKey, this.globalObject),
          );
          const result = await awaitIndexedDbRequest(request);
          if (result === undefined || result === null) {
            return null;
          }
          const bytes = normalizeBrowserStorageValue(result as BrowserStorageValue);
          return compactIndexedDbBytes(bytes);
        } finally {
          database.close();
        }
      }

      const storage = browserLocalStorage(this.globalObject);
      if (!storage) {
        throw createBrowserStorageUnsupportedError(this.diagnostics());
      }
      const result = storage.getItem(
        encodeLocalStorageKey(normalizedNamespace, normalizedKey, this.globalObject),
      );
      if (result === null) {
        return null;
      }
      const decoded = decodeBrowserStorageBytes(result, this.globalObject);
      if (decoded === null) {
        throw new Error("localStorage value could not be decoded from the BrowserStorage format");
      }
      return decoded;
    } catch (error) {
      throw createBrowserStorageOperationError(
        createBrowserStorageOperationDiagnostics(
          this.backend,
          "get",
          normalizedNamespace,
          normalizedKey,
          errorMessage(error),
          this.globalObject,
        ),
      );
    }
  }

  /** Persist a snapshot of the value's visible bytes before waiting for storage. */
  async set(namespace: string, key: string, value: BrowserStorageValue): Promise<void> {
    if (BROWSER_STORAGE_POLICY_BINDINGS.has(this)) return runBrowserStoragePolicyOperation<void>(this, "set", namespace, key, value);
    const normalizedNamespace = normalizeBrowserStorageNamespace(namespace);
    const normalizedKey = normalizeBrowserStorageKey(key);
    const normalizedValue = normalizeBrowserStorageValue(value);
    assertBrowserStorageSupport(this.diagnostics());

    try {
      if (this.backend === "indexeddb") {
        // Opening the database suspends before IndexedDB can structured-clone
        // the value. Own exactly its visible bytes now so buffer reuse or
        // transfer by the caller cannot change an already accepted write.
        // Plain byte arrays were already copied by normalization.
        const ownedValue = Array.isArray(value) ? normalizedValue : new Uint8Array(normalizedValue);
        const database = await openIndexedDbDatabase(
          this.globalObject,
          this.dbName,
          this.storeName,
          this.version,
          this.onIndexedDbBlocked,
        );
        try {
          const { transaction, store } = openIndexedDbStore(database, this.storeName, "readwrite");
          store.put(
            ownedValue,
            encodeIndexedDbStorageKey(normalizedNamespace, normalizedKey, this.globalObject),
          );
          await awaitIndexedDbTransaction(transaction);
          return;
        } finally {
          database.close();
        }
      }

      const storage = browserLocalStorage(this.globalObject);
      if (!storage) {
        throw createBrowserStorageUnsupportedError(this.diagnostics());
      }
      storage.setItem(
        encodeLocalStorageKey(normalizedNamespace, normalizedKey, this.globalObject),
        encodeBrowserStorageBytes(normalizedValue, this.globalObject),
      );
    } catch (error) {
      throw createBrowserStorageOperationError(
        createBrowserStorageOperationDiagnostics(
          this.backend,
          "set",
          normalizedNamespace,
          normalizedKey,
          errorMessage(error),
          this.globalObject,
        ),
      );
    }
  }

  async delete(namespace: string, key: string): Promise<boolean> {
    if (BROWSER_STORAGE_POLICY_BINDINGS.has(this)) return runBrowserStoragePolicyOperation<boolean>(this, "delete", namespace, key);
    const normalizedNamespace = normalizeBrowserStorageNamespace(namespace);
    const normalizedKey = normalizeBrowserStorageKey(key);
    assertBrowserStorageSupport(this.diagnostics());

    try {
      if (this.backend === "indexeddb") {
        const database = await openIndexedDbDatabase(
          this.globalObject,
          this.dbName,
          this.storeName,
          this.version,
          this.onIndexedDbBlocked,
        );
        try {
          const { transaction, store } = openIndexedDbStore(database, this.storeName, "readwrite");
          const storageKey = encodeIndexedDbStorageKey(
            normalizedNamespace,
            normalizedKey,
            this.globalObject,
          );
          const existing = await awaitIndexedDbRequest(store.getKey(storageKey));
          store.delete(storageKey);
          await awaitIndexedDbTransaction(transaction);
          return existing !== undefined && existing !== null;
        } finally {
          database.close();
        }
      }

      const storage = browserLocalStorage(this.globalObject);
      if (!storage) {
        throw createBrowserStorageUnsupportedError(this.diagnostics());
      }
      const storageKey = encodeLocalStorageKey(
        normalizedNamespace,
        normalizedKey,
        this.globalObject,
      );
      const existed = storage.getItem(storageKey) !== null;
      storage.removeItem(storageKey);
      return existed;
    } catch (error) {
      throw createBrowserStorageOperationError(
        createBrowserStorageOperationDiagnostics(
          this.backend,
          "delete",
          normalizedNamespace,
          normalizedKey,
          errorMessage(error),
          this.globalObject,
        ),
      );
    }
  }

  async listKeys(namespace: string): Promise<string[]> {
    if (BROWSER_STORAGE_POLICY_BINDINGS.has(this)) return runBrowserStoragePolicyOperation<string[]>(this, "list_keys", namespace);
    const normalizedNamespace = normalizeBrowserStorageNamespace(namespace);
    assertBrowserStorageSupport(this.diagnostics());

    try {
      if (this.backend === "indexeddb") {
        const database = await openIndexedDbDatabase(
          this.globalObject,
          this.dbName,
          this.storeName,
          this.version,
          this.onIndexedDbBlocked,
        );
        try {
          const { store } = openIndexedDbStore(database, this.storeName, "readonly");
          const namespaceRange = indexedDbNamespaceRange(normalizedNamespace, this.globalObject);
          const request = store.getAllKeys(namespaceRange);
          const rawKeys = await awaitIndexedDbRequest(request);
          const keys = Array.from(rawKeys as ArrayLike<unknown>)
            .map((value) =>
              typeof value === "string"
                ? decodeIndexedDbStorageKey(value, normalizedNamespace, this.globalObject)
                : null,
            )
            .filter((value): value is string => value !== null);
          keys.sort();
          return Array.from(new Set(keys));
        } finally {
          database.close();
        }
      }

      const storage = browserLocalStorage(this.globalObject);
      if (!storage) {
        throw createBrowserStorageUnsupportedError(this.diagnostics());
      }
      const prefix = localStorageNamespacePrefix(normalizedNamespace, this.globalObject);
      const keys: string[] = [];
      for (let index = 0; index < storage.length; index += 1) {
        const maybeKey = storage.key(index);
        if (!maybeKey || !maybeKey.startsWith(prefix)) {
          continue;
        }
        const decoded = decodeLocalStorageKey(maybeKey, normalizedNamespace, this.globalObject);
        if (decoded !== null) {
          keys.push(decoded);
        }
      }
      keys.sort();
      return Array.from(new Set(keys));
    } catch (error) {
      throw createBrowserStorageOperationError(
        createBrowserStorageOperationDiagnostics(
          this.backend,
          "list_keys",
          normalizedNamespace,
          undefined,
          errorMessage(error),
          this.globalObject,
        ),
      );
    }
  }

  async clearNamespace(namespace: string): Promise<number> {
    if (BROWSER_STORAGE_POLICY_BINDINGS.has(this)) return runBrowserStoragePolicyOperation<number>(this, "clear_namespace", namespace);
    const normalizedNamespace = normalizeBrowserStorageNamespace(namespace);
    assertBrowserStorageSupport(this.diagnostics());

    try {
      if (this.backend === "indexeddb") {
        const database = await openIndexedDbDatabase(
          this.globalObject,
          this.dbName,
          this.storeName,
          this.version,
          this.onIndexedDbBlocked,
        );
        try {
          const { transaction, store } = openIndexedDbStore(database, this.storeName, "readwrite");
          const namespaceRange = indexedDbNamespaceRange(normalizedNamespace, this.globalObject);
          const transactionCompletion = awaitIndexedDbTransaction(transaction);
          const countRequest = store.count(namespaceRange);
          store.delete(namespaceRange);
          const [rawCount] = await Promise.all([
            awaitIndexedDbRequest(countRequest),
            transactionCompletion,
          ]);
          return rawCount as number;
        } finally {
          database.close();
        }
      }

      const storage = browserLocalStorage(this.globalObject);
      if (!storage) {
        throw createBrowserStorageUnsupportedError(this.diagnostics());
      }
      return clearLocalStorageNamespace(storage, normalizedNamespace, this.globalObject);
    } catch (error) {
      throw createBrowserStorageOperationError(
        createBrowserStorageOperationDiagnostics(
          this.backend,
          "clear_namespace",
          normalizedNamespace,
          undefined,
          errorMessage(error),
          this.globalObject,
        ),
      );
    }
  }
}

function browserArtifactFailureGuidance(reason: BrowserArtifactFailureReason): string[] {
  switch (reason) {
    case "payload_too_large":
      return [
        "Reduce the artifact payload size or raise the explicit BrowserArtifactStore retention limits before retrying.",
        "Persist only redacted, support-grade payloads instead of full unbounded traces.",
      ];
    case "quota_exceeded":
      return [
        "Raise the explicit retention policy or clear older browser artifacts before retrying.",
        "Prefer IndexedDB over localStorage for larger durable artifact sets.",
      ];
    case "artifact_not_found":
      return [
        "Call listArtifacts() before export or download when artifact IDs may have been evicted by retention policy.",
      ];
    case "artifact_conflict":
      return [
        "Import into a fresh artifact namespace or explicitly select conflict: 'replace' to replace matching IDs.",
      ];
    case "invalid_archive":
      return [
        "Import a complete, unmodified schema-version-1 archive returned by exportArchive().",
      ];
    case "corrupt_index":
      return [
        "Call clearArtifacts() to reset the browser artifact store if the persisted index is no longer readable.",
        "Avoid mutating BrowserStorage keys for the artifact namespace outside BrowserArtifactStore.",
      ];
    case "download_unavailable":
      return [
        "Use exportArtifact() or exportArchive() in dedicated workers or non-DOM runtimes, then hand the bytes to a browser main-thread UI for download.",
      ];
    case "serialization_failed":
      return [
        "Pass binary data, plain text, or JSON-serializable values into BrowserArtifactStore.",
      ];
    case "unsupported_environment":
      return [
        "Use BrowserArtifactStore only in browser runtimes where the selected BrowserStorage backend is available.",
      ];
    default:
      return [
        "Inspect the artifact diagnostics message for the browser-reported failure and retry in a supported browser runtime.",
      ];
  }
}

export function createBrowserArtifactOperationError(
  diagnostics: BrowserArtifactOperationDiagnostics,
): Error & {
  code: typeof BROWSER_ARTIFACT_OPERATION_FAILED_CODE;
  diagnostics: BrowserArtifactOperationDiagnostics;
} {
  const error = new Error(
    `${BROWSER_ARTIFACT_OPERATION_FAILED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_ARTIFACT_OPERATION_FAILED_CODE;
    diagnostics: BrowserArtifactOperationDiagnostics;
  };
  error.code = BROWSER_ARTIFACT_OPERATION_FAILED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

export function createBrowserArtifactDownloadUnsupportedError(
  diagnostics: BrowserArtifactOperationDiagnostics,
): Error & {
  code: typeof BROWSER_ARTIFACT_DOWNLOAD_UNSUPPORTED_CODE;
  diagnostics: BrowserArtifactOperationDiagnostics;
} {
  const error = new Error(
    `${BROWSER_ARTIFACT_DOWNLOAD_UNSUPPORTED_CODE}: ${diagnostics.message} ${diagnostics.guidance.join(" ")}`.trim(),
  ) as Error & {
    code: typeof BROWSER_ARTIFACT_DOWNLOAD_UNSUPPORTED_CODE;
    diagnostics: BrowserArtifactOperationDiagnostics;
  };
  error.code = BROWSER_ARTIFACT_DOWNLOAD_UNSUPPORTED_CODE;
  error.diagnostics = diagnostics;
  return error;
}

function emptyBrowserArtifactIndex(
  retention: BrowserArtifactRetentionPolicy,
): BrowserArtifactIndex {
  return {
    schemaVersion: BROWSER_ARTIFACT_INDEX_SCHEMA_VERSION,
    nextSequence: 0,
    retention,
    entries: [],
  };
}

function sumBrowserArtifactBytes(entries: BrowserArtifactIndexEntry[]): number {
  return entries.reduce((total, entry) => total + entry.byteLength, 0);
}

function isBrowserBinaryValue(value: unknown): value is BrowserStorageValue {
  if (value instanceof Uint8Array || value instanceof ArrayBuffer || ARRAY_BUFFER_IS_VIEW(value)) {
    return true;
  }
  // An iframe's ArrayBuffer has a different constructor identity. Use the
  // same intrinsic brand check as BrowserStorage's byte normalizer.
  if (ARRAY_BUFFER_BYTE_LENGTH_GETTER) {
    try {
      Reflect.apply(ARRAY_BUFFER_BYTE_LENGTH_GETTER, value, []);
      return true;
    } catch { /* Not an ArrayBuffer. */ }
  }
  return Array.isArray(value) && value.every(
    (item) => typeof item === "number" && Number.isInteger(item) && item >= 0 && item <= 255,
  );
}

function normalizeBrowserArtifactRetentionPolicy(
  retention: Partial<BrowserArtifactRetentionPolicy> | undefined,
): BrowserArtifactRetentionPolicy {
  function limit(
    key: "maxArtifacts" | "maxTotalBytes" | "maxArtifactBytes",
    minimum: number,
  ): number {
    const value = retention?.[key] ?? DEFAULT_BROWSER_ARTIFACT_RETENTION[key];
    if (!Number.isFinite(value) || !Number.isSafeInteger(Math.trunc(value))) {
      throw new RangeError(`browser artifact retention ${key} must be a finite safe numeric bound`);
    }
    return Math.max(minimum, Math.trunc(value));
  }
  const quotaStrategy = retention?.quotaStrategy ?? DEFAULT_BROWSER_ARTIFACT_RETENTION.quotaStrategy;
  if (quotaStrategy !== "fail" && quotaStrategy !== "evict_oldest") {
    throw new TypeError("browser artifact retention quotaStrategy must be fail or evict_oldest");
  }
  const maxTotalBytes = limit("maxTotalBytes", 1024);
  return {
    maxArtifacts: limit("maxArtifacts", 1),
    maxTotalBytes,
    maxArtifactBytes: Math.min(limit("maxArtifactBytes", 256), maxTotalBytes),
    quotaStrategy,
  };
}

function normalizeBrowserArtifactId(id: string): string {
  assertWellFormedBrowserStorageString(id, "segment");
  const normalized = id.trim();
  if (!normalized) {
    throw new TypeError("browser artifact id must not be empty");
  }
  return normalized;
}

function normalizeBrowserArtifactTags(tags: string[] | undefined): string[] {
  if (!tags) {
    return [];
  }
  const normalized = tags.map((tag) => tag.trim()).filter((tag) => tag.length > 0);
  normalized.sort();
  return Array.from(new Set(normalized));
}

function browserArtifactExtension(format: BrowserArtifactFormat): string {
  switch (format) {
    case "json":
      return "json";
    case "text":
      return "txt";
    default:
      return "bin";
  }
}

function defaultBrowserArtifactContentType(format: BrowserArtifactFormat): string {
  switch (format) {
    case "json":
      return "application/json";
    case "text":
      return "text/plain;charset=utf-8";
    default:
      return "application/octet-stream";
  }
}

function normalizeBrowserArtifactFilename(
  kind: BrowserArtifactKind,
  id: string,
  format: BrowserArtifactFormat,
  filename: string | undefined,
): string {
  const candidate = (
    filename ?? `asupersync-${kind}-${id}.${browserArtifactExtension(format)}`
  ).trim();
  if (!candidate) {
    return `asupersync-${kind}-${id}.${browserArtifactExtension(format)}`;
  }
  return candidate.replace(/[\\/]+/gu, "-");
}

function detectBrowserArtifactFormat(
  value: BrowserArtifactValue,
  requested: BrowserArtifactFormat | undefined,
): BrowserArtifactFormat {
  if (requested) {
    return requested;
  }
  if (isBrowserBinaryValue(value)) {
    return "binary";
  }
  if (typeof value === "string") {
    return "text";
  }
  return "json";
}

function normalizeBrowserArtifactBytes(
  value: BrowserArtifactValue,
  format: BrowserArtifactFormat,
  globalObject: Record<string, unknown> | undefined,
): Uint8Array {
  if (format === "binary") {
    if (isBrowserBinaryValue(value)) {
      return normalizeBrowserStorageValue(value);
    }
    if (typeof value === "string") {
      return browserTextEncoder(globalObject).encode(value);
    }
  }

  if (format === "text") {
    if (typeof value !== "string") {
      throw new TypeError("browser artifact text payload must be a string");
    }
    return browserTextEncoder(globalObject).encode(value);
  }

  const serialized = JSON.stringify(value);
  if (serialized === undefined) {
    throw new TypeError(
      "browser artifact payload must be binary, plain text, or JSON-serializable",
    );
  }
  return browserTextEncoder(globalObject).encode(serialized);
}

function browserArtifactFailureReasonFromError(
  error: unknown,
  fallback: BrowserArtifactFailureReason,
): BrowserArtifactFailureReason {
  if (typeof error === "object" && error !== null && "name" in error &&
      error.name === "QuotaExceededError") return "quota_exceeded";
  const code =
    typeof error === "object" && error !== null && "code" in error
      ? (error as { code?: string }).code
      : undefined;
  if (code === BROWSER_STORAGE_UNSUPPORTED_CODE) {
    return "unsupported_environment";
  }
  if (code === BROWSER_STORAGE_OPERATION_FAILED_CODE) {
    const diagnostics =
      typeof error === "object" && error !== null && "diagnostics" in error
        ? (error as { diagnostics?: BrowserStorageOperationDiagnostics }).diagnostics
        : undefined;
    if (diagnostics?.reason === "quota_exceeded") {
      return "quota_exceeded";
    }
    return "storage_failed";
  }
  return fallback;
}

function stripBrowserArtifactRecord(entry: BrowserArtifactIndexEntry): BrowserArtifactRecord {
  return {
    id: entry.id,
    kind: entry.kind,
    format: entry.format,
    filename: entry.filename,
    contentType: entry.contentType,
    byteLength: entry.byteLength,
    sequence: entry.sequence,
    tags: [...entry.tags],
  };
}

function browserBlobConstructor(
  globalObject: Record<string, unknown> | undefined,
): typeof Blob | null {
  const candidate = (globalObject as { Blob?: typeof Blob } | undefined)?.Blob;
  if (typeof candidate === "function") {
    return candidate;
  }
  if (typeof Blob === "function") {
    return Blob;
  }
  return null;
}

function createBrowserArtifactBlob(
  bytes: Uint8Array,
  contentType: string,
  globalObject: Record<string, unknown> | undefined,
): Blob | null {
  const ctor = browserBlobConstructor(globalObject);
  if (!ctor) {
    return null;
  }
  const stableBytes = new Uint8Array(bytes.byteLength);
  stableBytes.set(bytes);
  return new ctor([stableBytes.buffer], { type: contentType });
}

function browserDocumentLike(globalObject: Record<string, unknown> | undefined): Document | null {
  const candidate = (globalObject as { document?: Document } | undefined)?.document;
  if (candidate && typeof candidate.createElement === "function") {
    return candidate;
  }
  if (
    typeof document === "object" &&
    document !== null &&
    typeof document.createElement === "function"
  ) {
    return document;
  }
  return null;
}

function browserUrlLike(
  globalObject: Record<string, unknown> | undefined,
): Pick<typeof URL, "createObjectURL" | "revokeObjectURL"> | null {
  const candidate = (globalObject as { URL?: typeof URL } | undefined)?.URL;
  const urlLike = candidate ?? (typeof URL === "function" ? URL : null);
  if (!urlLike) {
    return null;
  }
  if (
    typeof urlLike.createObjectURL !== "function" ||
    typeof urlLike.revokeObjectURL !== "function"
  ) {
    return null;
  }
  return urlLike;
}

/** Requests for one namespace stay inside one host transaction or Web Lock. */
interface BrowserStorageTransaction {
  /** The host coordinates this transaction with other cooperating realms. */
  readonly crossRealmSerialized: boolean;
  get(
    key: string,
    consume: (bytes: Uint8Array | null) => void,
    invalidBytes?: (error: BrowserStorageValueDecodeError) => void,
    readLimits?: BrowserStorageExchangeReadLimits,
  ): void;
  /** Internal metadata operations do not grant payload-read authority. */
  has(key: string, consume: (exists: boolean) => void): void;
  count(consume: (count: number) => void): void;
  keys(consume: (keys: string[]) => void): void;
  set(key: string, bytes: Uint8Array): void;
  delete(key: string): void;
  clear(consume: (count: number) => void): void;
  /** Publish retained entries before non-atomic localStorage reclamation. */
  reclaimIndex(bytes: Uint8Array | null): void;
}

function executeBrowserStoragePolicyTransaction<T>(
  policy: ResolvedBrowserStoragePolicy,
  backend: BrowserStorageBackend,
  namespace: string,
  base: BrowserStorageTransaction,
  execute: (transaction: BrowserStorageTransaction, finish: (value: T) => void) => void,
  finish: (value: T) => void,
): void {
  let sealed = false, wroteValue = false;
  const active = (): void => { if (sealed) throw new BrowserStoragePolicyError("transaction_finished"); };
  const authorize = (operation: BrowserStorageOperation, key?: string): void => {
    active();
    authorizeBrowserStoragePolicy(policy, backend, namespace, [operation], key);
  };
  const view: BrowserStorageTransaction = {
    crossRealmSerialized: base.crossRealmSerialized,
    get(key, consume, invalidBytes, readLimits) { authorize("get", key); base.get(key, consume, invalidBytes, readLimits); },
    has(key, consume) {
      active();
      if (storagePolicyBytes(key) > policy.limits.maxKeyBytes) throw new BrowserStoragePolicyError("key_too_large");
      base.has(key, consume);
    },
    count(consume) { active(); base.count(consume); },
    keys(consume) { authorize("list_keys"); base.keys(consume); },
    set(key, bytes) {
      authorize("set", key);
      checkStoragePolicyValue(policy, bytes);
      base.set(key, bytes);
      wroteValue = true;
    },
    delete(key) { authorize("delete", key); base.delete(key); },
    clear(consume) { authorize("clear_namespace"); base.clear(consume); },
    reclaimIndex(bytes) {
      authorize(bytes === null ? "delete" : "set", BROWSER_ARTIFACT_INDEX_KEY);
      if (bytes !== null) checkStoragePolicyValue(policy, bytes);
      base.reclaimIndex(bytes);
    },
  };
  execute(view, (result) => {
    active();
    sealed = true;
    // Removal remains a recovery path when older/ambient data exceeds policy.
    if (!wroteValue) { finish(result); return; }
    base.count((count) => {
      checkStoragePolicyCount(policy, count);
      base.keys((keys) => {
        if (keys.length !== count) throw new BrowserStoragePolicyError("invalid_stored_data");
        let index = 0, total = 0, walking = false, resume = false;
        const namespaceBytes = storagePolicyBytes(namespace);
        // localStorage callbacks are synchronous; use a trampoline rather than
        // recursing once per key. IndexedDB queues the next read while active.
        const advance = (): void => {
          if (walking) { resume = true; return; }
          walking = true;
          do {
            resume = false;
            if (index === keys.length) { finish(result); break; }
            const key = keys[index++]!;
            base.get(key, (bytes) => {
              if (bytes === null) throw new BrowserStoragePolicyError("invalid_stored_data");
              const size = namespaceBytes + storagePolicyBytes(key) + bytes.byteLength;
              if (size > policy.limits.maxBytesPerNamespace - total) throw new BrowserStoragePolicyError("bytes_exceeded");
              total += size;
              advance();
            });
          } while (resume);
          walking = false;
        };
        advance();
      });
    });
  });
}

async function runBrowserStoragePolicyOperation<T>(
  owner: BrowserStorage, operation: BrowserStorageOperation,
  namespaceInput: string, keyInput?: string, value?: BrowserStorageValue,
): Promise<T> {
  const binding = BROWSER_STORAGE_POLICY_BINDINGS.get(owner)!;
  const { policy, target } = binding;
  const namespace = storagePolicyName(namespaceInput);
  const key = operation === "list_keys" || operation === "clear_namespace"
    ? undefined : storagePolicyName(keyInput!);
  authorizeBrowserStoragePolicy(policy, target.backend, namespace, [operation], key);
  let bytes: Uint8Array | undefined;
  if (operation === "set") {
    const remaining = policy.limits.maxBytesPerNamespace - storagePolicyBytes(namespace) - storagePolicyBytes(key!);
    bytes = snapshotStoragePolicyValue(policy, value!, remaining);
  }
  assertBrowserStorageSupport(detectBrowserStorageSupport(target.backend, target.globalObject));
  try {
    return await runBrowserStorageTransaction<T>(target, namespace,
      operation === "get" || operation === "list_keys" ? "readonly" : "readwrite",
      (transaction, finish) => {
        if (operation === "get") transaction.get(key!, result => finish(result as T));
        else if (operation === "set") { transaction.set(key!, bytes!); finish(undefined as T); }
        else if (operation === "delete") transaction.has(key!, exists => { transaction.delete(key!); finish(exists as T); });
        else if (operation === "list_keys") transaction.keys(result => finish(result as T));
        else transaction.clear(result => finish(result as T));
      }, false, [operation]);
  } catch (error) {
    if (isBrowserStoragePolicyError(error)) throw error;
    throw createBrowserStorageOperationError(createBrowserStorageOperationDiagnostics(
      target.backend, operation, namespace, key, errorMessage(error), target.globalObject,
    ));
  }
}

function artifactStoragePolicyOperations(_operation: BrowserArtifactOperation): readonly BrowserStorageOperation[] {
  // Every artifact transaction first reads its index. Dynamic later operations
  // are separately authorized by the view before their individual host calls.
  return ["get"];
}

function brokerStoragePolicyOperations(operation: BrowserServiceWorkerBrokerOperation): readonly BrowserStorageOperation[] {
  return operation === "clear_state" ? ["clear_namespace"] : ["get"];
}

class BrowserStorageValueDecodeError extends Error {
  constructor(readonly key: string, cause: unknown) {
    super(errorMessage(cause));
    this.name = "BrowserStorageValueDecodeError";
  }
}

function consumeBrowserStorageValue(
  key: string,
  decode: () => Uint8Array | null,
  consume: (bytes: Uint8Array | null) => void,
  invalidBytes: ((error: BrowserStorageValueDecodeError) => void) | undefined,
): void {
  let bytes: Uint8Array | null;
  try { bytes = decode(); }
  catch (cause) {
    if (isBrowserStoragePolicyError(cause) || cause instanceof BrowserStorageExchangeError) throw cause;
    const error = new BrowserStorageValueDecodeError(key, cause);
    if (!invalidBytes) throw error;
    invalidBytes(error);
    return;
  }
  // Consumer callbacks can issue more host requests. Their failures are I/O
  // failures, not evidence that the value successfully read was corrupt.
  consume(bytes);
}

async function runBrowserStorageTransaction<T>(
  storage: BrowserStorageTarget,
  namespace: string,
  mode: "readonly" | "readwrite",
  execute: (transaction: BrowserStorageTransaction, finish: (value: T) => void) => void,
  requireCrossRealmLock = false,
  requiredOperations: readonly BrowserStorageOperation[] = [],
  cancellation?: BrowserStorageTransactionCancellation,
): Promise<T> {
  const binding = BROWSER_STORAGE_POLICY_BINDINGS.get(storage);
  const policy = binding?.policy;
  if (binding) {
    storage = binding.target;
    namespace = storagePolicyName(namespace);
    authorizeBrowserStoragePolicy(binding.policy, storage.backend, namespace, requiredOperations);
  }
  const perform = (view: BrowserStorageTransaction, finish: (value: T) => void): void => {
    if (policy) executeBrowserStoragePolicyTransaction(policy, storage.backend, namespace, view, execute, finish);
    else execute(view, finish);
  };
  // Callers validate their own host contract. In particular, a bounded broker
  // may use durable storage without admitting a service-worker direct runtime.
  if (storage.backend === "indexeddb") {
    if (cancellation?.check()) throw cancellation.error;
    let database: IDBDatabase;
    try {
      database = await openIndexedDbDatabase(
        storage.globalObject, storage.dbName, storage.storeName, storage.version,
        storage.onIndexedDbBlocked,
      );
    } catch (error) {
      if (cancellation?.check()) throw cancellation.error;
      throw error;
    }
    try {
      // IDB open requests cannot be cancelled. Own a late connection until it
      // arrives, then close it without admitting a transaction after cancellation.
      if (cancellation?.check()) throw cancellation.error;
      return await new Promise<T>((resolve, reject) => {
        const { transaction, store } = openIndexedDbStore(database, storage.storeName, mode);
        let result: T;
        let hasResult = false;
        let failure: unknown;
        let terminal = false, abortRequested = false;
        const guard = (action: () => void): void => {
          if (cancellation?.check()) return;
          try { action(); }
          catch (error) {
            failure ??= error;
            try { transaction.abort(); }
            catch { if (!cancellation) reject(failure); }
          }
        };
        transaction.onerror = () => { failure ??= transaction.error; };
        transaction.onabort = () => {
          terminal = true;
          reject(failure ?? transaction.error ?? new Error("IndexedDB storage transaction aborted"));
        };
        transaction.oncomplete = () => {
          terminal = true;
          if (hasResult) resolve(result);
          else reject(failure ?? new Error("IndexedDB storage transaction completed without a result"));
        };
        if (cancellation) {
          cancellation.abort = () => {
            if (terminal || abortRequested) return;
            const earlierFailure = failure;
            failure ??= cancellation.error;
            try { transaction.abort(); abortRequested = true; }
            catch {
              // Commit may have won before its completion event is delivered.
              // Await that event; never report a rollback which did not happen.
              failure = earlierFailure;
            }
          };
          if (cancellation.cancelled) cancellation.abort();
        }
        const key = (value: string): string =>
          encodeIndexedDbStorageKey(namespace, value, storage.globalObject);
        const view: BrowserStorageTransaction = {
          crossRealmSerialized: true,
          get(value, consume, invalidBytes, readLimits) {
            const request = store.get(key(value));
            request.onsuccess = () => guard(() => {
              const raw = request.result;
              consumeBrowserStorageValue(value, () => {
                if (raw === undefined || raw === null) return null;
                if (readLimits) return snapshotStorageExchangeValue(raw, readLimits, policy);
                if (policy) return snapshotStoragePolicyValue(policy, raw);
                return compactIndexedDbBytes(normalizeBrowserStorageValue(raw));
              }, consume, invalidBytes);
            });
          },
          has(value, consume) {
            const request = store.getKey(key(value));
            request.onsuccess = () => guard(() => consume(request.result !== undefined));
          },
          count(consume) {
            const request = store.count(indexedDbNamespaceRange(namespace, storage.globalObject));
            request.onsuccess = () => guard(() => consume(request.result));
          },
          keys(consume) {
            const collect = (): void => {
              const request = store.getAllKeys(indexedDbNamespaceRange(namespace, storage.globalObject));
              request.onsuccess = () => guard(() => {
                const prefix = policy ? indexedDbNamespacePrefix(namespace, storage.globalObject) : "";
                consume(request.result
                  .map((raw) => decodeStoragePolicyKey(policy, raw, prefix,
                    value => decodeIndexedDbStorageKey(value, namespace, storage.globalObject)))
                  .filter((value): value is string => value !== null).sort());
              });
            };
            if (policy) view.count(count => { checkStoragePolicyCount(policy, count); collect(); });
            else collect();
          },
          set(value, bytes) { store.put(compactIndexedDbBytes(bytes), key(value)); },
          delete(value) { store.delete(key(value)); },
          // IndexedDB already publishes all queued changes atomically.
          reclaimIndex() {},
          clear(consume) {
            const range = indexedDbNamespaceRange(namespace, storage.globalObject);
            const request = store.count(range);
            request.onsuccess = () => guard(() => consume(request.result));
            store.delete(range);
          },
        };
        // Callbacks queue their next requests while the transaction is active;
        // no unrelated promise or user work can let it auto-commit midway.
        guard(() => perform(view, (value) => { result = value; hasResult = true; }));
      });
    } finally {
      if (cancellation) cancellation.abort = undefined;
      database.close();
    }
  }

  const local = browserLocalStorage(storage.globalObject);
  if (!local) throw new Error("localStorage is unavailable in this browser/runtime");
  const prefix = localStorageNamespacePrefix(namespace, storage.globalObject);
  const indexKey = encodeLocalStorageKey(namespace, BROWSER_ARTIFACT_INDEX_KEY, storage.globalObject);
  const run = (crossRealmSerialized: boolean): T => {
    const pending = new Map<string, string | null>();
    let reclamationIndex: string | null | undefined;
    const key = (value: string): string =>
      encodeLocalStorageKey(namespace, value, storage.globalObject);
    const ensureWritable = (): void => {
      if (mode !== "readwrite") throw new Error("storage transaction is readonly");
    };
    let result: T;
    let hasResult = false;
    const view: BrowserStorageTransaction = {
      crossRealmSerialized,
      get(value, consume, invalidBytes, readLimits) {
        const encoded = key(value);
        const raw = pending.has(encoded) ? pending.get(encoded)! : local.getItem(encoded);
        consumeBrowserStorageValue(value, () => {
          if (raw === null) return null;
          checkStoragePolicyEncodedValue(policy, raw);
          if (readLimits) {
            const length = Math.floor(raw.length * 3 / 4);
            if (length > readLimits.maxValueBytes) throw new BrowserStorageExchangeError("value_too_large");
            if (length > readLimits.remainingBytes) throw new BrowserStorageExchangeError("bytes_exceeded");
          }
          const bytes = decodeBrowserStorageBytes(raw, storage.globalObject);
          if (bytes === null) throw new Error("invalid BrowserStorage value");
          return bytes;
        }, consume, invalidBytes);
      },
      has(value, consume) {
        const encoded = key(value);
        consume((pending.has(encoded) ? pending.get(encoded) : local.getItem(encoded)) !== null);
      },
      count(consume) {
        let count = 0;
        for (let index = 0; index < local.length; index += 1) {
          const raw = local.key(index);
          if (raw?.startsWith(prefix) && !pending.has(raw)) count += 1;
        }
        for (const value of pending.values()) if (value !== null) count += 1;
        consume(count);
      },
      keys(consume) {
        if (policy) view.count(count => checkStoragePolicyCount(policy, count));
        const rawKeys = new Set<string>();
        for (let index = 0; index < local.length; index += 1) {
          const raw = local.key(index);
          // Collect projected keys directly so staged deletion can recover an
          // oversized namespace without materializing the discarded entries.
          if (raw?.startsWith(prefix) && !pending.has(raw)) {
            rawKeys.add(raw);
            if (policy) checkStoragePolicyCount(policy, rawKeys.size);
          }
        }
        for (const [raw, value] of pending) {
          if (value !== null) {
            rawKeys.add(raw);
            if (policy) checkStoragePolicyCount(policy, rawKeys.size);
          }
        }
        consume([...rawKeys].map((raw) => decodeStoragePolicyKey(policy, raw, prefix,
          value => decodeLocalStorageKey(value, namespace, storage.globalObject)))
          .filter((value): value is string => value !== null).sort());
      },
      set(value, bytes) {
        ensureWritable();
        pending.set(key(value), encodeBrowserStorageBytes(bytes, storage.globalObject));
      },
      delete(value) { ensureWritable(); pending.set(key(value), null); },
      reclaimIndex(bytes) {
        ensureWritable();
        reclamationIndex = bytes === null
          ? null : encodeBrowserStorageBytes(bytes, storage.globalObject);
      },
      clear(consume) {
        ensureWritable();
        const keys = new Set<string>();
        for (let index = 0; index < local.length; index += 1) {
          const raw = local.key(index);
          if (raw?.startsWith(prefix)) keys.add(raw);
        }
        for (const [raw, value] of pending) {
          if (value === null) keys.delete(raw);
          else keys.add(raw);
        }
        for (const raw of keys) pending.set(raw, null);
        consume(keys.size);
      },
    };
    // There is deliberately no await between the first read and publication.
    perform(view, (value) => { result = value; hasResult = true; });
    if (!hasResult) throw new Error("localStorage storage transaction did not finish synchronously");
    if (reclamationIndex !== undefined && !pending.has(indexKey)) {
      throw new Error("artifact reclamation requires a final index update");
    }
    const originals = new Map<string, string | null>();
    for (const raw of pending.keys()) originals.set(raw, local.getItem(raw));
    const applyIndex = (value: string | null): void => {
      if (value === null) local.removeItem(indexKey);
      else local.setItem(indexKey, value);
    };
    const stagedIndex = reclamationIndex !== undefined ? reclamationIndex
      : pending.has(indexKey) && pending.get(indexKey) === null ? null : undefined;
    try {
      // Unpublish superseded/evicted entries before reclaiming their bytes.
      // Every completed host mutation then leaves an index whose payloads
      // still exist, without needing old + replacement payload capacity.
      if (stagedIndex !== undefined) applyIndex(stagedIndex);
      for (const [raw, value] of pending) {
        if (value === null && raw !== indexKey) local.removeItem(raw);
      }
      for (const [raw, value] of pending) {
        if (value !== null && raw !== indexKey) local.setItem(raw, value);
      }
      if (pending.has(indexKey) && pending.get(indexKey) !== stagedIndex) {
        applyIndex(pending.get(indexKey)!);
      }
    } catch (error) {
      let rollbackFailure: { cause: unknown } | undefined;
      // Retained entries never name the payloads being restored. Keep them
      // readable during rollback; an append can retain its original raw index.
      // If this publication fails, stop before removing any more payloads.
      const rollbackIndex = stagedIndex !== undefined
        ? stagedIndex : originals.get(indexKey) ?? null;
      try { if (pending.has(indexKey)) applyIndex(rollbackIndex); }
      catch (cause) { rollbackFailure = { cause }; }
      if (rollbackFailure === undefined) {
        for (const raw of originals.keys()) {
          if (raw === indexKey) continue;
          try { local.removeItem(raw); } catch (cause) { rollbackFailure ??= { cause }; }
        }
        for (const [raw, value] of originals) {
          if (value !== null && raw !== indexKey) {
            try { local.setItem(raw, value); } catch (cause) { rollbackFailure ??= { cause }; }
          }
        }
        // A failed payload restore must not publish dangling references.
        const originalIndex = originals.get(indexKey);
        if (rollbackFailure === undefined && originalIndex != null) {
          try { local.setItem(indexKey, originalIndex); }
          catch (cause) { rollbackFailure = { cause }; }
        }
      }
      if (rollbackFailure !== undefined) {
        throw new Error(`localStorage storage rollback failed: ${errorMessage(rollbackFailure.cause)}; original failure: ${errorMessage(error)}`);
      }
      throw error;
    }
    return result!;
  };
  const navigator = storage.globalObject?.navigator as {
    locks?: { request<V>(name: string, options: { mode: "exclusive" | "shared" }, callback: () => V | PromiseLike<V>): Promise<V> };
  } | undefined;
  if (typeof navigator?.locks?.request === "function") {
    // Surface synchronous transaction failures as rejected promises so the
    // lock manager releases ownership on both fulfillment and rejection.
    return navigator.locks.request<T>(`asupersync:artifact:${prefix}`, {
      mode: mode === "readonly" ? "shared" : "exclusive",
    }, async () => run(true));
  }
  if (policy && mode === "readwrite") throw new BrowserStoragePolicyError("coordination_unavailable");
  if (requireCrossRealmLock) throw new Error("claiming broker work in localStorage requires Web Locks");
  // Older hosts without Web Locks retain same-realm serialization only.
  // The staged index preserves readable references after each host mutation,
  // not multi-key crash atomicity: interrupted replacement may lose evicted
  // entries or leave unindexed payloads. Web Locks coordinate cooperating tabs.
  return run(false);
}

export class BrowserArtifactStore {
  readonly namespace: string;
  readonly retention: BrowserArtifactRetentionPolicy;
  readonly storage: BrowserStorage;

  constructor(options: BrowserArtifactStoreOptions = {}) {
    this.storage = new BrowserStorage(options);
    const binding = BROWSER_STORAGE_POLICY_BINDINGS.get(this.storage);
    if (binding) BROWSER_STORAGE_POLICY_BINDINGS.set(this, binding);
    this.namespace = normalizeBrowserStorageNamespace(
      options.namespace ?? DEFAULT_BROWSER_ARTIFACT_NAMESPACE,
    );
    this.retention = normalizeBrowserArtifactRetentionPolicy(options.retention);
  }

  diagnostics(): BrowserStorageSupportDiagnostics {
    const target = storagePolicyTarget(this, this.storage);
    return BROWSER_STORAGE_POLICY_BINDINGS.has(this)
      ? detectBrowserStorageSupport(target.backend, target.globalObject) : this.storage.diagnostics();
  }

  retentionPolicy(): BrowserArtifactRetentionPolicy {
    return { ...this.retention };
  }

  private operationDiagnostics(
    operation: BrowserArtifactOperation,
    reason: BrowserArtifactFailureReason,
    message: string,
    artifactId?: string,
  ): BrowserArtifactOperationDiagnostics {
    const support = this.diagnostics();
    return {
      backend: storagePolicyTarget(this, this.storage).backend,
      namespace: this.namespace,
      operation,
      artifactId,
      reason,
      message,
      guidance: browserArtifactFailureGuidance(reason),
      runtimeContext: support.runtimeContext,
      capabilities: support.capabilities,
    };
  }

  private operationError(
    operation: BrowserArtifactOperation,
    reason: BrowserArtifactFailureReason,
    message: string,
    artifactId?: string,
  ): Error & {
    code: typeof BROWSER_ARTIFACT_OPERATION_FAILED_CODE;
    diagnostics: BrowserArtifactOperationDiagnostics;
  } {
    return createBrowserArtifactOperationError(
      this.operationDiagnostics(operation, reason, message, artifactId),
    );
  }

  private downloadError(
    operation: "download" | "download_archive",
    message: string,
    artifactId?: string,
  ): Error & {
    code: typeof BROWSER_ARTIFACT_DOWNLOAD_UNSUPPORTED_CODE;
    diagnostics: BrowserArtifactOperationDiagnostics;
  } {
    return createBrowserArtifactDownloadUnsupportedError(
      this.operationDiagnostics(operation, "download_unavailable", message, artifactId),
    );
  }

  private isCorruptIndexError(error: unknown): boolean {
    const code =
      typeof error === "object" && error !== null && "code" in error
        ? (error as { code?: string }).code
        : undefined;
    const diagnostics =
      typeof error === "object" && error !== null && "diagnostics" in error
        ? (error as { diagnostics?: BrowserArtifactOperationDiagnostics }).diagnostics
        : undefined;
    return (
      code === BROWSER_ARTIFACT_OPERATION_FAILED_CODE && diagnostics?.reason === "corrupt_index"
    );
  }

  private authorizePolicy(operation: BrowserArtifactOperation): void {
    preflightBrowserStoragePolicy(this, this.namespace, artifactStoragePolicyOperations(operation));
  }

  private async transaction<T>(
    operation: BrowserArtifactOperation,
    mode: "readonly" | "readwrite",
    execute: (transaction: BrowserStorageTransaction, finish: (value: T) => void) => void,
  ): Promise<T> {
    this.authorizePolicy(operation);
    const storage = storagePolicyTarget(this, this.storage);
    try {
      assertBrowserStorageSupport(BROWSER_STORAGE_POLICY_BINDINGS.has(storage)
        ? detectBrowserStorageSupport(storage.backend, storage.globalObject) : this.storage.diagnostics());
      return await runBrowserStorageTransaction(storage, this.namespace, mode, execute, false,
        artifactStoragePolicyOperations(operation));
    } catch (error) {
      if (isBrowserStoragePolicyError(error)) throw error;
      if (typeof error === "object" && error !== null && "code" in error &&
          error.code === BROWSER_ARTIFACT_OPERATION_FAILED_CODE) throw error;
      throw this.operationError(
        operation,
        error instanceof BrowserStorageValueDecodeError
          ? "corrupt_index" : browserArtifactFailureReasonFromError(error, "storage_failed"),
        errorMessage(error),
      );
    }
  }

  private readIndex(raw: Uint8Array | null, operation: BrowserArtifactOperation): BrowserArtifactIndex {
    if (raw === null) {
      return emptyBrowserArtifactIndex(this.retention);
    }

    try {
      const parsed = JSON.parse(
        browserTextDecoder(storagePolicyTarget(this, this.storage).globalObject).decode(raw),
      ) as Partial<BrowserArtifactIndex>;
      if (
        parsed.schemaVersion !== BROWSER_ARTIFACT_INDEX_SCHEMA_VERSION ||
        !Array.isArray(parsed.entries)
      ) {
        throw new Error("browser artifact index schema mismatch");
      }

      const ids = new Set<string>();
      const sequences = new Set<number>();
      const entries = parsed.entries.map((entry) => {
        if (!entry || typeof entry !== "object") {
          throw new Error("browser artifact index entry must be an object");
        }
        const candidate = entry as Partial<BrowserArtifactIndexEntry>;
        if (
          typeof candidate.id !== "string" ||
          typeof candidate.payloadKey !== "string" ||
          typeof candidate.filename !== "string" ||
          typeof candidate.contentType !== "string" ||
          typeof candidate.byteLength !== "number" ||
          typeof candidate.sequence !== "number"
        ) {
          throw new Error("browser artifact index entry is missing required fields");
        }
        if (!Number.isSafeInteger(candidate.byteLength) || candidate.byteLength < 0 ||
            !Number.isSafeInteger(candidate.sequence) || candidate.sequence < 0) {
          throw new Error("browser artifact index counters must be nonnegative safe integers");
        }
        if (normalizeBrowserArtifactId(candidate.id) !== candidate.id ||
            candidate.payloadKey !== `artifact:${candidate.sequence.toString().padStart(6, "0")}:${encodeBrowserStorageSegment(candidate.id, storagePolicyTarget(this, this.storage).globalObject)}` ||
            ids.has(candidate.id) || sequences.has(candidate.sequence)) {
          throw new Error("browser artifact index contains aliased or noncanonical entries");
        }
        ids.add(candidate.id);
        sequences.add(candidate.sequence);
        if (
          candidate.kind !== "trace" &&
          candidate.kind !== "crashpack" &&
          candidate.kind !== "evidence" &&
          candidate.kind !== "custom"
        ) {
          throw new Error("browser artifact index entry has an invalid kind");
        }
        if (
          candidate.format !== "binary" &&
          candidate.format !== "json" &&
          candidate.format !== "text"
        ) {
          throw new Error("browser artifact index entry has an invalid format");
        }
        const tags = Array.isArray(candidate.tags)
          ? candidate.tags.filter((tag): tag is string => typeof tag === "string")
          : [];
        return {
          id: candidate.id,
          kind: candidate.kind,
          format: candidate.format,
          filename: candidate.filename,
          contentType: candidate.contentType,
          byteLength: candidate.byteLength,
          sequence: candidate.sequence,
          tags: normalizeBrowserArtifactTags(tags),
          payloadKey: candidate.payloadKey,
        };
      });

      entries.sort((left, right) => right.sequence - left.sequence);
      const highestSequence = entries.reduce((max, entry) => Math.max(max, entry.sequence), 0);
      const nextSequence = parsed.nextSequence ?? highestSequence;
      if (!Number.isSafeInteger(nextSequence) || nextSequence < 0 ||
          !Number.isSafeInteger(sumBrowserArtifactBytes(entries))) {
        throw new Error("browser artifact index has unsafe sequence or byte totals");
      }

      return {
        schemaVersion: BROWSER_ARTIFACT_INDEX_SCHEMA_VERSION,
        nextSequence: Math.max(highestSequence, nextSequence),
        retention: this.retention,
        entries,
      };
    } catch (error) {
      throw this.operationError(operation, "corrupt_index", errorMessage(error));
    }
  }

  private writeIndex(
    transaction: BrowserStorageTransaction,
    index: BrowserArtifactIndex,
    beforeReclamation = false,
  ): void {
    if (index.entries.length === 0 && !beforeReclamation) {
      transaction.delete(BROWSER_ARTIFACT_INDEX_KEY);
      return;
    }
    const payload = browserTextEncoder(storagePolicyTarget(this, this.storage).globalObject).encode(JSON.stringify(index));
    if (beforeReclamation) transaction.reclaimIndex(payload);
    else transaction.set(BROWSER_ARTIFACT_INDEX_KEY, payload);
  }

  async listArtifacts(): Promise<BrowserArtifactRecord[]> {
    this.authorizePolicy("list");
    return this.transaction("list", "readonly", (transaction, finish) => {
      transaction.get(BROWSER_ARTIFACT_INDEX_KEY, (raw) => {
        finish(this.readIndex(raw, "list").entries.map(stripBrowserArtifactRecord));
      });
    });
  }

  async persistArtifact(
    request: BrowserArtifactPersistRequest,
  ): Promise<BrowserArtifactPersistResult> {
    this.authorizePolicy("persist");
    const requestedId =
      request.id === undefined ? undefined : normalizeBrowserArtifactId(request.id);
    const format = detectBrowserArtifactFormat(request.value, request.format);
    let bytes: Uint8Array;
    try {
      // Own accepted bytes before waiting for the database or a cross-tab lock.
      bytes = Uint8Array.from(normalizeBrowserArtifactBytes(request.value, format, storagePolicyTarget(this, this.storage).globalObject));
    } catch (error) {
      throw this.operationError("persist", "serialization_failed", errorMessage(error), request.id);
    }

    if (
      bytes.byteLength > this.retention.maxArtifactBytes ||
      bytes.byteLength > this.retention.maxTotalBytes
    ) {
      throw this.operationError(
        "persist",
        "payload_too_large",
        `artifact payload is ${bytes.byteLength} bytes, which exceeds the explicit BrowserArtifactStore limits`,
        request.id,
      );
    }

    const kind = request.kind;
    const requestedFilename = request.filename;
    const contentType = request.contentType ?? defaultBrowserArtifactContentType(format);
    const tags = normalizeBrowserArtifactTags(request.tags);
    if ((kind !== "trace" && kind !== "crashpack" && kind !== "evidence" && kind !== "custom") ||
        (format !== "binary" && format !== "text" && format !== "json") ||
        (requestedFilename !== undefined && typeof requestedFilename !== "string") ||
        typeof contentType !== "string") {
      throw this.operationError("persist", "serialization_failed", "artifact metadata must use supported kinds and string fields", requestedId);
    }
    return this.transaction("persist", "readwrite", (transaction, finish) => {
      transaction.get(BROWSER_ARTIFACT_INDEX_KEY, (raw) => {
        const index = this.readIndex(raw, "persist");
        finish(this.persistInTransaction(transaction, index, {
          requestedId, kind, format, requestedFilename, contentType, tags, bytes,
        }));
      });
    });
  }

  private persistInTransaction(
    transaction: BrowserStorageTransaction,
    index: BrowserArtifactIndex,
    prepared: {
      requestedId: string | undefined;
      kind: BrowserArtifactKind;
      format: BrowserArtifactFormat;
      requestedFilename: string | undefined;
      contentType: string;
      tags: string[];
      bytes: Uint8Array;
    },
  ): BrowserArtifactPersistResult {
    const { requestedId, kind, format, requestedFilename, contentType, tags, bytes } = prepared;
    // Import preserves IDs while assigning new local sequences. Explicit IDs
    // can also occupy a future generated name. Only a caller-supplied ID may
    // replace an existing artifact.
    const occupiedIds = requestedId === undefined
      ? new Set(index.entries.map((entry) => entry.id)) : undefined;
    let sequence = index.nextSequence;
    let id: string;
    do {
      if (sequence === Number.MAX_SAFE_INTEGER) {
        throw this.operationError("persist", "corrupt_index", "browser artifact sequence space is exhausted", requestedId);
      }
      sequence += 1;
      id = requestedId ?? `${kind}-${sequence.toString().padStart(6, "0")}`;
    } while (occupiedIds?.has(id));
    const filename = normalizeBrowserArtifactFilename(kind, id, format, requestedFilename);
    const payloadKey = `artifact:${sequence.toString().padStart(6, "0")}:${encodeBrowserStorageSegment(id, storagePolicyTarget(this, this.storage).globalObject)}`;

    const existing = index.entries.find((entry) => entry.id === id);
    const retainedEntries = index.entries
      .filter((entry) => entry.id !== id)
      .sort((left, right) => left.sequence - right.sequence);
    const evictedEntries: BrowserArtifactIndexEntry[] = [];
    let totalBytes = bytes.byteLength + sumBrowserArtifactBytes(retainedEntries);

    if (this.retention.quotaStrategy === "evict_oldest") {
      while (
        retainedEntries.length + 1 > this.retention.maxArtifacts ||
        totalBytes > this.retention.maxTotalBytes
      ) {
        const oldest = retainedEntries.shift();
        if (!oldest) {
          break;
        }
        totalBytes -= oldest.byteLength;
        evictedEntries.push(oldest);
      }
    }

    if (
      retainedEntries.length + 1 > this.retention.maxArtifacts ||
      totalBytes > this.retention.maxTotalBytes
    ) {
      throw this.operationError(
        "persist",
        "quota_exceeded",
        "persisting this artifact would exceed the explicit BrowserArtifactStore retention policy",
        id,
      );
    }

    const entry: BrowserArtifactIndexEntry = {
      id,
      kind,
      format,
      filename,
      contentType,
      byteLength: bytes.byteLength,
      sequence,
      tags,
      payloadKey,
    };

    const nextIndex: BrowserArtifactIndex = {
      schemaVersion: BROWSER_ARTIFACT_INDEX_SCHEMA_VERSION,
      nextSequence: sequence,
      retention: this.retention,
      entries: [...retainedEntries, entry].sort((left, right) => right.sequence - left.sequence),
    };

    const staleEntries = [...(existing ? [existing] : []), ...evictedEntries];
    if (staleEntries.length > 0) {
      // Reserve the new sequence even if interruption leaves only this index.
      // It names retained payloads only, including an empty retained set.
      this.writeIndex(transaction, { ...nextIndex, entries: retainedEntries }, true);
    }
    for (const stale of staleEntries) {
      transaction.delete(stale.payloadKey);
    }
    transaction.set(payloadKey, bytes);
    this.writeIndex(transaction, nextIndex);

    return {
      artifact: stripBrowserArtifactRecord(entry),
      evictedArtifactIds: evictedEntries.map((stale) => stale.id),
      totalArtifacts: nextIndex.entries.length,
      totalBytes: sumBrowserArtifactBytes(nextIndex.entries),
    };
  }

  async persistTraceRecord(
    record: BrowserTraceRecord,
    options: Omit<BrowserArtifactPersistRequest, "kind" | "value"> = {},
  ): Promise<BrowserArtifactPersistResult> {
    this.authorizePolicy("persist");
    return this.persistArtifact({
      ...options,
      kind: "trace",
      value: record,
      format: options.format ?? "json",
      contentType: options.contentType ?? "application/json",
    });
  }

  async persistCrashArtifact(
    artifact: BrowserArtifactValue,
    options: Omit<BrowserArtifactPersistRequest, "kind" | "value"> = {},
  ): Promise<BrowserArtifactPersistResult> {
    this.authorizePolicy("persist");
    return this.persistArtifact({
      ...options,
      kind: "crashpack",
      value: artifact,
      format: options.format ?? "json",
      contentType: options.contentType ?? "application/json",
    });
  }

  async persistEvidenceArtifact(
    artifact: BrowserArtifactValue,
    options: Omit<BrowserArtifactPersistRequest, "kind" | "value"> = {},
  ): Promise<BrowserArtifactPersistResult> {
    this.authorizePolicy("persist");
    return this.persistArtifact({
      ...options,
      kind: "evidence",
      value: artifact,
      format: options.format ?? "json",
      contentType: options.contentType ?? "application/json",
    });
  }

  private validatePayload(
    bytes: Uint8Array | null,
    entry: BrowserArtifactIndexEntry,
    operation: "export" | "export_archive",
  ): Uint8Array {
    if (bytes === null) {
      throw this.operationError(operation, "corrupt_index",
        `browser artifact index references missing payload storage for ${entry.id}`, entry.id);
    }
    if (bytes.byteLength !== entry.byteLength) {
      throw this.operationError(operation, "corrupt_index",
        `browser artifact ${entry.id} has ${bytes.byteLength} payload bytes but its index records ${entry.byteLength}`,
        entry.id);
    }
    return bytes;
  }

  async exportArtifact(id: string): Promise<BrowserArtifactExport> {
    this.authorizePolicy("export");
    const normalizedId = normalizeBrowserArtifactId(id);
    const { entry, bytes } = await this.transaction<{ entry: BrowserArtifactIndexEntry; bytes: Uint8Array }>(
      "export", "readonly", (transaction, finish) => {
        transaction.get(BROWSER_ARTIFACT_INDEX_KEY, (raw) => {
          const index = this.readIndex(raw, "export");
          const entry = index.entries.find((artifact) => artifact.id === normalizedId);
          if (!entry) {
            throw this.operationError("export", "artifact_not_found",
              `browser artifact ${normalizedId} was not found in the current retention window`, normalizedId);
          }
          transaction.get(entry.payloadKey, (bytes) => {
            finish({ entry, bytes: this.validatePayload(bytes, entry, "export") });
          });
        });
      },
    );
    return {
      artifact: stripBrowserArtifactRecord(entry),
      bytes,
      blob: createBrowserArtifactBlob(bytes, entry.contentType, storagePolicyTarget(this, this.storage).globalObject),
      contentType: entry.contentType,
      filename: entry.filename,
    };
  }

  async exportArchive(): Promise<BrowserArtifactArchiveExport> {
    this.authorizePolicy("export_archive");
    const artifacts = await this.transaction<BrowserArtifactArchiveEntry[]>(
      "export_archive", "readonly", (transaction, finish) => {
        transaction.get(BROWSER_ARTIFACT_INDEX_KEY, (raw) => {
          const index = this.readIndex(raw, "export_archive");
          const entries: BrowserArtifactArchiveEntry[] = new Array(index.entries.length);
          let remaining = entries.length;
          if (remaining === 0) { finish(entries); return; }
          index.entries.forEach((entry, offset) => {
            transaction.get(entry.payloadKey, (bytes) => {
              const payload = this.validatePayload(bytes, entry, "export_archive");
              entries[offset] = {
                artifact: stripBrowserArtifactRecord(entry),
                payloadBase64: encodeBrowserStorageBytes(payload, storagePolicyTarget(this, this.storage).globalObject),
              };
              remaining -= 1;
              if (remaining === 0) finish(entries);
            });
          });
        });
      },
    );
    const archive: BrowserArtifactArchive = {
      schemaVersion: 1,
      namespace: this.namespace,
      retention: this.retentionPolicy(),
      artifacts,
    };
    const bytes = browserTextEncoder(storagePolicyTarget(this, this.storage).globalObject).encode(JSON.stringify(archive));
    return {
      archive,
      bytes,
      blob: createBrowserArtifactBlob(bytes, "application/json", storagePolicyTarget(this, this.storage).globalObject),
      contentType: "application/json",
      filename: `asupersync-browser-artifacts-${this.namespace}.json`,
    };
  }

  /**
   * Restore an exported archive into this namespace using this store's policy.
   * Validation and byte ownership precede storage admission. Imported artifacts
   * are admitted together; retention can evict older destination records only.
   */
  async importArchive(
    archive: BrowserArtifactArchive | string | Uint8Array | ArrayBuffer,
    options: BrowserArtifactArchiveImportOptions = {},
  ): Promise<BrowserArtifactArchiveImportResult> {
    this.authorizePolicy("import_archive");
    const conflict = options.conflict ?? "fail";
    let prepared: { artifact: BrowserArtifactRecord; bytes: Uint8Array }[];
    let importedBytes = 0;
    try {
      if (conflict !== "fail" && conflict !== "replace") {
        throw new TypeError("archive conflict policy must be fail or replace");
      }
      let candidate: unknown = archive;
      if (typeof archive === "string") {
        candidate = JSON.parse(archive);
      } else if (isBrowserBinaryValue(archive)) {
        const ctor = browserStorageGlobals(storagePolicyTarget(this, this.storage).globalObject)?.TextDecoder ?? TextDecoder;
        candidate = JSON.parse(new ctor("utf-8", { fatal: true }).decode(
          normalizeBrowserStorageValue(archive),
        ));
      }
      if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
        throw new TypeError("browser artifact archive must be an object");
      }
      const source = candidate as Partial<BrowserArtifactArchive>;
      if (source.schemaVersion !== 1 || typeof source.namespace !== "string" ||
          normalizeBrowserStorageNamespace(source.namespace) !== source.namespace ||
          !Array.isArray(source.artifacts)) {
        throw new TypeError("browser artifact archive schema mismatch");
      }
      const retention = source.retention;
      if (typeof retention !== "object" || retention === null ||
          ![retention.maxArtifacts, retention.maxTotalBytes, retention.maxArtifactBytes]
            .every((value) => Number.isSafeInteger(value) && value > 0) ||
          (retention.quotaStrategy !== "fail" && retention.quotaStrategy !== "evict_oldest")) {
        throw new TypeError("browser artifact archive retention metadata is invalid");
      }
      // Source retention is descriptive; it cannot enlarge destination quotas.
      if (source.artifacts.length > this.retention.maxArtifacts) {
        throw this.operationError("import_archive", "quota_exceeded",
          "the complete archive exceeds the destination artifact count limit");
      }
      const ids = new Set<string>();
      const sequences = new Set<number>();
      prepared = Array.from(source.artifacts, (entry) => {
        if (typeof entry !== "object" || entry === null ||
            typeof entry.artifact !== "object" || entry.artifact === null ||
            typeof entry.payloadBase64 !== "string") {
          throw new TypeError("browser artifact archive entry is missing record or payload fields");
        }
        const record = entry.artifact;
        if (typeof record.id !== "string" || normalizeBrowserArtifactId(record.id) !== record.id ||
            ids.has(record.id) || !Number.isSafeInteger(record.sequence) || record.sequence < 0 ||
            sequences.has(record.sequence) || !Number.isSafeInteger(record.byteLength) || record.byteLength < 0 ||
            (record.kind !== "trace" && record.kind !== "crashpack" && record.kind !== "evidence" && record.kind !== "custom") ||
            (record.format !== "binary" && record.format !== "json" && record.format !== "text") ||
            typeof record.filename !== "string" || typeof record.contentType !== "string" ||
            !Array.isArray(record.tags) || !Array.from(record.tags).every((tag) => typeof tag === "string")) {
          throw new TypeError("browser artifact archive contains invalid or duplicate record metadata");
        }
        if (record.byteLength > this.retention.maxArtifactBytes || record.byteLength > this.retention.maxTotalBytes) {
          throw this.operationError("import_archive", "payload_too_large",
            "an archived payload exceeds the destination artifact byte limit", record.id);
        }
        if (record.byteLength > this.retention.maxTotalBytes - importedBytes) {
          throw this.operationError("import_archive", "quota_exceeded",
            "the complete archive exceeds the destination total byte limit");
        }
        importedBytes += record.byteLength;
        const encoded = entry.payloadBase64;
        // The archive format is canonical unpadded Base64url. Check encoded
        // size before allocating decoded payloads, including with permissive hosts.
        if (encoded.length !== Math.ceil(record.byteLength * 4 / 3) ||
            !/^[A-Za-z0-9_-]*$/u.test(encoded)) {
          throw new TypeError("browser artifact archive payload encoding or byte length is invalid");
        }
        const bytes = decodeBrowserStorageBytes(encoded, storagePolicyTarget(this, this.storage).globalObject);
        if (bytes === null || bytes.byteLength !== record.byteLength ||
            encodeBrowserStorageBytes(bytes, storagePolicyTarget(this, this.storage).globalObject) !== encoded) {
          throw new TypeError("browser artifact archive payload is not canonical Base64url");
        }
        ids.add(record.id);
        sequences.add(record.sequence);
        return { artifact: {
          id: record.id, kind: record.kind, format: record.format,
          filename: normalizeBrowserArtifactFilename(record.kind, record.id, record.format, record.filename),
          contentType: record.contentType, byteLength: bytes.byteLength,
          sequence: record.sequence, tags: normalizeBrowserArtifactTags(record.tags),
        }, bytes };
      });
      prepared.sort((left, right) => left.artifact.sequence - right.artifact.sequence);
    } catch (error) {
      if (typeof error === "object" && error !== null && "code" in error &&
          error.code === BROWSER_ARTIFACT_OPERATION_FAILED_CODE) throw error;
      throw this.operationError("import_archive", "invalid_archive", errorMessage(error));
    }

    return this.transaction("import_archive", "readwrite", (transaction, finish) => {
      transaction.get(BROWSER_ARTIFACT_INDEX_KEY, (raw) => {
        const index = this.readIndex(raw, "import_archive");
        const importedIds = new Set(prepared.map((entry) => entry.artifact.id));
        const collision = index.entries.find((entry) => importedIds.has(entry.id));
        if (collision && conflict === "fail") {
          throw this.operationError("import_archive", "artifact_conflict",
            `browser artifact ${collision.id} already exists in the destination`, collision.id);
        }
        if (prepared.length > Number.MAX_SAFE_INTEGER - index.nextSequence) {
          throw this.operationError("import_archive", "corrupt_index", "browser artifact sequence space is exhausted");
        }
        const retained = index.entries.filter((entry) => !importedIds.has(entry.id))
          .sort((left, right) => left.sequence - right.sequence);
        const evicted: BrowserArtifactIndexEntry[] = [];
        let retainedBytes = sumBrowserArtifactBytes(retained);
        if (this.retention.quotaStrategy === "evict_oldest" && prepared.length > 0) {
          while (retained.length + prepared.length > this.retention.maxArtifacts ||
                 retainedBytes > this.retention.maxTotalBytes - importedBytes) {
            const oldest = retained.shift();
            if (!oldest) break;
            evicted.push(oldest);
            retainedBytes -= oldest.byteLength;
          }
        }
        if (prepared.length > 0 && (retained.length + prepared.length > this.retention.maxArtifacts ||
            retainedBytes > this.retention.maxTotalBytes - importedBytes)) {
          throw this.operationError("import_archive", "quota_exceeded",
            "importing this archive would exceed the destination retention policy");
        }
        const imported = prepared.map(({ artifact }, offset): BrowserArtifactIndexEntry => {
          const sequence = index.nextSequence + offset + 1;
          return { ...artifact, sequence,
            payloadKey: `artifact:${sequence.toString().padStart(6, "0")}:${encodeBrowserStorageSegment(artifact.id, storagePolicyTarget(this, this.storage).globalObject)}`,
          };
        });
        const nextIndex: BrowserArtifactIndex = {
          schemaVersion: BROWSER_ARTIFACT_INDEX_SCHEMA_VERSION,
          nextSequence: index.nextSequence + imported.length,
          retention: this.retention,
          entries: [...retained, ...imported].sort((left, right) => right.sequence - left.sequence),
        };
        if (imported.length > 0) {
          const retainedIds = new Set(retained.map((entry) => entry.id));
          const stale = index.entries.filter((entry) => !retainedIds.has(entry.id));
          if (stale.length > 0) {
            this.writeIndex(transaction, { ...nextIndex, entries: retained }, true);
          }
          for (const entry of stale) transaction.delete(entry.payloadKey);
          imported.forEach((entry, offset) => transaction.set(entry.payloadKey, prepared[offset]!.bytes));
          this.writeIndex(transaction, nextIndex);
        }
        finish({
          artifacts: imported.reverse().map(stripBrowserArtifactRecord),
          evictedArtifactIds: evicted.map((entry) => entry.id),
          totalArtifacts: nextIndex.entries.length,
          totalBytes: retainedBytes + importedBytes,
        });
      });
    });
  }

  async deleteArtifact(id: string): Promise<boolean> {
    this.authorizePolicy("delete");
    const normalizedId = normalizeBrowserArtifactId(id);
    return this.transaction("delete", "readwrite", (transaction, finish) => {
      transaction.get(BROWSER_ARTIFACT_INDEX_KEY, (raw) => {
        const index = this.readIndex(raw, "delete");
        const entry = index.entries.find((artifact) => artifact.id === normalizedId);
        if (!entry) { finish(false); return; }
        const nextIndex: BrowserArtifactIndex = {
          schemaVersion: BROWSER_ARTIFACT_INDEX_SCHEMA_VERSION,
          nextSequence: index.nextSequence,
          retention: this.retention,
          entries: index.entries.filter((artifact) => artifact.id !== normalizedId),
        };
        if (nextIndex.entries.length === 0) transaction.reclaimIndex(null);
        else this.writeIndex(transaction, nextIndex, true);
        this.writeIndex(transaction, nextIndex);
        transaction.delete(entry.payloadKey);
        finish(true);
      });
    });
  }

  async clearArtifacts(): Promise<number> {
    this.authorizePolicy("clear");
    return this.transaction("clear", "readwrite", (transaction, finish) => {
      transaction.get(BROWSER_ARTIFACT_INDEX_KEY, (raw) => {
        let count: number;
        try { count = this.readIndex(raw, "clear").entries.length; }
        catch (error) {
          if (!this.isCorruptIndexError(error)) throw error;
          // Delete raw namespace keys, including malformed records, under the
          // same transaction that observes the corrupt index.
          transaction.clear((rawCount) => finish(rawCount - (raw === null ? 0 : 1)));
          return;
        }
        transaction.clear(() => finish(count));
      }, () => {
        // A present index can be corrupt before JSON parsing: invalid Base64
        // in localStorage or a foreign non-byte IndexedDB value. Recover under
        // the same transaction; host read failures never enter this callback.
        transaction.clear((rawCount) => finish(rawCount - 1));
      });
    });
  }

  async downloadArtifact(id: string): Promise<BrowserArtifactExport> {
    this.authorizePolicy("download");
    const exported = await this.exportArtifact(id);
    if (this.diagnostics().runtimeContext !== "browser_main_thread") {
      throw this.downloadError(
        "download",
        "browser artifact downloads require a browser main-thread document; use exportArtifact() in workers",
        exported.artifact.id,
      );
    }

    const blob = exported.blob;
    const urlApi = browserUrlLike(storagePolicyTarget(this, this.storage).globalObject);
    const doc = browserDocumentLike(storagePolicyTarget(this, this.storage).globalObject);
    if (!blob || !urlApi || !doc) {
      throw this.downloadError(
        "download",
        "browser artifact downloads require Blob, URL.createObjectURL(), and document support on the browser main thread",
        exported.artifact.id,
      );
    }

    const objectUrl = urlApi.createObjectURL(blob);
    try {
      const anchor = doc.createElement("a");
      anchor.href = objectUrl;
      anchor.download = exported.filename;
      anchor.rel = "noopener";
      anchor.click();
      return exported;
    } finally {
      urlApi.revokeObjectURL(objectUrl);
    }
  }

  async downloadArchive(): Promise<BrowserArtifactArchiveExport> {
    this.authorizePolicy("download_archive");
    const exported = await this.exportArchive();
    if (this.diagnostics().runtimeContext !== "browser_main_thread") {
      throw this.downloadError(
        "download_archive",
        "browser artifact archive downloads require a browser main-thread document; use exportArchive() in workers",
      );
    }

    const blob = exported.blob;
    const urlApi = browserUrlLike(storagePolicyTarget(this, this.storage).globalObject);
    const doc = browserDocumentLike(storagePolicyTarget(this, this.storage).globalObject);
    if (!blob || !urlApi || !doc) {
      throw this.downloadError(
        "download_archive",
        "browser artifact archive downloads require Blob, URL.createObjectURL(), and document support on the browser main thread",
      );
    }

    const objectUrl = urlApi.createObjectURL(blob);
    try {
      const anchor = doc.createElement("a");
      anchor.href = objectUrl;
      anchor.download = exported.filename;
      anchor.rel = "noopener";
      anchor.click();
      return exported;
    } finally {
      urlApi.revokeObjectURL(objectUrl);
    }
  }
}

function isBrowserServiceWorkerBrokerLifecycleState(
  value: unknown,
): value is BrowserServiceWorkerBrokerLifecycleState {
  return (
    value === "cold_start" ||
    value === "validating_scope" ||
    value === "reconciling_durable_state" ||
    value === "brokering" ||
    value === "draining" ||
    value === "quiescent" ||
    value === "terminated"
  );
}

function normalizeBrowserServiceWorkerBrokerLifecycleState(
  value: BrowserServiceWorkerBrokerLifecycleState | undefined,
): BrowserServiceWorkerBrokerLifecycleState {
  const state = value ?? "cold_start";
  if (!isBrowserServiceWorkerBrokerLifecycleState(state)) {
    throw new TypeError("service-worker broker lifecycle_state is invalid");
  }
  return state;
}

function normalizeBrowserServiceWorkerBrokerFallbackTarget(
  value: BrowserServiceWorkerBrokerFallbackTarget | null | undefined,
  fallbackTarget: BrowserServiceWorkerBrokerFallbackTarget,
): BrowserServiceWorkerBrokerFallbackTarget {
  const candidate = value ?? fallbackTarget;
  if (
    candidate === BROWSER_DEDICATED_WORKER_DIRECT_RUNTIME_LANE ||
    candidate === BROWSER_MAIN_THREAD_DIRECT_RUNTIME_LANE ||
    candidate === BROWSER_BRIDGE_ONLY_FALLBACK_TARGET
  ) {
    return candidate;
  }
  throw new TypeError("service-worker broker fallback target is invalid");
}

function normalizeBrowserServiceWorkerBrokerMetadata(
  value: Record<string, unknown> | null | undefined,
): Record<string, unknown> | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("service-worker broker metadata must be a JSON object");
  }
  // Own nested values before waiting for a database or cross-host lock. An
  // admitted descriptor must not change while another writer holds the store.
  const snapshot: unknown = JSON.parse(JSON.stringify({ ...value }));
  if (typeof snapshot !== "object" || snapshot === null || Array.isArray(snapshot)) {
    throw new TypeError("service-worker broker metadata must serialize to a JSON object");
  }
  return snapshot as Record<string, unknown>;
}

// Both inputs have already crossed the JSON snapshot boundary. A replay may
// reconstruct an object's keys in a different order; array order is significant.
function brokerMetadataEqual(left: unknown, right: unknown): boolean {
  const pending: [unknown, unknown][] = [[left, right]];
  while (pending.length > 0) {
    const [a, b] = pending.pop()!;
    if (a === b) continue;
    if (a === null || b === null || typeof a !== "object" || typeof b !== "object"
        || Array.isArray(a) !== Array.isArray(b)) return false;
    const keys = Object.keys(a);
    if (keys.length !== Object.keys(b).length) return false;
    for (const key of keys) {
      if (!Object.prototype.hasOwnProperty.call(b, key)) return false;
      pending.push([(a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]]);
    }
  }
  return true;
}

function normalizeBrowserServiceWorkerBrokerLeaseEpoch(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError("service-worker broker lease_epoch must be a nonnegative safe integer");
  }
  return value;
}

function normalizeBrowserServiceWorkerBrokerAdmissionTuple(
  admission: BrowserServiceWorkerBrokerAdmissionTuple,
): BrowserServiceWorkerBrokerAdmissionTuple {
  const appVersionMajor = Math.max(0, Math.trunc(
    normalizeOptionalBrowserServiceWorkerBrokerVersion(admission.appVersionMajor) ?? 0));
  const brokerProtocolVersion = Math.max(0, Math.trunc(
    normalizeOptionalBrowserServiceWorkerBrokerVersion(admission.brokerProtocolVersion) ?? 0));
  if (!Number.isSafeInteger(appVersionMajor) || !Number.isSafeInteger(brokerProtocolVersion)) {
    throw new TypeError("service-worker broker admission versions must be safe integers");
  }
  return {
    origin: normalizeBrowserServiceWorkerBrokerString(
      admission.origin,
      "service-worker broker origin",
    ),
    registrationScope: normalizeBrowserServiceWorkerBrokerString(
      admission.registrationScope,
      "service-worker broker registration_scope",
    ),
    appNamespace: normalizeBrowserServiceWorkerBrokerString(
      admission.appNamespace,
      "service-worker broker app_namespace",
    ),
    appVersionMajor,
    brokerProtocolVersion,
    runProfile: normalizeBrowserServiceWorkerBrokerString(
      admission.runProfile,
      "service-worker broker run_profile",
    ),
  };
}

function parseBrowserServiceWorkerBrokerAdmissionTuple(
  value: unknown,
): BrowserServiceWorkerBrokerAdmissionTuple {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("service-worker broker admission tuple must be an object");
  }
  const candidate = value as Partial<BrowserServiceWorkerBrokerAdmissionTuple>;
  if (
    typeof candidate.origin !== "string" ||
    typeof candidate.registrationScope !== "string" ||
    typeof candidate.appNamespace !== "string" ||
    typeof candidate.appVersionMajor !== "number" ||
    !Number.isSafeInteger(candidate.appVersionMajor) || candidate.appVersionMajor < 0 ||
    typeof candidate.brokerProtocolVersion !== "number" ||
    !Number.isSafeInteger(candidate.brokerProtocolVersion) || candidate.brokerProtocolVersion < 0 ||
    typeof candidate.runProfile !== "string"
  ) {
    throw new Error("service-worker broker admission tuple is missing required fields");
  }
  return normalizeBrowserServiceWorkerBrokerAdmissionTuple(
    candidate as BrowserServiceWorkerBrokerAdmissionTuple,
  );
}

function validBrokerPendingLimit(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function parseBrowserServiceWorkerBrokerRegistration(
  value: unknown,
): BrowserServiceWorkerBrokerRegistration {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("service-worker broker registration must be an object");
  }
  const candidate = value as Partial<BrowserServiceWorkerBrokerRegistration>;
  if (
    (candidate.maxPendingWork !== undefined && !validBrokerPendingLimit(candidate.maxPendingWork)) ||
    candidate.contractId !== BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID ||
    candidate.requestedLane !== BROWSER_SERVICE_WORKER_BROKER_LANE ||
    (candidate.backend !== "indexeddb" && candidate.backend !== "localstorage") ||
    !Array.isArray(candidate.downgradeOrder) ||
    typeof candidate.capabilityManifestVersion !== "string" ||
    typeof candidate.controllerPresent !== "boolean" ||
    typeof candidate.directExecutionReasonCode !== "string" ||
    typeof candidate.registeredAtMs !== "number" ||
    !Number.isSafeInteger(candidate.registeredAtMs) || candidate.registeredAtMs < 0 ||
    typeof candidate.updatedAtMs !== "number" ||
    !Number.isSafeInteger(candidate.updatedAtMs) || candidate.updatedAtMs < 0
  ) {
    throw new Error("service-worker broker registration is missing required fields");
  }
  if (!isBrowserServiceWorkerBrokerLifecycleState(candidate.lifecycleState)) {
    throw new Error("service-worker broker registration lifecycle_state is invalid");
  }
  const fallbackTarget = normalizeBrowserServiceWorkerBrokerFallbackTarget(
    candidate.fallbackTarget,
    BROWSER_BRIDGE_ONLY_FALLBACK_TARGET,
  );
  return {
    ...(candidate.maxPendingWork === undefined ? {} : { maxPendingWork: candidate.maxPendingWork }),
    contractId: BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID,
    requestedLane: BROWSER_SERVICE_WORKER_BROKER_LANE,
    fallbackTarget,
    fallbackLaneId: browserServiceWorkerBrokerFallbackLaneId(fallbackTarget),
    downgradeOrder: candidate.downgradeOrder.map((target) =>
      normalizeBrowserServiceWorkerBrokerFallbackTarget(
        target,
        BROWSER_BRIDGE_ONLY_FALLBACK_TARGET,
      ),
    ),
    backend: candidate.backend,
    admission: parseBrowserServiceWorkerBrokerAdmissionTuple(candidate.admission),
    capabilityManifestVersion: normalizeBrowserServiceWorkerBrokerString(
      candidate.capabilityManifestVersion,
      "service-worker broker capability_manifest_version",
    ),
    lifecycleState: candidate.lifecycleState,
    controllerPresent: candidate.controllerPresent,
    directExecutionReasonCode: candidate.directExecutionReasonCode as BrowserExecutionReasonCode,
    registeredAtMs: Math.max(0, Math.trunc(candidate.registeredAtMs)),
    updatedAtMs: Math.max(0, Math.trunc(candidate.updatedAtMs)),
  };
}

function isBrokerCompletionRevision(value: unknown): value is string {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(value);
}

function parseBrowserServiceWorkerBrokerDescriptor(
  value: unknown,
): BrowserServiceWorkerBrokerDescriptor {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("service-worker broker descriptor must be an object");
  }
  const candidate = value as Partial<BrowserServiceWorkerBrokerDescriptor>;
  if (candidate.completionRevision !== undefined && !isBrokerCompletionRevision(candidate.completionRevision)) {
    throw new Error("service-worker broker descriptor has an invalid completion revision");
  }
  if (
    candidate.requestedLane !== BROWSER_SERVICE_WORKER_BROKER_LANE ||
    typeof candidate.artifactNamespace !== "string" ||
    typeof candidate.brokerWorkId !== "string" ||
    typeof candidate.capabilityManifestVersion !== "string" ||
    typeof candidate.idempotencyKey !== "string" ||
    typeof candidate.leaseEpoch !== "number" ||
    typeof candidate.sourceEventKind !== "string" ||
    typeof candidate.createdAtMs !== "number" ||
    !Number.isSafeInteger(candidate.createdAtMs) || candidate.createdAtMs < 0 ||
    typeof candidate.updatedAtMs !== "number" ||
    !Number.isSafeInteger(candidate.updatedAtMs) || candidate.updatedAtMs < 0
  ) {
    throw new Error("service-worker broker descriptor is missing required fields");
  }
  const fallbackTarget = normalizeBrowserServiceWorkerBrokerFallbackTarget(
    candidate.fallbackTarget,
    BROWSER_BRIDGE_ONLY_FALLBACK_TARGET,
  );
  return {
    ...(candidate.completionRevision === undefined ? {} : { completionRevision: candidate.completionRevision }),
    artifactNamespace: normalizeBrowserServiceWorkerBrokerString(
      candidate.artifactNamespace,
      "service-worker broker artifact_namespace",
    ),
    brokerWorkId: normalizeBrowserServiceWorkerBrokerString(
      candidate.brokerWorkId,
      "service-worker broker broker_work_id",
    ),
    capabilityManifestVersion: normalizeBrowserServiceWorkerBrokerString(
      candidate.capabilityManifestVersion,
      "service-worker broker capability_manifest_version",
    ),
    createdAtMs: Math.max(0, Math.trunc(candidate.createdAtMs)),
    fallbackTarget,
    fallbackLaneId: browserServiceWorkerBrokerFallbackLaneId(fallbackTarget),
    idempotencyKey: normalizeBrowserServiceWorkerBrokerString(
      candidate.idempotencyKey,
      "service-worker broker idempotency_key",
    ),
    leaseEpoch: normalizeBrowserServiceWorkerBrokerLeaseEpoch(candidate.leaseEpoch),
    metadata: normalizeBrowserServiceWorkerBrokerMetadata(
      candidate.metadata as Record<string, unknown> | null | undefined,
    ),
    requestedLane: BROWSER_SERVICE_WORKER_BROKER_LANE,
    sourceEventKind: normalizeBrowserServiceWorkerBrokerString(
      candidate.sourceEventKind,
      "service-worker broker source_event_kind",
    ),
    updatedAtMs: Math.max(0, Math.trunc(candidate.updatedAtMs)),
  };
}

function parseBrowserServiceWorkerBrokerHandoffRecord(
  value: unknown,
): BrowserServiceWorkerBrokerHandoffRecord {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("service-worker broker handoff record must be an object");
  }
  const candidate = value as Partial<BrowserServiceWorkerBrokerHandoffRecord>;
  if (
    candidate.requestedLane !== BROWSER_SERVICE_WORKER_BROKER_LANE ||
    typeof candidate.artifactNamespace !== "string" ||
    typeof candidate.brokerWorkId !== "string" ||
    typeof candidate.capabilityManifestVersion !== "string" ||
    typeof candidate.idempotencyKey !== "string" ||
    typeof candidate.leaseEpoch !== "number" ||
    typeof candidate.sourceEventKind !== "string" ||
    typeof candidate.reason !== "string" ||
    typeof candidate.recordedAtMs !== "number" ||
    !Number.isSafeInteger(candidate.recordedAtMs) || candidate.recordedAtMs < 0
  ) {
    throw new Error("service-worker broker handoff record is missing required fields");
  }
  const fallbackTarget = normalizeBrowserServiceWorkerBrokerFallbackTarget(
    candidate.fallbackTarget,
    BROWSER_BRIDGE_ONLY_FALLBACK_TARGET,
  );
  const targetLane = normalizeBrowserServiceWorkerBrokerFallbackTarget(
    candidate.targetLane,
    fallbackTarget,
  );
  return {
    artifactNamespace: normalizeBrowserServiceWorkerBrokerString(
      candidate.artifactNamespace,
      "service-worker broker artifact_namespace",
    ),
    brokerWorkId: normalizeBrowserServiceWorkerBrokerString(
      candidate.brokerWorkId,
      "service-worker broker broker_work_id",
    ),
    capabilityManifestVersion: normalizeBrowserServiceWorkerBrokerString(
      candidate.capabilityManifestVersion,
      "service-worker broker capability_manifest_version",
    ),
    fallbackTarget,
    fallbackLaneId: browserServiceWorkerBrokerFallbackLaneId(fallbackTarget),
    idempotencyKey: normalizeBrowserServiceWorkerBrokerString(
      candidate.idempotencyKey,
      "service-worker broker idempotency_key",
    ),
    leaseEpoch: normalizeBrowserServiceWorkerBrokerLeaseEpoch(candidate.leaseEpoch),
    metadata: normalizeBrowserServiceWorkerBrokerMetadata(
      candidate.metadata as Record<string, unknown> | null | undefined,
    ),
    reason: normalizeBrowserServiceWorkerBrokerString(
      candidate.reason,
      "service-worker broker reason",
    ) as BrowserServiceWorkerBrokerSupportReason | BrowserExecutionReasonCode,
    recordedAtMs: Math.max(0, Math.trunc(candidate.recordedAtMs)),
    requestedLane: BROWSER_SERVICE_WORKER_BROKER_LANE,
    sourceEventKind: normalizeBrowserServiceWorkerBrokerString(
      candidate.sourceEventKind,
      "service-worker broker source_event_kind",
    ),
    targetLane,
    targetLaneId: browserServiceWorkerBrokerFallbackLaneId(targetLane),
  };
}

export class BrowserServiceWorkerBrokerStore {
  readonly policy: BrowserStoragePolicy | undefined;
  readonly allowBrowserMainThreadFallback: boolean;
  readonly allowDedicatedWorkerFallback: boolean;
  readonly backend: BrowserStorageBackend;
  readonly dbName: string;
  readonly globalObject: Record<string, unknown> | undefined;
  readonly namespace: string;
  readonly now: () => number;
  readonly onIndexedDbBlocked: ((progress: BrowserIndexedDbBlockedProgress) => void) | undefined;
  readonly storeName: string;
  readonly version: number;

  constructor(options: BrowserServiceWorkerBrokerStoreOptions = {}) {
    const policy = prepareBrowserStoragePolicy(options.policy);
    this.policy = policy;
    this.allowBrowserMainThreadFallback = options.allowBrowserMainThreadFallback !== false;
    this.allowDedicatedWorkerFallback = options.allowDedicatedWorkerFallback !== false;
    this.backend = options.backend ?? "indexeddb";
    this.dbName = options.dbName ?? DEFAULT_INDEXEDDB_NAME;
    this.globalObject = options.globalObject ?? defaultGlobalObject();
    this.namespace = normalizeBrowserStorageNamespace(
      options.namespace ?? DEFAULT_BROWSER_SERVICE_WORKER_BROKER_NAMESPACE,
    );
    this.now = options.now ?? (() => Date.now());
    this.onIndexedDbBlocked = options.onIndexedDbBlocked;
    this.storeName = options.storeName ?? DEFAULT_INDEXEDDB_STORE;
    this.version = options.version ?? DEFAULT_INDEXEDDB_VERSION;
    bindBrowserStoragePolicy(this, this, policy);
  }

  diagnostics(
    overrides: Omit<
      BrowserServiceWorkerBrokerSupportOptions,
      "allowBrowserMainThreadFallback" | "allowDedicatedWorkerFallback" | "backend" | "globalObject"
    > = {},
  ): BrowserServiceWorkerBrokerSupportDiagnostics {
    return detectBrowserServiceWorkerBrokerSupport({
      ...overrides,
      allowBrowserMainThreadFallback: this.allowBrowserMainThreadFallback,
      allowDedicatedWorkerFallback: this.allowDedicatedWorkerFallback,
      backend: storagePolicyTarget(this, this).backend,
      globalObject: storagePolicyTarget(this, this).globalObject,
    });
  }

  private assertSupported(
    overrides: Parameters<BrowserServiceWorkerBrokerStore["diagnostics"]>[0] = {},
  ): BrowserServiceWorkerBrokerSupportDiagnostics {
    return assertBrowserServiceWorkerBrokerSupport(this.diagnostics(overrides));
  }

  private operationDiagnostics(
    operation: BrowserServiceWorkerBrokerOperation,
    reason: BrowserServiceWorkerBrokerFailureReason,
    message: string,
    brokerWorkId?: string,
  ): BrowserServiceWorkerBrokerOperationDiagnostics {
    const support = this.diagnostics();
    return {
      backend: storagePolicyTarget(this, this).backend,
      namespace: this.namespace,
      operation,
      brokerWorkId,
      reason,
      message,
      guidance: browserServiceWorkerBrokerOperationGuidance(reason),
      fallbackTarget: support.fallbackTarget,
      fallbackLaneId: support.fallbackLaneId,
      directExecutionReasonCode: support.directExecutionReasonCode,
      runtimeContext: support.runtimeContext,
      capabilities: support.capabilities,
    };
  }

  private operationError(
    operation: BrowserServiceWorkerBrokerOperation,
    reason: BrowserServiceWorkerBrokerFailureReason,
    message: string,
    brokerWorkId?: string,
  ): Error & {
    code: typeof BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED_CODE;
    diagnostics: BrowserServiceWorkerBrokerOperationDiagnostics;
  } {
    return createBrowserServiceWorkerBrokerOperationError(
      this.operationDiagnostics(operation, reason, message, brokerWorkId),
    );
  }

  private isBrokerOperationError(error: unknown): boolean {
    return (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      (error as { code?: string }).code === BROWSER_SERVICE_WORKER_BROKER_OPERATION_FAILED_CODE
    );
  }

  private authorizePolicy(operation: BrowserServiceWorkerBrokerOperation): void {
    preflightBrowserStoragePolicy(this, this.namespace, brokerStoragePolicyOperations(operation));
  }

  private async transaction<T>(
    operation: BrowserServiceWorkerBrokerOperation,
    mode: "readonly" | "readwrite",
    execute: (transaction: BrowserStorageTransaction, finish: (value: T) => void) => void,
    brokerWorkId?: string,
  ): Promise<T> {
    this.authorizePolicy(operation);
    this.assertSupported();
    try {
      return await runBrowserStorageTransaction(this, this.namespace, mode, execute, operation === "claim_work",
        brokerStoragePolicyOperations(operation));
    } catch (error) {
      if (isBrowserStoragePolicyError(error)) throw error;
      if (this.isBrokerOperationError(error)) throw error;
      throw this.operationError(operation,
        error instanceof BrowserStorageValueDecodeError
          ? "broker_restart_reconciliation_failed" : "storage_failed",
        errorMessage(error), brokerWorkId);
    }
  }

  private snapshotTimestamp(operation: BrowserServiceWorkerBrokerOperation): number {
    try {
      const now = this.now();
      if (!Number.isFinite(now) || !Number.isSafeInteger(Math.trunc(now))) {
        throw new TypeError("service-worker broker clock must return a finite safe timestamp");
      }
      return Math.max(0, Math.trunc(now));
    } catch (error) {
      throw this.operationError(operation, "serialization_failed", errorMessage(error));
    }
  }

  private readRecord<T>(
    transaction: BrowserStorageTransaction,
    key: string,
    operation: BrowserServiceWorkerBrokerOperation,
    parser: (value: unknown) => T,
    consume: (value: T | null) => void,
    brokerWorkId?: string,
  ): void {
    transaction.get(key, (raw) => consume(raw === null ? null
      : this.decodeJsonRecord(raw, operation, parser, brokerWorkId)));
  }

  private writeRecord(
    transaction: BrowserStorageTransaction,
    key: string,
    value: unknown,
    operation: BrowserServiceWorkerBrokerOperation,
    brokerWorkId?: string,
  ): void {
    let bytes: Uint8Array;
    try {
      const serialized = JSON.stringify(value);
      if (serialized === undefined) throw new TypeError("broker state must be JSON-serializable");
      bytes = browserTextEncoder(storagePolicyTarget(this, this).globalObject).encode(serialized);
    } catch (error) {
      throw this.operationError(operation, "serialization_failed", errorMessage(error), brokerWorkId);
    }
    transaction.set(key, bytes);
  }

  private validateRegistrationHost(
    registration: BrowserServiceWorkerBrokerRegistration,
    operation: BrowserServiceWorkerBrokerOperation,
  ): void {
    const support = this.diagnostics();
    if (registration.admission.origin !== support.origin ||
        registration.admission.registrationScope !== support.registrationScope) {
      throw this.operationError(operation, "service_worker_registration_scope_mismatch",
        "durable broker origin and registration scope must match the active service worker");
    }
    if (registration.backend !== storagePolicyTarget(this, this).backend) {
      throw this.operationError(operation, "broker_restart_reconciliation_failed",
        "durable broker registration names a different storage backend");
    }
  }

  private readRegistrationInTransaction(
    transaction: BrowserStorageTransaction,
    operation: BrowserServiceWorkerBrokerOperation,
    consume: (registration: BrowserServiceWorkerBrokerRegistration | null) => void,
  ): void {
    this.readRecord(transaction, BROWSER_SERVICE_WORKER_BROKER_REGISTRATION_KEY, operation,
      parseBrowserServiceWorkerBrokerRegistration, (registration) => {
        if (registration) this.validateRegistrationHost(registration, operation);
        consume(registration);
      });
  }

  private requireBoundedWriteLock(
    transaction: BrowserStorageTransaction,
    limit: number | undefined,
    operation: BrowserServiceWorkerBrokerOperation,
    brokerWorkId?: string,
  ): void {
    if (limit !== undefined && !transaction.crossRealmSerialized) {
      throw this.operationError(operation, "storage_failed",
        "writing bounded broker state requires IndexedDB or a namespace Web Lock", brokerWorkId);
    }
  }

  private registrationMismatch(
    existing: BrowserServiceWorkerBrokerRegistration,
    next: BrowserServiceWorkerBrokerRegistration,
  ): BrowserServiceWorkerBrokerFailureReason | null {
    if (existing.admission.origin !== next.admission.origin ||
        existing.admission.registrationScope !== next.admission.registrationScope) {
      return "service_worker_registration_scope_mismatch";
    }
    if (existing.admission.appNamespace !== next.admission.appNamespace) return "app_namespace_mismatch";
    if (existing.admission.appVersionMajor !== next.admission.appVersionMajor) return "app_version_major_mismatch";
    if (existing.admission.brokerProtocolVersion !== next.admission.brokerProtocolVersion) return "broker_protocol_version_mismatch";
    if (existing.capabilityManifestVersion !== next.capabilityManifestVersion) return "capability_manifest_mismatch_on_restart";
    if (existing.admission.runProfile !== next.admission.runProfile || existing.backend !== next.backend) {
      return "broker_restart_reconciliation_failed";
    }
    return null;
  }

  private prepareWork(
    request: BrowserServiceWorkerBrokerDescriptorRequest,
    operation: "persist_work" | "persist_handoff",
  ) {
    try {
      const fallbackTarget = request.fallbackTarget;
      return {
        artifactNamespace: normalizeBrowserServiceWorkerBrokerString(request.artifactNamespace,
          "service-worker broker artifact_namespace"),
        brokerWorkId: normalizeBrowserServiceWorkerBrokerString(request.brokerWorkId,
          "service-worker broker broker_work_id"),
        capabilityManifestVersion: normalizeBrowserServiceWorkerBrokerString(request.capabilityManifestVersion,
          "service-worker broker capability_manifest_version"),
        idempotencyKey: normalizeBrowserServiceWorkerBrokerString(request.idempotencyKey,
          "service-worker broker idempotency_key"),
        leaseEpoch: normalizeBrowserServiceWorkerBrokerLeaseEpoch(request.leaseEpoch),
        metadata: normalizeBrowserServiceWorkerBrokerMetadata(request.metadata),
        sourceEventKind: normalizeBrowserServiceWorkerBrokerString(request.sourceEventKind,
          "service-worker broker source_event_kind"),
        fallbackTarget: fallbackTarget == null ? null
          : normalizeBrowserServiceWorkerBrokerFallbackTarget(fallbackTarget, BROWSER_BRIDGE_ONLY_FALLBACK_TARGET),
      };
    } catch (error) {
      throw this.operationError(operation, "serialization_failed", errorMessage(error));
    }
  }

  private readWorkFence(
    transaction: BrowserStorageTransaction,
    operation: BrowserServiceWorkerBrokerOperation,
    brokerWorkId: string,
    consume: (
      work: BrowserServiceWorkerBrokerDescriptor | null,
      handoff: BrowserServiceWorkerBrokerHandoffRecord | null,
    ) => void,
  ): void {
    this.readRecord(transaction, `${BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX}${brokerWorkId}`,
      operation, parseBrowserServiceWorkerBrokerDescriptor, (work) => {
        this.readRecord(transaction, `${BROWSER_SERVICE_WORKER_BROKER_HANDOFF_PREFIX}${brokerWorkId}`,
          operation, parseBrowserServiceWorkerBrokerHandoffRecord, (handoff) => {
            if ((work && work.brokerWorkId !== brokerWorkId) || (handoff && handoff.brokerWorkId !== brokerWorkId)) {
              throw this.operationError(operation, "broker_restart_reconciliation_failed",
                "durable broker record does not match its storage key", brokerWorkId);
            }
            consume(work, handoff);
          }, brokerWorkId);
      }, brokerWorkId);
  }

  private validateWorkFence(
    registration: BrowserServiceWorkerBrokerRegistration,
    request: ReturnType<BrowserServiceWorkerBrokerStore["prepareWork"]>,
    work: BrowserServiceWorkerBrokerDescriptor | null,
    handoff: BrowserServiceWorkerBrokerHandoffRecord | null,
    operation: "persist_work" | "persist_handoff" | "claim_work" | "complete_work",
  ): void {
    if (request.capabilityManifestVersion !== registration.capabilityManifestVersion) {
      throw this.operationError(operation, "capability_manifest_mismatch_on_restart",
        "broker work must match the registered capability manifest", request.brokerWorkId);
    }
    for (const existing of [work, handoff]) {
      if (!existing) continue;
      if (existing.capabilityManifestVersion !== registration.capabilityManifestVersion) {
        throw this.operationError(operation, "capability_manifest_mismatch_on_restart",
          "retained broker work belongs to a different capability manifest", request.brokerWorkId);
      }
      if (existing.idempotencyKey !== request.idempotencyKey ||
          existing.artifactNamespace !== request.artifactNamespace ||
          existing.sourceEventKind !== request.sourceEventKind) {
        throw this.operationError(operation, "broker_restart_reconciliation_failed",
          "broker_work_id is already bound to a different event identity", request.brokerWorkId);
      }
      if (request.leaseEpoch < existing.leaseEpoch) {
        throw this.operationError(operation, "broker_restart_reconciliation_failed",
          `stale broker lease epoch ${request.leaseEpoch}; retained work or handoff is at epoch ${existing.leaseEpoch}`,
          request.brokerWorkId);
      }
    }
  }

  private listRecords<T extends { brokerWorkId: string; capabilityManifestVersion: string }>(
    operation: "list_work" | "list_handoffs",
    prefix: string,
    parser: (value: unknown) => T,
  ): Promise<T[]> {
    return this.transaction(operation, "readonly", (transaction, finish) => {
      this.readRegistrationInTransaction(transaction, operation, (registration) => {
        transaction.keys((keys) => {
          const selected = keys.filter((key) => key.startsWith(prefix));
          const records: T[] = [];
          let remaining = selected.length;
          if (remaining === 0) { finish(records); return; }
          for (const key of selected) {
            const brokerWorkId = key.slice(prefix.length);
            this.readRecord(transaction, key, operation, parser, (record) => {
              if (record) {
                if (record.brokerWorkId !== brokerWorkId) {
                  throw this.operationError(operation, "broker_restart_reconciliation_failed",
                    "durable broker record does not match its storage key", brokerWorkId);
                }
                if (registration && record.capabilityManifestVersion !== registration.capabilityManifestVersion) {
                  throw this.operationError(operation, "capability_manifest_mismatch_on_restart",
                    "retained broker work belongs to a different capability manifest", brokerWorkId);
                }
                records.push(record);
              }
              remaining -= 1;
              if (remaining === 0) finish(records);
            }, brokerWorkId);
          }
        });
      });
    });
  }

  private decodeJsonRecord<T>(
    raw: Uint8Array,
    operation: BrowserServiceWorkerBrokerOperation,
    parser: (value: unknown) => T,
    brokerWorkId?: string,
  ): T {
    try {
      const candidate = JSON.parse(browserTextDecoder(storagePolicyTarget(this, this).globalObject).decode(raw));
      return parser(candidate);
    } catch (error) {
      throw this.operationError(
        operation,
        "broker_restart_reconciliation_failed",
        errorMessage(error),
        brokerWorkId,
      );
    }
  }

  async readRegistration(): Promise<BrowserServiceWorkerBrokerRegistration | null> {
    this.authorizePolicy("read_registration");
    return this.transaction("read_registration", "readonly", (transaction, finish) => {
      this.readRegistrationInTransaction(transaction, "read_registration", finish);
    });
  }

  async registerBroker(
    request: BrowserServiceWorkerBrokerRegistrationRequest,
  ): Promise<BrowserServiceWorkerBrokerRegistration> {
    this.authorizePolicy("write_registration");
    const limit = request.maxPendingWork;
    if (limit !== undefined && !validBrokerPendingLimit(limit)) {
      throw this.operationError("write_registration", "serialization_failed",
        "maxPendingWork must be a positive safe integer");
    }
    const admission = normalizeBrowserServiceWorkerBrokerAdmissionTuple(request.admission);
    const controllerPresent = request.controllerPresent;
    const capabilityManifestVersion = normalizeBrowserServiceWorkerBrokerString(
      request.capabilityManifestVersion, "service-worker broker capability_manifest_version");
    const lifecycleState = normalizeBrowserServiceWorkerBrokerLifecycleState(
      request.lifecycleState ?? "validating_scope");
    const support = this.assertSupported({
      appNamespace: admission.appNamespace,
      appVersionMajor: admission.appVersionMajor,
      brokerProtocolVersion: admission.brokerProtocolVersion,
      controllerPresent,
      expectedRegistrationScope: admission.registrationScope,
      runProfile: admission.runProfile,
    });
    const now = this.snapshotTimestamp("write_registration");
    const fallbackTarget = support.fallbackTarget;
    const registration: BrowserServiceWorkerBrokerRegistration = {
      contractId: BROWSER_SERVICE_WORKER_BROKER_CONTRACT_ID,
      requestedLane: BROWSER_SERVICE_WORKER_BROKER_LANE,
      fallbackTarget,
      fallbackLaneId: browserServiceWorkerBrokerFallbackLaneId(fallbackTarget),
      downgradeOrder: [...support.downgradeOrder],
      backend: storagePolicyTarget(this, this).backend,
      admission,
      capabilityManifestVersion,
      lifecycleState,
      controllerPresent: controllerPresent ?? support.controllerPresent,
      directExecutionReasonCode: support.directExecutionReasonCode,
      registeredAtMs: now,
      updatedAtMs: now,
    };
    this.validateRegistrationHost(registration, "write_registration");
    return this.transaction("write_registration", "readwrite", (transaction, finish) => {
      this.readRegistrationInTransaction(transaction, "write_registration", (existing) => {
        const mismatch = existing ? this.registrationMismatch(existing, registration) : null;
        const publish = (): void => {
          if (existing && mismatch === null) registration.registeredAtMs = existing.registeredAtMs;
          const effectiveLimit = limit ?? (mismatch === null ? existing?.maxPendingWork : undefined);
          // Replacing a bounded contract can remove the old limit; that write
          // needs the same exclusion as enabling or changing it.
          this.requireBoundedWriteLock(transaction, existing?.maxPendingWork ?? effectiveLimit, "write_registration");
          if (effectiveLimit !== undefined) registration.maxPendingWork = effectiveLimit;
          this.writeRecord(transaction, BROWSER_SERVICE_WORKER_BROKER_REGISTRATION_KEY,
            registration, "write_registration");
          finish(registration);
        };
        if (existing && mismatch === null) { publish(); return; }
        transaction.keys((keys) => {
          const retainedWork = keys.some((key) => key.startsWith(BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX)
            || key.startsWith(BROWSER_SERVICE_WORKER_BROKER_HANDOFF_PREFIX));
          if (retainedWork) {
            throw this.operationError("write_registration", mismatch ?? "broker_restart_reconciliation_failed",
              "retained broker work cannot be adopted by a different registration; reconcile or explicitly clear the broker state first");
          }
          publish();
        });
      });
    });
  }

  async setLifecycleState(
    lifecycleState: BrowserServiceWorkerBrokerLifecycleState,
  ): Promise<BrowserServiceWorkerBrokerRegistration | null> {
    this.authorizePolicy("set_lifecycle");
    const state = normalizeBrowserServiceWorkerBrokerLifecycleState(lifecycleState);
    const now = this.snapshotTimestamp("set_lifecycle");
    return this.transaction("set_lifecycle", "readwrite", (transaction, finish) => {
      this.readRegistrationInTransaction(transaction, "set_lifecycle", (registration) => {
        if (!registration) { finish(null); return; }
        this.requireBoundedWriteLock(transaction, registration.maxPendingWork, "set_lifecycle");
        const updated = { ...registration, lifecycleState: state, updatedAtMs: now };
        this.writeRecord(transaction, BROWSER_SERVICE_WORKER_BROKER_REGISTRATION_KEY,
          updated, "set_lifecycle");
        finish(updated);
      });
    });
  }

  async clearRegistration(): Promise<boolean> {
    this.authorizePolicy("clear_registration");
    return this.transaction("clear_registration", "readwrite", (transaction, finish) => {
      transaction.get(BROWSER_SERVICE_WORKER_BROKER_REGISTRATION_KEY, (raw) => {
        transaction.delete(BROWSER_SERVICE_WORKER_BROKER_REGISTRATION_KEY);
        finish(raw !== null);
      }, () => {
        transaction.delete(BROWSER_SERVICE_WORKER_BROKER_REGISTRATION_KEY);
        finish(true);
      });
    });
  }

  async listPendingWork(): Promise<BrowserServiceWorkerBrokerDescriptor[]> {
    this.authorizePolicy("list_work");
    const descriptors = await this.listRecords("list_work", BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX,
      parseBrowserServiceWorkerBrokerDescriptor);
    return descriptors.sort((left, right) => right.updatedAtMs - left.updatedAtMs);
  }

  async persistBrokerWork(
    request: BrowserServiceWorkerBrokerDescriptorRequest,
  ): Promise<BrowserServiceWorkerBrokerDescriptor> {
    this.authorizePolicy("persist_work");
    const prepared = this.prepareWork(request, "persist_work");
    const { brokerWorkId } = prepared;
    const now = this.snapshotTimestamp("persist_work");
    return this.transaction("persist_work", "readwrite", (transaction, finish) => {
      this.readRegistrationInTransaction(transaction, "persist_work", (registration) => {
        if (!registration) {
          throw this.operationError("persist_work", "broker_bootstrap_failure",
            "registerBroker() must succeed before persistBrokerWork() claims durable restartable work.", brokerWorkId);
        }
        this.readWorkFence(transaction, "persist_work", brokerWorkId, (existing, handoff) => {
          this.validateWorkFence(registration, prepared, existing, handoff, "persist_work");
          const fallbackTarget = prepared.fallbackTarget ?? registration.fallbackTarget;
          const replay = existing && existing.leaseEpoch === prepared.leaseEpoch &&
            existing.fallbackTarget === fallbackTarget &&
            brokerMetadataEqual(existing.metadata, prepared.metadata);
          if (replay && existing.completionRevision !== undefined) {
            finish(existing);
            return;
          }
          const revision = this.workRevision("persist_work", brokerWorkId);
          if (replay && revision === undefined) { finish(existing); return; }
          const descriptor: BrowserServiceWorkerBrokerDescriptor = {
            ...prepared,
            ...(revision === undefined ? {} : { completionRevision: revision }),
            createdAtMs: existing?.createdAtMs ?? now,
            fallbackTarget,
            fallbackLaneId: browserServiceWorkerBrokerFallbackLaneId(fallbackTarget),
            requestedLane: BROWSER_SERVICE_WORKER_BROKER_LANE,
            updatedAtMs: replay ? existing.updatedAtMs : now,
          };
          const publish = (): void => {
            this.writeRecord(transaction, `${BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX}${brokerWorkId}`,
              descriptor, "persist_work", brokerWorkId);
            finish(descriptor);
          };
          const limit = registration.maxPendingWork;
          // A stale update can resurrect an entry that another tab completed
          // and replaced with a different ID. Serialize updates as well as inserts.
          this.requireBoundedWriteLock(transaction, limit, "persist_work", brokerWorkId);
          if (existing || limit === undefined) { publish(); return; }
          // Count durable keys in the same transaction as admission. Existing
          // descriptors and failed publications never need a counter repair.
          transaction.keys((keys) => {
            let pending = 0;
            for (const key of keys) {
              if (key.startsWith(BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX) && ++pending >= limit) {
                throw this.operationError("persist_work", "pending_capacity_exhausted",
                  `pending work limit of ${limit} reached`, brokerWorkId);
              }
            }
            publish();
          });
        });
      });
    }, brokerWorkId);
  }

  private workRevision(operation: "persist_work" | "claim_work", id: string): string | undefined {
    const crypto = storagePolicyTarget(this, this).globalObject?.crypto as Pick<Crypto, "randomUUID"> | undefined;
    const revision = crypto?.randomUUID?.();
    if (revision !== undefined && !isBrokerCompletionRevision(revision)) {
      throw this.operationError(operation, "serialization_failed",
        "service-worker broker crypto returned an invalid work revision", id);
    }
    return revision;
  }

  private async updateObservedWork<T>(
    operation: "claim_work" | "complete_work",
    receipt: BrowserServiceWorkerBrokerWorkReceipt,
    apply: (transaction: BrowserStorageTransaction, work: BrowserServiceWorkerBrokerDescriptor) => T,
  ): Promise<T | null> {
    const { brokerWorkId, leaseEpoch, completionRevision } = receipt;
    const id = normalizeBrowserServiceWorkerBrokerString(brokerWorkId, "service-worker broker broker_work_id");
    if (!isBrokerCompletionRevision(completionRevision) || !Number.isSafeInteger(leaseEpoch) || leaseEpoch < 0) {
      throw this.operationError(operation, "broker_restart_reconciliation_failed",
        "a versioned broker work receipt is required", id);
    }
    return this.transaction(operation, "readwrite", (transaction, finish) => {
      this.readRegistrationInTransaction(transaction, operation, (registration) => {
        if (!registration) {
          throw this.operationError(operation, "broker_bootstrap_failure",
            "an active service-worker broker registration is required", id);
        }
        this.readWorkFence(transaction, operation, id, (work, handoff) => {
          if (!work || work.completionRevision !== completionRevision || work.leaseEpoch !== leaseEpoch ||
              (handoff !== null && handoff.leaseEpoch > leaseEpoch)) {
            finish(null);
            return;
          }
          this.validateWorkFence(registration, work, work, handoff, operation);
          this.requireBoundedWriteLock(transaction, registration.maxPendingWork, operation, id);
          finish(apply(transaction, work));
        });
      });
    }, id);
  }

  /**
   * Conditionally advance an observed descriptor to an application-supplied
   * higher lease epoch before dispatch. Only the successful claimant receives
   * the new descriptor. A missing or superseded observation returns null.
   */
  async claimBrokerWork(
    receipt: BrowserServiceWorkerBrokerWorkReceipt,
    nextLeaseEpoch: number,
  ): Promise<BrowserServiceWorkerBrokerDescriptor | null> {
    this.authorizePolicy("claim_work");
    return this.updateObservedWork("claim_work", receipt, (transaction, work) => {
      if (!Number.isSafeInteger(nextLeaseEpoch) || nextLeaseEpoch <= work.leaseEpoch) {
        throw this.operationError("claim_work", "broker_restart_reconciliation_failed",
          "claiming work requires a strictly higher safe lease epoch", work.brokerWorkId);
      }
      const completionRevision = this.workRevision("claim_work", work.brokerWorkId);
      if (completionRevision === undefined) {
        throw this.operationError("claim_work", "serialization_failed",
          "claiming work requires crypto.randomUUID() to issue a versioned receipt", work.brokerWorkId);
      }
      const claimed = {
        ...work, leaseEpoch: nextLeaseEpoch, completionRevision, updatedAtMs: this.snapshotTimestamp("claim_work"),
      };
      this.writeRecord(transaction, `${BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX}${work.brokerWorkId}`,
        claimed, "claim_work", work.brokerWorkId);
      return claimed;
    });
  }

  /** Remove only the pending descriptor observed before executing the work. */
  async completeBrokerWork(receipt: BrowserServiceWorkerBrokerWorkReceipt): Promise<boolean> {
    this.authorizePolicy("complete_work");
    return (await this.updateObservedWork("complete_work", receipt, (transaction, work) => {
      transaction.delete(`${BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX}${work.brokerWorkId}`);
      return true;
    })) === true;
  }

  async deleteBrokerWork(brokerWorkId: string): Promise<boolean> {
    this.authorizePolicy("delete_work");
    const normalized = normalizeBrowserServiceWorkerBrokerString(
      brokerWorkId,
      "service-worker broker broker_work_id",
    );
    return this.transaction("delete_work", "readwrite", (transaction, finish) => {
      transaction.get(`${BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX}${normalized}`, (raw) => {
        transaction.delete(`${BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX}${normalized}`);
        finish(raw !== null);
      }, () => {
        transaction.delete(`${BROWSER_SERVICE_WORKER_BROKER_WORK_PREFIX}${normalized}`);
        finish(true);
      });
    }, normalized);
  }

  async listDurableHandoffs(): Promise<BrowserServiceWorkerBrokerHandoffRecord[]> {
    this.authorizePolicy("list_handoffs");
    const records = await this.listRecords("list_handoffs", BROWSER_SERVICE_WORKER_BROKER_HANDOFF_PREFIX,
      parseBrowserServiceWorkerBrokerHandoffRecord);
    return records.sort((left, right) => right.recordedAtMs - left.recordedAtMs);
  }

  async persistDurableHandoff(
    request: BrowserServiceWorkerBrokerHandoffRequest,
  ): Promise<BrowserServiceWorkerBrokerHandoffRecord> {
    this.authorizePolicy("persist_handoff");
    const prepared = this.prepareWork(request, "persist_handoff");
    const { brokerWorkId } = prepared;
    const requestedTarget = request.targetLane;
    const target = requestedTarget == null ? null
      : normalizeBrowserServiceWorkerBrokerFallbackTarget(requestedTarget, BROWSER_BRIDGE_ONLY_FALLBACK_TARGET);
    const requestedReason = request.reason;
    const reason = requestedReason === undefined ? null
      : normalizeBrowserServiceWorkerBrokerString(requestedReason, "service-worker broker reason") as
        BrowserServiceWorkerBrokerSupportReason | BrowserExecutionReasonCode;
    const now = this.snapshotTimestamp("persist_handoff");
    return this.transaction("persist_handoff", "readwrite", (transaction, finish) => {
      this.readRegistrationInTransaction(transaction, "persist_handoff", (registration) => {
        if (!registration) {
          throw this.operationError("persist_handoff", "broker_bootstrap_failure",
            "registerBroker() must succeed before persistDurableHandoff() records fallback metadata.", brokerWorkId);
        }
        this.readWorkFence(transaction, "persist_handoff", brokerWorkId, (work, existing) => {
          this.validateWorkFence(registration, prepared, work, existing, "persist_handoff");
          const fallbackTarget = prepared.fallbackTarget ?? registration.fallbackTarget;
          const targetLane = target ?? fallbackTarget;
          const handoffReason = reason ?? registration.directExecutionReasonCode;
          if (existing && existing.leaseEpoch === prepared.leaseEpoch &&
              existing.fallbackTarget === fallbackTarget && existing.targetLane === targetLane &&
              existing.reason === handoffReason &&
              brokerMetadataEqual(existing.metadata, prepared.metadata)) {
            finish(existing);
            return;
          }
          this.requireBoundedWriteLock(transaction, registration.maxPendingWork, "persist_handoff", brokerWorkId);
          const record: BrowserServiceWorkerBrokerHandoffRecord = {
            ...prepared,
            fallbackTarget,
            fallbackLaneId: browserServiceWorkerBrokerFallbackLaneId(fallbackTarget),
            reason: handoffReason,
            recordedAtMs: now,
            requestedLane: BROWSER_SERVICE_WORKER_BROKER_LANE,
            targetLane,
            targetLaneId: browserServiceWorkerBrokerFallbackLaneId(targetLane),
          };
          this.writeRecord(transaction, `${BROWSER_SERVICE_WORKER_BROKER_HANDOFF_PREFIX}${brokerWorkId}`,
            record, "persist_handoff", brokerWorkId);
          finish(record);
        });
      });
    }, brokerWorkId);
  }

  async clearBrokerState(): Promise<number> {
    this.authorizePolicy("clear_state");
    return this.transaction("clear_state", "readwrite", (transaction, finish) => {
      transaction.clear(finish);
    });
  }
}

export class CancellationToken {
  readonly kind: string;
  readonly message?: string;
  readonly consumerVersion: AbiVersion | null;

  constructor(
    kindOrOptions: string | CancellationTokenOptions,
    message?: string,
    consumerVersion: AbiVersion | null = null,
  ) {
    if (typeof kindOrOptions === "string") {
      this.kind = kindOrOptions;
      this.message = message;
      this.consumerVersion = consumerVersion;
      return;
    }
    this.kind = kindOrOptions.kind;
    this.message = kindOrOptions.message;
    this.consumerVersion = kindOrOptions.consumerVersion ?? null;
  }

  static user(message?: string, consumerVersion: AbiVersion | null = null): CancellationToken {
    return new CancellationToken("user", message, consumerVersion);
  }

  static timeout(message?: string, consumerVersion: AbiVersion | null = null): CancellationToken {
    return new CancellationToken("timeout", message, consumerVersion);
  }

  withMessage(message?: string): CancellationToken {
    return new CancellationToken(this.kind, message, this.consumerVersion);
  }

  cancel(
    task: TaskHandle | CoreTaskHandle | HandleRef,
    consumerVersion: AbiVersion | null = this.consumerVersion,
  ): BrowserOutcome<void> {
    return cancelBrowserTask(
      asCoreTaskHandle(task),
      this.kind,
      this.message,
      consumerVersion,
    );
  }

  toCancellation(phase: AbiCancellation["phase"] = "requested"): AbiCancellation {
    return {
      kind: this.kind,
      phase,
      origin_region: "browser-sdk",
      origin_task: null,
      timestamp_nanos: 0,
      message: this.message ?? null,
      truncated: false,
    };
  }
}

function createBrowserSharedWorkerCoordinatorAdmission(
  support: BrowserSharedWorkerCoordinatorSupportDiagnostics,
): BrowserSharedWorkerCoordinatorAdmissionTuple {
  return {
    origin: normalizeBrowserSharedWorkerCoordinatorString(
      support.origin ?? "",
      "shared-worker coordinator origin",
    ),
    appNamespace: normalizeBrowserSharedWorkerCoordinatorString(
      support.appNamespace ?? "",
      "shared-worker coordinator app_namespace",
    ),
    appVersionMajor:
      normalizeOptionalBrowserSharedWorkerCoordinatorVersion(support.appVersionMajor) ?? 0,
    coordinatorProtocolVersion:
      normalizeOptionalBrowserSharedWorkerCoordinatorVersion(support.coordinatorProtocolVersion) ??
      0,
    runProfile: normalizeBrowserSharedWorkerCoordinatorString(
      support.runProfile,
      "shared-worker coordinator run_profile",
    ),
  };
}

function createBrowserSharedWorkerClientRegistration(
  options: BrowserSharedWorkerCoordinatorSelectionOptions,
  executionLadder: BrowserExecutionLadderDiagnostics,
): BrowserSharedWorkerClientRegistration {
  const now = options.now ?? (() => Date.now());
  BROWSER_SHARED_WORKER_CLIENT_SEQUENCE += 1;
  const clientInstanceId =
    normalizeOptionalBrowserSharedWorkerCoordinatorString(options.clientInstanceId) ??
    `browser-shared-worker-client-${Math.max(0, Math.trunc(now()))}-${BROWSER_SHARED_WORKER_CLIENT_SEQUENCE}`;
  const clientKind =
    normalizeOptionalBrowserSharedWorkerCoordinatorString(options.clientKind) ??
    (executionLadder.hostRole === "dedicated_worker" ? "dedicated_worker" : "browser_tab");
  const clientCapabilitySummary = options.clientCapabilitySummary ?? {
    ...executionLadder.capabilities,
  };
  return {
    clientInstanceId: normalizeBrowserSharedWorkerCoordinatorString(
      clientInstanceId,
      "shared-worker coordinator client_instance_id",
    ),
    clientEpoch: normalizeOptionalBrowserSharedWorkerCoordinatorVersion(options.clientEpoch) ?? 0,
    clientKind: normalizeBrowserSharedWorkerCoordinatorString(
      clientKind,
      "shared-worker coordinator client_kind",
    ),
    clientStartedAtMs: Math.max(0, Math.trunc(options.clientStartedAtMs ?? now())),
    clientCapabilitySummary,
    clientArtifactNamespace: normalizeBrowserSharedWorkerCoordinatorString(
      options.clientArtifactNamespace,
      "shared-worker coordinator client_artifact_namespace",
    ),
  };
}

function createBrowserSharedWorkerInstance(
  support: BrowserSharedWorkerCoordinatorSupportDiagnostics,
  options: BrowserSharedWorkerCoordinatorSelectionOptions,
  globalObject: Record<string, unknown> | undefined,
): BrowserSharedWorkerLike {
  const workerName = support.workerName;
  if (options.workerFactory) {
    return options.workerFactory(support.scriptUrl ?? "", workerName);
  }
  const ctor = browserSharedWorkerConstructor(globalObject);
  if (!ctor || support.scriptUrl === null) {
    throw {
      reason: "coordinator_bootstrap_failure",
      message:
        "SharedWorker coordinator attach requires either a same-origin scriptUrl or a custom workerFactory.",
      guidance: browserSharedWorkerCoordinatorGuidance(
        "coordinator_bootstrap_failure",
        support.fallbackTarget,
      ),
    } satisfies BrowserSharedWorkerCoordinatorSelectionFailure;
  }
  return workerName === null
    ? new ctor(support.scriptUrl)
    : new ctor(support.scriptUrl, { name: workerName });
}

function isBrowserSharedWorkerCoordinatorSelectionFailure(
  error: unknown,
): error is BrowserSharedWorkerCoordinatorSelectionFailure {
  return (
    typeof error === "object" &&
    error !== null &&
    "reason" in error &&
    "message" in error &&
    "guidance" in error
  );
}

function isBrowserSharedWorkerCoordinatorHandshakeResponse(
  value: unknown,
): value is BrowserSharedWorkerCoordinatorHandshakeResponse {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Partial<BrowserSharedWorkerCoordinatorHandshakeResponse>;
  return (
    candidate.type === "asupersync.browser.shared_worker.handshake.response" &&
    candidate.protocol === BROWSER_SHARED_WORKER_COORDINATOR_PROTOCOL &&
    candidate.contractId === BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID &&
    typeof candidate.accepted === "boolean"
  );
}

function browserSharedWorkerMissingRequiredFeatures(
  required: string[],
  available: string[],
): string[] {
  const availableSet = new Set(available);
  return required.filter((feature) => !availableSet.has(feature));
}

async function awaitBrowserSharedWorkerCoordinatorHandshake(
  port: BrowserSharedWorkerPortLike,
  request: BrowserSharedWorkerCoordinatorHandshakeRequest,
  timeoutMs: number,
  fallbackTarget: BrowserSharedWorkerCoordinatorFallbackTarget,
): Promise<BrowserSharedWorkerCoordinatorHandshakeResponse> {
  return new Promise((resolve, reject) => {
    const fail = (
      reason: BrowserSharedWorkerCoordinatorSupportReason,
      message: string,
      guidance: string[],
    ) => {
      reject({
        reason,
        message,
        guidance,
      } satisfies BrowserSharedWorkerCoordinatorSelectionFailure);
    };

    const timer = setTimeout(() => {
      cleanup();
      fail(
        "coordinator_bootstrap_failure",
        `SharedWorker coordinator attach timed out after ${timeoutMs}ms.`,
        [
          "Keep the SharedWorker attach timeout bounded and deterministic.",
          `Downgrade immediately to ${fallbackTarget} when the coordinator does not answer in time.`,
        ],
      );
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
      port.removeEventListener("message", onMessage);
      port.removeEventListener("messageerror", onMessageError);
    };

    const onMessage = (event: { data?: unknown }) => {
      if (!isBrowserSharedWorkerCoordinatorHandshakeResponse(event.data)) {
        return;
      }
      cleanup();
      resolve(event.data);
    };

    const onMessageError = () => {
      cleanup();
      fail(
        "registration_schema_mismatch",
        "SharedWorker coordinator handshake payload could not be decoded cleanly.",
        [
          "Keep handshake payloads JSON-serializable and pinned to the shared-worker coordinator contract schema.",
          "Fail closed rather than treating an unreadable handshake as partial success.",
        ],
      );
    };

    port.addEventListener("message", onMessage);
    port.addEventListener("messageerror", onMessageError);
    port.start?.();

    try {
      port.postMessage(request);
    } catch (error) {
      cleanup();
      fail(
        "coordinator_bootstrap_failure",
        `SharedWorker coordinator attach failed before the handshake could start: ${errorMessage(error)}`,
        browserSharedWorkerCoordinatorGuidance("coordinator_bootstrap_failure", fallbackTarget),
      );
    }
  });
}

async function createBrowserSharedWorkerFallbackSelection(
  options: BrowserSharedWorkerCoordinatorSelectionOptions,
  support: BrowserSharedWorkerCoordinatorSupportDiagnostics,
  reason: BrowserSharedWorkerCoordinatorSupportReason | BrowserExecutionReasonCode,
  message: string,
  guidance: string[],
): Promise<BrowserSharedWorkerCoordinatorSelectionResult> {
  // The whole object, so that the fallback runtime keeps every grant and option.
  const runtimeSelection = await createBrowserRuntimeSelection(options);

  const finalGuidance = [...guidance];
  let finalMessage = message;
  if (!runtimeSelection.executionLadder.supported) {
    finalMessage = `${finalMessage} Fallback runtime selection stayed on ${runtimeSelection.executionLadder.selectedLane} because Browser Edition currently reports ${runtimeSelection.executionLadder.reasonCode}.`;
    finalGuidance.push(...runtimeSelection.executionLadder.guidance);
    if (runtimeSelection.executionLadder.reasonCode === "demote_due_to_lane_health") {
      finalGuidance.push(
        ...browserSharedWorkerCoordinatorGuidance("lane_health_demoted", support.fallbackTarget),
      );
    }
  }

  return {
    selectedMode: "fallback",
    support,
    executionLadder: runtimeSelection.executionLadder,
    reason,
    message: finalMessage,
    guidance: Array.from(new Set(finalGuidance)),
    coordinator: null,
    runtimeSelection,
    fallbackTarget: support.fallbackTarget,
    fallbackLaneId: support.fallbackLaneId,
  };
}

export class BrowserSharedWorkerCoordinatorClient {
  private readonly attachDiagnosticsSnapshot: Omit<
    BrowserSharedWorkerCoordinatorAttachDiagnostics,
    "lifecycleState"
  >;
  private readonly portHandle: BrowserSharedWorkerPortLike;
  private readonly workerHandle: BrowserSharedWorkerLike;
  private lifecycleStateValue: BrowserSharedWorkerCoordinatorLifecycleState;

  constructor(
    worker: BrowserSharedWorkerLike,
    port: BrowserSharedWorkerPortLike,
    attachDiagnostics: BrowserSharedWorkerCoordinatorAttachDiagnostics,
  ) {
    this.attachDiagnosticsSnapshot = {
      contractId: attachDiagnostics.contractId,
      requestedLane: attachDiagnostics.requestedLane,
      fallbackTarget: attachDiagnostics.fallbackTarget,
      fallbackLaneId: attachDiagnostics.fallbackLaneId,
      admission: { ...attachDiagnostics.admission },
      client: {
        ...attachDiagnostics.client,
        clientCapabilitySummary:
          attachDiagnostics.client.clientCapabilitySummary === null
            ? null
            : { ...attachDiagnostics.client.clientCapabilitySummary },
      },
      directExecutionLadder: attachDiagnostics.directExecutionLadder,
      coordinatorFeatures: [...attachDiagnostics.coordinatorFeatures],
      scriptUrl: attachDiagnostics.scriptUrl,
      workerName: attachDiagnostics.workerName,
    };
    this.lifecycleStateValue = attachDiagnostics.lifecycleState;
    this.portHandle = port;
    this.workerHandle = worker;
  }

  get lifecycleState(): BrowserSharedWorkerCoordinatorLifecycleState {
    return this.lifecycleStateValue;
  }

  diagnostics(): BrowserSharedWorkerCoordinatorAttachDiagnostics {
    return {
      ...this.attachDiagnosticsSnapshot,
      admission: { ...this.attachDiagnosticsSnapshot.admission },
      client: {
        ...this.attachDiagnosticsSnapshot.client,
        clientCapabilitySummary:
          this.attachDiagnosticsSnapshot.client.clientCapabilitySummary === null
            ? null
            : { ...this.attachDiagnosticsSnapshot.client.clientCapabilitySummary },
      },
      coordinatorFeatures: [...this.attachDiagnosticsSnapshot.coordinatorFeatures],
      lifecycleState: this.lifecycleStateValue,
    };
  }

  postMessage(message: unknown): void {
    this.portHandle.postMessage(message);
  }

  updateLifecycleState(
    lifecycleState: BrowserSharedWorkerCoordinatorLifecycleState,
  ): BrowserSharedWorkerCoordinatorAttachDiagnostics {
    this.lifecycleStateValue =
      normalizeBrowserSharedWorkerCoordinatorLifecycleState(lifecycleState);
    return this.diagnostics();
  }

  close(): void {
    if (this.lifecycleStateValue === "terminated") {
      return;
    }
    if (this.lifecycleStateValue !== "quiescent") {
      this.lifecycleStateValue = "draining";
    }
    try {
      this.portHandle.postMessage({
        type: "asupersync.browser.shared_worker.detach",
        protocol: BROWSER_SHARED_WORKER_COORDINATOR_PROTOCOL,
        contractId: BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID,
        clientInstanceId: this.attachDiagnosticsSnapshot.client.clientInstanceId,
        clientEpoch: this.attachDiagnosticsSnapshot.client.clientEpoch,
      });
    } catch {
      // Closing the client must stay best-effort because the browser may have
      // already reclaimed the coordinator or detached the port.
    }
    this.portHandle.close?.();
    void this.workerHandle;
    this.lifecycleStateValue = "terminated";
  }
}

export async function createBrowserSharedWorkerCoordinatorSelection(
  options: BrowserSharedWorkerCoordinatorSelectionOptions,
): Promise<BrowserSharedWorkerCoordinatorSelectionResult> {
  const globalObject = options.globalObject ?? defaultGlobalObject();
  const executionLadder = detectBrowserExecutionLadder({
    globalObject,
    preferredLane: options.preferredLane,
    healthPolicy: options.healthPolicy,
    healthScopeKey: options.healthScopeKey,
    now: options.now,
  });
  const support = detectBrowserSharedWorkerCoordinatorSupport({
    allowBrowserMainThreadFallback: options.allowBrowserMainThreadFallback,
    allowDedicatedWorkerFallback: options.allowDedicatedWorkerFallback,
    appNamespace: options.appNamespace,
    appVersionMajor: options.appVersionMajor,
    backend: options.backend,
    coordinatorProtocolVersion: options.coordinatorProtocolVersion,
    globalObject,
    operatorEnabled: options.operatorEnabled,
    origin: options.origin,
    runProfile: options.runProfile,
    scriptUrl: options.scriptUrl,
    workerFactory: options.workerFactory,
    workerName: options.workerName,
  });

  if (!support.supported) {
    return createBrowserSharedWorkerFallbackSelection(
      options,
      support,
      support.reason,
      support.message,
      support.guidance,
    );
  }

  const admission = createBrowserSharedWorkerCoordinatorAdmission(support);
  const client = createBrowserSharedWorkerClientRegistration(options, executionLadder);
  const requestedFeatures = {
    required: normalizeBrowserSharedWorkerCoordinatorFeatures(options.requiredCoordinatorFeatures),
    optional: normalizeBrowserSharedWorkerCoordinatorFeatures(options.optionalCoordinatorFeatures),
  } satisfies BrowserSharedWorkerCoordinatorFeatureRequest;
  const handshakeTimeoutMs = Math.max(1, Math.trunc(options.handshakeTimeoutMs ?? 2_000));

  try {
    const worker = createBrowserSharedWorkerInstance(support, options, globalObject);
    const port = worker.port;
    if (
      !port ||
      typeof port.postMessage !== "function" ||
      typeof port.addEventListener !== "function" ||
      typeof port.removeEventListener !== "function"
    ) {
      throw {
        reason: "coordinator_bootstrap_failure",
        message: "SharedWorker coordinator did not expose a usable MessagePort for attach.",
        guidance: browserSharedWorkerCoordinatorGuidance(
          "coordinator_bootstrap_failure",
          support.fallbackTarget,
        ),
      } satisfies BrowserSharedWorkerCoordinatorSelectionFailure;
    }

    const request: BrowserSharedWorkerCoordinatorHandshakeRequest = {
      type: "asupersync.browser.shared_worker.handshake.request",
      protocol: BROWSER_SHARED_WORKER_COORDINATOR_PROTOCOL,
      contractId: BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID,
      admission,
      client,
      requestedFeatures,
    };
    const response = await awaitBrowserSharedWorkerCoordinatorHandshake(
      port,
      request,
      handshakeTimeoutMs,
      support.fallbackTarget,
    );
    const responseReason = response.reason ?? "registration_schema_mismatch";
    if (!response.accepted) {
      port.close?.();
      return createBrowserSharedWorkerFallbackSelection(
        options,
        support,
        responseReason,
        response.message ?? `SharedWorker coordinator rejected attach with ${responseReason}.`,
        response.guidance ??
          browserSharedWorkerCoordinatorGuidance(responseReason, support.fallbackTarget),
      );
    }

    if (
      response.coordinatorProtocolVersion !== undefined &&
      response.coordinatorProtocolVersion !== admission.coordinatorProtocolVersion
    ) {
      port.close?.();
      return createBrowserSharedWorkerFallbackSelection(
        options,
        support,
        "coordinator_protocol_version_mismatch",
        `SharedWorker coordinator reported protocol ${response.coordinatorProtocolVersion}, expected ${admission.coordinatorProtocolVersion}.`,
        browserSharedWorkerCoordinatorGuidance(
          "coordinator_protocol_version_mismatch",
          support.fallbackTarget,
        ),
      );
    }

    const coordinatorFeatures = normalizeBrowserSharedWorkerCoordinatorFeatures(
      response.coordinatorFeatures,
    );
    const missingRequiredFeatures = browserSharedWorkerMissingRequiredFeatures(
      requestedFeatures.required,
      coordinatorFeatures,
    );
    if (missingRequiredFeatures.length > 0) {
      port.close?.();
      return createBrowserSharedWorkerFallbackSelection(
        options,
        support,
        "registration_schema_mismatch",
        `SharedWorker coordinator is missing required features: ${missingRequiredFeatures.join(", ")}.`,
        browserSharedWorkerCoordinatorGuidance(
          "registration_schema_mismatch",
          support.fallbackTarget,
        ),
      );
    }

    const lifecycleState =
      response.lifecycleState === undefined
        ? "active"
        : normalizeBrowserSharedWorkerCoordinatorLifecycleState(response.lifecycleState);
    const coordinator = new BrowserSharedWorkerCoordinatorClient(worker, port, {
      contractId: BROWSER_SHARED_WORKER_COORDINATOR_CONTRACT_ID,
      requestedLane: BROWSER_SHARED_WORKER_COORDINATOR_LANE,
      fallbackTarget: support.fallbackTarget,
      fallbackLaneId: support.fallbackLaneId,
      admission,
      client,
      directExecutionLadder: executionLadder,
      lifecycleState,
      coordinatorFeatures,
      scriptUrl: support.scriptUrl ?? "<custom-worker-factory>",
      workerName: support.workerName,
    });

    return {
      selectedMode: "shared_worker",
      support,
      executionLadder,
      reason: "supported",
      message: `@asupersync/browser attached a SharedWorker coordinator and preserved ${support.fallbackTarget} as the truthful downgrade lane.`,
      guidance: [
        "Treat the SharedWorker coordinator as an optional optimization over the current direct-runtime lane, not as a new ambient authority boundary.",
        "Downgrade immediately to the fallback lane whenever the coordinator denies attach, crashes, or is reclaimed by the browser.",
      ],
      coordinator,
      runtimeSelection: null,
      fallbackTarget: support.fallbackTarget,
      fallbackLaneId: support.fallbackLaneId,
    };
  } catch (error) {
    const failure: BrowserSharedWorkerCoordinatorSelectionFailure =
      isBrowserSharedWorkerCoordinatorSelectionFailure(error)
        ? error
        : {
            reason: "coordinator_bootstrap_failure",
            message: `SharedWorker coordinator attach failed: ${errorMessage(error)}`,
            guidance: browserSharedWorkerCoordinatorGuidance(
              "coordinator_bootstrap_failure",
              support.fallbackTarget,
            ),
          };
    return createBrowserSharedWorkerFallbackSelection(
      options,
      support,
      failure.reason,
      failure.message,
      failure.guidance,
    );
  }
}

export function createCancellationToken(
  kindOrOptions: string | CancellationTokenOptions,
  message?: string,
  consumerVersion: AbiVersion | null = null,
): CancellationToken {
  return new CancellationToken(kindOrOptions, message, consumerVersion);
}

export function createBrowserStorage(options: BrowserStorageOptions = {}): BrowserStorage {
  const storage = new BrowserStorage(options);
  assertBrowserStorageSupport(storage.diagnostics());
  return storage;
}

export function createBrowserArtifactStore(
  options: BrowserArtifactStoreOptions = {},
): BrowserArtifactStore {
  const store = new BrowserArtifactStore(options);
  assertBrowserStorageSupport(store.diagnostics());
  return store;
}

export function createBrowserServiceWorkerBrokerStore(
  options: BrowserServiceWorkerBrokerStoreOptions = {},
): BrowserServiceWorkerBrokerStore {
  const store = new BrowserServiceWorkerBrokerStore(options);
  assertBrowserServiceWorkerBrokerSupport(store.diagnostics());
  return store;
}

export async function createBrowserRuntimeSelection(
  options: BrowserRuntimeOptions = {},
): Promise<BrowserRuntimeSelectionResult> {
  const consumerVersion = options.consumerVersion ?? null;
  let executionLadder = detectBrowserExecutionLadder({
    globalObject: options.globalObject,
    preferredLane: options.preferredLane,
    healthPolicy: options.healthPolicy,
    healthScopeKey: options.healthScopeKey,
    now: options.now,
  });

  if (!executionLadder.supported) {
    return {
      executionLadder,
      runtime: null,
      outcome: null,
    };
  }

  if (options.eagerInit !== false) {
    try {
      await initWasm(options.wasmInput);
    } catch (error) {
      const health = recordBrowserLaneHealthEvent(
        executionLadder.health.laneId,
        "runtime_init_failure",
        `initWasm failed for ${executionLadder.laneId}: ${errorMessage(error)}`,
        options.healthScopeKey,
        options.healthPolicy,
        options.now,
      );
      executionLadder = detectBrowserExecutionLadder({
        globalObject: options.globalObject,
        preferredLane: options.preferredLane,
        healthPolicy: options.healthPolicy,
        healthScopeKey: options.healthScopeKey,
        now: options.now,
      });
      const outcome = OutcomeFactory.err(
        "internal_failure",
        health.status === "demoted" ? "transient" : "transient",
        `Browser Edition failed to initialize WebAssembly runtime: ${errorMessage(error)}`,
      );
      return {
        executionLadder,
        runtime: null,
        outcome: executionLadder.supported ? outcome : null,
      };
    }
  }

  let fetchAuthority = prepareBrowserFetchAuthority();
  let webSocketAuthority = prepareBrowserWebSocketAuthority();
  let webTransportAuthority = prepareBrowserWebTransportAuthority();
  let created: BrowserOutcome<CoreRuntimeHandle>;
  try {
    fetchAuthority = prepareBrowserFetchAuthority(options.fetchAuthority);
    webSocketAuthority = prepareBrowserWebSocketAuthority(options.webSocketAuthority);
    webTransportAuthority = prepareBrowserWebTransportAuthority(options.webTransportAuthority);
    created = runtimeCreate({ fetchAuthority, webSocketAuthority, webTransportAuthority }, consumerVersion);
  } catch (error) {
    created = OutcomeFactory.err("compatibility_rejected", "permanent", errorMessage(error));
  }
  const outcome = mapOutcome(
    created,
    (handle) => {
      const rootKey = browserWebTransportStateKey(handle);
      RUNTIME_NETWORK_GRANTS.set(rootKey, Object.freeze({
        fetch: Object.freeze({ rootKey, authority: fetchAuthority }),
        webSocket: Object.freeze({ rootKey, authority: webSocketAuthority }),
        webTransport: webTransportAuthority,
      }));
      const stableLaneHealth = clearBrowserLaneHealth(
        executionLadder.health.laneId,
        options.healthScopeKey,
        options.healthPolicy,
        options.now,
      );
      const stableExecutionLadder = detectBrowserExecutionLadder({
        globalObject: options.globalObject,
        preferredLane: options.preferredLane,
        healthPolicy: options.healthPolicy,
        healthScopeKey: stableLaneHealth.scopeKey,
        now: options.now,
      });
      return new BrowserRuntime(handle, consumerVersion, stableExecutionLadder, {
        globalObject: options.globalObject,
        healthPolicy: options.healthPolicy,
        healthScopeKey: stableLaneHealth.scopeKey,
        now: options.now,
      });
    },
  );

  if (outcome.outcome !== "ok") {
    const health = recordBrowserLaneHealthEvent(
      executionLadder.health.laneId,
      "runtime_init_failure",
      `runtimeCreate failed for ${executionLadder.laneId}: ${formatOutcomeFailure(outcome)}`,
      options.healthScopeKey,
      options.healthPolicy,
      options.now,
    );
    executionLadder = detectBrowserExecutionLadder({
      globalObject: options.globalObject,
      preferredLane: options.preferredLane,
      healthPolicy: options.healthPolicy,
      healthScopeKey: options.healthScopeKey,
      now: options.now,
    });
    return {
      executionLadder,
      runtime: null,
      outcome: health.status === "demoted" ? null : outcome,
    };
  }

  return {
    executionLadder: outcome.value.diagnostics.executionLadder,
    runtime: outcome.value,
    outcome,
  };
}

export async function createBrowserScopeSelection(
  options: BrowserRuntimeOptions & BrowserScopeOptions = {},
): Promise<BrowserScopeSelectionResult> {
  const runtimeSelection = await createBrowserRuntimeSelection(options);
  if (runtimeSelection.outcome !== null && runtimeSelection.outcome.outcome !== "ok") {
    return {
      executionLadder: runtimeSelection.executionLadder,
      runtime: null,
      scope: null,
      outcome: runtimeSelection.outcome as BrowserOutcome<RegionHandle>,
    };
  }

  if (runtimeSelection.runtime === null) {
    return {
      executionLadder: runtimeSelection.executionLadder,
      runtime: null,
      scope: null,
      outcome: null,
    };
  }

  const consumerVersion = options.consumerVersion ?? null;
  const entered = runtimeSelection.runtime.enterScope(options.label, consumerVersion);
  if (entered.outcome !== "ok") {
    runtimeSelection.runtime.close(consumerVersion);
    return {
      executionLadder: runtimeSelection.executionLadder,
      runtime: null,
      scope: null,
      outcome: entered,
    };
  }

  return {
    executionLadder: runtimeSelection.executionLadder,
    runtime: runtimeSelection.runtime,
    scope: entered.value,
    outcome: entered,
  };
}

export async function createBrowserRuntime(
  options: BrowserRuntimeOptions = {},
): Promise<BrowserOutcome<BrowserRuntime>> {
  const selection = await createBrowserRuntimeSelection(options);
  if (selection.outcome !== null) {
    return selection.outcome;
  }
  throw createUnsupportedRuntimeError(selection.executionLadder.runtimeSupport);
}

export async function createBrowserScope(
  options: BrowserRuntimeOptions & BrowserScopeOptions = {},
): Promise<BrowserOutcome<RegionHandle>> {
  assertBrowserRuntimeSupport();
  const runtime = await createBrowserRuntime(options);
  if (runtime.outcome !== "ok") {
    return runtime;
  }
  const consumerVersion = options.consumerVersion ?? null;
  const entered = runtime.value.enterScope(options.label, consumerVersion);
  if (entered.outcome !== "ok") {
    runtime.value.close(consumerVersion);
    return entered;
  }
  return entered;
}

export default initWasm;
