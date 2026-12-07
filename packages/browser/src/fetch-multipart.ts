/** Bounded multipart/form-data bodies for the existing scope-owned fetch path. */
import type { Outcome } from "@asupersync/browser-core";
import { BROWSER_FETCH_LIMITS } from "./fetch.js";

export const MULTIPART_UPLOAD_LIMITS = Object.freeze({
  maxParts: 128, maxConfiguredParts: 1024,
  maxBufferedBytes: 1_048_576, maxConfiguredBufferedBytes: 16_777_216,
  maxHeaderBytes: 65_536, chunkBytes: 65_536,
});

export interface MultipartUploadPart {
  name: string;
  /** Text is UTF-8 encoded; buffers are snapshotted; native Blob/File data stays lazy. */
  value: string | ArrayBuffer | ArrayBufferView | Blob;
  /** Explicit wire filename. Omission sends a field without a filename. */
  filename?: string;
  /** Explicit part media type. Omission leaves the receiver's default in effect. */
  contentType?: string;
}

export interface MultipartUploadOptions {
  /** Caller-chosen, unique boundary: 1..70 ASCII letters, digits, hyphens or underscores. */
  boundary: string;
  /** Complete encoded body, including delimiters and metadata. Default 16 MiB. */
  maxBytes?: number;
  /** Number of fields/files, including repeated names. Default 128; maximum 1024. */
  maxParts?: number;
  /** Aggregate copied text/buffer data. Default 1 MiB; maximum 16 MiB. */
  maxBufferedBytes?: number;
  /** Aggregate encoded part headers and delimiters. Default/maximum 64 KiB. */
  maxHeaderBytes?: number;
  /** Maximum emitted chunk and native Blob read. Default 64 KiB; maximum 1 MiB. */
  chunkBytes?: number;
}

export interface MultipartUpload {
  /** Single-use body; passing it to scope.fetch transfers reads and cleanup to that fetch. */
  readonly body: ReadableStream<Uint8Array>;
  /** Set this as an explicitly authorized request Content-Type header. */
  readonly contentType: string;
  /** Exact encoded length. Set fetch.maxUploadBytes to this or a larger finite bound. */
  readonly byteLength: number;
}

type Failure = Extract<Outcome<never>, { outcome: "err" }>;
const FAILURES = new WeakSet<object>();
const STREAM = typeof ReadableStream === "undefined" ? undefined : ReadableStream;
const ENCODER = typeof TextEncoder === "undefined" ? undefined : TextEncoder;
const ENCODE = ENCODER?.prototype.encode;
const BLOB = typeof Blob === "undefined" ? undefined : Blob;
const BLOB_SIZE = BLOB && Object.getOwnPropertyDescriptor(BLOB.prototype, "size")?.get;
const BLOB_SLICE = BLOB?.prototype.slice;
const BLOB_READ = BLOB?.prototype.arrayBuffer;
const BUFFER_LENGTH = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")!.get!;
const TYPED = Object.getPrototypeOf(Uint8Array.prototype) as object;
const VIEW_BUFFER = Object.getOwnPropertyDescriptor(TYPED, "buffer")!.get!;
const VIEW_OFFSET = Object.getOwnPropertyDescriptor(TYPED, "byteOffset")!.get!;
const VIEW_LENGTH = Object.getOwnPropertyDescriptor(TYPED, "byteLength")!.get!;
const VIEW_VALUES = (TYPED as { values: () => unknown }).values;
const DATA_BUFFER = Object.getOwnPropertyDescriptor(DataView.prototype, "buffer")!.get!;
const DATA_OFFSET = Object.getOwnPropertyDescriptor(DataView.prototype, "byteOffset")!.get!;
const DATA_LENGTH = Object.getOwnPropertyDescriptor(DataView.prototype, "byteLength")!.get!;
const IS_VIEW = ArrayBuffer.isView;

function failure(message: string): Failure {
  const value: Failure = Object.freeze({ outcome: "err", failure: Object.freeze({
    code: "compatibility_rejected", recoverability: "permanent", message,
  }) });
  FAILURES.add(value);
  return value;
}

function limit(value: number, maximum: number, name: string, minimum = 0): number {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw failure(`multipart ${name} is outside its finite bounds`);
  }
  return value;
}

function bytesOf(value: unknown): Uint8Array {
  if (!IS_VIEW(value)) {
    const length = Reflect.apply(BUFFER_LENGTH, value, []) as number;
    return new Uint8Array(value as ArrayBuffer, 0, length);
  }
  let buffer: ArrayBuffer, offset: number, length: number;
  try {
    buffer = Reflect.apply(DATA_BUFFER, value, []) as ArrayBuffer;
    offset = Reflect.apply(DATA_OFFSET, value, []) as number;
    length = Reflect.apply(DATA_LENGTH, value, []) as number;
  } catch {
    // Intrinsic iteration rejects detached and out-of-bounds typed-array views.
    Reflect.apply(VIEW_VALUES, value, []);
    buffer = Reflect.apply(VIEW_BUFFER, value, []) as ArrayBuffer;
    offset = Reflect.apply(VIEW_OFFSET, value, []) as number;
    length = Reflect.apply(VIEW_LENGTH, value, []) as number;
  }
  Reflect.apply(BUFFER_LENGTH, buffer, []); // Shared backing stores are not snapshots.
  return new Uint8Array(buffer, offset, length);
}

/** Count TextEncoder's UTF-8 bytes before allocating a bounded text snapshot. */
function textByteLength(value: string, maximum: number): number {
  if (value.length > maximum) throw failure("multipart buffered bytes exceed their configured limit");
  let bytes = 0;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff
        && value.charCodeAt(index + 1) >= 0xdc00 && value.charCodeAt(index + 1) <= 0xdfff) {
      bytes += 4;
      index += 1;
    } else bytes += 3; // TextEncoder replaces any unpaired surrogate with U+FFFD.
    if (bytes > maximum) throw failure("multipart buffered bytes exceed their configured limit");
  }
  return bytes;
}

function quoted(value: string, maximum: number, name: string): string {
  if (typeof value !== "string" || value.length > maximum || /[\x00-\x1f\x7f]/.test(value)) {
    throw failure(`multipart ${name} is invalid or exceeds the metadata limit`);
  }
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(++index);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw failure(`multipart ${name} contains an unpaired surrogate`);
    } else if (code >= 0xdc00 && code <= 0xdfff) throw failure(`multipart ${name} contains an unpaired surrogate`);
  }
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/** Linear streaming match; initial CRLF is the part-header/body line boundary. */
function collisionGuard(needle: Uint8Array): (chunk: Uint8Array) => void {
  const fallback = new Uint8Array(needle.length);
  for (let index = 1, matched = 0; index < needle.length; index += 1) {
    while (matched && needle[index] !== needle[matched]) matched = fallback[matched - 1];
    if (needle[index] === needle[matched]) matched += 1;
    fallback[index] = matched;
  }
  let matched = 2;
  return chunk => {
    for (const byte of chunk) {
      while (matched && byte !== needle[matched]) matched = fallback[matched - 1];
      if (byte === needle[matched]) matched += 1;
      if (matched === needle.length) throw failure("multipart boundary appears in a part's data");
    }
  };
}

/**
 * Prepare a demand-driven RFC 7578 body without reading files or starting tasks.
 *
 * Preserve part order and repeated names. Metadata and buffered values are
 * copied before returning; native Blob/File values are read one bounded slice
 * at a time, only under consumer demand. No random, file-system or network
 * authority is acquired: callers supply the boundary and every Blob/File.
 * Native File names/types are never inserted implicitly.
 *
 * Send the body through scope.fetch with its contentType header and an adequate
 * maxUploadBytes. That existing fetch owns cancellation, deadlines and cleanup.
 * Before transfer, callers can cancel body directly. Cancellation joins any
 * in-flight native Blob read and never starts the next slice. JavaScript cannot
 * force a non-settling native read to drain. Returned chunks own their bytes.
 *
 * Delimiter prefixes in payloads are refused, even across Blob slice boundaries.
 * Choose a fresh, sufficiently unique boundary for each request; collision
 * refusal after transmission starts cannot undo bytes already sent to a peer.
 * This is a single-use request body; retrying requires a newly prepared body.
 */
export function multipartUpload(
  suppliedParts: readonly MultipartUploadPart[],
  options: MultipartUploadOptions,
): Outcome<MultipartUpload> {
  try {
    if (!STREAM || !ENCODER || !ENCODE) throw failure("multipart uploads require native Streams and TextEncoder");
    const { boundary, maxBytes = BROWSER_FETCH_LIMITS.maxUploadBytes,
      maxParts = MULTIPART_UPLOAD_LIMITS.maxParts,
      maxBufferedBytes = MULTIPART_UPLOAD_LIMITS.maxBufferedBytes,
      maxHeaderBytes = MULTIPART_UPLOAD_LIMITS.maxHeaderBytes,
      chunkBytes = MULTIPART_UPLOAD_LIMITS.chunkBytes } = options;
    if (typeof boundary !== "string" || !/^[A-Za-z0-9_-]{1,70}$/.test(boundary)) throw failure("invalid multipart boundary");
    limit(maxBytes, Number.MAX_SAFE_INTEGER, "maxBytes");
    limit(maxParts, MULTIPART_UPLOAD_LIMITS.maxConfiguredParts, "maxParts");
    limit(maxBufferedBytes, MULTIPART_UPLOAD_LIMITS.maxConfiguredBufferedBytes, "maxBufferedBytes");
    limit(maxHeaderBytes, MULTIPART_UPLOAD_LIMITS.maxHeaderBytes, "maxHeaderBytes");
    limit(chunkBytes, BROWSER_FETCH_LIMITS.maxChunkBytes, "chunkBytes", 1);
    if (!Array.isArray(suppliedParts)) throw failure("multipart parts must be an array");
    const count = limit(suppliedParts.length, maxParts, "part count"), encoder = new ENCODER();
    const encode = (value: string): Uint8Array => Reflect.apply(ENCODE, encoder, [value]) as Uint8Array;
    const needle = encode(`\r\n--${boundary}`), separator = encode("\r\n"), ending = encode(`--${boundary}--\r\n`);
    const parts: { header: Uint8Array; bytes?: Uint8Array; blob?: Blob; size: number }[] = [];
    let byteLength = ending.length, headerBytes = ending.length, bufferedBytes = 0;
    const charge = (total: number, amount: number, maximum: number, name: string) => {
      if (amount > maximum - total) throw failure(`multipart ${name} exceeds its configured limit`);
      return total + amount;
    };
    charge(0, byteLength, maxBytes, "body bytes");
    charge(0, headerBytes, maxHeaderBytes, "header bytes");
    for (let index = 0; index < count; index += 1) {
      const { name, value, filename, contentType } = suppliedParts[index];
      let header = `--${boundary}\r\nContent-Disposition: form-data; name="${quoted(name, maxHeaderBytes, "name")}"`;
      if (filename !== undefined) header += `; filename="${quoted(filename, maxHeaderBytes, "filename")}"`;
      if (contentType !== undefined) {
        if (typeof contentType !== "string" || !contentType.length || contentType.length > maxHeaderBytes
            || /[^\x20-\x7e]/.test(contentType) || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+\/[!#$%&'*+.^_`|~0-9A-Za-z-]+(?:;[^\r\n]*)?$/.test(contentType)) {
          throw failure("invalid multipart part contentType");
        }
        header += `\r\nContent-Type: ${contentType}`;
      }
      const encodedHeader = encode(`${header}\r\n\r\n`);
      headerBytes = charge(headerBytes, encodedHeader.length + separator.length, maxHeaderBytes, "header bytes");
      let blobSize: number | undefined;
      if (BLOB_SIZE) {
        try { blobSize = Reflect.apply(BLOB_SIZE, value, []) as number; } catch { /* Buffered value. */ }
      }
      let bytes: Uint8Array | undefined, blob: Blob | undefined, size: number;
      if (blobSize !== undefined) {
        if (!BLOB_SLICE || !BLOB_READ) throw failure("multipart Blob/File data requires native slice and arrayBuffer");
        size = limit(blobSize, Number.MAX_SAFE_INTEGER, "Blob size");
        blob = value as Blob;
      } else {
        if (typeof value === "string") {
          textByteLength(value, maxBufferedBytes - bufferedBytes);
          bytes = encode(value);
        } else {
          const view = bytesOf(value);
          charge(bufferedBytes, view.byteLength, maxBufferedBytes, "buffered bytes");
          bytes = view.slice();
        }
        size = bytes.length;
        bufferedBytes = charge(bufferedBytes, size, maxBufferedBytes, "buffered bytes");
        collisionGuard(needle)(bytes);
      }
      byteLength = charge(byteLength, encodedHeader.length + separator.length, maxBytes, "body bytes");
      byteLength = charge(byteLength, size, maxBytes, "body bytes");
      parts.push({ header: encodedHeader, bytes, blob, size });
    }

    let index = 0, phase = 0, offset = 0, stopped = false;
    let scan = collisionGuard(needle), pending: Promise<void> | undefined;
    const body = new STREAM<Uint8Array>({
      async pull(controller) {
        if (stopped) return;
        let complete!: () => void;
        pending = new Promise<void>(resolve => { complete = resolve; });
        try {
          for (;;) {
            const part = parts[index];
            const size = part ? phase === 0 ? part.header.length : phase === 1 ? part.size : separator.length : ending.length;
            if (offset === size) {
              offset = 0;
              if (!part) { stopped = true; parts.length = 0; controller.close(); return; }
              if (++phase === 3) { phase = 0; index += 1; }
              if (phase === 1) scan = collisionGuard(needle);
              continue;
            }
            const end = Math.min(size, offset + chunkBytes);
            let chunk: Uint8Array;
            if (part && phase === 1 && part.blob) {
              const sliced = Reflect.apply(BLOB_SLICE!, part.blob, [offset, end]);
              if (stopped) return;
              const buffer = await Reflect.apply(BLOB_READ!, sliced, []) as ArrayBuffer;
              if (stopped) return;
              if (Reflect.apply(BUFFER_LENGTH, buffer, []) !== end - offset) throw failure("multipart Blob/File read returned an inconsistent slice");
              chunk = new Uint8Array(buffer);
            } else {
              const bytes = !part ? ending : phase === 0 ? part.header : phase === 1 ? part.bytes! : separator;
              chunk = bytes.slice(offset, end);
            }
            if (part && phase === 1) scan(chunk);
            offset = end;
            controller.enqueue(chunk);
            return;
          }
        } catch (error) {
          if (!stopped) {
            stopped = true;
            parts.length = 0;
            const known = error && typeof error === "object" && FAILURES.has(error) ? error as Failure : undefined;
            controller.error(new Error(known?.failure.message ?? "multipart Blob/File read failed"));
          }
        } finally { pending = undefined; complete(); }
      },
      cancel() {
        stopped = true;
        parts.length = 0;
        return pending ?? Promise.resolve();
      },
    }, { highWaterMark: 0 });
    return Object.freeze({ outcome: "ok", value: Object.freeze({
      body, contentType: `multipart/form-data; boundary=${boundary}`, byteLength,
    }) });
  } catch (error) {
    return error && typeof error === "object" && FAILURES.has(error) ? error as Failure
      : failure("invalid multipart upload options or part data");
  }
}
