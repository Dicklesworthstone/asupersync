# Atomic conditional browser storage

`BrowserStorage.compareExchange(namespace, exchanges, options?)` lets an application
update related offline records only if their stored bytes still match its expected
state. The whole batch runs in one native IndexedDB readwrite transaction. This is
useful for revision checks, durable work claims, and publishing a record together
with the pointer that names it.

This adds a public consistency primitive to the storage capability described in
`docs/plans/plan_to_build_asupersync_in_wasm_for_use_in_browsers.md` and bead
`asupersync-umelq.7.4`. Existing `get`, `set`, `delete`, and namespace operations keep
their existing API and behavior.

## Use a batch

```ts
import { BrowserStorage } from "@asupersync/browser";

const storage = new BrowserStorage({
  backend: "indexeddb",
  policy: {
    authority: {
      allowedBackends: ["indexeddb"],
      allowedNamespaces: ["offline:documents"],
      allowedOperations: ["get", "set", "delete"],
    },
  },
});

const encode = (text: string) => new TextEncoder().encode(text);
const result = await storage.compareExchange("offline:documents", [
  { key: "current", expected: encode("revision-1"), replacement: encode("revision-2") },
  { key: "revision-2", expected: null, replacement: encode("updated document") },
]);

if (result.exchanged) {
  // Both replacements have committed.
} else {
  // No replacement was applied. previous[0] and previous[1] contain the
  // observations from the same transaction, in the supplied input order.
}
```

A one-element array performs a single-key compare-and-exchange. To delete a key,
set its `replacement` to `null`. An `expected` value of `null` requires the key to
be absent. An empty byte array requires a present value with zero bytes; it is
different from absence. Comparisons use exact visible bytes, including the offset
and length of a supplied typed-array or DataView subview.
Record presence is checked explicitly: a raw null or undefined value written by
another IndexedDB user is malformed stored data, and cannot satisfy `expected: null`.

All predicates are read before any replacement is queued. If any predicate
mismatches, the result has `exchanged: false` and no replacement is applied. A
successful result is delivered only after the native transaction completes.
Native transaction failures, policy failures, and admitted cancellation abort the
whole batch. Independent SDK instances that address the same IndexedDB database
and object store participate in the database's transaction serialization.

The input array, keys, expectations, and replacements are snapshotted before
opening the database. Reusing or transferring an input buffer while the operation
waits cannot alter the admitted exchange. Namespace and key names use the same
trimmed, well-formed UTF-16 normalization as policy storage. Duplicate normalized
keys, empty batches, malformed byte values, and invalid limits are rejected before
host storage work begins.

The result object and its `previous` array are frozen. Each non-null observation is
an owned `Uint8Array`: callers may mutate those bytes without changing stored
data. The byte contents themselves are mutable.

## Bounds and authority

| Option | Default | Accepted range |
| --- | ---: | ---: |
| `maxExchanges` | 64 | 1–1024 |
| `maxValueBytes` | 1 MiB | 0–16 MiB |
| `maxTotalBytes` | 8 MiB | 1–64 MiB |

Each limit must be a finite safe integer. `maxExchanges` bounds the number of
entries. `maxValueBytes` bounds each expected, replacement, and observed value.
`maxTotalBytes` charges the UTF-8 namespace and key once per exchange, all supplied
expected/replacement byte snapshots, and all returned observations. An operation
may therefore pass input validation and exceed its remaining budget while reading
stored values; it then rejects without applying replacements.

These limits bound SDK copying and retained values. IndexedDB itself delivers a
structured clone before JavaScript can inspect a stored value's length; the SDK
cannot prevent that host allocation. Namespace quota verification also reads
existing namespace entries under the handle's retained storage policy limits.

When a storage policy is supplied, every entry requires `get` plus `set` for a
byte replacement or `delete` for a null replacement. All required grants and key
limits are checked before opening the database. An exchange does not require a
`list_keys` grant for the internal quota accounting. The existing namespace entry
and byte quotas apply to the transaction's resulting state; exceeding them aborts
all staged changes. Deletion-only exchanges retain the existing recovery path for
namespaces whose older data exceeds their current quota.

`localStorage` returns an explicit `unsupported_backend` failure, including when
Web Locks are present. This API provides native IndexedDB transaction semantics;
it does not emulate multi-key atomicity with cooperating localStorage writers.

## Cancellation and errors

Pass a native `AbortSignal` through `options.signal`:

```ts
const controller = new AbortController();
const pending = storage.compareExchange("offline:documents", [
  { key: "lease", expected: null, replacement: encode("worker-7") },
], { signal: controller.signal });

// controller.abort() requests cancellation until the database commit wins.
const outcome = await pending;
```

A signal that is already aborted prevents host access. Once a transaction has
been admitted, cancellation requests its abort and waits for the native abort or
completion event. Successful individual requests do not settle the operation. If
the database has committed before cancellation can abort it, the committed result
is returned. This avoids reporting a rollback after changes were published.

IndexedDB open requests cannot be cancelled. If cancellation arrives while an
open or version upgrade is blocked, the promise remains pending until that open
reaches a terminal outcome. A late connection is closed without admitting the
cancelled exchange. `onIndexedDbBlocked` on the storage handle still reports
blocked-upgrade progress; other open connections must release the upgrade block.

`BrowserStorageExchangeError` has code
`ASUPERSYNC_BROWSER_STORAGE_EXCHANGE_FAILED` and one of these reasons:

| Reason | Meaning |
| --- | --- |
| `unsupported_backend` | The handle uses a backend other than IndexedDB. |
| `value_too_large` | An input or observed value exceeds the exchange limit. |
| `bytes_exceeded` | Names, inputs, or observations exceed the total exchange budget. |
| `cancelled` | Cancellation won before commit; the error's name is `AbortError`. |
| `transaction_failed` | A host or decoding failure prevented completion; `cause` retains the underlying error. |

Policy denials retain `BrowserStoragePolicyError` and its existing reason codes.
Invalid batch structure, byte representation, or options produce `TypeError`.
An ordinary predicate mismatch is a returned result, not an exception.

## Executable coverage

`scripts/test_browser_artifact_transactions.mjs` runs the actual SDK source under
Node 24 with the independently pinned `fake-indexeddb` 6.2.5 implementation. The
exchange scenarios cover independent SDK realm contention, atomic mixed writes,
mismatches, bounded inputs and observations, retained authority, quota rollback,
buffer ownership, blocked opens, cancellation during requests, and the commit
versus cancellation boundary. This harness does not claim browser-engine,
packaged-WASM, or Rust dispatcher execution. Its header documents the pinned
test-only source checkout and invocation; no production dependency is added.
