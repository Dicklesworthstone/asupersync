# FrankenOS UCR-19: Canonical `asupersync` Runtime and RaptorQ Source Selection

**Contract:** FrankenOS Plan §3.6 / §33.1 (`UCR-19`) · **Upstream Bead:** `asupersync-fos-ucr-19-6z0` · **Downstream Tracking:** `frankenos/fos-8wup8` (GOV.03 G0/G3)  
**Machine-Readable Manifest:** [`artifacts/ucr19_runtime_raptorq_selection_v1.json`](../artifacts/ucr19_runtime_raptorq_selection_v1.json)

---

## 1. Selected Runtime Line & Built-In RaptorQ Codec

Every FrankenOS image MUST resolve **exactly one** canonical `asupersync` runtime package and **zero** external `raptorq` codec packages.

| Field | Canonical Selection |
|---|---|
| Package name | `asupersync` |
| Version line | `0.7.0` |
| Registry source | `registry+https://github.com/rust-lang/crates.io-index` |
| Published crates.io tarball SHA-256 | `dd9be531765145b804069bc42322f736ef5b03e73717f0ff139110126eca7bf2` |
| Published Git tag / commit | `v0.7.0` (`d6364ac476b51b5dea9abeb10d7897d96ac8fba3`) |
| Canonical Git repository | `https://github.com/Dicklesworthstone/asupersync` |
| Default native feature set | `["proc-macros", "nightly-outcome-try", "runtime-core", "native-runtime", "process", "service-protocols"]` |
| Built-in RaptorQ codec | `asupersync::raptorq` (RFC 6330 systematic encoder, deterministic inactivation decoder, GF(256)/linalg kernels, sender/receiver pipeline, verifiable `DecodeProof`) |
| Disallowed external codec crates | `raptorq` (any version, source, or Cargo rename alias) |
| Disallowed production features | `test-internals`, `legacy-internal-test-harnesses` |

### Native Feature Closure Notes

- `default` enables `service-protocols`, which implies `full-runtime` (`full-crypto`, `full-serialization`, `full-platform`, `full-governance`, `full-concurrency`).
- Core RFC 6330 RaptorQ modules (`asupersync::raptorq::{rfc6330, systematic, decoder, gf256, linalg}`) compile unconditionally—even under `default-features = false, features = ["slim-runtime-profile"]`.
- Pipeline and proof modules (`asupersync::raptorq::{builder, pipeline, proof, decision_contract, offline_tuner, regression}`) require `full-runtime` (enabled by `default` and `service-protocols`).
- Consumers selecting `default-features = false` MUST NOT rely on Cargo feature unification to silently pull `test-internals` into production targets.

---

## 2. Identifying the Same Runtime and Codec Behind Aliases or Transitive Imports

Two crates sharing a name (`asupersync`) or even a semantic version (`0.7.0`) still produce incompatible `Cx`/runtime types or divergent RFC 6330 wire/codec behavior if their package sources or revisions differ. Likewise, Cargo dependency renaming (`my_rt = { package = "asupersync", ... }` or `raptorq_v1 = { package = "raptorq", ... }`) hides duplicate crates from naive text or crate-identifier checks.

Consumers and admission gates MUST identify every resolved package by its **canonical Cargo package identity tuple**, never by local `Cargo.toml` alias keys or Rust `use` paths:

1. **Package identity tuple:** `(package.name, package.version, package.source, lockfile.checksum)` from `cargo metadata --format-version 1 --locked` cross-checked against `Cargo.lock`.
   - For registry packages, `package.source` is `registry+https://github.com/rust-lang/crates.io-index` and `Cargo.lock` pins the exact `checksum`.
   - For Git packages, `package.source` carries the exact resolved commit (`git+<url>#<40-hex-commit>`).
   - For path packages, `package.id` carries the canonical local path (`path+file://<abs-path>#<name>@<version>`), which is distinct from registry or Git sources.
2. **Renamed-duplicate detection:** Inspect `resolve.nodes[].deps[]` where `dep.pkg` points to the resolved `PackageId` and `dep.name` records the local `extern crate` alias (e.g., `alt_runtime`, `raptorq_v1`). Group by canonical `packages[].name`, NOT `dep.name`.
3. **Transitive path & unified feature attribution:** Traverse `resolve.nodes[]` from the workspace root(s) via BFS/DFS to emit:
   - the full dependency path (`root -> intermediate -> offending_pkg`),
   - any rename alias on the incoming edge,
   - the exact unified `resolve.nodes[].features` enabled on the target node.

### Admission Invariants

- **Single runtime line:** The resolved graph MUST contain **at most one** `packages[]` entry with `package.name == "asupersync"`. Any second `asupersync` package—whether a different version, a renamed duplicate, or the same version from a different source/revision/checksum—MUST fail closed.
- **Single RaptorQ codec source:** The resolved graph MUST contain **zero** `packages[]` entries with `package.name == "raptorq"` (under any alias or transitive dependency). All RaptorQ usage MUST come from `asupersync::raptorq` inside the single admitted `asupersync` package.

---

## 3. Governance Boundary: G0 Inventory vs. G3 Image Admission

- **G0 Suite Inventory (`fos-wapqj` / `fos-8wup8`):** Records every downstream repository's current runtime version, feature profile, and external RaptorQ references so outstanding migration gaps remain visible and auditable across the FrankenOS suite without blocking upstream publication.
- **G3 Image Admission:** Runs independently on the resolved Cargo metadata and `Cargo.lock` of every candidate FrankenOS image and **fails closed** if an image resolves a second `asupersync` runtime line or any external/second RaptorQ codec source.

---

## 4. Migration Guidance for External `raptorq` Consumers

### API Mapping (`raptorq` crate -> `asupersync::raptorq`)

| External `raptorq` Crate | Canonical `asupersync::raptorq` Replacement |
|---|---|
| `raptorq::ObjectTransmissionInformation` | `asupersync::raptorq::systematic::SystematicParams::for_source_block(k, symbol_size)` + `asupersync::types::ObjectId` |
| `raptorq::Encoder::new` / `Encoder::with_defaults` | `asupersync::raptorq::systematic::SystematicEncoder::new(&source_symbols, symbol_size, seed)` |
| `encoder.get_encoded_packets(repair_count)` | Source ESIs `0..k` (`&source[esi]`) + repair ESIs `k..` (`encoder.repair_symbol(esi)`) |
| `raptorq::Decoder::new(oti)` + `decode(packet)` | `asupersync::raptorq::decoder::InactivationDecoder::new(k, symbol_size, seed)` + `decoder.constraint_symbols()` + `ReceivedSymbol::source(...)` / `ReceivedSymbol::repair(...)` with the equation from `decoder.repair_equation(esi)` -> `decoder.decode(&received)` or `decoder.decode_with_proof(&received, object_id, sbn)` |
| `raptorq::extended_source_block_symbols(k)` | `SystematicParams::for_source_block(k, symbol_size).k_prime` |
| Higher-level authenticated stream/pipeline | `asupersync::raptorq::{RaptorQSenderBuilder, RaptorQReceiverBuilder, RaptorQSender, RaptorQReceiver}` |

A source block that loses one symbol, with every call of the first five rows:

```rust
use asupersync::raptorq::decoder::{InactivationDecoder, ReceivedSymbol};
use asupersync::raptorq::systematic::{SystematicEncoder, SystematicParams};
use asupersync::types::ObjectId;

fn main() {
    let (k, symbol_size, seed) = (8, 64, 42);
    assert!(SystematicParams::for_source_block(k, symbol_size).k_prime >= k);
    let source: Vec<Vec<u8>> = (0..8).map(|byte| vec![byte; symbol_size]).collect();
    let encoder = SystematicEncoder::new(&source, symbol_size, seed).expect("a solvable block");

    // Source symbol 0 is lost, and eight repair symbols arrive.
    let decoder = InactivationDecoder::new(k, symbol_size, seed);
    let mut received = decoder.constraint_symbols();
    for (esi, data) in (0..).zip(&source).skip(1) {
        received.push(ReceivedSymbol::source(esi, data.clone()));
    }
    for esi in 8..16 {
        let (columns, coefficients) = decoder.repair_equation(esi).expect("a small ESI");
        let data = encoder.repair_symbol(esi);
        received.push(ReceivedSymbol::repair(esi, columns, coefficients, data));
    }

    let decoded = decoder.decode(&received).expect("enough symbols");
    assert_eq!(decoded.source, source);
    let object_id = ObjectId::new(0, 1);
    let proven = decoder.decode_with_proof(&received, object_id, 0);
    assert_eq!(proven.expect("enough symbols").result.source, source);
}
```

### Consumer-Specific Guidance

#### `frankensearch`
- `frankensearch-durability` already uses `asupersync::raptorq::decoder::{DecodeError, InactivationDecoder, ReceivedSymbol}` and `asupersync::raptorq::gf256::gf256_addmul_slice` on the production path, but the workspace manifest still pins `asupersync = "0.6.2"` and retains an external `raptorq` crate reference/dev dependency plus `[profile.dev.package.raptorq]`.
- **Migration steps:**
  1. Bump the workspace `asupersync` dependency from `0.6.2` to the canonical `0.7.0` selection (`dd9be531765145b804069bc42322f736ef5b03e73717f0ff139110126eca7bf2` on crates.io, or the image-pinned `0.7.0` revision).
  2. Remove external `raptorq` dependencies and `[profile.*.package.raptorq]` blocks from all manifests resolved into FrankenOS images (if historical cross-implementation differential checks against `raptorq` are retained, isolate them in an excluded out-of-workspace conformance crate, never in workspace dev-dependencies unified into image builds).
  3. Keep `asupersync`'s `test-internals` feature out of default/production feature sets.

#### `frankenredis`
- `frankenredis` (`fr-fec`) currently depends on both `raptorq = "2.0.0"` and a renamed duplicate `raptorq_v1 = { package = "raptorq", version = "=1.8.1" }`.
- **Migration steps:**
  1. Remove both `raptorq` and `raptorq_v1` from `[workspace.dependencies]` and `crates/fr-fec/Cargo.toml`.
  2. Replace `raptorq::Encoder`, `raptorq::Decoder`, `raptorq::ObjectTransmissionInformation`, and `raptorq::EncodingPacket` in `fr-fec` with `asupersync::raptorq::systematic::SystematicEncoder`, `asupersync::raptorq::decoder::{InactivationDecoder, ReceivedSymbol}`, and `asupersync::raptorq::proof::DecodeProof`.
  3. Re-run `fr-fec` encode/decode/drill round-trip tests against `asupersync::raptorq` and confirm via `cargo metadata --locked` that zero `raptorq` packages and exactly one `asupersync 0.7.0` package remain.

---

## 5. Reproducible Example & Verification

A standalone, out-of-workspace consumer package is published at [`tests/fixtures/ucr19-runtime-raptorq-consumer/`](../tests/fixtures/ucr19-runtime-raptorq-consumer/) with a reviewed `Cargo.lock`.

```bash
# 1. Run the UCR-19 graph-admission & negative-control test suite (clean + 5 mutations + public API round-trip):
cargo test -p asupersync --locked --test ucr19_runtime_raptorq_source_selection -- --nocapture

# 2. Run the standalone reproducible consumer binary through the public API:
cargo run --locked --manifest-path tests/fixtures/ucr19-runtime-raptorq-consumer/Cargo.toml

# 3. Run the end-to-end verification script (emits revision, target, features, fixture digest, pass/fail/unrun counts):
bash scripts/verify_ucr19_source_selection.sh
```
