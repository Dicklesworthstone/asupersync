# Release checklist (0.4.x)

Every release is a bead. Nothing on this list is optional; each line names
the receipt that goes into the release bead before `cargo publish`.

1. **Version and notes.** `Cargo.toml` version bumped (root and the satellite
   crates that ship), `CHANGELOG.md` has a dated `[vX.Y.Z]` section and a
   Version Timeline bullet, README's crates.io snippet shows the new version.
   Receipt: the commit hash.
2. **Compatibility floor.** Public surface compared against `v0.4.3` and the
   last release, through `rch` on the release commit, with
   `ASUPERSYNC_API_BASES=0.4.3,LAST_RELEASE` and
   `ASUPERSYNC_API_PROFILES=default,wide`: `cargo test -p asupersync
   --test public_api_diff_contract -- --ignored --nocapture
   the_public_surface_only_grew` (the whole command is at the head of
   `scripts/public_api_diff.py`). It fails as long as one line is printed.
   Any removed or changed public item is a release hold unless the owner
   approved it in writing. Then `artifacts/api_surface_map_v1.json` is
   regenerated with `python3 scripts/generate_api_surface_map.py`; it lists the
   exports of the crate root only and does not replace the comparison.
   Receipt: the lines with the numbers, and for each line its reason or the
   approval, in the bead.
3. **Gates on the exact commit.** `cargo check --all-targets --all-features
   --keep-going`, `cargo clippy --all-targets --all-features -- -D warnings`,
   the same lints for the other members with `cargo clippy --workspace
   --exclude asupersync --all-targets --keep-going -- -D warnings` (from the
   root, Cargo takes only the root package otherwise), `cargo fmt --check`,
   the native parked-task cancellation lane
   (`runtime_abort_vs_cancel_semantics_audit`), and `cargo test --lib
   --features test-internals`, all run through `rch` with clean overlay on
   the release commit. Receipt: rch summary lines with worker and duration.
4. **Downstream canary.** At least one opted-in consumer built against the
   release candidate (a `default-features = false` consumer and one with
   `tls`). It is a project with its own dependencies, not our fixture in
   `tests/fixtures`, and it is checked without `--all-targets`: another crate
   or a dev-dependency can switch on `asupersync/test-internals` for the whole
   build, and that hid the break of v0.5.0.
   Receipt: the consumer, commit, and `cargo check` result.
5. **Package.** Before the dry run, on the release commit:
   `python3 scripts/check_crate_package.py` is green (every module file is in
   its package, every package holds the project's `LICENSE`, and none is above
   the crates.io limit), and
   `e2e_build_06_*` of `tests/build_matrix_e2e.rs` has built the unpacked
   packages through `rch`. In the checkout that publishes,
   `cargo package --list` shows no file that must not ship; a remote worker
   does not have the files that Git ignores. Then `cargo publish --dry-run` is
   green; it builds the default features only and does not check the size.
   Receipt: package size.
6. **Publish, then tag the published sha.** After `cargo publish`, download
   the tarball, read `.cargo_vcs_info.json`, and tag exactly that sha
   (`git tag -a vX.Y.Z <sha>`; push the tag; sync `master`). Receipt: tag
   name and sha in the bead.
7. **Close the bead** with links to every receipt above.

History: v0.4.4 through v0.4.10 shipped without release beads; v0.4.10 was
tagged after the fact on 2026-09-02 at `997e8d116`, the sha recorded in the
published tarball.
