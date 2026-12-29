# RFC-003: Read-Only Base Compilation Cache Seeding for Pool B Kata Sandboxes

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted (`Phase 1` and `Phase 2` implemented)
- **Tracking:** [#246](https://github.com/fike/sumex/issues/246), [#273](https://github.com/fike/sumex/issues/273) (builds on [#245](https://github.com/fike/sumex/issues/245))
- **Scope:** `sumex-runner`, `sumex-worker`, `sumex-server`, `proto/sumex/v1/worker_plane.proto`, Helm chart, OPA/Rego policies

> [!NOTE]
> **Optional / Architecture RFC (Operators & Maintainers):** This design document captures the threat model and trade-offs for Pool B read-only `CARGO_TARGET_DIR` seeding. For day-to-day setup and Helm values, start with [Pool B Offline Dependency Caches](./how-to/kata-offline-cache.md) and [Docker Compose, Multi-Tier Kubernetes & Helm](./how-to/distributed-kubernetes.md).

## 1. Problem Statement & Threat Model

Run-scoped Pool B `SandboxClaim` leases (#245) eliminate repeated cold dependency rebuilds across steps 2..N of a single `risk_level: HIGH` PR run. However, **step 1** inside a fresh ephemeral Kata microVM still starts with an empty disposable `CARGO_TARGET_DIR` (`emptyDir: {}`) and must compile the entire workspace dependency graph from scratch under constrained microVM quotas (for example, `4 vCPU` / `4 GiB` in `fike/ibitus-os` PR `#104`: `59.5s` for `check` and `153.0s` for `test-unit` vs. `20.7s` and `27.8s` on warm Pool A workers).

Sharing a **read-write** `CARGO_TARGET_DIR` between Pool A and Pool B violates Sumex's Zero-Trust boundary:

- A malicious or compromised `HIGH`-risk PR executing inside Pool B could tamper with `.rlib` archives, `proc-macro` dynamic libraries, or `build.rs` outputs and poison future trusted `main` builds or unrelated PRs (**cache poisoning / cross-PR tampering**).
- Reading another repository's compilation cache leaks source structure, build artifacts, or symbol metadata (**cross-repo information disclosure**).
- Allowing Pool B to mount a cluster `ReadWriteMany` (RWX) filesystem violates `ROADMAP.md` Non-Goal #4.

## 2. Candidate Designs Compared

| Criterion | Candidate 1: Read-Only Base `target/` Seed (CoW Overlay / Bounded Copy) | Candidate 2: Read-Only Content-Addressed `sccache` / CAS `RUSTC_WRAPPER` |
| :--- | :--- | :--- |
| **External daemons / new deps** | None — reuses `fuse-overlayfs` / kernel `overlay` (`OverlayMount`) and standard Kubernetes read-only volume mounts / OCI `ImageVolume` | Requires `sccache` binary inside worker image plus a read-only cache server/gRPC proxy endpoint |
| **Air-gapped Pool B support** | Native (zero network egress required) | Requires additional gRPC/HTTP egress path and auth policy |
| **First-step speedup on Rust workspaces** | Reuses 80–90% of compiled crates.io dependencies immediately on step 1 | High hit rate across matching rustc/flags hashes, including partial dependency changes |
| **Trust boundary enforcement** | Kernel `readOnly: true` mount + OPA `k8s.rego` invariant + per-repo/toolchain confinement | Control-plane read-only API handler rejecting writes |
| **Operational simplicity** | Atomic snapshot via `deploy/scripts/hydrate-cargo-target-seed.sh` (PVC `readOnly: true` or OCI `ImageVolume`) | Extra cache eviction, RPC latency, and TLS/auth surface |
| **Risk of partial invalidation** | Low when paired with matching `rustc -vV` fingerprint and stripped `incremental/` + `.cargo-lock` | Very low (exact compiler invocation hash) |

## 3. Decision

Adopt a **two-phase approach**:

1. **Phase 1 (Implemented for `#246`):** Implement **Candidate 1** — opt-in read-only base `CARGO_TARGET_DIR` seeding inside `sumex-runner` (`crates/sumex-runner/src/cargo_seed.rs`), `sumex-worker` (`--cargo-target-seed-dir`, `--cargo-target-seed-mode`, `--cargo-target-seed-max-copy-mb`), Helm (`kataPool.compileCacheSeed`), and OPA/Rego (`deploy/policies/k8s/k8s.rego`).
2. **Phase 2 (Implemented for `#273`):** Add worker-managed `sccache` (`crates/sumex-runner/src/sccache.rs`, pinned `v0.23.0` in `Dockerfile.worker` `runtime-rust`) running inside `PreparedStepSandbox::apply_in_pre_exec()` with isolated per-step Unix domain sockets, fail-closed `SCCACHE_LOCAL_RW_MODE=READ_ONLY` + Landlock read-only `SCCACHE_DIR` enforcement for untrusted/`HIGH`-risk/release/Pool B runs, and automatic rate-limited post-merge multi-profile (`debug`, `release`, `llvm-cov-target`) seed hydration from trusted Pool A workers (`workerPool.cargoTargetSeedPublish`, `workerPool.compilerCache`, `kataPool.compilerCache`).

## 4. Seed Layout & Determinism Contract

Trusted default-branch (`main` / `post_merge`) builds populate seeds under:

```text
<seed_root>/<repo_scope>/<toolchain_fingerprint>/
```

- `<repo_scope>` = `repo-<fnv1a_128_hex(repo_id)>` (shared verbatim with `crates/sumex-runner/src/cargo_slots.rs`).
- `<toolchain_fingerprint>` = `rustc-<sha256_hex(trim(rustc -vV))[..16]>`.
- Snapshots strip `incremental/`, `.cargo-lock`, and `.sumex-seeded`, reject symlinks resolving outside the source directory, and swap into place atomically via a sibling staging directory.
- On the first step using a worker slot, `stage_seed_into_slot`:
  - Prefers `OverlayMount::try_mount_in` (`fuse-overlayfs` or kernel `overlay`) with `lowerdir=<seed_dir>` and `upperdir`/`workdir`/`merged` inside the ephemeral `emptyDir` slot (`auto` and `overlay` modes).
  - Falls back to a bounded owner-writable copy (`mode | 0o200` on files, `mode | 0o700` on dirs) when `mode` is `auto` or `copy` and total size is `<= max_copy_bytes` (otherwise records `skipped_too_large` and runs cold).
  - Records `.sumex-seeded` (or keeps the active `OverlayMount` alive) so subsequent steps inside a run-scoped lease (#245) report `already_seeded` in `0 ms`.

## 5. Security Invariants

1. **Strictly Read-Only Boundary:** Pool B mounts `compile-cache-seed` with `readOnly: true` on both `volumeMount` and `persistentVolumeClaim`. `deploy/policies/k8s/k8s.rego` fails CI if any `SandboxTemplate` relaxes either field.
2. **Per-Repo & Per-Toolchain Confinement:** `resolve_confined_seed_dir` validates single safe ASCII segments (rejecting `..`, `/`, `\`, NUL, and empty segments) and verifies canonical paths stay inside `seed_root`. Cross-repo and adversarial `repo_id` lookups always miss.
3. **Symlink Escape Defense:** `verify_seed_tree_confined` rejects any symlink inside a seed directory resolving outside the canonical seed directory, falling back cleanly to a cold local target dir.
4. **No Trusted Cache Contamination:** Seeds are populated exclusively outside Pool B (by trusted default-branch automation running `deploy/scripts/hydrate-cargo-target-seed.sh` or `publish_cargo_target_seed`), never from untrusted PRs or secret-bearing steps.
5. **Graceful Cold Fallback:** Missing seeds, unsupported overlayfs, oversized copy seeds, or `rustc` fingerprint unavailability never fail a build — they emit a structured metric outcome (`miss`, `skipped_too_large`, `error`) and compile cleanly in the ephemeral slot.

## 6. Observability

`ExecuteRemoteStepResponse` carries additive fields `compile_cache_seed_outcome` (`12`), `compile_cache_seed_ms` (`13`), `compiler_cache_hits` (`14`), `compiler_cache_misses` (`15`), `seed_hydration_outcome` (`16`), and `seed_hydration_ms` (`17`), while `ExecuteRemoteStepRequest` carries `risk_level` (`9`), `allow_compiler_cache_write` (`10`), and `hydrate_cargo_target_seed` (`11`). `sumex-server` exports:

- `sumex_pool_b_compile_cache_seed_total{outcome="<outcome>"}` (OTel `sumex.pool_b.compile_cache_seed_total`)
- `sumex_pool_b_compile_cache_seed_ms` histogram (OTel `sumex.pool_b.compile_cache_seed_ms`)
- `sumex_compiler_cache_hits_total`, `sumex_compiler_cache_misses_total`, `sumex_compiler_cache_hit_ratio` (OTel `sumex.compiler_cache.{hits,misses}_total`)
- `sumex_cargo_target_seed_hydration_total{outcome="<outcome>"}` and `sumex_cargo_target_seed_hydration_ms` histogram (OTel `sumex.cargo_target_seed_hydration.{total,ms}`)

## 7. Empirical Verification (`v0.2.0+`, Pool B Kata, 25 Rust Crates Offline)

Measured inside ephemeral `kata-clh-runtime-rs` (`6.18.62`) microVMs compiling a `25`-crate offline Rust workspace (Suite E3 in [CharlesCD Benchmark](./BENCHMARK-CHARLESCD.md#6-new-v020-capabilities-benchmark-suite-e)):

| Configuration | E2E Latency | Step Latency | Observed Telemetry |
| :--- | ---: | ---: | :--- |
| **Cold Pool B Kata** (empty target, no `sccache`) | `12.07 s` | `11.88 s` | Baseline cold compilation |
| **Pool B + Manual RO `compileCacheSeed`** (`318 MiB`) | `15.31 s` | `11.89 s` | `outcome="hit_copy"`, `3.32 s` copy *(overlay fallback; mismatched path prevented reuse)* |
| **Pool A Populate WebDAV `sccache`** (trusted) | `7.31 s` | `7.24 s` | `compiler_cache_misses_total = 25` |
| **Pool B + Remote RO `sccache` WebDAV** | **`4.71 s`** | **`4.31 s`** | **`2.56×` faster E2E (`2.76×` step)**, **`25/25` hits, `0` new misses** (RO enforced) |
