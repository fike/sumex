# Caching, AST Early Cutoff & Shared-Nothing Sync

<!-- SPDX-License-Identifier: Apache-2.0 -->

Most developers coming from GitHub Actions, GitLab CI, or Jenkins think of "CI caching" as saving and unpacking dependency directories such as `~/.cargo` or `node_modules` between ephemeral VMs. In those systems, even on a 100% cache hit, a brand-new runner still has to boot, run `actions/checkout`, download and unpack cache archives, and re-execute the build or test suite (`87%–96%` pure overhead on warm Go microservices in Sumex's [CharlesCD benchmark](../BENCHMARK-CHARLESCD.md)).

Sumex separates **skipping unchanged or semantically equivalent pipeline steps (`0 ms`)** from **sharing dependency/compiler caches** across four distinct layers:

1. **`EXACT_CAS` (Control Plane L2 Action Cache):** Skips running a step in `0 ms` when its inputs, command, and environment exactly match a prior passing run.
2. **`AST_EARLY_CUTOFF` (Semantic Interface Pruning):** Skips downstream consumer steps in `0 ms` when upstream code changed only in comments, whitespace, or private bodies without altering public Rust, TypeScript/TSX, Python, Go, or Java API signatures.
3. **`L1 CAS` (`L1CasStore` Delta Sync):** Eliminates `git clone` and shared `ReadWriteMany` (RWX) network filesystems on remote workers by fetching only missing SHA-256 file blobs over gRPC.
4. **Compiler & Offline Caches (`ToolchainCacheLayout` & `kataPool.offlineCache`):** Reuses warm incremental compiler directories across runs on persistent workers, or mounts read-only dependency stores into air-gapped microVMs.

For the foundational mental model comparing these layers to GitHub Actions, see [From GitHub Actions to Sumex: Core Concepts](./from-ci-to-sumex.md).

![Sound Tree-sitter AST Early Cutoff and Shared-Nothing L2 to L1 CAS Delta Sync](../assets/diagram-cache-layers-ast-cutoff.svg)

---

## How Sumex's CAS Works Under the Hood (Blob Store vs. Action Cache)

If you are new to Content-Addressed Storage, see the plain-English primer and open-source analogies (Git, Bazel/REAPI, pnpm, Docker, Turborepo) in [What Is Content-Addressed Storage (CAS)?](./why-these-technologies.md#4-what-is-content-addressed-storage-cas--and-why-build-ci-on-it).

![How Content-Addressed Storage (CAS) Works in Sumex: Blob Store vs. Action Cache](../assets/diagram-cas-blob-vs-action-cache.svg)

Following the same architecture as Bazel's Remote Execution API (**CAS + Action Cache**), `sumex-server --data-dir` separates **immutable byte storage** from **step-result lookup**:

```text
<data-dir>/
├── cas/
│   └── objects/                     # L2 Blob Store (immutable raw bytes)
│       ├── 9f/
│       │   └── 9f86d081884c7d65...  # sharded by first 2 hex chars, full 64-hex filename
│       └── e3/
│           └── e3b0c44298fc1c14...
└── sumex.db                         # SQLite WAL: `action_cache`, `runs`, `step_queue_entries`
```

### Walkthrough: What Happens to a Single Step

Suppose a pipeline has a step `unit-test` running `["cargo", "test", "--lib"]` over `inputs: ["crates/my-core/**"]`:

1. **Index workspace files by content (`WorkspaceFileIndex`):** Sumex scans the `VirtualWorkspace` once via `64 KiB` streaming SHA-256 reads—pruning `.git`, `.sumex-data`, build `target`, and `package.json`-scoped `node_modules`—and records each file's digest, Unix executable mode (`exec_mode`), and relative symlink targets.
2. **Compute the step's Action Key (`sha256:...`):** Sumex hashes the step's identity, command, environment, platform, and every matched input file's digest into one canonical key (for example `sha256:4b2a...`).
3. **Query SQLite `action_cache`:**
   - **Cache hit (`EXACT_CAS`, `0 ms`):** SQLite returns the stored `ActionCacheEntry` (`exit_code`, `raw_log_cas_hash`, `distilled_json`, and `outputs: [{ path, cas_hash, mode }]`). Sumex verifies and restores any declared `step.outputs` blobs from `cas/objects/` into the active `VirtualWorkspace` without spawning a process.
   - **Cache miss (execute live):** Sumex runs the step (locally, or on a remote worker that pulls only missing input blobs via `FetchBlobs` into its local `L1CasStore`). If the step passes without flaking, `SecretVault` scrubs stdout/stderr, Sumex writes the scrubbed log and declared `step.outputs` into `cas/objects/<2-hex>/<64-hex>`, and records the new `action_key -> ActionCacheEntry` row in `sumex.db`.

---

## 1. `EXACT_CAS` — Control Plane L2 Action Cache (`0 ms` Step Skip)

Like Bazel or Nx, Sumex treats a passing step whose inputs have not changed as pure deterministic output replay rather than work to re-execute.

Inside `--data-dir`, `sumex-server` pairs the immutable blob store (`CasStore` under `cas/objects/`) with a SQLite Write-Ahead Log (WAL) `action_cache` table in `sumex.db`. Before dispatching any step with `cache_policy` set to `"read_write"` (default) or `"read_only"`, `SumexEngine` computes an **Exact Action Key** (`sha256:...`) combining:

- `repo_id`, `step.id`, and relative `step.workdir`
- Full `command` or `commands` argument vectors
- Merged static `step.env` plus Control Plane host values resolved via `step.env_allowlist`
- Declared `step.outputs` glob list
- Execution context: `distiller`, `isolation`, `runner_backend`, and host `platform` (`<os>/<arch>`, e.g. `linux/x86_64`)
- Exact SHA-256 file digests + Unix executable mode bits (`exec_mode`), plus relative symlink targets, for:
  1. Every path in the virtual workspace matching the step's own **`inputs`** glob patterns (for example `src/**/*.rs`; `["**/*"]` by default)
  2. Inherited upstream dependency inputs (every path matching `interface_inputs`, or the union of transitive `depends_on` steps' `inputs` and `interface_inputs` when `interface_inputs` is omitted)—even when `ast_early_cutoff` is disabled

When a matching passing entry exists in SQLite:

1. **Zero-process skip (`0 ms`):** Sumex never spawns a local process or remote worker.
2. **Replay & artifact restoration:** Exit status, secret-scrubbed stdout/stderr logs, distilled JSON diagnostics, and any declared `step.outputs` blobs are restored from L2 CAS into the active `VirtualWorkspace` so downstream DAG waves see any artifacts they depend on.
3. **GC (garbage collection) safety fallback:** If a declared `step.outputs` blob was removed by `/admin/gc` (or fails SHA-256 verification on restore), Sumex treats the entry as a cache miss and executes the step live rather than silently continuing with missing artifacts.
4. **No poisoning on failure or flake:** Failed steps and steps that passed only after a `flakiness.retry_on_fail` retry are never written to `action_cache`.

---

## 2. Tree-sitter AST Early Cutoff

**What is an AST, and why hash it?** An **AST (Abstract Syntax Tree)** is the structured syntax tree a parser builds from source code—separating external API declarations (`pub fn`, `export interface`, parameter/return types) from comments, formatting, and private implementation bodies (`{ ... }`).

Standard SHA-256 byte caching (`EXACT_CAS`) treats every byte equally, so adding a comment in a core library forces downstream tests to re-run. Using **`tree-sitter`** (an incremental sub-millisecond multi-language parser), Sumex hashes public signatures separately—turning downstream false cache misses into **`0 ms`** skips ([Why AST Caching?](./why-these-technologies.md#5-what-is-an-ast--and-why-use-ast-caching)).

![Why a DAG and What Is AST Caching: Parallel Waves and Syntax Tree Cutoff](../assets/diagram-why-dag-and-ast.svg)

Mainstream CI systems do not implement semantic AST caching because a naive implementation is easy to make unsound: if changing a private function body inside a crate skips running *that crate's own tests*, broken code passes CI. Sumex solves this by enforcing a strict soundness boundary between a step's **own code** and **upstream dependency interfaces**.

### How Soundness Works: `inputs` vs. `interface_inputs`

When `ast_early_cutoff: { enabled: true }` is set on a downstream step (`depends_on` non-empty):

1. **Self-step `inputs` are ALWAYS exact-byte hashed:** Every workspace file matching the executing step's own `inputs` globs is always hashed by raw SHA-256 bytes and executable mode bits—even if the same file path also matches `interface_inputs` or an upstream step's `inputs`. Editing a comment or private function body inside a step's own `inputs` **never** triggers `AST_EARLY_CUTOFF` for that step.
2. **Upstream `interface_inputs` are AST-hashed:** Workspace files that match `interface_inputs` (or transitive `depends_on`—direct and indirect upstream dependencies, e.g., `A -> B -> C`—step `inputs` when `interface_inputs` is omitted) and do **not** match self-step `inputs` are parsed via `tree-sitter`, reduced to sorted public API signatures, and hashed into a separate **AST Action Key** (`ast_sha256:...`).
3. **Separate SQLite row:** On a passing `"read_write"` non-flaky run, Sumex writes **two** rows to SQLite `action_cache`: the exact `sha256:...` row and the `ast_sha256:...` row.
4. **Verified upstream prerequisite:** On subsequent runs, Sumex checks `EXACT_CAS` first. Only if `EXACT_CAS` misses, `step.ast_early_cutoff.enabled` is `true`, and **all transitive `depends_on` upstream steps passed in the current run** does Sumex query the `ast_sha256:...` key. If it hits, Sumex skips the downstream step in `0 ms` (`AST_EARLY_CUTOFF`) and restores its declared `step.outputs`.

### Supported Languages & Extracted Public Constructs

Structural signature extraction is built into `sumex-core` via a declarative `tree_sitter::Query` (`.scm`) language pack registry (`public_api.scm`, `test_integrity.scm`, `enclosing_symbol.scm`; `RustCollector`/`TsCollector` coexist alongside `.scm` queries for `public_api`) covering **Rust** (`.rs`), **TypeScript / TSX** (`.ts`, `.tsx`), **Python** (`.py`, `.pyi`), **Go** (`.go`), and **Java** (`.java`). Additional grammars can be loaded at library level as SHA-256 verified WASM modules cached in `CasStore` / `toolchains-dir` (`CasGrammarCache`, enabled via `--features sumex-core/wasm-grammars`) without bloating `sumex-cli`:

- **Rust (`tree-sitter-rust`):** `pub` (including `pub(crate)` / `pub(super)`) `fn`, `struct`, `enum`, `trait`, `type`, `const`, `static`, `union`, `use` re-exports, `mod` (recursing into inline modules), `#[macro_export] macro_rules!`, inherent `impl` public methods/consts/types, `impl Trait for Type` blocks, `#[no_mangle]`/`#[export_name]`/`#[used]`/`#[link_section]` items, plus transitive private `struct`/`enum`/`trait`/`union`/`type`/`const`/`const fn`/`use` items referenced in public signatures (stripping function bodies and comments).
- **TypeScript & TSX (`tree-sitter-typescript` / `LANGUAGE_TSX`):** `export` and `export default` declarations, functions, classes and abstract classes (retaining public/protected member signatures while stripping method bodies and ignoring `private` / `#private` members), exported arrow-function and function-expression initializers, `export { ... } from ...` / `export * from ...` / `export * as ns from ...` re-exports, interfaces, type aliases, enums, and namespaces. Setting `languages: ["typescript"]` enables both `.ts` and `.tsx`.
- **Python (`tree-sitter-python`):** Public top-level functions (stripping bodies while preserving decorators and `<generator>` tags when yielding), classes (public/dunder methods and class fields), imports, public assignments, and static literal `__all__` exports.
- **Go (`tree-sitter-go`):** `package` clause, exported (`Uppercase`) functions, methods, types, consts, and vars, plus transitively referenced unexported types.
- **Java (`tree-sitter-java`):** `package` / `import` declarations and non-`private` classes, interfaces, enums, records, annotation types, constructors (including compact record constructors), methods, fields, and enum constants.

### Soundness Fallbacks & Practical Gotchas

Because false-green CI hits are unacceptable, `sumex-core` intentionally falls back to exact whole-file SHA-256 hashing whenever static local AST inspection cannot prove a file's external API boundary is unaffected:

- **Automatic exact-file fallbacks (`needs_exact`):**
  - **Rust:** Top-level macro invocations, `expression_statement`s, `foreign_mod_item`s, `pub extern crate`, `macro_invocation` inside `impl` blocks, `pub const fn` / `pub async fn` / `-> impl Trait` (compile-time evaluation and opaque auto-trait leakage), `pub use` referencing `self`/`super`/`*` or local/imported symbols, and nested `impl`, `#[macro_export]`, or export-symbol attributes (`#[no_mangle]`, `#[export_name]`, `#[used]`, `#[link_section]`) inside bodies.
  - **TypeScript / TSX:** Exported functions, methods, or arrow functions lacking explicit return type annotations, untyped exported variables or locally typed references, `export =`, local `export { ... }` re-exports without `from`, non-identifier `export default` expressions, and CommonJS exports (`module.exports`, `exports.*`, `module["exports"]`, `Object.{assign,defineProperty,defineProperties}`).
  - **Python:** Top-level `if`/`try`/`for`/`while`/`with`, `import *`, `exec`/`eval`/`setattr`/`delattr`/`__import__`, `__getattr__`, and non-literal or mutated `__all__`.
  - **Go:** `func init()`, `import "C"`, and `//go:linkname`, `//go:embed`, or `//export ` directives.
- **Default `inputs: ["**/*"]` trap:** If you enable `ast_early_cutoff` and `interface_inputs` on a downstream step without narrowing its own `inputs`, default `["**/*"]` matches every file in the repo as a self-step input, leaving zero upstream-only files and silently disabling `AST_EARLY_CUTOFF`.
- **Targeted runs (`--step` / `target_steps`):** If you invoke `sumex run --step app-test` directly without its upstream `core-test` dependency, upstream dependencies did not pass in the current run, so `AST_EARLY_CUTOFF` is skipped for safety.
- **Other languages (Kotlin, C++, etc.):** Fall back cleanly to exact byte hashing (`EXACT_CAS`) unless loaded via `CasGrammarCache` with `--features sumex-core/wasm-grammars` ([`#68`](https://github.com/fike/sumex/issues/68)).
- **TypeScript imported framework types:** `TsScope` separates `import` bindings from locally declared types, so internal comments inside exported NestJS, Express, or React classes preserve `0 ms` `AST_EARLY_CUTOFF` (verified on CharlesCD's `http-exception.filter.ts`).
- **Note on `exec_mode`:** Upstream files hashed via AST still include Unix executable permission bits in the action key (`<ast_hash>:<exec_mode>`) and are decoded as UTF-8.

### Worked Example (`core-lib` -> `app-service`)

See the full TypeScript configuration in [TypeScript Pipeline DSL & `@sumex/sdk`](../reference/pipeline-sdk.md#complete-example-inputs-vs-interface_inputs--ast_early_cutoff):

| Workspace Edit | `core-test` | `app-test` | Why |
| :--- | :--- | :--- | :--- |
| Comment or private function body inside `crates/my-core/` | Runs live | **`AST_EARLY_CUTOFF` (`0 ms`)** | `core-test` ran & passed; `my-core` `pub` signatures unchanged |
| Public `pub fn` signature change inside `crates/my-core/` | Runs live | Runs live | Upstream `interface_inputs` AST signature changed |
| Comment or body edit inside `crates/my-app/` | **`EXACT_CAS` (`0 ms`)** | Runs live | Files matching `app-test.inputs` always hash exact bytes |

### Extending Language Packs (`.scm` Queries & `wasm-grammars` Contract)

Additional AST languages implement three declarative Tree-sitter query files (`crates/sumex-core/src/ast/queries.rs`) using these capture names:

| Query File | Required Captures | Purpose |
| :--- | :--- | :--- |
| **`public_api.scm`** | `@api.item`, `@api.exact` | Extracts public API declarations (`@api.item`) or marks constructs forcing exact-byte fallback (`@api.exact`) |
| **`test_integrity.scm`** | `@test_fn`, `@assertion`, `@suppression` | Counts test functions, assertions, and lint/skip suppressions for *Test Integrity Delta* |
| **`enclosing_symbol.scm`** | `@symbol.def`, `@symbol.name` | Resolves enclosing symbol names for `sumex-distill` `AstContext` snippets |

Library callers enabling `--features sumex-core/wasm-grammars` can load external grammars via `WasmGrammarManifest` (`language_id` matching `[a-z][a-z0-9_-]{0,63}`, `extensions`, `wasm_sha256`, plus the three `.scm` query strings). `CasGrammarCache` stores verified binaries under `<toolchains_dir>/grammars/<language_id>-<sha256>.wasm` (max `16 MiB`, validating the `\0asm` magic header and SHA-256 digest while rejecting symlinked directories or files).

---

## 3. Shared-Nothing Worker Sync (`L1 CAS` / `L1CasStore` & `FetchBlobs`)

When an uncached step is dispatched to a remote Kubernetes or Docker **Pool A** worker (`sumex-worker`), Sumex does not run `git clone` per Pod and does not mount a shared `ReadWriteMany` (RWX) NFS/EFS volume.

Instead, Sumex mirrors how a CPU splits **L2 shared cache** from **per-core L1 cache**:

- **L2 CAS (`CasStore` on `sumex-server`):** Holds all repository workspace blobs, step logs, and declared outputs inside `--data-dir`.
- **L1 CAS (`L1CasStore` on each `sumex-worker`):** Lives on fast Pod-local storage (`emptyDir` or NVMe under `--data-dir`).

### How Delta Materialization Works

1. **Manifest filtering (`StepManifestFilter`):** Rather than sending the entire monorepo to every worker, the Control Plane filters the step's workspace manifest down to files matching `step.inputs`, `interface_inputs`, upstream `inputs`, standard lockfiles (`Cargo.toml`, `Cargo.lock`, `package.json`, `go.mod`, etc.), `workdir` files, and transitive symlinks, then registers a scoped `workspace_token`.
2. **Local L1 check + `FetchBlobs` gRPC:** Upon receiving `ExecuteRemoteStep`, the worker checks which requested SHA-256 digests already exist in its `L1CasStore` and calls `WorkerRegistryService/FetchBlobs` over gRPC for only the missing digests (in `1 MiB` request / `32 MiB` response chunks). Every fetched blob is SHA-256 verified (`L1CasStore::put_verified`) before entering L1 storage.
3. **Coalesced cold transfers (`fetch_lock`):** If multiple parallel steps on a cold worker need the same missing file at once, only one download happens—each worker protects its L1 lookup and `FetchBlobs` loop with a per-worker async mutex (`fetch_lock`), downloading overlapping workspace blobs **`1x` instead of `Nx`** (subsequent steps find the blobs already populated in `L1CasStore`; note that because `fetch_lock` is worker-wide, concurrent steps with disjoint missing blobs serialize behind that worker's fetch lock).
4. **Fast workspace staging:** Blobs stage into isolated workspaces via hardlinks (read-only files or `overlay_isolated` lowerdir) or copy, preserving executable bits and symlinks (`120000`). On CharlesCD, `StepManifestFilter` cut cold transfers **`3.2×`** (`9,966 → 3,143` blobs), and warm NestJS edits hit **`99.84%` L1 reuse** (`3` fetched / `1,826` hits; **`5.6 ms`** warm sync).

---

## 4. Incremental Compiler Caches (`ToolchainCacheLayout` & `kataPool.offlineCache`)

`EXACT_CAS` and `AST_EARLY_CUTOFF` skip entire steps; when a step *must* compile after a real code change, **compiler/package caches** prevent re-downloading dependencies or recompiling unchanged crates/packages from scratch.

### `ToolchainCacheLayout` (Warm Persistent Workers & Hybrid Tier 0)

Under `--toolchains-dir` (default `<worker_data_dir>/toolchains`, disabled via `--no-toolchain-cache`), `ToolchainCacheLayout` creates persistent directories and injects standard ecosystem cache variables into each isolated step environment:

| Environment Variable | Subdirectory | Ecosystem |
| :--- | :--- | :--- |
| `GOCACHE` / `GOMODCACHE` | `go-build`, `go-mod` | Go build and module caches |
| `MAVEN_OPTS` | `m2-repository` | Maven repository + `-Daether.syncContext.named.factory=file-lock -Daether.syncContext.named.nameMapper=file-gav` |
| `npm_config_cache` | `npm-cache` | npm package cache |
| `BUN_INSTALL_CACHE_DIR` | `bun-cache` | Bun install cache |
| `UV_CACHE_DIR` / `PIP_CACHE_DIR` | `uv-cache`, `pip-cache` | Python `uv` and `pip` caches |
| `PLAYWRIGHT_BROWSERS_PATH` | `playwright-browsers` | Playwright browser binaries |
| `CARGO_TARGET_DIR` | `cargo-target` | Rust target dir (**opt-in** via `--share-cargo-target`, isolated per repo/flock slot) |

**Scope boundaries:**
- Active on `sumex-worker` with `--runner local` or `--runner overlay` (not forwarded into Firecracker guest VMs).
- Active on `sumex-server` standalone `--runner overlay` (under `<data_dir>/toolchains`) and **Tier 0** local slots when running `--runner hybrid`, not on standalone `--runner local`.
- On remote `sumex-worker` processes (`WorkerNodeService::execute_remote_step`), `CargoTargetSlotAllocator` derives Cargo slot scope from `Cargo.toml`/`.sumex/pipeline.ts` hashes on the staged workspace.

### `kataPool.offlineCache` & `kataPool.compileCacheSeed` (Air-Gapped Ephemeral MicroVMs)

Single-use **Pool B** Kata microVMs destroy their ephemeral disk after one step and block outbound `:443` internet egress via Kubernetes `NetworkPolicy`. To keep builds fast and air-gapped without exposing writable shared caches across untrusted PRs:

- **`kataPool.offlineCache`** mounts a **read-only** PVC or OCI `ImageVolume` (`KEP-4639`) at `/var/cache/sumex-offline` and uses a non-root `initContainer` to symlink `registry/index`, `registry/cache`, `git/db`, and `advisory-db` into a writable Pod `emptyDir`. See [Pool B Offline Dependency Caches & Cargo Workspace Hydration](../how-to/kata-offline-cache.md).
- **`kataPool.compileCacheSeed`** ([RFC-003](../RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md), opt-in) mounts a trusted, pre-hydrated base `CARGO_TARGET_DIR` strictly `readOnly: true` at `/var/cache/sumex-target-seed`, scoped by `repo-<fnv1a_128>/rustc-<sha256_16>`. On step 1, `sumex-worker` stages the seed into the disposable `emptyDir` via OverlayFS or bounded copy. Populate seeds with `./deploy/scripts/hydrate-cargo-target-seed.sh`.

### Remote WebDAV `sccache` (`/cache/sccache`) & Host-Side Proxy

When multi-node workers avoid shared PVCs, remote WebDAV `sccache` stores compilation objects inside Control Plane L2 `CasStore` (`/cache/sccache/`).

- **Host-side `SccacheWebDavProxy`:** Each worker runs a nonce-authenticated loopback proxy isolating keys per `repo_id`, keeping `SCCACHE_WEBDAV_TOKEN` out of `sccache` and step environments, and propagating per-step Landlock `TMPDIR` into sandboxed `PerStep` daemons.
- **Scoped RO/RW tokens:** Pool A uses `--compiler-cache-rw-token`; Pool B stays strictly read-only (`--compiler-cache-ro-token`, returning `403` on writes). Admin `--auth-token` is always rejected on `/cache/sccache`.

### Per-Mutant CAS Cache (`mutant_cache`), Two-Phase `nextest` & Ratchet

Step-level `EXACT_CAS` invalidates a whole mutation sweep when one unrelated file changes. Sumex's `sumex-mutants` / `sumex-mutants-diff` helpers layer four targeted accelerators:

- **`mutant_cache` (`SUMEX_MUTANT_CACHE_SEED`/`OUT`):** Caches individual `caught`/`unviable` mutant outcomes separately, committing new rows only when the full wave passes.
- **Two-phase `nextest` & coverage skip:** Runs targeted `-E` module tests before full suites, skips diff mutants on uncovered lines (`--coverage`), and supports a versioned JSON `--baseline-file` mutation ratchet (`0` survivors stays default).

---

## 5. CAS Durability, Verification & Safe Garbage Collection

Because CAS blobs are shared across concurrent runs and remote workers, Sumex enforces four storage invariants across `CasStore` (L2) and `L1CasStore` (L1):

- **Crash-safe atomic publication:** L2 (`CasStore::put_blob`) writes bytes to a unique temporary file (`<shard>/.<hex>.tmp.<pid>.<seq>`) through a confined `cap-std` directory handle, calls `sync_all()`, atomically renames it into `<shard>/<hex>`, and syncs the shard directory. L1 (`L1CasStore::put_verified`) writes to `<hex>.tmp.<ulid>`, sets read-only permissions (`0o444` on Unix), and publishes via `hard_link` (falling back to `rename` when hard links are unsupported).
- **End-to-end digest verification & size bounds:** Single blobs are capped at `64 MiB` by default (`DEFAULT_MAX_BLOB_BYTES`). `CasStore::get_blob` recomputes SHA-256 on read and rejects corrupted blobs; `L1CasStore::put_verified` verifies SHA-256 *before* persisting any blob received over gRPC `FetchBlobs`.
- **Zero-copy worker materialization safety:** When staging a step workspace from `L1CasStore`, `materialize_blob_file` uses zero-copy `hard_link` only when the blob's mode matches and the target is read-only or placed in a read-only OverlayFS `lowerdir`; writable files are copied so a running step can never mutate an immutable L1 blob in place.
- **Concurrent mark-and-sweep Garbage Collection (`/admin/gc` & periodic GC):** TTL-only expiration alone cannot prevent disk pressure during bursty multi-repo CI. In `v0.3.0`, GC runs in two race-safe phases without blocking live pipelines:
  1. **Transactional root snapshot & batched LRU quotas:** Expires old `action_cache`, `compiler_cache`, and optional terminal `runs` rows, then enforces separate `--compiler-cache-max-bytes` (deduplicated `cas_hash` bytes) and `--gc-max-bytes` (total L2 CAS bytes) quotas. Crossing 95% triggers a debounced GC wakeup, while read-snapshot conditional `rowid` deletes and per-connection SQLite `journal_size_limit` prevent eviction races and runaway WAL growth.
  2. **Lease-protected filesystem sweep:** Walks `cas/objects/` and deletes unreferenced blobs older than the grace window (`300 s` default, `DEFAULT_GC_MIN_BLOB_AGE_SECS`) — or immediately for quota-evicted blobs — plus orphaned `.tmp.` crash files (`>= 1 h`), while strictly preserving every blob pinned by an active run (`ActiveRunGuard`) or created/deduplicated during the sweep.

---

## Summary: Sumex's 4 Storage & Cache Layers

| Storage Layer | Owner & Location | Shared Across Runs? | Cleaned by `/admin/gc`? | Isolation Model |
| :--- | :--- | :---: | :---: | :--- |
| **L2 CAS & Action Cache** | `sumex-server` (`--data-dir`) | Yes (by SHA-256) | Yes (`--gc-max-age-secs`, `--compiler-cache-max-bytes`, `--gc-max-bytes`) | Immutable blobs + SQLite WAL (`EXACT_CAS` + `AST_EARLY_CUTOFF` keys) |
| **L1 CAS (`L1CasStore`)** | Remote `sumex-worker` (`--data-dir`) | Yes (per worker Pod) | No (worker Pod lifecycle) | SHA-256 verified on write + isolated step workspace hardlink/CoW |
| **`ToolchainCacheLayout`** | `sumex-worker` (`--toolchains-dir`), standalone `--runner overlay` & `hybrid` Tier 0 | Yes (Go/Maven/npm/Bun/`uv`/pip/Playwright default; Cargo opt-in) | No | Shared compiler caches; working directory stays isolated per step |
| **`kataPool.offlineCache`** | Kubernetes Pool B PVC / OCI `ImageVolume` | Read-only shared | No | Read-only mount + writable unpack on ephemeral Pod `emptyDir` |
| **`kataPool.compileCacheSeed`** | Kubernetes Pool B PVC / OCI `ImageVolume` (`RFC-003`) | Read-only base seed | No | Repo + `rustc` scoped, symlink-checked, CoW overlay / bounded copy into ephemeral `emptyDir` |

**Continue the architecture spine:**
- Previous: [Speculative Engine, Virtual Workspaces & Hermetic DSL](./speculative-engine.md)
- Next: [Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md)
