# Sumex vs GitHub Actions — Polyglot Benchmark (CharlesCD)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This study evaluates **Sumex** against **GitHub Actions** across identical commits, unit tests, static security scans, and multi-tier Kubernetes worker topologies on the real-world open-source **[CharlesCD](https://github.com/ZupIT/charlescd)** polyglot monorepo (7 services across Go, Node/TypeScript, Java, and Kotlin).

> [!TIP]
> **TL;DR for First-Time Readers:** Testing 7 real microservices (Go, Node/TS, Java, Kotlin + security scanning), Sumex delivered:
> - **`0.85 s`** warm + AST loop locally (`0.92 s` on 3 K8s Pods) vs. **`98.0 s`** on GitHub Actions (**`106.5×–115.3×`** faster Wall-Clock E2E).
> - **`24.43 s`** clean-CAS cold build vs. **`85.0 s`** on GitHub Actions (**`3.5×`** faster).
> - **`4.4–53.6 ms`** per-step sandbox overhead across Pool A L1 sync, Overlay CoW, Firecracker KVM, and Kata Pool B microVMs.

> [!NOTE]
> **Baseline Snapshot & `v0.2.0` Soundness Note:** These benchmark sweeps were captured on the initial `v0.1.0` baseline, where the standalone TypeScript service (`butler`) triggered `AST_EARLY_CUTOFF` directly. Starting in `v0.2.0`, Sumex enforces a stricter soundness boundary ([Caching & AST Early Cutoff](./explanation/caching-and-ast-cutoff.md#2-tree-sitter-ast-early-cutoff)): a step's own `inputs` always hash exact bytes so internal breaks cannot hit cache, while downstream consumer steps (`depends_on`) prune in `0 ms` via upstream `interface_inputs` once upstream checks pass. Splitting `butler` into a library step (`butler-core`) and downstream test step (`butler-app`) achieves the same `0 ms` downstream skip under `v0.2.0`.

---

## 1. Methodology, Hardware & Metric Glossary

*(Terminology reference: [Glossary of Sumex Terms](./reference/glossary.md) and [Execution Tiers, Worker Pools & MicroVM Isolation](./explanation/isolation-and-execution-tiers.md). Benchmark telemetry spans **Suites A–D**: Suite A micro-isolations, Suite B clean-CAS topology comparisons, Suite C1/D3 single-PR 4-vCPU horizontal scaling, and Suite C2/D4 4-PR concurrency swarms.)*

### 1.1 Evaluated Environments

| Environment | Hardware / Runtime Configuration | Execution & Caching Model |
| :--- | :--- | :--- |
| **GitHub Actions (`ubuntu-latest`)** | 7 parallel GitHub-hosted ephemeral VMs (`~28` aggregate vCPUs) | Fresh VM per job + `actions/cache` restore/save over HTTPS |
| **Sumex Host (Unthrottled Baseline)** | Linux `x86_64` (`Ubuntu 26.04.1 LTS`, kernel `7.0.0-48-generic`, 32 threads with AMD-V/KVM, NVMe), Firecracker `v1.18.0` (guest `6.1.102`) | Local Control Plane + persistent SQLite WAL & SHA-256 CAS + `OverlayIsolatedRunner` (`fuse-overlayfs`) |
| **Sumex `4-vCPU` Cgroup Parity Profiles** | Control Plane and/or Pods throttled via `CPUQuota=400%` (`4 vCPUs` per node) | Eliminates single-host 32-thread bias when benchmarking single-PR and multi-PR scaling (`Suites C & D`) |
| **Sumex Kubernetes Cluster** | Kubernetes `v1.35.6` (`containerd 2.1.6`), Kata `kata-deploy:4.4.0` (`kata-clh-runtime-rs`, guest `6.18.62`), `kubernetes-sigs/agent-sandbox v1.0.13` | Pool A persistent Pods (`emptyDir` L1 CAS, zero shared filesystem) + Pool B ephemeral Kata microVMs |

### 1.2 Evaluated Polyglot Workload (CharlesCD)

Two sequential pull requests (`5` commits total) and multi-topology clean-CAS sweeps were benchmarked against the same CharlesCD snapshot:

- **`PR #1` (`6` core application services):**
  - `compass` (Go 1.24): build + unit tests (`go test`)
  - `gate` (Go 1.24): build + unit tests (`go test`)
  - `hermes` (Go 1.24): build + unit tests (`go test`)
  - `butler` (Node 22 / TypeScript): `npm ci && npm run build` + `65/65` Jest tests (`ast_early_cutoff` enabled for TypeScript)
  - `villager` (Java 17 / Maven): `mvn -B -q test`
  - `moove` (Kotlin + Java 17 / Maven): `mvn -B -q test-compile` (`6` submodules)
- **`PR #2` & Topology Suites (`7` parallel jobs):** Adds **`sast-uirapia`** (the external Rust AppSec CLI `uirapia scan .` running **SAST**—Static Application Security Testing, secrets, reachable **SCA**—Software Composition Analysis, and IaC checks with **OpenVEX** exploitability filters across `3,373` upstream source files — `3,382` total regular workspace blobs in `Suites B–D` once `.sumex/` configuration files are included).

### 1.3 How to Read the Metrics & Cache Tiers

> [!IMPORTANT]
> Understanding the distinction between **Wall-Clock E2E**, **Total Job Time**, and Sumex's three caching layers removes apparent paradoxes when comparing Warm runs:
>
> - **Wall-Clock E2E:** Real elapsed latency from patch or commit submission until all DAG waves, `PolicyEngine` checks, and SLSA v1.0 provenance records finish (`critical-path step + control-plane orchestration`).
> - **Total Job Time (Cumulative Runner-Seconds):** Sum of active step durations across all parallel jobs — the compute budget billed per minute by cloud CI providers. On Warm commits (`0.54–0.64 s`), `6` of `7` jobs execute in `0.00 s` (skipped before worker dispatch) while only `sast-uirapia` computes; the remaining `~0.30–1.25 s` of Wall-Clock E2E is control-plane indexing, `oxc + rquickjs` DSL evaluation, `PolicyEngine` validation, and `tree-sitter` AST verification.
> - **`EXACT_CAS` (`0 ms` step compute):** L2 Control Plane action cache hit. Inputs, command, and workdir match a prior passing SHA-256 key, so the step is pruned completely.
> - **`AST_EARLY_CUTOFF` (`0 ms` test compute):** Semantic cache hit (`rust` and `typescript` on the `v0.1.0` benchmarked baseline; expanded in `v0.2.0` to **5 built-in languages**: Rust, TypeScript/TSX, Python, Go, and Java). Source bytes changed, but `tree-sitter` confirms normalized public signatures are unchanged and skips downstream builds/suites (turning `butler`'s `52.0 s` GHA test cycle into `0.00 s`).
> - **`L1 CAS Delta Sync` (`4.4 ms` E2E):** Remote worker materialization on a Pool A Pod when a step must execute. Instead of `git clone` or shared `RWX` NFS, `sumex-worker` reuses isolated Pod `emptyDir` CAS blobs and fetches only missing SHA-256 deltas over gRPC (`FetchBlobs` + singleflight `fetch_lock`).

---

## 2. 5-Commit Developer Workflow A/B (`PR #1` → `PR #2`)

This experiment replays a realistic five-commit developer loop sequentially against the persistent Control Plane CAS without clearing cache between `PR #1` and `PR #2`.

![Direct 1x1 Comparison: GitHub Actions vs Sumex](./assets/benchmark-sumex-vs-gha-direct.svg)

| Round / Metric | Scenario | GitHub Actions (`ubuntu-latest`) | Sumex | Speedup |
| :--- | :--- | ---: | ---: | :---: |
| **`PR #1` · Cold Build** | First full build (`6` services, empty CAS) — Wall-Clock E2E | 80.0 s | **20.20 s** | **4.0× faster** |
| **`PR #1` · Incremental Fix** | Targeted patch (`6` services) — Wall-Clock E2E | 104.0 s | **2.38 s** | **43.7× faster** |
| **`PR #1` · Pure Warm + AST** | 100% CAS + `AST_EARLY_CUTOFF` (`6` services) — E2E | 116.0 s | **1.16 s** | **100.3× faster** |
| **`PR #2` · Cold Tests + SAST** | Adds `sast-uirapia` + unit tests (`7` jobs) — Wall-Clock E2E | 85.0 s | **18.69 s** | **4.5× faster** |
| **`PR #2` · Warm + AST + SAST** | Internal comment edit in TypeScript (`7` jobs) — E2E | 98.0 s | **1.79 s** | **54.7× faster** |
| **Cumulative (`5` commits)** | **Total Wall-Clock Wait** | **483.0 s** (`8m 03s`) | **44.22 s** | **10.9× faster** |
| **Cumulative (`5` commits)** | **Total Job Time** (sum of all runners/steps) | **~1,523 s** (`25.4 min`) | **68.46 s** | **22.2× less** |
| **`PR #2` Commit #1 (Cold)** | **Total Job Time** (`7` parallel jobs) | **415.0 s** (`6.9 min`) | **29.89 s** | **13.9× less** |
| **`PR #2` Commit #2 (Warm)** | **Total Job Time** (`7` parallel jobs) | **256.0 s** (`4.3 min`) | **0.54 s** | **474× less** |

**Why `PR #2` Cold (`18.69 s`) is faster than `PR #1` Cold (`20.20 s`):** `PR #2` built sequentially on top of `PR #1`'s active CAS. Because `moove` (Kotlin/Maven, `19.05 s` in `PR #1`) was untouched by `PR #2`, Sumex pruned `moove` via `EXACT_CAS` (`0.00 s`), making `butler` (`17.64 s`) the new critical path. For an isolated empty-CAS measurement where all `7` jobs compile from scratch, see **Section 4**.

---

## 3. Per-Service Breakdown (Where Every Second Goes on Warm Runs)

Inspecting individual job step timestamps explains why traditional `actions/cache` leaves warm builds slow on GitHub Actions: every ephemeral cloud VM still pays fixed overhead for VM allocation, `actions/checkout`, toolchain setup, and cache restoration—even when a microservice compiles and tests in `1–3 s`.

![Per-Service Breakdown — Warm + AST Cycle](./assets/benchmark-services-warm-ast.svg)

| Service (Stack) | GHA Cold Total | Sumex Cold (`PR #2`) | GHA Warm (Work + VM/Cache Overhead) | Sumex Warm + AST | Sumex Cache Hit |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`moove`** (Kotlin/Maven) | 81.0 s | **0.00 s** *(19.05 s in PR #1)* | 94.0 s *(82 s + 12 s)* | **0.00 s** | `EXACT_CAS` |
| **`butler`** (Node 22 · 65 Jest) | 80.0 s | **17.64 s** | 52.0 s *(42 s + 10 s)* | **0.00 s** | `AST_EARLY_CUTOFF` |
| **`villager`** (Java 17 · Maven) | 65.0 s | **7.71 s** | 37.0 s *(26 s + 11 s)* | **0.00 s** | `EXACT_CAS` |
| **`gate`** (Go 1.24) | 66.0 s | **1.05 s** | 23.0 s *(1 s + **22 s = 96%**)* | **0.00 s** | `EXACT_CAS` |
| **`compass`** (Go 1.24) | 58.0 s | **1.73 s** | 23.0 s *(3 s + **20 s = 87%**)* | **0.00 s** | `EXACT_CAS` |
| **`hermes`** (Go 1.24) | 58.0 s | **1.12 s** | 21.0 s *(1 s + **20 s = 95%**)* | **0.00 s** | `EXACT_CAS` |
| **`sast-uirapia`** (`3,373` files) | 7.0 s* | **0.64 s** | 6.0 s* *(setup overhead)* | **0.54 s** | Live sub-second re-scan |

*\*Note on GitHub Actions `sast-uirapia`: In the `ubuntu-latest` reference run, the SAST tool installation step exited early after `6–7 s` without elevated permissions, slightly understating GitHub Actions Total Job Time (`415.0 s` / `256.0 s`) without altering the `85.0 s` / `98.0 s` critical path governed by `moove` and `butler`.*

---

## 4. Clean-CAS Deployment Topologies (Local, Hybrid & Kubernetes)

To compare execution topologies head-to-head with **zero cross-PR cache carry-over (`Suite B`)**, CAS was wiped completely before each topology's Cold run across all `7` jobs (`3,382` total workspace blobs, so `moove` compiled cold alongside the other `6` jobs), and then re-measured on the Warm + AST commit using direct Control Plane + `WorkspaceFileIndex` dispatch.

![Sumex Deployment Topologies vs GitHub Actions](./assets/benchmark-topologies-overview.svg)

| Topology / Mode | Cold (Wall-Clock E2E) | Cold (Total Job Time) | Warm + AST (Wall-Clock E2E) | Warm (Total Job Time) | Architectural Highlight |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **GitHub Actions (`ubuntu-latest`)** | 85.00 s | 415.00 s | 98.00 s | 256.00 s | 7 parallel ephemeral cloud VMs (`~28` vCPUs) |
| **Sumex Local (`OverlayIsolatedRunner`)** | **24.43 s** (`3.5×`) | **60.00 s** (`6.9×` less) | **0.85 s** (`115.3×`) | **0.61 s** | Zero-network rootless CoW isolation + `EXACT_CAS` |
| **Sumex Hybrid (`Tier 0 + 3 Pool A Pods`)** | **24.93 s** (`3.4×`) | **62.26 s** (`6.7×` less) | **0.88 s** (`111.6×`) | **0.64 s** | `4` local jobs (`0` blobs) + `3` in K8s Cold; `7/7` local Warm |
| **Sumex Distributed K8s (`3 Pool A Pods`)** | **32.18 s** (`2.6×`) | **106.27 s** (`3.9×` less) | **0.92 s** (`106.5×`) | **0.56 s** | Cold: `9,966` blobs (`2/3/2` spread); Warm: **`1` blob / `3,381` L1 hits (`99.97%`)** |
| **Sumex Compact Hybrid (`4 vCPUs + 1 Pod`)** | **46.38 s** (`1.8×`) | **87.06 s** (`4.8×` less) | — | — | Just **`8` vCPUs** total outperforming **`28` vCPUs** on GHA |

### Why 3-Pod K8s Cold (`32.18 s`) Trails Local (`24.43 s`)—and How Container Tuning Cut It `2.17×`

On a single unthrottled 32-thread host, distributed Pods share the *exact same 32 CPU threads* as `OverlayIsolatedRunner` while paying initial container isolation and cold gRPC transfer of `9,966` blobs (`fetch_lock` singleflight coalescing across empty `emptyDir` stores). Once L1 CAS warms up (`3,381` local hits, `1` changed blob), K8s latency collapses to **`0.92 s` (`106.5×` faster than GHA)**.

> [!TIP]
> **Container Cold-Start Lesson (`69.81 s → 32.18 s`):** Prior to worker Pod tuning, missing `/etc/ld.so.cache` stalled JVM dynamic linker startup (`java -version` `11.0 s → 0.26 s`), while cold Maven dependencies stretched `villager` (`65–75 s → 7.05–9.34 s`) and `moove` (`69–96 s → 18.5–23.2 s`). Mounting read-only `/etc/ld.so.cache` and persistent `ToolchainCacheLayout` caches while keeping step workspaces isolated in `emptyDir` cut distributed Cold E2E by **`2.17×` (`69.81 s → 32.18 s`)**.

---

## 5. Controlled `4-vCPU` Parity, Amdahl's Law & Multi-PR Swarms (`Suites A, C & D`)

To remove unthrottled workstation advantages and pinpoint when Kubernetes spillover outperforms a single host, all nodes were cgroup-throttled to **`4 vCPUs`** (`CPUQuota=400%`, `max_slots=1`).

### 5.1 Single-PR Cold Scaling on `4-vCPU` Nodes (`C1` & `D3`)

| Topology (`4 vCPUs/node`, `max_slots=1`) | Total vCPUs | Wall-Clock (Cold) | Total Job Time | Peak In-Flight / Queued | Speedup vs K8s `1W` | Speedup vs Mono `4 vCPU` |
| :--- | :---: | ---: | ---: | :---: | :---: | :---: |
| **Monolithic `4 vCPU` (`OverlayIsolatedRunner`)** | 4 | **74.48 s** | 183.43 s | — | — | 1.00× |
| **K8s `1` Worker** | 4 | **92.65 s** | 90.81 s | `1 / 6` | 1.00× | 0.80× |
| **K8s `2` Workers** | 8 | **47.31 s** | 90.11 s | `2 / 5` | **1.96×** | **1.57×** |
| **Hybrid `4 vCPU` Control Plane + `1` Pod** | 8 | **46.38 s** | 87.06 s | — | **2.00×** | **1.61×** |
| **K8s `4` Workers** | 16 | **51.12 s** | 93.86 s | `4 / 3` | **1.81×** | **1.46×** |
| **K8s `7` Workers** | 28 | **49.69 s** | 109.31 s | `7 / 0` | **1.86×** | **1.50×** |

**Amdahl's Law on `butler`:** (Amdahl's Law observes that parallel speedup on one PR is capped by its slowest single step.) Scaling `1 → 2` workers yields a nearly linear **`1.96×`** speedup (`92.65 s → 47.31 s`). Beyond 2 workers, single-PR Cold latency hits a **`~46–50 s` floor** because the single `butler` step (`npm ci + tsc + 65 Jest`) requires `44.1–49.9 s` alone on 4 vCPUs. Extra workers convert directly into multi-PR throughput below.

### 5.2 Simultaneous 4-PR Concurrency Swarm (`8` Concurrent Jobs — `C2` & `D4`)

Running four concurrent microservice PRs (`compass`, `gate`, `hermes`, `villager` + `4 × sast-uirapia`) demonstrates where horizontal cluster scheduling and `--runner hybrid` spillover pay off:

| Topology (`4 vCPUs` per node/Pod) | Swarm Wall-Clock (4 PRs) | Avg PR Latency | Worst PR Latency | Throughput / Speedup |
| :--- | ---: | ---: | ---: | :---: |
| **K8s `1` Worker (`4 vCPUs`, `max_slots=1`)** | 13.99 s | 9.42 s | 13.98 s | `1.00×` baseline |
| **K8s `4` Workers (`16 vCPUs`, `max_slots=1`)** | **8.02 s** | **3.64 s** | **7.79 s** | **`2.59×` avg PR speedup** (`1.75×` swarm) |
| **K8s `7` Workers (`28 vCPUs`, `max_slots=1`)** | 11.21 s | 6.21 s | 10.97 s | `1.52×` *(newly joined Pods had cold `GOCACHE`)* |
| **Monolithic `4 vCPU` (`--runner overlay`)** | 11.28 s | 6.15 s | 11.28 s | `1.00×` local `4-vCPU` baseline |
| **Hybrid `4 vCPU` + `3` Pool A Pods (`--runner hybrid`)** | **8.85 s** | **3.89 s** | **8.84 s** | **`1.58×` avg PR speedup** (Go PRs **`1.75–2.83 s`**) |

### 5.3 Per-Step Sandbox Isolation & Elastic Burst (`Suite A`, 5 runs/metric)

| Execution Mode / Sandbox Layer | Kernel / Isolation | Avg E2E (Min–Max) | Boot / Claim | Measured Telemetry |
| :--- | :--- | ---: | ---: | :--- |
| **K8s Pool A — Warm L1 Delta Sync** | Pod + `emptyDir` | **4.4 ms** (4–5 ms) | `0 ms` | `blobs_fetched = 1`, `l1_hits = 9/10`, 100% hash affinity |
| **Monolithic `OverlayIsolatedRunner`** | Host `fuse-overlayfs` | **8.4 ms** (8–9 ms) | `0 ms` | Zero-network local CoW workspace (`9.4 ms` Tier 0 hybrid) |
| **Monolithic `FirecrackerRunner`** | Hardware KVM (`6.1.102`) | **52.6 ms** (46–58 ms) | `4.4 ms` | Snapshot memory restore + `AF_VSOCK` exec |
| **K8s Pool B — Kata `SandboxWarmPool`** | Ephemeral VM (`6.18.62`) | **53.6–71.0 ms** | **23.6–37.0 ms** | Persistent HTTP/TLS client (**`14.3×`** faster than `337.1 ms` `kubectl`; warm Suite A avg `53.6 ms` / `49–59 ms`, up to `71.0 ms` under repeated bursts) |
| **Model C — Live Burst (`8 × 350 ms`)** | `1 → 4` live auto-scale | **1,474 ms** (vs `2,827 ms`) | Live Pod join | `queued_steps = 7` scaled out (`710 ms` when 4 Pods pre-warmed) |

*(See [RFC-002: Distributed Workers & Multi-Tier Kubernetes](./RFC-002-DISTRIBUTED-K8S.md) for the consistent-hash + least-loaded algorithm and gRPC wire flow.)*

---

## 6. Ecosystem Comparison & Threats to Validity

| Dimension | GitHub Actions (Hosted) | GitHub ARC (Self-Hosted K8s) | Tekton / Woodpecker | Sumex (`v0.2.0` / Benchmarked Baseline) |
| :--- | :--- | :--- | :--- | :--- |
| **Operational Model** | Zero-ops cloud SaaS | Self-hosted K8s runner controller | Self-hosted K8s CRDs / container steps | Self-hosted Control Plane + optional Pool A/B K8s |
| **Uncommitted Diff / MCP Loop** | Requires commit + push | Requires commit + push | Primarily webhook / commit driven | **Sub-second local TUI (`sumex watch`) & `/mcp`** |
| **Unchanged Warm Service Cost** | `10–22 s` VM boot + checkout + cache restore | Seconds (Pod schedule + `git fetch`) | Container boot + workspace/PVC mount | **`0 ms` (`EXACT_CAS`)** |
| **AST Semantic Early Cutoff** | None | None | None | **Built-in `tree-sitter` (`rust`, `typescript/tsx`, `python`, `go`, `java` in `v0.2.0`; `rust`/`typescript` in `v0.1.0` baseline)** |
| **Shared Filesystem Requirement** | None | Ephemeral Pod disk / optional PVC | Often relies on shared `RWX` PVCs | **None (`FetchBlobs` SHA-256 delta sync, `4.4 ms`)** |
| **Risk-Tiered Sandbox Routing** | Dedicated cloud VM per job | Uniform runner Pod / Kata scale set | Container per task/step | **Dynamic per-step: Overlay / Pool A / Firecracker / Kata Pool B** |
| **AI Agent Diagnostics** | Raw console text | Raw console text | Raw console text | **Structured JSON (`>80%–98%` token compression)** |

### Threats to Validity & Scope Limitations

1. **Single-Host Loopback vs. Cross-Node Network Latency:** All Kubernetes topologies (`Suites A–D`) ran on one physical 32-thread host with NVMe storage. On multi-node clusters across racks or availability zones, first-time Cold `FetchBlobs` transfers (`9,966` blobs) incur physical network latency (mitigated by `fetch_lock` singleflight coalescing), whereas Warm commits sync only modified blobs (`1` blob on CharlesCD).
2. **Workstation IPC vs. Multi-Tenant Cloud VMs:** To prevent unthrottled single-core frequency and 32-thread differences from skewing comparisons, `Suites C & D` throttled Sumex nodes via `CPUQuota=400%`, proving **`1.8×`** faster Cold builds even with **`8` total vCPUs vs `~28` cloud vCPUs**.
3. **AST Language Scope (`v0.1.0` Baseline vs. `v0.2.0`):** The benchmark sweeps above reflect the `v0.1.0` baseline, where `ast_early_cutoff` supported **Rust** and **TypeScript/TSX** only. Starting in **`v0.2.0`** ([`#68`](https://github.com/fike/sumex/issues/68)), built-in `.scm` packs cover **5 languages**: Rust, TypeScript/TSX, Python, Go, and Java (with Kotlin and other languages falling back to `EXACT_CAS` and persistent `ToolchainCacheLayout` caches unless loaded via `wasm-grammars`).
4. **Pipeline Portability & KVM Requirements:** Workflows execute `.sumex/pipeline.ts` inside `oxc + rquickjs` (imported from YAML via `sumex import-gha`) rather than running third-party JavaScript Marketplace Actions natively. Hardware microVMs (`FirecrackerRunner` / Kata `kata-clh-runtime-rs`) require Linux `/dev/kvm`; environments without KVM fall back cleanly to `OverlayIsolatedRunner` or non-root containers.

---

## 7. Key Takeaways

1. **Ephemeral VM overhead dominates microservice CI:** Even with warm `actions/cache`, Go services spent **87%–96%** of GitHub Actions wall time provisioning VMs, checking out code, and restoring caches.
2. **`AST_EARLY_CUTOFF` unlocks sub-second agent loops:** Comment and internal implementation edits leave normalized TypeScript AST signatures intact, pruning `52.0 s` of Node/Jest work to `0.00 s` while re-scanning `3,373` files for SAST in `0.54 s`.
3. **Hybrid and K8s tiers scale when concurrency saturates:** On `4-vCPU` nodes, K8s/Hybrid cuts single-PR cold time by **`1.57×–1.61×`** and slashes 4-PR swarm latency by **`1.58×–2.59×`** while keeping L1 warm delta syncs at **`4.4 ms`**.
4. **Tiered isolation balances speed and zero-trust security:** Trusted pre-PR iterations stay in rootless Overlay (`8.4 ms`) or Pool A warm Pods (`4.4 ms`), while `High`-risk patches and `release` builds automatically dispatch to single-use Firecracker (`52.6 ms`) or Kata (`53.6 ms`) hardware microVMs.
