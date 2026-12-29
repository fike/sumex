# Sumex vs GitHub Actions — Polyglot Benchmark (CharlesCD)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This study compares **Sumex (`v0.2.0+`, post-`#400` fixes)** against **GitHub Actions** on the open-source **[CharlesCD](https://github.com/ZupIT/charlescd)** monorepo. The workload runs **8 parallel CI jobs** across Go, Node/TypeScript, Java, Kotlin, and static security scanning (`uirapia v0.4.0`).

> [!TIP]
> **TL;DR for First-Time Readers (8-Job Polyglot Monorepo):**
>
> - **Pure Warm edit (e.g., `README.md`):** **`0.27 s`** local (`0.09 s` repeat) / **`0.34 s`** K8s vs. **`135.0 s`** on GitHub Actions (**`500×`** faster wait).
>
> - **Single-service Go fix (`gate`):** **`1.17 s`** local vs. **`104.0 s`** on GitHub Actions (**`88.9×`** faster wait, **`248×`** less compute).
>
> - **Warm + Sound AST edit (TypeScript comment):** **`8.46 s`** local (`8.56 s` NestJS with Landlock) / **`9.06–9.68 s`** K8s vs. **`106–142 s`** on GHA (`butler-core` rebuilds honestly while **`65` Jest tests skip in `0 ms`**).
>
> - **5-commit workflow & Clean-CAS Cold:** **`47.33 s`** total wait vs. **`608.0 s` (`10m 08s`)** on GHA (**`12.8×`** faster, **`20.8×`** less compute). Cold builds finish in **`29.02 s`** local / **`36.63 s`** K8s (**`3.2×`** fewer blobs than `v0.1.0`) vs. **`121.0 s`** GHA.

> [!NOTE]
> **Why `v0.2.0+` Numbers Differ From `v0.1.0`:**
>
> - **`v0.1.0` (`7` jobs):** Allowed a step's own `inputs` (`butler`) to trigger `AST_EARLY_CUTOFF` directly (`0.85 s`).
>
> - **`v0.2.0+` (`8` jobs, sound boundary):** Splits `butler` into `butler-core` → `butler-tests`. Self-step `inputs` always hash exact bytes; downstream consumers skip in `0 ms` via upstream `interface_inputs` ([Caching & AST Early Cutoff](./explanation/caching-and-ast-cutoff.md#2-tree-sitter-ast-early-cutoff)). See **Section 7** for the full `v0.1.0 → v0.2.0+` comparison.

---

## 1. Methodology, Hardware & Plain-English Metric Guide

*(Terminology reference: [Glossary of Sumex Terms](./reference/glossary.md) and [Execution Tiers, Worker Pools & MicroVM Isolation](./explanation/isolation-and-execution-tiers.md). Suites span **A** micro-isolations, **B** clean-CAS topologies, **C/D** `4-vCPU` scaling and 4-PR swarms, and **E** new `v0.2.0+` capabilities.)*

### 1.1 Evaluated Environments

| Environment | Hardware / Runtime Configuration | Execution & Caching Model |
| :--- | :--- | :--- |
| **GitHub Actions (`ubuntu-latest`, 8 VMs)** | 8 parallel ephemeral cloud VMs (`~32` aggregate vCPUs; [`charlescd-bench-gha#3`](https://github.com/fike/charlescd-bench-gha/pull/3)) | Fresh VM per job + `actions/cache` restore/save over HTTPS |
| **Sumex Host (Unthrottled Baseline)** | Linux `x86_64` (`Ubuntu 26.04.1 LTS`, kernel `7.0.0-48-generic`, 32 threads, AMD-V/KVM, NVMe), Firecracker `v1.18.0` (guest `6.1.102`) | Local Control Plane + SQLite WAL & SHA-256 CAS + `OverlayIsolatedRunner` (`fuse-overlayfs`) |
| **Sumex `4-vCPU` Cgroup Parity** | Control Plane and/or Pods throttled via `CPUQuota=400%` (`4 vCPUs`, `8 GiB` RAM per node) | Removes 32-thread host bias for single-PR and 4-PR scaling (`Suites C & D`) |
| **Sumex Kubernetes Cluster** | Kubernetes `v1.35.6` (`containerd 2.1.6`), Kata `kata-deploy:4.4.0` (`kata-clh-runtime-rs`, guest `6.18.62`), `agent-sandbox v1.0.13` | Pool A persistent Pods (`emptyDir` L1 CAS, zero shared NFS) + Pool B Kata microVMs |

### 1.2 Evaluated Polyglot Workload (`8` Parallel Jobs)

All `v0.2.0+` suites run the exact same **8-job CharlesCD DAG** (`Go 1.26`, `Node 22`, `Java 17`, `Kotlin`, and AppSec scanning):

- **`compass`, `gate`, `hermes`** (Go 1.26): build + `go test`
- **`butler-core`** (Node 22 / TypeScript): `npm ci && npm run build` (own `inputs`: always exact-hashed)
- **`butler-tests`** (Node 22 / `65` Jest tests): `depends_on: ["butler-core"]` with `ast_early_cutoff: { enabled: true, languages: ["typescript"] }`
- **`villager`** (Java 17 / Maven): `mvn -B -q test`
- **`moove`** (Kotlin + Java 17 / Maven): `mvn -B -q test-compile` (`6` submodules)
- **`sast-uirapia`** (`uirapia v0.4.0`): static security, secrets, reachable SCA, and IaC scan across `3,373` upstream source files

### 1.3 Plain-English Guide to the Metrics

> [!IMPORTANT]
> **Reading Speed vs. Compute Cost:**
>
> - **Wall-Clock E2E:** How long a developer waits from submitting a patch until all DAG steps, policy checks, and provenance finish.
>
> - **Total Job Time (Runner-Seconds):** Sum of active step durations across all parallel jobs — the compute budget billed by cloud CI.
>
> - **Pure Warm (`EXACT_CAS`, `0 ms` step compute):** Unchanged inputs, command, and env replay immediately from the L2 Action Cache without launching a process.
>
> - **Warm + Sound AST (`AST_EARLY_CUTOFF`, `0 ms` downstream test):** When only comments or private code change inside an upstream library, the library rebuilds while `tree-sitter` proves public signatures match and skips downstream tests.
>
> - **L1 CAS Delta Sync (`5.6 ms` E2E):** Remote Pool A Pods reuse local `emptyDir` blobs and fetch only changed SHA-256 deltas via gRPC (`FetchBlobs` + `StepManifestFilter`), avoiding `git clone` and shared `RWX` NFS.

---

## 2. 5-Commit Developer Workflow A/B (`v0.2.0+`, 8 Jobs)

This benchmark replays a realistic 5-commit loop against persistent local Control Plane CAS (`OverlayIsolatedRunner --kernel-isolation off`) versus fresh GitHub Actions runners (`ubuntu-latest`, 8 VMs).

![Direct 1x1 Comparison: GitHub Actions vs Sumex (8 Jobs)](./assets/benchmark-sumex-vs-gha-direct.svg)

| Commit / Scenario | `v0.1.0` GHA (`7j`) | `v0.1.0` Sumex (`7j`) | `v0.2.0+` GHA (`8j`) | `v0.2.0+` Sumex (`8j`) | Speedup vs. GHA `v0.2.0+` |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **`c1` · Cold Full Build** (first run, empty CAS) | 80.0 s | 20.20 s | **121.0 s** (`444.0 s` job) | **29.02 s** (`63.84 s` job) | **4.2× wall / 7.0× job** |
| **`c2` · Targeted Go Fix** (edited `gate/cmd/main.go`) | 104.0 s | 2.38 s | **104.0 s** (`273.0 s` job) | **1.17 s** (`1.10 s` job) | **88.9× wall / 248× job** |
| **`c3` · Pure Warm** (edited `README.md`, `8/8 EXACT_CAS`) | 116.0 s | 1.16 s | **135.0 s**\* (`391.0 s` job) | **0.27 s** (`0.09 s` repeat) | **500× wall / ∞ job** |
| **`c4` · Warm + Sound AST #1** (`butler/src/main.ts` comment) | 85.0 s | 18.69 s | **106.0 s** (`281.0 s` job) | **8.46 s** (`8.17 s` job) | **12.5× wall / 34.4× job** |
| **`c5` · Warm + Sound AST #2** (`butler/src/main.ts` comment) | 98.0 s | 1.79 s | **142.0 s** (`303.0 s` job) | **8.41 s** (`8.14 s` job) | **16.9× wall / 37.2× job** |
| **Cumulative (`5` commits) · Wall-Clock Wait** | 483.0 s | 44.22 s | **608.0 s** (`10m 08s`) | **47.33 s** | **12.8× faster wall** |
| **Cumulative (`5` commits) · Total Job Time** | ~1,523 s | 68.46 s | **1,692.0 s** (`28.2 min`) | **81.25 s** | **20.8× less compute** |

*\*In `c3`, GHA's `gate` job hit a transient `135.0 s` runner spike (`work=131 s`, `ovh=4 s`). During the original 5-commit capture, GHA `sast-uirapia` exited early in `4–11 s` due to missing `--strip-components=1`; after fixing extraction, the follow-up `8/8` green run passed `sast-uirapia` in **`7 s`** (no impact on the `104–142 s` critical path).*

**Soundness proof (no false-green skips):**

- **Internal comment (`butler/src/main.ts`):** `5` unchanged services hit `EXACT_CAS` (`0 ms`); `butler-core` rebuilds (`7.93 s`); **`butler-tests` skips in `0 ms` (`AST_EARLY_CUTOFF`)**.
- **NestJS framework class (`http-exception.filter.ts`, post-`#400` Fix `#5`):** Comment edit skips `butler-tests` in `0 ms` (**`8.56 s`** local default `best-effort` / **`9.06 s`** K8s).
- **Breaking public export:** Adding `export function benchSignatureProbe(): void {}` immediately invalidates `butler-tests` (`NONE`, runs live).

---

## 3. Per-Service Breakdown (Where Every Second Goes)

On GitHub Actions, every warm job still allocates a fresh cloud VM, clones Git, and restores caches. On Sumex, unchanged services finish in **`0.00 s`**, and only the edited library (`butler-core`) plus fast live SAST execute during `c4`.

![Per-Service Breakdown: Warm + Sound AST Cycle (8 Jobs)](./assets/benchmark-services-warm-ast.svg)

| Service (Stack) | GHA Cold (`c1`, Work + Ovh) | Sumex Cold (`c1`) | GHA `c4` Total | Sumex `c3` (Pure Warm) | Sumex `c4` (Warm + AST) | Sumex `c4` Cache Outcome |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`moove`** (Kotlin/Java 17) | 93.0 s *(87 + 6)* | **21.96 s** | 94.0 s | **0.00 s** | **0.00 s** | `EXACT_CAS` |
| **`butler-core`** (Node 22 / TS) | 68.0 s *(61 + 7)* | **12.55 s** | 38.0 s | **0.00 s** | **7.93 s** | `NONE` (own `inputs` changed) |
| **`butler-tests`** (Node 22 · 65 Jest) | 42.0 s *(36 + 6)* | **15.53 s** | 59.0 s | **0.00 s** | **0.00 s** | **`AST_EARLY_CUTOFF`** |
| **`villager`** (Java 17 / Maven) | 75.0 s *(65 + 10)* | **8.87 s** | 38.0 s | **0.00 s** | **0.00 s** | `EXACT_CAS` |
| **`gate`** (Go 1.26) | 66.0 s *(59 + 7)* | **1.18 s** | 18.0 s | **0.00 s** | **0.00 s** | `EXACT_CAS` |
| **`compass`** (Go 1.26) | 51.0 s *(44 + 7)* | **2.02 s** | 12.0 s | **0.00 s** | **0.00 s** | `EXACT_CAS` |
| **`hermes`** (Go 1.26) | 42.0 s *(36 + 6)* | **1.36 s** | 11.0 s | **0.00 s** | **0.00 s** | `EXACT_CAS` |
| **`sast-uirapia`** (`v0.4.0`, 3,373 files) | 7.0 s\* *(1 + 6)* | **0.36 s** | 11.0 s\* | **0.00 s** | **0.24 s** | Live re-scan |

*\*Original `c1`/`c4` GHA `sast-uirapia` exited `rc=127` before scanning; the fixed `8/8` green follow-up run completed `sast-uirapia` in **`7 s`** without altering the critical path.*

---

## 4. Clean-CAS Deployment Topologies (Local, Hybrid & Kubernetes)

To compare topologies fairly with zero cross-PR cache carry-over (**Suite B**), CAS was wiped before every Cold run across all **8 jobs**. Post-fix Kubernetes runs used **zero workarounds** (no `MAVEN_OPTS` override, non-detached repo, UID `10001 → 1000` `safe.directory` fix).

![Sumex Deployment Topologies vs GitHub Actions (8-Job Cold Build)](./assets/benchmark-topologies-overview.svg)

| Topology / Mode | Cold Wall-Clock (Job Time) | `go_fix` Wall | Pure Warm (`8/8 EXACT_CAS`) | Warm + Sound AST | Network / L1 Cache Telemetry |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **GitHub Actions (`ubuntu-latest`, 8 VMs)** | 121.00 s (`444.0 s`) | 104.0 s | 135.0 s\* | 106.0 s (`281.0 s` job) | 8 fresh ephemeral VMs (`~32` vCPUs) |
| **Sumex Local (`overlay`, `ki=off`)** | **29.02 s** (`63.84 s`, `4.2×`) | **1.17 s** (`88.9×`) | **0.27 s** (`0.09 s` repeat) | **8.46 s** (`12.5×`) | Zero-network CoW (NestJS `8.56 s` default Landlock) |
| **Sumex Distributed K8s (`3 Pool A Pods`)** | **36.63 s** (`117.12 s`, `3.3×`) | **6.04 s** (`17.2×`) | **0.34 s** (`397×`, `0` blobs) | **9.68 s** (`11.0×`) | Cold: **`3,143` blobs** (`3.2×` less vs `v0.1.0`); NestJS AST: **`9.06 s`**, **`3` fetched / `1,826` hits (`99.84%`)** |
| **Sumex Hybrid (`Tier 0 + 3 Pool A Pods`)** | **42.44 s** (`109.25 s`, `2.9×`) | **2.31 s** (`45.0×`) | **0.18 s** (`750×`) | **8.94 s** (`11.9×`) | Cold: `1,971` blobs (`5` local / `3` K8s); Warm/AST: **`0` blobs** |
| **Sumex Compact K8s (`2 Pods · 8 vCPU`)** | **68.66 s** (`105.19 s`, `1.8×`) | — | — | — | Just **`8` vCPUs** beating **`~32` cloud vCPUs** on GHA |

*\*Transient `gate` runner spike on GHA (`135.0 s`). On standalone `overlay` with default `--kernel-isolation best-effort`, Cold `8/8` ran in `81.41 s` when Jest workers were unbounded (`#401`, resolved in Section 8).*

### Why `3,143` Cold Blobs Beat `v0.1.0`'s `9,966` by `3.2×`

In `v0.1.0`, every worker downloaded nearly the entire monorepo (`9,966` blobs across 3 Pods). In `v0.2.0+`, **`StepManifestFilter`** trims each worker manifest to files matching declared `inputs`, `interface_inputs`, lockfiles, `workdir`, and symlinks — cutting cold network volume **`3.2×` to `3,143` blobs** (and cutting remote `sast-uirapia` to `43–44 ms`).

> [!TIP]
> **Container Cold-Start Lesson (`v0.1.0` Tuning Retained in `v0.2.0+`):** Read-only `/etc/ld.so.cache` (`java -version` `11.0 s → 0.26 s`) plus persistent `ToolchainCacheLayout` caches (including Maven 3.9+ `file-lock` + `file-gav` NameMapper) prevent cold dependency stalls while keeping step workspaces isolated in `emptyDir`.

---

## 5. Controlled `4-vCPU` Parity, Multi-PR Swarms & Isolation Overhead (`Suites A, C & D`)

To remove 32-thread host advantages, every node and Pod in `Suites C & D` was cgroup-throttled to **`4 vCPUs`** (`CPUQuota=400%`, `max_slots=1`, `8 GiB` RAM).

### 5.1 Single-PR Cold Scaling on `4-vCPU` Nodes (`C1` & `D3`, 8 Jobs)

| Topology (`4 vCPUs/node`, `max_slots=1`) | Total vCPUs | Wall-Clock (Cold) | Total Job Time | Peak In-Flight / Queued | vs. K8s `1W` | vs. Mono `4 vCPU` |
| :--- | :---: | ---: | ---: | :---: | :---: | :---: |
| **Monolithic `4 vCPU` (`overlay`, `ki=off`)** | 4 | **78.44 s** | 190.31 s | — | 1.22× | 1.00× |
| **K8s `1` Worker** | 4 | **96.00 s** | 93.92 s | `1 / 6` | 1.00× | 0.82× |
| **K8s `2` Workers** | 8 | **68.66 s** | 105.19 s | `2 / 5` | **1.40×** | **1.14×** |
| **Hybrid `4 vCPU` + `1` Pool A Pod** | 8 | **85.22 s** | 103.86 s | `1 / 5` | 1.13× | 0.92× |
| **K8s `4` Workers** | 16 | **60.91 s** | 127.16 s | `4 / 3` | **1.58×** | **1.29×** |
| **K8s `7` Workers** | 28 | **60.14 s** | 135.27 s | `7 / 0` | **1.60×** | **1.30×** |

**Amdahl's Law in plain English:** A single PR can never finish faster than its longest chain of dependent steps. With `butler-core` → `butler-tests` running serially on `4 vCPUs`, single-PR cold latency hits a **`~60 s` floor** at `4–7` workers — yet **`8` vCPUs (`68.66 s`) still beat GHA's `~32` vCPUs (`121.0 s`) by `1.76×`**.

### 5.2 Simultaneous 4-PR Concurrency Swarm (`8` Concurrent Jobs — `C2` & `D4`)

Running four concurrent microservice PRs (`compass`, `gate`, `hermes`, `villager` + `4 × sast-uirapia`) turns extra worker capacity directly into multi-PR throughput:

| Topology (`4 vCPUs/node`) | Swarm Wall-Clock (4 PRs) | Avg PR Latency | Worst PR Latency | Peak Queued | Avg PR Speedup vs. `1W` |
| :--- | ---: | ---: | ---: | :---: | :---: |
| **K8s `1` Worker (`4 vCPUs`)** | 12.40 s | 9.44 s | 12.32 s | 7 | 1.00× |
| **K8s `4` Workers (`16 vCPUs`)** | 11.99 s | **7.27 s** | 11.75 s | 4 | **1.30×** |
| **K8s `7` Workers (`28 vCPUs`)** | 12.83 s | 9.71 s | 12.68 s | 1 | `0.97×` *(cold `GOCACHE` on new Pods)* |
| **Monolithic `4 vCPU` (`overlay`)** | **10.24 s** | **5.28 s** | 10.22 s | 0 | — *(local `4-vCPU` baseline)* |
| **Hybrid `4 vCPU` + `3` Pool A Pods** | **10.72 s** | **5.53 s** | 10.64 s | 4 | **1.71×** *(Go PRs **`1.58–1.81 s`**)* |

### 5.3 Per-Step Sandbox Isolation & Elastic Burst (`Suite A`, Post-Fix, 5 Runs/Metric)

| Execution Mode / Sandbox Layer | Kernel / Isolation | Avg E2E (Min–Max) | Boot / Claim | Measured Telemetry |
| :--- | :--- | ---: | ---: | :--- |
| **Local (`--kernel-isolation off`)** | Host process | **3.8 ms** (3–6 ms) | `0 ms` | `EXACT_CAS = 2 ms` |
| **K8s Pool A — Warm L1 Delta Sync** | Pod + `emptyDir` | **5.6 ms** (4–8 ms) | `0 ms` | `1` blob / `10` L1 hits, 100% hash affinity *(cold 11 blobs: `55.0 ms`; fan-out `3×250 ms`: `300.0 ms`)* |
| **Overlay (`--kernel-isolation off`)** | Host `fuse-overlayfs` | **24.8 ms** (24–26 ms) | `0 ms` | `EXACT_CAS = 3 ms` *(audit/provenance/diff checks included)* |
| **`FirecrackerRunner` (`v1.18.0`, post-fix)** | Hardware KVM (`6.1.102`) | **61.2 ms** (51–68 ms) | **4.8 ms** | `EXACT_CAS = 3 ms`; `sleep 1` = `1,053 ms` (no premature EOF) |
| **Local (`--kernel-isolation best-effort`)** | Landlock + `seccomp` + cgroup | **72.4 ms** (66–75 ms) | `0 ms` | `+68.6 ms` Linux kernel sandbox overhead (`EXACT_CAS = 3 ms`) |
| **Overlay (`--kernel-isolation best-effort`)** | CoW + Landlock + `seccomp` | **97.4 ms** (93–102 ms) | `0 ms` | Default Linux mode (`EXACT_CAS = 4 ms`) |
| **K8s Pool B — Kata Single-Use** | Ephemeral VM (`6.18.62`) | **114.4 ms** (111–121 ms) | **28.0 ms** (26–32 ms) | **`2.9×`** faster than `337.1 ms` `kubectl` claim; 5 unique VMs |
| **K8s Pool B — Run-Scoped Lease (`#245`)** | Reused VM per `run_id` | **186.0 ms** (3 steps) | `h1=70 ms`, **`h2=0 ms`**, **`h3=0 ms`** | `risk=HIGH`; zero claim overhead on steps 2..N |
| **Model C — Burst (`8 × 350 ms`)** | `1` fixed / `1→4` live / `4` warm | **3,058 / 1,535 / 724.7 ms** | Live Pod join | **`1.99×`** live scale-out; **`4.22×`** pre-warmed |

*(See [RFC-002: Distributed Workers & Multi-Tier Kubernetes](./RFC-002-DISTRIBUTED-K8S.md) for consistent-hash routing and gRPC wire details.)*

---

## 6. New `v0.2.0+` Capabilities Benchmark (`Suite E`)

Beyond raw CI job speed, `v0.2.0+` adds multi-language semantic caching, zero-PVC Rust acceleration inside air-gapped Kata VMs, stacked merge-queue validation, fast-lane scheduling, and polyglot log distillation.

| Capability | Test Scenario | Result | Practical Developer Impact |
| :--- | :--- | :--- | :--- |
| **5-Language Sound `AST_EARLY_CUTOFF`** | `10`-step repo (`Rust`, `TS/TSX`, `Python`, `Go`, `Java`) | **`5/5` hit `0 ms`** (`106 ms`) / **`5/5` invalidate** (`218 ms`) | Private edits skip downstream tests safely in all 5 languages |
| **Pool B Kata RO `sccache` WebDAV (`RFC-003`)** | 25 Rust crates offline in ephemeral Kata VM | **`4.71 s`** vs. `12.07 s` cold (**`2.56×` E2E / `2.76×` step**) | `25/25` cache hits, `0` new misses, strictly read-only |
| **Stacked `SpeculativeMergeQueue` (`#67`, `#303`)** | `3 × 500 ms` compatible concurrent patches | **`633.1 ms`** vs. `1,826.4 ms` seq (**`2.88×` faster**) | Tests stacked PR batches concurrently instead of one by one |
| **Cross-Run `concurrency_limits` + Fast-Lane (`#396`)** | `2 × 1 s` heavy runs + concurrent `priority: "fast"` | Heavy waits **`1,075 ms`**; fast waits **`10 ms`** (`208 ms` E2E) | Quick lint/docs checks never get stuck behind heavy builds |
| **`sumex-distill` Log Compression (`#68`)** | Real compiler & test failures | **`maven 95.6%`**, **`cargo 94.6%`**, **`tsc 88.7%`**, **`jest 75.3%`**, **`sarif 49.9%`** | Sends compact JSON + AST snippets to humans and AI agents |

---

## 7. What Changed from `v0.1.0` to `v0.2.0+` (Speed, Soundness & Security)

Comparing `v0.1.0` and `v0.2.0+` side by side highlights deliberate engineering trade-offs rather than regressions:

| Dimension | `v0.1.0` Baseline | `v0.2.0+` Post-Fix | Why It Changed (Plain English) |
| :--- | ---: | ---: | :--- |
| **Targeted Go Fix (`c2`)** | `2.38 s` | **`1.17 s` (`2.0×` faster)** | Faster planning, indexing, and cache dispatch |
| **Pure Warm (`c3`, `README.md`)** | `1.16 s` | **`0.27 s`** (`0.09 s` repeat, **`4.3×` faster**) | Instant `8/8 EXACT_CAS` replay with zero worker launches |
| **Warm + AST TypeScript Edit (`c4`)** | `0.85 s` *(unsound self-skip)* | **`8.46 s`** *(sound `butler-core` rebuild)* | Fixes `#63`: edited library always rebuilds; `65` Jest tests skip in `0 ms` |
| **K8s 3-Pod Cold Network Volume** | `9,966` blobs | **`3,143` blobs (`3.2×` less)** | `StepManifestFilter` sends only files each step declares |
| **5-Commit Speedup vs. GHA** | `10.9×` wall (`44.22 vs 483 s`) | **`12.8×` wall (`47.33 vs 608 s`)** | Faster warm/incremental steps widen the real-world gap vs. GHA |
| **Synthetic `/bin/true` Isolation** | `4.4–53.6 ms` | **`5.6–114.4 ms`** (`+1–60 ms`) | Real SLSA/audit checks + Linux Landlock/`seccomp` (`< 0.5%` on real builds); Pool B Lease cuts steps 2..N to **`0 ms`** |

- **Speed improved where developers wait most:** Untouched docs edits (`0.09–0.34 s`), targeted Go fixes (`1.17 s`), and K8s cold syncs (`3.2×` fewer blobs) all got dramatically faster.
- **Soundness replaced unsafe shortcuts:** Never trusting an edited package to skip its own build costs `~7.9 s` on `butler-core` while still skipping `65` Jest tests (`59 s` on GHA) in `0 ms`.
- **Security hardening stayed cheap:** Real sandboxing, hash-chained audit logging, and SLSA v1.0 provenance add milliseconds on `/bin/true` — negligible on real builds, and offset on multi-step Kata runs by **`0 ms` lease reuse** and **`2.56×` RO `sccache`**.

---

## 8. Ecosystem Comparison, Threats to Validity & Key Takeaways

| Dimension | GitHub Actions (Hosted) | GitHub ARC (Self-Hosted K8s) | Tekton / Woodpecker | Sumex (`v0.2.0+`) |
| :--- | :--- | :--- | :--- | :--- |
| **Operational Model** | Zero-ops cloud SaaS | Self-hosted K8s runner controller | Self-hosted K8s CRDs / containers | Self-hosted Control Plane + optional Pool A/B K8s |
| **Uncommitted Diff / MCP Loop** | Requires commit + push | Requires commit + push | Webhook / commit driven | **Sub-second local TUI (`sumex watch`) & `/mcp`** |
| **Unchanged Warm Service Cost** | `10–22 s` VM boot + checkout + cache | Seconds (Pod schedule + `git fetch`) | Container boot + PVC mount | **`0 ms` (`EXACT_CAS`)** |
| **AST Semantic Early Cutoff** | None | None | None | **`tree-sitter` across 5 languages (Rust, TS/TSX, Python, Go, Java)** |
| **Shared Filesystem Requirement** | None | Ephemeral disk / optional PVC | Often relies on `RWX` PVCs | **None (`FetchBlobs` delta sync, `5.6 ms` warm, `3,143` cold blobs)** |
| **Risk-Tiered Sandbox Routing** | Dedicated cloud VM per job | Uniform Pod / Kata scale set | Container per task/step | **Per-step: Overlay / Pool A / Firecracker / Kata Pool B** |
| **AI Agent Diagnostics** | Raw console text | Raw console text | Raw console text | **Structured JSON (`75%–95.6%` cut on build/test logs)** |

### Threats to Validity & Known Limitations

1. **Single-Host Loopback vs. Multi-Node Clusters:** All K8s suites ran on one 32-thread NVMe host. Cross-rack clusters add physical network latency to first-time Cold transfers (`3,143` blobs), while Warm/AST edits move only `0–111` blobs (`3` on NestJS AST).
2. **Workstation IPC vs. Multi-Tenant Cloud VMs:** `Suites C & D` cgroup-throttled Sumex nodes (`CPUQuota=400%`), showing **`8` total vCPUs (`68.66 s`) beating `~32` cloud vCPUs (`121.0 s`) by `1.76×`**.
3. **Resolved `#401` — Jest Slowdown Under Default `--kernel-isolation best-effort`:** Controlled toggles on a 32-thread Ubuntu 26.04 host (`butler-tests`, `65` Jest tests, `resources: { vcpus: 4, memory_mb: 2048 }`) proved Landlock + `seccomp-bpf` add `< 3%` overhead; the slowdown came from `cgroups v2` `cpu.max=4` + `memory.max=2048 MiB` colliding with Jest's `31` unbounded workers (`6,386 MiB` peak). Passing `--maxWorkers=4` (or `2`) restores near-parity speed under full `best-effort` isolation:

| Controlled Mode (`butler-tests`, `65` Jest tests) | E2E / Jest-Only | Peak RAM / Notes |
| :--- | ---: | :--- |
| `overlay` + `ki=off` (default `31` workers) | `13.89 s` / `9.55 s` | `6,386 MiB` peak, `0` throttles |
| `overlay` + Landlock `abi-v8` + `seccomp` only (cgroups degraded) | `13.35 s` / — | `< 3%` delta vs `ki=off` |
| `cgroups v2` `cpu.max=4` only (`31` workers) | — / `38.09 s` | `4.0×` slower, `345` throttles (`720.6 s`) |
| `cgroups v2` `memory.max=2048 MiB` (`31` workers) | `exit=-1` (`11.02 s`) | OOM-killed (`memory.oom.group=1`; `234` OOM events standalone) |
| `overlay` + `best-effort` FULL + **`--maxWorkers=4`** | **`15.24 s` / `10.87 s`** | `1,829 MiB` peak, `0` OOMs (`1.10×` vs `ki=off`) |
| `overlay` + `best-effort` FULL + **`--maxWorkers=2`** | **`14.86 s` / `10.06 s`** | `1,018 MiB` peak, `0` OOMs (`1.07×` vs `ki=off`) |
| `overlay` + `ki=off` + **`--maxWorkers=4`** | **`11.94 s` / `6.98 s`** | Faster than `31` unbounded workers |

   **Repeatable check:** Compare `sumex-server --runner overlay --kernel-isolation off` against `--kernel-isolation best-effort` (and `--sandbox-cgroup-parent /nonexistent` to isolate Landlock + `seccomp-bpf`) with and without `--maxWorkers=4`. `sumex validate` now warns on unbounded Jest steps (`UNBOUNDED_JEST_WORKERS`).
4. **GHA Reference Variance:** The original 5-commit capture omitted `--strip-components=1` on the `uirapia v0.4.0` tarball (`sast-uirapia` exited in `4–11 s`; fixed follow-up run passed `8/8` with `sast-uirapia` in **`7 s`**), and `c3` captured a hosted-runner spike (`gate` `135 s` vs. `10–18 s` typical).
5. **KVM & Pipeline Portability:** Sumex runs `.sumex/pipeline.ts` inside `oxc + rquickjs` (not Marketplace JS Actions). Firecracker/Kata require Linux `/dev/kvm`; hosts without KVM fall back cleanly to `overlay` or containers.

### Key Takeaways

1. **Pure Warm loops collapse to sub-second:** Untouched docs edits finish in **`0.09–0.34 s`** (`500×` faster than GHA), and single-service Go fixes take **`1.17 s`** (`88.9×` faster wall, `248×` less compute).
2. **Sound AST cutoff protects correctness and speed:** Editing a comment in TypeScript or NestJS rebuilds only the edited library (`~8 s`) while skipping **`65` Jest tests in `0 ms`** across all 5 supported languages.
3. **`StepManifestFilter` & `RFC-003` slash cluster overhead:** K8s cold network transfers dropped **`3.2×`** (`9,966 → 3,143` blobs) with **`99.84%`** warm L1 reuse, and remote RO `sccache` accelerates air-gapped Kata Rust builds **`2.56×`**.
4. **Tiered isolation stays fast and zero-trust:** Trusted loops run in **`5.6–24.8 ms`** (Pool A / Overlay), while untrusted or `release` jobs isolate in Firecracker (`61.2 ms` / `4.8 ms` restore) or Kata microVMs (`114.4 ms` / **`0 ms`** steps 2..N).
