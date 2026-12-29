# RFC-002: Remote Distributed Workers & Multi-Tier Kubernetes Execution (`Pool A + Pool B + Model C + Firecracker`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Implemented & Empirically Benchmarked (`v0.2.0`)
- **Audience & Further Reading:** Architecture design for distributed cluster execution and multi-tier scheduling. For a plain-English introduction before reading protocol details, see [Execution Tiers, Worker Pools & MicroVM Isolation](./explanation/isolation-and-execution-tiers.md); for deployment steps and `values.yaml` examples, see [Docker Compose, Multi-Tier Kubernetes & Helm](./how-to/distributed-kubernetes.md); for term definitions (`Pool A`, `Pool B`, `Model C`, `L1 CAS`, `ConsistentHashRing`), see the [Glossary](./reference/glossary.md) and [CharlesCD Benchmark](./BENCHMARK-CHARLESCD.md).

---

## 1. Context & Architectural Thesis

Single-node execution scales vertically up to one host's CPU, memory, and local `/dev/kvm` slots. To scale Sumex horizontally across Kubernetes clusters without losing sub-second speculative CI feedback, three **complementary** execution layers operate together:

1. **Pool A — Warm Long-Lived Workers (`RemoteWorkerPoolRunner`):**
   - Persistent `sumex-worker` Pods with isolated local L1 CAS (`emptyDir` / NVMe), avoiding shared filesystems (`RWX` NFS/EFS).
   - **Consistent Hashing (`ConsistentHashRing`, 64 virtual nodes) + Least-Loaded (`(load_milli, ring_rank)`):** routes sequential runs for a `repo_id` back to the same affinity worker (`blobs_fetched = 1`), while spreading parallel wave steps evenly (`2 / 3 / 2`) across free peer Pods instead of packing all slots onto Pod #1.
   - **Singleflight L1 Coalescing (`fetch_lock`) & Atomic Slot Spillover:** concurrent wave steps landing on a cold worker coalesce blob transfers (1× download instead of N×), and waves exceeding a worker's `max_slots` spill immediately along the ring to peer Pods.
   - **Firecracker Tier on Bare-Metal / Nested KVM Nodes:** `sumex-worker --runner firecracker` provides hardware KVM isolation (`~61 ms` E2E, `~5 ms` snapshot boot) inside Pool A when `/dev/kvm` is exposed to the Pod.

2. **Pool B — Zero-Trust Ephemeral Pods (`K8sSandboxPoolRunner`):**
   - Integrates `kubernetes-sigs/agent-sandbox` (`SandboxWarmPool` + `SandboxClaim`) with `RuntimeClass: kata-clh-runtime-rs` via a persistent HTTP/TLS client (`reqwest::Client`) — avoiding `kubectl` subprocess overhead.
   - Claims one pre-warmed Kata microVM Pod per step, runs `WorkerNodeService::ExecuteRemoteStep` in passive mode (`--control-plane-url` omitted), and deletes the `SandboxClaim` immediately upon completion (single-use sterile VM + dedicated Kubernetes `NetworkPolicy`).

3. **Model C — Elastic Horizontal Autoscaling:**
   - `GET /cluster/status` exposes live `queued_steps`, `total_workers`, `total_slots`, `in_flight_slots`, and per-worker telemetry.
   - When all active slots are saturated, `WorkerRegistry::acquire_worker_slot` increments `queued_steps` and suspends callers on `tokio::sync::Notify`, waking them immediately as finished slots free up or newly scaled Pods call `RegisterWorker`.

### Automatic Multi-Tier Routing (`TieredClusterRunner`)

| Signal (`StepDispatchContext` / `StepSpec`) | Selected Tier | Rationale |
| :--- | :--- | :--- |
| `isolation: "warm"` | **Pool A** (`sumex-worker-warm`) | Explicit developer/pipeline preference for warm incremental cache |
| `isolation: "ephemeral_vm"` | **Pool B** (`SandboxWarmPool` Kata) | Explicit hermetic single-use microVM request |
| `isolation: "auto"` + `RiskLevel::High` | **Pool B** | Untrusted / high-risk diff (e.g. removed assertions, agent `.sumex/` edits) |
| `isolation: "auto"` + `Stage::Release` | **Pool B** | Hermetic build & SLSA v1.0 provenance isolation |
| `isolation: "auto"` + `Low/Medium` non-release | **Pool A** | Sub-`10 ms` L1 delta sync for rapid pre-PR iteration |

---

## 2. Protocol & Zero-Shared-Filesystem Data Flow

```text
SumexEngine (Control Plane + CAS L2 + PolicyEngine)
   │
   ├─[Low Risk / Pre-PR]──▶ RemoteWorkerPoolRunner (Consistent Hash + Spillover)
   │                             └─▶ Pool A Pod (`sumex-worker` + L1 CAS + Overlay/Local/Firecracker)
   │                                    └── FetchBlobs(missing SHA-256) ──▶ Control Plane WorkerRegistryService
   │
   └─[High Risk / Release]─▶ K8sSandboxPoolRunner (`SandboxClaim` -> `podIP` -> `ExecuteRemoteStep` -> `DELETE`)
                                 └─▶ Pool B Pod (`SandboxWarmPool` + `kata-clh-runtime-rs` `6.18.62`)
```

- Every workspace path received by `sumex-worker` is validated via `sanitize_rel_path` (rejecting empty, absolute, and `..` traversal components), and every fetched blob is SHA-256 verified via `L1CasStore::put_verified` before materialization.
- Workers self-heal against Control Plane restarts via bounded infinite registration retry and automatic re-registration on stale heartbeats.

---

## 3. Empirical Benchmark Results (Kubernetes Single-Node Cluster)

### Suite A: Sandboxing, L1 Sync, Multi-Tier Routing & Elastic Burst (`v0.2.0+` post-fix, 5 runs/metric)

| Execution Mode / Scenario | Kernel / Runtime | Avg E2E (Min – Max) | Boot / Claim Time | Proof / Telemetry |
| :--- | :--- | ---: | ---: | :--- |
| **Local (`--kernel-isolation off`)** | Host process (`7.0.0-48`) | **3.8 ms** (3–6 ms) | `0 ms` | `EXACT_CAS = 2 ms` |
| **Local (`--kernel-isolation best-effort`)** | Landlock + `seccomp` + cgroup | **72.4 ms** (66–75 ms) | `0 ms` | `+68.6 ms` sandbox overhead (`EXACT_CAS = 3 ms`) |
| **Monolithic `OverlayIsolatedRunner` (`ki=off`)** | Host `fuse-overlayfs` | **24.8 ms** (24–26 ms) | `0 ms` | `EXACT_CAS = 3 ms` (`97.4 ms` default `best-effort`) |
| **Monolithic `FirecrackerRunner` (`v1.18.0`)** | Hardware KVM (`6.1.102`) | **61.2 ms** (51–68 ms) | **4.8 ms** | MicroVM snapshot restore; `sleep 1` = `1,053 ms` |
| **K8s Pool A — Warm L1 Delta Sync** | K8s Pod + `emptyDir` L1 | **5.6 ms** (4–8 ms) | `0 ms` | `blobs_fetched = 1`, `l1_hits = 10/11`, 100% hash affinity |
| **K8s Pool A — Cold L1 Sync (11 blobs)** | K8s Pod + `emptyDir` L1 | **55.0 ms** | `0 ms` | `blobs_fetched = 11`, `l1_hits = 0` |
| **K8s Pool A — 3-Step Parallel Fan-Out** | 3 Pods (`max_slots=1`, 250 ms work) | **300.0 ms** | `0 ms` | Spillover across all 3 distinct Pods concurrently |
| **K8s Pool B — `SandboxWarmPool` Kata (Single-Use)** | `kata-clh-runtime-rs` (`6.18.62`) | **114.4 ms** (111–121 ms) | **28.0 ms** (26–32 ms) | 5 unique Kata Pods (`2.9×` faster than `337.1 ms` `kubectl`) |
| **K8s Pool B — Run-Scoped Lease (`#245`)** | Reused Kata VM per `run_id` | **186.0 ms** (3 steps) | `h1=70 ms`, **`h2=0 ms`**, **`h3=0 ms`** | `risk=HIGH`; zero claim overhead on steps 2..N |
| **Model C — Burst 8 × 350 ms (`1` worker fixed)** | 1 Pod (`max_slots=1`) | **3,058 ms** | — | Serialized across 1 Pod (`peak_queued = 7`) |
| **Model C — Elastic Burst (`1 -> 4` live scale)** | Auto-scale on `queued_steps > 0` | **1,535 ms** | Live Pod boot | **`1.99×`** vs. fixed `1` worker (`peak_queued = 7`) |
| **Model C — Pre-Warmed (`4` workers)** | 4 Pods (`max_slots=1`) | **724.7 ms** | — | **`4.22×`** parallel speedup |

### Suite B: CharlesCD Polyglot Benchmark (`v0.2.0+`, 8 Jobs, Zero Workarounds)

Workload: `compass`, `gate`, `hermes` (Go 1.26), `butler-core` → `butler-tests` (Node 22 / TS + 65 Jest, sound `ast_early_cutoff: typescript`), `villager` (Java 17 Maven), `moove` (Kotlin/Java Maven), and `sast-uirapia` (`v0.4.0`). Zero shared filesystem between Control Plane and Pool A Pods (all files fetched over gRPC `FetchBlobs` into isolated Pod `emptyDir`).

| Platform / Topology | Cold Wall (Job Time) | `go_fix` Wall | Pure Warm (`8/8 EXACT_CAS`) | Warm + Sound AST | Network / L1 Cache Efficiency |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **GitHub Actions (`ubuntu-latest`, 8 VMs)** | 121.0 s (`444.0 s`) | 104.0 s | 135.0 s\* | 106.0 s (`281.0 s` job) | 8 fresh VMs (`~32` vCPUs) |
| **Sumex Local (`overlay`, `ki=off`)** | **29.02 s** (`63.84 s`, `4.2×`) | **1.17 s** (`88.9×`) | **0.27 s** (`0.09 s` repeat) | **8.46 s** (`12.5×`) | `5` `EXACT_CAS` + `butler-core` + `AST_EARLY_CUTOFF` (`0 ms`) |
| **Sumex Hybrid (`Tier 0 + 3 Pool A Pods`)** | **42.44 s** (`109.25 s`, `2.9×`) | **2.31 s** (`45.0×`) | **0.18 s** (`750×`) | **8.94 s** (`11.9×`) | Cold: `1,971` blobs (`5` local / `3` K8s); Warm/AST: **`0` blobs** |
| **Sumex Distributed K8s (`3` Pods × `max_slots=3`)** | **36.63 s** (`117.12 s`, `3.3×`) | **6.04 s** (`17.2×`) | **0.34 s** (`397×`, `0` blobs) | **9.68 s** (`11.0×`) | Cold: **`3,143` blobs** (`3.2×` less vs `v0.1.0`); NestJS AST: **`9.06 s`**, **`3` fetched / `1,826` L1 hits (`99.84%`)** |

*\*GHA `c3` captured a transient `135.0 s` `gate` runner spike. Post-fix K8s runs required zero workarounds (no `MAVEN_OPTS` override, non-detached repo, UID `10001 → 1000` `safe.directory` fixed).*

### Suite C: Horizontal Concurrency Bottleneck & Multi-PR Swarm (CharlesCD, 8 Jobs, `4 vCPUs/Pod`, `max_slots=1`)

#### C1 — Single-Run Cold Scaling (`1 → 2 → 4 → 7` Pods × `4 vCPUs`) vs Monolithic `4 vCPU` (`CPUQuota=400%`)

| Topology | Total vCPUs | Wall-Clock (Cold) | Total Job Time | Peak In-Flight / Queued | Speedup vs K8s `1W` | Speedup vs Mono `4 vCPU` |
| :--- | :---: | ---: | ---: | :---: | :---: | :---: |
| **Monolithic `4 vCPU` (`CPUQuota=400%`)** | 4 | **78.44 s** | 190.31 s | — | 1.22× | 1.00× |
| **K8s `1` Worker (`max_slots=1`)** | 4 | **96.00 s** | 93.92 s | `1 / 6` | 1.00× | 0.82× |
| **K8s `2` Workers (`max_slots=1`)** | 8 | **68.66 s** | 105.19 s | `2 / 5` | **1.40×** | **1.14×** |
| **Hybrid `4 vCPU` + `1` Pod** | 8 | **85.22 s** | 103.86 s | `1 / 5` | 1.13× | 0.92× |
| **K8s `4` Workers (`max_slots=1`)** | 16 | **60.91 s** | 127.16 s | `4 / 3` | **1.58×** | **1.29×** |
| **K8s `7` Workers (`max_slots=1`)** | 28 | **60.14 s** | 135.27 s | `7 / 0` | **1.60×** | **1.30×** |

*Amdahl's Law in practice:* on `4 vCPUs`, the serial `butler-core` → `butler-tests` chain sets a **`~60 s` floor** once concurrency reaches `4–7` workers, while **`8` vCPUs (`68.66 s`) still beat GHA's `~32` vCPUs (`121.0 s`) by `1.76×`**. Extra workers convert directly into **multi-PR throughput** (`C2`).

#### C2 — Simultaneous 4-PR Swarm (`compass`, `gate`, `hermes`, `villager` + 4 × `sast-uirapia` = 8 Concurrent Jobs)

| Topology | Swarm Wall-Clock (4 PRs) | Avg Latency per PR | Worst PR Latency | Peak Queued | Avg PR Speedup vs `1W` |
| :--- | ---: | ---: | ---: | :---: | :---: |
| **K8s `1` Worker (`4 vCPUs`, `max_slots=1`)** | **12.40 s** | **9.44 s** | 12.32 s | 7 | 1.00× |
| **K8s `4` Workers (`16 vCPUs`, `max_slots=1`)** | **11.99 s** | **7.27 s** | 11.75 s | 4 | **1.30×** |
| **K8s `7` Workers (`28 vCPUs`, `max_slots=1`)** | **12.83 s** | **9.71 s** | 12.68 s | 1 | `0.97×` *(cold `GOCACHE` on new Pods)* |
| **Monolithic `4 vCPU` (`overlay`)** | **10.24 s** | **5.28 s** | 10.22 s | 0 | — *(local `4-vCPU` baseline)* |
| **Hybrid `4 vCPU` + `3` Pool A Pods** | **10.72 s** | **5.53 s** | 10.64 s | 4 | **1.71×** *(Go PRs `1.58–1.81 s`)* |

> [!NOTE]
> `StepManifestFilter` trims cold worker downloads **`3.2×` (`9,966` in `v0.1.0` → `3,143` blobs in `v0.2.0+`)**, while read-only `/etc/ld.so.cache` (`java -version` `11.0 s → 0.26 s`) and `ToolchainCacheLayout` (Maven `file-lock` + `file-gav` NameMapper) keep cold JVM/Go/Node builds fast inside non-root UID `10001` worker containers.
