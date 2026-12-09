# RFC-002: Remote Distributed Workers & Multi-Tier Kubernetes Execution (`Pool A + Pool B + Model C + Firecracker`)

- **Status:** Implemented & Empirically Benchmarked
- **Components:** `proto/sumex/v1/worker_plane.proto`, `crates/sumex-server/src/cluster.rs`, `crates/sumex-server/src/bin/sumex_worker.rs`, `deploy/k8s/sumex-multi-tier.yaml`

---

## 1. Context & Architectural Thesis

Single-node execution scales vertically up to one host's CPU, memory, and local `/dev/kvm` slots. To scale Sumex horizontally across Kubernetes clusters without losing sub-second speculative CI feedback, three **complementary** execution layers operate together:

1. **Pool A — Warm Long-Lived Workers (`RemoteWorkerPoolRunner`):**
   - Persistent `sumex-worker` Pods with isolated local L1 CAS (`emptyDir` / NVMe), avoiding shared filesystems (`RWX` NFS/EFS).
   - **Consistent Hashing (`ConsistentHashRing`, 64 virtual nodes):** routes a `repo_id` preferentially to the same worker so incremental runs only transfer modified SHA-256 blobs over gRPC (`FetchBlobs`).
   - **Singleflight L1 Coalescing (`fetch_lock`) & Atomic Slot Spillover:** concurrent wave steps landing on a cold worker coalesce blob transfers (1× download instead of N×), and waves exceeding a worker's `max_slots` spill immediately along the ring to peer Pods.
   - **Firecracker Tier on Bare-Metal / Nested KVM Nodes:** `sumex-worker --runner firecracker` provides hardware KVM isolation (`~50 ms` E2E, `~5 ms` snapshot boot) inside Pool A when `/dev/kvm` is exposed to the Pod.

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

### Suite A: Sandboxing, L1 Sync, Multi-Tier Routing & Elastic Burst (5 runs per metric)

| Execution Mode / Scenario | Kernel / Runtime | Avg E2E (Min – Max) | Boot / Claim Time | Proof / Telemetry |
| :--- | :--- | ---: | ---: | :--- |
| **Monolithic `OverlayIsolatedRunner`** | Host kernel (`7.0.0-48`) | **8.4 ms** (8–9 ms) | `0 ms` | Local CoW isolation |
| **Monolithic `FirecrackerRunner`** | Hardware KVM (`6.1.102`) | **52.6 ms** (46–58 ms) | `4.4 ms` (4–5 ms) | MicroVM snapshot restore |
| **K8s Pool A — Warm L1 Delta Sync** | K8s Pod + `emptyDir` L1 | **4.4 ms** (4–5 ms) | `0 ms` | `blobs_fetched = 1`, `l1_hits = 9/10`, 100% Consistent Hash affinity |
| **K8s Pool A — Cold L1 Sync (10 blobs)** | K8s Pod + `emptyDir` L1 | **6.0 ms** | `0 ms` | `blobs_fetched = 10`, `l1_hits = 0` |
| **K8s Pool A — 3-Step Parallel Fan-Out** | 3 Pods (`max_slots=1`, 250 ms work) | **260.0 ms** | `0 ms` | Spillover across 3 distinct Pods concurrently |
| **K8s Pool A — Pod + `FirecrackerRunner`** | K8s Pod + `/dev/kvm` (`6.1.102`) | **49–63 ms** steady *(108.8 ms avg incl. lazy slot)* | `5.6 ms` (4–6 ms) | Hardware KVM microVM inside K8s Pod |
| **K8s Pool B — `SandboxWarmPool` Kata** | K8s Pod + `kata-clh-runtime-rs` (`6.18.62`) | **53.6 ms** (49–59 ms) | **23.6 ms** claim (`22–25 ms`) | 5 unique single-use Kata Pods created & deleted (`14.3×` faster than `337.1 ms` via `kubectl`) |
| **Model C — Burst 8 × 350 ms (`1` worker fixed)** | 1 Pod (`max_slots=1`) | **2,827 ms** | — | Serialized across 1 Pod |
| **Model C — Elastic Burst (`1 -> 4` live scale)** | Auto-scale on `queued_steps > 0` | **1,474 ms** | Cold Pod boot included | `queued_steps = 7` observed; 4 Pods joined dynamically |
| **Model C — Pre-Warmed (`4` workers)** | 4 Pods (`max_slots=1`) | **710 ms** | — | Full `4.0×` parallel speedup |

### Suite B: CharlesCD Real-World Polyglot Benchmark (7 Jobs + Uirapia SAST, 3,382 Files)

Workload: `compass`, `gate`, `hermes` (Go 1.24), `butler` (Node/TS + 65 Jest tests, `ast_early_cutoff: typescript`), `villager` (Java 17 Maven), `moove` (Kotlin/Java Maven), and `sast-uirapia` (full repo scan). Zero shared filesystem between Control Plane and the 3 K8s `sumex-worker-warm` Pods (all files transferred over gRPC `FetchBlobs` into isolated Pod `emptyDir`).

| Platform / Topology | Cold Wall-Clock | Cold Tempo total dos jobs | Warm + AST Wall-Clock | Warm + AST Tempo total dos jobs | Network / Cache Efficiency |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **GitHub Actions (`ubuntu-latest`)** | 85.0 s | 415.0 s | 98.0 s | 256.0 s | Baseline |
| **Sumex Monolítico (`OverlayIsolatedRunner`)** | **24.43 s** (`3.5×` faster) | **60.00 s** | **0.85 s** (`115.3×` faster) | **0.61 s** | `WorkspaceFileIndex` + 5 `EXACT_CAS` + 1 `AST_EARLY_CUTOFF` |
| **Sumex Distribuído K8s (3 Pods, single-node test)** | **69.81 s** (`1.2×` faster) | **177.47 s** | **0.94 s** (`104.7×` faster) | **0.57 s** | Cold: `9,966` blobs (`fetch_lock` coalesced); Warm: **`1` blob fetched / `3,381` L1 hits (99.97%)** |

> [!NOTE]
> Em cluster single-node no laboratório, o Cold Run distribuído (`69.81 s`) sofre contenção de CPU entre os 3 Pods compartilhando a mesma máquina durante builds Maven/Kotlin (`moove` e `villager`). Em clusters Kubernetes multi-nó reais, cada Pod ocupa CPU/NVMe dedicados, aproximando o Cold Run do desempenho por nó enquanto mantém **`~0.94 s`** no Warm + AST distribuído.
