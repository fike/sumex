# Execution Tiers, Worker Pools & MicroVM Isolation

<!-- SPDX-License-Identifier: Apache-2.0 -->

CI/CD teams face a built-in tension between **developer speed** and **zero-trust security**:

- Waiting 15–30 seconds to provision a clean virtual machine on every local typo slows down TDD and autonomous AI coding loops.
- Running untrusted third-party pull requests or production release builds directly on a shared host process risks lateral movement, leaked host tokens, or noisy-neighbor interference.

Sumex lets a single `.sumex/pipeline.ts` span both ends of that spectrum—from **`4.4–8.4 ms`** Copy-on-Write or warm container execution on trusted inner loops to **`~53 ms`** single-use hardware-virtualized microVMs (`Firecracker` or Kubernetes `Kata Containers`) for `HIGH`-risk diffs and `release` builds.

### Why Risk-Tiered Isolation (and What Is a MicroVM)?

Instead of choosing between a **10–22 second cloud VM tax on every keystroke** or **running untrusted fork PRs on a shared host kernel**, **Risk-Tiered Isolation** routes each step according to trust and lifecycle stage: routine `pre_pr` steps stay on fast Copy-on-Write or warm container Pods (`Pool A`), while `HIGH`-risk diffs, `release` builds, and `isolation: "ephemeral_vm"` steps route into **MicroVMs**—lightweight KVM hardware virtual machines (`Firecracker` or `Kata Cloud Hypervisor`) that give every step a dedicated Linux kernel without full PC BIOS/PCI boot overhead. *(See [Why Risk-Tiered Isolation & What Is a MicroVM?](./why-these-technologies.md#6-why-risk-tiered-isolation-and-what-is-a-microvm).)*

![Why Risk-Tiered Isolation: Processes, Containers, MicroVMs, and Cloud VMs](../assets/diagram-containers-vs-microvms.svg)

If you are coming from GitHub Actions, GitLab CI, or Tekton, first read the naming decoder below so internal architectural terms (`Tier 0`, `Pool A`, `Pool B`, `Model C`) map immediately to concrete infrastructure.

---

## 1. Plain-English Naming Guide (Decoding `RFC-002` Terms)

Sumex's architecture documents and Helm values use short labels from [RFC-002](../RFC-002-DISTRIBUTED-K8S.md) alongside Rust runner type names:

| Documentation / RFC Term | Plain-English Meaning | `--runner` / Config Mapping |
| :--- | :--- | :--- |
| **`LocalIsolatedRunner`** | Direct child process with scrubbed env, process-group kill, and timeout | `sumex-server --runner local` |
| **`OverlayIsolatedRunner`** | Same as `local`, plus `fuse-overlayfs` / kernel Copy-on-Write filesystem layering | `sumex-server --runner overlay` |
| **`FirecrackerRunner`** | Hardware KVM microVM restored from snapshot over `AF_VSOCK` (Linux bare-metal/nested KVM) | `sumex-server --runner firecracker` (or on `sumex-worker`) |
| **Tier 0 (Local Spillover)** | Fast execution slots directly inside `sumex-server` before overflowing to remote workers | `sumex-server --runner hybrid` (`--local-slots`, `--local-vcpus`) |
| **Pool A (`RemoteWorkerPoolRunner`)** | Persistent, long-lived `sumex-worker` Pods with warm local L1 CAS and compiler caches | `sumex-server --runner cluster` (or spillover from `hybrid`) |
| **Pool B (`K8sSandboxPoolRunner`)** | Single-use ephemeral Kubernetes Kata microVM Pods claimed from a pre-warmed pool | `--runner k8s-sandbox`, or `cluster`/`hybrid` + `--k8s-warm-pool` |
| **Model C (Autoscaling)** | Horizontal autoscaling driven by live queued step count (`GET /cluster/status`) via KEDA | `workerPool.autoscaling.keda.enabled=true` in Helm |

---

## 2. Single-Host Execution Backends (`local`, `overlay`, `firecracker`)

### `local` and `overlay` (Sub-10 ms Developer & Trusted-CI Isolation)

Both `LocalIsolatedRunner` (`--runner local`) and `OverlayIsolatedRunner` (`--runner overlay`) are built for **sub-second local iteration and single-tenant trusted CI**:

- **What they enforce:**
  1. **Empty-base environment scrubbing (`env_clear()`):** Exposes only minimal OS defaults (`PATH`, `HOME`, `USER`, `CARGO_HOME`, `RUSTUP_HOME`, `TMPDIR`), optional `ToolchainCacheLayout` dirs, non-denied static `step.env`, and explicit `step.env_allowlist` variables (stripping all `SecretVault`, `GITHUB_TOKEN`, `AWS_*`, `SUMEX_*`, `LD_*`, and `DYLD_*` variables).
  2. **Workspace path containment:** Validates relative `workdir`, `inputs`, and `outputs` via `cap-std` / path canonicalization (resolving real paths so `../` or symlinks cannot escape).
  3. **Process-group teardown & timeout:** Launches steps in their own Unix process group (`pgid`) with `stdin` closed, `16 MiB` per-stream output bounds, shared `resources.timeout_ms` enforcement across `command`/`commands`, and `-pgid` `SIGKILL` cleanup (so child or background processes never leak after a timeout).
  4. **Copy-on-Write workspace layer (`overlay` only):** Uses rootless `fuse-overlayfs` (or kernel `mount -t overlay`) with an automatic filtered-copy fallback on macOS or containers lacking `/dev/fuse`. Declared `step.outputs` are copied back out on exit `0` before tearing down the overlay mount (`~8.4 ms` E2E overhead).
- **Linux kernel isolation (`overlay` default `best-effort`, opt-in on `local` via `--kernel-isolation`):**
  - On Linux, `OverlayIsolatedRunner` applies four defense-in-depth kernel layers in `best-effort` mode by default (`off` disables all; `strict` fails closed with `RunnerError::Sandbox` if any enabled layer cannot be enforced):
    1. **Cgroups v2 resource limits:** Creates a per-step cgroup under the nearest writable delegated parent (or `--sandbox-cgroup-parent`), writes `cpu.max`, `memory.max`, `memory.oom.group=1`, and `pids.max=2048` from `step.resources`, and kills/removes the cgroup on step exit.
    2. **Landlock filesystem confinement:** Grants RW access only to the canonical workspace root, a private per-step `TMPDIR`, the private `SUMEX_MUTANT_CACHE_OUT` parent directory (when granted on trusted writable steps), configured toolchain caches (`CARGO_TARGET_DIR`, `GOCACHE`, `GOMODCACHE`, `MAVEN_OPTS` `-Dmaven.repo.local`, `npm`/`bun`/`uv`/`pip`/`playwright`), narrow `$CARGO_HOME` subdirectories (online: `registry`, `git`, `.package-cache`, `.package-cache-mutate`; offline `CARGO_NET_OFFLINE=true|1`: non-symlink `registry/src`, `.package-cache`, `.package-cache-mutate`), and safe `/dev/{null,zero,full,urandom,random}` nodes; grants RO access to `$CARGO_HOME` itself (staging `advisory-dbs` into an ephemeral per-step RW directory when present so the original `$CARGO_HOME` stays RO), system runtime dirs, curated static non-PID `/proc` files (`/proc/{cpuinfo,meminfo,stat,uptime,loadavg,filesystems,version,cgroups}`, `/proc/sys/{kernel,vm}`) plus a per-child `/proc/self` rule bound after `fork()` (blocking cross-process `/proc/<pid>/environ` reads from same-UID helpers; container deployments should also mount `/proc` with `hidepid=2`), curated `/etc/*` entries (excluding `/etc/shadow`, `/etc/ssh`, `/etc/sudoers`, `/etc/kubernetes`), `PATH` entries, `RUSTUP_HOME`, `SUMEX_DIFF_FILE`, and `SUMEX_MUTANT_CACHE_SEED`.
    3. **Baseline `seccomp-bpf` denylist:** Enforces `PR_SET_NO_NEW_PRIVS`, verifies syscall architecture (`x86_64` / `aarch64`), and rejects high-risk syscalls (`ptrace`, `bpf`, module loading, `kexec_*`, `mount`/`pivot_root`/`chroot`/`setns`/`unshare`, keyring, `io_uring`, clock/hostname mutation) with `EPERM`.
    4. **Linux namespaces (optional network isolation via `--sandbox-isolate-network`):** Probes unprivileged userns + `uid_map` once before `fork()`; when permitted (or running as root), unshares mount (`MS_REC | MS_PRIVATE`), UTS, IPC, and optional loopback-only network namespaces.
  - **Graceful degradation matrix (`best-effort` mode):**

    | Host Condition | Degraded Layer | Still Enforced |
    | :--- | :--- | :--- |
    | Ubuntu `apparmor_restrict_unprivileged_userns=1` or `unprivileged_userns_clone=0` | `namespaces` | `cgroups` + `landlock` + `seccomp` |
    | Container without delegated writable cgroup v2 `cpu`/`memory` subtree | `cgroups` | `landlock` + `seccomp` (+ `namespaces` if permitted) |
    | Linux kernel `< 5.13` or Landlock LSM disabled | `landlock` | `cgroups` + `seccomp` (+ `namespaces` if permitted) |
    | macOS / non-Linux host | all kernel layers | `env_clear()`, `cap-std` containment, `pgid` timeout kill, CoW/copy layer |

  - Note: `local` defaults to `--kernel-isolation off` and continues to use `step.resources.{vcpus,memory_mb}` for scheduling/FinOps accounting unless `--kernel-isolation best-effort` or `strict` is passed.
  - Standalone `sumex-server --runner local` / `overlay` does not inject `ToolchainCacheLayout` compiler cache directories (those are wired on `sumex-worker` and `--runner hybrid` Tier 0 local slots).
  - Because `local` retries under `flakiness.retry_on_fail` reuse the same temporary workspace directory without resetting writes from attempt 1, prefer `--runner overlay` whenever flaky retries mutate local files.

### `firecracker` (Bare-Metal Linux KVM MicroVMs)

**Firecracker** is the open-source lightweight Virtual Machine Monitor (VMM) behind AWS Lambda/Fargate. Instead of booting a full Linux kernel on every step (`>140 ms` cold), `FirecrackerRunner` pre-creates memory snapshots (`PUT /snapshot/create`) and restores a fresh KVM microVM per step (`~4.4 ms` VM restore, **`~52.6 ms`** total E2E) communicating over **`AF_VSOCK`** (a Linux host-to-guest socket requiring no guest network card or TCP/IP stack).

- **Prerequisites on Linux:** `/dev/kvm`, `firecracker` binary (`--fc-bin`), uncompressed Linux kernel (`--fc-kernel`, `/var/lib/sumex/fc/vmlinux`), ext4 guest root filesystem (`--fc-rootfs`, `/var/lib/sumex/fc/rootfs.ext4`, buildable via `./deploy/scripts/build-rootfs.sh`), and snapshot directory (`--fc-snapshot-dir`). Tune concurrent snapshot slots with `--fc-slots` (default `4`).
- **How Firecracker executes steps:**
  - Firecracker mounts `--fc-rootfs` **read-only** (`"is_read_only": true`); the guest `/init` built by `build-rootfs.sh` mounts `/tmp` as `tmpfs` and listens on `VSOCK` port `5000` using `socat ... EXEC:'/bin/sh'`.
  - The host runner packs the workspace as a base64 `tar` stream (`base64`, `tar`, `find`, `tr` required inside the rootfs), extracts it inside `/tmp/ws`, exports static `step.env`, and invokes single-quote-escaped commands in guest `/bin/sh` (`outputs` exceeding the `32 MiB` vsock cap fail safely).
  - **Current limits:** Guest VMs use fixed **`1 vCPU` / `128 MiB` RAM** snapshot defaults (ignoring `step.resources.vcpus` / `memory_mb`), `step.env_allowlist` and `ToolchainCacheLayout` are not forwarded into Firecracker guests, and the `enable_uffd_lazy_paging` config field always uses `"backend_type": "File"` snapshot loading.

---

## 3. Distributed & Hybrid Kubernetes Tiers (`hybrid`, `cluster`, `k8s-sandbox`)

When a single workstation or CI host runs out of CPU cores—or when a team runs untrusted PRs in Kubernetes—Sumex scales horizontally across three complementary tiers:

![Multi-Tier Execution Routing: Tier 0 Hybrid, Pool A, Pool B Kata, Model C, and Firecracker](../assets/diagram-execution-tiers-routing.svg)

### Tier 0 + Pool A Spillover (`--runner hybrid`)

`--runner hybrid` executes routine steps locally first (default `--hybrid-local-backend overlay`, bounded by `--local-slots` and `--local-vcpus`; `memory_mb` is not tracked locally by `LocalScheduler`). When local slots or vCPUs saturate, excess concurrent DAG steps spill automatically to remote **Pool A** workers.

- Set `--hybrid-queue-for-autoscaler` (`controlPlane.hybrid.queueForAutoscaler: true` in Helm) if Pool A starts at `0` replicas under KEDA scale-from-zero so overflow steps queue in `WorkerRegistry` rather than queuing on local Tier 0 slots.

### Pool A — Warm Persistent Workers (`--runner cluster`)

Pool A runs long-lived `sumex-worker` Pods (or Docker Compose `--profile distributed` containers) registering over gRPC `WorkerRegistryService`.

- **Repo affinity + balanced fan-out (`ConsistentHashRing`):** Routes repeat runs back to the worker that already cached that repo's files unless another worker is less busy—Sumex builds a 64-virtual-node SHA-256 consistent hash ring keyed by `repo_id` and scores active workers by `(oversized_penalty, load_milli, ring_rank)`, where `load_milli` reflects max slot, vCPU, and memory utilization (`oversized_penalty` prevents deadlocks when a step requests more vCPUs/RAM than any single worker advertises by falling back to an idle worker).
- **Wait queue timeouts:** When all Pool A slots are full, steps wait in strict FIFO order bounded by `--cluster-no-worker-timeout-secs` (default `600 s` when `0` healthy workers exist) and `--cluster-queue-timeout-secs` (default `1800 s` cumulative across retries).
- **Warm speed:** Because Pod `emptyDir` (ephemeral Pod scratch disk) **L1 CAS** and **`ToolchainCacheLayout`** caches stay warm between runs, Pool A executes uncached steps with **`4.4 ms`** L1 delta sync and `0 ms` Pod boot overhead.

### Pool B — Zero-Trust Ephemeral Kata MicroVMs (`--runner k8s-sandbox` / `--k8s-warm-pool`)

Pool B provides **per-step hardware-virtualized Kubernetes Pods** without changing your pipeline code. Understanding two upstream Kubernetes projects explains how it works:

1. **Kata Containers (`RuntimeClass: kata-clh-runtime-rs`):** Instead of sharing the Linux host kernel like a standard Docker/containerd Pod, Kata runs each Pod inside a dedicated **Cloud Hypervisor** lightweight hardware VM (`guest kernel 6.18.62` in Sumex's benchmark cluster). Even if build code achieves root inside the container, it hits a VM boundary rather than the Kubernetes node kernel.
2. **`kubernetes-sigs/agent-sandbox` (`extensions.agents.x-k8s.io/v1beta1`):** Booting a cold Kata Pod normally takes `4–7 seconds`. The `agent-sandbox` controller (via Kubernetes Custom Resource Definitions, CRDs) maintains a **`SandboxWarmPool`** of already-booted, idle Kata Pods created from a **`SandboxTemplate`** (running `sumex-worker` in passive mode without `--control-plane-url`, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `capabilities: drop ["ALL"]`, and a strict `Managed` `NetworkPolicy` blocking internet `:443` and cloud metadata egress).
   - Instead of spawning slow `kubectl` subprocesses (`337.1 ms`), `sumex-server` keeps a persistent HTTP/TLS client (`K8sSandboxPoolRunner`, auto-reloading ServiceAccount tokens on TTL/rotation/`401`), creates a `SandboxClaim` (`~23.6 ms` warm claim), runs `ExecuteRemoteStep` over gRPC (`~53.6 ms` E2E), and collects declared `step.outputs`.
   - With `--k8s-run-scoped-leases=true` (default; `kataPool.runScopedLeases: true` in Helm) and `--share-cargo-target` (`kataPool.shareCargoTarget: true`), non-release `HIGH`-risk steps within the **same `run_id`** reuse up to `--k8s-max-claims-per-run` (`kataPool.maxClaimsPerRun`, default `1`, capped by `--k8s-max-concurrent-claims`) ephemeral Kata `SandboxClaim`s and their disposable `emptyDir`s (`CARGO_TARGET_DIR` + `L1CasStore`). Raising `kataPool.maxClaimsPerRun > 1` lets independent DAG waves scale across multiple run-scoped Kata VMs (automatically yielding surplus claims when another repository queues in `--k8s-max-concurrent-claims`), while raising `kataPool.maxSlots > 1` enables multi-slot concurrency inside a single Kata worker with slot-isolated `CARGO_TARGET_DIR`—always preserving strict Zero-Trust isolation with zero cross-run sharing. When the run finishes, fails, or is cancelled, `RunLeaseScopeGuard` destroys all `SandboxClaim`s and `emptyDir`s. Steps with `stage: "release"` or explicit `isolation: "ephemeral_vm"` always execute in a dedicated 1-VM-per-step `SandboxClaim` (auto-releasing any idle run lease when `--k8s-max-concurrent-claims=1` to prevent self-deadlock). If a leased pod fails a fast `ping` health probe or returns an RPC error mid-run, it is torn down and replaced automatically.
   - To also accelerate the **first** step of a run without risking cross-PR cache poisoning, opt in to [RFC-003 read-only base `CARGO_TARGET_DIR` seeding](../RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md) via `kataPool.compileCacheSeed` (`--cargo-target-seed-dir`). Helm and OPA (`deploy/policies/k8s/k8s.rego`) unconditionally enforce `readOnly: true` on both the `volumeMount` and PVC volume; `sumex-worker` scopes lookups to `<seed_root>/repo-<fnv1a_128>/rustc-<sha256_16>`, validates symlink confinement, and stages artifacts into the disposable per-run `emptyDir` via Copy-on-Write OverlayFS or a size-bounded copy fallback (untrusted steps never write back to the shared seed).
   - For **zero-PVC multi-node `rustc` acceleration**, workers can also connect to the Control Plane's WebDAV L2 `CasStore` endpoint (`/cache/sccache/`) via `--sccache-remote-url` and opt in to `--sccache-persistent-daemon` (strictly isolated `sxsc-ro-` vs `sxsc-rw-` Unix domain sockets). Configure dedicated scoped tokens via `--compiler-cache-rw-token` / `--compiler-cache-ro-token` on `sumex-server` and `--sccache-remote-token` on `sumex-worker` so broader `--worker-auth-token` / `--kata-worker-auth-token` RPC credentials are never passed in `sccache`'s environment (`SCCACHE_WEBDAV_TOKEN`). When dedicated tokens are unset, Pool B falls back to `--kata-worker-auth-token` (read-only; writes fail closed with `403`) and Pool A to `--worker-auth-token` (read-write); `SCCACHE_WEBDAV_TOKEN` always stays inside the worker-owned `sccache` daemon process—never injected into untrusted step environments.

#### Automatic Multi-Tier Routing (`TieredClusterRunner`)

| Step / Policy Signal | Selected Tier | Rationale |
| :--- | :--- | :--- |
| `isolation: "warm"` | **Pool A** (warm `sumex-worker`) | Explicit preference for warm L1 CAS and incremental compiler caches (denied for untrusted fork PRs) |
| `isolation: "ephemeral_vm"` | **Pool B** (single-use Kata VM) | Explicit per-step zero-trust microVM isolation (**fails closed** if Pool B is unconfigured) |
| Untrusted PR (`require_ephemeral_vm`) | **Pool B** (single-use Kata VM) | Cross-repo/fork PR or `author_association` not in `OWNER\|MEMBER\|COLLABORATOR` (**fails closed** if Pool B is unconfigured) |
| `isolation: "auto"` + `RiskLevel::High` | **Pool B** | Untrusted / high-risk diff (e.g., deleted tests, `.sumex/` edits, trunk pushes without warm-routing eligibility) |
| `isolation: "auto"` + `stage: "release"` | **Pool B** | Hermetic release packaging & provenance generation |
| `isolation: "auto"` + `Low`/`Medium` non-release | **Pool A** (or Tier 0 in `hybrid`) | Sub-10 ms feedback for routine pre-PR iteration |

> [!NOTE]
> **Warm Trunk Routing (`#295` / `#300`):** Authoritative default-branch pushes (`authoritative_trunk_push && preapplied_diff && extra_files.is_empty() && !force_high_risk_isolation && decision != Block`) with no `PIPELINE_MODIFIED*`, `TEST_ASSERTIONS_REMOVED*`, `BRANCH_DIFF_TRUNCATED*`, or `BRANCH_DIFF_UNAVAILABLE*` violations permit explicit `isolation: "warm"` steps to stay on Pool A while keeping `RiskLevel::High` un-downgraded (`isolation: "auto"` still routes to Pool B when configured).

> [!WARNING]
> **Pool B Fail-Closed vs. Trusted Fallback:** `isolation: "ephemeral_vm"` and untrusted PRs (`require_ephemeral_vm == true`: cross-repo/fork PRs or `author_association` outside `OWNER|MEMBER|COLLABORATOR`) **fail closed** (`RunnerError::Remote`) when Pool B is unconfigured, even under `--runner cluster` or `--runner hybrid` (and `--runner k8s-sandbox` fails closed at startup without `--k8s-api-url` and `--k8s-warm-pool`). Only trusted `HIGH`-risk diffs and `isolation: "auto"` + `stage: "release"` steps fall back to **Pool A** (or **Tier 0 local slots** on the Control Plane host in `hybrid` mode when `0` Pool A workers exist and `--hybrid-queue-for-autoscaler` is `false`). Always verify Pool B startup logs in production multi-tenant clusters.

---

## 4. Model C — Queue-Driven Autoscaling (`GET /cluster/status` & KEDA)

Standard Kubernetes CPU-based Horizontal Pod Autoscaling (`HPA`) reacts *after* Pods are already CPU-saturated—too slow for bursty CI queues where 8 steps arrive simultaneously.

**Model C** exposes live queue depth directly from `WorkerRegistry` at `GET /cluster/status`:

- `cluster.queued_steps`: Number of steps currently waiting in the FIFO queue for a Pool A slot
- `cluster.total_workers`, `cluster.total_slots`, `cluster.in_flight_slots`: Live fleet utilization

The bundled Helm chart wires a KEDA `ScaledObject` (`workerPool.autoscaling.keda.enabled=true`) directly to `http://<control-plane>:8080/cluster/status` using `valueLocation: "cluster.queued_steps"` (plus automatic Bearer auth via `TriggerAuthentication`), scaling Pool A from `minReplicaCount` (including `0`) up to `maxReplicaCount` on queue pressure. `GET /metrics` also exports `sumex_cluster_queued_steps` (combining Pool A and step concurrency queues), `sumex_cluster_{workers_total,slots_total,in_flight_slots}`, and `sumex_queue_wait_ms` alongside run/cache/FinOps telemetry, while the chart's fallback `workerPool.autoscaling.hpa` scales solely on Pod CPU utilization.

---

## 5. Choosing a `--runner` Topology

| Environment & Threat Model | Server `--runner` | Worker `--runner` | Pool B Kata Required? |
| :--- | :--- | :--- | :---: |
| macOS / Windows WSL developer laptop | `overlay` *(auto copy fallback)* or `local` | — | No |
| Linux developer laptop / single trusted CI VM | `overlay` | — | No |
| Single bare-metal Linux VM running untrusted PRs | `firecracker` (`/dev/kvm`) | — | No *(uses Firecracker KVMs)* |
| Bursty local dev host + Kubernetes workers | `hybrid` | `overlay` or `local` | Optional (`--k8s-api-url` + `--k8s-warm-pool`) |
| Kubernetes trusted cluster | `cluster` | `local` | Optional |
| Kubernetes untrusted multi-tenant / fork PRs | `cluster` | `local` | **Yes (`--k8s-api-url` + `--k8s-warm-pool`)** |
| Dedicated ephemeral Kata-only Kubernetes cluster | `k8s-sandbox` | Passive Pool B (`local`) | **Required *(fails closed)*** |

For step-by-step deployment instructions, Compose profiles, and production `values.yaml` examples, see [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md), [Pool B Offline Dependency Caches](../how-to/kata-offline-cache.md), and [RFC-002](../RFC-002-DISTRIBUTED-K8S.md).

**Continue the architecture spine:**
- Previous: [Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md)
- Next: [AI Coding Agents, MCP, Diagnostic Distillation & FinOps](./agent-workflows-distillation-finops.md)
