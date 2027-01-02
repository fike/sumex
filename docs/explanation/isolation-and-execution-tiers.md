# Execution Tiers, Worker Pools & MicroVM Isolation

<!-- SPDX-License-Identifier: Apache-2.0 -->

CI/CD teams face a built-in tension between **developer speed** and **zero-trust security**:

- Waiting 15–30 seconds to provision a clean virtual machine on every local typo slows down TDD and autonomous AI coding loops.
- Running untrusted third-party pull requests or production release builds directly on a shared host process risks lateral movement, leaked host tokens, or noisy-neighbor interference.

Sumex lets a single `.sumex/pipeline.ts` span both ends of that spectrum—from **`5.6–25 ms`** warm container or Copy-on-Write execution on trusted inner loops to **`~61–114 ms`** hardware-virtualized microVMs (`Firecracker` or Kubernetes `Kata Containers`, with **`0 ms`** claim on steps 2..N via run-scoped leases) for `HIGH`-risk diffs and `release` builds.

### Why Risk-Tiered Isolation (and What Is a MicroVM)?

Instead of choosing between a **10–22 second cloud VM tax on every keystroke** or **running untrusted fork PRs on a shared host kernel**, **Risk-Tiered Isolation** routes each step by trust and lifecycle stage.

Routine `pre_pr` steps stay on fast Copy-on-Write or warm container Pods (`Pool A`). `HIGH`-risk diffs, `release` builds, and `isolation: "ephemeral_vm"` steps route into **MicroVMs**—lightweight KVM virtual machines (`Firecracker` or `Kata Cloud Hypervisor`) with a dedicated Linux kernel and no BIOS/PCI boot tax ([Why MicroVMs?](./why-these-technologies.md#6-why-risk-tiered-isolation-and-what-is-a-microvm)).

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
  3. **Process-group teardown & timeout:** Launches steps in a dedicated Unix `pgid` with closed `stdin`, `16 MiB` stream caps, and shared `resources.timeout_ms`. On timeout or cancel, snapshots descendant PIDs/PGIDs via `/proc` (stopping nested-PGID orphans without `cgroup v2`), preserves partial stdout/stderr plus a redacted `/proc` active-process snapshot, sends `SIGTERM` (`500 ms` grace), and escalates to `SIGKILL`.
  4. **Copy-on-Write workspace layer (`overlay` only):** Uses rootless `fuse-overlayfs` (or kernel `mount -t overlay`) with an automatic filtered-copy fallback on macOS or containers lacking `/dev/fuse`. Declared `step.outputs` are copied back out on exit `0` before tearing down the mount (`~24.8 ms` `ki=off`, `~97.4 ms` default `best-effort`).
- **Linux kernel isolation (`overlay` default `best-effort`, opt-in on `local` via `--kernel-isolation`):**
  - On Linux, `OverlayIsolatedRunner` applies four defense-in-depth kernel layers in `best-effort` mode by default (`off` disables all; `strict` fails closed with `RunnerError::Sandbox` if any enabled layer cannot be enforced):
    1. **Cgroups v2 resource limits:** Creates a per-step cgroup under the nearest writable delegated parent (or `--sandbox-cgroup-parent`), writes `cpu.max`, `memory.max`, `memory.oom.group=1`, and `pids.max=2048` from `step.resources`, and kills/removes the cgroup on step exit. Because `cgroups v2` does not alter `/proc/cpuinfo`, test runners that size pools to host CPUs (e.g., Jest `os.cpus().length - 1`) should pass `--maxWorkers=<resources.vcpus>` (`sumex validate` flags unbounded Jest steps; `sumex-runner` appends an OOM note on OOM kills and logs heavy CFS throttling).
    2. **Landlock filesystem confinement:** Restricts each step to the minimal allowlisted filesystem rules below:

       | Access | Paths | Notes |
       | :--- | :--- | :--- |
       | **RW** | Canonical workspace root, private per-step `TMPDIR`, `SUMEX_MUTANT_CACHE_OUT` parent (trusted writable steps), configured toolchain caches (`CARGO_TARGET_DIR`, `GOCACHE`, `GOMODCACHE`, `MAVEN_OPTS` `-Dmaven.repo.local`, `npm`/`bun`/`uv`/`pip`/`playwright`), `/dev/{null,zero,full,urandom,random}` | Narrow `$CARGO_HOME` subdirs only (online: `registry`, `git`, `.package-cache*`; offline `CARGO_NET_OFFLINE=true\|1`: non-symlink `registry/src`, `.package-cache*`) |
       | **RO** | `$CARGO_HOME`, system runtime dirs, curated `/etc/*` (incl. `/etc/maven`, `/etc/java`, `/etc/java-{11,17,21,25}-openjdk`; excl. `shadow`, `ssh`, `sudoers`, `kubernetes`), `PATH` entries, `RUSTUP_HOME`, `SUMEX_DIFF_FILE`, `SUMEX_MUTANT_CACHE_SEED` | Stages `advisory-dbs` into an ephemeral per-step RW dir so `$CARGO_HOME` stays RO |
       | **RO (`/proc`)** | Static non-PID files (`/proc/{cpuinfo,meminfo,stat,uptime,loadavg,filesystems,version,cgroups}`, `/proc/sys/{kernel,vm}`) + per-child `/proc/self` bound post-`fork()` | Blocks cross-process `/proc/<pid>/environ` reads; containers should also mount `/proc` with `hidepid=2` |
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
  - Standalone `sumex-server --runner local` does not inject `ToolchainCacheLayout` compiler cache directories; standalone `--runner overlay` (under `<data_dir>/toolchains`), `--runner hybrid` Tier 0 local slots, and `sumex-worker` all wire `ToolchainCacheLayout` automatically.
  - Because `local` retries under `flakiness.retry_on_fail` reuse the same temporary workspace directory without resetting writes from attempt 1, prefer `--runner overlay` whenever flaky retries mutate local files.

### `firecracker` (Bare-Metal Linux KVM MicroVMs)

**Firecracker** is the open-source lightweight Virtual Machine Monitor (VMM) behind AWS Lambda/Fargate. Instead of booting a full Linux kernel on every step (`>140 ms` cold), `FirecrackerRunner` pre-creates memory snapshots (`PUT /snapshot/create`) and restores a fresh KVM microVM per step (`~4.8 ms` VM restore, **`~61.2 ms`** total E2E) communicating over **`AF_VSOCK`** (a Linux host-to-guest socket requiring no guest network card or TCP/IP stack).

- **Prerequisites on Linux:** `/dev/kvm`, `firecracker` binary (`--fc-bin`), uncompressed Linux kernel (`--fc-kernel`, `/var/lib/sumex/fc/vmlinux`), ext4 guest root filesystem (`--fc-rootfs`, `/var/lib/sumex/fc/rootfs.ext4`, buildable via `./deploy/scripts/build-rootfs.sh`), and snapshot directory (`--fc-snapshot-dir`). Tune concurrent snapshot slots with `--fc-slots` (default `4`).
- **How Firecracker executes steps:**
  - Firecracker mounts `--fc-rootfs` **read-only** (`"is_read_only": true`); the guest `/init` built by `build-rootfs.sh` mounts `/tmp` as `tmpfs` and listens on `VSOCK` port `5000` using `socat ... EXEC:'/bin/sh'`.
  - **Hardened guest execution (`v0.3.0`):** The host runner packs the workspace as a base64 `tar` stream (`base64`, `tar`, `find`, `tr` required), writes a `0600` staged `/tmp/_step.sh` script, drops privileges via `setpriv` to `--fc-guest-uid` (`10001` default; `0` disables), and shuts down cleanly over `AF_VSOCK` (`outputs` exceeding `32 MiB` fail safely).
  - **Current limits:** Guest VMs use fixed **`1 vCPU` / `128 MiB` RAM** snapshot defaults (ignoring `step.resources.vcpus` / `memory_mb` — size for guest cgroup OOM), do not forward `step.env_allowlist` or `ToolchainCacheLayout`, and always use `"backend_type": "File"` snapshot loading.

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
- **Warm speed:** Because Pod `emptyDir` (ephemeral Pod scratch disk) **L1 CAS** and **`ToolchainCacheLayout`** caches stay warm between runs, Pool A executes uncached steps with **`5.6 ms`** L1 delta sync and `0 ms` Pod boot overhead.
- **Bounded peer failover & honest circuit breakers (`v0.3.0`):** When a bounded `pre_pr` step (`timeout_ms <= 300000`) hits `DeadlineExceeded`, the control plane retries once on a distinct healthy Pool A peer without penalizing worker transport health. Non-retryable timeouts track `retries_suppressed` separately so circuit breakers report actual attempt counts instead of falsely claiming retries were exhausted.

### Pool B — Zero-Trust Ephemeral Kata MicroVMs (`--runner k8s-sandbox` / `--k8s-warm-pool`)

Pool B provides **per-step hardware-virtualized Kubernetes Pods** without changing your pipeline code. Understanding two upstream Kubernetes projects explains how it works:

1. **Kata Containers (`RuntimeClass: kata-clh-runtime-rs`):** Instead of sharing the Linux host kernel like a standard Docker/containerd Pod, Kata runs each Pod inside a dedicated **Cloud Hypervisor** lightweight hardware VM (`guest kernel 6.18.62` in Sumex's benchmark cluster). Even if build code achieves root inside the container, it hits a VM boundary rather than the Kubernetes node kernel.
2. **`kubernetes-sigs/agent-sandbox` (`extensions.agents.x-k8s.io/v1beta1`):** Booting a cold Kata Pod normally takes `4–7 seconds`. The `agent-sandbox` controller (via Kubernetes Custom Resource Definitions, CRDs) maintains a **`SandboxWarmPool`** of already-booted, idle Kata Pods created from a **`SandboxTemplate`** (running `sumex-worker` in passive mode without `--control-plane-url`, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `capabilities: drop ["ALL"]`, and a strict `Managed` `NetworkPolicy` blocking internet `:443` and cloud metadata egress).
   - Instead of spawning slow `kubectl` subprocesses (`337.1 ms`), `sumex-server` keeps a persistent HTTP/TLS client (`K8sSandboxPoolRunner`, auto-reloading ServiceAccount tokens on TTL/rotation/`401`), creates a `SandboxClaim` (`~28 ms` warm claim), runs `ExecuteRemoteStep` over gRPC (`~114.4 ms` single-use E2E; `0 ms` claim on steps 2..N via run-scoped leases), and collects declared `step.outputs`.
   - **Run-scoped leases (`--k8s-run-scoped-leases=true`, default; `kataPool.runScopedLeases: true`):**
     - **Same-run reuse:** With `--share-cargo-target`, non-release `HIGH`-risk steps in the **same `run_id`** reuse up to `--k8s-max-claims-per-run` (`kataPool.maxClaimsPerRun`, default `1`, capped by `--k8s-max-concurrent-claims`) Kata `SandboxClaim`s and disposable `emptyDir`s (`CARGO_TARGET_DIR` + `L1CasStore`).
     - **Bounded parallelism:** Raising `kataPool.maxClaimsPerRun > 1` scales independent waves across multiple VMs (yielding surplus claims when another repo queues); raising `kataPool.maxSlots > 1` runs concurrent slots inside one VM with isolated `CARGO_TARGET_DIR`—never sharing state across runs.
     - **Teardown & 1-VM-per-step:** `RunLeaseScopeGuard` destroys all claims on completion, failure, or cancellation; unhealthy pods are replaced after a fast `ping` probe. `stage: "release"` and explicit `isolation: "ephemeral_vm"` always use a dedicated 1-VM-per-step claim (releasing idle leases when `--k8s-max-concurrent-claims=1`).
   - To also accelerate the **first** step of a run without risking cross-PR cache poisoning, opt in to [RFC-003 read-only base `CARGO_TARGET_DIR` seeding](../RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md) via `kataPool.compileCacheSeed` (`--cargo-target-seed-dir`). Helm and OPA (`deploy/policies/k8s/k8s.rego`) unconditionally enforce `readOnly: true` on both the `volumeMount` and PVC volume; `sumex-worker` scopes lookups to `<seed_root>/repo-<fnv1a_128>/rustc-<sha256_16>`, validates symlink confinement, and stages artifacts into the disposable per-run `emptyDir` via Copy-on-Write OverlayFS or a size-bounded copy fallback (untrusted steps never write back to the shared seed).
   - **Zero-PVC remote `sccache` over WebDAV (`/cache/sccache/`):**
     - **Daemon isolation & host proxy:** Workers connect via `--sccache-remote-url` through a host-side loopback WebDAV proxy (nonce-authenticated, repo-scoped key prefixes, read-only `403` enforcement) so `sccache` itself runs inside the step's kernel sandbox without `SCCACHE_WEBDAV_TOKEN` in its environment. When kernel isolation is `off`, optional `--sccache-persistent-daemon` isolates `sxsc-ro-` and `sxsc-rw-` sockets; with kernel isolation enabled, `best-effort` downgrades to sandboxed per-step mode and `strict` fails closed. On `25` offline Rust crates, read-only WebDAV `sccache` accelerates Kata builds **`2.56×`** (`4.71 s` vs. `12.07 s` cold, `25/25` hits).
     - **Scoped tokens (fail-closed):** Set `--compiler-cache-rw-token` / `--compiler-cache-ro-token` on `sumex-server` and `--sccache-remote-token` on `sumex-worker`. Workers with auth enabled **fail closed** if `--sccache-remote-token` is omitted instead of reusing `--worker-auth-token` or `--auth-token`. Only clean `LOW`-risk non-release runs may write shared compiler caches, and non-`.sccache_check` object `PUT`s use immutable `DO NOTHING` semantics.

   - **Dual-pool separation (Air-Gapped PR Pool vs. Kata Release Warm Pool, `v0.3.0`):** `sumex-kata-pool` stays strictly air-gapped and credential-free for untrusted PRs. Authoritative `stage: "release"` + `isolation: "ephemeral_vm"` steps can opt into `--k8s-release-warm-pool` (with `--github-release-token-injection`), receiving single-repo `contents: write` `GH_TOKEN`s that are scrubbed by `SecretVault` and revoked immediately on exit.
   - **Explicit `OOMKilled` visibility & `sandbox_cgroup_only` memory guards (`v0.3.0`):** Under Kata `sandbox_cgroup_only = true`, guest RAM, `cloud-hypervisor`, `virtiofsd`, and any `medium: Memory` `emptyDir` pages all count inside one Pod cgroup (`limits.memory + RuntimeClass.overhead.podFixed.memory`).
  - Disk-backed scratch reduces RAM pressure but increases NVMe write amplification on heavy Rust builds; switching `cacheMedium`/`tmpMedium` to `"Memory"` (or `cacheVolumeOverride`) triggers a fail-closed Helm guard checking `kataPool.memoryEmptyDirOverheadMi`. Pod termination state is inspected before claim deletion so `OOMKilled` surfaces explicitly instead of generic HTTP/2 disconnects.

### Graceful Shutdown Drain & Crash-Orphan Recovery

Long-lived CI daemons must survive both orderly `SIGTERM` rollouts and abrupt `SIGKILL` crashes without leaking microVM claims, background processes, or scratch disks:

- **`ActiveRunTracker`:** Coordinates shutdown drain across sync gRPC/MCP calls, async runs, the cron scheduler, the GitHub poller, and pending Pool B `SandboxClaim` cleanups before exiting.
- **Process/disk guards & `systemd-run` scoping:** `TrackedChildGuard` and `TrackedTempDirGuard` record child PIDs/start-times and temp directories so startup sweeps remove crash orphans without PID-reuse hazards; `run-mutants.sh` wraps mutant sweeps in `systemd-run` scopes when available.

#### Automatic Multi-Tier Routing (`TieredClusterRunner`)

| Step / Policy Signal | Selected Tier | Rationale |
| :--- | :--- | :--- |
| `isolation: "warm"` | **Pool A** (warm `sumex-worker`) | Explicit preference for warm L1 CAS and incremental compiler caches (denied for untrusted fork PRs) |
| `isolation: "ephemeral_vm"` | **Pool B** (single-use Kata VM) | Explicit per-step zero-trust microVM isolation (**fails closed** if Pool B is unconfigured) |
| Untrusted PR (`require_ephemeral_vm`) | **Pool B** (single-use Kata VM) | Cross-repo/fork PR or `author_association` not in `OWNER\|MEMBER\|COLLABORATOR` (**fails closed** if Pool B is unconfigured) |
| `isolation: "auto"` + `RiskLevel::High` | **Pool B** | Untrusted / high-risk diff (e.g., deleted tests, `.sumex/` edits, trunk pushes without warm-routing eligibility) |
| `isolation: "auto"` + `stage: "release"` | **Pool B** *(or dedicated `--k8s-release-warm-pool` when authoritative)* | Hermetic release packaging & provenance generation (authoritative tag releases with `isolation != "warm"` route to `--k8s-release-warm-pool` when configured, keeping untrusted `--k8s-warm-pool` air-gapped) |
| `isolation: "auto"` + `Low`/`Medium` non-release | **Pool A** (or Tier 0 in `hybrid`) | Sub-10 ms feedback for routine pre-PR iteration |

> [!NOTE]
> **Warm Trunk Routing (`#295` / `#300`):** Authoritative default-branch pushes (`authoritative_trunk_push && preapplied_diff && extra_files.is_empty() && !force_high_risk_isolation && decision != Block`) with no `PIPELINE_MODIFIED*`, `TEST_ASSERTIONS_REMOVED*`, `BRANCH_DIFF_TRUNCATED*`, or `BRANCH_DIFF_UNAVAILABLE*` violations permit explicit `isolation: "warm"` steps to stay on Pool A while keeping `RiskLevel::High` un-downgraded (`isolation: "auto"` still routes to Pool B when configured).

> [!WARNING]
> **Pool B Fail-Closed vs. Trusted Fallback:**
> - **Fails closed:** `isolation: "ephemeral_vm"` and untrusted PRs (`require_ephemeral_vm == true`: fork PRs or `author_association` outside `OWNER|MEMBER|COLLABORATOR`) fail with `RunnerError::Remote` when Pool B is unconfigured. `--runner k8s-sandbox` also fails at startup without `--k8s-api-url` and `--k8s-warm-pool`.
> - **Trusted fallback:** Only trusted `HIGH`-risk diffs and `isolation: "auto"` + `stage: "release"` fall back to **Pool A** (or **Tier 0** in `hybrid` mode with `0` workers and `--hybrid-queue-for-autoscaler=false`). Always verify Pool B startup logs in multi-tenant clusters.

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
