# Day-0: Architecture Selection, Sizing & Network Prerequisites

<!-- SPDX-License-Identifier: Apache-2.0 -->

Plan your Sumex topology, capacity, failure domains, firewall rules, and cluster prerequisites before deploying anything to production. This guide prepares Platform/SRE teams to move cleanly into [Day-1 Deployment](./production-deploy-day1.md) and [Day-2 Operations](./operations-and-runbooks-day2.md).

> [!NOTE]
> Complete CLI, server, worker, and Helm flag tables live in [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md). Conceptual trust-boundary background lives in [Execution Tiers](../explanation/isolation-and-execution-tiers.md) and the [Security Assurance Case](../security/assurance-case.md).

---

## 1. Topology Decision Tree

Choose the simplest backend that satisfies your threat model and burst capacity:

| Environment & Threat Model | `--runner` (Server) | Worker Topology | Pool B Kata Required? |
| :--- | :--- | :--- | :---: |
| Single developer laptop (macOS/Linux) | `overlay` *(copy fallback on macOS)* | None | No |
| Single trusted Linux CI host | `overlay` | None | No |
| Single Linux VM running untrusted PRs | `firecracker` (`/dev/kvm`) | None | No *(KVM microVMs)* |
| Fast local host overflowing to cluster | `hybrid` | Pool A (`sumex-worker`) | Optional |
| Trusted Kubernetes org (single tenant) | `cluster` | Pool A (`sumex-worker`) | Optional |
| Multi-tenant K8s or public/fork PRs | `cluster` or `hybrid` | Pool A + air-gapped Pool B | **Yes (fails closed)** |
| Authoritative releases needing GitHub TCP `443` | `cluster` or `hybrid` | Pool A + Dual Pool B (PR + Release) | **Yes** |
| Ephemeral Kata-only K8s cluster | `k8s-sandbox` | Passive Pool B only | **Yes (startup fail-closed)** |

**Key security rule:** When Pool B is disabled, `isolation: "ephemeral_vm"` and untrusted fork PRs (`require_ephemeral_vm`) fail closed with `RunnerError::Remote`. Only trusted `HIGH`-risk diffs and `isolation: "auto"` + `stage: "release"` fall back to Pool A or Tier 0.

---

## 2. Capacity & Storage Sizing

### Control Plane (`sumex-server`)

Every persistent artifact lives under `--data-dir` (`/var/lib/sumex` in Helm). Size your PVC using the formula below plus `20%` free headroom:

- **L2 CAS (`cas/objects/`):** Stores deduplicated input blobs, logs, `step.outputs`, SLSA statements, and optional remote `/cache/sccache` objects. Set `--gc-max-bytes` to `~75%–80%` of PVC capacity and `--compiler-cache-max-bytes` to `~40%–50%` so 95% debounced watermark GC fires well before `ENOSPC`.
- **SQLite WAL (`sumex.db`):** Each connection caps journal growth at `64 MiB` (`journal_size_limit`); reserve `1–2 GiB` for large run histories (`--gc-runs-max-age-secs`, default 30 days).
- **Bare Git mirrors (`mirrors/`):** Roughly `1×–2×` the sum of mirrored repository pack sizes.
- **Starter PVC sizes:** `20Gi` for small teams (`1–3` repos), `50Gi` with remote `/cache/sccache` and moderate monorepos, `100Gi+` for high-churn Rust/polyglot fleets.
- **CPU & RAM:** Default Helm requests `500m` / `512Mi` (limits `4` vCPU / `4Gi`). Size higher when `--runner hybrid` runs heavy local Tier 0 slots.

### Pool A Warm Workers (`workerPool`)

Pin explicit resource budgets so concurrent Rust or polyglot jobs do not thrash CPU or disk:

- **Heavy-job reference:** `maxSlots: 2`, `capacityVcpus: 8`, `capacityMemoryMb: 16384`, `cargoBuildJobs: 4` (enforced via runner `extra_env` so untrusted `step.env` cannot override it).
- **Ephemeral Pod storage:** `l1CasMaxGb: 6` + `maxCargoTargetGb: 8` fit inside Helm's default `cacheSizeLimit: 20Gi` (`tmpSizeLimit: 2Gi`).
- **Timeouts:** Always size `resources.timeout_ms` in `.sumex/pipeline.ts` for cold 4-vCPU Pool B pods, not only warm Pool A pods — see [Pool A vs. Pool B Timeout & Concurrency Sizing](../reference/pipeline-sdk.md#pool-a-vs-pool-b-timeout--concurrency-sizing).

### Pool B Kata MicroVMs (`kataPool`)

Under Kata `sandbox_cgroup_only = true`, guest RAM, `cloud-hypervisor`, `virtiofsd`, and any `medium: Memory` `emptyDir` pages share **one Pod cgroup** (`limits.memory + RuntimeClass.overhead.podFixed.memory`):

- **RuntimeClass overhead:** Configure `overhead.podFixed.memory >= 512Mi–1Gi` on `kata-clh-runtime-rs`.
- **Pod memory limit:** Default `8Gi` works for moderate builds; use `12Gi+` for heavy Rust workspaces to prevent `OOMKilled` (`exit 137`).
- **Scratch media trade-off:** Keep disk-backed `emptyDir` (`cacheMedium: ""`) on RAM-constrained nodes. To cut NVMe write wear on high-RAM nodes, set `cacheMedium: "Memory"` / `tmpMedium: "Memory"`; Helm fails closed unless `limits.memory > sum(memory emptyDirs) + memoryEmptyDirOverheadMi` (`1024 MiB` default).

---

## 3. Single-Writer Availability, RPO & RTO

`sumex-server` currently runs as a **single-writer** replica (`controlPlane.replicas: 1`) backed by SQLite WAL on a `ReadWriteOnce` (`RWO`) PVC.

- **Expected upgrade/drain impact:** Helm configures `strategy: type: Recreate` to prevent `RWO` `Multi-Attach` deadlocks, causing brief Control Plane downtime during restarts, upgrades, or node drains. *(HA multi-replica PostgreSQL is planned on the [Roadmap](../explanation/roadmap.md).)*
- **RPO / RTO:** With the daily `backup-cronjob` (`0 3 * * *` UTC), RPO is up to `24 h` (lower the cron schedule for tighter RPO). RTO is typically `2–5 min` for restoring `sumex.db` + `audit.jsonl` + poller/scheduler JSONs; missing `cas/objects/` simply triggers cold cache rebuilds.

---

## 4. Consolidated Port, Protocol & Firewall Matrix

| Port / Proto | Source -> Destination | Purpose | Required When |
| :--- | :--- | :--- | :--- |
| `50051/TCP` | CLI / Pool A / Pool B -> Control Plane | gRPC `ControlPlane` & `WorkerRegistryService` | Always (cluster/CLI) |
| `50052/TCP` | Control Plane -> Pool A / Pool B | gRPC `WorkerNodeService` (`ExecuteRemoteStep`) | Remote workers |
| `8080/TCP` | Ingress / CLI / MCP / Prometheus / Pool A -> CP | REST, `/mcp`, `/ui`, `/metrics`, `/cache/sccache` | Always (HTTP) |
| `8080/TCP` | Pool B (RO) -> CP `/cache/sccache` only | Remote WebDAV `sccache` read-only fetch | Remote cache on Pool B |
| `53/UDP,TCP` | All Pods -> `kube-system` DNS | Cluster service discovery (`.svc.cluster.local`) | Always (K8s) |
| `443/TCP` | Control Plane -> K8s API server | `SandboxClaim` / Pod lifecycle checks | Pool B enabled |
| `443/TCP` | Control Plane -> GitHub API / Git clone | Outbound ETag `304` polling & mirrors | GitHub integration |
| `443/TCP` | Release Pool B -> `api.github.com` / uploads | Release asset upload (`--k8s-release-warm-pool`) | Release token injection |
| `4318/TCP` *(opt)* | Control Plane -> OTel Collector | OTLP HTTP/protobuf `/v1/metrics` | `--otlp-endpoint` set |
| `443/TCP` *(opt)* | Control Plane -> Eval / Fulcio / Rekor / TSA | LLM evals & keyless Cosign signing | Optional features |
| **DENY ALL** | Pool B -> `169.254.0.0/16`, `fd00:ec2::254/128` | Block IPv4/IPv6 cloud metadata (IMDS) | **Mandatory** |

Zero inbound public webhook ports are required for GitHub CI/CD.

---

## 5. Kubernetes & Bare-Metal Prerequisites Checklist

- [ ] **Kubernetes `>= 1.26`** (`>= 1.28` recommended; `>= 1.31`/`1.33+` for OCI `ImageVolume` `KEP-4639`).
- [ ] **NetworkPolicy-enforcing CNI** (Calico, Cilium, or equivalent) installed — Helm defaults `networkPolicy.enabled: false`; enable `true` in production.
- [ ] **Kata Containers** (`RuntimeClass: kata-clh-runtime-rs`) with KVM/nested virtualization nodes and `overhead.podFixed.memory >= 512Mi–1Gi`.
- [ ] **`kubernetes-sigs/agent-sandbox` CRDs & controller** (`extensions.agents.x-k8s.io/v1beta1`: `SandboxTemplate`, `SandboxWarmPool`, `SandboxClaim`).
- [ ] **`cert-manager`** (recommended) with an internal CA `ClusterIssuer` for gRPC TLS/mTLS rotation.
- [ ] **KEDA `v2+`** (optional) for Model C queue-depth autoscaling on `/cluster/status`.
- [ ] **Prometheus Operator** (optional) if enabling `controlPlane.metrics.serviceMonitor.enabled: true`.
- [ ] **Backup PVC** pre-provisioned (`controlPlane.backup.destinationClaim`, compatible with node affinity).

Next step: proceed to [Day-1: Production Deployment, Config, Secrets, TLS & Go-Live](./production-deploy-day1.md).
