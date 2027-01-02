# Docker Compose, Multi-Tier Kubernetes & Helm

<!-- SPDX-License-Identifier: Apache-2.0 -->

Scale Sumex beyond a single host using hardened container images, Docker Compose spillover profiles, or multi-tier Kubernetes worker pools.

> [!NOTE]
> **Prerequisites:** Start with the [Quickstart](../tutorials/quickstart.md) and [Core Concepts](../explanation/from-ci-to-sumex.md). For pool/architecture background see the [Glossary](../reference/glossary.md), [Execution Tiers](../explanation/isolation-and-execution-tiers.md), and [`RFC-002`](../RFC-002-DISTRIBUTED-K8S.md). Requires Helm 3.12+ and Kubernetes `>= 1.26` (`kubeVersion: ">=1.26.0-0"`; `>= 1.28`/`1.31` recommended for Pool B CRDs and OCI `ImageVolume`; KEDA `v2+` optional).

## 1. Docker Compose (Single-Node & Distributed Profile)

Both [Dockerfile.server](https://github.com/fike/sumex/blob/main/deploy/docker/Dockerfile.server) and [Dockerfile.worker](https://github.com/fike/sumex/blob/main/deploy/docker/Dockerfile.worker) build multi-stage images running as non-root UID `10001`. The worker `runtime-rust` target installs `lld` with `clang`, SHA-256 pinned `cargo-nextest` (`0.9.154`), `sccache` (`0.23.0`), `cargo-mutants` (`27.1.0` on `linux/amd64`), `/usr/local/bin/sumex-mutants` and `sumex-mutants-diff` (`0.3.0`), and `.cargo/config.toml` enabling `lld` (see [Rust Mutation Testing & Sizing](../reference/pipeline-sdk.md#rust-mutation-testing-sumex-mutants-diff--sumex-mutants-coverage--pool-ab-sizing)).

Because `deploy/docker-compose.yml` binds `0.0.0.0:50051` and `0.0.0.0:8080` with `SUMEX_ALLOW_UNAUTHENTICATED=false`, **`SUMEX_AUTH_TOKEN` is required** at startup (it fails closed if empty). Copy `deploy/.env.example` and generate a token before starting:

```bash
export SUMEX_AUTH_TOKEN="$(openssl rand -hex 32)"
docker compose -f deploy/docker-compose.yml up -d --build
```

For local-only loopback experimentation without Bearer auth, opt in explicitly (never on shared or exposed hosts):

```bash
SUMEX_ALLOW_UNAUTHENTICATED=true docker compose -f deploy/docker-compose.yml up -d --build
```

Enable remote worker spillover with the `distributed` profile:

```bash
SUMEX_AUTH_TOKEN="$SUMEX_AUTH_TOKEN" SUMEX_RUNNER=hybrid \
  docker compose -f deploy/docker-compose.yml \
  --profile distributed up -d --build --scale sumex-worker=2
```

Workers register over gRPC with the Control Plane and synchronize missing workspace blobs on demand from the Control Plane's **L2 CAS** into isolated per-worker **L1 CAS** (`emptyDir`, ephemeral per-Pod disk / local NVMe), eliminating `git clone` per step and shared `ReadWriteMany` (RWX) network filesystems (such as NFS/EFS).

## 2. Kubernetes Deployment via Helm

The [deploy/helm/sumex](https://github.com/fike/sumex/tree/main/deploy/helm/sumex) Helm chart supports single-node deployments, hybrid spillover (**Tier 0** local slots on `sumex-server` overflowing to remote workers), and multi-tier cluster isolation (full flag specs live in the [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md)):

```bash
helm install sumex ./deploy/helm/sumex \
  --namespace sumex-system \
  --create-namespace
```

**Verify the installation:** Confirm Pods are `Running`, then forward the HTTP port and inspect registered workers (`--auth-token` users should pass `Authorization: Bearer ...`):

```bash
kubectl get pods -n sumex-system
kubectl -n sumex-system port-forward svc/sumex-control-plane 8080:8080 &
curl -s http://127.0.0.1:8080/cluster/status
```

### Quick Terminology Key

If you have not read [Execution Tiers, Worker Pools & MicroVM Isolation](../explanation/isolation-and-execution-tiers.md) yet, here is what each Kubernetes term below refers to:

- **Tier 0 (`--runner hybrid`):** Local fast slots on `sumex-server` before overflowing excess steps to cluster workers.
- **Pool A (`workerPool`):** Long-lived `sumex-worker` Pods holding local L1 blob caches (`emptyDir`) and compiler caches (`ToolchainCacheLayout`).
- **Pool B (`kataPool`):** Optional single-use **Kata Containers** (`RuntimeClass: kata-clh-runtime-rs`, lightweight Cloud Hypervisor VMs) pre-booted by **`kubernetes-sigs/agent-sandbox`** (`SandboxWarmPool` / `SandboxClaim` CRDs) for `HIGH`-risk diffs and `release` builds.
- **Model C (`workerPool.autoscaling.keda`):** Queue-depth autoscaling via KEDA polling `GET /cluster/status` (`cluster.queued_steps`).

### Multi-Tier Worker Pools (`RFC-002`)

![Multi-Tier Kubernetes Execution Architecture: Tier 0, Pool A, Pool B Kata, and KEDA Model C](../assets/diagram-execution-tiers-routing.svg)

- **Local Host Spillover ("Tier 0" via `--runner hybrid`):** Executes routine steps in local Control Plane slots (`--local-slots`, `--local-vcpus`, `--hybrid-local-backend`) and overflows excess waves automatically to Pool A workers. Set `--hybrid-queue-for-autoscaler` (`controlPlane.hybrid.queueForAutoscaler: true`) so requests queue for Pool A even when `0` workers are registered yet.
- **Pool A — Warm Long-Lived Workers (`--runner cluster` / `hybrid`):** Persistent `sumex-worker` Pods backed by isolated `emptyDir` / NVMe L1 CAS and persistent toolchain caches (Go build/mod caches, Cargo target, Maven repository, npm, Bun, `uv`, pip, and Playwright browser caches). Consistent hashing (64 virtual nodes per worker) routes repeat repository runs to warm affinity Pods, while per-worker `fetch_lock` coalescing prevents duplicate cold CAS blob fetches.
- **Pool B — Zero-Trust Ephemeral MicroVMs (`--k8s-warm-pool` / `--k8s-release-warm-pool` / `--runner k8s-sandbox`):**
  - Claims pre-warmed `SandboxWarmPool` Pods (`kubernetes-sigs/agent-sandbox`, `RuntimeClass: kata-clh-runtime-rs`) for `"HIGH"` risk diffs, `stage: "release"`, untrusted fork PRs, or `isolation: "ephemeral_vm"`, deleting each `SandboxClaim` on exit. Default `kataPool.resources` sets `requests.memory: 1Gi` / `limits.memory: 8Gi` (`12Gi` for heavy Rust workspaces); set `RuntimeClass.overhead.podFixed.memory >= 512Mi–1Gi` under `sandbox_cgroup_only = true`.
  - For GitHub Release uploads without relaxing air-gap isolation on `--k8s-warm-pool`, set a distinct `--k8s-release-warm-pool` (`kataPool.releaseWarmPool`, public TCP `443` egress only) paired with `--github-release-token-injection` (`controlPlane.github.releaseTokenInjection: true`).
  - **When unconfigured (`kataPool.enabled=false`):** `isolation: "ephemeral_vm"` and untrusted PRs (`require_ephemeral_vm`) **fail closed** (`RunnerError::Remote`). Only trusted `"HIGH"` risk diffs and `isolation: "auto"` + `stage: "release"` fall back to Pool A (or Tier 0 in `hybrid` with `0` workers and `queueForAutoscaler=false`).
- **Elastic Horizontal Autoscaling ("Model C" in `RFC-002`):** Exposes live `cluster.queued_steps`, `cluster.total_workers`, `cluster.total_slots`, and `cluster.in_flight_slots` at `GET /cluster/status` for native chart KEDA `ScaledObject` triggers (`workerPool.autoscaling.keda.enabled=true`). Prometheus `GET /metrics` also exports `sumex_cluster_queued_steps`, `sumex_cluster_{workers_total,slots_total,in_flight_slots}`, and `sumex_queue_wait_ms`, while the chart's fallback `workerPool.autoscaling.hpa` scales on Pod CPU utilization rather than `queued_steps`.

### Copy-Pasteable Production `values.yaml` (Hybrid + Pool A KEDA + Pool B Kata)

```yaml
controlPlane:
  runner: hybrid
  clusterQueueTimeoutSecs: 1800
  hybrid:
    localSlots: 4
    localBackend: overlay
    queueForAutoscaler: true
  auth:
    existingSecret: sumex-auth          # key: auth-token
    workerExistingSecret: sumex-worker-auth # key: worker-auth-token (recommended)
    # Dedicated scoped secrets for remote WebDAV /cache/sccache (required when auth + remote cache are enabled)
    compilerCacheRwExistingSecret: sumex-compiler-cache-rw # key: compiler-cache-rw-token
    compilerCacheRoExistingSecret: sumex-compiler-cache-ro # key: compiler-cache-ro-token
    # Required when grpcTls.enabled=true; empty allowedWorkerHosts rejects RegisterWorker with PERMISSION_DENIED
    allowedWorkerHosts:
      - ".sumex-system.pod.cluster.local"
      - ".sumex-system.svc.cluster.local"
    # Replace with your Ingress / Service hostname when exposing /ui, /mcp, or /metrics externally
    httpAllowedHosts:
      - "sumex-control-plane.sumex-system.svc.cluster.local"
      - "sumex.example.com"
    httpAllowedOrigins:
      - "https://sumex.example.com"
  gc:
    compilerCacheMaxBytes: 21474836480  # 20 GiB deduplicated compiler cache cap
    maxBytes: 42949672960               # 40 GiB total L2 CAS cap (leaves headroom on 50Gi PVC)
  github:
    repos: ["your-org/your-repo"]
    appId: "123456"
    existingSecret: sumex-github-app    # key: github-app.pem
  grpcTls:
    enabled: true
    certManager:
      enabled: true
      issuerRef:
        name: sumex-internal-ca
        kind: ClusterIssuer
  persistence:
    enabled: true
    size: 50Gi
  backup:
    enabled: true
    destinationClaim: sumex-backups     # Pre-created RWO/RWX PVC for SQLite/audit/state snapshots
  metrics:
    serviceMonitor:
      enabled: true

workerPool:
  enabled: true
  replicas: 2
  image:
    tag: "v0.3.0-rust"
  maxSlots: 4
  drainTimeoutSecs: 30
  terminationGracePeriodSeconds: 45
  compilerCache:
    enabled: true
    remote:
      enabled: true
      keyPrefix: rust/v1
      existingSecret: sumex-compiler-cache-rw # key: compiler-cache-rw-token
  grpcTls:
    enabled: true
    certManager:
      enabled: true
      issuerRef:
        name: sumex-internal-ca
        kind: ClusterIssuer
  autoscaling:
    keda:
      enabled: true
      minReplicaCount: 1
      maxReplicaCount: 16
      pollingInterval: 5
      cooldownPeriod: 60
      targetQueuedSteps: "2"

kataPool:
  enabled: true
  warmReplicas: 2
  # null defaults to max(warmReplicas, 1) so FIFO queueing prevents SandboxClaim contention
  maxConcurrentClaims: null
  # Set > 1 to allow independent waves within one HIGH-risk PR to scale out across multiple Kata claims (yields automatically when another run waits)
  maxClaimsPerRun: 1
  # Concurrent step slots per Kata worker pod (slot-isolated CARGO_TARGET_DIR; size cpu/memory/cacheSizeLimit to ~4 vCPU / 4Gi RAM / >=4Gi per slot when > 1)
  maxSlots: 1
  runtimeClassName: kata-clh-runtime-rs
  auth:
    existingSecret: sumex-kata-auth     # key: kata-worker-auth-token (fetch-only)
  compilerCache:
    enabled: true
    remote:
      enabled: true
      keyPrefix: rust/v1
      existingSecret: sumex-compiler-cache-ro # key: compiler-cache-ro-token (read-only)
  grpcTls:
    enabled: true
    certManager:
      enabled: true
      issuerRef:
        name: sumex-internal-ca
        kind: ClusterIssuer

networkPolicy:
  enabled: true
```

When `workerPool.autoscaling.keda.enabled=true`, the chart renders a `keda.sh/v1alpha1` `ScaledObject` targeting `http://<fullname>-control-plane.<ns>.svc.cluster.local:8080/cluster/status` at `valueLocation: "cluster.queued_steps"` (plus an automatic `TriggerAuthentication` Bearer token when `controlPlane.auth` is set).

### Hardening & Offline Cache Options in Chart Values

- **PersistentVolumeClaim (PVC) Persistence & Single-Writer Safety:** Retain CAS blobs, SQLite WAL state, repository mirrors, and `audit.jsonl` across control plane restarts. `values.schema.json` caps `controlPlane.replicas` at `1`, and enabling `controlPlane.persistence.enabled=true` automatically configures `strategy: type: Recreate` to prevent `ReadWriteOnce` (single-node volume) `Multi-Attach` upgrade deadlocks.
- **Scoped RBAC & NetworkPolicy:** Restricts Pool B control-plane RBAC strictly to `sandboxclaims` and `pods`, allows DNS `UDP/TCP :53` in Kata `Managed` egress so `.svc.cluster.local` resolves, and blocks public `:443` / cloud metadata egress by default.
- **Portable Pool B Offline Dependency Caches:** Configure `kataPool.offlineCache` with `existingClaim` (`RWX`/`ROX` — `ReadWriteMany`/`ReadOnlyMany` PVC) or OCI `imageVolume`, internal mirror egress (`kataPool.networkPolicy.extraEgress`), and secondary Cargo workspace hydration (`deploy/scripts/hydrate-cargo-cache.sh`) — see [Pool B Offline Dependency Caches & Cargo Workspace Hydration](./kata-offline-cache.md).
- **Ingress & Values Validation:** Bundled `values.schema.json` and template guards validate chart configuration (`controlPlane.runner=k8s-sandbox` requiring `kataPool.enabled=true`, DNS-1123 pool names, `github.appId` requiring `github.existingSecret`, `grpcTls.enabled` requiring `existingSecret` or `certManager.enabled`, `backup.enabled` requiring `persistence.enabled` and `destinationClaim`, and `terminationGracePeriodSeconds >= drainTimeoutSecs`) at `helm install` / `helm upgrade` time.
- **Worker Container Toolchain Flavors & Init Hooks:** `.github/workflows/release-containers.yml` publishes multi-arch (`linux/amd64`, `linux/arm64`) images with SPDX Software Bill of Materials (SBOMs) and keyless Cosign signatures for `ghcr.io/fike/sumex-server`, `ghcr.io/fike/sumex-worker` (minimal `runtime` target), `ghcr.io/fike/sumex-worker:<version>-rust` (`runtime-rust` target), and `ghcr.io/fike/sumex-worker:<version>-polyglot` (`runtime-polyglot` target, including Node.js, Python 3, Go, and Rust), alongside an OCI Helm chart at `oci://ghcr.io/fike/charts/sumex`. Pool A workers also support `workerPool.extraInitContainers` alongside `extraVolumes` / `extraVolumeMounts`.
- **gRPC TLS / mutual TLS (mTLS) (`controlPlane.grpcTls` & `workerPool.grpcTls`):** Enable encrypted and mutually authenticated gRPC (`:50051` / `:50052`) via pre-existing Kubernetes Secrets (`existingSecret`, mounted with `defaultMode: 0440` at `/etc/sumex/tls`) or `cert-manager.io/v1` `Certificate` resources (`certManager.enabled=true`). Switching `controlPlane.grpcTls.enabled=true` automatically updates `--control-plane-advertise-url` and worker `--control-plane-url` to `https://`.
- **Prometheus `ServiceMonitor` & Consistent SQLite / `audit.jsonl` Backups:** Set `controlPlane.metrics.serviceMonitor.enabled=true` to scrape `/metrics` (automatically attaching `bearerTokenSecret` when auth is enabled), and configure `controlPlane.backup.enabled=true` with a `destinationClaim` PVC to schedule a rootless `CronJob` co-located with the control plane running `sqlite3 ... ".backup ..."` and copying `audit.jsonl`.
- **Digest-Pinned Scripts:** `deploy/docker/Dockerfile.tools` tracks container digests referenced by helper scripts (`SCORECARD_IMAGE`, `HELM_IMAGE`) for Dependabot updates and is verified against `deploy/scripts/check-image-digests.sh`.
- **Declarative TOML ConfigMaps (`controlPlane.config` & `workerPool.config`):** Set `enabled: true` with either inline `content` (renders a `ConfigMap` and `checksum/config` annotation for rolling restarts on upgrade) or `existingConfigMap`. Files mount read-only with `defaultMode: 0440` at `mountPath` and are passed via `--config`. Helm-rendered CLI `args` remain authoritative (`CLI > env > config > default`), and plaintext secrets are rejected.

### Helm Chart Control-Plane Governance & Reliability Values

The Helm chart (`deploy/helm/sumex/values.yaml`, validated by `values.schema.json`) exposes the following `sumex-server` runtime settings:

- **Kernel Isolation & Concurrency:** `controlPlane.maxConcurrentRuns` (`16`), `controlPlane.kernelIsolation` (`best-effort` | `strict` | `off`), `controlPlane.sandboxIsolateNetwork` (`false`), and `controlPlane.sandboxCgroupParent` (`""`).
- **GC, Auth & OTel:** `controlPlane.gc.minBlobAgeSecs` (`300`), `controlPlane.gc.runsMaxAgeSecs` (`2592000`), `controlPlane.auth.workerExistingSecret`, `controlPlane.auth.allowedWorkerHosts` (`[]`), `controlPlane.auth.httpAllowedHosts` (`[]`), `controlPlane.auth.httpAllowedOrigins` (`[]`), and `controlPlane.metrics.otlpEndpoint` (`""`).
- **GitHub & Evals:** `controlPlane.github.recheckComments` (`true`), `controlPlane.github.botActors` (`[]`), `controlPlane.github.detailsBaseUrl` (`""`), and `controlPlane.eval.allowedModels` (`[]`).
- **Provenance Signing (`controlPlane.provenance`):** `signing` (`disabled` | `cosign-keyless` | `cosign-key`), `cosignBin` (`cosign`), `existingSecret` (required when `signing: cosign-key`), `cosignKeyKey` (`cosign.key`), `tsaUrl`, `rekorUrl`, and `failClosed` (`false`).
- **Merge Queue & Step Queue:** `controlPlane.mergeQueue` (`depth: 4`, `autoMergeMode: disabled`, `autoMergeBranch: main`, `githubMergeMethod: squash`) and `controlPlane.stepQueue` (`concurrencyGroupLimits: []`, `maxQueuedSteps: 256`, `waitTimeoutSecs: 1800`).
- **Policy Guardrails (`controlPlane.policy`):** `requireTestsOnSrcChange` (`false`), `blockPipelineEditsByAgent` (`true`), `detectRewardHacking` (`true`), `blockSecrets` (`true`), and `sensitivePathPrefixes` (`[]`).
- **Pool B Resilience (`kataPool`):** `auth.existingSecret` (fetch-only `kata-worker-auth-token`), `unreconciledGraceSecs` (`30`), `circuitBreakerThreshold` (`3`), and `circuitBreakerBackoffSecs` (`30`).

### CLI Defaults vs. Helm Chart Defaults & Unmapped Flags

Keep these subtle differences in mind when moving from local binaries to Helm (`deploy/helm/sumex/values.yaml`):

| Setting | Binary CLI Default | Helm `values.yaml` Default |
| :--- | :--- | :--- |
| **`kernelIsolation` (`--runner local`)** | `off` | `best-effort` (Pool A & Pool B) |
| **`l1CasMaxGb`** | `10` GiB | `6` GiB (Pool A) / `1` GiB (Pool B) |
| **`maxCargoTargetGb`** | `0` (unlimited) | `8` GiB (Pool A) / `5` GiB (Pool B) |
| **`compileCacheSeed.maxCopyMb`** | `2048` MiB | `4096` MiB (Pool B) |

Dedicated scoped compiler-cache tokens are wired via `controlPlane.auth.compilerCacheRwExistingSecret` / `compilerCacheRoExistingSecret`, `workerPool.compilerCache.remote.existingSecret`, and `kataPool.compilerCache.remote.existingSecret` (Helm fails closed if remote caching is enabled with auth and no dedicated secret is configured, or if Pool A falls back to admin `SUMEX_AUTH_TOKEN`). For production clusters, also set `networkPolicy.enabled: true` and configure `controlPlane.auth.allowedWorkerHosts` (required for TLS worker registration). Flag present in `sumex-server` without a dedicated `values.yaml` key yet: `--github-speculative-queue` (`SUMEX_GITHUB_SPECULATIVE_QUEUE`).

### Pool Sizing, Heavy Workloads & `CARGO_BUILD_JOBS` Tuning

Under concurrent multi-PR Rust bursts (`cargo llvm-cov`, mutation sweeps, or E2E builds), oversubscribing CPU/RAM causes severe compile contention while starving lightweight checks (`fmt`, `shellcheck`, `uirapia`, dry-runs). Sumex mitigates contention at three layers:

1. **Declarative cross-run concurrency & priority lanes (`.sumex/pipeline.ts`):** Cap heavy steps with `concurrency: { group: "coverage", max_parallel: 1 }` and mark them `priority: "low"` (alias `"heavy"`), while marking quick checks `priority: "high"` (alias `"light"` / `"fast"`). Effective concurrency limits take the minimum of `step.concurrency.max_parallel`, `pipeline.concurrency_limits[group]`, and server `--concurrency-group-limit`.
2. **Pool A fast-lane Shortest-Job-First (SJF) fairness & multi-worker backfill:** When a heavy or oversized head waiter cannot fit yet on a pool with `>= 2` healthy workers, the scheduler reserves only the least-loaded worker for the heavy job to drain while allowing faster/higher-priority waiters to backfill onto remaining workers (with a bounded anti-starvation bypass cap of `2`).
3. **Explicit worker budgets & `CARGO_BUILD_JOBS` caps (Helm):** Pin worker capacity and compiler parallelism directly under `workerPool` (all `null` by default to keep host/cgroup auto-detection):
   - `workerPool.capacityVcpus` (`--capacity-vcpus` / `SUMEX_WORKER_CAPACITY_VCPUS`)
   - `workerPool.capacityMemoryMb` (`--capacity-memory-mb` / `SUMEX_WORKER_CAPACITY_MEMORY_MB`)
   - `workerPool.cargoBuildJobs` (`--cargo-build-jobs` / `SUMEX_WORKER_CARGO_BUILD_JOBS`) — enforced in runner `extra_env` so untrusted `step.env` cannot override it.
   - To isolate heavy jobs completely from general warm workers, deploy a second release/pool with a dedicated `workerPool.pool` name and size `capacityVcpus`, `capacityMemoryMb`, and `cargoBuildJobs` (for example `maxSlots: 2`, `capacityVcpus: 8`, `capacityMemoryMb: 16384`, `cargoBuildJobs: 4`).
4. **Reducing Pool B NVMe write wear on ephemeral Kata pods (`kataPool.cacheMedium`, `tmpMedium`, `cacheVolumeOverride`):**
   - By default, `l1-cas` and `tmp` remain disk-backed `emptyDir` volumes (`cacheMedium: ""`, `tmpMedium: ""`) for backwards compatibility.
   - On high-RAM hosts experiencing NVMe write amplification from consecutive Rust CI runs, set `kataPool.cacheMedium: "Memory"` and/or `kataPool.tmpMedium: "Memory"`, or mount a dedicated secondary scratch disk via `kataPool.cacheVolumeOverride` (mutually exclusive with `cacheMedium: "Memory"`).
   - **Memory-accounting trade-off & fail-closed guard:** Under Kata `sandbox_cgroup_only = true`, `tmpfs` pages count directly against Pod `memory.max` alongside guest RAM, `cloud-hypervisor`, and `virtiofsd`. Helm fails closed unless `kataPool.resources.limits.memory > sum(memory-backed emptyDir sizeLimits) + kataPool.memoryEmptyDirOverheadMi` (default `1024` MiB).

## 3. Bare-Metal `systemd` & Raw Kubernetes Manifests

For environments that prefer declarative raw manifests or host-level service units over Helm:

- **Bare-Metal `systemd` Control Plane Unit:** [deploy/systemd/sumex-server.service](https://github.com/fike/sumex/blob/main/deploy/systemd/sumex-server.service) (hardened service template for Linux hosts running `overlay` or `firecracker` runners).
- **Firecracker Bare-Metal Prerequisites (`--runner firecracker`):** Requires host `/dev/kvm` read/write access for the service account, the `firecracker` binary (`/usr/local/bin/firecracker`, override `--fc-bin`), an uncompressed Linux kernel image (`/var/lib/sumex/fc/vmlinux`, `--fc-kernel`), an ext4 rootfs image (`/var/lib/sumex/fc/rootfs.ext4`, `--fc-rootfs`, mounted read-only by Firecracker while workspaces run in `/tmp` tmpfs; buildable via `deploy/scripts/build-rootfs.sh`), and optionally a warm snapshot directory (`/var/lib/sumex/fc-snaps`, `--fc-snapshot-dir`). Tune slot concurrency with `--fc-slots` (default `4`). *(Note: currently uses fixed `1 vCPU` / `128 MiB` snapshot settings.)*
- **Multi-Tier Kubernetes Reference Manifest:** [deploy/k8s/sumex-multi-tier.yaml](https://github.com/fike/sumex/blob/main/deploy/k8s/sumex-multi-tier.yaml) (`sumex-server` Control Plane, Pool A warm `sumex-worker` Deployment, and Pool B Kata `SandboxWarmPool`).
- **Node-Level Runner DaemonSet:** [deploy/k8s/sumex-daemonset.yaml](https://github.com/fike/sumex/blob/main/deploy/k8s/sumex-daemonset.yaml) (schedules one rootless `sumex-server --runner=overlay` Pod per node with `/dev/fuse`, `/dev/kvm`, and an `fsGroup: 10001` `emptyDir` CAS volume—or optional pre-provisioned `hostPath` `Directory`).

## 4. Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| **`helm install` fails schema/template validation** | Missing paired fields (e.g., `k8s-sandbox` without `kataPool.enabled=true`, `github.appId` without `github.existingSecret`, `grpcTls.enabled` without `existingSecret`/`certManager`, or `terminationGracePeriodSeconds < drainTimeoutSecs`) | Check the schema error message and ensure paired secrets/timeouts match the production example above |
| **Queued steps time out waiting for workers** | Zero Pool A workers registered within `--cluster-no-worker-timeout-secs` (`600s`) or KEDA scale-from-zero ran with `queueForAutoscaler: false` | Set `controlPlane.hybrid.queueForAutoscaler: true`, inspect `GET /cluster/status`, and verify worker `--control-plane-url` (`https://` if gRPC TLS is enabled) |
| **Trusted `HIGH` / `release` steps run on Pool A, or `ephemeral_vm` / fork PRs fail with `RunnerError::Remote`** | `kataPool.enabled=false` (`--k8s-warm-pool` / `--k8s-api-url` unset) in `cluster`/`hybrid` mode | Untrusted PRs and explicit `isolation: "ephemeral_vm"` fail closed without Pool B. Set `controlPlane.runner: k8s-sandbox` (fails closed at startup) or enable `kataPool.enabled=true` and verify `RuntimeClass: kata-clh-runtime-rs` on cluster nodes |
| **Pool B `SandboxClaim` readiness timeouts during parallel waves** | `kataPool.maxConcurrentClaims` (`--k8s-max-concurrent-claims`) exceeds `kataPool.warmReplicas`, or `agent-sandbox-controller` is hung leaving claims unreconciled | Leave `kataPool.maxConcurrentClaims: null` (defaults to `max(kataPool.warmReplicas, 1)`) or match it to `warmReplicas`. Unreconciled claims (empty `status`) fast-fail after `--k8s-unreconciled-grace-secs` (`30s`) and trip the Pool B circuit breaker (`--k8s-circuit-breaker-threshold`, `--k8s-circuit-breaker-backoff-secs`); inspect `sumex_pool_b_*` on `GET /metrics` |
| **Worker disk exhaustion with `--share-cargo-target`** | Unpruned per-repo `slot-*` or `llvm-cov-target` build caches accumulating across runs | Set `--max-cargo-target-gb`, `--cargo-target-gc-interval-secs` (`300s`), and `--cargo-target-idle-max-age-secs` (`21600s`) on `sumex-worker`, and alert on `sumex_worker_disk_used_ratio` and `sumex_worker_cargo_target_bytes` |
| **PVC upgrade stuck in `Multi-Attach`** | Overriding `controlPlane.replicas > 1` or bypassing chart `Recreate` strategy on `ReadWriteOnce` storage | Keep `controlPlane.replicas: 1` with `controlPlane.persistence.enabled=true` |
| **`Pool B Kata worker OOMKilled` (`exit 137` / `http2 error`)** | Under `sandbox_cgroup_only = true`, `cloud-hypervisor`, `virtiofsd`, guest RAM, and any `medium: Memory` `emptyDir` hit `limits.memory + RuntimeClass.overhead.podFixed.memory` | `sumex-server` inspects Pod `state`/`lastState` before tearing down the `SandboxClaim` and suppresses blind retries. Raise `kataPool.resources.limits.memory` (e.g., `12Gi` for heavy Rust builds) and set `RuntimeClass.overhead.podFixed.memory >= 512Mi–1Gi` |
