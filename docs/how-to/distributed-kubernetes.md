# Docker Compose, Multi-Tier Kubernetes & Helm

<!-- SPDX-License-Identifier: Apache-2.0 -->

Scale Sumex beyond a single host using hardened container images, Docker Compose spillover profiles, or multi-tier Kubernetes worker pools.

## 1. Docker Compose (Single-Node & Distributed Profile)

Both [Dockerfile.server](https://github.com/fike/sumex/blob/main/deploy/docker/Dockerfile.server) and [Dockerfile.worker](https://github.com/fike/sumex/blob/main/deploy/docker/Dockerfile.worker) build multi-stage images running as non-root UID `10001`. Copy `deploy/.env.example` to customize optional overrides such as `SUMEX_AUTH_TOKEN`, `SUMEX_GITHUB_REPOS`, or `SUMEX_RUNNER`.

Start the standalone control plane (`:8080` HTTP/MCP, `:50051` gRPC):

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

Enable remote worker spillover with the `distributed` profile:

```bash
SUMEX_RUNNER=hybrid docker compose -f deploy/docker-compose.yml \
  --profile distributed up -d --build --scale sumex-worker=2
```

Workers register over gRPC (`WorkerRegistryService`) with the Control Plane and synchronize missing workspace blobs on demand from **L2 CAS** (`sumex-server`) into isolated per-worker **L1 CAS** (`L1CasStore` on local disk / `emptyDir`), eliminating `git clone` per step and shared `ReadWriteMany` NFS/EFS filesystems.

## 2. Kubernetes Deployment via Helm

The [deploy/helm/sumex](https://github.com/fike/sumex/tree/main/deploy/helm/sumex) Helm chart supports single-node deployments, hybrid spillover (**Tier 0** local slots on `sumex-server` overflowing to remote workers), and multi-tier cluster isolation (full flag specs live in the [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md)):

```bash
helm install sumex ./deploy/helm/sumex \
  --namespace sumex-system \
  --create-namespace
```

### Multi-Tier Worker Pools (`RFC-002`)

- **Local Host Spillover ("Tier 0" via `--runner hybrid`):** Executes routine steps in local Control Plane slots (`--local-slots`, `--local-vcpus`, `--hybrid-local-backend`) and overflows excess waves automatically to Pool A workers.
- **Pool A — Warm Long-Lived Workers (`--runner cluster` / `hybrid`):** Persistent `sumex-worker` Pods backed by isolated `emptyDir` / NVMe L1 CAS and persistent toolchain caches (`ToolchainCacheLayout`: Go build/mod caches, Cargo target, Maven repository, npm, Bun, `uv`, pip, and Playwright browser caches). A 64-virtual-node `ConsistentHashRing` routes repeat repository runs to warm affinity Pods, while singleflight `fetch_lock` coalescing avoids duplicate `FetchBlobs` transfers.
- **Pool B — Zero-Trust Ephemeral MicroVMs (`--k8s-warm-pool` / `--runner k8s-sandbox`):** Claims pre-warmed `SandboxWarmPool` Pods (`kubernetes-sigs/agent-sandbox`) using `RuntimeClass: kata-clh-runtime-rs` and deletes each `SandboxClaim` immediately upon step completion. Automatically selected by `TieredClusterRunner` for `RiskLevel::High` diffs, `Stage::Release` builds, or explicit `isolation: "ephemeral_vm"` steps.
- **Elastic Horizontal Autoscaling ("Model C" in `RFC-002`):** Exposes live `queued_steps`, `total_workers`, `total_slots`, and `in_flight_slots` at `GET /cluster/status` for Kubernetes HPA and KEDA `ScaledObject` triggers.

### Hardening & Offline Cache Options in Chart Values

- **PVC Persistence & Single-Writer Safety:** Retain CAS blobs, SQLite WAL state, repository mirrors, and `audit.jsonl` across control plane restarts. `values.schema.json` caps `controlPlane.replicas` at `1`, and enabling `controlPlane.persistence.enabled=true` automatically configures `strategy: type: Recreate` to prevent `ReadWriteOnce` `Multi-Attach` upgrade deadlocks.
- **Scoped RBAC & NetworkPolicy:** Restricts Pool B control-plane RBAC strictly to `sandboxclaims` and `pods`, allows DNS `UDP/TCP :53` in Kata `Managed` egress so `.svc.cluster.local` resolves, and blocks public `:443` / cloud metadata egress by default.
- **Portable Pool B Offline Dependency Caches:** Configure `kataPool.offlineCache` with `existingClaim` (`RWX`/`ROX` PVC) or OCI `imageVolume`, internal mirror egress (`kataPool.networkPolicy.extraEgress`), and secondary Cargo workspace hydration (`deploy/scripts/hydrate-cargo-cache.sh`) — see [Pool B Offline Dependency Caches & Cargo Workspace Hydration](./kata-offline-cache.md).
- **Ingress & Values Validation:** Bundled `values.schema.json` and template guards validate chart configuration (`controlPlane.runner=k8s-sandbox` requiring `kataPool.enabled=true`, DNS-1123 pool names, `github.appId` requiring `github.existingSecret`, `grpcTls.enabled` requiring `existingSecret` or `certManager.enabled`, `backup.enabled` requiring `persistence.enabled` and `destinationClaim`, and `terminationGracePeriodSeconds >= drainTimeoutSecs`) at `helm install` / `helm upgrade` time.
- **Worker Container Toolchain Flavors & Init Hooks:** `.github/workflows/release-containers.yml` publishes multi-arch (`linux/amd64`, `linux/arm64`) images with SPDX SBOMs and keyless Cosign signatures for `ghcr.io/fike/sumex-server`, `ghcr.io/fike/sumex-worker` (minimal `runtime` target), `ghcr.io/fike/sumex-worker:<version>-rust` (`runtime-rust` target), and `ghcr.io/fike/sumex-worker:<version>-polyglot` (`runtime-polyglot` target, including Node.js, Python 3, Go, and Rust), alongside an OCI Helm chart at `oci://ghcr.io/fike/charts/sumex`. Pool A workers also support `workerPool.extraInitContainers` alongside `extraVolumes` / `extraVolumeMounts`.
- **gRPC TLS / mTLS (`controlPlane.grpcTls` & `workerPool.grpcTls`):** Enable encrypted and mutually authenticated gRPC (`:50051` / `:50052`) via pre-existing Kubernetes Secrets (`existingSecret`, mounted with `defaultMode: 0440` at `/etc/sumex/tls`) or `cert-manager.io/v1` `Certificate` resources (`certManager.enabled=true`). Switching `controlPlane.grpcTls.enabled=true` automatically updates `--control-plane-advertise-url` and worker `--control-plane-url` to `https://`.
- **Prometheus `ServiceMonitor` & Consistent SQLite / `audit.jsonl` Backups:** Set `controlPlane.metrics.serviceMonitor.enabled=true` to scrape `/metrics` (automatically attaching `bearerTokenSecret` when auth is enabled), and configure `controlPlane.backup.enabled=true` with a `destinationClaim` PVC to schedule a rootless `CronJob` co-located with the control plane running `sqlite3 ... ".backup ..."` and copying `audit.jsonl`.
- **Digest-Pinned Scripts:** `deploy/docker/Dockerfile.tools` tracks container digests referenced by helper scripts (`SCORECARD_IMAGE`, `HELM_IMAGE`) for Dependabot updates and is verified against `deploy/scripts/check-image-digests.sh`.

## 3. Bare-Metal `systemd` & Raw Kubernetes Manifests

For environments that prefer declarative raw manifests or host-level service units over Helm:

- **`systemd` Control Plane Unit:** [deploy/systemd/sumex-server.service](https://github.com/fike/sumex/blob/main/deploy/systemd/sumex-server.service) (hardened service template for Linux hosts running `overlay` or `firecracker` runners).
- **Multi-Tier Kubernetes Reference Manifest:** [deploy/k8s/sumex-multi-tier.yaml](https://github.com/fike/sumex/blob/main/deploy/k8s/sumex-multi-tier.yaml) (`sumex-server` Control Plane, Pool A warm `sumex-worker` Deployment, and Pool B Kata `SandboxWarmPool`).
- **Node-Level Runner DaemonSet:** [deploy/k8s/sumex-daemonset.yaml](https://github.com/fike/sumex/blob/main/deploy/k8s/sumex-daemonset.yaml) (schedules one rootless `sumex-server --runner=overlay` Pod per node with `/dev/fuse`, `/dev/kvm`, and an `fsGroup: 10001` `emptyDir` CAS volume—or optional pre-provisioned `hostPath` `Directory`).
