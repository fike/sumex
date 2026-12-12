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
- **Pool A — Warm Long-Lived Workers (`--runner cluster` / `hybrid`):** Persistent `sumex-worker` Pods backed by isolated `emptyDir` / NVMe L1 CAS and persistent toolchain caches (`ToolchainCacheLayout`: Go build/mod caches, Cargo target, Maven repository, npm cache). A 64-virtual-node `ConsistentHashRing` routes repeat repository runs to warm affinity Pods, while singleflight `fetch_lock` coalescing avoids duplicate `FetchBlobs` transfers.
- **Pool B — Zero-Trust Ephemeral MicroVMs (`--k8s-warm-pool` / `--runner k8s-sandbox`):** Claims pre-warmed `SandboxWarmPool` Pods (`kubernetes-sigs/agent-sandbox`) using `RuntimeClass: kata-clh-runtime-rs` and deletes each `SandboxClaim` immediately upon step completion. Automatically selected by `TieredClusterRunner` for `RiskLevel::High` diffs, `Stage::Release` builds, or explicit `isolation: "ephemeral_vm"` steps.
- **Elastic Horizontal Autoscaling ("Model C" in `RFC-002`):** Exposes live `queued_steps`, `total_workers`, `total_slots`, and `in_flight_slots` at `GET /cluster/status` for Kubernetes HPA and KEDA `ScaledObject` triggers.

### Hardening Options in Chart Values

- **PVC Persistence:** Retain CAS blobs, SQLite WAL state, repository mirrors, and `audit.jsonl` across control plane restarts.
- **NetworkPolicy & RBAC:** Restrict Pod-to-Pod traffic and scope `SandboxClaim` lifecycle permissions for Pool B dispatch.
- **Ingress & Values Validation:** Bundled `values.schema.json` validates chart configuration at `helm install` / `helm upgrade` time.

## 3. Bare-Metal `systemd` & Raw Kubernetes Manifests

For environments that prefer declarative raw manifests or host-level service units over Helm:

- **`systemd` Control Plane Unit:** [deploy/systemd/sumex-server.service](https://github.com/fike/sumex/blob/main/deploy/systemd/sumex-server.service) (hardened service template for Linux hosts running `overlay` or `firecracker` runners).
- **Multi-Tier Kubernetes Reference Manifest:** [deploy/k8s/sumex-multi-tier.yaml](https://github.com/fike/sumex/blob/main/deploy/k8s/sumex-multi-tier.yaml) (`sumex-server` Control Plane, Pool A warm `sumex-worker` Deployment, and Pool B Kata `SandboxWarmPool`).
- **Node-Level Worker DaemonSet:** [deploy/k8s/sumex-daemonset.yaml](https://github.com/fike/sumex/blob/main/deploy/k8s/sumex-daemonset.yaml) (schedules one warm `sumex-worker` per node to maximize local NVMe L1 CAS affinity).
