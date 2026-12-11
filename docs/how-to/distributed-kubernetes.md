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

Workers register over gRPC with the control plane and synchronize missing workspace blobs on demand into isolated per-worker L1 CAS storage without shared network filesystems.

## 2. Kubernetes Deployment via Helm

The [deploy/helm/sumex](https://github.com/fike/sumex/tree/main/deploy/helm/sumex) Helm chart supports single-node deployments, hybrid Tier 0 spillover, and multi-tier cluster isolation:

```bash
helm install sumex ./deploy/helm/sumex \
  --namespace sumex-system \
  --create-namespace
```

### Multi-Tier Worker Pools (`RFC-002`)

- **Pool A — Warm Long-Lived Workers:** Stateful/Deployment `sumex-worker` Pods backed by isolated `emptyDir` / NVMe L1 CAS and persistent toolchain caches (`ToolchainCacheLayout`: Go build/mod caches, Cargo target, Maven repository, npm cache). Consistent hashing routes repeat repository runs to warm affinity Pods, while singleflight coalescing avoids duplicate `FetchBlobs` transfers.
- **Pool B — Zero-Trust Ephemeral MicroVMs:** Claims pre-warmed `SandboxWarmPool` Pods (`kubernetes-sigs/agent-sandbox`) using `RuntimeClass: kata-clh-runtime-rs` and deletes each `SandboxClaim` immediately upon step completion. Automatically selected for `RiskLevel::High` diffs, `Stage::Release` builds, or explicit `isolation: "ephemeral_vm"` steps.
- **Model C — Elastic Horizontal Autoscaling:** Exposes live `queued_steps`, `total_workers`, `total_slots`, and `in_flight_slots` at `GET /cluster/status` for HPA and KEDA `ScaledObject` triggers.

### Hardening Options in Chart Values

- **PVC Persistence:** Retain CAS blobs, SQLite WAL state, repository mirrors, and `audit.jsonl` across control plane restarts.
- **NetworkPolicy & RBAC:** Restrict Pod-to-Pod traffic and scope `SandboxClaim` lifecycle permissions for Pool B dispatch.
- **Ingress & Values Validation:** Bundled `values.schema.json` validates chart configuration at `helm install` / `helm upgrade` time.
