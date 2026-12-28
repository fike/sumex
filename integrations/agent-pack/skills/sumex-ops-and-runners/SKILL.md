---
name: sumex-ops-and-runners
description: "Configures, operates, and troubleshoots sumex-server and sumex-worker across local, overlay, firecracker, cluster, hybrid, and k8s-sandbox runners, outbound GitHub ETag polling, and /mcp."
license: Apache-2.0
---

# Operate & Troubleshoot `sumex-server` and `sumex-worker`

Use this runbook when starting, configuring, or diagnosing a Sumex control plane or worker fleet.

## 1. Choose the Right `--runner` Topology

| `--runner` Mode | Isolation & Mechanism | Best Fit |
| :--- | :--- | :--- |
| `local` | Isolated ephemeral temp dir + scrubbed env (`Tier 0`) | Fast local laptop iteration without FUSE/KVM dependencies |
| `overlay` | Rootless `fuse-overlayfs` copy-on-write mount (`Tier 0`) | Zero-copy workspace isolation on Linux developer hosts & single-node CI |
| `firecracker` | KVM microVM snapshot restore over `AF_VSOCK` | Hardware-virtualized multi-tenant or untrusted step execution on bare-metal Linux |
| `cluster` | Remote `sumex-worker` fleet (`Pool A`) with L1 CAS delta sync (`FetchBlobs`) | Horizontal build/test scaling across dedicated worker nodes or Kubernetes Deployments |
| `hybrid` | Local `overlay`/`local` fast-path (`--local-slots`, `--local-vcpus`) spilling over to `Pool A` | Lowest latency on bursty workloads while scaling peak DAG waves to remote workers |
| `k8s-sandbox` | Ephemeral Kata microVM pods claimed from Kubernetes `SandboxWarmPool` (`Pool B`) | Strict kernel-isolated execution in Kubernetes clusters |

## 2. Health, Telemetry & Verification Endpoints

Query the HTTP control plane (`--http-addr`, default `http://127.0.0.1:8080`):

1. **Quick CLI Check:** Run `sumex doctor` (or `sumex doctor --json` / `--http-url <URL>`) to verify `git`, `.sumex/pipeline.ts`, auth/TLS flags, gRPC `ControlPlane` reachability, HTTP `/healthz` (including chunked responses), Linux `kernel_sandbox` readiness (Landlock, cgroups v2, user namespaces), and optional runner/signing tools (`fuse-overlayfs`, `/dev/fuse`, `firecracker`, `/dev/kvm`, `docker`, `kubectl`, `cosign`) in one step.
2. **Liveness & Prometheus Metrics:** `GET /healthz` (unauthenticated version JSON) and `GET /metrics` (Prometheus `0.0.4` metrics including FinOps, `sumex_cluster_*`, `sumex_queue_wait_ms`, `sumex_worker_{effective_slots,psi_cpu_some10,psi_io_some10,mem_available_bytes,disk_used_ratio,cargo_target_bytes}`, `sumex_pool_b_*`, and `sumex_runner_errors_total`, plus optional OTLP export via `--otlp-endpoint`).
3. **Runs, UI, Live SSE, Logs & FinOps:** `GET /ui` (embedded read-only Web Run Inspector; `/ui/runs/{run_id}`), `GET /runs`, `GET /runs/{run_id}`, `GET /runs/{run_id}/logs`, `GET /runs/{run_id}/events`, and `GET /finops` (`?repo_id=...&since_ms=...`, also exposed via MCP `get_finops`). Protect browser/DNS-rebinding access with `--http-allowed-host` and `--http-allowed-origin`.
4. **Cluster, Worker Pools & Compiler Caches:** `GET /cluster/status` (online workers, available vCPUs/RAM, `effective_slots` after PSI/load/memory/disk pressure throttling, per-worker `pressure` snapshots, active leases, pool distribution; tune `--cluster-no-worker-timeout-secs`, `--cluster-queue-timeout-secs`, `--k8s-claim-timeout-secs`, `--k8s-max-concurrent-claims`, `--k8s-max-claims-per-run`, `--k8s-unreconciled-grace-secs`, `--k8s-circuit-breaker-threshold`, and `--k8s-circuit-breaker-backoff-secs`). In Helm, tune `controlPlane.{maxConcurrentRuns,kernelIsolation,provenance,mergeQueue,stepQueue,policy}`, `controlPlane.metrics.otlpEndpoint`, `kataPool.{unreconciledGraceSecs,circuitBreakerThreshold,circuitBreakerBackoffSecs}`, `kataPool.maxClaimsPerRun` for bounded intra-run Pool B parallelism (surplus claims yield automatically when another run waits), and `kataPool.maxSlots` for multi-slot Kata workers with slot-isolated `CARGO_TARGET_DIR` (`~4 vCPU` / `4Gi` RAM / `>= 4Gi` `cacheSizeLimit` per slot). Cap worker L1 CAS usage with `--l1-cas-max-gb` (default `10`), and when `--share-cargo-target` is enabled on `sumex-worker`, cap disk usage with `--max-cargo-target-gb`, `--cargo-target-gc-interval-secs`, and `--cargo-target-idle-max-age-secs`. For faster Rust builds across Pool A and Pool B, configure `workerPool.compilerCache` (`--sccache-dir`, `--sccache-max-size`, `--sccache-read-only`), remote WebDAV `/cache/sccache` (`--sccache-remote-url`, `--sccache-remote-token`, `--sccache-persistent-daemon`, server `--compiler-cache-rw-token` / `--compiler-cache-ro-token`), `workerPool.cargoTargetSeedPublish` (`--cargo-target-seed-publish-dir`, `--cargo-target-seed-publish-min-interval-secs` — trusted Pool A `post_merge` only), and read-only `kataPool.compileCacheSeed` / `kataPool.compilerCache` (Pool B always forces `--sccache-read-only` and `readOnly: true` mounts). For air-gapped Pool B Kata sandboxes, configure `kataPool.offlineCache` and verify advisories offline via `./deploy/scripts/audit-rustsec.sh`.
5. **Outbound GitHub Poller (`304` ETag):** `GET /github/status` (monitored repos, poll cadence, `304 Not Modified` quota-free hit rate, `manual_reruns_triggered`, tracked PR/branch/tag heads; publishes both `Sumex CI` and decoupled `Sumex Policy` Check Runs linked via `--github-details-base-url`). Enable global PR lane stacking via `--github-speculative-queue` (or per-PR `sumex:queue` / `/merge`). Manual re-runs work with zero webhooks via the GitHub UI **Re-run** button (Check Suites ETag polling), trusted `/recheck` / `/sumex rerun` PR comments (`--github-recheck-comments`, `OWNER`/`MEMBER`/`COLLABORATOR` only), or `POST /admin/github/rerun`. Base GitHub App permissions keep webhooks disabled (`Checks: Read & write`, `Commit statuses: Read & write`, `Pull requests: Read & write`, `Contents: Read-only`); raise `Contents: Read & write` for `--auto-merge-mode github` and add `Issues: Read & write` for automatic removal of stale/unauthorized `sumex:queue` labels.
6. **Cron Scheduler, Audit Chain, Queue & GC:** `GET /scheduler/status`, `GET /audit/verify` (SHA-256 hash chain across `audit.jsonl`), `GET /queue` (`SpeculativeMergeQueue`), and `POST /admin/gc`.

## 3. Authentication, gRPC TLS/mTLS & Secret Redaction

1. When exposing `sumex-server` or `sumex-worker` beyond loopback, set `--auth-token` (`SUMEX_AUTH_TOKEN`) to enforce `Authorization: Bearer <token>` on all non-`/healthz` HTTP/SSE/MCP routes and gRPC services, prefer separate `sumex-worker --worker-auth-token` (`SUMEX_WORKER_AUTH_TOKEN`, overriding `--auth-token`) and fetch-only `--kata-worker-auth-token` (`SUMEX_KATA_WORKER_AUTH_TOKEN`) tokens for Pool A and Pool B isolation (non-loopback `sumex-worker` binds fail closed without auth AND `--allowed-control-plane-url` or `--control-plane-url`), and configure `--grpc-tls-cert`, `--grpc-tls-key`, `--grpc-ca-cert`, and optional `--grpc-tls-domain` for TLS/mTLS.
2. Register known secret values with Control Plane `SecretVault` via `--secrets-file` or `SUMEX_SECRET_<NAME>` environment variables so `SecretVault` scrubs their values from stdout/stderr, distilled diagnostics, CAS logs, and GitHub Check Run annotations (step runners keep `SecretVault` redaction-only and never inject `SUMEX_SECRET_*` into step environments).
