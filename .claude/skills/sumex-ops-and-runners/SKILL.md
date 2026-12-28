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
4. **Cluster, Worker Pools & Compiler Caches:**
   - **Cluster telemetry & timeouts:** `GET /cluster/status` reports online workers, vCPUs/RAM, `effective_slots` (after PSI/load/memory/disk throttling), `pressure` snapshots, leases, and pools. Tune `--cluster-{no-worker,queue}-timeout-secs` and `--k8s-{claim-timeout,unreconciled-grace,circuit-breaker-backoff}-secs`, `--k8s-max-concurrent-claims`, `--k8s-max-claims-per-run`, and `--k8s-circuit-breaker-threshold`.
   - **Pool B concurrency & Helm tuning:** Tune `controlPlane.{maxConcurrentRuns,kernelIsolation,provenance,mergeQueue,stepQueue,policy}`, `controlPlane.metrics.otlpEndpoint`, `kataPool.{unreconciledGraceSecs,circuitBreakerThreshold,circuitBreakerBackoffSecs}`, `kataPool.maxClaimsPerRun` (surplus claims yield when another run waits), and `kataPool.maxSlots` (slot-isolated `CARGO_TARGET_DIR`, `~4 vCPU` / `4Gi` RAM / `>= 4Gi` `cacheSizeLimit` per slot).
   - **Worker L1 CAS, capacity & Cargo target GC:** Cap L1 CAS with `--l1-cas-max-gb` (default `10`). Pin worker budgets and compiler parallelism with `--capacity-vcpus`, `--capacity-memory-mb`, and `--cargo-build-jobs` (Helm `workerPool.{capacityVcpus,capacityMemoryMb,cargoBuildJobs}`, enforced over untrusted `step.env`). Pool A applies fast-lane Shortest-Job-First (SJF) fairness with multi-worker backfill. With `--share-cargo-target`, cap disk usage via `--max-cargo-target-gb`, `--cargo-target-gc-interval-secs`, and `--cargo-target-idle-max-age-secs`.
   - **Compiler caches & air-gapped Pool B:** Configure `workerPool.compilerCache` (`--sccache-{dir,max-size,read-only}`), WebDAV `/cache/sccache` (`--sccache-{remote-url,remote-token,persistent-daemon}`, server `--compiler-cache-{rw,ro}-token`), trusted `post_merge` `workerPool.cargoTargetSeedPublish`, and read-only `kataPool.{compileCacheSeed,compilerCache}` (Pool B forces `--sccache-read-only` and `readOnly: true`). For air-gapped Pool B, configure `kataPool.offlineCache` and `./deploy/scripts/audit-rustsec.sh`.
5. **Outbound GitHub Poller (`304` ETag):**
   - **Telemetry & checks:** `GET /github/status` exposes monitored repos, poll cadence, `304 Not Modified` hit rate, `manual_reruns_triggered`, and tracked heads. Publishes `Sumex CI` and decoupled `Sumex Policy` Check Runs linked via `--github-details-base-url`.
   - **Speculative queue & manual re-runs:** Enable PR lane stacking via `--github-speculative-queue`, `sumex:queue`, or `/merge`. Trigger webhook-free re-runs via GitHub UI **Re-run** (Check Suites ETag polling), trusted `/recheck` / `/sumex rerun` comments (`--github-recheck-comments`, `OWNER`/`MEMBER`/`COLLABORATOR` only), or `POST /admin/github/rerun`.
   - **GitHub App permissions:** Base webhook-free scopes are `Checks`, `Commit statuses`, `Pull requests` (Read & write), and `Contents` (Read-only). Raise `Contents: Read & write` for `--auto-merge-mode github` and add `Issues: Read & write` to auto-remove stale/unauthorized `sumex:queue` labels.
6. **Cron Scheduler, Audit Chain, Queue & GC:** `GET /scheduler/status`, `GET /audit/verify` (SHA-256 hash chain across `audit.jsonl`), `GET /queue` (`SpeculativeMergeQueue`), and `POST /admin/gc`.

## 3. Authentication, gRPC TLS/mTLS & Secret Redaction

1. **Auth tokens & non-loopback fail-closed:** Set `--auth-token` (`SUMEX_AUTH_TOKEN`) for Bearer auth on all non-`/healthz` HTTP/SSE/MCP routes and gRPC services. Prefer separate `sumex-worker --worker-auth-token` and fetch-only `--kata-worker-auth-token` tokens (non-loopback workers fail closed without auth and `--allowed-control-plane-url` or `--control-plane-url`).
2. **gRPC TLS/mTLS:** Configure `--grpc-tls-cert`, `--grpc-tls-key`, `--grpc-ca-cert`, and optional `--grpc-tls-domain`.
3. **Secret redaction:** Register known secrets via `--secrets-file` or `SUMEX_SECRET_<NAME>` so `SecretVault` scrubs stdout/stderr, distilled diagnostics, CAS logs, and Check Run annotations (never injecting `SUMEX_SECRET_*` into step environments).
