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

1. **Cluster & Worker Pools:** `GET /cluster/status` (online workers, available vCPUs/RAM, active leases, pool distribution).
2. **Outbound GitHub Poller (`304` ETag):** `GET /github/status` (monitored repos, poll cadence, `304 Not Modified` quota-free hit rate, tracked PR/branch/tag heads). Remember: webhooks stay disabled on the GitHub App (`Checks: Read & write`, `Commit statuses: Read & write`, `Pull requests: Read & write`, `Contents: Read-only`).
3. **Cron / Interval Scheduler:** `GET /scheduler/status` (next UTC cron trigger and last scheduled run IDs).
4. **Tamper-Evident Audit Chain:** `GET /audit/verify` (verifies SHA-256 hash chain integrity across `audit.jsonl`).
5. **Speculative Merge Queue (OCC):** `GET /queue` (active speculative batches and conflict bisect status).

## 3. Authentication & Secret Redaction

1. When exposing `sumex-server` beyond loopback, set `--auth-token` (`SUMEX_AUTH_TOKEN`) on the server and pass `--token` (`SUMEX_AUTH_TOKEN` or `Authorization: Bearer <token>`) from `sumex` CLI and MCP clients (`POST /mcp`, `/runs/*`, `/admin/gc`, and gRPC `ControlPlane`).
2. Supply step secrets exclusively via `--secrets-file` or `SUMEX_SECRET_<NAME>` environment variables so `SecretVault` automatically scrubs their values from stdout/stderr, distilled diagnostics, CAS logs, and GitHub Check Run annotations.
