# Day-2: Observability, Maintenance, Backup/Restore, Upgrades & Incident Runbooks

<!-- SPDX-License-Identifier: Apache-2.0 -->

Operate Sumex reliably after Go-Live: monitoring (`/ui`, Prometheus, OTel), storage GC, Backup & Restore, crash recovery, upgrades/rollbacks (including Kata warm-pod recycling), secret/TLS rotation, and incident triage. Pair with [Day-0 Planning](./production-planning-day0.md) and [Day-1 Deployment](./production-deploy-day1.md).

---

## 1. Observability: `/ui`, Prometheus Alerts & OTLP

### Using the 8-Tab `/ui` Run Inspector

Open `https://<your-host>/ui` (or `http://127.0.0.1:8080/ui` locally). When `--auth-token` is set, enter your Bearer token in the login bar (stored in memory only — never persisted to `localStorage`).

| Tab | What Operators Use It For |
| :--- | :--- |
| **Runs / Run Detail** | Filter runs by ID/repo/state, inspect DAG status, cache hits (`EXACT_CAS`/`AST_EARLY_CUTOFF`), Blast Radius, distilled diagnostics, and live SSE logs (search/wrap/copy/download) |
| **FinOps** | Convergence loops, abandonment rate, tokens saved, `compute_vcpu_ms`, and compiler-cache hit ratios |
| **Cluster** | Pool A worker health, `effective_slots`, PSI pressure, memory, and disk usage |
| **Queue** | `SpeculativeMergeQueue` lanes (`PENDING`, `SPECULATING`, `PASSED_WAITING_HEAD`, `MERGED`) |
| **Poller / Scheduler** | GitHub ETag `304` hit rate, rate-limit backoff, cron watermarks, and recent scheduled runs |
| **Audit** | On-demand hash-chain integrity check (`GET /audit/verify`) |

Reverse proxies fronting `/ui` must forward the external `Host` / `Origin` matching `--http-allowed-host` and `--http-allowed-origin`.

### Starter Prometheus Alerts (`PrometheusRule`)

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: sumex-alerts
  namespace: sumex-system
spec:
  groups:
    - name: sumex.rules
      rules:
        - alert: SumexPoolBCircuitBreakerOpen
          expr: sumex_pool_b_circuit_breaker_open == 1
          for: 2m
          labels: { severity: critical }
          annotations:
            summary: "Pool B Kata circuit breaker is open — untrusted PRs/releases blocked."
        - alert: SumexWorkerDiskHigh
          expr: sumex_worker_disk_used_ratio > 0.85
          for: 5m
          labels: { severity: warning }
          annotations:
            summary: "Pool A worker disk exceeded 85%; lower --max-cargo-target-gb or --l1-cas-max-gb."
        - alert: SumexL2CasNearQuota
          expr: sumex_l2_cas_quota_bytes > 0 and (sumex_l2_cas_objects_bytes / sumex_l2_cas_quota_bytes) > 0.90
          for: 10m
          labels: { severity: warning }
          annotations:
            summary: "L2 CAS usage > 90% of quota; 95% watermark GC should fire soon."
        - alert: SumexQueueBacklogHigh
          expr: sumex_cluster_queued_steps > 16
          for: 10m
          labels: { severity: warning }
          annotations:
            summary: "Queued steps stuck > 16 for 10m; inspect KEDA or worker PSI."
        - alert: SumexWorkerPsiStall
          expr: sumex_worker_psi_cpu_some10 > 25 or sumex_worker_psi_io_some10 > 25
          for: 5m
          labels: { severity: warning }
          annotations:
            summary: "Worker PSI CPU/IO stall > 25%; reduce maxSlots or cargoBuildJobs."
        - alert: SumexRunnerErrorsSpiking
          expr: increase(sumex_runner_errors_total[15m]) > 5
          labels: { severity: critical }
          annotations:
            summary: "More than 5 runner errors in 15m; inspect /ui logs and Pool A/B health."
```

For OpenTelemetry export, set `controlPlane.metrics.otlpEndpoint: "http://otel-collector:4318"` (sends HTTP/protobuf metrics to `<endpoint>/v1/metrics` alongside Prometheus `/metrics`).

---

## 2. Disk Space, Quotas & Manual GC

Size `--gc-max-bytes` at `75%–80%` of the Control Plane PVC (leaving room for `64 MiB` SQLite WAL + bare `mirrors/`) and `--compiler-cache-max-bytes` below it (`40%–50%` of PVC). Crossing **95%** triggers debounced async GC automatically.

Trigger an immediate GC pass manually:

```bash
curl -fsS -X POST https://sumex.example.com/admin/gc \
  -H "Authorization: Bearer $SUMEX_AUTH_TOKEN" | jq .
```

The JSON response reports expired `action_cache`/`compiler_cache`/`runs` rows, deleted blobs, reclaimed bytes, and quota eviction counters (`sumex_l2_cas_quota_evictions_total`).

**Emergency `ENOSPC` recovery:**
1. Pause incoming agent/poller pressure (temporarily scale workers or increase PVC size).
2. Run `POST /admin/gc` (or temporarily lower `--gc-max-bytes` / `--gc-max-age-secs` and restart).
3. On workers, lower `--max-cargo-target-gb` / `--l1-cas-max-gb` or restart the affected Pod to flush ephemeral `emptyDir`.

---

## 3. Backup & Restore

### Complete `--data-dir` Inventory

| Path | Contains | Backed Up by Helm `CronJob`? | Loss Impact |
| :--- | :--- | :---: | :--- |
| `sumex.db` | Action Cache, runs, FinOps, step queue (SQLite WAL) | Yes (`sqlite3 .backup`) | Loses run history, FinOps & cache index |
| `audit.jsonl` | Hash-chained immutable governance ledger | Yes | Breaks audit history continuity |
| `github_poller_state.json` | Handled PR comment IDs & Check Suite rerun stamps | Yes | Re-processes old comments/reruns on restart |
| `scheduler_state.json` | Per-group cron watermarks | Yes | May duplicate or miss immediate cron ticks |
| `cas/objects/` | Deduplicated blobs, logs, outputs, provenance | No (re-computable) | Warm hits miss once and rebuild cleanly |
| `mirrors/` | Bare Git mirrors | No (re-clonable) | Re-fetched automatically from GitHub |

*(Restoring `sumex.db` without `cas/objects/` is safe: missing output blobs automatically miss cache and re-execute live.)*

### Step-by-Step Restore Procedure (Helm)

1. Scale the Control Plane to `0` so SQLite WAL is closed cleanly:
   `kubectl -n sumex-system scale deploy/sumex-control-plane --replicas=0`
2. Launch a temporary restore pod (using the same `sumex-server` image and UID `10001`) mounting both `sumex-control-plane-cas-data` (`/var/lib/sumex`) and `sumex-backups` (`/backups`).
3. Copy the chosen snapshot (`sumex-YYYYMMDDTHHMMSSZ/`) into `/var/lib/sumex/` and **remove stale WAL files**:
   `rm -f /var/lib/sumex/sumex.db-wal /var/lib/sumex/sumex.db-shm`
4. Verify SQLite integrity before starting:
   `sqlite3 /var/lib/sumex/sumex.db "PRAGMA integrity_check;"` (must print `ok`).
5. Delete the restore pod, scale Control Plane back to `1`, and verify `GET /audit/verify` returns `"valid":true`.

**Restore drill:** Test this exact flow into a staging PVC quarterly and record RTO + `PRAGMA integrity_check` + `/audit/verify` output.

---

## 4. Crash Recovery

- **Torn `audit.jsonl` tail (`--audit-recover-truncated-tail`):** Power loss or `SIGKILL` mid-write can leave one unterminated trailing line.
  1. Confirm the failure message reports an **unterminated trailing line** — newline-terminated or mid-file hash mismatches indicate tampering and **always fail closed**.
  2. Start `sumex-server` once with `--audit-recover-truncated-tail` (under Helm, `values.yaml` has no dedicated key — set `audit_recover_truncated_tail = true` temporarily in `controlPlane.config.content`, or run a one-shot rescue pod).
  3. Confirm startup succeeds and `GET /audit/verify` returns `"valid":true`.
  4. **Immediately disable the flag** (`false`) so future corruption fails closed again.
- **SQLite WAL recovery:** SQLite replays `sumex.db-wal` automatically on restart; never delete `-wal` while a live `sumex-server` runs.
- **What startup sweepers self-heal vs. manual:** `TrackedChildGuard`, `TrackedTempDirGuard`, `L1CasStore::sweep_stale_artifacts`, and the Pool B stale-owner claim reaper clean orphan processes, temp dirs, `.tmp.` blobs, and abandoned `SandboxClaim`s automatically. Manually delete stuck `SandboxClaim`s only if the `agent-sandbox` controller itself hung.

---

## 5. Upgrades & Zero-Data-Loss Rollbacks

1. **Take a pre-upgrade snapshot:** Trigger the backup `CronJob` manually (`kubectl create job --from=cronjob/sumex-backup sumex-pre-upgrade -n sumex-system`).
2. **Upgrade Control Plane & Pool A:** Run `helm upgrade` (or swap binaries on `systemd` / `docker compose up -d`). Because `Recreate` replaces the single Control Plane Pod, wait for `/healthz` before restarting Pool A workers (honoring `drainTimeoutSecs` and `pdb`).
3. **Recycle Kata `SandboxWarmPool` warm pods (CRITICAL):** Changing `SandboxTemplate` image, TLS certs, offline cache, or `args` does **not** automatically recreate already-warmed idle pods. Delete old warm pods (or scale `SandboxWarmPool` `replicas` `0 -> N`) so new steps never claim stale pods.
4. **Rollback:** Run `helm rollback sumex <REV> -n sumex-system` (only restore the pre-upgrade `sumex.db` if schema incompatibility occurs), and recycle Kata warm pods again.
5. **Upgrading `v0.2.0 -> v0.3.0`:** Verify dedicated `--compiler-cache-{rw,ro}-token` / `--sccache-remote-token` Secrets are wired (admin `--auth-token` now returns `401` on `/cache/sccache`), review the **21** default sensitive prefixes, and account for per-function AST *Test Integrity Delta*.

---

## 6. Secret & Certificate Rotation

> [!CAUTION]
> **Static-at-Startup Reload Trap:** When `cert-manager` renews TLS Secrets at `renewBefore: 360h`, running Pods keep serving the **old expiring certificate in memory** until restarted. Always pair renewals with Pod rollouts and Kata warm-pod recycling.

| Credential / File | Hot-Reloaded? | Rotation Action |
| :--- | :---: | :--- |
| `--k8s-token-file` (ServiceAccount JWT) | **Yes** | Automatic on TTL/rotation/`401` |
| `--grpc-tls-cert`, `--grpc-tls-key`, `--grpc-ca-cert` | **No (startup)** | Rollout restart CP + Pool A + recycle Kata warm pods |
| `--github-app-private-key` | **No (startup)** | Add new key in GitHub App -> update Secret -> restart CP -> revoke old key |
| Auth / worker / kata / compiler-cache tokens | **No (startup)** | Update Secret -> restart CP + matching pool together |
| `--secrets-file` & `--config` TOML | **No (startup)** | Update file/ConfigMap -> rollout restart (`checksum/config` handles inline Helm) |

---

## 7. Consolidated Incident Triage Runbook

| Symptom / Alert | Likely Cause | Immediate Action |
| :--- | :--- | :--- |
| **`Pool B Kata worker OOMKilled` (`exit 137`)** | Guest + VMM + `virtiofsd` + `tmpfs` hit `limits.memory` under `sandbox_cgroup_only = true` | Raise `kataPool.resources.limits.memory` (`12Gi+` for Rust) and `RuntimeClass.overhead.podFixed.memory` (`>= 512Mi–1Gi`); `retries_suppressed` skips blind retries |
| **Step timeout (`partial output` + `/proc` snapshot)** | Step hit `resources.timeout_ms`, gRPC ceiling (`3690s`), or queue timeout | Inspect `/proc` snapshot in `/ui` for hung subprocesses; adjust `timeout_ms` for cold 4-vCPU Pool B pods |
| **Pool A `DeadlineExceeded` failover / breaker open** | Single Pool A worker stalled (`pre_pr` `<= 300s` retries once on peer) or `3/3` PR breaker tripped | Check `sumex_worker_psi_*` & disk ratio; after fixing, trigger `/recheck` or `POST /admin/github/rerun` |
| **`401`/`403` on `/cache/sccache`** | Admin token sent (`401`), RO token tried `PUT` (`403`), or browser `Origin` rejected | Wire dedicated `--sccache-remote-token` matching RW (Pool A) or RO (Pool B) |
| **`403` on `/ui` or `/metrics`** | Request `Host` or `Origin` missing from allowlist | Add external hostname/origin to `--http-allowed-host` / `--http-allowed-origin` |
| **`429` / `503` rate or concurrency limits** | Built-in cap hit: API `120/s` (burst `240`, conc `128`), `/cache/sccache` `600/s` (burst `1200`), `/ui` `30/s` (burst `60`, conc `32`), SSE `64` (`300s` idle), `--max-concurrent-runs 16`, or GitHub `rate_limit_until_unix_ms` | Back off polling clients, raise `--max-concurrent-runs` if host allows, or check `GET /github/status` rate-limit reset timestamp |
| **Stuck GitHub Check Runs (`queued` / `in_progress`)** | Zero healthy workers, Pool B breaker open, or CP restarted mid-run | Inspect `GET /cluster/status`, `sumex_pool_b_*`, and trigger `/recheck` or `POST /admin/github/rerun` |
| **`RegisterWorker` `PERMISSION_DENIED` with TLS** | Missing or mismatched `controlPlane.auth.allowedWorkerHosts` | Add worker Pod/Service DNS suffixes or CIDRs and restart CP |
| **`sumex doctor` warnings** | Missing `fuse-overlayfs`, restricted `userns`, stale auth/TLS, or unreachable `:50051`/`:8080` | Follow the exact JSON hint emitted by `sumex doctor --json` (Ubuntu `userns` degrades cleanly under `best-effort`) |
