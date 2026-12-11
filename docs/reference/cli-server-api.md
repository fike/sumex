# CLI, Control Plane API & Policy Guardrails

<!-- SPDX-License-Identifier: Apache-2.0 -->

Reference specification for the `sumex` CLI, `sumex-server` flags, HTTP/gRPC endpoints, and `PolicyEngine` governance checks.

## 1. `sumex` CLI

Global flags: `--server <URL>` (`SUMEX_SERVER`, default `http://127.0.0.1:50051`) and `--token <TOKEN>` (`SUMEX_AUTH_TOKEN`).

| Command | Flags / Args | Behavior |
| :--- | :--- | :--- |
| `sumex init` | — | Creates a starter `.sumex/pipeline.ts` in the current directory |
| `sumex run` | `--repo-id`, `--step`, `--stage` (default `pre_pr`), `--tui` | Submits uncommitted `git diff HEAD` for remote speculative execution |
| `sumex watch` | `--repo-id`, `--step`, `--stage`, `--interval-ms` (default `1000`) | Watches uncommitted diffs and re-runs affected DAG waves automatically |
| `sumex status <RUN_ID>` | `<RUN_ID>` | Prints run status, step results, and distilled failure diagnostics |
| `sumex import-gha` | `--workflow` (default `.github/workflows/ci.yml`), `--out` | Converts a GitHub Actions YAML workflow into `.sumex/pipeline.ts` |

## 2. `sumex-server` CLI Flags & Environment Variables

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--grpc-addr` | `SUMEX_GRPC_ADDR` | `0.0.0.0:50051` | gRPC control plane listen address |
| `--http-addr` | `SUMEX_HTTP_ADDR` | `0.0.0.0:8080` | HTTP / MCP listen address |
| `--data-dir` | `SUMEX_DATA_DIR` | `.sumex-data` | CAS blobs, SQLite WAL, mirrors, and `audit.jsonl` directory |
| `--repo-root` | `SUMEX_REPO_ROOT` | `None` | Base repository workspace root |
| `--auth-token` | `SUMEX_AUTH_TOKEN` | `None` | Bearer token protecting `/mcp`, `/runs/*`, `/admin/gc`, and gRPC |
| `--secrets-file` | `SUMEX_SECRETS_FILE` | `None` | Secrets JSON scrubbed from step logs by `SecretVault` |
| `--runner` | `SUMEX_RUNNER` | `local` | Sandbox backend (`local`, `overlay`, `firecracker`, cluster/hybrid modes) |
| `--fc-bin` | `SUMEX_FC_BIN` | `/usr/local/bin/firecracker` | Firecracker binary path |
| `--fc-kernel` | `SUMEX_FC_KERNEL` | `/var/lib/sumex/fc/vmlinux` | Uncompressed Linux kernel path for Firecracker |
| `--fc-rootfs` | `SUMEX_FC_ROOTFS` | `/var/lib/sumex/fc/rootfs.ext4` | Guest ext4 root filesystem image for Firecracker |
| `--fc-snapshot-dir` | `SUMEX_FC_SNAPSHOT_DIR` | `/var/lib/sumex/fc-snaps` | Snapshot directory for warm microVM restores |
| `--fc-slots` | `SUMEX_FC_SLOTS` | `4` | Concurrent Firecracker microVM slot pool size |
| `--eval-endpoint` | `SUMEX_EVAL_ENDPOINT` | `None` | OpenAI-compatible LLM-as-a-Judge endpoint |
| `--eval-model` | `SUMEX_EVAL_MODEL` | `default-judge` | Judge model identifier |
| `--github-repo` | `SUMEX_GITHUB_REPOS` | `[]` | Monitored `owner/repo` entries |
| `--github-app-id` | `SUMEX_GITHUB_APP_ID` | `None` | GitHub App ID for RS256 JWT authentication |
| `--github-app-private-key` | `SUMEX_GITHUB_APP_PRIVATE_KEY` | `None` | Path to GitHub App RSA private key PEM |
| `--github-app-installation-id` | `SUMEX_GITHUB_APP_INSTALLATION_ID` | `None` | Optional explicit installation ID |
| `--github-poll-secs` | `SUMEX_GITHUB_POLL_SECS` | `15` | Outbound ETag polling cadence in seconds |
| `--gc-interval-secs` | `SUMEX_GC_INTERVAL_SECS` | `3600` | Periodic CAS garbage collection interval (`0` disables) |
| `--gc-max-age-secs` | `SUMEX_GC_MAX_AGE_SECS` | `604800` | Retention window before GC prunes unreferenced artifacts (7 days) |
| `--scheduler-tick-secs` | `SUMEX_SCHEDULER_TICK_SECS` | `30` | Cron/interval scheduler tick period (`0` disables) |

## 3. Control Plane HTTP Endpoints

| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/healthz` | `GET` | Liveness probe and service version JSON |
| `/mcp` | `POST` / `GET` | Streamable HTTP and SSE MCP transport (Bearer-protected when `--auth-token` is set) |
| `/audit/verify` | `GET` | Verifies integrity across the entire hash-chained `audit.jsonl` ledger |
| `/queue` | `GET` | Speculative Merge Queue state (`active`, `merged`, `rejected`) |
| `/github/status` | `GET` | Outbound poller telemetry (`auth_mode`, ETag `304` hits, PR/branch/tag counters) |
| `/scheduler/status` | `GET` | Cron/interval scheduler telemetry (`total_ticks`, `triggered_runs`, `recent_runs`) |
| `/cluster/status` | `GET` | Distributed worker telemetry (`queued_steps`, `total_workers`, `total_slots`, `in_flight_slots`) |
| `/runs/{run_id}` | `GET` | Run verdict, step cache statuses, policy evaluation, and diagnostics JSON |
| `/runs/{run_id}/events` | `GET` | Live or completed SSE stream of run and step lifecycle events |
| `/admin/gc` | `POST` | Triggers an immediate CAS and action cache GC pass (Bearer-protected when `--auth-token` is set) |

## 4. `PolicyEngine` Two-Stage Guardrails

Every patch evaluation applies deterministic governance checks before and after DAG execution:

- **Stage 1 — Secret Leak Hard Block:** Blocks diffs introducing cloud access keys, personal access tokens, private key headers, or API keys before any step runs (`PolicyDecision::Block`).
- **Stage 1 — Trust Separation:** Modifications inside `.sumex/` submitted by an AI agent elevate risk to `High` and require `HumanReviewRequired`.
- **Stage 1 — Test Integrity Delta & Optional TDD Gate:** Removing test assertions or adding compiler/linter suppression directives escalates decisions to `HumanReviewRequired`; when enabled, production code edits without accompanying test additions also require human review.
- **Stage 2 — Blast Radius, Provenance & Audit Ledger:** Scores touched path count and sensitive prefixes (`.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`), attaches SLSA v1.0 provenance (`https://slsa.dev/provenance/v1`), scrubs output via `SecretVault`, and appends SHA-256 hash-chained records to `audit.jsonl`.
