# CLI, Control Plane, Worker & Policy Reference

<!-- SPDX-License-Identifier: Apache-2.0 -->

Reference specification for the `sumex` CLI, `deploy/scripts/install.sh` release installer, `sumex-server` flags, `sumex-worker` flags, HTTP/MCP/gRPC endpoints, and `PolicyEngine` governance checks.

For conceptual context and deployment playbooks, see [From GitHub Actions to Sumex: Core Concepts](../explanation/from-ci-to-sumex.md), [Caching, AST Early Cutoff & Shared-Nothing Sync](../explanation/caching-and-ast-cutoff.md), [Execution Tiers, Worker Pools & MicroVM Isolation](../explanation/isolation-and-execution-tiers.md), [AI Coding Agents, MCP, Distillation & FinOps](../explanation/agent-workflows-distillation-finops.md), the [Glossary of Sumex Terms](./glossary.md), [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md), [Pool B Offline Dependency Caches](../how-to/kata-offline-cache.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](../explanation/policy-and-security.md), and the [Pre-Release Verification Gate](../how-to/release-checklist.md).

## Quick Cheat Sheet (Most Common Commands)

```bash
sumex-server --repo-root . --runner overlay --data-dir .sumex-data   # Start Control Plane daemon
sumex init                                                            # Create manifest-aware .sumex/pipeline.ts
sumex doctor                                                          # Check Git, auth/TLS, runners & server
sumex run                                                             # Speculative check on uncommitted edits
sumex cancel <RUN_ID>                                                 # Cooperatively cancel an active run
sumex watch                                                           # Continuous re-runs on file save
sumex import-gha --workflow .github/workflows/ci.yml                  # Migrate GitHub Actions workflow
```

## 1. `sumex` CLI

Global flags (accepted before or after subcommands via `global = true`): `--version` (`-V`), `--server <URL>` (`SUMEX_SERVER`, default `http://127.0.0.1:50051`), `--http-url <URL>` (`SUMEX_HTTP_URL`), `--token <TOKEN>` (`SUMEX_AUTH_TOKEN`), `--grpc-ca-cert <PATH>` (`SUMEX_GRPC_CA_CERT`), `--grpc-tls-cert <PATH>` (`SUMEX_GRPC_TLS_CERT`), `--grpc-tls-key <PATH>` (`SUMEX_GRPC_TLS_KEY`), and `--grpc-tls-domain <NAME>` (`SUMEX_GRPC_TLS_DOMAIN`).

When any TLS flag is supplied, plaintext `http://` `--server` URLs are rejected. HTTP/MCP commands (`logs`, `runs`, `finops`) and `doctor` infer `:8080` (preserving `http://`/`https://`) only when `--server` explicitly uses `:50051`; otherwise pass `--http-url` / `SUMEX_HTTP_URL` (`doctor` skips the `:8080` probe with a warning).

| Command | Flags / Args | Defaults & Behavior |
| :--- | :--- | :--- |
| `sumex init` | `--agents`, `--mcp-url <URL>`, `--force` | Resolves the Git root (warning on stderr and falling back to cwd outside Git), detects project manifests, and writes `.sumex/pipeline.ts` (rejecting symlink escapes). With `--agents`, installs the Agent Pack and MCP configs targeting `--mcp-url` (`SUMEX_MCP_URL`, default `http://127.0.0.1:8080/mcp`). Preserves existing files unless `--force` is set. See notes below. |
| `sumex run` | `--repo-id <REPO_ID>`, `--step <STEP>` *(repeatable)*, `--stage <STAGE>`, `--tui`, `--json`, `--speculative-queue`, `--allow-truncated-untracked` | Submits uncommitted `git diff HEAD` (routing non-UTF-8 tracked edits/deletes via `extra_files`) plus non-ignored untracked files via `ControlPlane/SubmitPatch`. Fails closed if untracked caps truncate unless `--allow-truncated-untracked` is set. `--stage` defaults to `pre_pr` (comma-separated or `all`/`*`); `--json` and `--tui` are mutually exclusive. |
| `sumex watch` | `--repo-id <REPO_ID>`, `--step <STEP>` *(repeatable)*, `--stage <STAGE>`, `--interval-ms <MS>`, `--debounce-ms <MS>`, `--tui`, `--json`, `--speculative-queue`, `--allow-truncated-untracked` | Polls diffs/untracked files by SHA-256 digest with backoff up to `30 s`, changed-path stderr logging, and `Ctrl+C` shutdown. Supports `--tui` (TTY fallback), `--json` NDJSON (conflicts with `--tui`), and `--speculative-queue`. `--stage` defaults to `pre_pr`; `--debounce-ms` is `300`; `--interval-ms` is `1000` (`200 ms` floor). |
| `sumex status <RUN_ID>` | `<RUN_ID>`, `--json` | Prints run state (`PASSED`, `FAILED`, `BLOCKED_BY_POLICY`, etc.), `blast_radius` (+ `contributors`), optional `Cosign Bundle`, `Evals` pass counts, latency, step results (`EXACT_CAS`, `AST_EARLY_CUTOFF`, `NONE`), and distilled failure diagnostics via `ControlPlane/GetRunStatus`; `--json` emits structured JSON matching the `/mcp` `get_run_status` schema (plus `inline_diagnostics`) including `provenance_cas_hash`, optional `provenance_bundle_cas_hash`, `eval_verdicts`, and `policy.blast_radius_contributors` |
| `sumex cancel <RUN_ID>` | `<RUN_ID>`, `--json` | Requests cooperative cancellation of an active speculative or asynchronous run via `ControlPlane/CancelRun` (terminating in-flight step process groups and persisting `CANCELLED`, or reporting `cancelled: false` with the current state for already-finished runs); `--json` emits structured JSON matching the `/mcp` `cancel_run` schema |
| `sumex logs <RUN_ID>` | `<RUN_ID>`, `--step <STEP>`, `--tail-bytes <N>`, `--json`, `--raw` | Fetches redacted console log tails from `GET /runs/{run_id}/logs` (`tail_bytes` default `65536`, max `1048576`). Sends metadata headers to stderr when stdout is piped or `--raw` is passed (conflicts with `--json`). Uses global `--http-url` / `SUMEX_HTTP_URL` (only inferring `:8080` when `--server` uses `:50051`). |
| `sumex runs` | `--repo <REPO_ID>`, `--state <STATE>`, `--limit <N>`, `--json` | Lists recent runs ordered newest-first from `GET /runs` (`limit` validated client-side `1..=200`, default `25`, optional exact `--repo` and case-insensitive `--state` filters); uses global `--http-url` / `SUMEX_HTTP_URL` (only inferring `:8080` when `--server` uses `:50051`); `--json` emits `{ runs }` |
| `sumex finops` | `--repo <REPO_ID>`, `--since-ms <UNIX_MS>`, `--json` | Displays Agentic FinOps metrics (runs, convergence loops, abandonment rate, tokens saved, vCPU-ms, cache hits/misses, `compiler_cache`, `by_agent`, and extended per-repo breakdowns) from `GET /finops`; uses global `--http-url` / `SUMEX_HTTP_URL` (only inferring `:8080` when `--server` uses `:50051`); `--json` emits `FinOpsSummary` JSON |
| `sumex validate` | `--file <PATH>`, `--json` | Evaluates `.sumex/pipeline.ts` offline inside `sumex-dsl` (rejecting symlinks and relative escapes). Warns on `AST_CUTOFF_BROAD_INPUTS` (`ast_early_cutoff` with `**/*` or `**`), `SHORT_RUST_OR_POOL_B_TIMEOUT` (`timeout_ms < 300000` on Rust or Pool B/release steps), and `UNBOUNDED_JEST_WORKERS` (Jest without `--maxWorkers` or `--runInBand`). Exits `1` on DAG/IO errors; `--json` emits validation JSON. |
| `sumex import-gha` | `--workflow <PATH>`, `--out <PATH>`, `--force` | Converts GitHub Actions `run:` steps to zero-shell `command`/`commands` + declarative `env` (defaulting omitted `shell:` to `bash -eo pipefail -c`; explicit `sh`/`dash`/`ash` uses `sh -ec`), deterministically truncates/hashes step IDs to `<= 128` bytes, omits runner-stripped secret tokens from `env_allowlist` with warnings, maps `needs:` (`depends_on`), `working-directory`, `timeout-minutes` (`1 s–24 h`), validated `schedule.cron` (`stage: "scheduled"` when schedule-only), tag-only `on.push.tags` (`stage: "release"`), leaf `continue-on-error` (`blocking: false`), language-sized `resources`, auto Jest `--maxWorkers`, and polyglot `distiller`/`inputs`. Refuses symlinks and existing outputs unless `--force` is set. Defaults: `.github/workflows/ci.yml` -> `.sumex/pipeline.ts`. |
| `sumex doctor` | `--json` | Checks `git`, repo/`.sumex/`/`.sumex-data/` `.gitignore` hygiene, auth/TLS flags (warning on blank tokens), gRPC `ControlPlane`, HTTP `/healthz` (global `--http-url` / `SUMEX_HTTP_URL`; inferred `:8080` only when `--server` uses `:50051`, otherwise skipped with a warning; chunked JSON safe), Linux `kernel_sandbox` readiness, and optional tools (`fuse-overlayfs`, `/dev/fuse`, `firecracker`, `/dev/kvm`, `docker`, `kubectl`, `cosign`). Exits `1` on failure; `--json` emits report JSON. |

#### Output Formats, Patch Caps & Interactive TUI (`sumex run`)

- **Payload caps (`extra_files` & gRPC):** Untracked non-ignored files respect `.gitignore` and cap at `512` files, `1 MiB` per file, and `2 MiB` total inside a `64 MiB` gRPC `SubmitPatch` message. Truncation fails closed unless `--allow-truncated-untracked` is set; non-UTF-8 tracked edits/deletes are routed as raw `extra_files` deltas.
- **Plain-text & `--json` output:** Text summaries (also printed after exiting `--tui`) show canonical states/cache labels (`PASSED`, `FAILED`, `BLOCKED_BY_POLICY`, `EXACT_CAS`, `AST_EARLY_CUTOFF`, `NONE`), `blast_radius` (+ `contributors`), optional `Cosign Bundle`, `Evals` counts, and truncation warnings. `--json` matches the `/mcp` `submit_patch` schema plus optional `untracked_truncation` when allowed.
- **Interactive `--tui` mode:** Non-TTY falls back to plain text. Live runs stream `ControlPlane/StreamRunEvents` (posting a polling-fallback notice at `250 ms..2 s`), preserve `virtual_tree_hash`, honor `NO_COLOR` and light-terminal themes (`SUMEX_TUI_THEME=light` / `COLORFGBG`), mark focus with thick borders, wrap on word boundaries, show `(+N more)`/scrolling on Policy overflow, display step telemetry (`backend`/`worker`/`queue`/`boot`/`[flaky]`), and render a notice below `40×12`. Early quit suggests `sumex status` / `sumex cancel`.

| TUI Key(s) | Action |
| :--- | :--- |
| `Tab` | Switch focus across Diagnostics, Steps (and Policy when overflowing) |
| `[` / `]` | Scroll steps table |
| `Up` / `Down` / `j` / `k` | Scroll focused pane one line |
| `PgUp` / `PgDn` / `Ctrl+U` / `Ctrl+D` | Scroll one page / half page |
| `Home` / `g` / `End` / `G` | Jump to top / bottom |
| `/` | Filter diagnostics case-insensitively (`Enter`/`Esc` finishes) |
| `x` | Request cancel on active run (`y` confirms, `n`/`Esc` keeps running) |

#### `sumex init` & `sumex import-gha` Notes

- **`sumex init` detection & review warning:** Detects `Cargo.toml`, `package.json`/`tsconfig.json`, `go.mod`, `pyproject.toml`/`pytest.ini`/`requirements.txt`, `pom.xml`, `build.gradle`/`build.gradle.kts` (or a generic smoke step) and includes language lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `**/*.pyi`). With `--agents`, it installs 5 skills and `sumex-ci-architect`, noting that untracked `.sumex/` files trigger `HIGH / HUMAN_REVIEW_REQUIRED` (`PIPELINE_MODIFIED`, Blast Radius `>= 0.50`) until committed. **Warning:** `--force` overwrites `.sumex/pipeline.ts`.
- **`sumex import-gha` compatibility warnings:** Preserves Jest/Vitest (`jest`) and Maven/Gradle/`javac` (`junit`) presets, emits `// TODO(import-gha)` comments for unsupported `${{ ... }}` expressions, deterministically truncates/hashes step IDs to `<= 128` bytes, defaults omitted `shell:` to `bash -eo pipefail -c`, and prints stderr warnings for skipped `uses:` actions, `if:`, `services:`, non-leaf/dynamic `continue-on-error`, invalid/extra cron entries, mixed triggers (including `push.tags` + `workflow_dispatch`), runner-stripped `env` / omitted `env_allowlist` secrets, truncated matrices (`> 32`), cyclic `env:`, and non-POSIX shells.

### 1.1 Release Installer & Packaging (`deploy/scripts/install.sh` & `package-release.sh`)

Installs SHA-256 verified release archives (`sumex`, `sumex-server`, `sumex-worker`) with optional Cosign `.sigstore.json` verification (`--verify-signature`). On `v*` tags, `.github/workflows/release-binaries.yml` publishes archives, the `@sumex/sdk` tarball (`*.tgz`), CycloneDX 1.5 SBOMs, `.slsa.json` statements, Cosign bundles, attestations (`sumex-<TAG>.intoto.jsonl`), and `SHA256SUMS`. Registry publishing uses opt-in npm Trusted Publishing (OIDC, `NPM_TRUSTED_PUBLISHING_ENABLED=true`, zero `NPM_TOKEN`). `cargo binstall --git https://github.com/fike/sumex sumex-server` installs binaries from GitHub Releases. Run `./deploy/scripts/package-release.sh vX.Y.Z [--sign]` locally.

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--version <vX.Y.Z\|latest>` | `SUMEX_VERSION` | `latest` | Release tag to install |
| `--components <list>` | `SUMEX_COMPONENTS` | `cli` | Comma-separated components: `cli`, `server`, `worker`, `all` |
| `--install-dir <dir>` | `SUMEX_INSTALL_DIR` | `/usr/local/bin` (root) or `~/.local/bin` | Destination binary directory |
| `--target <triple>` | `SUMEX_TARGET` | Host target triple | Rust target triple override |
| `--repo <owner/repo>` | `SUMEX_REPO` | `fike/sumex` | Source GitHub repository |
| `--base-url <url>` | `SUMEX_RELEASE_BASE_URL` | `None` | Custom `https://` or `file://` asset base URL (requires explicit `--version`) |
| `--verify-signature` | `SUMEX_VERIFY_SIGNATURE` | `0` | Fetch and verify the archive's Cosign `.sigstore.json` bundle (plus its `SHA256SUMS` digest if listed) before extraction |
| `--cosign-bin <path>` | `SUMEX_COSIGN_BIN` | `cosign` | Cosign executable path used when `--verify-signature` is enabled |
| `--cosign-key <path>` | `SUMEX_COSIGN_KEY` | `None` | Optional Cosign public key path (uses keyless GitHub Actions OIDC verification when omitted) |
| `--certificate-identity-regexp <regex>` | `SUMEX_COSIGN_IDENTITY_REGEXP` | `^https://github\.com/<repo>/\.github/workflows/release-binaries\.yml@refs/tags/` | Keyless OIDC certificate identity regexp |
| `--certificate-oidc-issuer <url>` | `SUMEX_COSIGN_OIDC_ISSUER` | `https://token.actions.githubusercontent.com` | Keyless OIDC issuer URL |

## 2. `sumex-server` CLI Flags & Environment Variables

### 2.1 Core Control Plane, Auth & Maintenance

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | `SUMEX_CONFIG` | `None` | Optional versioned TOML config file (`version = 1`, `1 MiB` cap, symlink-safe for Kubernetes ConfigMaps). Precedence is `CLI > env > config > default`. Rejects unknown keys, unsupported versions, and plaintext secret keys (`auth_token`, `worker_auth_token`, `kata_worker_auth_token`, `compiler_cache_{rw,ro}_token`, `eval_api_key`, `github_token`, `k8s_token`). Loaded once at startup; warns on group/world-readable modes (`0o077`). |
| `--grpc-addr` | `SUMEX_GRPC_ADDR` | `127.0.0.1:50051` | gRPC control plane listen address (`ControlPlane`, plus `WorkerRegistryService` when `--runner` is `cluster`, `hybrid`, or `k8s-sandbox`); non-loopback binds fail closed without `--auth-token`, mTLS, or `--allow-unauthenticated` |
| `--http-addr` | `SUMEX_HTTP_ADDR` | `127.0.0.1:8080` | HTTP / MCP / telemetry listen address; non-loopback binds fail closed without `--auth-token` or `--allow-unauthenticated` |
| `--data-dir` | `SUMEX_DATA_DIR` | `.sumex-data` | Control Plane state directory holding CAS blobs, SQLite WAL, GitHub bare repository mirrors, and `audit.jsonl` |
| `--repo-root` | `SUMEX_REPO_ROOT` | `None` | Local checkout workspace root used by local/MCP speculative runs (remote `--github-repo` bare mirrors live under `--data-dir`, not `--repo-root`) |
| `--auth-token` | `SUMEX_AUTH_TOKEN` | `None` | Bearer token protecting all non-`/healthz` HTTP/SSE/MCP routes and all gRPC services (`ControlPlane`, `WorkerRegistryService`, `WorkerNodeService`) |
| `--worker-auth-token` | `SUMEX_WORKER_AUTH_TOKEN` | `--auth-token` | Dedicated Bearer token authenticating Control Plane <-> Pool A worker gRPC RPCs (`WorkerRegistryService` / `WorkerNodeService`) |
| `--kata-worker-auth-token` | `SUMEX_KATA_WORKER_AUTH_TOKEN` | `None` | Dedicated fetch-only Bearer token for passive Pool B sandboxes (`FetchBlobs` only; never authorizes `RegisterWorker`) |
| `--compiler-cache-rw-token` | `SUMEX_COMPILER_CACHE_RW_TOKEN` | `None` | Dedicated read-write Bearer token scoped exclusively to `/cache/sccache` (Pool A); when either `--compiler-cache-{rw,ro}-token` is set, worker/admin tokens are rejected on `/cache/sccache` |
| `--compiler-cache-ro-token` | `SUMEX_COMPILER_CACHE_RO_TOKEN` | `None` | Dedicated read-only Bearer token scoped exclusively to `/cache/sccache` (Pool B); equal RW/RO tokens fail closed to read-only |
| `--allowed-worker-hosts` | `SUMEX_ALLOWED_WORKER_HOSTS` | `[]` | Optional comma-separated host, suffix, or CIDR allowlist for `RegisterWorker` endpoints |
| `--allow-unauthenticated` | `SUMEX_ALLOW_UNAUTHENTICATED` | `false` | Explicitly allow unauthenticated non-loopback binds (development only; insecure) |
| `--max-concurrent-runs` | `SUMEX_MAX_CONCURRENT_RUNS` | `16` | Maximum concurrent pipeline runs permitted before shedding load (`resource_exhausted` / JSON-RPC `-32029`) |
| `--http-allowed-origin` | `SUMEX_HTTP_ALLOWED_ORIGINS` | `[]` | Repeatable or comma-separated `Origin` allowlist for non-`/healthz` HTTP/MCP/UI routes (loopback and same-origin allowed by default) |
| `--http-allowed-host` | `SUMEX_HTTP_ALLOWED_HOSTS` | `[]` | Repeatable or comma-separated `Host` allowlist for non-`/healthz` HTTP/MCP/metrics DNS-rebinding protection (required for in-cluster Service/metrics scrapes when `--allow-unauthenticated` is set) |
| `--secrets-file` | `SUMEX_SECRETS_FILE` | `None` | Optional JSON secret map scrubbed by `SecretVault` alongside any `SUMEX_SECRET_<NAME>` host environment variables |
| `--otlp-endpoint` | `SUMEX_OTLP_ENDPOINT` | `None` | Optional OTLP HTTP base endpoint for exporting OpenTelemetry metrics to `<endpoint>/v1/metrics` |
| `--grpc-tls-cert` | `SUMEX_GRPC_TLS_CERT` | `None` | PEM certificate enabling TLS (or mTLS with `--grpc-ca-cert`) on gRPC listeners and cluster peers |
| `--grpc-tls-key` | `SUMEX_GRPC_TLS_KEY` | `None` | PEM private key matching `--grpc-tls-cert` |
| `--grpc-ca-cert` | `SUMEX_GRPC_CA_CERT` | `None` | PEM CA certificate verifying worker/CLI mTLS certificates and peer gRPC servers |
| `--grpc-tls-domain` | `SUMEX_GRPC_TLS_DOMAIN` | `None` | Optional TLS SAN (Subject Alternative Name) domain override when connecting to remote workers |
| `--provenance-signing` | `SUMEX_PROVENANCE_SIGNING` | `disabled` | Optional SLSA v1.0 provenance signing mode: `disabled`, `cosign-keyless`, or `cosign-key` (applies to passing `post_merge` and `release` runs) |
| `--provenance-cosign-bin` | `SUMEX_PROVENANCE_COSIGN_BIN` | `cosign` | Path to the `cosign` executable invoked for provenance signing |
| `--provenance-cosign-key` | `SUMEX_PROVENANCE_COSIGN_KEY` | `None` | Cosign private key path (required when `--provenance-signing=cosign-key`) |
| `--provenance-tsa-url` | `SUMEX_PROVENANCE_TSA_URL` | `None` | Optional RFC 3161 Timestamp Authority URL (`https://` or loopback `http://`) used for automatic Rekor v2 failover (`--tlog-upload=false --timestamp-server-url`) |
| `--provenance-rekor-url` | `SUMEX_PROVENANCE_REKOR_URL` | `None` | Optional Rekor transparency log URL override (`https://` or loopback `http://`) |
| `--provenance-sign-fail-closed` | `SUMEX_PROVENANCE_SIGN_FAIL_CLOSED` | `false` | When `true`, fail the run if provenance signing errors instead of keeping only the unsigned SLSA statement |
| `--gc-interval-secs` | `SUMEX_GC_INTERVAL_SECS` | `3600` | Periodic CAS & action cache garbage collection interval in seconds (`0` disables) |
| `--gc-max-age-secs` | `SUMEX_GC_MAX_AGE_SECS` | `604800` | Retention window before periodic GC prunes unreferenced artifacts (7 days) |
| `--gc-min-blob-age-secs` | `SUMEX_GC_MIN_BLOB_AGE_SECS` | `300` | Minimum age grace window before GC may unlink unreferenced CAS blobs (5 minutes) |
| `--gc-runs-max-age-secs` | `SUMEX_GC_RUNS_MAX_AGE_SECS` | `2592000` | Retention window before GC prunes terminal `runs` rows (30 days; `0` disables) |
| `--compiler-cache-max-bytes` | `SUMEX_COMPILER_CACHE_MAX_BYTES` | `0` | Optional deduplicated byte cap for L2 `compiler_cache` LRU eviction across distinct `cas_hash` blobs (`0` disables) |
| `--gc-max-bytes` | `SUMEX_GC_MAX_BYTES` | `0` | Optional total L2 CAS `cas/objects` disk byte cap enforced via LRU eviction across `compiler_cache` and `action_cache` (`0` disables); crossing 95% of either active cap wakes GC asynchronously (debounced) |
| `--audit-recover-truncated-tail` | `SUMEX_AUDIT_RECOVER_TRUNCATED_TAIL` | `false` | Explicitly truncate an incomplete trailing `audit.jsonl` line on startup after verifying the preceding hash chain; mid-file or newline-terminated corruption still fails closed |
| `--scheduler-tick-secs` | `SUMEX_SCHEDULER_TICK_SECS` | `30` | Pipeline cron/interval scheduler tick period in seconds (`0` disables) |

### 2.2 Runners, Firecracker MicroVMs & Hybrid Spillover

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--runner` | `SUMEX_RUNNER` | `local` | Execution backend: `local`, `overlay`, `firecracker`, `cluster`, `hybrid`, or `k8s-sandbox` |
| `--kernel-isolation` | `SUMEX_KERNEL_ISOLATION` | `best-effort` (`overlay`), `off` (`local`) | Linux kernel isolation mode (`off`, `best-effort`, or `strict`) enabling cgroups v2, Landlock FS confinement, baseline `seccomp-bpf`, and mount/UTS/IPC/optional-user/net namespaces |
| `--sandbox-isolate-network` | `SUMEX_SANDBOX_ISOLATE_NETWORK` | `false` | Adds `CLONE_NEWNET` (loopback-only) when Linux namespaces are active |
| `--sandbox-cgroup-parent` | `SUMEX_SANDBOX_CGROUP_PARENT` | `None` | Optional delegated cgroup v2 parent directory override for per-step `cpu.max`/`memory.max`/`pids.max` caps |
| `--fc-bin` | `SUMEX_FC_BIN` | `/usr/local/bin/firecracker` | Firecracker binary path |
| `--fc-kernel` | `SUMEX_FC_KERNEL` | `/var/lib/sumex/fc/vmlinux` | Uncompressed Linux kernel path for Firecracker |
| `--fc-rootfs` | `SUMEX_FC_ROOTFS` | `/var/lib/sumex/fc/rootfs.ext4` | Guest ext4 root filesystem image for Firecracker |
| `--fc-snapshot-dir` | `SUMEX_FC_SNAPSHOT_DIR` | `/var/lib/sumex/fc-snaps` | Snapshot directory for warm microVM restores |
| `--fc-slots` | `SUMEX_FC_SLOTS` | `4` | Concurrent Firecracker microVM slot pool size |
| `--fc-guest-uid` | `SUMEX_FC_GUEST_UID` | `10001` | Unprivileged UID/GID used inside Firecracker guest microVMs (`0` disables privilege drop) |
| `--local-slots` | `SUMEX_LOCAL_SLOTS` | `4` | Concurrent local host execution slots before spilling over when `--runner hybrid` |
| `--local-vcpus` | `SUMEX_LOCAL_VCPUS` | OS parallelism | Local vCPU budget before spilling over when `--runner hybrid` |
| `--hybrid-local-backend` | `SUMEX_HYBRID_LOCAL_BACKEND` | `overlay` | Local fast-path backend used by `--runner hybrid` (`overlay` or `local`) |
| `--hybrid-queue-for-autoscaler` | `SUMEX_HYBRID_QUEUE_FOR_AUTOSCALER` | `false` | When `true`, `--runner hybrid` queues steps for remote Pool A autoscaling even when `0` workers are online |

#### Runner Limits, Diff/Mutant Bridges & Kernel Isolation

- **Firecracker VM Limits:** `FirecrackerRunner` uses fixed `1 vCPU` / `128 MiB` RAM snapshots (ignoring `step.resources.vcpus` and `memory_mb`), mounts `--fc-rootfs` read-only with workspaces unpacked into `/tmp` tmpfs via guest `/bin/sh` over `AF_VSOCK`, and skips `step.env_allowlist` and `ToolchainCacheLayout`. See [Single-Host Execution Backends](../explanation/isolation-and-execution-tiers.md#2-single-host-execution-backends-local-overlay-firecracker).
- **`SUMEX_DIFF_FILE` Injection:** Allowlisting `"SUMEX_DIFF_FILE"` composes `unified_diff` plus UTF-8 `extra_files`, hashes it (`sha256:...`) into the cache key, and forwards it via `ExecuteRemoteStepRequest` (`16 MiB` cap). `local`/`overlay` runners write a private `0600` temp file outside the workspace, override `step.env["SUMEX_DIFF_FILE"]`, and delete it on exit.
- **`SUMEX_MUTANT_CACHE_SEED` (read-only):** Allowlisting this variable refreshes repository `caught`/`unviable` outcomes (`4 MiB` TSV cap) at wave start and mounts a private read-only `0600` temp file (also forwarded read-only to Pool B Kata sandboxes).
- **`SUMEX_MUTANT_CACHE_OUT` (writable):** When allowlisted with `allow_compiler_cache_write: true`, runners mount a private writable dir (`updates.tsv`, `2 MiB` cap on read-back). Pool B always drops updates; `sumex-server` commits updates into L2 `mutant_cache` only when the whole wave passes (`!any_failed && !force_high_risk_isolation`).
- **Linux Kernel Isolation (`--kernel-isolation`):** On Linux, `overlay` defaults to `best-effort` (cgroups v2 `cpu.max`/`memory.max`/`pids.max`, Landlock with private `TMPDIR`, baseline `seccomp-bpf` denylist, and mount/UTS/IPC/optional-net namespaces with a pre-fork userns probe). Unavailable layers (AppArmor userns, non-delegated cgroups, kernel `< 5.13`, or macOS) warn and record `Degraded` in `best-effort`, or fail closed (`RunnerError::Sandbox`) in `strict`.

### 2.3 Distributed Cluster & Kubernetes Pool B (`agent-sandbox`)

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--cluster-pool` | `SUMEX_CLUSTER_POOL` | `warm` | Remote Pool A worker pool name used when `--runner cluster` or `hybrid` |
| `--cluster-no-worker-timeout-secs` | `SUMEX_CLUSTER_NO_WORKER_TIMEOUT_SECS` | `600` | Maximum continuous seconds to wait when `0` healthy Pool A workers exist (must be `>= 1`) |
| `--cluster-queue-timeout-secs` | `SUMEX_CLUSTER_QUEUE_TIMEOUT_SECS` | `1800` | Maximum cumulative seconds a step may wait in the Pool A FIFO queue across retries (must be `>= 1`) |
| `--concurrency-group-limit` | `SUMEX_CONCURRENCY_GROUP_LIMITS` | `[]` | Repeatable or comma-separated `GROUP=LIMIT` caps (`1..=64`) enforced by the DRR `StepConcurrencyQueue` (server policy caps pipeline hints via `min`) |
| `--max-queued-steps` | `SUMEX_MAX_QUEUED_STEPS` | `256` | Maximum queued steps allowed across all `concurrency_group` queues before returning overload (must be `>= 1`) |
| `--step-queue-wait-timeout-secs` | `SUMEX_STEP_QUEUE_WAIT_TIMEOUT_SECS` | `1800` | Maximum seconds a step may wait in a `concurrency_group` queue, separate from per-step `resources.timeout_ms` (must be `>= 1`) |
| `--merge-queue-depth` | `SUMEX_MERGE_QUEUE_DEPTH` | `4` | Maximum speculative prefix depth `[P1]`, `[P1+P2]`, ..., `[P1..Pk]` evaluated concurrently per `(repo_id, base_commit)` lane (clamped `1..=16`) |
| `--auto-merge-mode` | `SUMEX_AUTO_MERGE_MODE` | `disabled` | Opt-in merge executor for promoted `AutoMerge` items: `disabled`, `git-ff` (atomic CAS `git update-ref`), or `github` (PR merge REST API using GitHub App installation tokens with `401` refresh when `--github-app-id` / `--github-app-private-key` are set, or `--github-token` fallback) |
| `--auto-merge-branch` | `SUMEX_AUTO_MERGE_BRANCH` | `main` | Target branch ref updated by `--auto-merge-mode git-ff` |
| `--github-merge-method` | `SUMEX_GITHUB_MERGE_METHOD` | `squash` | Pull request merge method used by `--auto-merge-mode github` (`squash`, `merge`, or `rebase`) |
| `--control-plane-advertise-url` | `SUMEX_CONTROL_PLANE_ADVERTISE_URL` | `http://...` (or `https://...` when gRPC TLS is configured) | Control Plane gRPC URL advertised to remote workers for `FetchBlobs` |
| `--k8s-api-url` | `SUMEX_K8S_API_URL` | `None` | Kubernetes API base URL for Pool B `agent-sandbox` ephemeral Kata pods (must be paired with `--k8s-warm-pool`) |
| `--k8s-namespace` | `SUMEX_K8S_NAMESPACE` | `default` | Kubernetes namespace hosting `SandboxWarmPool` / `SandboxClaim` resources |
| `--k8s-warm-pool` | `SUMEX_K8S_WARM_POOL` | `None` | `SandboxWarmPool` name for ephemeral Kata microVM execution (`Pool B` / `--runner k8s-sandbox`; must be paired with `--k8s-api-url`) |
| `--k8s-release-warm-pool` | `SUMEX_K8S_RELEASE_WARM_POOL` | `None` | Dedicated `SandboxWarmPool` name for authoritative `stage: "release"` steps (`isolation != "warm"`, `!require_ephemeral_vm`) requiring HTTPS egress; must differ from `--k8s-warm-pool` and requires `--k8s-api-url` + `--k8s-warm-pool` (always runs 1 VM per step with `run_scoped_leases = false`) |
| `--k8s-token` | `SUMEX_K8S_TOKEN` | `None` | Inline Bearer token for Kubernetes API authentication |
| `--k8s-token-file` | `SUMEX_K8S_TOKEN_FILE` | `None` | Path to Kubernetes ServiceAccount token file (validated at startup and dynamically reloaded on TTL, file mtime / symlink rotation, and `401 Unauthorized`) |
| `--k8s-ca-cert` | `SUMEX_K8S_CA_CERT` | `None` | Path to cluster CA certificate PEM for Kubernetes TLS verification |
| `--k8s-worker-port` | `SUMEX_K8S_WORKER_PORT` | `50052` | gRPC `WorkerNodeService` port inside claimed Pool B Kata pods |
| `--k8s-claim-timeout-secs` | `SUMEX_K8S_CLAIM_TIMEOUT_SECS` | `120` | Maximum seconds to wait for a Pool B Kubernetes `SandboxClaim` to become Ready with a pod IP (must be `>= 1`) |
| `--k8s-max-concurrent-claims` | `SUMEX_K8S_MAX_CONCURRENT_CLAIMS` | `2` | Maximum concurrent Pool B `SandboxClaim`s in flight; excess steps wait in a FIFO queue before claim creation so `--k8s-claim-timeout-secs` only measures pod readiness (must be `>= 1`) |
| `--k8s-max-claims-per-run` | `SUMEX_K8S_MAX_CLAIMS_PER_RUN` | `1` | Maximum concurrent Pool B `SandboxClaim`s leased by a single `run_id` (capped by `--k8s-max-concurrent-claims`; surplus claims yield automatically when another run waits; must be `>= 1`) |
| `--k8s-unreconciled-grace-secs` | `SUMEX_K8S_UNRECONCILED_GRACE_SECS` | `30` | Seconds a Pool B `SandboxClaim` may remain unreconciled (empty `status`) before fast-failing (`0` disables) |
| `--k8s-circuit-breaker-threshold` | `SUMEX_K8S_CIRCUIT_BREAKER_THRESHOLD` | `3` | Consecutive Pool B availability failures before opening the circuit breaker (`0` disables) |
| `--k8s-circuit-breaker-backoff-secs` | `SUMEX_K8S_CIRCUIT_BREAKER_BACKOFF_SECS` | `30` | Base exponential backoff seconds while the Pool B circuit breaker is open (capped at `300s`) |
| `--k8s-run-scoped-leases` | `SUMEX_K8S_RUN_SCOPED_LEASES` | `true` | Reuse up to `--k8s-max-claims-per-run` ephemeral Pool B Kata `SandboxClaim`s per `run_id` across non-release steps so disposable `emptyDir` caches (`--share-cargo-target`) stay warm within a single run (`stage: "release"` and `isolation: "ephemeral_vm"` always use 1 VM per step) |

### 2.4 Outbound GitHub Poller & LLM-as-a-Judge Evals

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--github-repo` | `SUMEX_GITHUB_REPOS` | `[]` | Repeatable or comma-separated `owner/repo` list monitored outbound |
| `--github-token` | `GITHUB_TOKEN` | `None` | GitHub PAT fallback for outbound polling, Commit Statuses, and PR comments |
| `--github-app-id` | `SUMEX_GITHUB_APP_ID` | `None` | GitHub App ID for RS256 JWT authentication and native Checks API annotations |
| `--github-app-private-key` | `SUMEX_GITHUB_APP_PRIVATE_KEY` | `None` | Path to GitHub App RSA private key PEM |
| `--github-app-installation-id` | `SUMEX_GITHUB_APP_INSTALLATION_ID` | `None` | Optional explicit GitHub App installation ID (auto-discovered per repo if omitted) |
| `--github-release-token-injection` | `SUMEX_GITHUB_RELEASE_TOKEN_INJECTION` | `false` | Opt-in minting and immediate revocation of single-repo `contents: write` GitHub App installation tokens (`GH_TOKEN` + `GH_REPO`) exclusively for authoritative `stage: "release"` steps with `isolation: "ephemeral_vm"`, `cache_policy: "disabled"`, and `"GH_TOKEN"` in `env_allowlist` (requires `--github-app-id` + `--github-app-private-key`) |
| `--github-poll-secs` | `SUMEX_GITHUB_POLL_SECS` | `15` | Outbound conditional `If-None-Match` ETag polling cadence in seconds |
| `--github-api-url` | `SUMEX_GITHUB_API_URL` | `https://api.github.com` | GitHub REST API base URL override (GitHub Enterprise or local test mocks) |
| `--github-clone-url` | `SUMEX_GITHUB_CLONE_URL` | `https://github.com` | Git clone base URL or local fixture path override |
| `--github-dry-run` | `SUMEX_GITHUB_DRY_RUN` | `false` | Log GitHub Commit Status updates without posting to GitHub |
| `--github-per-step-checks` | `SUMEX_GITHUB_PER_STEP_CHECKS` | `true` | Publish granular `Sumex CI / <step>` Check Runs with console logs (`true` \| `false`) |
| `--github-recheck-comments` | `SUMEX_GITHUB_RECHECK_COMMENTS` | `true` | Allow trusted PR maintainers (`OWNER`, `MEMBER`, `COLLABORATOR`) to trigger manual re-runs via `/recheck` or `/sumex rerun`, on-demand optional steps via `/test <step-id>` or `/sumex test <step-id>`, and speculative merge-queue stacking via `/merge`, `/sumex merge`, or `/sumex queue` comments (`true` \| `false`) |
| `--github-speculative-queue` | `SUMEX_GITHUB_SPECULATIVE_QUEUE` | `false` | Opt in all open GitHub PRs to `SpeculativeMergeQueue` lane stacking keyed by `(repo, pr.base.sha)` with `preapplied_diff: false` (PRs may also opt in individually via the `sumex:queue` label or trusted `/merge` comment) |
| `--github-details-base-url` | `SUMEX_GITHUB_DETAILS_BASE_URL` | `None` | Optional external base URL attached as `details_url` on GitHub Check Runs (`{base}/runs/{run_id}` and `{base}/runs/{run_id}#step-{step_id}`, backed by the embedded read-only Web Run Inspector UI) |
| `--github-bot-actor` *(alias `--github-agent-actor`)* | `SUMEX_GITHUB_BOT_ACTORS` | `[]` | Repeatable or comma-separated GitHub logins or glob patterns treated as `AGENT` actors alongside `[bot]` and `type=Bot` |
| `--eval-endpoint` | `SUMEX_EVAL_ENDPOINT` | `None` | OpenAI-compatible base URL (e.g. local vLLM/Ollama) for `evals` gates (no userinfo/`?`/`#`; requires `https://` for non-loopback hosts when `--eval-api-key` is set) |
| `--eval-model` | `SUMEX_EVAL_MODEL` | `default-judge` | Judge model identifier sent to `--eval-endpoint` |
| `--eval-allowed-model` | `SUMEX_EVAL_ALLOWED_MODELS` | `[]` | Repeatable or comma-separated allowlist of additional `evalStep` `model_profile` values permitted in pipelines |
| `--eval-api-key` | `SUMEX_EVAL_API_KEY` | `None` | Optional Bearer API key for `--eval-endpoint` |

### 2.5 `PolicyEngine` Guardrail Flags

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--require-tests-on-src-change` *(alias `--policy-require-tests-on-src-change`)* | `SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE` | `false` | Require accompanying test updates or inline tests when recognized production source files (or `src/` paths) change |
| `--policy-block-pipeline-edits-by-agent` | `SUMEX_POLICY_BLOCK_PIPELINE_EDITS_BY_AGENT` | `true` | Enforce `.sumex/` trust separation (`PIPELINE_MODIFIED_BY_AGENT` / `PIPELINE_MODIFIED` -> unconditional `HIGH / HUMAN_REVIEW_REQUIRED` regardless of `actor.kind`) (`true` \| `false`) |
| `--policy-detect-reward-hacking` | `SUMEX_POLICY_DETECT_REWARD_HACKING` | `true` | Detect removed test assertions and added lint/test suppressions (`true` \| `false`) |
| `--policy-block-secrets` | `SUMEX_POLICY_BLOCK_SECRETS` | `true` | Hard-block patches adding credential/secret patterns (`true` \| `false`) |
| `--policy-sensitive-path-prefix` | `SUMEX_POLICY_SENSITIVE_PATH_PREFIXES` | 21 defaults (`.sumex/`, `auth/`, `security/`, `deploy/`, `Cargo.toml`, `package.json`, `go.mod`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `pyproject.toml`, `Dockerfile`, `.github/workflows/`, `Dockerfile.*`, `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.sum`, `poetry.lock`, `uv.lock`) | Repeatable or comma-separated Blast Radius sensitive prefixes (nested segments & trailing `*` supported) |

## 3. `sumex-worker` CLI Flags & Environment Variables

Distributed worker binary run either as long-lived **Pool A** workers (`--control-plane-url` set, registering with the Control Plane over gRPC) or passive **Pool B** Kata `SandboxWarmPool` containers (`--control-plane-url` omitted). See [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md) and [Pool B Offline Dependency Caches & Cargo Workspace Hydration](../how-to/kata-offline-cache.md) for deployment topologies. In `deploy/docker-compose.yml`, `SUMEX_WORKER_RUNNER` maps into `SUMEX_RUNNER` inside the worker container.

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | `SUMEX_CONFIG` | `None` | Optional versioned TOML config file (`version = 1`, `1 MiB` cap, symlink-safe for Kubernetes ConfigMaps). Precedence is `CLI > env > config > default`. Rejects unknown keys, unsupported versions, and plaintext secret keys (`auth_token`, `worker_auth_token`, `sccache_remote_token`). Loaded once at startup; warns on group/world-readable modes (`0o077`). |
| `--worker-id` | `SUMEX_WORKER_ID` | `$HOSTNAME` or `worker-<ulid>` | Unique worker identifier |
| `--listen-addr` | `SUMEX_WORKER_LISTEN_ADDR` | `127.0.0.1:50052` | Address bound by `WorkerNodeService` gRPC server; non-loopback binds fail closed without auth (`--worker-auth-token` / `--auth-token` or mTLS) AND (`--allowed-control-plane-url` or `--control-plane-url`), unless `--allow-unauthenticated` is set |
| `--advertise-endpoint` | `SUMEX_WORKER_ADVERTISE_ENDPOINT` | `http(s)://$POD_IP:<port>` or `http(s)://127.0.0.1:<port>` | gRPC URL reachable by `sumex-server` (`https://` when gRPC TLS is configured) |
| `--control-plane-url` | `SUMEX_CONTROL_PLANE_URL` | `None` | Control Plane gRPC URL for self-registration (omit for passive Pool B Kata mode) |
| `--allowed-control-plane-url` | `SUMEX_ALLOWED_CONTROL_PLANE_URLS` | `[]` | Comma-separated allowlist of Control Plane gRPC URLs permitted for `FetchBlobs` (automatically includes `--control-plane-url`) |
| `--worker-auth-token` | `SUMEX_WORKER_AUTH_TOKEN` | `--auth-token` | Dedicated Pool A worker Bearer token (overrides `--auth-token` for `WorkerRegistryService` and `WorkerNodeService`) |
| `--auth-token` | `SUMEX_AUTH_TOKEN` | `None` | Bearer token fallback sent to Control Plane (`WorkerRegistryService`) and required on incoming `WorkerNodeService` RPCs |
| `--allow-unauthenticated` | `SUMEX_ALLOW_UNAUTHENTICATED` | `false` | Explicitly allow unauthenticated non-loopback binds (development only; insecure) |
| `--grpc-tls-cert` | `SUMEX_GRPC_TLS_CERT` | `None` | PEM certificate enabling TLS (or mTLS with `--grpc-ca-cert`) on `WorkerNodeService` and peer clients |
| `--grpc-tls-key` | `SUMEX_GRPC_TLS_KEY` | `None` | PEM private key matching `--grpc-tls-cert` |
| `--grpc-ca-cert` | `SUMEX_GRPC_CA_CERT` | `None` | PEM CA certificate verifying Control Plane identity and incoming mTLS clients |
| `--grpc-tls-domain` | `SUMEX_GRPC_TLS_DOMAIN` | `None` | Optional TLS SAN (Subject Alternative Name) domain override when connecting to Control Plane |
| `--pool` | `SUMEX_WORKER_POOL` | `warm` | Pool name advertised during registration |
| `--max-slots` | `SUMEX_WORKER_MAX_SLOTS` | `4` | Maximum concurrent step execution slots |
| `--capacity-vcpus` | `SUMEX_WORKER_CAPACITY_VCPUS` | OS/cgroup parallelism | Advertised vCPU capacity for weighted scheduling |
| `--capacity-memory-mb` | `SUMEX_WORKER_CAPACITY_MEMORY_MB` | Cgroup/host RAM (or `max_slots * 2048`) | Advertised memory capacity in MiB for weighted scheduling |
| `--cargo-build-jobs` | `SUMEX_WORKER_CARGO_BUILD_JOBS` | `None` | Optional `CARGO_BUILD_JOBS` cap (`>= 1`) enforced across all Cargo invocations on this worker (overrides untrusted `step.env` and applies even with `--no-toolchain-cache`) |
| `--data-dir` | `SUMEX_WORKER_DATA_DIR` | `.sumex-worker` | Directory for isolated worker L1 CAS blob cache (`L1CasStore`) |
| `--toolchains-dir` | `SUMEX_WORKER_TOOLCHAINS_DIR` | `<data_dir>/toolchains` | Persistent toolchain cache root directory (`ToolchainCacheLayout`) |
| `--no-toolchain-cache` | `SUMEX_WORKER_NO_TOOLCHAIN_CACHE` | `false` | Disable automatic `ToolchainCacheLayout` env injection (`GOCACHE`, `GOMODCACHE`, `MAVEN_OPTS`, `npm_config_cache`, `BUN_INSTALL_CACHE_DIR`, `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `PLAYWRIGHT_BROWSERS_PATH`) |
| `--share-cargo-target` | `SUMEX_WORKER_SHARE_CARGO_TARGET` | `false` | Opt-in sharing of `CARGO_TARGET_DIR` across steps executed on this worker |
| `--cargo-target-seed-dir` | `SUMEX_WORKER_CARGO_TARGET_SEED_DIR` | `None` | Optional read-only base `CARGO_TARGET_DIR` seed root directory (`<root>/repo-<fnv1a_128>/rustc-<sha256_16>`, requires `--share-cargo-target`; see [RFC-003](../RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md)) |
| `--cargo-target-seed-mode` | `SUMEX_WORKER_CARGO_TARGET_SEED_MODE` | `auto` | Staging strategy for read-only Cargo target seeds: `auto` (OverlayFS then bounded copy), `overlay` (OverlayFS only), or `copy` (bounded copy only) |
| `--cargo-target-seed-max-copy-mb` | `SUMEX_WORKER_CARGO_TARGET_SEED_MAX_COPY_MB` | `2048` | Maximum seed tree size in MiB allowed for copy fallback before skipping with `skipped_too_large` |
| `--sccache-dir` | `SUMEX_WORKER_SCCACHE_DIR` | `None` | Optional `sccache` disk cache directory for worker-managed `rustc` compilation caching (isolated per-step UDS inside Landlock/seccomp sandbox) |
| `--sccache-bin` | `SUMEX_WORKER_SCCACHE_BIN` | `sccache` | Path or executable name for the `sccache` binary (image `runtime-rust` pins `sccache` `v0.23.0`) |
| `--sccache-max-size` | `SUMEX_WORKER_SCCACHE_MAX_SIZE` | `10G` | Maximum `sccache` disk cache size (e.g. `10G`, `512MiB`) |
| `--sccache-read-only` | `SUMEX_WORKER_SCCACHE_READ_ONLY` | `false` | Force `SCCACHE_LOCAL_RW_MODE=READ_ONLY` / `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` and Landlock read-only `SCCACHE_DIR` (unconditional on Pool B Kata templates and `HIGH`-risk/release steps) |
| `--sccache-remote-url` | `SUMEX_WORKER_SCCACHE_REMOTE_URL` | `None` | Optional remote WebDAV `sccache` endpoint URL (e.g. `http://sumex-control-plane:8080/cache/sccache`) backed by Control Plane L2 `CasStore` for zero-PVC Pool A/B caching; routed through a host-side loopback proxy with repo-scoped prefixes so `SCCACHE_WEBDAV_TOKEN` never enters `sccache` or step environments |
| `--sccache-remote-key-prefix` | `SUMEX_WORKER_SCCACHE_REMOTE_KEY_PREFIX` | `None` | Optional relative path prefix namespace for remote WebDAV `sccache` storage (`1..=128` bytes; requires `--sccache-remote-url`) |
| `--sccache-remote-token` | `SUMEX_WORKER_SCCACHE_REMOTE_TOKEN` | `None` | Dedicated scoped Bearer token attached by the host-side WebDAV proxy for remote `sccache` (required when worker auth is enabled—never falls back to `--worker-auth-token` / `--auth-token`; requires `--sccache-remote-url`) |
| `--sccache-persistent-daemon` | `SUMEX_WORKER_SCCACHE_PERSISTENT_DAEMON` | `false` | Keep trust-scoped persistent per-worker `sccache` daemons (isolated `sxsc-ro-` / `sxsc-rw-` UDS sockets) warm across steps when kernel isolation is `off`; downgraded to sandboxed per-step mode in `best-effort` (rejected in `strict`) |
| `--cargo-target-seed-publish-dir` | `SUMEX_WORKER_CARGO_TARGET_SEED_PUBLISH_DIR` | `None` | Optional writable seed root directory for automatic post-merge `CARGO_TARGET_DIR` hydration from trusted Pool A steps (requires `--share-cargo-target`; forbidden on Pool B) |
| `--cargo-target-seed-publish-min-interval-secs` | `SUMEX_WORKER_CARGO_TARGET_SEED_PUBLISH_MIN_INTERVAL_SECS` | `300` | Minimum interval in seconds between automatic seed publications per `(repo_id, rustc_fingerprint)` |
| `--l1-cas-max-gb` | `SUMEX_L1_CAS_MAX_GB` | `10` | Maximum worker L1 CAS disk cache size in GiB before LRU eviction (`0` = unlimited) |
| `--max-cargo-target-gb` | `SUMEX_WORKER_MAX_CARGO_TARGET_GB` | `0` | Maximum shared `CARGO_TARGET_DIR` disk quota in GiB before idle slots are pruned in LRU order (`llvm-cov-target` first; `0` = unlimited) |
| `--cargo-target-gc-interval-secs` | `SUMEX_WORKER_CARGO_TARGET_GC_INTERVAL_SECS` | `300` | Interval in seconds between shared `CARGO_TARGET_DIR` GC sweeps (minimum `10s`) |
| `--cargo-target-idle-max-age-secs` | `SUMEX_WORKER_CARGO_TARGET_IDLE_MAX_AGE_SECS` | `21600` | Maximum idle age in seconds for cached `CARGO_TARGET_DIR` slots before age-based pruning (`0` disables) |
| `--heartbeat-secs` | `SUMEX_WORKER_HEARTBEAT_SECS` | `5` | Control Plane heartbeat interval in seconds (reports Linux PSI CPU/IO/memory, load average normalized by host online vCPUs for cgroup-safe throttling, available memory, disk usage ratio, and `CARGO_TARGET_DIR` bytes for dynamic `effective_slots` throttling) |
| `--drain-timeout-secs` | `SUMEX_WORKER_DRAIN_TIMEOUT_SECS` | `30` | Maximum seconds to wait for in-flight steps on `SIGTERM` drain |
| `--runner` | `SUMEX_RUNNER` | `local` | Worker local isolation backend: `local`, `overlay`, or `firecracker` |
| `--kernel-isolation` | `SUMEX_KERNEL_ISOLATION` | `best-effort` (`overlay`), `off` (`local`) | Linux kernel isolation mode (`off`, `best-effort`, or `strict`) for worker `local`/`overlay` execution |
| `--sandbox-isolate-network` | `SUMEX_SANDBOX_ISOLATE_NETWORK` | `false` | Adds `CLONE_NEWNET` (loopback-only) when Linux namespaces are active |
| `--sandbox-cgroup-parent` | `SUMEX_SANDBOX_CGROUP_PARENT` | `None` | Optional delegated cgroup v2 parent directory override for per-step `cpu.max`/`memory.max`/`pids.max` caps |
| `--fc-bin` | `SUMEX_FC_BIN` | `/usr/local/bin/firecracker` | Firecracker binary path inside worker |
| `--fc-kernel` | `SUMEX_FC_KERNEL` | `/var/lib/sumex/fc/vmlinux` | Uncompressed Linux kernel path for Firecracker |
| `--fc-rootfs` | `SUMEX_FC_ROOTFS` | `/var/lib/sumex/fc/rootfs.ext4` | Guest ext4 root filesystem image for Firecracker |
| `--fc-snapshot-dir` | `SUMEX_FC_SNAPSHOT_DIR` | `/var/lib/sumex/fc-snaps` | Snapshot directory for warm Firecracker restores |
| `--fc-slots` | `SUMEX_FC_SLOTS` | `4` | Concurrent Firecracker microVM slot pool size |
| `--fc-guest-uid` | `SUMEX_FC_GUEST_UID` | `10001` | Unprivileged UID/GID used inside Firecracker guest microVMs (`0` disables privilege drop) |

## 4. Control Plane HTTP, MCP & gRPC Endpoints

### 4.1 HTTP REST & MCP Endpoints

When `--auth-token` (`SUMEX_AUTH_TOKEN`) is configured on `sumex-server`, protected endpoints require `Authorization: Bearer <SUMEX_AUTH_TOKEN>`. All non-`/healthz` HTTP routes also enforce global `Host` / `Origin` DNS-rebinding guards (`#366`: loopback, explicit non-`0.0.0.0` bind IP, or `--http-allowed-host` / `--http-allowed-origin`), and batched JSON-RPC responses on `POST /mcp` are capped at **`4 MiB`** aggregate (`413` / JSON-RPC `-32000`).

| Endpoint | Method | Bearer Auth | Purpose |
| :--- | :---: | :---: | :--- |
| `/healthz` | `GET` | No | Liveness probe and service version JSON |
| `/mcp` | `POST` | Yes | JSON-RPC 2.0 Streamable HTTP dispatch (`protocolVersion: "2025-03-26"`, single or batched requests, `initialize`, `notifications/initialized` -> `202 Accepted`, `ping`, `tools/list`, `tools/call`) |
| `/mcp` | `GET` | Yes | Server-Sent Events (SSE) endpoint discovery stream (`event: endpoint`, `data: /mcp`) |
| `/audit/verify` | `GET` | Yes | Verifies integrity across the entire hash-chained `audit.jsonl` ledger |
| `/queue` | `GET` | Yes | Merge queue state snapshot (`active`, `merged`, `rejected`; `active` items transition `PENDING` -> `SPECULATING` -> `PASSED_WAITING_HEAD` before cascading promotion to `MERGED` and optional auto-merge after combined `PolicyEngine` re-evaluation) |
| `/github/status` | `GET` | Yes | Outbound poller telemetry (`auth_mode`, ETag `304` hits, `manual_reruns_triggered`, PR/branch/tag counters) |
| `/scheduler/status` | `GET` | Yes | Cron/interval scheduler telemetry (`total_ticks`, `triggered_runs`, `recent_runs`) |
| `/cluster/status` | `GET` | Yes | Distributed worker & Pool A queue telemetry (`queued_steps` used by KEDA `ScaledObject`, `total_workers`, `total_slots`, `effective_slots`, `in_flight_slots`, and per-worker `pressure` snapshots) |
| `/metrics` | `GET` | Yes | Prometheus `0.0.4` text exposition (`text/plain; version=0.0.4; charset=utf-8`), also mirrored to OTLP when `--otlp-endpoint` is set. See metric groups subtable below. |
| `/finops` | `GET` | Yes | Persistent Agentic FinOps JSON summary (`?repo_id=<REPO_ID>&since_ms=<UNIX_MS>`): convergence loops, abandonment rate, tokens saved, compute vCPU-ms, per-repo/per-model rollups, and `compiler_cache` summary (`entries`, `stored_bytes`, `step_{hits,misses,hit_ratio}`, `remote_{hits,misses,hit_ratio,puts,bytes_served,bytes_stored}`, `pool_{a,b}_{hits,misses}`) |
| `/cache/sccache/{*key}` | `GET`, `HEAD`, `PROPFIND`, `PUT`, `MKCOL` | Scoped cache / worker token | Remote WebDAV `sccache` endpoint backed by L2 `CasStore` (also accepts `/cache/sccache` and `/cache/sccache/`). Rejects admin `--auth-token` (`401`) and browser `Origin` (`403`). Uses `--compiler-cache-{rw,ro}-token` when set; otherwise falls back to `--worker-auth-token` (RW) and `--kata-worker-auth-token` (RO; equal tokens fail closed to RO). |
| `/runs` | `GET` | Yes | Lists recent persisted runs newest-first (`?repo_id=<REPO_ID>&state=<STATE>&limit=<1..=200>`, default limit `25`) with policy `decision`/`risk_level` and cache hit counts |
| `/runs/{run_id}` | `GET` | Yes (JSON); No (HTML shell) | Bearer-authorized JSON returns run verdict, steps, policy, diagnostics, `eval_verdicts`, `provenance_cas_hash`, optional `provenance_bundle_cas_hash`, and `#408` FinOps/actor fields (`actor_id`, `actor_kind`, `model_name`, `session_id`, `attempt_number`, `tokens_saved`, `compute_vcpu_ms`, `cache_hits_{exact,ast}`, `cache_misses`). Unauthenticated `Accept: text/html` returns the static data-free `/ui` shell (`Vary: Accept`, no SQLite lookup). |
| `/runs/{run_id}/logs` | `GET` | Yes | Secret-redacted, UTF-8-safe tail slice of a step's raw CAS log (`?step=<STEP_ID>&tail_bytes=<N>`, default `65536`, max `1048576`; defaults to the first failing step or first step) |
| `/runs/{run_id}/events` | `GET` | Yes | Live or completed SSE stream of run and step lifecycle events (`step_queued`, `step_started` with `worker_id` and `queue_wait_ms`, `step_finished`, `diagnostics_ready`, `policy_evaluated`, `run_completed` with optional `provenance_bundle_cas_hash`, `log_chunk`). GitHub per-step Check Runs remain `queued` until worker claim, when `step_started` transitions them to `in_progress` with `started_at` and completed summaries report both `Queue Wait` and `Execution Duration`. |
| `/ui`, `/ui/runs/{run_id}`, `/ui/app.css`, `/ui/app.js` | `GET` | No (data-free shell) | Read-only Web Run Inspector (strict CSP/Trusted Types, Host/Origin guards, `no-store`; [Glossary](./glossary.md#browser-security-headers-csp-trusted-types-corp-coop)). Serves 8 tabs (`Runs`, `Run Detail`, `FinOps`, `Cluster`, `Queue`, `Poller`, `Scheduler`, `Audit`) plus auto-refresh, theme toggle, run-ID filter/limit/pagination, log tail/search/line-numbers/wrap/copy/download, and on-demand audit verify. API/SSE calls use in-memory Bearer auth. |
| `/admin/gc` | `POST` | Yes | Triggers an immediate CAS garbage collection (GC) pass using configured `--gc-max-age-secs` (default 7 days / `604800 s`), `--gc-min-blob-age-secs` (`300 s`), `--gc-runs-max-age-secs` (`2592000 s`), `--compiler-cache-max-bytes` (`0`), and `--gc-max-bytes` (`0`) |
| `/admin/github/rerun` | `POST` | Yes | Clears circuit-breaker/seen state and queues an immediate manual PR re-run for `{ "repo": "owner/repo", "pr_number": 42, "head_sha"?: "<sha>" }` (`202 Accepted`, `400` invalid input, `404` unmonitored repo, `503` poller disabled) |

#### Prometheus Metric Groups (`GET /metrics`)

| Group | Exported Metrics |
| :--- | :--- |
| **Runs, Cache & Persistent FinOps** | Counters seeded monotonically from SQLite on startup (including `sumex_steps_executed_total` / OTel `sumex.steps_executed_total`), run/token/vCPU/latency/compression/convergence series, `sumex_finops_steps_total`, `sumex_finops_github_prs_distinct{repo}`, `sumex_finops_github_pr_runs{repo,state}`, `sumex_finops_runs_by_trigger{trigger,state}` (no unbounded `pr_number` label) |
| **Cluster, Queue & Runner Errors** | Pool A & step concurrency queue gauges, `sumex_queue_wait_ms`, `sumex_runner_errors_total` |
| **Worker Pressure** | `sumex_worker_effective_slots`, `sumex_worker_psi_{cpu,io}_some10`, `sumex_worker_mem_available_bytes`, `sumex_worker_disk_used_ratio`, `sumex_worker_cargo_target_bytes` |
| **Pool B & Compiler Caches** | `sumex_pool_b_{claims_in_flight,claim_ready_ms,lease_reuses_total,claim_errors_total,circuit_breaker_open}`, `sumex_pool_b_compile_cache_seed_{total{outcome},ms}`, `sumex_compiler_cache_{hits_total,misses_total,hit_ratio}`, `sumex_remote_compiler_cache_{hits,misses,puts,bytes_served,bytes_stored}_total{pool}`, `sumex_remote_compiler_cache_{hit_ratio,entries,stored_bytes,distinct_bytes,quota_bytes}`, `sumex_l2_cas_{objects_bytes,quota_bytes,quota_evictions_total,quota_evicted_bytes_total,watermark_gc_triggers_total}`, `sumex_cargo_target_seed_hydration_{total{outcome},ms}` |

### 4.2 Exposed MCP Tools (`POST /mcp`)

Tools are advertised via MCP `tools/list` and invoked via `tools/call`:

- **`submit_patch`**:
  - **Advertised `tools/list` `inputSchema`:** Declares `required: ["repo_id", "base_commit", "unified_diff"]` and properties `repo_id` (`string`), `base_commit` (`string`), `unified_diff` (`string`), `extra_files` (array of `{ path: string, op: "upsert" | "delete", content_utf8?: string, mode?: integer }`), `actor` (`{ agent_id?: string, model?: string, session_id?: string, origin_ref?: string }`), `speculative_queue` (`boolean`, default `false`), `wait_for_completion` (`boolean`, default `true`), `target_steps` (`string[]`), and `stage` (`string`; defaults to `"pre_pr"`, accepts `"post_merge"`, `"post_pr"`, `"release"`, `"scheduled"`, `"eval"`, comma-separated stages, or `"all"` / `"*"`).
  - **Handler validation:** Only `repo_id` is strictly required at runtime (`base_commit` defaults to `"HEAD"`, `unified_diff` defaults to `""`, `extra_files[].op` strictly enforces `"upsert"` or `"delete"`, `extra_files[].mode` preserves Unix executable permissions, and `actor` always records `kind: "AGENT"`). Rejects `GIT binary patch` and symlink escapes.
  - **Response & streaming:** By default (`wait_for_completion: true`), waits for completion and returns `run_id`, `state`, `virtual_tree_hash`, `patch_to_feedback_ms`, `policy`, `steps`, `provenance_cas_hash`, optional `provenance_bundle_cas_hash` (omitted when absent), optional `eval_verdicts` (omitted when empty), `diagnostics_available` (`boolean`), and `inline_diagnostics`. When `wait_for_completion` is `false`, returns immediately with `state: "QUEUED"`, `run_id`, `accepted_at_unix_ms`, `events_url: "/runs/<run_id>/events"`, empty `steps`/`inline_diagnostics`, and `diagnostics_available: false`. When `wait_for_completion` is omitted/`true` and the HTTP request includes `Accept: text/event-stream` plus `params._meta.progressToken` (string or number), `POST /mcp` streams JSON-RPC `notifications/progress` SSE events followed by the final `submit_patch` JSON-RPC result on completion.
- **`get_run_status`**:
  - **Input:** `required: ["run_id"]` (`string`).
  - **Response:** Returns `run_id`, `state`, `patch_to_feedback_ms`, `policy`, `steps`, `provenance_cas_hash`, optional `provenance_bundle_cas_hash` (omitted when absent), optional `eval_verdicts` (omitted when empty), and `diagnostics_available`.
- **`get_distilled_diagnostics`**:
  - **Input:** `required: ["run_id"]` (`string`), optional `step_id` (`string`), optional `max_diagnostics` (`integer >= 0`, default `10`; `SumexEngine` stores up to `50` diagnostics per failed step so values `> 10` up to `50`/step are honored), and optional `max_tokens` (`integer >= 0`, approximate 4-byte/token budget).
  - **Behavior:** Filters stored diagnostics by optional `step_id`, enforces `max_diagnostics` across returned steps, applies greedy `max_tokens` truncation when specified (returning empty diagnostics for `0` and JSON-RPC `-32602` on negative/non-integer values), increments `truncated_count` for dropped entries, and returns `{ run_id, diagnostics }`.
- **`get_finops`**:
  - **Input:** Optional `repo_id` (`string`) and `since_ms` (`integer >= 0`).
  - **Response:** Returns persistent `FinOpsSummary` JSON (`total_runs`, `passed_runs`, `failed_runs`, `blocked_runs`, `total_sessions`, `converged_sessions`, `abandoned_sessions`, `abandonment_rate`, `avg_convergence_loops`, `total_tokens_saved`, `total_compute_vcpu_ms`, `avg_patch_to_feedback_ms`, `cache_hits_exact`, `cache_hits_ast`, `cache_misses`, `by_repo`, `by_agent`).
- **`cancel_run`**:
  - **Input:** `required: ["run_id"]` (non-empty `string`).
  - **Response:** Requests cooperative cancellation of an active speculative or asynchronous run and returns `{ run_id, cancelled, state, message }` (`cancelled: true, state: "CANCELLING"` when active; `cancelled: false` with the terminal state when already finished; `isError: true` when not found).
- **`get_step_logs`**:
  - **Input:** `required: ["run_id", "step_id"]` (non-empty `string`s), optional `tail_lines` (`integer >= 0`), and optional `max_tokens` (`integer >= 0`, approximate 4-byte/token budget, default `16384`, hard-capped at `262144` / `1 MiB` per `#366`).
  - **Response:** Reads raw CAS logs for `(run_id, step_id)`, scrubs secrets via `SecretVault`, applies optional `tail_lines` and UTF-8-safe `max_tokens` tail slicing, and returns `{ run_id, step_id, raw_log_cas_hash, logs, total_lines, returned_lines, total_bytes, returned_bytes, estimated_tokens, truncated }`.

### 4.3 gRPC Services (`proto/sumex/v1/*.proto`)

| Service | Port / Scope | Bearer Auth | RPC Methods |
| :--- | :--- | :---: | :--- |
| `sumex.v1.ControlPlane` | `:50051` (Control Plane) | Yes | `SubmitPatch`, `StreamRunEvents`, `GetRunStatus`, `CancelRun` |
| `sumex.v1.WorkerRegistryService` | `:50051` (Cluster / Hybrid / K8sSandbox only) | Yes | `RegisterWorker`, `Heartbeat`, `DeregisterWorker`, `FetchBlobs` |
| `sumex.v1.WorkerNodeService` | `:50052` (Worker Node) | Yes | `Ping`, `ExecuteRemoteStep` |

## 5. `PolicyEngine` Guardrails & Post-Execution Provenance

Sumex enforces deterministic governance before DAG dispatch and records tamper-evident artifacts after execution:

- **Pre-Execution Policy Evaluation:**
  - **Stage 1 — Secret Leak Hard Block:** Blocks diffs and upserted `extra_files` adding cloud access keys, GitHub personal access tokens, private key PEM headers, or API tokens before any step executes (decision `"BLOCK"`, risk `"HIGH"`), and rejects `GIT binary patch` diffs.
  - **Stage 1 — Trust Separation:** Edits inside `.sumex/` always elevate risk to `"HIGH"` and require `"HUMAN_REVIEW_REQUIRED"` (regardless of caller-asserted `actor.kind`), keeping pipeline governance separated from unverified client metadata.
  - **Stage 1 — Test Integrity Delta:** Computes **per-function** Tree-sitter AST checks (Rust, TypeScript/JS, TSX/JSX, Python, Go, Java; masked regex fallback otherwise) over `unified_diff`, `extra_files` vs. `base_commit`, and deleted test files. Net removals, cross-hunk pooling, pure renames, tautologies (`assert!(true)`, `expect(true).toBe(true)`, `assert True`, `assert.True(t, true)`, `assertTrue(true)`), or added suppressions escalate to `"HUMAN_REVIEW_REQUIRED"`.
  - **Stage 1 — Opt-in TDD Gate:** `--require-tests-on-src-change` (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE`) flags edits to any recognized production source file (`.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.pyi`, `.go`, `.java`) or `src/` path lacking test updates (including Java `*Test.java` / `*Tests.java`).
  - **Stage 2 — Blast Radius Formula & Prefixes:** Scores deduplicated path count `n` and **21** default sensitive prefixes (including `.github/workflows/`, `Dockerfile.*`, and lockfiles; nested segments and trailing `*` stems match; `--policy-sensitive-path-prefix` overrides): `min(n / 20, 0.6) + (0.50 + (sensitive_hits - 1) * 0.15).min(0.80)`, clamped to `1.0`.
  - **Stage 2 — Escalation & Pool B Routing:** Any sensitive match scores `>= 0.50` and populates `blast_radius_contributors` (alongside `n >= 10`), elevating `"AUTO_MERGE"` to `"MEDIUM"` / `"HUMAN_REVIEW_REQUIRED"`. When Pool B (`--k8s-warm-pool` / `--k8s-api-url`) is configured, `"HIGH"` risk diffs route to single-use Kata VMs; `isolation: "ephemeral_vm"` and untrusted fork PRs fail closed without Pool B.
- **Post-Execution Scrubbing, Checks & Attestation:**
  - `SecretVault` scrubs registered secret values (`--secrets-file` and `SUMEX_SECRET_*`) plus credential patterns from stdout/stderr before persisting logs to CAS, distilling diagnostics, or posting GitHub Check Runs (`SecretVault` redacts outputs only and does not inject step secrets into containers).
  - GitHub integration decouples `Sumex CI` (execution outcome + hard-block status) from `Sumex Policy` (governance verdict: `success`, `action_required` for `"HUMAN_REVIEW_REQUIRED"`, `failure` for `"BLOCK"`), emitting canonical `SCREAMING_SNAKE_CASE` labels, redacted `Blast Radius Contributors` bullets, deduplicated per-step Check Run annotations, and clickable safe HTTP(S) step links.
  - Emits a content-addressed **in-toto v1 / SLSA Provenance v1.0** (`https://slsa.dev/provenance/v1`) JSON statement into CAS (`provenance_cas_hash`), supports canonical DSSE v1 envelopes, and when `--provenance-signing` (`cosign-keyless` or `cosign-key`) is enabled on passing `post_merge` / `release` runs, signs via `cosign sign-blob` with automatic Rekor v2 -> RFC 3161 TSA failover (`provenance_bundle_cas_hash`, honoring `--provenance-sign-fail-closed`). Appends SHA-256 hash-chained entries to `audit.jsonl` (verifiable via `GET /audit/verify`).
  - Exposes Prometheus telemetry at `/metrics` (with optional OTLP HTTP/protobuf export via `--otlp-endpoint`) and persists FinOps and `eval_verdicts` records in SQLite for `/finops` and `get_finops`.

See [Guardrails, Trust Separation, SecretVault & SLSA Provenance](../explanation/policy-and-security.md) for the complete governance model and branch ruleset workflow.
