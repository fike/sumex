# Sumex

**Agent-Native Speculative CI/CD Engine** — built in Rust for sub-second feedback loops, AST-aware caching, deterministic TypeScript pipelines, and strict kernel/filesystem isolation.

---

## Architecture

```text
  Human / Agent (IDE, MCP Client, CLI/TUI, GitHub PR)
         │
         ├── MCP Streamable HTTP/SSE (/mcp)
         ├── gRPC ControlPlane (:50051)
         └── GitHub Outbound ETag Poller (zero inbound ports)
                   │
                   ▼
           ┌───────────────┐
           │  sumex-server │
           ├───────────────┤
           │ sumex-policy  │  Secrets hard-block, `.sumex/` trust separation,
           │               │  Test Integrity Delta, TDD gate, SLSA v1.0, Audit Chain
           │ sumex-dsl     │  `oxc` TS->JS + `rquickjs` sandbox (16 MiB, 200ms)
           │ sumex-core    │  DAG planner, CAS (SQLite WAL + SHA-256), `tree-sitter`
           │               │  AST Early Cutoff, OCC Speculative Merge Queue
           │ sumex-runner  │  `local` | `overlay` (`fuse-overlayfs`) | `firecracker` (AF_VSOCK)
           │ sumex-distill │  Cargo JSON / rustc / tsc compression (>80-98%) + LLM Evals
           └───────────────┘
```

### Workspace Crates
| Crate / Path | Role |
| :--- | :--- |
| `crates/sumex-core` | DAG wave planner, SQLite WAL + SHA-256 CAS + GC, `VirtualWorkspace`, `tree-sitter` Rust/TS AST Early Cutoff, OCC `SpeculativeMergeQueue` |
| `crates/sumex-dsl` | Zero-runtime TypeScript pipeline evaluator (`oxc` transpiler + deterministic `rquickjs` sandbox) |
| `crates/sumex-runner` | Isolation backends: `LocalIsolatedRunner`, `OverlayIsolatedRunner` (`fuse-overlayfs` rootless CoW + copy fallback), and concurrent `FirecrackerRunner` (`AF_VSOCK` + slot pool) |
| `crates/sumex-distill` | Compact structured diagnostics (`cargo`, `rustc`, `tsc`, generic fallback) and OpenAI-compatible LLM-as-a-Judge `EvalClient` |
| `crates/sumex-policy` | Secret leak blocker, `.sumex/` trust boundary, Test Integrity Delta, TDD gate, `SecretVault` log redaction, hash-chained JSONL audit log, SLSA Provenance v1.0 |
| `crates/sumex-server` | Axum HTTP/MCP server + Tonic gRPC server + GitHub Outbound ETag Poller (GitHub App RS256 JWT + Checks API diff annotations) + background CAS GC |
| `crates/sumex-cli` | `sumex` CLI & Ratatui TUI (`init`, `run`, `watch`, `status`, `import-gha`) |
| `sdks/typescript` | `@sumex/sdk` TypeScript types & helpers for `.sumex/pipeline.ts` |

---

## Quickstart

### Installation

Install pre-built release binaries with mandatory SHA-256 verification before extraction:

```bash
# Inspect and run the verified installer (installs `sumex` CLI to ~/.local/bin)
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh -o install.sh
bash install.sh

# Or install CLI, control plane server, and distributed worker together
bash install.sh --components all --install-dir /usr/local/bin
```

If you already use Rust and [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall):

```bash
cargo binstall sumex-cli
cargo binstall sumex-server
```

For IDE autocompletion and type checking on `.sumex/pipeline.ts`:

```bash
npm install -D @sumex/sdk
```

To deploy to Kubernetes via Helm:

```bash
helm install sumex ./deploy/helm/sumex -n sumex-system --create-namespace
```

### Prerequisites
- Rust toolchain (1.98+ / edition 2024) + `protobuf-compiler`
- Optional: `fuse-overlayfs` (`overlay` runner), `firecracker` + `/dev/kvm` (`firecracker` runner), `llvm-tools-preview` + `cargo-llvm-cov`, `cargo-mutants`, `uirapia`

### Build & Run
```bash
# Build workspace binaries reproducibly
cargo build --release --locked -p sumex-cli -p sumex-server

# Start Control Plane (gRPC :50051 + HTTP/MCP :8080)
./target/release/sumex-server \
  --repo-root . \
  --runner overlay \
  --data-dir .sumex-data

# Initialize a starter pipeline & submit local diff via TUI
./target/release/sumex init
./target/release/sumex run --tui
./target/release/sumex run --stage post_merge

# Auto-run speculative CI while editing files
./target/release/sumex watch

# Convert an existing GitHub Actions workflow into .sumex/pipeline.ts
./target/release/sumex import-gha --workflow .github/workflows/ci.yml
```

### Docker & Docker Compose
Run the hardened non-root control plane (`sumex-server` + `sumex` CLI) standalone or with horizontally scaled remote workers (`--profile distributed`):

```bash
# Standalone control plane (HTTP/MCP :8080, gRPC :50051)
docker compose -f deploy/docker-compose.yml up -d --build

# Distributed cluster (1 control plane + 2 remote workers via hybrid spillover)
SUMEX_RUNNER=hybrid docker compose -f deploy/docker-compose.yml --profile distributed up -d --build --scale sumex-worker=2
```

See [deploy/.env.example](deploy/.env.example) for optional runtime overrides (`SUMEX_AUTH_TOKEN`, `SUMEX_GITHUB_REPOS`, `SUMEX_RUNNER`).

---

## Authoring `.sumex/pipeline.ts`

```ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "my-service-ci",
  schedule: { cron: "0 4 * * *" },
  steps: [
    step("check", {
      command: ["cargo", "check", "--workspace", "--message-format=json"],
      inputs: ["Cargo.toml", "Cargo.lock", "crates/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("test-unit", {
      depends_on: ["check"],
      command: ["cargo", "test", "--workspace", "--lib"],
      inputs: ["Cargo.toml", "Cargo.lock", "crates/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      flakiness: { retry_on_fail: true, max_retries: 2 },
      distiller: "cargo",
    }),
    step("release-package", {
      stage: "release",
      depends_on: ["test-unit"],
      command: ["./deploy/scripts/package-release.sh", "v0.1.0"],
    }),
  ],
});
```

---

## MCP Integration (`/mcp`) & HTTP Endpoints

Configure any MCP client (Streamable HTTP on `POST /mcp` + SSE on `GET /mcp`, with optional `Authorization: Bearer <SUMEX_AUTH_TOKEN>`):

```json
{
  "mcpServers": {
    "sumex": {
      "url": "http://127.0.0.1:8080/mcp"
    }
  }
}
```

### Exposed MCP Tools
- `submit_patch` — materialize a virtual workspace over `base_commit` (`unified_diff` + `extra_files`), evaluate policy, run the DAG with CAS/AST caching, and return distilled diagnostics + SLSA provenance hash.
- `get_run_status` — inspect run state, latency, step cache hits, and policy verdict for a `run_id`.
- `get_distilled_diagnostics` — fetch compact JSON diagnostics with AST snippet context for failed steps.

### Control Plane REST Endpoints
| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/healthz` | `GET` | Liveness / service version JSON |
| `/audit/verify` | `GET` | Verifies the entire hash-chained `audit.jsonl` integrity |
| `/queue` | `GET` | Speculative Merge Queue snapshot (`active`, `merged`, `rejected`) |
| `/github/status` | `GET` | Outbound poller telemetry (`auth_mode`, ETag 304 hits, PR/branch/tag runs) |
| `/scheduler/status` | `GET` | Pipeline cron/interval scheduler telemetry (`total_ticks`, `triggered_runs`, `recent_runs`) |
| `/runs/{run_id}` | `GET` | Run status, steps, policy, and diagnostics JSON (Bearer-protected if `--auth-token` set) |
| `/runs/{run_id}/events` | `GET` | Live or completed SSE stream of run/step events (Bearer-protected if `--auth-token` set) |
| `/admin/gc` | `POST` | Triggers immediate CAS + action cache GC (Bearer-protected if `--auth-token` set) |

---

## GitHub Integration (Zero Inbound Ports + GitHub App JWT)

Sumex polls GitHub strictly outbound using `If-None-Match` ETags (`304 Not Modified` responses do not consume rate limit) across open PRs (`pre_pr`), default-branch pushes (`pre_pr` + `post_merge`), and `v*` release tags (`release`), publishing live `in_progress` → `completed` Check Runs — no public webhook URL is required.

1. Create a GitHub App with **Webhooks disabled** and repository permissions:
   - `Checks: Read & write` (enables `Sumex CI (Checks API)` + inline diff annotations)
   - `Commit statuses: Read & write`
   - `Pull requests: Read & write`
   - `Contents: Read-only` & `Metadata: Read-only`
2. Store the private key `.pem` with mode `0600` (e.g. `~/.config/sumex/github-app.pem`).
3. Start `sumex-server` with:
   ```bash
   ./target/release/sumex-server \
     --github-repo owner/repo \
     --github-app-id <APP_ID> \
     --github-app-private-key ~/.config/sumex/github-app.pem
   ```
   *(PAT fallback via `GITHUB_TOKEN` is also supported for Commit Statuses and PR evidence comments.)*

---

## `sumex-server` CLI & Environment Reference

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--grpc-addr` | `SUMEX_GRPC_ADDR` | `0.0.0.0:50051` | gRPC listen address |
| `--http-addr` | `SUMEX_HTTP_ADDR` | `0.0.0.0:8080` | HTTP / MCP listen address |
| `--data-dir` | `SUMEX_DATA_DIR` | `.sumex-data` | CAS blobs, SQLite WAL, mirrors, audit log |
| `--repo-root` | `SUMEX_REPO_ROOT` | `None` | Base repository directory |
| `--auth-token` | `SUMEX_AUTH_TOKEN` | `None` | Optional Bearer token for `/mcp`, `/admin/gc`, gRPC |
| `--secrets-file` | `SUMEX_SECRETS_FILE` | `None` | Control Plane secrets JSON for automatic log redaction |
| `--runner` | `SUMEX_RUNNER` | `local` | Sandbox backend: `local`, `overlay`, `firecracker` |
| `--fc-bin` | `SUMEX_FC_BIN` | `/usr/local/bin/firecracker` | Firecracker binary path |
| `--fc-kernel` | `SUMEX_FC_KERNEL` | `/var/lib/sumex/fc/vmlinux` | Firecracker uncompressed Linux kernel |
| `--fc-rootfs` | `SUMEX_FC_ROOTFS` | `/var/lib/sumex/fc/rootfs.ext4` | Firecracker guest ext4 rootfs |
| `--fc-snapshot-dir` | `SUMEX_FC_SNAPSHOT_DIR` | `/var/lib/sumex/fc-snaps` | Snapshot directory for warm VM restores |
| `--fc-slots` | `SUMEX_FC_SLOTS` | `4` | Concurrent Firecracker microVM slot pool size |
| `--eval-endpoint` | `SUMEX_EVAL_ENDPOINT` | `None` | OpenAI-compatible LLM-as-a-Judge endpoint |
| `--eval-model` | `SUMEX_EVAL_MODEL` | `default-judge` | Judge model name |
| `--github-repo` | `SUMEX_GITHUB_REPOS` | `[]` | Comma-separated or repeatable `owner/repo` list |
| `--github-app-id` | `SUMEX_GITHUB_APP_ID` | `None` | GitHub App ID for RS256 JWT auth |
| `--github-app-private-key` | `SUMEX_GITHUB_APP_PRIVATE_KEY` | `None` | Path to GitHub App RSA private key PEM |
| `--github-app-installation-id` | `SUMEX_GITHUB_APP_INSTALLATION_ID` | `None` | Optional explicit installation ID |
| `--github-poll-secs` | `SUMEX_GITHUB_POLL_SECS` | `15` | Outbound ETag poll interval (seconds) |
| `--gc-interval-secs` | `SUMEX_GC_INTERVAL_SECS` | `3600` | Periodic CAS GC interval (`0` disables) |
| `--gc-max-age-secs` | `SUMEX_GC_MAX_AGE_SECS` | `604800` | Retention window before GC prunes cache/blobs (7d) |
| `--scheduler-tick-secs` | `SUMEX_SCHEDULER_TICK_SECS` | `30` | Cron/interval scheduler tick period (`0` disables) |

---

## Operations & Releases

- **Deployment Manifests:** Production templates are provided for systemd ([deploy/systemd/sumex-server.service](deploy/systemd/sumex-server.service)), hardened non-root OCI images ([deploy/docker/Dockerfile.server](deploy/docker/Dockerfile.server) and [deploy/docker/Dockerfile.worker](deploy/docker/Dockerfile.worker)), Docker Compose ([deploy/docker-compose.yml](deploy/docker-compose.yml)), Helm ([deploy/helm/sumex](deploy/helm/sumex)), and multi-tier Kubernetes clusters ([deploy/k8s/sumex-multi-tier.yaml](deploy/k8s/sumex-multi-tier.yaml)).
- **Release Packaging & Installation:** `./deploy/scripts/package-release.sh v0.1.0 && gh release create v0.1.0 dist/sumex-v0.1.0-* dist/SHA256SUMS --generate-notes` builds locked release binaries (`sumex`, `sumex-server`, `sumex-worker`) into `dist/` with consolidated `SHA256SUMS` manifests for [`deploy/scripts/install.sh`](deploy/scripts/install.sh) and `cargo-binstall`.

## Documentation & Benchmarks
- [Documentation Hub (Diátaxis)](docs/README.md) — Quickstart tutorial, GitHub App & MCP setup, Kubernetes/Helm guides, TypeScript SDK & API references, and engine architecture.
- [RFC-001: Architecture, Hypotheses & Protocols](docs/RFC-001.md)
- [RFC-002: Distributed Workers & Multi-Tier Kubernetes](docs/RFC-002-DISTRIBUTED-K8S.md)
- [CharlesCD Polyglot Benchmark: Sumex vs GitHub Actions](docs/BENCHMARK-CHARLESCD.md)
- [Contributing & Quality Gates](CONTRIBUTING.md)

Run `./deploy/scripts/build-site.sh` to assemble the static landing page (`site/`) and `mdBook` portal into `.site-dist/docs/`; Sumex automatically deploys updates to `gh-pages` in the `post_merge` stage of [`.sumex/pipeline.ts`](.sumex/pipeline.ts).

---
Licensed under the [Apache License 2.0](LICENSE).
