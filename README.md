# Sumex

**Agent-Native Speculative CI/CD Engine** — built in Rust to run your CI/CD pipelines in sub-second loops **before you commit**, validate AI coding agent diffs over **MCP**, and publish native **GitHub Check Runs** with **zero inbound webhooks**.

- **Portal & Live Documentation:** [`https://fike.github.io/sumex/`](https://fike.github.io/sumex/) · [Documentation Hub](https://fike.github.io/sumex/docs/)
- **New to Sumex from GitHub Actions, GitLab CI, or Tekton?** Read [From GitHub Actions to Sumex: Core Concepts](docs/explanation/from-ci-to-sumex.md)
- **Empirical Benchmarks (CharlesCD):** `115.3x` faster warm loop (`0.85 s` vs `98.0 s`) and `3.5x` faster cold polyglot run (`24.43 s` vs `85.0 s`) — [Full Study](docs/BENCHMARK-CHARLESCD.md)

---

## Why Sumex? (From Traditional CI/CD to Sub-Second Loops)

| Traditional CI/CD (GitHub Actions / Tekton) | Sumex Equivalent | Why It Matters |
| :--- | :--- | :--- |
| Only runs after `git commit && git push` webhook | Local `sumex run` / `sumex watch` diffs + MCP `submit_patch` + outbound GitHub ETag `304` poller | Same DAG validates uncommitted edits locally, AI agent patches without Git spam, and PRs behind a firewall (zero open ports) |
| `.github/workflows/*.yml` + Node/container actions | `.sumex/pipeline.ts` (`sumex import-gha` converts YAML `run:` jobs) | TypeScript ergonomics compiled via embedded `oxc` + `rquickjs` sandbox (`16 MiB`, `200 ms`); **no Node.js on the server** |
| Fresh VM boot + `actions/checkout` + `actions/cache` tarball unpack (`10–22 s` tax) | `VirtualWorkspace` + `EXACT_CAS` (`0 ms`) + `AST_EARLY_CUTOFF` (`0 ms`) + worker `L1 CAS Delta Sync` (`4.4 ms`) | Unchanged steps skip completely (`0 ms`); `tree-sitter` skips downstream tests when Rust/TS comments or private bodies change |
| Single slow VM/Pod per job | Risk-tiered backends: `overlay` CoW (`8.4 ms`), warm **Pool A** K8s Pods, and single-use Firecracker / Kata **Pool B** microVMs (`~53 ms`) | Fast pre-PR iteration by default; automatic microVM isolation for `HIGH`-risk diffs and `release` builds |
| 10,000-line raw ANSI logs | Scrubbed CAS logs + `sumex-distill` JSON (`>80%–98%` smaller) + `PolicyEngine` + SLSA v1.0 | Blocks secret leaks & deleted assertions pre-run; delivers compact compiler/test JSON to agents & inline diff annotations |

---

## Quickstart

### 1. Install Pre-Built Binaries (No Rust or Node.js Required at Runtime)

Install SHA-256 verified release binaries (`sumex`, `sumex-server`, `sumex-worker`):

```bash
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh -o install.sh
bash install.sh --components all
```

Or install via [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall), `@sumex/sdk` (optional IDE TypeScript autocomplete), or Helm:

```bash
cargo binstall sumex-cli
cargo binstall sumex-server     # Installs both sumex-server and sumex-worker

npm install -D @sumex/sdk       # Optional: IDE IntelliSense for .sumex/pipeline.ts
helm install sumex ./deploy/helm/sumex -n sumex-system --create-namespace
```

### 2. Run Locally (Two Terminals)

**Terminal 1 — Start the persistent Control Plane** (holds CAS cache `.sumex-data`, listens on gRPC `:50051` and HTTP/MCP `:8080`):

```bash
sumex-server --repo-root . --runner overlay --data-dir .sumex-data
```

**Terminal 2 — Initialize `.sumex/pipeline.ts` and validate uncommitted diffs:**

```bash
sumex init --agents        # Creates .sumex/pipeline.ts + AI Agent skills & MCP configs (or: sumex import-gha ...)
sumex run --tui            # Runs uncommitted `git diff HEAD` speculatively
sumex watch                # Continuous <1 s re-runs as you edit files
sumex run --stage post_merge
```

*(See the [Quickstart Tutorial](docs/tutorials/quickstart.md) to observe `CacheHitExactCas` and `CacheHitAstEarlyCutoff` at `0 ms`.)*

### 3. Build From Source (Optional Contributors / Custom Builds)

Requires Rust `1.98+` (edition `2024`) and `protobuf-compiler` (plus optional `fuse-overlayfs`, `firecracker` + `/dev/kvm`, `llvm-tools-preview`, `cargo-mutants`, `uirapia`):

```bash
cargo build --release --locked -p sumex-cli -p sumex-server
./target/release/sumex-server --repo-root . --runner overlay --data-dir .sumex-data
```

### 4. Docker & Docker Compose

Run the hardened non-root control plane (`sumex-server` + `sumex`) standalone or with horizontally scaled remote workers (`--profile distributed`):

```bash
# Standalone control plane (HTTP/MCP :8080, gRPC :50051)
docker compose -f deploy/docker-compose.yml up -d --build

# Distributed cluster (1 control plane + 2 remote workers via hybrid spillover)
SUMEX_RUNNER=hybrid docker compose -f deploy/docker-compose.yml --profile distributed up -d --build --scale sumex-worker=2
```

See [deploy/.env.example](deploy/.env.example) for runtime overrides (`SUMEX_AUTH_TOKEN`, `SUMEX_GITHUB_REPOS`, `SUMEX_RUNNER`).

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
      inputs: ["Cargo.toml", "Cargo.lock", "crates/**/*.rs"], // Globs hashed into EXACT_CAS keys
      env_allowlist: ["CARGO_TARGET_DIR"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] }, // Skip unaffected runs when pub APIs stay constant
      distiller: "cargo",                                       // Extract compact JSON diagnostics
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
      stage: "release",                                         // Triggered on v* release tags
      depends_on: ["test-unit"],
      command: ["./deploy/scripts/package-release.sh", "v0.1.0"],
    }),
  ],
});
```

---

## Three Ways to Trigger One Pipeline

### 1. Terminal & TUI (`sumex` CLI)
Streams `git diff HEAD` over gRPC (`:50051`) to `sumex-server` without creating commits (`init`, `run`, `watch`, `status`, `import-gha`).

### 2. AI Coding Agents via MCP (`/mcp`)
Point any MCP client at Streamable HTTP (`POST /mcp`) or SSE (`GET /mcp`), passing `Authorization: Bearer <SUMEX_AUTH_TOKEN>` on `POST /mcp` when `--auth-token` is set:

```json
{
  "mcpServers": {
    "sumex": {
      "url": "http://127.0.0.1:8080/mcp"
    }
  }
}
```

- `submit_patch` — materializes a `VirtualWorkspace` over `base_commit` (`unified_diff` + `extra_files`), evaluates `PolicyEngine`, runs the DAG with CAS/AST caching, and returns distilled diagnostics + content-addressed SLSA v1.0 provenance hash.
- `get_run_status` — inspects run state, latency, step cache hits, and policy verdict for a `run_id`.
- `get_distilled_diagnostics` — fetches compact JSON diagnostics with source line snippets for failed steps.

Run `sumex init --agents` in any repository to install the **5-skill Sumex Agent Pack** (`sumex-precommit-verify`, `sumex-pipeline-author`, `sumex-migrate-gha`, `sumex-triage-diagnostics`, `sumex-ops-and-runners`), the `sumex-ci-architect` subagent, and MCP client configs automatically (see [`integrations/agent-pack/`](integrations/agent-pack/README.md)).

### 3. Zero-Webhook GitHub CI/CD (Outbound ETag Poller)
Sumex polls GitHub strictly outbound using `If-None-Match` ETags (`304 Not Modified` responses do not consume rate limit) across open PRs (`pre_pr`), default-branch pushes (`pre_pr` + `post_merge`), and `v*` release tags (`release`), publishing live `in_progress` -> `completed` Check Runs without public webhook endpoints:

1. Create a GitHub App with **Webhooks disabled** (`Checks: Read & write`, `Commit statuses: Read & write`, `Pull requests: Read & write`, `Contents: Read-only`, `Metadata: Read-only`).
2. Restrict private key permissions (`chmod 0600 ~/.config/sumex/github-app.pem`).
3. Start `sumex-server`:
   ```bash
   sumex-server \
     --github-repo owner/repo \
     --github-app-id <APP_ID> \
     --github-app-private-key ~/.config/sumex/github-app.pem
   ```
   *(PAT fallback via `GITHUB_TOKEN` is also supported.)*

### Control Plane REST Endpoints

| Endpoint | Method | Bearer Auth | Purpose |
| :--- | :---: | :---: | :--- |
| `/healthz` | `GET` | No | Liveness / service version JSON |
| `/mcp` | `POST` | Yes | MCP Streamable HTTP tool dispatch (`submit_patch`, status, diagnostics) |
| `/mcp` | `GET` | No | MCP SSE endpoint discovery stream |
| `/audit/verify` | `GET` | No | Verifies the entire hash-chained `audit.jsonl` integrity |
| `/queue` | `GET` | No | Speculative Merge Queue snapshot (`active`, `merged`, `rejected`) |
| `/github/status` | `GET` | No | Outbound poller telemetry (`auth_mode`, ETag `304` hits, PR/branch/tag runs) |
| `/scheduler/status` | `GET` | No | Pipeline cron/interval scheduler telemetry (`total_ticks`, `triggered_runs`, `recent_runs`) |
| `/cluster/status` | `GET` | No | Distributed worker telemetry (`queued_steps`, `total_workers`, `total_slots`, `in_flight_slots`) |
| `/runs/{run_id}` | `GET` | Yes | Run status, steps, policy, and diagnostics JSON |
| `/runs/{run_id}/events` | `GET` | Yes | Live or completed SSE stream of run/step lifecycle events |
| `/admin/gc` | `POST` | Yes | Triggers an immediate CAS + action cache GC pass (7-day cutoff) |

---

## Architecture & Workspace Crates

```text
  Human / Agent (IDE, MCP Client, CLI/TUI, GitHub PR)
         │
         ├── MCP Streamable HTTP/SSE (/mcp)
         ├── gRPC ControlPlane & WorkerRegistryService (:50051)
         └── GitHub Outbound ETag Poller (zero inbound ports)
                   │
                   ▼
           ┌───────────────┐
           │  sumex-server │  + remote sumex-worker (:50052, Pool A / Pool B Kata)
           ├───────────────┤
           │ sumex-policy  │  Secrets hard-block, `.sumex/` trust separation,
           │               │  Test Integrity Delta, SecretVault, SLSA v1.0 JSON, Audit Chain
           │ sumex-dsl     │  `oxc` TS->JS + `rquickjs` sandbox (16 MiB, 512 KiB stack, 200ms)
           │ sumex-core    │  DAG planner, L2 CAS (SQLite WAL + SHA-256), `tree-sitter`
           │               │  AST Early Cutoff, VirtualWorkspace, OCC Speculative Merge Queue
           │ sumex-runner  │  `local` | `overlay` | `firecracker` | `cluster` | `hybrid` | `k8s-sandbox`
           │ sumex-distill │  `cargo` / `tsc` / `pytest` / `go` / generic compression + LLM Evals
           └───────────────┘
```

| Crate / Path | Role |
| :--- | :--- |
| `crates/sumex-core` | DAG wave planner, SQLite WAL + SHA-256 CAS + GC, `VirtualWorkspace`, `tree-sitter` Rust/TS AST Early Cutoff, OCC `SpeculativeMergeQueue` |
| `crates/sumex-dsl` | Zero-Node TypeScript pipeline evaluator (`oxc` transpiler + deterministic `rquickjs` sandbox) |
| `crates/sumex-runner` | Isolation backends: `LocalIsolatedRunner`, `OverlayIsolatedRunner` (`fuse-overlayfs` rootless CoW + copy fallback), concurrent `FirecrackerRunner` (`AF_VSOCK`), and `ToolchainCacheLayout` |
| `crates/sumex-distill` | Compact structured diagnostics (`cargo`, `tsc`, `pytest`, `go`, generic fallback) and OpenAI-compatible LLM-as-a-Judge `EvalClient` |
| `crates/sumex-policy` | Secret leak blocker, `.sumex/` trust boundary, Test Integrity Delta, opt-in TDD gate, `SecretVault` log redaction, hash-chained `audit.jsonl`, in-toto SLSA Provenance v1.0 |
| `crates/sumex-server` | Axum HTTP/MCP server, Tonic gRPC server, `sumex-worker` binary + `L1CasStore`, Pool A/B cluster scheduler (`TieredClusterRunner`), and outbound GitHub App ETag poller |
| `crates/sumex-cli` | `sumex` CLI & Ratatui TUI (`init [--agents] [--force]`, `run`, `watch`, `status`, `import-gha`) |
| `integrations/agent-pack` | Distributable Apache-2.0 CI/CD skills & `sumex-ci-architect` subagent embedded in `sumex init --agents` |
| `sdks/typescript` | `@sumex/sdk` TypeScript types & helpers for `.sumex/pipeline.ts` |

See the [CLI, Control Plane, Worker & Policy Reference](docs/reference/cli-server-api.md) for all `42` `sumex-server` flags, `19` `sumex-worker` flags, gRPC RPC definitions, and environment variables.

---

## Operations & Releases

- **Deployment Manifests:** Production templates are provided for systemd ([deploy/systemd/sumex-server.service](deploy/systemd/sumex-server.service)), hardened non-root OCI images ([deploy/docker/Dockerfile.server](deploy/docker/Dockerfile.server) and [deploy/docker/Dockerfile.worker](deploy/docker/Dockerfile.worker)), Docker Compose ([deploy/docker-compose.yml](deploy/docker-compose.yml)), Helm ([deploy/helm/sumex](deploy/helm/sumex)), and multi-tier Kubernetes clusters ([deploy/k8s/sumex-multi-tier.yaml](deploy/k8s/sumex-multi-tier.yaml)).
- **Release Packaging & Installation:** `./deploy/scripts/package-release.sh v0.1.0 && gh release create v0.1.0 dist/sumex-v0.1.0-* dist/SHA256SUMS --generate-notes` builds locked release binaries (`sumex`, `sumex-server`, `sumex-worker`) into `dist/` with consolidated `SHA256SUMS` manifests for [`deploy/scripts/install.sh`](deploy/scripts/install.sh) and `cargo-binstall`.

## Documentation & Benchmarks
- [Documentation Hub (Diátaxis)](docs/README.md) — Central index of tutorials, how-to guides, references, explanations, and RFCs.
- [From GitHub Actions to Sumex: Core Concepts](docs/explanation/from-ci-to-sumex.md) — Mental-model translation table and three adoption modes for CI/CD engineers.
- [Speculative Engine, AST Early Cutoff & Isolation Tiers](docs/explanation/speculative-engine.md) & [Policy, Trust Separation & SLSA Provenance](docs/explanation/policy-and-security.md)
- [Glossary of Sumex Terms](docs/reference/glossary.md) & [CLI, Control Plane, Worker & Policy Reference](docs/reference/cli-server-api.md)
- [RFC-001: Architecture, Hypotheses & Protocols](docs/RFC-001.md) & [RFC-002: Distributed Workers & Multi-Tier Kubernetes](docs/RFC-002-DISTRIBUTED-K8S.md)
- [CharlesCD Polyglot Benchmark: Sumex vs GitHub Actions](docs/BENCHMARK-CHARLESCD.md)
- [Contributing & Quality Gates](CONTRIBUTING.md)

Run `./deploy/scripts/build-site.sh` to assemble the static landing page (`site/`) and `mdBook` portal into `.site-dist/docs/`; Sumex automatically deploys updates to `gh-pages` in the `post_merge` stage of [`.sumex/pipeline.ts`](.sumex/pipeline.ts).

---
Licensed under the [Apache License 2.0](LICENSE).
