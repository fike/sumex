# AGENTS.md — Sumex Repository Guide for AI Code Agents

Sumex is an agent-native, speculative CI/CD control plane and execution engine written in **Rust 2024** (`rust-version = "1.98"`) under **Apache-2.0**. Keep this root guide concise; consult [crates/AGENTS.md](crates/AGENTS.md) when modifying Rust crates and load on-demand playbooks from `.agents/skills/` for multi-step workflows.

## 1. Essential Commands

- **Speculative pre-commit validation (when `sumex-server` is running):**
  `sumex run` (or invoke MCP `submit_patch` on `http://127.0.0.1:8080/mcp`)
- **Format & lint gates:**
  `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`
- **Unit, doc & binary E2E test suites:**
  `cargo test --workspace --lib --bins && cargo test --workspace --doc && cargo test --workspace --tests`
  *(Curated task shortcuts live in `justfile`; full contributor setup & recipes live in `docs/how-to/contributing.md`.)*
- **Mutation testing gates (`0` surviving mutants required):**
  `cargo mutants -p sumex-policy --no-shuffle -j 4 --timeout 30`
  `cargo mutants -p sumex-core --no-shuffle --shard 0/6 -j 4 --timeout 30 --cargo-test-arg=--lib` *(shards `0/6`..`5/6` run on nightly `scheduled` via `./deploy/scripts/run-mutants.sh`)*
  `./deploy/scripts/run-mutants-diff.sh` *(auto-uses `cargo-nextest` + `lld` via `run-mutants.sh` and `SUMEX_DIFF_FILE` in `pre_pr`)*
- **Line coverage gate (`>= 80%` required):**
  `cargo llvm-cov --workspace --summary-only --fail-under-lines 80`
- **Docs parity, versions, Helm/SDK & static site verification:**
  `./deploy/scripts/verify-docs-parity.sh --mode all && ./deploy/scripts/verify-versions.sh`
  `./deploy/scripts/test-helm-sdk.sh && ./deploy/scripts/test-site-build.sh`
- **Multi-agent adapter sync & drift verification:**
  `./deploy/scripts/sync-agents.sh` (verify clean state with `./deploy/scripts/test-sync-agents.sh`)
- **AppSec, secret, infra, lint, cross-build & supply-chain gates:**
  `uirapia scan . && ./deploy/scripts/audit-rustsec.sh && ./deploy/scripts/check-cargo-deny.sh`
  `./deploy/scripts/run-fuzz.sh --smoke && ./deploy/scripts/verify-infra-policies.sh`
  `./deploy/scripts/lint-scripts.sh && ./deploy/scripts/lint-scripts.sh --actions`
  `./deploy/scripts/test-cross-build.sh && ./deploy/scripts/run-scorecard.sh --local-only --offline` *(scheduled: `--compare-api`)*

## 2. Workspace Architecture & Boundaries

- `crates/sumex-diff`: Shared zero-dependency unified-diff parser and path-safety helpers (`has_windows_drive_prefix`) used by `sumex-core` and `sumex-policy`.
- `crates/sumex-core`: Content-Addressed Storage (`CasStore`), single-pass `WorkspaceFileIndex`, `tree-sitter` AST hashing (`AST_EARLY_CUTOFF` via declarative `.scm` query registry for Rust, TypeScript/TSX, Python, Go, and Java, plus optional CAS-cached WASM grammars under `wasm-grammars`), multi-stage DAG planner (`pre_pr`, `post_merge`/`post_pr`, `release`, `scheduled`, `eval`), `VirtualWorkspace` materialization, and OCC `SpeculativeMergeQueue`.
- `crates/sumex-dsl`: In-memory TypeScript-to-JavaScript transpilation via `oxc` (`0.164.0`) and deterministic sandboxed evaluation in `rquickjs` (`16 MiB` heap, `512 KiB` stack, `200 ms` wall-clock cap, `Math.random() -> 0`, `Date.now() -> 0`).
- `crates/sumex-runner`: Step execution isolation backends (`LocalIsolatedRunner`, rootless `fuse-overlayfs` `OverlayIsolatedRunner`, and KVM `AF_VSOCK` `FirecrackerRunner`).
- `crates/sumex-distill`: `DiagnosticParser` registry of polyglot compiler/test failure distillers (`cargo`/JSON `rustc`/`cargo test` panics, TypeScript `tsc`, Jest/Vitest `jest`, Python `pytest`/`ruff`/`mypy`, Go `go build`/`go test`, XXE-safe `junit`/`maven`/`gradle`/`javac`, `sarif`, plus `auto`/`generic` modes), `tree-sitter` `AstContext` enclosing symbols, approximate `max_tokens` budgets, and OpenAI-compatible `EvalClient` (`evalStep`).
- `crates/sumex-policy`: Two-stage `PolicyEngine` (secret hard-blocking, `.sumex/` trust separation, *Test Integrity Delta* anti-reward-hacking, opt-in TDD gate, Blast Radius scoring with `blast_radius_contributors`), `SecretVault` log/output redaction, append-only SHA-256 hash-chained `AuditLog`, and SLSA v1.0 / DSSE provenance statements.
- `crates/sumex-server`: Control plane (`sumex-server`) and distributed worker (`sumex-worker`, including `L1CasStore`) exposing gRPC (`ControlPlane`, `WorkerRegistryService`, `WorkerNodeService`), REST/SSE, Streamable HTTP MCP (`/mcp`), UTC cron scheduler, outbound GitHub ETag `304` poller, and `--runner` topologies (`local`, `overlay`, `firecracker`, `cluster`, `hybrid`, `k8s-sandbox`).
- `crates/sumex-cli`: Developer CLI & scrollable `ratatui` TUI (`sumex init [--agents] [--mcp-url] [--force]` with Java Maven/Gradle detection, `sumex run [--tui|--json]`, `sumex watch`, `sumex status [--json]`, polyglot Jest/Java `sumex import-gha`, `sumex doctor [--json]` with chunked `/healthz`, kernel sandbox, and optional `cosign` checks).
- `integrations/agent-pack/`: Distributable Apache-2.0 CI/CD skills (`sumex-precommit-verify`, `sumex-pipeline-author`, `sumex-migrate-gha`, `sumex-triage-diagnostics`, `sumex-ops-and-runners`) and `sumex-ci-architect` subagent embedded into `sumex init --agents`.
- `proto/sumex/v1/`: Canonical Protobuf contracts (`control_plane.proto` and `worker_plane.proto`) shared by `sumex-server` and `sumex-cli`.
- `sdks/typescript/`: `@sumex/sdk` TypeScript definitions (`definePipeline`, `step`, `parallel`, `evalStep`) matching `sumex-dsl`.
- `docs/` & `site/`: Diátaxis documentation hub (`docs/SUMMARY.md`) and zero-dependency static website (`site/`) published to `gh-pages` via `.sumex/pipeline.ts`.

## 3. Non-Negotiable Engineering, Security & Governance Rules

1. **Issue-First Workflow & Atomic Commits:** Every feature, bugfix, or documentation overhaul must link an open GitHub Issue (`Closes #N` or `Refs #N`), follow strict **Red -> Green -> Refactor TDD**, use small atomic Conventional Commits (`~50–250` lines) with DCO sign-off (`git commit -s`), and keep every commit green for `git bisect`.
2. **Untrusted Diff & Pipeline Boundary:** Treat every `unified_diff`, `.sumex/pipeline.ts`, compiler output, and GitHub API payload as untrusted input. Never relax `rquickjs` memory/time caps or inject filesystem, network, or process capabilities into `sumex-dsl`.
3. **Zero Shell Interpolation & Hostile Path Containment:** Execute pipeline steps and Git helpers with explicit argument arrays (`Command::new(prog).args(...)`), never `sh -c` string interpolation. Enforce relative workspace containment on `workdir`, `inputs`, and `outputs` (reject `..` traversal and symlink escapes).
4. **Policy & Secret Hygiene (`sumex-policy`):** Never embed literal credential prefixes (`AKIA...`, `ghp_...`, `sk-...`, PEM private key headers) in source or tests—construct dummy test tokens dynamically (e.g., `format!("ghp_{}", "a".repeat(36))`) so `PolicyEngine` and `uirapia` never flag false leaks. Never delete test assertions or add `#[allow(...)]` / `#[ignore]` to silence failures (*Test Integrity Delta*).
5. **Trust Separation on `.sumex/`:** Edits to `.sumex/pipeline.ts` escalate to `HUMAN_REVIEW_REQUIRED` by design; explain any pipeline change explicitly in the PR body.
6. **Single Source of Truth for Agent Adapters:** Never hand-edit generated files in `CLAUDE.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, or `.github/{agents,copilot-instructions.md}`. Edit `AGENTS.md`, `crates/AGENTS.md`, or `.agents/` and run `./deploy/scripts/sync-agents.sh`.
7. **Zero Factual or Markup Drift:** Keep CLI flags, gRPC/HTTP/MCP endpoints, `@sumex/sdk` types, and benchmark metrics synchronized across code, `README.md`, `docs/`, and `site/`. Client JS in `site/` must never use `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `document.write`, `eval()`, or `new Function()`.
