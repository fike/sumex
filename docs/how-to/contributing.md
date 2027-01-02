# Contributing to Sumex: Setup, CI Traps & Extension Recipes

<!-- SPDX-License-Identifier: Apache-2.0 -->

Start here for Day-0 local setup, repository architecture, hidden CI gates, and step-by-step extension recipes. Legal terms, DCO signing, commit granularity, and issue-first rules live in [`CONTRIBUTING.md`](https://github.com/fike/sumex/blob/main/CONTRIBUTING.md) and [`GOVERNANCE.md`](https://github.com/fike/sumex/blob/main/GOVERNANCE.md).

---

## 1. Day-0 Prerequisites & Tool Matrix

### Mandatory Build Dependencies

Building Sumex from source requires:
- **Rust `>= 1.98` (Edition 2024)** (`rust-version = "1.98"` in `Cargo.toml`)
- **`protobuf-compiler` (`protoc`)** (for `crates/sumex-server/build.rs` and `crates/sumex-cli/build.rs`)
- **`cmake` + C/C++ build toolchain** (required by `aws-lc-sys` and native dependencies)
- **`git`**

### Tool Tiers (What You Actually Need Locally)

Avoid running `just pre-pr` blindly — it expects ~15 external tools. Pick the tier matching your change:

| Tier | Tools | When Needed |
| :--- | :--- | :--- |
| **Core inner loop** | `cargo`, `rustfmt`, `clippy`, optional `just` | Every Rust PR (`just lint`, `just test-unit`, `cargo test -p <crate> --lib`) |
| **Docs & static site** | `python3`, `mdbook` | Editing `docs/`, `site/`, or `README.md` (`verify-docs-parity.sh`, `test-site-build.sh`) |
| **SDK & Helm / IaC** | `node >= 18` + `npm`, `helm` + `helm-unittest`, `kubeconform`, `conftest`, `hadolint` | Editing `sdks/typescript/`, `deploy/helm/`, `deploy/k8s/`, or `Dockerfile*` |
| **Graceful-skip optional** | Chromium/Chrome (`--require-browser`), `cargo-fuzz` + nightly (`--require-libfuzzer`), `cargo-nextest`/`clang`/`lld`, `ruff`, Docker Helm fallback | Auto-detected; scripts skip or fall back cleanly when absent |
| **CI-enforced security gates** | `uirapia`, `cargo-mutants`, `cargo-llvm-cov`, `cargo-audit`, `cargo-deny`, `shellcheck`, `actionlint`, `scorecard` | Run locally if installed; otherwise verified automatically by `.sumex/pipeline.ts` in PR CI |

---

## 2. Fast Inner-Loop TDD (`justfile`)

The root [`justfile`](https://github.com/fike/sumex/blob/main/justfile) wraps curated workflows so you do not need full workspace builds on every TDD cycle:

```bash
# Fast crate-scoped Red -> Green -> Refactor loop
cargo test -p sumex-policy --lib

# Common justfile shortcuts
just lint                  # cargo fmt --check + clippy -D warnings
just test-unit             # Workspace --lib --bins tests
just verify-docs-parity    # Parity + style (< 85 words/block)
./deploy/scripts/run-mutants-diff.sh --list-only
```

---

## 3. Codebase & Test Tier Architecture Map

| Path | Responsibility | Primary Tests |
| :--- | :--- | :--- |
| `crates/sumex-diff` | Shared zero-dependency unified-diff parser & Windows path-safety helpers | Inline `#[cfg(test)]` |
| `crates/sumex-core` | `CasStore`, `WorkspaceFileIndex`, `tree-sitter` `.scm` AST cutoff, DAG planner, `VirtualWorkspace`, `SpeculativeMergeQueue` | `#[cfg(test)]`, `tests/perf_regression.rs` |
| `crates/sumex-dsl` | In-memory `oxc` transpiler & deterministic `rquickjs` sandbox (`16 MiB`, `200 ms`) | Inline `#[cfg(test)]` |
| `crates/sumex-runner` | `local`, `overlay`, and KVM `AF_VSOCK` `firecracker` execution backends & `SccacheWebDavProxy` | Inline `#[cfg(test)]`, `tests/*.rs` |
| `crates/sumex-distill` | `DiagnosticParser` registry, `AstContext` snippets, `EvalClient` (`evalStep`) | Inline `#[cfg(test)]`, `fuzz_distill` |
| `crates/sumex-policy` | Two-stage `PolicyEngine`, `SecretVault`, hash-chained `AuditLog`, SLSA v1.0 / DSSE | Inline `#[cfg(test)]` (`0` surviving mutants) |
| `crates/sumex-server` | `sumex-server` & `sumex-worker` (gRPC, REST, `/mcp`, `/ui`, GitHub poller, scheduler, Pool A/B) | `#[cfg(test)]`, `tests/*.rs` (incl. CDP a11y) |
| `crates/sumex-cli` | CLI, `ratatui` TUI, `sumex init`, `sumex import-gha`, `sumex doctor` | `#[cfg(test)]`, `tests/*.rs` |
| `proto/sumex/v1/` | Canonical `control_plane.proto` and `worker_plane.proto` contracts | Compiled via `build.rs` |
| `sdks/typescript/` | `@sumex/sdk` types & dual ESM/CJS (`scripts/build.mjs`, untracked `dist/`) | `npm --prefix sdks/typescript test` |
| `deploy/` | `scripts/`, `helm/`, `k8s/`, `docker/`, `policies/`, `config/`, `systemd/` | `helm unittest`, `conftest`, `test-*.sh` |
| `fuzz/` | 7 fuzz targets & corpora (`fuzz_diff`, `fuzz_ast_hash`, `fuzz_distill`, etc.) | `run-fuzz.sh --smoke` |
| `docs/` & `site/` | Diátaxis `mdBook` hub & zero-dependency static website | `verify-docs-parity.sh`, `test-site-build.sh` |
| `integrations/agent-pack/` | Distributable Apache-2.0 skills & subagent embedded into `sumex init --agents` | `test-sync-agents.sh` |

---

## 4. Hidden CI Traps Quick Reference

These automated checks catch most first-time PR failures — check them before pushing:

1. **7 Clippy `deny` lints & `#![forbid(unsafe_code)]`:** `Cargo.toml` denies `string_slice`, `indexing_slicing`, `unwrap_used`, `expect_used`, `undocumented_unsafe_blocks`, `dbg_macro`, and `todo`. `clippy.toml` relaxes only `unwrap`, `expect`, and `indexing_slicing` in tests (never `string_slice`). Seven of 8 crates set `#![forbid(unsafe_code)]` (`sumex-runner` is the sole exception for Linux sandbox syscalls).
2. **Docs parity & `< 85`-word style rule:** `verify-docs-parity.sh --mode all` enforces live parity across CLI subcommands, server/worker flags, MCP tools, HTTP routes, SDK fields, denied env vars in TS snippets, links/anchors, orphan docs, RFCs in `README.md`, Helm `kubeVersion`, and fuzz targets — plus `< 85` words per Markdown block/cell.
3. **Git-history secret scan (`uirapia --git-history=auto`):** Committing a literal test token and deleting it in a later commit still fails PR CI until squashed/rebased out. Always build synthetic tokens dynamically (e.g., `format!("ghp_{}", "a".repeat(36))`).
4. **Unconditional `.sumex/` escalation & `BINARY_PATCH_BLOCKED`:** Any edit under `.sumex/` escalates to `HIGH / HUMAN_REVIEW_REQUIRED` for both humans and bots; explain pipeline edits in the PR body. Binary Git patches are hard-blocked, and per-function AST *Test Integrity Delta* catches removed assertions or added suppressions.
5. **Diff mutation scope (`SECURITY_DIFF_FILES`):** `pre_pr` runs `test-mutation-diff{,-1,-2}` automatically on security-critical paths in `.sumex/pipeline.ts` (preview with `./deploy/scripts/run-mutants-diff.sh --list-only`; opt into full diff via `/test test-mutation-diff-full`).
6. **Static site (`site/`) invariants:** `test-site-build.sh` rejects raw Markdown backticks in HTML text nodes, unsafe DOM/eval sinks (`.innerHTML`, `eval(`, etc.), WCAG contrast failures, and changes to the exact `<pre tabindex="0" role="region">` count.
7. **Bash 3.2 portability:** `deploy/scripts/test-install.sh` rejects Bash 4+ syntax (`mapfile`, `readarray`, `declare -A`, `${var,,}`) inside `install.sh` and `package-release.sh`.

---

## 5. Four End-to-End Extension Recipes

### Recipe A — Add a `DiagnosticParser` (`sumex-distill`)
1. Add `crates/sumex-distill/src/<lang>.rs` implementing `DiagnosticParser` and register it in `registry.rs` (`with_builtins`, `auto_priority`, `parse_with_limit`, `enrich_diagnostics_with_snippets`).
2. Add the `DistillerKind` variant/aliases in `crates/sumex-core/src/dag.rs`.
3. Update `DistillerKind` in `sdks/typescript/src/index.ts` and run `npm --prefix sdks/typescript test`.
4. Add a smoke case in `crates/sumex-server/tests/fuzz_corpus_smoke.rs` and seed `fuzz/corpus/fuzz_distill`.
5. Update `docs/reference/pipeline-sdk.md` and `docs/explanation/agent-workflows-distillation-finops.md`, then run `./deploy/scripts/verify-docs-parity.sh --mode all`.

### Recipe B — Add an AST `.scm` / WASM Language Pack (`sumex-core`)
1. Add `tree-sitter-<lang>` in root `Cargo.toml` (with `[profile.dev.package.tree-sitter-<lang>] opt-level = 2` and `check-cargo-deny.sh`), or package a `WasmGrammarManifest` under `--features wasm-grammars`.
2. Add the `AstLanguage` variant, extensions, and aliases in `crates/sumex-core/src/ast_language.rs`.
3. Author `public_api`, `test_integrity`, and `enclosing_symbol` `.scm` queries in `crates/sumex-core/src/ast/queries.rs` and register them in `LanguagePackRegistry::with_builtins()`.
4. Add soundness, *Test Integrity Delta*, and `fuzz/corpus/fuzz_ast_hash` tests, confirming `0` surviving mutants via `cargo mutants`.
5. Update `AstEarlyCutoffConfig.languages` in `sdks/typescript/src/index.ts` and run `verify-docs-parity.sh --mode all`.

### Recipe C — Add a CLI / `sumex-server` / `sumex-worker` Flag (or Route)
1. Add the Clap field/command in `crates/sumex-cli/src/main.rs`, `crates/sumex-server/src/main.rs`, or `crates/sumex-server/src/bin/sumex_worker.rs`.
2. For non-secret server/worker flags, update `ServerConfigFile`/`WorkerConfigFile` (and `*_FORBIDDEN_SECRET_KEYS` if secret) in `crates/sumex-server/src/config.rs`, plus `deploy/config/*.example.toml`.
3. Update `docs/reference/cli-server-api.md` (enforced by `verify-docs-parity.sh`).
4. For deployment flags, update `deploy/helm/sumex/{values.yaml,values.schema.json,templates/,tests/*_test.yaml}` and `deploy/k8s/`, then run `test-helm-sdk.sh` and `verify-infra-policies.sh`.

### Recipe D — Add or Edit Documentation / Static Site Pages
1. Place docs in the right Diátaxis quadrant (`tutorials/`, `how-to/`, `reference/`, `explanation/`, `security/`) with `<!-- SPDX-License-Identifier: Apache-2.0 -->`.
2. Register new pages in **both** `docs/SUMMARY.md` and `docs/README.md` (and `README.md` for `docs/RFC-*.md`).
3. Keep paragraphs and table cells under `85` words and omit denied env vars inside `ts` code fences.
4. For `site/` edits, follow zero raw backticks, zero unsafe DOM sinks, and WCAG AA contrast rules.
5. Run `./deploy/scripts/verify-docs-parity.sh --mode all && ./deploy/scripts/test-site-build.sh --require-browser`.

---

## 6. AI-Assisted Contributors (`AGENTS.md` & `.agents/`)

Sumex ships pre-configured rules and workflows for Claude Code, Cursor, VS Code Copilot, GitHub Copilot, and Antigravity:
- **Canonical sources (edit these only):** `AGENTS.md`, `crates/AGENTS.md`, `.agents/skills/*`, and `.agents/subagents/*` (plus `.mcp.json` / `.vscode/mcp.json` generated targets).
- **Regenerate adapters:** Run `./deploy/scripts/sync-agents.sh` after editing canonical sources and verify zero drift with `./deploy/scripts/test-sync-agents.sh`.
- **Never hand-edit** `CLAUDE.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, or `.github/{agents,copilot-instructions.md}`.
