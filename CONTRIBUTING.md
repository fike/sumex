# Contributing to Sumex (TDD Workflow)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Welcome! Sumex follows **The Apache Way**, **OpenSSF Best Practices**, an **Issue-First**, strict **Test-Driven Development (TDD)** loop, and an **Agentic-First Software Engineering** workflow compatible with all major AI Code Agents (Antigravity/Gemini CLI, Claude Code, Cursor, GitHub Copilot, OpenAI Codex, OpenCode, and others).

## 1. Licensing & Developer Certificate of Origin (DCO)

All contributions—whether authored by humans, AI Code Agents, or both—are licensed under the **Apache License, Version 2.0** ([LICENSE](./LICENSE)).
- Every source file, script, workflow, and `SKILL.md` must carry `SPDX-License-Identifier: Apache-2.0` (or `license: Apache-2.0` in YAML frontmatter).
- Sign off every commit (`git commit -s`) certifying compliance with the [Developer Certificate of Origin (DCO) v1.1](https://developercertificate.org/).
- Dependencies must pass `cargo deny check` ([`deny.toml`](./deny.toml)); copyleft (`GPL`, `AGPL`, `LGPL`) or source-available (`SSPL`, `Elastic-2.0`, `BUSL`) crates are strictly forbidden. *(Note: `BSL-1.0` — Boost Software License 1.0 — is permissive and allowed in `deny.toml`.)*

### Commit Identity, Signing & Agent Authorship Policy

Sumex separates commit attribution across three explicit roles so DCO accountability and cryptographic provenance stay intact:

1. **Humans & AI Code Agents Acting in a Contributor Workspace:** AI agents have no legal standing under the DCO v1.1, so `Author`, `Committer`, and `Signed-off-by` **must** belong to the responsible human contributor's verified GitHub email (optionally adding an informational `Assisted-by:` trailer). Enable local SSH or GPG commit signing (`commit.gpgsign = true`) so commits appear `Verified`.
2. **Automated CI/CD Bots (GitHub Apps):** Automation accounts (such as documentation publishers or merge queues) use the official GitHub App bot address (`<bot-user-id>+<app-slug>[bot]@users.noreply.github.com`) and should prefer GitHub's GraphQL/REST commit APIs where feasible so commits receive native GitHub `Verified` signatures without storing signing private keys inside CI clusters.
3. **No Fictional or Placeholder Addresses:** Unverified or fictional email domains (for example, `ci@sumex.dev` or `example.com`) are not permitted in commit headers or DCO trailers.

## 2. Local Setup & Issue-First Workflow

**Day-0 prerequisites (build from source):** **Rust `>= 1.98` (Edition 2024)**, **`protobuf-compiler` (`protoc`)**, **`cmake` + C/C++ build toolchain**, and **`git`**. For the full tool matrix (mandatory vs. optional vs. graceful-skip), codebase architecture map, `justfile` recipes, hidden CI traps, and extension recipes, see [`docs/how-to/contributing.md`](./docs/how-to/contributing.md).

Follow [`GOVERNANCE.md`](./GOVERNANCE.md) and [`ROADMAP.md`](./ROADMAP.md) for project-wide governance and issue tracking:
1. **Open or Link an English Issue First:** Open or claim an issue via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/) (including `docs_or_chore.yml` for docs/governance work) before starting non-trivial changes. *(Never report suspected security vulnerabilities in public issues — follow [`SECURITY.md`](./SECURITY.md).)*
2. **RFCs for Design Decisions:** Major architectural additions, runner tiers, protocol/DSL changes, or policy shifts require updating or authoring an RFC in [`docs/`](./docs/) before or alongside implementation.
3. **Traceable Branches & PRs:** Reference the issue in your pull request description (`Closes #<id>` or `Refs #<id>`) using [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) and keep each PR scoped to that single topic.

## 3. Red -> Green -> Refactor Loop

1. **RED:** Write a failing unit or integration test describing the desired behavior first. Run a fast crate-scoped check (`cargo test -p <crate> --lib` or `just lint` / `just test-unit` from [`justfile`](./justfile)) and confirm it fails for the right reason.
2. **GREEN:** Write the minimal production code required to make the test pass.
3. **REFACTOR:** Clean up while keeping tests green (run full workspace checks before opening the PR).

## 4. Mandatory Automated Testing & Coverage Policy

- **New Functionality Policy:** Every contribution adding functionality, DSL options, runner backends, distillers, policy checks, or server endpoints **MUST** include automated unit or integration tests in the same PR.
- **Bug-Fix Regression Policy:** Every bug fix **MUST** include an automated regression test reproducing the defect.
- **Statement Coverage Gate (`>= 80%`):** Workspace line coverage measured by `cargo llvm-cov --workspace --summary-only --fail-under-lines 80` **MUST** remain at or above `80%`.

## 5. Atomic Commits & Pull Request Granularity

Sumex maintains a bisectable, reviewable Git history using small pull requests composed of curated atomic commits:

1. **One Logical Change per Commit:** Each commit should do one cohesive thing (~50–250 lines target) using Conventional Commits (`<type>(<scope>): <imperative summary>`) and DCO sign-off (`git commit -s`). If a commit subject needs `"and"` to connect two distinct subsystems, split it into separate commits.
2. **Every Commit Must Build and Pass Tests:** Pair production code changes with their corresponding tests in the same commit rather than splitting broken code and test fixes across commits. Every commit in a series must keep `git bisect` green.
3. **Curated Multi-Commit PRs (2–4 Commits):** Structure PRs around a single topic, ordered logically by layer (for example: core/DSL change -> CLI/deployment wiring -> user documentation) so reviewers can inspect commit by commit.
4. **Separate PRs for Pre-Existing Bugfixes:** When working on a feature uncovers an unrelated pre-existing bug or refactor need, land that fix in its own dedicated small PR rather than bundling it into the feature PR.
5. **No Review-Noise Commits:** During review, fold fixes into the relevant atomic commit using `git commit --fixup <sha>` and `git rebase -i --autosquash` instead of appending `"fix lint"` or `"address review"` commits.

## 6. Mandatory Quality Gates & Two-Plane Hybrid CI/CD Architecture

Sumex runs a **Two-Plane Hybrid CI/CD Architecture**. The authoritative step list lives in [`.sumex/pipeline.ts`](./.sumex/pipeline.ts) (summarized by tier below):

- **Sumex Speculative Plane ([`.sumex/pipeline.ts`](./.sumex/pipeline.ts)):** Executes PR, `post_merge`, `release`, and nightly `scheduled` gates via `sumex run`, `sumex watch`, MCP `submit_patch`, and outbound GitHub polling:
  - **Rust core (`pre_pr`):** `fmt`, `check`, `clippy` (`-D warnings`; see 7 workspace deny lints in [`docs/how-to/contributing.md`](./docs/how-to/contributing.md#4-hidden-ci-traps-quick-reference)), `test-unit` (`--lib --bins`), `test-doc`, `test-e2e`, `check-wasm-grammars`, and `verify-perf-cache-gate`.
  - **Coverage & mutation:** `test-coverage` (`>= 80%` lines via `run-coverage.sh`), `pre_pr` diff mutations on security-critical `SECURITY_DIFF_FILES` (`run-mutants-diff.sh`, opt-in full diff `/test test-mutation-diff-full`), and nightly `scheduled` sharded sweeps (`0` surviving mutants via `run-mutants.sh`).
  - **AppSec & supply chain:** `sast-uirapia` (`uirapia scan . --format sarif --git-history=auto --fail-on high`), `audit-rustsec`, `deny-rust`, `fuzz-smoke` / `fuzz-scheduled`, and `ossf-scorecard-pr` / `ossf-scorecard`.
  - **Docs, site & harness:** `verify-docs-parity.sh --mode all` (parity + `< 85`-word style gate), `verify-site` (`test-site-build.sh`), `verify-agents` (`test-sync-agents.sh`), and `verify-versions.sh` (checks 12 manifests: `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`, `sdks/typescript/package.json`, `Chart.yaml`, `deploy/k8s/{sumex-daemonset,sumex-multi-tier}.yaml`, `CHANGELOG.md`, `site/{index,404}.html`, and `run-mutants*.sh`).
  - **Infra, scripts & packaging:** `verify-helm-sdk`, `verify-infra-policies` (`helm-unittest`, `kubeconform`, `conftest`, Uirapia, `hadolint`), `verify-docker-compose-static`, `lint-shell`, `lint-actions`, `verify-install` (Bash 3.2 guard), and `verify-cross-build`.
- **Thin GitHub-Hosted OIDC / Release Workflows ([`.github/workflows/`](./.github/workflows/)):** Runs SHA-pinned OpenSSF Scorecard (`scorecard.yml`), CodeQL (`codeql.yml`), signed binary/SBOM/SLSA & `@sumex/sdk` tarball/OIDC releases (`release-binaries.yml`), container/Chart signing (`release-containers.yml`), and macOS smoke tests (`macos-smoke.yml`).

## 7. AI Agent Harness (`AGENTS.md` & `.agents/`)

- **Pre-configured for AI-assisted contributors:** The repo ships rules (`AGENTS.md`, `crates/AGENTS.md`), internal skills (`.agents/skills/*`), specialized subagents (`.agents/subagents/*`), and MCP configs (`.mcp.json`, `.vscode/mcp.json`).
- **Single Source of Truth:** Edit `AGENTS.md`, `crates/AGENTS.md`, or `.agents/` and run `./deploy/scripts/sync-agents.sh` to regenerate `CLAUDE.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, and `.github/{agents,copilot-instructions.md}`. Never hand-edit generated adapter files.

## 8. Policy Guardrails (`sumex-policy`)

- **Secret Leak & Binary Patch Hard Blocks:** Diffs matching credential patterns or containing `GIT binary patch` payloads are blocked pre-execution (`BLOCKED_BY_POLICY` / `BINARY_PATCH_BLOCKED`). Construct dummy test tokens dynamically (e.g., via `format!`) rather than embedding literals — remember `uirapia --git-history=auto` scans branch history.
- **Test Integrity Delta:** **Per-function** Tree-sitter AST checks escalate net test/assertion removals, pure renames, dead branches, or added lint/test suppressions (`#[allow(...)]`, `#[ignore]`, etc.) to `HUMAN_REVIEW_REQUIRED`.
- **Opt-in TDD Gate (`--require-tests-on-src-change`):** Disabled by default (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE`). Flags edits to any recognized production source file (`.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.pyi`, `.go`, `.java`) or `src/` path without accompanying test updates (`MISSING_TESTS_FOR_CODE_CHANGE`).
- **Trust Separation:** **Any** edit under `.sumex/` (including `.sumex/pipeline.ts`) by **either humans or AI agents** unconditionally escalates to `HIGH / HUMAN_REVIEW_REQUIRED` (`PIPELINE_MODIFIED` / `PIPELINE_MODIFIED_BY_AGENT`).
