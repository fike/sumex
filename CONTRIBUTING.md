# Contributing to Sumex (TDD Workflow)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Welcome! Sumex follows **The Apache Way**, **OpenSSF Best Practices**, an **Issue-First**, strict **Test-Driven Development (TDD)** loop, and an **Agentic-First Software Engineering** workflow compatible with all major AI Code Agents (Antigravity/Gemini CLI, Claude Code, Cursor, GitHub Copilot, OpenAI Codex, OpenCode, and others).

## 1. Licensing & Developer Certificate of Origin (DCO)

All contributions—whether authored by humans, AI Code Agents, or both—are licensed under the **Apache License, Version 2.0** ([LICENSE](./LICENSE)).
- Every source file, script, workflow, and `SKILL.md` must carry `SPDX-License-Identifier: Apache-2.0` (or `license: Apache-2.0` in YAML frontmatter).
- Sign off every commit (`git commit -s`) certifying compliance with the [Developer Certificate of Origin (DCO) v1.1](https://developercertificate.org/).
- Dependencies must pass `cargo deny check` ([`deny.toml`](./deny.toml)); copyleft (`GPL`, `AGPL`, `LGPL`) or source-available (`SSPL`, `Elastic-2.0`, `BSL`) crates are strictly forbidden.

### Commit Identity, Signing & Agent Authorship Policy

Sumex separates commit attribution across three explicit roles so DCO accountability and cryptographic provenance stay intact:

1. **Humans & AI Code Agents Acting in a Contributor Workspace:** AI agents have no legal standing under the DCO v1.1, so `Author`, `Committer`, and `Signed-off-by` **must** belong to the responsible human contributor's verified GitHub email (optionally adding an informational `Assisted-by:` trailer). Enable local SSH or GPG commit signing (`commit.gpgsign = true`) so commits appear `Verified`.
2. **Automated CI/CD Bots (GitHub Apps):** Automation accounts (such as documentation publishers or merge queues) use the official GitHub App bot address (`<bot-user-id>+<app-slug>[bot]@users.noreply.github.com`) and should prefer GitHub's GraphQL/REST commit APIs where feasible so commits receive native GitHub `Verified` signatures without storing signing private keys inside CI clusters.
3. **No Fictional or Placeholder Addresses:** Unverified or fictional email domains (for example, `ci@sumex.dev` or `example.com`) are not permitted in commit headers or DCO trailers.

## 2. Issue-First Workflow & RFCs

Follow [`GOVERNANCE.md`](./GOVERNANCE.md) and [`ROADMAP.md`](./ROADMAP.md) for project-wide governance and issue tracking:
1. **Open or Link an English Issue First:** Open or claim an issue via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/) before starting non-trivial feature, bugfix, governance, or documentation work. *(Never report suspected security vulnerabilities in public issues—follow [`SECURITY.md`](./SECURITY.md).)*
2. **RFCs for Design Decisions:** Major architectural additions, runner tiers, protocol/DSL changes, or policy shifts require updating or authoring an RFC in [`docs/`](./docs/) before or alongside implementation.
3. **Traceable Branches & PRs:** Reference the issue in your pull request description (`Closes #<id>` or `Refs #<id>`) using [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) and keep each PR scoped to that single topic.

## 3. Red -> Green -> Refactor Loop

1. **RED:** Write a failing unit or integration test describing the desired behavior first. Run `cargo test --workspace --locked` (or `sumex run` / MCP `submit_patch`) and confirm it fails for the right reason.
2. **GREEN:** Write the minimal production code required to make the test pass.
3. **REFACTOR:** Clean up while keeping all tests green.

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

Sumex runs a **Two-Plane Hybrid CI/CD Architecture**:
- **Sumex Speculative Plane ([`.sumex/pipeline.ts`](./.sumex/pipeline.ts)):** Executes every PR and scheduled/release gate via `sumex run`, `sumex watch`, MCP `submit_patch`, and the `sumex-server` GitHub App poller:
  - `fmt`: `cargo fmt --all -- --check`
  - `check`: `cargo check --workspace --message-format=json`
  - `clippy`: `cargo clippy --workspace --all-targets -- -D warnings`
  - `test-unit`: `cargo test --workspace --lib --bins`
  - `test-doc`: `cargo test --workspace --doc`
  - `test-e2e`: `cargo test --workspace --test '*'`
  - `verify-perf-cache-gate`: `cargo test --locked -p sumex-core --test perf_regression`
  - `test-mutation-diff`, `test-mutation-diff-1`, `test-mutation-diff-2` *(pre_pr)* & `test-mutation-diff-full{,-0..-2}` *(on_demand `/test`)*: `./deploy/scripts/run-mutants-diff.sh --allow-no-git` (auto-uses `cargo-nextest` + `lld`, `--coverage .sumex-coverage/lcov.info`, and `SUMEX_DIFF_FILE`, paired with `verify-mutants-diff`: `./deploy/scripts/test-mutants-diff.sh`)
  - `check-wasm-grammars`: `cargo test --locked -p sumex-core --features wasm-grammars --lib` (verifies the optional WASM grammar cache feature)
  - **Nightly `scheduled` mutation sweeps (`0 3 * * *` UTC, `cache_policy: "read_write"`):** `test-mutation-diff-crate` (`sumex-diff`), `test-mutation-dsl` (`sumex-dsl`), `test-mutation` / `test-mutation-policy-{1,2}` (`sumex-policy` shards `0/3..2/3`), `test-mutation-core-{0..5}` (`sumex-core` shards `0/6..5/6`, `--cargo-test-arg=--lib`), `test-mutation-runner-{env,sandbox,seed}`, `test-mutation-distill-{core,parsers}`, and `test-mutation-server-engine` (0 surviving mutants via `./deploy/scripts/run-mutants.sh`)
  - `test-coverage`: `./deploy/scripts/run-coverage.sh --lcov-out .sumex-coverage/lcov.info` (`cargo llvm-cov --workspace --summary-only --fail-under-lines 80`)
  - `sast-uirapia`: `uirapia scan .` (`0` findings `>= high`, zero hardcoded secrets/keys; refresh the offline advisory catalog via `uirapia advisories sync .` when online or building worker images)
  - `verify-site`: `./deploy/scripts/test-site-build.sh` (static site bundle, asset hashes, relative links, HTML/JS safety, and idempotent `gh-pages` dry-run)
  - `verify-agents`: `./deploy/scripts/test-sync-agents.sh` (validates `AGENTS.md` size budgets, `SKILL.md` / subagent `Apache-2.0` metadata, and zero drift across multi-agent adapters)
  - `verify-versions`: `./deploy/scripts/verify-versions.sh` (checks version parity across `Cargo.toml`, `sdks/typescript/package.json`, `deploy/helm/sumex/Chart.yaml`, `CHANGELOG.md`, `site/`, `run-mutants*.sh`, and `SKILL.md`)
  - `verify-install` / `verify-install-full` / `verify-cross-build`: `./deploy/scripts/test-install.sh --fast` (`pre_pr`), full `./deploy/scripts/test-install.sh` (`post_merge`), and `./deploy/scripts/test-cross-build.sh` (`cross-build.sh`)
  - `verify-scorecard-compare` / `verify-helm-sdk` / `verify-infra-policies` / `verify-docker-compose-static` / `lint-shell` / `lint-actions`: release-gate verification scripts (`run-scorecard.sh`, Helm/SDK, Conftest/Uirapia/Hadolint, Compose static checks, ShellCheck & actionlint)
  - `audit-rustsec` / `deny-rust`: `./deploy/scripts/audit-rustsec.sh` and `./deploy/scripts/check-cargo-deny.sh` ([`deny.toml`](./deny.toml))
  - `fuzz-smoke` / `fuzz-scheduled`: `./deploy/scripts/run-fuzz.sh --smoke` (`pre_pr`) and `--scheduled`
  - `ossf-scorecard-pr` *(workflow/deploy PRs)* & `ossf-scorecard` *(scheduled)*: `./deploy/scripts/run-scorecard.sh --local-only --offline` and `--compare-api`
- **Thin GitHub-Hosted OIDC / Release Workflows ([`.github/workflows/`](./.github/workflows/)):** Runs SHA-pinned OpenSSF Scorecard (`scorecard.yml`), CodeQL (`codeql.yml`), signed binary/SBOM/SLSA & `@sumex/sdk` npm releases (`release-binaries.yml`), container/Chart signing (`release-containers.yml`), and tag/dispatch macOS smoke tests (`macos-smoke.yml`) without duplicating Linux Rust PR suites.

## 7. AI Agent Harness (`AGENTS.md` & `.agents/`)

- **Single Source of Truth:** Edit `AGENTS.md`, `crates/AGENTS.md`, or `.agents/` and run `./deploy/scripts/sync-agents.sh` to regenerate `CLAUDE.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, and `.github/{agents,copilot-instructions.md}`. Never hand-edit generated adapter files.

## 8. Policy Guardrails (`sumex-policy`)

- **Secret Leak Hard Block:** Diffs containing credential patterns (AWS keys, GitHub PATs, PEM headers, API tokens) are blocked pre-execution (`BLOCKED_BY_POLICY`). Construct dummy test tokens dynamically (e.g. via `format!`) rather than embedding literals.
- **Test Integrity Delta:** Removing assertions (`assert*`, `expect`) or adding lint/test suppressions (`#[allow(...)]`, `#[ignore]`) escalates the PR to `HUMAN_REVIEW_REQUIRED`.
- **Opt-in TDD Gate (`--require-tests-on-src-change`):** Configurable via `sumex-server --require-tests-on-src-change` (`SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE`, disabled by default), flagging production code changes under `src/` without accompanying tests with `MISSING_TESTS_FOR_CODE_CHANGE`, complemented in CI by `>= 80%` line coverage and mutation testing.
- **Trust Separation:** Edits to `.sumex/pipeline.ts` by AI agents always require human review.
