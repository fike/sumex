# Project Governance (`GOVERNANCE.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Sumex** is an open-source, agent-native speculative CI/CD engine governed in alignment with **The Apache Way** and **OpenSSF Best Practices**. Even while primarily driven by a solo lead maintainer, the project enforces clear architecture, licensing, verification, security, and issue-tracking standards so every human contributor and AI Code Agent can collaborate predictably.

## 1. Mission & Non-Negotiable Principles

1. **Apache-2.0 Forever:** All workspace crates, protocol definitions, SDKs, deployment manifests, agent skills, and documentation are licensed under the [Apache License, Version 2.0](./LICENSE) with zero proprietary or source-available feature gating.
2. **Defense-in-Depth Execution:** Untrusted workloads must be isolated via `OverlayIsolatedRunner`, KVM `FirecrackerRunner`, or ephemeral Kata Cloud Hypervisor pods (`Pool B`), backed by SHA-256 content-addressed storage and pre-execution `PolicyEngine` guardrails.
3. **Sub-Second Speculative Loops:** Changes to the DAG planner, AST early cutoff, CAS sync, and distillers must preserve deterministic caching and fast developer/agent feedback loops.
4. **Zero-Inbound GitHub Control Plane:** GitHub integration uses strictly outbound ETag polling and GitHub App RS256 JWT authentication by default, requiring zero public webhook endpoints.

## 2. Governance Model & Roles

Sumex currently operates under a **Lead Maintainer (BDFL) model with open RFC stewardship** designed to scale naturally as external contributors join:

- **Users & Reporters:** Anyone opening bug reports, benchmark reproductions, or RFC proposals in English via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/).
- **Contributors:** Anyone submitting a DCO-signed Pull Request linked to an English GitHub Issue that passes all quality and security gates.
- **Committers & Module Stewards** *(merit-based)*: Regular contributors with a sustained record of high-quality patches, security hygiene, and thorough reviews, nominated by existing maintainers via a public GitHub Issue or RFC.
- **Lead Maintainer (`@fike`):** Holds final tie-breaking decision authority on releases, security advisories, and roadmap prioritization when consensus cannot be reached (enforced via [`.github/CODEOWNERS`](./.github/CODEOWNERS)).

### Current Role Roster & Responsibilities

| Role | Assignee | Responsibilities |
| :--- | :--- | :--- |
| **Lead Maintainer, Security Officer & Release Manager** | Fernando Ike (`@fike`) | Final RFC/architecture approval, GitHub Security Advisory & CVE triage, release tagging, crate/SDK publishing, and supply-chain policy (`deny.toml`) oversight. |
| **Committers & Module Stewards** | *Open (merit-based)* | Pull request review, issue triage, runner/policy/distiller maintenance, and crate stewardship after sustained quality contributions. |
| **Contributors** | Community & AI-assisted authors | Submitting DCO-signed, issue-linked PRs that include automated tests and pass `.sumex/pipeline.ts` quality and security gates. |
| **Users & Reporters** | Community | Filing bug reports, RFC proposals, and private vulnerability disclosures per [`SECURITY.md`](./SECURITY.md). |

### Bus-Factor & Access Continuity Plan (`< 7-Day Continuity Guarantee`)

To guarantee that issue triage, PR merges, and new releases can resume within **7 days** even if a primary maintainer becomes unavailable:
- **Escrowed Administrative Continuity:** GitHub repository administrative recovery credentials (`2FA` hardware key backup) and crate/package maintainer succession instructions are maintained in offline encrypted escrow for designated successor access within 7 days.
- **Public Supply-Chain & Keyless OIDC Attestation:** Supply-chain hygiene, OpenSSF Scorecard telemetry, and CodeQL static analysis run via thin SHA-pinned GitHub OIDC workflows ([`.github/workflows/`](./.github/workflows/)), avoiding long-lived static signing secrets tied to a single workstation.
- **Complete Public Technical Documentation:** Architectural designs live in [`docs/RFC-001.md`](./docs/RFC-001.md), [`docs/RFC-002-DISTRIBUTED-K8S.md`](./docs/RFC-002-DISTRIBUTED-K8S.md), and [`docs/RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md`](./docs/RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md); full verification runs deterministically via [`.sumex/pipeline.ts`](./.sumex/pipeline.ts) and [`deploy/scripts/`](./deploy/scripts/); and dependencies are governed under [Apache-2.0](./LICENSE) + [`deny.toml`](./deny.toml).

## 3. Issue-First Engineering & RFC Workflow

1. **English Public Issues First:** All enhancements, bug fixes, and documentation changes start with an English GitHub Issue using [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/) before starting non-trivial work (except suspected security vulnerabilities, which **must** stay private per [`SECURITY.md`](./SECURITY.md)).
2. **RFCs for Design Decisions:** New workspace crates, runner backends, protocol/DSL breaking changes, or security policy shifts require updating or authoring an RFC under [`docs/`](./docs/) before or alongside implementation.
3. **Explicit Issue Linking:** Commits and Pull Requests must link their tracking issue (`Closes #<id>` or `Refs #<id>`) via [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md). External contributors simply choose the matching issue template; maintainers apply `area:*` / `kind:*` triage labels.

## 4. Contribution Integrity & AI Code Agent Accountability

- **Developer Certificate of Origin (DCO):** Every commit must be signed off (`git commit -s`), certifying compliance with Apache-2.0 terms and the [Developer Certificate of Origin v1.1](https://developercertificate.org/).
- **Human Review & Agentic Attribution:** Contributions authored with AI Code Agents (Antigravity, Claude Code, Cursor, GitHub Copilot, OpenAI Codex, OpenCode, etc.) are held to the exact same verification standard; the submitting developer accepts full responsibility for correctness, security, and licensing (`cargo deny check` via [`deny.toml`](./deny.toml)).
- **Mandatory Quality Gates:** PRs must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, line coverage `>= 80%`, mutation gates (`cargo mutants` on `sumex-policy` & `sumex-core`), `cargo-audit` / `deny.toml`, `./deploy/scripts/test-site-build.sh`, `./deploy/scripts/test-sync-agents.sh`, and `uirapia scan .`.

## 5. Release Management & Security Disclosure

- **Versioning & Changelog:** Releases adhere to [Semantic Versioning 2.0.0](https://semver.org/) and track all user-visible changes in [`CHANGELOG.md`](./CHANGELOG.md) and [`ROADMAP.md`](./ROADMAP.md).
- **Security Policy:** Vulnerability reports and Coordinated Vulnerability Disclosure (CVD) workflows and SLAs are governed by [`SECURITY.md`](./SECURITY.md), [`docs/security/assurance-case.md`](./docs/security/assurance-case.md), and [`docs/security/threat-model.md`](./docs/security/threat-model.md).
