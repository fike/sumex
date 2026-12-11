# Project Governance (`GOVERNANCE.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Sumex** is an open-source, agent-native speculative CI/CD engine governed in alignment with **The Apache Way** and **OpenSSF Best Practices**. Even while led by an initial core maintainer, the project enforces clear architecture, licensing, verification, and security standards so human contributors and AI Code Agents can collaborate predictably.

## 1. Mission & Non-Negotiable Principles

1. **Apache-2.0 Open Source:** All workspace crates, protocol definitions, SDKs, deployment manifests, and documentation are licensed under the [Apache License, Version 2.0](./LICENSE) with no proprietary gating.
2. **Defense-in-Depth Execution:** Untrusted workloads must be isolated via `OverlayIsolatedRunner`, KVM `FirecrackerRunner`, or ephemeral Kata Cloud Hypervisor pods (`Pool B`), backed by SHA-256 content-addressed storage and pre-execution `PolicyEngine` guardrails.
3. **Sub-Second Speculative Loops:** Changes to the DAG planner, AST early cutoff, CAS sync, and distillers must preserve deterministic caching and fast developer/agent feedback loops.
4. **Zero-Inbound GitHub Control Plane:** GitHub integration uses strictly outbound ETag polling and GitHub App RS256 JWT authentication by default, requiring zero public webhook endpoints.

## 2. Governance Model & Roles

Sumex currently operates under a **Lead Maintainer model with open RFC stewardship** designed to scale as external contributors join:

- **Users & Reporters:** Anyone opening bug reports, benchmark reproductions, or RFC proposals in English via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/).
- **Contributors:** Anyone submitting a DCO-signed Pull Request passing all quality and security gates.
- **Committers & Module Stewards** *(merit-based)*: Regular contributors with a sustained track record of sound architecture, security hygiene, and thorough reviews, nominated by existing maintainers via a public GitHub issue or RFC.
- **Lead Maintainer (`@fike`):** Holds final tie-breaking decision authority on releases, security advisories, and roadmap prioritization when consensus cannot be reached.

### Bus-Factor & Continuity Safeguards
- Non-trivial architectural designs are documented in [`docs/RFC-001.md`](./docs/RFC-001.md) and [`docs/RFC-002-DISTRIBUTED-K8S.md`](./docs/RFC-002-DISTRIBUTED-K8S.md).
- Workspace verification (`fmt`, `clippy -D warnings`, `test --locked`, `llvm-cov`, `uirapia scan`) runs deterministically via `.sumex/pipeline.ts` and backup workflows.
- Dependencies are audited via [`deny.toml`](./deny.toml) and `cargo-audit`, and operational infrastructure manifests live separately from the open-source codebase.

## 3. Contribution Integrity & AI Code Agent Accountability

- **Developer Certificate of Origin (DCO):** Commits should be signed off (`git commit -s`), certifying compliance with Apache-2.0 terms.
- **Human Review & Agentic Attribution:** Contributions authored with AI Code Agents are held to the exact same verification standard; submitting contributors assume full responsibility for correctness, security, and licensing.
- **Mandatory Quality Gates:** PRs must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, line coverage `>= 80%`, `cargo-audit` / `deny.toml`, and `uirapia scan .`.

## 4. Release Management & Security Disclosure

- **Versioning & Changelog:** Releases follow [Semantic Versioning 2.0.0](https://semver.org/) and track changes in [`CHANGELOG.md`](./CHANGELOG.md).
- **Security Policy:** Vulnerability reports and Coordinated Vulnerability Disclosure (CVD) targets are governed by [`SECURITY.md`](./SECURITY.md).
