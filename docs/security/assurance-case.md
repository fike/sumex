# Security Assurance Case & Requirements

<!-- SPDX-License-Identifier: Apache-2.0 -->

This document defines Sumex's **Security Assurance Case**, clarifying what operators, contributors, and AI Code Agents can and cannot expect from Sumex, mapping trust boundaries, and documenting how architectural isolation and policy controls mitigate common weakness classes. It complements the [Sumex Threat Model (STRIDE)](./threat-model.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](../explanation/policy-and-security.md), [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md), and [Pool B Offline Dependency Caches & Cargo Workspace Hydration](../how-to/kata-offline-cache.md).

## 1. Security Requirements & User Expectations

### What Users Can Expect
1. **Confinement Across Workspace & CAS Synchronization:** `VirtualWorkspace::materialize` and worker CAS transfers verify SHA-256 content hashes and strictly reject path traversal (`..`), root/prefix escapes, and unsafe symlinks.
2. **Hermetic Pipeline Evaluation:** `.sumex/pipeline.ts` files are transpiled via `oxc` and evaluated in an embedded `rquickjs` VM with zero host filesystem/network APIs and strict CPU/memory caps (`200 ms`, `16 MiB`).
3. **Secret Blocking & Log Redaction:** `PolicyEngine` blocks leaked secrets prior to step dispatch, and `SecretVault` masks registered secrets and installation tokens before storing logs or publishing GitHub Check Runs.
4. **Tiered Hardware Isolation Option:** Operators running `FirecrackerRunner` or Kubernetes `SandboxWarmPool` + Kata (`Pool B`) obtain VM kernel isolation and strict pod `NetworkPolicy` confinement for untrusted PRs and high-risk steps.
5. **Zero-Inbound GitHub Integration:** GitHub App polling (`GitHubPoller`) initiates outbound HTTPS polling (`ETag` / `If-None-Match`) without requiring inbound webhook endpoints exposed to the public internet.

### What Users Cannot Expect (Scope Limits)
- **Container vs. Hardware-VM Boundaries on Tier-0 / Pool A:** Local `overlay` isolation and warm Pool A workers trade fast shared-toolchain incremental builds (`CARGO_TARGET_DIR`, L1 CAS) for shared host/pod kernel namespaces; fully untrusted code requires host KVM `firecracker` microVMs or Kubernetes Kata `Pool B` (`isolation: "ephemeral_vm"` / `"HIGH"` risk routing).
- **Pool B Silent Fallback to Pool A When Unconfigured:** In `--runner cluster` or `hybrid` modes, if `--k8s-warm-pool` / `--k8s-api-url` (`kataPool.enabled=true` in Helm) is omitted, `"HIGH"` risk diffs, `release` stages, and `isolation: "ephemeral_vm"` steps **silently fall back** to warm Pool A workers rather than failing closed. Deploy with `--k8s-warm-pool` + `--k8s-api-url` configured (or `--runner k8s-sandbox` to fail closed if Pool B is unavailable).
- **Compromised Host Kernel or GitHub App Key Custody:** Sumex assumes the Control Plane host kernel, Kubernetes control plane, and operator-provisioned secret files (`~/.config/sumex/github-app.pem`, K8s Secrets) are protected by the host administrator.

## 2. Trust Boundaries & Data Flow

```text
+--------------------------------------------------+
| Untrusted Inputs (PR Diffs, MCP Patches, DSL)    |
+--------------------------------------------------+
        |  B1: PolicyEngine + VirtualWorkspace + rquickjs (16MiB/200ms)
        v
+--------------------------------------------------+
| Sumex Control Plane (CAS + DAG + Audit Chain)    |
+--------------------------------------------------+
   |                            |                       |
   | B2: Outbound HTTPS/JWT     | B3: gRPC TLS/mTLS + CAS| B4: K8s SandboxClaim + mTLS
   v                            v                       v
+---------------+    +--------------------+    +-----------------------------+
| GitHub API &  |    | Pool A Warm Worker |    | Pool B Ephemeral Kata VM    |
| Check Runs    |    | (Shared L1 Cache)  |    | (Non-root + NetworkPolicy)  |
+---------------+    +--------------------+    +-----------------------------+
```

| Boundary | Untrusted Crossing | Enforced Controls |
| :--- | :--- | :--- |
| **B1 — Control Plane Ingress (CLI / MCP / GitHub Poller)** | Patch diffs, file deltas, `.sumex/pipeline.ts`, bot/human PR authors | Bearer auth (`--auth-token`), optional gRPC TLS/mTLS, `PolicyEngine` secret & `GIT binary patch` blocking, agent `.sumex/` trust separation, `Test Integrity Delta`, bounded `rquickjs` sandbox, and `VirtualWorkspace` / `cap-std` path canonicalization. |
| **B2 — GitHub Outbound API, Evals & Secrets** | Untrusted repository names, eval LLM responses, logs/diagnostics sent to Check Runs | Short-lived RS256 JWT + scoped installation tokens; `EvalClient` SSRF redirect/response caps; `SecretVault` cross-stream redaction on every Check Run and comment; zero inbound HTTP webhooks required. |
| **B3 — Control Plane to Pool A Warm Workers** | Workspace manifests, CAS blob requests, step output artifacts | gRPC TLS/mTLS (`--grpc-tls-*`) + Bearer `--auth-token` on all worker RPCs; SHA-256 verification on both `FetchBlobs` (`L1CasStore::put_verified`) and step output write-back; strict relative-path sanitization (`sanitize_rel_path`) + `cap-std` workspace confinement. |
| **B4 — Control Plane to Pool B Ephemeral Kata Sandboxes** | Untrusted execution code, build scripts, test payloads | Single-use `SandboxClaim` destroyed immediately after step completion; KVM/Cloud Hypervisor hardware VM (`kata-clh-runtime-rs` / `kata-clh`); `NetworkPolicy` allowing only Control Plane gRPC & `kube-dns`; `automountServiceAccountToken: false`; zero SSH/GitHub secrets mounted. |

## 3. Application of Secure Design Principles

| Principle | How Sumex Implements It |
| :--- | :--- |
| **Least Privilege** | Pool B Kata workers drop all Linux capabilities, forbid privilege escalation, run as `uid 10001`, disable service account token mounting, and hold no GitHub/SSH credentials. |
| **Defense in Depth** | Combines pre-execution AST/secret `PolicyEngine` checks, sanitized minimal step environments, content-addressed SHA-256 verification, rootless CoW or hardware VMs, and hash-chained `audit.jsonl`. |
| **Complete Mediation** | Every patch submission (CLI `run`, `watch`, MCP `submit_patch`, or GitHub PR poll) passes through `SumexEngine` policy evaluation, redaction, and audit logging. |
| **Fail-Safe Defaults** | Suspected agent edits to `.sumex/` or deleted test assertions default to blocking/human review; secret matches abort execution pre-dispatch (`BLOCKED_BY_POLICY`). |
| **Economy of Mechanism** | Content-addressed workspace snapshots and `.sumex/pipeline.ts` SDK reuse a small Rust core (`sumex-core`, `sumex-policy`, `sumex-runner`) audited in CI with mutation testing (`cargo-mutants`). |

## 4. Mitigation of Common Weaknesses (`CWE`)

| Weakness Class (`CWE`) | Architectural & Code Mitigation | Verification Evidence |
| :--- | :--- | :--- |
| **Arbitrary Code Execution (`CWE-94`)** | `.sumex/pipeline.ts` executes in host-isolated `rquickjs` (`16 MiB` / `200 ms`); step `command`/`commands` pass argument arrays without shell wrapper interpolation; `step.env` / `env_allowlist` block secret and `LD_*`/`DYLD_*` dynamic-linker variables. | `sumex-dsl` unit/fuzz tests (`fuzz_dsl`) and mutation/policy suites. |
| **Path Traversal (`CWE-22`, `CWE-59`)** | `VirtualWorkspace::materialize`, `sanitize_rel_path`, `sumex init`, `extract_snippet`, and `cap-std` runner confinement validate relative components and block `..`, prefixes, and symlink escapes. | `sumex-core`, `sumex-runner`, and `sumex-server` unit, fuzz (`fuzz_patch_apply`), & integration tests. |
| **Exposure of Sensitive Information (`CWE-200`, `CWE-532`)** | Pre-execution regex/pattern blocking + `GIT binary patch` rejection + `SecretVault` log scrubbing; Pool B excludes all repository push keys and GitHub App credentials. | `sumex-policy` mutation gate (`cargo mutants`, 0 surviving mutants). |
| **Improper Privilege Management (`CWE-269`)** | Non-root `10001:10001` containers, `capabilities: drop ["ALL"]`, `allowPrivilegeEscalation: false`, and strict separation between Pool A/B scopes. | Pod security contexts in `deploy/` + `uirapia scan .` + OPA/Rego Conftest, Hadolint, and Trivy IaC gates (`verify-infra-policies.sh`). |
| **Missing Integrity Verification (`CWE-345`)** | SHA-256 CAS verification (`put_verified`), tamper-evident hash chain in `audit.jsonl` (`/audit/verify`), and SLSA Provenance v1.0 metadata. | `/audit/verify` tests and `sumex-core` / `sumex-server` E2E tests. |
