# Security Assurance Case & Requirements

<!-- SPDX-License-Identifier: Apache-2.0 -->

This document defines Sumex's **Security Assurance Case**—a plain-language contract clarifying what operators, contributors, and AI Code Agents can and explicitly *cannot* expect from Sumex, mapping trust boundaries (`B1–B4`), and documenting how architectural isolation and policy controls mitigate common software weakness classes (**CWE**, Common Weakness Enumeration IDs). It complements the [Sumex Threat Model (STRIDE)](./threat-model.md), [Execution Tiers, Worker Pools & MicroVM Isolation](../explanation/isolation-and-execution-tiers.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](../explanation/policy-and-security.md), [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md), and [Pool B Offline Dependency Caches & Cargo Workspace Hydration](../how-to/kata-offline-cache.md).

## 1. Security Requirements & User Expectations

### What Users Can Expect
1. **Confinement Across Workspace & CAS Synchronization:** `VirtualWorkspace::materialize` and worker CAS transfers verify SHA-256 content hashes and strictly reject path traversal (`..`), root/prefix escapes, and unsafe symlinks.
2. **Hermetic Pipeline Evaluation:** `.sumex/pipeline.ts` files are transpiled via `oxc` and evaluated in an embedded `rquickjs` VM with zero host filesystem/network APIs and strict CPU/memory caps (`200 ms`, `16 MiB`).
3. **Secret Blocking & Log Redaction:** `PolicyEngine` blocks leaked secrets prior to step dispatch, and `SecretVault` masks registered secrets and installation tokens before storing logs or publishing GitHub Check Runs.
4. **Tiered Hardware Isolation Option:** Operators running `FirecrackerRunner` or Kubernetes `SandboxWarmPool` + Kata (`Pool B`) obtain VM kernel isolation and strict pod `NetworkPolicy` confinement for untrusted PRs and high-risk steps.
5. **Zero-Inbound GitHub Integration:** GitHub App polling (`GitHubPoller`) initiates outbound HTTPS polling (`ETag` / `If-None-Match`) without requiring inbound webhook endpoints exposed to the public internet.

### What Users Cannot Expect (Scope Limits)
- **Container vs. Hardware-VM Boundaries on Tier-0 / Pool A:** Local `overlay` isolation (which defaults on Linux to `--kernel-isolation best-effort` using cgroups v2, Landlock with RO `$CARGO_HOME`, `seccomp-bpf` with x32 ABI blocking, and namespaces) and warm **Pool A** persistent worker Pods (and **Tier 0** local spillover slots) trade fast shared-toolchain incremental builds (`CARGO_TARGET_DIR`, L1 CAS) for shared host/pod kernel namespaces; fully untrusted code requires host KVM `firecracker` microVMs or Kubernetes Kata **Pool B** single-use microVMs (`isolation: "ephemeral_vm"` / `"HIGH"` risk routing). See [Execution Tiers, Worker Pools & MicroVM Isolation](../explanation/isolation-and-execution-tiers.md).
- **Pool B Fail-Closed vs. Trusted Fallback When Unconfigured:** In `--runner cluster` or `hybrid` modes, if `--k8s-warm-pool` / `--k8s-api-url` (`kataPool.enabled=true` in Helm) is omitted, explicit `isolation: "ephemeral_vm"` steps and untrusted PRs (`require_ephemeral_vm`) **fail closed** (`RunnerError::Remote`). Only trusted `"HIGH"` risk diffs and `isolation: "auto"` + `stage: "release"` steps fall back to warm Pool A workers (or Tier 0 local). Deploy with `--k8s-warm-pool` + `--k8s-api-url` configured (or `--runner k8s-sandbox` to fail closed at startup if Pool B is unavailable).
- **Compromised Host Kernel or GitHub App Key Custody:** Sumex assumes the Control Plane host kernel, Kubernetes control plane, and operator-provisioned secret files (`~/.config/sumex/github-app.pem`, K8s Secrets) are protected by the host administrator.

## 2. Network & Privacy Model ("What Leaves the Host?")

By default, Sumex initiates **zero outbound internet traffic** on its own. External connections occur only when an operator explicitly enables an integration below (user-defined step commands inside `local`/`overlay` still share host networking unless `--sandbox-isolate-network` or Pool B `NetworkPolicy` is enabled):

| Mode / Feature | Destination | Data Sent |
| :--- | :--- | :--- |
| **Local CLI / TUI / MCP default** *(no GitHub/eval/OTLP/Cosign flags)* | None (loopback `:50051` / `:8080` only) | Nothing leaves the host from Sumex itself |
| **Outbound GitHub Poller** (`--github-repo`) | `--github-api-url` (`api.github.com`) & `--github-clone-url` | Conditional `If-None-Match` ETag polls, Git mirror fetches, redacted Check Run summaries/logs, PR comments, and collaborator/label API calls |
| **Optional LLM Evals** (`--eval-endpoint`) | Configured OpenAI-compatible `<endpoint>/chat/completions` (`https://` required for non-loopback with API key) | `rubric`, `step_summary_json` (`<= 16 KiB`), and truncated `unified_diff` (`<= 8000 B`; untracked `extra_files` are omitted) |
| **Optional OTLP Telemetry** (`--otlp-endpoint`) | `<endpoint>/v1/metrics` | Aggregated Prometheus/OTel counters & histograms only (no source code, diffs, or logs) |
| **Optional Cosign Signing** (`--provenance-signing`) | Sigstore Fulcio / Rekor v2 or `--provenance-tsa-url` | Artifact digest / SLSA statement metadata on authoritative `post_merge` / `release` runs only |
| **Optional `branch_hook: "neon"`** | Configured Neon `api_base_url` | Branch create/delete API calls using `SUMEX_NEON_API_KEY` |

## 3. Trust Boundaries & Data Flow

![Sumex Trust Boundaries B1–B4, PolicyEngine Guardrails, and Post-Run Provenance](../assets/diagram-policy-governance-provenance.svg)

| Boundary | Untrusted Crossing | Enforced Controls |
| :--- | :--- | :--- |
| **B1 — Control Plane Ingress (CLI / MCP / GitHub Poller)** | Patch diffs, file deltas, `.sumex/pipeline.ts`, bot/human PR authors | Secure-by-default `127.0.0.1` listeners (non-loopback binds fail closed without auth/mTLS), Bearer auth (`--auth-token`), optional gRPC TLS/mTLS, `PolicyEngine` secret & `GIT binary patch` blocking, unconditional `.sumex/` escalation (regardless of `actor.kind`), Blast Radius `>= 0.50` floor on sensitive prefixes, `Test Integrity Delta`, bounded `rquickjs` sandbox, and `VirtualWorkspace` / `cap-std` path canonicalization. |
| **B2 — GitHub Outbound API, Evals & Secrets** | Untrusted repository names, eval LLM responses, logs/diagnostics sent to Check Runs | Short-lived RS256 JWT + scoped installation tokens; `EvalClient` SSRF redirect/response caps; `SecretVault` cross-stream redaction on every Check Run and comment; zero inbound HTTP webhooks required. |
| **B3 — Control Plane to Pool A Warm Workers** | Workspace manifests, CAS blob requests, step output artifacts | gRPC TLS/mTLS (`--grpc-tls-*`), dedicated `--worker-auth-token` (falling back to `--auth-token`), optional `--allowed-worker-hosts` allowlist, and non-loopback `sumex-worker` fail-closed auth; SHA-256 verification on both `FetchBlobs` (`L1CasStore::put_verified`) and step output write-back; strict relative-path sanitization (`sanitize_rel_path`) + `cap-std` workspace confinement. |
| **B4 — Control Plane to Pool B Ephemeral Kata Sandboxes** | Untrusted execution code, build scripts, test payloads | With `--k8s-run-scoped-leases=true` (default), non-release `HIGH`-risk steps within a single `run_id` may share an ephemeral `SandboxClaim` / `emptyDir` destroyed when the run finishes, while `stage: "release"` and explicit `isolation: "ephemeral_vm"` always use 1 single-use VM per step; KVM/Cloud Hypervisor hardware VM (`kata-clh-runtime-rs` / `kata-clh`); fetch-only `--kata-worker-auth-token` (`FetchBlobs` only) and read-only `/cache/sccache` (`--compiler-cache-ro-token` / `--kata-worker-auth-token` fallback; writes return `403`); read-only `compileCacheSeed` / `offlineCache` mounts; `NetworkPolicy` allowing only Control Plane gRPC, optional read-only compiler-cache port, & `kube-dns`; `automountServiceAccountToken: false`; zero SSH/GitHub secrets mounted. |

## 4. Application of Secure Design Principles

| Principle | How Sumex Implements It |
| :--- | :--- |
| **Least Privilege** | Pool B Kata workers drop all Linux capabilities, forbid privilege escalation, run as `uid 10001`, disable service account token mounting, and hold no GitHub/SSH credentials. |
| **Defense in Depth** | Combines pre-execution AST/secret `PolicyEngine` checks, sanitized minimal step environments, content-addressed SHA-256 verification, rootless CoW or hardware VMs, and hash-chained `audit.jsonl`. |
| **Complete Mediation** | Every patch submission (CLI `run`, `watch`, MCP `submit_patch`, or GitHub PR poll) passes through `SumexEngine` policy evaluation, redaction, and audit logging. |
| **Fail-Safe Defaults** | All edits to `.sumex/` (regardless of `actor.kind`) and deleted test assertions escalate to human review; secret matches abort execution pre-dispatch (`BLOCKED_BY_POLICY`); `ephemeral_vm` and untrusted fork PRs fail closed without Pool B; listeners bind `127.0.0.1` by default and fail closed on non-loopback without auth. |
| **Economy of Mechanism** | Content-addressed workspace snapshots and `.sumex/pipeline.ts` SDK reuse a small Rust core (`sumex-core`, `sumex-policy`, `sumex-runner`) audited in CI with mutation testing (`cargo-mutants`). |

## 5. Mitigation of Common Weaknesses (`CWE` — Common Weakness Enumeration)

| Weakness Class (`CWE`) | Architectural & Code Mitigation | Verification Evidence |
| :--- | :--- | :--- |
| **Arbitrary Code Execution (`CWE-94`)** | `.sumex/pipeline.ts` executes in host-isolated `rquickjs` (`16 MiB` / `200 ms`); step `command`/`commands` pass argument arrays without shell wrapper interpolation on `local`/`overlay`/remote workers (`FirecrackerRunner` dispatches single-quote-escaped argv commands into guest `/bin/sh` over `AF_VSOCK` inside the KVM microVM); `step.env` / `env_allowlist` block secret and `LD_*`/`DYLD_*` dynamic-linker variables. | `sumex-dsl` unit/mutation/fuzz tests (7 `cargo-fuzz` targets in `fuzz/Cargo.toml`: `fuzz_dsl_eval`, `fuzz_policy_diff`, `fuzz_ast_hash`, `fuzz_distill`, `fuzz_gha_yaml`, `fuzz_patch_apply`, `fuzz_firecracker_frame`) and policy suites. |
| **Path Traversal (`CWE-22`, `CWE-59`)** | `VirtualWorkspace::materialize`, `sanitize_rel_path`, `sumex init`, `extract_snippet`, and `cap-std` runner confinement validate relative components and block `..`, prefixes, and symlink escapes. | `sumex-core`, `sumex-runner`, and `sumex-server` unit, `proptest_core`, fuzz (`fuzz_policy_diff`, `fuzz_patch_apply`, `fuzz_firecracker_frame`, `fuzz_ast_hash`, `fuzz_distill`, `fuzz_gha_yaml`), & integration tests. |
| **Exposure of Sensitive Information (`CWE-200`, `CWE-532`)** | Pre-execution regex/pattern blocking + `GIT binary patch` rejection + `SecretVault` log scrubbing; Pool B excludes all repository push keys and GitHub App credentials. | `sumex-policy` mutation gate (`cargo mutants`, 0 surviving mutants). |
| **Improper Privilege Management (`CWE-269`)** | Non-root `10001:10001` containers, `capabilities: drop ["ALL"]`, `allowPrivilegeEscalation: false`, and strict separation between Pool A/B scopes. | Pod security contexts in `deploy/` + `uirapia scan .` + OPA/Rego Conftest, Uirapia IaC, and Hadolint gates (`verify-infra-policies.sh`). |
| **Missing Integrity Verification (`CWE-345`)** | SHA-256 CAS verification (`put_verified`), tamper-evident hash chain in `audit.jsonl` (`/audit/verify`), and SLSA Provenance v1.0 metadata. | `/audit/verify` tests and `sumex-core` / `sumex-server` E2E tests. |
