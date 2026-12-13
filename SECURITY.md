# Security Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex executes untrusted build/test workloads, evaluates TypeScript pipelines, synchronizes content-addressed workspaces, and integrates with GitHub and Kubernetes clusters. Security vulnerabilities in Sumex itself are treated as **P0 blockers**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/fike/sumex/security/advisories/new)** on this repository, or consult our machine-readable [RFC 9116 `security.txt`](https://fike.github.io/sumex/.well-known/security.txt), including:
1. Affected crate, server endpoint, CLI command, runner backend, or Kubernetes/GitHub component.
2. Minimal reproduction steps or payload (e.g., crafted patch diff, workspace archive/delta, `.sumex/pipeline.ts`, gRPC/MCP request, or worker RPC).
3. Impact assessment (e.g., sandbox escape, path traversal, arbitrary command execution, secret leakage, denial of service, or privilege escalation).

### Response Targets (OpenSSF Gold Aligned)
- **Acknowledgement:** within **48 hours**.
- **Triage & Severity Confirmation:** within **5 business days**.
- **Fix & Coordinated Advisory / CVE Publication:** target **14–30 days** depending on complexity.

### Vulnerability Response & Patch Workflow
1. **Intake & Private Acknowledgement (`<= 48 hours`):** Reports submitted via [GitHub Private Vulnerability Reporting](https://github.com/fike/sumex/security/advisories/new) remain confidential within a private GitHub Security Advisory workspace.
2. **Triage & Impact Assessment (`<= 5 business days`):** Maintainers reproduce the issue, determine affected crates/runners/manifests, classify severity (`CWE` / `CVSS`), and confirm scope boundaries.
3. **Private Remediation & Regression Testing:** Fixes and regression tests (unit, integration, and policy mutation tests where applicable) are developed in the private advisory fork without disclosing exploit details prematurely.
4. **Coordinated Release, CVE Publication & Provenance:** Upon release, Sumex publishes patched artifacts and `SHA256SUMS` with SLSA Provenance, requests/publishes the GitHub Security Advisory / `CVE`, and documents fixes explicitly in [`CHANGELOG.md`](./CHANGELOG.md) and GitHub Release Notes.

### Reporter Credit & Recognition Policy
Sumex publicly credits all security researchers by name or handle in the published GitHub Security Advisory, [`CHANGELOG.md`](./CHANGELOG.md), and GitHub Release Notes for every resolved vulnerability report, unless anonymity is requested.

## In-Scope Security Boundaries & Assurance Case

See [`docs/security/assurance-case.md`](./docs/security/assurance-case.md) and [`docs/security/threat-model.md`](./docs/security/threat-model.md) for Sumex's complete Security Assurance Case and STRIDE threat model. Key enforced boundaries:
- **Workspace Path Safety:** `VirtualWorkspace::materialize` and remote worker `sanitize_rel_path` strictly reject empty paths, root/prefix components, `..` traversal components, and escaping paths.
- **CAS Integrity:** Remote worker L1 blob fetches (`L1CasStore::put_verified`) verify SHA-256 digests before writing objects or materializing step workspaces.
- **Deterministic Pipeline Sandbox:** `.sumex/pipeline.ts` is transpiled via `oxc` and evaluated inside an embedded `rquickjs` runtime bounded by strict memory (`16 MiB`) and wall-clock execution limits (`200 ms`) with zero host filesystem or network APIs.
- **Secret Redaction & Pre-Execution Blocking:** `PolicyEngine` blocks leaked secret patterns pre-execution, and `SecretVault` redacts registered secrets and GitHub access tokens from all logs, Check Runs, PR comments, and error messages.
- **Execution Isolation:** Supports rootless CoW (`OverlayIsolatedRunner`), dedicated KVM microVMs (`FirecrackerRunner` over `AF_VSOCK`), and single-use ephemeral Kata Cloud Hypervisor microVMs (`SandboxWarmPool`) with automatic process-group cleanup.
- **Provenance & Audit Integrity:** Emits SLSA Provenance v1.0 statements and maintains a hash-chained `audit.jsonl` verifiable via `/audit/verify`.
