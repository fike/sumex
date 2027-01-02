# Sumex Threat Model (STRIDE)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Sumex accepts **untrusted patch deltas, `.sumex/pipeline.ts` definitions, remote worker CAS blobs/outputs, GitHub PR/branch metadata, gRPC/MCP requests, and arbitrary build/test commands** executed across local overlays, Firecracker microVMs, and Kubernetes Kata sandboxes. Untrusted PR workspaces, agent patches, and step commands are treated as adversarial. See also [Security Assurance Case & Requirements](./assurance-case.md), [Guardrails, Trust Separation, SecretVault & SLSA Provenance](../explanation/policy-and-security.md), and [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md).

**STRIDE** is a standard threat-modeling framework grouping security risks into six categories (**S**poofing, **T**ampering, **R**epudiation, **I**nformation Disclosure, **D**enial of Service, and **E**levation of Privilege). The table below maps each attack vector against Sumex to the concrete architectural control enforced to neutralize it:

| STRIDE Category | Attack Vector Against Sumex | Required Mitigation / Invariant |
| :--- | :--- | :--- |
| **Spoofing** | AI agent masquerading as human to bypass `.sumex/` review, or rogue workers spoofing RPCs/blobs. | Unconditional `.sumex/` escalation regardless of `actor.kind`; loopback-only default binds (fail-closed auth/mTLS otherwise); gRPC TLS/mTLS, scoped Bearer tokens, RS256 GitHub App JWTs, and SHA-256 verification on every fetched CAS blob. |
| **Tampering** | Path traversal (`../../etc/ssh`, Windows prefixes, symlinks) or reward hacking (deleting tests/lints). | Capability-based confinement rejecting traversal and symlinks across workspaces and `sumex init`; binary patch blocking; `.sumex/` trust separation; *Test Integrity Delta*; hash-chained `audit.jsonl` verifiable via `/audit/verify`. |
| **Repudiation** | Silent policy bypasses, unrecorded merges, or untraced CI runs by agents. | Append-only SHA-256 hash-chained `audit.jsonl` for verdicts and actors; content-addressed SLSA Provenance v1.0 manifests; granular Check Runs (`Sumex CI / <step>`) with redacted logs. |
| **Information Disclosure** | Leaking tokens/keys through diffs, `step.env`, logs, Check Runs, or Pool B egress. | Pre-run secret hard-blocking (`PolicyEngine`); `SecretVault` output redaction; explicit step env baseline + denylist; HTTPS/SSRF guards on `evalStep`; `Managed` `NetworkPolicy` blocking Pool B internet egress. |
| **Denial of Service** | Loops/OOM in `.sumex/pipeline.ts`, fork bombs, unbounded CAS growth, or oversized payloads. | Sandboxed `oxc` + `rquickjs` (`16 MiB` heap, `200 ms`, no host I/O); per-step `timeout_ms` process-group kills; slot/vCPU/RAM/response caps; periodic CAS GC; parser fuzzing. |
| **Elevation of Privilege / Sandbox Escape** | Step container escape, shell injection, or host/Control Plane credential theft. | Linux `--kernel-isolation` (`best-effort` on `overlay`) and KVM Firecracker / Pool B Kata microVMs for untrusted, `HIGH`-risk, and `release` steps; non-root hardened pods; credential separation; direct `execve` argv execution (see guest `/bin/sh` note below). |

## Enforced Control Details by Category

- **Spoofing:**
  - Bot detection checks `[bot]`, `type=Bot`, and `--github-bot-actor` globs; MCP `submit_patch` always marks calls agent-authored.
  - Non-loopback listeners fail closed without auth/mTLS (`--grpc-tls-*`). HTTP routes (except `/healthz`) and all 3 gRPC services require `--auth-token`, separated `--worker-auth-token` / fetch-only `--kata-worker-auth-token`, and optional `--allowed-worker-hosts`.
  - GitHub calls authenticate with RS256 App JWTs; workers verify requested SHA-256 digests before caching fetched CAS blobs.
- **Tampering:**
  - Capability-based checks confine `VirtualWorkspace` materialization, `sumex init` root discovery, and relative `workdir`/`inputs`/`outputs` (rejecting empty paths, root/prefix components, `..`, and symlinks).
  - Binary Git patches are blocked by default; *Test Integrity Delta* flags net assertion removals and linter/test suppressions.
- **Information Disclosure:**
  - `SecretVault` scrubs `--secrets-file`, `SUMEX_SECRET_*`, and live GitHub tokens from logs, Check Runs, and distilled diagnostics (never injecting secrets into steps).
  - Step env sanitizes to minimal defaults plus `step.env_allowlist` and declarative `step.env` (blocking secret, `SUMEX_SECRET_*`, `LD_*`, and `DYLD_*` vars).
  - Pool B Kata `Managed` `NetworkPolicy` allows Control Plane gRPC, optional read-only `/cache/sccache`, and `kube-dns` only—blocking `kata-pool` on port `8080`, dual-stack IMDS (`169.254.0.0/16`, `fd00:ec2::254/128`), host paths, and SSH secrets. Authoritative release token steps isolate in a separate opt-in `--k8s-release-warm-pool` (TCP `443` egress only, IMDS still denied).
- **Denial of Service:**
  - `rquickjs` blocks host filesystem and network APIs; worker slots bound `max_slots`, `vCPU`/RAM, and `evalStep` response sizes.
  - Periodic GC uses `--gc-interval-secs`, `--gc-max-age-secs`, separate `--compiler-cache-max-bytes` / `--gc-max-bytes` LRU quotas, and debounced 95% watermark async wakeups; fuzz targets test diff, DSL, distiller, and CAS parsers.
- **Elevation of Privilege / Sandbox Escape:**
  - Linux `overlay` defaults to `--kernel-isolation best-effort` (cgroups v2, Landlock with RO `$CARGO_HOME`, `seccomp-bpf` with x32 ABI blocking, and namespaces).
  - Untrusted fork PRs, `isolation: "ephemeral_vm"`, `"HIGH"` risk, and `release` steps run in KVM Firecracker (`AF_VSOCK`) or Pool B Kata Cloud Hypervisor VMs (`ephemeral_vm` and untrusted PRs fail closed without Pool B).
  - Pool B pods run as non-root `uid 10001` with `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and `automountServiceAccountToken: false` (enforced by Conftest OPA/Rego, Uirapia IaC, and Hadolint), isolated from Control Plane GitHub App and Pool A deploy keys.
  - Steps execute directly as `execve` argument arrays on local, overlay, and remote workers *(caveat: `FirecrackerRunner` passes single-quote-escaped argv commands to guest `/bin/sh` over `AF_VSOCK`).*
