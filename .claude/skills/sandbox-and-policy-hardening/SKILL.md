---
name: sandbox-and-policy-hardening
description: "Guides security-critical changes in sumex-dsl (oxc/rquickjs), sumex-policy (PolicyEngine, SecretVault, AuditLog, SLSA), sumex-runner (OverlayFS/Firecracker), and sumex-core (CAS/AST/VirtualWorkspace) with 0 surviving mutants."
license: Apache-2.0
---

# Harden Sumex Sandbox, Policy & Isolation Crates

Use this procedure when touching `crates/sumex-dsl`, `crates/sumex-policy`, `crates/sumex-runner`, or `crates/sumex-core`.

## 1. Threat Boundaries to Preserve

1. **`sumex-dsl` (`oxc` + `rquickjs`):**
   - Pipeline TypeScript is untrusted repository code. Enforce `16 MiB` memory limit, `512 KiB` stack cap, `200 ms` execution interrupt handler, deterministic stubs (`Math.random() -> 0`, `Date.now() -> 0`), and zero host I/O or dynamic module loading outside `@sumex/sdk`.
2. **`sumex-core` (`VirtualWorkspace` & `CasStore`):**
   - Reject path traversal (`..`), absolute paths, and symlink escapes in `unified_diff` hunks, extra files, tar extraction, and `StepSpec` `workdir`/`inputs`/`outputs`.
   - Maintain single-pass `WorkspaceFileIndex` scanning so SHA-256 and `tree-sitter` AST digests are computed at most once per file per run.
3. **`sumex-runner` (`local`, `overlay`, `firecracker`):**
   - Execute steps via explicit `Command` argument vectors (never `sh -c`), clear inherited environment variables, inject only `env_allowlist` + vaulted secrets, and enforce step `timeout_ms`.
4. **`sumex-policy` (`PolicyEngine`, `SecretVault`, `AuditLog`, `SlsaStatement`):**
   - Preserve Stage 1 hard-blocks (`PolicyDecision::Block` on leaked credentials), `.sumex/` trust separation (`PIPELINE_MODIFIED_BY_AGENT` -> `HumanReviewRequired`), and *Test Integrity Delta* detection.
   - Redact every vaulted secret and Git token from logs, diagnostics, and GitHub comments/check-runs before persistence or transmission.

## 2. Verification & Mutation Killing

1. Write failing boundary and adversarial tests first (**Red -> Green -> Refactor**), constructing synthetic credential fixtures dynamically (`format!("ghp_{}", "x".repeat(36))`).
2. Run unit and integration tests:
   `cargo test --workspace`
3. Run mutation testing and inspect any surviving mutant until `0` survive:
   `cargo mutants -p sumex-policy --no-shuffle -j 8 --timeout 30`
   `cargo mutants -p sumex-core --no-shuffle -j 8 --timeout 30`
4. Run `uirapia scan .` to confirm `0` SAST/secret findings.
