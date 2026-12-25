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
   - Execute steps via explicit `Command` argument vectors (`command` or `commands`, never `sh -c`), clear inherited environment variables, allow only minimal runner defaults + `ToolchainCacheLayout` + `env_allowlist` + non-denied static `step.env` (blocking `SUMEX_SECRET_*`, secrets, and `LD_*`/`DYLD_*` dynamic-linker vars), enforce `cap-std` workspace confinement, Linux `--kernel-isolation` (`best-effort` default on `overlay`: cgroups v2, Landlock with RO `$CARGO_HOME` + ephemeral `advisory-dbs` staging, `seccomp-bpf` with x32 ABI block, namespaces), and step `timeout_ms`. Note: `SecretVault` stays strictly redaction-only on the Control Plane and never injects secrets into step environments.
4. **`sumex-policy` (`PolicyEngine`, `SecretVault`, `AuditLog`, `SlsaStatement`):**
   - Preserve Stage 1 hard-blocks (`PolicyDecision::Block` on leaked credentials), unconditional `.sumex/` trust separation (`PIPELINE_MODIFIED_BY_AGENT` / `PIPELINE_MODIFIED` -> `HumanReviewRequired` regardless of `actor.kind`), sensitive-prefix Blast Radius `>= 0.50` floor, and *Test Integrity Delta* detection.
   - Redact every vaulted secret and Git token from logs, diagnostics, and GitHub comments/check-runs before persistence or transmission.

## 2. Verification & Mutation Killing

1. Write failing boundary and adversarial tests first (**Red -> Green -> Refactor**), constructing synthetic credential fixtures dynamically (`format!("ghp_{}", "x".repeat(36))`).
2. Run unit and integration tests:
   `cargo test --workspace`
3. Run mutation testing and inspect any surviving mutant until `0` survive:
   `cargo mutants -p sumex-policy --no-shuffle -j 4 --timeout 30`
   `./deploy/scripts/run-mutants.sh -p sumex-core --no-shuffle --shard 0/6 -j 4 --timeout 30 --cargo-test-arg=--lib` *(run shards `0/6`..`5/6`)*
4. Run `uirapia scan .` to confirm `0` SAST/secret findings.
