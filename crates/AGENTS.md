# crates/AGENTS.md — Rust Systems & Security Guidelines for Sumex Crates

These rules apply whenever reading, adding, or modifying code under `crates/` or `proto/`.

## 1. TDD, Mutation Resistance & Coverage

- **Red -> Green -> Refactor:** Write a failing unit test (`#[cfg(test)]`) or binary integration test (`crates/*/tests/*.rs`) before changing production behavior.
- **Zero Surviving Mutants:** Changes in `crates/sumex-core` and `crates/sumex-policy` must kill every viable mutant under `cargo mutants`. Assert exact boundary conditions (`<` vs. `<=`), return values, state transitions, and error variants rather than relying on `is_ok()` alone.
- **Coverage Floor (`>= 80%`):** Keep workspace line coverage above `80%` (`cargo llvm-cov --workspace --summary-only --fail-under-lines 80`).
- **Dynamic Secret Fixtures:** When testing `SecretVault` or `PolicyEngine` secret detection, build synthetic tokens at runtime (`format!("AKIA{}", "0".repeat(16))`) instead of string literals so pre-PR policy checks and SAST scanners remain clean.

## 2. Sandbox, Isolation & Subprocess Safety

- **Explicit `Command` Vectors Only:** Never pass user- or pipeline-supplied strings through `sh -c`. Always invoke executables directly via `tokio::process::Command` or `std::process::Command` with explicit `.args(...)` (`command` or `commands`), scrubbed environments (`env_clear()`, non-denied static `step.env` blocking secret/`LD_*`/`DYLD_*` vars, and `env_allowlist`), and bounded timeouts.
- **Hermetic `sumex-dsl`:** `oxc` transpilation and `rquickjs` evaluation must remain 100% deterministic and side-effect-free (no ambient clock, RNG, env vars, I/O, or dynamic `import()` outside `@sumex/sdk`). Keep `@sumex/sdk` (`sdks/typescript/`) and `sumex-dsl` runtime bindings strictly aligned.
- **Workspace Path Validation:** Any path originating from a `unified_diff` (including rejecting `GIT binary patch`), tar stream, CAS entry, or `StepSpec` (`workdir`, `inputs`, `outputs`) must be normalized and confined via `cap-std` inside the ephemeral `VirtualWorkspace` / sandbox root.
- **Secret Redaction Guarantee:** Route step `stdout`/`stderr`, distilled diagnostics, and Git mirror error messages through `SecretVault::redact` and URL token scrubbers before persisting to SQLite, CAS, SSE streams, MCP responses, or GitHub Check Runs.

## 3. Mechanical Sympathy & Protocol Compatibility

- **Single-Pass Workspace Indexing:** Compute file SHA-256 digests and `tree-sitter` AST hashes once per run in `WorkspaceFileIndex` and share across DAG steps—never re-walk or re-parse the workspace per step.
- **Atomic Persistence:** Write state files (`github_poller_state.json`, CAS blobs, hash-chained `audit.jsonl`) atomically (temp file + rename or append-verified hash link) so crashes never corrupt server state.
- **Protobuf & API Compatibility:** Keep `proto/sumex/v1/{control_plane,worker_plane}.proto` field numbers backward-compatible; update `sumex-server`, `sumex-cli`, and `docs/reference/cli-server-api.md` in lockstep when adding RPCs, CLI flags, or MCP tool fields.
- **Lint, License & Supply Chain:** Keep all 7 workspace Clippy deny lints clean (`unwrap_used`, `expect_used`, `indexing_slicing`, `string_slice`, `undocumented_unsafe_blocks`, `dbg_macro`, `todo`; `clippy.toml` relaxes only `unwrap`, `expect`, and `indexing_slicing` in tests — not `string_slice`). Keep `#![forbid(unsafe_code)]` intact on 7/8 crates (`sumex-runner` is the sole exception for Linux sandbox syscalls), use permissive `Apache-2.0`-compatible dependencies (`deny.toml`) and `rustls-tls`, and run `./deploy/scripts/audit-rustsec.sh && ./deploy/scripts/check-cargo-deny.sh` whenever `Cargo.toml` or `*Cargo.lock` changes.
