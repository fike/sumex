<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Summarize the change concisely.
- Link any RFC (`docs/RFC-*.md`) or `.sumex/pipeline.ts` change explanation if applicable.

## Verification & Governance Checklist

- [ ] Linked to an open English GitHub Issue (`Closes #<id>` or `Refs #<id>`) per `GOVERNANCE.md`
- [ ] Commits follow Conventional Commits and are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Every modified/added source, script, workflow, and skill file carries `Apache-2.0` SPDX metadata (`deny.toml` clean)
- [ ] Each commit is an atomic logical change that builds and passes tests independently
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass locally
- [ ] `cargo test --workspace --locked` and line coverage (`>= 80%`) pass locally
- [ ] Documentation (`README.md`, `docs/`, `CHANGELOG.md`) and agent harness (`./deploy/scripts/verify-docs-parity.sh` / `./deploy/scripts/test-sync-agents.sh` / `./deploy/scripts/test-site-build.sh`) updated where applicable

### Security & STRIDE Invariants

- [ ] **Trust boundaries & `.sumex/` separation (`Spoofing` / `Tampering`):** Untrusted diffs, `.sumex/pipeline.ts`, worker CAS blobs, and GitHub payloads are validated at trust boundaries (`rquickjs` `16 MiB` / `200 ms` caps preserved); any `.sumex/pipeline.ts` edits (`HUMAN_REVIEW_REQUIRED`) are explicitly justified in the Summary
- [ ] **Hostile path containment & zero `sh -c` (`Tampering` / `Elevation of Privilege`):** `workdir`, `inputs`, `outputs`, and remote manifests enforce relative workspace containment (rejecting `..`, prefixes, and symlink escapes); step commands and helpers execute explicit `argv` arrays without `sh -c` interpolation
- [ ] **Secret hygiene & dynamic fixtures (`Information Disclosure`):** Zero hardcoded credential prefixes (`AKIA...`, `ghp_...`, `sk-...`, PEM headers); test tokens are built dynamically and `uirapia scan .` reports `0` findings
- [ ] **Test integrity & mutation gates (`Tampering` / `Repudiation`):** Zero deleted assertions or new `#[allow(...)]` / `#[ignore]` suppressions (*Test Integrity Delta*); `cargo mutants` passes with `0` surviving mutants on `sumex-core` and `sumex-policy`
