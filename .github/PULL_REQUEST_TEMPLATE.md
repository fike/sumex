<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Summarize the change concisely.
- Link any RFC (`docs/RFC-*.md`) if applicable.

## Verification & Governance Checklist

- [ ] Linked to an open English GitHub Issue (`Closes #<id>` or `Refs #<id>`) per `GOVERNANCE.md`
- [ ] Commits follow Conventional Commits and are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Every modified/added source, script, workflow, and skill file carries `Apache-2.0` SPDX metadata (`deny.toml` clean)
- [ ] Each commit is an atomic logical change that builds and passes tests independently
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass locally
- [ ] `cargo test --workspace --locked`, line coverage (`>= 80%`), and mutation gates pass locally
- [ ] No new `#[allow(...)]`, `#[ignore]`, removed assertions, or hardcoded secrets (`uirapia scan .` reports `0` findings)
- [ ] Documentation (`README.md`, `docs/`, `CHANGELOG.md`) and agent harness (`./deploy/scripts/test-sync-agents.sh` / `./deploy/scripts/test-site-build.sh`) updated where applicable
