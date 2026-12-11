<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Summarize the change concisely.
- Link any RFC (`docs/RFC-*.md`) if applicable.

## Verification Checklist

- [ ] Commits are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Each commit is an atomic logical change that builds and passes tests independently (unrelated bugfixes are in separate PRs)
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass locally
- [ ] `cargo test --workspace --locked` and line coverage (`>= 80%`) pass locally
- [ ] No new `#[allow(...)]`, `#[ignore]`, removed assertions, or hardcoded secrets (`uirapia scan .` reports `0` findings)
- [ ] Dependency advisories and licenses are clean (`cargo audit` / `deny.toml`)
- [ ] Documentation (`README.md`, `docs/`, `CHANGELOG.md`) updated if user-facing behavior changed
