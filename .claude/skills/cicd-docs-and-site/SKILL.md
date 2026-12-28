---
name: cicd-docs-and-site
description: "Maintains Sumex Diataxis documentation (docs/, docs/SUMMARY.md), CI/CD conceptual bridge (from-ci-to-sumex.md, glossary.md), and static website (site/) with zero factual or markup drift."
license: Apache-2.0
---

# Maintain Sumex CI/CD Documentation & Static Site

Use this procedure whenever creating or editing files in `docs/`, `site/`, or `README.md`.

## 1. CI/CD Mental-Model First

Many Sumex mechanisms (`VirtualWorkspace`, `EXACT_CAS`, `AST_EARLY_CUTOFF`, `SpeculativeMergeQueue` OCC, `oxc + rquickjs`, `Outbound ETag 304`, `sumex-distill`, `Tier 0 / Pool A / Pool B / Model C`) are unfamiliar to practitioners coming from GitHub Actions, GitLab CI, Tekton, or Jenkins:

1. Anchor new concepts in familiar CI/CD analogies first and cross-link `docs/explanation/from-ci-to-sumex.md` and `docs/reference/glossary.md`.
2. Respect **Diátaxis** boundaries:
   - `docs/tutorials/`: Guided hands-on learning (`quickstart.md`);
   - `docs/how-to/`: Task-oriented operational guides (`github-dogfood-agents.md`, `distributed-kubernetes.md`);
   - `docs/reference/`: Complete, factual CLI, server, worker, gRPC, MCP, SDK, and glossary tables;
   - `docs/explanation/`: Architecture, caching/OCC model, security boundaries, and benchmarks.
3. Keep `docs/SUMMARY.md` and `docs/README.md` synchronized whenever adding, renaming, or removing pages.

## 2. Zero Factual Drift Against Code

1. Cross-check every CLI subcommand and flag against `crates/sumex-cli/src/main.rs` and `crates/sumex-server/src/main.rs` / `crates/sumex-server/src/bin/sumex_worker.rs`.
2. Cross-check gRPC services against `proto/sumex/v1/*.proto`, MCP tools against `crates/sumex-server/src/mcp.rs`, and pipeline DSL options against `sdks/typescript/src/index.ts` and `crates/sumex-dsl/src/lib.rs`.
3. Keep benchmark figures aligned with `docs/BENCHMARK-CHARLESCD.md` (always distinguishing `Wall-Clock E2E` vs. `Total Job Time` and `Cold` vs. `Warm Active Compute`).

## 3. Static Site (`site/`) Markup & DOM Safety

1. Never leave raw Markdown backticks in HTML text nodes in `site/index.html` or `site/404.html`—wrap inline code in `<code>...</code>` (`test-site-build.sh` fails on leaked backticks).
2. Client scripts (`site/scripts/main.js`, `site/mdbook/theme/sumex-book.js`) must never use `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `document.write`, `eval()`, or `new Function()`.
3. Always verify with:
   `./deploy/scripts/verify-docs-parity.sh`
   `./deploy/scripts/verify-docs-parity.sh --mode style`
   `./deploy/scripts/test-verify-docs-parity.sh`
   `./deploy/scripts/test-site-build.sh`
   `uirapia scan .`
