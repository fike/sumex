---
name: sumex-migrate-gha
description: "Migrates GitHub Actions workflows (.github/workflows/*.yml) into .sumex/pipeline.ts using sumex import-gha and refines stages, inputs, caching, and zero-shell commands."
license: Apache-2.0
---

# Migrate GitHub Actions Workflows to Sumex

Use this procedure when converting `.github/workflows/*.yml` pipelines to `.sumex/pipeline.ts`.

## 1. Run `sumex import-gha`

Generate the initial TypeScript pipeline from an existing workflow:

```bash
sumex import-gha --workflow .github/workflows/ci.yml --out .sumex/pipeline.ts
```

`sumex import-gha` automatically extracts `run:` commands, `needs:` job dependencies (`depends_on`), `working-directory` (`workdir`), `on.schedule[].cron` (`schedule: { cron }`), and polyglot `distiller` presets (`cargo`, `tsc`, `pytest`, `go`), while skipping GHA-only `uses:` wrappers (`actions/checkout`, `actions/cache`, `actions/setup-*`) because Sumex materializes workspaces and caches action digests natively.

## 2. Refine the Imported `.sumex/pipeline.ts`

1. **Eliminate Shell Wrappers:** If a multi-line `run:` block was imported as a shell invocation, replace it with `commands: [["prog1", ...], ["prog2", ...]]` and declarative static `env: Record<string, string>` (avoiding `["sh", "-c", ...]`), split discrete phases across `step(...)` nodes linked via `depends_on`, or invoke a versioned repository script (`./deploy/scripts/...`).
2. **Map Lifecycle Stages (`stage`):**
   - Pull request & default validation -> `"pre_pr"` (default)
   - Main branch deployment / Pages publish -> `"post_merge"` (set `cache_policy: "disabled"`)
   - Tag (`v*`) packaging & release artifacts -> `"release"`
   - Periodic audits / OpenSSF Scorecard -> `"scheduled"` paired with top-level `schedule: { cron: "..." }`
3. **Narrow `inputs` & Enable `ast_early_cutoff`:** Scope `inputs` per step so unrelated file edits hit `EXACT_CAS` in `0 ms`, and enable `ast_early_cutoff` on downstream Rust/TypeScript consumer steps (`depends_on` / `interface_inputs`) so upstream private-body edits prune downstream waves safely.
4. **Right-Size `resources`:** Assign realistic `{ vcpus, memory_mb, timeout_ms }` budgets (for example `4` vCPUs / `4096` MB for workspace builds, `2` vCPUs / `1024` MB for linters and static site builds).

## 3. Verify Parity Before Retiring `.github/workflows`

1. Execute `sumex run --stage pre_pr` (or MCP `submit_patch`) locally against `sumex-server` and confirm every imported step passes.
2. Once `sumex-server` outbound GitHub polling (`--github-repo owner/repo`) is reporting Check Runs on pull requests, remove redundant `.github/workflows/*.yml` files (or keep only thin OIDC release signing workflows if required).
