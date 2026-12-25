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
# Pass --force to overwrite an existing destination file (symlinks are always refused)
```

`sumex import-gha` automatically extracts `run:` commands, `needs:` job dependencies (`depends_on`), `working-directory` (`workdir`), `timeout-minutes` (`resources.timeout_ms`), topologically ordered `env:` references, `on.schedule[].cron` (`schedule: { cron }`), and word-boundary polyglot `distiller` presets (`cargo`, `tsc`, `jest` for Jest/Vitest, `pytest`, `go`, `junit` for Maven/Gradle/`javac`) plus language-specific `inputs`. It refuses symlink outputs and existing destination files without `--force`, and prints stderr warnings for skipped `uses:` wrappers (`actions/checkout`, `actions/cache`, `actions/setup-*`), `if:` conditions, `services:`, `continue-on-error`, extra cron entries, matrices truncated past `32` combinations, cyclic `env:` references, and non-POSIX shells (`python`, `pwsh`, `cmd`).

## 2. Refine the Imported `.sumex/pipeline.ts`

1. **Eliminate Shell Wrappers:** If a multi-line `run:` block was imported as a shell invocation, replace it with `commands: [["prog1", ...], ["prog2", ...]]` and declarative static `env: Record<string, string>` (avoiding `["sh", "-c", ...]`), split discrete phases across `step(...)` nodes linked via `depends_on`, or invoke a versioned repository script (`./deploy/scripts/...`).
2. **Map Lifecycle Stages (`stage`):**
   - Pull request & default validation -> `"pre_pr"` (default)
   - Main branch deployment / Pages publish -> `"post_merge"` (set `cache_policy: "disabled"`)
   - Tag (`v*`) packaging & release artifacts -> `"release"`
   - Periodic audits / OpenSSF Scorecard -> `"scheduled"` paired with top-level `schedule: { cron: "..." }`
3. **Narrow `inputs` & Enable `ast_early_cutoff`:** Scope `inputs` per step so unrelated file edits hit `EXACT_CAS` in `0 ms`, and enable `ast_early_cutoff` on downstream consumer steps (`depends_on` / `interface_inputs`; supports `"rust"`, `"typescript"`, `"tsx"`, `"python"`, `"go"`, and `"java"`) so upstream private-body edits prune downstream waves safely.
4. **Right-Size `resources`:** Assign realistic `{ vcpus, memory_mb, timeout_ms }` budgets (for example `4` vCPUs / `4096` MB for workspace builds, `2` vCPUs / `1024` MB for linters and static site builds).

## 3. Verify Parity Before Retiring `.github/workflows`

1. Execute `sumex run --stage pre_pr` (or MCP `submit_patch`) locally against `sumex-server` and confirm every imported step passes.
2. Once `sumex-server` outbound GitHub polling (`--github-repo owner/repo`) is reporting Check Runs on pull requests, remove redundant `.github/workflows/*.yml` files (or keep only thin OIDC release signing workflows if required).
