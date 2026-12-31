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

- `sumex import-gha` emits zero-shell `command`/`commands` with declarative static `env` for simple `run:` steps, defaulting omitted `shell:` to `bash -eo pipefail -c` (explicit `sh`/`dash`/`ash` uses `sh -ec`) for shell syntax or dynamic `env`. It deterministically truncates and hashes step IDs to `<= 128` bytes, maps `needs:`, `working-directory`, `timeout-minutes`, validated `on.schedule[].cron` (`stage: "scheduled"` when schedule-only), tag-only `on.push.tags` (`stage: "release"`), leaf `continue-on-error: true` (`blocking: false`), language-sized `resources`, auto Jest `--maxWorkers`, and polyglot `distiller`/`inputs`.
- It refuses symlink outputs and existing files without `--force`, adds sanitized `// TODO(import-gha)` comments for unsupported `${{ ... }}` expressions, omits runner-stripped secret tokens (`GITHUB_TOKEN`, `NPM_TOKEN`, `GH_*`, `AWS_*`, etc.) from `env_allowlist`, and prints stderr warnings for skipped `uses:`, `if:`, `services:`, non-leaf/dynamic `continue-on-error`, invalid/extra cron entries, mixed triggers (including `push.tags` + `workflow_dispatch`), runner-stripped `env` / omitted `env_allowlist` secrets, matrices truncated past `32`, cyclic `env:`, and non-POSIX shells (`python`, `pwsh`, `cmd`).

## 2. Refine the Imported `.sumex/pipeline.ts`

1. **Eliminate Remaining Shell Wrappers:** For any step that fell back to `sh -ec` / `bash -eo pipefail -c` due to shell syntax or dynamic `env`, replace it with `commands: [["prog1", ...], ["prog2", ...]]` and declarative static `env: Record<string, string>`, split discrete phases across `step(...)` nodes linked via `depends_on`, or invoke a versioned repository script (`./deploy/scripts/...`).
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
