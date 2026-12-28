---
name: sumex-precommit-verify
description: "Validates uncommitted diffs and untracked files speculatively before git commit or PR creation using Sumex MCP (submit_patch, get_run_status, get_distilled_diagnostics) or sumex run."
license: Apache-2.0
---

# Speculative Pre-Commit Verification with Sumex

Use this workflow before creating a Git commit or opening a pull request whenever a Sumex control plane (`sumex-server`) is reachable. Sumex materializes an isolated `VirtualWorkspace` over `base_commit` without mutating your working tree or pushing WIP commits.

## 1. Collect Base Commit, Unified Diff & Untracked Files

1. Read `base_commit` via `git rev-parse HEAD`.
2. Capture tracked modifications via `git diff HEAD`.
3. Note that `git diff HEAD` omits untracked files (`git status --porcelain` lines starting with `??`). When calling MCP `submit_patch`, pass untracked files in `extra_files` (`{"path": "<rel-path>", "op": "upsert", "content_utf8": "<contents>"}`); when invoking `sumex run` or `sumex watch` from the CLI, non-ignored untracked files are collected automatically alongside `git diff HEAD`.

## 2. Submit the Patch Speculatively

Prefer the **Sumex MCP** (`http://127.0.0.1:8080/mcp`) when connected:

1. Call `submit_patch` with:
   - `repo_id`: repository path or `owner/repo` configured on `sumex-server`;
   - `base_commit`: full SHA from `git rev-parse HEAD`;
   - `unified_diff`: raw output of `git diff HEAD`;
   - `extra_files`: optional array of `{"path", "op": "upsert" | "delete", "content_utf8", "mode"}` for untracked, executable (`mode: 33261` / `0o100755`), or deleted files;
   - `actor`: optional `{"agent_id", "model", "session_id", "origin_ref"}` metadata recorded in `AuditLog` and FinOps telemetry;
   - `speculative_queue`: optional boolean (default `false`) to enqueue into the OCC `SpeculativeMergeQueue`;
   - `wait_for_completion`: optional boolean (default `true`); set `false` for immediate `QUEUED` dispatch with `events_url` (or send `Accept: text/event-stream` with `params._meta.progressToken` to stream `notifications/progress` SSE updates);
   - `stage`: `"pre_pr"` (default), or `"post_merge"`, `"release"`, `"scheduled"`, `"eval"`, `"all"`;
   - `target_steps`: optional step subset (e.g. `["check", "test-unit"]`) during rapid iteration, followed by a full unfiltered `"pre_pr"` run before committing.
   - Use `cancel_run` to cooperatively stop an active run and `get_step_logs` to inspect redacted raw log tails when distilled diagnostics are insufficient.
2. If MCP is not configured in the current client, run:
   `sumex run` (or `sumex run --json`, `sumex run --step <step_id>`, `sumex run --stage pre_pr`), and inspect or manage runs with `sumex validate`, `sumex runs`, `sumex logs <run_id>`, `sumex cancel <run_id>`, and `sumex finops`.

## 3. Interpret Cache Hits, Policy & Verdict

1. **Exact CAS (`0 ms`):** Both MCP and CLI (`--json` and text) return `EXACT_CAS` when step `inputs` matched an existing content-addressed action digest—no compute was needed.
2. **AST Early Cutoff (`0 ms`):** Both MCP and CLI return `AST_EARLY_CUTOFF` when comments or formatting changed, but upstream `tree-sitter` structural AST hashes (`rust`, `typescript`, `python`, `go`, `java`) remained identical, skipping downstream waves safely.
3. **Failures or Policy Blocks:** If `state` is not `"PASSED"` or `policy.decision` is `"BLOCK"`, invoke `get_distilled_diagnostics` (or activate the `sumex-triage-diagnostics` skill) to fix the root cause before committing.
