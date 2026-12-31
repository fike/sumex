# Self-Hosted GitHub App CI/CD & AI Agent MCP Setup

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide explains how to run Sumex as a 100% self-hosted GitHub CI/CD control plane without `.github/workflows` or inbound public webhooks, and how to connect AI coding agents via MCP.

> [!NOTE]
> **Prerequisites & Background:** First complete the [Quickstart: Install, Control Plane & Speculative TUI](../tutorials/quickstart.md) (or install `sumex-server` with `deploy/scripts/install.sh --components all`). For mental models and security background, see [From GitHub Actions to Sumex: Core Concepts](../explanation/from-ci-to-sumex.md), the [Glossary of Sumex Terms](../reference/glossary.md), and [Guardrails, Trust Separation, SecretVault & SLSA Provenance](../explanation/policy-and-security.md).

## 1. Create a GitHub App (Zero Inbound Ports)

Most self-hosted CI runners (Jenkins, Tekton, self-hosted webhook listeners) force platform teams to punch inbound firewall holes, manage ngrok/Cloudflare tunnels, or expose a public ingress URL inside a private VPC. Sumex eliminates inbound endpoints by polling GitHub strictly outbound using conditional `If-None-Match` ETags—unchanged `304 Not Modified` responses do not count against GitHub API rate-limit quota.

1. Create a GitHub App with **Webhooks disabled** and grant these base repository permissions:
   - **Checks:** `Read & write` (publishes per-step Check Runs, inline diff annotations, and sanitized CAS console logs)
   - **Commit statuses:** `Read & write`
   - **Pull requests:** `Read & write`
   - **Contents:** `Read-only`
   - **Metadata:** `Read-only`

   *Additional permissions for optional `v0.2.0` features:*
   - **`--auto-merge-mode github`:** Raise **Contents** to `Read & write` so the App can merge passing PRs.
   - **Trusted PR commands (`/merge`, `/recheck`, `/test`) & `sumex:queue` label hygiene:** Grant **Issues: `Read & write`** so the poller can remove stale/unauthorized `sumex:queue` labels, and ensure the token can read collaborator permission levels (`GET /repos/{owner}/{repo}/collaborators/{username}/permission`).
2. Download the RSA private key PEM and restrict permissions to owner-read-only:

   ```bash
   chmod 0600 ~/.config/sumex/github-app.pem
   ```

3. Start `sumex-server` pointing at a local repository checkout (`--repo-root`) and persistent state directory (`--data-dir`, default `.sumex-data`):

   ```bash
   sumex-server \
     --repo-root /path/to/local-repo \
     --data-dir /var/lib/sumex-data \
     --runner overlay \
     --github-repo owner/repo \
     --github-app-id <GITHUB_APP_ID> \
     --github-app-private-key ~/.config/sumex/github-app.pem \
     --github-poll-secs 15
   ```

   *(Bare Git mirrors fetched for `--github-repo` are stored automatically under `--data-dir`; `--repo-root` is used only for local CLI / MCP speculative `submit_patch` runs. A `GITHUB_TOKEN` PAT (Personal Access Token) fallback is also supported for commit statuses and PR evidence comments when GitHub App JWT (JSON Web Token) credentials are not configured.)*

4. **Verify outbound polling is active** (if `--auth-token` is set, add `-H "Authorization: Bearer $SUMEX_AUTH_TOKEN"`):

   ```bash
   curl -s http://127.0.0.1:8080/github/status
   # Returns active auth_mode and conditional ETag 304 hit counters
   ```

## 2. Lifecycle Stages Triggered Automatically

Once polling starts, Sumex maps repository events directly to pipeline stages in `.sumex/pipeline.ts`:

| GitHub Event | Stages Executed | Check Run & Governance Behavior |
| :--- | :--- | :--- |
| **Open Pull Request** | `pre_pr` | Live per-step Check Runs (`queued` -> `in_progress` -> `completed` / `skipped` / `cancelled`) + `Sumex CI` status + decoupled `Sumex Policy` Check Run (`success`, `action_required`, or `failure`) |
| **Default Branch Push** | `pre_pr` + `post_merge` | Executes CI validation and post-merge deployment steps + `Sumex Policy` Check Run |
| **Release Tag (`v*`)** | `release` | Runs hermetic release packaging and attestation steps |
| **Pipeline `schedule`** | `scheduled` | Triggered periodically by the background cron/interval scheduler |

Inspect poller telemetry and ETag `304` hit counts (including `manual_reruns_triggered`) via `GET /github/status`. For example, Sumex runs `post_merge` on its own repository to build `site/` + `mdBook` (`./deploy/scripts/build-site.sh` -> `.site-dist/docs/`) and publish idempotently to `gh-pages` via `./deploy/scripts/publish-gh-pages.sh`.

> [!TIP]
> **Inspecting Runs (Web UI & CLI):** Set `--github-details-base-url` so Check Runs link to `{base}/runs/{run_id}` and `{base}/runs/{run_id}#step-{step_id}` in the embedded read-only Web Run Inspector (also at `/ui` with Bearer auth). From the terminal, use `sumex runs`, `sumex logs <run_id>`, `sumex finops`, and `sumex validate`.

### Re-running CI Manually (Zero Webhooks)

When a PR run finishes or trips the `RUNNER_ERROR` circuit breaker (`3/3` attempts exhausted), you can trigger a fresh run on the same commit without pushing a new commit or enabling inbound webhooks:

1. **GitHub UI Re-run button:** When authenticated as a GitHub App (`--github-app-id`), Sumex polls `GET /repos/{repo}/commits/{sha}/check-suites?app_id={app_id}` with conditional `If-None-Match` ETags for already-evaluated or circuit-broken open PRs. Clicking **Re-run** transitions the Check Suite back to `queued` with a newer `updated_at`, clearing circuit-breaker/seen state once and persisting the handled timestamp in `github_poller_state.json`.
2. **PR comment commands (`--github-recheck-comments=true` default):** Trusted human maintainers can trigger re-runs, on-demand steps, or speculative merge queueing using the table below. Commands inside blockquotes, fenced code blocks, or Sumex's evidence comment are ignored, and handled comment IDs persist across restarts.
3. **Speculative Merge Queue opt-in:** Stack open PRs sharing `(repo, pr.base.sha)` (`preapplied_diff: false`) globally via `--github-speculative-queue` (`SUMEX_GITHUB_SPECULATIVE_QUEUE=true`), per-PR via the `sumex:queue` label, or via `/merge`. Pair with `--auto-merge-mode github` (App token with `401` refresh or `GITHUB_TOKEN`) to auto-merge passing `AUTO_MERGE` PRs by pinned `sha`. Queue status appears in `Sumex CI` (`Merge Queue: <STATUS>`) and the sticky PR comment.
4. **Authenticated Admin API (`POST /admin/github/rerun`):** Operators can force a re-run immediately with Bearer auth:

   ```bash
   curl -sS -X POST http://127.0.0.1:8080/admin/github/rerun \
     -H "Authorization: Bearer $SUMEX_AUTH_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"repo":"owner/repo","pr_number":42}'
   ```

#### PR Comment Commands Reference

| Command | Effect | Authorization & Safety Guardrails |
| :--- | :--- | :--- |
| `/recheck`, `/sumex rerun` | Clears seen/circuit-breaker state and re-runs the PR head commit | Requires human `OWNER`/`MEMBER`/`COLLABORATOR` verified live via `GET /repos/{owner}/{repo}/collaborators/{username}/permission` (fails closed on `read`, `triage`, `none`, `403`, `404`, or errors) |
| `/test <step-id>...`, `/sumex test <step-id>...` | Runs selected `on_demand` / `pre_pr` steps (max `8` per comment) with transitive `depends_on` CAS reuse | Same live write-permission check; rejects unknown IDs, shell metacharacters, and invalid steps fail-closed with `ON_DEMAND_COMMAND_REJECTED` in `audit.jsonl` |
| `/merge [sha]`, `/sumex merge`, `/sumex queue` | Enqueues the PR into `SpeculativeMergeQueue` (optional `7..40` hex SHA prefix) | Same live write-permission check; checks comment `created_at` vs. PR `updated_at` against TOCTOU (*Time-of-Check to Time-of-Use*, `#369`). Auto-removes stale/unauthorized/failing `sumex:queue` labels (`Issues: Read & write` App permission) |

   An optional `"head_sha"` field restricts the trigger to a specific commit so stale requests cannot re-run a newer push.

### GitHub Branch Rulesets & Human Review Workflow

Require **both** decoupled Check Runs in your GitHub branch ruleset / branch protection settings:

| GitHub Check Run Name | Meaning | Effect on Merge Gate |
| :--- | :--- | :--- |
| **`Sumex CI`** *(plus per-step `Sumex CI / <step>`)* | Build, test, and eval execution outcome (plus hard blocks on leaked credentials or binary patches) | `success` when all required steps pass; `failure` on step failure or secret/binary block |
| **`Sumex Policy`** | Deterministic `PolicyEngine` governance verdict on the PR diff | `success` (`"AUTO_MERGE"`), `action_required` (`"HUMAN_REVIEW_REQUIRED"`), or `failure` (`"BLOCK"`) |

**Unblocking `Sumex Policy` when `action_required` appears:**
`Sumex Policy` reports `action_required` whenever any actor edits `.sumex/` (unconditional trust separation: `PIPELINE_MODIFIED_BY_AGENT` for bots/agents or `PIPELINE_MODIFIED` for humans -> `HIGH`), a diff removes net test assertions or adds suppression/ignore attributes (*Test Integrity Delta*), production code changes under `src/` omit test updates (`--require-tests-on-src-change`), or `blast_radius_score >= 0.5` (any single sensitive prefix match scores `>= 0.50`). To unblock safely:

1. Inspect the PR diff (`Files changed`) and the **Asynchronous Human Review Synthesis** published inside `Sumex CI (Checks API)`, `Sumex Policy`, and the sticky PR evidence comment:
   - **Semantic AST Diff:** public API surface added (`+`), modified (`~`), or removed/breaking (`-`) vs. internal-only files (computed across Rust, TypeScript/TSX, Python, Go, and Java from base vs. head commits in the bare mirror).
   - **Blast Radius Score:** numeric `blast_radius_score` surfaced on Check Run summaries and the sticky comment metadata line.
   - **LLM-as-a-Judge Evals:** structured `eval_verdicts` table (`PASS`/`FAIL`, score, model, and redacted reasoning) when eval steps execute.
   - **AppSec & SARIF Summary:** aggregated Uirapia / SARIF 2.1.0 security counts with `SSVC` priority badges (`ACT`, `ATTEND`, `TRACK*`, `TRACK`), `KEV` count, and secret-scrubbed findings sorted by urgency.
2. If an AI agent modified `.sumex/pipeline.ts` or dropped tests unintentionally, ask the agent to restore test coverage or revert the pipeline change.
3. If the change is intentional (for example, legitimate pipeline maintenance—which escalates unconditionally for both humans and bots—or a broad human refactor with verified tests), approve per your repository ruleset policy after human inspection.

## 3. Connect AI Coding Agents via MCP & Sumex Agent Pack

Instead of giving an autonomous coding agent raw host shell access to commit WIP branches, push to remotes, and poll `gh run view`, install the **Sumex Agent Pack** and Streamable HTTP MCP client configurations (`POST /mcp` and SSE `GET /mcp`) with a single command:

```bash
sumex init --agents
```

`sumex init --agents` is idempotent (safe to re-run): it creates `.sumex/pipeline.ts` if missing, merges `"sumex"` (`http://127.0.0.1:8080/mcp`) into `.agents/mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json` without clobbering other MCP servers, and installs **5 Apache-2.0 CI/CD skills** plus the **`sumex-ci-architect`** subagent across Antigravity (`.agents/`), Claude Code (`.claude/`), Cursor (`.cursor/`), and GitHub Copilot (`.github/agents/`).

> [!WARNING]
> Pass `--force` (`sumex init --agents --force`) to refresh installed pack files after upgrading `sumex`, **but note that `--force` also overwrites `.sumex/pipeline.ts`**. Always commit or back up a customized `.sumex/pipeline.ts` before running `--force`.

| Installed Skill / Subagent | Purpose |
| :--- | :--- |
| `sumex-precommit-verify` | Submits uncommitted `git diff HEAD` and untracked `extra_files` speculatively via MCP `submit_patch` or `sumex run` before committing |
| `sumex-pipeline-author` | Authors and hardens `.sumex/pipeline.ts` with `@sumex/sdk` (`inputs` for `EXACT_CAS` and `AST_EARLY_CUTOFF`, `env_allowlist`, `resources`, `isolation`, `evalStep`) |
| `sumex-migrate-gha` | Converts `.github/workflows/*.yml` via `sumex import-gha` and refines lifecycle stages (`pre_pr`, `post_merge`, `release`, `scheduled`) |
| `sumex-triage-diagnostics` | Resolves failures using compact `sumex-distill` JSON (`get_distilled_diagnostics`) and `PolicyEngine` verdicts (*Test Integrity Delta*, secrets, trust separation) |
| `sumex-ops-and-runners` | Configures and troubleshoots `sumex-server` / `sumex-worker` (`local`, `overlay`, `firecracker`, `cluster`, `hybrid`, `k8s-sandbox`), ETag `304` polling, and `/mcp` |
| `sumex-ci-architect` *(subagent)* | Specialist CI/CD architect and pipeline security reviewer |

Source definitions live in [integrations/agent-pack/](https://github.com/fike/sumex/tree/main/integrations/agent-pack). If configuring an MCP client manually, point it at `http://127.0.0.1:8080/mcp`:

```json
{
  "mcpServers": {
    "sumex": {
      "type": "http",
      "url": "http://127.0.0.1:8080/mcp"
    }
  }
}
```

If `--auth-token` (`SUMEX_AUTH_TOKEN`) is configured on `sumex-server`, pass `Authorization: Bearer <SUMEX_AUTH_TOKEN>` in client headers. Exposed MCP tools:

- **`submit_patch`**: Materializes a virtual workspace over `base_commit` from a `unified_diff` and optional `extra_files` (with optional POSIX `mode`), evaluates `PolicyEngine` rules, runs the DAG, and returns distilled diagnostics + SLSA v1.0 provenance hash. Set `wait_for_completion: false` for an immediate `QUEUED` response with `events_url`, or send `Accept: text/event-stream` with `params._meta.progressToken` to stream `notifications/progress` SSE events until completion.
- **`get_run_status`**: Queries step execution state, cache hits, latency, and policy verdict for a `run_id`.
- **`get_distilled_diagnostics`**: Retrieves compact structured JSON diagnostics and `tree-sitter` line snippets for failed steps (`75%–96%` fewer tokens than raw logs, bounded by `max_diagnostics` and optional `max_tokens`, while full secret-scrubbed logs remain stored in CAS).
- **`get_finops`**: Queries persistent SQLite FinOps convergence metrics, abandonment rate, tokens saved, compute vCPU-ms, and per-repo / per-agent rollups.
- **`cancel_run`**: Cooperatively cancels an active speculative or asynchronous run (or reports the terminal state if it already finished).
- **`get_step_logs`**: Retrieves secret-redacted raw CAS logs for `(run_id, step_id)` sliced by optional `tail_lines` and approximate `max_tokens` (4 bytes/token).

![AI Coding Agent MCP Feedback Loop and Diagnostic Distillation](../assets/diagram-agent-mcp-distill-finops.svg)

**Verify your MCP client:** Confirm `http://127.0.0.1:8080/healthz` returns `status: "ok"`, then inspect your AI client's MCP tools list and verify `submit_patch`, `get_run_status`, `get_distilled_diagnostics`, `get_finops`, `cancel_run`, and `get_step_logs` appear.

## 4. Migrate From GitHub Actions Workflows

Convert `run:` steps, `needs:` dependencies, `working-directory`, and `schedule.cron` triggers into `.sumex/pipeline.ts` (`sumex import-gha` intentionally skips GHA-specific `uses:` actions such as `actions/checkout`, `actions/cache`, and `setup-*` because Sumex handles virtual workspace materialization and CAS caching natively), then remove `.github/workflows` once parity is verified:

```bash
sumex import-gha --workflow .github/workflows/ci.yml --out .sumex/pipeline.ts
```

## 5. Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| **`Sumex Policy` stops with `action_required`** | Diff touched `.sumex/` (unconditional escalation), dropped test assertions, hit `blast_radius_score >= 0.5`, or skipped tests under `--require-tests-on-src-change` | Review the PR diff and `Sumex Policy` check output; restore assertions or approve per your branch ruleset |
| **`Sumex Policy` fails with `BLOCK` immediately** | Staged diff or `extra_files` matched a credential pattern (API token, cloud key, PEM header) or contained a `GIT binary patch` | Remove the secret or binary hunk before resubmitting; use `SUMEX_SECRET_*` only for runtime output scrubbing, never inside patches |
| **No GitHub Check Runs appear after opening a PR** | Poller interval hasn't fired, `--github-app-private-key` lacks permissions, or App lacks `Checks` / `Pull requests` write scope | Inspect `GET /github/status`, confirm GitHub App permissions and key file readability (`0600`), or adjust `--github-poll-secs` |
| **Circuit breaker opened (`3/3` retries exhausted) on a PR commit** | Repeated `RUNNER_ERROR` failures or a step timeout opened the per-SHA circuit breaker | Fix the underlying runner/timeout issue, then click **Re-run** in GitHub Checks (GitHub App mode), comment `/recheck` as `OWNER`/`MEMBER`/`COLLABORATOR`, call `POST /admin/github/rerun`, or push a new commit |
| **MCP client receives `401 Unauthorized`** | `--auth-token` (`SUMEX_AUTH_TOKEN`) is enabled on `sumex-server`, but client omits `Authorization: Bearer ...` | Add the Bearer header to your MCP client configuration and verify connectivity with `GET /healthz` |
