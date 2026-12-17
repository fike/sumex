# Dogfood GitHub App CI/CD & AI Agent MCP Setup

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide explains how to run Sumex as a 100% self-hosted GitHub CI/CD control plane without `.github/workflows` or inbound public webhooks, and how to connect AI coding agents via MCP.

## 1. Create a GitHub App (Zero Inbound Ports)

Most self-hosted CI runners (Jenkins, Tekton, self-hosted webhook listeners) force platform teams to punch inbound firewall holes, manage ngrok/Cloudflare tunnels, or expose a public ingress URL inside a private VPC. Sumex eliminates inbound endpoints by polling GitHub strictly outbound using conditional `If-None-Match` ETags—unchanged `304 Not Modified` responses do not count against GitHub API rate-limit quota.

1. Create a GitHub App with **Webhooks disabled** and grant these repository permissions:
   - **Checks:** `Read & write` (publishes per-step Check Runs, inline diff annotations, and sanitized CAS console logs)
   - **Commit statuses:** `Read & write`
   - **Pull requests:** `Read & write`
   - **Contents:** `Read-only`
   - **Metadata:** `Read-only`
2. Download the RSA private key PEM and restrict permissions to owner-read-only:

   ```bash
   chmod 0600 ~/.config/sumex/github-app.pem
   ```

3. Start `sumex-server` pointing at one or more repositories:

   ```bash
   sumex-server \
     --repo-root /path/to/workspaces \
     --runner overlay \
     --github-repo owner/repo \
     --github-app-id <GITHUB_APP_ID> \
     --github-app-private-key ~/.config/sumex/github-app.pem \
     --github-poll-secs 15
   ```

   *(A `GITHUB_TOKEN` PAT fallback is also supported for commit statuses and PR evidence comments when GitHub App JWT credentials are not configured.)*

## 2. Lifecycle Stages Triggered Automatically

Once polling starts, Sumex maps repository events directly to pipeline stages in `.sumex/pipeline.ts`:

| GitHub Event | Stages Executed | Check Run & Governance Behavior |
| :--- | :--- | :--- |
| **Open Pull Request** | `pre_pr` | Live per-step Check Runs (`queued` -> `in_progress` -> `completed` / `skipped` / `cancelled`) + `Sumex CI` status + decoupled `Sumex Policy` Check Run (`success`, `action_required`, or `failure`) |
| **Default Branch Push** | `pre_pr` + `post_merge` | Executes CI validation and post-merge deployment steps + `Sumex Policy` Check Run |
| **Release Tag (`v*`)** | `release` | Runs hermetic release packaging and attestation steps |
| **Pipeline `schedule`** | `scheduled` | Triggered periodically by the background cron/interval scheduler |

Inspect poller telemetry and ETag `304` hit counts via `GET /github/status`. For example, Sumex dogfoods `post_merge` on its own repository to assemble `site/` + `mdBook` (`./deploy/scripts/build-site.sh` -> `.site-dist/docs/`) and publish idempotently to `gh-pages` via `./deploy/scripts/publish-gh-pages.sh`.

## 3. Connect AI Coding Agents via MCP & Sumex Agent Pack

Instead of giving an autonomous coding agent raw host shell access to commit WIP branches, push to remotes, and poll `gh run view`, install the **Sumex Agent Pack** and Streamable HTTP MCP client configurations (`POST /mcp` and SSE `GET /mcp`) with a single command:

```bash
sumex init --agents
```

`sumex init --agents` is idempotent: it creates `.sumex/pipeline.ts` if missing, merges `"sumex"` (`http://127.0.0.1:8080/mcp`) into `.agents/mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json` without clobbering other MCP servers, and installs **5 Apache-2.0 CI/CD skills** plus the **`sumex-ci-architect`** subagent across Antigravity (`.agents/`), Claude Code (`.claude/`), Cursor (`.cursor/`), and GitHub Copilot (`.github/agents/`). Pass `--force` (`sumex init --agents --force`) to refresh installed pack files after upgrading `sumex`:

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
      "url": "http://127.0.0.1:8080/mcp"
    }
  }
}
```

If `--auth-token` (`SUMEX_AUTH_TOKEN`) is configured on `sumex-server`, pass `Authorization: Bearer <SUMEX_AUTH_TOKEN>` in client headers. Exposed MCP tools:

- **`submit_patch`**: Materializes a virtual workspace over `base_commit` from a `unified_diff` and optional `extra_files` (with optional POSIX `mode`), evaluates `PolicyEngine` rules, runs the DAG, and returns distilled diagnostics + SLSA v1.0 provenance hash.
- **`get_run_status`**: Queries step execution state, cache hits, latency, and policy verdict for a `run_id`.
- **`get_distilled_diagnostics`**: Retrieves compact structured JSON diagnostics and line snippets for failed steps (`>80%–98%` fewer tokens than raw logs, bounded by `max_diagnostics`, while full secret-scrubbed logs remain stored in CAS).
- **`get_finops`**: Queries persistent SQLite FinOps convergence metrics, abandonment rate, tokens saved, compute vCPU-ms, and per-repo / per-agent rollups.

## 4. Migrate From GitHub Actions Workflows

Convert `run:` steps, `needs:` dependencies, `working-directory`, and `schedule.cron` triggers into `.sumex/pipeline.ts` (`sumex import-gha` intentionally skips GHA-specific `uses:` actions such as `actions/checkout`, `actions/cache`, and `setup-*` because Sumex handles virtual workspace materialization and CAS caching natively), then remove `.github/workflows` once parity is verified:

```bash
sumex import-gha --workflow .github/workflows/ci.yml --out .sumex/pipeline.ts
```
