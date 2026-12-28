# Sumex Agent Pack (`integrations/agent-pack`)

Distributable **Apache-2.0** CI/CD skills, subagent, and MCP client configs for repositories using **Sumex** as their speculative CI/CD control plane.

## Prerequisites

1. Install **`sumex`** and **`sumex-server`** (via `install.sh --components all` or `cargo binstall --git https://github.com/fike/sumex sumex-cli sumex-server` — see the [Quickstart Tutorial](../../docs/tutorials/quickstart.md)).
2. Keep **`sumex-server` running** so MCP clients can reach `http://127.0.0.1:8080/mcp` (default):

   ```bash
   sumex-server --repo-root . --runner overlay --data-dir .sumex-data
   ```

   *(If `sumex-server` runs remotely or uses `--auth-token`, update `"url"` and pass `Authorization: Bearer <SUMEX_AUTH_TOKEN>` in your generated MCP config—see [Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](../../docs/how-to/github-dogfood-agents.md).)*

## Quick Installation

Install the starter pipeline, all 5 skills, the `sumex-ci-architect` subagent, and Streamable HTTP MCP configurations across Antigravity (`.agents/` convention), Claude Code (`.claude/`), Cursor (`.cursor/`), VS Code Copilot (`.vscode/mcp.json`), and GitHub Copilot (`.github/agents/`) in any Git repository:

```bash
sumex init --agents
# Or target a custom Streamable HTTP MCP endpoint:
sumex init --agents --mcp-url http://127.0.0.1:9090/mcp
```

Re-running `sumex init --agents` is idempotent: existing `.sumex/pipeline.ts` and skill files are preserved, and existing MCP configuration files (`.agents/mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) have the `sumex` server entry merged without clobbering other MCP servers.

> [!NOTE]
> **First Speculative Run After `sumex init --agents`:** The newly written untracked Agent Pack files paired with `.sumex/pipeline.ts` unconditionally trigger `PolicyEngine` `HIGH / HUMAN_REVIEW_REQUIRED` (`PIPELINE_MODIFIED`, Blast Radius `>= 0.50`) until those setup files are committed to Git.

> [!WARNING]
> **Using `--force`:** Running `sumex init --agents --force` overwrites **both** installed Agent Pack files **and `.sumex/pipeline.ts`** back to the detected starter template. Commit or back up customized `.sumex/pipeline.ts` pipelines before passing `--force`.

### What Gets Installed (Commit vs. Customize)

- `.sumex/pipeline.ts` *(customize for your toolchain & commit)*
- `.agents/skills/<skill>/SKILL.md`, `.agents/skills.json`, `.agents/subagents/sumex-ci-architect.md`, `.agents/mcp_config.json` *(commit if your team uses Antigravity)*
- `.claude/skills/<skill>/SKILL.md`, `.claude/agents/sumex-ci-architect.md`, `.mcp.json` *(Claude Code)*
- `.cursor/agents/sumex-ci-architect.md`, `.cursor/mcp.json` *(Cursor)*
- `.vscode/mcp.json`, `.github/agents/sumex-ci-architect.md` *(VS Code / GitHub Copilot)*

## Verify It Works

With `sumex-server` running, open your coding agent in the repository and ask:

> *"Use Sumex MCP to validate my uncommitted changes and return any distilled diagnostics."*

Your agent should invoke `submit_patch` against `http://127.0.0.1:8080/mcp` and report the `EXACT_CAS` / `AST_EARLY_CUTOFF` or `PASSED` summary without mutating Git branches. For terminology and full tool schemas, see the [Glossary](../../docs/reference/glossary.md) and [CLI & API Reference](../../docs/reference/cli-server-api.md).

## Included Skills

| Skill | When to Activate |
| :--- | :--- |
| **`sumex-precommit-verify`** | Before committing or opening a PR—submits uncommitted `git diff HEAD` (plus untracked `extra_files`) speculatively via MCP `submit_patch` or `sumex run` |
| **`sumex-pipeline-author`** | Creating, optimizing, or security-hardening `.sumex/pipeline.ts` DAGs with `@sumex/sdk` (`EXACT_CAS`, `AST_EARLY_CUTOFF`, `env_allowlist`, `resources`, `evalStep`) |
| **`sumex-migrate-gha`** | Migrating `.github/workflows/*.yml` into `.sumex/pipeline.ts` using `sumex import-gha` and refining stages (`pre_pr`, `post_merge`, `release`, `scheduled`) |
| **`sumex-triage-diagnostics`** | Fixing build, test, or `PolicyEngine` failures using compact `sumex-distill` JSON diagnostics (`get_distilled_diagnostics`) instead of raw CI logs |
| **`sumex-ops-and-runners`** | Configuring or troubleshooting `sumex-server` and `sumex-worker` topologies (`local`, `overlay`, `firecracker`, `cluster`, `hybrid`, `k8s-sandbox`), outbound GitHub ETag `304` polling, and `/mcp` |

## Included Subagent

- **`sumex-ci-architect`**: Specialist CI/CD architect and pipeline security reviewer projected into `.agents/subagents/`, `.claude/agents/`, `.cursor/agents/`, and `.github/agents/`.
