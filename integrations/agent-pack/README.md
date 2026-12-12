# Sumex Agent Pack (`integrations/agent-pack`)

Distributable **Apache-2.0** skills and specialist subagent for repositories using **Sumex** as their speculative CI/CD control plane.

## Quick Installation

Install the full pack (starter `.sumex/pipeline.ts`, all 5 skills, the `sumex-ci-architect` subagent, and Streamable HTTP MCP configurations across Antigravity, Claude Code, Cursor, VS Code Copilot, and GitHub Copilot) in any repository with a single command:

```bash
sumex init --agents
```

Re-running `sumex init --agents` is idempotent: existing pipeline and skill files are preserved, and existing MCP configuration files (`.agents/mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) have the `sumex` server entry merged without clobbering other MCP servers. Pass `--force` (`sumex init --agents --force`) to overwrite installed pack files with the latest bundled versions.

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
