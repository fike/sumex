---
name: sync-agent-harness
description: "Synchronizes and validates multi-agent harness files (CLAUDE.md, .claude/, .cursor/, .vscode/mcp.json, .mcp.json, .github/) from AGENTS.md and .agents/."
license: Apache-2.0
---

# Sync & Validate Sumex Multi-Agent Harness

Sumex uses `AGENTS.md`, `crates/AGENTS.md`, `.agents/`, and `integrations/agent-pack/` (when present) as the single source of truth for Antigravity, Claude Code, Cursor, VS Code Copilot, and GitHub Copilot.

## Procedure

1. **Edit Canonical Sources Only:**
   - Root rules: `AGENTS.md` (must stay `<= 24000` bytes)
   - Rust crate rules: `crates/AGENTS.md` (must stay `<= 24000` bytes)
   - Internal skills & subagents: `.agents/skills/<name>/SKILL.md` and `.agents/subagents/<name>.md`
   - Distributable user skills & subagents (when present): `integrations/agent-pack/skills/<name>/SKILL.md` and `integrations/agent-pack/subagents/<name>.md`
2. **Required Frontmatter Metadata:**
   - Every `SKILL.md` must declare `name` (matching its directory name), `description` (`1..=1024` chars), and `license: Apache-2.0`.
   - Every subagent `.md` must declare `name`, `description`, `license: Apache-2.0`, `claude_tools`, and `copilot_tools`.
   - Never include hidden HTML prompt-injection comments, unpinned `npx -y ...@latest` MCP launchers, hardcoded tokens, or Unicode BiDi override characters (`UIRAPIA-MCP-001..003`).
3. **Project Multi-Agent Adapters:**
   Run `./deploy/scripts/sync-agents.sh` to regenerate `CLAUDE.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, and `.github/{agents,copilot-instructions.md}`.
4. **Verify Zero Drift & Clean SAST:**
   Run `./deploy/scripts/test-sync-agents.sh && uirapia scan .` before committing.
