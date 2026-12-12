#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies multi-agent adapter projection, metadata/budget validation, and zero drift in the workspace.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SYNC_SCRIPT="${ROOT_DIR}/deploy/scripts/sync-agents.sh"

if [[ ! -x "$SYNC_SCRIPT" ]]; then
  echo "error: missing executable ${SYNC_SCRIPT}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

SANDBOX="${TMP_DIR}/repo"
mkdir -p "${SANDBOX}/crates"
cp "${ROOT_DIR}/AGENTS.md" "${SANDBOX}/AGENTS.md"
cp "${ROOT_DIR}/crates/AGENTS.md" "${SANDBOX}/crates/AGENTS.md"
cp -R "${ROOT_DIR}/.agents" "${SANDBOX}/.agents"
if [[ -d "${ROOT_DIR}/integrations/agent-pack" ]]; then
  mkdir -p "${SANDBOX}/integrations"
  cp -R "${ROOT_DIR}/integrations/agent-pack" "${SANDBOX}/integrations/agent-pack"
fi

# 1. Fresh sandbox without generated adapters must fail --check
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to fail before adapters are generated" >&2
  exit 1
fi

# 2. Project adapters and verify --check passes
"$SYNC_SCRIPT" --root "$SANDBOX" >/dev/null
"$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null

for required in \
  "CLAUDE.md" \
  ".mcp.json" \
  ".cursor/mcp.json" \
  ".cursor/rules/rust-crates.mdc" \
  ".vscode/mcp.json" \
  ".github/copilot-instructions.md" \
  ".claude/agents/cicd-narrative-writer.md" \
  ".cursor/agents/systems-and-sandbox-reviewer.md" \
  ".github/agents/verification-mutant-hunter.agent.md"; do
  if [[ ! -f "${SANDBOX}/${required}" ]]; then
    echo "error: missing projected file ${required}" >&2
    exit 1
  fi
done

if [[ ! -f "${SANDBOX}/.claude/skills/verify-and-release-gates/SKILL.md" ]]; then
  echo "error: expected projected .claude/skills/verify-and-release-gates/SKILL.md" >&2
  exit 1
fi

# 3. Drift detection when a generated file is modified manually
echo "manual drift" >> "${SANDBOX}/CLAUDE.md"
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to detect drift in CLAUDE.md" >&2
  exit 1
fi
"$SYNC_SCRIPT" --root "$SANDBOX" >/dev/null

# 4. License validation on SKILL.md
SKILL_FILE="${SANDBOX}/.agents/skills/sync-agent-harness/SKILL.md"
ORIG_SKILL="$(cat "$SKILL_FILE")"
sed 's/license: Apache-2.0/license: GPL-3.0/' "$SKILL_FILE" > "${SKILL_FILE}.bad"
mv "${SKILL_FILE}.bad" "$SKILL_FILE"
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to reject non-Apache-2.0 skill license" >&2
  exit 1
fi
printf '%s\n' "$ORIG_SKILL" > "$SKILL_FILE"

# 5. Size budget cap (24,000 bytes) on AGENTS.md
python3 -c 'print("# Oversized\n" + ("a" * 24500))' > "${SANDBOX}/AGENTS.md"
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to reject AGENTS.md > 24000 bytes" >&2
  exit 1
fi

# 6. Verify actual repository working tree has zero drift
"$SYNC_SCRIPT" --check --root "$ROOT_DIR"

echo "All multi-agent harness validation and zero-drift checks passed."
