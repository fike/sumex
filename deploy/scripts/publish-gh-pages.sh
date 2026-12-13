#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the documentation site and pushes a clean, single-commit orphan snapshot
# to GitHub Pages (`gh-pages` branch) idempotently using tree-hash comparison.
# Compatible with .git-less virtual workspaces (e.g. Sumex VirtualWorkspace).
# Usage: ./deploy/scripts/publish-gh-pages.sh [--dry-run]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REMOTE="${SUMEX_PAGES_REMOTE:-git@github.com:fike/sumex.git}"
BRANCH="${SUMEX_PAGES_BRANCH:-gh-pages}"
GIT_AUTHOR_NAME="${SUMEX_GIT_AUTHOR_NAME:-Sumex CI}"
GIT_AUTHOR_EMAIL="${SUMEX_GIT_AUTHOR_EMAIL:-sumex-ci@users.noreply.github.com}"
DRY_RUN=false

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=true ;;
    *)
      echo "error: unknown option '$arg' (expected --dry-run)" >&2
      exit 2
      ;;
  esac
done

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

STAGE_DIR="${TMP_DIR}/site"
"${ROOT_DIR}/deploy/scripts/build-site.sh" "$STAGE_DIR"

cd "$STAGE_DIR"
git init -q -b "$BRANCH"
git config user.name "$GIT_AUTHOR_NAME"
git config user.email "$GIT_AUTHOR_EMAIL"
git config commit.gpgsign false
git add -A
NEW_TREE="$(git write-tree)"

if [[ "$DRY_RUN" == "true" ]]; then
  echo "dry-run: built ${BRANCH} tree ${NEW_TREE}"
  exit 0
fi

if git fetch -q --depth=1 "$REMOTE" "refs/heads/${BRANCH}:refs/remotes/origin/${BRANCH}" 2>/dev/null; then
  REMOTE_TREE="$(git rev-parse "refs/remotes/origin/${BRANCH}^{tree}")"
  if [[ "$NEW_TREE" == "$REMOTE_TREE" ]]; then
    echo "${BRANCH} tree ${NEW_TREE} is already up to date; skipping push."
    exit 0
  fi
fi

git commit -q -m "chore(site): deploy documentation site"
git push -q --force "$REMOTE" "HEAD:refs/heads/${BRANCH}"
echo "Published ${BRANCH} tree ${NEW_TREE} to ${REMOTE}"
