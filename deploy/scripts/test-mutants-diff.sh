#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Offline regression test for deploy/scripts/run-mutants-diff.sh.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUNNER="${ROOT_DIR}/deploy/scripts/run-mutants-diff.sh"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

if [[ ! -x "$RUNNER" ]]; then
  echo "error: missing executable ${RUNNER}" >&2
  exit 1
fi

echo "[1/4] Verifying --allow-no-git vs fail-closed behavior outside git worktrees..."
NO_GIT_DIR="${TMP_DIR}/no-git"
mkdir -p "$NO_GIT_DIR"
if (cd "$NO_GIT_DIR" && "$RUNNER" >/dev/null 2>&1); then
  echo "error: expected failure outside git worktree without --allow-no-git" >&2
  exit 1
fi
out_nogit="$(cd "$NO_GIT_DIR" && "$RUNNER" --allow-no-git)"
grep -q "skipping incremental mutation diff check" <<< "$out_nogit"

echo "[2/4] Setting up temporary offline Rust library fixture with git history..."
REPO="${TMP_DIR}/sample-crate"
mkdir -p "${REPO}/src"
cat > "${REPO}/Cargo.toml" <<'EOF'
[package]
name = "mutants-diff-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "${REPO}/README.md" <<'EOF'
# Fixture
EOF
cat > "${REPO}/src/lib.rs" <<'EOF'
pub fn stable_identity(x: i32) -> i32 {
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_identity() {
        assert_eq!(stable_identity(7), 7);
    }
}
EOF

(
  cd "$REPO"
  GIT_CONFIG_GLOBAL=/dev/null git init -q -b main
  GIT_CONFIG_GLOBAL=/dev/null git config user.email "ci@sumex.local"
  GIT_CONFIG_GLOBAL=/dev/null git config user.name "Sumex CI"
  GIT_CONFIG_GLOBAL=/dev/null git add .
  GIT_CONFIG_GLOBAL=/dev/null git commit -q -m "initial commit"
)

echo "[3/4] Verifying non-Rust diff skips cleanly..."
printf 'docs update\n' >> "${REPO}/README.md"
out_docs="$(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --base main)"
grep -q "No Rust source changes in diff" <<< "$out_docs"

echo "[4/4] Verifying real Rust diff runs cargo mutants --in-diff (caught vs surviving mutant)..."
cat > "${REPO}/src/lib.rs" <<'EOF'
pub fn stable_identity(x: i32) -> i32 {
    x
}

pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_identity_and_add() {
        assert_eq!(stable_identity(7), 7);
        assert_eq!(add_pair(3, 5), 8);
        assert_eq!(add_pair(0, 5), 5);
    }
}
EOF

list_out="$(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --base main --list-only --package mutants-diff-fixture)"
grep -q "add_pair" <<< "$list_out"
if grep -q "stable_identity" <<< "$list_out"; then
  echo "error: expected unchanged stable_identity to be excluded by --in-diff" >&2
  exit 1
fi

(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --base main -j 2 --timeout 30 --package mutants-diff-fixture)

cat > "${REPO}/src/lib.rs" <<'EOF'
pub fn stable_identity(x: i32) -> i32 {
    x
}

pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_test_allows_mutant_to_survive() {
        assert_eq!(stable_identity(7), 7);
        let _ = add_pair(3, 5);
    }
}
EOF

if (cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --base main -j 2 --timeout 30 --package mutants-diff-fixture >/dev/null 2>&1); then
  echo "error: expected surviving mutant in weak_test to fail run-mutants-diff.sh" >&2
  exit 1
fi

bash -n "$RUNNER"
echo "All run-mutants-diff.sh checks passed."
