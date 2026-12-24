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

echo "[1/6] Verifying --allow-no-git vs fail-closed behavior outside git worktrees..."
NO_GIT_DIR="${TMP_DIR}/no-git"
mkdir -p "$NO_GIT_DIR"
if (cd "$NO_GIT_DIR" && "$RUNNER" >/dev/null 2>&1); then
  echo "error: expected failure outside git worktree without --allow-no-git" >&2
  exit 1
fi
out_nogit="$(cd "$NO_GIT_DIR" && "$RUNNER" --allow-no-git)"
grep -q "skipping incremental mutation diff check" <<< "$out_nogit"

echo "[2/6] Setting up temporary offline Rust library fixture with git history..."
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

echo "[3/6] Verifying non-Rust diff skips cleanly..."
printf 'docs update\n' >> "${REPO}/README.md"
out_docs="$(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --base main)"
grep -q "No Rust source changes in diff" <<< "$out_docs"

echo "[4/6] Verifying real Rust diff runs cargo mutants --in-diff (caught vs surviving mutant)..."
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

echo "[5/6] Verifying unified diff headers with trailing tab+timestamp..."
TAB_DIFF="${TMP_DIR}/timestamped.diff"
python3 - "$REPO" "$TAB_DIFF" <<'PY'
import subprocess, sys

repo, out_path = sys.argv[1:3]
raw = subprocess.check_output(
    ["git", "-C", repo, "diff", "--no-ext-diff", "--unified=3", "main"],
    text=True,
)
lines = []
for line in raw.splitlines(keepends=True):
    if line.startswith("+++ b/"):
        lines.append(line.rstrip("\n") + "\t2026-12-17 01:00:00.000000000 +0000\n")
    else:
        lines.append(line)
with open(out_path, "w", encoding="utf-8") as fh:
    fh.writelines(lines)
PY

ts_list_out="$(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --diff-file "$TAB_DIFF" --list-only --package mutants-diff-fixture)"
grep -q "add_pair" <<< "$ts_list_out"

NON_RS_TAB_DIFF="${TMP_DIR}/non-rust-timestamped.diff"
printf '+++ b/src/lib.rs.bak\t2026-12-17 01:00:00.000000000 +0000\n@@ -1 +1 @@\n-old\n+new\n' > "$NON_RS_TAB_DIFF"
non_rs_out="$(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --diff-file "$NON_RS_TAB_DIFF")"
grep -q "No Rust source changes in diff" <<< "$non_rs_out"

echo "[6/6] Verifying EXIT trap cleans up TMP_DIR on both pass and mutant failure..."
ISOLATED_TMP="${TMP_DIR}/isolated-run-tmp"
mkdir -p "$ISOLATED_TMP"
(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null TMPDIR="$ISOLATED_TMP" "$RUNNER" --base main --list-only --package mutants-diff-fixture >/dev/null)
if [[ -n "$(ls -A "$ISOLATED_TMP")" ]]; then
  echo "error: run-mutants-diff.sh leaked temporary directory after success: $(ls -A "$ISOLATED_TMP")" >&2
  exit 1
fi
if (cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null TMPDIR="$ISOLATED_TMP" "$RUNNER" --base main -j 2 --timeout 30 --package mutants-diff-fixture >/dev/null 2>&1); then
  echo "error: expected surviving mutant failure during TMP_DIR leak check" >&2
  exit 1
fi
if [[ -n "$(ls -A "$ISOLATED_TMP")" ]]; then
  echo "error: run-mutants-diff.sh leaked temporary directory after failure: $(ls -A "$ISOLATED_TMP")" >&2
  exit 1
fi

echo "[7/7] Verifying VirtualWorkspace SUMEX_DIFF_FILE (no .git) and run-mutants.sh --test-tool modes..."
WRAPPER="${ROOT_DIR}/deploy/scripts/run-mutants.sh"
if [[ ! -x "$WRAPPER" ]]; then
  echo "error: missing executable ${WRAPPER}" >&2
  exit 1
fi

REAL_DIFF="${TMP_DIR}/real-add.diff"
(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 main > "$REAL_DIFF")
NO_GIT_WS="${TMP_DIR}/no-git-ws"
cp -R "$REPO" "$NO_GIT_WS"
rm -rf "${NO_GIT_WS}/.git"

# Empty SUMEX_DIFF_FILE in non-git workspace skips cleanly with exit 0.
EMPTY_DIFF="${TMP_DIR}/empty.diff"
: > "$EMPTY_DIFF"
empty_out="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$EMPTY_DIFF" "$RUNNER" --allow-no-git)"
grep -q "Empty diff" <<< "$empty_out"

# Real SUMEX_DIFF_FILE in non-git workspace executes mutants (fails on weak test, passes on strong test).
if (cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$REAL_DIFF" "$RUNNER" --allow-no-git --test-tool cargo -j 2 --timeout 30 --package mutants-diff-fixture >/dev/null 2>&1); then
  echo "error: expected SUMEX_DIFF_FILE in non-git workspace to fail on weak test" >&2
  exit 1
fi
cat > "${NO_GIT_WS}/src/lib.rs" <<'EOF'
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
STRONG_DIFF="${TMP_DIR}/strong-add.diff"
cp "${NO_GIT_WS}/src/lib.rs" "${REPO}/src/lib.rs"
(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 main > "$STRONG_DIFF")
strong_out="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --test-tool cargo -j 2 --timeout 30 --package mutants-diff-fixture)"
grep -q "source=diff-file" <<< "$strong_out"
grep -q "test_tool=cargo" <<< "$strong_out"
grep -q "debug=0" <<< "$strong_out"

# --shard partitions diff mutants cleanly and CARGO_TARGET_DIR clamps -j 2 -> 1.
s0_out="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --shard 0/2 --list-only --package mutants-diff-fixture)"
s1_out="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --shard 1/2 --list-only --package mutants-diff-fixture)"
s0_has=0
s1_has=0
grep -q "add_pair" <<< "$s0_out" && s0_has=1 || true
grep -q "add_pair" <<< "$s1_out" && s1_has=1 || true
if [[ "$((s0_has + s1_has))" -lt 1 ]]; then
  echo "error: expected --shard 0/2 and 1/2 to cover add_pair mutants" >&2
  exit 1
fi
clamp_out="$(cd "$NO_GIT_WS" && CARGO_TARGET_DIR="${TMP_DIR}/shared-target" SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --test-tool cargo -j 2 --timeout 30 --package mutants-diff-fixture)"
grep -q "clamping jobs (2 -> 1)" <<< "$clamp_out"
grep -q "debug=0" <<< "$clamp_out"

if (cd "$NO_GIT_WS" && "$WRAPPER" --test-tool bogus --list >/dev/null 2>&1); then
  echo "error: expected invalid --test-tool bogus to fail closed" >&2
  exit 1
fi

# Hermetically simulate missing cargo-nextest using a tiny shim cargo binary.
FAKE_BIN="${TMP_DIR}/fake-bin"
mkdir -p "$FAKE_BIN"
cat > "${FAKE_BIN}/cargo" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "mutants" && "${2:-}" == "--version" ]]; then
  echo "cargo-mutants 0.0.0"
  exit 0
fi
exit 1
EOF
chmod +x "${FAKE_BIN}/cargo"
nextest_err="$(cd "$NO_GIT_WS" && PATH="$FAKE_BIN" /bin/bash "$WRAPPER" --test-tool nextest --list 2>&1 || true)"
grep -q "cargo-nextest is not installed" <<< "$nextest_err" || {
  echo "error: unexpected missing-nextest output: ${nextest_err}" >&2
  exit 1
}

# Verify automatic CARGO_BUILD_JOBS budgeting hermetically via a cargo shim.
FAKE_BUDGET_BIN="${TMP_DIR}/fake-budget-bin"
mkdir -p "$FAKE_BUDGET_BIN"
cat > "${FAKE_BUDGET_BIN}/cargo" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "mutants" && "${2:-}" == "--version" ]]; then
  echo "cargo-mutants 0.0.0"
  exit 0
fi
if [[ "${1:-}" == "mutants" ]]; then
  echo "CHILD_CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-unset}"
  exit 0
fi
exit 1
EOF
chmod +x "${FAKE_BUDGET_BIN}/cargo"

b_auto="$(cd "$NO_GIT_WS" && env -u CARGO_BUILD_JOBS -u CARGO_TARGET_DIR PATH="${FAKE_BUDGET_BIN}:/usr/bin:/bin" SUMEX_MUTANTS_CPUS=32 /bin/bash "$WRAPPER" --test-tool cargo -j 4 --list)"
grep -q "build_jobs=8" <<< "$b_auto"
grep -q "CHILD_CARGO_BUILD_JOBS=8" <<< "$b_auto"

b_explicit="$(cd "$NO_GIT_WS" && env -u CARGO_TARGET_DIR CARGO_BUILD_JOBS=3 PATH="${FAKE_BUDGET_BIN}:/usr/bin:/bin" SUMEX_MUTANTS_CPUS=32 /bin/bash "$WRAPPER" --test-tool cargo -j 4 --list)"
grep -q "build_jobs=3" <<< "$b_explicit"
grep -q "CHILD_CARGO_BUILD_JOBS=3" <<< "$b_explicit"

b_clamped="$(cd "$NO_GIT_WS" && env -u CARGO_BUILD_JOBS CARGO_TARGET_DIR="${TMP_DIR}/shared-target" PATH="${FAKE_BUDGET_BIN}:/usr/bin:/bin" SUMEX_MUTANTS_CPUS=32 /bin/bash "$WRAPPER" --test-tool cargo -j 4 --list)"
grep -q "clamping jobs (4 -> 1)" <<< "$b_clamped"
grep -q "build_jobs=auto" <<< "$b_clamped"
grep -q "CHILD_CARGO_BUILD_JOBS=unset" <<< "$b_clamped"

b_floor="$(cd "$NO_GIT_WS" && env -u CARGO_BUILD_JOBS -u CARGO_TARGET_DIR PATH="${FAKE_BUDGET_BIN}:/usr/bin:/bin" SUMEX_MUTANTS_CPUS=2 /bin/bash "$WRAPPER" --test-tool cargo -j 4 --list)"
grep -q "build_jobs=1" <<< "$b_floor"
grep -q "CHILD_CARGO_BUILD_JOBS=1" <<< "$b_floor"

# Verify repeatable --cargo-test-arg forwarding (both = and space forms) via shim and real execution.
FAKE_ARG_BIN="${TMP_DIR}/fake-arg-bin"
mkdir -p "$FAKE_ARG_BIN"
cat > "${FAKE_ARG_BIN}/cargo" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "mutants" && "${2:-}" == "--version" ]]; then
  echo "cargo-mutants 0.0.0"
  exit 0
fi
if [[ "${1:-}" == "mutants" ]]; then
  printf 'ARGS=%s\n' "$*"
  exit 0
fi
exit 1
EOF
chmod +x "${FAKE_ARG_BIN}/cargo"
arg_shim_out="$(cd "$NO_GIT_WS" && PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" SUMEX_DIFF_FILE="$STRONG_DIFF" /bin/bash "$RUNNER" --allow-no-git --test-tool cargo --cargo-test-arg=--lib --cargo-test-arg --nocapture --package mutants-diff-fixture)"
grep -q -- "--cargo-test-arg=--lib" <<< "$arg_shim_out"
grep -q -- "--cargo-test-arg=--nocapture" <<< "$arg_shim_out"

(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --test-tool cargo --cargo-test-arg=--lib -j 1 --timeout 30 --package mutants-diff-fixture >/dev/null)
(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --test-tool cargo --cargo-test-arg --lib -j 1 --timeout 30 --package mutants-diff-fixture >/dev/null)

bash -n "$WRAPPER"
bash -n "$RUNNER"
echo "All run-mutants-diff.sh checks passed."
