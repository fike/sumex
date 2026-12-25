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

# Verify --baseline, --build-timeout, and --min-mutants-per-shard validation, forwarding, 0-mutant skip, and shard collapsing.
for bad_args in \
  "--baseline bogus" \
  "--build-timeout 0" \
  "--min-mutants-per-shard 0" \
  "--shard 3/3 --min-mutants-per-shard 2"
do
  # shellcheck disable=SC2086
  if (cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git $bad_args >/dev/null 2>&1); then
    echo "error: expected failure for invalid args: ${bad_args}" >&2
    exit 1
  fi
done

COMMENT_DIFF="${TMP_DIR}/comment-only.diff"
cat > "${NO_GIT_WS}/src/lib.rs" <<'EOF'
// comment-only edit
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
cp "${NO_GIT_WS}/src/lib.rs" "${REPO}/src/lib.rs"
(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 main > "$COMMENT_DIFF")
# Wait: diff vs main still contains add_pair; generate a comment-only diff against HEAD instead.
(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null git add src/lib.rs && GIT_CONFIG_GLOBAL=/dev/null git commit -q -m "add pair")
printf '// trailing comment\n' >> "${REPO}/src/lib.rs"
(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 HEAD > "$COMMENT_DIFF")
cp "${REPO}/src/lib.rs" "${NO_GIT_WS}/src/lib.rs"
zero_out="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$COMMENT_DIFF" "$RUNNER" --allow-no-git --min-mutants-per-shard 12 --shard 0/3 --package mutants-diff-fixture)"
grep -q "Diff matches 0 mutants; skipping cargo mutants." <<< "$zero_out"

# Restore STRONG_DIFF source so --in-diff matches 5 mutants cleanly.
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

bb_shim_out="$(cd "$NO_GIT_WS" && PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" SUMEX_DIFF_FILE="$STRONG_DIFF" /bin/bash "$RUNNER" --allow-no-git --test-tool cargo --baseline skip --build-timeout 120 --package mutants-diff-fixture)"
grep -q -- "--baseline skip" <<< "$bb_shim_out"
grep -q -- "--build-timeout 120" <<< "$bb_shim_out"

col1_0="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --test-tool cargo --baseline skip --build-timeout 120 --cargo-test-arg=--lib --min-mutants-per-shard 12 --shard 0/3 -j 1 --timeout 30 --package mutants-diff-fixture)"
grep -q "remapping shard 0/3 -> 0/1" <<< "$col1_0"
grep -q "5 mutants tested" <<< "$col1_0"

col1_1="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --min-mutants-per-shard 12 --shard 1/3 --package mutants-diff-fixture)"
grep -q "Collapsing 5 mutant(s) into 1 active shard(s)" <<< "$col1_1"
grep -q "shard 1/3 skipped" <<< "$col1_1"

col1_2="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --min-mutants-per-shard 12 --shard 2/3 --package mutants-diff-fixture)"
grep -q "Collapsing 5 mutant(s) into 1 active shard(s)" <<< "$col1_2"
grep -q "shard 2/3 skipped" <<< "$col1_2"

col2_0="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --test-tool cargo --baseline skip --build-timeout 120 --min-mutants-per-shard 3 --shard 0/3 -j 1 --timeout 30 --package mutants-diff-fixture)"
grep -q "remapping shard 0/3 -> 0/2" <<< "$col2_0"
col2_1="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --test-tool cargo --baseline skip --build-timeout 120 --min-mutants-per-shard 3 --shard 1/3 -j 1 --timeout 30 --package mutants-diff-fixture)"
grep -q "remapping shard 1/3 -> 1/2" <<< "$col2_1"
col2_2="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --min-mutants-per-shard 3 --shard 2/3 --package mutants-diff-fixture)"
grep -q "Collapsing 5 mutant(s) into 2 active shard(s)" <<< "$col2_2"
grep -q "shard 2/3 skipped" <<< "$col2_2"

echo "[8/8] Verifying --version, standalone sumex-mutants packaging, default threshold (8), and --sharding round-robin..."
EXPECTED_HELPER_VER="$(awk '
  /^\[workspace\.package\][[:space:]]*$/ { in_ws = 1; next }
  /^\[/ { in_ws = 0 }
  in_ws && /^version[[:space:]]*=/ {
    sub(/^version[[:space:]]*=[[:space:]]*"/, "", $0)
    sub(/".*$/, "", $0)
    print
    exit
  }
' "${ROOT_DIR}/Cargo.toml")"
[[ -n "$EXPECTED_HELPER_VER" ]] || {
  echo "error: failed to read [workspace.package].version from ${ROOT_DIR}/Cargo.toml" >&2
  exit 1
}
[[ "$("$WRAPPER" --version)" == "sumex-mutants ${EXPECTED_HELPER_VER}" ]] || {
  echo "error: unexpected run-mutants.sh --version output (expected sumex-mutants ${EXPECTED_HELPER_VER})" >&2
  exit 1
}
[[ "$("$RUNNER" --version)" == "sumex-mutants-diff ${EXPECTED_HELPER_VER}" ]] || {
  echo "error: unexpected run-mutants-diff.sh --version output (expected sumex-mutants-diff ${EXPECTED_HELPER_VER})" >&2
  exit 1
}

for bad_sharding in "--sharding bogus" "--sharding=invalid"; do
  # shellcheck disable=SC2086
  if (cd "$NO_GIT_WS" && "$WRAPPER" $bad_sharding --list >/dev/null 2>&1); then
    echo "error: expected run-mutants.sh to reject ${bad_sharding}" >&2
    exit 1
  fi
  # shellcheck disable=SC2086
  if (cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git $bad_sharding >/dev/null 2>&1); then
    echo "error: expected run-mutants-diff.sh to reject ${bad_sharding}" >&2
    exit 1
  fi
done
if (cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --shard 3/3 >/dev/null 2>&1); then
  echo "error: expected run-mutants-diff.sh to reject --shard 3/3 even without explicit --min-mutants-per-shard" >&2
  exit 1
fi

# Zero-mutant comment-only diff skips cleanly without --min-mutants-per-shard or --shard.
cp "${REPO}/src/lib.rs" "${NO_GIT_WS}/src/lib.rs"
zero_default_out="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$COMMENT_DIFF" "$RUNNER" --allow-no-git --package mutants-diff-fixture)"
grep -q "Diff matches 0 mutants; skipping cargo mutants." <<< "$zero_default_out"

# Restore STRONG_DIFF source (5 mutants) and verify default threshold (8) collapses 0/3 -> 0/1 and skips 1/3, 2/3.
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
def_col_0="$(cd "$NO_GIT_WS" && PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" SUMEX_DIFF_FILE="$STRONG_DIFF" /bin/bash "$RUNNER" --allow-no-git --test-tool cargo --shard 0/3 --package mutants-diff-fixture)"
grep -q -- "--sharding round-robin" <<< "$def_col_0"
grep -q -- "sharding=round-robin" <<< "$def_col_0"
grep -q "remapping shard 0/3 -> 0/1" <<< "$def_col_0"
def_col_1="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --shard 1/3 --package mutants-diff-fixture)"
grep -q "Collapsing 5 mutant(s) into 1 active shard(s) (min=8); shard 1/3 skipped." <<< "$def_col_1"
def_col_2="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --shard 2/3 --package mutants-diff-fixture)"
grep -q "Collapsing 5 mutant(s) into 1 active shard(s) (min=8); shard 2/3 skipped." <<< "$def_col_2"

slice_out="$(cd "$NO_GIT_WS" && PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" /bin/bash "$WRAPPER" --test-tool cargo --shard 0/2 --sharding slice --list)"
grep -q -- "--sharding slice" <<< "$slice_out"
grep -q "sharding=slice" <<< "$slice_out"

# Standalone packaged helper names (as installed in /usr/local/bin inside sumex-worker).
PKG_BIN="${TMP_DIR}/pkg-bin"
mkdir -p "$PKG_BIN"
cp "$WRAPPER" "${PKG_BIN}/sumex-mutants"
cp "$RUNNER" "${PKG_BIN}/sumex-mutants-diff"
chmod +x "${PKG_BIN}/sumex-mutants" "${PKG_BIN}/sumex-mutants-diff"
pkg_out="$(cd "$NO_GIT_WS" && PATH="${PKG_BIN}:${FAKE_ARG_BIN}:/usr/bin:/bin" SUMEX_DIFF_FILE="$STRONG_DIFF" sumex-mutants-diff --allow-no-git --test-tool cargo --shard 0/2 --package mutants-diff-fixture)"
grep -q "sharding=round-robin" <<< "$pkg_out"
grep -q -- "--sharding round-robin" <<< "$pkg_out"

# Regression checks for PR #283 hotfix:
# 1. Forwarding --sharding after `--` must not emit duplicate --sharding.
dup_sharding_out="$(cd "$NO_GIT_WS" && PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" /bin/bash "$WRAPPER" --test-tool cargo -- --sharding slice --shard 0/2)"
sharding_count="$(grep -o -- "--sharding" <<< "$dup_sharding_out" | wc -l | tr -d ' ')"
if [[ "$sharding_count" != "1" ]]; then
  echo "error: expected exactly 1 --sharding flag when forwarded after --, got ${sharding_count}: ${dup_sharding_out}" >&2
  exit 1
fi
grep -q -- "--sharding slice" <<< "$dup_sharding_out"

# 2. Forwarding -j / --jobs after `--` must still clamp when CARGO_TARGET_DIR is set.
clamp_fwd_out="$(cd "$NO_GIT_WS" && env -u CARGO_BUILD_JOBS CARGO_TARGET_DIR="${TMP_DIR}/shared-target" PATH="${FAKE_BUDGET_BIN}:/usr/bin:/bin" SUMEX_MUTANTS_CPUS=32 /bin/bash "$WRAPPER" --test-tool cargo -- -j 4 --list)"
grep -q "clamping jobs (4 -> 1)" <<< "$clamp_fwd_out"
clamp_fwd_eq="$(cd "$NO_GIT_WS" && env -u CARGO_BUILD_JOBS CARGO_TARGET_DIR="${TMP_DIR}/shared-target" PATH="${FAKE_BUDGET_BIN}:/usr/bin:/bin" SUMEX_MUTANTS_CPUS=32 /bin/bash "$WRAPPER" --test-tool cargo -- --jobs=3 --list)"
grep -q "clamping jobs (3 -> 1)" <<< "$clamp_fwd_eq"

# 3. Empty RUSTFLAGS="" must NOT be treated as custom-rustflags.
empty_rf_out="$(cd "$NO_GIT_WS" && env RUSTFLAGS="" PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" /bin/bash "$WRAPPER" --test-tool cargo --list)"
if grep -q "lld=custom-rustflags" <<< "$empty_rf_out"; then
  echo "error: empty RUSTFLAGS should not report lld=custom-rustflags: ${empty_rf_out}" >&2
  exit 1
fi

# 4. run-mutants-diff.sh rejects leading-dash --base and directory --diff-file.
if (cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --base -foo >/dev/null 2>&1); then
  echo "error: expected run-mutants-diff.sh to reject leading-dash --base" >&2
  exit 1
fi
if (cd "$NO_GIT_WS" && "$RUNNER" --allow-no-git --diff-file "$TMP_DIR" >/dev/null 2>&1); then
  echo "error: expected run-mutants-diff.sh to reject directory --diff-file" >&2
  exit 1
fi

# 5. Concatenated -j2 flag (isolated from CARGO_TARGET_DIR and clamped when CARGO_TARGET_DIR is set), quoted .rs diff header, and process substitution / FIFO --diff-file.
j2_out="$(cd "$NO_GIT_WS" && env -u CARGO_TARGET_DIR -u CARGO_MUTANTS_JOBS -u SUMEX_MUTANTS_JOBS -u SUMEX_MUTANTS_ALLOW_SHARED_TARGET_JOBS PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" SUMEX_DIFF_FILE="$STRONG_DIFF" /bin/bash "$RUNNER" --allow-no-git --test-tool cargo -j2 --package mutants-diff-fixture)"
grep -q -- "-j 2" <<< "$j2_out"

j2_clamped_out="$(cd "$NO_GIT_WS" && env -u CARGO_MUTANTS_JOBS -u SUMEX_MUTANTS_JOBS -u SUMEX_MUTANTS_ALLOW_SHARED_TARGET_JOBS CARGO_TARGET_DIR="${TMP_DIR}/shared-target" PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" SUMEX_DIFF_FILE="$STRONG_DIFF" /bin/bash "$RUNNER" --allow-no-git --test-tool cargo -j2 --package mutants-diff-fixture)"
grep -q "clamping jobs (2 -> 1)" <<< "$j2_clamped_out"
grep -q -- "-j 1" <<< "$j2_clamped_out"

QUOTED_DIFF="${TMP_DIR}/quoted.diff"
printf '+++ "b/src/with space.rs"\t2026-12-24 00:00:00.000000000 +0000\n@@ -1 +1 @@\n-old\n+new\n' > "$QUOTED_DIFF"
quoted_out="$(cd "$NO_GIT_WS" && PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" /bin/bash "$RUNNER" --allow-no-git --diff-file "$QUOTED_DIFF" --list-only --package mutants-diff-fixture)"
grep -q -- "--in-diff" <<< "$quoted_out"

fifo_out="$(cd "$NO_GIT_WS" && PATH="${FAKE_ARG_BIN}:/usr/bin:/bin" /bin/bash "$RUNNER" --allow-no-git --test-tool cargo --diff-file <(cat "$STRONG_DIFF") --package mutants-diff-fixture)"
grep -q "source=diff-file" <<< "$fifo_out"

echo "[9/9] Verifying per-mutant CAS cache (TSV seed/out + dir + invalidation + shard collapse) and two-phase nextest pre-filtering..."
# Test A: TSV seed/out roundtrip and invalidation when test is weakened.
OUT_TSV="${TMP_DIR}/mutant-out.tsv"
cache_r1="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" SUMEX_MUTANT_CACHE_OUT="$OUT_TSV" "$RUNNER" --allow-no-git --test-tool cargo -j 1 --timeout 30 --package mutants-diff-fixture)"
grep -q "cache: total=5 hit=0 uncached=5" <<< "$cache_r1"
[[ -s "$OUT_TSV" ]] || {
  echo "error: expected SUMEX_MUTANT_CACHE_OUT to be populated" >&2
  exit 1
}
tsv_lines="$(wc -l < "$OUT_TSV" | tr -d ' ')"
[[ "$tsv_lines" == "5" ]] || {
  echo "error: expected 5 TSV rows, got ${tsv_lines}" >&2
  cat "$OUT_TSV" >&2
  exit 1
}
if ! awk -F'\t' 'NF >= 5 && $1 ~ /^[0-9a-f]{64}$/ && $2 == "caught" { ok++ } END { exit (ok == 5 ? 0 : 1) }' "$OUT_TSV"; then
  echo "error: malformed TSV cache output" >&2
  cat "$OUT_TSV" >&2
  exit 1
fi

cache_r2="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" SUMEX_MUTANT_CACHE_SEED="$OUT_TSV" "$RUNNER" --allow-no-git --test-tool cargo -j 1 --timeout 30 --package mutants-diff-fixture)"
grep -q "All 5 diff mutant(s) hit per-mutant CAS cache; skipping cargo mutants." <<< "$cache_r2"

# Test C: Partial seed (4 of 5 mutants) collapses --shard 1/3 --min-mutants-per-shard 2 -> 1 active shard.
PARTIAL_TSV="${TMP_DIR}/partial-seed.tsv"
head -n 4 "$OUT_TSV" > "$PARTIAL_TSV"
partial_skip="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" SUMEX_MUTANT_CACHE_SEED="$PARTIAL_TSV" "$RUNNER" --allow-no-git --min-mutants-per-shard 2 --shard 1/3 --package mutants-diff-fixture)"
grep -q "Collapsing 1 mutant(s) into 1 active shard(s) (min=2); shard 1/3 skipped." <<< "$partial_skip"

# Weakening the test must invalidate the per-mutant key and fail.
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
    fn weakened_test_invalidates_cache() {
        assert_eq!(stable_identity(7), 7);
        let _ = add_pair(3, 5);
    }
}
EOF
if (cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" SUMEX_MUTANT_CACHE_SEED="$OUT_TSV" "$RUNNER" --allow-no-git --test-tool cargo -j 1 --timeout 30 --package mutants-diff-fixture >/dev/null 2>&1); then
  echo "error: expected weakened test to invalidate per-mutant CAS cache and fail" >&2
  exit 1
fi

# Test B: Standalone --mutant-cache-dir roundtrip.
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
LOCAL_CACHE_DIR="${TMP_DIR}/mutant-cache-dir"
dir_r1="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --mutant-cache-dir "$LOCAL_CACHE_DIR" --test-tool cargo -j 1 --timeout 30 --package mutants-diff-fixture)"
grep -q "cache: total=5 hit=0 uncached=5" <<< "$dir_r1"
dir_r2="$(cd "$NO_GIT_WS" && SUMEX_DIFF_FILE="$STRONG_DIFF" "$RUNNER" --allow-no-git --mutant-cache-dir "$LOCAL_CACHE_DIR" --test-tool cargo -j 1 --timeout 30 --package mutants-diff-fixture)"
grep -q "All 5 diff mutant(s) hit per-mutant CAS cache; skipping cargo mutants." <<< "$dir_r2"

# Test D: Two-phase nextest pre-filtering (alpha killed in Phase 1 skipping Phase 2; beta falls back to Phase 2).
if command -v cargo-nextest >/dev/null 2>&1 || cargo nextest --version >/dev/null 2>&1; then
  TP_REPO="${TMP_DIR}/two-phase-crate"
  mkdir -p "${TP_REPO}/src"
  cat > "${TP_REPO}/Cargo.toml" <<'EOF'
[package]
name = "two-phase-fixture"
version = "0.1.0"
edition = "2021"
EOF
  cat > "${TP_REPO}/src/lib.rs" <<'EOF'
pub mod alpha;
pub mod beta;
pub mod gamma;
EOF
  cat > "${TP_REPO}/src/alpha.rs" <<'EOF'
pub fn double(x: i32) -> i32 {
    x + x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_double_values() {
        assert_eq!(double(3), 6);
        assert_eq!(double(1), 2);
    }
}
EOF
  cat > "${TP_REPO}/src/beta.rs" <<'EOF'
pub fn triple(x: i32) -> i32 {
    x + x + x
}
EOF
  cat > "${TP_REPO}/src/gamma.rs" <<'EOF'
#[cfg(test)]
mod tests {
    #[test]
    fn checks_cross_module_triple() {
        assert_eq!(crate::beta::triple(3), 9);
        assert_eq!(crate::beta::triple(1), 3);
    }

    #[test]
    fn filler_one() {
        assert_eq!(1 + 1, 2);
    }

    #[test]
    fn filler_two() {
        assert_eq!(2 + 2, 4);
    }
}
EOF

  tp_alpha="$(cd "$TP_REPO" && "$WRAPPER" --test-tool nextest --two-phase on -j 1 --timeout 30 --cargo-test-arg=--lib -p two-phase-fixture -f src/alpha.rs)"
  grep -q "two-phase P1:" <<< "$tp_alpha"
  grep -q "remaining_for_phase2=0" <<< "$tp_alpha"

  # Test D1b: --two-phase auto skips Phase 1 on tiny files/crates and falls through cleanly to Phase 2.
  tp_auto="$(cd "$TP_REPO" && "$WRAPPER" --test-tool nextest --two-phase auto -j 1 --timeout 30 --cargo-test-arg=--lib -p two-phase-fixture -f src/alpha.rs)"
  if grep -q "two-phase P1:" <<< "$tp_auto"; then
    echo "error: expected --two-phase auto to skip Phase 1 on tiny fixture" >&2
    echo "$tp_auto" >&2
    exit 1
  fi
  grep -q "two-phase: phase1_caught=0" <<< "$tp_auto"

  # Test D1c: --lib + --bins runs Phase 1 as lib-only for library files while preserving Phase 2 fallback soundness.
  cat > "${TP_REPO}/src/main.rs" <<'EOF'
fn main() {}
EOF
  tp_lib_only_alpha="$(cd "$TP_REPO" && "$WRAPPER" --test-tool nextest --two-phase on -j 1 --timeout 30 --cargo-test-arg=--lib --cargo-test-arg=--bins -p two-phase-fixture -f src/alpha.rs)"
  grep -q "two-phase P1:.*scope=lib-only" <<< "$tp_lib_only_alpha"
  grep -q "remaining_for_phase2=0" <<< "$tp_lib_only_alpha"
  tp_lib_only_beta="$(cd "$TP_REPO" && "$WRAPPER" --test-tool nextest --two-phase on -j 1 --timeout 30 --cargo-test-arg=--lib --cargo-test-arg=--bins -p two-phase-fixture -f src/beta.rs)"
  if grep -q "remaining_for_phase2=0" <<< "$tp_lib_only_beta"; then
    echo "error: expected beta.rs to fall back to full --lib --bins Phase 2" >&2
    echo "$tp_lib_only_beta" >&2
    exit 1
  fi
  grep -q "two-phase: phase1_caught=0" <<< "$tp_lib_only_beta"
  rm -f "${TP_REPO}/src/main.rs"

  tp_beta="$(cd "$TP_REPO" && "$WRAPPER" --test-tool nextest --two-phase on -j 1 --timeout 30 --cargo-test-arg=--lib -p two-phase-fixture -f src/beta.rs)"
  if grep -q "remaining_for_phase2=0" <<< "$tp_beta"; then
    echo "error: expected beta.rs cross-module mutant to fall back to Phase 2" >&2
    echo "$tp_beta" >&2
    exit 1
  fi
  grep -q "two-phase: phase1_caught=0" <<< "$tp_beta"

  # Test D2: --in-diff + --two-phase on must forward --in-diff to Phase 1 so untouched functions in the same file are never tested.
  cat >> "${TP_REPO}/src/alpha.rs" <<'EOF'

pub fn untouched_legacy(x: i32) -> i32 {
    x + 99
}
EOF
  (
    cd "$TP_REPO"
    GIT_CONFIG_GLOBAL=/dev/null git init -q -b main
    GIT_CONFIG_GLOBAL=/dev/null git config user.email "ci@sumex.local"
    GIT_CONFIG_GLOBAL=/dev/null git config user.name "Sumex CI"
    GIT_CONFIG_GLOBAL=/dev/null git add .
    GIT_CONFIG_GLOBAL=/dev/null git commit -q -m "base with untested legacy fn"
  )
  sed -i 's/x + x/x * 2/' "${TP_REPO}/src/alpha.rs"
  tp_diff_out="$(cd "$TP_REPO" && GIT_CONFIG_GLOBAL=/dev/null "$RUNNER" --base main --test-tool nextest --two-phase on -j 1 --timeout 30 --cargo-test-arg=--lib -p two-phase-fixture)"
  if grep -q "untouched_legacy" <<< "$tp_diff_out"; then
    echo "error: Phase 1 leaked untouched_legacy mutant outside --in-diff!" >&2
    echo "$tp_diff_out" >&2
    exit 1
  fi
  grep -q "remaining_for_phase2=0" <<< "$tp_diff_out"
fi

bash -n "$WRAPPER"
bash -n "$RUNNER"
echo "All run-mutants-diff.sh checks passed."
