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

echo "[10/11] Verifying coverage-guided diff mutant pre-filtering (LCOV, llvm-cov JSON, mawk, fail-closed)..."
COV_REPO="${TMP_DIR}/cov-crate"
mkdir -p "${COV_REPO}/src"
cat > "${COV_REPO}/Cargo.toml" <<'EOF'
[package]
name = "cov-diff-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "${COV_REPO}/src/lib.rs" <<'EOF'
pub fn base_fn(x: i32) -> i32 {
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_base() {
        assert_eq!(base_fn(1), 1);
    }
}
EOF
(
  cd "$COV_REPO"
  GIT_CONFIG_GLOBAL=/dev/null git init -q -b main
  GIT_CONFIG_GLOBAL=/dev/null git config user.email "ci@sumex.local"
  GIT_CONFIG_GLOBAL=/dev/null git config user.name "Sumex CI"
  GIT_CONFIG_GLOBAL=/dev/null git add .
  GIT_CONFIG_GLOBAL=/dev/null git commit -q -m "initial"
)
cat > "${COV_REPO}/src/lib.rs" <<'EOF'
pub fn base_fn(x: i32) -> i32 {
    x
}

pub fn covered_add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn covered_multi(x: i32) -> i32 {
    let base = x + 1;
    base + 2
}

pub fn uncovered_sub(a: i32, b: i32) -> i32 {
    a - b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_covered_only() {
        assert_eq!(base_fn(1), 1);
        assert_eq!(covered_add(3, 5), 8);
        assert_eq!(covered_add(0, 5), 5);
        assert_eq!(covered_multi(4), 7);
        assert_eq!(covered_multi(0), 3);
    }
}
EOF
COV_DIFF="${TMP_DIR}/cov.diff"
(cd "$COV_REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 main > "$COV_DIFF")

# Default mode (no --coverage) fails on uncovered_sub surviving mutants.
if (cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --test-tool cargo -j 1 --timeout 30 --package cov-diff-fixture >/dev/null 2>&1); then
  echo "error: expected default mode without --coverage to fail on uncovered_sub survivors" >&2
  exit 1
fi

COV_LCOV="${TMP_DIR}/cov.lcov"
cat > "$COV_LCOV" <<EOF
SF:${COV_REPO}/src/lib.rs
DA:1,1
DA:2,1
DA:5,2
DA:6,2
DA:9,2
DA:10,2
DA:11,2
DA:14,0
DA:15,0
end_of_record
EOF

COV_LCOV_REMOTE="${TMP_DIR}/cov-remote.lcov"
cat > "$COV_LCOV_REMOTE" <<'EOF'
SF:/remote/work/src/lib.rs
DA:6,2
DA:10,2
DA:11,2
DA:15,0
end_of_record
EOF

COV_JSON="${TMP_DIR}/cov.json"
cat > "$COV_JSON" <<EOF
{"data":[{"files":[{"filename":"${COV_REPO}/src/lib.rs","segments":[[5,1,2,true,true,false],[6,5,2,true,true,false],[7,2,0,false,false,false],[9,1,2,true,true,false],[12,2,0,false,false,false],[14,1,0,true,true,false],[16,2,0,false,false,false]]}]}]}
EOF

COV_JSON_REMOTE="${TMP_DIR}/cov-remote.json"
cat > "$COV_JSON_REMOTE" <<'EOF'
{"data":[{"files":[{"segments":[[5,1,2,true,true,false],[6,5,2,true,true,false],[7,2,0,false,false,false],[9,1,2,true,true,false],[12,2,0,false,false,false],[14,1,0,true,true,false],[16,2,0,false,false,false]],"filename":"/remote/work/src/lib.rs"}]}]}
EOF

for cov_in in "$COV_LCOV" "$COV_LCOV_REMOTE" "$COV_JSON" "$COV_JSON_REMOTE"; do
  cov_list="$(cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$cov_in" --list-only --package cov-diff-fixture)"
  grep -q "coverage-filter" <<< "$cov_list"
  grep -q "skipped_uncovered=" <<< "$cov_list"
  grep -q "skipped_lines=" <<< "$cov_list"
  grep -q "covered_add" <<< "$cov_list"
  grep -q "covered_multi" <<< "$cov_list"
  if grep -q "uncovered_sub" <<< "$cov_list"; then
    echo "error: expected uncovered_sub to be excluded by --coverage ${cov_in}" >&2
    echo "$cov_list" >&2
    exit 1
  fi
done

# Process substitution + full run + verify cache output never records uncovered_sub.
COV_CACHE_TSV="${TMP_DIR}/cov-cache.tsv"
cov_run="$(cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" SUMEX_MUTANT_CACHE_OUT="$COV_CACHE_TSV" "$RUNNER" --allow-no-git --coverage <(cat "$COV_LCOV") --test-tool cargo -j 1 --timeout 30 --package cov-diff-fixture)"
grep -q "coverage-filter (format=lcov)" <<< "$cov_run"
grep -q "skipped uncovered lines:" <<< "$cov_run"
if grep -q "uncovered_sub" "$COV_CACHE_TSV"; then
  echo "error: uncovered_sub must never be written to SUMEX_MUTANT_CACHE_OUT" >&2
  cat "$COV_CACHE_TSV" >&2
  exit 1
fi
[[ -s "$COV_CACHE_TSV" ]] || {
  echo "error: expected covered mutants in SUMEX_MUTANT_CACHE_OUT" >&2
  exit 1
}

# Full run with llvm-cov JSON (including segments-before-filename key order & multi-line expansion).
cov_json_run="$(cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$COV_JSON_REMOTE" --test-tool cargo -j 1 --timeout 30 --package cov-diff-fixture)"
grep -q "coverage-filter (format=llvm-cov-json)" <<< "$cov_json_run"
grep -q "skipped uncovered lines:" <<< "$cov_json_run"

# Test against real cargo llvm-cov output when installed locally.
if cargo llvm-cov --version >/dev/null 2>&1; then
  REAL_LCOV="${TMP_DIR}/real.lcov"
  REAL_JSON="${TMP_DIR}/real.json"
  (cd "$COV_REPO" && cargo llvm-cov --lcov --output-path "$REAL_LCOV" >/dev/null 2>&1)
  (cd "$COV_REPO" && cargo llvm-cov --json --output-path "$REAL_JSON" >/dev/null 2>&1)
  for real_cov in "$REAL_LCOV" "$REAL_JSON"; do
    real_list="$(cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$real_cov" --list-only --package cov-diff-fixture)"
    grep -q "covered_add" <<< "$real_list"
    if grep -q "uncovered_sub" <<< "$real_list"; then
      echo "error: real cargo llvm-cov report (${real_cov}) failed to exclude uncovered_sub" >&2
      echo "$real_list" >&2
      exit 1
    fi
  done
fi

# Diff touching only uncovered lines exits 0 cleanly without running cargo mutants.
ONLY_UNCOV_LCOV="${TMP_DIR}/only-uncov.lcov"
cat > "$ONLY_UNCOV_LCOV" <<EOF
SF:${COV_REPO}/src/lib.rs
DA:1,1
DA:2,1
DA:6,0
DA:10,0
DA:11,0
DA:15,0
end_of_record
EOF
only_uncov_out="$(cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$ONLY_UNCOV_LCOV" --package cov-diff-fixture)"
grep -q "are on uncovered lines" <<< "$only_uncov_out"

# Standalone packaged sumex-mutants-diff + sumex-mutants with --coverage.
pkg_cov_out="$(cd "$COV_REPO" && PATH="${PKG_BIN}:${PATH}" SUMEX_DIFF_FILE="$COV_DIFF" sumex-mutants-diff --allow-no-git --coverage "$COV_LCOV" --list-only --package cov-diff-fixture)"
grep -q "covered_add" <<< "$pkg_cov_out"
if grep -q "uncovered_sub" <<< "$pkg_cov_out"; then
  echo "error: packaged sumex-mutants-diff failed to exclude uncovered_sub" >&2
  exit 1
fi

# Malformed coverage inputs must fail closed.
EMPTY_COV="${TMP_DIR}/empty.lcov"
: > "$EMPTY_COV"
BAD_TEXT_COV="${TMP_DIR}/bad.txt"
printf 'not a coverage report\n' > "$BAD_TEXT_COV"
BAD_DA_COV="${TMP_DIR}/bad-da.lcov"
printf 'SF:src/lib.rs\nDA:x,y\nend_of_record\n' > "$BAD_DA_COV"
NEG_DA_COV="${TMP_DIR}/neg-da.lcov"
printf 'SF:src/lib.rs\nDA:6,-1\nend_of_record\n' > "$NEG_DA_COV"
BAD_JSON_COV="${TMP_DIR}/bad.json"
printf '{"data":[' > "$BAD_JSON_COV"
EMPTY_DATA_JSON_COV="${TMP_DIR}/empty-data.json"
printf '{}\n' > "$EMPTY_DATA_JSON_COV"
for bad_cov in "${TMP_DIR}/missing.lcov" "$TMP_DIR" "$EMPTY_COV" "$BAD_TEXT_COV" "$BAD_DA_COV" "$NEG_DA_COV" "$BAD_JSON_COV" "$EMPTY_DATA_JSON_COV"; do
  if (cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$bad_cov" --list-only --package cov-diff-fixture >/dev/null 2>&1); then
    echo "error: expected malformed coverage input to fail closed: ${bad_cov}" >&2
    exit 1
  fi
done

echo "[11/11] Verifying baseline mutation ratchet (within, loosening, tightening, bootstrap, mawk)..."
RAT_REPO="${TMP_DIR}/ratchet-crate"
mkdir -p "${RAT_REPO}/src"
cat > "${RAT_REPO}/Cargo.toml" <<'EOF'
[package]
name = "ratchet-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "${RAT_REPO}/src/lib.rs" <<'EOF'
// initial
EOF
(
  cd "$RAT_REPO"
  GIT_CONFIG_GLOBAL=/dev/null git init -q -b main
  GIT_CONFIG_GLOBAL=/dev/null git config user.email "ci@sumex.local"
  GIT_CONFIG_GLOBAL=/dev/null git config user.name "Sumex CI"
  GIT_CONFIG_GLOBAL=/dev/null git add .
  GIT_CONFIG_GLOBAL=/dev/null git commit -q -m "initial"
)
cat > "${RAT_REPO}/src/lib.rs" <<'EOF'
pub fn stable(x: i32) -> i32 {
    x
}

pub fn covered_add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn legacy_weak(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_covered_only() {
        assert_eq!(stable(1), 1);
        assert_eq!(covered_add(3, 5), 8);
        assert_eq!(covered_add(0, 5), 5);
        let _ = legacy_weak(1, 2);
    }
}
EOF
RAT_DIFF="${TMP_DIR}/ratchet.diff"
(cd "$RAT_REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 main > "$RAT_DIFF")

# Default mode (no --baseline-file) fails on legacy_weak surviving mutants.
if (cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture >/dev/null 2>&1); then
  echo "error: expected default mode without --baseline-file to fail on legacy_weak survivors" >&2
  exit 1
fi

# Fail-closed CLI/JSON validation.
for bad_rat_cmd in \
  "--baseline-file ${TMP_DIR}/nonexistent.json" \
  "--baseline-file ${TMP_DIR}" \
  "--update-baseline" \
  "--baseline-file ${TMP_DIR}/b.json --update-baseline --shard 0/2"
do
  # shellcheck disable=SC2086
  if (cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git $bad_rat_cmd --package ratchet-fixture >/dev/null 2>&1); then
    echo "error: expected ratchet validation failure for: ${bad_rat_cmd}" >&2
    exit 1
  fi
done

for bad_json in \
  '{' \
  '{"version": 2, "packages": {}, "files": {}}' \
  '{"version": 1, "files": {"src/lib.rs": {"max_missed": -1}}}' \
  '{"version": 1, "files": {"src/lib.rs": {"min_score": 101}}}' \
  '{"version": 1, "files": {"src/lib.rs": {"max_mised": 1}}}'
do
  BAD_BASE="${TMP_DIR}/bad-baseline.json"
  printf '%s\n' "$bad_json" > "$BAD_BASE"
  if (cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$BAD_BASE" --package ratchet-fixture >/dev/null 2>&1); then
    echo "error: expected malformed baseline JSON to fail closed: ${bad_json}" >&2
    exit 1
  fi
done

# Bootstrap baseline with --update-baseline on non-existent file, then verify read-only PASS.
BOOT_BASE="${TMP_DIR}/boot-baseline.json"
boot_out="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$BOOT_BASE" --update-baseline --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture)"
grep -q "baseline-ratchet: PASS (bootstrap:" <<< "$boot_out"
grep -q "baseline-ratchet: updated baseline file" <<< "$boot_out"
[[ -s "$BOOT_BASE" ]] || {
  echo "error: expected bootstrap baseline file to be created" >&2
  exit 1
}
within_boot="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$BOOT_BASE" --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture)"
grep -q "baseline-ratchet: PASS (within baseline;" <<< "$within_boot"

# Per-package and per-file rules + untouched entry preservation.
BASE_FILE="${TMP_DIR}/baseline.json"
cat > "$BASE_FILE" <<'EOF'
{
  "version": 1,
  "packages": {
    "other-pkg": { "max_missed": 7, "min_score": 55.0 },
    "ratchet-fixture": { "max_missed": 10, "min_score": 10.0 }
  },
  "files": {
    "src/lib.rs": { "max_missed": 10, "min_score": 10.0 },
    "src/untouched.rs": { "max_missed": 2 }
  }
}
EOF
within_out="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$BASE_FILE" --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture)"
grep -q "baseline-ratchet: PASS (tightened:" <<< "$within_out"
grep -q "Run with --update-baseline to persist tightened baseline ceilings." <<< "$within_out"
grep -q '"max_missed": 10' "$BASE_FILE"

# Loosening fails with exit 2 and does NOT modify baseline file even when --update-baseline is set.
TIGHT_BASE="${TMP_DIR}/tight-baseline.json"
cat > "$TIGHT_BASE" <<'EOF'
{
  "version": 1,
  "packages": {
    "ratchet-fixture": { "max_missed": 0, "min_score": 100.0 }
  },
  "files": {
    "src/lib.rs": { "max_missed": 0, "min_score": 100.0 }
  }
}
EOF
tight_before="$(cat "$TIGHT_BASE")"
loose_rc=0
loose_out="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$TIGHT_BASE" --update-baseline --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture 2>&1)" || loose_rc=$?
if [[ "$loose_rc" -ne 2 ]]; then
  echo "error: expected loosening exit code 2, got ${loose_rc}: ${loose_out}" >&2
  exit 1
fi
grep -q "baseline-ratchet: FAIL" <<< "$loose_out"
grep -q "SURVIVOR:" <<< "$loose_out"
[[ "$(cat "$TIGHT_BASE")" == "$tight_before" ]] || {
  echo "error: loosening run must not modify baseline file" >&2
  exit 1
}

# Untracked file absent from both files and packages fails closed on surviving mutants.
EMPTY_BASE="${TMP_DIR}/empty-baseline.json"
cat > "$EMPTY_BASE" <<'EOF'
{
  "version": 1,
  "packages": {},
  "files": {}
}
EOF
untracked_out="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$EMPTY_BASE" --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture 2>&1 || true)"
grep -q "not in baseline" <<< "$untracked_out"
grep -q "SURVIVOR:" <<< "$untracked_out"

# Tightening with --update-baseline lowers max_missed to 0, raises min_score to 100.0, preserves untouched entries.
cat > "${RAT_REPO}/src/lib.rs" <<'EOF'
pub fn stable(x: i32) -> i32 {
    x
}

pub fn covered_add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn legacy_weak(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_all() {
        assert_eq!(stable(7), 7);
        assert_eq!(covered_add(3, 5), 8);
        assert_eq!(covered_add(0, 5), 5);
        assert_eq!(legacy_weak(3, 5), 8);
        assert_eq!(legacy_weak(0, 5), 5);
    }
}
EOF
(cd "$RAT_REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 main > "$RAT_DIFF")
upd_out="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$BASE_FILE" --update-baseline --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture)"
grep -q "baseline-ratchet: PASS (tightened:" <<< "$upd_out"
grep -q "updated baseline file" <<< "$upd_out"
grep -q '"ratchet-fixture": { "max_missed": 0, "min_score": 100.0 }' "$BASE_FILE"
grep -q '"src/lib.rs": { "max_missed": 0, "min_score": 100.0 }' "$BASE_FILE"
grep -q '"other-pkg": { "max_missed": 7, "min_score": 55.0 }' "$BASE_FILE"
grep -q '"src/untouched.rs": { "max_missed": 2 }' "$BASE_FILE"

# Combined --coverage + --baseline-file + SUMEX_MUTANT_CACHE_OUT (including mawk check if installed).
COMBO_LCOV="${TMP_DIR}/combo.lcov"
cat > "$COMBO_LCOV" <<EOF
SF:${RAT_REPO}/src/lib.rs
DA:6,2
DA:10,2
end_of_record
EOF
COMBO_CACHE="${TMP_DIR}/combo-cache.tsv"
combo_out="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" SUMEX_MUTANT_CACHE_OUT="$COMBO_CACHE" "$RUNNER" --allow-no-git --coverage "$COMBO_LCOV" --baseline-file "$BASE_FILE" --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture)"
grep -q "coverage-filter (format=lcov)" <<< "$combo_out"
grep -q "baseline-ratchet: PASS" <<< "$combo_out"

if [[ -x /usr/bin/mawk ]]; then
  MAWK_BIN="${TMP_DIR}/mawk-bin"
  mkdir -p "$MAWK_BIN"
  ln -sf /usr/bin/mawk "${MAWK_BIN}/awk"
  mawk_cov="$(cd "$COV_REPO" && PATH="${MAWK_BIN}:${PATH}" SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$COV_JSON_REMOTE" --list-only --package cov-diff-fixture)"
  grep -q "covered_add" <<< "$mawk_cov"
  mawk_rat="$(cd "$RAT_REPO" && PATH="${MAWK_BIN}:${PATH}" SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --coverage "$COMBO_LCOV" --baseline-file "$BASE_FILE" --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture)"
  grep -q "baseline-ratchet: PASS" <<< "$mawk_rat"
fi

bash -n "$WRAPPER"
bash -n "$RUNNER"

echo "[12/12] Verifying #363 fail-closed coverage, shard+baseline ban, partial --update-baseline ban, and cache key/guard..."
# 12a. Unmatched and ambiguous resolve_cov_file paths must fail closed (exit != 0).
UNMATCHED_COV="${TMP_DIR}/unmatched.lcov"
cat > "$UNMATCHED_COV" <<'EOF'
SF:/other/repo/src/unrelated.rs
DA:1,1
end_of_record
EOF
if (cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$UNMATCHED_COV" --list-only --package cov-diff-fixture >/dev/null 2>&1); then
  echo "error: expected unmatched coverage file path to fail closed" >&2
  exit 1
fi
AMBIG_COV="${TMP_DIR}/ambiguous.lcov"
cat > "$AMBIG_COV" <<'EOF'
SF:/a/src/lib.rs
DA:6,1
end_of_record
SF:/b/src/lib.rs
DA:6,1
end_of_record
EOF
if (cd "$COV_REPO" && SUMEX_DIFF_FILE="$COV_DIFF" "$RUNNER" --allow-no-git --coverage "$AMBIG_COV" --list-only --package cov-diff-fixture >/dev/null 2>&1); then
  echo "error: expected ambiguous suffix coverage path to fail closed" >&2
  exit 1
fi

# 12b. --baseline-file + --shard rejected even without --update-baseline.
if (cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --baseline-file "$BASE_FILE" --shard 0/2 --package ratchet-fixture >/dev/null 2>&1); then
  echo "error: expected --baseline-file combined with --shard to fail closed" >&2
  exit 1
fi

# 12c. Partial diff --update-baseline refused without mutating baseline file.
PARTIAL_REPO="${TMP_DIR}/partial-ratchet"
mkdir -p "${PARTIAL_REPO}/src"
cat > "${PARTIAL_REPO}/Cargo.toml" <<'EOF'
[package]
name = "partial-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "${PARTIAL_REPO}/src/lib.rs" <<'EOF'
pub fn stable_fn(x: i32) -> i32 {
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_stable() {
        assert_eq!(stable_fn(5), 5);
    }
}
EOF
(
  cd "$PARTIAL_REPO"
  GIT_CONFIG_GLOBAL=/dev/null git init -q -b main
  GIT_CONFIG_GLOBAL=/dev/null git config user.email "ci@sumex.local"
  GIT_CONFIG_GLOBAL=/dev/null git config user.name "Sumex CI"
  GIT_CONFIG_GLOBAL=/dev/null git add .
  GIT_CONFIG_GLOBAL=/dev/null git commit -q -m "base"
)
cat > "${PARTIAL_REPO}/src/lib.rs" <<'EOF'
pub fn stable_fn(x: i32) -> i32 {
    x
}

pub fn added_fn(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_stable_and_added() {
        assert_eq!(stable_fn(5), 5);
        assert_eq!(added_fn(2, 3), 5);
        assert_eq!(added_fn(0, 3), 3);
    }
}
EOF
PARTIAL_DIFF="${TMP_DIR}/partial.diff"
(cd "$PARTIAL_REPO" && GIT_CONFIG_GLOBAL=/dev/null git diff --no-ext-diff --unified=3 main > "$PARTIAL_DIFF")
PARTIAL_BASE="${TMP_DIR}/partial-baseline.json"
cat > "$PARTIAL_BASE" <<'EOF'
{
  "version": 1,
  "packages": {
    "partial-fixture": { "max_missed": 5, "min_score": 50.0 }
  },
  "files": {
    "src/lib.rs": { "max_missed": 5, "min_score": 50.0 }
  }
}
EOF
partial_before="$(cat "$PARTIAL_BASE")"
partial_err=""
if partial_err="$(cd "$PARTIAL_REPO" && SUMEX_DIFF_FILE="$PARTIAL_DIFF" "$RUNNER" --allow-no-git --baseline-file "$PARTIAL_BASE" --update-baseline --test-tool cargo -j 1 --timeout 30 --package partial-fixture 2>&1)"; then
  echo "error: expected partial diff --update-baseline to fail closed" >&2
  exit 1
fi
grep -q "partial diffs cannot overwrite" <<< "$partial_err"
[[ "$(cat "$PARTIAL_BASE")" == "$partial_before" ]] || {
  echo "error: partial diff --update-baseline must not modify baseline file" >&2
  exit 1
}

# --update-baseline + --coverage skipping uncovered lines fails closed.
PARTIAL_COV="${TMP_DIR}/partial.lcov"
cat > "$PARTIAL_COV" <<EOF
SF:${RAT_REPO}/src/lib.rs
DA:2,1
DA:6,1
DA:10,0
end_of_record
EOF
upd_cov_err=""
if upd_cov_err="$(cd "$RAT_REPO" && SUMEX_DIFF_FILE="$RAT_DIFF" "$RUNNER" --allow-no-git --coverage "$PARTIAL_COV" --baseline-file "$BASE_FILE" --update-baseline --test-tool cargo -j 1 --timeout 30 --package ratchet-fixture 2>&1)"; then
  echo "error: expected --update-baseline with skipped uncovered mutants to fail closed" >&2
  exit 1
fi
grep -q "cannot be combined with --coverage when uncovered mutants are skipped" <<< "$upd_cov_err"

# 12d. run-mutants.sh cache key invalidates on embedded asset (.scm/.html) and --features/--no-default-features changes.
ASSET_REPO="${TMP_DIR}/asset-cache-crate"
mkdir -p "${ASSET_REPO}/src"
cat > "${ASSET_REPO}/Cargo.toml" <<'EOF'
[package]
name = "asset-cache-fixture"
version = "0.1.0"
edition = "2021"

[features]
default = []
alt = []
EOF
printf '(identifier) @id\n' > "${ASSET_REPO}/src/query.scm"
cat > "${ASSET_REPO}/src/lib.rs" <<'EOF'
pub const Q: &str = include_str!("query.scm");

pub fn q_len() -> usize {
    Q.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_q() {
        assert_eq!(q_len(), Q.len());
    }
}
EOF
ASSET_CACHE_DIR="${TMP_DIR}/asset-cas"
mkdir -p "$ASSET_CACHE_DIR"
(cd "$ASSET_REPO" && "$WRAPPER" --mutant-cache-dir "$ASSET_CACHE_DIR" --test-tool cargo -j 1 --timeout 30 --package asset-cache-fixture >/dev/null)
u1="$(cd "$ASSET_REPO" && "$WRAPPER" --list-uncached --mutant-cache-dir "$ASSET_CACHE_DIR" --package asset-cache-fixture | awk 'NF{c++} END{print c+0}')"
if [[ "$u1" -ne 0 ]]; then
  echo "error: expected 0 uncached mutants right after warm run, got ${u1}" >&2
  exit 1
fi
# Verify --features alt and --no-default-features do not hit default cache entry.
u3="$(cd "$ASSET_REPO" && "$WRAPPER" --list-uncached --mutant-cache-dir "$ASSET_CACHE_DIR" --features alt --package asset-cache-fixture | awk 'NF{c++} END{print c+0}')"
u4="$(cd "$ASSET_REPO" && "$WRAPPER" --list-uncached --mutant-cache-dir "$ASSET_CACHE_DIR" --no-default-features --package asset-cache-fixture | awk 'NF{c++} END{print c+0}')"
if [[ "$u3" -eq 0 || "$u4" -eq 0 ]]; then
  echo "error: expected --features alt (u3=${u3}) and --no-default-features (u4=${u4}) to miss default cache entry" >&2
  exit 1
fi
# Changing embedded .scm asset must invalidate the cache key.
printf '(identifier) @id\n(string_literal) @str\n' > "${ASSET_REPO}/src/query.scm"
u2="$(cd "$ASSET_REPO" && "$WRAPPER" --list-uncached --mutant-cache-dir "$ASSET_CACHE_DIR" --package asset-cache-fixture | awk 'NF{c++} END{print c+0}')"
if [[ "$u2" -eq 0 ]]; then
  echo "error: expected .scm asset edit to invalidate mutant cache key" >&2
  exit 1
fi

# 12e. run-mutants.sh with --baseline skip and non-zero exit must NOT write MUTANT_CACHE_OUT.
FAIL_SKIP_REPO="${TMP_DIR}/fail-skip-crate"
mkdir -p "${FAIL_SKIP_REPO}/src"
cat > "${FAIL_SKIP_REPO}/Cargo.toml" <<'EOF'
[package]
name = "fail-skip-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "${FAIL_SKIP_REPO}/src/lib.rs" <<'EOF'
pub fn strong_fn(x: i32) -> i32 {
    x + 1
}

pub fn weak_fn(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_mixed() {
        assert_eq!(strong_fn(1), 2);
        assert_eq!(strong_fn(0), 1);
        let _ = weak_fn(1, 2);
    }
}
EOF
FAIL_SKIP_OUT="${TMP_DIR}/fail-skip-cache.tsv"
if (cd "$FAIL_SKIP_REPO" && SUMEX_MUTANT_CACHE_OUT="$FAIL_SKIP_OUT" "$WRAPPER" --baseline skip --test-tool cargo -j 1 --timeout 30 --package fail-skip-fixture >/dev/null 2>&1); then
  echo "error: expected surviving mutant in fail-skip-fixture to fail" >&2
  exit 1
fi
if [[ -s "$FAIL_SKIP_OUT" ]]; then
  echo "error: --baseline skip with non-zero exit must not write MUTANT_CACHE_OUT" >&2
  cat "$FAIL_SKIP_OUT" >&2
  exit 1
fi

# 13. Repeatable --file / -f glob filtering in run-mutants-diff.sh (with and without --coverage).
FILE_FILTER_REPO="${TMP_DIR}/file-filter-ws"
mkdir -p "${FILE_FILTER_REPO}/src"
cat > "${FILE_FILTER_REPO}/Cargo.toml" <<'EOF'
[package]
name = "file-filter-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "${FILE_FILTER_REPO}/src/other.rs" <<'EOF'
pub fn other_fn(x: i32) -> i32 {
    x + 2
}
EOF
cat > "${FILE_FILTER_REPO}/src/lib.rs" <<'EOF'
pub mod other;

pub fn target_fn(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_filter() {
        assert_eq!(target_fn(3), 4);
        assert_eq!(other::other_fn(3), 5);
    }
}
EOF
cat > "${FILE_FILTER_REPO}/changes.diff" <<'EOF'
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,4 +1,4 @@
 pub mod other;
 
 pub fn target_fn(x: i32) -> i32 {
-    x
+    x + 1
 }
diff --git a/src/other.rs b/src/other.rs
--- a/src/other.rs
+++ b/src/other.rs
@@ -1,3 +1,3 @@
 pub fn other_fn(x: i32) -> i32 {
-    x
+    x + 2
 }
EOF
cat > "${FILE_FILTER_REPO}/lcov.info" <<'EOF'
TN:
SF:src/lib.rs
DA:3,1
DA:4,1
end_of_record
SF:src/other.rs
DA:1,1
DA:2,1
end_of_record
EOF
ff_list="$(cd "$FILE_FILTER_REPO" && "$RUNNER" --diff-file changes.diff --allow-no-git --list-only --file 'src/lib.rs')"
if ! grep -q "src/lib.rs" <<< "$ff_list" || grep -q "src/other.rs" <<< "$ff_list"; then
  echo "error: expected --file 'src/lib.rs' to include only src/lib.rs mutants, got:" >&2
  echo "$ff_list" >&2
  exit 1
fi
ff_none="$(cd "$FILE_FILTER_REPO" && "$RUNNER" --diff-file changes.diff --allow-no-git -f 'src/missing.rs')"
if ! grep -q "Diff matches 0 mutants" <<< "$ff_none"; then
  echo "error: expected unmatched -f to skip with 0 mutants, got: ${ff_none}" >&2
  exit 1
fi
ff_none_cov="$(cd "$FILE_FILTER_REPO" && "$RUNNER" --diff-file changes.diff --allow-no-git --coverage lcov.info --file='src/missing.rs')"
if ! grep -q "Diff matches 0 mutants" <<< "$ff_none_cov"; then
  echo "error: expected unmatched --file with --coverage to skip with 0 mutants, got: ${ff_none_cov}" >&2
  exit 1
fi
ff_empty_err=""
if ff_empty_err="$(cd "$FILE_FILTER_REPO" && "$RUNNER" --diff-file changes.diff --allow-no-git --file= 2>&1)"; then
  echo "error: expected empty --file= to fail" >&2
  exit 1
fi
if ! grep -q "non-empty glob" <<< "$ff_empty_err"; then
  echo "error: expected non-empty glob message for empty --file=, got: ${ff_empty_err}" >&2
  exit 1
fi

echo "[14/14] Verifying SIGTERM tears down nested-PGID grandchildren in run-mutants.sh and run-mutants-diff.sh..."
NESTED_TEST_DIR="${TMP_DIR}/nested-pgid"
NESTED_BIN="${NESTED_TEST_DIR}/bin"
NESTED_TMP="${NESTED_TEST_DIR}/tmp"
NESTED_REPO="${NESTED_TEST_DIR}/repo"
mkdir -p "$NESTED_BIN" "$NESTED_TMP" "${NESTED_REPO}/src"
cat > "${NESTED_REPO}/Cargo.toml" <<'EOF'
[package]
name = "nested-pgid-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "${NESTED_REPO}/src/lib.rs" <<'EOF'
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
EOF
cat > "${NESTED_REPO}/changes.diff" <<'EOF'
diff --git a/src/lib.rs b/src/lib.rs
index 0000001..0000002 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn add(a: i32, b: i32) -> i32 {
-    a + b
+    a + b + 0
 }
EOF
cat > "${NESTED_BIN}/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" != "mutants" ]]; then
  exec /usr/bin/env cargo "$@"
fi
shift
for arg in "$@"; do
  if [[ "$arg" == "--version" ]]; then
    echo "cargo-mutants 27.1.0"
    exit 0
  fi
done
for arg in "$@"; do
  if [[ "$arg" == "--list" ]]; then
    if printf '%s\n' "$@" | grep -q -- "--json"; then
      printf '[{"file":"src/lib.rs","function":{"function_name":"add","return_type":"-> i32"},"span":{"start":{"line":2,"column":5},"end":{"line":2,"column":14}},"genre":"BinaryOperator","replacement":"-"}]\n'
    else
      printf 'src/lib.rs: replace + with - in add\n'
    fi
    exit 0
  fi
done
# Simulate cargo-mutants spawning a nested-PGID test binary ignoring SIGTERM.
trap '' TERM
echo "$$" > "$NESTED_STUB_PID_FILE"
python3 -c '
import os, signal, time
p = os.fork()
if p == 0:
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    open(os.environ["NESTED_GC_PID_FILE"], "w").write(str(os.getpid()))
    open(os.environ["NESTED_GC_PGID_FILE"], "w").write(str(os.getpgrp()))
    time.sleep(60)
time.sleep(60)
'
EOF
chmod +x "${NESTED_BIN}/cargo"

wait_pid_file() {
  local f="$1"
  local i
  for ((i = 0; i < 60; i++)); do
    if [[ -s "$f" ]]; then
      cat "$f"
      return 0
    fi
    sleep 0.1
  done
  return 1
}

wait_pid_dead() {
  local pid="$1"
  local i
  for ((i = 0; i < 40; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

run_nested_sigterm_case() {
  local label="$1"
  shift
  local case_tmp="${NESTED_TMP}/${label}"
  local stub_pid_file="${NESTED_TEST_DIR}/${label}.stub.pid"
  local gc_pid_file="${NESTED_TEST_DIR}/${label}.gc.pid"
  local gc_pgid_file="${NESTED_TEST_DIR}/${label}.gc.pgid"
  mkdir -p "$case_tmp"
  rm -f "$stub_pid_file" "$gc_pid_file" "$gc_pgid_file"

  (
    cd "$NESTED_REPO"
    exec env PATH="${NESTED_BIN}:${PATH}" TMPDIR="$case_tmp" \
      SUMEX_MUTANTS_SYSTEMD_SCOPE=off \
      NESTED_STUB_PID_FILE="$stub_pid_file" \
      NESTED_GC_PID_FILE="$gc_pid_file" \
      NESTED_GC_PGID_FILE="$gc_pgid_file" \
      "$@"
  ) &
  local wrapper_pid=$!

  local stub_pid="" gc_pid="" gc_pgid=""
  stub_pid="$(wait_pid_file "$stub_pid_file")" || {
    kill -KILL "$wrapper_pid" 2>/dev/null || true
    wait "$wrapper_pid" 2>/dev/null || true
    echo "error: [${label}] timed out waiting for stub cargo pid" >&2
    exit 1
  }
  gc_pid="$(wait_pid_file "$gc_pid_file")" || {
    kill -KILL "$stub_pid" "$wrapper_pid" 2>/dev/null || true
    wait "$wrapper_pid" 2>/dev/null || true
    echo "error: [${label}] timed out waiting for nested-PGID grandchild pid" >&2
    exit 1
  }
  gc_pgid="$(wait_pid_file "$gc_pgid_file")" || {
    kill -KILL "$gc_pid" "$stub_pid" "$wrapper_pid" 2>/dev/null || true
    wait "$wrapper_pid" 2>/dev/null || true
    echo "error: [${label}] timed out waiting for nested-PGID grandchild pgid" >&2
    exit 1
  }
  if [[ "$gc_pgid" == "$stub_pid" ]]; then
    kill -KILL "$gc_pid" "$stub_pid" "$wrapper_pid" 2>/dev/null || true
    wait "$wrapper_pid" 2>/dev/null || true
    echo "error: [${label}] expected grandchild in distinct PGID (got ${gc_pgid})" >&2
    exit 1
  fi

  kill -TERM "$wrapper_pid"
  wait "$wrapper_pid" 2>/dev/null || true

  if ! wait_pid_dead "$stub_pid"; then
    kill -KILL "$stub_pid" 2>/dev/null || true
    kill -KILL -- "-${gc_pgid}" 2>/dev/null || true
    echo "error: [${label}] stub cargo pid ${stub_pid} survived SIGTERM" >&2
    exit 1
  fi
  if ! wait_pid_dead "$gc_pid"; then
    kill -KILL -- "-${gc_pgid}" 2>/dev/null || true
    echo "error: [${label}] nested-PGID grandchild pid ${gc_pid} (pgid ${gc_pgid}) survived SIGTERM" >&2
    exit 1
  fi
  if [[ -n "$(ls -A "$case_tmp" 2>/dev/null || true)" ]]; then
    echo "error: [${label}] leaked temp entries in ${case_tmp}: $(ls -A "$case_tmp")" >&2
    exit 1
  fi
}

run_nested_sigterm_case "wrapper-fastpath" "$WRAPPER" --test-tool cargo -p nested-pgid-fixture
run_nested_sigterm_case "diff-runner" "$RUNNER" --diff-file changes.diff --allow-no-git --test-tool cargo --manifest-path Cargo.toml -p nested-pgid-fixture

echo "All run-mutants-diff.sh checks passed."
