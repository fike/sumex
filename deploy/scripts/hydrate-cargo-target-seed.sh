#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Trusted helper to snapshot a CARGO_TARGET_DIR into a read-only Pool B seed tree:
#   <seed_root>/repo-<fnv1a_128>/rustc-<sha256_16>
set -euo pipefail

REPO_ID=""
SRC_DIR=""
SEED_ROOT=""
RUSTC_BIN="rustc"
RUSTC_VERSION_TEXT=""
PRINT_TARGET_PATH=0

usage() {
  cat <<'EOF'
Usage: hydrate-cargo-target-seed.sh --repo <owner/repo> --src <CARGO_TARGET_DIR> --seed-root <dir> [options]

Options:
  --repo <owner/repo>            Repository identifier matching Sumex repo_id
  --src <dir>                    Trusted source CARGO_TARGET_DIR to snapshot
  --seed-root <dir>              Root directory for repo/toolchain-scoped read-only seeds
  --rustc <bin>                  Path or name of rustc binary (default: rustc)
  --rustc-version-text <text>    Override `rustc -vV` text (for deterministic tests/builds)
  --print-target-path            Print computed target seed path and exit without copying
  -h, --help                     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      REPO_ID="${2:-}"
      shift 2
      ;;
    --src)
      SRC_DIR="${2:-}"
      shift 2
      ;;
    --seed-root)
      SEED_ROOT="${2:-}"
      shift 2
      ;;
    --rustc)
      RUSTC_BIN="${2:-}"
      shift 2
      ;;
    --rustc-version-text)
      RUSTC_VERSION_TEXT="${2:-}"
      shift 2
      ;;
    --print-target-path)
      PRINT_TARGET_PATH=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$REPO_ID" || -z "$SEED_ROOT" ]]; then
  echo "error: --repo and --seed-root are required" >&2
  usage >&2
  exit 2
fi

if [[ "$PRINT_TARGET_PATH" -eq 0 && -z "$SRC_DIR" ]]; then
  echo "error: --src is required unless --print-target-path is set" >&2
  usage >&2
  exit 2
fi

if [[ -z "$RUSTC_VERSION_TEXT" ]]; then
  RUSTC_VERSION_TEXT="$("$RUSTC_BIN" -vV)"
fi

python3 - "$REPO_ID" "$SRC_DIR" "$SEED_ROOT" "$RUSTC_VERSION_TEXT" "$PRINT_TARGET_PATH" <<'PY'
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import uuid

FNV1A_128_OFFSET = 0x6C62272E07BB014262B821756295C58D
FNV1A_128_PRIME = 0x0000000001000000000000000000013B
FNV1A_128_MASK = (1 << 128) - 1
SKIP_NAMES = {"incremental", ".cargo-lock", ".sumex-seeded"}
MAX_DEPTH = 64


def fnv1a_128_parts(parts):
    h = FNV1A_128_OFFSET
    for part in parts:
        for b in part:
            h ^= b
            h = (h * FNV1A_128_PRIME) & FNV1A_128_MASK
        h ^= 0xFF
        h = (h * FNV1A_128_PRIME) & FNV1A_128_MASK
    return h


def repo_scope_for_id(repo_id):
    return f"repo-{fnv1a_128_parts([b'repo_id:', repo_id.strip().encode('utf-8')]):032x}"


def rustc_fingerprint(version_text):
    digest = hashlib.sha256(version_text.strip().encode("utf-8")).hexdigest()
    return f"rustc-{digest[:16]}"


def copy_confined(canon_src, src_dir, dst_dir, depth=0):
    if depth > MAX_DEPTH:
        raise RuntimeError(f"seed nesting exceeded {MAX_DEPTH} levels at {src_dir}")
    os.makedirs(dst_dir, exist_ok=True)
    os.chmod(dst_dir, 0o755)
    for entry in os.scandir(src_dir):
        if entry.name in SKIP_NAMES:
            continue
        dst_path = os.path.join(dst_dir, entry.name)
        st = os.lstat(entry.path)
        if stat.S_ISLNK(st.st_mode):
            target_canon = os.path.realpath(entry.path, strict=True)
            if os.path.commonpath([canon_src, target_canon]) != canon_src:
                raise RuntimeError(f"refusing escaping symlink: {entry.path}")
            os.symlink(os.readlink(entry.path), dst_path)
        elif stat.S_ISDIR(st.st_mode):
            copy_confined(canon_src, entry.path, dst_path, depth + 1)
        elif stat.S_ISREG(st.st_mode):
            shutil.copy2(entry.path, dst_path)
            mode = stat.S_IMODE(st.st_mode)
            ro_mode = (mode | 0o444) & ~0o222
            if ro_mode & 0o111:
                ro_mode |= 0o111
            os.chmod(dst_path, ro_mode)


def harden_dirs_ro(root_dir):
    for dirpath, _dirnames, _filenames in os.walk(root_dir, topdown=False, followlinks=False):
        os.chmod(dirpath, 0o555)


def make_tree_writable(root_dir):
    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=True, followlinks=False):
        os.chmod(dirpath, 0o755)
        for name in filenames:
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode):
                os.chmod(p, stat.S_IMODE(st.st_mode) | 0o200)


def main():
    repo_id, src_dir, seed_root, version_text, print_only = sys.argv[1:6]
    repo_clean = repo_id.strip()
    if not repo_clean:
        raise RuntimeError("--repo must not be empty")
    if not version_text.strip():
        raise RuntimeError("rustc -vV output must not be empty")

    scope = repo_scope_for_id(repo_clean)
    fp = rustc_fingerprint(version_text)
    target_path = os.path.join(seed_root, scope, fp)
    if print_only == "1":
        print(target_path)
        return

    canon_src = os.path.realpath(src_dir, strict=True)
    if not os.path.isdir(canon_src):
        raise RuntimeError(f"--src is not a directory: {src_dir}")

    repo_dir = os.path.join(seed_root, scope)
    os.makedirs(repo_dir, exist_ok=True)
    staging_dir = tempfile.mkdtemp(prefix=".staging-", dir=repo_dir)
    backup_dir = os.path.join(repo_dir, f".old-{fp}-{uuid.uuid4().hex}")
    had_existing = os.path.lexists(target_path)
    swapped = False
    try:
        copy_confined(canon_src, canon_src, staging_dir, 0)
        harden_dirs_ro(staging_dir)
        if had_existing:
            os.rename(target_path, backup_dir)
        os.rename(staging_dir, target_path)
        swapped = True
    except Exception:
        if had_existing and not swapped and os.path.lexists(backup_dir) and not os.path.lexists(target_path):
            os.rename(backup_dir, target_path)
        if os.path.lexists(staging_dir):
            make_tree_writable(staging_dir)
            shutil.rmtree(staging_dir)
        raise

    if had_existing and os.path.lexists(backup_dir):
        make_tree_writable(backup_dir)
        shutil.rmtree(backup_dir)
    print(target_path)


if __name__ == "__main__":
    main()
PY
