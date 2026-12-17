#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds a Firecracker ext4 rootfs image with Sumex AF_VSOCK guest init baked in.
# Usage: ./deploy/scripts/build-rootfs.sh <profile: minimal|rust|node|go|java> <out.ext4> [size_mb]
set -euo pipefail

PROFILE="${1:-minimal}"
OUT="${2:-rootfs-${PROFILE}.ext4}"
SIZE_MB="${3:-512}"

case "$PROFILE" in
  minimal) BASE_IMG="alpine:3.20"; PKG_CMD="apk add --no-cache socat bash git" ;;
  rust)    BASE_IMG="rust:1-alpine"; PKG_CMD="apk add --no-cache socat bash git musl-dev protobuf-dev" ;;
  node)    BASE_IMG="node:22-alpine"; PKG_CMD="apk add --no-cache socat bash git" ;;
  go)      BASE_IMG="golang:1.24-alpine"; PKG_CMD="apk add --no-cache socat bash git" ;;
  java)    BASE_IMG="maven:3.9-eclipse-temurin-17-alpine"; PKG_CMD="apk add --no-cache socat bash git" ;;
  *) echo "Unknown profile: $PROFILE (expected minimal|rust|node|go|java)"; exit 1 ;;
esac

echo "Building Firecracker rootfs ($PROFILE, ${SIZE_MB}MB) -> $OUT"
dd if=/dev/zero of="$OUT" bs=1M count="$SIZE_MB" status=none
mkfs.ext4 -q -F "$OUT"

MNT=$(mktemp -d)
CID=""
cleanup() {
  if [[ -n "$CID" ]]; then
    docker rm -f "$CID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$MNT" ]]; then
    sudo umount "$MNT" 2>/dev/null || true
    rmdir "$MNT" 2>/dev/null || true
  fi
}
trap cleanup EXIT
sudo mount -o loop "$OUT" "$MNT"

CID=$(docker create "$BASE_IMG" sh -c "$PKG_CMD >/dev/null 2>&1")
docker start -a "$CID"
docker export "$CID" | sudo tar -xf - -C "$MNT"
docker rm "$CID" >/dev/null
CID=""

sudo tee "$MNT/init" >/dev/null <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
echo "SUMEX_VM_READY" > /dev/ttyS0
exec socat VSOCK-LISTEN:5000,reuseaddr,fork EXEC:'/bin/sh',stderr
EOF
sudo chmod +x "$MNT/init"
echo "Done: $OUT"
