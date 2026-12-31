#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds a Firecracker ext4 rootfs image with Sumex AF_VSOCK guest init baked in.
# Usage: ./deploy/scripts/build-rootfs.sh <profile: minimal|rust|node|go|java> <out.ext4> [size_mb]
set -euo pipefail

PROFILE="${1:-minimal}"
OUT="${2:-rootfs-${PROFILE}.ext4}"
SIZE_MB="${3:-512}"

SUMEX_UID_CMD="(getent group 10001 >/dev/null || addgroup -g 10001 -S sumex) && (getent passwd 10001 >/dev/null || adduser -u 10001 -G sumex -S -D -H -h /tmp/ws -s /bin/sh sumex)"

case "$PROFILE" in
  minimal) BASE_IMG="alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"; PKG_CMD="apk add --no-cache socat bash git util-linux" ;;
  rust)    BASE_IMG="rust:1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32"; PKG_CMD="apk add --no-cache socat bash git util-linux musl-dev protobuf-dev" ;;
  node)    BASE_IMG="node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc375a104f4ce681f0e8cd496400"; PKG_CMD="apk add --no-cache socat bash git util-linux" ;;
  go)      BASE_IMG="golang:1.24-alpine@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191"; PKG_CMD="apk add --no-cache socat bash git util-linux" ;;
  java)    BASE_IMG="maven:3.9-eclipse-temurin-17-alpine@sha256:b7c8d7298dbabbe750441736cd99a1d120a58083d5af8d2bd75a1624cfdd8f3a"; PKG_CMD="apk add --no-cache socat bash git util-linux" ;;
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

CID=$(docker create "$BASE_IMG" sh -c "$PKG_CMD && $SUMEX_UID_CMD >/dev/null 2>&1")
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
# FirecrackerRunner::ensure_slot_snapshot expects `reuseaddr,fork` so the initial
# READY probe connection closes cleanly before snapshot creation and subsequent
# restored microVMs accept fresh AF_VSOCK connections on port 5000.
exec socat -t 60 VSOCK-LISTEN:5000,reuseaddr,fork EXEC:'/bin/sh',stderr
EOF
sudo chmod +x "$MNT/init"
echo "Done: $OUT"
