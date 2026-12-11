# Quickstart: Install, Control Plane & Speculative TUI

<!-- SPDX-License-Identifier: Apache-2.0 -->

This tutorial takes you from zero to your first sub-second local speculative CI run using `sumex-server` and the `sumex` CLI.

## 1. Install Binaries

### Option A: SHA-256 Verified Installer

The release installer verifies consolidated `SHA256SUMS` digests before extracting binaries:

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh -o install.sh
bash install.sh

# Or install CLI, control plane server, and worker together:
bash install.sh --components all --install-dir /usr/local/bin
```

### Option B: `cargo-binstall`

```bash
cargo binstall sumex-cli
cargo binstall sumex-server
```

### Option C: Build From Source

Requires Rust `1.98+` (edition `2024`) and `protobuf-compiler`:

```bash
cargo build --release --locked -p sumex-cli -p sumex-server
```

For TypeScript autocompletion and static checking on `.sumex/pipeline.ts`:

```bash
npm install -D @sumex/sdk
```

## 2. Start the Control Plane Server

Launch `sumex-server` with Copy-on-Write isolation (`--runner overlay`, which uses rootless `fuse-overlayfs` with filtered-copy fallback):

```bash
./target/release/sumex-server \
  --repo-root . \
  --runner overlay \
  --data-dir .sumex-data
```

By default, gRPC listens on `0.0.0.0:50051` and HTTP/MCP listens on `0.0.0.0:8080`. Verify liveness at any time:

```bash
curl -s http://127.0.0.1:8080/healthz
```

## 3. Initialize and Run Speculatively

Inside your Git repository, generate a starter `.sumex/pipeline.ts` and submit uncommitted local diffs without committing or pushing:

```bash
sumex init
sumex run --tui
```

Run post-merge steps locally on demand, watch file changes continuously, or inspect a completed run:

```bash
sumex run --stage post_merge
sumex watch
sumex status <RUN_ID>
```
