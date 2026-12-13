# Quickstart: Install, Control Plane & Speculative TUI

<!-- SPDX-License-Identifier: Apache-2.0 -->

This 4-step hands-on tutorial takes you from installation to watching **Exact CAS (`0 ms`)** and **AST Early Cutoff (`0 ms`)** run locally against uncommitted edits.

> [!NOTE]
> Unlike single-shot CLI task runners, Sumex separates a persistent **Control Plane daemon (`sumex-server`)**—which stays warm holding your content-addressed cache (`.sumex-data`) and isolated sandboxes—from lightweight clients (`sumex` CLI/TUI, AI agents over `/mcp`, and GitHub PRs). For a conceptual comparison against GitHub Actions or Tekton, read [From GitHub Actions to Sumex: Core Concepts](../explanation/from-ci-to-sumex.md).

---

## Step 1 — Install Binaries

Neither **Rust** nor **Node.js** is required to run pre-built Sumex binaries. Pick the installation path that matches your environment:

### Option A: SHA-256 Verified Installer (Recommended)

Downloads the release manifest, verifies `SHA256SUMS` digests before extracting binaries, and installs `sumex`, `sumex-server`, and `sumex-worker`:

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh -o install.sh
bash install.sh --components all
```

*(Omit `--components all` to install only the `sumex` CLI to `~/.local/bin`, or pass `--install-dir /usr/local/bin`.)*

### Option B: `cargo-binstall`

```bash
cargo binstall sumex-cli
cargo binstall sumex-server   # Installs both sumex-server and sumex-worker
```

### Option C: Build From Source

Requires Rust `1.98+` (edition `2024`) and `protobuf-compiler` (plus optional `fuse-overlayfs` for native Copy-on-Write `--runner overlay`, `firecracker` + `/dev/kvm` for `--runner firecracker`, and contributor gate tools `llvm-tools-preview` / `cargo-llvm-cov`, `cargo-mutants`, and `uirapia`):

```bash
cargo build --release --locked -p sumex-cli -p sumex-server
```

*Optional IDE IntelliSense:* Install `@sumex/sdk` in your project (`npm install -D @sumex/sdk`) only if you want TypeScript editor autocompletion for `.sumex/pipeline.ts`. `sumex-server` transpiles TypeScript in memory via embedded `oxc` + `rquickjs` and never spawns Node.js.

---

## Step 2 — Terminal 1: Start the Control Plane (`sumex-server`)

Inside the Git repository you want to test, start `sumex-server` in a dedicated terminal using rootless Copy-on-Write isolation (`--runner overlay`, which uses `fuse-overlayfs` with automatic filtered-copy fallback):

```bash
sumex-server \
  --repo-root . \
  --runner overlay \
  --data-dir .sumex-data
```

*(If you built from source, invoke `./target/release/sumex-server`.)* `sumex-server` stays running in the foreground on gRPC `:50051` and HTTP/MCP `:8080`. Open **Terminal 2** and verify liveness:

```bash
curl -s http://127.0.0.1:8080/healthz
# {"service":"sumex-server","status":"ok","version":"0.1.0"}
```

---

## Step 3 — Terminal 2: Initialize `.sumex/pipeline.ts` & Execute Cold

Inside the same Git repository, generate a starter pipeline (add `--agents` if you also want Sumex to install its 5 CI/CD AI agent skills, `sumex-ci-architect` subagent, and MCP client configs for Antigravity, Claude Code, Cursor, VS Code, and GitHub Copilot):

```bash
sumex init --agents
```

This creates `.sumex/pipeline.ts`:

```ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "default-ci",
  steps: [
    step("check", {
      command: ["cargo", "check", "--workspace", "--message-format=json"],
      inputs: ["Cargo.toml", "Cargo.lock", "**/*.rs"],
      distiller: "cargo",
    }),
  ],
});
```

- **Not a Rust repo or migrating an existing project?** Either edit `command` / `inputs` for your toolchain (for example `["npm", "test"]` or `["go", "test", "./..."]`), or import an existing workflow automatically:

  ```bash
  sumex import-gha --workflow .github/workflows/ci.yml --out .sumex/pipeline.ts
  ```

- To try **AST Early Cutoff** in the next step, add a downstream consumer step (for example `app-test` with `depends_on: ["check"]`, `inputs: ["Cargo.toml", "crates/app/**/*.rs"]`, `interface_inputs: ["crates/core/**/*.rs"]`, and `ast_early_cutoff: { enabled: true, languages: ["rust"] }`, or `languages: ["typescript"]` for `.ts`/`.tsx` projects). Self-step `inputs` always hash exact bytes; `AST_EARLY_CUTOFF` prunes the downstream step once `check` passes when upstream public signatures stay identical.

Now run your pipeline speculatively (without committing or pushing anything):

```bash
sumex run
```

Example output on the first cold run:

```text
Sumex Run run_01J... => Passed (1420 ms) | tree=8f2a9c...
Policy: risk=LOW decision=AUTO_MERGE violations=[]
  - check            Passed | cache=CacheHitNone | 1395 ms | exit=0
```

Behind the scenes, Sumex:
1. Extracted your `HEAD` commit + uncommitted `git diff HEAD` into an isolated `VirtualWorkspace` without mutating your working directory or leaking `target/` / `node_modules/`.
2. Evaluated `.sumex/pipeline.ts` in the embedded `16 MiB` `rquickjs` sandbox and cleared pre-run `PolicyEngine` checks.
3. Executed `check` inside an isolated Copy-on-Write directory (`OverlayIsolatedRunner`) and saved the L2 action cache entry in `.sumex-data`.

---

## Step 4 — Witness `0 ms` Exact CAS and AST Early Cutoff

1. **Observe `CacheHitExactCas` (`0 ms`):** Run `sumex run` again immediately without modifying files:

   ```bash
   sumex run
   ```

   ```text
   Sumex Run run_01J... => Passed (12 ms) | tree=8f2a9c...
   Policy: risk=LOW decision=AUTO_MERGE violations=[]
     - check            Passed | cache=CacheHitExactCas | 0 ms | exit=0
   ```

   Because `workdir`, `command`, and every SHA-256 matching `inputs` matched the previous run, Sumex skipped spawning the step completely (`0 ms`).

2. **Observe `CacheHitAstEarlyCutoff` (`0 ms`):** With a downstream step (`app-test`, `depends_on: ["core-test"]`) enabling `ast_early_cutoff: { enabled: true, languages: ["rust"] }` (or `["typescript"]`), add a comment or edit a private function body in an upstream `.rs` / `.ts` / `.tsx` file without changing any `pub` / `export` signature, then re-run `sumex run`:

   ```text
   Sumex Run run_01J... => Passed (18 ms) | tree=3c41e0...
   Policy: risk=LOW decision=AUTO_MERGE violations=[]
     - core-test        Passed | cache=CacheHitNone | 14 ms | exit=0
     - app-test         Passed | cache=CacheHitAstEarlyCutoff | 0 ms | exit=0
   ```

   Upstream bytes changed (`core-test` re-ran to verify the private body edit), yet `sumex-core` confirmed via `tree-sitter` that the sorted upstream public API surface was identical to the last passing run—skipping the downstream consumer in `0 ms`.

3. **Continuous TDD Loop & Other Stages:** Launch the interactive Ratatui TUI, watch uncommitted edits automatically as you code, run post-merge stages locally, or inspect any past run:

   ```bash
   sumex run --tui
   sumex watch
   sumex run --stage post_merge
   sumex status <RUN_ID>
   ```

---

## Next Steps

- Connect Sumex to GitHub PRs (zero webhooks) and AI coding agents over MCP: [Dogfood GitHub App CI/CD & AI Agent MCP Setup](../how-to/github-dogfood-agents.md)
- Scale across remote Kubernetes Pool A workers and Kata Pool B microVMs: [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md)
- Browse exact flags and TypeScript schema definitions: [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md) & [TypeScript Pipeline DSL](../reference/pipeline-sdk.md)
