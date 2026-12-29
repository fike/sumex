# Quickstart: Install, Control Plane & Speculative TUI

<!-- SPDX-License-Identifier: Apache-2.0 -->

This 4-step hands-on tutorial takes you from installation to watching **Exact CAS (`0 ms`)** and **AST Early Cutoff (`0 ms`)** run locally against uncommitted edits. In plain English, **Exact CAS** skips re-running a step whenever its matching files and command are unchanged, and **AST Early Cutoff** skips downstream test suites when only comments or private code changed in an upstream dependency.

> [!NOTE]
> **Prerequisites:** Linux or macOS, `git`, `curl`, an existing Git repository (at least one commit `HEAD` is recommended; unborn-`HEAD` 0-commit repos are also supported via `extra_files`), and free localhost ports `:50051` (gRPC) and `:8080` (HTTP/MCP). Unlike single-shot CLI task runners, Sumex separates a persistent **Control Plane daemon (`sumex-server`)**—which holds your cache (`.sumex-data`) and sandboxes—from lightweight clients (`sumex` CLI/TUI, AI agents over `/mcp`, and GitHub PRs). For a conceptual overview, read [From GitHub Actions to Sumex: Core Concepts](../explanation/from-ci-to-sumex.md).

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

If you installed into `~/.local/bin`, ensure it is on your `$PATH` and confirm both binaries are ready:

```bash
export PATH="$HOME/.local/bin:$PATH"
sumex --version && sumex-server --version
```

### Option B: `cargo-binstall` (from GitHub Releases)

*(Crates are not published on crates.io yet; pass `--git` so `cargo-binstall` resolves release archives directly from GitHub.)*

```bash
cargo binstall --git https://github.com/fike/sumex sumex-cli
cargo binstall --git https://github.com/fike/sumex sumex-server   # Installs both sumex-server and sumex-worker
```

### Option C: Build From Source

Requires Rust `1.98+` (edition `2024`) and `protobuf-compiler` (plus optional `fuse-overlayfs` for native Copy-on-Write `--runner overlay` or `firecracker` + `/dev/kvm` for `--runner firecracker`; contributor verification tools are listed in [`CONTRIBUTING.md`](https://github.com/fike/sumex/blob/main/CONTRIBUTING.md)):

```bash
cargo build --release --locked -p sumex-cli -p sumex-server
```

*Optional IDE IntelliSense:* Install `@sumex/sdk` in your project (`npm install -D @sumex/sdk`) only if you want TypeScript editor autocompletion for `.sumex/pipeline.ts`. `sumex-server` transpiles TypeScript in memory via embedded `oxc` + `rquickjs` and never spawns Node.js.

---

## Step 2 — Terminal 1: Start the Control Plane (`sumex-server`)

Inside the Git repository you want to test, add `.sumex-data/` to `.gitignore` (or pass `--data-dir /tmp/sumex-data`) so cache files are never staged as untracked changes, then start `sumex-server` in a dedicated terminal (`--runner overlay` uses `fuse-overlayfs` on Linux with automatic filtered-copy fallback on macOS):

```bash
sumex-server \
  --repo-root . \
  --runner overlay \
  --data-dir .sumex-data
```

*(If you built from source, invoke `./target/release/sumex-server`.)* `sumex-server` stays running in the foreground on gRPC `:50051` and HTTP/MCP `:8080`. Open **Terminal 2** and verify liveness:

```bash
curl -s http://127.0.0.1:8080/healthz
# {"service":"sumex-server","status":"ok","version":"0.2.0"}
```

*(Press `Ctrl+C` in Terminal 1 whenever you want to stop `sumex-server`; `.sumex-data/` is local cache state you can delete safely anytime.)*

---

## Step 3 — Terminal 2: Initialize `.sumex/pipeline.ts` & Execute Cold

Inside the same Git repository, generate a starter pipeline:

```bash
sumex init
```

*(Building an AI-agent workflow too? Add `--agents` later when you want Sumex to install its 5 CI/CD skills and MCP configs—see [Next Steps](#next-steps) and the warning in [Sumex Agent Pack](https://github.com/fike/sumex/blob/main/integrations/agent-pack/README.md).)*

`sumex init` auto-detects project manifests (`Cargo.toml`, `package.json`/`tsconfig.json`, `go.mod`, `pyproject.toml`/`pytest.ini`/`requirements.txt`, `pom.xml`, `build.gradle`/`build.gradle.kts`, or falls back to a safe generic smoke step) and writes `.sumex/pipeline.ts` (for example, a **Rust/Cargo** repo produces):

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

- **Using TypeScript/Node, Go, Python, any shell command, or migrating from GitHub Actions?** Swap `command` / `inputs` / `distiller` in `.sumex/pipeline.ts` (examples below), or run `sumex import-gha --workflow .github/workflows/ci.yml --out .sumex/pipeline.ts`:

  ```ts
  // Any repo (5-second language-agnostic smoke test)
  step("smoke", { command: ["echo", "hello from sumex"], inputs: ["README.md"] })
  // TypeScript / Node.js example
  step("test", { command: ["npm", "test"], inputs: ["package*.json", "src/**/*.ts"], distiller: "tsc" })
  // Go example
  step("test", { command: ["go", "test", "./..."], inputs: ["go.mod", "go.sum", "**/*.go"], distiller: "go" })
  // Python example
  step("test", { command: ["pytest", "-q"], inputs: ["pyproject.toml", "**/*.py"], distiller: "pytest" })
  ```

> [!IMPORTANT]
> If you customize the stack or add a new language later, update `.sumex/pipeline.ts` (or run `sumex import-gha`) before calling `sumex run`. You can also run `sumex doctor` anytime to verify Git, auth/TLS, runners, and server connectivity.

Now run your pipeline speculatively (without committing or pushing anything):

```bash
sumex run
```

Example output on the first cold run:

```text
Sumex Run run_01J... => PASSED (1420 ms) | tree=8f2a9c...
Policy: risk=LOW decision=AUTO_MERGE blast_radius=0.00 violations=none
  - check            PASSED | cache=NONE | 1395 ms | exit=0
```

How to read that summary:
- **`tree=8f2a9c...`**: Content-addressed digest of the materialized virtual workspace (`HEAD` + uncommitted diff + untracked files, excluding `.git`, `target`, `node_modules`, and `.sumex-data`).
- **`Policy: risk=LOW decision=AUTO_MERGE blast_radius=0.00`**: Pre-execution guardrail verdict meaning low risk with no human review escalation required—**automatic merging is opt-in via `--auto-merge-mode` (default `disabled`)**. Creating or modifying `.sumex/pipeline.ts` unconditionally triggers `HIGH / HUMAN_REVIEW_REQUIRED` (`PIPELINE_MODIFIED`, Blast Radius `>= 0.50`) regardless of `actor.kind` until committed.
- **`cache=NONE`**: Cold execution inside an isolated workspace (`OverlayIsolatedRunner`); cached runs emit canonical `EXACT_CAS` / `AST_EARLY_CUTOFF` labels matching the `/mcp` JSON schema (also available via `sumex run --json` and `sumex status <RUN_ID> --json`).

---

## Step 4 — Witness `0 ms` Exact CAS and AST Early Cutoff

1. **Observe `EXACT_CAS` (`0 ms`):** Run `sumex run` again immediately without modifying files:

   ```bash
   sumex run
   ```

   ```text
   Sumex Run run_01J... => PASSED (12 ms) | tree=8f2a9c...
   Policy: risk=LOW decision=AUTO_MERGE blast_radius=0.00 violations=none
     - check            PASSED | cache=EXACT_CAS | 0 ms | exit=0
   ```

   Because `workdir`, `command`, and every SHA-256 matching `inputs` matched the previous run, Sumex skipped spawning the step completely (`0 ms`).

2. **Observe `AST_EARLY_CUTOFF` (`0 ms`):** Create two tiny TypeScript scratch files in your repo to act as a minimal upstream library (`src/core/math.ts`) and downstream consumer (`src/app/index.ts`). Notice the explicit `: number` return type—TypeScript requires explicit return types on exported functions for AST early cutoff to prove safety:

   ```bash
   mkdir -p src/core src/app
   cat <<'EOF' > src/core/math.ts
   export function add(a: number, b: number): number {
     return a + b;
   }
   EOF
   cat <<'EOF' > src/app/index.ts
   import { add } from "../core/math";
   export const total: number = add(2, 3);
   EOF
   ```

   *(You do **not** need `git add` or `git commit`—`sumex run` automatically includes non-ignored untracked files via `extra_files`.)*

   Now replace `.sumex/pipeline.ts` with a two-step `core-test -> app-test` DAG (using `["true"]` so this works even without Node/Jest installed; swap in your real test command if available):

   ```ts
   import { definePipeline, step } from "@sumex/sdk";

   export default definePipeline({
     name: "ast-demo",
     steps: [
       step("core-test", {
         command: ["true"], // Replace with e.g. ["npm", "test", "--prefix", "packages/core"]
         inputs: ["src/core/**/*.ts"],
       }),
       step("app-test", {
         depends_on: ["core-test"],
         command: ["true"], // Replace with your downstream consumer test command
         inputs: ["src/app/**/*.ts"],
         interface_inputs: ["src/core/**/*.ts"],
         ast_early_cutoff: { enabled: true, languages: ["typescript"] }, // Or ["rust"] for **/*.rs
       }),
     ],
   });
   ```

   Run `sumex run` once to warm the cache. Next, add an internal comment or change the private implementation inside `src/core/math.ts` without modifying its `export function add(a: number, b: number): number` signature, then re-run `sumex run`:

   ```bash
   cat <<'EOF' > src/core/math.ts
   export function add(a: number, b: number): number {
     // internal comment + local variable; public signature unchanged
     const sum = a + b;
     return sum;
   }
   EOF
   sumex run
   ```

   ```text
   Sumex Run run_01J... => PASSED (18 ms) | tree=3c41e0...
   Policy: risk=LOW decision=AUTO_MERGE blast_radius=0.00 violations=none
     - core-test        PASSED | cache=NONE | 14 ms | exit=0
     - app-test         PASSED | cache=AST_EARLY_CUTOFF | 0 ms | exit=0
   ```

   Upstream bytes changed (`core-test` re-ran to verify the private body edit), yet `sumex-core` confirmed via `tree-sitter` that the sorted upstream `export` surface matched the last passing run—skipping `app-test` in `0 ms`.

3. **Continuous TDD Loop & Terminal User Interface (TUI):**

   ```bash
   sumex run --tui            # Interactive Terminal User Interface (press q, Esc, or Ctrl+C to quit)
   sumex run --json           # Machine-readable JSON output matching MCP `submit_patch`
   sumex watch                # Auto-rerun whenever uncommitted files change (Ctrl+C to stop)
   sumex run --stage post_merge  # Runs steps declaring stage: "post_merge"
   sumex status <RUN_ID> --json  # Re-inspect any run_01J... ID printed by `sumex run`
   sumex doctor               # Verify local prerequisites, auth/TLS, runners & server health
   ```

---

## Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| `sumex-server: command not found` | Ran `install.sh` without `--components all`, or `~/.local/bin` missing from `$PATH` | Run `bash install.sh --components all` and `export PATH="$HOME/.local/bin:$PATH"` |
| `failed to connect to http://127.0.0.1:50051` | Terminal 1 `sumex-server` is not running (or ports `:50051`/`:8080` differ) | Start `sumex-server` in Terminal 1, or pass `--server http://<host>:<port>` |
| `cargo: No such file` / `could not find Cargo.toml` | Running the default Rust starter in a non-Rust repository | Update `command`/`inputs` in `.sumex/pipeline.ts` or run `sumex import-gha` |
| `Policy: risk=HIGH decision=HUMAN_REVIEW_REQUIRED` on first run | Any uncommitted `.sumex/` edit (including `sumex init` or `sumex init --agents`) unconditionally escalates (`PIPELINE_MODIFIED`, Blast Radius `>= 0.50`) | Expected governance escalation; commit your setup files so subsequent diffs return `LOW / AUTO_MERGE` |
| `sumex doctor` warns about `apparmor_restrict_unprivileged_userns=1` | Ubuntu 24.04/26.04 restricts unprivileged user namespaces | Default `--kernel-isolation best-effort` degrades namespaces cleanly while keeping Landlock/`seccomp`/cgroups; `--kernel-isolation strict` fails closed unless an AppArmor profile allows `userns` |

---

## Next Steps

- Connect Sumex to GitHub PRs (zero webhooks) and AI coding agents over MCP (`sumex init --agents`): [Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](../how-to/github-dogfood-agents.md)
- Scale across remote Kubernetes Pool A workers and Kata Pool B microVMs: [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md)
- Browse exact flags and TypeScript schema definitions: [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md) & [TypeScript Pipeline DSL](../reference/pipeline-sdk.md)
