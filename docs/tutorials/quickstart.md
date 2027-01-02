# Quickstart: Install, Control Plane & Speculative TUI

<!-- SPDX-License-Identifier: Apache-2.0 -->

This 4-step tutorial takes you from installation to watching **Exact CAS (`0 ms`)** and **AST Early Cutoff (`0 ms`)** run locally on uncommitted edits—without committing or pushing. **Exact CAS** skips unchanged steps; **AST Early Cutoff** skips downstream tests when only comments or private code change upstream.

> [!NOTE]
> **Prerequisites:** Linux or macOS, `git`, `curl`, a Git repo (one commit `HEAD` recommended; 0-commit repos work via `extra_files`), and free localhost ports `:50051` (gRPC) and `:8080` (HTTP, MCP, `/ui`). Sumex pairs one warm **Control Plane daemon (`sumex-server`)** holding your cache (`.sumex-data/`) with lightweight clients (`sumex` CLI/TUI, `/ui`, `/mcp`). New to Sumex terms? Read [From GitHub Actions to Sumex](../explanation/from-ci-to-sumex.md).

```text
  Terminal 2: sumex CLI / TUI   ──┐
  Browser:    localhost:8080/ui ──┼──► Terminal 1: sumex-server (cache + policy + sandbox)
  AI Agent:   localhost:8080/mcp ─┘
```

---

## Step 1 — Install Binaries

Pre-built Sumex binaries require neither **Rust** nor **Node.js**.

### Option A: SHA-256 Verified Installer (Recommended)

Verifies `SHA256SUMS` digests before extracting `sumex`, `sumex-server`, and `sumex-worker`:

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh \
  -o install.sh
bash install.sh --components all
```

*(Omit `--components all` for the `sumex` CLI only, or pass `--install-dir /usr/local/bin`.)* Ensure `~/.local/bin` is on `$PATH` and check versions:

```bash
export PATH="$HOME/.local/bin:$PATH"
sumex --version && sumex-server --version
```

### Option B: `cargo-binstall` (from GitHub Releases)

*(Crates are not on crates.io yet; `--git` resolves archives directly from GitHub Releases.)*

```bash
cargo binstall --git https://github.com/fike/sumex sumex-cli
cargo binstall --git https://github.com/fike/sumex sumex-server   # Includes sumex-worker
```

<details>
<summary><strong>Option C: Build From Source (Rust 1.98+ / Edition 2024)</strong></summary>

Requires Rust `1.98+`, `protobuf-compiler`, and a C/C++ toolchain with `cmake` (contributor checks live in [`CONTRIBUTING.md`](https://github.com/fike/sumex/blob/main/CONTRIBUTING.md)):

```bash
cargo build --release --locked -p sumex-cli -p sumex-server
```

</details>

*Optional IDE autocomplete:* Install `@sumex/sdk` from the attested `sumex-sdk-<version>.tgz` tarball attached to every GitHub Release (`npm install -D <release-tgz-url>`). Publishing to `npmjs.com` (`npm install -D @sumex/sdk`) is opt-in via npm Trusted Publishing (OIDC). `sumex-server` never spawns Node.js.

---

## Step 2 — Terminal 1: Start the Control Plane (`sumex-server`)

Inside your Git repository, ignore `.sumex-data/` first so cache files never appear as untracked changes, then start `sumex-server` (`--runner overlay` uses copy-on-write on Linux with automatic copy fallback on macOS):

```bash
grep -qxF '.sumex-data/' .gitignore 2>/dev/null || echo '.sumex-data/' >> .gitignore
sumex-server \
  --repo-root . \
  --runner overlay \
  --data-dir .sumex-data
```

*(Built from source? Run `./target/release/sumex-server`.)* `sumex-server` binds gRPC `:50051` and HTTP/MCP/UI `:8080`.

In **Terminal 2**, check readiness with `sumex doctor` (or curl `/healthz`):

```bash
sumex doctor
curl -s http://127.0.0.1:8080/healthz
# {"service":"sumex-server","status":"ok","version":"0.3.0"}
```

You can also open **`http://127.0.0.1:8080/ui`** in a browser right away—locally with no auth token configured, the embedded 8-tab **Web Run Inspector** works zero-config. *(Press `Ctrl+C` in Terminal 1 to stop; `.sumex-data/` can be deleted safely anytime.)*

---

## Step 3 — Terminal 2: Create `.sumex/pipeline.ts` & Run Cold

Generate a starter pipeline in the same Git repository:

```bash
sumex init
sumex validate
```

*(Want AI agent integration later? `sumex init --agents` additionally writes MCP configs and 5 CI/CD skills—see [Next Steps](#next-steps).)*

`sumex init` detects `Cargo.toml`, `package.json`/`tsconfig.json`, `go.mod`, `pyproject.toml`/`pytest.ini`/`requirements.txt`, `pom.xml`, or `build.gradle(.kts)` (falling back to a generic smoke step) and creates `.sumex/pipeline.ts`. For a **Rust/Cargo** repo:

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

Other quick step presets (or migrate YAML with `sumex import-gha --workflow .github/workflows/ci.yml --out .sumex/pipeline.ts`):

```ts
step("smoke", { command: ["echo", "hello from sumex"], inputs: ["README.md"] })
step("test", { command: ["npm", "test"], inputs: ["package*.json", "src/**/*.ts"], distiller: "tsc" })
step("test", { command: ["go", "test", "./..."], inputs: ["go.mod", "go.sum", "**/*.go"], distiller: "go" })
step("test", { command: ["pytest", "-q"], inputs: ["pyproject.toml", "**/*.py"], distiller: "pytest" })
```

Now run `sumex run` while `.sumex/pipeline.ts` is still untracked:

```bash
sumex run
```

```text
Sumex Run run_01J... => PASSED (1420 ms) | tree=8f2a9c...
Policy: risk=HIGH decision=HUMAN_REVIEW_REQUIRED blast_radius=0.55 violations=PIPELINE_MODIFIED
  - check            PASSED | cache=NONE | 1395 ms | exit=0
```

> [!IMPORTANT]
> **Why did `HUMAN_REVIEW_REQUIRED` appear—and what does `AUTO_MERGE` mean?**
> Any uncommitted change under `.sumex/` (including running `sumex init`) **always** escalates to `HIGH / HUMAN_REVIEW_REQUIRED (PIPELINE_MODIFIED)` so pipeline definitions cannot silently change. Local `AUTO_MERGE` is only a **policy verdict**—Sumex **never** runs `git merge` or `git push` unless you explicitly enable `--auto-merge-mode`.

Commit `.sumex/pipeline.ts` (and `.gitignore`) to establish your clean baseline, then re-run `sumex run`:

```bash
git add .gitignore .sumex/pipeline.ts && git commit -m "chore: add Sumex pipeline"
sumex run
```

```text
Sumex Run run_01J... => PASSED (12 ms) | tree=8f2a9c...
Policy: risk=LOW decision=AUTO_MERGE blast_radius=0.00 violations=none
  - check            PASSED | cache=EXACT_CAS | 0 ms | exit=0
```

Notice two things:
- **`tree=8f2a9c...`**: SHA-256 digest of your virtual workspace (`HEAD` + uncommitted diff + untracked files, excluding `.git`, `.sumex-data`, build `target`, and `node_modules`).
- **`cache=EXACT_CAS | 0 ms`**: Because `workdir`, `command`, and matching `inputs` matched the previous passing run, Sumex skipped spawning the step completely.

---

## Step 4 — Witness `0 ms` AST Early Cutoff (Disposable Scratch Repo)

Run this demo inside a **temporary directory** so it never modifies your real repository. Start a quick scratch repo with an upstream file (`src/core/math.ts`) and consumer (`src/app/index.ts`):

```bash
DEMO_DIR="$(mktemp -d)"
cd "$DEMO_DIR" && git init -q && git config user.name "Demo" && git config user.email "demo@example.com"
mkdir -p .sumex src/core src/app
cat <<'EOF' > src/core/math.ts
export function add(a: number, b: number): number {
  return a + b;
}
EOF
cat <<'EOF' > src/app/index.ts
import { add } from "../core/math";
export const total: number = add(2, 3);
EOF
cat <<'EOF' > .sumex/pipeline.ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "ast-demo",
  steps: [
    step("core-test", { command: ["true"], inputs: ["src/core/**/*.ts"] }),
    step("app-test", {
      depends_on: ["core-test"],
      command: ["true"],
      inputs: ["src/app/**/*.ts"],
      interface_inputs: ["src/core/**/*.ts"],
      ast_early_cutoff: { enabled: true, languages: ["typescript"] },
    }),
  ],
});
EOF
git add . && git commit -qm "init ast demo"
```

Start a temporary server on alternate ports (`:50052`/`:8081`) or point your existing server at `$DEMO_DIR`:

```bash
sumex-server --repo-root "$DEMO_DIR" --data-dir "$DEMO_DIR/.sumex-data" \
  --grpc-addr 127.0.0.1:50052 --http-addr 127.0.0.1:8081 --runner overlay &
DEMO_PID=$!
sleep 1
sumex run --server http://127.0.0.1:50052   # Warm run (core-test & app-test execute)
```

Now edit only a comment and private variable inside `src/core/math.ts` (keeping `export function add(a: number, b: number): number` unchanged), then run again:

```bash
cat <<'EOF' > src/core/math.ts
export function add(a: number, b: number): number {
  // private edit; exported signature unchanged
  const sum = a + b;
  return sum;
}
EOF
sumex run --server http://127.0.0.1:50052
```

```text
Sumex Run run_01J... => PASSED (18 ms) | tree=3c41e0...
Policy: risk=LOW decision=AUTO_MERGE blast_radius=0.00 violations=none
  - core-test        PASSED | cache=NONE | 14 ms | exit=0
  - app-test         PASSED | cache=AST_EARLY_CUTOFF | 0 ms | exit=0
```

`core-test` re-ran because `src/core/math.ts` bytes changed, while `sumex-core` proved via `tree-sitter` that its public `export` surface did not change—skipping `app-test` in `0 ms`. Clean up cleanly:

```bash
kill "$DEMO_PID" 2>/dev/null || true
cd - >/dev/null && rm -rf "$DEMO_DIR"
```

---

## Everyday `v0.3.0` CLI & TUI Commands

```bash
sumex run --tui                # Interactive TUI (press q, Esc, or Ctrl+C to quit)
sumex watch --tui              # Live auto-rerun on file save with scrollable TUI
sumex run --json               # Machine-readable JSON matching MCP `submit_patch`
sumex runs                     # List recent runs stored in SQLite
sumex logs <RUN_ID>            # Print secret-redacted step logs
sumex finops                   # View cache hits, tokens saved, and loop telemetry
sumex status <RUN_ID> --json   # Re-inspect any `run_01J...` ID
sumex validate                 # Validate `.sumex/pipeline.ts` inside `oxc` + `rquickjs`
sumex doctor                   # Check Git, auth/TLS, sandboxes, and server reachability
```

Also visit **`http://127.0.0.1:8080/ui`** for the 8-tab browser Run Inspector (`Runs`, `Run Detail`, `FinOps`, `Cluster`, `Queue`, `Poller`, `Scheduler`, `Audit`).

---

## Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| `sumex-server: command not found` | Ran `install.sh` without `--components all`, or `~/.local/bin` missing from `$PATH` | Run `bash install.sh --components all` and `export PATH="$HOME/.local/bin:$PATH"` |
| `Address already in use` on `:50051` or `:8080` | Another `sumex-server` or local service holds those ports | Pass `--grpc-addr 127.0.0.1:50052 --http-addr 127.0.0.1:8081` (and `sumex run --server http://127.0.0.1:50052`) |
| `failed to connect to http://127.0.0.1:50051` | Terminal 1 `sumex-server` is stopped or uses a different port | Start `sumex-server` in Terminal 1 or pass `--server http://<host>:<port>` |
| `not a git repository` or missing `.sumex-data/` ignore | Running outside a Git repo or `.sumex-data/` shows up in `git status` | Run `git init` (or pass `--data-dir /tmp/sumex-data`) and add `.sumex-data/` to `.gitignore` |
| macOS or container lacks `fuse-overlayfs` | FUSE is unavailable in the environment | `--runner overlay` falls back automatically to filtered workspace copy; pass `--runner local` if preferred |
| `Policy: risk=HIGH decision=HUMAN_REVIEW_REQUIRED` | Uncommitted edit under `.sumex/` (e.g. `sumex init` or `--agents`) | Expected governance escalation; commit `.sumex/` so future code edits return `LOW / AUTO_MERGE` |
| `sumex doctor` warns `apparmor_restrict_unprivileged_userns=1` | Ubuntu 24.04/26.04 restricts unprivileged user namespaces | Default `--kernel-isolation best-effort` degrades namespaces while keeping Landlock/`seccomp`/cgroups |

---

## Next Steps

- Connect GitHub PRs (zero webhooks) and AI coding agents over MCP (`sumex init --agents`): [Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](../how-to/github-dogfood-agents.md)
- Scale across Kubernetes Pool A workers and Kata Pool B microVMs: [Docker Compose, Multi-Tier Kubernetes & Helm](../how-to/distributed-kubernetes.md)
- Explore exact flags and SDK types: [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md) & [TypeScript Pipeline DSL](../reference/pipeline-sdk.md)
