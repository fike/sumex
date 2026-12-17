# From GitHub Actions to Sumex: Core Concepts

<!-- SPDX-License-Identifier: Apache-2.0 -->

If you already operate **GitHub Actions**, **GitLab CI**, **Jenkins**, **Tekton**, or **Bazel/Nx**, Sumex introduces a different execution model rather than just another YAML runner. This guide maps your existing CI/CD mental model to Sumex so every concept in the rest of the documentation fits together immediately.

---

## 1. Three Fundamental Shifts from Traditional CI/CD

### Shift 1 — Trigger Model: Diff-First + Zero-Webhook Polling vs. Commit-Push-Webhook

Traditional CI only wakes up *after* you commit, push a branch to GitHub, and wait for an inbound webhook to boot an isolated VM.

Sumex flips that model by keeping a warm **Control Plane (`sumex-server`)** fed by **three triggers into the exact same pipeline DAG**:

1. **Human terminal diffs (`sumex run`, `sumex watch`):** Streams only your uncommitted `git diff HEAD` over gRPC, evaluating changes before you even create a commit.
2. **AI coding agent patches (`POST /mcp` -> `submit_patch`):** Lets agents validate candidate edits over Model Context Protocol without polluting Git branches or burning PR CI queues.
3. **GitHub Pull Requests, merges & releases (Outbound ETag Poller):** Polls GitHub strictly outbound using conditional `If-None-Match` ETags (`304 Not Modified` responses do not count against GitHub API rate-limit quota) and posts native per-step GitHub Check Runs and inline diff annotations with **zero inbound ports or public webhooks**.

### Shift 2 — Caching & State: `0 ms` Action + AST Cutoff vs. Ephemeral VM + Tarball Cache

In GitHub Actions, `actions/cache` restores directories (`~/.cargo`, `node_modules`) into a brand-new VM—and the runner *still* spends `10–22 s` booting the VM, running `actions/checkout`, unpacking archives, and re-invoking tests (`87%–96%` pure overhead on warm Go microservices in the [CharlesCD benchmark](../BENCHMARK-CHARLESCD.md)).

Sumex combines three complementary layers:

- **`EXACT_CAS` (`0 ms` step skip):** A Bazel/Nx-style Control Plane **L2 Action Cache**. Sumex hashes `(step_id, workdir, command, matching input file SHA-256s)`. If inputs and command match a prior run, Sumex replays the outcome without spawning a process at all.
- **`AST_EARLY_CUTOFF` (`0 ms` semantic skip):** For `rust` (`.rs`) and `typescript` (`.ts` / `.tsx`), `sumex-core` uses `tree-sitter` to hash sorted upstream public API signatures (`pub` / `export` items) across `depends_on` / `interface_inputs` boundaries while always hashing a step's own `inputs` by exact bytes. When upstream steps pass after comment, formatting, or private-body edits without changing upstream public signatures, downstream steps with `ast_early_cutoff` skip in `0 ms`.
- **`L1 CAS Delta Sync` (`~4.4 ms` remote materialization):** When an uncached step runs on a remote Kubernetes Pod (`Pool A`), the worker reuses its isolated local `emptyDir` / NVMe blob cache (`L1CasStore`) and fetches only changed SHA-256 file blobs over gRPC (`FetchBlobs`)—no `git clone` and no shared `ReadWriteMany` NFS/EFS volumes.

### Shift 3 — Pipeline Config & Output: Hermetic TypeScript + Distilled JSON vs. YAML + Raw Logs

- **Pipeline as Code without Node.js:** `.sumex/pipeline.ts` gives editors full TypeScript autocomplete via optional `@sumex/sdk`, while `sumex import-gha` translates existing `.github/workflows/*.yml` `run:` jobs. At runtime, `sumex-server` transpiles TypeScript via `oxc` and evaluates it in an embedded `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout, zero host filesystem/network APIs)—delivering Starlark-class determinism without installing Node.js, Bun, or Deno.
- **Keep full logs, return compact diagnostics:** Full secret-scrubbed stdout/stderr is always persisted in CAS and posted to GitHub Check Runs. In parallel, `sumex-distill` extracts structured error JSON + source snippets (`cargo`, `tsc`, `pytest`, `go`, `sarif`, generic), reducing tokens sent to TUI humans and MCP agents by **>80%–98%**.

---

## 2. Three Ways Teams Adopt Sumex

You do not need an all-or-nothing migration on day one:

1. **Local Pre-Commit Accelerator:** Keep GitHub Actions as-is and run `sumex-server` + `sumex watch` locally so developers verify polyglot changes in `<1 s` before pushing.
2. **AI Agent Sandbox Gate:** Connect Claude Code, Cursor, or IDE agents to `POST /mcp` so agents iterate against real compiler/test feedback via `submit_patch` instead of running destructive host shell commands or pushing broken WIP commits.
3. **100% Self-Hosted GitHub Control Plane:** Configure a GitHub App (webhooks disabled), migrate workflows with `sumex import-gha`, remove `.github/workflows/*.yml`, and let `sumex-server` drive `pre_pr`, `post_merge`, `release`, and `scheduled` stages end to end.

---

## 3. Traditional CI/CD -> Sumex Mental-Model Map

| Familiar CI/CD Concept (GitHub Actions / GitLab / Tekton) | Sumex Equivalent | What Changes in Practice |
| :--- | :--- | :--- |
| `.github/workflows/*.yml` | `.sumex/pipeline.ts` | Type-checked TypeScript DAG evaluated in a deterministic embedded `rquickjs` sandbox; `sumex import-gha` converts YAML `run:` steps, `needs:`, `working-directory`, and `cron` |
| `git commit && git push` webhook | `sumex run` / `sumex watch` / MCP `submit_patch` / ETag poller | Same pipeline executes on uncommitted diffs, agent patches, or GitHub PR/push/tag events behind a firewall |
| `actions/checkout` into a clean VM | `VirtualWorkspace` (`WorkspaceFileIndex`) | Server extracts `git archive <base_commit>` into an isolated `TempDir`, applies `unified_diff`, excludes `.git`/`target`/`node_modules`, and indexes regular files by SHA-256 |
| `actions/cache` (directory tarballs) | `EXACT_CAS` + `AST_EARLY_CUTOFF` + `ToolchainCacheLayout` | Skip unchanged/private-edit steps in `0 ms`; pair with persistent Go/Cargo/Maven/npm/Bun/`uv`/pip/Playwright caches on warm Pool A workers |
| `jobs.<id>.needs` | `depends_on: [...]` & `parallel([...])` | Topological DAG waves execute concurrently and short-circuit downstream waves when an upstream wave fails |
| `on: [pull_request, push, release, schedule]` | `stage`: `"pre_pr"`, `"post_merge"`, `"release"`, `"scheduled"`, `"eval"` | Single pipeline file selects steps per lifecycle stage (open PRs run `pre_pr`; default-branch pushes run `pre_pr` + `post_merge`; `v*` tags run `release`) |
| Ephemeral runner VM / Tekton Pod | Risk-tiered `--runner` (`overlay`, `firecracker`, `hybrid`, `cluster` Pool A, `k8s-sandbox` Pool B) | Routine `pre_pr` loops run in `4.4–8.4 ms` via OverlayFS or warm Pool A Pods; `HIGH`-risk diffs and `release` builds isolate inside single-use Firecracker or Kata microVMs (`~53 ms`) |
| `CODEOWNERS` on `.github/workflows/` + secret scanners + `attest-build-provenance` | `PolicyEngine` + `SecretVault` + in-toto SLSA v1.0 + `audit.jsonl` | Hard-blocks leaked credentials pre-run, catches deleted tests/suppressions (`Test Integrity Delta`), scrubs secrets before CAS writes, and logs hash-chained provenance |
| Raw 10,000-line ANSI build logs | `sumex-distill` + GitHub Checks Annotations | Preserves full scrubbed logs in CAS while returning structured compiler/test JSON (`>80%–98%` smaller) and up to 50 inline PR diff annotations |

---

## 4. Two Meanings of "Speculative" in Sumex

Traditional merge-queue tools (GitHub Merge Queue, Bors, Aviator) use *speculative execution* exclusively for parallelizing stacked PR merges. Sumex uses the word in two distinct, complementary ways:

1. **Pre-Commit Patch Speculation (default for `sumex run`, `sumex watch`, MCP `submit_patch`):** Validating *what would happen if a diff were applied* (`VirtualWorkspace` + DAG + `PolicyEngine`) without creating a Git commit, branch, or push.
2. **Optimistic Concurrency Control Merge Queue (`SpeculativeMergeQueue`, opt-in via `speculative_queue: true`):** When concurrent patches queue up (visible via `GET /queue`), Sumex plans speculative prefix batches `[P1]`, `[P1+P2]`, `[P1+P2+P3]` with touched-path conflict flags (`O(T + log N)` instead of `O(N * T)`), automatically ejecting a failing patch in the middle and resetting downstream batches cleanly.

---

## 5. Lifecycle of a Patch in 5 Steps

```text
  [1] Patch / Poll          Uncommitted diff (CLI), unified diff (/mcp), or GitHub ETag poll
         │
         ▼
  [2] Virtualize & Plan     Extract base_commit -> apply diff -> oxc/rquickjs DAG waves
         │
         ▼
  [3] Pre-Run Policy        PolicyEngine: secret hard-block, .sumex/ trust check, Blast Radius
         │
         ▼
  [4] Cache or Execute      0 ms EXACT_CAS / AST_EARLY_CUTOFF hit, or Overlay / Pool A / Kata Pool B
         │
         ▼
  [5] Scrub & Report        SecretVault log scrub -> CAS + SLSA v1.0 + audit.jsonl -> Check Runs / JSON
```

> [!TIP]
> Ready to see `ExactCas` (`0 ms`) and `AstEarlyCutoff` (`0 ms`) live on your own machine? Continue with [Quickstart: Install, Control Plane & Speculative TUI](../tutorials/quickstart.md) or browse the [Glossary of Sumex Terms](../reference/glossary.md).
