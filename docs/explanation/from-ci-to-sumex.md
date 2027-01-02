# From GitHub Actions to Sumex: Core Concepts

<!-- SPDX-License-Identifier: Apache-2.0 -->

If you already operate **GitHub Actions**, **GitLab CI**, **Jenkins**, **Tekton**, or **Bazel/Nx**, Sumex introduces a different execution model rather than just another YAML runner. This guide maps your existing CI/CD mental model to Sumex so every concept in the rest of the documentation fits together immediately. *(Looking for the first-principles "why?" behind Speculative CI/CD, DAGs, TypeScript-over-YAML, CAS, ASTs, Risk-Tiered Isolation, and MicroVMs? Read [Why Sumex Uses These Technologies](./why-these-technologies.md) next.)*

---

## 1. Three Fundamental Shifts from Traditional CI/CD

### Shift 1 — Trigger Model: Diff-First + Zero-Webhook Polling vs. Commit-Push-Webhook

Traditional CI only wakes up *after* you commit, push a branch to GitHub, and wait for an inbound webhook to boot an isolated VM.

Sumex flips that model by keeping a warm **Control Plane (`sumex-server`)** fed by **three triggers into the exact same pipeline DAG**:

1. **Human terminal diffs (`sumex run`, `sumex watch`):** Streams only your uncommitted `git diff HEAD` over **gRPC** (a fast binary RPC protocol), evaluating changes before you even create a commit.
2. **AI coding agent patches (`POST /mcp` -> `submit_patch`):** Lets agents validate candidate edits over Model Context Protocol without polluting Git branches or burning PR CI queues.
3. **GitHub Pull Requests, merges & releases (Outbound ETag Poller):** Polls GitHub strictly outbound using conditional `If-None-Match` ETags (`304 Not Modified` responses do not count against GitHub API rate-limit quota) and posts native per-step GitHub Check Runs and inline diff annotations with **zero inbound ports or public webhooks**.

### Shift 2 — Caching & State: `0 ms` Action + AST Cutoff vs. Ephemeral VM + Tarball Cache

In GitHub Actions, `actions/cache` restores directories (`~/.cargo`, `node_modules`) into a brand-new VM—and the runner *still* spends `10–22 s` booting the VM, running `actions/checkout`, unpacking archives, and re-invoking tests (`87%–96%` pure overhead on warm Go microservices in the [CharlesCD benchmark](../BENCHMARK-CHARLESCD.md)).

Sumex instead builds on **Content-Addressed Storage (CAS)**—storing immutable files by SHA-256 digest and pairing them with an Action Cache, the same core pattern behind Git objects and Bazel/REAPI ([What Is CAS?](./why-these-technologies.md#4-what-is-content-addressed-storage-cas--and-why-build-ci-on-it))—across three complementary layers:

- **`EXACT_CAS` (`0 ms` step skip):** A Bazel/Nx-style Control Plane **L2 Action Cache**—think of it like a memoization cache for CI steps. Sumex hashes `(step_id, workdir, command, matching input file SHA-256s)`. If inputs and command match a prior run, Sumex replays the outcome without spawning a process at all.
- **`AST_EARLY_CUTOFF` (`0 ms` semantic skip):** Across Rust, TypeScript/TSX, Python, Go, and Java, `tree-sitter` hashes sorted upstream public signatures (`depends_on` / `interface_inputs`) while always hashing self-step `inputs` by exact bytes. Untouched edits skip every step (`0.09–0.34 s`); comment edits inside an upstream library rebuild that library while downstream tests skip in `0 ms` (`8.46–9.68 s` on CharlesCD).
- **`L1 CAS Delta Sync` (`~5.6 ms` remote materialization):** Just like a CPU has fast **L1 cache** inside each core backed by shared **L2 cache**, Sumex keeps a global **L2 Control Plane CAS** on `sumex-server` and an isolated local **L1 blob cache (`L1CasStore`)** inside each worker Pod (`emptyDir`/NVMe). On a miss, `StepManifestFilter` sends only declared inputs and `sumex-worker` fetches missing SHA-256 blobs over gRPC (`3.2×` fewer cold blobs, zero `RWX` NFS).

### Shift 3 — Pipeline Config & Output: Hermetic TypeScript + Distilled JSON vs. YAML + Raw Logs

- **Pipeline as Code without Node.js:** `.sumex/pipeline.ts` gives editors full TypeScript autocomplete via optional `@sumex/sdk`, while `sumex import-gha` translates existing `.github/workflows/*.yml` `run:` jobs. At runtime, `sumex-server` transpiles TypeScript via `oxc` and evaluates it in an embedded `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout, zero host filesystem/network APIs)—delivering hermetic, reproducible **Starlark-class determinism** (like Bazel's config language) without installing Node.js, Bun, or Deno.
- **Keep full logs, return compact diagnostics:** Full secret-scrubbed stdout/stderr is always persisted in CAS and posted to GitHub Check Runs. In parallel, `sumex-distill` extracts structured error JSON + source snippets (`cargo`, `tsc`, `jest`/`vitest`, `pytest`, `go`, `junit`/`maven`/`gradle`/`javac`, `sarif`, generic), reducing tokens sent to TUI humans and MCP agents by **75%–96%**.

---

## 2. Plain-English Vocabulary Map (Why Sumex Uses These Names)

Sumex combines concepts from Bazel/Nx build caching, Linux microVMs, and AI agent protocols. If a term sounds unfamiliar, translate it with this cheat sheet before reading the deeper chapters:

| Sumex Term | Plain-English Meaning | Closest Familiar Analogy |
| :--- | :--- | :--- |
| **`EXACT_CAS`** | Skip a step in `0 ms` when its inputs, command, and env SHA-256 hashes match a previous passing run | Bazel / Nx remote Action Cache |
| **`AST_EARLY_CUTOFF`** | Skip a downstream step in `0 ms` when an upstream crate/package changed only comments or private bodies (leaving public `pub`/`export` signatures identical) | Incremental build cutoff across library interfaces |
| **`L2 CAS` vs. `L1 CAS`** | Global blob + action store on `sumex-server` (`L2`) paired with Pod-local blob caches (`L1`) so workers sync only changed files over gRPC | CPU L2 shared cache vs. per-core L1 cache (replaces `RWX` NFS) |
| **`Tier 0`** | Fast local execution slots directly on `sumex-server` before overflowing bursts to remote workers (`--runner hybrid`) | Local workstation fast-path before cloud spillover |
| **`Pool A`** | Persistent, long-lived `sumex-worker` containers/Pods keeping L1 blobs and compiler caches warm | Self-hosted warm runner fleet (`--runner cluster`) |
| **`Pool B`** | Single-use ephemeral Kubernetes Kata microVM Pods claimed from a warm pool (`SandboxWarmPool`) for `HIGH`-risk diffs and `release` builds | Ephemeral per-job VM (`ubuntu-latest`), booted ahead of time |
| **`Model C`** | Scaling Pool A workers automatically based on live `queued_steps` count (`GET /cluster/status` + KEDA) | Queue-depth autoscaling (faster than reactive CPU HPA) |
| **`SecretVault`** | **Redaction-only** log/output scrubber (`[REDACTED_BY_SUMEX]`); **never** injects secrets into build steps | Output secret masking (`::add-mask::`), *not* HashiCorp Vault |
| **`SpeculativeMergeQueue`** | Optimistic Concurrency Control (OCC) stacked merge-queue engine (`#67` & `#303` shipped in `v0.2.0` for gRPC/MCP `speculative_queue: true` and outbound `GitHubPoller` `--github-speculative-queue` PR stacking with opt-in `--auto-merge-mode`) | GitHub Merge Queue / Bors |

---

## 3. Three Ways Teams Adopt Sumex

You do not need an all-or-nothing migration on day one:

1. **Local Pre-Commit Accelerator:** Keep GitHub Actions as-is and run `sumex-server` + `sumex watch` locally so developers verify polyglot changes in `<1 s` before pushing.
2. **AI Agent Sandbox Gate:** Connect Claude Code, Cursor, or IDE agents to `POST /mcp` so agents iterate against real compiler/test feedback via `submit_patch` instead of running destructive host shell commands or pushing broken WIP commits.
3. **Self-Hosted GitHub Control Plane:** Configure a GitHub App (webhooks disabled), migrate workflows with `sumex import-gha`, and let `sumex-server` drive `pre_pr`, `post_merge`, `release`, and `scheduled` stages end to end. Teams that still want GitHub-hosted OIDC checks (such as CodeQL, OpenSSF Scorecard, or macOS smoke builds) can keep thin `.github/workflows/*.yml` files alongside Sumex in a **Two-Plane Hybrid CI/CD** setup.

---

## 4. Traditional CI/CD -> Sumex Mental-Model Map

| Familiar CI/CD Concept (GitHub Actions / GitLab / Tekton) | Sumex Equivalent | What Changes in Practice |
| :--- | :--- | :--- |
| `.github/workflows/*.yml` | `.sumex/pipeline.ts` | Type-checked TypeScript DAG evaluated in a deterministic embedded `rquickjs` sandbox; `sumex import-gha` converts YAML `run:` steps, `needs:`, `working-directory`, and `cron` |
| `git commit && git push` webhook | `sumex run` / `sumex watch` / MCP `submit_patch` / ETag poller | Same pipeline executes on uncommitted diffs, agent patches, or GitHub PR/push/tag events behind a firewall |
| `actions/checkout` into a clean VM | Virtual Workspace (`VirtualWorkspace`) | Extracts `git archive <base_commit>` into an isolated temp directory, applies `unified_diff` + `extra_files`, prunes `.git`/`.sumex-data`/build `target`/`node_modules` (including nested `package.json`-scoped copies), and streams SHA-256 hashes |
| `uses: actions/setup-*` / `container: image:` | Worker container toolchains + `ToolchainCacheLayout` | No JavaScript Marketplace runtime or per-step `uses:` wrappers (`sumex import-gha` skips `uses:`). Steps run against toolchains pre-installed on the host or `sumex-worker` container image (`runtime-rust`, `runtime-polyglot`) |
| `run: cmd1 && cmd2` (shell string) | Shell-free `command: [...]` / `commands: [[...], [...]]` | Executes binaries directly with argument arrays (`execve`) and no `sh -c` shell interpolation, eliminating command injection from diff/step metadata |
| `${{ secrets.MY_TOKEN }}` & `env:` | `env` / `env_allowlist` & redaction-only `SecretVault` | `SecretVault` (`--secrets-file`, `SUMEX_SECRET_*`) redacts credentials from logs/diagnostics/Check Runs and **never** injects variables into steps; runner denylists block secret & `LD_*`/`DYLD_*` host vars automatically |
| `actions/cache` (directory tarballs) | `EXACT_CAS` + `AST_EARLY_CUTOFF` + `ToolchainCacheLayout` | Skip unchanged/private-edit steps in `0 ms`; pair with persistent Go/Cargo/Maven/npm/Bun/`uv`/pip/Playwright caches on warm Pool A workers |
| `jobs.<id>.needs` | `depends_on: [...]` *(with optional `...parallel([...])`)* | Dependency-driven ready-queue execution (`DagReadyQueue`, LPT ordering): each step starts as soon as its own `depends_on` predecessors pass, short-circuiting dependents on blocking failure (`parallel(...)` is a readability grouping helper spread into `steps`) |
| `on: [pull_request, push, release, schedule]` | `stage`: `"pre_pr"`, `"post_merge"`, `"release"`, `"scheduled"`, `"eval"` | Single pipeline file selects steps per lifecycle stage (open PRs run `pre_pr`; default-branch pushes run `pre_pr` + `post_merge`; `v*` tags run `release`) |
| Ephemeral runner VM / Tekton Pod | Risk-tiered `--runner` (`local`, `overlay`, `firecracker`, `hybrid`, `cluster` Pool A, `k8s-sandbox` Pool B) | Routine `pre_pr` loops run in `5.6–25 ms` on warm Pool A/OverlayFS; `HIGH`-risk non-release steps reuse run-scoped Pool B leases (never cross-run), while `release`/`ephemeral_vm` use 1 fresh VM per step |
| `environment:` + `secrets.GITHUB_TOKEN` release uploads | Dual Pool B (`--k8s-release-warm-pool`) + `--github-release-token-injection` | Keeps PR microVMs air-gapped while authoritative release steps claim a separate TCP-`443` pool with a single-repo `contents: write` `GH_TOKEN` revoked on exit |
| `concurrency:` / `resource_group` | `concurrency` / `concurrency_group` (DRR), `priority` fast-lane SJF & `cancel_on_wave_failure` | Fair multi-tenant admission caps keep heavy builds from starving fast checks, with bounded backfill across workers |
| `actions/cache` (`10 GiB` limit) | L2 CAS LRU byte quotas + 95% watermark GC + L1 cap + `/cache/sccache` | Enforces separate `--compiler-cache-max-bytes` and `--gc-max-bytes` caps plus zero-PVC remote WebDAV `sccache` (RW Pool A / RO Pool B) |
| `actions/upload-artifact` / `download-artifact` | Content-addressed `step.outputs` in L2 CAS | Declared outputs archive once by SHA-256 and replay automatically on `EXACT_CAS` / `AST_EARLY_CUTOFF` hits |
| GitHub Actions UI / GitLab Pipelines UI | Embedded `/ui` Run Inspector (8 tabs, SSE, `details_url`) + `sumex run --tui` | Live browser inspector served directly from `sumex-server` with zero external frontend, strict CSP, and terminal TUI parity |
| `continue-on-error: true` / `allow_failure` | Advisory steps (`blocking: false` -> `ADVISORY_FAILED`) | Records logs and diagnostics as `neutral` / warning without failing the run or cancelling siblings |
| `workflow_dispatch` / Prow `/test` & `/retest` | `on_demand: true`, `/test <step>`, `/recheck`, Check Suite Re-run, `POST /admin/github/rerun` | Live write-permission-gated PR commands and zero-webhook UI re-runs with transitive CAS reuse |
| Multiple `schedule:` workflow files | Single-file multi-cadence `schedule` (default + per-step overrides) | Up to `16` independent cron/interval groups tracked in `scheduler_state.json` |
| `services:` container sidecars | Declarative `services: [...]` (`molock`, CoW `postgres`/`redis`, `branch_hook`) | Sub-50 ms `FICLONE` DB snapshots, deterministic HTTP/SSE fault mocks, and Neon/K8s snapshot branching |
| GitLab Runner `config.toml` | Versioned TOML `--config` (`SUMEX_CONFIG`, `version = 1`) | Non-secret settings with `CLI > env > config > default` precedence; plaintext secrets rejected at startup |
| `permissions: id-token: write` / `npm publish --provenance` | Keyless Cosign + `.intoto.jsonl` attestations + opt-in npm OIDC Trusted Publishing | Signed release binaries, container SBOMs, and attested `@sumex/sdk` tarball (optional `npmjs.com` OIDC publish) |
| `CODEOWNERS` on `.github/workflows/` + secret scanners + `attest-build-provenance` | `PolicyEngine` + `SecretVault` + SLSA v1.0 build provenance + `audit.jsonl` | Hard-blocks leaked credentials pre-run, catches deleted tests/suppressions (*Test Integrity Delta*), scrubs secrets before CAS writes, and logs hash-chained provenance |
| Raw 10,000-line ANSI (colored terminal) build logs | `sumex-distill` + GitHub Checks Annotations | Preserves full scrubbed logs in CAS while returning structured compiler/test JSON (`75%–96%` smaller) and up to 50 inline PR diff annotations |

### Execution Topologies & Pools (Laptop to Kubernetes)

| Tier / Pool | `--runner` Flag | How Steps Execute | Best Fit |
| :--- | :--- | :--- | :--- |
| **Local Host** | `local` / `overlay` | Runs inside the Control Plane process with scrubbed env and copy-on-write workspaces (`overlay`, copy fallback on macOS) | Developer laptops, single-node Linux CI |
| **Tier 0 + Pool A Spillover** | `hybrid` | Uses `--local-slots` locally (**Tier 0**), spilling burst DAG waves to persistent **Pool A** workers | Burst workloads combining instant local hit speed with horizontal Pod scale |
| **Pool A (Warm Workers)** | `cluster` | Long-lived `sumex-worker` Pods with local **L1 CAS** + persistent toolchain caches | Trusted multi-service repos & KEDA/HPA scaling |
| **Pool B / KVM MicroVMs** | `firecracker` / `k8s-sandbox` (or `HIGH`-risk / `release` under `cluster`/`hybrid`) | Single-use Firecracker KVM microVMs or Kubernetes Kata `SandboxWarmPool` microVMs destroyed after one step | Untrusted PR code, `HIGH`-risk changes, and `release` builds |

---

## 5. Two Meanings of "Speculative" in Sumex

Traditional merge-queue tools (GitHub Merge Queue, Bors, Aviator) use *speculative execution* exclusively for parallelizing stacked PR merges. Sumex uses the word in two distinct, complementary ways *(see [Why Speculative CI/CD & How It Is Implemented](./why-these-technologies.md#1-why-speculative-cicd-and-how-sumex-implements-it))*:

1. **Pre-Commit Patch Speculation (default for `sumex run`, `sumex watch`, MCP `submit_patch`):** Validating *what would happen if a diff were applied* (`VirtualWorkspace` + DAG + `PolicyEngine`) without creating a Git commit, branch, or push.
2. **Optimistic Concurrency Control Merge Queue (`SpeculativeMergeQueue`, opt-in via gRPC/MCP `speculative_queue: true` or `--github-speculative-queue`):** When concurrent patches queue up (visible via `GET /queue`), the OCC merge-queue executes stacked combinations (`[P1]`, `[P1+P2]`, `[P1+P2+P3]`) concurrently via `VirtualWorkspace::materialize_stack` with opt-in `--auto-merge-mode`, including outbound `GitHubPoller` PR stacking ([`#67`](https://github.com/fike/sumex/issues/67), [`#303`](https://github.com/fike/sumex/issues/303)/[`#323`](https://github.com/fike/sumex/pull/323), shipped in `v0.2.0`).

---

## 6. Lifecycle of a Patch in 5 Steps

![Sumex End-to-End Patch Lifecycle: 3 Triggers into 1 Pipeline DAG](../assets/diagram-patch-lifecycle.svg)

1. **Submit:** A developer (`sumex run`/`watch`), AI agent (`POST /mcp` `submit_patch`), or GitHub PR ETag poller sends only the `base_commit`, `unified_diff`, and untracked `extra_files`.
2. **Materialize & Parse:** `VirtualWorkspace` constructs a clean sandboxed tree over `base_commit` without changing your checkout, while `sumex-dsl` evaluates `.sumex/pipeline.ts` in the `oxc` + `rquickjs` sandbox.
3. **Policy Gate:** `PolicyEngine` checks Stage 1 rules (secret hard-blocks, agent `.sumex/` trust separation, *Test Integrity Delta*) and Stage 2 Blast Radius *before* running any build step.
4. **Cache Skip or Execute:** Unchanged or AST-equivalent steps replay in `0 ms` (`EXACT_CAS` / `AST_EARLY_CUTOFF`); misses run in topological DAG waves on tiered isolation runners (`local`, `overlay`, `firecracker`, Pool A, or Kata Pool B).
5. **Scrub, Distill & Record:** `SecretVault` scrubs logs (`[REDACTED_BY_SUMEX]`), `sumex-distill` compresses failures into JSON, and `sumex-server` records `SLSA v1.0` provenance (optionally Cosign-signed on `post_merge`/`release`) and a hash-chained `audit.jsonl` entry.

> [!TIP]
> Ready to try Sumex locally? Follow the [Quickstart Tutorial](../tutorials/quickstart.md) or browse the [Glossary of Sumex Terms](../reference/glossary.md).

## Where to Go Deeper (Core Concepts & Architecture)

Continue with the first-principles primer or read the 5-chapter architecture spine in order:

- **[Why Sumex Uses Speculative CI/CD, DAGs, TypeScript, CAS, ASTs, Risk-Tiered Isolation & MicroVMs](./why-these-technologies.md)** — Plain-English "why?" primer covering speculative execution loops (`v0.2.0`: Loop 1 + Loop 2 `#67`/`#303`), DAG gains, TypeScript vs. YAML, Content-Addressed Storage (`CAS`), ASTs, MicroVMs, and lesser-known tools (`oxc`, `rquickjs`, `AF_VSOCK`, `KEDA`, `cap-std`)
1. [Speculative Engine, Virtual Workspaces & Hermetic DSL](./speculative-engine.md) — `VirtualWorkspace`, `oxc` + `rquickjs` sandbox, and `SpeculativeMergeQueue`
2. [Caching, AST Early Cutoff & Shared-Nothing Sync](./caching-and-ast-cutoff.md) — `EXACT_CAS`, `tree-sitter` `AST_EARLY_CUTOFF` rules & fallbacks, `L1CasStore`, and `ToolchainCacheLayout`
3. [Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md) — `local`, `overlay`, `firecracker`, Tier 0 `hybrid`, Pool A, Kata Pool B, and Model C autoscaling
4. [AI Coding Agents, MCP, Diagnostic Distillation & FinOps](./agent-workflows-distillation-finops.md) — `/mcp`, `sumex-distill`, `evalStep`, `/finops`, and `/metrics`
5. [Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md) — `PolicyEngine`, `SecretVault`, SLSA v1.0 JSON, and `audit.jsonl`
