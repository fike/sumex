# Sumex

**Sumex** is an open-source **Speculative CI/CD** engine written in Rust (**Apache-2.0**; pre-built binaries require neither Rust nor Node.js) that tests your uncommitted code in sub-second loops *before* you commit, validates AI coding agent patches over **MCP** (Model Context Protocol), and runs native **GitHub Check Runs** with **zero inbound webhooks**. Use it locally alongside GitHub Actions, as a safe verification sandbox for AI coding agents, or as a complete self-hosted CI/CD control plane.

- **Website:** [https://fike.github.io/sumex/](https://fike.github.io/sumex/) · **Docs Portal:** [https://fike.github.io/sumex/docs/](https://fike.github.io/sumex/docs/)
- **Coming from GitHub Actions, GitLab CI, or Tekton?** Start with [From GitHub Actions to Sumex: Core Concepts](./docs/explanation/from-ci-to-sumex.md).

---

## What Is Speculative CI/CD?

Traditional CI is **reactive**: checks run only *after* `git commit` and `push`, causing `10–22 s` cloud VM boot overhead, noisy `"fixup"` commits, huge raw logs, and serialized `O(N * T)` merge queues.

Inspired by CPU speculation and **Optimistic Concurrency Control (OCC)**, Sumex executes your pipeline against a disposable **hypothetical state** (*"what if this uncommitted diff or stacked PR batch were already merged?"*)—keeping verified results if it passes, or discarding the temporary tree with zero Git side effects—across two loops:

1. **Loop 1 — Pre-Commit & AI Agent Speculation (`v0.2.0`):** `sumex run`, `sumex watch`, and MCP `submit_patch` test your uncommitted diff and new files in an isolated copy of the repo—returning cache hits, policy verdicts, and compact errors with **zero Git commits or working-tree mutations**.
2. **Loop 2 — Parallel Merge Queue (`v0.2.0`, opt-in):** When concurrent changes queue on the same branch (`--github-speculative-queue` or MCP `speculative_queue: true`), Sumex tests non-conflicting stacked batches (`[P1]`, `[P1+P2]`, ...) in parallel and optionally merges passing batches via `--auto-merge-mode` (`git-ff` or `github`). *(Internals and trust rules: [Speculative Engine](./docs/explanation/speculative-engine.md).)*

![Why Speculative CI/CD: Pre-Commit Patch Speculation and OCC Merge Queue](./docs/assets/diagram-speculative-cicd.svg)

Deep dive: [Why Speculative CI/CD and How Sumex Implements It](./docs/explanation/why-these-technologies.md#1-why-speculative-cicd-and-how-sumex-implements-it).

---

## Why Sumex

- **One Pipeline Before Commit, via MCP, or on GitHub:** Run the same step dependency graph (DAG) on uncommitted diffs (`sumex run` / `sumex watch`), AI agent patches (`POST /mcp`), or GitHub PRs via outbound ETag `304` polling—zero open firewall ports.
- **`0 ms` Action & AST Caching:** Skips unchanged steps via SHA-256 Content-Addressed Storage (`EXACT_CAS`), skips downstream tests when only upstream comments or private code change (`AST_EARLY_CUTOFF` via declarative `.scm` queries for Rust, TypeScript/TSX, Python, Go, and Java), and syncs worker file deltas in `5.6 ms` (`3.2×` fewer cold blobs via `StepManifestFilter`, zero `RWX` NFS).
- **Hermetic TypeScript Pipelines (No Node.js Runtime):** Author typed DAGs in `.sumex/pipeline.ts` (or migrate YAML with `sumex import-gha`) evaluated inside an embedded Rust JS/TS sandbox (`oxc` + `rquickjs`, `16 MiB` heap, `200 ms` timeout).
- **Guardrails, Distilled Errors & Tiered Sandboxes:** Pre-run policy rules block secret leaks and per-function AST test removals (*Test Integrity Delta*, reporting Blast Radius contributors); redaction-only `SecretVault` scrubbing and compact JSON errors (`75%–96%` smaller) pair with SLSA v1.0 / DSSE provenance (optional Cosign/TSA), Linux kernel isolation (`--kernel-isolation`), declarative `services`, and Firecracker or Kata microVMs.
- **Operational Maturity & Dual-Pool Isolation (`v0.3.0`):** Declarative `--config` TOML files (blocking plaintext secrets), the WCAG 2.1 AA 8-tab `/ui` Run Inspector, L2 CAS/`compiler_cache` LRU byte quotas with 95% watermark GC, and strict separation between air-gapped Pool B PR microVMs and the opt-in Kata Release Warm Pool (ephemeral single-repo `GH_TOKEN`).

New to Sumex terminology? Start with [From GitHub Actions to Sumex](./docs/explanation/from-ci-to-sumex.md), [Why Speculative CI/CD, DAGs, TypeScript, CAS, ASTs & MicroVMs](./docs/explanation/why-these-technologies.md), and the [Glossary](./docs/reference/glossary.md).

---

## Empirical Performance (CharlesCD Polyglot Benchmark)

Controlled A/B measurements on **CharlesCD** (an open-source **8-job** polyglot monorepo spanning Go, Node/TypeScript `butler-core -> butler-tests`, Java, Kotlin, and `uirapia v0.4.0` SAST) distinguish **Wall-Clock E2E** (developer wait) from **Total Job Time** (cumulative compute):

![Sumex Deployment Topologies vs GitHub Actions](./docs/assets/benchmark-topologies-overview.svg)

- **Pure Warm & Targeted Go Fix:** Editing `README.md` hits `8/8 EXACT_CAS` in **`0.27 s`** local (`0.09 s` repeat) / **`0.34 s`** K8s vs **`135.0 s`** on GHA (**`500×`** faster); editing one Go file (`gate`) takes **`1.17 s`** vs **`104.0 s`** (**`88.9×`** faster wall, **`248×`** less compute).
- **Warm + Sound AST & 5-Commit Loop:** Comment edits in TypeScript/NestJS rebuild `butler-core` (`~8 s`) while skipping `65` Jest tests in **`0 ms`** (**`8.46 s`** local / **`9.06–9.68 s`** K8s vs **`106–142 s`** GHA). Cumulative 5-commit wait drops **`12.8×`** (**`47.33 s`** vs **`608.0 s`**; **`20.8×`** less compute).
- **Clean-CAS Cold Build (`8` jobs):** **`29.02 s`** local (`4.2×` vs GHA's `121.0 s`), **`36.63 s`** on 3 K8s Pods (**`3,143`** cold blobs, **`3.2×`** less network than `v0.1.0`), and **`68.66 s`** on just **`8` vCPUs** (beating `~32` cloud vCPUs on GHA).
- **Isolation Overhead & `v0.2.0+` Wins:** **`5.6 ms`** Pool A warm L1 sync (`99.84%` hit rate), **`24.8 ms`** rootless `fuse-overlayfs` CoW (`97.4 ms` default Landlock), **`61.2 ms`** Firecracker KVM (`4.8 ms` restore), and **`114.4 ms`** Kata single-use (**`0 ms`** claim on steps 2..N via run-scoped leases, **`2.56×`** faster Rust with RO `sccache`). See the [full CharlesCD benchmark study](./docs/BENCHMARK-CHARLESCD.md).

---

## Start Here by Role

| I am a... | Fast Path |
| :--- | :--- |
| **Local developer** | Run the [Quickstart Tutorial](./docs/tutorials/quickstart.md) (`sumex-server` -> `sumex init` -> `sumex run --tui`) to verify uncommitted edits in `<1 s` |
| **AI coding agent user** | Run `sumex init --agents` and follow the [MCP Setup & Agent Pack guide](./docs/how-to/github-dogfood-agents.md#3-connect-ai-coding-agents-via-mcp--sumex-agent-pack) |
| **Self-hosted GitHub / K8s operator** | Start with [Self-Hosted GitHub App CI/CD](./docs/how-to/github-dogfood-agents.md), then scale with [Docker Compose, Kubernetes & Helm](./docs/how-to/distributed-kubernetes.md) |

---

## Quick Start

### 1. Install Pre-Built Binaries

```bash
# Linux & macOS (verifies SHA256SUMS automatically; installs sumex, sumex-server, sumex-worker)
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh -o install.sh
bash install.sh --components all

# Or install via cargo-binstall from GitHub Releases (sumex-server installs both sumex-server and sumex-worker; crates are not on crates.io yet)
cargo binstall --git https://github.com/fike/sumex sumex-cli sumex-server
```

For building from source (requires **Rust 2024 / `1.98+`** and `protobuf-compiler`), see the [Quickstart Tutorial](./docs/tutorials/quickstart.md); for Docker Compose, `systemd`, and Kubernetes Helm deployment, see [Docker Compose, Multi-Tier Kubernetes & Helm](./docs/how-to/distributed-kubernetes.md).

### 2. How Sumex Runs Locally (Two Terminals)

Sumex keeps a warm **`sumex-server`** daemon (holding CAS cache, policy guardrails, and sandboxes) fed by lightweight clients:

```text
  [sumex CLI / TUI]  or  [AI Agent /mcp]  or  [GitHub Poller]
                              │
                              ▼
    sumex-server (DSL Sandbox -> Policy Gate -> CAS Cache -> Isolated Runner)
```

> [!TIP]
> Add `.sumex-data/` to `.gitignore` before starting the server inside a repository. `sumex init` auto-detects project manifests (`Cargo.toml`, `package.json`/`tsconfig.json`, `go.mod`, `pyproject.toml`/`requirements.txt`/`pytest.ini`, `pom.xml`, `build.gradle`/`build.gradle.kts`) and falls back to a safe generic smoke step if none match.

```bash
# Terminal 1 — Start persistent Control Plane (uses copy-on-write on Linux, copy fallback on macOS; press Ctrl+C to stop)
sumex-server --repo-root . --runner overlay --data-dir .sumex-data

# Terminal 2 — Generate manifest-aware .sumex/pipeline.ts (add --agents to also install MCP & AI skills)
sumex init                 # Or migrate GitHub Actions: sumex import-gha --workflow .github/workflows/ci.yml
sumex doctor               # Verify Git, auth/TLS, runner backends, and server reachability
sumex run --tui            # Speculative run on current workspace + uncommitted edits (or --json for scripts)
sumex watch                # Continuous <1 s re-runs on file save (debounce + backoff + Ctrl+C)
```

---

## Pipeline as Code (`.sumex/pipeline.ts`)

```ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "service-ci",
  steps: [
    step("core-test", {
      // Argument array executes directly (no shell interpolation)
      command: ["cargo", "test", "-p", "my-core"],
      inputs: ["Cargo.toml", "Cargo.lock", "crates/my-core/**/*.rs"],
      distiller: "cargo", // Compresses failures into structured JSON
    }),
    step("app-test", {
      depends_on: ["core-test"],
      command: ["cargo", "test", "-p", "my-app"],
      // Own inputs always hash exact bytes; upstream interface_inputs use AST_EARLY_CUTOFF
      inputs: ["Cargo.toml", "Cargo.lock", "crates/my-app/**/*.rs"],
      interface_inputs: ["crates/my-core/**/*.rs"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      flakiness: { retry_on_fail: true, max_retries: 2 },
      distiller: "cargo",
    }),
  ],
});
```

Install optional TypeScript editor autocomplete with `npm install -D @sumex/sdk` — full DSL schema in [TypeScript Pipeline DSL & `@sumex/sdk`](./docs/reference/pipeline-sdk.md).

---

## Documentation (Diátaxis) & Governance

| Quadrant | Guides |
| :--- | :--- |
| **Tutorial** | [Quickstart: Install, Control Plane & Speculative TUI](./docs/tutorials/quickstart.md) |
| **How-To Guides** | [Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](./docs/how-to/github-dogfood-agents.md) · [Docker Compose, Multi-Tier Kubernetes & Helm](./docs/how-to/distributed-kubernetes.md) · [Pool B Offline Caches & Hydration](./docs/how-to/kata-offline-cache.md) · [Distributable Agent Pack (`sumex init --agents`)](./integrations/agent-pack/README.md) |
| **Reference** | [TypeScript Pipeline DSL & `@sumex/sdk`](./docs/reference/pipeline-sdk.md) · [CLI, Control Plane, Worker & Policy Reference](./docs/reference/cli-server-api.md) · [Glossary of Sumex Terms](./docs/reference/glossary.md) · [Changelog](./CHANGELOG.md) |
| **Core Concepts & Architecture** | [From GitHub Actions to Sumex](./docs/explanation/from-ci-to-sumex.md) · [Why Speculative CI/CD, DAGs, TypeScript, CAS, ASTs & MicroVMs](./docs/explanation/why-these-technologies.md) · [Speculative Engine & Hermetic DSL](./docs/explanation/speculative-engine.md) · [Caching & AST Early Cutoff](./docs/explanation/caching-and-ast-cutoff.md) · [Execution Tiers & MicroVMs](./docs/explanation/isolation-and-execution-tiers.md) · [AI Agents, Distillation & FinOps](./docs/explanation/agent-workflows-distillation-finops.md) · [Policy, Trust Separation & Provenance](./docs/explanation/policy-and-security.md) |
| **Benchmarks, Roadmap & RFCs** | [Project Roadmap](./docs/explanation/roadmap.md) · [CharlesCD Benchmark](./docs/BENCHMARK-CHARLESCD.md) · [RFC-001](./docs/RFC-001.md) · [RFC-002](./docs/RFC-002-DISTRIBUTED-K8S.md) · [RFC-003](./docs/RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md) |
| **Security & Governance** | [Threat Model (STRIDE)](./docs/security/threat-model.md) · [Security Assurance Case](./docs/security/assurance-case.md) · [Release Gate & OpenSSF Checklist](./docs/how-to/release-checklist.md) · [Security Policy](./SECURITY.md) · [Contributing & Quality Gates](./CONTRIBUTING.md) · [Governance](./GOVERNANCE.md) · [Code of Conduct](./CODE_OF_CONDUCT.md) · [Agent Harness (`AGENTS.md`)](./AGENTS.md) |

Full index: [`docs/README.md`](./docs/README.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
