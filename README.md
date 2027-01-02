# Sumex

**Sumex** is an open-source **Speculative CI/CD** engine in Rust (**Apache-2.0**). Pre-built binaries need neither Rust nor Node.js. It tests uncommitted code in under a second *before* you commit, validates AI coding agent patches over **MCP**, and posts native **GitHub Check Runs** with **zero inbound webhooks**.

- **Website:** [https://fike.github.io/sumex/](https://fike.github.io/sumex/) · **Docs Portal:** [https://fike.github.io/sumex/docs/](https://fike.github.io/sumex/docs/)
- **Coming from GitHub Actions, GitLab CI, or Tekton?** Read [From GitHub Actions to Sumex](./docs/explanation/from-ci-to-sumex.md).

---

## Quick Start (3 Commands)

```bash
# 1. Install pre-built binaries (SHA-256 verified: sumex, sumex-server, sumex-worker)
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh \
  -o install.sh
bash install.sh --components all

# 2. Terminal 1 — Start the local Control Plane (ignore .sumex-data/ first)
echo '.sumex-data/' >> .gitignore
sumex-server --repo-root . --runner overlay --data-dir .sumex-data

# 3. Terminal 2 — Generate a pipeline, verify prerequisites, and run speculatively
sumex init && sumex doctor && sumex run --tui
```

Open **`http://127.0.0.1:8080/ui`** for the zero-config local 8-tab Web Run Inspector, or run `sumex watch` for live `<1 s` re-runs on save.

| I am a... | Fast Path |
| :--- | :--- |
| **Local developer** | Follow the [Quickstart Tutorial](./docs/tutorials/quickstart.md) (`sumex-server` -> `sumex init` -> `sumex run --tui`) |
| **AI coding agent user** | Run `sumex init --agents` and follow the [MCP Setup & Agent Pack guide](./docs/how-to/github-dogfood-agents.md#3-connect-ai-coding-agents-via-mcp--sumex-agent-pack) |
| **Self-hosted GitHub / K8s operator** | Start with [Day-0 Planning](./docs/how-to/production-planning-day0.md) -> [Day-1 Deploy](./docs/how-to/production-deploy-day1.md) -> [Day-2 Runbooks](./docs/how-to/operations-and-runbooks-day2.md) |
| **Contributor** | Start with the [Contributor Guide](./docs/how-to/contributing.md) and [`CONTRIBUTING.md`](./CONTRIBUTING.md) |

Alternative install via `cargo-binstall` (crates are not on crates.io yet; `sumex-server` includes `sumex-worker`):

```bash
cargo binstall --git https://github.com/fike/sumex sumex-cli sumex-server
```

---

## What Is Speculative CI/CD?

Traditional CI is **reactive**: checks run only *after* `git commit` and `push`, adding `10–22 s` cloud VM boots, `"fixup"` commits, huge raw logs, and slow merge queues.

Sumex tests a disposable **hypothetical snapshot** (*"what if this uncommitted diff or stacked PR batch were merged?"*). Passing results are cached; failing trees vanish with zero Git side effects:

1. **Pre-Commit & AI Agent Speculation:** `sumex run`, `sumex watch`, and MCP `submit_patch` check uncommitted diffs and new files in isolation—zero commits or working-tree mutations.
2. **Parallel Merge Queue (opt-in):** `--github-speculative-queue` or MCP `speculative_queue: true` tests non-conflicting PR batches concurrently using Optimistic Concurrency Control (OCC) and optional `--auto-merge-mode`. *(Internals: [Speculative Engine](./docs/explanation/speculative-engine.md).)*

![Why Speculative CI/CD: Pre-Commit Patch Speculation and OCC Merge Queue](./docs/assets/diagram-speculative-cicd.svg)

---

## Why Sumex

- **One Pipeline Everywhere:** Run the same DAG on uncommitted diffs (`sumex run` / `watch`), AI agent patches (`POST /mcp`), or GitHub PRs via outbound ETag `304` polling—zero open firewall ports.
- **`0 ms` Action & AST Caching:** Skips unchanged steps by SHA-256 (`EXACT_CAS`), skips downstream tests on comment/private upstream edits (`AST_EARLY_CUTOFF` across Rust, TypeScript/TSX, Python, Go, and Java), and syncs only missing blobs to workers (`5.6 ms` warm sync, zero shared NFS).
- **Sandboxed TypeScript Pipelines (No Node.js):** Write typed DAGs in `.sumex/pipeline.ts` (or migrate YAML with `sumex import-gha`). Embedded `oxc` + `rquickjs` executes pipelines deterministically (`16 MiB` heap, `200 ms` timeout).
- **Guardrails, Compact Errors & MicroVMs:** Pre-run checks block leaked secrets and AST test removals; redacted compact JSON diagnostics (`75%–96%` smaller) pair with SLSA v1.0 provenance, Linux isolation, and Firecracker or Kata microVMs.
- **Operable Self-Hosted Control Plane:** Declarative `--config` TOML (no plaintext secrets), the WCAG 2.1 AA 8-tab `/ui` Run Inspector, bounded L2 CAS LRU quotas with 95% watermark GC, and separate air-gapped PR vs. opt-in release microVM pools.

New to Sumex terms? Start with [From GitHub Actions to Sumex](./docs/explanation/from-ci-to-sumex.md), [Why These Technologies](./docs/explanation/why-these-technologies.md), and the [Glossary](./docs/reference/glossary.md).

---

## Empirical Performance (CharlesCD Polyglot Benchmark)

Controlled A/B measurements on **CharlesCD** (an **8-job** polyglot monorepo: Go, Node/TS `butler-core -> butler-tests`, Java, Kotlin, `uirapia v0.4.0` SAST) distinguish **Wall-Clock E2E** from **Total Job Time**:

![Sumex Deployment Topologies vs GitHub Actions](./docs/assets/benchmark-topologies-overview.svg)

- **Warm & Targeted Go Fix:** Editing `README.md` hits `8/8 EXACT_CAS` in **`0.27 s`** local (`0.09 s` repeat) / **`0.34 s`** K8s vs **`135.0 s`** on GHA (**`500×`** faster); one Go edit takes **`1.17 s`** vs **`104.0 s`** (**`88.9×`** wall, **`248×`** less compute).
- **AST Cutoff & 5-Commit Loop:** Comment edits in `butler-core` (`~8 s`) skip `65` Jest tests in **`0 ms`** (**`8.46 s`** local / **`9.06–9.68 s`** K8s vs **`106–142 s`** GHA). Five-commit wait drops **`12.8×`** (**`47.33 s`** vs **`608.0 s`**).
- **Cold Build (`8` jobs):** **`29.02 s`** local (`4.2×` vs GHA's `121.0 s`), **`36.63 s`** on 3 K8s Pods (`3.2×` fewer cold blobs than `v0.1.0`), and **`68.66 s`** on **`8` vCPUs** vs `~32` cloud vCPUs.
- **Isolation Overhead:** **`5.6 ms`** Pool A warm sync (`99.84%` hit rate), **`24.8 ms`** `fuse-overlayfs` CoW (`97.4 ms` default Landlock), **`61.2 ms`** Firecracker KVM (`4.8 ms` restore), and **`114.4 ms`** Kata single-use (`0 ms` claim reuse on steps 2..N). See the [full CharlesCD benchmark](./docs/BENCHMARK-CHARLESCD.md).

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
      // Own inputs hash exact bytes; upstream interface_inputs use AST_EARLY_CUTOFF
      inputs: ["Cargo.toml", "Cargo.lock", "crates/my-app/**/*.rs"],
      interface_inputs: ["crates/my-core/**/*.rs"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      flakiness: { retry_on_fail: true, max_retries: 2 },
      distiller: "cargo",
    }),
  ],
});
```

Install optional TypeScript editor autocomplete from the attested `sumex-sdk-<version>.tgz` tarball attached to every GitHub Release (`npm install -D <release-tgz-url>`). Publishing to `npmjs.com` (`npm install -D @sumex/sdk`) is opt-in via npm Trusted Publishing (OIDC). Full schema: [TypeScript Pipeline DSL & `@sumex/sdk`](./docs/reference/pipeline-sdk.md).

---

## Documentation (Diátaxis) & Governance

| Quadrant | Guides |
| :--- | :--- |
| **Tutorial** | [Quickstart: Install, Control Plane & Speculative TUI](./docs/tutorials/quickstart.md) |
| **How-To & Ops** | [GitHub App CI/CD & MCP](./docs/how-to/github-dogfood-agents.md) · [Docker Compose, K8s & Helm](./docs/how-to/distributed-kubernetes.md) · [Pool B Offline Caches](./docs/how-to/kata-offline-cache.md) · [Day-0 Planning](./docs/how-to/production-planning-day0.md) · [Day-1 Deploy](./docs/how-to/production-deploy-day1.md) · [Day-2 Runbooks](./docs/how-to/operations-and-runbooks-day2.md) · [Agent Pack](./integrations/agent-pack/README.md) |
| **Reference** | [TypeScript Pipeline DSL & `@sumex/sdk`](./docs/reference/pipeline-sdk.md) · [CLI, Server, Worker & Policy Reference](./docs/reference/cli-server-api.md) · [Glossary](./docs/reference/glossary.md) · [Changelog](./CHANGELOG.md) |
| **Core Concepts** | [From GitHub Actions to Sumex](./docs/explanation/from-ci-to-sumex.md) · [Why These Technologies](./docs/explanation/why-these-technologies.md) · [Speculative Engine](./docs/explanation/speculative-engine.md) · [Caching & AST Cutoff](./docs/explanation/caching-and-ast-cutoff.md) · [Execution Tiers](./docs/explanation/isolation-and-execution-tiers.md) · [Agents, Distillation & FinOps](./docs/explanation/agent-workflows-distillation-finops.md) · [Policy & Provenance](./docs/explanation/policy-and-security.md) |
| **Benchmarks & RFCs** | [Roadmap](./docs/explanation/roadmap.md) · [CharlesCD Benchmark](./docs/BENCHMARK-CHARLESCD.md) · [RFC-001](./docs/RFC-001.md) · [RFC-002](./docs/RFC-002-DISTRIBUTED-K8S.md) · [RFC-003](./docs/RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md) |
| **Security & Governance** | [Threat Model](./docs/security/threat-model.md) · [Assurance Case](./docs/security/assurance-case.md) · [Release Checklist](./docs/how-to/release-checklist.md) · [Security Policy](./SECURITY.md) · [Contributor Guide](./docs/how-to/contributing.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [Governance](./GOVERNANCE.md) · [Code of Conduct](./CODE_OF_CONDUCT.md) · [AGENTS.md](./AGENTS.md) |

Full index: [`docs/README.md`](./docs/README.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
