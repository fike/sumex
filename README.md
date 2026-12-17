# Sumex

**Sumex** is an open-source, **Agent-Native Speculative CI/CD Control Plane & Execution Engine** written in **Rust 2024** (`rust-version = "1.98"`) under **Apache-2.0**—built to validate uncommitted diffs in sub-second loops, verify AI coding agent patches over **MCP**, and publish native **GitHub Check Runs** with **zero inbound webhooks**.

- **Website:** [https://fike.github.io/sumex/](https://fike.github.io/sumex/) · **Docs Portal:** [https://fike.github.io/sumex/docs/](https://fike.github.io/sumex/docs/)
- **Coming from GitHub Actions, GitLab CI, or Tekton?** Start with [From GitHub Actions to Sumex: Core Concepts](./docs/explanation/from-ci-to-sumex.md).

---

## Why Sumex

- **One DAG Before Commit, Over MCP, and on GitHub (Zero Webhooks):** Run the exact same pipeline locally against uncommitted `git diff HEAD` (`sumex run` / `sumex watch`), from AI agents via Streamable HTTP MCP (`submit_patch` on `/mcp`), and on pull requests, merges, and `v*` tags via outbound conditional `If-None-Match` ETag `304` polling—zero open firewall ports.
- **`0 ms` Action Cache & Structural AST Early Cutoff:** Materializes isolated `VirtualWorkspace` views without `git clone` tax, skips unchanged inputs in `0 ms` (`EXACT_CAS`), prunes downstream test waves via `tree-sitter` when Rust/TypeScript comments or private bodies change (`AST_EARLY_CUTOFF`), and syncs worker deltas in `4.4 ms` (`L1CasStore`, zero shared `RWX` NFS).
- **Hermetic TypeScript Pipelines (Zero Node.js Runtime):** Author typed DAGs in `.sumex/pipeline.ts` (or migrate `.github/workflows/*.yml` with `sumex import-gha`) evaluated in memory inside an embedded `oxc` + `rquickjs` sandbox (`16 MiB` heap, `512 KiB` stack, `200 ms` timeout).
- **Agent Guardrails, Distilled Diagnostics & Risk-Tiered MicroVMs:** `PolicyEngine` blocks leaked secrets pre-run and flags `.sumex/` edits or deleted test assertions (*Test Integrity Delta*); `SecretVault` scrubs logs before CAS storage; `sumex-distill` shrinks compiler/test logs by **80%–98%** into structured JSON with SLSA v1.0 provenance; and high-risk or `release` runs route automatically to single-use Firecracker or Kata **Pool B** microVMs.

---

## Empirical Performance (CharlesCD Polyglot Benchmark)

![Sumex Deployment Topologies vs GitHub Actions](./docs/assets/benchmark-topologies-overview.svg)

- **Warm + AST Developer/Agent Loop (`7` jobs):** **`0.85 s`** local / **`0.92 s`** 3-Pod Kubernetes Wall-Clock E2E vs **`98.0 s`** on GitHub Actions (**`106.5x–115.3x` faster**), cutting active Total Job Time **`474x`** (`0.54 s` vs `256.0 s`).
- **Clean-CAS Cold Build (`7` jobs — Go, TypeScript, Java, Kotlin, SAST):** **`24.43 s`** local (`3.5x` faster than GHA's `85.0 s`), and **`46.38 s`** on a compact `8`-vCPU hybrid setup outperforming `~28` cloud vCPUs on GitHub-hosted runners.
- **Isolation Overhead per Step:** **`4.4 ms`** K8s Pool A L1 CAS delta sync (`99.97%` hit rate), **`8.4 ms`** rootless `fuse-overlayfs` CoW, **`52.6 ms`** Firecracker KVM microVM, and **`53.6 ms`** Kata Pool B `SandboxWarmPool`. See the [full CharlesCD benchmark study](./docs/BENCHMARK-CHARLESCD.md).

---

## Quick Start

### 1. Install Pre-Built Binaries

```bash
# Linux & macOS (verifies SHA256SUMS automatically; installs sumex, sumex-server, sumex-worker)
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/fike/sumex/main/deploy/scripts/install.sh -o install.sh
bash install.sh --components all

# Or install via cargo-binstall (sumex-server installs both sumex-server and sumex-worker)
cargo binstall sumex-cli sumex-server
```

For building from source (`Rust 1.98+` & `protobuf-compiler`), see the [Quickstart Tutorial](./docs/tutorials/quickstart.md); for Docker Compose, `systemd`, and Kubernetes Helm deployment, see [Docker Compose, Multi-Tier Kubernetes & Helm](./docs/how-to/distributed-kubernetes.md).

### 2. Run Locally & Connect AI Agents (Two Terminals)

```bash
# Terminal 1 — Start persistent Control Plane (gRPC :50051, HTTP & Streamable MCP :8080/mcp)
sumex-server --repo-root . --runner overlay --data-dir .sumex-data

# Terminal 2 — Bootstrap .sumex/pipeline.ts + 5 AI Agent skills & MCP configs, then validate diffs
sumex init --agents        # Or migrate YAML: sumex import-gha --workflow .github/workflows/ci.yml
sumex run --tui            # Speculative run on uncommitted `git diff HEAD`
sumex watch                # Continuous <1 s re-runs on file save
```

---

## Pipeline as Code (`.sumex/pipeline.ts`)

```ts
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "service-ci",
  steps: [
    step("core-test", {
      command: ["cargo", "test", "-p", "my-core"],
      inputs: ["Cargo.toml", "Cargo.lock", "crates/my-core/**/*.rs"],
      distiller: "cargo",
    }),
    step("app-test", {
      depends_on: ["core-test"],
      command: ["cargo", "test", "-p", "my-app"],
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
| **How-To Guides** | [Dogfood GitHub App CI/CD & AI Agent MCP Setup](./docs/how-to/github-dogfood-agents.md) · [Docker Compose, Multi-Tier Kubernetes & Helm](./docs/how-to/distributed-kubernetes.md) · [Pool B Offline Caches & Hydration](./docs/how-to/kata-offline-cache.md) · [Release Gate & OpenSSF Checklist](./docs/how-to/release-checklist.md) · [Distributable Agent Pack (`sumex init --agents`)](./integrations/agent-pack/README.md) |
| **Reference** | [TypeScript Pipeline DSL & `@sumex/sdk`](./docs/reference/pipeline-sdk.md) · [CLI, Control Plane, Worker & Policy Reference](./docs/reference/cli-server-api.md) · [Glossary of Sumex Terms](./docs/reference/glossary.md) ([`CHANGELOG.md`](./CHANGELOG.md)) |
| **Explanation & RFCs** | [From GitHub Actions to Sumex](./docs/explanation/from-ci-to-sumex.md) · [Speculative Engine, AST Cutoff & Crate Topology](./docs/explanation/speculative-engine.md) · [Policy, Trust Separation & SLSA](./docs/explanation/policy-and-security.md) · [Roadmap (`ROADMAP.md`)](./ROADMAP.md) ([Docs](./docs/explanation/roadmap.md)) · [CharlesCD Benchmark](./docs/BENCHMARK-CHARLESCD.md) · [RFC-001](./docs/RFC-001.md) · [RFC-002](./docs/RFC-002-DISTRIBUTED-K8S.md) |
| **Security & Governance** | [Threat Model (STRIDE)](./docs/security/threat-model.md) · [Security Assurance Case](./docs/security/assurance-case.md) · [Security Policy](./SECURITY.md) · [Contributing & Quality Gates](./CONTRIBUTING.md) · [Governance](./GOVERNANCE.md) · [Code of Conduct](./CODE_OF_CONDUCT.md) · [Agent Harness (`AGENTS.md`)](./AGENTS.md) |

Full index: [`docs/README.md`](./docs/README.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
