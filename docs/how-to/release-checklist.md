# Pre-Release Verification Gate, Scorecard Runbook & OpenSSF Checklist

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide defines the operational release gate for Sumex releases (`vX.Y.Z`), explains how Sumex cross-checks GitHub Actions OpenSSF Scorecard telemetry against local snapshots (`run-scorecard.sh --compare-api`), summarizes the tag/dispatch macOS Darwin smoke workflow (`.github/workflows/macos-smoke.yml`), and tracks readiness for the **OpenSSF Best Practices Badge** (`bestpractices.dev`).

> [!NOTE]
> **Audience: Sumex Core Maintainers** — This checklist covers release signing, supply-chain gates, and artifact publication for Sumex itself. If you are deploying Sumex for your own repositories, start with the [Quickstart](../tutorials/quickstart.md) and [Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](./github-dogfood-agents.md).

See [From GitHub Actions to Sumex: Core Concepts](../explanation/from-ci-to-sumex.md), the [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md), the [Security Threat Model (STRIDE)](../security/threat-model.md), the [Security Assurance Case & Requirements](../security/assurance-case.md), and the [Glossary of Sumex Terms](../reference/glossary.md) for architectural context.

---

## 1. Pre-Release Verification Gate (`vX.Y.Z`)

Before tagging any release candidate (`vX.Y.Z-rc.N`) or final release (`vX.Y.Z`), verify all workspace, security, packaging, version-consistency, and documentation gates from a clean `main` checkout (or run `just pre-pr` via the root `justfile`):

> [!IMPORTANT]
> **v0.2.0 Breaking Changes & Upgrade Callout:**
> - **`#200` Secure-by-Default Listeners:** `sumex-server` and `sumex-worker` now bind `127.0.0.1` by default (`127.0.0.1:50051`, `127.0.0.1:8080`, `127.0.0.1:50052`) and **fail closed** on non-loopback binds without auth/mTLS (workers also require `--allowed-control-plane-url` or `--control-plane-url`) unless `--allow-unauthenticated` is explicitly set.
> - **`#300` Pool B Fail-Closed, Unconditional `.sumex/` Escalation & Helm Secrets:** `isolation: "ephemeral_vm"` and untrusted fork PRs fail closed without Pool B; all `.sumex/` edits escalate unconditionally regardless of `actor.kind`; Helm production configs should use `controlPlane.hybrid.localBackend: overlay` and separate `controlPlane.auth.workerExistingSecret` / `kataPool.auth.existingSecret` Secrets.

### Version-Bump Manifest Matrix

Update all manifests atomically only during the release cut commit (`#259`), then run `./deploy/scripts/verify-versions.sh`:

| Manifest | Fields |
| :--- | :--- |
| `Cargo.toml` / `Cargo.lock` | `[workspace.package].version` + locked crate versions |
| `sdks/typescript/package.json` | `"version"` |
| `deploy/helm/sumex/Chart.yaml` | `version`, `appVersion` |
| `deploy/scripts/install.sh` / docs | Release tag references (`vX.Y.Z`) |

1. **Formatting, Strict Lints & Workspace Tests:**

   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace --locked
   ```

2. **Line Coverage (`>= 80%`) & Zero-Surviving-Mutant Gates (`cargo-mutants` mutation testing):**

   *(In Sumex self-CI, security-critical `test-mutation-diff{,-1,-2}` shards with `--coverage .sumex-coverage/lcov.info` run on `pre_pr`, full-workspace diff mutation is opt-in via `/test test-mutation-diff-full`, all 17 crate/module mutation sweeps run on a nightly `scheduled` cadence at `0 3 * * *` UTC with `cache_policy: "read_write"`, and `fuzz-scheduled` / `ossf-scorecard` run weekly at `35 14 * * 0` UTC.)*

   ```bash
   cargo llvm-cov --workspace --summary-only --fail-under-lines 80
   cargo mutants -p sumex-policy --no-shuffle -j 4 --timeout 30
   for s in 0 1 2 3 4 5; do
     ./deploy/scripts/run-mutants.sh -p sumex-core --no-shuffle --shard "$s/6" -j 4 --timeout 30 --cargo-test-arg=--lib
   done
   ./deploy/scripts/run-mutants-diff.sh   # packaged as `sumex-mutants-diff` in worker images (`sumex-mutants` for full-crate sweeps)
   ```

3. **AppSec, Secrets & Supply-Chain License Hygiene:**

   ```bash
   uirapia scan .
   ./deploy/scripts/audit-rustsec.sh
   ./deploy/scripts/check-cargo-deny.sh
   ./deploy/scripts/run-fuzz.sh --smoke
   ```

4. **Docs, Site Bundle, Agent Harness, Infra Policies, Helm/SDK & Scorecard Suites:**

   ```bash
   ./deploy/scripts/lint-scripts.sh
   ./deploy/scripts/lint-scripts.sh --actions
   ./deploy/scripts/verify-versions.sh
   ./deploy/scripts/check-image-digests.sh
   ./deploy/scripts/test-site-build.sh
   ./deploy/scripts/test-sync-agents.sh
   ./deploy/scripts/test-helm-sdk.sh
   ./deploy/scripts/verify-infra-policies.sh
   ./deploy/scripts/test-docker-compose.sh --static-only
   ./deploy/scripts/test-scorecard-compare.sh
   ./deploy/scripts/test-mutants-diff.sh
   ./deploy/scripts/test-cross-build.sh
   ./deploy/scripts/test-install.sh
   ```

5. **Release Archive Packaging, SBOM, SLSA Provenance & Tag Verification:**

   ```bash
   SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD)" ./deploy/scripts/package-release.sh vX.Y.Z --sign
   (cd dist && sha256sum -c SHA256SUMS)
   ```

   - Produces reproducible `.tar.gz` archives (`gzip -n -9`, normalized mtimes, deterministic file ordering), CycloneDX 1.5 JSON SBOM (`.cdx.json`), SLSA v1.0 release provenance (`.slsa.json`), optional Cosign `.sigstore.json` bundles (with automatic Rekor v2 -> RFC 3161 TSA failover via `--tsa-url`), and consolidated `SHA256SUMS` (pass `--no-sbom` only for local smoke builds).
   - Update `CHANGELOG.md` and ensure every commit in the release window is DCO-signed (Developer Certificate of Origin `git commit -s`) and linked to an English GitHub Issue (`Closes #<id>` or `Refs #<id>`).
   - Create a signed annotated tag (`git tag -s vX.Y.Z -m "Release vX.Y.Z"`) and push it to trigger the Sumex `release` stage (`package-release-verify`), signed multi-platform binary releases & `@sumex/sdk` npm OIDC publishing (`.github/workflows/release-binaries.yml`), container/Chart publishing (`.github/workflows/release-containers.yml`), and the thin `.github/workflows/macos-smoke.yml` workflow for Darwin binary verification.
   - Verify end-user installation against the signed release bundle with `./deploy/scripts/install.sh --version vX.Y.Z --components all --verify-signature`.
   - Confirm Linux (`x86_64`, `aarch64`) and macOS (`arm64`, `x86_64`) archives, `.cdx.json` SBOMs, `.slsa.json` provenance statements, `.sigstore.json` bundles, and consolidated `SHA256SUMS` are attached to the GitHub Release.

---

## 2. Parallel OpenSSF Scorecard Divergence Runbook

Sumex operates a **Two-Plane Hybrid CI/CD Architecture**:

| Plane | Schedule / Trigger | Script / Workflow | Purpose |
| :--- | :--- | :--- | :--- |
| **GitHub Actions OIDC Plane** | Sunday `14:15 UTC` (`15 14 * * 0`), `main` pushes, `branch_protection_rule` | [`.github/workflows/scorecard.yml`](https://github.com/fike/sumex/blob/main/.github/workflows/scorecard.yml) (`ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5 # v2.6.0`) | Publishes SARIF to GitHub Code Scanning and Scorecard API telemetry to `api.securityscorecards.dev` |
| **Sumex Scheduled Plane** | Sunday `14:35 UTC` (`35 14 * * 0`, 20 minutes after GHA) | [`.sumex/pipeline.ts`](https://github.com/fike/sumex/blob/main/.sumex/pipeline.ts) `ossf-scorecard` (`./deploy/scripts/run-scorecard.sh --compare-api`) | Evaluates a clean local repo snapshot, enforces 8 local checks, and checks published API JSON for staleness or divergence |

### Enforced Local Thresholds & Expected Local vs. API Variance

`deploy/scripts/run-scorecard.sh` enforces 8 checks locally via a native `scorecard` binary (when installed) or the pinned container image (`SCORECARD_IMAGE`), and also supports `--offline` (7 checks excluding `Vulnerabilities`, used on `pre_pr` runs while `audit-rustsec.sh` checks RustSec advisories):

- `Binary-Artifacts`: `10/10`
- `Dangerous-Workflow`: `10/10`
- `Dependency-Update-Tool`: `10/10`
- `License`: `>= 9/10` *(documented expected variance: `--local` mode caps `License` at `9/10` because it cannot query the GitHub license classification API, whereas published API results score `10/10`)*
- `Pinned-Dependencies`: `10/10`
- `Security-Policy`: `10/10`
- `Token-Permissions`: `10/10`
- `Vulnerabilities`: `10/10`

With `--compare-api` (or `SCORECARD_COMPARE_API=1`), `run-scorecard.sh` fetches `https://api.securityscorecards.dev/projects/github.com/fike/sumex` (configurable via `--repo` / `SCORECARD_REPO` or `--api-url` / `SCORECARD_API_URL`) and checks:

1. **Publication Freshness (`<= 14` days):** Fails if the published API `date` is older than `--max-age-days` (`14` days by default) or if API JSON is missing/unreachable.
2. **Local vs. API Parity:** Fails if any evaluated local check diverges from the published API score (`abs(local - api) >= 1`), except for the documented `License` `9/10` (local) vs. `10/10` (API) variance.
3. **API-Only Governance Baseline:** Evaluates `Maintained` (hard floor `1/10` once the repo is `>= 90` days old, target `>= 8/10`; `< 90`-day repositories warn cleanly when `Maintained == 0`), `Packaging` (expected `10` vs `-1` drift warns cleanly until the first release workflow run publishes assets), `Branch-Protection` (target `>= 6/10`), `CI-Tests` (target `>= 5/10`), `CII-Best-Practices` (target `>= 5/10`), `Code-Review` (target `>= 5/10`), and `Signed-Releases` (target `>= 8/10`; keyless Cosign release signing shipped in `v0.2.0` via `.github/workflows/release-binaries.yml`). Checks below target emit `[WARN]` in scheduled runs and hard-fail when `--strict-api` (`SCORECARD_STRICT_API=1`) is passed during release readiness audits.

### Common Modes & Divergence Triage

```bash
# 1. Run local check + API comparison (default scheduled gate)
./deploy/scripts/run-scorecard.sh --compare-api

# 2. Enforce strict API-only governance targets prior to tagging vX.Y.Z
./deploy/scripts/run-scorecard.sh --compare-api --strict-api

# 3. Run full GitHub API mode locally using GITHUB_AUTH_TOKEN
GITHUB_AUTH_TOKEN="$(gh auth token)" ./deploy/scripts/run-scorecard.sh --repo=github.com/fike/sumex --compare-api

# 4. Run PR-safe offline Scorecard gate (used by ossf-scorecard-pr on workflow/deploy PRs)
./deploy/scripts/run-scorecard.sh --local-only --offline

# 5. Run deterministic offline regression tests (no Docker or network required)
./deploy/scripts/test-scorecard-compare.sh
```

| Failure Symptom | Likely Cause | Operator Remediation |
| :--- | :--- | :--- |
| **`Scorecard API staleness violation (> 14d)`** or HTTP `404` | `.github/workflows/scorecard.yml` failed, was skipped, or `publish_results: true` could not upload | Inspect the latest `Scorecard supply-chain security` run on `main`, verify OIDC (OpenID Connect keyless auth) `id-token: write`, and manually trigger/re-run on `main`. |
| **`unexpected local vs API Scorecard divergence`** | Uncommitted/unpushed security fix or a newly merged workflow lowered `Dangerous-Workflow` / `Token-Permissions` / `Pinned-Dependencies` | Inspect the `[DIVERGED]` check name in `run-scorecard.sh` output, fix the workflow or dependency pin, and verify via `--repo=github.com/fike/sumex`. |
| **`Dangerous-Workflow` or `Token-Permissions < 10`** | Workflow introduced `${{ ... }}` interpolation in `run:` or omitted `permissions: {}` / least-privilege job scopes | Move untrusted expressions into `env:` variables and enforce top-level `permissions: {}` with minimal job permissions. |
| **`[WARN] CII-Best-Practices` / `Branch-Protection`** | Pre-release governance item pending completion (`bestpractices.dev` registration or ruleset enforcement) | Complete the checklist in Section 4 and re-verify with `--strict-api`. |

---

## 3. Thin macOS Smoke Workflow (`.github/workflows/macos-smoke.yml`)

Sumex executes Linux CI/CD inside self-hosted Linux containers and Kata microVMs, while [`.github/workflows/macos-smoke.yml`](https://github.com/fike/sumex/blob/main/.github/workflows/macos-smoke.yml) provides minimal Darwin verification on `macos-15`:

- **Minimal Trigger Surface:** Runs only on `push` tags matching `v*` and manual `workflow_dispatch` (PR-time Linux CLI/package/target cross-compile verification runs in Sumex's `verify-cross-build` step via `./deploy/scripts/cross-build.sh` and `./deploy/scripts/test-cross-build.sh`).
- **Zero Secrets & Least Privilege:** Enforces top-level `permissions: {}`, job-level `permissions: { contents: read }`, zero `secrets.*`, and only SHA-pinned `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1` (`persist-credentials: false`).
- **Checks Executed on `macos-15`:**
  1. macOS `/bin/bash` (Bash 3.2) syntax validation (`/bin/bash -n deploy/scripts/install.sh`, `deploy/scripts/package-release.sh`, and `deploy/scripts/test-install.sh`).
  2. Rust `>= 1.98` verification via `rustup` (plus `protoc` and checksum tooling readiness).
  3. `GIT_CONFIG_GLOBAL=/dev/null cargo test --locked -p sumex-cli --lib` and `GIT_CONFIG_GLOBAL=/dev/null cargo test --locked -p sumex-cli -p sumex-server --bins`.
  4. Full `./deploy/scripts/test-install.sh` packaging + `file://` checksum verification suite.
  5. Release smoke builds (`cargo build --release --locked -p sumex-cli --bin sumex -p sumex-server --bin sumex-server --bin sumex-worker` and `--help` checks on all 3 binaries).

---

## 4. OpenSSF Best Practices Badge Checklist (`bestpractices.dev`)

Use this checklist before registering or updating `fike/sumex` at [bestpractices.dev](https://www.bestpractices.dev/) (`CII-Best-Practices`) and before cutting `vX.Y.Z`:

### Basics, Licensing & Governance

- [x] **Open Source License (`Apache-2.0`):** Canonical [`LICENSE`](https://github.com/fike/sumex/blob/main/LICENSE), [`NOTICE`](https://github.com/fike/sumex/blob/main/NOTICE), `SPDX-License-Identifier: Apache-2.0` headers, and [`deny.toml`](https://github.com/fike/sumex/blob/main/deny.toml) enforcement (`cargo deny check`).
- [x] **Public Governance & Continuity:** [`GOVERNANCE.md`](https://github.com/fike/sumex/blob/main/GOVERNANCE.md) documents roles, `< 7-Day Continuity Guarantee`, [`CODE_OF_CONDUCT.md`](https://github.com/fike/sumex/blob/main/CODE_OF_CONDUCT.md), [`ROADMAP.md`](https://github.com/fike/sumex/blob/main/ROADMAP.md), and [`.github/CODEOWNERS`](https://github.com/fike/sumex/blob/main/.github/CODEOWNERS).
- [x] **Contributor Accountability (DCO):** [`CONTRIBUTING.md`](https://github.com/fike/sumex/blob/main/CONTRIBUTING.md) requires `git commit -s`, English GitHub Issues, and atomic bisectable commits via [`.github/PULL_REQUEST_TEMPLATE.md`](https://github.com/fike/sumex/blob/main/.github/PULL_REQUEST_TEMPLATE.md).

### Change Control, Releases & Provenance

- [x] **Public VCS & Issue Templates:** GitHub repository hosts public issue tracking ([`.github/ISSUE_TEMPLATE/`](https://github.com/fike/sumex/tree/main/.github/ISSUE_TEMPLATE)) and [`CHANGELOG.md`](https://github.com/fike/sumex/blob/main/CHANGELOG.md).
- [x] **Verified Release Archives:** `deploy/scripts/package-release.sh` produces `--locked` builds with `SHA256SUMS`; `deploy/scripts/install.sh` enforces HTTPS-only downloads and fail-closed SHA-256 verification.
- [ ] **Branch Protection / Rulesets on `main`:** Require pull requests, passing status checks, and up-to-date branches so OpenSSF Scorecard `Branch-Protection` meets `>= 6/10`.
- [x] **Cryptographic Release Signing (`#70`):** `package-release.sh --sign` produces reproducible tarballs, CycloneDX 1.5 SBOMs, SLSA v1.0 statements, and Cosign/TSA `.sigstore.json` bundles; `.github/workflows/release-binaries.yml` publishes keyless-signed assets on `v*` tags (shipped in `v0.2.0`).

### Security, CVD & Threat Modeling

- [x] **Coordinated Vulnerability Disclosure (CVD):** [`SECURITY.md`](https://github.com/fike/sumex/blob/main/SECURITY.md) defines private GitHub Security Advisory reporting, `48h` acknowledgement / `5 business days` triage / `14–30 days` remediation SLAs, and RFC 9116 [`security.txt`](https://fike.github.io/sumex/.well-known/security.txt).
- [x] **Threat Model & Assurance Case:** [Security Threat Model (STRIDE)](../security/threat-model.md), [Security Assurance Case & Requirements](../security/assurance-case.md), and STRIDE PR template invariants cover untrusted diffs, path containment, `rquickjs` sandbox caps, `SecretVault`, and Kata `Pool B` isolation.

### Quality, Automated Testing & Static Analysis

- [x] **Automated Test & Coverage Floor:** `cargo test --workspace --locked` and `>= 80%` line coverage (`cargo llvm-cov`).
- [x] **Mutation & Anti-Reward-Hacking Gates:** `cargo mutants` (`0` surviving mutants on `sumex-policy` and `sumex-core`) plus `PolicyEngine` *Test Integrity Delta* and `.sumex/` trust separation.
- [x] **Static Analysis & Supply-Chain Scanning:** `cargo clippy --workspace --all-targets -- -D warnings`, `uirapia scan . --format sarif --git-history=auto --fail-on high`, `./deploy/scripts/audit-rustsec.sh`, `./deploy/scripts/check-cargo-deny.sh`, `./deploy/scripts/verify-infra-policies.sh`, `./deploy/scripts/lint-scripts.sh --actions`, `./deploy/scripts/run-fuzz.sh --smoke`, `.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`, and `./deploy/scripts/run-scorecard.sh --compare-api`.
- [ ] **Badge Enrollment (`bestpractices.dev`):** Submit/update `https://github.com/fike/sumex` on `bestpractices.dev`, publish the badge ID/status, and confirm `CII-Best-Practices >= 5/10` in `./deploy/scripts/run-scorecard.sh --compare-api --strict-api`.
