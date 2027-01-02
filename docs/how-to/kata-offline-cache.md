# Pool B Offline Dependency Caches & Cargo Workspace Hydration

<!-- SPDX-License-Identifier: Apache-2.0 -->

Zero-trust **Pool B** Kata microVM Pods (`kataPool.enabled=true`) execute untrusted PR diffs and release builds with `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, and a `Managed` Kubernetes `NetworkPolicy` that blocks public internet `:443` egress. Unlike GitHub Actions `actions/cache` or `Swatinem/rust-cache`—which unpack mutable cache tarballs into disposable VMs that still have outbound internet access—Sumex keeps shared dependency artifacts read-only and stages per-Pod writable unpack directories on the ephemeral `emptyDir` (`/var/lib/sumex-worker`).

See [From GitHub Actions to Sumex: Core Concepts](../explanation/from-ci-to-sumex.md), [Caching, AST Early Cutoff & Shared-Nothing Sync](../explanation/caching-and-ast-cutoff.md), [Execution Tiers, Worker Pools & MicroVM Isolation](../explanation/isolation-and-execution-tiers.md), [Docker Compose, Multi-Tier Kubernetes & Helm](./distributed-kubernetes.md), and the [Glossary of Sumex Terms](../reference/glossary.md) for background on `Pool B`, `Kata Containers`, and `L1 CAS`.

> [!NOTE]
> **When You Need This Guide & Key Terms:**
> - **Only required for air-gapped (zero outbound internet access) Pool B Kata microVMs:** Local (`overlay`/`local`), Docker Compose, and persistent **Pool A** workers do not need offline cache staging.
> - **Kata Containers (`RuntimeClass: kata-clh-runtime-rs`):** Runs each Kubernetes Pod inside a lightweight Cloud Hypervisor hardware VM rather than sharing the node kernel.
> - **Air-gapped `NetworkPolicy`:** Pool B Pods (`kataPool.enabled=true`, `SandboxWarmPool` / `SandboxClaim` CRDs) block outbound `:443` internet access, forcing Cargo and RustSec (the Rust security advisory database) steps to resolve crates and advisories from local mounts or internal mirrors.
> - **OCI `ImageVolume` (`KEP-4639`):** Kubernetes `>= 1.31` (beta in `1.33+`) feature allowing Pods to mount an immutable OCI image read-only without configuring a `ReadWriteMany` (`RWX`) PVC.
> - Assumes `./deploy/scripts/hydrate-cargo-cache.sh` can run on a connected build host to populate a deterministic offline Cargo tree.

---

## 1. How `kataPool.offlineCache` Works Inside Kata Pods

![Air-Gapped Pool B Kata Offline Cache and Cargo Workspace Hydration](../assets/diagram-kata-offline-cache.svg)

When `kataPool.offlineCache.enabled=true`, `deploy/helm/sumex/templates/kata-sandbox.yaml` wires three coordinated pieces with zero `hostPath` (node-specific host directory) coupling:

1. **Read-only shared cache mount:** Mounts either a portable PVC (`kataPool.offlineCache.existingClaim`) or an OCI Image Volume (`kataPool.offlineCache.imageVolume.image`) read-only at `/var/cache/sumex-offline` inside both the `initContainer` and `sumex-worker`.
2. **Non-root credential-free `stage-offline-cache` `initContainer` (`runAsUser: 10001`):**
   - Creates writable `$CARGO_HOME/registry/src` and `$CARGO_HOME/git` on the Pod's ephemeral `l1-cas` `emptyDir` (`/var/lib/sumex-worker/.cargo`).
   - Symlinks read-only `registry/index`, `registry/cache`, and (when present) `git/db` and `advisory-db` from the shared cache into `$CARGO_HOME`.
   - Writes `$CARGO_HOME/config.toml` with `[net]\noffline = true` (when `kataPool.offlineCache.cargoOffline=true`).
3. **Matching `CARGO_HOME` in `sumex-worker`:** Sets `CARGO_HOME=/var/lib/sumex-worker/.cargo` on the `sumex-worker` container so `ToolchainCacheLayout` / step environment forwarding passes the exact staged path to every `cargo` step while keeping `registry/src` and `.package-cache` writable on `emptyDir`.

---

## 2. Three Portable Multi-Node Offline Cache Patterns

Choose the pattern that matches your cluster storage and registry infrastructure.

### Pattern 1 — Shared `RWX`/`ROX` PVC + Hydration `CronJob`

Use a `ReadWriteMany` (or `ReadOnlyMany` snapshot) PVC mounted via `kataPool.offlineCache.existingClaim`, populated periodically from a trusted build Pod or `CronJob` running [`deploy/scripts/hydrate-cargo-cache.sh`](https://github.com/fike/sumex/blob/main/deploy/scripts/hydrate-cargo-cache.sh):

```bash
./deploy/scripts/hydrate-cargo-cache.sh \
  --repo-root /workspace/repo \
  --cargo-home /mnt/cargo-cache \
  --with-advisory-db
```

Why `hydrate-cargo-cache.sh` matters for multi-workspace repositories:

- **Primary + Secondary Cargo Workspaces:** Hydrates both root `Cargo.toml`/`Cargo.lock` and every secondary Cargo workspace discovered via `**/Cargo.lock` paired with a sibling `Cargo.toml` (for example, `fuzz/Cargo.toml` + `fuzz/Cargo.lock`), while pruning `target/`, `.git/`, `node_modules/`, `.sumex-data/`, `.site-dist/`, and `.cargo/`.
- **Pipeline References & Overrides:** Also parses `--manifest-path` arguments from `.sumex/pipeline.ts` and accepts repeatable `--manifest-path <PATH>` CLI flags, invoking `cargo fetch --locked --manifest-path <PATH>` directly without shell interpolation.
- **RustSec Advisory Database (`--with-advisory-db`, `--advisory-db-url`):** Opt-in shallow clone/update (`git clone --depth 1` / `git fetch --depth 1` + `git reset --hard FETCH_HEAD`) of `https://github.com/RustSec/advisory-db.git` (or an internal mirror via `--advisory-db-url <URL>`) into `<cargo-home>/advisory-db`, enabling offline `cargo audit` runs without internet egress.
- **Inspection, Dry Run & Offline Verification:** Supports `--list-manifests` and `--dry-run`; `--offline` passes `--offline` to `cargo fetch` and, when `--with-advisory-db` is set, verifies that `<cargo-home>/advisory-db/.git` exists locally with zero network calls.

Enable the PVC cache in Helm:

```bash
helm upgrade --install sumex ./deploy/helm/sumex \
  --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set kataPool.enabled=true \
  --set kataPool.offlineCache.enabled=true \
  --set kataPool.offlineCache.existingClaim=sumex-cargo-cache-rwx
```

### Pattern 2 — Kubernetes OCI `ImageVolume` (`KEP-4639`)

On Kubernetes `>= 1.31` clusters with the `ImageVolume` feature gate enabled (`--feature-gates=ImageVolume=true`, beta by default in Kubernetes `1.33+`), bake the hydrated `CARGO_HOME` tree (created via `./deploy/scripts/hydrate-cargo-cache.sh --cargo-home ./cargo-cache`) into an immutable OCI artifact so `kubelet` pulls and caches it per node—eliminating `RWX` storage dependencies completely.

Package `./cargo-cache` as a minimal read-only OCI image (chart default mounts at `/var/cache/sumex-offline`):

```dockerfile
# Dockerfile.cargo-cache
FROM scratch
COPY ./cargo-cache /
```

```bash
docker build -f Dockerfile.cargo-cache -t ghcr.io/your-org/sumex-cargo-cache:v1.0.0 .
docker push ghcr.io/your-org/sumex-cargo-cache:v1.0.0

helm upgrade --install sumex ./deploy/helm/sumex \
  --namespace sumex-system \
  --set controlPlane.runner=cluster \
  --set kataPool.enabled=true \
  --set kataPool.offlineCache.enabled=true \
  --set kataPool.offlineCache.imageVolume.image=ghcr.io/your-org/sumex-cargo-cache:v1.0.0 \
  --set kataPool.offlineCache.imageVolume.pullPolicy=IfNotPresent
```

### Pattern 3 — Internal Registry Mirror Proxy (`kataPool.networkPolicy.extraEgress`)

When offline pre-hydration cannot cover all ecosystems or dynamic dependency graphs, keep public internet `:443` blocked while permitting Kata Pods to reach an internal caching mirror proxy (such as an in-cluster Crate/Go/npm/Maven proxy):

```yaml
kataPool:
  enabled: true
  networkPolicy:
    extraEgress:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: artifact-proxy
        ports:
          - protocol: TCP
            port: 8443
  offlineCache:
    enabled: true
    existingClaim: sumex-cargo-config
    cargoOffline: false
```

Setting `kataPool.offlineCache.cargoOffline: false` preserves custom `[source.crates-io]` mirror settings from your mounted `config.toml` without forcing `[net]\noffline = true`.

---

## 3. Offline RustSec Vulnerability Auditing (`audit-rustsec.sh`)

Air-gapped Pool B Kata Pods block outbound `:443` Git fetches, so running raw `cargo audit` fails when `Cargo.lock` misses `EXACT_CAS`. Use [`deploy/scripts/audit-rustsec.sh`](https://github.com/fike/sumex/blob/main/deploy/scripts/audit-rustsec.sh) to route offline and online environments safely:

```bash
# Auto-detects offline mode from CARGO_NET_OFFLINE or $CARGO_HOME/config.toml ([net] offline = true)
./deploy/scripts/audit-rustsec.sh --deny warnings

# Or force offline mode explicitly (strips --offline before forwarding remaining flags)
./deploy/scripts/audit-rustsec.sh --offline --deny warnings
```

How `audit-rustsec.sh` works:

- **Offline Detection:** Activates offline mode when `--offline` is passed on the CLI, `CARGO_NET_OFFLINE` is `true` or `1`, or `${CARGO_HOME:-$HOME/.cargo}/config.toml` sets `offline = true` under `[net]`.
- **Fail-Closed Offline Execution:** Resolves the advisory database from `SUMEX_ADVISORY_DB_DIR` or `${CARGO_HOME:-$HOME/.cargo}/advisory-db` (symlinked from the read-only cache by `stage-offline-cache`). If the directory is missing or empty, it exits `1` with an actionable error referencing `./deploy/scripts/hydrate-cargo-cache.sh --with-advisory-db`; otherwise it executes `cargo audit --no-fetch --db "$ADVISORY_DB"` with all remaining flags preserved.
- **Online Passthrough:** When offline mode is not active, executes `cargo audit` directly with the provided arguments.

---

## 4. Extending Pool B for Additional Toolchains

### When to Choose Each Rust / Pool B Cache Option

| Option | What It Caches | Storage Needed | Best Fit |
| :--- | :--- | :--- | :--- |
| **`kataPool.offlineCache`** | crates.io index/cache, Git DBs, RustSec `advisory-db` | `RWX`/`ROX` PVC or OCI `ImageVolume` (`readOnly: true`) | Mandatory for air-gapped Pool B Pods (no outbound `:443`) |
| **`kataPool.compileCacheSeed`** (`RFC-003`) | Pre-hydrated base `CARGO_TARGET_DIR` (stripped of `incremental/`) | `RWX`/`ROX` PVC or OCI `ImageVolume` (`readOnly: true`) | Accelerating **step 1** of cold `HIGH`-risk Rust runs inside ephemeral Kata Pods |
| **`compilerCache` PVC** | Local `sccache` disk cache (`--sccache-dir`) | Single-node `RWO` (`ReadWriteOnce`) or `RWX` PVC | Single-node clusters or dedicated Pool A hosts |
| **`compilerCache.remote` WebDAV** | Content-addressed `sccache` objects over Control Plane `/cache/sccache/` | **None** (uses Control Plane L2 CAS) | **Recommended for multi-node Pool A + Pool B** (RW Pool A / RO Pool B token separation) |

### Automatic Post-Merge `CARGO_TARGET_DIR` Seed Hydration & Read-Only `sccache`

In addition to manual hydration via `./deploy/scripts/hydrate-cargo-target-seed.sh`, trusted **Pool A** workers can automatically publish updated multi-profile (`debug`, `release`, `llvm-cov-target`) seeds after passing `post_merge` steps (rate-limited per `(repo_id, rustc_fingerprint)`):

```yaml
workerPool:
  shareCargoTarget: true
  compilerCache:
    enabled: true
    existingClaim: sumex-sccache-pvc
    maxSize: 20G
  cargoTargetSeedPublish:
    enabled: true
    existingClaim: sumex-target-seed-pvc
    minIntervalSecs: 300

kataPool:
  enabled: true
  shareCargoTarget: true
  compileCacheSeed:
    enabled: true
    existingClaim: sumex-target-seed-pvc
  compilerCache:
    enabled: true
    existingClaim: sumex-sccache-pvc
```

Security invariants enforced in code, Helm, and OPA/Rego (`deploy/policies/k8s/k8s.rego` Rule 16):

- `sumex-server` sets `allow_compiler_cache_write=false` and `hydrate_cargo_target_seed=false` for `HIGH`-risk, `force_high_risk_isolation`, `IsolationTier::EphemeralVm`, and `Stage::Release` steps, and `K8sSandboxPoolRunner` hardcodes both flags to `false` on every Pool B wire request.
- `kataPool.compilerCache` always mounts `readOnly: true` on both `volumeMount` and PVC/OCI `imageVolume`, and always passes `--sccache-read-only` (foreground `sccache` inside the step's Landlock/seccomp sandbox with `SCCACHE_DIR` read-only and `SCCACHE_LOCAL_RW_MODE=READ_ONLY`).
- `SandboxTemplate` manifests may never pass `--cargo-target-seed-publish-dir`.
- Writable Pool A PVCs automatically switch the worker `Deployment` strategy to `Recreate` to avoid RWO Multi-Attach deadlocks.

### Zero-PVC Remote L2 CAS `sccache` (Recommended for Multi-Node Clusters)

To eliminate RWO/RWX PVC coupling and `virtiofs` seed copies on Pool B Kata pods, point both pools at the Control Plane's WebDAV-compatible L2 CAS endpoint (`/cache/sccache/`). Workers with auth enabled **fail closed** unless `--sccache-remote-token` is provided using dedicated scoped tokens—`--compiler-cache-rw-token` for Pool A (read-write) and `--compiler-cache-ro-token` for Pool B (read-only; writes return `403`). Worker and admin tokens are never reused:

```yaml
workerPool:
  compilerCache:
    enabled: true
    persistentDaemon: true
    remote:
      enabled: true
      keyPrefix: rust/v1

kataPool:
  enabled: true
  compilerCache:
    enabled: true
    persistentDaemon: true
    remote:
      enabled: true
      keyPrefix: rust/v1
```

When `remote.enabled: true`, Helm skips PVC/`imageVolume` mounts and `Recreate` strategies, defaults `--sccache-remote-url` to `http://<control-plane>:8080/cache/sccache`, keeps `--sccache-read-only` unconditional on Pool B, requires a dedicated read-only secret (`kataPool.compilerCache.remote.existingSecret` or `controlPlane.auth.compilerCacheRoExistingSecret`, separate from the RW secret) when auth is enabled, routes `sccache` through the worker's host-side loopback WebDAV proxy (never injecting `SCCACHE_WEBDAV_TOKEN` into `sccache` or step environments), and automatically adds `httpPort` egress/ingress rules to the `NetworkPolicy` and Kata `SandboxTemplate`.

For Go (`GOMODCACHE`), Maven, or npm offline caches in Pool B Pods, attach additional init staging or read-only volumes with `kataPool.extraInitContainers`, `kataPool.extraVolumes`, and `kataPool.extraVolumeMounts`:

```yaml
kataPool:
  enabled: true
  extraVolumes:
    - name: gomod-cache
      persistentVolumeClaim:
        claimName: sumex-gomod-cache-rox
        readOnly: true
  extraVolumeMounts:
    - name: gomod-cache
      mountPath: /var/lib/sumex-worker/toolchains/go-mod
      readOnly: true
```
