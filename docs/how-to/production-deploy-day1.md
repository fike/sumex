# Day-1: Production Deployment, Config, Secrets, TLS & Go-Live

<!-- SPDX-License-Identifier: Apache-2.0 -->

Start at the simplest tier that matches your team after completing [Day-0 Planning](./production-planning-day0.md). Stop at **Tier 1** for a single-host team server, move to **Tier 2** for Kubernetes + Pool A, or continue to **Tier 3** for multi-tenant mTLS and Kata microVMs.

| Day-1 Tier | Best For | What You Set Up | Time |
| :--- | :--- | :--- | :---: |
| **Tier 1 — Essential Single-Host** | Small trusted team, zero Kubernetes | 1 Linux VM (`systemd` or Docker Compose), `server.example.toml`, 1 auth token, GitHub App, `/ui` | ~15 min |
| **Tier 2 — Team Kubernetes** | Growing org on K8s (trusted repos) | Helm + Pool A workers, 3 core Secrets, TOML ConfigMap, Ingress `Host`/`Origin` (no Kata yet) | ~30 min |
| **Tier 3 — Hardened Multi-Tenant** | Public/fork PRs & isolated releases | Optional advanced layer: 6–8 separated Secrets, `cert-manager` mTLS, Dual Pool B Kata warm pools | ~60 min |

> [!NOTE]
> Placeholders like `<GENERATE_32B_HEX>` are synthetic templates. Generate real tokens out-of-band (`openssl rand -hex 32`) and never commit secrets or paste them into TOML files. Full flag tables live in [CLI & API Reference](../reference/cli-server-api.md); companion guides cover [GitHub App Setup](./github-dogfood-agents.md), [Docker Compose & Helm](./distributed-kubernetes.md), and [Pool B Offline Caches](./kata-offline-cache.md).

---

## Tier 1 — Day-1 Essential (Single-Host `systemd` or Docker Compose)

If you do not need multi-node Kubernetes yet, run `sumex-server` on one Linux VM using [`deploy/config/server.example.toml`](https://github.com/fike/sumex/blob/main/deploy/config/server.example.toml) (validated `version = 1` template; rejects unknown keys and plaintext secret keys at startup).

### Option A: Bare-Metal `systemd` (`Delegate=yes`)

```bash
sudo useradd --system --create-home --home-dir /var/lib/sumex --shell /usr/sbin/nologin sumex
sudo install -d -o sumex -g sumex -m 0750 /etc/sumex /var/lib/sumex
sudo install -o sumex -g sumex -m 0600 deploy/config/server.example.toml /etc/sumex/server.toml
sudo install -o sumex -g sumex -m 0600 /dev/null /etc/sumex/sumex.env
```

- Copy [`deploy/systemd/sumex-server.service`](https://github.com/fike/sumex/blob/main/deploy/systemd/sumex-server.service) and confirm **`Delegate=yes`** under `[Service]` so per-step cgroup v2 caps work cleanly.
- Put `SUMEX_AUTH_TOKEN=<GENERATE_32B_HEX>` (and optional `SUMEX_GITHUB_APP_ID` / `SUMEX_GITHUB_APP_PRIVATE_KEY` path, `0600`) in `/etc/sumex/sumex.env`.
- Grant user `sumex` access to `/dev/fuse` (`--runner overlay`) or `/dev/kvm` (`--runner firecracker`).

### Option B: Docker Compose (Single Node)

`deploy/docker-compose.yml` binds `0.0.0.0:50051` and `0.0.0.0:8080` with `SUMEX_ALLOW_UNAUTHENTICATED=false`, so `SUMEX_AUTH_TOKEN` is mandatory:

```bash
export SUMEX_AUTH_TOKEN="$(openssl rand -hex 32)"
docker compose -f deploy/docker-compose.yml up -d --build
```

Verify liveness and skip straight to the **Core** items in [Day-1 Go-Live Readiness Checklist](#day-1-go-live-readiness-checklist) — or continue to **Tier 2** when one host saturates.

---

## Tier 2 — Day-1 Team Kubernetes (Helm + Pool A, No Kata Required)

Move trusted team repositories onto Kubernetes with warm persistent Pool A workers (`sumex-worker`) and 3 core Secrets — leaving Kata Pool B off until you need untrusted VM isolation.

### 2.1 Create the 3 Core Secrets

```bash
NS=sumex-system
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS" create secret generic sumex-auth --from-literal=auth-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-worker-auth --from-literal=worker-auth-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-github-app --from-file=github-app.pem="$HOME/.config/sumex/github-app.pem"
```

### 2.2 Declarative TOML ConfigMap & Silent Helm Precedence Trap

Checked-in `version = 1` templates live in [`deploy/config/server.example.toml`](https://github.com/fike/sumex/blob/main/deploy/config/server.example.toml) and [`deploy/config/worker.example.toml`](https://github.com/fike/sumex/blob/main/deploy/config/worker.example.toml).

> [!WARNING]
> **Silent Helm Precedence Trap (`CLI > env > config > default`):**
> Helm passes explicit `--flag=...` CLI arguments for most settings (`gc_max_bytes`, `max_concurrent_runs`, `runner`, etc.). Putting those keys inside `controlPlane.config.content` under Helm is **silently ignored**. Reserve `controlPlane.config` for **unmapped** keys (`audit_recover_truncated_tail`, `github_speculative_queue`, `secrets_file`, `github_api_url`).

```yaml
controlPlane:
  runner: cluster
  auth:
    existingSecret: sumex-auth
    workerExistingSecret: sumex-worker-auth
    httpAllowedHosts:
      - "sumex-control-plane.sumex-system.svc.cluster.local"
      - "sumex.example.com"
    httpAllowedOrigins:
      - "https://sumex.example.com"
  github:
    repos: ["your-org/your-repo"]
    appId: "123456"
    existingSecret: sumex-github-app
    detailsBaseUrl: "https://sumex.example.com/ui"
  config:
    enabled: true
    content: |
      version = 1
      github_speculative_queue = false
      audit_recover_truncated_tail = false
  persistence:
    enabled: true
    size: 50Gi

workerPool:
  enabled: true
  replicas: 2
  image:
    tag: "v0.3.0-rust"

networkPolicy:
  enabled: true
```

Inline `content` edits add a `checksum/config` annotation so Pods roll automatically on `helm upgrade` (TOML loads once at startup). If you only run trusted private repos, stop here and verify the Go-Live Checklist below.

---

## Tier 3 — Day-1 Hardened / Multi-Tenant *(Optional Advanced)*

Add this layer when executing untrusted fork PRs, enabling gRPC mTLS across worker nodes, sharing remote `/cache/sccache`, or isolating authoritative GitHub Release uploads.

### 3.1 Full Secret Separation Blueprint (6–8 Distinct Secrets)

Never reuse one token across admin, Pool A, Pool B, and compiler-cache roles. Helm fails closed when secrets collide or are omitted:

| Kubernetes Secret Name | Key | Consumer | Scope & Fail-Closed Rule |
| :--- | :--- | :--- | :--- |
| `sumex-auth` | `auth-token` | CP, CLI, MCP, `/ui`, KEDA | Admin/client API; rejected on `/cache/sccache` (`401`) |
| `sumex-worker-auth` | `worker-auth-token` | CP + Pool A | `WorkerRegistryService` / `WorkerNodeService` |
| `sumex-kata-auth` | `kata-worker-auth-token` | CP + Pool B (PR & Release) | Fetch-only (`FetchBlobs` only; cannot register) |
| `sumex-compiler-cache-rw` | `compiler-cache-rw-token` | CP + Pool A | Read-write WebDAV `/cache/sccache` |
| `sumex-compiler-cache-ro` | `compiler-cache-ro-token` | CP + Pool B | Read-only `/cache/sccache` (`PUT` returns `403`) |
| `sumex-github-app` | `github-app.pem` | Control Plane | RS256 GitHub App private key |
| `sumex-eval-auth` *(opt)* | `eval-api-key` | Control Plane | Bearer key for `--eval-endpoint` (`https://`) |
| `sumex-cosign` *(opt)* | `cosign.key` | Control Plane | Required when `provenance.signing: cosign-key` |

Create the additional Pool B and remote compiler-cache Secrets alongside Tier 2's 3 core Secrets:

```bash
NS=sumex-system
kubectl -n "$NS" create secret generic sumex-kata-auth --from-literal=kata-worker-auth-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-compiler-cache-rw --from-literal=compiler-cache-rw-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-compiler-cache-ro --from-literal=compiler-cache-ro-token="$(openssl rand -hex 32)"
```

### 3.2 gRPC TLS/mTLS (`cert-manager`) & `allowedWorkerHosts`

Bootstrap an internal CA `ClusterIssuer` so `controlPlane.grpcTls`, `workerPool.grpcTls`, and `kataPool.grpcTls` issue matching mutual TLS certificates:

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: sumex-selfsigned
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: sumex-internal-ca
  namespace: cert-manager
spec:
  isCA: true
  commonName: sumex-internal-ca
  secretName: sumex-internal-ca-secret
  issuerRef:
    name: sumex-selfsigned
    kind: ClusterIssuer
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: sumex-internal-ca
spec:
  ca:
    secretName: sumex-internal-ca-secret
```

- **SAN expectations:** Certificates cover `<cp>.<ns>.svc.cluster.local` and `*.<ns>.pod.cluster.local` (override client checks with `--grpc-tls-domain`).
- **Mandatory worker allowlist:** Set `controlPlane.auth.allowedWorkerHosts` whenever `grpcTls.enabled: true` — empty lists reject every `RegisterWorker` RPC with `PERMISSION_DENIED`.
- **CLI mTLS usage:** Pass `--server https://sumex.example.com:50051 --grpc-ca-cert ca.crt --grpc-tls-cert client.crt --grpc-tls-key client.key`.

### 3.3 Dual Pool B: Dedicated Release Warm Pool (`--k8s-release-warm-pool`)

Helm renders only `<release>-kata-pool` (air-gapped PR sandboxes). Setting `kataPool.releaseWarmPool: "sumex-kata-release-pool"` passes `--k8s-release-warm-pool` to `sumex-server`, so deploy the second pool separately with TCP `443` egress only (keeping dual-stack IMDS denied):

```yaml
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata:
  name: sumex-kata-release-template
  namespace: sumex-system
spec:
  networkPolicyManagement: Managed
  networkPolicy:
    ingress:
      - from:
          - podSelector:
              matchLabels:
                app.kubernetes.io/component: control-plane
        ports:
          - protocol: TCP
            port: 50052
    egress:
      - to:
          - podSelector:
              matchLabels:
                app.kubernetes.io/component: control-plane
        ports:
          - protocol: TCP
            port: 50051
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: kube-system
        ports:
          - protocol: UDP
            port: 53
          - protocol: TCP
            port: 53
      - to:
          - ipBlock:
              cidr: 0.0.0.0/0
              except: ["169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        ports:
          - protocol: TCP
            port: 443
  podTemplate:
    spec:
      automountServiceAccountToken: false
      runtimeClassName: kata-clh-runtime-rs
      securityContext:
        fsGroup: 10001
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: sumex-worker
          image: ghcr.io/fike/sumex-worker:v0.3.0-rust
          args:
            - "--listen-addr=0.0.0.0:50052"
            - "--allowed-control-plane-url=https://sumex-control-plane.sumex-system.svc.cluster.local:50051"
            - "--runner=local"
            - "--kernel-isolation=best-effort"
            - "--max-slots=1"
            - "--data-dir=/var/lib/sumex-worker"
            - "--grpc-tls-cert=/etc/sumex/tls/tls.crt"
            - "--grpc-tls-key=/etc/sumex/tls/tls.key"
            - "--grpc-ca-cert=/etc/sumex/tls/ca.crt"
          env:
            - name: SUMEX_WORKER_AUTH_TOKEN
              valueFrom:
                secretKeyRef: { name: sumex-kata-auth, key: kata-worker-auth-token }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 10001
            capabilities: { drop: ["ALL"] }
          volumeMounts:
            - { name: l1-cas, mountPath: /var/lib/sumex-worker }
            - { name: tmp, mountPath: /tmp }
            - { name: grpc-tls, mountPath: /etc/sumex/tls, readOnly: true }
      volumes:
        - { name: l1-cas, emptyDir: { sizeLimit: 8Gi } }
        - { name: tmp, emptyDir: { sizeLimit: 1Gi } }
        - { name: grpc-tls, secret: { secretName: sumex-kata-grpc-tls, defaultMode: 0440 } }
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata:
  name: sumex-kata-release-pool
  namespace: sumex-system
spec:
  replicas: 1
  sandboxTemplateRef:
    name: sumex-kata-release-template
```

Pair this manifest with:
1. `kataPool.releaseWarmPool: "sumex-kata-release-pool"` and `controlPlane.github.releaseTokenInjection: true` in Helm.
2. GitHub App permission **Contents: `Read & write`** (see [GitHub App Setup](./github-dogfood-agents.md#1-create-a-github-app-zero-inbound-ports)).
3. Release steps in `.sumex/pipeline.ts` declaring `stage: "release"`, `isolation: "ephemeral_vm"`, `cache_policy: "disabled"`, and `GH_TOKEN` in `env_allowlist` (ambient host `GH_TOKEN` stays blocked; only authoritative tag runs mint and revoke a single-repo token).

*(On clusters with IPv6 egress enabled, also add an `ipBlock` rule excluding `fd00:ec2::254/128`.)*

---

## Day-1 Go-Live Readiness Checklist

### Core Checks (Tiers 1, 2 & 3)
1. **`sumex doctor --json`:** Zero hard errors on Git, sandbox, auth/TLS, and server reachability.
2. **`GET /healthz`:** Returns `{"status":"ok","version":"0.3.0"}`.
3. **`GET /github/status`:** Shows `"auth_mode":"app"` and incrementing `etag_304_hits` with zero auth errors.
4. **`GET /audit/verify`:** Returns `"valid":true`.
5. **`GET /ui`:** Loads in browser, accepts Bearer login, and displays all 8 tabs cleanly.

### Cluster & Pool B Checks (Tiers 2 & 3)
6. **`GET /cluster/status`:** Expected Pool A workers online (`total_workers`, `total_slots`, `effective_slots > 0`).
7. **`GET /metrics`:** Prometheus scrapes metrics (verify `ServiceMonitor` target is `UP`).
8. **Pool B smoke & Branch Rulesets *(Tier 3)*:** One `isolation: "ephemeral_vm"` step succeeds and deletes its `SandboxClaim`; require both **`Sumex CI`** and **`Sumex Policy`** in GitHub Branch Rulesets.

Next step: configure alerts, backups, rotation, and incident runbooks in [Day-2 Operations & Runbooks](./operations-and-runbooks-day2.md).
