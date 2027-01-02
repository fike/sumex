# Day-1: Production Deployment, Config, Secrets, TLS & Go-Live

<!-- SPDX-License-Identifier: Apache-2.0 -->

Deploy a hardened, production-grade Sumex control plane and worker fleet after completing [Day-0 Planning](./production-planning-day0.md). Use this page as the Day-1 spine alongside [Docker Compose, K8s & Helm](./distributed-kubernetes.md), [GitHub App CI/CD](./github-dogfood-agents.md), and [Pool B Offline Caches](./kata-offline-cache.md).

> [!NOTE]
> All placeholder values below (such as `<GENERATE_32B_HEX>`) are synthetic templates. Generate real random tokens out-of-band (`openssl rand -hex 32`) and never commit secrets or paste them into TOML configs.

---

## 1. Declarative TOML `--config` & Helm Precedence Trap

Checked-in, test-validated `version = 1` templates live in [`deploy/config/server.example.toml`](https://github.com/fike/sumex/blob/main/deploy/config/server.example.toml) and [`deploy/config/worker.example.toml`](https://github.com/fike/sumex/blob/main/deploy/config/worker.example.toml). Both reject unknown keys, unsupported schema versions, and plaintext secret keys at startup.

> [!WARNING]
> **Silent Helm Precedence Trap (`CLI > env > config > default`):**
> Helm renders explicit `--flag=...` CLI arguments for most settings (`gc_max_bytes`, `max_concurrent_runs`, `runner`, etc.). Putting those keys in `controlPlane.config.content` under Helm is **silently ignored**. Use `controlPlane.config` only for **unmapped** flags (`audit_recover_truncated_tail`, `github_speculative_queue`, `secrets_file`, `github_api_url`) — or pass TOML directly on bare-metal/Docker deployments.

Apply a ConfigMap in Helm for unmapped settings:

```yaml
controlPlane:
  config:
    enabled: true
    content: |
      version = 1
      github_speculative_queue = false
      audit_recover_truncated_tail = false
```

Inline `content` changes add a `checksum/config` annotation so Pods roll automatically on `helm upgrade` (TOML is loaded once at startup).

---

## 2. Secret Separation Blueprint (6–8 Distinct Secrets)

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

Create the core Secrets in `sumex-system`:

```bash
NS=sumex-system
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS" create secret generic sumex-auth --from-literal=auth-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-worker-auth --from-literal=worker-auth-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-kata-auth --from-literal=kata-worker-auth-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-compiler-cache-rw --from-literal=compiler-cache-rw-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-compiler-cache-ro --from-literal=compiler-cache-ro-token="$(openssl rand -hex 32)"
kubectl -n "$NS" create secret generic sumex-github-app --from-file=github-app.pem="$HOME/.config/sumex/github-app.pem"
```

---

## 3. gRPC TLS/mTLS (`cert-manager`) & Ingress Setup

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

Checklist for TLS/mTLS and external HTTPS `/ui` + `/mcp`:
- **SAN expectations:** Certificates cover `<cp>.<ns>.svc.cluster.local` and `*.<ns>.pod.cluster.local` (override client checks with `--grpc-tls-domain`).
- **Mandatory worker allowlist:** Set `controlPlane.auth.allowedWorkerHosts` whenever `grpcTls.enabled: true` — empty lists reject every `RegisterWorker` RPC with `PERMISSION_DENIED`.
- **CLI mTLS usage:** Pass `--server https://sumex.example.com:50051 --grpc-ca-cert ca.crt --grpc-tls-cert client.crt --grpc-tls-key client.key`.
- **Ingress `Host`/`Origin` guards:** Match your Ingress DNS name in `controlPlane.auth.httpAllowedHosts`, `controlPlane.auth.httpAllowedOrigins`, and `controlPlane.github.detailsBaseUrl` (`https://sumex.example.com/ui`).

---

## 4. Dual Pool B: Dedicated Release Warm Pool (`--k8s-release-warm-pool`)

Helm renders only `<release>-kata-pool` (air-gapped PR sandboxes). Setting `kataPool.releaseWarmPool: "sumex-kata-release-pool"` passes `--k8s-release-warm-pool` to `sumex-server`, so you deploy the second pool separately with TCP `443` egress only (keeping dual-stack IMDS denied):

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
3. Release steps in `.sumex/pipeline.ts` declaring `stage: "release"`, `isolation: "ephemeral_vm"`, `cache_policy: "disabled"`, and `GH_TOKEN` in `env_allowlist` (note: ambient host `GH_TOKEN` stays blocked; only authoritative tag runs mint and revoke a single-repo token).

*(On clusters with IPv6 egress enabled, also add an `ipBlock` rule excluding `fd00:ec2::254/128`.)*

---

## 5. Bare-Metal `systemd` Hardening Walkthrough

For non-Kubernetes Linux hosts running [`deploy/systemd/sumex-server.service`](https://github.com/fike/sumex/blob/main/deploy/systemd/sumex-server.service):

```bash
sudo useradd --system --create-home --home-dir /var/lib/sumex --shell /usr/sbin/nologin sumex
sudo install -d -o sumex -g sumex -m 0750 /etc/sumex /var/lib/sumex
sudo install -o sumex -g sumex -m 0600 deploy/config/server.example.toml /etc/sumex/server.toml
sudo install -o sumex -g sumex -m 0600 /dev/null /etc/sumex/sumex.env
```

- Populate `/etc/sumex/sumex.env` with `SUMEX_AUTH_TOKEN` (and optional `SUMEX_GITHUB_APP_PRIVATE_KEY` path, `0600`).
- Enable **`Delegate=yes`** in the `[Service]` unit so per-step cgroup v2 `cpu.max`/`memory.max`/`pids.max` caps work cleanly.
- Grant the `sumex` account read/write access to `/dev/fuse` (`overlay`) or `/dev/kvm` (`firecracker`) as needed.

---

## 6. Day-1 Go-Live Readiness Checklist

Run all 8 checks before marking a cluster ready for team PRs:

1. **`sumex doctor --json`:** Zero hard errors on Git, sandbox, auth/TLS, and server reachability.
2. **`GET /healthz`:** Returns `{"status":"ok","version":"0.3.0"}`.
3. **`GET /cluster/status`:** Expected Pool A workers online (`total_workers`, `total_slots`, `effective_slots > 0`).
4. **`GET /github/status`:** Shows `"auth_mode":"app"` and incrementing `etag_304_hits` with zero auth errors.
5. **`GET /audit/verify`:** Returns `"valid":true`.
6. **`GET /ui`:** Loads in browser, accepts Bearer login, and displays all 8 tabs cleanly over HTTPS.
7. **`GET /metrics`:** Prometheus scrapes metrics (verify `ServiceMonitor` target is `UP`).
8. **Pool B smoke & Branch Rulesets:** One `isolation: "ephemeral_vm"` step succeeds and deletes its `SandboxClaim`; require both **`Sumex CI`** and **`Sumex Policy`** in GitHub Branch Rulesets.

Next step: configure alerts, backups, rotation, and incident runbooks in [Day-2 Operations & Runbooks](./operations-and-runbooks-day2.md).
