---
title: A/B Benchmark — Sumex vs GitHub Actions (CharlesCD)
description: Reproducible end-to-end benchmark on a real polyglot monorepo (Go, Node/TypeScript, Java, Kotlin, and SAST) comparing Sumex and GitHub Actions.
---

# Sumex vs GitHub Actions — Polyglot Benchmark (CharlesCD)

This document summarizes a controlled A/B benchmark between **Sumex** and **GitHub Actions** across identical commits, unit tests, and static application security analysis on a real-world polyglot monorepo (the open-source **CharlesCD** project).

---

## 1. Methodology & Evaluated Workload

### Compared Environments
* **GitHub Actions (Cloud Baseline):** GitHub-hosted `ubuntu-latest` runners with `actions/cache` configured across 7 parallel jobs (~28 aggregate vCPUs).
* **Sumex (Dedicated Host / Kubernetes Cluster):**
  * **Single-Node / Control Plane:** Linux x86_64 host (32 threads with AMD-V/KVM, Firecracker `v1.18.0`).
  * **Multi-Tier Kubernetes Cluster (`--runner hybrid` / `cluster`):** Kubernetes `v1.35.6` (`containerd 2.1.6`), Pool A persistent workers with isolated `emptyDir` L1 CAS cache, and Pool B ephemeral zero-trust microVMs via Kata Containers (`kata-clh-runtime-rs`).

### Pipeline Scope (7 Parallel Jobs)
* **`compass`** (Go 1.24): build + unit tests (`go test`).
* **`gate`** (Go 1.24): build + unit tests (`go test`).
* **`hermes`** (Go 1.24): build + unit tests (`go test`).
* **`butler`** (Node 22 / TypeScript): `npm ci && npm run build` + **65/65 Jest unit tests**, with `tree-sitter` TypeScript `ast_early_cutoff` enabled.
* **`villager`** (Java 17 / Maven): `mvn -B -q test`.
* **`moove`** (Kotlin + Java 17 / Maven): `mvn -B -q test-compile` (6 submodules).
* **`sast-uirapia`** (AppSec SAST + Secrets + Reachable SCA + IaC): full repository scan across **3,373 files** with OpenVEX baseline.

---

## 2. Direct 1×1 Comparison: Sumex vs GitHub Actions

![Direct 1x1 Comparison: GitHub Actions vs Sumex](./assets/benchmark-sumex-vs-gha-direct.svg)

| Round / Metric | Scenario | GitHub Actions (`ubuntu-latest`) | Sumex | Speedup |
| :--- | :--- | ---: | ---: | :---: |
| **PR #1 · Cold Build** | First build (6 services) — Wall-Clock E2E | 80.0 s | **20.20 s** | **4.0× faster** |
| **PR #1 · Incremental Fix** | Targeted patch (6 services) — Wall-Clock E2E | 104.0 s | **2.38 s** | **43.7× faster** |
| **PR #1 · Pure Warm + AST** | CAS + AST Early Cutoff (6 services) — E2E | 116.0 s | **1.16 s** | **100.3× faster** |
| **PR #2 · Cold Tests + SAST** | First full run (7 jobs + 3,373 files) — E2E | 85.0 s | **18.69 s** | **4.5× faster** |
| **PR #2 · Warm + AST + SAST** | Internal comment edit in TypeScript — E2E | 98.0 s | **1.79 s** | **54.7× faster** |
| **Cumulative (5 commits)** | **Total Wall-Clock wait** | **483.0 s** (`8m 03s`) | **44.22 s** | **10.9× faster** |
| **Cumulative (5 commits)** | **Total Job Time** (sum of all runners/steps) | **~1,523 s** (`25.4 min`) | **68.46 s** | **22.2× less** |
| **1 Cold Commit (PR #2)** | **Total Job Time** (7 parallel jobs) | **415.0 s** (`6.9 min`) | **29.89 s** | **13.9× less** |
| **1 Warm Commit (PR #2)** | **Total Job Time** (7 parallel jobs) | **256.0 s** (`4.3 min`) | **0.54 s** | **474× less** |

---

## 3. Per-Service Breakdown (Where Every Second Goes)

Inspecting individual job step timestamps explains why traditional `actions/cache` does not eliminate latency on GitHub Actions: even when a commit leaves a service untouched, every ephemeral VM still pays fixed overhead for VM provisioning, `actions/checkout`, toolchain setup, and cache restore/save.

![Per-Service Breakdown — Warm + AST Cycle](./assets/benchmark-services-warm-ast.svg)

| Service (Stack) | GHA Cold (Total) | Sumex Cold | GHA Warm (Work + VM/Cache Overhead) | Sumex Warm + AST | Sumex Cache Hit |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`moove`** (Kotlin/Maven) | 81.0 s | **0.00 s** *(19.05 s on PR #1)* | 94.0 s *(82 s + 12 s)* | **0.00 s** | `EXACT_CAS` |
| **`butler`** (Node 22 · 65 Jest) | 80.0 s | **17.64 s** | 52.0 s *(42 s + 10 s)* | **0.00 s** | `AST_EARLY_CUTOFF` |
| **`villager`** (Java 17 · Maven) | 65.0 s | **7.71 s** | 37.0 s *(26 s + 11 s)* | **0.00 s** | `EXACT_CAS` |
| **`gate`** (Go 1.24) | 66.0 s | **1.05 s** | 23.0 s *(1 s + **22 s = 96%**)* | **0.00 s** | `EXACT_CAS` |
| **`compass`** (Go 1.24) | 58.0 s | **1.73 s** | 23.0 s *(3 s + **20 s = 87%**)* | **0.00 s** | `EXACT_CAS` |
| **`hermes`** (Go 1.24) | 58.0 s | **1.12 s** | 21.0 s *(1 s + **20 s = 95%**)* | **0.00 s** | `EXACT_CAS` |
| **`sast-uirapia`** (3,373 files) | 7.0 s* | **0.64 s** | 6.0 s* *(overhead)* | **0.54 s** | Live sub-second re-scan |

*\*Note: In the GitHub Actions reference run, the SAST tool installation step failed without elevated permissions, without affecting the 85–98 s critical path of the remaining jobs.*

---

## 4. Deployment Topologies (Single-Node, Hybrid, and Multi-Tier Kubernetes)

Beyond local copy-on-write execution (`overlay`), Sumex runs in **distributed Kubernetes mode** (zero shared filesystem — incremental SHA-256 blob sync over gRPC) and in **hybrid mode (`--runner hybrid`)**, combining Tier 0 local execution with Pool A spillover Pods and Pool B zero-trust microVMs.

![Sumex Deployment Topologies vs GitHub Actions](./assets/benchmark-topologies-overview.svg)

| Topology / Mode | Cold (Wall-Clock E2E) | Cold (Total Job Time) | Warm + AST (Wall-Clock E2E) | Architectural Highlight |
| :--- | ---: | ---: | ---: | :--- |
| **GitHub Actions (`ubuntu-latest`)** | 85.00 s | 415.00 s | 98.00 s | Baseline with 7 parallel VMs (~28 vCPUs) |
| **Sumex Local (`OverlayIsolatedRunner`)** | **24.43 s** (`3.5×`) | **60.00 s** (`6.9×` less) | **0.85 s** (`115.3×`) | Zero-network local CoW isolation |
| **Sumex Hybrid (`Tier 0 + 3 Pool A Pods`)** | **24.93 s** (`3.4×`) | **62.26 s** (`6.7×` less) | **0.88 s** (`111.6×`) | 4 local jobs + 3 in K8s on Cold; 7/7 local on Warm |
| **Sumex Distributed K8s (`3 Pool A Pods`)** | **32.18 s** (`2.6×`) | **106.27 s** (`3.9×` less) | **0.92 s** (`106.5×`) | `99.97%` L1 hit rate on Warm (`1` blob / `3,381` hits) |
| **Sumex Compact Hybrid (`4 vCPUs + 1 Pod`)** | **46.38 s** (`1.8×`) | **87.06 s** (`4.8×` less) | — | Just **8 vCPUs** total outperforming **28 vCPUs** on GHA |

### Multi-PR Concurrency & Per-Layer Isolation Latency
* **4-PR Simultaneous Swarm under CPU Contention (`4 vCPUs`):** Enabling `sumex-server --runner hybrid` spillover across 3 Pool A Pods cut average per-PR latency from `6.15 s` down to **`3.89 s` (`1.58×` faster)**, keeping Go service PRs between **`1.75–2.83 s`**.
* **Per-Step Isolation Latency (Multi-Tier Suites):**
  * **Pool A Warm L1 Delta Sync (`sumex-worker` + `emptyDir`):** **`4.4 ms`** E2E (`0 ms` boot).
  * **Local Overlay CoW (`fuse-overlayfs`) / Hybrid Tier 0:** **`8.4–9.4 ms`** E2E.
  * **Dedicated KVM MicroVM — Firecracker (`AF_VSOCK`):** **`52.6 ms`** E2E (`4.4 ms` snapshot restore).
  * **Ephemeral Zero-Trust MicroVM — Kata Cloud Hypervisor (`SandboxWarmPool`):** **`53.6–71.0 ms`** E2E (`23.6–37.0 ms` claim).

---

## 5. Key Takeaways

1. **The hidden cost of ephemeral VM CI:** Even with warm `actions/cache`, small services (such as Go microservices) spend **87%–96%** of GitHub Actions wall time simply booting VMs, checking out code, and restoring toolchain caches.
2. **AST Early Cutoff transforms tight dev and AI agent loops:** Internal refactors that leave public signatures unchanged are pruned via `tree-sitter` before running heavy suites (cutting Node/Jest CI on `butler` from `52 s` down to `0 ms`).
3. **Sub-second AppSec on every patch:** Full SAST, secret detection, and reachable SCA scanning over 3,373 files finishes in **`540–643 ms`**, making continuous security verification practical on every agent iteration.
4. **Resource efficiency across tiers:** Combining speculative local execution, shared-nothing Kubernetes spillover, and on-demand Firecracker/Kata microVMs outperforms GitHub Actions wall-clock latency while using up to **3.5× fewer vCPUs** and reducing **Total Job Time** by **6.9× (Cold)** and **>400× (Warm)**.
