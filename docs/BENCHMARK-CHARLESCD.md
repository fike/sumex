---
title: Benchmark A/B — Sumex vs GitHub Actions (CharlesCD)
description: Comparativo reproduzível ponta a ponta em monorepo poliglota real (Go, Node/TypeScript, Java, Kotlin e SAST) comparando Sumex e GitHub Actions.
---

# Sumex vs GitHub Actions — Benchmark Poliglota (CharlesCD)

Este documento consolida o benchmark A/B controlado entre o **Sumex** e o **GitHub Actions** sobre os mesmos *commits*, testes unitários e análise de segurança estática em um monorepo poliglota real (projeto open-source **CharlesCD**).

---

## 1. Metodologia & Workload Avaliado

### Ambiente Comparado
* **GitHub Actions (Baseline Cloud):** runners hospedados `ubuntu-latest` com cache configurado via `actions/cache` e 7 jobs paralelos (~28 vCPUs agregadas).
* **Sumex (Host Dedicado / Cluster Kubernetes):**
  * **Nó Único / Control Plane:** Linux x86_64 (32 threads com suporte AMD-V/KVM, Firecracker `v1.18.0`).
  * **Cluster Kubernetes Multi-Tier (`--runner hybrid` / `cluster`):** Kubernetes `v1.35.6` (`containerd 2.1.6`), Pool A com *workers* persistentes + cache L1 CAS em `emptyDir` e Pool B com microVMs descartáveis via Kata Containers (`kata-clh-runtime-rs`).

### Escopo do Pipeline (7 Jobs em Paralelo)
* **`compass`** (Go 1.24): compilação + testes unitários (`go test`).
* **`gate`** (Go 1.24): compilação + testes unitários (`go test`).
* **`hermes`** (Go 1.24): compilação + testes unitários (`go test`).
* **`butler`** (Node 22 / TypeScript): `npm ci && npm run build` + **65/65 testes Jest**, com `ast_early_cutoff` em TypeScript via `tree-sitter`.
* **`villager`** (Java 17 / Maven): `mvn -B -q test`.
* **`moove`** (Kotlin + Java 17 / Maven): `mvn -B -q test-compile` (6 submódulos).
* **`sast-uirapia`** (AppSec SAST + Secrets + Reachable SCA + IaC): varredura completa sobre **3.373 arquivos** com baseline OpenVEX.

---

## 2. Comparativo Direto 1×1: Sumex vs GitHub Actions

![Comparativo Direto 1x1: GitHub Actions vs Sumex](./assets/benchmark-sumex-vs-gha-direct.svg)

| Rodada / Métrica | Cenário | GitHub Actions (`ubuntu-latest`) | Sumex | Ganho |
| :--- | :--- | ---: | ---: | :---: |
| **PR #1 · Cold Build** | 1ª compilação (6 serviços) — Wall-Clock E2E | 80.0 s | **20.20 s** | **4.0× mais rápido** |
| **PR #1 · Fix Incremental** | Correção pontual (6 serviços) — Wall-Clock E2E | 104.0 s | **2.38 s** | **43.7× mais rápido** |
| **PR #1 · Warm + AST Puro** | Cache CAS + AST Early Cutoff (6 serviços) — E2E | 116.0 s | **1.16 s** | **100.3× mais rápido** |
| **PR #2 · Cold Testes + SAST** | 1ª execução completa (7 jobs + 3.373 arqs) — E2E | 85.0 s | **18.69 s** | **4.5× mais rápido** |
| **PR #2 · Warm + AST + SAST** | Edição interna de comentário em TypeScript — E2E | 98.0 s | **1.79 s** | **54.7× mais rápido** |
| **Acumulado (5 commits)** | **Espera total (Wall-Clock)** | **483.0 s** (`8m 03s`) | **44.22 s** | **10.9× mais rápido** |
| **Acumulado (5 commits)** | **Tempo total dos jobs** (soma dos runners/steps) | **~1,523 s** (`25.4 min`) | **68.46 s** | **22.2× menor** |
| **1 Commit Cold (PR #2)** | **Tempo total dos jobs** (7 jobs paralelos) | **415.0 s** (`6.9 min`) | **29.89 s** | **13.9× menor** |
| **1 Commit Warm (PR #2)** | **Tempo total dos jobs** (7 jobs paralelos) | **256.0 s** (`4.3 min`) | **0.54 s** | **474× menor** |

---

## 3. Decomposição por Serviço (Onde Vai Cada Segundo)

A análise dos timestamps individuais de cada job explica por que o cache tradicional (`actions/cache`) não elimina a latência no GitHub Actions: mesmo quando a alteração de código não afeta um serviço, cada VM efêmera paga o custo fixo de provisionamento, `actions/checkout`, instalação de toolchain e restauração de cache.

![Decomposição por Serviço — Ciclo Warm + AST](./assets/benchmark-services-warm-ast.svg)

| Serviço (Stack) | GHA Cold (Total) | Sumex Cold | GHA Warm (Útil + Overhead VM/Cache) | Sumex Warm + AST | Cache Hit Sumex |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`moove`** (Kotlin/Maven) | 81.0 s | **0.00 s** *(19.05 s no PR #1)* | 94.0 s *(82 s + 12 s)* | **0.00 s** | `EXACT_CAS` |
| **`butler`** (Node 22 · 65 Jest) | 80.0 s | **17.64 s** | 52.0 s *(42 s + 10 s)* | **0.00 s** | `AST_EARLY_CUTOFF` |
| **`villager`** (Java 17 · Maven) | 65.0 s | **7.71 s** | 37.0 s *(26 s + 11 s)* | **0.00 s** | `EXACT_CAS` |
| **`gate`** (Go 1.24) | 66.0 s | **1.05 s** | 23.0 s *(1 s + **22 s = 96%**)* | **0.00 s** | `EXACT_CAS` |
| **`compass`** (Go 1.24) | 58.0 s | **1.73 s** | 23.0 s *(3 s + **20 s = 87%**)* | **0.00 s** | `EXACT_CAS` |
| **`hermes`** (Go 1.24) | 58.0 s | **1.12 s** | 21.0 s *(1 s + **20 s = 95%**)* | **0.00 s** | `EXACT_CAS` |
| **`sast-uirapia`** (3.373 arqs) | 7.0 s* | **0.64 s** | 6.0 s* *(overhead)* | **0.54 s** | Re-scan real em sub-segundo |

*\*Nota: na execução de referência do GitHub Actions, o passo de instalação da ferramenta SAST falhou por ausência de permissão elevada, sem alterar o caminho crítico de 85–98 s dos demais jobs.*

---

## 4. Topologias de Implantação (Nó Único, Híbrido e Kubernetes Multi-Tier)

Além do executor local com isolamento *copy-on-write* (`overlay`), o Sumex opera em **modo distribuído no Kubernetes** (sem sistema de arquivos compartilhado — sincronização incremental SHA-256 sobre gRPC) e em **modo híbrido (`--runner hybrid`)**, combinando execução local no Tier 0 com *spillover* para Pods Pool A e isolamento Zero-Trust em microVMs Pool B.

![Topologias de Implantação Sumex vs GitHub Actions](./assets/benchmark-topologies-overview.svg)

| Topologia / Modo | Cold (Wall-Clock E2E) | Cold (Tempo total dos jobs) | Warm + AST (Wall-Clock E2E) | Destaque Arquitetural |
| :--- | ---: | ---: | ---: | :--- |
| **GitHub Actions (`ubuntu-latest`)** | 85.00 s | 415.00 s | 98.00 s | Baseline com 7 VMs paralelas (~28 vCPUs) |
| **Sumex Local (`OverlayIsolatedRunner`)** | **24.43 s** (`3.5×`) | **60.00 s** (`6.9×` menor) | **0.85 s** (`115.3×`) | Execução local zero-rede com CoW |
| **Sumex Híbrido (`Tier 0 + 3 Pods Pool A`)** | **24.93 s** (`3.4×`) | **62.26 s** (`6.7×` menor) | **0.88 s** (`111.6×`) | 4 jobs locais + 3 em K8s no Cold; 7/7 locais no Warm |
| **Sumex Distribuído K8s (`3 Pods Pool A`)** | **32.18 s** (`2.6×`) | **106.27 s** (`3.9×` menor) | **0.92 s** (`106.5×`) | `99.97%` de cache hits L1 no Warm (`1` blob / `3.381` hits) |
| **Sumex Híbrido Compacto (`4 vCPU + 1 Pod`)** | **46.38 s** (`1.8×`) | **87.06 s** (`4.8×` menor) | — | Apenas **8 vCPUs** totais superando **28 vCPUs** no GHA |

### Concorrência Multi-PR e Latência por Camada de Isolamento
* **Enxame de 4 PRs simultâneos sob contenção (`4 vCPUs`):** ativar `sumex-server --runner hybrid` com spillover para 3 Pods Pool A reduziu a latência média por PR de `6.15 s` para **`3.89 s` (`1.58×` mais rápido)**, mantendo PRs Go entre **`1.75–2.83 s`**.
* **Custo de isolamento por step (Suites Multi-Tier):**
  * **Pool A Warm L1 Delta Sync (`sumex-worker` + `emptyDir`):** **`4.4 ms`** E2E (`0 ms` boot).
  * **Overlay CoW Local (`fuse-overlayfs`) / Tier 0 Híbrido:** **`8.4–9.4 ms`** E2E.
  * **MicroVM KVM Dedicada — Firecracker (`AF_VSOCK`):** **`52.6 ms`** E2E (`4.4 ms` snapshot restore).
  * **MicroVM Efêmera Zero-Trust — Kata Cloud Hypervisor (`SandboxWarmPool`):** **`53.6–71.0 ms`** E2E (`23.6–37.0 ms` claim).

---

## 5. Principais Conclusões

1. **O gargalo invisível do CI baseado em VMs efêmeras:** mesmo com cache quente, jobs pequenos (como microsserviços Go) desperdiçam **87%–96%** do tempo do GitHub Actions apenas inicializando ambiente, fazendo checkout e restaurando artefatos.
2. **AST Early Cutoff redefine loops internos e agentes autônomos:** refatorações que preservam assinaturas públicas são descartadas via `tree-sitter` antes da execução de testes pesados (ex.: 65 testes Jest no `butler` reduzidos de `52 s` para `0 ms`).
3. **AppSec em sub-segundo no loop de commit:** a análise SAST/Secrets/SCA sobre 3.373 arquivos concluiu em **`540–643 ms`**, viabilizando verificação contínua de segurança a cada patch sem comprometer a latência de feedback.
4. **Eficiência de recursos com arquitetura multi-tier:** combinando execução especulativa local, spillover Kubernetes sem filesystem compartilhado e microVMs Firecracker/Kata sob demanda, o Sumex supera o tempo ponta a ponta do GitHub Actions consumindo até **3.5× menos vCPUs** e reduzindo o **Tempo total dos jobs** em **6.9× (Cold)** e **>400× (Warm)**.
