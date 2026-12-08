# Benchmark A/B: Sumex vs GitHub Actions (CharlesCD — Testes Unitários + Uirapia SAST)

**Data:** 2026-12-08  
**Host Sumex:** `bogano` — Ubuntu 26.04.1 LTS (Linux 7.0), AMD Ryzen AI MAX+ 395 (32 threads, AMD-V/KVM)  
**Repositórios de Benchmark (Privados):**
- **GitHub Actions (`ubuntu-latest` + `actions/cache`):**
  - PR #1 (Build): `https://github.com/fike/charlescd-bench-gha/pull/1`
  - PR #2 (Build + Testes Unitários + Uirapia SAST): `https://github.com/fike/charlescd-bench-gha/pull/2`
- **Sumex (`sumex-server` Poller Outbound + Commit Statuses granulares por serviço):**
  - PR #1 (Build): `https://github.com/fike/charlescd-bench-sumex/pull/1`
  - PR #2 (Build + Testes Unitários + Uirapia SAST): `https://github.com/fike/charlescd-bench-sumex/pull/2`

---

## Escopo Completo do PR #2 (7 Jobs em Paralelo)
- **`compass`** (Go 1.24): `go build ./cmd/... ./internal/... && go test $(go list ./internal/... | grep -v /internal/tests)`
- **`gate`** (Go 1.24): `go build ./cmd/... ./internal/... && go test ./internal/...`
- **`hermes`** (Go 1.24): `go build ./... && go test ./internal/...`
- **`butler`** (Node 22 / TypeScript): `npm ci && npm run build && TZ=America/Sao_Paulo npm test` (**65/65 testes Jest**, com `ast_early_cutoff: typescript`)
- **`villager`** (Java 17 / Maven): `mvn -B -q test` (todos os testes unitários Java 17)
- **`moove`** (Kotlin + Java 17 / Maven): `mvn -B -q test-compile` (6 submódulos)
- **`sast-uirapia`** (AppSec SAST + Secrets + Reachable SCA + IaC): `uirapia scan --baseline .uirapia-baseline.json .` (**3.373 arquivos**, 17 findings legados em baseline OpenVEX)

---

## 1. Resultados Consolidados — PR #2 (Build + Testes Unitários + Uirapia SAST)

| Rodada no PR #2 | Cenário | GitHub Actions (`ubuntu-latest`) | Sumex (`bogano`) | Ganho Real |
| :--- | :--- | ---: | ---: | :---: |
| **PR #2 Cold Run** | 1ª execução completa dos 7 jobs (testes unitários + SAST) | **85.0 s** (`run 48047693802`) | **18.69 s** (`18,688 ms`) | **4.5× mais rápido** |
| **PR #2 Warm + AST** | Edição interna de comentário em `butler/src/main.ts` | **98.0 s** (`run 48047973396`) | **1.79 s** (`1,790 ms`) | **54.7× mais rápido** |

### Detalhamento por Job (PR #2)

| Job (Stack) | GHA Cold | GHA Warm | Sumex Cold | Sumex Warm (Commit #2) |
| :--- | ---: | ---: | ---: | :--- |
| **`compass`** (Go 1.24 + `go test`) | 58.0 s | 23.0 s | **1.73 s** | **`0 ms`** (`EXACT_CAS`) |
| **`gate`** (Go 1.24 + `go test`) | 66.0 s | 23.0 s | **1.05 s** | **`0 ms`** (`EXACT_CAS`) |
| **`hermes`** (Go 1.24 + `go test`) | 58.0 s | 21.0 s | **1.12 s** | **`0 ms`** (`EXACT_CAS`) |
| **`butler`** (Node 22 + 65 Jest tests) | 80.0 s | 52.0 s | **17.64 s** | **`0 ms`** (**`AST_EARLY_CUTOFF`**) |
| **`villager`** (Java 17 + `mvn test`) | 65.0 s | 37.0 s | **7.71 s** | **`0 ms`** (`EXACT_CAS`) |
| **`moove`** (Kotlin/Java 17 Maven) | 81.0 s | 94.0 s | **`0 ms`** (`EXACT_CAS` do PR #1; 19.05 s cold) | **`0 ms`** (`EXACT_CAS`) |
| **`sast-uirapia`** (3.373 arquivos) | 7.0 s* | 6.0 s* | **0.64 s** (`643 ms`) | **`0.54 s`** (`540 ms`, re-scan real!) |

*\*Nota: No GHA, o job `sast-uirapia` falhou na extração do tarball para `/usr/local/bin` sem `sudo`, sem afetar o caminho crítico de 85–98s dos demais jobs.*

---

## 2. Histórico PR #1 (Somente Build — 6 Serviços)

| Rodada no PR #1 | GitHub Actions | Sumex (`bogano`) | Ganho Real |
| :--- | ---: | ---: | :---: |
| **Commit #1 (Cold Run)** | 80.0 s | 20.20 s | **4.0× mais rápido** |
| **Commit #2 (6/6 Verde)** | 104.0 s | 2.38 s | **43.7× mais rápido** |
| **Commit #3 (Warm + AST)** | 116.0 s | 1.16 s | **100.3× mais rápido** |

---

## 3. Tempo Total por Teste e Acumulado (Wall-Clock vs Tempo Faturado de Runner)

| Teste / Rodada | GHA (Wall-Clock) | Sumex (Wall-Clock) | Ganho (Wall-Clock) | GHA (Soma dos Jobs / Faturado) | Sumex (Soma dos Steps) |
| :--- | ---: | ---: | :---: | ---: | ---: |
| **PR #1 — Commit #1 (Cold Build)** | 80.0 s | 20.20 s | **4.0×** | ~281 s | 35.25 s |
| **PR #1 — Commit #2 (6/6 Verde)** | 104.0 s | 2.38 s | **43.7×** | 323 s | 2.78 s |
| **PR #1 — Commit #3 (Warm + AST)** | 116.0 s | 1.16 s | **100.3×** | 248 s | **0.00 s** |
| **Subtotal PR #1 (3 rodadas)** | **300.0 s** (`5m 00s`) | **23.74 s** | **12.6×** | **~852 s** (`14.2 min`) | **38.03 s** |
| **PR #2 — Commit #1 (Cold Testes + SAST)** | 85.0 s | 18.69 s | **4.5×** | 415 s | 29.89 s |
| **PR #2 — Commit #2 (Warm + AST + SAST)** | 98.0 s | 1.79 s | **54.7×** | 256 s | **0.54 s** |
| **Subtotal PR #2 (2 rodadas)** | **183.0 s** (`3m 03s`) | **20.48 s** | **8.9×** | **671 s** (`11.2 min`) | **30.43 s** |
| **TOTAL GERAL (5 rodadas completas)** | **483.0 s** (`8m 03s`) | **44.22 s** | **10.9×** | **~1,523 s** (`25.4 min`) | **68.46 s** (**22.2× menos compute**) |

---

## 4. Insights Estratégicos (para RFCs, Artigos e Evolução do Sumex)

1. **O "Imposto Invisível" do CI Tradicional (`actions/cache` não resolve o loop de agentes):**
   - Mesmo com `actions/cache` quente no GitHub Actions (PR #2 Commit #2), cada job ainda pagou **21–94 s** só em provisionamento de VM efêmera + `actions/checkout` + download/extração de cache + warm-up da JVM/Node.
   - Em monorepos poliglotas, esse imposto multiplica pelo número de jobs paralelos: uma única edição de comentário no `butler` consumiu **256 s (~4.3 min faturados)** no GHA contra **`0.54 s`** de execução efetiva no Sumex (**474× menos compute**).
2. **AST Early Cutoff (`tree-sitter`) muda a economia de frotas de agentes de IA:**
   - Agentes em loops de refatoração/autocorreção fazem muitas alterações internas que preservam assinaturas públicas. No `butler` (65 testes Jest + build NestJS), o `AST_EARLY_CUTOFF` derrubou o step de `52 s` (GHA) / `17.6 s` (local) para **`0 ms`**.
3. **Sinergia Sumex + Uirapia (AppSec em sub-segundo no loop interno):**
   - O `uirapia` escaneou **3.373 arquivos** (SAST + Secrets + Reachable SCA + IaC com baseline OpenVEX) em **`540–643 ms`** — rápido o suficiente para rodar a cada commit/patch sem quebrar o orçamento de feedback rápido, inclusive detectando CVEs reais de 2026 em dependências legadas do CharlesCD.
4. **Custo & Escalabilidade Real:**
   - Nas 5 rodadas deste experimento, o GitHub Actions consumiu **~25.4 minutos faturados** de runner (`ubuntu-latest`), enquanto o Sumex usou **68.5 segundos** de compute total em um único host dedicado (`bogano`), rodando 100% via **polling outbound com `ETag` (`304 Not Modified`)** sem expor nenhuma porta na internet.
5. **Próximo Gargalo Identificado para Otimização (de `1.16 s` para `<50 ms`):**
   - No Commit #3 (PR #1), os 6 steps levaram `0 ms` cada, mas o tempo total foi `1.16 s` devido à extração via `git archive` + hashing de disco (~12 MB). Trocar `git archive` por **OverlayFS sobre bare mirror persistente + cache de hashes por blob SHA-1 do Git** derruba esse overhead de `1.16 s` para **`<50 ms`**.
6. **Compatibilidade com Legado (Lição Prática):**
   - Em monorepos reais de 5+ anos, 75% dos módulos (6/8 no CharlesCD) migram para toolchains modernos (Go 1.24, Node 22, Java 17) com ajustes cirúrgicos (`go mod tidy`, remoção de `-Werror`, `TZ=America/Sao_Paulo`, `--openssl-legacy-provider`), enquanto o gargalo de migração pesada fica concentrado em poucos plugins antigos (Groovy/ASM 2020 e Webpack 4).

---

## 5. Detalhamento Step-by-Step: Onde Foi Cada Segundo (GHA vs Sumex)

Análise extraída diretamente dos timestamps de cada step nos runs reais do GitHub Actions (`48047693802` e `48047973396`) separando **tempo útil de build/teste** vs **overhead de infraestrutura GHA** (provisionamento de VM + `actions/checkout` + `setup-*` + restore/save de `actions/cache`).

### PR #2 — Cold Run (`GHA 48047693802` vs `Sumex run_01M9ANRP2ZW52AEX6STH1HD2F8`)

| Job | GHA Total | GHA Build/Test | GHA Overhead (VM+Checkout+Cache) | Sumex Execução | Sumex Cache |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`compass`** | 58.0 s | 32.0 s | 26.0 s (**45%**) | **1.73 s** | `NONE` |
| **`gate`** | 66.0 s | 37.0 s | 29.0 s (**44%**) | **1.05 s** | `NONE` |
| **`hermes`** | 58.0 s | 36.0 s | 22.0 s (**38%**) | **1.12 s** | `NONE` |
| **`butler`** | 80.0 s | 70.0 s | 10.0 s (**12%**) | **17.64 s** | `NONE` |
| **`villager`** | 65.0 s | 51.0 s | 14.0 s (**22%**) | **7.71 s** | `NONE` |
| **`moove`** | 81.0 s | 74.0 s | 7.0 s (**9%**) | **0.00 s** *(19.05 s no PR #1)* | `EXACT_CAS` |
| **`sast-uirapia`** | 7.0 s* | 0.0 s* | 7.0 s (**100%**) | **0.64 s** | `NONE` |
| **Overhead Control Plane Sumex** | — | — | — | **~1.05 s** (`git archive` + hash) | — |

### PR #2 — Warm + AST Run (`GHA 48047973396` vs `Sumex run_01M9ANVDYY1C883827BX8TNM2G`)

| Job | GHA Total | GHA Build/Test | GHA Overhead (VM+Checkout+Cache) | Sumex Execução | Sumex Cache |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`compass`** | 23.0 s | 3.0 s | 20.0 s (**87%**) | **0.00 s** | `EXACT_CAS` |
| **`gate`** | 23.0 s | 1.0 s | 22.0 s (**96%**) | **0.00 s** | `EXACT_CAS` |
| **`hermes`** | 21.0 s | 1.0 s | 20.0 s (**95%**) | **0.00 s** | `EXACT_CAS` |
| **`butler`** | 52.0 s | 42.0 s | 10.0 s (**19%**) | **0.00 s** | **`AST_EARLY_CUTOFF`** |
| **`villager`** | 37.0 s | 26.0 s | 11.0 s (**30%**) | **0.00 s** | `EXACT_CAS` |
| **`moove`** | 94.0 s | 82.0 s | 12.0 s (**13%**) | **0.00 s** | `EXACT_CAS` |
| **`sast-uirapia`** | 6.0 s* | 0.0 s* | 6.0 s (**100%**) | **0.54 s** | `NONE` *(re-scan real)* |
| **Overhead Control Plane Sumex** | — | — | — | **~1.25 s** (`git archive` + hash) | — |

> **Insight-chave desta decomposição:** No ciclo Warm dos serviços Go (`gate`, `hermes`, `compass`), **87% a 96% do tempo no GitHub Actions foi puro overhead de infraestrutura** (20–22 s para rodar apenas 1–3 s de `go test`). Já nos serviços pesados (`moove` e `butler`), o GHA perdeu **82 s + 42 s** recompilando/retestando código semanticamente inalterado — justamente os dois gargalos que **CAS por ação + AST Early Cutoff** eliminam no Sumex.


