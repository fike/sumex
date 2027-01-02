# AI Coding Agents, MCP, Diagnostic Distillation & FinOps

<!-- SPDX-License-Identifier: Apache-2.0 -->

Traditional CI/CD pipelines were built around human rhythms: edit code, commit, push a branch, wait 2–10 minutes, and read a 10,000-line raw ANSI (colored terminal) log. Autonomous coding agents (Claude Code, Cursor, Antigravity, Copilot, Codex) flip that profile completely:

- An agent may iterate through 5–20 candidate patches per task.
- Giving agents raw shell access or letting them push broken WIP commits pollutes Git history and wastes PR queues.
- Returning tens of kilobytes of raw compiler warnings and test progress bars burns context tokens and degrades reasoning quality.

Sumex treats AI coding agents as **first-class API clients**: patches are submitted in memory over **MCP**, failures are compressed by **`sumex-distill`**, optional LLM-as-a-Judge gates (`evalStep`) review intent after deterministic checks pass, and every iteration is tracked in **Agentic FinOps** telemetry.

---

## 1. Model Context Protocol (`/mcp`) & the Sumex Agent Pack

**MCP (Model Context Protocol)** is the standard JSON-RPC protocol allowing AI coding clients to call external tools deterministically. `sumex-server` exposes a **Streamable HTTP/SSE (Server-Sent Events)** MCP server (`protocolVersion: "2025-03-26"`) at `POST /mcp` and `GET /mcp` (protected by `Authorization: Bearer <SUMEX_AUTH_TOKEN>` when `--auth-token` is set).

Instead of instructing an agent to run arbitrary shell commands, the agent invokes six structured tools (full schemas in [CLI, Control Plane, Worker & Policy Reference](../reference/cli-server-api.md#42-exposed-mcp-tools-post-mcp)):

1. **`submit_patch`:** Submits a candidate `unified_diff` plus untracked/deleted `extra_files` (`upsert` / `delete`, preserving POSIX executable `mode`) over `base_commit`. Sumex materializes a virtual workspace, enforces `PolicyEngine` (always tagging MCP calls with `actor.kind = "AGENT"` so `.sumex/` trust separation applies), runs the pipeline DAG, and returns structured step summaries, `provenance_cas_hash`, `eval_verdicts`, and inline diagnostics. Pass `wait_for_completion: false` for immediate `QUEUED` dispatch, or `Accept: text/event-stream` with `params._meta.progressToken` to stream `notifications/progress` SSE updates until completion.
2. **`get_run_status`:** Polls step states, cache hits (`EXACT_CAS`, `AST_EARLY_CUTOFF`), `patch_to_feedback_ms`, and policy decisions for a `run_id`.
3. **`get_distilled_diagnostics`:** Fetches compact failure diagnostics filtered by optional `step_id`, bounded globally by `max_diagnostics` (default `10`, per-step stored cap `50`), and optionally trimmed to an approximate `max_tokens` budget (tracking dropped items via `truncated_count`).
4. **`get_finops`:** Queries persistent SQLite agent convergence, abandonment, token-savings, and compute cost metrics (`?repo_id`, `?since_ms`).
5. **`cancel_run`:** Cooperatively cancels an active speculative or asynchronous run (or reports the terminal state if already finished).
6. **`get_step_logs`:** Reads secret-redacted raw CAS logs for `(run_id, step_id)` sliced by optional `tail_lines` and approximate `max_tokens` (4 bytes/token).

### Zero-Friction Client Setup (`sumex init --agents`)

Running `sumex init --agents` installs the open-source **Sumex Agent Pack** alongside MCP configurations across Antigravity (`.agents/`), Claude Code (`.claude/`, `.mcp.json`), Cursor (`.cursor/`), VS Code (`.vscode/mcp.json`), and GitHub Copilot (`.github/agents/`). The pack includes 5 workflow skills (`sumex-precommit-verify`, `sumex-pipeline-author`, `sumex-migrate-gha`, `sumex-triage-diagnostics`, `sumex-ops-and-runners`) and the `sumex-ci-architect` subagent. See [Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](../how-to/github-dogfood-agents.md#3-connect-ai-coding-agents-via-mcp--sumex-agent-pack).

![AI Coding Agent Loop: MCP submit_patch, sumex-distill JSON, evalStep, and FinOps](../assets/diagram-agent-mcp-distill-finops.svg)

---

## 2. Diagnostic Distillation (`sumex-distill`)

**Diagnostic distillation** separates *archival logs for humans* from *compact error payloads for agents and TUIs*:

- Full secret-scrubbed stdout and stderr are always saved in L2 CAS and published to GitHub Check Runs (`Sumex CI / <step>`).
- In parallel, `sumex-distill` strips ANSI CSI/OSC terminal color/cursor escape codes and parses build/test failures into compact JSON objects (`file`, `line`, `col`, `code`, `message`, `hint`, `ast_context`, `clean_stack_trace`). In `v0.2.0+` Suite E benchmarks, reductions reached **`maven 95.6%`**, **`cargo 94.6%`**, **`tsc 88.7%`**, **`jest 75.3%`**, and **`sarif 49.9%`**.

### Built-In Distillers (`DiagnosticParserRegistry`)

Every step selects a preset via `distiller` (or `"auto"`, which probes `DiagnosticParserRegistry` implementations implementing `trait DiagnosticParser` in priority order from most specific to most generic):

| Preset | What `sumex-distill` Parses | Scope / Fallback Behavior |
| :--- | :--- | :--- |
| **`cargo`** | `cargo --message-format=json` compiler errors on **stdout** (extracting code, primary span, and first `help` hint), regex fallback for `rustc` text errors, and native **`cargo test` panic/failure blocks** (Rust 1.73+ & legacy panics, `Result::Err`, `should_panic`, filtered `clean_stack_trace`, deduplicated `test ... FAILED` summaries) | Emits compiler errors only (`warnings`/`notes` skipped in JSON mode); falls back to the 8-line tail if no error or failure matches |
| **`tsc`** | Single-line classic `file(line,col): error TS####:` and `--pretty` `file:line:col - error TS####:` diagnostics | Preserves up to 4 indented continuation lines joined with ` \| ` for multi-line type mismatch context |
| **`jest`** *(alias **`vitest`**)* | Jest and Vitest test failures and suite errors with `node_modules`-filtered `clean_stack_trace` | Strips noisy dependency stack frames to preserve agent context |
| **`pytest`** | Pytest short tracebacks (`file.py:line: *Error` + up to 12 preceding `E   ` lines), `ruff`/`flake8`/`mypy` lints, and standard Python tracebacks | Standard tracebacks emit one entry per stack frame without populating `clean_stack_trace` |
| **`go`** | Stateful `go test` output (`=== RUN`, `--- PASS/SKIP/FAIL` + buffered `file.go:line:` lines) and Go compiler errors | Non-failing test logs are discarded cleanly |
| **`junit`** *(aliases **`maven`**, **`gradle`**, **`javac`**)* | Zero-dependency XXE-safe JUnit XML (`<testsuites>`/`<testsuite>`, `<failure>`/`<error>`, CDATA, entity decoding, `DOCTYPE`/`ENTITY` ignored), Maven Surefire 2.x/3.x, and Maven/Gradle/`javac` compiler and test failures | Valid 0-failure JUnit XML suppresses the tail fallback under explicit `junit` without hijacking `auto` |
| **`sarif`** | Embedded OASIS **SARIF 2.1.0** JSON (rules, `{0}` message templates, suppressions, URI traversal safety, CWE/reachability/EPSS/KEV/CVSS—standard security severity and exploitability—metadata, `logicalLocations`, and `codeFlows` up to 5 stack hops) | Populates `clean_stack_trace` alongside `cargo` test panics and `jest`/`vitest`; valid 0-finding SARIF suppresses the tail fallback |
| **`generic` / Tail** | Generic `file:line(:col)?: (error\|ERROR\|FAILED): msg`; if no parser matches, joins the last 8 non-empty lines (`" \| "`) | Guarantees agents always see concise failure context instead of silent empty errors |

**Two important implementation notes:**
- **Tree-sitter `AstContext` enclosing symbol:** `extract_snippet` enforces workspace path containment (`canonicalize`), caps file reads at `2 MiB`, extracts a 4-line source window (`line - 2 ..= line + 1`), and resolves `ast_context.enclosing_symbol` (and `symbol_signature`) via `sumex-core`'s declarative `tree-sitter` `.scm` queries across Rust, TypeScript/JS, TSX/JSX, Python, Go, and Java (`256 KiB` AST parse cap, skipping leading `@` annotations, with a lightweight line-prefix fallback for unsupported languages).
- **Per-step cap, `max_tokens` & compression accounting:** `SumexEngine` stores up to `50` diagnostics per failed step (`DEFAULT_STEP_STORED_MAX_DIAGNOSTICS`), bounded across steps by MCP `max_diagnostics` (default `10`) and optional `max_tokens` (4-byte/token greedy truncation that updates `truncated_count`), and estimates `estimated_tokens_saved = raw_bytes.saturating_sub(distilled_bytes) / 4` (a 4-byte/token heuristic measured against pre-redaction report JSON).

### Minimal `get_distilled_diagnostics` Response Example

```json
{
  "run_id": "run_01JXYZ...",
  "diagnostics": [
    {
      "schema_version": "1.0",
      "run_id": "run_01JXYZ...",
      "step_id": "test-unit",
      "flakiness": { "verified_deterministic": true, "reexecutions": 0, "flaky_detected": false },
      "compression": { "raw_bytes": 18420, "distilled_bytes": 462, "compression_ratio": 0.975, "estimated_tokens_saved": 4489 },
      "raw_log_cas_hash": "sha256:9f86d0...",
      "diagnostics": [
        {
          "id": "diag-0",
          "severity": "error",
          "category": "compiler",
          "code": "E0308",
          "file": "crates/app/src/lib.rs",
          "line": 42,
          "column": 12,
          "end_line": 42,
          "symbol_signature": "pub fn add(a: i32, b: i32) -> i32",
          "ast_context": { "enclosing_symbol": "add", "snippet": "41 | pub fn add(a: i32, b: i32) -> i32 {\n42 |     \"oops\"\n43 | }" },
          "message": "mismatched types: expected `i32`, found `&str`",
          "clean_stack_trace": [],
          "hint": "return an integer expression"
        }
      ],
      "truncated_count": 0
    }
  ]
}
```

### Extending `sumex-distill` (`DiagnosticParser` Contract)

Custom parsers implement `trait DiagnosticParser: Send + Sync` in `crates/sumex-distill/src/registry.rs`:

- **Required methods:** `id(&self) -> &'static str` (canonical lowercase ID) and `parse(&self, input: &ParserInput<'_>) -> ParseOutcome`.
- **Optional hooks:** `matches_alias(&self, name)`, `auto_priority(&self) -> u16` (lower probes earlier; default `100`), `parse_with_limit(&self, input, max_diagnostics)`, and `is_confident_auto_match(&self, outcome)`.
- **Registration & probe order:** Call `DiagnosticParserRegistry::register(Box::new(MyParser))` (replaces any existing parser with the same `id()`). Built-in `"auto"` order: `sarif`, `junit`, `cargo`, `tsc`, `jest`, `pytest`, `go`, `generic`. Set `ParseOutcome.suppress_tail_fallback = true` for valid zero-finding payloads (e.g., clean SARIF or JUnit XML). Individual `message`, `hint`, and `snippet` fields cap at `2048` bytes.

---

## 3. LLM-as-a-Judge Pipeline Gates (`evalStep`)

Traditional CI checks *syntax, types, and unit tests*—it cannot evaluate whether a patch adheres to an architectural guideline or avoids a subtle security anti-pattern described in prose. `evalStep(id, { depends_on, model_profile, rubric, blocking })` adds an optional **post-DAG semantic evaluation gate** after deterministic build/test steps finish.

- **How it executes:** When `--eval-endpoint` (`SUMEX_EVAL_ENDPOINT`) is set, `EvalClient` enforces the following request and verdict guardrails:

  | Guardrail | Enforced Behavior |
  | :--- | :--- |
  | **Transport & timeouts** | `POST <endpoint>/chat/completions` (`temperature: 0.0`, `10 s` connect / `60 s` request, redirects disabled, userinfo/query/fragment rejected, `https://` required for non-loopback hosts with `--eval-api-key`, `1 MiB` response cap) |
  | **Prompt caps & anti-injection** | Wraps `spec.rubric`, `step_summary_json` (`16 KiB` cap), and `unified_diff` (`8000` UTF-8 bytes cap) in per-call randomized delimiters with anti-injection instructions and `[TRUNCATED: ...]` markers |
  | **Model allowlist** | Blank or `"default-judge"` profiles use `--eval-model`; any other `model_profile` must be listed in `--eval-allowed-model` (`SUMEX_EVAL_ALLOWED_MODELS`) |
  | **Verdict validation** | Requires finite `score` in `[0.0, 1.0]`, fails closed on `passed: true` with `score < 0.5`, and caps `reasoning` at `4096` bytes |
- **Blocking vs. advisory:** With `blocking: true`, a judge verdict of `passed: false` fails the overall run; otherwise the verdict is recorded under `eval_verdicts` on `GET /runs/{run_id}` and MCP `submit_patch`. When `--eval-endpoint` is unset, `blocking: true` evals **fail closed** with an explicit `SKIPPED (unconfigured)` verdict, while advisory (`blocking: false`) evals emit `SKIPPED (unconfigured)` without failing the run.
- **Current scope limits to keep in mind:**
  1. **Diff truncation & `extra_files`:** `EvalClient` truncates `unified_diff` at `8000` UTF-8 bytes (with an explicit `[TRUNCATED: ...]` warning telling the judge to evaluate conservatively) and does not yet forward untracked `extra_files` contents in the prompt.
  2. **Targeted runs (`--step`):** Naming an eval ID directly in `target_steps` still enforces that every `depends_on` step passed in that run before the eval executes.

### Minimal `eval_verdicts` Entry Example

```json
{
  "eval_id": "diff-safety",
  "model": "qwen2.5-coder:32b",
  "passed": true,
  "score": 0.92,
  "reasoning": "No permission bypasses or hardcoded credentials detected in the diff."
}
```

---

## 4. Agentic FinOps & Telemetry (`GET /finops`, `/metrics`, OTel)

Just as cloud FinOps tracks infrastructure spend per workload, **Agentic FinOps** tracks the **cost, latency, cache leverage, and convergence efficiency** of automated patch loops across restarts in SQLite WAL (`runs` table) and Prometheus/OpenTelemetry:

- **Convergence & abandonment:** Tracks how many iterations a `session_id` takes to reach its first passing run (`avg_convergence_loops`), `converged_sessions`, `abandoned_sessions`, and `abandonment_rate`.
- **Feedback speed & cache leverage:** `avg_patch_to_feedback_ms`, `cache_hits_exact`, `cache_hits_ast`, and `cache_misses`.
- **Compute & token savings:** `total_tokens_saved` and `total_compute_vcpu_ms`, aggregated globally and broken down by `by_repo` and `by_agent` (`(actor_id, model_name)`).

### How Sumex Computes FinOps Metrics (Read Carefully)

So operators interpret dashboards accurately without surprises:

1. **`compute_vcpu_ms` is a DSL-hint estimate:** On each cache miss, Sumex accumulates `step.duration_ms.max(1) * step.resources.vcpus.max(1)`—using the declared `resources.vcpus` metadata in `.sumex/pipeline.ts` rather than OS hardware CPU counters.
2. **`abandoned_sessions` means "not yet passed":** SQLite computes `abandoned_sessions = total_sessions - converged_sessions`. Any `session_id` whose runs have all failed or been blocked so far counts as abandoned at query time until a later run in that session passes.
3. **Who populates `session_id`:** MCP clients pass `actor.session_id` explicitly; `sumex-server`'s GitHub poller and cron scheduler also synthesize `session_id` values (`gh-pr-<repo>#<n>`, `gh-branch-<repo>@<branch>`, `gh-tag-<repo>@<tag>`, `cron-<key>-<ts>`), while `sumex-cli` sends an empty `session_id`. Filter `/finops` or `get_finops` by `repo_id`, `since_ms`, or inspect `by_agent` when isolating autonomous agent sessions from GitHub PR/branch traffic.
4. **OpenTelemetry & Prometheus exposition:** `GET /metrics` serves Prometheus `0.0.4` counters, histograms (`sumex.patch_to_feedback_ms`, `sumex.distillation_compression_ratio`, `sumex.agent_convergence_loops`), and persistent SQLite FinOps gauges (`max(in_memory, sqlite)`). Passing `--otlp-endpoint` additionally exports OpenTelemetry metrics periodically via OTLP (OpenTelemetry Protocol) HTTP/protobuf to `<endpoint>/v1/metrics`.

## 5. Operator Visibility: Embedded `/ui`, Declarative `--config` & CLI DX

Human operators need clear visibility into autonomous agent loops without bolting on an external frontend or scattering flags across manifests:

- **Embedded `/ui` Data-Free Shell & Rate Limits (`v0.3.0`):** Unauthenticated `Accept: text/html` serves a static data-free shell (zero SQLite lookup pre-auth) hardened with CSP, Trusted Types, CORP, and COOP. JSON/SSE calls use in-memory Bearer auth across 8 WCAG 2.1 AA tabs (`Runs`, `Run Detail`, `FinOps`, `Cluster`, `Queue`, `Poller`, `Scheduler`, `Audit`) with 3 partitioned rate-limit buckets (`120/s` API, `600/s` `/cache/sccache`, `30/s` `/ui`).
- **Declarative `--config` TOML (`v0.3.0`):** `sumex-server` and `sumex-worker` accept versioned `version = 1` TOML files (mountable via Helm `ConfigMap`). Strict `CLI > env > config > default` precedence lets Helm CLI flags override defaults cleanly, while unknown keys and plaintext secret keys are rejected at startup.
- **Local Developer DX Loops:** `sumex watch --json` streams one NDJSON verdict per save for editor integrations, `sumex validate` type-checks `.sumex/pipeline.ts` inside `oxc` + `rquickjs` offline, and `sumex doctor` checks Git, auth/TLS, sandboxes, and server health.

**Continue the architecture spine:**
- Previous: [Execution Tiers, Worker Pools & MicroVM Isolation](./isolation-and-execution-tiers.md)
- Next: [Guardrails, Trust Separation, SecretVault & SLSA Provenance](./policy-and-security.md)
