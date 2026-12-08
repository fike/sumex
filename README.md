# Sumex

**Agent-Native Speculative CI/CD Engine** — built in Rust for sub-second feedback loops, high concurrency, and strict kernel isolation.

## Highlights
- **Zero-Runtime TypeScript Pipelines (`.sumex/pipeline.ts`):** Transpiled in-memory via `oxc` and executed in a deterministic `rquickjs` sandbox (no external Node/Bun/Deno).
- **Content-Addressable Storage (CAS SHA-256) + AST Early Cutoff (`tree-sitter`):** Skips unchanged steps (`EXACT_CAS`) and downstream steps whose public Rust/TypeScript API signatures did not change (`AST_EARLY_CUTOFF`).
- **Firecracker microVMs (KVM Snapshots + `AF_VSOCK`):** ~17 ms snapshot restore for strict kernel isolation of untrusted agent code.
- **API-First for Agents & Humans:** Native **MCP over Streamable HTTP/SSE** (`/mcp`) + **gRPC** (`sumex-cli` with Ratatui TUI) + **GitHub Outbound ETag Poller** (Commit Statuses + PR Evidence logs + Checks API with zero inbound ports).
- **Governance & Provenance (`sumex-policy`):** Secret leak hard-blocking, `.sumex/` trust separation, Test Integrity Delta, append-only hash-chained Audit Trail (`/audit/verify`), and **SLSA Provenance v1.0** (`in-toto`) attestations.
- **Structured Error Distillation (`sumex-distill`):** Compresses raw compiler/test logs by >80–98% into LLM-ready JSON diagnostics + OpenAI-compatible LLM-as-a-Judge evals.

## Quickstart

```bash
# Build & test the workspace
cargo test --workspace

# Start Control Plane (gRPC :50051 + HTTP/MCP :8080)
./target/debug/sumex-server --repo-root .

# Run local diff remotely via gRPC CLI / TUI
./target/debug/sumex run --tui

# Import an existing GitHub Actions workflow
./target/debug/sumex import-gha
```

## Documentation
- [RFC-001: Architecture, Hypotheses & Protocols](docs/RFC-001.md)
- [CharlesCD Polyglot Benchmark: Sumex vs GitHub Actions](docs/BENCHMARK-CHARLESCD.md)

---
_Self-dogfooded with Sumex CI + Uirapia SAST._
