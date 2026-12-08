import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "sumex-self-ci",
  steps: [
    step("fmt", {
      command: ["cargo", "fmt", "--all", "--", "--check"],
      inputs: ["Cargo.toml", "crates/**/*.rs"],
      resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 60000 },
    }),
    step("check", {
      command: ["cargo", "check", "--workspace", "--message-format=json"],
      inputs: ["Cargo.toml", "crates/**/*.rs", "proto/**/*.proto"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("clippy", {
      depends_on: ["check"],
      command: ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
      inputs: ["Cargo.toml", "crates/**/*.rs", "proto/**/*.proto"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("test-unit", {
      depends_on: ["check"],
      command: ["cargo", "test", "--workspace", "--lib"],
      inputs: ["Cargo.toml", "crates/**/*.rs", "proto/**/*.proto"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      flakiness: { retry_on_fail: true, max_retries: 2 },
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("test-e2e", {
      depends_on: ["test-unit"],
      command: ["cargo", "test", "-p", "sumex-server", "--test", "e2e"],
      inputs: ["Cargo.toml", "crates/**/*.rs", "proto/**/*.proto"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("test-mutation", {
      depends_on: ["test-unit"],
      command: ["cargo", "mutants", "-p", "sumex-policy", "--no-shuffle", "-j", "8", "--timeout", "30"],
      inputs: ["Cargo.toml", "crates/sumex-policy/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      resources: { vcpus: 8, memory_mb: 4096, timeout_ms: 300000 },
    }),
    step("test-mutation-core", {
      depends_on: ["test-unit"],
      command: ["cargo", "mutants", "-p", "sumex-core", "--no-shuffle", "-j", "8", "--timeout", "30"],
      inputs: ["Cargo.toml", "crates/sumex-core/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      resources: { vcpus: 8, memory_mb: 4096, timeout_ms: 300000 },
    }),
    step("test-coverage", {
      depends_on: ["test-unit"],
      command: ["cargo", "llvm-cov", "--workspace", "--summary-only", "--fail-under-lines", "80"],
      inputs: ["Cargo.toml", "crates/**/*.rs", "proto/**/*.proto"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 300000 },
    }),
    step("sast-uirapia", {
      command: ["/home/fike/.local/bin/uirapia", "scan", "."],
      inputs: ["crates/**/*.rs", "sdks/**/*.ts", "deploy/**/*"],
      resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 60000 },
    }),
    step("package-release-verify", {
      stage: "release",
      depends_on: ["test-unit", "sast-uirapia"],
      command: ["./deploy/scripts/package-release.sh", "v0.1.0-verify"],
      inputs: ["Cargo.toml", "Cargo.lock", "crates/**/*.rs", "deploy/**/*"],
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 300000 },
    }),
  ],
});
