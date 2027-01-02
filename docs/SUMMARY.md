# Summary

<!-- SPDX-License-Identifier: Apache-2.0 -->

[Documentation Hub](README.md)

# Start Here

- [From GitHub Actions to Sumex: Core Concepts](explanation/from-ci-to-sumex.md)
- [Why Speculative CI/CD, DAGs, TypeScript, CAS, ASTs & MicroVMs](explanation/why-these-technologies.md)
- [Quickstart: Install, Control Plane & Speculative TUI](tutorials/quickstart.md)

# Core Concepts & Architecture

- [Speculative Engine, Virtual Workspaces & Hermetic DSL](explanation/speculative-engine.md)
- [Caching, AST Early Cutoff & Shared-Nothing Sync](explanation/caching-and-ast-cutoff.md)
- [Execution Tiers, Worker Pools & MicroVM Isolation](explanation/isolation-and-execution-tiers.md)
- [AI Coding Agents, MCP, Diagnostic Distillation & FinOps](explanation/agent-workflows-distillation-finops.md)
- [Guardrails, Trust Separation, SecretVault & SLSA Provenance](explanation/policy-and-security.md)

# How-To Guides

- [Self-Hosted GitHub App CI/CD & AI Agent MCP Setup](how-to/github-dogfood-agents.md)
- [Docker Compose, Multi-Tier Kubernetes & Helm](how-to/distributed-kubernetes.md)
- [Pool B Offline Dependency Caches & Cargo Workspace Hydration](how-to/kata-offline-cache.md)

# Production Operations (Day-0, Day-1 & Day-2)

- [Day-0: Architecture Selection, Sizing & Prerequisites](how-to/production-planning-day0.md)
- [Day-1: Production Deployment, Config, Secrets, TLS & Go-Live](how-to/production-deploy-day1.md)
- [Day-2: Observability, Maintenance, Backup/Restore & Runbooks](how-to/operations-and-runbooks-day2.md)

# Reference

- [TypeScript Pipeline DSL & @sumex/sdk](reference/pipeline-sdk.md)
- [CLI, Control Plane, Worker & Policy Reference](reference/cli-server-api.md)
- [Glossary of Sumex Terms](reference/glossary.md)

# Benchmarks, Roadmap & RFCs

- [Polyglot Benchmark: Sumex vs GitHub Actions (CharlesCD)](BENCHMARK-CHARLESCD.md)
- [Project Roadmap & Maintenance Policy](explanation/roadmap.md)
- [RFC-001: Agent-Native Speculative CI/CD Engine](RFC-001.md)
- [RFC-002: Distributed Workers & Multi-Tier Kubernetes](RFC-002-DISTRIBUTED-K8S.md)
- [RFC-003: Read-Only Base Compilation Cache Seeding for Pool B](RFC-003-POOL-B-READ-ONLY-COMPILE-CACHE.md)

# Security, Contributing & Maintainer Operations

- [Contributing: Setup, CI Traps & Extension Recipes](how-to/contributing.md)
- [Security Threat Model (STRIDE)](security/threat-model.md)
- [Security Assurance Case & Requirements](security/assurance-case.md)
- [Pre-Release Verification Gate, Scorecard & OpenSSF Checklist](how-to/release-checklist.md)
