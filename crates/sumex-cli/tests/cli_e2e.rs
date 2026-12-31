// SPDX-License-Identifier: Apache-2.0

use std::net::TcpListener;
use std::process::Command;

#[test]
fn sumex_cli_binary_e2e_init_import_help_and_connect_errors() {
    let bin = env!("CARGO_BIN_EXE_sumex");
    let repo = tempfile::tempdir().unwrap();

    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "cli@sumex.dev"],
        vec!["config", "user.name", "Sumex CLI"],
    ] {
        assert!(
            Command::new("git")
                .args(&args)
                .current_dir(repo.path())
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::write(repo.path().join("README.md"), "hello\n").unwrap();
    for args in [vec!["add", "."], vec!["commit", "-q", "-m", "init"]] {
        assert!(
            Command::new("git")
                .args(&args)
                .current_dir(repo.path())
                .status()
                .unwrap()
                .success()
        );
    }

    // 1. `sumex init` creates starter pipeline and is idempotent on repeat
    let init1 = Command::new(bin)
        .arg("init")
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(init1.status.success());
    assert!(repo.path().join(".sumex/pipeline.ts").exists());

    let init2 = Command::new(bin)
        .arg("init")
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(init2.status.success());
    assert!(String::from_utf8_lossy(&init2.stdout).contains("already exists"));

    // 2. `sumex import-gha` converts workflow with schedule & polyglot commands
    std::fs::create_dir_all(repo.path().join(".github/workflows")).unwrap();
    std::fs::write(
        repo.path().join(".github/workflows/ci.yml"),
        "name: Test\non:\n  schedule:\n    - cron: \"0 4 * * *\"\njobs:\n  test:\n    steps:\n      - run: go test ./...\n",
    )
    .unwrap();
    let imp = Command::new(bin)
        .args([
            "import-gha",
            "--workflow",
            ".github/workflows/ci.yml",
            "--out",
            ".sumex/imported.ts",
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(imp.status.success());
    let imported_src = std::fs::read_to_string(repo.path().join(".sumex/imported.ts")).unwrap();
    assert!(imported_src.contains("distiller: \"go\""));
    assert!(imported_src.contains("0 4 * * *"));

    // 2b. `sumex import-gha --out pipeline.ts` (relative path with empty parent) succeeds
    let imp_rel = Command::new(bin)
        .args([
            "import-gha",
            "--workflow",
            ".github/workflows/ci.yml",
            "--out",
            "pipeline.ts",
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(
        imp_rel.status.success(),
        "expected --out pipeline.ts to succeed, stderr: {}",
        String::from_utf8_lossy(&imp_rel.stderr)
    );
    assert!(repo.path().join("pipeline.ts").exists());

    // 3. Help output exposes `--stage` on `run` and `watch`
    let help_run = Command::new(bin).args(["run", "--help"]).output().unwrap();
    assert!(help_run.status.success());
    assert!(String::from_utf8_lossy(&help_run.stdout).contains("--stage"));

    let help_watch = Command::new(bin)
        .args(["watch", "--help"])
        .output()
        .unwrap();
    assert!(help_watch.status.success());
    assert!(String::from_utf8_lossy(&help_watch.stdout).contains("--stage"));

    // 4. `run` and `status` fail cleanly with connection context against an unused port
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_port = l.local_addr().unwrap().port();
    drop(l);
    let dead_url = format!("http://127.0.0.1:{unused_port}");

    let bad_run = Command::new(bin)
        .args(["--server", &dead_url, "run", "--stage", "post_merge"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!bad_run.status.success());
    assert!(String::from_utf8_lossy(&bad_run.stderr).contains("failed to connect"));

    let bad_status = Command::new(bin)
        .args(["--server", &dead_url, "status", "run_123"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!bad_status.status.success());

    // 5. `sumex init --agents` installs all 5 skills, subagent projections, and merges MCP configs idempotently
    let agent_repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(agent_repo.path().join(".cursor")).unwrap();
    std::fs::write(
        agent_repo.path().join(".cursor/mcp.json"),
        "{\n  \"mcpServers\": {\n    \"uirapia\": {\n      \"command\": \"uirapia\",\n      \"args\": [\"mcp\"]\n    }\n  }\n}\n",
    )
    .unwrap();

    let init_agents = Command::new(bin)
        .args(["init", "--agents"])
        .current_dir(agent_repo.path())
        .output()
        .unwrap();
    assert!(
        init_agents.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init_agents.stderr)
    );
    assert!(agent_repo.path().join(".sumex/pipeline.ts").exists());
    for skill in [
        "sumex-precommit-verify",
        "sumex-pipeline-author",
        "sumex-migrate-gha",
        "sumex-triage-diagnostics",
        "sumex-ops-and-runners",
    ] {
        assert!(
            agent_repo
                .path()
                .join(format!(".agents/skills/{skill}/SKILL.md"))
                .exists()
        );
        assert!(
            agent_repo
                .path()
                .join(format!(".claude/skills/{skill}/SKILL.md"))
                .exists()
        );
    }
    assert!(
        agent_repo
            .path()
            .join(".agents/subagents/sumex-ci-architect.md")
            .exists()
    );
    assert!(
        agent_repo
            .path()
            .join(".claude/agents/sumex-ci-architect.md")
            .exists()
    );
    assert!(
        agent_repo
            .path()
            .join(".cursor/agents/sumex-ci-architect.md")
            .exists()
    );
    assert!(
        agent_repo
            .path()
            .join(".github/agents/sumex-ci-architect.agent.md")
            .exists()
    );
    assert!(agent_repo.path().join(".vscode/mcp.json").exists());

    let merged_cursor_mcp =
        std::fs::read_to_string(agent_repo.path().join(".cursor/mcp.json")).unwrap();
    assert!(merged_cursor_mcp.contains("\"uirapia\""));
    assert!(merged_cursor_mcp.contains("\"sumex\""));

    // Customizing a skill file is preserved without `--force`, and restored with `--force`
    let custom_skill = agent_repo
        .path()
        .join(".agents/skills/sumex-precommit-verify/SKILL.md");
    std::fs::write(&custom_skill, "custom local note\n").unwrap();

    let rerun = Command::new(bin)
        .args(["init", "--agents"])
        .current_dir(agent_repo.path())
        .output()
        .unwrap();
    assert!(rerun.status.success());
    assert_eq!(
        std::fs::read_to_string(&custom_skill).unwrap(),
        "custom local note\n"
    );

    let forced = Command::new(bin)
        .args(["init", "--agents", "--force"])
        .current_dir(agent_repo.path())
        .output()
        .unwrap();
    assert!(forced.status.success());
    assert!(
        std::fs::read_to_string(&custom_skill)
            .unwrap()
            .contains("name: sumex-precommit-verify")
    );

    // 6. `sumex init --agents` invoked from a subdirectory installs at the git repository root
    let sub_repo = tempfile::tempdir().unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "cli@sumex.dev"],
        vec!["config", "user.name", "Sumex CLI"],
    ] {
        assert!(
            Command::new("git")
                .args(&args)
                .current_dir(sub_repo.path())
                .status()
                .unwrap()
                .success()
        );
    }
    let nested = sub_repo.path().join("crates/pkg");
    std::fs::create_dir_all(&nested).unwrap();
    let sub_init = Command::new(bin)
        .args(["init", "--agents"])
        .current_dir(&nested)
        .output()
        .unwrap();
    assert!(
        sub_init.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sub_init.stderr)
    );
    assert!(sub_repo.path().join(".sumex/pipeline.ts").exists());
    assert!(
        sub_repo
            .path()
            .join(".agents/skills/sumex-precommit-verify/SKILL.md")
            .exists()
    );
    assert!(!nested.join(".sumex/pipeline.ts").exists());
    assert!(!nested.join(".agents").exists());

    // 7. `sumex import-gha` refuses overwrite without `--force`, overwrites with `--force`,
    //    refuses symlinks, and emits compatibility warnings on stderr.
    let warn_wf = repo.path().join(".github/workflows/warn.yml");
    std::fs::write(
        &warn_wf,
        "name: Warn\njobs:\n  svc:\n    if: github.ref == 'refs/heads/main'\n    services:\n      redis:\n        image: redis:7\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo ok\n",
    )
    .unwrap();
    let warn_out = repo.path().join(".sumex/warn.ts");
    let first_imp = Command::new(bin)
        .args([
            "import-gha",
            "--workflow",
            warn_wf.to_str().unwrap(),
            "--out",
            warn_out.to_str().unwrap(),
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(
        first_imp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first_imp.stderr)
    );
    let warn_stderr = String::from_utf8_lossy(&first_imp.stderr);
    assert!(warn_stderr.contains("warning:"), "{warn_stderr}");
    assert!(warn_stderr.contains("services:"), "{warn_stderr}");
    assert!(warn_stderr.contains("if:"), "{warn_stderr}");
    assert!(warn_stderr.contains("uses:"), "{warn_stderr}");

    let deny_overwrite = Command::new(bin)
        .args([
            "import-gha",
            "--workflow",
            warn_wf.to_str().unwrap(),
            "--out",
            warn_out.to_str().unwrap(),
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!deny_overwrite.status.success());
    assert!(String::from_utf8_lossy(&deny_overwrite.stderr).contains("--force"));

    let force_overwrite = Command::new(bin)
        .args([
            "import-gha",
            "--workflow",
            warn_wf.to_str().unwrap(),
            "--out",
            warn_out.to_str().unwrap(),
            "--force",
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(force_overwrite.status.success());

    #[cfg(unix)]
    {
        let sym_out = repo.path().join(".sumex/sym-out.ts");
        std::os::unix::fs::symlink(repo.path().join("README.md"), &sym_out).unwrap();
        let sym_imp = Command::new(bin)
            .args([
                "import-gha",
                "--workflow",
                warn_wf.to_str().unwrap(),
                "--out",
                sym_out.to_str().unwrap(),
                "--force",
            ])
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(!sym_imp.status.success());
        assert!(String::from_utf8_lossy(&sym_imp.stderr).contains("symlink"));
    }

    // 8. `sumex run --tui` with piped stdio (non-TTY) falls back cleanly with zero alt-screen ANSI.
    let tui_piped = Command::new(bin)
        .args(["--server", &dead_url, "run", "--tui"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!tui_piped.status.success());
    let tui_out = String::from_utf8_lossy(&tui_piped.stdout);
    let tui_err = String::from_utf8_lossy(&tui_piped.stderr);
    assert!(
        tui_err.contains("not an interactive TTY"),
        "expected non-TTY fallback notice in stderr, got: {tui_err}"
    );
    assert!(!tui_out.contains("\x1b[?1049h"));
    assert!(!tui_err.contains("\x1b[?1049h"));

    // 9. `--help` exposes non-empty descriptions across root and all subcommands.
    let help_checks: &[(&[&str], &[&str])] = &[
        (&["--help"], &["--server", "--token", "doctor"]),
        (&["init", "--help"], &["--agents", "--mcp-url", "--force"]),
        (
            &["run", "--help"],
            &["--repo-id", "--step", "--stage", "--tui", "--json"],
        ),
        (
            &["watch", "--help"],
            &[
                "--repo-id",
                "--step",
                "--stage",
                "--interval-ms",
                "--debounce-ms",
            ],
        ),
        (&["status", "--help"], &["<RUN_ID>", "--json"]),
        (&["doctor", "--help"], &["--http-url", "--json"]),
    ];
    for (args, flags) in help_checks {
        let out = Command::new(bin).args(*args).output().unwrap();
        assert!(out.status.success(), "help failed for {args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for flag in *flags {
            assert!(
                stdout.contains(flag),
                "expected '{flag}' in `sumex {args:?}` output:\n{stdout}"
            );
        }
    }

    // 10. Manifest-aware `sumex init`, non-Git warning, `--force` hint, `--mcp-url`, and Blast Radius note.
    let go_repo = tempfile::tempdir().unwrap();
    std::fs::write(go_repo.path().join("go.mod"), "module example.com/demo\n").unwrap();
    let go_init = Command::new(bin)
        .arg("init")
        .current_dir(go_repo.path())
        .output()
        .unwrap();
    assert!(go_init.status.success());
    assert!(String::from_utf8_lossy(&go_init.stderr).contains("not inside a Git repository"));
    let go_pipe = std::fs::read_to_string(go_repo.path().join(".sumex/pipeline.ts")).unwrap();
    assert!(go_pipe.contains("distiller: \"go\""));
    let go_repeat = Command::new(bin)
        .arg("init")
        .current_dir(go_repo.path())
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&go_repeat.stdout).contains("--force"));

    let ts_repo = tempfile::tempdir().unwrap();
    std::fs::write(ts_repo.path().join("package.json"), "{}\n").unwrap();
    std::fs::write(ts_repo.path().join("tsconfig.json"), "{}\n").unwrap();
    assert!(
        Command::new(bin)
            .arg("init")
            .current_dir(ts_repo.path())
            .status()
            .unwrap()
            .success()
    );
    let ts_pipe = std::fs::read_to_string(ts_repo.path().join(".sumex/pipeline.ts")).unwrap();
    assert!(ts_pipe.contains("distiller: \"tsc\""));

    let rust_repo = tempfile::tempdir().unwrap();
    std::fs::write(rust_repo.path().join("Cargo.toml"), "[package]\n").unwrap();
    assert!(
        Command::new(bin)
            .arg("init")
            .current_dir(rust_repo.path())
            .status()
            .unwrap()
            .success()
    );
    let rust_pipe = std::fs::read_to_string(rust_repo.path().join(".sumex/pipeline.ts")).unwrap();
    assert!(rust_pipe.contains("distiller: \"cargo\""));

    let empty_dir = tempfile::tempdir().unwrap();
    let custom_mcp = "http://127.0.0.1:9090/mcp";
    let empty_init = Command::new(bin)
        .args(["init", "--agents", "--mcp-url", custom_mcp])
        .current_dir(empty_dir.path())
        .output()
        .unwrap();
    assert!(empty_init.status.success());
    let empty_stdout = String::from_utf8_lossy(&empty_init.stdout);
    assert!(empty_stdout.contains("HUMAN_REVIEW_REQUIRED"));
    let empty_pipe = std::fs::read_to_string(empty_dir.path().join(".sumex/pipeline.ts")).unwrap();
    assert!(empty_pipe.contains("distiller: \"auto\""));
    for cfg in [
        ".agents/mcp_config.json",
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
    ] {
        let txt = std::fs::read_to_string(empty_dir.path().join(cfg)).unwrap();
        assert!(txt.contains(custom_mcp), "missing {custom_mcp} in {cfg}");
    }

    // 11. `sumex run` validates Git repo before connecting, and connect errors include hints.
    let non_git_run = Command::new(bin)
        .args(["--server", &dead_url, "run"])
        .current_dir(empty_dir.path())
        .output()
        .unwrap();
    assert!(!non_git_run.status.success());
    let ng_err = String::from_utf8_lossy(&non_git_run.stderr);
    assert!(ng_err.contains("git init"), "got: {ng_err}");
    assert!(!ng_err.contains("failed to connect"), "got: {ng_err}");

    let hint_err = String::from_utf8_lossy(&bad_run.stderr);
    assert!(hint_err.contains("sumex-server"), "got: {hint_err}");
    assert!(hint_err.contains("sumex doctor"), "got: {hint_err}");

    // 12. `sumex doctor --json` reports structured diagnostics against an unreachable server.
    let doc_out = Command::new(bin)
        .args([
            "--server",
            &dead_url,
            "doctor",
            "--http-url",
            &dead_url,
            "--json",
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!doc_out.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["ok"], false);
    let checks = doc_json["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "git_binary" && c["status"] == "pass")
    );
    assert!(checks.iter().any(|c| c["id"] == "server_grpc"
        && c["status"] == "fail"
        && c["hint"].as_str().is_some_and(|h| !h.is_empty())));

    // 13. `sumex validate` exits 0 for a valid pipeline and 1 for missing/invalid pipeline.
    let val_ok = Command::new(bin)
        .args(["validate", "--file", ".sumex/pipeline.ts", "--json"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(
        val_ok.status.success(),
        "expected validate ok, stderr: {}",
        String::from_utf8_lossy(&val_ok.stderr)
    );
    let val_ok_json: serde_json::Value = serde_json::from_slice(&val_ok.stdout).unwrap();
    assert_eq!(val_ok_json["ok"], true);

    let val_missing = Command::new(bin)
        .args(["validate", "--file", ".sumex/does-not-exist.ts", "--json"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert_eq!(val_missing.status.code(), Some(1));
    let val_missing_json: serde_json::Value = serde_json::from_slice(&val_missing.stdout).unwrap();
    assert_eq!(val_missing_json["ok"], false);

    // 14. Global `--server` works both before and after subcommands, and `sumex init` suggests `sumex validate`.
    assert!(empty_stdout.contains("sumex validate"), "{empty_stdout}");
    let after_run = Command::new(bin)
        .args(["run", "--server", &dead_url, "--json"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!after_run.status.success());
    let after_err = String::from_utf8_lossy(&after_run.stderr);
    assert!(
        !after_err.contains("unexpected argument '--server'"),
        "got: {after_err}"
    );
    assert!(after_err.contains("sumex doctor"), "got: {after_err}");
    let runs_bad = Command::new(bin)
        .args(["runs", "--limit", "201"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!runs_bad.status.success());

    // 15. Issue #457: global `--http-url` before subcommands and real release workflows import + validate cleanly.
    let global_doc = Command::new(bin)
        .args([
            "--server",
            &dead_url,
            "--http-url",
            &dead_url,
            "doctor",
            "--json",
        ])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!global_doc.status.success());
    let global_doc_err = String::from_utf8_lossy(&global_doc.stderr);
    assert!(
        !global_doc_err.contains("unexpected argument '--http-url'"),
        "got: {global_doc_err}"
    );
    let global_doc_json: serde_json::Value = serde_json::from_slice(&global_doc.stdout).unwrap();
    assert_eq!(global_doc_json["server_http_url"], dead_url);

    let non_default_runs = Command::new(bin)
        .args(["--server", &dead_url, "runs", "--json"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!non_default_runs.status.success());
    let nd_err = String::from_utf8_lossy(&non_default_runs.stderr);
    assert!(nd_err.contains("--http-url"), "got: {nd_err}");
    assert!(nd_err.contains("SUMEX_HTTP_URL"), "got: {nd_err}");

    let non_default_doc = Command::new(bin)
        .args(["--server", &dead_url, "doctor", "--json"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    let nd_doc_json: serde_json::Value = serde_json::from_slice(&non_default_doc.stdout).unwrap();
    assert_eq!(nd_doc_json["server_http_url"], "");
    let nd_checks = nd_doc_json["checks"].as_array().unwrap();
    assert!(nd_checks.iter().any(|c| {
        c["id"] == "server_http_healthz"
            && c["status"] == "warn"
            && c["summary"]
                .as_str()
                .is_some_and(|s| s.contains("not assuming :8080"))
    }));

    let wf_fixtures: &[(&str, &str)] = &[
        (
            "macos-smoke.yml",
            r#"name: macOS CLI & installer smoke
on:
  push:
    tags:
      - 'v*'
  workflow_dispatch:
jobs:
  smoke:
    runs-on: macos-15
    steps:
      - name: Check bashism and run cargo tests
        run: |
          set -euo pipefail
          if [[ -x "/opt/homebrew/bin/brew" ]]; then
            echo "brew ready"
          fi
          cargo test --locked -p sumex-cli --lib
"#,
        ),
        (
            "release-binaries.yml",
            r#"name: Release Binaries & npm SDK
on:
  push:
    tags:
      - 'v*'
jobs:
  publish-release:
    runs-on: ubuntu-24.04
    steps:
      - name: Merge and upload assets
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: |
          shopt -s nullglob
          assets=(*.tar.gz)
          echo "${#assets[@]}"
"#,
        ),
        (
            "release-containers.yml",
            r#"name: Release Containers & OCI Helm Chart
on:
  push:
    tags:
      - 'v*'
jobs:
  build-and-publish-images:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        include:
          - artifact: sumex-worker-polyglot-multi-arch-container-artifact
            dockerfile: deploy/docker/Dockerfile.worker
            target: runtime-polyglot
            image: sumex-worker
            flavor: suffix=-polyglot
            cache_from: |
              type=gha,scope=sumex-worker-polyglot-primary-buildx-cache-layer
              type=gha,scope=sumex-worker-shared-base-buildx-cache-layer
              type=gha,scope=sumex-worker-extra-layer-cache-prefix-for-length
          - artifact: sumex-worker-rust-multi-arch-container-artifact
            dockerfile: deploy/docker/Dockerfile.worker
            target: runtime-rust
            image: sumex-worker
            flavor: suffix=-rust
            cache_from: |
              type=gha,scope=sumex-worker-rust-primary-buildx-cache-layer
              type=gha,scope=sumex-worker-shared-base-buildx-cache-layer
              type=gha,scope=sumex-worker-extra-layer-cache-prefix-for-length
    steps:
      - name: Build multi-arch image with SBOM and SLSA provenance verification
        run: echo build
"#,
        ),
    ];

    let fixture_wf_dir = repo.path().join(".github/workflows");
    std::fs::create_dir_all(&fixture_wf_dir).unwrap();
    for (wf_name, wf_body) in wf_fixtures {
        let wf_path = fixture_wf_dir.join(wf_name);
        std::fs::write(&wf_path, wf_body).unwrap();
        let out_rel = format!(".sumex/imported-{}.ts", wf_name.trim_end_matches(".yml"));
        let imp_real = Command::new(bin)
            .args([
                "import-gha",
                "--workflow",
                wf_path.to_str().unwrap(),
                "--out",
                &out_rel,
                "--force",
            ])
            .current_dir(repo.path())
            .output()
            .unwrap();
        let imp_stderr = String::from_utf8_lossy(&imp_real.stderr);
        assert!(
            imp_real.status.success(),
            "import-gha failed for {wf_name}: stderr={imp_stderr}"
        );
        let val_real = Command::new(bin)
            .args(["validate", "--file", &out_rel, "--json"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(
            val_real.status.success(),
            "validate failed for {wf_name}: stdout={} stderr={}",
            String::from_utf8_lossy(&val_real.stdout),
            String::from_utf8_lossy(&val_real.stderr)
        );
        let val_json: serde_json::Value = serde_json::from_slice(&val_real.stdout).unwrap();
        assert_eq!(val_json["ok"], true, "for {wf_name}: {val_json}");

        let generated = std::fs::read_to_string(repo.path().join(&out_rel)).unwrap();
        assert!(
            generated.contains("stage: \"release\""),
            "for {wf_name}:\n{generated}"
        );
        if *wf_name == "macos-smoke.yml" {
            assert!(
                generated.contains("[\"bash\",\"-eo\",\"pipefail\",\"-c\""),
                "expected bash -eo pipefail -c for {wf_name}:\n{generated}"
            );
            assert!(
                generated.contains("\"CARGO_TARGET_DIR\""),
                "expected CARGO_TARGET_DIR preserved for {wf_name}:\n{generated}"
            );
            assert!(
                imp_stderr.contains("workflow_dispatch") && imp_stderr.contains("release"),
                "expected workflow_dispatch release warning for {wf_name}: {imp_stderr}"
            );
        }
        if *wf_name == "release-binaries.yml" {
            assert!(
                generated.contains("[\"bash\",\"-eo\",\"pipefail\",\"-c\""),
                "expected bash -eo pipefail -c for {wf_name}:\n{generated}"
            );
            assert!(
                imp_stderr.contains("GITHUB_TOKEN") && imp_stderr.contains("env_allowlist"),
                "expected GITHUB_TOKEN warning for {wf_name}: {imp_stderr}"
            );
            assert!(
                imp_stderr.contains("NPM_TOKEN") && imp_stderr.contains("env_allowlist"),
                "expected NPM_TOKEN warning for {wf_name}: {imp_stderr}"
            );
        }
        let mut step_count = 0usize;
        for line in generated.lines() {
            if let Some(rest) = line.trim().strip_prefix("step(\"")
                && let Some((id, _)) = rest.split_once('"')
            {
                step_count += 1;
                assert!(
                    id.len() <= 128,
                    "step ID > 128 bytes ({}) in {wf_name}: {id}",
                    id.len()
                );
                if *wf_name == "release-containers.yml" {
                    assert_eq!(
                        id.len(),
                        128,
                        "expected clamped 128-byte hashed step ID in {wf_name}: {id}"
                    );
                }
            }
            if line.trim().starts_with("env_allowlist:") {
                assert!(
                    !line.contains("\"GITHUB_TOKEN\"") && !line.contains("\"NPM_TOKEN\""),
                    "stripped secret in env_allowlist for {wf_name}: {line}"
                );
            }
        }
        assert!(step_count >= 1, "expected imported step in {wf_name}");
    }
}
