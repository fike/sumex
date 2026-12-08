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
}
