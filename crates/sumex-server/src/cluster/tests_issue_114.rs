// SPDX-License-Identifier: Apache-2.0

use super::worker_service::collect_declared_outputs;

#[test]
fn collect_declared_outputs_includes_explicit_target_and_node_modules_and_propagates_errors() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path();
    std::fs::create_dir_all(ws.join("target/release")).unwrap();
    std::fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::fs::write(ws.join("target/release/app"), b"bin").unwrap();
    std::fs::write(ws.join("node_modules/.bin/cli"), b"cli").unwrap();
    std::fs::write(ws.join(".git/config"), b"ignore").unwrap();

    let (files, blobs) = collect_declared_outputs(
        ws,
        &[
            "target/release/*".to_string(),
            "node_modules/.bin/*".to_string(),
            ".git/*".to_string(),
        ],
    )
    .unwrap();
    let mut paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    paths.sort();
    assert_eq!(paths, vec!["node_modules/.bin/cli", "target/release/app"]);
    assert_eq!(blobs.len(), 2);

    // Unreadable/missing workspace root should return Err instead of silently skipping.
    assert!(collect_declared_outputs(&ws.join("missing"), &["target/**".to_string()]).is_err());

    // Issue #403: symlinked and oversized declared outputs must be rejected without following links.
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"do-not-read").unwrap();
        std::os::unix::fs::symlink(&secret, ws.join("target/release/evil-link")).unwrap();
        let sym_err =
            collect_declared_outputs(ws, &["target/release/evil-link".to_string()]).unwrap_err();
        assert_eq!(sym_err.code(), tonic::Code::InvalidArgument);
    }
    let big_err = super::worker_service::collect_declared_outputs_with_limit(
        ws,
        &["target/release/app".to_string()],
        2,
    )
    .unwrap_err();
    assert_eq!(big_err.code(), tonic::Code::ResourceExhausted);
}
