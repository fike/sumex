// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn constant_time_eq_and_bearer_verification_behave_strictly() {
    assert!(constant_time_eq(b"secret-tok", b"secret-tok"));
    assert!(!constant_time_eq(b"secret-tok", b"secret-tox"));
    assert!(!constant_time_eq(b"secret-tok", b"secret-tok-extra"));
    assert!(!constant_time_eq(b"secret-tok", b"secret"));
    assert!(constant_time_eq(b"", b""));

    assert!(verify_bearer_token(None, None));
    assert!(verify_bearer_token(None, Some("anything")));
    assert!(!verify_bearer_token(Some("secret-tok"), None));
    assert!(!verify_bearer_token(Some("secret-tok"), Some("secret-tok")));
    assert!(!verify_bearer_token(
        Some("secret-tok"),
        Some("Basic secret-tok")
    ));
    assert!(!verify_bearer_token(
        Some("secret-tok"),
        Some("Bearer secret-tok-2")
    ));
    assert!(!verify_bearer_token(Some("secret-tok"), Some("Bearer sec")));
    assert!(verify_bearer_token(
        Some("secret-tok"),
        Some("Bearer secret-tok")
    ));
    assert!(!verify_bearer_token(Some(""), None));
    assert!(!verify_bearer_token(Some(""), Some("Bearer ")));
    assert!(!verify_bearer_token(Some("   "), Some("Bearer    ")));
}

#[tokio::test]
async fn run_gc_cycle_prunes_orphan_blobs_and_preserves_live_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let live_hash = cas.put_blob(b"keep me").await.unwrap();
    let orphan_hash = cas.put_blob(b"orphan bytes").await.unwrap();
    cas.put_action_cache(&ActionCacheEntry {
        action_key: "live-key".into(),
        exit_code: 0,
        raw_log_cas_hash: live_hash.clone(),
        distilled_json: None,
        duration_ms: 5,
        outputs: vec![],
    })
    .await
    .unwrap();

    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(SumexEngine::new(
        cas.clone(),
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));

    engine.spawn_periodic_gc(0, 3600);
    engine.spawn_periodic_gc(3600, 3600);

    // Default 300s min_blob_age_secs grace preserves freshly created orphan blobs.
    assert_eq!(engine.gc_min_blob_age_secs(), 300);
    assert_eq!(engine.gc_runs_max_age_secs(), Some(2_592_000));
    let graced = engine.run_gc_cycle(3600).await.unwrap();
    assert_eq!(graced.removed_blobs, 0);
    assert!(engine.cas.get_blob(&orphan_hash).await.is_ok());

    // Explicitly disabling min_blob_age_secs prunes the unreferenced orphan while keeping live cache.
    let audit_zero = AuditLog::open(dir.path().join("audit-zero.jsonl")).unwrap();
    let engine_zero = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit_zero,
        None,
        SecretVault::new(),
    )
    .with_gc_min_blob_age_secs(0);
    assert_eq!(engine_zero.gc_min_blob_age_secs(), 0);
    let stats = engine_zero.run_gc_cycle(3600).await.unwrap();
    assert_eq!(stats.removed_cache_entries, 0);
    assert_eq!(stats.removed_blobs, 1);
    assert!(engine_zero.cas.get_blob(&live_hash).await.is_ok());
    assert!(engine_zero.cas.get_blob(&orphan_hash).await.is_err());
}

#[tokio::test]
async fn issue_418_watermark_gc_triggers_on_quota_and_updates_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let engine = Arc::new(
        SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_gc_compiler_cache_max_bytes(Some(100))
        .with_gc_max_bytes(Some(200))
        .with_gc_watermark_debounce_ms(0),
    );
    assert_eq!(engine.gc_compiler_cache_max_bytes(), Some(100));
    assert_eq!(engine.gc_max_bytes(), Some(200));
    engine.seed_metrics_from_cas().await.unwrap();

    // Even with interval_secs == 0, configured quotas spawn the watermark listener.
    let gc_handle = engine
        .spawn_periodic_gc_with_shutdown(0, 3600, Some(shutdown_rx))
        .expect("quota must spawn watermark GC task");

    let k1 = "1".repeat(64);
    let k2 = "2".repeat(64);
    engine
        .cas
        .put_compiler_cache_entry(&k1, &[b'a'; 80])
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    // Crossing the 95% threshold (95 bytes) via engine.cas observer triggers async GC wakeup.
    engine
        .cas
        .put_compiler_cache_entry(&k2, &[b'b'; 80])
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while engine
            .cas
            .head_compiler_cache_entry(&k1)
            .await
            .unwrap()
            .is_some()
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watermark GC must evict oldest entry k1");
    assert!(
        engine
            .cas
            .head_compiler_cache_entry(&k2)
            .await
            .unwrap()
            .is_some()
    );

    let _ = shutdown_tx.send(true);
    let _ = gc_handle.await;

    let finops = engine.finops_summary(None, None).await.unwrap();
    let prom = engine.metrics.render_prometheus(&finops);
    assert!(prom.contains("sumex_remote_compiler_cache_quota_bytes 100"));
    assert!(prom.contains("sumex_l2_cas_quota_bytes 200"));
    assert!(prom.contains("sumex_remote_compiler_cache_distinct_bytes 80"));
    assert!(prom.contains("sumex_l2_cas_objects_bytes 80"));
    assert!(prom.contains("sumex_l2_cas_quota_evictions_total 1"));
    assert!(prom.contains("sumex_l2_cas_watermark_gc_triggers_total 1"));
}

#[test]
fn issue_452_should_trigger_watermark_gc_tracks_caps_independently() {
    assert!(!should_trigger_watermark_gc(
        10_000, 10_000, None, None, 0, 100_000, 0
    ));
    assert!(!should_trigger_watermark_gc(
        10_000,
        10_000,
        Some(0),
        Some(0),
        0,
        100_000,
        0
    ));
    // Large non-compiler CAS must not trigger compiler_cache cap when cc is under threshold.
    assert!(!should_trigger_watermark_gc(
        94,
        13_330,
        Some(100),
        None,
        0,
        100_000,
        0
    ));
    assert!(should_trigger_watermark_gc(
        95,
        95,
        Some(100),
        None,
        0,
        100_000,
        0
    ));
    // Total CAS cap triggers independently of compiler_cache usage.
    assert!(!should_trigger_watermark_gc(
        0,
        94,
        None,
        Some(100),
        0,
        100_000,
        0
    ));
    assert!(should_trigger_watermark_gc(
        0,
        95,
        None,
        Some(100),
        0,
        100_000,
        0
    ));
    // Debounce boundary check.
    assert!(!should_trigger_watermark_gc(
        95,
        95,
        Some(100),
        Some(1000),
        100,
        109,
        10
    ));
    assert!(should_trigger_watermark_gc(
        95,
        95,
        Some(100),
        Some(1000),
        100,
        110,
        10
    ));
    // Tiny cap floor threshold = 1.
    assert!(!should_trigger_watermark_gc(
        0,
        0,
        Some(1),
        None,
        0,
        100_000,
        0
    ));
    assert!(should_trigger_watermark_gc(
        1,
        1,
        Some(1),
        None,
        0,
        100_000,
        0
    ));
}

#[tokio::test]
async fn issue_452_watermark_gc_no_storm_when_cc_under_cap_and_triggers_on_non_sccache_put_blob() {
    // Part (a): large non-compiler CAS does not trigger 0-byte GC storm when compiler_cache is under cap.
    let dir_a = tempfile::tempdir().unwrap();
    let cas_a = CasStore::open(dir_a.path().join("cas")).await.unwrap();
    cas_a.put_blob(&vec![b'n'; 13_330]).await.unwrap();
    let audit_a = AuditLog::open(dir_a.path().join("audit.jsonl")).unwrap();
    let (shutdown_tx_a, shutdown_rx_a) = tokio::sync::watch::channel(false);
    let engine_a = Arc::new(
        SumexEngine::new(
            cas_a,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit_a,
            None,
            SecretVault::new(),
        )
        .with_gc_compiler_cache_max_bytes(Some(4_096))
        .with_gc_max_bytes(None)
        .with_gc_watermark_debounce_ms(0),
    );
    engine_a.seed_metrics_from_cas().await.unwrap();
    let handle_a = engine_a
        .spawn_periodic_gc_with_shutdown(0, 3600, Some(shutdown_rx_a))
        .expect("compiler_cache quota must spawn watermark GC task");
    engine_a
        .cas
        .put_compiler_cache_entry(&"a".repeat(64), &[b's'; 10])
        .await
        .unwrap();
    // note_cas_write_bytes tracks only total CAS bytes and must not trigger compiler_cache cap.
    engine_a.note_cas_write_bytes(50_000);
    // Zero-byte write is a no-op.
    engine_a.gc_watermark.note_write(0, 0);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let _ = shutdown_tx_a.send(true);
    let _ = handle_a.await;
    let finops_a = engine_a.finops_summary(None, None).await.unwrap();
    let prom_a = engine_a.metrics.render_prometheus(&finops_a);
    assert!(
        prom_a.contains("sumex_l2_cas_watermark_gc_triggers_total 0"),
        "expected 0 watermark GC triggers, got:\n{prom_a}"
    );

    // Part (b): non-sccache put_blob writes trigger --gc-max-bytes watermark GC.
    let dir_b = tempfile::tempdir().unwrap();
    let cas_b = CasStore::open(dir_b.path().join("cas")).await.unwrap();
    let audit_b = AuditLog::open(dir_b.path().join("audit.jsonl")).unwrap();
    let (shutdown_tx_b, shutdown_rx_b) = tokio::sync::watch::channel(false);
    let engine_b = Arc::new(
        SumexEngine::new(
            cas_b,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit_b,
            None,
            SecretVault::new(),
        )
        .with_gc_compiler_cache_max_bytes(None)
        .with_gc_max_bytes(Some(150))
        .with_gc_watermark_debounce_ms(0),
    );
    engine_b.seed_metrics_from_cas().await.unwrap();
    let handle_b = engine_b
        .spawn_periodic_gc_with_shutdown(0, 3600, Some(shutdown_rx_b))
        .expect("gc_max_bytes quota must spawn watermark GC task");
    let h1 = engine_b.cas.put_blob(&[b'x'; 90]).await.unwrap();
    engine_b
        .cas
        .put_action_cache(&ActionCacheEntry {
            action_key: "ac-1".into(),
            exit_code: 0,
            raw_log_cas_hash: h1,
            distilled_json: None,
            duration_ms: 1,
            outputs: vec![],
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let h2 = engine_b.cas.put_blob(&[b'y'; 90]).await.unwrap();
    engine_b
        .cas
        .put_action_cache(&ActionCacheEntry {
            action_key: "ac-2".into(),
            exit_code: 0,
            raw_log_cas_hash: h2,
            distilled_json: None,
            duration_ms: 1,
            outputs: vec![],
        })
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while engine_b
            .cas
            .get_action_cache("ac-1")
            .await
            .unwrap()
            .is_some()
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("non-sccache put_blob writes must trigger gc_max_bytes watermark GC");
    assert!(
        engine_b
            .cas
            .get_action_cache("ac-2")
            .await
            .unwrap()
            .is_some()
    );
    let _ = shutdown_tx_b.send(true);
    let _ = handle_b.await;
    let finops_b = engine_b.finops_summary(None, None).await.unwrap();
    let prom_b = engine_b.metrics.render_prometheus(&finops_b);
    assert!(
        prom_b.contains("sumex_l2_cas_watermark_gc_triggers_total 1"),
        "expected 1 watermark GC trigger, got:\n{prom_b}"
    );
    assert!(
        prom_b.contains("sumex_l2_cas_objects_bytes 90"),
        "expected 90 remaining CAS bytes, got:\n{prom_b}"
    );
}

#[tokio::test]
async fn resolve_repo_path_matches_owner_slash_repo_under_root() {
    let outer = tempfile::tempdir().unwrap();
    let outside_dir = outer.path().join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();

    let projects = outer.path().join("projects");
    let eris_dir = projects.join("eris");
    std::fs::create_dir_all(&eris_dir).unwrap();
    std::fs::write(projects.join("not_a_dir.txt"), "file").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, projects.join("escape_link")).unwrap();

    let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        Some(projects.clone()),
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let canon_projects = std::fs::canonicalize(&projects).unwrap();
    let canon_eris = std::fs::canonicalize(&eris_dir).unwrap();

    assert_eq!(
        engine.resolve_repo_path("fike/eris"),
        Some(canon_eris.clone())
    );
    assert_eq!(engine.resolve_repo_path("eris"), Some(canon_eris.clone()));
    assert_eq!(
        engine.resolve_repo_path(&eris_dir.to_string_lossy()),
        Some(canon_eris)
    );
    assert_eq!(engine.resolve_repo_path("."), Some(canon_projects));

    // Unknown repos and escaping/invalid inputs must return None (never fall back to `root`).
    assert_eq!(engine.resolve_repo_path("fike/unknown"), None);
    assert_eq!(engine.resolve_repo_path("/etc"), None);
    assert_eq!(
        engine.resolve_repo_path(&outside_dir.to_string_lossy()),
        None
    );
    assert_eq!(engine.resolve_repo_path("../.."), None);
    assert_eq!(engine.resolve_repo_path(""), None);
    assert_eq!(engine.resolve_repo_path("eris\0bad"), None);
    assert_eq!(engine.resolve_repo_path("not_a_dir.txt"), None);
    #[cfg(unix)]
    assert_eq!(engine.resolve_repo_path("escape_link"), None);
}

#[tokio::test]
async fn parse_stage_filter_and_execute_patch_filters_by_stage() {
    assert_eq!(parse_stage_filter(None).unwrap(), vec![Stage::PrePr]);
    assert_eq!(parse_stage_filter(Some("   ")).unwrap(), vec![Stage::PrePr]);
    assert_eq!(
        parse_stage_filter(Some("all")).unwrap(),
        Vec::<Stage>::new()
    );
    assert_eq!(parse_stage_filter(Some("*")).unwrap(), Vec::<Stage>::new());
    assert_eq!(
        parse_stage_filter(Some("pre_pr, post_merge, pre_pr")).unwrap(),
        vec![Stage::PrePr, Stage::PostMerge]
    );
    assert!(parse_stage_filter(Some("bogus")).is_err());

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "staged",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ci"] }),
    step("cd", { stage: "post_merge", depends_on: ["ci"], command: ["sh", "-c", "echo cd"] }),
    step("rel", { stage: "release", depends_on: ["cd"], command: ["sh", "-c", "echo rel"] })
  ]
});"#;
    let extra = vec![sumex_core::FileDelta {
        path: ".sumex/pipeline.ts".into(),
        op: sumex_core::FileDeltaOp::Upsert,
        content: pipeline.as_bytes().to_vec(),
        mode: None,
    }];
    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };

    let pre_pr = engine
        .execute_patch(PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: extra.clone(),
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    let pre_ids: Vec<&str> = pre_pr.steps.iter().map(|s| s.step_id.as_str()).collect();
    assert_eq!(pre_ids, vec!["ci"]);

    let rel = engine
        .execute_patch(PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: extra.clone(),
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![Stage::Release],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    let rel_ids: Vec<&str> = rel.steps.iter().map(|s| s.step_id.as_str()).collect();
    assert_eq!(rel_ids, vec!["ci", "cd", "rel"]);

    let targeted = engine
        .execute_patch(PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: extra,
            actor,
            target_steps: vec!["rel".into()],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    let target_ids: Vec<&str> = targeted.steps.iter().map(|s| s.step_id.as_str()).collect();
    assert_eq!(target_ids, vec!["rel"]);

    // Wave-to-wave rescan: Wave 0 modifies generated.txt which invalidates Wave 1's cache key
    let wave_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "wave-rescan",
  steps: [
    step("gen", { cache_policy: "disabled", command: ["sh", "-c", "cat seed.txt > generated.txt"], inputs: ["seed.txt"] }),
    step("consume", { depends_on: ["gen"], command: ["sh", "-c", "grep -q V2 generated.txt"], inputs: ["generated.txt"] })
  ]
});"#;
    let run_gen = |seed: &str| {
        vec![
            sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: wave_pipeline.as_bytes().to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "seed.txt".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: seed.as_bytes().to_vec(),
                mode: None,
            },
        ]
    };
    let wave_actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };
    let r_v1 = engine
        .execute_patch(PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: run_gen("V1\n"),
            actor: wave_actor.clone(),
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(r_v1.state, "FAILED");

    let r_v2 = engine
        .execute_patch(PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: run_gen("V2\n"),
            actor: wave_actor,
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        })
        .await
        .unwrap();
    assert_eq!(r_v2.state, "PASSED");
}

#[tokio::test]
async fn ast_early_cutoff_enforces_sound_self_vs_upstream_interface_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sound-ast-boundary",
  steps: [
    step("fmt", {
      command: ["sh", "-c", "true"],
      inputs: ["unrelated/**/*.txt"]
    }),
    step("core", {
      command: ["sh", "-c", "! grep -q BROKEN_BODY core/src/lib.rs && ! grep -q BROKEN_TS ui/src/Button.tsx"],
      inputs: ["core/**/*.rs", "ui/**/*.tsx"],
      ast_early_cutoff: { enabled: true, languages: ["rust", "typescript"] }
    }),
    step("consumer", {
      depends_on: ["fmt", "core"],
      command: ["sh", "-c", "! grep -q BROKEN_APP app/src/main.rs"],
      inputs: ["app/**/*.rs"],
      interface_inputs: ["core/**/*.rs", "ui/**/*.tsx"],
      ast_early_cutoff: { enabled: true, languages: ["rust", "typescript"] }
    })
  ]
});"#;

    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };
    let submit =
        |core_rs: &str, ui_tsx: &str, app_rs: &str, unrelated_txt: &str, target: Vec<String>| {
            let files = vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipeline.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "core/src/lib.rs".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: core_rs.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "ui/src/Button.tsx".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: ui_tsx.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "app/src/main.rs".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: app_rs.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "unrelated/note.txt".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: unrelated_txt.as_bytes().to_vec(),
                    mode: None,
                },
            ];
            PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: files,
                actor: actor.clone(),
                target_steps: target,
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            }
        };

    let core_v1 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self) -> u32; }
            impl Tag for Item { fn tag(&self) -> u32 { 1 } }
        "#;
    let ui_v1 = r#"export const Button = ({ label }: { label: string }): JSX.Element => <button>{label}</button>;"#;
    let app_v1 = "pub fn main_entry() -> u32 { 42 }\n";

    // 1. Cold run: all steps execute and pass.
    let r1 = engine
        .execute_patch(submit(core_v1, ui_v1, app_v1, "v1", vec![]))
        .await
        .unwrap();
    assert_eq!(r1.state, "PASSED");
    assert!(r1.steps.iter().all(|s| s.cache_hit == "NONE"));

    // 2. Break an internal function body inside `core`'s OWN inputs (same public signature!):
    //    `core` MUST NOT hit AST_EARLY_CUTOFF — it must execute and FAIL!
    let core_broken = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self) -> u32; }
            impl Tag for Item { fn tag(&self) -> u32 { BROKEN_BODY } }
        "#;
    let r2 = engine
        .execute_patch(submit(core_broken, ui_v1, app_v1, "v1", vec![]))
        .await
        .unwrap();
    assert_eq!(r2.state, "FAILED");
    let core_step = r2.steps.iter().find(|s| s.step_id == "core").unwrap();
    assert_eq!(core_step.cache_hit, "NONE");
    assert_eq!(core_step.state, "FAILED");

    // 3. Valid body-only refactor in `core` + `ui/src/Button.tsx` + unrelated change in `fmt`:
    //    - `core` MUST execute (`NONE`) because its own inputs changed.
    //    - `consumer` MUST hit `AST_EARLY_CUTOFF` because its own `inputs` (`app/**/*.rs`) are
    //      unchanged and its `interface_inputs` (`core/**/*.rs`, `ui/**/*.tsx`) preserved signatures
    //      (ignoring `fmt`'s `unrelated/note.txt` via `interface_inputs`).
    let core_body_v2 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self) -> u32; }
            impl Tag for Item { fn tag(&self) -> u32 { 1 + 0 } }
        "#;
    let ui_body_v2 = r#"export const Button = ({ label }: { label: string }): JSX.Element => <span className="btn">{label}</span>;"#;
    let r3 = engine
        .execute_patch(submit(core_body_v2, ui_body_v2, app_v1, "v2", vec![]))
        .await
        .unwrap();
    assert_eq!(r3.state, "PASSED");
    assert_eq!(
        r3.steps
            .iter()
            .find(|s| s.step_id == "core")
            .unwrap()
            .cache_hit,
        "NONE"
    );
    assert_eq!(
        r3.steps
            .iter()
            .find(|s| s.step_id == "consumer")
            .unwrap()
            .cache_hit,
        "AST_EARLY_CUTOFF"
    );

    // 4. Break an internal body in `consumer`'s OWN inputs (`app/src/main.rs`) with unchanged signature:
    //    `consumer` MUST NOT hit `AST_EARLY_CUTOFF` — it must execute and FAIL!
    let app_broken = "pub fn main_entry() -> u32 { BROKEN_APP }\n";
    let r4 = engine
        .execute_patch(submit(core_body_v2, ui_body_v2, app_broken, "v2", vec![]))
        .await
        .unwrap();
    assert_eq!(r4.state, "FAILED");
    let cons_r4 = r4.steps.iter().find(|s| s.step_id == "consumer").unwrap();
    assert_eq!(cons_r4.cache_hit, "NONE");
    assert_eq!(cons_r4.state, "FAILED");

    // 5. Upstream public API change (`impl Tag for Item` signature change):
    //    `consumer` MUST miss `AST_EARLY_CUTOFF` and re-execute (`NONE`)!
    let core_sig_v3 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self, radix: u8) -> u32; }
            impl Tag for Item { fn tag(&self, _radix: u8) -> u32 { 1 } }
        "#;
    let r5 = engine
        .execute_patch(submit(core_sig_v3, ui_body_v2, app_v1, "v2", vec![]))
        .await
        .unwrap();
    assert_eq!(r5.state, "PASSED");
    assert_eq!(
        r5.steps
            .iter()
            .find(|s| s.step_id == "consumer")
            .unwrap()
            .cache_hit,
        "NONE"
    );

    // 6. Targeted run skipping upstream `core` (`target_steps: ["consumer"]`) on a new
    //    body-only upstream change MUST NOT serve `AST_EARLY_CUTOFF` because `core` did not run.
    let core_body_v4 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self, radix: u8) -> u32; }
            impl Tag for Item { fn tag(&self, _radix: u8) -> u32 { 2 } }
        "#;
    let r6 = engine
        .execute_patch(submit(
            core_body_v4,
            ui_body_v2,
            app_v1,
            "v2",
            vec!["consumer".into()],
        ))
        .await
        .unwrap();
    assert_eq!(r6.state, "PASSED");
    assert_eq!(r6.steps.len(), 1);
    assert_eq!(r6.steps[0].cache_hit, "NONE");

    // 7. Automatic `depends_on` inheritance (without explicit `interface_inputs`) for TypeScript:
    let ts_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "auto-depends-ts",
  steps: [
    step("pkg", {
      command: ["sh", "-c", "! grep -q BROKEN_PKG pkg/src/index.ts"],
      inputs: ["pkg/**/*.ts"]
    }),
    step("web", {
      depends_on: ["pkg"],
      command: ["sh", "-c", "! grep -q BROKEN_WEB web/src/app.ts"],
      inputs: ["web/**/*.ts"],
      ast_early_cutoff: { enabled: true, languages: ["typescript"] }
    })
  ]
});"#;
    let run_ts = |pkg_ts: &str, web_ts: &str| PatchSubmission {
        repo_id: "mem".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![
            sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: ts_pipeline.as_bytes().to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "pkg/src/index.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: pkg_ts.as_bytes().to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "web/src/app.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: web_ts.as_bytes().to_vec(),
                mode: None,
            },
        ],
        actor: actor.clone(),
        target_steps: vec![],
        stages: vec![Stage::PrePr],
        speculative_queue: false,
        preapplied_diff: false,
    };
    let pkg_v1 = r#"
            export class Api { fetch(id: string): string { return id; } }
            export const make = (x: number): number => { return x + 1; };
            export * from "./shared";
        "#;
    let web_v1 = "export const boot = (): string => \"ok\";\n";
    let tr1 = engine.execute_patch(run_ts(pkg_v1, web_v1)).await.unwrap();
    assert_eq!(tr1.state, "PASSED");

    // Upstream TS body-only edit -> `pkg` runs (`NONE`), `web` prunes via `AST_EARLY_CUTOFF`!
    let pkg_v2_body = r#"
            export class Api { fetch(id: string): string { return "v2:" + id; } }
            export const make = (x: number): number => { const y = x + 1; return y; };
            export * from "./shared";
        "#;
    let tr2 = engine
        .execute_patch(run_ts(pkg_v2_body, web_v1))
        .await
        .unwrap();
    assert_eq!(tr2.state, "PASSED");
    assert_eq!(tr2.steps[0].cache_hit, "NONE");
    assert_eq!(tr2.steps[1].cache_hit, "AST_EARLY_CUTOFF");

    // Upstream TS class method signature edit -> `web` MUST miss `AST_EARLY_CUTOFF`!
    let pkg_v3_sig = r#"
            export class Api { fetch(id: string, strict: boolean): string { return id; } }
            export const make = (x: number): number => { const y = x + 1; return y; };
            export * from "./shared";
        "#;
    let tr3 = engine
        .execute_patch(run_ts(pkg_v3_sig, web_v1))
        .await
        .unwrap();
    assert_eq!(tr3.state, "PASSED");
    assert_eq!(tr3.steps[1].cache_hit, "NONE");

    // Self TS arrow-function body break in `web` -> `web` MUST execute and FAIL!
    let web_broken = "export const boot = (): string => { return \"BROKEN_WEB\"; };\n";
    let tr4 = engine
        .execute_patch(run_ts(pkg_v3_sig, web_broken))
        .await
        .unwrap();
    assert_eq!(tr4.state, "FAILED");
    assert_eq!(tr4.steps[1].cache_hit, "NONE");
    assert_eq!(tr4.steps[1].state, "FAILED");
}

#[tokio::test]
async fn exact_cas_does_not_cache_or_replay_failed_steps() {
    let dir = tempfile::tempdir().unwrap();
    let marker_dir = tempfile::tempdir().unwrap();
    let marker_path = marker_dir.path().join("ready.flag");

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let engine = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );

    let pipeline = format!(
        r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "exact-cas-no-neg-cache",
  steps: [
    step("gate", {{
      command: ["sh", "-c", "test -f '{marker}'"],
      inputs: ["src/**/*.rs"]
    }})
  ]
}});"#,
        marker = marker_path.display()
    );
    let src_rs = "pub fn ok() -> u32 { 1 }\n";

    // Compute the exact step action_key using an identical workspace snapshot.
    let ws_probe = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws_probe.path().join(".sumex")).unwrap();
    std::fs::create_dir_all(ws_probe.path().join("src")).unwrap();
    std::fs::write(ws_probe.path().join(".sumex/pipeline.ts"), &pipeline).unwrap();
    std::fs::write(ws_probe.path().join("src/lib.rs"), src_rs).unwrap();
    let probe_index = sumex_core::WorkspaceFileIndex::scan(ws_probe.path()).unwrap();
    let dag = evaluate_pipeline_ts(&pipeline).unwrap();
    let step = dag.step_by_id("gate").unwrap();
    let upstream_inputs = dag.upstream_interface_inputs(&step.id);
    let (resolved_env, static_env) = sumex_runner::resolve_action_env(step);
    let action_platform = resolve_action_platform();
    let action_key = probe_index
        .compute_scoped_action_key(&sumex_core::ActionKeyInputs {
            repo_id: "mem",
            step_id: &step.id,
            command: &step.command,
            commands: &step.commands,
            workdir: &step.workdir,
            self_inputs: &step.inputs,
            upstream_inputs: &upstream_inputs,
            outputs: &step.outputs,
            env_vars: &resolved_env,
            static_env: &static_env,
            distiller: step.distiller.as_str(),
            isolation: step.isolation.as_str(),
            runner_backend: engine.runner.backend_name(),
            platform: &action_platform,
            services: &step.services,
        })
        .unwrap();

    let actor = AuditActor {
        kind: "HUMAN".into(),
        identity: "tester".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };
    let make_sub = || PatchSubmission {
        repo_id: "mem".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![
            sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: pipeline.as_bytes().to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "src/lib.rs".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: src_rs.as_bytes().to_vec(),
                mode: None,
            },
        ],
        actor: actor.clone(),
        target_steps: vec![],
        stages: vec![Stage::PrePr],
        speculative_queue: false,
        preapplied_diff: false,
    };

    // Run 1: marker absent -> fails, and failure MUST NOT be persisted into EXACT_CAS.
    let r1 = engine.execute_patch(make_sub()).await.unwrap();
    assert_eq!(r1.state, "FAILED");
    assert_eq!(r1.steps[0].cache_hit, "NONE");
    assert_ne!(r1.steps[0].exit_code, 0);
    assert!(
        engine
            .cas
            .get_action_cache(&action_key)
            .await
            .unwrap()
            .is_none()
    );

    // Run 2: create external marker with identical workspace inputs -> executes & passes,
    // persisting exit_code == 0 in EXACT_CAS.
    std::fs::write(&marker_path, b"ok").unwrap();
    let r2 = engine.execute_patch(make_sub()).await.unwrap();
    assert_eq!(r2.state, "PASSED");
    assert_eq!(r2.steps[0].cache_hit, "NONE");
    assert_eq!(r2.steps[0].exit_code, 0);
    assert_eq!(
        engine
            .cas
            .get_action_cache(&action_key)
            .await
            .unwrap()
            .unwrap()
            .exit_code,
        0
    );

    // Run 3: identical run -> hits EXACT_CAS.
    let r3 = engine.execute_patch(make_sub()).await.unwrap();
    assert_eq!(r3.state, "PASSED");
    assert_eq!(r3.steps[0].cache_hit, "EXACT_CAS");

    // Run 4: simulate a pre-existing poisoned row (exit_code != 0) in SQLite CAS -> MUST be
    // ignored on read, re-executed, and healed back to exit_code == 0.
    let stale_hash = engine.cas.put_blob(b"stale-failed-log").await.unwrap();
    engine
        .cas
        .put_action_cache(&ActionCacheEntry {
            action_key: action_key.clone(),
            exit_code: 101,
            raw_log_cas_hash: stale_hash,
            distilled_json: None,
            duration_ms: 1,
            outputs: vec![],
        })
        .await
        .unwrap();
    let r4 = engine.execute_patch(make_sub()).await.unwrap();
    assert_eq!(r4.state, "PASSED");
    assert_eq!(r4.steps[0].cache_hit, "NONE");
    assert_eq!(
        engine
            .cas
            .get_action_cache(&action_key)
            .await
            .unwrap()
            .unwrap()
            .exit_code,
        0
    );

    // Run 5: healed entry hits EXACT_CAS cleanly.
    let r5 = engine.execute_patch(make_sub()).await.unwrap();
    assert_eq!(r5.state, "PASSED");
    assert_eq!(r5.steps[0].cache_hit, "EXACT_CAS");
}

#[tokio::test]
async fn dispatch_context_forwards_upstream_inputs_from_dag() {
    struct RecordingRunner {
        seen: Mutex<HashMap<String, Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl SandboxRunner for RecordingRunner {
        fn backend_name(&self) -> &'static str {
            "recording"
        }

        async fn execute_step(
            &self,
            _workspace_root: &Path,
            step: &sumex_core::StepSpec,
        ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
        {
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: format!("recording:{}", step.id),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: None,
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: None,
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            })
        }

        async fn execute_step_with_context(
            &self,
            workspace_root: &Path,
            step: &sumex_core::StepSpec,
            ctx: &StepDispatchContext,
        ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
        {
            self.seen
                .lock()
                .await
                .insert(step.id.clone(), ctx.upstream_inputs.clone());
            self.execute_step(workspace_root, step).await
        }
    }

    let outer = tempfile::tempdir().unwrap();
    let repo_dir = outer.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
    std::fs::create_dir_all(repo_dir.join("crates/shared/src")).unwrap();
    std::fs::create_dir_all(repo_dir.join("crates/core/src")).unwrap();
    std::fs::write(
        repo_dir.join("crates/shared/src/lib.rs"),
        "pub fn shared() -> u32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join("crates/core/src/lib.rs"),
        "pub fn core() -> u32 { 2 }\n",
    )
    .unwrap();
    std::fs::write(
        repo_dir.join(".sumex/pipeline.ts"),
        r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "upstream-dispatch",
  steps: [
    step("shared-check", {
      inputs: ["crates/shared/**/*.rs"],
      command: ["true"],
    }),
    step("core-test", {
      depends_on: ["shared-check"],
      inputs: ["crates/core/**/*.rs"],
      command: ["true"],
    }),
  ],
});"#,
    )
    .unwrap();

    let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
    let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
    let recorder = Arc::new(RecordingRunner {
        seen: Mutex::new(HashMap::new()),
    });
    let engine = SumexEngine::new(
        cas,
        recorder.clone(),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    );
    let sub = PatchSubmission {
        repo_id: "org/upstream-dispatch".into(),
        base_commit: String::new(),
        unified_diff: String::new(),
        extra_files: vec![],
        actor: AuditActor {
            kind: "AGENT".into(),
            identity: "test".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        },
        target_steps: vec![],
        stages: vec![Stage::PrePr],
        speculative_queue: false,
        preapplied_diff: false,
    };
    let res = engine.execute_patch_in_dir(sub, repo_dir).await.unwrap();
    assert_eq!(res.state, "PASSED");

    let seen = recorder.seen.lock().await;
    assert_eq!(seen.get("shared-check").map(Vec::as_slice), Some(&[][..]));
    assert_eq!(
        seen.get("core-test").map(Vec::as_slice),
        Some(&["crates/shared/**/*.rs".to_string()][..])
    );
}
