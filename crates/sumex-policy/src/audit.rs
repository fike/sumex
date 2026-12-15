use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditActor {
    pub kind: String, // "AGENT" | "HUMAN"
    pub identity: String,
    pub model_name: Option<String>,
    pub model_version: Option<String>,
    pub session_id: Option<String>,
    pub origin_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub actor: AuditActor,
    pub run_id: String,
    pub repo_id: String,
    pub base_commit: String,
    pub virtual_tree_hash: String,
    pub run_state: String,
    pub policy_decision: String,
    pub risk_level: String,
    pub provenance_cas_hash: String,
}

/// Append-only hash-chained audit trail persisted as JSONL.
pub struct AuditLog {
    path: PathBuf,
}

fn parent_dir_to_create(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = parent_dir_to_create(&path) {
            std::fs::create_dir_all(parent)?;
        }

        if path.exists() {
            let file = File::open(&path)?;
            file.lock_shared()?;
            let res = verify_chain_reader(BufReader::new(&file));
            let unlock_res = file.unlock();
            res?;
            unlock_res?;
        }

        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        timestamp_unix_ms: u64,
        actor: AuditActor,
        run_id: String,
        repo_id: String,
        base_commit: String,
        virtual_tree_hash: String,
        run_state: String,
        policy_decision: String,
        risk_level: String,
        provenance_cas_hash: String,
    ) -> std::io::Result<AuditEntry> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        file.lock()?;

        let append_res = (|| -> std::io::Result<AuditEntry> {
            file.seek(SeekFrom::Start(0))?;
            let (valid, count, head_hash) = verify_chain_reader(BufReader::new(&file))?;
            if !valid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "refusing to append to tampered audit log",
                ));
            }

            let seq = (count as u64) + 1;
            let mut entry = AuditEntry {
                seq,
                timestamp_unix_ms,
                prev_hash: head_hash,
                entry_hash: String::new(),
                actor,
                run_id,
                repo_id,
                base_commit,
                virtual_tree_hash,
                run_state,
                policy_decision,
                risk_level,
                provenance_cas_hash,
            };
            entry.entry_hash = compute_entry_hash(&entry);

            let line = serde_json::to_string(&entry).map_err(std::io::Error::other)?;
            writeln!(file, "{line}")?;
            file.flush()?;
            Ok(entry)
        })();

        let unlock_res = file.unlock();
        let entry = append_res?;
        unlock_res?;
        Ok(entry)
    }

    /// Returns the filesystem path of the audit log file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Verifies the entire hash chain from genesis to head.
    pub fn verify_chain(&self) -> std::io::Result<(bool, usize)> {
        Self::verify_chain_at(&self.path)
    }

    /// Verifies an audit log file at `path` from genesis to head.
    pub fn verify_chain_at(path: impl AsRef<Path>) -> std::io::Result<(bool, usize)> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok((true, 0));
        }
        let file = File::open(path)?;
        file.lock_shared()?;
        let res = verify_chain_reader(BufReader::new(&file));
        let unlock_res = file.unlock();
        let (valid, count, _) = res?;
        unlock_res?;
        Ok((valid, count))
    }
}

fn verify_chain_reader(reader: impl BufRead) -> std::io::Result<(bool, usize, String)> {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;

    for line_res in reader.lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) else {
            return Ok((false, count, expected_prev));
        };
        if entry.seq != (count as u64) + 1 {
            return Ok((false, count, expected_prev));
        }
        if entry.prev_hash != expected_prev {
            return Ok((false, count, expected_prev));
        }
        if entry.entry_hash != compute_entry_hash(&entry) {
            return Ok((false, count, expected_prev));
        }
        expected_prev = entry.entry_hash;
        count += 1;
    }
    Ok((true, count, expected_prev))
}

fn compute_entry_hash(entry: &AuditEntry) -> String {
    let mut clone = entry.clone();
    clone.entry_hash = String::new();
    let canonical = serde_json::to_string(&clone).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_actor() -> AuditActor {
        AuditActor {
            kind: "AGENT".into(),
            identity: "sumex-test".into(),
            model_name: Some("test-model".into()),
            model_version: None,
            session_id: None,
            origin_ref: None,
        }
    }

    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct RemoveDirOnDrop(PathBuf);
    impl Drop for RemoveDirOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn unique_test_dir() -> (RemoveDirOnDrop, PathBuf) {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sumex_audit_test_{}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.clone();
        (RemoveDirOnDrop(dir), path)
    }

    #[test]
    fn bare_relative_path_opens_and_appends_cleanly() {
        assert_eq!(parent_dir_to_create(Path::new("audit.jsonl")), None);
        assert_eq!(parent_dir_to_create(Path::new("/")), None);
        assert_eq!(
            parent_dir_to_create(Path::new("sub/audit.jsonl")),
            Some(Path::new("sub"))
        );

        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let rel_name = format!(
            "sumex_audit_rel_test_{}_{}.jsonl",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        let _guard = RemoveOnDrop(PathBuf::from(&rel_name));
        let mut log = AuditLog::open(&rel_name).unwrap();
        let entry = log
            .append(
                1000,
                sample_actor(),
                "run_rel".into(),
                "repo".into(),
                "HEAD".into(),
                "sha256:tree".into(),
                "PASSED".into(),
                "AUTO_MERGE".into(),
                "LOW".into(),
                "sha256:prov".into(),
            )
            .unwrap();
        assert_eq!(entry.seq, 1);
        assert_eq!(AuditLog::verify_chain_at(&rel_name).unwrap(), (true, 1));
    }

    #[test]
    fn concurrent_and_multi_handle_appends_preserve_locked_hash_chain() {
        let (_dir_guard, dir) = unique_test_dir();
        let path = dir.join("nested/audit.jsonl");

        let mut log1 = AuditLog::open(&path).unwrap();
        let mut log2 = AuditLog::open(&path).unwrap();

        let e1 = log1
            .append(
                100,
                sample_actor(),
                "r1".into(),
                "repo".into(),
                "HEAD".into(),
                "sha256:1".into(),
                "PASSED".into(),
                "AUTO_MERGE".into(),
                "LOW".into(),
                "sha256:p1".into(),
            )
            .unwrap();
        let e2 = log2
            .append(
                200,
                sample_actor(),
                "r2".into(),
                "repo".into(),
                "HEAD".into(),
                "sha256:2".into(),
                "PASSED".into(),
                "AUTO_MERGE".into(),
                "LOW".into(),
                "sha256:p2".into(),
            )
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        std::thread::scope(|s| {
            for t in 0..4 {
                let p = path.clone();
                s.spawn(move || {
                    let mut handle = AuditLog::open(&p).unwrap();
                    for i in 0..5 {
                        handle
                            .append(
                                300 + (t * 10 + i) as u64,
                                sample_actor(),
                                format!("r_{t}_{i}"),
                                "repo".into(),
                                "HEAD".into(),
                                "sha256:t".into(),
                                "PASSED".into(),
                                "AUTO_MERGE".into(),
                                "LOW".into(),
                                "sha256:pt".into(),
                            )
                            .unwrap();
                    }
                });
            }
        });

        assert_eq!(AuditLog::verify_chain_at(&path).unwrap(), (true, 22));
    }

    #[test]
    fn verify_chain_fails_closed_on_non_utf8_non_contiguous_seq_and_tampered_append() {
        let (_dir_guard, dir) = unique_test_dir();
        let path = dir.join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        let e1 = log
            .append(
                100,
                sample_actor(),
                "r1".into(),
                "repo".into(),
                "HEAD".into(),
                "sha256:1".into(),
                "PASSED".into(),
                "AUTO_MERGE".into(),
                "LOW".into(),
                "sha256:p1".into(),
            )
            .unwrap();

        // Non-UTF-8 bytes appended after valid line must NOT silently return Ok((true, 1))
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"\xff\xfe\xfd\n");
        std::fs::write(&path, bytes).unwrap();
        assert!(AuditLog::verify_chain_at(&path).is_err());

        // Appending onto tampered file must fail closed
        let err = log.append(
            200,
            sample_actor(),
            "r2".into(),
            "repo".into(),
            "HEAD".into(),
            "sha256:2".into(),
            "PASSED".into(),
            "AUTO_MERGE".into(),
            "LOW".into(),
            "sha256:p2".into(),
        );
        assert!(err.is_err());

        // Non-contiguous seq (seq=1 -> seq=3 with recomputed valid hashes) must fail verification
        let mut forged = e1.clone();
        forged.seq = 3;
        forged.prev_hash = e1.entry_hash.clone();
        forged.entry_hash = String::new();
        forged.entry_hash = compute_entry_hash(&forged);
        let content = format!(
            "{}\n\n{}\n",
            serde_json::to_string(&e1).unwrap(),
            serde_json::to_string(&forged).unwrap()
        );
        std::fs::write(&path, content).unwrap();
        assert_eq!(AuditLog::verify_chain_at(&path).unwrap(), (false, 1));

        // Broken JSON line must fail verification
        std::fs::write(&path, "not-json\n").unwrap();
        assert_eq!(AuditLog::verify_chain_at(&path).unwrap(), (false, 0));

        // Tampered prev_hash on entry 1 must fail verification
        let mut bad_prev = e1.clone();
        bad_prev.prev_hash = "sha256:deadbeef".into();
        bad_prev.entry_hash = String::new();
        bad_prev.entry_hash = compute_entry_hash(&bad_prev);
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&bad_prev).unwrap()),
        )
        .unwrap();
        assert_eq!(AuditLog::verify_chain_at(&path).unwrap(), (false, 0));

        // Tampered append on invalid JSON also fails closed
        assert!(
            log.append(
                300,
                sample_actor(),
                "r3".into(),
                "repo".into(),
                "HEAD".into(),
                "sha256:3".into(),
                "PASSED".into(),
                "AUTO_MERGE".into(),
                "LOW".into(),
                "sha256:p3".into(),
            )
            .is_err()
        );
    }
}
