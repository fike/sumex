// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum permitted byte length for a single JSONL line in `audit.jsonl`.
pub const MAX_AUDIT_LINE_BYTES: usize = 1_048_576;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuditFileStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl AuditFileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }

    fn matches(&self, other: &Self) -> bool {
        #[cfg(unix)]
        if self.dev != other.dev || self.ino != other.ino {
            return false;
        }
        self.len == other.len && self.modified.is_some() && self.modified == other.modified
    }
}

#[derive(Debug, Clone)]
struct AuditCursor {
    stamp: AuditFileStamp,
    count: usize,
    head_hash: String,
    ends_with_newline: bool,
}

fn file_ends_with_newline(file: &mut File, len: u64) -> std::io::Result<bool> {
    if len == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::Start(len - 1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

/// Append-only hash-chained audit trail persisted as JSONL.
pub struct AuditLog {
    path: PathBuf,
    cursor: Option<AuditCursor>,
    #[cfg(test)]
    rescan_count: u64,
}

fn parent_dir_to_create(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
}

fn commit_append_bytes(
    file: &mut File,
    orig_len: u64,
    write_step: impl FnOnce(&mut File) -> std::io::Result<()>,
    sync_step: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if let Err(err) = write_step(file).and_then(|()| sync_step(file)) {
        let _ = file.set_len(orig_len);
        return Err(err);
    }
    Ok(())
}

fn sync_parent_dir(path: &Path) -> std::io::Result<bool> {
    let Some(parent) = parent_dir_to_create(path) else {
        return Ok(false);
    };
    File::open(parent)?.sync_all()?;
    Ok(true)
}

fn open_or_create_audit_file(
    path: &Path,
    sync_parent: impl FnOnce(&Path) -> std::io::Result<bool>,
) -> std::io::Result<(File, bool)> {
    let existed = path.exists();
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    let synced_parent = if !existed {
        sync_parent(path).unwrap_or(false)
    } else {
        false
    };
    Ok((file, synced_parent))
}

fn read_bounded_raw_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let read = reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(2))
        .read_until(b'\n', &mut buf)?;
    if read == 0 {
        return Ok(None);
    }
    let content = match buf.strip_suffix(b"\n") {
        Some(no_lf) => no_lf.strip_suffix(b"\r").unwrap_or(no_lf),
        None => buf.as_slice(),
    };
    if content.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("audit log line exceeds maximum allowed size ({max_bytes} bytes)"),
        ));
    }
    Ok(Some(buf))
}

fn read_bounded_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let Some(buf) = read_bounded_raw_line(reader, max_bytes)? else {
        return Ok(None);
    };
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Outcome returned by [`AuditLog::recover_truncated_tail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditTailRecoveryReport {
    pub recovered: bool,
    pub preserved_entries: usize,
    pub truncated_bytes: u64,
    pub head_hash: String,
}

/// Record of fields appended to the hash-chained audit log.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub timestamp_unix_ms: u64,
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

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = parent_dir_to_create(&path) {
            std::fs::create_dir_all(parent)?;
        }

        let cursor = if path.exists() {
            let mut file = File::open(&path)?;
            file.lock_shared()?;
            let res = (|| -> std::io::Result<(bool, usize, String, AuditFileStamp, bool)> {
                let (valid, count, head_hash) = verify_chain_reader(BufReader::new(&file))?;
                let stamp = AuditFileStamp::from_metadata(&file.metadata()?);
                let ends_with_newline = if valid {
                    file_ends_with_newline(&mut file, stamp.len)?
                } else {
                    true
                };
                Ok((valid, count, head_hash, stamp, ends_with_newline))
            })();
            let unlock_res = file.unlock();
            let (valid, count, head_hash, stamp, ends_with_newline) = res?;
            unlock_res?;
            if !valid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "audit log failed hash-chain verification",
                ));
            }
            Some(AuditCursor {
                stamp,
                count,
                head_hash,
                ends_with_newline,
            })
        } else {
            None
        };

        Ok(Self {
            path,
            cursor,
            #[cfg(test)]
            rescan_count: 0,
        })
    }

    pub fn append(&mut self, record: AuditRecord) -> std::io::Result<AuditEntry> {
        let AuditRecord {
            timestamp_unix_ms,
            actor,
            run_id,
            repo_id,
            base_commit,
            virtual_tree_hash,
            run_state,
            policy_decision,
            risk_level,
            provenance_cas_hash,
        } = record;
        let (mut file, _) = open_or_create_audit_file(&self.path, sync_parent_dir)?;
        file.lock()?;

        let append_res = (|| -> std::io::Result<AuditEntry> {
            let cur_stamp = AuditFileStamp::from_metadata(&file.metadata()?);
            let (count, head_hash, ends_with_newline) = if let Some(ref c) = self.cursor
                && c.stamp.matches(&cur_stamp)
            {
                (c.count, c.head_hash.clone(), c.ends_with_newline)
            } else {
                self.cursor = None;
                #[cfg(test)]
                {
                    self.rescan_count = self.rescan_count.saturating_add(1);
                }
                file.seek(SeekFrom::Start(0))?;
                let (valid, count, head_hash) = verify_chain_reader(BufReader::new(&file))?;
                if !valid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "refusing to append to tampered audit log",
                    ));
                }
                let ends_nl = file_ends_with_newline(&mut file, cur_stamp.len)?;
                (count, head_hash, ends_nl)
            };

            let orig_len = cur_stamp.len;
            let prefix = if ends_with_newline { "" } else { "\n" };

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
            let buf = format!("{prefix}{line}\n");
            commit_append_bytes(
                &mut file,
                orig_len,
                |f| f.write_all(buf.as_bytes()),
                |f| f.sync_data(),
            )?;
            let new_stamp = AuditFileStamp::from_metadata(&file.metadata()?);
            self.cursor = Some(AuditCursor {
                stamp: new_stamp,
                count: count + 1,
                head_hash: entry.entry_hash.clone(),
                ends_with_newline: true,
            });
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

    /// Returns the current head hash of the audit log (`GENESIS_HASH` when absent or empty).
    pub fn head_hash(&self) -> std::io::Result<String> {
        if !self.path.exists() {
            return Ok(GENESIS_HASH.to_string());
        }
        let file = File::open(&self.path)?;
        file.lock_shared()?;
        let res = verify_chain_reader(BufReader::new(&file));
        let unlock_res = file.unlock();
        let (valid, _, head) = res?;
        unlock_res?;
        if !valid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "audit log failed hash-chain verification",
            ));
        }
        Ok(head)
    }

    /// Verifies the entire hash chain and optionally asserts it matches an external `expected_head`.
    pub fn verify_chain_with_anchor(
        &self,
        expected_head: Option<&str>,
    ) -> std::io::Result<(bool, usize)> {
        if !self.path.exists() {
            let valid = expected_head.is_none_or(|h| h == GENESIS_HASH);
            return Ok((valid, 0));
        }
        let file = File::open(&self.path)?;
        file.lock_shared()?;
        let res = verify_chain_reader(BufReader::new(&file));
        let unlock_res = file.unlock();
        let (valid, count, head) = res?;
        unlock_res?;
        let anchor_ok = expected_head.is_none_or(|h| h == head);
        Ok((valid && anchor_ok, count))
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

    /// Explicitly truncates an incomplete, unterminated trailing line at EOF after verifying the
    /// entire preceding hash chain. Any newline-terminated corruption or hash/sequence mismatch
    /// (even on an unterminated final line) fails closed with `InvalidData`.
    pub fn recover_truncated_tail(
        path: impl AsRef<Path>,
    ) -> std::io::Result<AuditTailRecoveryReport> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(AuditTailRecoveryReport {
                recovered: false,
                preserved_entries: 0,
                truncated_bytes: 0,
                head_hash: GENESIS_HASH.to_string(),
            });
        }
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        file.lock()?;
        let res = (|| -> std::io::Result<AuditTailRecoveryReport> {
            let file_len = file.metadata()?.len();
            let (preserved_entries, valid_offset, head_hash) =
                scan_chain_for_recovery(BufReader::new(&file))?;
            let truncated_bytes = file_len.saturating_sub(valid_offset);
            let recovered = finalize_recovery_truncate(truncated_bytes, || {
                file.set_len(valid_offset)?;
                file.sync_data()
            })?;
            Ok(AuditTailRecoveryReport {
                recovered,
                preserved_entries,
                truncated_bytes,
                head_hash,
            })
        })();
        let unlock_res = file.unlock();
        let report = res?;
        unlock_res?;
        Ok(report)
    }
}

fn finalize_recovery_truncate(
    truncated_bytes: u64,
    mut truncate_and_sync: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<bool> {
    if truncated_bytes > 0 {
        truncate_and_sync()?;
        return Ok(true);
    }
    Ok(false)
}

fn scan_chain_for_recovery(mut reader: impl BufRead) -> std::io::Result<(usize, u64, String)> {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;
    let mut valid_offset = 0u64;

    while let Some(raw_buf) = read_bounded_raw_line(&mut reader, MAX_AUDIT_LINE_BYTES)? {
        if raw_buf.is_empty() {
            break;
        }
        let has_newline = raw_buf.ends_with(b"\n");
        let line_end_offset = valid_offset.saturating_add(raw_buf.len() as u64);
        let raw = match std::str::from_utf8(&raw_buf) {
            Ok(s) => s,
            Err(err) => {
                if !has_newline {
                    break;
                }
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err));
            }
        };
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            valid_offset = line_end_offset;
            continue;
        }
        let entry = match serde_json::from_str::<AuditEntry>(line) {
            Ok(e) => e,
            Err(err) => {
                if !has_newline {
                    break;
                }
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err));
            }
        };
        if entry.seq != (count as u64) + 1
            || entry.prev_hash != expected_prev
            || entry.entry_hash != compute_entry_hash(&entry)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "audit log failed hash-chain verification",
            ));
        }
        expected_prev = entry.entry_hash;
        count += 1;
        valid_offset = line_end_offset;
    }

    Ok((count, valid_offset, expected_prev))
}

fn verify_chain_reader(mut reader: impl BufRead) -> std::io::Result<(bool, usize, String)> {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;

    while let Some(raw) = read_bounded_line(&mut reader, MAX_AUDIT_LINE_BYTES)? {
        if raw.is_empty() {
            break;
        }
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<AuditEntry>(line) else {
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
            .append(AuditRecord {
                timestamp_unix_ms: 1000,
                actor: sample_actor(),
                run_id: "run_rel".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:tree".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:prov".into(),
            })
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
            .append(AuditRecord {
                timestamp_unix_ms: 100,
                actor: sample_actor(),
                run_id: "r1".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:1".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p1".into(),
            })
            .unwrap();
        let e2 = log2
            .append(AuditRecord {
                timestamp_unix_ms: 200,
                actor: sample_actor(),
                run_id: "r2".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:2".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p2".into(),
            })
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
                            .append(AuditRecord {
                                timestamp_unix_ms: 300 + (t * 10 + i) as u64,
                                actor: sample_actor(),
                                run_id: format!("r_{t}_{i}"),
                                repo_id: "repo".into(),
                                base_commit: "HEAD".into(),
                                virtual_tree_hash: "sha256:t".into(),
                                run_state: "PASSED".into(),
                                policy_decision: "AUTO_MERGE".into(),
                                risk_level: "LOW".into(),
                                provenance_cas_hash: "sha256:pt".into(),
                            })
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
            .append(AuditRecord {
                timestamp_unix_ms: 100,
                actor: sample_actor(),
                run_id: "r1".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:1".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p1".into(),
            })
            .unwrap();

        // Non-UTF-8 bytes appended after valid line must NOT silently return Ok((true, 1))
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"\xff\xfe\xfd\n");
        std::fs::write(&path, bytes).unwrap();
        assert!(AuditLog::verify_chain_at(&path).is_err());

        // Appending onto tampered file must fail closed
        let err = log.append(AuditRecord {
            timestamp_unix_ms: 200,
            actor: sample_actor(),
            run_id: "r2".into(),
            repo_id: "repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:2".into(),
            run_state: "PASSED".into(),
            policy_decision: "AUTO_MERGE".into(),
            risk_level: "LOW".into(),
            provenance_cas_hash: "sha256:p2".into(),
        });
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
            log.append(AuditRecord {
                timestamp_unix_ms: 300,
                actor: sample_actor(),
                run_id: "r3".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:3".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p3".into(),
            })
            .is_err()
        );
    }

    #[test]
    fn ops_c5_cursor_appends_o1_and_invalidates_on_external_change() {
        let (_dir_guard, dir) = unique_test_dir();
        let path = dir.join("cursor_audit.jsonl");

        // 1. AuditFileStamp::matches checks every field individually.
        let t1 = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let t2 = t1 + std::time::Duration::from_secs(1);
        let base = AuditFileStamp {
            #[cfg(unix)]
            dev: 1,
            #[cfg(unix)]
            ino: 2,
            len: 100,
            modified: Some(t1),
        };
        assert!(base.matches(&base));
        assert!(!base.matches(&AuditFileStamp { len: 101, ..base }));
        assert!(!base.matches(&AuditFileStamp {
            modified: Some(t2),
            ..base
        }));
        assert!(!base.matches(&AuditFileStamp {
            modified: None,
            ..base
        }));
        #[cfg(unix)]
        {
            assert!(!base.matches(&AuditFileStamp { dev: 9, ..base }));
            assert!(!base.matches(&AuditFileStamp { ino: 9, ..base }));
        }

        let mk_rec = |id: &str| AuditRecord {
            timestamp_unix_ms: 1000,
            actor: sample_actor(),
            run_id: id.into(),
            repo_id: "repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:tree".into(),
            run_state: "PASSED".into(),
            policy_decision: "AUTO_MERGE".into(),
            risk_level: "LOW".into(),
            provenance_cas_hash: "sha256:p".into(),
        };

        // 2. Seed file, reopen, and confirm steady-state appends trigger ZERO rescans.
        {
            let mut init = AuditLog::open(&path).unwrap();
            init.append(mk_rec("r1")).unwrap();
        }
        let mut log = AuditLog::open(&path).unwrap();
        assert_eq!(log.rescan_count, 0);
        let e2 = log.append(mk_rec("r2")).unwrap();
        let e3 = log.append(mk_rec("r3")).unwrap();
        assert_eq!(e2.seq, 2);
        assert_eq!(e3.seq, 3);
        assert_eq!(log.rescan_count, 0);
        assert_eq!(log.verify_chain().unwrap(), (true, 3));

        // 3. External valid append via second handle invalidates cursor and forces rescan.
        let mut other = AuditLog::open(&path).unwrap();
        let e4 = other.append(mk_rec("r4")).unwrap();
        assert_eq!(e4.seq, 4);
        let e5 = log.append(mk_rec("r5")).unwrap();
        assert_eq!(e5.seq, 5);
        assert_eq!(e5.prev_hash, e4.entry_hash);
        assert_eq!(log.rescan_count, 1);
        assert_eq!(log.verify_chain().unwrap(), (true, 5));

        // 4. Same-length in-place tamper with bumped mtime forces rescan and fails closed.
        let orig = std::fs::read_to_string(&path).unwrap();
        let tampered = orig.replacen("r2", "rX", 1);
        assert_eq!(orig.len(), tampered.len());
        std::fs::write(&path, tampered).unwrap();
        let bumped = std::fs::metadata(&path).unwrap().modified().unwrap()
            + std::time::Duration::from_secs(2);
        File::open(&path).unwrap().set_modified(bumped).unwrap();
        let err = log.append(mk_rec("r6")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(log.rescan_count, 2);
    }

    #[test]
    fn issue_164_open_fails_closed_and_append_handles_missing_newline_and_rollback() {
        let (_dir_guard, dir) = unique_test_dir();
        let path = dir.join("audit.jsonl");

        // 1. Opening a tampered valid-UTF-8 audit log must fail closed with InvalidData.
        {
            let mut log = AuditLog::open(&path).unwrap();
            log.append(AuditRecord {
                timestamp_unix_ms: 100,
                actor: sample_actor(),
                run_id: "r1".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:1".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p1".into(),
            })
            .unwrap();
        }
        let orig_text = std::fs::read_to_string(&path).unwrap();
        let tampered_path = dir.join("tampered.jsonl");
        std::fs::write(&tampered_path, orig_text.replacen("r1", "rX", 1)).unwrap();
        let open_tampered_err = AuditLog::open(&tampered_path).err().unwrap();
        assert_eq!(open_tampered_err.kind(), std::io::ErrorKind::InvalidData);

        // 2. Appending to a valid file missing its trailing `\n` inserts `\n` separator cleanly,
        //    while appending to a `\n`-terminated file adds no blank lines.
        let no_nl_path = dir.join("no_nl.jsonl");
        std::fs::write(&no_nl_path, orig_text.trim_end_matches('\n')).unwrap();
        let mut no_nl_log = AuditLog::open(&no_nl_path).unwrap();
        no_nl_log
            .append(AuditRecord {
                timestamp_unix_ms: 200,
                actor: sample_actor(),
                run_id: "r2".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:2".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p2".into(),
            })
            .unwrap();
        assert_eq!(AuditLog::verify_chain_at(&no_nl_path).unwrap(), (true, 2));

        let mut nl_log = AuditLog::open(&path).unwrap();
        nl_log
            .append(AuditRecord {
                timestamp_unix_ms: 200,
                actor: sample_actor(),
                run_id: "r2".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:2".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p2".into(),
            })
            .unwrap();
        let nl_raw = std::fs::read_to_string(&path).unwrap();
        assert!(!nl_raw.contains("\n\n"));
        assert_eq!(nl_raw.lines().count(), 2);

        // 3. Appending to an empty pre-existing 0-byte file does not prepend `\n`.
        let empty_path = dir.join("empty.jsonl");
        std::fs::write(&empty_path, b"").unwrap();
        let mut empty_log = AuditLog::open(&empty_path).unwrap();
        empty_log
            .append(AuditRecord {
                timestamp_unix_ms: 100,
                actor: sample_actor(),
                run_id: "r_empty".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:e".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:pe".into(),
            })
            .unwrap();
        let empty_raw = std::fs::read_to_string(&empty_path).unwrap();
        assert!(!empty_raw.starts_with('\n'));
        assert_eq!(empty_raw.lines().count(), 1);

        // 4. Write or sync failure rolls back file length to `orig_len` so chain stays intact.
        let orig_bytes = std::fs::read(&path).unwrap();
        let orig_len = orig_bytes.len() as u64;
        {
            let mut f = OpenOptions::new()
                .read(true)
                .append(true)
                .open(&path)
                .unwrap();
            let err_write = commit_append_bytes(
                &mut f,
                orig_len,
                |file| {
                    file.write_all(b"{\"partial\":true")?;
                    Err(std::io::Error::other("simulated write failure"))
                },
                |_| Ok(()),
            )
            .unwrap_err();
            assert_eq!(err_write.kind(), std::io::ErrorKind::Other);
        }
        assert_eq!(std::fs::read(&path).unwrap(), orig_bytes);

        {
            let mut f = OpenOptions::new()
                .read(true)
                .append(true)
                .open(&path)
                .unwrap();
            let err_sync = commit_append_bytes(
                &mut f,
                orig_len,
                |file| file.write_all(b"{\"unflushed\":true}\n"),
                |_| Err(std::io::Error::other("simulated sync_data failure")),
            )
            .unwrap_err();
            assert_eq!(err_sync.kind(), std::io::ErrorKind::Other);
        }
        assert_eq!(std::fs::read(&path).unwrap(), orig_bytes);
        assert_eq!(AuditLog::verify_chain_at(&path).unwrap(), (true, 2));
    }

    #[test]
    fn issue_202_bounded_line_reads_and_external_head_anchor() {
        assert_eq!(MAX_AUDIT_LINE_BYTES, 1_048_576);
        let (_guard, dir) = unique_test_dir();

        // sync_parent_dir returns Ok(true) for existing parent, Ok(false) without parent, Err on missing parent.
        assert!(sync_parent_dir(&dir.join("audit.jsonl")).unwrap());
        assert!(!sync_parent_dir(Path::new("audit.jsonl")).unwrap());
        assert!(sync_parent_dir(&dir.join("missing").join("audit.jsonl")).is_err());

        // open_or_create_audit_file calls sync_parent only when creating a new file and degrades on sync error.
        let init_path = dir.join("init.jsonl");
        let mut sync_calls = 0usize;
        let (_, synced_first) = open_or_create_audit_file(&init_path, |_| {
            sync_calls += 1;
            Ok(true)
        })
        .unwrap();
        assert!(synced_first);
        assert_eq!(sync_calls, 1);

        let (_, synced_second) = open_or_create_audit_file(&init_path, |_| {
            sync_calls += 1;
            Ok(true)
        })
        .unwrap();
        assert!(!synced_second);
        assert_eq!(sync_calls, 1);

        let err_sync_path = dir.join("init_err.jsonl");
        let (_, synced_err) = open_or_create_audit_file(&err_sync_path, |_| {
            Err(std::io::Error::other("simulated parent fsync error"))
        })
        .unwrap();
        assert!(!synced_err);

        let path = dir.join("nested").join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();

        // Missing file reports GENESIS_HASH and honors matching/mismatching anchors.
        assert_eq!(log.head_hash().unwrap(), GENESIS_HASH);
        assert_eq!(
            log.verify_chain_with_anchor(Some(GENESIS_HASH)).unwrap(),
            (true, 0)
        );
        assert_eq!(
            log.verify_chain_with_anchor(Some("sha256:bad")).unwrap(),
            (false, 0)
        );
        assert_eq!(log.verify_chain_with_anchor(None).unwrap(), (true, 0));

        let entry = log
            .append(AuditRecord {
                timestamp_unix_ms: 1000,
                actor: sample_actor(),
                run_id: "r1".into(),
                repo_id: "repo".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:1".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:p1".into(),
            })
            .unwrap();
        let head = log.head_hash().unwrap();
        assert_eq!(head, entry.entry_hash);
        assert_eq!(
            log.verify_chain_with_anchor(Some(&head)).unwrap(),
            (true, 1)
        );
        assert_eq!(
            log.verify_chain_with_anchor(Some(GENESIS_HASH)).unwrap(),
            (false, 1)
        );
        assert_eq!(log.verify_chain_with_anchor(None).unwrap(), (true, 1));

        // Direct read_bounded_line boundary tests (exact cap, CRLF at exact cap, over cap with/without LF, non-UTF-8).
        let exact = format!("{}\n", "a".repeat(8));
        let mut cur = std::io::Cursor::new(exact.as_bytes());
        assert_eq!(
            read_bounded_line(&mut cur, 8).unwrap(),
            Some("aaaaaaaa\n".into())
        );
        assert_eq!(read_bounded_line(&mut cur, 8).unwrap(), None);

        let crlf = format!("{}\r\n", "b".repeat(8));
        assert_eq!(
            read_bounded_line(&mut std::io::Cursor::new(crlf.as_bytes()), 8).unwrap(),
            Some("bbbbbbbb\r\n".into())
        );

        let over = format!("{}\n", "a".repeat(9));
        let err = read_bounded_line(&mut std::io::Cursor::new(over.as_bytes()), 8).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let over_no_lf = "a".repeat(9);
        let err_no_lf =
            read_bounded_line(&mut std::io::Cursor::new(over_no_lf.as_bytes()), 8).unwrap_err();
        assert_eq!(err_no_lf.kind(), std::io::ErrorKind::InvalidData);

        let bad_utf8 = b"\xff\xfe\n";
        let err_u = read_bounded_line(&mut std::io::Cursor::new(&bad_utf8[..]), 8).unwrap_err();
        assert_eq!(err_u.kind(), std::io::ErrorKind::InvalidData);

        // Oversized line in audit.jsonl fails closed on head_hash().
        let huge_path = dir.join("huge.jsonl");
        std::fs::write(
            &huge_path,
            format!("{}\n", "x".repeat(MAX_AUDIT_LINE_BYTES + 1)),
        )
        .unwrap();
        let huge_log = AuditLog {
            path: huge_path,
            cursor: None,
            rescan_count: 0,
        };
        assert_eq!(
            huge_log.head_hash().unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        // Corrupted file reports InvalidData from head_hash() and fails verify_chain_with_anchor.
        let bad_path = dir.join("bad.jsonl");
        std::fs::write(&bad_path, "{not-json}\n").unwrap();
        let bad_log = AuditLog {
            path: bad_path,
            cursor: None,
            rescan_count: 0,
        };
        assert_eq!(
            bad_log.head_hash().unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(bad_log.verify_chain_with_anchor(None).unwrap(), (false, 0));
        assert_eq!(
            bad_log
                .verify_chain_with_anchor(Some(GENESIS_HASH))
                .unwrap(),
            (false, 0)
        );
    }

    #[test]
    fn issue_453_recover_truncated_tail_repairs_only_unterminated_eof_tail() {
        let (_guard, dir) = unique_test_dir();

        let mk_rec = |id: &str| AuditRecord {
            timestamp_unix_ms: 1000,
            actor: sample_actor(),
            run_id: id.into(),
            repo_id: "repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:t".into(),
            run_state: "PASSED".into(),
            policy_decision: "AUTO_MERGE".into(),
            risk_level: "LOW".into(),
            provenance_cas_hash: "sha256:p".into(),
        };

        // 1. Missing file returns genesis report without creating the file.
        let missing = dir.join("missing.jsonl");
        let missing_rep = AuditLog::recover_truncated_tail(&missing).unwrap();
        assert_eq!(
            missing_rep,
            AuditTailRecoveryReport {
                recovered: false,
                preserved_entries: 0,
                truncated_bytes: 0,
                head_hash: GENESIS_HASH.to_string(),
            }
        );
        assert!(!missing.exists());

        // 2. Empty file reports no recovery.
        let empty = dir.join("empty.jsonl");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&empty).unwrap(),
            AuditTailRecoveryReport {
                recovered: false,
                preserved_entries: 0,
                truncated_bytes: 0,
                head_hash: GENESIS_HASH.to_string(),
            }
        );

        // 2b. finalize_recovery_truncate only invokes set_len/sync_data when truncated_bytes > 0.
        let mut trunc_calls = 0usize;
        assert!(
            !finalize_recovery_truncate(0, || {
                trunc_calls += 1;
                Ok(())
            })
            .unwrap()
        );
        assert_eq!(trunc_calls, 0);
        assert!(
            finalize_recovery_truncate(1, || {
                trunc_calls += 1;
                Ok(())
            })
            .unwrap()
        );
        assert_eq!(trunc_calls, 1);

        // 3. Direct read_bounded_raw_line preserves non-UTF-8 bytes and enforces max_bytes vs max_bytes + 1.
        let raw_bad_utf8 = b"\xff\xfe\n";
        assert_eq!(
            read_bounded_raw_line(&mut std::io::Cursor::new(&raw_bad_utf8[..]), 8).unwrap(),
            Some(raw_bad_utf8.to_vec())
        );
        let raw_exact = b"12345678\r\n";
        assert_eq!(
            read_bounded_raw_line(&mut std::io::Cursor::new(&raw_exact[..]), 8).unwrap(),
            Some(raw_exact.to_vec())
        );
        let raw_over = b"123456789\n";
        assert_eq!(
            read_bounded_raw_line(&mut std::io::Cursor::new(&raw_over[..]), 8)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        // 4. Seed valid file with 2 entries (+ blank line between them), verify clean no-op report.
        let path = dir.join("audit.jsonl");
        let mut log = AuditLog::open(&path).unwrap();
        let e1 = log.append(mk_rec("r1")).unwrap();
        drop(log);
        let mut text_with_blank = std::fs::read_to_string(&path).unwrap();
        text_with_blank.push('\n');
        std::fs::write(&path, &text_with_blank).unwrap();
        let mut log2 = AuditLog::open(&path).unwrap();
        let e2 = log2.append(mk_rec("r2")).unwrap();
        drop(log2);
        let clean_bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&path).unwrap(),
            AuditTailRecoveryReport {
                recovered: false,
                preserved_entries: 2,
                truncated_bytes: 0,
                head_hash: e2.entry_hash.clone(),
            }
        );

        // 5. Valid entry missing trailing newline reports recovered: false.
        let no_nl_path = dir.join("no_nl.jsonl");
        let e1_line = serde_json::to_string(&e1).unwrap();
        std::fs::write(&no_nl_path, &e1_line).unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&no_nl_path).unwrap(),
            AuditTailRecoveryReport {
                recovered: false,
                preserved_entries: 1,
                truncated_bytes: 0,
                head_hash: e1.entry_hash.clone(),
            }
        );

        // 6. Unterminated truncated JSON tail: default open fails closed; recovery truncates exact tail.
        let tail = br#"{"seq":3,"run_id":"partial"#;
        let mut with_tail = clean_bytes.clone();
        with_tail.extend_from_slice(tail);
        std::fs::write(&path, &with_tail).unwrap();
        assert_eq!(
            AuditLog::open(&path).err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
        let rec_rep = AuditLog::recover_truncated_tail(&path).unwrap();
        assert_eq!(
            rec_rep,
            AuditTailRecoveryReport {
                recovered: true,
                preserved_entries: 2,
                truncated_bytes: tail.len() as u64,
                head_hash: e2.entry_hash.clone(),
            }
        );
        assert_eq!(std::fs::read(&path).unwrap(), clean_bytes);
        let mut reopened = AuditLog::open(&path).unwrap();
        let e3 = reopened.append(mk_rec("r3")).unwrap();
        assert_eq!(e3.seq, 3);
        assert_eq!(e3.prev_hash, e2.entry_hash);
        assert_eq!(AuditLog::verify_chain_at(&path).unwrap(), (true, 3));

        // 7. Unterminated non-UTF-8 EOF tail recovers cleanly; newline-terminated non-UTF-8 fails closed.
        let bad_utf8_eof = dir.join("utf8_eof.jsonl");
        let mut b_eof = clean_bytes.clone();
        b_eof.extend_from_slice(b"\xff\xfe");
        std::fs::write(&bad_utf8_eof, &b_eof).unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&bad_utf8_eof).unwrap(),
            AuditTailRecoveryReport {
                recovered: true,
                preserved_entries: 2,
                truncated_bytes: 2,
                head_hash: e2.entry_hash.clone(),
            }
        );
        assert_eq!(std::fs::read(&bad_utf8_eof).unwrap(), clean_bytes);

        let bad_utf8_nl = dir.join("utf8_nl.jsonl");
        let mut b_nl = clean_bytes.clone();
        b_nl.extend_from_slice(b"\xff\xfe\n");
        std::fs::write(&bad_utf8_nl, &b_nl).unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&bad_utf8_nl)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        // 8. Truncated first line only truncates to 0 bytes with genesis head.
        let only_partial = dir.join("only_partial.jsonl");
        let p = b"{\"seq\":1";
        std::fs::write(&only_partial, p).unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&only_partial).unwrap(),
            AuditTailRecoveryReport {
                recovered: true,
                preserved_entries: 0,
                truncated_bytes: p.len() as u64,
                head_hash: GENESIS_HASH.to_string(),
            }
        );
        assert_eq!(std::fs::read(&only_partial).unwrap(), b"");
        assert_eq!(AuditLog::verify_chain_at(&only_partial).unwrap(), (true, 0));

        // 9. Newline-terminated corrupt JSON (both mid-file and EOF) fails closed.
        let mid_corrupt = dir.join("mid_corrupt.jsonl");
        std::fs::write(
            &mid_corrupt,
            format!(
                "{}\nnot-json\n{}\n",
                e1_line,
                serde_json::to_string(&e2).unwrap()
            ),
        )
        .unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&mid_corrupt)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        let eof_nl_corrupt = dir.join("eof_nl_corrupt.jsonl");
        let mut c_nl = clean_bytes.clone();
        c_nl.extend_from_slice(b"{not-json\n");
        std::fs::write(&eof_nl_corrupt, &c_nl).unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&eof_nl_corrupt)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        // 10. Unterminated valid AuditEntry JSON with wrong seq, wrong prev_hash, or wrong entry_hash
        //     MUST fail closed with InvalidData (never silently truncated).
        let mut wrong_seq = e2.clone();
        wrong_seq.seq = 9;
        wrong_seq.prev_hash = e2.entry_hash.clone();
        wrong_seq.entry_hash = String::new();
        wrong_seq.entry_hash = compute_entry_hash(&wrong_seq);
        let wrong_seq_path = dir.join("wrong_seq.jsonl");
        std::fs::write(
            &wrong_seq_path,
            format!(
                "{}{}",
                String::from_utf8(clean_bytes.clone()).unwrap(),
                serde_json::to_string(&wrong_seq).unwrap()
            ),
        )
        .unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&wrong_seq_path)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        let mut wrong_prev = e2.clone();
        wrong_prev.seq = 3;
        wrong_prev.prev_hash = "sha256:deadbeef".into();
        wrong_prev.entry_hash = String::new();
        wrong_prev.entry_hash = compute_entry_hash(&wrong_prev);
        let wrong_prev_path = dir.join("wrong_prev.jsonl");
        std::fs::write(
            &wrong_prev_path,
            format!(
                "{}{}",
                String::from_utf8(clean_bytes.clone()).unwrap(),
                serde_json::to_string(&wrong_prev).unwrap()
            ),
        )
        .unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&wrong_prev_path)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        let mut wrong_hash = e2.clone();
        wrong_hash.seq = 3;
        wrong_hash.prev_hash = e2.entry_hash.clone();
        wrong_hash.entry_hash = "sha256:0000".into();
        let wrong_hash_path = dir.join("wrong_hash.jsonl");
        std::fs::write(
            &wrong_hash_path,
            format!(
                "{}{}",
                String::from_utf8(clean_bytes).unwrap(),
                serde_json::to_string(&wrong_hash).unwrap()
            ),
        )
        .unwrap();
        assert_eq!(
            AuditLog::recover_truncated_tail(&wrong_hash_path)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
