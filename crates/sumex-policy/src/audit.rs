use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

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
    last_seq: u64,
    last_hash: String,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut last_seq = 0u64;
        let mut last_hash =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();

        if path.exists() {
            let file = File::open(&path)?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                    last_seq = entry.seq;
                    last_hash = entry.entry_hash;
                }
            }
        }

        Ok(Self {
            path,
            last_seq,
            last_hash,
        })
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
        let seq = self.last_seq + 1;
        let prev_hash = self.last_hash.clone();

        let mut entry = AuditEntry {
            seq,
            timestamp_unix_ms,
            prev_hash,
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

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(&entry).unwrap_or_default();
        writeln!(file, "{line}")?;

        self.last_seq = seq;
        self.last_hash = entry.entry_hash.clone();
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
        let mut expected_prev =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();
        let mut count = 0usize;

        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) else {
                return Ok((false, count));
            };
            if entry.prev_hash != expected_prev {
                return Ok((false, count));
            }
            if entry.entry_hash != compute_entry_hash(&entry) {
                return Ok((false, count));
            }
            expected_prev = entry.entry_hash;
            count += 1;
        }
        Ok((true, count))
    }
}

fn compute_entry_hash(entry: &AuditEntry) -> String {
    let mut clone = entry.clone();
    clone.entry_hash = String::new();
    let canonical = serde_json::to_string(&clone).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}
