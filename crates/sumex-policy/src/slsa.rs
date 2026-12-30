// SPDX-License-Identifier: Apache-2.0

use crate::audit::AuditActor;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use sumex_core::Sha256Digest;

/// Canonical DSSE payload type for in-toto Statement v1 attestations.
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Typed validation and serialization errors for SLSA v1.0 provenance and DSSE envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlsaError {
    InvalidSha256 { field: &'static str, value: String },
    InvalidGitCommit(String),
    Serialization(String),
    InvalidDsseEnvelope(&'static str),
}

impl fmt::Display for SlsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSha256 { field, value } => {
                write!(f, "invalid SHA-256 digest for {field}: '{value}'")
            }
            Self::InvalidGitCommit(value) => {
                write!(f, "invalid immutable git commit digest: '{value}'")
            }
            Self::Serialization(msg) => write!(f, "SLSA serialization error: {msg}"),
            Self::InvalidDsseEnvelope(reason) => write!(f, "invalid DSSE envelope: {reason}"),
        }
    }
}

impl std::error::Error for SlsaError {}

/// Declared output artifact name paired with its SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaArtifactDigest {
    pub name: String,
    pub sha256: String,
}

/// Governance policy verdict summary embedded in SLSA `externalParameters`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlsaPolicySummary {
    pub decision: String,
    pub risk_level: String,
    pub blast_radius_score: f64,
    pub violations: Vec<String>,
}

impl SlsaPolicySummary {
    /// Converts a [`crate::PolicyEvaluation`] into a canonical uppercase SLSA summary.
    pub fn from_evaluation(eval: &crate::PolicyEvaluation) -> Self {
        let decision = match eval.decision {
            crate::PolicyDecision::Allow => "ALLOW",
            crate::PolicyDecision::AutoMerge => "AUTO_MERGE",
            crate::PolicyDecision::HumanReviewRequired => "HUMAN_REVIEW_REQUIRED",
            crate::PolicyDecision::Block => "BLOCK",
        };
        let risk_level = match eval.risk_level {
            crate::RiskLevel::Low => "LOW",
            crate::RiskLevel::Medium => "MEDIUM",
            crate::RiskLevel::High => "HIGH",
        };
        Self {
            decision: decision.to_string(),
            risk_level: risk_level.to_string(),
            blast_radius_score: eval.blast_radius_score,
            violations: eval.violations.clone(),
        }
    }
}

/// Detached signature entry inside a DSSE v1 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub keyid: String,
    pub sig: String,
}

/// DSSE v1 envelope wrapping a base64-encoded in-toto statement payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// in-toto Statement v1 wrapping a SLSA Provenance v1.0 predicate (Sigstore/Cosign compatible).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlsaStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<SlsaSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: SlsaProvenanceV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlsaSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlsaProvenanceV1 {
    #[serde(rename = "buildDefinition")]
    pub build_definition: BuildDefinition,
    #[serde(rename = "runDetails")]
    pub run_details: RunDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildDefinition {
    #[serde(rename = "buildType")]
    pub build_type: String,
    #[serde(rename = "externalParameters")]
    pub external_parameters: serde_json::Value,
    #[serde(rename = "resolvedDependencies")]
    pub resolved_dependencies: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunDetails {
    pub builder: BuilderInfo,
    pub metadata: RunMetadata,
    pub byproducts: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuilderInfo {
    pub id: String,
    pub version: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunMetadata {
    #[serde(rename = "invocationId")]
    pub invocation_id: String,
    #[serde(rename = "finishedOn")]
    pub finished_on: String,
}

pub fn format_rfc3339_utc_ms(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1000;
    let millis = unix_ms % 1000;
    let days = total_secs / 86_400;
    let day_secs = total_secs % 86_400;
    let hour = day_secs / 3600;
    let minute = (day_secs % 3600) / 60;
    let second = day_secs % 60;

    // Howard Hinnant's civil-from-days algorithm (Unix epoch 1970-01-01 = day 0).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + u64::from(m <= 2);

    if millis == 0 {
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    }
}

/// Input parameters for constructing a SLSA v1.0 provenance statement.
#[derive(Debug, Clone, Copy)]
pub struct SlsaProvenanceInput<'a> {
    pub run_id: &'a str,
    pub repo_id: &'a str,
    pub base_commit: &'a str,
    pub virtual_tree_hash: &'a str,
    pub runner_backend: &'a str,
    pub actor: &'a AuditActor,
    pub step_log_hashes: &'a [(String, String)],
    pub finished_on_unix_ms: u64,
    pub git_commit: Option<&'a str>,
    pub declared_outputs: &'a [SlsaArtifactDigest],
    pub pipeline_sha256: Option<&'a str>,
    pub policy_summary: Option<&'a SlsaPolicySummary>,
    pub stages: &'a [String],
}

/// Returns `true` when `raw` is a full 40-char SHA-1 or 64-char SHA-256 hex git commit OID.
pub fn is_immutable_git_commit(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_sha256_checked(raw: &str, field: &'static str) -> Result<String, SlsaError> {
    Sha256Digest::parse(raw)
        .map(|d| d.hex().to_string())
        .map_err(|_| SlsaError::InvalidSha256 {
            field,
            value: raw.to_string(),
        })
}

fn normalize_sha256_lenient(raw: &str) -> String {
    Sha256Digest::parse(raw)
        .map(|d| d.hex().to_string())
        .unwrap_or_else(|_| raw.strip_prefix("sha256:").unwrap_or(raw).to_string())
}

fn build_slsa_statement_inner(
    input: &SlsaProvenanceInput<'_>,
    tree_hex: String,
    step_logs: Vec<(String, String)>,
    mut declared_outputs: Vec<SlsaArtifactDigest>,
    pipeline_hex: Option<String>,
    resolved_commit: Option<String>,
) -> SlsaStatement {
    declared_outputs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.sha256.cmp(&b.sha256)));

    let mut tree_digest = BTreeMap::new();
    tree_digest.insert("sha256".to_string(), tree_hex);
    let mut subject = Vec::with_capacity(1 + declared_outputs.len());
    subject.push(SlsaSubject {
        name: format!("{}@virtual_tree", input.repo_id),
        digest: tree_digest,
    });
    for out in declared_outputs {
        let mut digest = BTreeMap::new();
        digest.insert("sha256".to_string(), out.sha256);
        subject.push(SlsaSubject {
            name: out.name,
            digest,
        });
    }

    let mut version = BTreeMap::new();
    version.insert(
        "sumex-server".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    );
    version.insert("runner".to_string(), input.runner_backend.to_string());

    let mut external_parameters = serde_json::Map::new();
    external_parameters.insert(
        "repo_id".to_string(),
        serde_json::Value::String(input.repo_id.to_string()),
    );
    external_parameters.insert(
        "base_commit".to_string(),
        serde_json::Value::String(input.base_commit.to_string()),
    );
    external_parameters.insert(
        "actor".to_string(),
        serde_json::to_value(input.actor).unwrap_or(serde_json::Value::Null),
    );
    if !input.stages.is_empty() {
        external_parameters.insert(
            "stages".to_string(),
            serde_json::to_value(input.stages).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ref p_hex) = pipeline_hex {
        external_parameters.insert(
            "pipeline".to_string(),
            serde_json::json!({
                "path": ".sumex/pipeline.ts",
                "digest": { "sha256": p_hex }
            }),
        );
    }
    if let Some(policy) = input.policy_summary {
        external_parameters.insert(
            "policy".to_string(),
            serde_json::to_value(policy).unwrap_or(serde_json::Value::Null),
        );
    }

    let mut resolved_dependencies = Vec::new();
    let source_ref = resolved_commit.as_deref().unwrap_or(input.base_commit);
    let mut source_dep = serde_json::json!({
        "uri": format!("git+{}@{source_ref}", input.repo_id),
    });
    if let Some(commit_lower) = resolved_commit
        && let Some(obj) = source_dep.as_object_mut()
    {
        obj.insert(
            "digest".to_string(),
            serde_json::json!({ "gitCommit": commit_lower }),
        );
    }
    resolved_dependencies.push(source_dep);
    if let Some(p_hex) = pipeline_hex {
        resolved_dependencies.push(serde_json::json!({
            "uri": "file://.sumex/pipeline.ts",
            "digest": { "sha256": p_hex }
        }));
    }

    let byproducts = step_logs
        .into_iter()
        .map(|(step_id, hash)| {
            serde_json::json!({
                "name": format!("step/{step_id}/raw_log"),
                "digest": { "sha256": hash }
            })
        })
        .collect();

    SlsaStatement {
        statement_type: "https://in-toto.io/Statement/v1".to_string(),
        subject,
        predicate_type: "https://slsa.dev/provenance/v1".to_string(),
        predicate: SlsaProvenanceV1 {
            build_definition: BuildDefinition {
                build_type: "https://sumex.dev/SpeculativePipeline/v1".to_string(),
                external_parameters: serde_json::Value::Object(external_parameters),
                resolved_dependencies,
            },
            run_details: RunDetails {
                builder: BuilderInfo {
                    id: format!("https://sumex.dev/builders/{}/v1", input.runner_backend),
                    version,
                },
                metadata: RunMetadata {
                    invocation_id: input.run_id.to_string(),
                    finished_on: format_rfc3339_utc_ms(input.finished_on_unix_ms),
                },
                byproducts,
            },
        },
    }
}

/// Constructs and strictly validates a SLSA v1.0 provenance statement using [`Sha256Digest::parse`]
/// and immutable git commit OID checks.
pub fn build_slsa_provenance_checked(
    input: &SlsaProvenanceInput<'_>,
) -> Result<SlsaStatement, SlsaError> {
    let tree_hex = normalize_sha256_checked(input.virtual_tree_hash, "virtual_tree_hash")?;
    let mut step_logs = Vec::with_capacity(input.step_log_hashes.len());
    for (step_id, hash) in input.step_log_hashes {
        step_logs.push((
            step_id.clone(),
            normalize_sha256_checked(hash, "step_log_hashes")?,
        ));
    }
    let mut declared_outputs = Vec::with_capacity(input.declared_outputs.len());
    for out in input.declared_outputs {
        declared_outputs.push(SlsaArtifactDigest {
            name: out.name.clone(),
            sha256: normalize_sha256_checked(&out.sha256, "declared_outputs")?,
        });
    }
    let pipeline_hex = match input.pipeline_sha256 {
        Some(raw) => Some(normalize_sha256_checked(raw, "pipeline_sha256")?),
        None => None,
    };
    let resolved_commit = match input.git_commit {
        Some(commit) => {
            if !is_immutable_git_commit(commit) {
                return Err(SlsaError::InvalidGitCommit(commit.to_string()));
            }
            Some(commit.to_ascii_lowercase())
        }
        None if is_immutable_git_commit(input.base_commit) => {
            Some(input.base_commit.to_ascii_lowercase())
        }
        None => None,
    };

    Ok(build_slsa_statement_inner(
        input,
        tree_hex,
        step_logs,
        declared_outputs,
        pipeline_hex,
        resolved_commit,
    ))
}

/// Constructs a SLSA v1.0 provenance statement, normalizing valid SHA-256 digests to lowercase hex.
pub fn build_slsa_provenance(input: &SlsaProvenanceInput<'_>) -> SlsaStatement {
    let tree_hex = normalize_sha256_lenient(input.virtual_tree_hash);
    let step_logs = input
        .step_log_hashes
        .iter()
        .map(|(step_id, hash)| (step_id.clone(), normalize_sha256_lenient(hash)))
        .collect();
    let declared_outputs = input
        .declared_outputs
        .iter()
        .map(|out| SlsaArtifactDigest {
            name: out.name.clone(),
            sha256: normalize_sha256_lenient(&out.sha256),
        })
        .collect();
    let pipeline_hex = input.pipeline_sha256.map(normalize_sha256_lenient);
    let resolved_commit = input
        .git_commit
        .filter(|c| is_immutable_git_commit(c))
        .or_else(|| is_immutable_git_commit(input.base_commit).then_some(input.base_commit))
        .map(|c| c.to_ascii_lowercase());

    build_slsa_statement_inner(
        input,
        tree_hex,
        step_logs,
        declared_outputs,
        pipeline_hex,
        resolved_commit,
    )
}

/// Computes the DSSE v1 Pre-Authentication Encoding (PAE) byte sequence for signing/verifying.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Serializes `statement` as JSON and wraps it in a DSSE v1 envelope with `IN_TOTO_PAYLOAD_TYPE`.
pub fn wrap_statement_in_dsse(
    statement: &SlsaStatement,
    signatures: Vec<DsseSignature>,
) -> Result<DsseEnvelope, SlsaError> {
    let json =
        serde_json::to_vec(statement).map_err(|e| SlsaError::Serialization(e.to_string()))?;
    let payload = base64::engine::general_purpose::STANDARD.encode(json);
    Ok(DsseEnvelope {
        payload_type: IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload,
        signatures,
    })
}

/// Validates and decodes an in-toto [`SlsaStatement`] from a DSSE v1 envelope.
pub fn decode_dsse_statement(envelope: &DsseEnvelope) -> Result<SlsaStatement, SlsaError> {
    if envelope.payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(SlsaError::InvalidDsseEnvelope(
            "unexpected payloadType (expected application/vnd.in-toto+json)",
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&envelope.payload)
        .map_err(|_| SlsaError::InvalidDsseEnvelope("payload is not valid base64"))?;
    serde_json::from_slice(&decoded).map_err(|_| {
        SlsaError::InvalidDsseEnvelope("decoded payload is not valid SlsaStatement JSON")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_rfc3339_finished_on_and_cargo_pkg_version() {
        let actor = AuditActor {
            kind: "AGENT".into(),
            identity: "sumex-agent".into(),
            model_name: Some("m".into()),
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let slsa = build_slsa_provenance(&SlsaProvenanceInput {
            run_id: "run_42",
            repo_id: "acme/repo",
            base_commit: "abc123",
            virtual_tree_hash: "sha256:deadbeef",
            runner_backend: "overlay",
            actor: &actor,
            step_log_hashes: &[("test".into(), "sha256:cafe".into())],
            finished_on_unix_ms: 1_700_000_000_123,
            git_commit: None,
            declared_outputs: &[],
            pipeline_sha256: None,
            policy_summary: None,
            stages: &[],
        });

        assert_eq!(
            slsa.predicate.run_details.metadata.finished_on,
            "2023-11-14T22:13:20.123Z"
        );
        assert_eq!(
            slsa.predicate
                .run_details
                .builder
                .version
                .get("sumex-server")
                .map(String::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );

        let json_val = serde_json::to_value(&slsa).unwrap();
        assert_eq!(
            json_val["predicate"]["runDetails"]["metadata"]["finishedOn"],
            "2023-11-14T22:13:20.123Z"
        );
        assert!(
            json_val["predicate"]["runDetails"]["metadata"]
                .get("finishedOnUnixMs")
                .is_none()
        );

        // Boundary UTC formatting tests covering epoch, millis, leap days, and century rules
        assert_eq!(format_rfc3339_utc_ms(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339_utc_ms(946_684_800_000),
            "2000-01-01T00:00:00Z"
        );
        assert_eq!(
            format_rfc3339_utc_ms(951_782_400_000),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            format_rfc3339_utc_ms(1_700_000_000_000),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(
            format_rfc3339_utc_ms(1_709_251_199_999),
            "2024-02-29T23:59:59.999Z"
        );
        assert_eq!(
            format_rfc3339_utc_ms(4_107_456_000_000),
            "2100-02-28T00:00:00Z"
        );
        assert_eq!(
            format_rfc3339_utc_ms(4_107_542_400_000),
            "2100-03-01T00:00:00Z"
        );
        assert_eq!(
            format_rfc3339_utc_ms(13_574_608_496_007),
            "2400-02-29T12:34:56.007Z"
        );
    }

    #[test]
    fn builds_complete_checked_slsa_statement_with_outputs_pipeline_policy_and_git_commit() {
        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "fike".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let tree_hex = "a".repeat(64);
        let log_hex = "b".repeat(64);
        let out1_hex = "c".repeat(64);
        let out2_hex = "d".repeat(64);
        let pipe_hex = "e".repeat(64);
        let sha1_upper = "A1".repeat(20);
        let sha256_commit = "f".repeat(64);

        assert!(is_immutable_git_commit(&sha1_upper));
        assert!(is_immutable_git_commit(&sha256_commit));
        assert!(!is_immutable_git_commit(&"a".repeat(39)));
        assert!(!is_immutable_git_commit(&"a".repeat(41)));
        assert!(!is_immutable_git_commit(&format!("{}g", "a".repeat(39))));
        assert!(!is_immutable_git_commit("HEAD"));

        let policy_eval = crate::PolicyEvaluation {
            risk_level: crate::RiskLevel::Medium,
            decision: crate::PolicyDecision::HumanReviewRequired,
            violations: vec!["V1".into()],
            blast_radius_score: 0.55,
            blast_radius_contributors: vec![],
        };
        let policy_summary = SlsaPolicySummary::from_evaluation(&policy_eval);
        assert_eq!(policy_summary.decision, "HUMAN_REVIEW_REQUIRED");
        assert_eq!(policy_summary.risk_level, "MEDIUM");
        assert_eq!(
            SlsaPolicySummary::from_evaluation(&crate::PolicyEvaluation {
                risk_level: crate::RiskLevel::Low,
                decision: crate::PolicyDecision::Allow,
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            })
            .decision,
            "ALLOW"
        );
        assert_eq!(
            SlsaPolicySummary::from_evaluation(&crate::PolicyEvaluation {
                risk_level: crate::RiskLevel::High,
                decision: crate::PolicyDecision::Block,
                violations: vec![],
                blast_radius_score: 1.0,
                blast_radius_contributors: vec![],
            })
            .risk_level,
            "HIGH"
        );
        assert_eq!(
            SlsaPolicySummary::from_evaluation(&crate::PolicyEvaluation {
                risk_level: crate::RiskLevel::Low,
                decision: crate::PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.1,
                blast_radius_contributors: vec![],
            })
            .decision,
            "AUTO_MERGE"
        );

        let outputs = vec![
            SlsaArtifactDigest {
                name: "step/build/z.bin".into(),
                sha256: format!("sha256:{out2_hex}"),
            },
            SlsaArtifactDigest {
                name: "step/build/a.bin".into(),
                sha256: out1_hex.to_ascii_uppercase(),
            },
            SlsaArtifactDigest {
                name: "step/build/a.bin".into(),
                sha256: "0".repeat(64),
            },
        ];
        let stages = vec!["release".into()];
        let slsa = build_slsa_provenance_checked(&SlsaProvenanceInput {
            run_id: "run_99",
            repo_id: "fike/sumex",
            base_commit: "HEAD",
            virtual_tree_hash: &format!("sha256:{}", tree_hex.to_ascii_uppercase()),
            runner_backend: "overlay_isolated",
            actor: &actor,
            step_log_hashes: &[("build".into(), format!("sha256:{log_hex}"))],
            finished_on_unix_ms: 1_700_000_000_000,
            git_commit: Some(&sha1_upper),
            declared_outputs: &outputs,
            pipeline_sha256: Some(&format!("sha256:{pipe_hex}")),
            policy_summary: Some(&policy_summary),
            stages: &stages,
        })
        .unwrap();

        assert_eq!(slsa.subject.len(), 4);
        assert_eq!(slsa.subject[0].name, "fike/sumex@virtual_tree");
        assert_eq!(slsa.subject[0].digest["sha256"], tree_hex);
        assert_eq!(slsa.subject[1].name, "step/build/a.bin");
        assert_eq!(slsa.subject[1].digest["sha256"], "0".repeat(64));
        assert_eq!(slsa.subject[2].name, "step/build/a.bin");
        assert_eq!(slsa.subject[2].digest["sha256"], out1_hex);
        assert_eq!(slsa.subject[3].name, "step/build/z.bin");
        assert_eq!(slsa.subject[3].digest["sha256"], out2_hex);

        let val = serde_json::to_value(&slsa).unwrap();
        assert_eq!(
            val["predicate"]["buildDefinition"]["externalParameters"]["stages"],
            serde_json::json!(["release"])
        );
        assert_eq!(
            val["predicate"]["buildDefinition"]["externalParameters"]["pipeline"]["digest"]["sha256"],
            pipe_hex
        );
        assert_eq!(
            val["predicate"]["buildDefinition"]["externalParameters"]["policy"]["decision"],
            "HUMAN_REVIEW_REQUIRED"
        );
        assert_eq!(
            val["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"],
            sha1_upper.to_ascii_lowercase()
        );
        assert_eq!(
            val["predicate"]["buildDefinition"]["resolvedDependencies"][1]["uri"],
            "file://.sumex/pipeline.ts"
        );

        // base_commit as immutable hex sets gitCommit when git_commit is None.
        let from_base = build_slsa_provenance_checked(&SlsaProvenanceInput {
            run_id: "run_100",
            repo_id: "fike/sumex",
            base_commit: &sha256_commit.to_ascii_uppercase(),
            virtual_tree_hash: &tree_hex,
            runner_backend: "local",
            actor: &actor,
            step_log_hashes: &[],
            finished_on_unix_ms: 0,
            git_commit: None,
            declared_outputs: &[],
            pipeline_sha256: None,
            policy_summary: None,
            stages: &[],
        })
        .unwrap();
        let base_val = serde_json::to_value(&from_base).unwrap();
        assert_eq!(
            base_val["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"],
            sha256_commit
        );
        assert!(
            base_val["predicate"]["buildDefinition"]["externalParameters"]
                .get("stages")
                .is_none()
        );
        assert!(
            base_val["predicate"]["buildDefinition"]["externalParameters"]
                .get("pipeline")
                .is_none()
        );
        assert!(
            base_val["predicate"]["buildDefinition"]["externalParameters"]
                .get("policy")
                .is_none()
        );
        assert_eq!(
            base_val["predicate"]["buildDefinition"]["resolvedDependencies"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Lenient builder mirrors outputs/pipeline/gitCommit cleanly.
        let lenient = build_slsa_provenance(&SlsaProvenanceInput {
            run_id: "run_101",
            repo_id: "fike/sumex",
            base_commit: "HEAD",
            virtual_tree_hash: "sha256:short",
            runner_backend: "local",
            actor: &actor,
            step_log_hashes: &[("s".into(), "sha256:tiny".into())],
            finished_on_unix_ms: 0,
            git_commit: Some(&sha1_upper),
            declared_outputs: &outputs[..1],
            pipeline_sha256: Some(&pipe_hex),
            policy_summary: Some(&policy_summary),
            stages: &stages,
        });
        assert_eq!(lenient.subject[0].digest["sha256"], "short");
        assert_eq!(lenient.subject[1].digest["sha256"], out2_hex);
        assert_eq!(
            serde_json::to_value(&lenient).unwrap()["predicate"]["buildDefinition"]["resolvedDependencies"]
                [0]["digest"]["gitCommit"],
            sha1_upper.to_ascii_lowercase()
        );
    }

    #[test]
    fn rejects_invalid_slsa_inputs_and_round_trips_dsse_envelope() {
        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "fike".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let ok_hex = "a".repeat(64);
        let mk_input = |tree: &'static str,
                        logs: &'static [(String, String)],
                        outs: &'static [SlsaArtifactDigest],
                        pipe: Option<&'static str>,
                        commit: Option<&'static str>| SlsaProvenanceInput {
            run_id: "r",
            repo_id: "fike/sumex",
            base_commit: "HEAD",
            virtual_tree_hash: tree,
            runner_backend: "local",
            actor: &actor,
            step_log_hashes: logs,
            finished_on_unix_ms: 0,
            git_commit: commit,
            declared_outputs: outs,
            pipeline_sha256: pipe,
            policy_summary: None,
            stages: &[],
        };

        let ok_hex_leak: &'static str = Box::leak(ok_hex.into_boxed_str());
        let bad_logs: &'static [(String, String)] =
            Box::leak(vec![("s".into(), "bad".into())].into_boxed_slice());
        let bad_outs: &'static [SlsaArtifactDigest] = Box::leak(
            vec![SlsaArtifactDigest {
                name: "o".into(),
                sha256: "bad".into(),
            }]
            .into_boxed_slice(),
        );

        let e_tree =
            build_slsa_provenance_checked(&mk_input("bad", &[], &[], None, None)).unwrap_err();
        assert!(e_tree.to_string().contains("virtual_tree_hash"));

        let e_log =
            build_slsa_provenance_checked(&mk_input(ok_hex_leak, bad_logs, &[], None, None))
                .unwrap_err();
        assert!(e_log.to_string().contains("step_log_hashes"));

        let e_out =
            build_slsa_provenance_checked(&mk_input(ok_hex_leak, &[], bad_outs, None, None))
                .unwrap_err();
        assert!(e_out.to_string().contains("declared_outputs"));

        let e_pipe =
            build_slsa_provenance_checked(&mk_input(ok_hex_leak, &[], &[], Some("bad"), None))
                .unwrap_err();
        assert!(e_pipe.to_string().contains("pipeline_sha256"));

        let e_commit =
            build_slsa_provenance_checked(&mk_input(ok_hex_leak, &[], &[], None, Some("short")))
                .unwrap_err();
        assert!(e_commit.to_string().contains("git commit"));

        assert!(
            SlsaError::Serialization("boom".into())
                .to_string()
                .contains("boom")
        );

        // Exact DSSE v1 PAE format.
        assert_eq!(
            dsse_pae("application/vnd.in-toto+json", b"{}"),
            b"DSSEv1 28 application/vnd.in-toto+json 2 {}"
        );

        let stmt =
            build_slsa_provenance_checked(&mk_input(ok_hex_leak, &[], &[], None, None)).unwrap();
        let stmt_val = serde_json::to_value(&stmt).unwrap();
        assert!(
            stmt_val["predicate"]["buildDefinition"]["resolvedDependencies"][0]
                .get("digest")
                .is_none(),
            "non-immutable base_commit must not emit gitCommit digest"
        );
        let env = wrap_statement_in_dsse(
            &stmt,
            vec![DsseSignature {
                keyid: String::new(),
                sig: "c2ln".into(),
            }],
        )
        .unwrap();
        assert_eq!(env.payload_type, IN_TOTO_PAYLOAD_TYPE);
        let env_json = serde_json::to_value(&env).unwrap();
        assert!(env_json["signatures"][0].get("keyid").is_none());

        let decoded = decode_dsse_statement(&env).unwrap();
        assert_eq!(decoded.statement_type, stmt.statement_type);
        assert_eq!(decoded.predicate_type, stmt.predicate_type);
        assert_eq!(
            decoded.predicate.run_details.metadata.invocation_id,
            stmt.predicate.run_details.metadata.invocation_id
        );

        let bad_type = DsseEnvelope {
            payload_type: "text/plain".into(),
            payload: env.payload.clone(),
            signatures: vec![],
        };
        assert!(
            decode_dsse_statement(&bad_type)
                .unwrap_err()
                .to_string()
                .contains("payloadType")
        );

        let bad_b64 = DsseEnvelope {
            payload_type: IN_TOTO_PAYLOAD_TYPE.into(),
            payload: "%%%not-base64%%%".into(),
            signatures: vec![],
        };
        assert!(
            decode_dsse_statement(&bad_b64)
                .unwrap_err()
                .to_string()
                .contains("base64")
        );

        let bad_json = DsseEnvelope {
            payload_type: IN_TOTO_PAYLOAD_TYPE.into(),
            payload: base64::engine::general_purpose::STANDARD.encode(b"not-json"),
            signatures: vec![],
        };
        assert!(
            decode_dsse_statement(&bad_json)
                .unwrap_err()
                .to_string()
                .contains("SlsaStatement JSON")
        );
    }
}
