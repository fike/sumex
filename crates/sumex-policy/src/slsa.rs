use crate::audit::AuditActor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
    #[serde(rename = "finishedOnUnixMs")]
    pub finished_on_unix_ms: u64,
}

#[allow(clippy::too_many_arguments)]
pub fn build_slsa_provenance(
    run_id: &str,
    repo_id: &str,
    base_commit: &str,
    virtual_tree_hash: &str,
    runner_backend: &str,
    actor: &AuditActor,
    step_log_hashes: &[(String, String)],
    finished_on_unix_ms: u64,
) -> SlsaStatement {
    let hex_digest = virtual_tree_hash
        .strip_prefix("sha256:")
        .unwrap_or(virtual_tree_hash)
        .to_string();
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_string(), hex_digest);

    let mut version = BTreeMap::new();
    version.insert("sumex-server".to_string(), "0.1.0".to_string());
    version.insert("runner".to_string(), runner_backend.to_string());

    let byproducts = step_log_hashes
        .iter()
        .map(|(step_id, hash)| {
            serde_json::json!({
                "name": format!("step/{step_id}/raw_log"),
                "digest": { "sha256": hash.strip_prefix("sha256:").unwrap_or(hash) }
            })
        })
        .collect();

    SlsaStatement {
        statement_type: "https://in-toto.io/Statement/v1".to_string(),
        subject: vec![SlsaSubject {
            name: format!("{repo_id}@virtual_tree"),
            digest,
        }],
        predicate_type: "https://slsa.dev/provenance/v1".to_string(),
        predicate: SlsaProvenanceV1 {
            build_definition: BuildDefinition {
                build_type: "https://sumex.dev/SpeculativePipeline/v1".to_string(),
                external_parameters: serde_json::json!({
                    "repo_id": repo_id,
                    "base_commit": base_commit,
                    "actor": actor,
                }),
                resolved_dependencies: vec![serde_json::json!({
                    "uri": format!("git+{repo_id}@{base_commit}")
                })],
            },
            run_details: RunDetails {
                builder: BuilderInfo {
                    id: format!("https://sumex.dev/builders/{runner_backend}/v1"),
                    version,
                },
                metadata: RunMetadata {
                    invocation_id: run_id.to_string(),
                    finished_on_unix_ms,
                },
                byproducts,
            },
        },
    }
}
