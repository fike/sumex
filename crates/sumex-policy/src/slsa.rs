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
    #[serde(rename = "finishedOn")]
    pub finished_on: String,
}

fn format_rfc3339_utc_ms(unix_ms: u64) -> String {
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
}

pub fn build_slsa_provenance(input: &SlsaProvenanceInput<'_>) -> SlsaStatement {
    let SlsaProvenanceInput {
        run_id,
        repo_id,
        base_commit,
        virtual_tree_hash,
        runner_backend,
        actor,
        step_log_hashes,
        finished_on_unix_ms,
    } = *input;
    let hex_digest = virtual_tree_hash
        .strip_prefix("sha256:")
        .unwrap_or(virtual_tree_hash)
        .to_string();
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_string(), hex_digest);

    let mut version = BTreeMap::new();
    version.insert(
        "sumex-server".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    );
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
                    finished_on: format_rfc3339_utc_ms(finished_on_unix_ms),
                },
                byproducts,
            },
        },
    }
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
}
