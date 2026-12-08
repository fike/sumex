use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DagError {
    #[error("unsupported schema version: {0} (expected 1.0)")]
    UnsupportedSchemaVersion(String),
    #[error("pipeline must define at least one step")]
    EmptySteps,
    #[error("duplicate step id: {0}")]
    DuplicateStepId(String),
    #[error("step '{step}' has empty command")]
    EmptyCommand { step: String },
    #[error("step '{step}' depends on unknown step '{dep}'")]
    UnknownDependency { step: String, dep: String },
    #[error("cycle detected in pipeline DAG involving: {0:?}")]
    CycleDetected(Vec<String>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    #[default]
    PrePr,
    PostPr,
    Eval,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CachePolicy {
    #[default]
    ReadWrite,
    ReadOnly,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DistillerKind {
    #[default]
    Auto,
    Cargo,
    Tsc,
    Pytest,
    Generic,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AstEarlyCutoffConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub languages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlakinessConfig {
    #[serde(default)]
    pub retry_on_fail: bool,
    #[serde(default = "default_max_retries")]
    pub max_retries: u8,
}

fn default_max_retries() -> u8 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_vcpus() -> u8 {
    1
}
fn default_memory_mb() -> u32 {
    512
}
fn default_timeout_ms() -> u64 {
    60_000
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            vcpus: default_vcpus(),
            memory_mb: default_memory_mb(),
            timeout_ms: default_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepSpec {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub stage: Stage,
    pub command: Vec<String>,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "default_inputs")]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub cache_policy: CachePolicy,
    #[serde(default)]
    pub ast_early_cutoff: AstEarlyCutoffConfig,
    #[serde(default)]
    pub flakiness: FlakinessConfig,
    #[serde(default)]
    pub resources: ResourceLimits,
    #[serde(default)]
    pub distiller: DistillerKind,
}

fn default_workdir() -> String {
    ".".to_string()
}

fn default_inputs() -> Vec<String> {
    vec!["**/*".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalSpec {
    pub id: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "default_model_profile")]
    pub model_profile: String,
    pub rubric: String,
    #[serde(default)]
    pub blocking: bool,
}

fn default_model_profile() -> String {
    "default-judge".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub name: String,
    pub steps: Vec<StepSpec>,
    #[serde(default)]
    pub evals: Vec<EvalSpec>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}

impl DagSpec {
    /// Validates the DAG and returns parallel execution waves in topological order.
    pub fn validate_and_plan(&self) -> Result<Vec<Vec<String>>, DagError> {
        if self.schema_version != "1.0" {
            return Err(DagError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        if self.steps.is_empty() {
            return Err(DagError::EmptySteps);
        }

        let mut seen = HashSet::new();
        for step in &self.steps {
            if !seen.insert(step.id.clone()) {
                return Err(DagError::DuplicateStepId(step.id.clone()));
            }
            if step.command.is_empty() {
                return Err(DagError::EmptyCommand {
                    step: step.id.clone(),
                });
            }
        }

        let mut in_degree: HashMap<String, usize> = HashMap::new();
        let mut dependents: HashMap<String, Vec<String>> = HashMap::new();
        for step in &self.steps {
            in_degree.entry(step.id.clone()).or_insert(0);
            for dep in &step.depends_on {
                if !seen.contains(dep) {
                    return Err(DagError::UnknownDependency {
                        step: step.id.clone(),
                        dep: dep.clone(),
                    });
                }
                *in_degree.entry(step.id.clone()).or_insert(0) += 1;
                dependents
                    .entry(dep.clone())
                    .or_default()
                    .push(step.id.clone());
            }
        }

        let mut ready: VecDeque<String> = self
            .steps
            .iter()
            .filter(|s| in_degree[&s.id] == 0)
            .map(|s| s.id.clone())
            .collect();

        let mut waves = Vec::new();
        let mut visited = 0usize;

        while let Some(first) = ready.pop_front() {
            let mut wave = vec![first];
            wave.extend(ready.drain(..));
            wave.sort();
            visited += wave.len();
            let mut next_ready = Vec::new();
            for id in &wave {
                if let Some(children) = dependents.get(id) {
                    for child in children {
                        if let Some(deg) = in_degree.get_mut(child) {
                            *deg -= 1;
                            if *deg == 0 {
                                next_ready.push(child.clone());
                            }
                        }
                    }
                }
            }
            waves.push(wave);
            for n in next_ready {
                ready.push_back(n);
            }
        }

        if visited != self.steps.len() {
            let stuck: Vec<String> = in_degree
                .into_iter()
                .filter(|(_, deg)| *deg > 0)
                .map(|(k, _)| k)
                .collect();
            return Err(DagError::CycleDetected(stuck));
        }

        Ok(waves)
    }

    pub fn step_by_id(&self, id: &str) -> Option<&StepSpec> {
        self.steps.iter().find(|s| s.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_step(id: &str, deps: &[&str]) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: vec!["echo".into(), id.into()],
            workdir: ".".into(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            inputs: vec!["**/*".into()],
            outputs: vec![],
            env_allowlist: vec![],
            cache_policy: CachePolicy::ReadWrite,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
        }
    }

    #[test]
    fn plans_parallel_waves() {
        let dag = DagSpec {
            schema_version: "1.0".into(),
            name: "test".into(),
            steps: vec![
                mk_step("lint", &[]),
                mk_step("check", &[]),
                mk_step("test", &["check"]),
                mk_step("package", &["lint", "test"]),
            ],
            evals: vec![],
        };
        let waves = dag.validate_and_plan().unwrap();
        assert_eq!(
            waves,
            vec![vec!["check", "lint"], vec!["test"], vec!["package"]]
        );
    }

    #[test]
    fn rejects_cycle() {
        let dag = DagSpec {
            schema_version: "1.0".into(),
            name: "cycle".into(),
            steps: vec![
                mk_step("root", &[]),
                mk_step("a", &["root", "b"]),
                mk_step("b", &["a"]),
            ],
            evals: vec![],
        };
        let err = dag.validate_and_plan().unwrap_err();
        match err {
            DagError::CycleDetected(mut stuck) => {
                stuck.sort();
                assert_eq!(stuck, vec!["a", "b"]);
            }
            other => panic!("expected CycleDetected, got {other:?}"),
        }
    }

    #[test]
    fn deserializes_defaults_and_looks_up_step_by_id() {
        let json = r#"{
            "name": "minimal",
            "steps": [
                { "id": "lint", "command": ["cargo", "fmt", "--check"], "flakiness": {} }
            ],
            "evals": [
                { "id": "quality", "rubric": "Check clarity" }
            ]
        }"#;
        let dag: DagSpec = serde_json::from_str(json).unwrap();
        assert_eq!(dag.schema_version, "1.0");
        assert!(dag.validate_and_plan().is_ok());

        let step = dag.step_by_id("lint").unwrap();
        assert_eq!(step.id, "lint");
        assert_eq!(step.workdir, ".");
        assert_eq!(step.inputs, vec!["**/*"]);
        assert_eq!(step.flakiness.max_retries, 2);
        assert_eq!(step.resources.vcpus, 1);
        assert_eq!(step.resources.memory_mb, 512);
        assert_eq!(step.resources.timeout_ms, 60_000);
        assert!(dag.step_by_id("missing").is_none());

        assert_eq!(dag.evals[0].model_profile, "default-judge");
    }
}
