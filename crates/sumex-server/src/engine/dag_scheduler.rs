// SPDX-License-Identifier: Apache-2.0

use super::runner::sort_wave_lpt;
use std::collections::{HashMap, HashSet};
use sumex_core::DagSpec;

/// Dependency-driven ready-queue scheduler replacing global per-wave DAG barriers.
///
/// Tracks only the selected steps (honoring `target_steps` when provided), unlocks
/// dependents as soon as all of their selected predecessors pass, and orders each
/// ready batch in Longest-Processing-Time-First (LPT) order.
pub(super) struct DagReadyQueue {
    selected: HashSet<String>,
    remaining_deps: HashMap<String, usize>,
    dependents: HashMap<String, Vec<String>>,
    ready: Vec<String>,
}

impl DagReadyQueue {
    pub(super) fn from_planned_waves(
        waves: &[Vec<String>],
        target_steps: &[String],
        dag: &DagSpec,
        history_ms: &HashMap<String, u64>,
    ) -> Self {
        let mut selected = HashSet::new();
        for wave in waves {
            for step_id in wave {
                if target_steps.is_empty() || target_steps.contains(step_id) {
                    selected.insert(step_id.clone());
                }
            }
        }

        let mut remaining_deps: HashMap<String, usize> = HashMap::with_capacity(selected.len());
        let mut dependents: HashMap<String, Vec<String>> = HashMap::new();
        for step_id in &selected {
            let mut unique_deps = HashSet::new();
            if let Some(spec) = dag.step_by_id(step_id) {
                for dep in &spec.depends_on {
                    if selected.contains(dep) {
                        unique_deps.insert(dep.as_str());
                    }
                }
            }
            for dep in &unique_deps {
                dependents
                    .entry((*dep).to_string())
                    .or_default()
                    .push(step_id.clone());
            }
            remaining_deps.insert(step_id.clone(), unique_deps.len());
        }
        for children in dependents.values_mut() {
            children.sort();
        }

        let mut ready: Vec<String> = remaining_deps
            .iter()
            .filter(|&(_, &count)| count == 0)
            .map(|(step_id, _)| step_id.clone())
            .collect();
        sort_wave_lpt(&mut ready, dag, history_ms);

        Self {
            selected,
            remaining_deps,
            dependents,
            ready,
        }
    }

    pub(super) fn take_ready_batch(&mut self) -> Vec<String> {
        std::mem::take(&mut self.ready)
    }

    pub(super) fn clear_ready(&mut self) {
        self.ready.clear();
    }

    pub(super) fn on_step_passed(
        &mut self,
        step_id: &str,
        dag: &DagSpec,
        history_ms: &HashMap<String, u64>,
    ) -> usize {
        let Some(children) = self.dependents.get(step_id) else {
            return 0;
        };
        let mut unlocked = 0usize;
        for child in children {
            if let Some(rem) = self.remaining_deps.get_mut(child) {
                *rem = rem.saturating_sub(1);
                if *rem == 0 {
                    self.ready.push(child.clone());
                    unlocked += 1;
                }
            }
        }
        sort_wave_lpt(&mut self.ready, dag, history_ms);
        unlocked
    }

    pub(super) fn any_selected_requests_env(&self, dag: &DagSpec, env_var: &str) -> bool {
        self.selected.iter().any(|id| {
            dag.step_by_id(id)
                .is_some_and(|s| s.env_allowlist.iter().any(|k| k == env_var))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
        ResourceLimits, Stage, StepSpec,
    };

    fn mk_step(id: &str, deps: &[&str], timeout_ms: u64, env_allowlist: &[&str]) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: vec!["true".into()],
            commands: vec![],
            workdir: ".".into(),
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            depends_on: deps.iter().map(|s| (*s).to_string()).collect(),
            env: std::collections::BTreeMap::new(),
            env_allowlist: env_allowlist.iter().map(|s| (*s).to_string()).collect(),
            distiller: DistillerKind::Generic,
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mb: 512,
                timeout_ms,
            },
            isolation: IsolationTier::Warm,
            concurrency_group: None,
            schedule: None,
            services: vec![],
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
        }
    }

    fn mk_dag(steps: Vec<StepSpec>) -> DagSpec {
        DagSpec {
            schema_version: "1.0".into(),
            name: "sched-test".into(),
            schedule: None,
            concurrency_limits: std::collections::BTreeMap::new(),
            steps,
            evals: vec![],
        }
    }

    #[test]
    fn diamond_dependencies_unlock_in_lpt_order_and_track_counts() {
        let dag = mk_dag(vec![
            mk_step("a", &[], 1_000, &[]),
            mk_step("b", &[], 5_000, &["SUMEX_MUTANT_CACHE_SEED"]),
            mk_step("c", &["a", "b"], 2_000, &[]),
            mk_step("d", &["a"], 3_000, &[]),
            mk_step("e", &["a"], 8_000, &[]),
        ]);
        let waves = dag.validate_and_plan().unwrap();
        let mut history = HashMap::new();
        history.insert("d".into(), 9_000);
        history.insert("e".into(), 1_000);

        let mut sched = DagReadyQueue::from_planned_waves(&waves, &[], &dag, &history);
        assert!(sched.any_selected_requests_env(&dag, "SUMEX_MUTANT_CACHE_SEED"));
        assert!(!sched.any_selected_requests_env(&dag, "OTHER_VAR"));

        // Initial batch ordered LPT: b (5000) before a (1000).
        let first = sched.take_ready_batch();
        assert_eq!(first, vec!["b", "a"]);
        assert!(sched.take_ready_batch().is_empty());

        // Passing a decrements c (2->1) and unlocks d & e (1->0), ordered LPT by history: d (9000) before e (1000).
        assert_eq!(sched.on_step_passed("a", &dag, &history), 2);
        assert_eq!(sched.ready, vec!["d", "e"]);

        // Passing b decrements c (1->0) and re-sorts ready batch: d (9000), c (2000), e (1000).
        assert_eq!(sched.on_step_passed("b", &dag, &history), 1);
        assert_eq!(sched.take_ready_batch(), vec!["d", "c", "e"]);

        // Leaf step has no dependents.
        assert_eq!(sched.on_step_passed("c", &dag, &history), 0);
        assert!(sched.take_ready_batch().is_empty());
    }

    #[test]
    fn target_steps_ignore_unselected_upstream_and_clear_ready_empties_queue() {
        let dag = mk_dag(vec![
            mk_step("upstream", &[], 1_000, &["SUMEX_MUTANT_CACHE_SEED"]),
            mk_step("target", &["upstream", "upstream"], 2_000, &[]),
        ]);
        let waves = dag.validate_and_plan().unwrap();
        let history = HashMap::new();
        let mut sched =
            DagReadyQueue::from_planned_waves(&waves, &["target".to_string()], &dag, &history);

        assert!(!sched.any_selected_requests_env(&dag, "SUMEX_MUTANT_CACHE_SEED"));
        sched.clear_ready();
        assert!(sched.take_ready_batch().is_empty());

        let mut sched2 =
            DagReadyQueue::from_planned_waves(&waves, &["target".to_string()], &dag, &history);
        assert_eq!(sched2.take_ready_batch(), vec!["target"]);
    }

    #[test]
    fn duplicate_dependency_edge_does_not_double_count_remaining_deps() {
        let dag = mk_dag(vec![
            mk_step("root", &[], 1_000, &[]),
            mk_step("child", &["root", "root"], 1_000, &[]),
        ]);
        let waves = dag.validate_and_plan().unwrap();
        let history = HashMap::new();
        let mut sched = DagReadyQueue::from_planned_waves(&waves, &[], &dag, &history);

        assert_eq!(sched.take_ready_batch(), vec!["root"]);
        assert_eq!(sched.on_step_passed("root", &dag, &history), 1);
        assert_eq!(sched.take_ready_batch(), vec!["child"]);
    }
}
