use crate::engine::{PatchSubmission, SumexEngine, pb, policy_to_pb, state_str_to_pb, step_to_pb};
use std::pin::Pin;
use std::sync::Arc;
use sumex_core::cas::unix_now_ms;
use sumex_core::{FileDelta, FileDeltaOp};
use tokio_stream::{Stream, StreamExt, wrappers::BroadcastStream};
use tonic::{Request, Response, Status};

pub struct ControlPlaneService {
    engine: Arc<SumexEngine>,
}

impl ControlPlaneService {
    pub fn new(engine: Arc<SumexEngine>) -> Self {
        Self { engine }
    }

    fn check_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let auth = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        if self.engine.verify_bearer(auth) {
            Ok(())
        } else {
            Err(Status::unauthenticated("invalid or missing bearer token"))
        }
    }
}

#[tonic::async_trait]
impl pb::control_plane_server::ControlPlane for ControlPlaneService {
    async fn submit_patch(
        &self,
        request: Request<pb::SubmitPatchRequest>,
    ) -> Result<Response<pb::SubmitPatchResponse>, Status> {
        self.check_auth(&request)?;
        let req = request.into_inner();

        let actor = match req.actor {
            Some(a) => sumex_policy::AuditActor {
                kind: if a.kind == pb::actor::Kind::Agent as i32 {
                    "AGENT".into()
                } else {
                    "HUMAN".into()
                },
                identity: a.identity,
                model_name: (!a.model_name.is_empty()).then_some(a.model_name),
                model_version: (!a.model_version.is_empty()).then_some(a.model_version),
                session_id: (!a.session_id.is_empty()).then_some(a.session_id),
                origin_ref: (!a.origin_ref.is_empty()).then_some(a.origin_ref),
            },
            None => sumex_policy::AuditActor {
                kind: "HUMAN".into(),
                identity: "anonymous".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
        };

        let extra_files = req
            .extra_files
            .into_iter()
            .map(|f| FileDelta {
                path: f.path,
                op: if f.op == pb::file_delta::Op::Delete as i32 {
                    FileDeltaOp::Delete
                } else {
                    FileDeltaOp::Upsert
                },
                content: f.content,
                mode: (f.mode != 0).then_some(f.mode),
            })
            .collect();

        let stages = crate::engine::parse_stage_filter(Some(&req.stage))
            .map_err(Status::invalid_argument)?;

        let sub = PatchSubmission {
            repo_id: req.repo_id,
            base_commit: req.base_commit,
            unified_diff: req.unified_diff,
            extra_files,
            actor,
            target_steps: req.target_steps,
            stages,
            speculative_queue: req.speculative_queue,
            preapplied_diff: false,
        };

        let result = self
            .engine
            .execute_patch(sub)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let distilled_diagnostics_json = result
            .diagnostics
            .iter()
            .filter_map(|d| serde_json::to_string(d).ok())
            .collect();

        Ok(Response::new(pb::SubmitPatchResponse {
            run_id: result.run_id,
            virtual_tree_hash: result.virtual_tree_hash,
            state: state_str_to_pb(&result.state),
            policy: Some(policy_to_pb(&result.policy)),
            accepted_at_unix_ms: unix_now_ms(),
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            steps: result.steps.iter().map(step_to_pb).collect(),
            distilled_diagnostics_json,
        }))
    }

    type StreamRunEventsStream =
        Pin<Box<dyn Stream<Item = Result<pb::RunEvent, Status>> + Send + 'static>>;

    async fn stream_run_events(
        &self,
        request: Request<pb::StreamRunEventsRequest>,
    ) -> Result<Response<Self::StreamRunEventsStream>, Status> {
        self.check_auth(&request)?;
        let req = request.into_inner();
        let run_id = req.run_id;
        if let Some(rx) = self.engine.subscribe_events(&run_id).await {
            let engine = self.engine.clone();
            let bstream = BroadcastStream::new(rx);
            let stream = futures::stream::unfold(
                (bstream, engine, run_id, false),
                |(mut bstream, engine, run_id, done)| async move {
                    if done {
                        return None;
                    }
                    loop {
                        match StreamExt::next(&mut bstream).await {
                            Some(Ok(ev)) => {
                                let terminal = matches!(
                                    ev.payload,
                                    Some(pb::run_event::Payload::RunCompleted(_))
                                );
                                return Some((Ok(ev), (bstream, engine, run_id, terminal)));
                            }
                            Some(Err(_)) => {
                                if let Ok(Some(run)) = engine.get_run(&run_id).await {
                                    let ev = crate::engine::run_result_to_completed_event(&run);
                                    return Some((Ok(ev), (bstream, engine, run_id, true)));
                                }
                            }
                            None => {
                                if let Ok(Some(run)) = engine.get_run(&run_id).await {
                                    let ev = crate::engine::run_result_to_completed_event(&run);
                                    return Some((Ok(ev), (bstream, engine, run_id, true)));
                                }
                                return None;
                            }
                        }
                    }
                },
            );
            return Ok(Response::new(Box::pin(stream)));
        }

        let run = self
            .engine
            .get_run(&run_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found(format!("run '{run_id}' not found")))?;
        let ev = crate::engine::run_result_to_completed_event(&run);
        let stream = futures::stream::once(async move { Ok(ev) });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn get_run_status(
        &self,
        request: Request<pb::GetRunStatusRequest>,
    ) -> Result<Response<pb::GetRunStatusResponse>, Status> {
        self.check_auth(&request)?;
        let req = request.into_inner();
        let run = self
            .engine
            .get_run(&req.run_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found(format!("run '{}' not found", req.run_id)))?;

        let distilled_diagnostics_json = run
            .diagnostics
            .iter()
            .filter_map(|d| serde_json::to_string(d).ok())
            .collect();

        Ok(Response::new(pb::GetRunStatusResponse {
            run_id: run.run_id,
            state: state_str_to_pb(&run.state),
            patch_to_feedback_ms: run.patch_to_feedback_ms,
            steps: run.steps.iter().map(step_to_pb).collect(),
            policy: Some(policy_to_pb(&run.policy)),
            distilled_diagnostics_json,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::control_plane_server::ControlPlane;
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[tokio::test]
    async fn grpc_service_handles_auth_submit_patch_status_and_stream() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine);

        let unauth_req = Request::new(pb::GetRunStatusRequest {
            run_id: "r1".into(),
        });
        assert_eq!(
            svc.get_run_status(unauth_req).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
        let unauth_submit = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: None,
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        assert_eq!(
            svc.submit_patch(unauth_submit).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
        let unauth_stream = Request::new(pb::StreamRunEventsRequest {
            run_id: "r1".into(),
            include_raw_logs: false,
        });
        assert_eq!(
            svc.stream_run_events(unauth_stream)
                .await
                .err()
                .expect("expected unauthenticated error")
                .code(),
            tonic::Code::Unauthenticated
        );

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-test",
  steps: [step("ok", { command: ["sh", "-c", "echo grpc-ok"] })]
});"#;
        let mut req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: Some(pb::Actor {
                kind: pb::actor::Kind::Agent as i32,
                identity: "bot".into(),
                model_name: "m1".into(),
                model_version: "v1".into(),
                session_id: "s1".into(),
                origin_ref: "pr#1".into(),
            }),
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let resp = svc.submit_patch(req).await.unwrap().into_inner();
        assert_eq!(resp.state, pb::RunState::Passed as i32);

        let mut st_req = Request::new(pb::GetRunStatusRequest {
            run_id: resp.run_id.clone(),
        });
        st_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let st_resp = svc.get_run_status(st_req).await.unwrap().into_inner();
        assert_eq!(st_resp.state, pb::RunState::Passed as i32);

        let mut stream_req = Request::new(pb::StreamRunEventsRequest {
            run_id: resp.run_id,
            include_raw_logs: false,
        });
        stream_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        assert!(svc.stream_run_events(stream_req).await.is_ok());

        let mut bad_stage_req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: None,
            target_steps: vec![],
            stage: "nonexistent_stage".into(),
            speculative_queue: false,
            wait_for_completion: true,
        });
        bad_stage_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        assert_eq!(
            svc.submit_patch(bad_stage_req).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn issue_116_red_stream_run_events_terminates_after_run_completed() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let svc = ControlPlaneService::new(engine.clone());

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "grpc-stream",
  steps: [step("ok", { command: ["sleep", "0.05"] })]
});"#;
        let mut req = Request::new(pb::SubmitPatchRequest {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![pb::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: pb::file_delta::Op::Upsert as i32,
                content: pipeline.as_bytes().to_vec(),
                mode: 0o100644,
            }],
            actor: None,
            target_steps: vec![],
            stage: "pre_pr".into(),
            speculative_queue: false,
            wait_for_completion: false,
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let resp = svc.submit_patch(req).await.unwrap().into_inner();

        let mut s_req = Request::new(pb::StreamRunEventsRequest {
            run_id: resp.run_id,
            include_raw_logs: false,
        });
        s_req
            .metadata_mut()
            .insert("authorization", "Bearer tok".parse().unwrap());
        let mut stream = svc.stream_run_events(s_req).await.unwrap().into_inner();
        let collected = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut items = Vec::new();
            while let Some(item) = futures::StreamExt::next(&mut stream).await {
                items.push(item.unwrap());
            }
            items
        })
        .await
        .expect("stream_run_events must terminate after RunCompleted");
        assert!(
            collected
                .iter()
                .any(|ev| matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))))
        );
    }
}
