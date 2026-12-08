use crate::engine::{
    PatchSubmission, SumexEngine, pb, policy_to_pb, state_str_to_pb, step_to_pb,
};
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
            })
            .collect();

        let sub = PatchSubmission {
            repo_id: req.repo_id,
            base_commit: req.base_commit,
            unified_diff: req.unified_diff,
            extra_files,
            actor,
            target_steps: req.target_steps,
            speculative_queue: req.speculative_queue,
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
        let rx = self
            .engine
            .subscribe_events(&req.run_id)
            .await
            .ok_or_else(|| Status::not_found(format!("run '{}' not found", req.run_id)))?;

        let stream = BroadcastStream::new(rx).filter_map(|item| match item {
            Ok(ev) => Some(Ok(ev)),
            Err(_) => None,
        });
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
