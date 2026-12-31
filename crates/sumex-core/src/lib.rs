// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

#[cfg(feature = "engine")]
pub mod ast;
pub mod ast_language;
pub mod boundary;
#[cfg(feature = "engine")]
pub mod cas;
pub mod dag;
#[cfg(feature = "engine")]
pub mod merge_queue;
#[cfg(feature = "engine")]
pub mod patch;
pub mod schedule;

#[cfg(feature = "engine")]
pub use ast::registry::{
    AstRegistryError, CompiledLanguagePack, EnclosingSymbol, LanguagePackRegistry,
    LanguagePackSource, MAX_SCM_FILE_BYTES, ScopedTestIntegrityCounts, TestIntegrityCounts,
    are_distinct_const_literals, count_test_integrity, count_test_integrity_scoped_strict,
    count_test_integrity_strict, count_test_integrity_strict_with_pack,
    count_test_integrity_with_pack, extract_test_fn_names, find_enclosing_symbol,
    find_enclosing_symbol_with_pack, is_trivial_bool_expr, is_trivial_false_expr,
    load_pack_sources_from_dir,
};
#[cfg(feature = "engine")]
pub use ast::wasm_cache::{
    CasGrammarCache, MAX_WASM_GRAMMAR_BYTES, WasmGrammarManifest, validate_language_id,
    validate_wasm_grammar_bytes,
};
#[cfg(feature = "engine")]
pub use ast::{
    FileSemanticDiff, MAX_AST_SOURCE_BYTES, ModifiedSignature, SemanticDiffSummary,
    diff_file_public_api, extract_public_signatures, extract_public_signatures_checked,
    public_api_hash, summarize_semantic_diffs,
};
pub use ast_language::AstLanguage;
pub use boundary::{BoundaryError, SafeGitRev, Sha256Digest, ValidatedGlob, WorkspaceRelPath};
#[cfg(feature = "engine")]
pub use cas::{
    ActionCacheEntry, AgentFinOpsSummary, CasBackend, CasError, CasStore, CasWriteDelta,
    CompilerCacheFinOpsSummary, CompilerCacheMeta, DEFAULT_GC_MIN_BLOB_AGE_SECS,
    DEFAULT_MAX_BLOB_BYTES, FinOpsSummary, GcOptions, GcStats, GitHubPrRepoSummary,
    GitHubPrRunStateSummary, MAX_COMPILER_CACHE_KEY_BYTES, MetadataStore, RepoFinOpsSummary,
    RunSummaryRow, StoredMutantOutcome, StoredRun, StoredStepQueueEntry, TriggerRunStateSummary,
    is_cacheable_mutant_outcome, is_valid_compiler_cache_key, is_valid_mutant_key,
};
pub use dag::{
    AstEarlyCutoffConfig, CachePolicy, DagError, DagSpec, DistillerKind, EvalSpec, FlakinessConfig,
    IsolationTier, MAX_CONCURRENCY_GROUP_LEN, MAX_CONCURRENCY_LIMIT,
    MAX_SERVICE_STARTUP_TIMEOUT_MS, MAX_SERVICES_PER_STEP, MIN_CONCURRENCY_LIMIT,
    MIN_SERVICE_STARTUP_TIMEOUT_MS, ResolvedScheduleGroup, ResourceLimits, ScheduleSpec,
    ServiceBranchHook, ServiceKind, ServiceSpec, Stage, StepConcurrencySpec, StepPriority,
    StepSpec, normalize_service_env_prefix, validate_concurrency_group_name,
};
#[cfg(feature = "engine")]
pub use merge_queue::{
    DEFAULT_MAX_MERGE_QUEUE_DEPTH, MergeOutcomeReport, MergeQueueEnqueueError, PatchStackPlan,
    QueueItemStatus, QueuedPatch, SpeculativeBatch, SpeculativeMergeQueue,
};
#[cfg(feature = "engine")]
pub use patch::{
    ActionKeyInputs, BASE_TREE_TEMPDIR_PREFIX, BaseTreeCacheStats, CachedWorkspaceProvider,
    DEFAULT_MAX_OUTPUT_FILE_BYTES, DEFAULT_MAX_TOTAL_OUTPUT_BYTES, FileDelta, FileDeltaOp,
    MaterializedBaseTree, PatchError, StackPatch, VirtualWorkspace, WorkspaceFileIndex,
    WorkspaceProvider, collect_declared_output_files_with_limits, default_action_platform,
    global_workspace_provider, sweep_stale_tempdirs,
};
pub use schedule::{
    CronSchedule, MAX_SCHEDULE_GROUPS, MAX_SCHEDULE_INTERVAL_SECS, MIN_SCHEDULE_INTERVAL_SECS,
};
