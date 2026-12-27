//! `agy-bridge-plugin` — Lean native CLIProxyAPI ABI v1/v2 Schema v16 plugin for `agy-bridge`.

pub mod abi;
pub mod abi_v2;
pub mod abi_v2_contract;
pub mod advisor;
pub mod catalog;
pub mod config;
pub mod management;
pub mod parity;
pub mod quota;
pub mod restore;

use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::abi::{
    ABI_VERSION, CliproxyBuffer, CliproxyHostApi, CliproxyPluginApi, METHOD_MANAGEMENT_HANDLE,
    METHOD_MANAGEMENT_REGISTER, METHOD_PLUGIN_QUIESCE, METHOD_PLUGIN_RECONFIGURE,
    METHOD_PLUGIN_REGISTER, METHOD_PLUGIN_SHUTDOWN, METHOD_REQUEST_COMPLETE,
    METHOD_REQUEST_INTERCEPT_AFTER, METHOD_REQUEST_INTERCEPT_BEFORE, METHOD_REQUEST_NORMALIZE,
    METHOD_RESPONSE_INTERCEPT_AFTER, METHOD_SCHEDULER_PICK, METHOD_SESSION_BINDING_OUTCOME,
    METHOD_SESSION_BINDING_RESTORE_EVENT, METHOD_SESSION_BINDING_RESTORE_LOOKUP,
    METHOD_SESSION_BINDING_RESTORE_RELEASE, METHOD_USAGE_HANDLE, ManagementRequest,
    PayloadResponse, RequestCompletion, RequestInterceptRequest, RequestInterceptResponse,
    RequestTransformRequest, ResponseInterceptRequest, ResponseInterceptResponse,
    RpcLifecycleRequest, RpcRegistration, SchedulerPickRequest, SchedulerPickResponse,
    SessionBindingOutcomeEvent, SessionBindingRestoreEvent, SessionBindingRestoreLookupRequest,
    SessionBindingRestoreLookupResponse, SessionBindingRestoreReleaseEvent, UsageRecord,
    c_str_to_str, decode_base64_opt, err_envelope_bytes, free_buffer, has_host_api, host_log,
    install_host_api, ok_envelope_bytes, unregister_host_api_v1, write_buffer,
};
use crate::advisor::{
    AdvisorState, AuthIsolationProfile, CachedAuthFileMeta, build_profile_map,
    extract_selected_auth_id_ref, fetch_live_isolation_profiles_incremental,
    has_any_antigravity_candidate, has_multiple_antigravity_candidates, is_antigravity_provider,
};
use crate::catalog::ThinkingCatalogCache;
use crate::config::{
    PLUGIN_NAME, PLUGIN_VERSION, PluginConfig, build_registration, negotiate_schema_version,
};
use crate::restore::SessionRestoreStore;

const EMPTY_OK_ENVELOPE: &[u8] = br#"{"ok":true,"result":{}}"#;
const COLD_START_REFRESH_WAIT: Duration = Duration::from_millis(2_000);
const UNKNOWN_AUTH_REFRESH_MIN_GAP: Duration = Duration::from_secs(2);

#[derive(Default)]
struct RefreshCoordinator {
    in_flight: bool,
    generation: u64,
    last_included_non_active: bool,
    last_unknown_refresh_at: Option<Instant>,
    file_meta: HashMap<String, CachedAuthFileMeta>,
}

struct RefreshGuard<'a> {
    lock: &'a Mutex<RefreshCoordinator>,
    condvar: &'a Condvar,
    generation: u64,
    included_non_active: bool,
    updated_meta: Option<HashMap<String, CachedAuthFileMeta>>,
}

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.generation == self.generation {
            if let Some(meta) = self.updated_meta.take() {
                guard.file_meta = meta;
                guard.last_included_non_active = self.included_non_active;
            }
            guard.in_flight = false;
            self.condvar.notify_all();
        }
    }
}

#[derive(Default)]
struct QuotaPersistWorkerState {
    started: bool,
    dirty: bool,
    flush_requested: bool,
    shutdown: bool,
    pending_gen: u64,
    completed_gen: u64,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct QuotaPersistShared {
    advisor: Arc<Mutex<AdvisorState>>,
    io_mu: Mutex<()>,
    state: Mutex<QuotaPersistWorkerState>,
    condvar: Condvar,
}

fn persist_quota_state_with(
    io_mu: &Mutex<()>,
    advisor: &Mutex<AdvisorState>,
    bypass_backoff: bool,
) {
    let warn_msg = {
        let _io_guard = io_mu.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let now_wall = std::time::SystemTime::now();
        let Some(snap) = advisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_quota_persist_snapshot(now, now_wall, bypass_backoff)
        else {
            return;
        };
        let result = crate::quota::save_quota_state_file(&snap.path, &snap.payload, now_wall);
        let err_msg = result.as_ref().err().cloned();
        let finish_now = Instant::now();
        let should_warn = advisor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish_quota_persist(snap.path_gen, snap.seq, finish_now, result);
        should_warn.then_some(err_msg).flatten()
    };
    // `io_mu` and `advisor` are both dropped before invoking `host_log`.
    if let Some(msg) = warn_msg {
        host_log(
            "warn",
            &format!("{PLUGIN_NAME}: failed to save quota state file: {msg}"),
            None,
        );
    }
}

fn quota_persist_worker_loop(shared: Arc<QuotaPersistShared>) {
    struct WorkerExitGuard {
        shared: Arc<QuotaPersistShared>,
    }
    impl Drop for WorkerExitGuard {
        fn drop(&mut self) {
            let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if !state.shutdown {
                state.started = false;
                state.thread = None;
            }
            self.shared.condvar.notify_all();
        }
    }

    let _exit_guard = WorkerExitGuard {
        shared: Arc::clone(&shared),
    };
    loop {
        let (target_gen, bypass_backoff, exiting) = {
            let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            while !state.dirty && !state.flush_requested && !state.shutdown {
                state = shared
                    .condvar
                    .wait(state)
                    .unwrap_or_else(|e| e.into_inner());
            }
            let target_gen = state.pending_gen;
            let bypass_backoff = state.flush_requested || state.shutdown;
            let exiting = state.shutdown;
            state.dirty = false;
            state.flush_requested = false;
            (target_gen, bypass_backoff, exiting)
        };
        persist_quota_state_with(&shared.io_mu, &shared.advisor, bypass_backoff);
        {
            let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            state.completed_gen = target_gen;
            shared.condvar.notify_all();
            if exiting && !state.dirty && !state.flush_requested {
                break;
            }
        }
    }
}

/// Lock-partitioned plugin runtime designed for 200–500+ account, high-concurrency workloads:
/// - Zero SSE stream interception overhead (CPA natively strips `cpaUsageMetadata` & keeps `modelVersion`).
/// - `config` uses `RwLock<Arc<PluginConfig>>` for lock-free parallel reads.
/// - `isolation_refresh` coordinates single-flight incremental `(path, size, modtime)` refreshes
///   with bounded cold-start `Condvar` wait and O(1) map swap outside the advisor lock.
/// - `advisor` is locked only for sub-microsecond in-memory updates and NEVER across host RPC I/O.
pub struct PluginRuntime {
    config: RwLock<Arc<PluginConfig>>,
    negotiated_schema: AtomicU32,
    isolation_refresh: (Mutex<RefreshCoordinator>, Condvar),
    quota_persist: Arc<QuotaPersistShared>,
    restore: Mutex<SessionRestoreStore>,
    thinking_catalog: ThinkingCatalogCache,
}

impl Default for PluginRuntime {
    fn default() -> Self {
        Self {
            config: RwLock::new(Arc::new(PluginConfig::default())),
            negotiated_schema: AtomicU32::new(0),
            isolation_refresh: (Mutex::new(RefreshCoordinator::default()), Condvar::new()),
            quota_persist: Arc::new(QuotaPersistShared {
                advisor: Arc::new(Mutex::new(AdvisorState::default())),
                io_mu: Mutex::new(()),
                state: Mutex::new(QuotaPersistWorkerState::default()),
                condvar: Condvar::new(),
            }),
            restore: Mutex::new(SessionRestoreStore::default()),
            thinking_catalog: ThinkingCatalogCache::default(),
        }
    }
}

impl Drop for PluginRuntime {
    fn drop(&mut self) {
        self.shutdown_quota_persist_worker();
    }
}

impl PluginRuntime {
    pub fn config_snapshot(&self) -> Arc<PluginConfig> {
        match self.config.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    pub fn set_config(&self, cfg: PluginConfig) {
        match self.config.write() {
            Ok(mut guard) => *guard = Arc::new(cfg),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(cfg),
        }
    }

    pub fn negotiated_schema(&self) -> u32 {
        self.negotiated_schema.load(Ordering::Acquire)
    }

    pub fn with_advisor<R>(&self, f: impl FnOnce(&mut AdvisorState) -> R) -> R {
        match self.quota_persist.advisor.lock() {
            Ok(mut guard) => f(&mut guard),
            Err(poisoned) => f(&mut poisoned.into_inner()),
        }
    }

    pub fn with_restore<R>(&self, f: impl FnOnce(&mut SessionRestoreStore) -> R) -> R {
        match self.restore.lock() {
            Ok(mut guard) => f(&mut guard),
            Err(poisoned) => f(&mut poisoned.into_inner()),
        }
    }

    pub(crate) fn handle_register(
        &self,
        method: &str,
        config_yaml: &[u8],
        host_schema_version: u32,
    ) -> Result<RpcRegistration, String> {
        let parsed = PluginConfig::from_yaml_bytes(config_yaml)?;
        let effective_schema = negotiate_schema_version(host_schema_version);
        let log_fields = json!({
            "abi_version": crate::abi::active_abi_version(),
            "effective_schema": effective_schema,
            "inject_thinking_metadata": parsed.inject_thinking_metadata,
            "normalize_gemini_web_search": parsed.normalize_gemini_web_search,
            "prefer_isolated_proxy_auths": parsed.prefer_isolated_proxy_auths,
            "block_unproxied_antigravity_auths": parsed.block_unproxied_antigravity_auths,
            "sticky_session_scheduler": parsed.sticky_session_scheduler,
            "sticky_session_ttl_sec": parsed.sticky_session_ttl_sec,
            "sticky_session_subagents": parsed.sticky_session_subagents,
            "sticky_max_failover_hops": parsed.sticky_max_failover_hops,
            "share_quota_bucket_cooldown": parsed.share_quota_bucket_cooldown,
            "seed_quota_from_cds": parsed.seed_quota_from_cds,
            "cooldown_state_dir_configured": !parsed.cooldown_state_dir.is_empty(),
            "quota_state_path_configured": !parsed.quota_state_path.is_empty(),
            "session_restore_enabled": !parsed.sticky_session_scheduler && effective_schema >= 16,
        });
        let registration = build_registration(host_schema_version, &parsed);

        // Flush any queued async quota persistence before changing `quota_state_path_gen`.
        self.flush_quota_state_sync();
        // Publish config before updating advisor/restore state so concurrent picks immediately see
        // the new mode and never repopulate cleared sticky/correlation/restore maps across the toggle.
        self.set_config(parsed);
        let active_cfg = self.config_snapshot();
        let resolved_quota_path =
            crate::quota::resolve_quota_state_path(&active_cfg.quota_state_path, has_host_api());
        let quota_load_plan = self.with_advisor(|advisor| {
            advisor.sync_sticky_config(&active_cfg);
            advisor.sync_quota_config(&active_cfg);
            let plan = advisor.configure_quota_state_path(&active_cfg, resolved_quota_path, true);
            advisor.mark_cds_seed_needed();
            advisor.invalidate_isolation_cache();
            plan
        });
        self.with_restore(|restore| restore.configure(&active_cfg, effective_schema));
        {
            let mut guard = self
                .isolation_refresh
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.last_unknown_refresh_at = None;
        }
        self.negotiated_schema
            .store(effective_schema, Ordering::Release);
        self.thinking_catalog().invalidate();
        if let Some((path_gen, target_path)) = quota_load_plan {
            self.execute_quota_state_load(path_gen, target_path);
        }
        self.seed_quota_from_cds_if_needed(false);

        host_log(
            "info",
            &format!(
                "{PLUGIN_NAME} v{PLUGIN_VERSION} ready ({method}, abi=v{}, host_schema={host_schema_version}, effective_schema={effective_schema})",
                crate::abi::active_abi_version()
            ),
            Some(log_fields),
        );
        Ok(registration)
    }

    pub(crate) fn handle_request_normalize(
        &self,
        from_format: &str,
        to_format: &str,
        model: &str,
        raw_body: &[u8],
    ) -> Option<PayloadResponse> {
        let cfg = self.config_snapshot();
        let resp = parity::normalize_antigravity_request_raw(
            from_format,
            to_format,
            model,
            raw_body,
            &cfg,
        )?;
        self.with_advisor(|advisor| {
            advisor.total_web_search_normalized =
                advisor.total_web_search_normalized.saturating_add(1);
        });
        Some(resp)
    }

    pub(crate) fn handle_request_intercept_before(
        &self,
        req: &RequestInterceptRequest,
    ) -> RequestInterceptResponse {
        parity::intercept_request_before(req)
    }

    pub(crate) fn handle_request_intercept_after(
        &self,
        req: &RequestInterceptRequest,
    ) -> Option<RequestInterceptResponse> {
        let cfg = self.config_snapshot();
        if (cfg.block_unproxied_antigravity_auths || cfg.block_shared_proxy_antigravity_auths)
            && (req.to_format.is_empty() || is_antigravity_provider(&req.to_format))
        {
            let selected_id = extract_selected_auth_id_ref(req.metadata.as_ref());
            self.refresh_isolation_cache_for_auth_id(selected_id);
            if let Some((block_resp, warn_msg)) =
                self.with_advisor(|advisor| advisor.check_outbound_proxy_guard(req, &cfg))
            {
                if let Some(msg) = warn_msg {
                    host_log("warn", &msg, None);
                }
                return Some(block_resp);
            }
        }
        self.with_advisor(|advisor| advisor.record_request_after(req));
        None
    }

    pub(crate) fn handle_request_complete(&self, completion: &RequestCompletion) {
        self.with_advisor(|advisor| advisor.record_request_complete(completion));
    }

    pub(crate) fn handle_response_intercept_after(
        &self,
        kind: &str,
        source_format: &str,
        body: &[u8],
    ) -> Option<ResponseInterceptResponse> {
        let k = kind.trim();
        if !k.is_empty() && !k.eq_ignore_ascii_case("model_list") {
            return None;
        }
        let src_fmt = source_format.trim();
        if !src_fmt.is_empty() && !src_fmt.eq_ignore_ascii_case("gemini") {
            return None;
        }
        if k.is_empty() && !looks_like_model_list(body) {
            return None;
        }
        let cfg = self.config_snapshot();
        let (catalog, providers_by_model, host_catalog) = if cfg.inject_thinking_metadata {
            let (cat, prov, host_cat) = self.thinking_catalog().resolve_for_model_list(&cfg, false);
            (cat, Some(prov), Some(host_cat))
        } else {
            (self.thinking_catalog().snapshot(), None, None)
        };
        catalog::rewrite_model_list_bytes_full(
            body,
            &cfg,
            &catalog,
            providers_by_model.as_deref(),
            host_catalog.as_deref(),
        )
    }

    pub(crate) fn handle_scheduler_pick(&self, req: &SchedulerPickRequest) -> SchedulerPickResponse {
        let cfg = self.config_snapshot();
        if cfg.share_quota_bucket_cooldown && cfg.seed_quota_from_cds {
            self.seed_quota_from_cds_if_needed(false);
        }
        if cfg.sticky_session_scheduler {
            let needs_isolation = cfg.prefer_isolated_proxy_auths
                || cfg.block_unproxied_antigravity_auths
                || cfg.block_shared_proxy_antigravity_auths;
            if needs_isolation && has_any_antigravity_candidate(req) {
                self.refresh_isolation_cache_for_candidates(req.candidates.as_deref());
            }
            let (resp, maybe_warn) =
                self.with_advisor(|advisor| advisor.pick_sticky_session(req, &cfg));
            if let Some(warn_msg) = maybe_warn {
                host_log("warn", &warn_msg, None);
            }
            return resp;
        }
        if cfg.prefer_isolated_proxy_auths && has_multiple_antigravity_candidates(req) {
            self.refresh_isolation_cache_for_candidates(req.candidates.as_deref());
        }
        let (resp, maybe_warn) =
            self.with_advisor(|advisor| advisor.pick_session_binding(req, &cfg));
        if let Some(warn_msg) = maybe_warn {
            host_log("warn", &warn_msg, None);
        }
        resp
    }

    pub(crate) fn handle_session_binding_outcome(&self, event: &SessionBindingOutcomeEvent) {
        self.with_advisor(|advisor| advisor.observe_binding_outcome(event));
    }

    pub(crate) fn handle_session_restore_lookup(
        &self,
        req: &SessionBindingRestoreLookupRequest,
    ) -> SessionBindingRestoreLookupResponse {
        self.with_restore(|restore| restore.lookup(req))
    }

    pub(crate) fn handle_session_restore_event(&self, ev: &SessionBindingRestoreEvent) {
        self.with_restore(|restore| restore.observe_event(ev));
    }

    pub(crate) fn handle_session_restore_release(&self, ev: &SessionBindingRestoreReleaseEvent) {
        self.with_restore(|restore| restore.release(ev));
    }

    pub(crate) fn handle_usage(&self, record: &UsageRecord) {
        let cfg = self.config_snapshot();
        let quota_changed = self.with_advisor(|advisor| advisor.record_usage(record, &cfg));
        if quota_changed {
            self.schedule_quota_state_persist();
        }
    }

    pub(crate) fn schedule_quota_state_persist(&self) {
        let spawn_failed = {
            let mut state = self
                .quota_persist
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.shutdown {
                return;
            }
            state.dirty = true;
            state.pending_gen = state.pending_gen.saturating_add(1);
            if !state.started {
                let shared = Arc::clone(&self.quota_persist);
                match std::thread::Builder::new()
                    .name("agy-quota-persist".to_string())
                    .spawn(move || quota_persist_worker_loop(shared))
                {
                    Ok(handle) => {
                        state.started = true;
                        state.thread = Some(handle);
                        self.quota_persist.condvar.notify_one();
                        false
                    }
                    Err(_) => true,
                }
            } else {
                self.quota_persist.condvar.notify_one();
                false
            }
        };
        if spawn_failed {
            persist_quota_state_with(&self.quota_persist.io_mu, &self.quota_persist.advisor, false);
        }
    }

    pub(crate) fn flush_quota_state_sync(&self) {
        let mut state = self
            .quota_persist
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !state.started {
            drop(state);
            persist_quota_state_with(&self.quota_persist.io_mu, &self.quota_persist.advisor, true);
            return;
        }
        state.flush_requested = true;
        state.pending_gen = state.pending_gen.saturating_add(1);
        let target_gen = state.pending_gen;
        self.quota_persist.condvar.notify_all();
        while state.started && state.completed_gen < target_gen {
            state = self
                .quota_persist
                .condvar
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
        let worker_exited = !state.started;
        drop(state);
        if worker_exited {
            persist_quota_state_with(&self.quota_persist.io_mu, &self.quota_persist.advisor, true);
        }
    }

    fn shutdown_quota_persist_worker(&self) {
        let handle = {
            let mut state = self
                .quota_persist
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !state.started && state.thread.is_none() {
                drop(state);
                persist_quota_state_with(
                    &self.quota_persist.io_mu,
                    &self.quota_persist.advisor,
                    true,
                );
                return;
            }
            if let Some(handle) = state.thread.take() {
                state.shutdown = true;
                state.flush_requested = true;
                state.pending_gen = state.pending_gen.saturating_add(1);
                self.quota_persist.condvar.notify_all();
                handle
            } else {
                while state.started {
                    state = self
                        .quota_persist
                        .condvar
                        .wait(state)
                        .unwrap_or_else(|e| e.into_inner());
                }
                return;
            }
        };
        let _ = handle.join();
        let mut state = self
            .quota_persist
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.started = false;
        state.shutdown = false;
        state.dirty = false;
        state.flush_requested = false;
        self.quota_persist.condvar.notify_all();
    }

    pub(crate) fn load_quota_state_if_needed(&self, force_reload_if_blocked: bool) {
        let cfg = self.config_snapshot();
        let resolved_path =
            crate::quota::resolve_quota_state_path(&cfg.quota_state_path, has_host_api());
        let Some((path_gen, target_path)) = self.with_advisor(|advisor| {
            advisor.configure_quota_state_path(&cfg, resolved_path, force_reload_if_blocked)
        }) else {
            return;
        };
        self.execute_quota_state_load(path_gen, target_path);
    }

    fn execute_quota_state_load(&self, path_gen: u64, target_path: std::path::PathBuf) {
        let (loaded_summary, err_msg, should_persist, should_warn) = {
            let _io_guard = self
                .quota_persist
                .io_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let load_wall = std::time::SystemTime::now();
            let result = crate::quota::load_quota_state_file(&target_path, load_wall);
            let loaded_summary = result
                .as_ref()
                .ok()
                .and_then(|opt| opt.as_ref().map(|p| (p.entries.len(), p.tombstones.len())));
            let err_msg = result.as_ref().err().cloned();
            let apply_now = Instant::now();
            let apply_wall = std::time::SystemTime::now();
            let (should_persist, should_warn) = self.with_advisor(|advisor| {
                advisor.apply_quota_state_load(
                    path_gen,
                    target_path.clone(),
                    result,
                    apply_now,
                    apply_wall,
                )
            });
            (loaded_summary, err_msg, should_persist, should_warn)
        };
        // `io_mu` is released before calling `host_log`.
        if let Some((entries, tombstones)) = loaded_summary {
            if entries > 0 || tombstones > 0 {
                host_log(
                    "info",
                    &format!(
                        "{PLUGIN_NAME}: loaded {entries} active quota-bucket record(s) and {tombstones} clear tombstone(s) from {}",
                        target_path.display()
                    ),
                    None,
                );
            }
        } else if should_warn
            && let Some(msg) = err_msg
        {
            host_log(
                "warn",
                &format!("{PLUGIN_NAME}: failed to load quota state file: {msg}"),
                None,
            );
        }
        if should_persist {
            persist_quota_state_with(&self.quota_persist.io_mu, &self.quota_persist.advisor, true);
        }
    }

    pub(crate) fn persist_quota_state_if_dirty(&self, bypass_backoff: bool) {
        if bypass_backoff {
            self.flush_quota_state_sync();
        } else {
            persist_quota_state_with(&self.quota_persist.io_mu, &self.quota_persist.advisor, false);
        }
    }

    fn refresh_isolation_cache_for_auth_id(&self, auth_id: Option<&str>) {
        if !has_host_api() {
            return;
        }
        let now = Instant::now();
        let (needs_refresh, wait_if_in_flight, start_gen, missing_ids) =
            self.with_advisor(|advisor| advisor.plan_isolation_refresh_for_auth_id(auth_id, now));
        if !needs_refresh {
            return;
        }
        let _ = self.run_single_flight_isolation_refresh(
            false,
            wait_if_in_flight,
            start_gen,
            &missing_ids,
        );
    }

    fn refresh_isolation_cache_for_candidates(
        &self,
        candidates: Option<&[crate::abi::SchedulerAuthCandidate]>,
    ) {
        if !has_host_api() {
            return;
        }
        let now = Instant::now();
        let (needs_refresh, wait_if_in_flight, start_gen, missing_ids) = self
            .with_advisor(|advisor| advisor.plan_isolation_refresh_for_candidates(candidates, now));
        if !needs_refresh {
            return;
        }
        let _ = self.run_single_flight_isolation_refresh(
            false,
            wait_if_in_flight,
            start_gen,
            &missing_ids,
        );
    }

    pub(crate) fn seed_quota_from_cds_if_needed(&self, force: bool) {
        struct CdsSeedGuard<'a> {
            rt: &'a PluginRuntime,
            expected_gen: u64,
            done: bool,
        }
        impl Drop for CdsSeedGuard<'_> {
            fn drop(&mut self) {
                if !self.done {
                    self.rt.with_advisor(|advisor| {
                        advisor.finish_cds_seed_aborted(self.expected_gen, Instant::now());
                    });
                }
            }
        }

        let cfg = self.config_snapshot();
        if !cfg.share_quota_bucket_cooldown || !cfg.seed_quota_from_cds {
            return;
        }
        let start_now = Instant::now();
        let Some(expected_gen) =
            self.with_advisor(|advisor| advisor.begin_cds_seed(&cfg, force, start_now))
        else {
            return;
        };
        let mut seed_guard = CdsSeedGuard {
            rt: self,
            expected_gen,
            done: false,
        };

        let mut auth_paths: Vec<String> = {
            let guard = self
                .isolation_refresh
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .file_meta
                .values()
                .filter(|m| !m.path.trim().is_empty())
                .map(|m| m.path.clone())
                .collect()
        };
        let mut list_failed = false;
        if auth_paths.is_empty() && cfg.cooldown_state_dir.is_empty() && has_host_api() {
            match crate::abi::host_call_json::<_, crate::abi::HostAuthListResponse>(
                crate::abi::METHOD_HOST_AUTH_LIST,
                &serde_json::json!({}),
            ) {
                Ok(list) => {
                    auth_paths = list
                        .files
                        .into_iter()
                        .filter(|f| !f.path.trim().is_empty())
                        .map(|f| f.path)
                        .collect();
                }
                Err(_) => {
                    list_failed = true;
                }
            }
        }
        if auth_paths.is_empty() && cfg.cooldown_state_dir.is_empty() {
            if !list_failed {
                // Host has not populated auth paths yet (for example during `plugin.register`).
                // Clear in-flight state without arming the 15s failure backoff so seeding runs
                // immediately once `file_meta` populates.
                seed_guard.done = true;
                self.with_advisor(AdvisorState::mark_cds_seed_needed);
            }
            return;
        }
        let dirs = crate::quota::discover_cds_dirs(&cfg.cooldown_state_dir, &auth_paths);
        // Capture wall and monotonic timestamps together AFTER scanning so scan duration never inflates `reset_at`.
        let scan_wall = std::time::SystemTime::now();
        let report = crate::quota::scan_cds_dirs(&dirs, scan_wall);
        let apply_now = Instant::now();
        let apply_wall = std::time::SystemTime::now();
        let seeded_count = report.entries.len();
        let scanned_files = report.files_scanned;
        let searched_dirs = report.searched_dirs.clone();
        let live_cfg = self.config_snapshot();
        let (applied, changed) = self.with_advisor(|advisor| {
            advisor.apply_cds_seed_report(expected_gen, &live_cfg, report, apply_now, apply_wall)
        });
        seed_guard.done = true;
        if applied && changed {
            self.persist_quota_state_if_dirty(false);
        }
        if applied && (scanned_files > 0 || seeded_count > 0) {
            host_log(
                "info",
                &format!(
                    "{PLUGIN_NAME}: seeded {seeded_count} active quota-bucket record(s) from {scanned_files} .cds file(s) (read-only)"
                ),
                Some(json!({ "dirs": searched_dirs })),
            );
        }
    }

    pub fn refresh_isolation_profiles_for_status(
        &self,
        force_refresh: bool,
    ) -> Option<Vec<AuthIsolationProfile>> {
        let (needs_refresh, is_cold, start_gen) = self.with_advisor(|advisor| {
            (
                advisor.needs_isolation_refresh(),
                !advisor.has_cached_isolation_profiles(),
                advisor.isolation_cache_generation(),
            )
        });
        let missing_full_scan = {
            let guard = self
                .isolation_refresh
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            !guard.last_included_non_active
        };
        if !force_refresh && !needs_refresh && !is_cold && !missing_full_scan {
            return None;
        }
        self.run_single_flight_isolation_refresh(true, true, start_gen, &[])
    }

    fn run_single_flight_isolation_refresh(
        &self,
        include_non_active: bool,
        wait_if_in_flight: bool,
        start_gen: u64,
        checked_missing_ids: &[String],
    ) -> Option<Vec<AuthIsolationProfile>> {
        self.run_single_flight_isolation_refresh_with(
            include_non_active,
            wait_if_in_flight,
            start_gen,
            checked_missing_ids,
            fetch_live_isolation_profiles_incremental,
        )
    }

    pub(crate) fn run_single_flight_isolation_refresh_with<F>(
        &self,
        include_non_active: bool,
        wait_if_in_flight: bool,
        start_gen: u64,
        checked_missing_ids: &[String],
        fetcher: F,
    ) -> Option<Vec<AuthIsolationProfile>>
    where
        F: FnOnce(
            bool,
            &mut HashMap<String, CachedAuthFileMeta>,
        ) -> Result<Vec<AuthIsolationProfile>, String>,
    {
        let (lock, condvar) = &self.isolation_refresh;
        let (mut meta_snapshot, refresh_gen) = {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.in_flight {
                if !wait_if_in_flight {
                    return None;
                }
                let deadline = Instant::now() + COLD_START_REFRESH_WAIT;
                while guard.in_flight {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return None;
                    }
                    let (next_guard, wait_res) = condvar
                        .wait_timeout(guard, remaining)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next_guard;
                    if wait_res.timed_out() {
                        return None;
                    }
                }
                if !include_non_active || guard.last_included_non_active {
                    return None;
                }
            }
            if !checked_missing_ids.is_empty() {
                let now = Instant::now();
                if guard
                    .last_unknown_refresh_at
                    .is_some_and(|ts| now.saturating_duration_since(ts) < UNKNOWN_AUTH_REFRESH_MIN_GAP)
                {
                    return None;
                }
                guard.last_unknown_refresh_at = Some(now);
            }
            guard.in_flight = true;
            (guard.file_meta.clone(), guard.generation)
        };

        let mut refresh_guard = RefreshGuard {
            lock,
            condvar,
            generation: refresh_gen,
            included_non_active: include_non_active,
            updated_meta: None,
        };

        match fetcher(include_non_active, &mut meta_snapshot) {
            Ok(profiles) => {
                refresh_guard.updated_meta = Some(meta_snapshot);
                // Build map outside advisor lock, swap in O(1), and drop the old map outside the lock.
                let new_map = build_profile_map(profiles.clone());
                let old_map = self.with_advisor(|advisor| {
                    advisor.swap_isolation_profiles_with_checked_missing(
                        new_map,
                        start_gen,
                        checked_missing_ids,
                    )
                });
                drop(old_map);
                // Release `refresh_guard` BEFORE scanning `.cds` so `file_meta` is committed and
                // concurrent cold-start waiters are never stalled by disk I/O.
                drop(refresh_guard);
                self.seed_quota_from_cds_if_needed(false);
                Some(profiles)
            }
            Err(_) => {
                self.with_advisor(|advisor| advisor.record_isolation_refresh_failure(start_gen));
                None
            }
        }
    }

    pub fn thinking_catalog(&self) -> &ThinkingCatalogCache {
        &self.thinking_catalog
    }

    pub fn reset_for_shutdown(&self) {
        self.shutdown_quota_persist_worker();
        self.with_advisor(AdvisorState::reset);
        self.with_restore(SessionRestoreStore::reset_in_memory);
        self.thinking_catalog.reset();
        let (lock, condvar) = &self.isolation_refresh;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.generation = guard.generation.wrapping_add(1);
        guard.file_meta.clear();
        guard.last_included_non_active = false;
        guard.last_unknown_refresh_at = None;
        guard.in_flight = false;
        condvar.notify_all();
    }
}

static RUNTIME: OnceLock<PluginRuntime> = OnceLock::new();

pub(crate) fn runtime() -> &'static PluginRuntime {
    RUNTIME.get_or_init(PluginRuntime::default)
}

pub(crate) fn runtime_if_initialized() -> Option<&'static PluginRuntime> {
    RUNTIME.get()
}

/// CLIProxyAPI C ABI v1 plugin initialization entry point.
///
/// # Safety
/// Invoked by the CLIProxyAPI dynamic library host with a valid `plugin` output pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cliproxy_plugin_init(
    host: *const CliproxyHostApi,
    plugin: *mut CliproxyPluginApi,
) -> i32 {
    if plugin.is_null() {
        return 1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `host` is supplied by the CPA loader for the lifetime of this plugin instance.
        if unsafe { install_host_api(host) }.is_err() {
            return 1;
        }
        let _ = runtime();
        // SAFETY: `plugin` was checked non-null above.
        unsafe {
            (*plugin).abi_version = ABI_VERSION;
            (*plugin).call = Some(plugin_call);
            (*plugin).free_buffer = Some(plugin_free);
            (*plugin).shutdown = Some(plugin_shutdown);
        }
        0
    }));
    res.unwrap_or(1)
}

unsafe extern "C" fn plugin_call(
    method: *const c_char,
    request: *const u8,
    request_len: usize,
    response: *mut CliproxyBuffer,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if !response.is_null() {
            // SAFETY: `response` is non-null and writable per CPA C ABI contract.
            unsafe {
                (*response).ptr = ptr::null_mut();
                (*response).len = 0;
            }
        }

        let method_str = match unsafe { c_str_to_str(method) } {
            Ok(m) => m,
            Err(msg) => {
                let err = err_envelope_bytes("invalid_method", msg, Some(400));
                // SAFETY: `response` was validated by caller.
                unsafe { write_buffer(response, &err) };
                return 1;
            }
        };

        let req_slice = if request.is_null() || request_len == 0 {
            &[]
        } else if request_len > isize::MAX as usize
            || (request as usize).checked_add(request_len).is_none()
        {
            let err =
                err_envelope_bytes("invalid_request", "request buffer bounds overflow", Some(400));
            // SAFETY: `response` is writable per CPA C ABI contract.
            unsafe { write_buffer(response, &err) };
            return 1;
        } else {
            // SAFETY: CPA host guarantees `request` points to `request_len` readable bytes.
            unsafe { std::slice::from_raw_parts(request, request_len) }
        };

        let out_bytes = handle_rpc_method(method_str, req_slice);

        // SAFETY: `response` is writable per CPA C ABI contract.
        unsafe { write_buffer(response, &out_bytes) };
        0
    }));

    match res {
        Ok(rc) => rc,
        Err(_) => {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let err = err_envelope_bytes(
                    "plugin_panic",
                    "internal panic inside agy-bridge-plugin",
                    Some(500),
                );
                // SAFETY: `response` is writable per CPA C ABI contract.
                unsafe { write_buffer(response, &err) };
            }));
            1
        }
    }
}

unsafe extern "C" fn plugin_free(ptr: *mut c_void, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Frees exact allocation created by `write_buffer`.
        unsafe { free_buffer(ptr, len) };
    }));
}

unsafe extern "C" fn plugin_shutdown() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if unregister_host_api_v1()
            && let Some(rt) = RUNTIME.get()
        {
            rt.reset_for_shutdown();
        }
    }));
}

/// Core RPC dispatcher shared by both C ABI calls and Rust unit/integration tests.
pub fn handle_rpc_method(method: &str, request: &[u8]) -> Vec<u8> {
    dispatch_with_runtime(runtime(), method, request)
}

pub fn dispatch_with_runtime(rt: &PluginRuntime, method: &str, request: &[u8]) -> Vec<u8> {
    match method {
        METHOD_PLUGIN_REGISTER | METHOD_PLUGIN_RECONFIGURE => {
            let lifecycle: RpcLifecycleRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(_) => {
                    return err_envelope_bytes(
                        "invalid_request",
                        "decode lifecycle request failed",
                        Some(400),
                    );
                }
            };
            match rt.handle_register(method, &lifecycle.config_yaml, lifecycle.schema_version) {
                Ok(registration) => ok_envelope_bytes(registration),
                Err(err) => err_envelope_bytes("invalid_config", &err, Some(400)),
            }
        }

        METHOD_PLUGIN_QUIESCE => {
            rt.flush_quota_state_sync();
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_PLUGIN_SHUTDOWN => {
            rt.reset_for_shutdown();
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_REQUEST_NORMALIZE => {
            let req: RequestTransformRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            if !req.from_format.trim().eq_ignore_ascii_case("gemini")
                || (!req.to_format.trim().is_empty()
                    && !req.to_format.trim().eq_ignore_ascii_case("antigravity"))
            {
                return EMPTY_OK_ENVELOPE.to_vec();
            }
            let Some(raw_body) = decode_base64_opt(req.body_b64.as_deref()) else {
                return EMPTY_OK_ENVELOPE.to_vec();
            };
            match rt.handle_request_normalize(&req.from_format, &req.to_format, &req.model, &raw_body)
            {
                Some(resp) => ok_envelope_bytes(resp),
                None => EMPTY_OK_ENVELOPE.to_vec(),
            }
        }

        METHOD_REQUEST_INTERCEPT_BEFORE => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let resp = rt.handle_request_intercept_before(&req);
            if resp.headers.is_none() && resp.clear_headers.is_empty() {
                EMPTY_OK_ENVELOPE.to_vec()
            } else {
                ok_envelope_bytes(resp)
            }
        }

        METHOD_REQUEST_INTERCEPT_AFTER => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            match rt.handle_request_intercept_after(&req) {
                Some(block_resp) => ok_envelope_bytes(block_resp),
                None => EMPTY_OK_ENVELOPE.to_vec(),
            }
        }

        METHOD_REQUEST_COMPLETE => {
            let completion: RequestCompletion = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.handle_request_complete(&completion);
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_RESPONSE_INTERCEPT_AFTER => {
            let req: ResponseInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let kind = req.kind.trim();
            // Skip base64 decoding completely on execution responses; only Gemini `/v1beta/models` lists are enriched.
            if !kind.is_empty() && !kind.eq_ignore_ascii_case("model_list") {
                return EMPTY_OK_ENVELOPE.to_vec();
            }
            let src_fmt = req.source_format.trim();
            if !src_fmt.is_empty() && !src_fmt.eq_ignore_ascii_case("gemini") {
                return EMPTY_OK_ENVELOPE.to_vec();
            }
            let Some(body) = decode_base64_opt(req.body_b64.as_deref()) else {
                return EMPTY_OK_ENVELOPE.to_vec();
            };
            match rt.handle_response_intercept_after(kind, src_fmt, &body) {
                Some(resp) => ok_envelope_bytes(resp),
                None => EMPTY_OK_ENVELOPE.to_vec(),
            }
        }

        METHOD_SCHEDULER_PICK => {
            let req: SchedulerPickRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            ok_envelope_bytes(rt.handle_scheduler_pick(&req))
        }

        METHOD_SESSION_BINDING_OUTCOME => {
            let event: SessionBindingOutcomeEvent = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.handle_session_binding_outcome(&event);
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_SESSION_BINDING_RESTORE_LOOKUP => {
            let req: SessionBindingRestoreLookupRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            ok_envelope_bytes(rt.handle_session_restore_lookup(&req))
        }

        METHOD_SESSION_BINDING_RESTORE_EVENT => {
            let ev: SessionBindingRestoreEvent = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.handle_session_restore_event(&ev);
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_SESSION_BINDING_RESTORE_RELEASE => {
            let ev: SessionBindingRestoreReleaseEvent = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.handle_session_restore_release(&ev);
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_USAGE_HANDLE => {
            let record: UsageRecord = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.handle_usage(&record);
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_MANAGEMENT_REGISTER => ok_envelope_bytes(management::register_management()),

        METHOD_MANAGEMENT_HANDLE => {
            let req: ManagementRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let resp = management::handle_management(&req, rt);
            ok_envelope_bytes(resp)
        }

        _ => err_envelope_bytes(
            "unknown_method",
            &format!("unsupported plugin RPC method: {method}"),
            Some(404),
        ),
    }
}

fn decode_or_default<T: for<'de> serde::Deserialize<'de> + Default>(
    request: &[u8],
) -> Result<T, Vec<u8>> {
    if request.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(request)
        .map_err(|err| err_envelope_bytes("invalid_request", &format!("decode error: {err}"), Some(400)))
}

fn looks_like_model_list(body: &[u8]) -> bool {
    let prefix_len = body.len().min(4096);
    let prefix = &body[..prefix_len];
    let has = |needle: &[u8]| prefix.windows(needle.len()).any(|w| w == needle);
    has(b"\"models\"") || has(b"\"name\":\"models/") || has(b"\"name\": \"models/")
}

#[cfg(test)]
mod tests;
