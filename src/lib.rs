//! `agy-bridge-plugin` — Lean native CLIProxyAPI Schema v15 plugin for `agy-bridge`.

pub mod abi;
pub mod advisor;
pub mod catalog;
pub mod config;
pub mod management;
pub mod parity;
pub mod quota;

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
    METHOD_USAGE_HANDLE, ManagementRequest, RequestCompletion, RequestInterceptRequest,
    RequestTransformRequest, ResponseInterceptRequest, RpcLifecycleRequest, SchedulerPickRequest,
    SessionBindingOutcomeEvent, UsageRecord, c_str_to_str, clear_host_api, decode_base64_opt,
    err_envelope_bytes, free_buffer, has_host_api, host_log, install_host_api, ok_envelope_bytes,
    write_buffer,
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
    advisor: Mutex<AdvisorState>,
    thinking_catalog: ThinkingCatalogCache,
}

impl Default for PluginRuntime {
    fn default() -> Self {
        Self {
            config: RwLock::new(Arc::new(PluginConfig::default())),
            negotiated_schema: AtomicU32::new(0),
            isolation_refresh: (Mutex::new(RefreshCoordinator::default()), Condvar::new()),
            advisor: Mutex::new(AdvisorState::default()),
            thinking_catalog: ThinkingCatalogCache::default(),
        }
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
        match self.advisor.lock() {
            Ok(mut guard) => f(&mut guard),
            Err(poisoned) => f(&mut poisoned.into_inner()),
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
        self.with_advisor(AdvisorState::reset);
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

fn runtime() -> &'static PluginRuntime {
    RUNTIME.get_or_init(PluginRuntime::default)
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
        clear_host_api();
        if let Some(rt) = RUNTIME.get() {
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
                        "invalid_config",
                        "decode lifecycle request failed",
                        Some(400),
                    );
                }
            };
            let parsed = match PluginConfig::from_yaml_bytes(&lifecycle.config_yaml) {
                Ok(parsed) => parsed,
                Err(err) => return err_envelope_bytes("invalid_config", &err, Some(400)),
            };

            let effective_schema = negotiate_schema_version(lifecycle.schema_version);
            let log_fields = json!({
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
            });
            let registration = build_registration(lifecycle.schema_version, &parsed);

            // Publish config before updating advisor state so concurrent picks immediately see
            // the new mode and never repopulate cleared sticky/correlation maps across the toggle.
            rt.set_config(parsed);
            let active_cfg = rt.config_snapshot();
            rt.with_advisor(|advisor| {
                advisor.sync_sticky_config(&active_cfg);
                advisor.sync_quota_config(&active_cfg);
                advisor.invalidate_isolation_cache();
            });
            {
                let mut guard = rt
                    .isolation_refresh
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.last_unknown_refresh_at = None;
            }
            rt.negotiated_schema
                .store(effective_schema, Ordering::Release);
            rt.thinking_catalog().invalidate();

            host_log(
                "info",
                &format!(
                    "{PLUGIN_NAME} v{PLUGIN_VERSION} ready ({method}, host_schema={}, effective_schema={effective_schema})",
                    lifecycle.schema_version
                ),
                Some(log_fields),
            );
            ok_envelope_bytes(registration)
        }

        METHOD_PLUGIN_QUIESCE => EMPTY_OK_ENVELOPE.to_vec(),

        METHOD_PLUGIN_SHUTDOWN => {
            rt.reset_for_shutdown();
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_REQUEST_NORMALIZE => {
            let req: RequestTransformRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let cfg = rt.config_snapshot();
            match parity::normalize_antigravity_request(&req, &cfg) {
                Some(resp) => {
                    rt.with_advisor(|advisor| {
                        advisor.total_web_search_normalized =
                            advisor.total_web_search_normalized.saturating_add(1);
                    });
                    ok_envelope_bytes(resp)
                }
                None => EMPTY_OK_ENVELOPE.to_vec(),
            }
        }

        METHOD_REQUEST_INTERCEPT_BEFORE => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let resp = parity::intercept_request_before(&req);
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
            let cfg = rt.config_snapshot();
            if (cfg.block_unproxied_antigravity_auths || cfg.block_shared_proxy_antigravity_auths)
                && (req.to_format.is_empty() || is_antigravity_provider(&req.to_format))
            {
                let selected_id = extract_selected_auth_id_ref(req.metadata.as_ref());
                rt.refresh_isolation_cache_for_auth_id(selected_id);
                if let Some((block_resp, warn_msg)) =
                    rt.with_advisor(|advisor| advisor.check_outbound_proxy_guard(&req, &cfg))
                {
                    if let Some(msg) = warn_msg {
                        host_log("warn", &msg, None);
                    }
                    return ok_envelope_bytes(block_resp);
                }
            }
            rt.with_advisor(|advisor| advisor.record_request_after(&req));
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_REQUEST_COMPLETE => {
            let completion: RequestCompletion = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.with_advisor(|advisor| advisor.record_request_complete(&completion));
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
            if kind.is_empty() && !looks_like_model_list(&body) {
                return EMPTY_OK_ENVELOPE.to_vec();
            }
            let cfg = rt.config_snapshot();
            let (catalog, providers_by_model) = if cfg.inject_thinking_metadata {
                let (cat, prov) = rt.thinking_catalog().resolve_for_model_list(&cfg, false);
                (cat, Some(prov))
            } else {
                (rt.thinking_catalog().snapshot(), None)
            };
            match catalog::rewrite_model_list_bytes_with_catalog(
                &body,
                &cfg,
                &catalog,
                providers_by_model.as_deref(),
            ) {
                Some(resp) => ok_envelope_bytes(resp),
                None => EMPTY_OK_ENVELOPE.to_vec(),
            }
        }

        METHOD_SCHEDULER_PICK => {
            let req: SchedulerPickRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let cfg = rt.config_snapshot();
            if cfg.sticky_session_scheduler {
                let needs_isolation = cfg.prefer_isolated_proxy_auths
                    || cfg.block_unproxied_antigravity_auths
                    || cfg.block_shared_proxy_antigravity_auths;
                if needs_isolation && has_any_antigravity_candidate(&req) {
                    rt.refresh_isolation_cache_for_candidates(req.candidates.as_deref());
                }
                let (resp, maybe_warn) =
                    rt.with_advisor(|advisor| advisor.pick_sticky_session(&req, &cfg));
                if let Some(warn_msg) = maybe_warn {
                    host_log("warn", &warn_msg, None);
                }
                return ok_envelope_bytes(resp);
            }
            if cfg.prefer_isolated_proxy_auths && has_multiple_antigravity_candidates(&req) {
                rt.refresh_isolation_cache_for_candidates(req.candidates.as_deref());
            }
            let (resp, maybe_warn) =
                rt.with_advisor(|advisor| advisor.pick_session_binding(&req, &cfg));
            if let Some(warn_msg) = maybe_warn {
                host_log("warn", &warn_msg, None);
            }
            ok_envelope_bytes(resp)
        }

        METHOD_SESSION_BINDING_OUTCOME => {
            let event: SessionBindingOutcomeEvent = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.with_advisor(|advisor| advisor.observe_binding_outcome(&event));
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_USAGE_HANDLE => {
            let record: UsageRecord = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let cfg = rt.config_snapshot();
            rt.with_advisor(|advisor| advisor.record_usage(&record, &cfg));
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
