//! `agy-bridge-plugin` — Native CLIProxyAPI Schema v15 plugin for `agy-bridge`.

pub mod abi;
pub mod advisor;
pub mod catalog;
pub mod config;
pub mod management;
pub mod parity;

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
    METHOD_RESPONSE_INTERCEPT_AFTER, METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK, METHOD_SCHEDULER_PICK,
    METHOD_SESSION_BINDING_OUTCOME, METHOD_USAGE_HANDLE, ManagementRequest, RequestCompletion,
    RequestInterceptRequest, RequestTransformRequest, ResponseInterceptRequest,
    RpcLifecycleRequest, SchedulerPickRequest, SessionBindingOutcomeEvent,
    StreamChunkInterceptRequest, UsageRecord, c_str_to_str, clear_host_api, err_envelope_bytes,
    free_buffer, host_log, install_host_api, is_agy_bridge_request, ok_envelope_bytes,
    write_buffer,
};
use crate::advisor::{
    AdvisorState, AuthIsolationProfile, CachedAuthFileMeta, build_profile_map,
    fetch_live_isolation_profiles_incremental, has_multiple_antigravity_candidates,
    is_antigravity_provider,
};
use crate::catalog::AllowedModelsCache;
use crate::config::{
    PLUGIN_NAME, PLUGIN_VERSION, PluginConfig, build_registration, negotiate_schema_version,
};

const EMPTY_OK_ENVELOPE: &[u8] = br#"{"ok":true,"result":{}}"#;
const COLD_START_REFRESH_WAIT: Duration = Duration::from_millis(2_000);
const TRACKED_BRIDGE_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_TRACKED_BRIDGE_REQUESTS: usize = 16_384;

#[derive(Default)]
struct RefreshCoordinator {
    in_flight: bool,
    file_meta: HashMap<String, CachedAuthFileMeta>,
}

struct RefreshGuard<'a> {
    lock: &'a Mutex<RefreshCoordinator>,
    condvar: &'a Condvar,
    updated_meta: Option<HashMap<String, CachedAuthFileMeta>>,
}

impl Drop for RefreshGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(meta) = self.updated_meta.take() {
            guard.file_meta = meta;
        }
        guard.in_flight = false;
        self.condvar.notify_all();
    }
}

/// Lock-partitioned plugin runtime designed for 200–500+ account, high-concurrency workloads:
/// - `config` uses an `RwLock<Arc<PluginConfig>>` so 50–200+ concurrent SSE streams read lock-free in parallel.
/// - `tracked_bridge_requests` uses its own `RwLock` completely decoupled from `advisor`, eliminating SSE hot-path contention even when `only_agy_bridge_clients: true`.
/// - `allowed_models_cache` caches `host.auth.models` with fail-closed fallback.
/// - `isolation_refresh` coordinates single-flight incremental `(path, size, modtime)` refreshes with bounded cold-start `Condvar` wait and O(1) map swap outside the advisor lock.
/// - `advisor` is locked only for sub-microsecond in-memory updates and NEVER across host RPC I/O.
pub struct PluginRuntime {
    config: RwLock<Arc<PluginConfig>>,
    negotiated_schema: AtomicU32,
    tracked_bridge_requests: RwLock<HashMap<String, Instant>>,
    allowed_models_cache: RwLock<AllowedModelsCache>,
    isolation_refresh: (Mutex<RefreshCoordinator>, Condvar),
    advisor: Mutex<AdvisorState>,
}

impl Default for PluginRuntime {
    fn default() -> Self {
        Self {
            config: RwLock::new(Arc::new(PluginConfig::default())),
            negotiated_schema: AtomicU32::new(0),
            tracked_bridge_requests: RwLock::new(HashMap::new()),
            allowed_models_cache: RwLock::new(AllowedModelsCache::default()),
            isolation_refresh: (Mutex::new(RefreshCoordinator::default()), Condvar::new()),
            advisor: Mutex::new(AdvisorState::default()),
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
        let mut models_cache = self
            .allowed_models_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        models_cache.invalidate();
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

    pub fn mark_bridge_request(&self, request_id: &str) {
        if request_id.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut map = self
            .tracked_bridge_requests
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_TRACKED_BRIDGE_REQUESTS && !map.contains_key(request_id) {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < TRACKED_BRIDGE_TTL);
            if map.len() >= MAX_TRACKED_BRIDGE_REQUESTS {
                let drop_count = MAX_TRACKED_BRIDGE_REQUESTS / 8;
                let mut entries: Vec<(String, Instant)> =
                    map.iter().map(|(k, &ts)| (k.clone(), ts)).collect();
                entries.sort_by_key(|(_, ts)| *ts);
                for (k, _) in entries.into_iter().take(drop_count) {
                    map.remove(&k);
                }
            }
        }
        map.insert(request_id.to_string(), now);
    }

    pub fn is_tracked_bridge_request(&self, request_id: &str) -> bool {
        if request_id.is_empty() {
            return false;
        }
        let map = self
            .tracked_bridge_requests
            .read()
            .unwrap_or_else(|e| e.into_inner());
        map.contains_key(request_id)
    }

    pub fn clear_bridge_request(&self, request_id: &str) {
        if request_id.is_empty() {
            return;
        }
        // Fast read check before taking write lock when the request was never tracked.
        {
            let map = self
                .tracked_bridge_requests
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if !map.contains_key(request_id) {
                return;
            }
        }
        let mut map = self
            .tracked_bridge_requests
            .write()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(request_id);
    }

    fn refresh_isolation_cache_if_stale(&self, cfg: &PluginConfig) {
        let (needs_refresh, is_cold, start_gen) = self.with_advisor(|advisor| {
            (
                advisor.needs_isolation_refresh(),
                !advisor.has_cached_isolation_profiles(),
                advisor.isolation_cache_generation(),
            )
        });
        if !needs_refresh {
            return;
        }
        let _ = self.run_single_flight_isolation_refresh(cfg, false, is_cold, start_gen);
    }

    pub fn refresh_isolation_profiles_for_status(
        &self,
        cfg: &PluginConfig,
        force_refresh: bool,
    ) -> Option<Vec<AuthIsolationProfile>> {
        let (needs_refresh, is_cold, start_gen) = self.with_advisor(|advisor| {
            (
                advisor.needs_isolation_refresh(),
                !advisor.has_cached_isolation_profiles(),
                advisor.isolation_cache_generation(),
            )
        });
        if !force_refresh && !needs_refresh && !is_cold {
            return None;
        }
        self.run_single_flight_isolation_refresh(cfg, true, true, start_gen)
    }

    fn run_single_flight_isolation_refresh(
        &self,
        cfg: &PluginConfig,
        include_non_active: bool,
        wait_if_in_flight: bool,
        start_gen: u64,
    ) -> Option<Vec<AuthIsolationProfile>> {
        let (lock, condvar) = &self.isolation_refresh;
        let mut meta_snapshot = {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.in_flight {
                if wait_if_in_flight {
                    let deadline = Instant::now() + COLD_START_REFRESH_WAIT;
                    while guard.in_flight {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let (next_guard, wait_res) = condvar
                            .wait_timeout(guard, remaining)
                            .unwrap_or_else(|e| e.into_inner());
                        guard = next_guard;
                        if wait_res.timed_out() {
                            break;
                        }
                    }
                }
                return None;
            }
            guard.in_flight = true;
            guard.file_meta.clone()
        };

        let mut refresh_guard = RefreshGuard {
            lock,
            condvar,
            updated_meta: None,
        };

        match fetch_live_isolation_profiles_incremental(
            cfg.require_per_auth_user_agent,
            include_non_active,
            &mut meta_snapshot,
        ) {
            Ok(profiles) => {
                refresh_guard.updated_meta = Some(meta_snapshot);
                // Build map outside advisor lock, swap in O(1), and drop the old map outside the lock.
                let new_map = build_profile_map(profiles.clone());
                let old_map = self.with_advisor(|advisor| {
                    advisor.swap_isolation_profiles_if_gen(new_map, start_gen)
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

    pub fn reset_for_shutdown(&self) {
        self.with_advisor(AdvisorState::reset);
        self.tracked_bridge_requests
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.allowed_models_cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate();
        let (lock, condvar) = &self.isolation_refresh;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.file_meta.clear();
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
            let lifecycle: RpcLifecycleRequest = if request.is_empty() {
                RpcLifecycleRequest::default()
            } else {
                match serde_json::from_slice(request) {
                    Ok(req) => req,
                    Err(err) => {
                        return err_envelope_bytes(
                            "invalid_config",
                            &format!("decode lifecycle request: {err}"),
                            Some(400),
                        );
                    }
                }
            };

            let parsed = match PluginConfig::from_yaml_bytes(&lifecycle.config_yaml) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return err_envelope_bytes("invalid_config", &err, Some(400));
                }
            };

            let effective_schema = negotiate_schema_version(lifecycle.schema_version);
            let inject_thinking = parsed.inject_thinking_metadata;
            let strip_usage = parsed.strip_internal_usage_fields;
            let prefer_isolated = parsed.prefer_isolated_proxy_auths;

            rt.set_config(parsed);
            rt.negotiated_schema
                .store(effective_schema, Ordering::Release);
            rt.with_advisor(|advisor| advisor.invalidate_isolation_cache());

            host_log(
                "info",
                &format!(
                    "{PLUGIN_NAME} v{PLUGIN_VERSION} ready ({method}, host_schema={}, effective_schema={effective_schema})",
                    lifecycle.schema_version
                ),
                None,
                Some(json!({
                    "effective_schema": effective_schema,
                    "inject_thinking_metadata": inject_thinking,
                    "strip_internal_usage_fields": strip_usage,
                    "prefer_isolated_proxy_auths": prefer_isolated,
                })),
            );
            ok_envelope_bytes(build_registration(lifecycle.schema_version))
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
            if !req.request_id.is_empty() && is_agy_bridge_request(req.headers.as_ref()) {
                rt.mark_bridge_request(&req.request_id);
            }
            ok_envelope_bytes(resp)
        }

        METHOD_REQUEST_INTERCEPT_AFTER => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            if !req.request_id.is_empty() && is_agy_bridge_request(req.headers.as_ref()) {
                rt.mark_bridge_request(&req.request_id);
            }
            let cfg = rt.config_snapshot();
            if (cfg.block_unproxied_antigravity_auths || cfg.block_shared_proxy_antigravity_auths)
                && (req.to_format.is_empty() || is_antigravity_provider(&req.to_format))
            {
                rt.refresh_isolation_cache_if_stale(&cfg);
                if let Some((block_resp, warn_msg)) =
                    rt.with_advisor(|advisor| advisor.check_outbound_proxy_guard(&req, &cfg))
                {
                    if let Some(msg) = warn_msg {
                        host_log("warn", &msg, None, None);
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
            rt.clear_bridge_request(&completion.request_id);
            rt.with_advisor(|advisor| advisor.record_request_complete(&completion));
            EMPTY_OK_ENVELOPE.to_vec()
        }

        METHOD_RESPONSE_INTERCEPT_AFTER => {
            let req: ResponseInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let cfg = rt.config_snapshot();
            let kind = req.kind.trim().to_ascii_lowercase();

            let is_model_list =
                kind == "model_list" || (kind.is_empty() && looks_like_model_list(&req.body));
            let is_execution = !is_model_list && (kind.is_empty() || kind == "execution");

            let tracked = if (is_model_list || is_execution)
                && cfg.only_agy_bridge_clients
                && !is_agy_bridge_request(req.request_headers.as_ref())
            {
                rt.is_tracked_bridge_request(&req.request_id)
            } else {
                false
            };

            let maybe_resp = if is_model_list {
                catalog::rewrite_model_list_response(
                    &req,
                    &cfg,
                    tracked,
                    &rt.allowed_models_cache,
                )
            } else if is_execution {
                parity::intercept_execution_response(&req, &cfg, tracked)
            } else {
                None
            };

            match maybe_resp {
                Some(resp) => ok_envelope_bytes(resp),
                None => EMPTY_OK_ENVELOPE.to_vec(),
            }
        }

        METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK => {
            let req: StreamChunkInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let cfg = rt.config_snapshot();
            // Zero advisor-mutex contention on the SSE hot path even when only_agy_bridge_clients == true
            // because `tracked_bridge_requests` has its own shared RwLock.
            let tracked = if cfg.only_agy_bridge_clients
                && !is_agy_bridge_request(req.request_headers.as_ref())
            {
                rt.is_tracked_bridge_request(&req.request_id)
            } else {
                false
            };
            match parity::intercept_stream_chunk(&req, &cfg, tracked) {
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
            if cfg.prefer_isolated_proxy_auths && has_multiple_antigravity_candidates(&req) {
                rt.refresh_isolation_cache_if_stale(&cfg);
            }
            let (resp, maybe_warn) =
                rt.with_advisor(|advisor| advisor.pick_session_binding(&req, &cfg));
            if let Some(warn_msg) = maybe_warn {
                host_log("warn", &warn_msg, None, None);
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
            rt.with_advisor(|advisor| advisor.record_usage(&record));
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
    let prefix_len = body.len().min(512);
    let prefix = &body[..prefix_len];
    let has = |needle: &[u8]| prefix.windows(needle.len()).any(|w| w == needle);
    has(b"\"models\"") || has(b"\"name\":\"models/") || has(b"\"name\": \"models/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{HeaderMap, HostAuthFileEntry};
    use crate::advisor::{AuthIsolationProfile, build_isolation_profiles_from_entries, redact_proxy_host};
    use crate::catalog::{infer_thinking_support, rewrite_model_list_bytes, wildcard_match};
    use crate::management::is_valid_proxy_setting;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use serde_json::Value;
    use std::collections::HashSet;

    fn decode_envelope(raw: &[u8]) -> Value {
        serde_json::from_slice(raw).expect("valid rpc envelope json")
    }

    #[test]
    fn register_returns_schema_v15_and_zero_copy_capabilities() {
        let rt = PluginRuntime::default();
        let yaml = b"inject_thinking_metadata: true\nmax_in_flight_per_auth: 3\n";
        let req = json!({
            "config_yaml": BASE64.encode(yaml),
            "schema_version": 15,
        });
        let raw = dispatch_with_runtime(
            &rt,
            METHOD_PLUGIN_REGISTER,
            &serde_json::to_vec(&req).expect("encode req"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        assert_eq!(env["result"]["schema_version"], 15);
        assert_eq!(env["result"]["metadata"]["Name"], PLUGIN_NAME);
        assert_eq!(
            env["result"]["capabilities"]["request_interceptor_omit_body_before"],
            true
        );
        assert_eq!(
            env["result"]["capabilities"]["response_stream_interceptor"],
            true
        );
        assert_eq!(
            env["result"]["capabilities"]["session_binding_advisor"],
            true
        );
        assert_eq!(
            env["result"]["capabilities"]["session_binding_outcome_observer"],
            true
        );
        assert_eq!(rt.config_snapshot().max_in_flight_per_auth, 3);
    }

    #[test]
    fn register_negotiates_schema_v13_for_cpa_v8_1_28_hosts() {
        let rt = PluginRuntime::default();
        let req = json!({
            "config_yaml": BASE64.encode(b"inject_thinking_metadata: true\n"),
            "schema_version": 13,
        });
        let raw = dispatch_with_runtime(
            &rt,
            METHOD_PLUGIN_REGISTER,
            &serde_json::to_vec(&req).expect("encode req"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        assert_eq!(env["result"]["schema_version"], 13);
        assert_eq!(rt.negotiated_schema(), 13);
        assert_eq!(
            env["result"]["capabilities"]["response_interceptor_omit_request_bodies"],
            true
        );
        assert!(env["result"]["capabilities"].get("session_binding_advisor").is_none());
        assert!(
            env["result"]["capabilities"]
                .get("session_binding_outcome_observer")
                .is_none()
        );
    }

    #[test]
    fn model_list_enriches_google_thinking_and_filters_patterns() {
        let input = json!({
            "models": [
                {
                    "name": "models/gemini-4-neon-xhigh",
                    "displayName": "gemini-4-neon-xhigh",
                    "supportedGenerationMethods": ["generateContent"]
                },
                {
                    "name": "models/gpt-oss-120b-medium",
                    "displayName": "gpt-oss-120b-medium"
                },
                {
                    "name": "models/legacy-hidden-1",
                    "displayName": "legacy-hidden-1"
                }
            ]
        });
        let cfg = PluginConfig {
            exclude_model_patterns: vec!["*hidden*".to_string()],
            ..PluginConfig::default()
        };

        let resp = rewrite_model_list_bytes(
            &serde_json::to_vec(&input).expect("encode"),
            &cfg,
            None,
        )
        .expect("should rewrite model list");

        let rewritten: Value =
            serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
        let models = rewritten["models"].as_array().expect("models array");
        assert_eq!(models.len(), 2);
        assert_eq!(models[0]["name"], "models/gemini-4-neon-xhigh");
        assert_eq!(models[0]["displayName"], "Gemini 4 Neon");
        assert_eq!(models[0]["thinking"], true);
        assert_eq!(models[0]["inputTokenLimit"], 1_048_576);
        assert_eq!(models[0]["outputTokenLimit"], 65_536);
        assert_eq!(models[1]["name"], "models/gpt-oss-120b-medium");
        assert_eq!(models[1]["thinking"], false);
    }

    #[test]
    fn model_list_provider_filter_restricts_models_when_provided() {
        let input = json!({
            "models": [
                { "name": "models/gemini-3-flash" },
                { "name": "models/codex-only-model" }
            ]
        });
        let allowed: HashSet<String> = ["gemini-3-flash".to_string()].into_iter().collect();
        let resp = rewrite_model_list_bytes(
            &serde_json::to_vec(&input).expect("encode"),
            &PluginConfig::default(),
            Some(&allowed),
        )
        .expect("rewrite");
        let parsed: Value =
            serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
        let models = parsed["models"].as_array().expect("array");
        assert_eq!(models.len(), 1);
        assert_eq!(models[0]["name"], "models/gemini-3-flash");
        assert_eq!(models[0]["thinking"], true);
    }

    #[test]
    fn request_before_promotes_conversation_id_and_clears_bridge_headers() {
        let rt = PluginRuntime::default();
        let mut headers = HeaderMap::new();
        headers.insert(
            "X-Conversation-Id".to_string(),
            vec!["conv-42".to_string()],
        );
        headers.insert(
            "X-Parent-Session-Id".to_string(),
            vec!["conv-42".to_string()],
        );
        headers.insert(
            "X-Agy-Bridge-Client".to_string(),
            vec!["agy-bridge/1.0.16".to_string()],
        );
        let req = json!({
            "RequestID": "req-1",
            "SourceFormat": "gemini",
            "Headers": headers,
        });
        let raw = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_BEFORE,
            &serde_json::to_vec(&req).expect("encode"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        assert_eq!(env["result"]["Headers"]["X-Session-Id"][0], "conv-42");
        let cleared = env["result"]["ClearHeaders"].as_array().expect("cleared");
        assert!(cleared.iter().any(|v| v == "X-Parent-Session-Id"));
        assert!(cleared.iter().any(|v| v == "X-Agy-Bridge-Client"));
        assert!(rt.is_tracked_bridge_request("req-1"));
    }

    #[test]
    fn stream_chunk_strips_cpa_usage_metadata_while_preserving_thought_signature() {
        let rt = PluginRuntime::default();
        let sse = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"plan\",\"thoughtSignature\":\"sig_abc_123\"}]}}],",
            "\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":5},",
            "\"cpaUsageMetadata\":{\"provider\":\"antigravity\"}}\n\n"
        );
        let req = json!({
            "RequestID": "req-stream-1",
            "SourceFormat": "gemini",
            "ChunkIndex": 0,
            "Body": BASE64.encode(sse.as_bytes()),
        });
        let raw = dispatch_with_runtime(
            &rt,
            METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
            &serde_json::to_vec(&req).expect("encode"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        let decoded = BASE64
            .decode(env["result"]["Body"].as_str().expect("base64 body"))
            .expect("decode base64");
        let text = String::from_utf8(decoded).expect("utf8");
        assert!(!text.contains("cpaUsageMetadata"));
        assert!(text.contains("sig_abc_123"));
        assert!(text.contains("usageMetadata"));
        assert!(text.ends_with("\n\n"));
    }

    #[test]
    fn stream_chunk_fast_path_skips_clean_chunks() {
        let rt = PluginRuntime::default();
        let clean_sse = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello\"}]}}]}\n\n";
        let req = json!({
            "RequestID": "req-stream-2",
            "SourceFormat": "gemini",
            "ChunkIndex": 1,
            "Body": BASE64.encode(clean_sse.as_bytes()),
        });
        let raw = dispatch_with_runtime(
            &rt,
            METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
            &serde_json::to_vec(&req).expect("encode"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        assert!(env["result"].get("Body").is_none());
    }

    #[test]
    fn advisor_prefers_isolated_proxy_and_spreads_new_sessions() {
        let rt = PluginRuntime::default();
        rt.with_advisor(|advisor| {
            advisor.set_isolation_profiles_for_test(vec![
                AuthIsolationProfile {
                    id: "auth-shared".to_string(),
                    auth_index: "1".to_string(),
                    name: "auth-shared.json".to_string(),
                    provider: "antigravity".to_string(),
                    label: String::new(),
                    email: String::new(),
                    status: "active".to_string(),
                    disabled: false,
                    unavailable: false,
                    priority: 0,
                    has_proxy: false,
                    proxy_invalid: false,
                    proxy_host: String::new(),
                    proxy_shared_count: 0,
                    proxy_shared_with: Vec::new(),
                    user_agent: String::new(),
                    user_agent_unique: false,
                    isolation_status: "missing_proxy".to_string(),
                },
                AuthIsolationProfile {
                    id: "auth-isolated-a".to_string(),
                    auth_index: "2".to_string(),
                    name: "auth-isolated-a.json".to_string(),
                    provider: "antigravity".to_string(),
                    label: String::new(),
                    email: String::new(),
                    status: "active".to_string(),
                    disabled: false,
                    unavailable: false,
                    priority: 0,
                    has_proxy: true,
                    proxy_invalid: false,
                    proxy_host: "socks5://1.2.3.4:1080".to_string(),
                    proxy_shared_count: 0,
                    proxy_shared_with: Vec::new(),
                    user_agent: "antigravity/hub/2.40.0 (aidev_client; os_type=darwin; arch=arm64; cl=1042482837)".to_string(),
                    user_agent_unique: true,
                    isolation_status: "isolated".to_string(),
                },
                AuthIsolationProfile {
                    id: "auth-isolated-b".to_string(),
                    auth_index: "3".to_string(),
                    name: "auth-isolated-b.json".to_string(),
                    provider: "antigravity".to_string(),
                    label: String::new(),
                    email: String::new(),
                    status: "active".to_string(),
                    disabled: false,
                    unavailable: false,
                    priority: 0,
                    has_proxy: true,
                    proxy_invalid: false,
                    proxy_host: "socks5://5.6.7.8:1080".to_string(),
                    proxy_shared_count: 0,
                    proxy_shared_with: Vec::new(),
                    user_agent: "antigravity/hub/2.40.0 (aidev_client; os_type=windows; arch=amd64; cl=1042482837)".to_string(),
                    user_agent_unique: true,
                    isolation_status: "isolated".to_string(),
                },
            ]);
        });

        let pick1 = json!({
            "Options": { "Metadata": { "selection_id": "sel-1" } },
            "Candidates": [
                { "ID": "auth-shared", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-a", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-b", "Provider": "antigravity", "Priority": 0 }
            ]
        });
        let raw1 = dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&pick1).expect("encode"),
        );
        let env1 = decode_envelope(&raw1);
        assert_eq!(env1["result"]["Handled"], true);
        let chosen1 = env1["result"]["AuthID"].as_str().expect("auth id").to_string();
        assert!(chosen1 == "auth-isolated-a" || chosen1 == "auth-isolated-b");

        // Report applied outcome for sel-1
        let outcome = json!({
            "provider": "antigravity",
            "result": "applied",
            "selection_id": "sel-1"
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_SESSION_BINDING_OUTCOME,
            &serde_json::to_vec(&outcome).expect("encode"),
        );
        assert_eq!(rt.with_advisor(|a| a.total_outcomes_applied), 1);

        // Second session immediately after should spread to the OTHER isolated credential!
        let pick2 = json!({
            "Options": { "Metadata": { "selection_id": "sel-2" } },
            "Candidates": [
                { "ID": "auth-shared", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-a", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-b", "Provider": "antigravity", "Priority": 0 }
            ]
        });
        let raw2 = dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&pick2).expect("encode"),
        );
        let env2 = decode_envelope(&raw2);
        let chosen2 = env2["result"]["AuthID"].as_str().expect("auth id").to_string();
        assert_ne!(chosen1, chosen2);
        assert!(chosen2 == "auth-isolated-a" || chosen2 == "auth-isolated-b");
    }

    #[test]
    fn isolation_audit_detects_shared_proxies_and_redacts_credentials() {
        use crate::advisor::proxy_route_key;

        // Unconditional username masking prevents short token-as-username leaks:
        assert_eq!(
            redact_proxy_host("socks5://alice:secret@10.0.0.1:1080"),
            "socks5://al***@10.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_host("socks5://w38:secret@10.0.0.1:1080"),
            "socks5://***@10.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_host("http://10.0.0.1:8080"),
            "http://10.0.0.1:8080"
        );
        assert_eq!(
            redact_proxy_host("http://super_secret_api_token_12345:pw@PROXY.EXAMPLE.COM:8080"),
            "http://su***@proxy.example.com:8080"
        );
        assert!(is_valid_proxy_setting("socks5h://u:p@1.2.3.4:1080"));
        assert!(!is_valid_proxy_setting("ftp://1.2.3.4:21"));
        // Portless SOCKS5 and port 0 fail open in CPA -> must be rejected as invalid!
        assert!(!is_valid_proxy_setting("socks5://1.2.3.4"));
        assert!(!is_valid_proxy_setting("socks5h://u:p@1.2.3.4"));
        assert!(!is_valid_proxy_setting("http://1.2.3.4:0"));
        assert!(!is_valid_proxy_setting("socks5://01.2.3.4:1080"));
        assert!(!is_valid_proxy_setting("socks5://127.1:1080"));
        assert_eq!(redact_proxy_host("socks5://1.2.3.4"), "<invalid-proxy-url>");

        // Canonical proxy_route_key unifies socks5/socks5h, default ports, trailing dots, IPv6-mapped IPv4, case:
        assert_eq!(
            proxy_route_key("socks5://User1:p1@1.2.3.4:1080"),
            proxy_route_key("socks5h://user1:p2@[::ffff:1.2.3.4]:1080")
        );
        assert_eq!(
            proxy_route_key("http://proxy.example.com.:80"),
            proxy_route_key("http://PROXY.EXAMPLE.COM")
        );
        // Sticky proxies with `%3A` inside username when a real password exists remain distinct:
        assert_ne!(
            proxy_route_key("http://cust%3Asess1:pw@proxy.example.com:8080"),
            proxy_route_key("http://cust%3Asess2:pw@proxy.example.com:8080")
        );

        // Malformed URLs, `#` fragment password confusion, `%3A` encoded credentials, and queries never leak secrets:
        assert_eq!(
            redact_proxy_host("http://alice:54321#abc@proxy.example.com:8080"),
            "<invalid-proxy-url>"
        );
        assert!(!is_valid_proxy_setting("http://alice:54321#abc@proxy.example.com:8080"));
        assert_eq!(
            redact_proxy_host("socks5://user:supersecret_no_at_sign"),
            "<invalid-proxy-url>"
        );
        assert_eq!(
            redact_proxy_host("not-a-url-secret-token"),
            "<invalid-proxy-url>"
        );
        assert_eq!(
            redact_proxy_host("http://user:pw@bad host:8080"),
            "<invalid-proxy-url>"
        );
        assert_eq!(
            redact_proxy_host("socks5://alice%3Asupersecretpw@10.0.0.1:1080"),
            "socks5://al***@10.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_host("socks5://alice%2525253Asupersecretpw@10.0.0.1:1080"),
            "socks5://al***@10.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_host("socks5://alice%3Apw@proxy%3Asecret:1080"),
            "<invalid-proxy-url>"
        );
        assert_eq!(
            redact_proxy_host("http:\\\\alice:pw@10.0.0.1:8080"),
            "<invalid-proxy-url>"
        );
        assert_eq!(
            redact_proxy_host("http://proxy.example.com:8080/path?token=leak"),
            "<invalid-proxy-url>"
        );
        assert!(!is_valid_proxy_setting("http://proxy.example.com:8080/path?token=leak"));

        let entries = vec![
            HostAuthFileEntry {
                id: "a.json".to_string(),
                auth_index: "idx-a".to_string(),
                name: "a.json".to_string(),
                provider: "antigravity".to_string(),
                ..Default::default()
            },
            HostAuthFileEntry {
                id: "b.json".to_string(),
                auth_index: "idx-b".to_string(),
                name: "b.json".to_string(),
                provider: "antigravity".to_string(),
                ..Default::default()
            },
            HostAuthFileEntry {
                id: "c.json".to_string(),
                auth_index: "idx-c".to_string(),
                name: "c.json".to_string(),
                provider: "antigravity".to_string(),
                ..Default::default()
            },
            HostAuthFileEntry {
                id: "d.json".to_string(),
                auth_index: "idx-d".to_string(),
                name: "d.json".to_string(),
                provider: "antigravity".to_string(),
                ..Default::default()
            },
        ];

        let fetch = |idx: &str| match idx {
            // a and b share the exact same proxy route (same username on same gateway)
            "idx-a" => Some(json!({
                "proxy_url": "http://shared_user:p1@9.9.9.9:8080",
                "user_agent": "antigravity/hub/2.40.0 (aidev_client; os_type=darwin; arch=arm64; cl=1042482837)"
            })),
            "idx-b" => Some(json!({
                "proxy_url": "http://SHARED_USER:p2@9.9.9.9:8080",
                "user_agent": "antigravity/hub/2.40.0 (aidev_client; os_type=windows; arch=amd64; cl=1042482837)"
            })),
            // c and d share a multi-exit SOCKS5 gateway host but have distinct routing usernames (w38 vs w41)
            "idx-c" => Some(json!({
                "proxy_url": "socks5://w38:secret1@192.168.1.120:1080",
                "user_agent": "antigravity/hub/2.40.0 (aidev_client; os_type=linux; arch=amd64; cl=1042482837)"
            })),
            "idx-d" => Some(json!({
                "proxy_url": "socks5h://w41:secret2@192.168.1.120:1080",
                "user_agent": ""
            })),
            _ => None,
        };

        // Default mode (require_per_auth_ua = false): delegating UA to CPA native user-agent-platform counts as isolated.
        let profiles =
            build_isolation_profiles_from_entries(&entries, false, fetch).expect("audit");

        assert_eq!(profiles[0].proxy_host, "http://sh***@9.9.9.9:8080");
        assert_eq!(profiles[0].isolation_status, "shared_proxy");
        assert_eq!(profiles[0].proxy_shared_count, 1);
        assert_eq!(profiles[0].proxy_shared_with, vec!["b.json"]);
        assert!(profiles[0].user_agent_unique);

        assert_eq!(profiles[2].proxy_host, "socks5://***@192.168.1.120:1080");
        assert!(profiles[2].proxy_shared_with.is_empty());
        assert_eq!(profiles[2].isolation_status, "isolated");

        assert_eq!(profiles[3].proxy_host, "socks5h://***@192.168.1.120:1080");
        assert!(profiles[3].proxy_shared_with.is_empty());
        assert_eq!(profiles[3].isolation_status, "isolated");

        // Strict per-auth UA mode (require_per_auth_ua = true): empty UA is flagged as missing_user_agent.
        let strict_profiles =
            build_isolation_profiles_from_entries(&entries, true, fetch).expect("strict audit");
        assert_eq!(strict_profiles[3].isolation_status, "missing_user_agent");
    }

    #[test]
    fn wildcard_and_thinking_inference_work() {
        assert!(wildcard_match("gemini-*", "gemini-4-neon-xhigh"));
        assert!(!wildcard_match("claude-*", "gemini-4-neon-xhigh"));
        assert!(infer_thinking_support("gemini-3.5-pro"));
        assert!(!infer_thinking_support("gemini-2.0-flash"));
        assert!(!infer_thinking_support("text-embedding-004"));
    }

    #[test]
    fn execution_response_strips_internal_usage_and_fills_model_version() {
        let rt = PluginRuntime::default();
        let body = json!({
            "candidates": [{
                "content": {
                    "parts": [
                        { "thought": true, "text": "step", "thoughtSignature": "sig-keep-me" },
                        { "text": "answer" }
                    ]
                }
            }],
            "usageMetadata": { "promptTokenCount": 5, "candidatesTokenCount": 7 },
            "cpaUsageMetadata": { "internal": true }
        });
        let req = json!({
            "Kind": "execution",
            "RequestID": "exec-1",
            "SourceFormat": "gemini",
            "Model": "models/gemini-4-neon-xhigh",
            "Body": BASE64.encode(serde_json::to_vec(&body).expect("encode")),
        });
        let raw = dispatch_with_runtime(
            &rt,
            METHOD_RESPONSE_INTERCEPT_AFTER,
            &serde_json::to_vec(&req).expect("encode"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        let decoded = BASE64
            .decode(env["result"]["Body"].as_str().expect("body"))
            .expect("base64");
        let parsed: Value = serde_json::from_slice(&decoded).expect("json");
        assert!(parsed.get("cpaUsageMetadata").is_none());
        assert_eq!(parsed["modelVersion"], "gemini-4-neon-xhigh");
        assert_eq!(
            parsed["candidates"][0]["content"]["parts"][0]["thoughtSignature"],
            "sig-keep-me"
        );
    }

    #[test]
    fn advisor_avoids_overloaded_and_recently_failed_credentials() {
        let rt = PluginRuntime::default();
        rt.set_config(PluginConfig {
            max_in_flight_per_auth: 1,
            ..PluginConfig::default()
        });

        // Mark auth-1 as currently having 1 in-flight request
        let after_req = json!({
            "RequestID": "inflight-1",
            "Metadata": { "selected_auth_id": "auth-1" }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&after_req).expect("encode"),
        );

        // Mark auth-2 as recently returning 429
        let failed_usage = json!({
            "AuthID": "auth-2",
            "Failed": true,
            "Failure": { "StatusCode": 429 }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_USAGE_HANDLE,
            &serde_json::to_vec(&failed_usage).expect("encode"),
        );

        let pick = json!({
            "Candidates": [
                { "ID": "auth-1", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-2", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-3", "Provider": "antigravity", "Priority": 0 }
            ]
        });
        let raw = dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&pick).expect("encode"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["result"]["Handled"], true);
        assert_eq!(env["result"]["AuthID"], "auth-3");

        // Completing inflight-1 drops in-flight count back to 0
        let complete = json!({
            "RequestID": "inflight-1",
            "Outcome": "succeeded",
            "StatusCode": 200
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_COMPLETE,
            &serde_json::to_vec(&complete).expect("encode"),
        );
        assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 0);
    }

    #[test]
    fn management_routes_and_public_resource_respond_cleanly() {
        let rt = PluginRuntime::default();
        let reg = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_MANAGEMENT_REGISTER,
            b"{}",
        ));
        assert_eq!(reg["ok"], true);
        assert_eq!(reg["result"]["routes"].as_array().expect("routes").len(), 2);
        assert_eq!(
            reg["result"]["resources"].as_array().expect("resources").len(),
            1
        );

        // `profiles/apply` was removed so the plugin is strictly read-only toward CPA auth files.
        let apply_req = json!({
            "Method": "POST",
            "Path": "/v0/management/agy-bridge/profiles/apply"
        });
        let apply_env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_MANAGEMENT_HANDLE,
            &serde_json::to_vec(&apply_req).expect("encode"),
        ));
        assert_eq!(apply_env["result"]["StatusCode"], 404);

        let rec_req = json!({
            "Method": "GET",
            "Path": "/v0/management/agy-bridge/recommended-config"
        });
        let rec_env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_MANAGEMENT_HANDLE,
            &serde_json::to_vec(&rec_req).expect("encode"),
        ));
        assert_eq!(rec_env["result"]["StatusCode"], 200);
        let rec_body = BASE64
            .decode(rec_env["result"]["Body"].as_str().expect("body"))
            .expect("base64");
        let rec_json: Value = serde_json::from_slice(&rec_body).expect("json");
        assert!(
            rec_json["yaml"]
                .as_str()
                .expect("yaml")
                .contains("session-affinity-subagents:")
        );

        let res_req = json!({
            "Method": "GET",
            "Path": "/v0/resource/plugins/agy-bridge-plugin/status"
        });
        let res_env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_MANAGEMENT_HANDLE,
            &serde_json::to_vec(&res_req).expect("encode"),
        ));
        assert_eq!(res_env["result"]["StatusCode"], 200);
        let html = String::from_utf8(
            BASE64
                .decode(res_env["result"]["Body"].as_str().expect("body"))
                .expect("base64"),
        )
        .expect("utf8");
        assert!(html.contains("agy-bridge-plugin"));
        assert!(html.contains("/v0/management/agy-bridge/status"));
    }

    #[test]
    fn concurrent_64_thread_sse_and_lifecycle_stress_test() {
        let rt = Arc::new(PluginRuntime::default());
        let clean_b64 = BASE64.encode(
            b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"chunk\"}]}}]}\n\n",
        );
        let dirty_b64 = BASE64.encode(
            b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"final\"}]}}],\"cpaUsageMetadata\":{\"x\":1}}\n\n",
        );

        let mut handles = Vec::new();
        for tid in 0..64usize {
            let rt_clone = Arc::clone(&rt);
            let clean = clean_b64.clone();
            let dirty = dirty_b64.clone();
            handles.push(std::thread::spawn(move || {
                let auth_id = format!("auth-{}", tid % 5);
                let req_id = format!("stress-req-{tid}");

                let before = json!({
                    "RequestID": req_id,
                    "SourceFormat": "gemini",
                    "Headers": { "X-Session-Id": [format!("sess-{tid}")], "X-Agy-Bridge-Client": ["agy-bridge/1.0.17"] }
                });
                let env_b = decode_envelope(&dispatch_with_runtime(
                    &rt_clone,
                    METHOD_REQUEST_INTERCEPT_BEFORE,
                    &serde_json::to_vec(&before).expect("encode"),
                ));
                assert_eq!(env_b["ok"], true);

                let after = json!({
                    "RequestID": req_id,
                    "Metadata": { "selected_auth_id": auth_id }
                });
                let env_a = decode_envelope(&dispatch_with_runtime(
                    &rt_clone,
                    METHOD_REQUEST_INTERCEPT_AFTER,
                    &serde_json::to_vec(&after).expect("encode"),
                ));
                assert_eq!(env_a["ok"], true);

                for idx in 0..40i32 {
                    let body = if idx == 39 { &dirty } else { &clean };
                    let chunk = json!({
                        "RequestID": req_id,
                        "SourceFormat": "gemini",
                        "ChunkIndex": idx,
                        "Body": body,
                    });
                    let env_c = decode_envelope(&dispatch_with_runtime(
                        &rt_clone,
                        METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
                        &serde_json::to_vec(&chunk).expect("encode"),
                    ));
                    assert_eq!(env_c["ok"], true);
                    if idx == 39 {
                        let out = String::from_utf8(
                            BASE64
                                .decode(env_c["result"]["Body"].as_str().expect("body"))
                                .expect("b64"),
                        )
                        .expect("utf8");
                        assert!(!out.contains("cpaUsageMetadata"));
                    } else {
                        assert!(env_c["result"].get("Body").is_none());
                    }
                }

                let usage = json!({
                    "RequestID": req_id,
                    "AuthID": auth_id,
                    "Failed": false,
                });
                let env_u = decode_envelope(&dispatch_with_runtime(
                    &rt_clone,
                    METHOD_USAGE_HANDLE,
                    &serde_json::to_vec(&usage).expect("encode"),
                ));
                assert_eq!(env_u["ok"], true);

                let complete = json!({
                    "RequestID": req_id,
                    "Outcome": "succeeded",
                    "StatusCode": 200,
                });
                let env_end = decode_envelope(&dispatch_with_runtime(
                    &rt_clone,
                    METHOD_REQUEST_COMPLETE,
                    &serde_json::to_vec(&complete).expect("encode"),
                ));
                assert_eq!(env_end["ok"], true);

                if tid % 8 == 0 {
                    let res_req = json!({
                        "Method": "GET",
                        "Path": "/v0/resource/plugins/agy-bridge-plugin/status"
                    });
                    let env_m = decode_envelope(&dispatch_with_runtime(
                        &rt_clone,
                        METHOD_MANAGEMENT_HANDLE,
                        &serde_json::to_vec(&res_req).expect("encode"),
                    ));
                    assert_eq!(env_m["ok"], true);
                    assert_eq!(env_m["result"]["StatusCode"], 200);
                }
            }));
        }

        for h in handles {
            h.join().expect("stress thread panicked");
        }

        let (total_in_flight, total_reqs) = rt.with_advisor(|advisor| {
            let in_flight: usize = advisor.auth_stats.values().map(|s| s.in_flight).sum();
            let reqs: u64 = advisor.auth_stats.values().map(|s| s.total_requests).sum();
            (in_flight, reqs)
        });
        assert_eq!(total_in_flight, 0);
        assert_eq!(total_reqs, 64);
    }

    #[test]
    fn outcome_correlates_in_both_arrival_orders_without_pick_metadata() {
        let rt = PluginRuntime::default();

        // Order A (real CPA v8.1.29): `session_binding.outcome` arrives BEFORE `request.intercept_after`.
        let outcome_a = json!({
            "provider": "antigravity",
            "result": "applied",
            "selection_id": "sel-cpa-1"
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_SESSION_BINDING_OUTCOME,
            &serde_json::to_vec(&outcome_a).expect("encode"),
        );
        let after_a = json!({
            "RequestID": "req-a",
            "Metadata": {
                "selected_auth_id": "auth-alpha",
                "selection_id": "sel-cpa-1"
            }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&after_a).expect("encode"),
        );
        // Subsequent usage event with the same selection_id must not double-count.
        let usage_a = json!({
            "RequestID": "req-a",
            "SelectionID": "sel-cpa-1",
            "AuthID": "auth-alpha",
            "Failed": false
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_USAGE_HANDLE,
            &serde_json::to_vec(&usage_a).expect("encode"),
        );

        // Order B: `usage.handle` arrives BEFORE `session_binding.outcome`.
        let usage_b = json!({
            "RequestID": "req-b",
            "SelectionID": "sel-cpa-2",
            "AuthID": "auth-beta",
            "Failed": false
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_USAGE_HANDLE,
            &serde_json::to_vec(&usage_b).expect("encode"),
        );
        let outcome_b = json!({
            "provider": "antigravity",
            "result": "applied",
            "selection_id": "sel-cpa-2"
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_SESSION_BINDING_OUTCOME,
            &serde_json::to_vec(&outcome_b).expect("encode"),
        );

        rt.with_advisor(|a| {
            assert_eq!(a.total_outcomes_applied, 2);
            assert_eq!(a.auth_stats["auth-alpha"].bindings_applied, 1);
            assert_eq!(a.auth_stats["auth-beta"].bindings_applied, 1);
        });
    }

    #[test]
    fn inflight_eviction_retry_and_single_failure_counting_are_exact() {
        let rt = PluginRuntime::default();

        // 1. Track a request, then simulate duplicate `before` on retry: must preserve auth_id & bridge flag.
        let before1 = json!({
            "RequestID": "req-retry",
            "Headers": { "X-Agy-Bridge-Client": ["agy-bridge/1.0.18"] }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_BEFORE,
            &serde_json::to_vec(&before1).expect("encode"),
        );
        let after1 = json!({
            "RequestID": "req-retry",
            "Metadata": { "selected_auth_id": "auth-1" }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&after1).expect("encode"),
        );
        let before2 = json!({
            "RequestID": "req-retry",
            "Headers": {}
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_BEFORE,
            &serde_json::to_vec(&before2).expect("encode"),
        );
        assert!(rt.is_tracked_bridge_request("req-retry"));
        assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 1);

        // 2. Empty RequestID on `after` must NOT leak in_flight.
        let empty_after = json!({
            "RequestID": "",
            "Metadata": { "selected_auth_id": "auth-1" }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&empty_after).expect("encode"),
        );
        assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 1);

        // 3. TTL eviction of req-retry must decrement in_flight back to 0.
        rt.with_advisor(|a| a.expire_active_request_for_test("req-retry"));
        assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 0);

        // 4. Completing an already-evicted request must NOT steal in_flight from a live sibling stream
        //    and must NOT double-count failures alongside `usage.handle`.
        let sibling_after = json!({
            "RequestID": "req-sibling",
            "Metadata": { "selected_auth_id": "auth-1" }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&sibling_after).expect("encode"),
        );
        let stale_complete = json!({
            "RequestID": "req-retry",
            "Outcome": "failed",
            "StatusCode": 429,
            "Metadata": { "selected_auth_id": "auth-1" }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_COMPLETE,
            &serde_json::to_vec(&stale_complete).expect("encode"),
        );
        let failed_usage = json!({
            "RequestID": "req-retry",
            "AuthID": "auth-1",
            "Failed": true,
            "Failure": { "StatusCode": 429 }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_USAGE_HANDLE,
            &serde_json::to_vec(&failed_usage).expect("encode"),
        );
        rt.with_advisor(|a| {
            assert_eq!(a.auth_stats["auth-1"].in_flight, 1);
            assert_eq!(
                a.auth_stats["auth-1"].recent_failure_count_ro(std::time::Instant::now()),
                1
            );
        });
    }

    #[test]
    fn advisor_does_not_invert_higher_priority_non_antigravity_candidate() {
        let rt = PluginRuntime::default();
        let pick = json!({
            "Candidates": [
                { "ID": "codex-high", "Provider": "codex", "Priority": 10 },
                { "ID": "agy-a", "Provider": "antigravity", "Priority": 0 },
                { "ID": "agy-b", "Provider": "antigravity", "Priority": 0 }
            ]
        });
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&pick).expect("encode"),
        ));
        assert_eq!(env["result"]["Handled"], false);
    }

    #[test]
    fn request_before_strips_all_x_agy_bridge_headers_including_empty() {
        let rt = PluginRuntime::default();
        let mut headers = HeaderMap::new();
        headers.insert("X-Agy-Bridge".to_string(), vec!["1".to_string()]);
        headers.insert("x-agy-bridge-custom".to_string(), vec!["".to_string()]);
        headers.insert(
            "X-Agy-Bridge-Version".to_string(),
            vec!["1.0.18".to_string()],
        );
        headers.insert("X-Agy-Bridge-Client".to_string(), vec!["agy".to_string()]);
        let req = json!({
            "RequestID": "req-strip",
            "SourceFormat": "gemini",
            "Headers": headers
        });
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_BEFORE,
            &serde_json::to_vec(&req).expect("encode"),
        ));
        let cleared: HashSet<&str> = env["result"]["ClearHeaders"]
            .as_array()
            .expect("cleared")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(cleared.contains("X-Agy-Bridge"));
        assert!(cleared.contains("x-agy-bridge-custom"));
        assert!(cleared.contains("X-Agy-Bridge-Version"));
        assert!(cleared.contains("X-Agy-Bridge-Client"));
    }

    #[test]
    fn catalog_backfills_unlisted_models_null_fields_and_thinking_edge_cases() {
        let input = json!({
            "models": [
                {
                    "name": "models/claude-haiku-4-5",
                    "supportedGenerationMethods": ["generateContent"],
                    "supportedOutputModalities": null
                },
                {
                    "name": "models/gemini-2.0-flash-thinking-exp",
                    "supportedGenerationMethods": ["generateContent"]
                },
                {
                    "name": "models/gemini-3-pro-image-preview",
                    "supportedGenerationMethods": ["generateContent"]
                },
                {
                    "name": "models/text-embedding-004"
                }
            ]
        });
        let resp = rewrite_model_list_bytes(
            &serde_json::to_vec(&input).expect("encode"),
            &PluginConfig::default(),
            None,
        )
        .expect("should rewrite");
        let parsed: Value =
            serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
        let models = parsed["models"].as_array().expect("models");

        assert_eq!(models[0]["thinking"], true);
        assert_eq!(models[0]["supportedOutputModalities"], json!(["text"]));
        assert_eq!(
            models[0]["supportedGenerationMethods"],
            json!(["generateContent", "streamGenerateContent", "countTokens"])
        );

        assert_eq!(models[1]["thinking"], true);
        assert_eq!(models[1]["supportedOutputModalities"], json!(["text"]));

        assert_eq!(
            models[2]["supportedOutputModalities"],
            json!(["text", "image"])
        );

        assert_eq!(models[3]["thinking"], false);
        assert_eq!(
            models[3]["supportedGenerationMethods"],
            json!(["embedContent"])
        );

        // Additional thinking heuristics
        assert!(infer_thinking_support("gpt-5.2"));
        assert!(infer_thinking_support("grok-4-fast"));
        assert!(infer_thinking_support("kimi-k2"));
        assert!(infer_thinking_support("o3-mini"));
        assert!(!infer_thinking_support("o100-custom"));

        // Fail-closed provider filter: Some(empty) removes all models.
        let empty_allowed = HashSet::new();
        let filtered = rewrite_model_list_bytes(
            &serde_json::to_vec(&input).expect("encode"),
            &PluginConfig::default(),
            Some(&empty_allowed),
        )
        .expect("filtered");
        let filtered_json: Value =
            serde_json::from_slice(filtered.body.as_deref().expect("body")).expect("json");
        assert_eq!(filtered_json["models"].as_array().expect("arr").len(), 0);
    }

    #[test]
    fn stream_chunk_backfills_model_version_handles_multiline_sse_and_preserves_suffix() {
        let rt = PluginRuntime::default();

        // 1. Missing `modelVersion` on SSE chunk with `Model` set -> backfills modelVersion.
        let sse = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}\r\n\r\n";
        let req = json!({
            "RequestID": "req-mv-1",
            "SourceFormat": "gemini",
            "Model": "models/gemini-3-flash",
            "ChunkIndex": 0,
            "Body": BASE64.encode(sse.as_bytes()),
        });
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
            &serde_json::to_vec(&req).expect("encode"),
        ));
        let out = String::from_utf8(
            BASE64
                .decode(env["result"]["Body"].as_str().expect("body"))
                .expect("b64"),
        )
        .expect("utf8");
        assert!(out.contains("\"modelVersion\":\"gemini-3-flash\""));
        assert!(out.ends_with("\r\n\r\n"));

        // 2. Multi-line SSE `data:` event with `cpaUsageMetadata`.
        let multi = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]}}],\ndata: \"cpaUsageMetadata\":{\"a\":1}}\n\n";
        let req2 = json!({
            "RequestID": "req-mv-2",
            "SourceFormat": "gemini",
            "Model": "gemini-3-flash",
            "ChunkIndex": 1,
            "Body": BASE64.encode(multi.as_bytes()),
        });
        let env2 = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
            &serde_json::to_vec(&req2).expect("encode"),
        ));
        let out2 = String::from_utf8(
            BASE64
                .decode(env2["result"]["Body"].as_str().expect("body"))
                .expect("b64"),
        )
        .expect("utf8");
        assert!(!out2.contains("cpaUsageMetadata"));
        assert!(out2.contains("\"modelVersion\":\"gemini-3-flash\""));
        assert!(out2.ends_with("\n\n"));

        // 3. Raw JSON array chunk preserves trailing `\r\n\r\n`.
        let raw_arr = "[{\"candidates\":[],\"cpaUsageMetadata\":{}}]\r\n\r\n";
        let req3 = json!({
            "RequestID": "req-mv-3",
            "SourceFormat": "gemini",
            "Model": "gemini-3-flash",
            "ChunkIndex": 2,
            "Body": BASE64.encode(raw_arr.as_bytes()),
        });
        let env3 = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
            &serde_json::to_vec(&req3).expect("encode"),
        ));
        let out3 = String::from_utf8(
            BASE64
                .decode(env3["result"]["Body"].as_str().expect("body"))
                .expect("b64"),
        )
        .expect("utf8");
        assert!(!out3.contains("cpaUsageMetadata"));
        assert!(out3.contains("\"modelVersion\":\"gemini-3-flash\""));
        assert!(out3.ends_with("\r\n\r\n"));
    }

    #[test]
    fn lexical_isolation_tiering_never_falls_back_to_missing_invalid_or_shared_proxy() {
        let rt = PluginRuntime::default();
        rt.set_config(PluginConfig {
            session_spread_window_sec: 600,
            max_in_flight_per_auth: 1,
            prefer_isolated_proxy_auths: true,
            ..PluginConfig::default()
        });
        let make_profile = |id: &str, has_proxy: bool, proxy_invalid: bool, shared: usize, status: &str| {
            AuthIsolationProfile {
                id: id.to_string(),
                auth_index: id.to_string(),
                name: format!("{id}.json"),
                provider: "antigravity".to_string(),
                label: String::new(),
                email: String::new(),
                status: "active".to_string(),
                disabled: false,
                unavailable: false,
                priority: 0,
                has_proxy,
                proxy_invalid,
                proxy_host: String::new(),
                proxy_shared_count: shared,
                proxy_shared_with: Vec::new(),
                user_agent: String::new(),
                user_agent_unique: false,
                isolation_status: status.to_string(),
            }
        };
        rt.with_advisor(|advisor| {
            advisor.set_isolation_profiles_for_test(vec![
                make_profile("auth-missing", false, false, 0, "missing_proxy"),
                make_profile("auth-invalid", false, true, 0, "invalid_proxy"),
                make_profile("auth-shared", true, false, 3, "shared_proxy"),
                make_profile("auth-isolated", true, false, 0, "isolated"),
            ]);
        });

        // Even when `auth-isolated` has in_flight=2 + a recent 429 + was just bound,
        // it MUST still beat missing_proxy, invalid_proxy, and shared_proxy!
        for i in 0..2 {
            let after = json!({
                "RequestID": format!("iso-req-{i}"),
                "Metadata": { "selected_auth_id": "auth-isolated" }
            });
            let _ = dispatch_with_runtime(
                &rt,
                METHOD_REQUEST_INTERCEPT_AFTER,
                &serde_json::to_vec(&after).expect("encode"),
            );
        }
        let fail_usage = json!({
            "AuthID": "auth-isolated",
            "Failed": true,
            "Failure": { "StatusCode": 429 }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_USAGE_HANDLE,
            &serde_json::to_vec(&fail_usage).expect("encode"),
        );

        let pick = json!({
            "Candidates": [
                { "ID": "auth-missing", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-invalid", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-shared", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated", "Provider": "antigravity", "Priority": 0 }
            ]
        });
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&pick).expect("encode"),
        ));
        assert_eq!(env["result"]["Handled"], true);
        assert_eq!(env["result"]["AuthID"], "auth-isolated");

        // Bounded spread penalty check: with 600s spread window, a recently bound healthy isolated auth
        // MUST still beat an isolated auth that just suffered a 401/407 failure!
        rt.with_advisor(|advisor| {
            advisor.set_isolation_profiles_for_test(vec![
                make_profile("iso-a", true, false, 0, "isolated"),
                make_profile("iso-b", true, false, 0, "isolated"),
            ]);
        });
        let fail_407 = json!({
            "AuthID": "iso-b",
            "Failed": true,
            "Failure": { "StatusCode": 407 }
        });
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_USAGE_HANDLE,
            &serde_json::to_vec(&fail_407).expect("encode"),
        );
        // Bind iso-a once, then pick again immediately with 600s spread window:
        let pick_ab = json!({
            "Candidates": [
                { "ID": "iso-a", "Provider": "antigravity", "Priority": 0 },
                { "ID": "iso-b", "Provider": "antigravity", "Priority": 0 }
            ]
        });
        let first = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&pick_ab).expect("encode"),
        ));
        assert_eq!(first["result"]["AuthID"], "iso-a");
        let second = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&pick_ab).expect("encode"),
        ));
        // Spread penalty is bounded to [-3000, -2000], strictly above iso-b's -5000 (407 penalty):
        assert_eq!(second["result"]["AuthID"], "iso-a");
    }

    #[test]
    fn incremental_isolation_cache_skips_unchanged_files_and_retains_on_read_error() {
        use crate::advisor::build_isolation_profiles_incremental;

        let entries = vec![
            HostAuthFileEntry {
                id: "a.json".to_string(),
                auth_index: "idx-a".to_string(),
                name: "a.json".to_string(),
                path: "/auths/a.json".to_string(),
                size: 512,
                modtime: "2026-12-17T00:00:00Z".to_string(),
                provider: "antigravity".to_string(),
                ..Default::default()
            },
            HostAuthFileEntry {
                id: "disabled.json".to_string(),
                auth_index: "idx-dis".to_string(),
                name: "disabled.json".to_string(),
                path: "/auths/disabled.json".to_string(),
                size: 512,
                modtime: "2026-12-17T00:00:00Z".to_string(),
                provider: "antigravity".to_string(),
                disabled: true,
                ..Default::default()
            },
            HostAuthFileEntry {
                id: "runtime.json".to_string(),
                auth_index: "idx-rt".to_string(),
                name: "runtime.json".to_string(),
                provider: "antigravity".to_string(),
                runtime_only: true,
                ..Default::default()
            },
        ];

        let mut cache = HashMap::new();
        let mut fetch_calls = 0usize;
        let mut errs = 0usize;

        // Pass 1 (scheduler path, include_non_active = false): only idx-a should be fetched (1 RPC, not 3).
        let p1 = build_isolation_profiles_incremental(
            &entries,
            false,
            false,
            &mut cache,
            |idx| {
                fetch_calls += 1;
                assert_eq!(idx, "idx-a");
                Ok(json!({ "proxy_url": "socks5://u1:pw@1.2.3.4:1080" }))
            },
            &mut errs,
        );
        assert_eq!(fetch_calls, 1);
        assert_eq!(errs, 0);
        assert_eq!(p1[0].isolation_status, "isolated");

        // Pass 2 (steady state, unchanged path/size/modtime): 0 host.auth.get calls!
        let p2 = build_isolation_profiles_incremental(
            &entries,
            false,
            false,
            &mut cache,
            |_| {
                fetch_calls += 1;
                Ok(json!({}))
            },
            &mut errs,
        );
        assert_eq!(fetch_calls, 1);
        assert_eq!(p2[0].isolation_status, "isolated");

        // Pass 3 (modtime changed, transient read error): retains prior isolated proxy instead of downgrading!
        let mut modified_entries = entries.clone();
        modified_entries[0].modtime = "2026-12-17T00:01:00Z".to_string();
        let p3 = build_isolation_profiles_incremental(
            &modified_entries,
            false,
            false,
            &mut cache,
            |_| {
                fetch_calls += 1;
                Err("transient sharing violation".to_string())
            },
            &mut errs,
        );
        assert_eq!(fetch_calls, 2);
        assert_eq!(errs, 1);
        assert_eq!(p3[0].isolation_status, "isolated");
        assert!(p3[0].has_proxy);
    }

    #[test]
    fn multi_event_sse_backfills_missing_model_version_on_second_event_and_single_model_detected() {
        assert!(looks_like_model_list(
            br#"{"name":"models/gemini-3-flash","displayName":"Gemini 3 Flash"}"#
        ));

        let rt = PluginRuntime::default();
        // Event 1 has modelVersion, Event 2 omits modelVersion -> must still backfill Event 2!
        let multi_event = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"a\"}]}}],\"modelVersion\":\"gemini-3-flash\"}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"b\"}]}}]}\n\n"
        );
        let req = json!({
            "RequestID": "req-multi-mv",
            "SourceFormat": "gemini",
            "Model": "gemini-3-flash",
            "ChunkIndex": 0,
            "Body": BASE64.encode(multi_event.as_bytes()),
        });
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
            &serde_json::to_vec(&req).expect("encode"),
        ));
        let out = String::from_utf8(
            BASE64
                .decode(env["result"]["Body"].as_str().expect("body"))
                .expect("b64"),
        )
        .expect("utf8");
        assert_eq!(out.matches("\"modelVersion\":\"gemini-3-flash\"").count(), 2);
    }

    #[test]
    fn outbound_proxy_guard_blocks_missing_and_invalid_proxy_with_credential_scope() {
        let rt = PluginRuntime::default();
        let make_profile = |id: &str, provider: &str, has_proxy: bool, proxy_invalid: bool, shared: usize, status: &str| {
            AuthIsolationProfile {
                id: id.to_string(),
                auth_index: id.to_string(),
                name: format!("{id}.json"),
                provider: provider.to_string(),
                label: String::new(),
                email: String::new(),
                status: "active".to_string(),
                disabled: false,
                unavailable: false,
                priority: 0,
                has_proxy,
                proxy_invalid,
                proxy_host: String::new(),
                proxy_shared_count: shared,
                proxy_shared_with: Vec::new(),
                user_agent: String::new(),
                user_agent_unique: false,
                isolation_status: status.to_string(),
            }
        };
        rt.with_advisor(|advisor| {
            advisor.set_isolation_profiles_for_test(vec![
                make_profile("agy-missing", "antigravity", false, false, 0, "missing_proxy"),
                make_profile("agy-invalid", "antigravity", false, true, 0, "invalid_proxy"),
                make_profile("agy-shared", "antigravity", true, false, 2, "shared_proxy"),
                make_profile("agy-isolated", "antigravity", true, false, 0, "isolated"),
                make_profile("agy-read-err", "antigravity", false, false, 0, "read_error"),
                make_profile("codex-no-proxy", "codex", false, false, 0, "missing_proxy"),
            ]);
        });

        // 1. Missing & invalid proxy Antigravity auths are hard-blocked with TerminateScope=credential (no in_flight leak!)
        for bad_id in ["agy-missing", "agy-invalid"] {
            let after = json!({
                "RequestID": format!("req-{bad_id}"),
                "ToFormat": "antigravity",
                "Metadata": { "selected_auth_id": bad_id }
            });
            let env = decode_envelope(&dispatch_with_runtime(
                &rt,
                METHOD_REQUEST_INTERCEPT_AFTER,
                &serde_json::to_vec(&after).expect("encode"),
            ));
            assert_eq!(env["ok"], true);
            assert_eq!(env["result"]["Terminate"], true);
            assert_eq!(env["result"]["TerminateScope"], "credential");
            assert_eq!(env["result"]["StatusCode"], 503);
            assert!(rt.with_advisor(|a| !a.auth_stats.contains_key(bad_id)));
        }
        assert_eq!(rt.with_advisor(|a| a.total_credentials_blocked), 2);

        // 2. Isolated, read_error, uncached, shared (by default), and non-antigravity auths pass cleanly:
        for ok_case in [
            ("agy-isolated", "antigravity"),
            ("agy-shared", "antigravity"),
            ("agy-read-err", "antigravity"),
            ("agy-uncached-new", "antigravity"),
            ("codex-no-proxy", "codex"),
        ] {
            let after = json!({
                "RequestID": format!("req-ok-{}", ok_case.0),
                "ToFormat": ok_case.1,
                "Metadata": { "selected_auth_id": ok_case.0 }
            });
            let env = decode_envelope(&dispatch_with_runtime(
                &rt,
                METHOD_REQUEST_INTERCEPT_AFTER,
                &serde_json::to_vec(&after).expect("encode"),
            ));
            assert_eq!(env["ok"], true);
            assert!(env["result"].get("Terminate").is_none());
        }

        // 3. When block_shared_proxy_antigravity_auths=true, shared_proxy is also terminated:
        rt.set_config(PluginConfig {
            block_shared_proxy_antigravity_auths: true,
            ..PluginConfig::default()
        });
        let shared_after = json!({
            "RequestID": "req-shared-blocked",
            "ToFormat": "antigravity",
            "Metadata": { "selected_auth_id": "agy-shared" }
        });
        let env_shared = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&shared_after).expect("encode"),
        ));
        assert_eq!(env_shared["result"]["Terminate"], true);
        assert_eq!(env_shared["result"]["TerminateScope"], "credential");
    }

    #[test]
    fn request_normalize_promotes_gemini_google_search_to_native_web_search_and_skips_mixed_or_chat() {
        let rt = PluginRuntime::default();

        // 1. Dedicated google_search request -> promoted to requestType="web_search", snake_case normalized, toolConfig cleaned:
        let ws_body = json!({
            "project": "",
            "model": "gemini-3-flash",
            "request": {
                "contents": [{ "role": "user", "parts": [{ "text": "latest rust release" }] }],
                "tools": [{ "google_search": {} }],
                "toolConfig": { "functionCallingConfig": { "mode": "AUTO" } }
            }
        });
        let ws_req = json!({
            "FromFormat": "gemini",
            "ToFormat": "antigravity",
            "Model": "gemini-3-flash",
            "Stream": true,
            "Body": BASE64.encode(serde_json::to_vec(&ws_body).expect("encode")),
        });
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_NORMALIZE,
            &serde_json::to_vec(&ws_req).expect("encode"),
        ));
        assert_eq!(env["ok"], true);
        let decoded = BASE64
            .decode(env["result"]["Body"].as_str().expect("rewritten body"))
            .expect("b64");
        let parsed: Value = serde_json::from_slice(&decoded).expect("json");
        assert_eq!(parsed["requestType"], "web_search");
        assert!(parsed["request"]["tools"][0].get("googleSearch").is_some());
        assert!(parsed["request"]["tools"][0].get("google_search").is_none());
        assert!(parsed["request"].get("toolConfig").is_none());
        assert_eq!(rt.with_advisor(|a| a.total_web_search_normalized), 1);

        // 2. Mixed googleSearch + functionDeclarations -> MUST NOT set web_search (Google rejects mixed envelopes):
        let mixed_body = json!({
            "project": "",
            "model": "gemini-3-flash",
            "request": {
                "contents": [{ "role": "user", "parts": [{ "text": "hi" }] }],
                "tools": [
                    { "googleSearch": {} },
                    { "functionDeclarations": [{ "name": "read_file" }] }
                ]
            }
        });
        let mixed_req = json!({
            "FromFormat": "gemini",
            "ToFormat": "antigravity",
            "Model": "gemini-3-flash",
            "Body": BASE64.encode(serde_json::to_vec(&mixed_body).expect("encode")),
        });
        let env_mixed = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_NORMALIZE,
            &serde_json::to_vec(&mixed_req).expect("encode"),
        ));
        assert!(env_mixed["result"].get("Body").is_none());

        // 3. Normal chat without search tools -> fast-path skip (zero body returned):
        let chat_body = json!({
            "project": "",
            "model": "gemini-3-flash",
            "request": { "contents": [{ "role": "user", "parts": [{ "text": "hello" }] }] }
        });
        let chat_req = json!({
            "FromFormat": "gemini",
            "ToFormat": "antigravity",
            "Model": "gemini-3-flash",
            "Body": BASE64.encode(serde_json::to_vec(&chat_body).expect("encode")),
        });
        let env_chat = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_NORMALIZE,
            &serde_json::to_vec(&chat_req).expect("encode"),
        ));
        assert!(env_chat["result"].get("Body").is_none());
    }
}
