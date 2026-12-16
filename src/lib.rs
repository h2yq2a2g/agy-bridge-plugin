//! `agy-bridge-plugin` — Native CLIProxyAPI Schema v15 plugin for `agy-bridge`.

pub mod abi;
pub mod advisor;
pub mod catalog;
pub mod config;
pub mod management;
pub mod parity;

use std::ffi::{c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use serde_json::json;

use crate::abi::{
    ABI_VERSION, CliproxyBuffer, CliproxyHostApi, CliproxyPluginApi, METHOD_MANAGEMENT_HANDLE,
    METHOD_MANAGEMENT_REGISTER, METHOD_PLUGIN_QUIESCE, METHOD_PLUGIN_RECONFIGURE,
    METHOD_PLUGIN_REGISTER, METHOD_PLUGIN_SHUTDOWN, METHOD_REQUEST_COMPLETE,
    METHOD_REQUEST_INTERCEPT_AFTER, METHOD_REQUEST_INTERCEPT_BEFORE,
    METHOD_RESPONSE_INTERCEPT_AFTER, METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK, METHOD_SCHEDULER_PICK,
    METHOD_SESSION_BINDING_OUTCOME, METHOD_USAGE_HANDLE, ManagementRequest, RequestCompletion,
    RequestInterceptRequest, ResponseInterceptRequest, RpcLifecycleRequest, SchedulerPickRequest,
    SessionBindingOutcomeEvent, StreamChunkInterceptRequest, UsageRecord, c_str_to_str,
    clear_host_api, err_envelope_bytes, free_buffer, host_log, install_host_api,
    is_agy_bridge_request, ok_envelope_bytes, write_buffer,
};
use crate::advisor::{
    AdvisorState, fetch_live_isolation_profiles, has_multiple_antigravity_candidates,
};
use crate::config::{
    PLUGIN_NAME, PLUGIN_VERSION, PluginConfig, build_registration, negotiate_schema_version,
};

const EMPTY_OK_ENVELOPE: &[u8] = br#"{"ok":true,"result":{}}"#;

struct AtomicFlagReset<'a>(&'a AtomicBool);

impl Drop for AtomicFlagReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Lock-partitioned plugin runtime designed for high-concurrency multi-stream workloads:
/// - `config` uses an `RwLock<Arc<PluginConfig>>` so 50–200+ concurrent SSE streams read lock-free in parallel.
/// - `negotiated_schema` and `isolation_refresh_in_flight` are lock-free atomics.
/// - `advisor` is locked only for sub-microsecond in-memory updates and NEVER across host RPC I/O.
pub struct PluginRuntime {
    config: RwLock<Arc<PluginConfig>>,
    negotiated_schema: AtomicU32,
    isolation_refresh_in_flight: AtomicBool,
    advisor: Mutex<AdvisorState>,
}

impl Default for PluginRuntime {
    fn default() -> Self {
        Self {
            config: RwLock::new(Arc::new(PluginConfig::default())),
            negotiated_schema: AtomicU32::new(0),
            isolation_refresh_in_flight: AtomicBool::new(false),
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

    fn refresh_isolation_cache_if_stale(&self, cfg: &PluginConfig) {
        let (needs_refresh, start_gen) = self.with_advisor(|advisor| {
            (
                advisor.needs_isolation_refresh(),
                advisor.isolation_cache_generation(),
            )
        });
        if !needs_refresh {
            return;
        }
        // Single-flight guard: under 50+ concurrent new sessions, only one thread calls host RPCs.
        if self
            .isolation_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _reset = AtomicFlagReset(&self.isolation_refresh_in_flight);
        match fetch_live_isolation_profiles(cfg.require_per_auth_user_agent) {
            Ok(profiles) => {
                self.with_advisor(|advisor| {
                    let _ = advisor.store_isolation_profiles_if_gen(profiles, start_gen);
                });
            }
            Err(_) => {
                self.with_advisor(|advisor| advisor.record_isolation_refresh_failure(start_gen));
            }
        }
    }

    pub fn reset_for_shutdown(&self) {
        self.with_advisor(AdvisorState::reset);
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

        METHOD_REQUEST_INTERCEPT_BEFORE => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let resp = parity::intercept_request_before(&req);
            if !req.request_id.is_empty() {
                rt.with_advisor(|advisor| advisor.record_request_before(&req));
            }
            ok_envelope_bytes(resp)
        }

        METHOD_REQUEST_INTERCEPT_AFTER => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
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
            let cfg = rt.config_snapshot();
            let kind = req.kind.trim().to_ascii_lowercase();

            let is_model_list =
                kind == "model_list" || (kind.is_empty() && looks_like_model_list(&req.body));
            let is_execution = !is_model_list && (kind.is_empty() || kind == "execution");

            let tracked = if (is_model_list || is_execution)
                && cfg.only_agy_bridge_clients
                && !is_agy_bridge_request(req.request_headers.as_ref())
            {
                rt.with_advisor(|advisor| advisor.is_tracked_agy_bridge(&req.request_id))
            } else {
                false
            };

            let maybe_resp = if is_model_list {
                catalog::rewrite_model_list_response(&req, &cfg, tracked)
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
            // Zero advisor-mutex contention on the SSE hot path by default (only_agy_bridge_clients == false).
            let tracked = if cfg.only_agy_bridge_clients
                && !is_agy_bridge_request(req.request_headers.as_ref())
            {
                rt.with_advisor(|advisor| advisor.is_tracked_agy_bridge(&req.request_id))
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
            let resp = rt.with_advisor(|advisor| advisor.pick_session_binding(&req, &cfg));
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
    prefix
        .windows(b"\"models\"".len())
        .any(|w| w == b"\"models\"")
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
        assert!(rt.with_advisor(|a| a.is_tracked_agy_bridge("req-1")));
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
                    proxy_host: String::new(),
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
                    proxy_host: "socks5://1.2.3.4:1080".to_string(),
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
                    proxy_host: "socks5://5.6.7.8:1080".to_string(),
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
        assert_eq!(
            redact_proxy_host("socks5://alice:secret@10.0.0.1:1080"),
            "socks5://alice@10.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_host("http://10.0.0.1:8080"),
            "http://10.0.0.1:8080"
        );
        assert_eq!(
            redact_proxy_host("http://super_secret_api_token_12345:pw@proxy.example.com:8080"),
            "http://sup***@proxy.example.com:8080"
        );
        assert!(is_valid_proxy_setting("socks5h://u:p@1.2.3.4:1080"));
        assert!(!is_valid_proxy_setting("ftp://1.2.3.4:21"));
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
            "socks5://alice@10.0.0.1:1080"
        );
        assert_eq!(
            redact_proxy_host("socks5://alice%253Asupersecretpw@10.0.0.1:1080"),
            "socks5://alice@10.0.0.1:1080"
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
                "proxy_url": "http://shared_user:p2@9.9.9.9:8080",
                "user_agent": "antigravity/hub/2.40.0 (aidev_client; os_type=windows; arch=amd64; cl=1042482837)"
            })),
            // c and d share a multi-exit SOCKS5 gateway host but have distinct routing usernames (w38 vs w41)
            "idx-c" => Some(json!({
                "proxy_url": "socks5://w38:secret1@192.168.1.120:1080",
                "user_agent": "antigravity/hub/2.40.0 (aidev_client; os_type=linux; arch=amd64; cl=1042482837)"
            })),
            "idx-d" => Some(json!({
                "proxy_url": "socks5://w41:secret2@192.168.1.120:1080",
                "user_agent": ""
            })),
            _ => None,
        };

        // Default mode (require_per_auth_ua = false): delegating UA to CPA native user-agent-platform counts as isolated.
        let profiles =
            build_isolation_profiles_from_entries(&entries, false, fetch).expect("audit");

        assert_eq!(profiles[0].proxy_host, "http://shared_user@9.9.9.9:8080");
        assert_eq!(profiles[0].isolation_status, "shared_proxy");
        assert_eq!(profiles[0].proxy_shared_with, vec!["b.json"]);
        assert!(profiles[0].user_agent_unique);

        assert_eq!(profiles[2].proxy_host, "socks5://w38@192.168.1.120:1080");
        assert!(profiles[2].proxy_shared_with.is_empty());
        assert_eq!(profiles[2].isolation_status, "isolated");

        assert_eq!(profiles[3].proxy_host, "socks5://w41@192.168.1.120:1080");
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
        assert_eq!(reg["result"]["routes"].as_array().expect("routes").len(), 3);
        assert_eq!(
            reg["result"]["resources"].as_array().expect("resources").len(),
            1
        );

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
        assert!(rt.with_advisor(|a| a.is_tracked_agy_bridge("req-retry")));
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
    fn user_agent_validation_rejects_header_injection_and_allows_clear_sentinels() {
        use crate::management::is_valid_user_agent_setting;
        assert!(is_valid_user_agent_setting(""));
        assert!(is_valid_user_agent_setting("none"));
        assert!(is_valid_user_agent_setting("default"));
        assert!(is_valid_user_agent_setting(
            "antigravity/hub/2.41.1 (aidev_client; os_type=windows; arch=amd64; cl=1044616450)"
        ));
        assert!(!is_valid_user_agent_setting("bad\r\nX-Injected: 1"));
        assert!(!is_valid_user_agent_setting(&"a".repeat(257)));
    }
}
