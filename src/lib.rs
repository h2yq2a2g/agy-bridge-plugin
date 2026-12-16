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
use std::sync::{Mutex, OnceLock};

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
    clear_host_api, err_envelope_bytes, free_buffer, host_log, install_host_api, ok_envelope_bytes,
    write_buffer,
};
use crate::advisor::AdvisorState;
use crate::config::{
    PLUGIN_NAME, PLUGIN_VERSION, PluginConfig, build_registration, negotiate_schema_version,
};

#[derive(Default)]
pub struct PluginRuntime {
    pub config: PluginConfig,
    pub advisor: AdvisorState,
    pub negotiated_schema: u32,
}

static RUNTIME: OnceLock<Mutex<PluginRuntime>> = OnceLock::new();

fn runtime() -> &'static Mutex<PluginRuntime> {
    RUNTIME.get_or_init(|| Mutex::new(PluginRuntime::default()))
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
        unsafe { install_host_api(host) };
        let _ = runtime();
        // SAFETY: `plugin` was checked non-null above.
        unsafe {
            (*plugin).abi_version = ABI_VERSION;
            (*plugin).call = Some(plugin_call);
            (*plugin).free_buffer = Some(plugin_free);
            (*plugin).shutdown = Some(plugin_shutdown);
        }
    }));
    if res.is_ok() { 0 } else { 1 }
}

unsafe extern "C" fn plugin_call(
    method: *const c_char,
    request: *const u8,
    request_len: usize,
    response: *mut CliproxyBuffer,
) -> i32 {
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

    let out_bytes = match catch_unwind(AssertUnwindSafe(|| {
        handle_rpc_method(method_str, req_slice)
    })) {
        Ok(bytes) => bytes,
        Err(_) => err_envelope_bytes(
            "plugin_panic",
            "internal panic inside agy-bridge-plugin",
            Some(500),
        ),
    };

    // SAFETY: `response` is writable per CPA C ABI contract.
    unsafe { write_buffer(response, &out_bytes) };
    0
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
    }));
}

/// Core RPC dispatcher shared by both C ABI calls and Rust unit/integration tests.
pub fn handle_rpc_method(method: &str, request: &[u8]) -> Vec<u8> {
    let Ok(mut rt) = runtime().lock() else {
        return err_envelope_bytes("lock_poisoned", "plugin runtime lock poisoned", Some(500));
    };
    dispatch_with_runtime(&mut rt, method, request)
}

pub fn dispatch_with_runtime(rt: &mut PluginRuntime, method: &str, request: &[u8]) -> Vec<u8> {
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

            match PluginConfig::from_yaml_bytes(&lifecycle.config_yaml) {
                Ok(parsed) => {
                    rt.config = parsed;
                    rt.advisor.invalidate_isolation_cache();
                }
                Err(err) => {
                    return err_envelope_bytes("invalid_config", &err, Some(400));
                }
            }

            let effective_schema = negotiate_schema_version(lifecycle.schema_version);
            rt.negotiated_schema = effective_schema;

            host_log(
                "info",
                &format!(
                    "{PLUGIN_NAME} v{PLUGIN_VERSION} ready ({method}, host_schema={}, effective_schema={effective_schema})",
                    lifecycle.schema_version
                ),
                None,
                Some(json!({
                    "effective_schema": effective_schema,
                    "inject_thinking_metadata": rt.config.inject_thinking_metadata,
                    "strip_internal_usage_fields": rt.config.strip_internal_usage_fields,
                    "prefer_isolated_proxy_auths": rt.config.prefer_isolated_proxy_auths,
                })),
            );
            ok_envelope_bytes(build_registration(lifecycle.schema_version))
        }

        METHOD_PLUGIN_QUIESCE | METHOD_PLUGIN_SHUTDOWN => ok_envelope_bytes(json!({})),

        METHOD_REQUEST_INTERCEPT_BEFORE => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.advisor.record_request_before(&req);
            let resp = parity::intercept_request_before(&req);
            ok_envelope_bytes(resp)
        }

        METHOD_REQUEST_INTERCEPT_AFTER => {
            let req: RequestInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.advisor.record_request_after(&req);
            ok_envelope_bytes(json!({}))
        }

        METHOD_REQUEST_COMPLETE => {
            let completion: RequestCompletion = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.advisor.record_request_complete(&completion);
            ok_envelope_bytes(json!({}))
        }

        METHOD_RESPONSE_INTERCEPT_AFTER => {
            let req: ResponseInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let kind = req.kind.trim().to_ascii_lowercase();
            let tracked = rt.advisor.is_tracked_agy_bridge(&req.request_id);

            let maybe_resp = if kind == "model_list" {
                catalog::rewrite_model_list_response(&req, &rt.config)
            } else if kind.is_empty() {
                // Fallback for older hosts that omit `Kind`: inspect leading JSON structure.
                if looks_like_model_list(&req.body) {
                    catalog::rewrite_model_list_response(&req, &rt.config)
                } else {
                    parity::intercept_execution_response(&req, &rt.config, tracked)
                }
            } else if kind == "execution" {
                parity::intercept_execution_response(&req, &rt.config, tracked)
            } else {
                None
            };

            match maybe_resp {
                Some(resp) => ok_envelope_bytes(resp),
                None => ok_envelope_bytes(json!({})),
            }
        }

        METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK => {
            let req: StreamChunkInterceptRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let tracked = rt.advisor.is_tracked_agy_bridge(&req.request_id);
            match parity::intercept_stream_chunk(&req, &rt.config, tracked) {
                Some(resp) => ok_envelope_bytes(resp),
                None => ok_envelope_bytes(json!({})),
            }
        }

        METHOD_SCHEDULER_PICK => {
            let req: SchedulerPickRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let resp = rt.advisor.pick_session_binding(&req, &rt.config);
            ok_envelope_bytes(resp)
        }

        METHOD_SESSION_BINDING_OUTCOME => {
            let event: SessionBindingOutcomeEvent = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.advisor.observe_binding_outcome(&event);
            ok_envelope_bytes(json!({}))
        }

        METHOD_USAGE_HANDLE => {
            let record: UsageRecord = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            rt.advisor.record_usage(&record);
            ok_envelope_bytes(json!({}))
        }

        METHOD_MANAGEMENT_REGISTER => ok_envelope_bytes(management::register_management()),

        METHOD_MANAGEMENT_HANDLE => {
            let req: ManagementRequest = match decode_or_default(request) {
                Ok(v) => v,
                Err(err) => return err,
            };
            let resp =
                management::handle_management(&req, &rt.config, &mut rt.advisor, rt.negotiated_schema);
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
    let prefix_len = body.len().min(64);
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
        let mut rt = PluginRuntime::default();
        let yaml = b"inject_thinking_metadata: true\nmax_in_flight_per_auth: 3\n";
        let req = json!({
            "config_yaml": BASE64.encode(yaml),
            "schema_version": 15,
        });
        let raw = dispatch_with_runtime(
            &mut rt,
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
        assert_eq!(rt.config.max_in_flight_per_auth, 3);
    }

    #[test]
    fn register_negotiates_schema_v13_for_cpa_v8_1_28_hosts() {
        let mut rt = PluginRuntime::default();
        let req = json!({
            "config_yaml": BASE64.encode(b"inject_thinking_metadata: true\n"),
            "schema_version": 13,
        });
        let raw = dispatch_with_runtime(
            &mut rt,
            METHOD_PLUGIN_REGISTER,
            &serde_json::to_vec(&req).expect("encode req"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        assert_eq!(env["result"]["schema_version"], 13);
        assert_eq!(rt.negotiated_schema, 13);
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
        let mut rt = PluginRuntime::default();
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
            &mut rt,
            METHOD_REQUEST_INTERCEPT_BEFORE,
            &serde_json::to_vec(&req).expect("encode"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        assert_eq!(env["result"]["Headers"]["X-Session-Id"][0], "conv-42");
        let cleared = env["result"]["ClearHeaders"].as_array().expect("cleared");
        assert!(cleared.iter().any(|v| v == "X-Parent-Session-Id"));
        assert!(cleared.iter().any(|v| v == "X-Agy-Bridge-Client"));
        assert!(rt.advisor.is_tracked_agy_bridge("req-1"));
    }

    #[test]
    fn stream_chunk_strips_cpa_usage_metadata_while_preserving_thought_signature() {
        let mut rt = PluginRuntime::default();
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
            &mut rt,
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
        let mut rt = PluginRuntime::default();
        let clean_sse = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello\"}]}}]}\n\n";
        let req = json!({
            "RequestID": "req-stream-2",
            "SourceFormat": "gemini",
            "ChunkIndex": 1,
            "Body": BASE64.encode(clean_sse.as_bytes()),
        });
        let raw = dispatch_with_runtime(
            &mut rt,
            METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK,
            &serde_json::to_vec(&req).expect("encode"),
        );
        let env = decode_envelope(&raw);
        assert_eq!(env["ok"], true);
        assert!(env["result"].get("Body").is_none());
    }

    #[test]
    fn advisor_prefers_isolated_proxy_and_spreads_new_sessions() {
        let mut rt = PluginRuntime::default();
        rt.advisor.set_isolation_profiles_for_test(vec![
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

        let pick1 = json!({
            "Options": { "Metadata": { "selection_id": "sel-1" } },
            "Candidates": [
                { "ID": "auth-shared", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-a", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-b", "Provider": "antigravity", "Priority": 0 }
            ]
        });
        let raw1 = dispatch_with_runtime(
            &mut rt,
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
            &mut rt,
            METHOD_SESSION_BINDING_OUTCOME,
            &serde_json::to_vec(&outcome).expect("encode"),
        );
        assert_eq!(rt.advisor.total_outcomes_applied, 1);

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
            &mut rt,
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
            "http://sup...345@proxy.example.com:8080"
        );
        assert!(is_valid_proxy_setting("socks5h://u:p@1.2.3.4:1080"));
        assert!(!is_valid_proxy_setting("ftp://1.2.3.4:21"));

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
        let mut rt = PluginRuntime::default();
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
            &mut rt,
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
        let mut rt = PluginRuntime::default();
        rt.config.max_in_flight_per_auth = 1;

        // Mark auth-1 as currently having 1 in-flight request
        let after_req = json!({
            "RequestID": "inflight-1",
            "Metadata": { "selected_auth_id": "auth-1" }
        });
        let _ = dispatch_with_runtime(
            &mut rt,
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
            &mut rt,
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
            &mut rt,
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
            &mut rt,
            METHOD_REQUEST_COMPLETE,
            &serde_json::to_vec(&complete).expect("encode"),
        );
        assert_eq!(rt.advisor.auth_stats["auth-1"].in_flight, 0);
    }

    #[test]
    fn management_routes_and_public_resource_respond_cleanly() {
        let mut rt = PluginRuntime::default();
        let reg = decode_envelope(&dispatch_with_runtime(
            &mut rt,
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
            &mut rt,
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
                .contains("session-affinity-subagents: true")
        );

        let res_req = json!({
            "Method": "GET",
            "Path": "/v0/resource/plugins/agy-bridge-plugin/status"
        });
        let res_env = decode_envelope(&dispatch_with_runtime(
            &mut rt,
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
}
