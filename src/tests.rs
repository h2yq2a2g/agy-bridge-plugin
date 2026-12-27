use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};

use crate::abi::{
    HeaderMap, HostAuthFileEntry, METHOD_MANAGEMENT_HANDLE, METHOD_MANAGEMENT_REGISTER,
    METHOD_PLUGIN_REGISTER, METHOD_REQUEST_COMPLETE, METHOD_REQUEST_INTERCEPT_AFTER,
    METHOD_REQUEST_INTERCEPT_BEFORE, METHOD_REQUEST_NORMALIZE, METHOD_RESPONSE_INTERCEPT_AFTER,
    METHOD_SCHEDULER_PICK, METHOD_SESSION_BINDING_OUTCOME, METHOD_USAGE_HANDLE,
};
use crate::advisor::{
    AuthIsolationProfile, build_isolation_profiles_incremental, proxy_route_key, redact_proxy_host,
};
use crate::catalog::{infer_thinking_support, rewrite_model_list_bytes};
use crate::config::{PLUGIN_NAME, PluginConfig};
use crate::{PluginRuntime, looks_like_model_list};

/// Serializes process-global C ABI host installation in tests while letting
/// regular `dispatch_with_runtime` tests (including the 64-thread stress test) run concurrently.
static GLOBAL_HOST_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

fn dispatch_with_runtime(rt: &PluginRuntime, method: &str, request: &[u8]) -> Vec<u8> {
    let _guard = GLOBAL_HOST_LOCK.read().unwrap_or_else(|e| e.into_inner());
    crate::dispatch_with_runtime(rt, method, request)
}

fn decode_envelope(raw: &[u8]) -> Value {
    serde_json::from_slice(raw).expect("valid rpc envelope json")
}

fn make_profile(
    id: &str,
    provider: &str,
    has_proxy: bool,
    proxy_invalid: bool,
    shared: usize,
    status: &str,
) -> AuthIsolationProfile {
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
        has_legacy_user_agent: false,
        isolation_status: status.to_string(),
    }
}

#[test]
fn register_returns_schema_v15_zero_stream_overhead_and_ignores_legacy_yaml_keys() {
    let rt = PluginRuntime::default();
    // Includes removed v0.1.6 YAML keys to prove seamless backward-compatible upgrade.
    let yaml = br#"
only_agy_bridge_clients: false
filter_providers: ["antigravity"]
exclude_model_patterns: ["*legacy*"]
strip_internal_usage_fields: true
preserve_stream_parity: true
require_per_auth_user_agent: false
inject_thinking_metadata: true
normalize_gemini_web_search: true
max_in_flight_per_auth: 3
block_unproxied_antigravity_auths: true
"#;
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
    assert_eq!(env["result"]["capabilities"]["request_normalizer"], true);
    assert_eq!(
        env["result"]["capabilities"]["request_interceptor_omit_body_before"],
        true
    );
    assert_eq!(
        env["result"]["capabilities"]["request_interceptor_omit_body_after"],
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
    // Stream interception is removed so SSE streaming has zero FFI overhead.
    assert!(
        env["result"]["capabilities"]
            .get("response_stream_interceptor")
            .is_none()
    );
    assert_eq!(rt.config_snapshot().max_in_flight_per_auth, 3);
}

#[test]
fn register_negotiates_schema_v13_for_older_hosts() {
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
    assert!(
        env["result"]["capabilities"]
            .get("session_binding_advisor")
            .is_none()
    );
    assert!(
        env["result"]["capabilities"]
            .get("session_binding_outcome_observer")
            .is_none()
    );
}

#[test]
fn model_list_enriches_thinking_and_methods_while_skipping_execution_responses() {
    assert!(looks_like_model_list(
        br#"{"name":"models/gemini-3-flash","displayName":"Gemini 3 Flash"}"#
    ));

    let input = json!({
        "models": [
            {
                "name": "models/gemini-4-neon-xhigh",
                "displayName": "Gemini 4 Neon",
                "supportedGenerationMethods": ["generateContent"]
            },
            {
                "name": "models/claude-haiku-4-5",
                "supportedGenerationMethods": ["generateContent"]
            },
            {
                "name": "models/gemini-2.0-flash-thinking-exp",
                "supportedGenerationMethods": ["generateContent"]
            },
            {
                "name": "models/gpt-oss-120b-medium"
            },
            {
                "name": "models/text-embedding-004"
            }
        ]
    });

    let resp = rewrite_model_list_bytes(
        &serde_json::to_vec(&input).expect("encode"),
        &PluginConfig::default(),
    )
    .expect("should rewrite model list");

    let rewritten: Value =
        serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
    let models = rewritten["models"].as_array().expect("models array");
    assert_eq!(models.len(), 5);
    assert_eq!(models[0]["thinking"], true);
    assert_eq!(
        models[0]["supportedGenerationMethods"],
        json!(["generateContent", "streamGenerateContent", "countTokens"])
    );
    assert_eq!(models[1]["thinking"], true);
    assert_eq!(models[2]["thinking"], true);
    assert_eq!(models[3]["thinking"], false);
    assert_eq!(models[4]["thinking"], false);
    assert_eq!(
        models[4]["supportedGenerationMethods"],
        json!(["embedContent"])
    );

    assert!(infer_thinking_support("gpt-5.2"));
    assert!(infer_thinking_support("grok-4-fast"));
    assert!(infer_thinking_support("kimi-k2"));
    assert!(infer_thinking_support("o3-mini"));
    assert!(!infer_thinking_support("o100-custom"));
    assert!(!infer_thinking_support("gemini-2.0-flash"));

    // Execution responses bypass base64 decode and return empty OK immediately.
    let rt = PluginRuntime::default();
    let exec_req = json!({
        "Kind": "execution",
        "Body": "not-even-valid-base64!!!"
    });
    let exec_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_RESPONSE_INTERCEPT_AFTER,
        &serde_json::to_vec(&exec_req).expect("encode"),
    ));
    assert_eq!(exec_env["ok"], true);
    assert!(exec_env["result"].get("Body").is_none());
}

#[test]
fn request_before_promotes_conversation_id_clears_self_parent_and_strips_bridge_headers() {
    let rt = PluginRuntime::default();
    let mut headers = HeaderMap::new();
    headers.insert("X-Conversation-Id".to_string(), vec!["conv-123".to_string()]);
    headers.insert(
        "X-Parent-Session-Id".to_string(),
        vec!["conv-123".to_string()],
    );
    headers.insert("X-Agy-Bridge".to_string(), vec!["1".to_string()]);
    headers.insert("x-agy-bridge-custom".to_string(), vec!["".to_string()]);
    headers.insert(
        "X-Agy-Bridge-Client".to_string(),
        vec!["agy-bridge/1.0.19".to_string()],
    );

    let req = json!({
        "RequestID": "req-hdr",
        "Headers": headers
    });
    let env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_BEFORE,
        &serde_json::to_vec(&req).expect("encode"),
    ));
    assert_eq!(env["ok"], true);
    assert_eq!(env["result"]["Headers"]["X-Session-Id"][0], "conv-123");

    let cleared: HashSet<&str> = env["result"]["ClearHeaders"]
        .as_array()
        .expect("cleared")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(cleared.contains("X-Parent-Session-Id"));
    assert!(cleared.contains("X-Agy-Bridge"));
    assert!(cleared.contains("x-agy-bridge-custom"));
    assert!(cleared.contains("X-Agy-Bridge-Client"));
}

#[test]
fn advisor_prefers_isolated_proxy_and_spreads_new_sessions() {
    let rt = PluginRuntime::default();
    rt.with_advisor(|advisor| {
        advisor.set_isolation_profiles_for_test(vec![
            make_profile("auth-missing", "antigravity", false, false, 0, "missing_proxy"),
            make_profile("auth-isolated-a", "antigravity", true, false, 0, "isolated"),
            make_profile("auth-isolated-b", "antigravity", true, false, 0, "isolated"),
        ]);
    });

    let pick = |sel: &str| {
        json!({
            "Options": { "Metadata": { "selection_id": sel } },
            "Candidates": [
                { "ID": "auth-missing", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-a", "Provider": "antigravity", "Priority": 0 },
                { "ID": "auth-isolated-b", "Provider": "antigravity", "Priority": 0 }
            ]
        })
    };
    let env1 = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&pick("sel-1")).expect("encode"),
    ));
    assert_eq!(env1["result"]["Handled"], true);
    let chosen1 = env1["result"]["AuthID"].as_str().expect("auth id").to_string();
    assert!(chosen1 == "auth-isolated-a" || chosen1 == "auth-isolated-b");

    let outcome = json!({ "result": "applied", "selection_id": "sel-1" });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_SESSION_BINDING_OUTCOME,
        &serde_json::to_vec(&outcome).expect("encode"),
    );
    assert_eq!(rt.with_advisor(|a| a.total_outcomes_applied), 1);

    let env2 = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&pick("sel-2")).expect("encode"),
    ));
    let chosen2 = env2["result"]["AuthID"].as_str().expect("auth id").to_string();
    assert_ne!(chosen1, chosen2);
    assert!(chosen2 == "auth-isolated-a" || chosen2 == "auth-isolated-b");
}

#[test]
fn isolation_audit_detects_shared_proxies_and_redacts_credentials() {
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

    // Invalid / portless SOCKS5 / port 0 / non-canonical IPv4 / fragments / queries must be rejected.
    for invalid in [
        "ftp://1.2.3.4:21",
        "socks5://1.2.3.4",
        "socks5h://u:p@1.2.3.4",
        "http://1.2.3.4:0",
        "socks5://01.2.3.4:1080",
        "socks5://127.1:1080",
        "http://alice:54321#abc@proxy.example.com:8080",
        "socks5://user:supersecret_no_at_sign",
        "not-a-url-secret-token",
        "http://user:pw@bad host:8080",
        "socks5://alice%3Apw@proxy%3Asecret:1080",
        "http:\\\\alice:pw@10.0.0.1:8080",
        "http://proxy.example.com:8080/path?token=leak",
    ] {
        assert_eq!(redact_proxy_host(invalid), "<invalid-proxy-url>", "{invalid}");
        assert!(proxy_route_key(invalid).is_empty(), "{invalid}");
    }

    assert_eq!(
        redact_proxy_host("socks5://alice%3Asupersecretpw@10.0.0.1:1080"),
        "socks5://al***@10.0.0.1:1080"
    );
    assert_eq!(
        redact_proxy_host("socks5://alice%2525253Asupersecretpw@10.0.0.1:1080"),
        "socks5://al***@10.0.0.1:1080"
    );

    // Canonical proxy_route_key unifies socks5/socks5h, default ports, trailing dots, IPv6-mapped IPv4, case.
    assert_eq!(
        proxy_route_key("socks5://User1:p1@1.2.3.4:1080"),
        proxy_route_key("socks5h://user1:p2@[::ffff:1.2.3.4]:1080")
    );
    assert_eq!(
        proxy_route_key("http://proxy.example.com.:80"),
        proxy_route_key("http://PROXY.EXAMPLE.COM")
    );
    assert_ne!(
        proxy_route_key("http://cust%3Asess1:pw@proxy.example.com:8080"),
        proxy_route_key("http://cust%3Asess2:pw@proxy.example.com:8080")
    );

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

    let mut cache = HashMap::new();
    let mut errs = 0usize;
    let profiles = build_isolation_profiles_incremental(
        &entries,
        true,
        &mut cache,
        |idx| match idx {
            "idx-a" => Ok(json!({
                "proxy_url": "http://shared_user:p1@9.9.9.9:8080",
                "user_agent": "antigravity/1.0"
            })),
            "idx-b" => Ok(json!({ "proxy_url": "http://SHARED_USER:p2@9.9.9.9:8080" })),
            "idx-c" => Ok(json!({ "proxy_url": "socks5://w38:secret1@192.168.1.120:1080" })),
            "idx-d" => Ok(json!({ "proxy_url": "socks5h://w41:secret2@192.168.1.120:1080" })),
            _ => Err("missing".to_string()),
        },
        &mut errs,
    );

    assert_eq!(errs, 0);
    assert_eq!(profiles[0].proxy_host, "http://sh***@9.9.9.9:8080");
    assert_eq!(profiles[0].isolation_status, "shared_proxy");
    assert_eq!(profiles[0].proxy_shared_count, 1);
    assert_eq!(profiles[0].proxy_shared_with, vec!["b.json"]);
    assert!(profiles[0].has_legacy_user_agent);

    assert_eq!(profiles[2].proxy_host, "socks5://***@192.168.1.120:1080");
    assert_eq!(profiles[2].isolation_status, "isolated");
    assert!(!profiles[2].has_legacy_user_agent);

    assert_eq!(profiles[3].proxy_host, "socks5h://***@192.168.1.120:1080");
    assert_eq!(profiles[3].isolation_status, "isolated");
}

#[test]
fn advisor_avoids_overloaded_and_recently_failed_credentials() {
    let rt = PluginRuntime::default();
    rt.set_config(PluginConfig {
        max_in_flight_per_auth: 1,
        ..PluginConfig::default()
    });

    let after_req = json!({
        "RequestID": "inflight-1",
        "Metadata": { "selected_auth_id": "auth-1" }
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&after_req).expect("encode"),
    );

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
    let env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&pick).expect("encode"),
    ));
    assert_eq!(env["result"]["Handled"], true);
    assert_eq!(env["result"]["AuthID"], "auth-3");

    let complete = json!({ "RequestID": "inflight-1" });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_COMPLETE,
        &serde_json::to_vec(&complete).expect("encode"),
    );
    assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 0);
}

#[test]
fn management_registers_single_readonly_status_route() {
    let rt = PluginRuntime::default();
    let reg = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_MANAGEMENT_REGISTER,
        b"{}",
    ));
    assert_eq!(reg["ok"], true);
    let routes = reg["result"]["routes"].as_array().expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["Path"], "/agy-bridge/status");
    assert!(reg["result"].get("resources").is_none());

    // Removed legacy routes return 404 cleanly.
    for removed in [
        ("POST", "/v0/management/agy-bridge/profiles/apply"),
        ("GET", "/v0/management/agy-bridge/recommended-config"),
        ("GET", "/v0/resource/plugins/agy-bridge-plugin/status"),
    ] {
        let req = json!({ "Method": removed.0, "Path": removed.1 });
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_MANAGEMENT_HANDLE,
            &serde_json::to_vec(&req).expect("encode"),
        ));
        assert_eq!(env["result"]["StatusCode"], 404, "{removed:?}");
    }

    // Status route returns 200 with structured audit JSON.
    let status_req = json!({ "Method": "GET", "Path": "/v0/management/agy-bridge/status" });
    let status_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_MANAGEMENT_HANDLE,
        &serde_json::to_vec(&status_req).expect("encode"),
    ));
    assert_eq!(status_env["result"]["StatusCode"], 200);
    let body = BASE64
        .decode(status_env["result"]["Body"].as_str().expect("body"))
        .expect("b64");
    let parsed: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(parsed["plugin"]["name"], PLUGIN_NAME);
    assert!(parsed["advisor"].get("credentials_blocked").is_some());
    assert!(parsed["advisor"].get("web_search_normalized").is_some());
}

#[test]
fn concurrent_64_thread_lifecycle_and_normalize_stress_test() {
    let rt = Arc::new(PluginRuntime::default());
    let chat_b64 = BASE64.encode(
        br#"{"model":"gemini-3-flash","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}"#,
    );

    let mut handles = Vec::new();
    for tid in 0..64usize {
        let rt_clone = Arc::clone(&rt);
        let chat = chat_b64.clone();
        handles.push(std::thread::spawn(move || {
            let auth_id = format!("auth-{}", tid % 5);
            let req_id = format!("stress-req-{tid}");

            let before = json!({
                "RequestID": req_id,
                "Headers": { "X-Session-Id": [format!("sess-{tid}")], "X-Agy-Bridge-Client": ["agy-bridge/1.0.19"] }
            });
            let env_b = decode_envelope(&dispatch_with_runtime(
                &rt_clone,
                METHOD_REQUEST_INTERCEPT_BEFORE,
                &serde_json::to_vec(&before).expect("encode"),
            ));
            assert_eq!(env_b["ok"], true);

            let norm = json!({
                "FromFormat": "gemini",
                "ToFormat": "antigravity",
                "Model": "gemini-3-flash",
                "Body": chat,
            });
            let env_n = decode_envelope(&dispatch_with_runtime(
                &rt_clone,
                METHOD_REQUEST_NORMALIZE,
                &serde_json::to_vec(&norm).expect("encode"),
            ));
            assert_eq!(env_n["ok"], true);
            assert!(env_n["result"].get("Body").is_none());

            let after = json!({
                "RequestID": req_id,
                "ToFormat": "antigravity",
                "Metadata": { "selected_auth_id": auth_id }
            });
            let env_a = decode_envelope(&dispatch_with_runtime(
                &rt_clone,
                METHOD_REQUEST_INTERCEPT_AFTER,
                &serde_json::to_vec(&after).expect("encode"),
            ));
            assert_eq!(env_a["ok"], true);

            let usage = json!({ "AuthID": auth_id, "Failed": false });
            let env_u = decode_envelope(&dispatch_with_runtime(
                &rt_clone,
                METHOD_USAGE_HANDLE,
                &serde_json::to_vec(&usage).expect("encode"),
            ));
            assert_eq!(env_u["ok"], true);

            let complete = json!({ "RequestID": req_id });
            let env_end = decode_envelope(&dispatch_with_runtime(
                &rt_clone,
                METHOD_REQUEST_COMPLETE,
                &serde_json::to_vec(&complete).expect("encode"),
            ));
            assert_eq!(env_end["ok"], true);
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

    // Order A: `session_binding.outcome` arrives BEFORE `request.intercept_after`.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_SESSION_BINDING_OUTCOME,
        &serde_json::to_vec(&json!({ "result": "applied", "selection_id": "sel-cpa-1" }))
            .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&json!({
            "RequestID": "req-a",
            "Metadata": { "selected_auth_id": "auth-alpha", "selection_id": "sel-cpa-1" }
        }))
        .expect("encode"),
    );
    // Subsequent usage event with the same selection_id must not double-count.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "SelectionID": "sel-cpa-1",
            "AuthID": "auth-alpha",
            "Failed": false
        }))
        .expect("encode"),
    );

    // Order B: `usage.handle` arrives BEFORE `session_binding.outcome`.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "SelectionID": "sel-cpa-2",
            "AuthID": "auth-beta",
            "Failed": false
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_SESSION_BINDING_OUTCOME,
        &serde_json::to_vec(&json!({ "result": "applied", "selection_id": "sel-cpa-2" }))
            .expect("encode"),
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

    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&json!({
            "RequestID": "req-retry",
            "Metadata": { "selected_auth_id": "auth-1" }
        }))
        .expect("encode"),
    );
    assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 1);

    // Empty RequestID on `after` must NOT leak in_flight.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&json!({
            "RequestID": "",
            "Metadata": { "selected_auth_id": "auth-1" }
        }))
        .expect("encode"),
    );
    assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 1);

    // TTL eviction drops in_flight back to 0.
    rt.with_advisor(|a| a.expire_active_request_for_test("req-retry"));
    assert_eq!(rt.with_advisor(|a| a.auth_stats["auth-1"].in_flight), 0);

    // Completing an already-evicted request must NOT steal in_flight from a live sibling stream.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&json!({
            "RequestID": "req-sibling",
            "Metadata": { "selected_auth_id": "auth-1" }
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_COMPLETE,
        &serde_json::to_vec(&json!({
            "RequestID": "req-retry",
            "Metadata": { "selected_auth_id": "auth-1" }
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "AuthID": "auth-1",
            "Failed": true,
            "Failure": { "StatusCode": 429 }
        }))
        .expect("encode"),
    );
    rt.with_advisor(|a| {
        assert_eq!(a.auth_stats["auth-1"].in_flight, 1);
        let now = std::time::Instant::now();
        assert_eq!(a.auth_stats["auth-1"].recent_failure_count_ro(now), 1);
        assert_eq!(
            a.auth_stats["auth-1"].recent_failure_count_ro(now + std::time::Duration::from_secs(9 * 60)),
            1
        );
        assert_eq!(
            a.auth_stats["auth-1"].recent_failure_count_ro(now + std::time::Duration::from_secs(10 * 60 + 1)),
            0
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
fn lexical_isolation_tiering_never_falls_back_to_missing_invalid_or_shared_proxy() {
    let rt = PluginRuntime::default();
    rt.set_config(PluginConfig {
        session_spread_window_sec: 600,
        max_in_flight_per_auth: 1,
        prefer_isolated_proxy_auths: true,
        ..PluginConfig::default()
    });
    rt.with_advisor(|advisor| {
        advisor.set_isolation_profiles_for_test(vec![
            make_profile("auth-missing", "antigravity", false, false, 0, "missing_proxy"),
            make_profile("auth-invalid", "antigravity", false, true, 0, "invalid_proxy"),
            make_profile("auth-shared", "antigravity", true, false, 3, "shared_proxy"),
            make_profile("auth-isolated", "antigravity", true, false, 0, "isolated"),
        ]);
    });

    for i in 0..2 {
        let _ = dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&json!({
                "RequestID": format!("iso-req-{i}"),
                "Metadata": { "selected_auth_id": "auth-isolated" }
            }))
            .expect("encode"),
        );
    }
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "AuthID": "auth-isolated",
            "Failed": true,
            "Failure": { "StatusCode": 429 }
        }))
        .expect("encode"),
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

    // Bounded spread penalty check: a recently bound healthy isolated auth beats an isolated auth with 407 failure.
    rt.with_advisor(|advisor| {
        advisor.set_isolation_profiles_for_test(vec![
            make_profile("iso-a", "antigravity", true, false, 0, "isolated"),
            make_profile("iso-b", "antigravity", true, false, 0, "isolated"),
        ]);
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "AuthID": "iso-b",
            "Failed": true,
            "Failure": { "StatusCode": 407 }
        }))
        .expect("encode"),
    );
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
    assert_eq!(second["result"]["AuthID"], "iso-a");
}

#[test]
fn incremental_isolation_cache_skips_unchanged_files_and_retains_on_read_error() {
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

    let p1 = build_isolation_profiles_incremental(
        &entries,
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

    // Unchanged fingerprint -> 0 host.auth.get calls.
    let p2 = build_isolation_profiles_incremental(
        &entries,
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

    // Modtime changed + transient read error -> retains last-known-good isolated proxy.
    let mut modified = entries.clone();
    modified[0].modtime = "2026-12-17T00:01:00Z".to_string();
    let p3 = build_isolation_profiles_incremental(
        &modified,
        false,
        &mut cache,
        |_| {
            fetch_calls += 1;
            Err("transient error".to_string())
        },
        &mut errs,
    );
    assert_eq!(fetch_calls, 2);
    assert_eq!(errs, 1);
    assert_eq!(p3[0].isolation_status, "isolated");
    assert!(p3[0].has_proxy);
}

#[test]
fn outbound_proxy_guard_blocks_missing_invalid_and_optional_shared_proxy() {
    let rt = PluginRuntime::default();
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

    for bad_id in ["agy-missing", "agy-invalid", "agy-read-err", "agy-uncached-new"] {
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&json!({
                "RequestID": format!("req-{bad_id}"),
                "ToFormat": "antigravity",
                "Metadata": { "selected_auth_id": bad_id }
            }))
            .expect("encode"),
        ));
        assert_eq!(env["ok"], true, "{bad_id}");
        assert_eq!(env["result"]["Terminate"], true, "{bad_id}");
        assert_eq!(env["result"]["TerminateScope"], "credential", "{bad_id}");
        assert_eq!(env["result"]["StatusCode"], 503, "{bad_id}");
        assert!(rt.with_advisor(|a| !a.auth_stats.contains_key(bad_id)));
    }
    assert_eq!(rt.with_advisor(|a| a.total_credentials_blocked), 4);

    for (id, to_fmt) in [
        ("agy-isolated", "antigravity"),
        ("agy-shared", "antigravity"),
        ("codex-no-proxy", "codex"),
    ] {
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&json!({
                "RequestID": format!("req-ok-{id}"),
                "ToFormat": to_fmt,
                "Metadata": { "selected_auth_id": id }
            }))
            .expect("encode"),
        ));
        assert_eq!(env["ok"], true);
        assert!(env["result"].get("Terminate").is_none());
    }

    rt.set_config(PluginConfig {
        block_shared_proxy_antigravity_auths: true,
        ..PluginConfig::default()
    });
    let env_shared = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&json!({
            "RequestID": "req-shared-blocked",
            "ToFormat": "antigravity",
            "Metadata": { "selected_auth_id": "agy-shared" }
        }))
        .expect("encode"),
    ));
    assert_eq!(env_shared["result"]["Terminate"], true);
    assert_eq!(env_shared["result"]["TerminateScope"], "credential");
}

#[test]
fn request_normalize_promotes_google_search_skips_mixed_chat_and_non_gemini_lazily() {
    let rt = PluginRuntime::default();

    // 1. Dedicated google_search -> promoted to requestType="web_search", camelCase normalized, toolConfig cleaned.
    let ws_body = json!({
        "project": "",
        "model": "gemini-3-flash",
        "request": {
            "contents": [{ "role": "user", "parts": [{ "text": "latest rust release" }] }],
            "tools": [{ "google_search": {} }],
            "toolConfig": { "functionCallingConfig": { "mode": "AUTO" } }
        }
    });
    let env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_NORMALIZE,
        &serde_json::to_vec(&json!({
            "FromFormat": "gemini",
            "ToFormat": "antigravity",
            "Model": "gemini-3-flash",
            "Body": BASE64.encode(serde_json::to_vec(&ws_body).expect("encode")),
        }))
        .expect("encode"),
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

    // 2. Mixed googleSearch + functionDeclarations -> unchanged.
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
    let env_mixed = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_NORMALIZE,
        &serde_json::to_vec(&json!({
            "FromFormat": "gemini",
            "ToFormat": "antigravity",
            "Model": "gemini-3-flash",
            "Body": BASE64.encode(serde_json::to_vec(&mixed_body).expect("encode")),
        }))
        .expect("encode"),
    ));
    assert!(env_mixed["result"].get("Body").is_none());

    // 3. Normal chat -> fast-path skip.
    let chat_body = json!({
        "project": "",
        "model": "gemini-3-flash",
        "request": { "contents": [{ "role": "user", "parts": [{ "text": "hello" }] }] }
    });
    let env_chat = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_NORMALIZE,
        &serde_json::to_vec(&json!({
            "FromFormat": "gemini",
            "ToFormat": "antigravity",
            "Model": "gemini-3-flash",
            "Body": BASE64.encode(serde_json::to_vec(&chat_body).expect("encode")),
        }))
        .expect("encode"),
    ));
    assert!(env_chat["result"].get("Body").is_none());

    // 4. Non-Gemini format skips base64 decode entirely.
    let env_claude = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_NORMALIZE,
        &serde_json::to_vec(&json!({
            "FromFormat": "claude",
            "ToFormat": "antigravity",
            "Model": "claude-sonnet-4-6",
            "Body": "not-base64-at-all!!!"
        }))
        .expect("encode"),
    ));
    assert_eq!(env_claude["ok"], true);
    assert!(env_claude["result"].get("Body").is_none());
}

#[test]
fn catalog_enrichment_injects_exact_thinking_levels_and_converts_budget_models() {
    use crate::catalog::{
        ThinkingCatalog, ThinkingLookup, ThinkingSpec, embedded_thinking_catalog,
        resolve_thinking_levels, rewrite_model_list_bytes_with_catalog,
    };

    // 1. Budget-to-level conversion matches CLIProxyAPI clamping rules.
    assert_eq!(
        resolve_thinking_levels(&ThinkingSpec {
            min: 128,
            max: 32_768,
            ..Default::default()
        }),
        vec!["minimal", "low", "medium", "high", "xhigh"]
    );
    assert_eq!(
        resolve_thinking_levels(&ThinkingSpec {
            min: 1_024,
            max: 128_000,
            ..Default::default()
        }),
        vec!["low", "medium", "high", "xhigh", "max"]
    );
    assert_eq!(
        resolve_thinking_levels(&ThinkingSpec {
            min: 0,
            max: 24_576,
            ..Default::default()
        }),
        vec!["minimal", "low", "medium", "high"]
    );
    assert!(resolve_thinking_levels(&ThinkingSpec::default()).is_empty());

    // 2. Embedded snapshot covers level-based, budget-converted, non-thinking, and Devin models.
    let catalog = embedded_thinking_catalog();
    assert!(catalog.models_with_levels() > 100);

    let input = json!({
        "models": [
            { "name": "models/gpt-6.3-astra" },
            { "name": "models/claude-opus-4-6" },
            { "name": "models/gemini-3.1-pro-preview" },
            { "name": "models/gemini-2.5-pro" },
            { "name": "models/claude-sonnet-4-5-20250929" },
            { "name": "models/kimi-k2.5" },
            { "name": "models/grok-4.7" },
            { "name": "models/devin/swe-2-1" },
            { "name": "models/gpt-image-1.5" },
            { "name": "models/my-unlisted-custom-model" },
            { "name": "models/claude-opus-5-5-high" },
            { "name": "models/gemini-4-neon-xhigh" }
        ]
    });

    let resp = rewrite_model_list_bytes_with_catalog(
        &serde_json::to_vec(&input).expect("encode"),
        &PluginConfig::default(),
        catalog,
        None,
    )
    .expect("should rewrite");
    let rewritten: Value =
        serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
    let models = rewritten["models"].as_array().expect("models");

    // Level-based models get exact CPA levels (excluding ultra/persistent work modes).
    assert_eq!(models[0]["thinking"], true);
    assert_eq!(
        models[0]["supportedThinkingLevels"],
        json!(["low", "medium", "high", "xhigh", "max"])
    );
    assert_eq!(models[0]["defaultThinkingLevel"], "medium");

    assert_eq!(models[1]["thinking"], true);
    assert_eq!(
        models[1]["supportedThinkingLevels"],
        json!(["low", "medium", "high", "max"])
    );

    assert_eq!(models[2]["thinking"], true);
    assert_eq!(
        models[2]["supportedThinkingLevels"],
        json!(["low", "medium", "high"])
    );

    // Budget-only models are converted to discrete levels.
    assert_eq!(models[3]["thinking"], true);
    assert_eq!(
        models[3]["supportedThinkingLevels"],
        json!(["minimal", "low", "medium", "high", "xhigh"])
    );
    assert_eq!(models[4]["thinking"], true);
    assert_eq!(
        models[4]["supportedThinkingLevels"],
        json!(["low", "medium", "high", "xhigh", "max"])
    );

    // Kimi, xAI, Devin models get exact levels.
    assert_eq!(models[5]["supportedThinkingLevels"], json!(["low", "high"]));
    assert_eq!(
        models[6]["supportedThinkingLevels"],
        json!(["low", "medium", "high", "xhigh"])
    );
    assert_eq!(
        models[7]["supportedThinkingLevels"],
        json!(["low", "medium", "high", "xhigh", "max"])
    );

    // Explicit non-thinking and unlisted custom models do NOT get supportedThinkingLevels.
    assert_eq!(models[8]["thinking"], false);
    assert!(models[8].get("supportedThinkingLevels").is_none());
    assert!(models[9].get("supportedThinkingLevels").is_none());

    // Already-suffixed Antigravity variants keep thinking=true without redundant multi-level array.
    assert_eq!(models[10]["thinking"], true);
    assert!(models[10].get("supportedThinkingLevels").is_none());
    assert_eq!(models[11]["thinking"], true);
    assert!(models[11].get("supportedThinkingLevels").is_none());

    // 3. Multi-provider intersection conservatively narrows thinking levels.
    let custom_catalog = ThinkingCatalog::from_json_slices(
        br#"{
            "claude": [{ "id": "shared-model", "thinking": { "levels": ["low", "medium", "high", "max"] } }],
            "gemini": [{ "id": "shared-model", "thinking": { "levels": ["low", "high"] } }],
            "xai": [{ "id": "shared-model" }]
        }"#,
        None,
        "test".to_string(),
    )
    .expect("parse custom catalog");

    assert_eq!(
        custom_catalog.lookup(
            "shared-model",
            Some(&["claude".to_string(), "gemini".to_string()])
        ),
        ThinkingLookup::WithLevels(vec!["low".to_string(), "high".to_string()])
    );
    assert_eq!(
        custom_catalog.lookup(
            "shared-model",
            Some(&["claude".to_string(), "xai".to_string()])
        ),
        ThinkingLookup::NoThinking
    );

    let mut providers_by_model = HashMap::new();
    providers_by_model.insert(
        "shared-model".to_string(),
        vec!["claude".to_string(), "gemini".to_string()],
    );
    let narrowed_resp = rewrite_model_list_bytes_with_catalog(
        br#"{"models":[{"name":"models/shared-model"}]}"#,
        &PluginConfig::default(),
        &custom_catalog,
        Some(&providers_by_model),
    )
    .expect("should rewrite");
    let narrowed_json: Value =
        serde_json::from_slice(narrowed_resp.body.as_deref().expect("body")).expect("json");
    assert_eq!(
        narrowed_json["models"][0]["supportedThinkingLevels"],
        json!(["low", "high"])
    );
}

#[test]
fn plugin_audit_regressions_source_format_object_thinking_paren_suffixes_and_cache() {
    use crate::abi::{HostAuthModelsResponse, HostHttpResponse};
    use crate::catalog::{
        ThinkingCatalog, ThinkingCatalogCache, ThinkingLookup, embedded_thinking_catalog,
        has_effort_suffix, rewrite_model_list_bytes_with_catalog,
    };

    // 1. Non-Gemini model lists (openai/claude) are skipped untouched.
    let rt = PluginRuntime::default();
    let openai_req = json!({
        "Kind": "model_list",
        "SourceFormat": "openai",
        "Body": BASE64.encode(br#"{"object":"list","data":[{"id":"gpt-6.3-astra"}]}"#)
    });
    let openai_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_RESPONSE_INTERCEPT_AFTER,
        &serde_json::to_vec(&openai_req).expect("encode"),
    ));
    assert_eq!(openai_env["ok"], true);
    assert!(openai_env["result"].get("Body").is_none());

    // 2. Object-form `thinking` metadata is preserved; parenthesized suffixes handled accurately;
    //    empty `models/` skipped; prefixed unknown models infer thinking cleanly.
    let input = json!({
        "models": [
            {
                "name": "models/custom-with-object",
                "thinking": { "min": 1024, "max": 8192 }
            },
            {
                "name": "models/claude-opus-4-6(high)"
            },
            {
                "name": "models/claude-opus-4-6(none)"
            },
            {
                "name": "models/claude-opus-4-6(0)"
            },
            {
                "name": "models/work/gemini-4-neon-xhigh"
            },
            {
                "name": "models/"
            }
        ]
    });
    assert!(has_effort_suffix("claude-opus-4-6(high)"));
    assert!(has_effort_suffix("claude-opus-4-6(none)"));
    assert!(has_effort_suffix("claude-opus-4-6(8192)"));
    assert!(infer_thinking_support("work/gemini-4-neon-xhigh"));

    let resp = rewrite_model_list_bytes_with_catalog(
        &serde_json::to_vec(&input).expect("encode"),
        &PluginConfig::default(),
        embedded_thinking_catalog(),
        None,
    )
    .expect("should rewrite");
    let parsed: Value =
        serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
    let models = parsed["models"].as_array().expect("models");

    // Object-form thinking preserved untouched.
    assert_eq!(models[0]["thinking"], json!({ "min": 1024, "max": 8192 }));
    // `(high)` keeps thinking=true without injecting multi-level supportedThinkingLevels.
    assert_eq!(models[1]["thinking"], true);
    assert!(models[1].get("supportedThinkingLevels").is_none());
    // `(none)` and `(0)` get thinking=false and no supportedThinkingLevels.
    assert_eq!(models[2]["thinking"], false);
    assert!(models[2].get("supportedThinkingLevels").is_none());
    assert_eq!(models[3]["thinking"], false);
    assert!(models[3].get("supportedThinkingLevels").is_none());
    // Channel-prefixed unknown thinking model infers true.
    assert_eq!(models[4]["thinking"], true);
    // Empty bare ID `models/` is not polluted with methods/thinking.
    assert!(models[5].get("thinking").is_none());

    // 3. Empty/invalid catalog JSON is rejected instead of wiping the snapshot.
    assert!(ThinkingCatalog::from_json_slices(br#"{"models":[]}"#, None, "bad".to_string()).is_err());
    assert!(ThinkingCatalog::from_json_slices(br#"{"errors":[{"msg":"fail"}]}"#, None, "bad".to_string()).is_err());

    // 4. Local file load + revert to embedded snapshot when switched to "disabled", and failure backoff.
    let tmp_dir = std::env::temp_dir().join(format!("agy-plugin-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let custom_file = tmp_dir.join("models.json");
    std::fs::write(
        &custom_file,
        br#"{"claude":[{"id":"custom-local-test","thinking":{"levels":["low","high"]}}]}"#,
    )
    .expect("write custom models.json");

    let cache = ThinkingCatalogCache::default();
    let cfg_file = PluginConfig {
        thinking_catalog_url: custom_file.to_string_lossy().into_owned(),
        ..PluginConfig::default()
    };
    let (loaded, _, _) = cache.resolve_for_model_list(&cfg_file, false);
    assert!(loaded.source().starts_with("file:"));
    assert_eq!(
        loaded.lookup("custom-local-test", None),
        ThinkingLookup::WithLevels(vec!["low".to_string(), "high".to_string()])
    );
    // Embedded devin fallback is preserved even when custom file has no devin_models.json.
    assert_eq!(
        loaded.lookup("devin/swe-2-1", None),
        ThinkingLookup::WithLevels(vec![
            "low".to_string(),
            "medium".to_string(),
            "high".to_string(),
            "xhigh".to_string(),
            "max".to_string(),
        ])
    );

    // Switching to "disabled" reverts cleanly to embedded snapshot.
    let cfg_disabled = PluginConfig {
        thinking_catalog_url: "disabled".to_string(),
        ..PluginConfig::default()
    };
    let (reverted, _, _) = cache.resolve_for_model_list(&cfg_disabled, false);
    assert_eq!(reverted.source(), "embedded");
    assert_eq!(reverted.lookup("custom-local-test", None), ThinkingLookup::Unknown);

    // Failing custom path sets last_error and does not lose backoff state.
    let cfg_missing = PluginConfig {
        thinking_catalog_url: tmp_dir.join("does-not-exist.json").to_string_lossy().into_owned(),
        ..PluginConfig::default()
    };
    let _ = cache.resolve_for_model_list(&cfg_missing, false);
    assert!(cache.status_json()["last_error"].as_str().is_some());
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 5. Wire deserialization parity with CPA Go structs.
    let http_resp: HostHttpResponse = serde_json::from_value(json!({
        "StatusCode": 200,
        "Body": BASE64.encode(b"{\"ok\":true}")
    }))
    .expect("decode HostHttpResponse");
    assert_eq!(http_resp.status_code, 200);
    assert_eq!(http_resp.body, b"{\"ok\":true}");

    let auth_models: HostAuthModelsResponse = serde_json::from_value(json!({
        "credentials": [
            { "id": "cred-1", "auth_index": "idx-1", "provider": "codex", "models": ["gpt-6-astra"] }
        ]
    }))
    .expect("decode HostAuthModelsResponse");
    assert_eq!(auth_models.credentials.len(), 1);
    assert_eq!(auth_models.credentials[0].provider, "codex");

    // 6. Snake_case `tool_config` is also stripped on dedicated web_search normalization.
    let snake_ws = json!({
        "project": "",
        "model": "gemini-3-flash",
        "request": {
            "contents": [{ "role": "user", "parts": [{ "text": "news" }] }],
            "tools": [{ "google_search": {} }],
            "tool_config": { "function_calling_config": { "mode": "ANY" } }
        }
    });
    let env_ws = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_NORMALIZE,
        &serde_json::to_vec(&json!({
            "FromFormat": "gemini",
            "ToFormat": "antigravity",
            "Model": "gemini-3-flash",
            "Body": BASE64.encode(serde_json::to_vec(&snake_ws).expect("encode")),
        }))
        .expect("encode"),
    ));
    let ws_decoded = BASE64
        .decode(env_ws["result"]["Body"].as_str().expect("body"))
        .expect("decode");
    let ws_val: Value = serde_json::from_slice(&ws_decoded).expect("json");
    assert!(ws_val["request"].get("tool_config").is_none());
}

#[test]
fn sticky_scheduler_register_reconfigure_and_unlimited_multihop_failover() {
    use crate::abi::METHOD_PLUGIN_RECONFIGURE;

    let rt = PluginRuntime::default();
    let yaml_on = br#"
sticky_session_scheduler: true
sticky_session_ttl_sec: 3600
sticky_session_subagents: false
sticky_max_failover_hops: 0
prefer_isolated_proxy_auths: true
block_unproxied_antigravity_auths: true
"#;
    let reg_req = json!({
        "config_yaml": BASE64.encode(yaml_on),
        "schema_version": 15,
    });
    let reg_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&reg_req).expect("encode"),
    ));
    assert_eq!(reg_env["ok"], true);
    assert_eq!(reg_env["result"]["capabilities"]["scheduler"], true);
    assert!(
        reg_env["result"]["capabilities"]
            .get("session_binding_advisor")
            .is_none()
    );
    assert!(
        reg_env["result"]["capabilities"]
            .get("session_binding_outcome_observer")
            .is_none()
    );

    // Seed 5 isolated Antigravity accounts.
    let all_ids = ["ag-1", "ag-2", "ag-3", "ag-4", "ag-5"];
    rt.with_advisor(|advisor| {
        advisor.set_isolation_profiles_for_test(
            all_ids
                .iter()
                .map(|id| make_profile(id, "antigravity", true, false, 0, "isolated"))
                .collect(),
        );
    });

    let pick_for = |sid: &str, ids: &[&str]| -> Value {
        let cands: Vec<Value> = ids
            .iter()
            .map(|id| json!({"ID": id, "Provider": "antigravity", "Priority": 0}))
            .collect();
        let req = json!({
            "Provider": "antigravity",
            "Providers": ["antigravity"],
            "Model": "gemini-4-neon-xhigh",
            "Options": {
                "Headers": { "X-Session-Id": [sid] },
                "Metadata": { "selection_id": format!("sel-{sid}-{}", ids.len()) }
            },
            "Candidates": cands,
        });
        decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&req).expect("encode"),
        ))
    };

    // Turn 1: binds to first healthy account (a1).
    let t1 = pick_for("sess-alpha", &all_ids);
    assert_eq!(t1["result"]["Handled"], true);
    let a1 = t1["result"]["AuthID"].as_str().expect("a1").to_string();

    // Turns 2 & 3: stay sticky on a1 across subsequent turns.
    assert_eq!(pick_for("sess-alpha", &all_ids)["result"]["AuthID"], a1);
    assert_eq!(pick_for("sess-alpha", &all_ids)["result"]["AuthID"], a1);

    // Fail over through all 5 accounts one by one (Acc #1 -> #2 -> #3 -> #4 -> #5),
    // including the final single-candidate step (`len == 1`).
    let mut visited = vec![a1.clone()];
    for hop in 1..all_ids.len() {
        let remaining: Vec<&str> = all_ids
            .iter()
            .copied()
            .filter(|id| !visited.iter().any(|v| v == id))
            .collect();
        let resp = pick_for("sess-alpha", &remaining);
        assert_eq!(resp["result"]["Handled"], true, "hop {hop} must be handled");
        let chosen = resp["result"]["AuthID"]
            .as_str()
            .expect("chosen auth")
            .to_string();
        assert!(
            !visited.contains(&chosen),
            "hop {hop} must fail over to an unvisited healthy candidate"
        );
        // Once rebound to `chosen`, even when all accounts are healthy again, the session stays on `chosen`.
        let sticky_check = pick_for("sess-alpha", &all_ids);
        assert_eq!(
            sticky_check["result"]["AuthID"], chosen,
            "session must stay pinned to newly rebound auth after hop {hop}"
        );
        visited.push(chosen);
    }
    assert_eq!(visited.len(), 5);

    // Verify status endpoint exposes live sticky_scheduler counters.
    let status_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_MANAGEMENT_HANDLE,
        &serde_json::to_vec(&json!({
            "Method": "GET",
            "Path": "/v0/management/agy-bridge/status"
        }))
        .expect("encode"),
    ));
    let status_body = BASE64
        .decode(status_env["result"]["Body"].as_str().expect("status body"))
        .expect("decode status");
    let status_json: Value = serde_json::from_slice(&status_body).expect("status json");
    assert_eq!(status_json["plugin"]["scheduler_mode"], "sticky_scheduler");
    assert_eq!(status_json["plugin"]["sticky_session_scheduler_active"], true);
    assert_eq!(status_json["plugin"]["session_binding_advisor_active"], false);
    assert_eq!(status_json["sticky_scheduler"]["active_sessions"], 1);
    assert_eq!(status_json["sticky_scheduler"]["bindings_created"], 1);
    assert_eq!(status_json["sticky_scheduler"]["failovers"], 4);
    assert_eq!(status_json["sticky_scheduler"]["hits"], 6);

    // Reconfiguring sticky_session_scheduler=false switches back to SessionBindingAdvisor and clears sticky map.
    let reconf_req = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: false\n"),
        "schema_version": 15,
    });
    let reconf_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&reconf_req).expect("encode"),
    ));
    assert_eq!(reconf_env["ok"], true);
    assert!(reconf_env["result"]["capabilities"].get("scheduler").is_none());
    assert_eq!(
        reconf_env["result"]["capabilities"]["session_binding_advisor"],
        true
    );
    assert_eq!(
        rt.with_advisor(|a| a.active_sticky_session_count(std::time::Instant::now())),
        0
    );
}

#[test]
fn sticky_scheduler_edge_cases_hop_limit_providers_subagents_count_tokens_pin_and_proxy_guard() {
    let rt = PluginRuntime::default();

    // 1. Hop limit enforcement (`sticky_max_failover_hops: 2`).
    let reg_hop = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nsticky_max_failover_hops: 2\nsticky_session_subagents: false\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&reg_hop).expect("encode"),
    );
    rt.with_advisor(|advisor| {
        advisor.set_isolation_profiles_for_test(vec![
            make_profile("ag-1", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-2", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-3", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-4", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-unproxied", "antigravity", false, false, 0, "missing_proxy"),
        ]);
    });

    let pick = |headers: Value, metadata: Value, cands: Value| -> Value {
        let req = json!({
            "Options": { "Headers": headers, "Metadata": metadata },
            "Candidates": cands,
        });
        decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&req).expect("encode"),
        ))
    };

    let c4 = json!([
        {"ID": "ag-1", "Provider": "antigravity", "Priority": 0},
        {"ID": "ag-2", "Provider": "antigravity", "Priority": 0},
        {"ID": "ag-3", "Provider": "antigravity", "Priority": 0},
        {"ID": "ag-4", "Provider": "antigravity", "Priority": 0}
    ]);
    let b0 = pick(json!({"X-Session-Id": ["hop-sess"]}), json!({}), c4.clone());
    let first = b0["result"]["AuthID"].as_str().expect("first").to_string();

    // Hop 1 succeeds.
    let rem1: Vec<Value> = c4
        .as_array()
        .expect("arr")
        .iter()
        .filter(|c| c["ID"] != first)
        .cloned()
        .collect();
    let b1 = pick(json!({"X-Session-Id": ["hop-sess"]}), json!({}), Value::Array(rem1.clone()));
    assert_eq!(b1["result"]["Handled"], true);
    let second = b1["result"]["AuthID"].as_str().expect("second").to_string();

    // Hop 2 succeeds.
    let rem2: Vec<Value> = rem1
        .into_iter()
        .filter(|c| c["ID"] != second)
        .collect();
    let b2 = pick(json!({"X-Session-Id": ["hop-sess"]}), json!({}), Value::Array(rem2.clone()));
    assert_eq!(b2["result"]["Handled"], true);
    let third = b2["result"]["AuthID"].as_str().expect("third").to_string();

    // Hop 3 hits sticky_max_failover_hops=2 -> HTTP 429 rejection.
    let rem3: Vec<Value> = rem2
        .into_iter()
        .filter(|c| c["ID"] != third)
        .collect();
    let b3 = pick(json!({"X-Session-Id": ["hop-sess"]}), json!({}), Value::Array(rem3));
    assert_eq!(b3["result"]["Handled"], true);
    assert_eq!(b3["result"]["Reject"], true);
    assert_eq!(b3["result"]["RejectHTTPStatus"], 429);
    assert_eq!(b3["result"]["RejectCode"], "session_failover_limit_reached");

    // 2. Provider scoping: switching to codex mid-conversation does NOT clobber antigravity binding.
    let codex_cands = json!([
        {"ID": "codex-1", "Provider": "codex", "Priority": 0},
        {"ID": "codex-2", "Provider": "codex", "Priority": 0}
    ]);
    let codex_pick = pick(json!({"X-Session-Id": ["hop-sess"]}), json!({}), codex_cands);
    assert_eq!(codex_pick["result"]["Handled"], true);
    assert!(codex_pick["result"]["AuthID"].as_str().expect("codex").starts_with("codex-"));
    // Returning to antigravity still hits `third` cleanly!
    let ag_back = pick(json!({"X-Session-Id": ["hop-sess"]}), json!({}), c4.clone());
    assert_eq!(ag_back["result"]["AuthID"], third);

    // 3. Read-only `_count_tokens_operation` peeks binding without mutating counters or creating bindings.
    let hits_before = rt.with_advisor(|a| a.total_sticky_hits);
    let created_before = rt.with_advisor(|a| a.total_sticky_bindings_created);
    let ct_known = pick(
        json!({"X-Session-Id": ["hop-sess"]}),
        json!({"_count_tokens_operation": true}),
        c4.clone(),
    );
    assert_eq!(ct_known["result"]["AuthID"], third);
    let ct_new = pick(
        json!({"X-Session-Id": ["brand-new-count-only"]}),
        json!({"_count_tokens_operation": true}),
        c4.clone(),
    );
    assert_eq!(ct_new["result"]["Handled"], true);
    assert_eq!(rt.with_advisor(|a| a.total_sticky_hits), hits_before);
    assert_eq!(rt.with_advisor(|a| a.total_sticky_bindings_created), created_before);

    // 4. Explicit `pinned_auth_id` is respected without overwriting sticky binding.
    let pinned_pick = pick(
        json!({"X-Session-Id": ["hop-sess"]}),
        json!({"pinned_auth_id": first}),
        c4.clone(),
    );
    assert_eq!(pinned_pick["result"]["AuthID"], first);
    assert_eq!(
        pick(json!({"X-Session-Id": ["hop-sess"]}), json!({}), c4.clone())["result"]["AuthID"],
        third
    );

    // 5. Proxy guard inside sticky scheduler: excludes unproxied Antigravity candidates,
    //    and returns ExcludeCandidates (Handled=false) when all top-tier candidates are blocked.
    let blocked_only = json!([
        {"ID": "ag-unproxied", "Provider": "antigravity", "Priority": 0}
    ]);
    let blocked_resp = pick(json!({"X-Session-Id": ["guard-sess"]}), json!({}), blocked_only);
    assert_eq!(blocked_resp["result"]["Handled"], false);
    assert_eq!(
        blocked_resp["result"]["ExcludeCandidates"],
        json!(["ag-unproxied"])
    );

    // 6. Subagents: when sticky_session_subagents=false, child spreads away from parent.
    let parent_pick = pick(json!({"X-Session-Id": ["parent-1"]}), json!({}), c4.clone());
    let parent_auth = parent_pick["result"]["AuthID"].as_str().expect("p").to_string();
    let child_spread = pick(
        json!({"X-Session-Id": ["child-1"], "X-Parent-Session-Id": ["parent-1"]}),
        json!({}),
        c4.clone(),
    );
    assert_ne!(
        child_spread["result"]["AuthID"].as_str().expect("c"),
        parent_auth
    );

    // When sticky_session_subagents=true, new child inherits parent's healthy account.
    let reg_sub_on = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nsticky_session_subagents: true\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        crate::abi::METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&reg_sub_on).expect("encode"),
    );
    let child_inherit = pick(
        json!({"X-Session-Id": ["child-2"], "X-Parent-Session-Id": ["parent-1"]}),
        json!({}),
        c4.clone(),
    );
    assert_eq!(child_inherit["result"]["AuthID"], parent_auth);

    // 7. TTL expiration clears old binding cleanly.
    rt.with_advisor(|a| a.expire_sticky_session_for_test("parent-1"));
    let active_after_expire = rt.with_advisor(|a| {
        a.active_sticky_session_count(std::time::Instant::now())
    });
    assert!(active_after_expire >= 1); // hop-sess + child-1 + child-2 still live, parent-1 expired
    // Re-binding parent-1 creates a fresh binding (failover_hops reset to 0).
    let created_before_rebind = rt.with_advisor(|a| a.total_sticky_bindings_created);
    let _ = pick(json!({"X-Session-Id": ["parent-1"]}), json!({}), c4);
    assert_eq!(
        rt.with_advisor(|a| a.total_sticky_bindings_created),
        created_before_rebind + 1
    );
}

#[test]
fn sticky_scheduler_v021_mixed_provider_failover_exclusions_stateless_spread_and_zero_correlation_churn() {
    let rt = PluginRuntime::default();
    let reg = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nprefer_isolated_proxy_auths: true\nblock_unproxied_antigravity_auths: true\nsession_spread_window_sec: 120\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&reg).expect("encode"),
    );
    rt.with_advisor(|advisor| {
        advisor.set_isolation_profiles_for_test(vec![
            make_profile("ag-1", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-2", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-unproxied", "antigravity", false, false, 0, "missing_proxy"),
        ]);
    });

    let pick = |headers: Value, metadata: Value, cands: Value| -> Value {
        let req = json!({
            "Options": { "Headers": headers, "Metadata": metadata },
            "Candidates": cands,
        });
        decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&req).expect("encode"),
        ))
    };

    // 1. Mixed-route failover stays within `antigravity` even when `gemini-cli` has 0 in-flight
    //    and `ag-2` has higher load, preventing CPA's cross-provider signature replay rejection.
    let ag_only = json!([
        {"ID": "ag-1", "Provider": "antigravity", "Priority": 0}
    ]);
    let b0 = pick(json!({"X-Session-Id": ["mixed-sess"]}), json!({}), ag_only);
    assert_eq!(b0["result"]["AuthID"], "ag-1");

    // Put artificial in-flight pressure on ag-2 so gemini-cli would score strictly higher if mixed freely.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&json!({
            "RequestID": "req-load-ag2",
            "ToFormat": "antigravity",
            "Metadata": { "selected_auth_id": "ag-2", "selection_id": "sel-ignored-in-sticky-mode" }
        }))
        .expect("encode"),
    );

    let mixed_after_ag1_fails = json!([
        {"ID": "ag-2", "Provider": "antigravity", "Priority": 0},
        {"ID": "gcli-1", "Provider": "gemini-cli", "Priority": 0},
        {"ID": "gcli-2", "Provider": "gemini-cli", "Priority": 0}
    ]);
    let b1 = pick(
        json!({"X-Session-Id": ["mixed-sess"]}),
        json!({}),
        mixed_after_ag1_fails,
    );
    assert_eq!(b1["result"]["Handled"], true);
    assert_eq!(b1["result"]["AuthID"], "ag-2");

    // Once ALL antigravity candidates are exhausted, failover crosses cleanly to gemini-cli.
    let gcli_only = json!([
        {"ID": "gcli-1", "Provider": "gemini-cli", "Priority": 0},
        {"ID": "gcli-2", "Provider": "gemini-cli", "Priority": 0}
    ]);
    let b2 = pick(json!({"X-Session-Id": ["mixed-sess"]}), json!({}), gcli_only);
    assert_eq!(b2["result"]["Handled"], true);
    assert!(b2["result"]["AuthID"].as_str().expect("gcli").starts_with("gcli-"));

    // Clear artificial load on ag-2.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_COMPLETE,
        &serde_json::to_vec(&json!({
            "RequestID": "req-load-ag2",
            "Metadata": { "selected_auth_id": "ag-2", "selection_id": "sel-ignored-in-sticky-mode" }
        }))
        .expect("encode"),
    );

    // 2. Mixed route with blocked Antigravity + clean non-Antigravity preserves ExcludeCandidates
    //    when declining on countTokens and stateless requests.
    let mixed_blocked = json!([
        {"ID": "ag-unproxied", "Provider": "antigravity", "Priority": 0},
        {"ID": "gcli-1", "Provider": "gemini-cli", "Priority": 0}
    ]);
    let ct_resp = pick(
        json!({}),
        json!({"_count_tokens_operation": true}),
        mixed_blocked.clone(),
    );
    assert_eq!(ct_resp["result"]["Handled"], false);
    assert_eq!(ct_resp["result"]["ExcludeCandidates"], json!(["ag-unproxied"]));

    let stateless_mixed = pick(json!({}), json!({}), mixed_blocked);
    assert_eq!(stateless_mixed["result"]["Handled"], false);
    assert_eq!(
        stateless_mixed["result"]["ExcludeCandidates"],
        json!(["ag-unproxied"])
    );

    // 3. Stateless Antigravity requests (no X-Session-Id) spread across distinct accounts via last_bound_at.
    let rt_spread = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt_spread,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&reg).expect("encode"),
    );
    rt_spread.with_advisor(|advisor| {
        advisor.set_isolation_profiles_for_test(vec![
            make_profile("ag-a", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-b", "antigravity", true, false, 0, "isolated"),
        ]);
    });
    let two_ag = json!([
        {"ID": "ag-a", "Provider": "antigravity", "Priority": 0},
        {"ID": "ag-b", "Provider": "antigravity", "Priority": 0}
    ]);
    let s1 = decode_envelope(&dispatch_with_runtime(
        &rt_spread,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({"Options": {}, "Candidates": two_ag})).expect("encode"),
    ));
    let s2 = decode_envelope(&dispatch_with_runtime(
        &rt_spread,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({"Options": {}, "Candidates": two_ag})).expect("encode"),
    ));
    assert_eq!(s1["result"]["Handled"], true);
    assert_eq!(s2["result"]["Handled"], true);
    assert_ne!(s1["result"]["AuthID"], s2["result"]["AuthID"]);

    // 4. In sticky scheduler mode, selection_to_auth / pending_outcomes stay completely empty
    //    (zero wasted correlation allocations on request_after / complete / usage hooks).
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "SelectionID": "sel-usage-ignored",
            "AuthID": "ag-1",
            "Failed": false
        }))
        .expect("encode"),
    );
    assert_eq!(
        rt.with_advisor(|a| a.selection_correlation_len_for_test()),
        0
    );
}

#[test]
fn hot_added_unknown_antigravity_auth_triggers_refresh_with_negative_cache_and_backoff() {
    use crate::abi::SchedulerAuthCandidate;
    use std::time::{Duration, Instant};

    let rt = PluginRuntime::default();
    let now = Instant::now();

    // Seed warm cache with only ag-1.
    rt.with_advisor(|a| {
        a.set_isolation_profiles_for_test(vec![make_profile(
            "ag-1",
            "antigravity",
            true,
            false,
            0,
            "isolated",
        )]);
    });

    // Warm known auth -> no refresh needed, wait_if_in_flight=false.
    let (needs, wait, _, missing) =
        rt.with_advisor(|a| a.plan_isolation_refresh_for_auth_id(Some("ag-1"), now));
    assert!(!needs);
    assert!(!wait);
    assert!(missing.is_empty());

    // Hot-added unknown auth -> triggers immediate refresh with wait_if_in_flight=true.
    let (needs, wait, cache_gen, missing) =
        rt.with_advisor(|a| a.plan_isolation_refresh_for_auth_id(Some("ag-new"), now));
    assert!(needs);
    assert!(wait);
    assert_eq!(missing, vec!["ag-new".to_string()]);

    // Non-Antigravity unknown candidate is ignored; unknown Antigravity candidate is collected.
    let cands = vec![
        SchedulerAuthCandidate {
            id: "codex-new".to_string(),
            provider: "codex".to_string(),
            priority: 0,
        },
        SchedulerAuthCandidate {
            id: "ag-1".to_string(),
            provider: "antigravity".to_string(),
            priority: 0,
        },
        SchedulerAuthCandidate {
            id: "ag-new-2".to_string(),
            provider: "antigravity".to_string(),
            priority: 0,
        },
        SchedulerAuthCandidate {
            id: "ag-new-2".to_string(),
            provider: "antigravity".to_string(),
            priority: 0,
        },
    ];
    let (needs_c, wait_c, _, missing_c) =
        rt.with_advisor(|a| a.plan_isolation_refresh_for_candidates(Some(&cands), now));
    assert!(needs_c);
    assert!(wait_c);
    assert_eq!(missing_c, vec!["ag-new-2".to_string()]);

    // After refresh completes and `ag-missing` is still absent from the host map,
    // it is negatively cached for 30s so repeated requests do NOT spam host.auth.list.
    rt.with_advisor(|a| {
        let map = crate::advisor::build_profile_map(vec![make_profile(
            "ag-1",
            "antigravity",
            true,
            false,
            0,
            "isolated",
        )]);
        let _ = a.swap_isolation_profiles_with_checked_missing(
            map,
            cache_gen,
            &["ag-missing".to_string()],
        );
    });
    let (needs_suppressed, _, _, _) =
        rt.with_advisor(|a| a.plan_isolation_refresh_for_auth_id(Some("ag-missing"), now));
    assert!(!needs_suppressed);

    // After negative TTL expires, `ag-missing` is eligible for re-check again.
    let (needs_after_ttl, _, _, missing_after_ttl) = rt.with_advisor(|a| {
        a.plan_isolation_refresh_for_auth_id(Some("ag-missing"), now + Duration::from_secs(31))
    });
    assert!(needs_after_ttl);
    assert_eq!(missing_after_ttl, vec!["ag-missing".to_string()]);

    // If `ag-missing` appears in a later refresh, its negative cache entry is cleared immediately.
    rt.with_advisor(|a| {
        assert!(a.has_unknown_auth_negative_entry_for_test("ag-missing"));
        let map = crate::advisor::build_profile_map(vec![
            make_profile("ag-1", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-missing", "antigravity", false, false, 0, "missing_proxy"),
        ]);
        let _ = a.swap_isolation_profiles_with_checked_missing(map, cache_gen, &[]);
        assert!(!a.has_unknown_auth_negative_entry_for_test("ag-missing"));
    });

    // Stale `expected_gen` is rejected without mutating cached profiles or negative cache.
    rt.with_advisor(|a| {
        let map = crate::advisor::build_profile_map(vec![make_profile(
            "ag-stale",
            "antigravity",
            true,
            false,
            0,
            "isolated",
        )]);
        assert!(
            a.swap_isolation_profiles_with_checked_missing(
                map,
                cache_gen.wrapping_add(99),
                &["ag-should-not-cache".to_string()],
            )
            .is_none()
        );
        assert!(!a.has_unknown_auth_negative_entry_for_test("ag-should-not-cache"));
    });

    // During refresh error backoff (15s), unknown auths do not trigger refresh storms.
    rt.with_advisor(|a| a.set_isolation_cache_failed_at_for_test(Some(now)));
    let (needs_backoff, _, _, _) =
        rt.with_advisor(|a| a.plan_isolation_refresh_for_auth_id(Some("ag-err"), now));
    assert!(!needs_backoff);

    // Overflow (>512 missing IDs) triggers negative-cache overflow backoff instead of thrashing.
    rt.with_advisor(|a| {
        a.invalidate_isolation_cache();
        let cur_gen = a.isolation_cache_generation();
        let many_missing: Vec<String> = (0..520).map(|i| format!("ag-miss-{i}")).collect();
        let map = crate::advisor::build_profile_map(vec![make_profile(
            "ag-1",
            "antigravity",
            true,
            false,
            0,
            "isolated",
        )]);
        let _ = a.swap_isolation_profiles_with_checked_missing(map, cur_gen, &many_missing);
        assert!(a.unknown_auth_overflow_active_for_test(now));
        let (needs_overflow, _, _, _) =
            a.plan_isolation_refresh_for_auth_id(Some("ag-miss-519"), now);
        assert!(!needs_overflow);
        // Clears automatically after UNKNOWN_AUTH_NEGATIVE_TTL.
        let (needs_after_overflow, _, _, _) = a.plan_isolation_refresh_for_auth_id(
            Some("ag-miss-519"),
            now + Duration::from_secs(31),
        );
        assert!(needs_after_overflow);
    });

    // Invalidating isolation cache clears negative cache entries and overflow backoff.
    rt.with_advisor(|a| {
        assert!(a.has_unknown_auth_negative_entry_for_test("ag-miss-0"));
        a.invalidate_isolation_cache();
        assert!(!a.has_unknown_auth_negative_entry_for_test("ag-miss-0"));
        assert!(!a.unknown_auth_overflow_active_for_test(now));
    });
}

#[test]
fn refresh_coordinator_enforces_2s_gap_for_unknown_auth_and_waits_when_in_flight() {
    use crate::abi::METHOD_PLUGIN_RECONFIGURE;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let rt = Arc::new(PluginRuntime::default());
    let reg = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nblock_unproxied_antigravity_auths: true\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&reg).expect("encode"),
    );

    let list_calls = Arc::new(AtomicUsize::new(0));
    let start_gen = rt.with_advisor(|a| a.isolation_cache_generation());

    // 1. Initial refresh populates cache with ag-1 only.
    let res1 = rt.run_single_flight_isolation_refresh_with(false, true, start_gen, &[], |_, _| {
        list_calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![make_profile(
            "ag-1",
            "antigravity",
            true,
            false,
            0,
            "isolated",
        )])
    });
    assert!(res1.is_some());
    assert_eq!(list_calls.load(Ordering::SeqCst), 1);

    // 2. Concurrent hot-added auth refresh: Thread A starts slow refresh returning unproxied `ag-hot`;
    //    Thread B arrives while Thread A is in flight and waits until Thread A lands the fresh profile
    //    without triggering a duplicate host RPC.
    let (started_tx, started_rx) = mpsc::channel();
    let (b_ready_tx, b_ready_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let rt_a = Arc::clone(&rt);
    let calls_a = Arc::clone(&list_calls);
    let missing_a = vec!["ag-hot".to_string()];
    let handle_a = std::thread::spawn(move || {
        rt_a.run_single_flight_isolation_refresh_with(
            false,
            true,
            start_gen,
            &missing_a,
            |_, _| {
                calls_a.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
                Ok(vec![
                    make_profile("ag-1", "antigravity", true, false, 0, "isolated"),
                    make_profile("ag-hot", "antigravity", false, false, 0, "missing_proxy"),
                ])
            },
        )
    });

    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("thread A started");

    let rt_b = Arc::clone(&rt);
    let calls_b = Arc::clone(&list_calls);
    let missing_b = vec!["ag-hot".to_string()];
    let handle_b = std::thread::spawn(move || {
        let _ = b_ready_tx.send(());
        let waiter_res = rt_b.run_single_flight_isolation_refresh_with(
            false,
            true,
            start_gen,
            &missing_b,
            |_, _| {
                calls_b.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        );
        // Right after waiting returns, Thread B MUST see unproxied `ag-hot` and block it!
        let cfg = rt_b.config_snapshot();
        let req = crate::abi::RequestInterceptRequest {
            request_id: "r-hot-b".to_string(),
            to_format: "antigravity".to_string(),
            headers: None,
            metadata: Some(
                json!({ "selected_auth_id": "ag-hot" })
                    .as_object()
                    .expect("obj")
                    .clone(),
            ),
        };
        (
            waiter_res.is_none(),
            rt_b.with_advisor(|a| a.check_outbound_proxy_guard(&req, &cfg)),
        )
    });

    b_ready_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("thread B ready");
    std::thread::sleep(Duration::from_millis(80));
    let _ = release_tx.send(());

    assert!(handle_a.join().expect("thread A join").is_some());
    let (waiter_did_not_refetch, guard_resp) = handle_b.join().expect("thread B join");
    assert!(waiter_did_not_refetch);
    let (resp, _) = guard_resp.expect("hot-added unproxied auth must be blocked immediately");
    assert!(resp.terminate);
    assert_eq!(resp.terminate_scope, "credential");
    assert_eq!(resp.status_code, 503);
    assert_eq!(list_calls.load(Ordering::SeqCst), 2);

    // 3. Another unknown auth arriving within 2s is rate-limited by the global 2s gap.
    let (needs_2, wait_2, gen_2, missing_2) =
        rt.with_advisor(|a| a.plan_isolation_refresh_for_auth_id(Some("ag-hot-2"), Instant::now()));
    assert!(needs_2 && wait_2);
    let res3 =
        rt.run_single_flight_isolation_refresh_with(false, wait_2, gen_2, &missing_2, |_, _| {
            list_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        });
    assert!(res3.is_none());
    assert_eq!(list_calls.load(Ordering::SeqCst), 2);

    // 4. Full refresh (`checked_missing_ids` empty) is NEVER blocked by the 2s unknown-auth gap.
    let res_full =
        rt.run_single_flight_isolation_refresh_with(true, true, gen_2, &[], |_, _| {
            list_calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![make_profile(
                "ag-1",
                "antigravity",
                true,
                false,
                0,
                "isolated",
            )])
        });
    assert!(res_full.is_some());
    assert_eq!(list_calls.load(Ordering::SeqCst), 3);

    // 5. METHOD_PLUGIN_RECONFIGURE clears the 2s unknown-auth gap immediately.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&reg).expect("encode"),
    );
    let gen_after_reconf = rt.with_advisor(|a| a.isolation_cache_generation());
    let res_after_reconf = rt.run_single_flight_isolation_refresh_with(
        false,
        true,
        gen_after_reconf,
        &["ag-post-reconf".to_string()],
        |_, _| {
            list_calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![make_profile(
                "ag-1",
                "antigravity",
                true,
                false,
                0,
                "isolated",
            )])
        },
    );
    assert!(res_after_reconf.is_some());
    assert_eq!(list_calls.load(Ordering::SeqCst), 4);

    // 6. Failed refresh actually invokes fetcher and does NOT negative-cache `checked_missing_ids`.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&reg).expect("encode"),
    );
    let gen_before_fail = rt.with_advisor(|a| a.isolation_cache_generation());
    let fail_calls = AtomicUsize::new(0);
    let res_fail = rt.run_single_flight_isolation_refresh_with(
        false,
        true,
        gen_before_fail,
        &["ag-fail-probe".to_string()],
        |_, _| {
            fail_calls.fetch_add(1, Ordering::SeqCst);
            Err("transient host error".to_string())
        },
    );
    assert!(res_fail.is_none());
    assert_eq!(fail_calls.load(Ordering::SeqCst), 1);
    assert!(
        !rt.with_advisor(|a| a.has_unknown_auth_negative_entry_for_test("ag-fail-probe"))
    );
}

#[test]
fn quota_bucket_classifier_and_429_parser_handle_real_google_payloads() {
    use crate::quota::{
        DEFAULT_HARD_QUOTA_COOLDOWN, antigravity_quota_bucket, parse_quota_exhaustion,
    };
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    // 1. Proven shared hydrogen/helium bucket vs isolated neon/carbon/claude buckets.
    assert_eq!(
        antigravity_quota_bucket("gemini-4-hydrogen-medium").as_deref(),
        Some("ag-gemini-hydrogen-helium")
    );
    assert_eq!(
        antigravity_quota_bucket("models/gemini-helium-xhigh").as_deref(),
        Some("ag-gemini-hydrogen-helium")
    );
    assert_eq!(
        antigravity_quota_bucket("gemini-helium-high").as_deref(),
        Some("ag-gemini-hydrogen-helium")
    );
    assert_eq!(
        antigravity_quota_bucket("gemini-4-hydrogen-tiered-xhigh").as_deref(),
        Some("ag-gemini-hydrogen-helium")
    );
    assert_eq!(
        antigravity_quota_bucket("gemini-4-neon-xhigh").as_deref(),
        Some("gemini-4-neon")
    );
    assert_eq!(
        antigravity_quota_bucket("gemini-4-neon-low").as_deref(),
        Some("gemini-4-neon")
    );
    assert_eq!(
        antigravity_quota_bucket("claude-opus-5-5-high").as_deref(),
        Some("claude-opus-5-5")
    );
    assert_eq!(
        antigravity_quota_bucket("claude-opus-5-5(max)").as_deref(),
        Some("claude-opus-5-5")
    );
    assert_eq!(
        antigravity_quota_bucket("custom-model(thinking)"),
        antigravity_quota_bucket("custom-model-thinking")
    );
    assert_ne!(
        antigravity_quota_bucket("claude-opus-5-5-high"),
        antigravity_quota_bucket("gemini-4-hydrogen-medium")
    );
    assert_ne!(
        antigravity_quota_bucket("gemini-4-neon-xhigh"),
        antigravity_quota_bucket("gemini-helium-xhigh")
    );
    assert_eq!(antigravity_quota_bucket(""), None);

    // 2. Real Google cloudcode-pa.googleapis.com 429 QUOTA_EXHAUSTED payload with RFC3339 timestamp.
    // Fixed reference wall clock: 2026-12-22T16:49:18Z (epoch 1797958158).
    let now_wall = UNIX_EPOCH + Duration::from_secs(1_797_958_158);
    let real_body = json!({
        "error": {
            "code": 429,
            "message": "Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 158h48m39s.",
            "status": "RESOURCE_EXHAUSTED",
            "details": [
                {
                    "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                    "reason": "QUOTA_EXHAUSTED",
                    "domain": "cloudcode-pa.googleapis.com",
                    "metadata": {
                        "uiMessage": "true",
                        "model": "gemini-4-hydrogen-medium",
                        "quotaResetDelay": "158h48m39.257542369s",
                        "quotaResetTimeStamp": "2026-12-29T04:37:57Z"
                    }
                },
                {
                    "@type": "type.googleapis.com/google.rpc.RetryInfo",
                    "retryDelay": "571719.257542369s"
                }
            ]
        }
    })
    .to_string();
    let parsed = parse_quota_exhaustion(429, &real_body, now_wall).expect("must parse real 429");
    assert_eq!(parsed.reason, "QUOTA_EXHAUSTED");
    assert_eq!(
        parsed.metadata_model.as_deref(),
        Some("gemini-4-hydrogen-medium")
    );
    // 2026-12-29T04:37:57Z - 2026-12-22T16:49:18Z = 560,919s.
    assert_eq!(parsed.duration, Duration::from_secs(560_919));

    // 3. Past quotaResetTimeStamp is ignored cleanly.
    let past_body = json!({
        "error": {
            "code": 429,
            "details": [{
                "reason": "QUOTA_EXHAUSTED",
                "metadata": { "quotaResetTimeStamp": "2020-01-01T00:00:00Z" }
            }]
        }
    })
    .to_string();
    assert!(parse_quota_exhaustion(429, &past_body, now_wall).is_none());

    // 4. Priority fallback: quotaResetDelay, retryDelay, "Resets in ...", and 15m default.
    let q_delay = json!({
        "error": {
            "details": [{
                "reason": "QUOTA_ENDPOINT_EXHAUSTED",
                "metadata": { "quotaResetDelay": "2h30m" }
            }]
        }
    })
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &q_delay, now_wall)
            .expect("quotaResetDelay")
            .duration,
        Duration::from_secs(9_000)
    );

    let r_delay = json!({
        "error": {
            "details": [
                { "reason": "QUOTA_PRODUCT_EXHAUSTED" },
                { "retryDelay": "601.2s" }
            ]
        }
    })
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &r_delay, now_wall)
            .expect("retryDelay")
            .duration,
        Duration::from_secs(602)
    );

    let msg_delay = json!({
        "error": {
            "message": "Individual quota reached. Resets in 45m10s.",
            "details": [{ "reason": "QUOTA_RECIPE_EXHAUSTED" }]
        }
    })
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &msg_delay, now_wall)
            .expect("resets in message")
            .duration,
        Duration::from_secs(2_710)
    );

    let no_delay = json!({
        "error": { "details": [{ "reason": "QUOTA_EXHAUSTED" }] }
    })
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &no_delay, now_wall)
            .expect("default fallback")
            .duration,
        DEFAULT_HARD_QUOTA_COOLDOWN
    );

    // 5. RATE_LIMIT_EXCEEDED (<5m ignored, >=5m tracked) and MODEL_CAPACITY_EXHAUSTED ignored.
    let short_rl = json!({
        "error": {
            "details": [
                { "reason": "RATE_LIMIT_EXCEEDED" },
                { "retryDelay": "120s" }
            ]
        }
    })
    .to_string();
    assert!(parse_quota_exhaustion(429, &short_rl, now_wall).is_none());

    let long_rl = json!({
        "error": {
            "details": [
                { "reason": "RATE_LIMIT_EXCEEDED" },
                { "retryDelay": "300s" }
            ]
        }
    })
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &long_rl, now_wall)
            .expect("long rate limit")
            .duration,
        Duration::from_secs(300)
    );

    let capacity = json!({
        "error": {
            "details": [
                { "reason": "MODEL_CAPACITY_EXHAUSTED" },
                { "retryDelay": "600s" }
            ]
        }
    })
    .to_string();
    assert!(parse_quota_exhaustion(429, &capacity, now_wall).is_none());

    // 6. Non-429 and non-ASCII timestamp strings never match or panic.
    assert!(parse_quota_exhaustion(503, &real_body, now_wall).is_none());
    let utf8_ts = json!({
        "error": {
            "details": [{
                "reason": "QUOTA_EXHAUSTED",
                "metadata": { "quotaResetTimeStamp": "éééééééééééééééééééé" }
            }]
        }
    })
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &utf8_ts, SystemTime::now())
            .expect("utf8 fallback")
            .duration,
        DEFAULT_HARD_QUOTA_COOLDOWN
    );

    // 7. Review fixes: JSON rejections never fall through to text fallback; error arrays unwrap;
    //    word-boundary matching ignores compound tokens; compound spaces / µs / strict RFC3339.
    let short_rl_tricky_msg = json!({
        "error": {
            "message": "QUOTA_EXHAUSTED mentioned in hint text",
            "details": [
                { "reason": "RATE_LIMIT_EXCEEDED" },
                { "retryDelay": "30s" }
            ]
        }
    })
    .to_string();
    assert!(parse_quota_exhaustion(429, &short_rl_tricky_msg, now_wall).is_none());

    // Escaped past RFC3339 timestamp inside valid JSON stays rejected.
    let escaped_past = r#"{"error":{"details":[{"reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetTimeStamp":"2020-01-01T00\u003a00\u003a00Z"}}]}}"#;
    assert!(parse_quota_exhaustion(429, escaped_past, now_wall).is_none());

    // Unrecognized reason with past metadata timestamp does NOT fall through to 15m default.
    let unknown_reason_past_ts = json!({
        "error": {
            "message": "Individual quota reached.",
            "details": [{
                "reason": "CUSTOM_SUB_REASON",
                "metadata": { "quotaResetTimeStamp": "2020-01-01T00:00:00Z" }
            }]
        }
    })
    .to_string();
    assert!(parse_quota_exhaustion(429, &unknown_reason_past_ts, now_wall).is_none());

    // Google JSON error array unwraps cleanly (both compound delay and spaced "Resets in 1h 30m").
    let array_ok = json!([{
        "error": {
            "code": 429,
            "message": "Individual quota reached. Resets in 1h 30m.",
            "details": [{ "reason": "QUOTA_EXHAUSTED" }]
        }
    }])
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &array_ok, now_wall)
            .expect("array unwrap + spaced duration")
            .duration,
        Duration::from_secs(5_400)
    );
    let array_delay = json!([{
        "error": {
            "code": 429,
            "details": [{
                "reason": "QUOTA_EXHAUSTED",
                "metadata": { "quotaResetDelay": "2h" }
            }]
        }
    }])
    .to_string();
    assert_eq!(
        parse_quota_exhaustion(429, &array_delay, now_wall)
            .expect("array unwrap + quotaResetDelay")
            .duration,
        Duration::from_secs(7_200)
    );

    // Compound token in non-JSON text fallback must NOT false-positive.
    assert!(parse_quota_exhaustion(429, "TPU_EXECUTE_ERROR_QUOTA_EXHAUSTED", now_wall).is_none());

    // Strict RFC3339 rejects empty fraction and non-digit timezone components.
    assert!(crate::quota::parse_rfc3339_system_time("2026-12-29T04:37:57.Z").is_none());
    assert!(crate::quota::parse_rfc3339_system_time("2026-12-29T04:37:57+-1:-5").is_none());
    assert!(crate::quota::parse_rfc3339_system_time("2026-+1-+2T+0:+0:+0Z").is_none());
    assert!(crate::quota::parse_rfc3339_system_time("2026-12-29T04:37:57.500Z").is_some());

    // Go duration with Unicode micro sign (µs) parses cleanly (below 5m threshold -> None for RATE_LIMIT_EXCEEDED).
    let micro_rl = json!({
        "error": {
            "details": [
                { "reason": "RATE_LIMIT_EXCEEDED" },
                { "retryDelay": "500µs" }
            ]
        }
    })
    .to_string();
    assert!(parse_quota_exhaustion(429, &micro_rl, now_wall).is_none());
}

#[test]
fn passive_quota_bucket_cooldown_fails_over_immediately_and_clears_on_success_or_disable() {
    use crate::abi::METHOD_PLUGIN_RECONFIGURE;

    let rt = PluginRuntime::default();
    let reg_on = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nshare_quota_bucket_cooldown: true\nprefer_isolated_proxy_auths: true\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&reg_on).expect("encode"),
    );

    rt.with_advisor(|a| {
        a.set_isolation_profiles_for_test(vec![
            make_profile("ag-1", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-2", "antigravity", true, false, 0, "isolated"),
        ]);
    });

    let cands = json!([
        {"ID": "ag-1", "Provider": "antigravity", "Priority": 0},
        {"ID": "ag-2", "Provider": "antigravity", "Priority": 0}
    ]);
    let pick = |sid: &str, model: &str, candidates: Value| -> Value {
        let req = json!({
            "Provider": "antigravity",
            "Providers": ["antigravity"],
            "Model": model,
            "Options": { "Headers": { "X-Session-Id": [sid] } },
            "Candidates": candidates,
        });
        decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_SCHEDULER_PICK,
            &serde_json::to_vec(&req).expect("encode"),
        ))
    };

    // Bind session to first auth (`bound`).
    let first = pick("q-sess", "gemini-4-hydrogen-medium", cands.clone())["result"]["AuthID"]
        .as_str()
        .expect("bound")
        .to_string();
    let other = if first == "ag-1" { "ag-2" } else { "ag-1" }.to_string();

    // Report 429 QUOTA_EXHAUSTED on `gemini-4-hydrogen-medium` for `first` (with 2h delay).
    let body_2h = json!({
        "error": {
            "code": 429,
            "message": "Individual quota reached. Resets in 2h.",
            "details": [{
                "reason": "QUOTA_EXHAUSTED",
                "metadata": {
                    "model": "gemini-4-hydrogen-medium",
                    "quotaResetDelay": "2h"
                }
            }]
        }
    })
    .to_string();
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-4-hydrogen-medium",
            "AuthID": first,
            "Failed": true,
            "Failure": { "StatusCode": 429, "Body": body_2h }
        }))
        .expect("encode"),
    );

    // Same session switching to sibling model `gemini-helium-xhigh` bypasses `first` immediately (0 extra 429)!
    let switched = pick("q-sess", "gemini-helium-xhigh", cands.clone());
    assert_eq!(switched["result"]["Handled"], true);
    assert_eq!(switched["result"]["AuthID"], other);
    assert_eq!(rt.with_advisor(|a| a.total_quota_bucket_avoided), 1);

    // New session on `gemini-helium-high` also skips `first`.
    let new_sess = pick("q-sess-2", "gemini-helium-high", cands.clone());
    assert_eq!(new_sess["result"]["AuthID"], other);

    // Independent bucket (`claude-opus-5-5-high` / `gemini-4-neon-xhigh`) is NOT affected.
    let claude_sess = pick("q-claude", "claude-opus-5-5-high", cands.clone());
    assert_eq!(claude_sess["result"]["Handled"], true);
    assert_eq!(
        rt.with_advisor(|a| a.quota_bucket_snapshot(std::time::Instant::now()).active_exhausted_entries),
        1
    );

    // Exhaust `other` as well, with a SHORTER 30m reset -> all exhausted fallback picks soonest-resetting (`other`).
    let body_30m = json!({
        "error": {
            "details": [{
                "reason": "QUOTA_EXHAUSTED",
                "metadata": { "quotaResetDelay": "30m" }
            }]
        }
    })
    .to_string();
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-helium-medium",
            "AuthID": other,
            "Failed": true,
            "Failure": { "StatusCode": 429, "Body": body_30m }
        }))
        .expect("encode"),
    );
    let fallback_pick = pick("q-all-exhausted", "gemini-helium-xhigh", cands.clone());
    assert_eq!(fallback_pick["result"]["Handled"], true);
    assert_eq!(fallback_pick["result"]["AuthID"], other);

    // Unrelated reconfigure preserving `share_quota_bucket_cooldown: true` keeps active entries.
    let reconf_keep = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nshare_quota_bucket_cooldown: true\nsticky_session_ttl_sec: 7200\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&reconf_keep).expect("encode"),
    );
    assert_eq!(
        rt.with_advisor(|a| a.quota_bucket_snapshot(std::time::Instant::now()).active_exhausted_entries),
        2
    );

    // Status endpoint reports quota_buckets metrics.
    let status_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_MANAGEMENT_HANDLE,
        &serde_json::to_vec(&json!({
            "Method": "GET",
            "Path": "/v0/management/agy-bridge/status"
        }))
        .expect("encode"),
    ));
    let body_bytes = BASE64
        .decode(status_env["result"]["Body"].as_str().expect("status body"))
        .expect("decode");
    let status: Value = serde_json::from_slice(&body_bytes).expect("json");
    assert_eq!(status["quota_buckets"]["enabled"], true);
    assert_eq!(status["quota_buckets"]["active_exhausted_entries"], 2);
    assert_eq!(status["quota_buckets"]["active_exhausted_auths"], 2);
    assert_eq!(status["quota_buckets"]["recorded"], 2);
    // Only the sticky bypass on `q-sess` actually changed the winner; `q-sess-2` would already
    // have preferred `other` because `first` had a recent 429 failure penalty.
    assert_eq!(status["quota_buckets"]["avoided"], 1);

    // An older in-flight request (`RequestedAt` before the 429) must NOT clear the cooldown.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-helium-xhigh",
            "AuthID": first,
            "RequestedAt": "2020-01-01T00:00:00Z",
            "Failed": false
        }))
        .expect("encode"),
    );
    assert_eq!(
        rt.with_advisor(|a| a.quota_bucket_snapshot(std::time::Instant::now()).active_exhausted_entries),
        2
    );
    assert_eq!(rt.with_advisor(|a| a.total_quota_bucket_cleared), 0);

    // A tracked request started BEFORE the 429 (by RequestID) also must NOT clear the cooldown.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_REQUEST_INTERCEPT_AFTER,
        &serde_json::to_vec(&json!({
            "RequestID": "inflight-pre-429",
            "ToFormat": "antigravity",
            "Metadata": { "selected_auth_id": first }
        }))
        .expect("encode"),
    );
    // Record a fresh 429 AFTER `inflight-pre-429` started (slightly longer delay so entry updates).
    let body_3h = json!({
        "error": {
            "details": [{
                "reason": "QUOTA_EXHAUSTED",
                "metadata": { "quotaResetDelay": "3h" }
            }]
        }
    })
    .to_string();
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-4-hydrogen-medium",
            "AuthID": first,
            "Failed": true,
            "Failure": { "StatusCode": 429, "Body": body_3h }
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "RequestID": "inflight-pre-429",
            "Provider": "antigravity",
            "Model": "gemini-helium-xhigh",
            "AuthID": first,
            "Failed": false
        }))
        .expect("encode"),
    );
    assert_eq!(
        rt.with_advisor(|a| a.quota_bucket_snapshot(std::time::Instant::now()).active_exhausted_entries),
        2
    );
    assert_eq!(rt.with_advisor(|a| a.total_quota_bucket_cleared), 0);

    // A fresh request started AFTER the 429 clears `first`'s bucket cooldown immediately.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-helium-xhigh",
            "AuthID": first,
            "RequestedAt": "2099-01-01T00:00:00Z",
            "Failed": false
        }))
        .expect("encode"),
    );
    assert_eq!(
        rt.with_advisor(|a| a.quota_bucket_snapshot(std::time::Instant::now()).active_exhausted_entries),
        1
    );
    assert_eq!(rt.with_advisor(|a| a.total_quota_bucket_cleared), 1);

    // Disabling `share_quota_bucket_cooldown` clears remaining cooldowns cleanly.
    let reconf_off = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nshare_quota_bucket_cooldown: false\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&reconf_off).expect("encode"),
    );
    assert_eq!(
        rt.with_advisor(|a| a.quota_bucket_snapshot(std::time::Instant::now()).active_exhausted_entries),
        0
    );
}

#[test]
fn quota_bucket_mixed_provider_bypass_and_advisor_mode_and_expiry() {
    let rt = PluginRuntime::default();
    let reg = json!({
        "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\nshare_quota_bucket_cooldown: true\n"),
        "schema_version": 15,
    });
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&reg).expect("encode"),
    );
    rt.with_advisor(|a| {
        a.set_isolation_profiles_for_test(vec![
            make_profile("ag-1", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-2", "antigravity", true, false, 0, "isolated"),
        ]);
    });

    // Bind sticky session to `ag-1`.
    let b0 = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-4-hydrogen-medium",
            "Options": { "Headers": { "X-Session-Id": ["mix-q"] } },
            "Candidates": [{ "ID": "ag-1", "Provider": "antigravity", "Priority": 0 }]
        }))
        .expect("encode"),
    ));
    assert_eq!(b0["result"]["AuthID"], "ag-1");

    // Exhaust `ag-1` on `gemini-4-hydrogen-medium`.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-4-hydrogen-medium",
            "AuthID": "ag-1",
            "Failed": true,
            "Failure": {
                "StatusCode": 429,
                "Body": json!({"error":{"details":[{"reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetDelay":"1h"}}]}}).to_string()
            }
        }))
        .expect("encode"),
    );

    // Mixed route where only `ag-1` is Antigravity and `gcli-1` is healthy -> bypasses exhausted `ag-1` to `gcli-1`.
    let b1 = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-helium-xhigh",
            "Options": { "Headers": { "X-Session-Id": ["mix-q"] } },
            "Candidates": [
                { "ID": "ag-1", "Provider": "antigravity", "Priority": 0 },
                { "ID": "gcli-1", "Provider": "gemini-cli", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    assert_eq!(b1["result"]["Handled"], true);
    assert_eq!(b1["result"]["AuthID"], "gcli-1");

    // Asymmetric mixed-route fallback: bound `ag-1` already dropped from candidates by CPA,
    // remaining `ag-2` is quota-exhausted, healthy `gcli-1` is present -> falls through to `gcli-1`.
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-4-hydrogen-medium",
            "Options": { "Headers": { "X-Session-Id": ["mix-asym"] } },
            "Candidates": [{ "ID": "ag-1", "Provider": "antigravity", "Priority": 0 }]
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-4-hydrogen-medium",
            "AuthID": "ag-2",
            "Failed": true,
            "Failure": {
                "StatusCode": 429,
                "Body": json!({"error":{"details":[{"reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetDelay":"1h"}}]}}).to_string()
            }
        }))
        .expect("encode"),
    );
    let b_asym = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-helium-xhigh",
            "Options": { "Headers": { "X-Session-Id": ["mix-asym"] } },
            "Candidates": [
                { "ID": "ag-2", "Provider": "antigravity", "Priority": 0 },
                { "ID": "gcli-1", "Provider": "gemini-cli", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    assert_eq!(b_asym["result"]["Handled"], true);
    assert_eq!(b_asym["result"]["AuthID"], "gcli-1");

    // `countTokens` bypass prefers healthy same-provider `ag-2` over `gcli-1` on mixed routes.
    rt.with_advisor(|a| a.expire_quota_cooldown_for_test("ag-2", "gemini-helium-xhigh"));
    let ct_mixed = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-helium-xhigh",
            "Options": {
                "Headers": { "X-Session-Id": ["mix-q"] },
                "Metadata": { "_count_tokens_operation": true }
            },
            "Candidates": [
                { "ID": "ag-1", "Provider": "antigravity", "Priority": 0 },
                { "ID": "ag-2", "Provider": "antigravity", "Priority": 0 },
                { "ID": "gcli-1", "Provider": "gemini-cli", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    // Re-bind check: `mix-q` was already rebound to `gcli-1`, so `countTokens` stays on `gcli-1`.
    assert_eq!(ct_mixed["result"]["AuthID"], "gcli-1");
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-4-hydrogen-medium",
            "Options": { "Headers": { "X-Session-Id": ["mix-ct"] } },
            "Candidates": [{ "ID": "ag-1", "Provider": "antigravity", "Priority": 0 }]
        }))
        .expect("encode"),
    );
    let ct_same = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-helium-xhigh",
            "Options": {
                "Headers": { "X-Session-Id": ["mix-ct"] },
                "Metadata": { "_count_tokens_operation": true }
            },
            "Candidates": [
                { "ID": "ag-1", "Provider": "antigravity", "Priority": 0 },
                { "ID": "ag-2", "Provider": "antigravity", "Priority": 0 },
                { "ID": "gcli-1", "Provider": "gemini-cli", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    assert_eq!(ct_same["result"]["AuthID"], "ag-2");

    // Expiry removes the bucket entry cleanly.
    rt.with_advisor(|a| a.expire_quota_cooldown_for_test("ag-1", "gemini-helium-xhigh"));
    assert_eq!(
        rt.with_advisor(|a| a.quota_bucket_snapshot(std::time::Instant::now()).active_exhausted_entries),
        0
    );

    // Non-sticky advisor mode (`sticky_session_scheduler: false`) respects shared quota bucket,
    // excludes proxy-blocked tier-0 auths even when isolated auths are exhausted, and increments
    // `avoided` only when quota avoidance actually changes the winner.
    let rt_adv = PluginRuntime::default();
    rt_adv.with_advisor(|a| {
        a.set_isolation_profiles_for_test(vec![
            make_profile("ag-1", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-2", "antigravity", true, false, 0, "isolated"),
            make_profile("ag-blocked", "antigravity", false, false, 0, "missing_proxy"),
        ]);
    });
    // Exhaust `ag-1` on `gemini-4-neon-high` and put 3 in-flight requests on `ag-2` (so without
    // quota avoidance, `ag-2` scores -5500 < `ag-1`'s -5000 failure penalty).
    for i in 0..3 {
        let _ = dispatch_with_runtime(
            &rt_adv,
            METHOD_REQUEST_INTERCEPT_AFTER,
            &serde_json::to_vec(&json!({
                "RequestID": format!("adv-load-{i}"),
                "ToFormat": "antigravity",
                "Metadata": { "selected_auth_id": "ag-2" }
            }))
            .expect("encode"),
        );
    }
    let _ = dispatch_with_runtime(
        &rt_adv,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-4-neon-high",
            "AuthID": "ag-1",
            "Failed": true,
            "Failure": {
                "StatusCode": 429,
                "Body": json!({"error":{"details":[{"reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetDelay":"1h"}}]}}).to_string()
            }
        }))
        .expect("encode"),
    );
    let adv_pick = decode_envelope(&dispatch_with_runtime(
        &rt_adv,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-4-neon-xhigh",
            "Candidates": [
                { "ID": "ag-1", "Provider": "antigravity", "Priority": 0 },
                { "ID": "ag-2", "Provider": "antigravity", "Priority": 0 },
                { "ID": "ag-blocked", "Provider": "antigravity", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    assert_eq!(adv_pick["result"]["Handled"], true);
    assert_eq!(adv_pick["result"]["AuthID"], "ag-2");
    assert_eq!(adv_pick["result"]["ExcludeCandidates"], json!(["ag-blocked"]));
    assert_eq!(rt_adv.with_advisor(|a| a.total_quota_bucket_avoided), 1);

    // When both isolated auths are exhausted and only a proxy-blocked tier-0 auth remains healthy,
    // advisor mode still excludes `ag-blocked` instead of steering onto an avoidable 503.
    let _ = dispatch_with_runtime(
        &rt_adv,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-4-neon-low",
            "AuthID": "ag-2",
            "Failed": true,
            "Failure": {
                "StatusCode": 429,
                "Body": json!({"error":{"details":[{"reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetDelay":"30m"}}]}}).to_string()
            }
        }))
        .expect("encode"),
    );
    let adv_no_tier0 = decode_envelope(&dispatch_with_runtime(
        &rt_adv,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-4-neon-xhigh",
            "Candidates": [
                { "ID": "ag-1", "Provider": "antigravity", "Priority": 0 },
                { "ID": "ag-2", "Provider": "antigravity", "Priority": 0 },
                { "ID": "ag-blocked", "Provider": "antigravity", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    assert_eq!(adv_no_tier0["result"]["Handled"], true);
    assert_eq!(adv_no_tier0["result"]["AuthID"], "ag-2");
    assert_eq!(adv_no_tier0["result"]["ExcludeCandidates"], json!(["ag-blocked"]));
}

#[test]
fn dynamic_host_catalog_and_base_inheritance_fix_helium_and_future_models_without_hardcoding() {
    use crate::abi::HostModelCatalogEntry;
    use crate::catalog::{HostCatalogSnapshot, ThinkingCatalog, rewrite_model_list_bytes_full};

    let host_cat = HostCatalogSnapshot::from_entries(&[
        HostModelCatalogEntry {
            id: "gemini-helium".to_string(),
            thinking: Some(crate::abi::HostModelCatalogThinking {
                levels: vec![
                    "minimal".to_string(),
                    "low".to_string(),
                    "medium".to_string(),
                    "high".to_string(),
                    "xhigh".to_string(),
                ],
                ..Default::default()
            }),
            providers: vec!["antigravity".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "gemini-helium-xhigh".to_string(),
            thinking: None,
            providers: vec!["antigravity".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "gemini-future-codename".to_string(),
            thinking: Some(crate::abi::HostModelCatalogThinking {
                dynamic_allowed: true,
                ..Default::default()
            }),
            providers: vec!["antigravity".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "paper-volcano-eap".to_string(),
            thinking: None,
            providers: vec!["antigravity".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "claude-brand-new-9".to_string(),
            thinking: Some(crate::abi::HostModelCatalogThinking {
                levels: vec!["low".to_string(), "high".to_string()],
                ..Default::default()
            }),
            providers: vec!["claude".to_string()],
            ..Default::default()
        },
    ]);

    let empty_models_cat = ThinkingCatalog::from_json_slices(
        br#"{"gemini":[{"id":"placeholder-only"}]}"#,
        None,
        "test".to_string(),
    )
    .expect("parse");

    let input = json!({
        "models": [
            { "name": "models/gemini-helium", "thinking": true },
            { "name": "models/gemini-helium-xhigh", "thinking": false },
            { "name": "models/gemini-helium-tiered-high", "thinking": false },
            { "name": "models/gemini-future-codename-low", "thinking": false },
            { "name": "models/gemini-future-codename(none)", "thinking": true },
            { "name": "models/claude-brand-new-9" },
            { "name": "models/paper-volcano-eap", "thinking": false },
            { "name": "models/gemini-pro-orchestrator-neon", "thinking": false }
        ]
    });

    let resp = rewrite_model_list_bytes_full(
        &serde_json::to_vec(&input).expect("encode"),
        &PluginConfig::default(),
        &empty_models_cat,
        None,
        Some(&host_cat),
    )
    .expect("must rewrite");
    let parsed: Value =
        serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
    let models = parsed["models"].as_array().expect("models");

    assert_eq!(models[0]["thinking"], true);
    assert_eq!(
        models[0]["supportedThinkingLevels"],
        json!(["minimal", "low", "medium", "high", "xhigh"])
    );
    assert_eq!(models[0]["defaultThinkingLevel"], "medium");
    // Explicit `thinking: None` in `host.model.catalog` stays `false` (no base-inheritance override).
    assert_eq!(models[1]["thinking"], false);
    assert!(models[1].get("supportedThinkingLevels").is_none());
    assert_eq!(models[2]["thinking"], true);
    assert!(models[2].get("supportedThinkingLevels").is_none());
    assert_eq!(models[3]["thinking"], true);
    assert_eq!(models[4]["thinking"], false);
    assert_eq!(models[5]["thinking"], true);
    assert_eq!(models[5]["supportedThinkingLevels"], json!(["low", "high"]));
    assert_eq!(models[5]["defaultThinkingLevel"], "high");
    assert_eq!(models[6]["thinking"], false);
    assert_eq!(models[7]["thinking"], false);

    // Older CPA host without `host.model.catalog`: dynamic base inheritance from response list.
    let list_only = json!({
        "models": [
            { "name": "models/gemini-helium", "thinking": true, "supportedThinkingLevels": ["low", "high"] },
            { "name": "models/gemini-helium-xhigh", "thinking": false }
        ]
    });
    let resp_list = rewrite_model_list_bytes_full(
        &serde_json::to_vec(&list_only).expect("encode"),
        &PluginConfig::default(),
        &empty_models_cat,
        None,
        None,
    )
    .expect("must inherit from list");
    let parsed_list: Value =
        serde_json::from_slice(resp_list.body.as_deref().expect("body")).expect("json");
    assert_eq!(parsed_list["models"][1]["thinking"], true);
}

#[test]
fn schema_v16_session_binding_restorer_persists_respects_sequence_and_disables_in_sticky_mode() {
    use crate::abi::{
        METHOD_PLUGIN_RECONFIGURE, METHOD_SESSION_BINDING_RESTORE_EVENT,
        METHOD_SESSION_BINDING_RESTORE_LOOKUP, METHOD_SESSION_BINDING_RESTORE_RELEASE,
    };

    let tmp_dir = std::env::temp_dir().join(format!("agy-restore-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let state_path = tmp_dir.join("session-restore.json");
    let yaml = format!(
        "sticky_session_scheduler: false\nsession_restore_state_path: \"{}\"\n",
        state_path.to_string_lossy().replace('\\', "\\\\")
    );

    let rt = PluginRuntime::default();
    let reg_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(yaml.as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    ));
    assert_eq!(reg_env["result"]["schema_version"], 16);
    assert_eq!(
        reg_env["result"]["capabilities"]["session_binding_restorer"],
        true
    );

    let _ = dispatch_with_runtime(
        &rt,
        METHOD_SESSION_BINDING_RESTORE_EVENT,
        &serde_json::to_vec(&json!({
            "kind": "committed",
            "binding_key": "bk-1",
            "session_key": "sk-1",
            "alias_session_keys": ["ak-1"],
            "provider": "antigravity",
            "model": "gemini-helium-xhigh",
            "auth_id": "ag-1",
            "observed_at": "2026-12-22T10:00:00Z",
            "expires_at": "2099-12-22T12:00:00Z",
            "committed": true,
            "sequence": 10
        }))
        .expect("encode"),
    );
    assert!(state_path.exists());

    let rt2 = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt2,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(yaml.as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    let lookup_env = decode_envelope(&dispatch_with_runtime(
        &rt2,
        METHOD_SESSION_BINDING_RESTORE_LOOKUP,
        &serde_json::to_vec(&json!({
            "binding_key": "bk-1",
            "session_key": "sk-1",
            "provider": "antigravity",
            "model": "gemini-helium-xhigh",
            "affinity_ttl": 5_400_000_000_000i64,
            "host_started_at": "2026-12-22T10:05:00Z",
            "now": "2026-12-22T10:06:00Z",
            "candidates": [{ "ID": "ag-1", "Provider": "antigravity", "Priority": 0 }]
        }))
        .expect("encode"),
    ));
    assert_eq!(lookup_env["result"]["handled"], true);
    assert_eq!(lookup_env["result"]["auth_id"], "ag-1");

    let _ = dispatch_with_runtime(
        &rt2,
        METHOD_SESSION_BINDING_RESTORE_RELEASE,
        &serde_json::to_vec(&json!({
            "session_keys": ["ak-1"],
            "sequence": 15
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt2,
        METHOD_SESSION_BINDING_RESTORE_EVENT,
        &serde_json::to_vec(&json!({
            "kind": "committed",
            "binding_key": "bk-1",
            "session_key": "sk-1",
            "provider": "antigravity",
            "model": "gemini-helium-xhigh",
            "auth_id": "ag-1",
            "observed_at": "2026-12-22T10:00:00Z",
            "expires_at": "2099-12-22T12:00:00Z",
            "committed": true,
            "sequence": 12
        }))
        .expect("encode"),
    );
    let after_rel = decode_envelope(&dispatch_with_runtime(
        &rt2,
        METHOD_SESSION_BINDING_RESTORE_LOOKUP,
        &serde_json::to_vec(&json!({
            "binding_key": "bk-1",
            "session_key": "sk-1",
            "provider": "antigravity",
            "candidates": [{ "ID": "ag-1", "Provider": "antigravity", "Priority": 0 }]
        }))
        .expect("encode"),
    ));
    assert!(
        after_rel["result"].get("handled").is_none(),
        "expected released entry to stay empty, got: {after_rel}"
    );

    let sticky_env = decode_envelope(&dispatch_with_runtime(
        &rt2,
        METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(b"sticky_session_scheduler: true\n"),
            "schema_version": 16
        }))
        .expect("encode"),
    ));
    assert_eq!(sticky_env["result"]["capabilities"]["scheduler"], true);
    assert!(
        sticky_env["result"]["capabilities"]
            .get("session_binding_restorer")
            .is_none()
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn abi_v2_protobuf_segment_transport_and_go_time_codec_roundtrip() {
    use crate::abi_v2::{
        CPA_V2_REQUEST, CpaFrameV2, CpaViewV2, decode_go_time_binary, dispatch_v2_message,
        encode_go_time_binary_v1,
    };
    use crate::abi_v2_contract::{self as pb, PluginMethod, value::Kind};
    use std::time::{Duration, UNIX_EPOCH};

    let ts = UNIX_EPOCH + Duration::new(1_797_958_158, 123_456_789);
    let encoded = encode_go_time_binary_v1(ts);
    assert_eq!(encoded.len(), 15);
    assert_eq!(decode_go_time_binary(&encoded), Some(ts));

    let rt = PluginRuntime::default();
    let empty_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 0,
        metadata: CpaViewV2::from_slice(&[]),
        segments: std::ptr::null(),
    };

    let cfg_yaml = b"sticky_session_scheduler: true\nshare_quota_bucket_cooldown: true\n";
    let views = [CpaViewV2::from_slice(cfg_yaml)];
    let reg_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 1,
        metadata: CpaViewV2::from_slice(&[]),
        segments: views.as_ptr(),
    };
    let reg_msg = pb::Message {
        fields: Some(pb::Record {
            fields: vec![
                pb::Field {
                    name: "config_yaml".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Segment(pb::SegmentRef {
                            index: 0,
                            offset: 0,
                            length: cfg_yaml.len() as u64,
                        })),
                    },
                },
                pb::Field {
                    name: "schema_version".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Unsigned(16)),
                    },
                },
            ],
        }),
        ..Default::default()
    };
    let (reg_out, _) =
        dispatch_v2_message(&rt, PluginMethod::PPluginRegister, &reg_msg, &reg_frame)
            .expect("v2 register");
    assert!(reg_out.fields.is_some());
    assert_eq!(rt.negotiated_schema(), 16);
    assert!(rt.config_snapshot().sticky_session_scheduler);

    let models_raw = serde_json::to_vec(&json!({
        "models": [
            { "name": "models/gemini-helium", "thinking": true },
            { "name": "models/gemini-helium-xhigh", "thinking": false }
        ]
    }))
    .expect("encode");
    let m_views = [CpaViewV2::from_slice(&models_raw)];
    let m_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 1,
        metadata: CpaViewV2::from_slice(&[]),
        segments: m_views.as_ptr(),
    };
    let resp_msg = pb::Message {
        fields: Some(pb::Record {
            fields: vec![
                pb::Field {
                    name: "Kind".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Text("model_list".to_string())),
                    },
                },
                pb::Field {
                    name: "SourceFormat".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Text("gemini".to_string())),
                    },
                },
                pb::Field {
                    name: "Body".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Segment(pb::SegmentRef {
                            index: 0,
                            offset: 0,
                            length: models_raw.len() as u64,
                        })),
                    },
                },
            ],
        }),
        ..Default::default()
    };
    let (_, segs) = dispatch_v2_message(
        &rt,
        PluginMethod::PResponseInterceptAfter,
        &resp_msg,
        &m_frame,
    )
    .expect("v2 response intercept");
    assert_eq!(segs.len(), 1);
    let rewritten: Value = serde_json::from_slice(&segs[0]).expect("json");
    assert_eq!(rewritten["models"][1]["thinking"], true);

    let mgmt_msg = pb::Message {
        fields: Some(pb::Record {
            fields: vec![
                pb::Field {
                    name: "Method".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Text("GET".to_string())),
                    },
                },
                pb::Field {
                    name: "Path".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Text("/v0/management/agy-bridge/status".to_string())),
                    },
                },
            ],
        }),
        ..Default::default()
    };
    let (_, mgmt_segs) =
        dispatch_v2_message(&rt, PluginMethod::PManagementHandle, &mgmt_msg, &empty_frame)
            .expect("v2 management status");
    assert_eq!(mgmt_segs.len(), 1);
    let status: Value = serde_json::from_slice(&mgmt_segs[0]).expect("status json");
    assert_eq!(status["plugin"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(status["plugin"]["schema_version"], 16);
    assert!(status.get("session_restore").is_some());
    assert!(status["thinking_catalog"].get("host_catalog").is_some());

    // 5. ABI v2 `host.auth.get` decodes raw `json.RawMessage` `Kind::Segment` into structured JSON object
    //    (preventing `doc.get("proxy_url")` from seeing a `Value::String` and misclassifying auths as missing_proxy!).
    unsafe extern "system" fn mock_host_call_v2(
        _instance: u64,
        method: u32,
        _frame: *const CpaFrameV2,
        reply: Option<crate::abi_v2::CpaReplyV2>,
        ticket: u64,
    ) -> i32 {
        use prost::Message as _;
        if method == crate::abi_v2_contract::HostMethod::HAuthGet as u32 {
            let Some(reply_fn) = reply else {
                return 1;
            };
            let raw_json = br#"{"proxy_url":"socks5://u1:pw@1.2.3.4:1080","user_agent":""}"#;
            let views = [CpaViewV2::from_slice(raw_json)];
            let msg = pb::Message {
                fields: Some(pb::Record {
                    fields: vec![
                        pb::Field {
                            name: "auth_index".to_string(),
                            value: pb::Value {
                                kind: Some(Kind::Text("idx-1".to_string())),
                            },
                        },
                        pb::Field {
                            name: "json".to_string(),
                            value: pb::Value {
                                kind: Some(Kind::Segment(pb::SegmentRef {
                                    index: 0,
                                    offset: 0,
                                    length: raw_json.len() as u64,
                                })),
                            },
                        },
                    ],
                }),
                ..Default::default()
            };
            let meta = msg.encode_to_vec();
            let out_frame = CpaFrameV2 {
                size: std::mem::size_of::<CpaFrameV2>() as u32,
                kind: crate::abi_v2::CPA_V2_RESULT,
                flags: 0,
                count: 1,
                metadata: CpaViewV2::from_slice(&meta),
                segments: views.as_ptr(),
            };
            return unsafe { reply_fn(ticket, &out_frame) };
        }
        1
    }
    let auth_resp: crate::abi::HostAuthGetResponse = crate::abi_v2::host_call_v2_json(
        crate::abi::StoredHostV2 {
            instance: 42,
            call: mock_host_call_v2,
        },
        crate::abi::METHOD_HOST_AUTH_GET,
        &crate::abi::HostAuthGetRequest {
            auth_index: "idx-1",
        },
    )
    .expect("host.auth.get v2");
    assert_eq!(
        auth_resp.json.get("proxy_url").and_then(Value::as_str),
        Some("socks5://u1:pw@1.2.3.4:1080")
    );
}

#[test]
fn review_regressions_no_clobber_true_and_restart_sequence_reset() {
    use crate::abi::{
        HostModelCatalogEntry, METHOD_SESSION_BINDING_RESTORE_EVENT,
        METHOD_SESSION_BINDING_RESTORE_LOOKUP, METHOD_SESSION_BINDING_RESTORE_RELEASE,
    };
    use crate::catalog::{HostCatalogSnapshot, ThinkingCatalog, rewrite_model_list_bytes_full};

    // 1. Unknown/custom model with explicit upstream `thinking: true` must NOT be downgraded to false.
    let empty_cat = ThinkingCatalog::from_json_slices(
        br#"{"gemini":[{"id":"placeholder-only"}]}"#,
        None,
        "test".to_string(),
    )
    .expect("parse");
    let host_cat = HostCatalogSnapshot::from_entries(&[
        HostModelCatalogEntry {
            id: "custom-thinker(none)".to_string(),
            thinking: None,
            providers: vec!["antigravity".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "custom-thinker".to_string(),
            thinking: Some(crate::abi::HostModelCatalogThinking {
                levels: vec!["low".to_string(), "high".to_string()],
                ..Default::default()
            }),
            providers: vec!["antigravity".to_string()],
            ..Default::default()
        },
    ]);
    let list = json!({
        "models": [
            { "name": "models/custom-unknown-thinker", "thinking": true },
            { "name": "models/custom-thinker", "thinking": false },
            { "name": "models/custom-thinker(none)", "thinking": true },
            { "name": "models/foo(8192)", "thinking": true },
            { "name": "models/foo", "thinking": false }
        ]
    });
    let resp = rewrite_model_list_bytes_full(
        &serde_json::to_vec(&list).expect("encode"),
        &PluginConfig::default(),
        &empty_cat,
        None,
        Some(&host_cat),
    )
    .expect("rewrite");
    let parsed: Value = serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
    let models = parsed["models"].as_array().expect("models");
    assert_eq!(models[0]["thinking"], true);
    // `custom-thinker(none)` must NOT collide with base `custom-thinker` in HostCatalogSnapshot!
    assert_eq!(models[1]["thinking"], true);
    assert_eq!(models[1]["supportedThinkingLevels"], json!(["low", "high"]));
    assert_eq!(models[2]["thinking"], false);
    // `models/foo(8192)` with `thinking: true` must NOT pollute `thinking_bases` for bare `models/foo`.
    assert_eq!(models[4]["thinking"], false);

    // 2. Restart resets loaded restore sequence to 0 so post-restart release(seq=1) deletes seq=500 entry.
    let tmp_dir = std::env::temp_dir().join(format!("agy-restore-seq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let state_path = tmp_dir.join("restore.json");
    let yaml = format!(
        "sticky_session_scheduler: false\nsession_restore_state_path: \"{}\"\n",
        state_path.to_string_lossy().replace('\\', "\\\\")
    );
    let rt1 = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt1,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(yaml.as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt1,
        METHOD_SESSION_BINDING_RESTORE_EVENT,
        &serde_json::to_vec(&json!({
            "kind": "committed",
            "binding_key": "bk-seq",
            "session_key": "sk-seq",
            "provider": "antigravity",
            "auth_id": "ag-1",
            "observed_at": "2026-12-22T10:00:00Z",
            "expires_at": "2099-12-22T12:00:00Z",
            "committed": true,
            "sequence": 500
        }))
        .expect("encode"),
    );

    let rt2 = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt2,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(yaml.as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt2,
        METHOD_SESSION_BINDING_RESTORE_RELEASE,
        &serde_json::to_vec(&json!({
            "session_keys": ["sk-seq"],
            "sequence": 1
        }))
        .expect("encode"),
    );
    let lookup_after = decode_envelope(&dispatch_with_runtime(
        &rt2,
        METHOD_SESSION_BINDING_RESTORE_LOOKUP,
        &serde_json::to_vec(&json!({
            "binding_key": "bk-seq",
            "session_key": "sk-seq",
            "provider": "antigravity",
            "candidates": [{ "ID": "ag-1", "Provider": "antigravity", "Priority": 0 }]
        }))
        .expect("encode"),
    ));
    assert!(lookup_after["result"].get("handled").is_none());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn readonly_cds_auto_discovery_and_shared_bucket_seeding_survive_restart() {
    use crate::quota::{discover_cds_dirs, parse_cds_bytes, scan_cds_dirs};
    use std::time::{Duration, UNIX_EPOCH};

    // 1. Parse real CPA `.cds` structure (with both model-scoped and account-wide records).
    let now_wall = UNIX_EPOCH + Duration::from_secs(1_798_000_000);
    let real_cds = json!({
        "version": 1,
        "auth_id": "antigravity-dead-1.json",
        "provider": "antigravity",
        "updated_at": "2026-12-23T02:51:58Z",
        "records": [
            {
                "provider": "antigravity",
                "auth_id": "antigravity-dead-1.json",
                "status": "cooling",
                "reason": "quota",
                "next_retry_after": "2026-12-30T02:45:39Z",
                "quota": {
                    "exceeded": true,
                    "next_recover_at": "2026-12-30T02:45:39Z"
                },
                "last_error": {
                    "http_status": 429,
                    "message": json!({
                        "error": {
                            "code": 429,
                            "details": [{
                                "reason": "QUOTA_EXHAUSTED",
                                "metadata": {
                                    "model": "gemini-helium-high",
                                    "quotaResetTimeStamp": "2026-12-30T02:45:39Z"
                                }
                            }]
                        }
                    }).to_string()
                }
            },
            {
                "provider": "antigravity",
                "auth_id": "antigravity-dead-1.json",
                "model": "gemini-helium-high",
                "reason": "quota",
                "next_retry_after": "2026-12-30T02:45:39Z"
            },
            {
                "provider": "codex",
                "auth_id": "codex-skip.json",
                "model": "gpt-6-astra",
                "reason": "quota",
                "next_retry_after": "2026-12-30T02:45:39Z"
            }
        ]
    });
    let parsed = parse_cds_bytes(&serde_json::to_vec(&real_cds).expect("encode"), now_wall)
        .expect("parse cds");
    // Deduplicated to 1 Antigravity model-scoped bucket entry; codex ignored.
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].auth_id, "antigravity-dead-1.json");
    assert_eq!(parsed[0].bucket, "ag-gemini-hydrogen-helium");

    // 1b. Review regressions:
    // - `quota_reset_at` (reset fence) must NOT create a cooldown.
    // - `credential_quota_propagated: true` must NOT seed a model bucket.
    // - `last_error` with `http_status: 0` must NOT default to 429.
    // - Expired `quota.next_recover_at` must NOT resurrect via `now_wall + delay`.
    // - `records: null` (Go nil slice) parses cleanly as empty.
    let reset_fence_only = json!({
        "version": 1,
        "auth_id": "antigravity-reset.json",
        "provider": "antigravity",
        "records": [
            {
                "model": "gemini-helium-high",
                "quota_reset_at": "2099-12-30T02:45:39Z"
            },
            {
                "model": "gemini-helium-high",
                "reason": "quota",
                "credential_quota_propagated": true,
                "next_retry_after": "2099-12-30T02:45:39Z"
            },
            {
                "model": "gemini-helium-high",
                "last_error": {
                    "http_status": 0,
                    "message": json!({"error":{"details":[{"reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetDelay":"2h"}}]}}).to_string()
                }
            },
            {
                "model": "gemini-helium-high",
                "updated_at": "2020-01-01T00:00:00Z",
                "quota": { "exceeded": true, "reason": "quota", "next_recover_at": "2020-01-02T00:00:00Z" },
                "last_error": {
                    "http_status": 429,
                    "message": json!({"error":{"details":[{"reason":"QUOTA_EXHAUSTED","metadata":{"quotaResetDelay":"2h"}}]}}).to_string()
                }
            }
        ]
    });
    assert!(
        parse_cds_bytes(&serde_json::to_vec(&reset_fence_only).expect("encode"), now_wall)
            .expect("parse regressions")
            .is_empty()
    );
    let nil_records = br#"{"version":1,"auth_id":"ag.json","provider":"antigravity","records":null}"#;
    assert!(parse_cds_bytes(nil_records, now_wall).expect("nil records").is_empty());

    // 2. Account-wide record without `model` or `metadata.model` is NOT seeded globally.
    let account_only = json!({
        "version": 1,
        "auth_id": "antigravity-acct-only.json",
        "provider": "antigravity",
        "records": [{
            "provider": "antigravity",
            "auth_id": "antigravity-acct-only.json",
            "reason": "quota",
            "next_retry_after": "2026-12-30T02:45:39Z"
        }]
    });
    assert!(
        parse_cds_bytes(&serde_json::to_vec(&account_only).expect("encode"), now_wall)
            .expect("parse")
            .is_empty()
    );

    // 3. Auto-discovery finds `.cds` inside sibling `cooldowns/` dir when placed outside `auths/`.
    let base = std::env::temp_dir().join(format!("agy-cds-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let auths_dir = base.join("auths");
    let cooldowns_dir = base.join("cooldowns");
    std::fs::create_dir_all(&auths_dir).expect("mkdir auths");
    std::fs::create_dir_all(&cooldowns_dir).expect("mkdir cooldowns");
    let auth_file = auths_dir.join("antigravity-dead-1.json");
    std::fs::write(&auth_file, b"{}").expect("write auth");
    let cds_file = cooldowns_dir.join("antigravity-dead-1.cds");
    let cds_bytes = serde_json::to_vec(&json!({
        "version": 1,
        "auth_id": "antigravity-dead-1.json",
        "provider": "antigravity",
        "records": [{
            "provider": "antigravity",
            "auth_id": "antigravity-dead-1.json",
            "model": "gemini-helium-high",
            "reason": "quota",
            "next_retry_after": "2099-12-30T02:45:39Z",
            "updated_at": "2026-12-23T02:51:58Z"
        }]
    }))
    .expect("encode cds");
    std::fs::write(&cds_file, &cds_bytes).expect("write cds");

    let discovered = discover_cds_dirs("", &[auth_file.to_string_lossy().into_owned()]);
    assert!(
        discovered.iter().any(|p| p == &cooldowns_dir),
        "expected sibling cooldowns dir, got {discovered:?}"
    );

    // 4. Explicit `cooldown_state_dir` seeds shared bucket immediately on `plugin.register`,
    //    so a sibling model (`gemini-4-hydrogen-medium`) skips `antigravity-dead-1.json` on call #1!
    let rt = PluginRuntime::default();
    let yaml = format!(
        "sticky_session_scheduler: true\nshare_quota_bucket_cooldown: true\nseed_quota_from_cds: true\ncooldown_state_dir: \"{}\"\n",
        cooldowns_dir.to_string_lossy().replace('\\', "\\\\")
    );
    let _ = dispatch_with_runtime(
        &rt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(yaml.as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    rt.with_advisor(|a| {
        a.set_isolation_profiles_for_test(vec![
            make_profile(
                "antigravity-dead-1.json",
                "antigravity",
                true,
                false,
                0,
                "isolated",
            ),
            make_profile(
                "antigravity-alive-2.json",
                "antigravity",
                true,
                false,
                0,
                "isolated",
            ),
        ]);
    });
    let pick_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-4-hydrogen-medium",
            "Options": { "Headers": { "X-Session-Id": ["post-restart-sess"] } },
            "Candidates": [
                { "ID": "antigravity-dead-1.json", "Provider": "antigravity", "Priority": 0 },
                { "ID": "antigravity-alive-2.json", "Provider": "antigravity", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    assert_eq!(pick_env["result"]["Handled"], true);
    assert_eq!(pick_env["result"]["AuthID"], "antigravity-alive-2.json");

    // Verify `.cds` file was strictly untouched (read-only).
    assert_eq!(std::fs::read(&cds_file).expect("read cds"), cds_bytes);

    let report = scan_cds_dirs(&discovered, std::time::SystemTime::now());
    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.last_error, None);

    let status_env = decode_envelope(&dispatch_with_runtime(
        &rt,
        METHOD_MANAGEMENT_HANDLE,
        &serde_json::to_vec(&json!({
            "Method": "GET",
            "Path": "/v0/management/agy-bridge/status"
        }))
        .expect("encode"),
    ));
    let body = BASE64
        .decode(status_env["result"]["Body"].as_str().expect("body"))
        .expect("b64");
    let status: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(status["quota_buckets"]["cds_seed_enabled"], true);
    assert_eq!(status["quota_buckets"]["cds_seeded"], 1);
    assert_eq!(status["quota_buckets"]["cds_files_scanned"], 1);
    assert_eq!(status["quota_buckets"]["active_exhausted_auths"], 1);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn plugin_quota_state_file_survives_cds_wipe_tombstones_and_corruption() {
    use crate::quota::{parse_quota_state_bytes, resolve_quota_state_path};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    // Path resolution rules
    assert_eq!(resolve_quota_state_path("disabled", true), None);
    assert_eq!(resolve_quota_state_path("NONE", true), None);
    assert_eq!(resolve_quota_state_path(" off ", true), None);
    assert_eq!(resolve_quota_state_path("", false), None);
    assert_eq!(
        resolve_quota_state_path(" /tmp/custom-quota.json ", false),
        Some(std::path::PathBuf::from("/tmp/custom-quota.json"))
    );

    let base = std::env::temp_dir().join(format!(
        "agy-quota-state-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let cds_dir = base.join("cds");
    let state_file = base.join("state").join("agy-bridge-quota-state.json");
    std::fs::create_dir_all(&cds_dir).expect("mkdir cds");

    // Create a `.cds` file for account 1 (`dead-cds.json`) dated slightly in the past.
    let past_recorded = SystemTime::now() - Duration::from_secs(600);
    let future_reset = SystemTime::now() + Duration::from_secs(3600 * 48);
    let past_recorded_rfc = crate::restore::format_system_time_rfc3339(past_recorded);
    let future_reset_rfc = crate::restore::format_system_time_rfc3339(future_reset);
    let cds_path = cds_dir.join("antigravity-dead-cds.cds");
    let cds_bytes = serde_json::to_vec(&json!({
        "version": 1,
        "auth_id": "antigravity-dead-cds.json",
        "provider": "antigravity",
        "records": [{
            "provider": "antigravity",
            "auth_id": "antigravity-dead-cds.json",
            "model": "gemini-helium-high",
            "reason": "quota",
            "next_retry_after": future_reset_rfc,
            "updated_at": past_recorded_rfc
        }]
    }))
    .expect("encode cds");
    std::fs::write(&cds_path, &cds_bytes).expect("write cds");

    let make_yaml = |state_path: &std::path::Path, cds: &std::path::Path| {
        format!(
            "sticky_session_scheduler: true\nshare_quota_bucket_cooldown: true\nseed_quota_from_cds: true\ncooldown_state_dir: \"{}\"\nquota_state_path: \"{}\"\n",
            cds.to_string_lossy().replace('\\', "\\\\"),
            state_path.to_string_lossy().replace('\\', "\\\\"),
        )
    };
    let read_status = |rt: &PluginRuntime| -> Value {
        let env = decode_envelope(&dispatch_with_runtime(
            rt,
            METHOD_MANAGEMENT_HANDLE,
            &serde_json::to_vec(&json!({
                "Method": "GET",
                "Path": "/v0/management/agy-bridge/status"
            }))
            .expect("encode"),
        ));
        let body = BASE64
            .decode(env["result"]["Body"].as_str().expect("body"))
            .expect("b64");
        serde_json::from_slice(&body).expect("json")
    };
    let set_profiles = |rt: &PluginRuntime| {
        rt.with_advisor(|a| {
            a.set_isolation_profiles_for_test(vec![
                make_profile("antigravity-dead-cds.json", "antigravity", true, false, 0, "isolated"),
                make_profile("antigravity-dead-live.json", "antigravity", true, false, 0, "isolated"),
                make_profile("antigravity-alive.json", "antigravity", true, false, 0, "isolated"),
            ]);
        });
    };

    // --- Runtime #1: seeds from `.cds`, records live 429, saves both to plugin file ---
    let rt1 = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt1,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(make_yaml(&state_file, &cds_dir).as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    set_profiles(&rt1);

    let err_body = json!({
        "error": {
            "code": 429,
            "message": "Individual quota reached.",
            "details": [{
                "reason": "QUOTA_EXHAUSTED",
                "metadata": {
                    "model": "gemini-helium-xhigh",
                    "quotaResetTimeStamp": future_reset_rfc
                }
            }]
        }
    })
    .to_string();
    let _ = dispatch_with_runtime(
        &rt1,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-helium-xhigh",
            "AuthID": "antigravity-dead-live.json",
            "Failed": true,
            "Failure": { "StatusCode": 429, "Body": err_body }
        }))
        .expect("encode"),
    );
    rt1.flush_quota_state_sync();
    let st1 = read_status(&rt1);
    assert_eq!(st1["quota_buckets"]["state_persist_enabled"], true);
    assert!(st1["quota_buckets"]["state_saves"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(st1["quota_buckets"]["state_last_error"], Value::Null);
    assert_eq!(st1["quota_buckets"]["active_exhausted_auths"], 2);
    assert!(state_file.is_file());

    // Simulate CPA deleting all `.cds` files on restart!
    std::fs::remove_file(&cds_path).expect("delete cds");

    // --- Runtime #2: restarts with ZERO `.cds` files, still skips BOTH dead accounts ---
    let rt2 = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt2,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(make_yaml(&state_file, &cds_dir).as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    set_profiles(&rt2);
    let st2 = read_status(&rt2);
    assert_eq!(st2["quota_buckets"]["state_loaded"], 2);
    assert_eq!(st2["quota_buckets"]["active_exhausted_auths"], 2);
    assert_eq!(st2["quota_buckets"]["cds_files_scanned"], 0);

    let pick2 = decode_envelope(&dispatch_with_runtime(
        &rt2,
        METHOD_SCHEDULER_PICK,
        &serde_json::to_vec(&json!({
            "Model": "gemini-4-hydrogen-medium",
            "Options": { "Headers": { "X-Session-Id": ["sess-after-cds-wipe"] } },
            "Candidates": [
                { "ID": "antigravity-dead-cds.json", "Provider": "antigravity", "Priority": 0 },
                { "ID": "antigravity-dead-live.json", "Provider": "antigravity", "Priority": 0 },
                { "ID": "antigravity-alive.json", "Provider": "antigravity", "Priority": 0 }
            ]
        }))
        .expect("encode"),
    ));
    assert_eq!(pick2["result"]["AuthID"], "antigravity-alive.json");

    // Fresh 200 clears `dead-cds.json` and records a tombstone on disk.
    let fresh_started = crate::restore::format_system_time_rfc3339(SystemTime::now());
    let _ = dispatch_with_runtime(
        &rt2,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-helium-high",
            "AuthID": "antigravity-dead-cds.json",
            "RequestedAt": fresh_started,
            "Failed": false
        }))
        .expect("encode"),
    );
    rt2.flush_quota_state_sync();
    let st2_after = read_status(&rt2);
    assert_eq!(st2_after["quota_buckets"]["active_exhausted_auths"], 1);
    let disk_after_clear = parse_quota_state_bytes(
        &std::fs::read(&state_file).expect("read state"),
        SystemTime::now(),
    )
    .expect("parse state");
    assert_eq!(disk_after_clear.entries.len(), 1);
    assert_eq!(disk_after_clear.tombstones.len(), 1);
    assert_eq!(disk_after_clear.tombstones[0].auth_id, "antigravity-dead-cds.json");

    // Recreate the STALE `.cds` file dated before the clear -> Runtime #3 must NOT resurrect it!
    std::fs::write(&cds_path, &cds_bytes).expect("recreate stale cds");
    let rt3 = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt3,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(make_yaml(&state_file, &cds_dir).as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    set_profiles(&rt3);
    let st3 = read_status(&rt3);
    assert_eq!(st3["quota_buckets"]["active_exhausted_auths"], 1);
    assert_eq!(st3["quota_buckets"]["cds_seeded"], 0);

    // A NEW live 429 on `dead-cds.json` overrides the tombstone immediately and persists.
    let _ = dispatch_with_runtime(
        &rt3,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-helium-high",
            "AuthID": "antigravity-dead-cds.json",
            "Failed": true,
            "Failure": { "StatusCode": 429, "Body": err_body }
        }))
        .expect("encode"),
    );
    assert_eq!(read_status(&rt3)["quota_buckets"]["active_exhausted_auths"], 2);

    // Disabling `share_quota_bucket_cooldown` clears RAM without deleting the disk file.
    let _ = dispatch_with_runtime(
        &rt3,
        crate::abi::METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(b"share_quota_bucket_cooldown: false\n"),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    assert_eq!(read_status(&rt3)["quota_buckets"]["active_exhausted_auths"], 0);
    assert!(state_file.is_file());

    // Corrupt state file sets `state_last_error` and is NOT overwritten during load.
    let corrupt_path = base.join("corrupt.json");
    std::fs::write(&corrupt_path, b"{not-valid-json").expect("write corrupt");
    let rt_corrupt = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt_corrupt,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(make_yaml(&corrupt_path, &cds_dir).as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    let st_corrupt = read_status(&rt_corrupt);
    assert!(st_corrupt["quota_buckets"]["state_last_error"].is_string());
    assert_eq!(
        std::fs::read(&corrupt_path).expect("read corrupt"),
        b"{not-valid-json"
    );

    // Empty truncated file is treated as an error rather than silently wiped.
    let empty_path = base.join("empty.json");
    std::fs::write(&empty_path, b"   ").expect("write empty");
    assert!(crate::quota::load_quota_state_file(&empty_path, SystemTime::now()).is_err());

    // Fixing/removing the corrupt file and calling `?refresh=1` unblocks loading & saving.
    std::fs::remove_file(&corrupt_path).expect("remove corrupt");
    let env_refresh = decode_envelope(&dispatch_with_runtime(
        &rt_corrupt,
        METHOD_MANAGEMENT_HANDLE,
        &serde_json::to_vec(&json!({
            "Method": "GET",
            "Path": "/v0/management/agy-bridge/status",
            "Query": { "refresh": ["1"] }
        }))
        .expect("encode"),
    ));
    let body_refresh = BASE64
        .decode(env_refresh["result"]["Body"].as_str().expect("body"))
        .expect("b64");
    let st_recovered: Value = serde_json::from_slice(&body_refresh).expect("json");
    assert_eq!(st_recovered["quota_buckets"]["state_last_error"], Value::Null);

    // Backward wall-clock step keeps future-skewed tombstones alive and clamped on save.
    let skew_now = SystemTime::now();
    let skew_future = skew_now + Duration::from_secs(30);
    assert!(crate::quota::tombstone_is_fresh(skew_future, skew_now));
    let skew_path = base.join("skew.json");
    crate::quota::save_quota_state_file(
        &skew_path,
        &crate::quota::QuotaStatePayload {
            entries: Vec::new(),
            tombstones: vec![crate::quota::PersistedQuotaTombstone {
                auth_id: "ag-skew.json".to_string(),
                bucket: "ag-gemini-hydrogen-helium".to_string(),
                cleared_wall: skew_future,
            }],
        },
        skew_now,
    )
    .expect("save skew");
    let skew_loaded = crate::quota::load_quota_state_file(&skew_path, skew_now)
        .expect("load skew")
        .expect("some");
    assert_eq!(skew_loaded.tombstones.len(), 1);

    // CDS seeding waits until plugin quota state file has finished loading.
    let mut adv_gate = crate::advisor::AdvisorState::default();
    let gate_cfg = crate::config::PluginConfig {
        share_quota_bucket_cooldown: true,
        seed_quota_from_cds: true,
        ..crate::config::PluginConfig::default()
    };
    let _ = adv_gate.configure_quota_state_path(
        &gate_cfg,
        Some(base.join("unloaded.json")),
        false,
    );
    assert_eq!(
        adv_gate.begin_cds_seed(&gate_cfg, true, std::time::Instant::now()),
        None
    );

    // Path switch (`A -> B`) flushes RAM tombstones so stale entries in `B` stay suppressed.
    let path_b = base.join("state-b.json");
    let stale_payload = crate::quota::QuotaStatePayload {
        entries: vec![crate::quota::PersistedQuotaRecord {
            auth_id: "antigravity-dead-cds.json".to_string(),
            bucket: "ag-gemini-hydrogen-helium".to_string(),
            reset_wall: future_reset,
            recorded_wall: past_recorded,
        }],
        tombstones: Vec::new(),
    };
    crate::quota::save_quota_state_file(&path_b, &stale_payload, SystemTime::now())
        .expect("save stale B");
    let rt_switch = PluginRuntime::default();
    let _ = dispatch_with_runtime(
        &rt_switch,
        METHOD_PLUGIN_REGISTER,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(make_yaml(&state_file, &cds_dir).as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    // Clear `dead-cds.json` on `rt_switch` so RAM holds a fresh tombstone.
    let _ = dispatch_with_runtime(
        &rt_switch,
        METHOD_USAGE_HANDLE,
        &serde_json::to_vec(&json!({
            "Provider": "antigravity",
            "Model": "gemini-helium-high",
            "AuthID": "antigravity-dead-cds.json",
            "RequestedAt": crate::restore::format_system_time_rfc3339(SystemTime::now()),
            "Failed": false
        }))
        .expect("encode"),
    );
    let _ = dispatch_with_runtime(
        &rt_switch,
        crate::abi::METHOD_PLUGIN_RECONFIGURE,
        &serde_json::to_vec(&json!({
            "config_yaml": BASE64.encode(make_yaml(&path_b, &cds_dir).as_bytes()),
            "schema_version": 16
        }))
        .expect("encode"),
    );
    let b_after = crate::quota::load_quota_state_file(&path_b, SystemTime::now())
        .expect("load B")
        .expect("some B");
    assert!(
        b_after
            .entries
            .iter()
            .all(|e| e.auth_id != "antigravity-dead-cds.json"),
        "stale entry in B must remain purged by RAM tombstone"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn c_abi_v1_and_v2_ffi_entrypoints_and_null_guards() {
    let _host_guard = GLOBAL_HOST_LOCK.write().unwrap_or_else(|e| e.into_inner());
    use std::cell::RefCell;
    use std::ffi::{CString, c_char, c_void};

    use prost::Message as _;

    use crate::abi::{
        ABI_VERSION, CliproxyBuffer, CliproxyHostApi, CliproxyPluginApi, METHOD_PLUGIN_QUIESCE,
        active_abi_version,
    };
    use crate::abi_v2::{
        CPA_ABI_V2, CPA_V2_FAILURE, CPA_V2_REQUEST, CPA_V2_RESULT, CpaFrameV2, CpaHostV2,
        CpaPluginV2, CpaViewV2, cliproxy_plugin_init_v2,
    };
    use crate::abi_v2_contract::{self as pb, PluginMethod, value::Kind};
    use crate::cliproxy_plugin_init;

    thread_local! {
        static LAST_V2_REPLY: RefCell<Option<(u32, Vec<u8>)>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn mock_v2_host_call(
        _instance: u64,
        _method: u32,
        _frame: *const CpaFrameV2,
        _reply: Option<crate::abi_v2::CpaReplyV2>,
        _ticket: u64,
    ) -> i32 {
        1
    }

    unsafe extern "system" fn mock_v2_reply(_ticket: u64, frame: *const CpaFrameV2) -> i32 {
        if frame.is_null() {
            return 1;
        }
        // SAFETY: `plugin_call_v2` passes a valid frame pointer for the duration of the callback.
        let f = unsafe { &*frame };
        let meta = if f.metadata.ptr.is_null() || f.metadata.len == 0 {
            Vec::new()
        } else {
            // SAFETY: `metadata` points to `metadata.len` readable bytes during this callback.
            unsafe { std::slice::from_raw_parts(f.metadata.ptr, f.metadata.len as usize).to_vec() }
        };
        LAST_V2_REPLY.with(|slot| {
            *slot.borrow_mut() = Some((f.kind, meta));
        });
        0
    }

    unsafe extern "C" fn mock_v1_host_call(
        _ctx: *mut c_void,
        _method: *const c_char,
        _req: *const u8,
        _req_len: usize,
        _resp: *mut CliproxyBuffer,
    ) -> i32 {
        1
    }

    let make_empty_plugin_v2 = || CpaPluginV2 {
        version: 0,
        size: std::mem::size_of::<CpaPluginV2>() as u32,
        features: 0,
        instance: 0,
        call: None,
        shutdown: None,
    };

    // --- ABI v2 init null and validation guards ---
    let mut plugin_v2 = make_empty_plugin_v2();
    let valid_host_v2 = CpaHostV2 {
        version: CPA_ABI_V2,
        size: std::mem::size_of::<CpaHostV2>() as u32,
        features: 0,
        instance: 9_001,
        call: Some(mock_v2_host_call),
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(std::ptr::null(), std::ptr::null_mut()) },
        1
    );
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(std::ptr::null(), &mut plugin_v2) },
        1
    );
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(&valid_host_v2, std::ptr::null_mut()) },
        1
    );
    let bad_version_host = CpaHostV2 {
        version: 1,
        ..valid_host_v2
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(&bad_version_host, &mut plugin_v2) },
        1
    );
    let mut tiny_plugin_v2 = CpaPluginV2 {
        size: 4,
        ..make_empty_plugin_v2()
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(&valid_host_v2, &mut tiny_plugin_v2) },
        1
    );
    let zero_inst_host = CpaHostV2 {
        instance: 0,
        ..valid_host_v2
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(&zero_inst_host, &mut plugin_v2) },
        1
    );
    let no_call_host = CpaHostV2 {
        call: None,
        ..valid_host_v2
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(&no_call_host, &mut plugin_v2) },
        1
    );

    // Valid ABI v2 init and calls.
    assert_eq!(
        unsafe { cliproxy_plugin_init_v2(&valid_host_v2, &mut plugin_v2) },
        0
    );
    assert_eq!(plugin_v2.version, CPA_ABI_V2);
    assert_eq!(plugin_v2.size, std::mem::size_of::<CpaPluginV2>() as u32);
    assert_ne!(plugin_v2.instance, 0);
    assert_eq!(active_abi_version(), 2);

    let v2_call = plugin_v2.call.expect("v2 call fn");
    let v2_shutdown = plugin_v2.shutdown.expect("v2 shutdown fn");

    assert_eq!(
        unsafe {
            v2_call(
                plugin_v2.instance,
                PluginMethod::PPluginQuiesce as u32,
                std::ptr::null(),
                Some(mock_v2_reply),
                1,
            )
        },
        1
    );
    let bad_size_frame = CpaFrameV2 {
        size: 4,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 0,
        metadata: CpaViewV2::from_slice(&[]),
        segments: std::ptr::null(),
    };
    assert_eq!(
        unsafe {
            v2_call(
                plugin_v2.instance,
                PluginMethod::PPluginQuiesce as u32,
                &bad_size_frame,
                Some(mock_v2_reply),
                2,
            )
        },
        1
    );
    let bad_flags_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 1,
        count: 0,
        metadata: CpaViewV2::from_slice(&[]),
        segments: std::ptr::null(),
    };
    assert_eq!(
        unsafe {
            v2_call(
                plugin_v2.instance,
                PluginMethod::PPluginQuiesce as u32,
                &bad_flags_frame,
                Some(mock_v2_reply),
                3,
            )
        },
        1
    );
    let bad_kind_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_RESULT,
        flags: 0,
        count: 0,
        metadata: CpaViewV2::from_slice(&[]),
        segments: std::ptr::null(),
    };
    assert_eq!(
        unsafe {
            v2_call(
                plugin_v2.instance,
                PluginMethod::PPluginQuiesce as u32,
                &bad_kind_frame,
                Some(mock_v2_reply),
                4,
            )
        },
        1
    );

    // Invalid protobuf metadata returns a failure frame.
    let bad_pb = [0xff_u8, 0xff_u8];
    let bad_pb_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 0,
        metadata: CpaViewV2::from_slice(&bad_pb),
        segments: std::ptr::null(),
    };
    LAST_V2_REPLY.with(|slot| *slot.borrow_mut() = None);
    let _ = unsafe {
        v2_call(
            plugin_v2.instance,
            PluginMethod::PPluginQuiesce as u32,
            &bad_pb_frame,
            Some(mock_v2_reply),
            5,
        )
    };
    assert_eq!(
        LAST_V2_REPLY.with(|slot| slot.borrow().as_ref().map(|(k, _)| *k)),
        Some(CPA_V2_FAILURE)
    );

    // Unknown method returns a failure frame.
    let empty_pb = pb::Message::default().encode_to_vec();
    let empty_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 0,
        metadata: CpaViewV2::from_slice(&empty_pb),
        segments: std::ptr::null(),
    };
    LAST_V2_REPLY.with(|slot| *slot.borrow_mut() = None);
    let _ = unsafe {
        v2_call(
            plugin_v2.instance,
            999_999,
            &empty_frame,
            Some(mock_v2_reply),
            6,
        )
    };
    assert_eq!(
        LAST_V2_REPLY.with(|slot| slot.borrow().as_ref().map(|(k, _)| *k)),
        Some(CPA_V2_FAILURE)
    );

    // METHOD_PLUGIN_QUIESCE returns 0 cleanly.
    assert_eq!(
        unsafe {
            v2_call(
                plugin_v2.instance,
                PluginMethod::PPluginQuiesce as u32,
                &empty_frame,
                Some(mock_v2_reply),
                7,
            )
        },
        0
    );

    // PPluginRegister succeeds across the extern "system" boundary.
    let reg_yaml = b"quota_state_path: \"disabled\"\nsession_restore_state_path: \"disabled\"\n";
    let reg_views = [CpaViewV2::from_slice(reg_yaml)];
    let reg_meta = pb::Message {
        fields: Some(pb::Record {
            fields: vec![
                pb::Field {
                    name: "config_yaml".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Segment(pb::SegmentRef {
                            index: 0,
                            offset: 0,
                            length: reg_yaml.len() as u64,
                        })),
                    },
                },
                pb::Field {
                    name: "schema_version".to_string(),
                    value: pb::Value {
                        kind: Some(Kind::Unsigned(16)),
                    },
                },
            ],
        }),
        ..Default::default()
    }
    .encode_to_vec();
    let reg_frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 1,
        metadata: CpaViewV2::from_slice(&reg_meta),
        segments: reg_views.as_ptr(),
    };
    LAST_V2_REPLY.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(
        unsafe {
            v2_call(
                plugin_v2.instance,
                PluginMethod::PPluginRegister as u32,
                &reg_frame,
                Some(mock_v2_reply),
                8,
            )
        },
        0
    );
    let (reply_kind, reply_meta) = LAST_V2_REPLY
        .with(|slot| slot.borrow_mut().take())
        .expect("v2 register reply");
    assert_eq!(reply_kind, CPA_V2_RESULT);
    let decoded_reg = pb::Message::decode(reply_meta.as_slice()).expect("decode v2 register");
    assert!(decoded_reg.fields.is_some());

    // Shutdown clears active ABI v2 handle cleanly and is idempotent.
    unsafe { v2_shutdown(plugin_v2.instance) };
    assert_eq!(active_abi_version(), 0);
    unsafe { v2_shutdown(plugin_v2.instance) };
    assert_eq!(active_abi_version(), 0);

    // --- ABI v1 init, call, free_buffer, shutdown, and null guards ---
    let mut plugin_v1 = CliproxyPluginApi {
        abi_version: 0,
        call: None,
        free_buffer: None,
        shutdown: None,
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init(std::ptr::null(), std::ptr::null_mut()) },
        1
    );
    let bad_host_v1 = CliproxyHostApi {
        abi_version: 99,
        host_ctx: std::ptr::null_mut(),
        call: Some(mock_v1_host_call),
        free_buffer: None,
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init(&bad_host_v1, &mut plugin_v1) },
        1
    );
    let valid_host_v1 = CliproxyHostApi {
        abi_version: ABI_VERSION,
        host_ctx: std::ptr::null_mut(),
        call: Some(mock_v1_host_call),
        free_buffer: None,
    };
    assert_eq!(
        unsafe { cliproxy_plugin_init(&valid_host_v1, &mut plugin_v1) },
        0
    );
    assert_eq!(plugin_v1.abi_version, ABI_VERSION);
    assert_eq!(active_abi_version(), 1);

    let v1_call = plugin_v1.call.expect("v1 call fn");
    let v1_free = plugin_v1.free_buffer.expect("v1 free_buffer fn");
    let v1_shutdown = plugin_v1.shutdown.expect("v1 shutdown fn");

    // Null method returns 1 with error envelope.
    let mut out = CliproxyBuffer {
        ptr: std::ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe { v1_call(std::ptr::null(), std::ptr::null(), 0, &mut out) },
        1
    );
    assert!(!out.ptr.is_null() && out.len > 0);
    let null_err = unsafe { std::slice::from_raw_parts(out.ptr, out.len).to_vec() };
    unsafe { v1_free(out.ptr as *mut c_void, out.len) };
    assert_eq!(decode_envelope(&null_err)["ok"], false);

    // METHOD_PLUGIN_QUIESCE returns 0 and ok envelope.
    let quiesce_c = CString::new(METHOD_PLUGIN_QUIESCE).expect("quiesce cstr");
    out = CliproxyBuffer {
        ptr: std::ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe { v1_call(quiesce_c.as_ptr(), std::ptr::null(), 0, &mut out) },
        0
    );
    let quiesce_bytes = unsafe { std::slice::from_raw_parts(out.ptr, out.len).to_vec() };
    unsafe { v1_free(out.ptr as *mut c_void, out.len) };
    assert_eq!(decode_envelope(&quiesce_bytes)["ok"], true);

    // METHOD_PLUGIN_REGISTER via C ABI v1.
    let reg_c = CString::new(METHOD_PLUGIN_REGISTER).expect("register cstr");
    let reg_req = serde_json::to_vec(&json!({
        "config_yaml": BASE64.encode(reg_yaml),
        "schema_version": 16
    }))
    .expect("encode v1 register");
    out = CliproxyBuffer {
        ptr: std::ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe { v1_call(reg_c.as_ptr(), reg_req.as_ptr(), reg_req.len(), &mut out) },
        0
    );
    let reg_bytes = unsafe { std::slice::from_raw_parts(out.ptr, out.len).to_vec() };
    unsafe { v1_free(out.ptr as *mut c_void, out.len) };
    let reg_env = decode_envelope(&reg_bytes);
    assert_eq!(reg_env["ok"], true);
    assert_eq!(reg_env["result"]["schema_version"], 16);

    // Null/zero free is a safe no-op; shutdown clears v1 host handle.
    unsafe { v1_free(std::ptr::null_mut(), 0) };
    unsafe { v1_shutdown() };
    assert_eq!(active_abi_version(), 0);
}

#[test]
fn config_from_yaml_bytes_validation_clamping_and_plain_descriptions() {
    use crate::config::build_registration;

    assert!(PluginConfig::from_yaml_bytes(&[0xff, 0xfe]).is_err());
    assert!(PluginConfig::from_yaml_bytes(b"sticky_session_scheduler: [unclosed").is_err());

    for empty in [b"".as_slice(), b"   \n\t ", b"null", b"~"] {
        assert_eq!(
            PluginConfig::from_yaml_bytes(empty).expect("empty/null yaml should use defaults"),
            PluginConfig::default()
        );
    }

    let clamped = PluginConfig::from_yaml_bytes(
        br#"
max_in_flight_per_auth: 0
thinking_catalog_refresh_sec: 15
sticky_session_ttl_sec: 10
thinking_catalog_url: "  disabled  "
cooldown_state_dir: "  /tmp/cds  "
quota_state_path: "  none  "
session_restore_state_path: "  off  "
"#,
    )
    .expect("valid clamped yaml");
    assert_eq!(clamped.max_in_flight_per_auth, 1);
    assert_eq!(clamped.thinking_catalog_refresh_sec, 60);
    assert_eq!(clamped.sticky_session_ttl_sec, 60);
    assert_eq!(clamped.thinking_catalog_url, "disabled");
    assert_eq!(clamped.cooldown_state_dir, "/tmp/cds");
    assert_eq!(clamped.quota_state_path, "none");
    assert_eq!(clamped.session_restore_state_path, "off");

    let zero_defaults = PluginConfig::from_yaml_bytes(
        br#"
thinking_catalog_refresh_sec: 0
sticky_session_ttl_sec: 0
"#,
    )
    .expect("valid zero defaults yaml");
    assert_eq!(zero_defaults.thinking_catalog_refresh_sec, 10_800);
    assert_eq!(zero_defaults.sticky_session_ttl_sec, 5_400);

    let upper_clamped = PluginConfig::from_yaml_bytes(
        br#"
max_in_flight_per_auth: 999
session_spread_window_sec: 9999
thinking_catalog_refresh_sec: 999999
sticky_session_ttl_sec: 999999
sticky_max_failover_hops: 5000
"#,
    )
    .expect("valid upper-clamped yaml");
    assert_eq!(upper_clamped.max_in_flight_per_auth, 64);
    assert_eq!(upper_clamped.session_spread_window_sec, 3_600);
    assert_eq!(upper_clamped.thinking_catalog_refresh_sec, 86_400);
    assert_eq!(upper_clamped.sticky_session_ttl_sec, 86_400);
    assert_eq!(upper_clamped.sticky_max_failover_hops, 1_000);

    let low_spread = PluginConfig::from_yaml_bytes(b"session_spread_window_sec: 5\n")
        .expect("valid low spread yaml");
    assert_eq!(low_spread.session_spread_window_sec, 10);

    let reg = build_registration(16, &PluginConfig::default());
    for field in reg.metadata.config_fields {
        assert!(
            !field.description.contains('\''),
            "ConfigField `{}` description must not contain single quotes: {}",
            field.name,
            field.description
        );
        assert!(
            !field.description.contains('`'),
            "ConfigField `{}` description must not contain backticks: {}",
            field.name,
            field.description
        );
    }
}

#[test]
fn session_restore_disabled_sentinels_do_not_create_literal_file() {
    use crate::abi::METHOD_SESSION_BINDING_RESTORE_EVENT;

    for sentinel in ["disabled", "NONE", " off "] {
        let trimmed = sentinel.trim();
        let existed_before = std::path::Path::new(trimmed).exists();

        let rt = PluginRuntime::default();
        let yaml = format!(
            "sticky_session_scheduler: false\nsession_restore_state_path: \"{sentinel}\"\n"
        );
        let reg_env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_PLUGIN_REGISTER,
            &serde_json::to_vec(&json!({
                "config_yaml": BASE64.encode(yaml.as_bytes()),
                "schema_version": 16
            }))
            .expect("encode register"),
        ));
        assert_eq!(reg_env["ok"], true);
        assert_eq!(
            reg_env["result"]["capabilities"]["session_binding_restorer"],
            true
        );

        let _ = dispatch_with_runtime(
            &rt,
            METHOD_SESSION_BINDING_RESTORE_EVENT,
            &serde_json::to_vec(&json!({
                "kind": "committed",
                "binding_key": format!("bk-{trimmed}"),
                "session_key": format!("sk-{trimmed}"),
                "provider": "antigravity",
                "auth_id": "ag-1",
                "observed_at": "2026-12-22T10:00:00Z",
                "expires_at": "2099-12-22T12:00:00Z",
                "committed": true,
                "sequence": 1
            }))
            .expect("encode event"),
        );

        let status = rt.with_restore(|r| r.status_json());
        assert_eq!(
            status["state_path_configured"], false,
            "sentinel `{sentinel}` must disable restore state file persistence"
        );
        if !existed_before {
            assert!(
                !std::path::Path::new(trimmed).exists(),
                "sentinel `{sentinel}` must not create a literal file named `{trimmed}`"
            );
        }
    }
}

#[test]
fn management_status_v8_alias_and_405_on_non_get() {
    let rt = PluginRuntime::default();

    for path in [
        "/agy-bridge/status",
        "/v0/management/agy-bridge/status",
        "/v8/management/agy-bridge/status",
    ] {
        for method in ["POST", "PUT", "DELETE"] {
            let env = decode_envelope(&dispatch_with_runtime(
                &rt,
                METHOD_MANAGEMENT_HANDLE,
                &serde_json::to_vec(&json!({ "Method": method, "Path": path }))
                    .expect("encode req"),
            ));
            assert_eq!(env["ok"], true);
            assert_eq!(
                env["result"]["StatusCode"], 405,
                "expected 405 for {method} {path}"
            );
        }
    }

    for v8_path in [
        "/v8/management/agy-bridge/status",
        "/v8/management/agy-bridge/status/",
    ] {
        let env = decode_envelope(&dispatch_with_runtime(
            &rt,
            METHOD_MANAGEMENT_HANDLE,
            &serde_json::to_vec(&json!({ "Method": "GET", "Path": v8_path }))
                .expect("encode req"),
        ));
        assert_eq!(env["ok"], true);
        assert_eq!(env["result"]["StatusCode"], 200, "expected 200 for {v8_path}");
        let body = BASE64
            .decode(env["result"]["Body"].as_str().expect("body"))
            .expect("b64");
        let parsed: Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(parsed["plugin"]["name"], PLUGIN_NAME);
    }
}

#[test]
fn canonicalizes_display_name_v1beta_models_and_normalizes_chat_completions_methods() {
    use crate::abi::{HostModelCatalogEntry, HostModelCatalogThinking};
    use crate::catalog::{HostCatalogSnapshot, ThinkingCatalog, rewrite_model_list_bytes_full};

    let host_cat = HostCatalogSnapshot::from_entries(&[
        HostModelCatalogEntry {
            id: "deepseek-v4.1-flash-free".to_string(),
            name: "DeepSeek V4.1 Flash 1214 Free".to_string(),
            display_name: "DeepSeek V4.1 Flash 1214 Free".to_string(),
            supported_generation_methods: vec!["chat.completions".to_string()],
            supported_output_modalities: vec!["text".to_string()],
            thinking: Some(HostModelCatalogThinking {
                levels: vec!["low".to_string(), "high".to_string(), "max".to_string()],
                ..Default::default()
            }),
            providers: vec!["opencode-zen-free-oauth".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "nemotron-3.5-super-vl-free".to_string(),
            name: "Nemotron 3.5 Super VL Free".to_string(),
            display_name: "Nemotron 3.5 Super VL Free".to_string(),
            supported_generation_methods: vec!["chat.completions".to_string()],
            supported_output_modalities: vec!["text".to_string()],
            thinking: Some(HostModelCatalogThinking {
                levels: vec![
                    "none".to_string(),
                    "minimal".to_string(),
                    "low".to_string(),
                    "medium".to_string(),
                    "high".to_string(),
                    "xhigh".to_string(),
                ],
                ..Default::default()
            }),
            providers: vec!["opencode-zen-free-oauth".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "hy4-flash-free".to_string(),
            name: "Hy4.1 flash Free".to_string(),
            display_name: "Hy4.1 flash Free".to_string(),
            supported_generation_methods: vec!["chat.completions".to_string()],
            supported_output_modalities: vec!["text".to_string()],
            thinking: Some(HostModelCatalogThinking {
                levels: vec!["none".to_string(), "high".to_string()],
                ..Default::default()
            }),
            providers: vec!["opencode-zen-free-oauth".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "big-pickle".to_string(),
            name: "Big Pickle".to_string(),
            display_name: "Big Pickle".to_string(),
            supported_generation_methods: vec!["chat.completions".to_string()],
            supported_output_modalities: vec!["text".to_string()],
            thinking: None,
            providers: vec!["opencode-zen-free-oauth".to_string()],
            ..Default::default()
        },
        // Same canonical ID repeated across two providers stays unambiguous.
        HostModelCatalogEntry {
            id: "shared-id-model".to_string(),
            name: "Shared ID Label".to_string(),
            display_name: "Shared ID Label".to_string(),
            thinking: Some(HostModelCatalogThinking {
                levels: vec!["low".to_string(), "high".to_string()],
                ..Default::default()
            }),
            providers: vec!["provider-a".to_string()],
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "shared-id-model".to_string(),
            name: "Shared ID Label".to_string(),
            display_name: "Shared ID Label".to_string(),
            thinking: Some(HostModelCatalogThinking {
                levels: vec!["low".to_string(), "high".to_string()],
                ..Default::default()
            }),
            providers: vec!["provider-b".to_string()],
            ..Default::default()
        },
        // Entry where `name` differs from `display_name` still resolves via `by_entry_name`.
        HostModelCatalogEntry {
            id: "name-only-canon".to_string(),
            name: "Internal Label Name".to_string(),
            display_name: "Different Display Name".to_string(),
            thinking: Some(HostModelCatalogThinking {
                levels: vec!["low".to_string(), "medium".to_string()],
                ..Default::default()
            }),
            providers: vec!["custom-provider".to_string()],
            ..Default::default()
        },
        // Two distinct IDs sharing the same display/entry name are ambiguous and must NOT rewrite.
        HostModelCatalogEntry {
            id: "ambig-a".to_string(),
            name: "Ambiguous Model".to_string(),
            display_name: "Ambiguous Model".to_string(),
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "ambig-b".to_string(),
            name: "Ambiguous Model".to_string(),
            display_name: "Ambiguous Model".to_string(),
            ..Default::default()
        },
        // Real model ID matching another entry's display_name must never be rewritten.
        HostModelCatalogEntry {
            id: "Real Label".to_string(),
            display_name: "Real Label".to_string(),
            ..Default::default()
        },
        HostModelCatalogEntry {
            id: "shadowed-id".to_string(),
            display_name: "Real Label".to_string(),
            thinking: Some(HostModelCatalogThinking {
                levels: vec!["low".to_string(), "high".to_string()],
                ..Default::default()
            }),
            ..Default::default()
        },
        // Display name only match where `/v1beta/models` name != displayName must NOT rewrite.
        HostModelCatalogEntry {
            id: "safe-normal".to_string(),
            display_name: "Normal Display".to_string(),
            ..Default::default()
        },
        // Non-text output model with `chat.completions` must keep its original methods.
        HostModelCatalogEntry {
            id: "non-text-chat-model".to_string(),
            supported_generation_methods: vec!["chat.completions".to_string()],
            supported_output_modalities: vec!["image".to_string()],
            ..Default::default()
        },
    ]);

    let empty_models_cat = ThinkingCatalog::from_json_slices(
        br#"{"gemini":[{"id":"placeholder-only"}]}"#,
        None,
        "test".to_string(),
    )
    .expect("parse");

    // Verify `providers_by_model` lookup runs on the canonical ID after resolution.
    let mut providers_by_model = std::collections::HashMap::new();
    providers_by_model.insert(
        "shared-id-model".to_string(),
        vec!["provider-a".to_string()],
    );

    let input = json!({
        "models": [
            {
                "name": "models/DeepSeek V4.1 Flash 1214 Free",
                "displayName": "DeepSeek V4.1 Flash 1214 Free",
                "supportedGenerationMethods": ["chat.completions"],
                "supportedOutputModalities": ["text"],
                "thinking": false
            },
            {
                "name": "models/Nemotron 3.5 Super VL Free",
                "displayName": "Nemotron 3.5 Super VL Free",
                "supportedGenerationMethods": ["chat.completions"],
                "supportedOutputModalities": ["text"],
                "thinking": false
            },
            {
                "name": "models/Hy4.1 flash Free",
                "displayName": "Hy4.1 flash Free",
                "supportedGenerationMethods": ["chat.completions"],
                "supportedOutputModalities": ["text"],
                "thinking": false
            },
            {
                "name": "models/Big Pickle",
                "displayName": "Big Pickle",
                "supportedGenerationMethods": ["chat.completions"],
                "supportedOutputModalities": ["text"],
                "thinking": false
            },
            {
                "name": "models/Shared ID Label",
                "displayName": "Shared ID Label",
                "thinking": false
            },
            {
                "name": "models/Internal Label Name",
                "displayName": "Different Display Name",
                "thinking": false
            },
            {
                "name": "models/Ambiguous Model",
                "displayName": "Ambiguous Model",
                "thinking": false
            },
            {
                "name": "models/Real Label",
                "displayName": "Real Label",
                "thinking": false
            },
            {
                "name": "models/safe-normal",
                "displayName": "Normal Display",
                "thinking": false
            },
            {
                "name": "models/non-text-chat-model",
                "supportedGenerationMethods": ["chat.completions"],
                "supportedOutputModalities": ["image"],
                "thinking": false
            }
        ]
    });

    let resp = rewrite_model_list_bytes_full(
        &serde_json::to_vec(&input).expect("encode"),
        &PluginConfig::default(),
        &empty_models_cat,
        Some(&providers_by_model),
        Some(&host_cat),
    )
    .expect("must rewrite");
    let parsed: Value =
        serde_json::from_slice(resp.body.as_deref().expect("body")).expect("json");
    let models = parsed["models"].as_array().expect("models");

    assert_eq!(models[0]["name"], "models/deepseek-v4.1-flash-free");
    assert_eq!(models[0]["thinking"], true);
    assert_eq!(
        models[0]["supportedThinkingLevels"],
        json!(["low", "high", "max"])
    );
    assert_eq!(models[0]["defaultThinkingLevel"], "high");
    assert_eq!(
        models[0]["supportedGenerationMethods"],
        json!(["generateContent", "streamGenerateContent", "countTokens"])
    );

    assert_eq!(models[1]["name"], "models/nemotron-3.5-super-vl-free");
    assert_eq!(models[1]["thinking"], true);
    assert_eq!(
        models[1]["supportedThinkingLevels"],
        json!(["minimal", "low", "medium", "high", "xhigh"])
    );
    assert_eq!(models[1]["defaultThinkingLevel"], "medium");

    assert_eq!(models[2]["name"], "models/hy4-flash-free");
    assert_eq!(models[2]["thinking"], true);
    assert!(models[2].get("supportedThinkingLevels").is_none());

    assert_eq!(models[3]["name"], "models/big-pickle");
    assert_eq!(models[3]["thinking"], false);
    assert_eq!(
        models[3]["supportedGenerationMethods"],
        json!(["generateContent", "streamGenerateContent", "countTokens"])
    );

    assert_eq!(models[4]["name"], "models/shared-id-model");
    assert_eq!(models[4]["thinking"], true);
    assert_eq!(models[4]["supportedThinkingLevels"], json!(["low", "high"]));

    assert_eq!(models[5]["name"], "models/name-only-canon");
    assert_eq!(models[5]["thinking"], true);
    assert_eq!(
        models[5]["supportedThinkingLevels"],
        json!(["low", "medium"])
    );

    assert_eq!(models[6]["name"], "models/Ambiguous Model");
    assert_eq!(models[6]["thinking"], false);

    assert_eq!(models[7]["name"], "models/Real Label");
    assert_eq!(models[7]["thinking"], false);

    assert_eq!(models[8]["name"], "models/safe-normal");
    assert_eq!(models[8]["thinking"], false);

    assert_eq!(models[9]["name"], "models/non-text-chat-model");
    assert_eq!(
        models[9]["supportedGenerationMethods"],
        json!(["chat.completions"])
    );
}
