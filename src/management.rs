//! Management API & browser Resource routes for multi-auth isolation auditing and provisioning.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::PluginRuntime;
use crate::abi::{
    HeaderMap, HostAuthGetRequest, HostAuthGetResponse, HostAuthListResponse, HostAuthSaveRequest,
    HostAuthSaveResponse, METHOD_HOST_AUTH_GET, METHOD_HOST_AUTH_LIST, METHOD_HOST_AUTH_SAVE,
    ManagementRegistrationResponse, ManagementRequest, ManagementResponse, ManagementRoute,
    ResourceRoute, host_call_json,
};
pub use crate::advisor::is_valid_proxy_setting;
use crate::advisor::{
    fetch_live_isolation_profiles, is_antigravity_provider, redact_proxy_host,
};
use crate::config::{PLUGIN_NAME, PLUGIN_VERSION};

const ROUTE_STATUS: &str = "/agy-bridge/status";
const ROUTE_PROFILES_APPLY: &str = "/agy-bridge/profiles/apply";
const ROUTE_RECOMMENDED_CONFIG: &str = "/agy-bridge/recommended-config";
const RESOURCE_STATUS: &str = "/status";

/// Official Antigravity Hub client User-Agent profiles (only applied when opt-in
/// `assign_default_user_agents: true` is passed to `profiles/apply`).
/// Leaving `user_agent` unset in auth files delegates to CPA's native
/// `oauth.providers.antigravity.user-agent-platform` auto-updater.
pub const MACHINE_USER_AGENT_PROFILES: &[&str] = &[
    "antigravity/hub/2.41.1 (aidev_client; os_type=windows; arch=amd64; cl=1044616450)",
    "antigravity/hub/2.41.1 (aidev_client; os_type=darwin; arch=arm64; cl=1044616450)",
    "antigravity/hub/2.41.1 (aidev_client; os_type=linux; arch=amd64; cl=1044616450)",
    "antigravity/hub/2.41.1 (aidev_client; os_type=darwin; arch=amd64; cl=1044616450)",
    "antigravity/hub/2.41.1 (aidev_client; os_type=windows; arch=arm64; cl=1044616450)",
    "antigravity/hub/2.41.1 (aidev_client; os_type=linux; arch=arm64; cl=1044616450)",
];

pub fn register_management() -> ManagementRegistrationResponse {
    ManagementRegistrationResponse {
        routes: vec![
            ManagementRoute {
                method: "GET".to_string(),
                path: ROUTE_STATUS.to_string(),
                description: "Returns agy-bridge-plugin runtime metrics and per-credential isolation audit.".to_string(),
            },
            ManagementRoute {
                method: "POST".to_string(),
                path: ROUTE_PROFILES_APPLY.to_string(),
                description: "Assigns deterministic per-credential machine User-Agent profiles and optional proxy_url overrides without touching OAuth tokens.".to_string(),
            },
            ManagementRoute {
                method: "GET".to_string(),
                path: ROUTE_RECOMMENDED_CONFIG.to_string(),
                description: "Returns the recommended CLIProxyAPI config.yaml snippet for agy-bridge.".to_string(),
            },
        ],
        resources: vec![ResourceRoute {
            path: RESOURCE_STATUS.to_string(),
            menu: "Agy Bridge".to_string(),
            description: "Overview and setup reference for agy-bridge-plugin.".to_string(),
        }],
    }
}

pub fn handle_management(req: &ManagementRequest, rt: &PluginRuntime) -> ManagementResponse {
    let method = req.method.trim().to_ascii_uppercase();
    let path = req.path.trim().trim_end_matches('/');

    // Browser resource route (/v0/resource/plugins/<id>/status) is NOT management-authenticated:
    // never expose credential identifiers, emails, or proxy hosts here.
    if path.starts_with("/v0/resource/plugins/") || path == RESOURCE_STATUS {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}));
        }
        return render_public_resource_html(rt);
    }

    if path.ends_with(ROUTE_STATUS) {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}));
        }
        return handle_status(rt);
    }

    if path.ends_with(ROUTE_RECOMMENDED_CONFIG) {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}));
        }
        return handle_recommended_config();
    }

    if path.ends_with(ROUTE_PROFILES_APPLY) {
        if method != "POST" {
            return json_response(405, &json!({"error": "method not allowed"}));
        }
        return handle_profiles_apply(&req.body, rt);
    }

    json_response(
        404,
        &json!({
            "error": "route_not_found",
            "path": req.path,
            "method": req.method,
        }),
    )
}

#[derive(Default)]
struct AuthStatSnapshot {
    in_flight: usize,
    bindings_applied: u64,
    bindings_superseded: u64,
    bindings_unbound: u64,
    total_requests: u64,
    recent_failures: usize,
    last_failure_status: Option<i32>,
}

fn handle_status(rt: &PluginRuntime) -> ManagementResponse {
    let cfg = rt.config_snapshot();
    let negotiated_schema = rt.negotiated_schema();
    let start_gen = rt.with_advisor(|advisor| advisor.isolation_cache_generation());

    // Perform host RPC I/O completely outside the advisor lock so high-concurrency
    // SSE streams and request hooks are never stalled by management status polling.
    let fresh_profiles = fetch_live_isolation_profiles(cfg.require_per_auth_user_agent).ok();

    let (
        profiles,
        advice_calls,
        advice_handled,
        outcomes_applied,
        outcomes_superseded,
        outcomes_unbound,
        stats_by_id,
    ) = rt.with_advisor(|advisor| {
        let profiles = if let Some(fresh) = fresh_profiles {
            if advisor.store_isolation_profiles_if_gen(fresh.clone(), start_gen) {
                advisor.cached_isolation_profiles()
            } else {
                // Config/auth mutated concurrently while we were fetching: return fresh snapshot
                // without clobbering the newer cache invalidation generation.
                let mut sorted = fresh;
                sorted.sort_by(|a, b| a.id.cmp(&b.id));
                sorted
            }
        } else {
            advisor.cached_isolation_profiles()
        };
        let now = std::time::Instant::now();
        let mut stats_by_id = HashMap::with_capacity(profiles.len());
        for p in &profiles {
            if let Some(s) = advisor.auth_stats.get(&p.id) {
                stats_by_id.insert(
                    p.id.clone(),
                    AuthStatSnapshot {
                        in_flight: s.in_flight,
                        bindings_applied: s.bindings_applied,
                        bindings_superseded: s.bindings_superseded,
                        bindings_unbound: s.bindings_unbound,
                        total_requests: s.total_requests,
                        recent_failures: s.recent_failure_count_ro(now),
                        last_failure_status: s.last_failure_status,
                    },
                );
            }
        }
        (
            profiles,
            advisor.total_advice_calls,
            advisor.total_advice_handled,
            advisor.total_outcomes_applied,
            advisor.total_outcomes_superseded,
            advisor.total_outcomes_unbound,
            stats_by_id,
        )
    });

    let mut isolated_count = 0usize;
    let mut missing_proxy_count = 0usize;
    let mut shared_proxy_count = 0usize;
    let mut missing_ua_count = 0usize;
    let mut shared_ua_count = 0usize;

    let credentials: Vec<Value> = profiles
        .iter()
        .map(|p| {
            if is_antigravity_provider(&p.provider) && !p.disabled {
                match p.isolation_status.as_str() {
                    "isolated" => isolated_count += 1,
                    "missing_proxy" => missing_proxy_count += 1,
                    "shared_proxy" => shared_proxy_count += 1,
                    "missing_user_agent" => missing_ua_count += 1,
                    "shared_user_agent" => shared_ua_count += 1,
                    _ => {}
                }
            }
            let stat = stats_by_id.get(&p.id);
            json!({
                "id": p.id,
                "auth_index": p.auth_index,
                "name": p.name,
                "provider": p.provider,
                "label": p.label,
                "email": p.email,
                "status": p.status,
                "disabled": p.disabled,
                "unavailable": p.unavailable,
                "priority": p.priority,
                "has_proxy": p.has_proxy,
                "proxy_host": p.proxy_host,
                "proxy_shared_with": p.proxy_shared_with,
                "user_agent": p.user_agent,
                "user_agent_unique": p.user_agent_unique,
                "isolation_status": p.isolation_status,
                "runtime": {
                    "in_flight": stat.map_or(0, |s| s.in_flight),
                    "bindings_applied": stat.map_or(0, |s| s.bindings_applied),
                    "bindings_superseded": stat.map_or(0, |s| s.bindings_superseded),
                    "bindings_unbound": stat.map_or(0, |s| s.bindings_unbound),
                    "total_requests": stat.map_or(0, |s| s.total_requests),
                    "recent_failures": stat.map_or(0, |s| s.recent_failures),
                    "last_failure_status": stat.and_then(|s| s.last_failure_status),
                }
            })
        })
        .collect();

    let mut warnings = Vec::new();
    if missing_proxy_count > 0 {
        warnings.push(format!(
            "{missing_proxy_count} active antigravity credential(s) have no dedicated proxy_url (all share the host server egress IP)."
        ));
    }
    if shared_proxy_count > 0 {
        warnings.push(format!(
            "{shared_proxy_count} active antigravity credential(s) share a proxy_url host with another credential."
        ));
    }
    if missing_ua_count > 0 {
        warnings.push(format!(
            "{missing_ua_count} active antigravity credential(s) have no pinned user_agent. Call POST /v0/management/agy-bridge/profiles/apply to assign deterministic per-machine User-Agent profiles."
        ));
    }
    if shared_ua_count > 0 {
        warnings.push(format!(
            "{shared_ua_count} active antigravity credential(s) share an identical user_agent string."
        ));
    }

    let effective_schema = if negotiated_schema == 0 {
        crate::abi::SCHEMA_VERSION
    } else {
        negotiated_schema
    };
    json_response(
        200,
        &json!({
            "plugin": {
                "name": PLUGIN_NAME,
                "version": PLUGIN_VERSION,
                "schema_version": effective_schema,
                "max_schema_version": crate::abi::SCHEMA_VERSION,
                "session_binding_advisor_active": effective_schema >= 14,
                "session_binding_outcome_observer_active": effective_schema >= 15,
            },
            "config": *cfg,
            "advisor": {
                "advice_calls": advice_calls,
                "advice_handled": advice_handled,
                "outcomes_applied": outcomes_applied,
                "outcomes_superseded": outcomes_superseded,
                "outcomes_unbound": outcomes_unbound,
            },
            "summary": {
                "total_credentials": profiles.len(),
                "antigravity_isolated": isolated_count,
                "antigravity_missing_proxy": missing_proxy_count,
                "antigravity_shared_proxy": shared_proxy_count,
                "antigravity_missing_user_agent": missing_ua_count,
                "antigravity_shared_user_agent": shared_ua_count,
            },
            "warnings": warnings,
            "credentials": credentials,
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ApplyProfilesRequest {
    dry_run: bool,
    assign_default_user_agents: bool,
    overwrite_existing_user_agent: bool,
    provider: Option<String>,
    proxies: BTreeMap<String, String>,
    user_agents: BTreeMap<String, String>,
}

fn handle_profiles_apply(body: &[u8], rt: &PluginRuntime) -> ManagementResponse {
    let req: ApplyProfilesRequest = if body.is_empty() {
        ApplyProfilesRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return json_response(
                    400,
                    &json!({
                        "error": "invalid_json",
                        "message": format!("failed to parse request body: {err}"),
                    }),
                );
            }
        }
    };

    for (key, proxy) in &req.proxies {
        if !is_valid_proxy_setting(proxy) {
            return json_response(
                400,
                &json!({
                    "error": "invalid_proxy_url",
                    "credential": key,
                    "message": "proxy_url must use http://, https://, socks5://, socks5h:// without path/query/fragment/whitespace, or be empty/direct/none",
                }),
            );
        }
    }

    for (key, ua) in &req.user_agents {
        if !is_valid_user_agent_setting(ua) {
            return json_response(
                400,
                &json!({
                    "error": "invalid_user_agent",
                    "credential": key,
                    "message": "user_agent must be <= 256 printable characters with no CR/LF/control characters, or empty/default/none to clear",
                }),
            );
        }
    }

    let target_provider = req
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("antigravity")
        .to_ascii_lowercase();

    let list: HostAuthListResponse = match host_call_json(METHOD_HOST_AUTH_LIST, &json!({})) {
        Ok(resp) => resp,
        Err(err) => {
            return json_response(
                502,
                &json!({
                    "error": "host_auth_list_failed",
                    "message": err,
                }),
            );
        }
    };

    let mut matching_entries: Vec<_> = list
        .files
        .into_iter()
        .filter(|e| {
            let prov = if !e.provider.is_empty() {
                e.provider.as_str()
            } else {
                e.auth_type.as_str()
            };
            target_provider == "all" || prov.eq_ignore_ascii_case(&target_provider)
        })
        .collect();
    matching_entries.sort_by_key(|a| a.name.to_ascii_lowercase());

    let auto_assign_ua = req.assign_default_user_agents || req.overwrite_existing_user_agent;
    let mut matched_proxy_keys: HashSet<String> = HashSet::new();
    let mut matched_ua_keys: HashSet<String> = HashSet::new();
    let mut results = Vec::new();
    let mut updated_count = 0usize;
    let mut saved_antigravity_file = false;

    for (idx, entry) in matching_entries.iter().enumerate() {
        if entry.auth_index.is_empty() {
            results.push(json!({
                "name": entry.name,
                "status": "skipped",
                "reason": "missing auth_index",
            }));
            continue;
        }

        // Avoid touching or reading unreferenced credentials unless opt-in default UA assignment was requested.
        let pre_ua = lookup_credential_override(&req.user_agents, entry, &entry.name);
        let pre_proxy = lookup_credential_override(&req.proxies, entry, &entry.name);
        if !auto_assign_ua && pre_ua.is_none() && pre_proxy.is_none() && !entry.name.is_empty() {
            results.push(json!({
                "name": entry.name,
                "id": entry.id,
                "status": "unchanged",
            }));
            continue;
        }

        let got: HostAuthGetResponse = match host_call_json(
            METHOD_HOST_AUTH_GET,
            &HostAuthGetRequest {
                auth_index: &entry.auth_index,
            },
        ) {
            Ok(resp) => resp,
            Err(err) => {
                results.push(json!({
                    "name": entry.name,
                    "auth_index": entry.auth_index,
                    "status": "error",
                    "message": err,
                }));
                continue;
            }
        };

        let file_name = if !got.name.is_empty() {
            got.name.clone()
        } else {
            entry.name.clone()
        };
        if !file_name.to_ascii_lowercase().ends_with(".json") {
            results.push(json!({
                "name": file_name,
                "status": "skipped",
                "reason": "runtime-only credential without backing .json file",
            }));
            continue;
        }

        let mut doc = got.json;
        let Some(obj) = doc.as_object_mut() else {
            results.push(json!({
                "name": file_name,
                "status": "error",
                "message": "credential JSON is not an object",
            }));
            continue;
        };

        let mut modified = false;

        // 1. User-Agent assignment (explicit override, clear via ""/"none"/"default", or opt-in default profiles)
        let explicit_ua = lookup_credential_override(&req.user_agents, entry, &file_name);
        let existing_ua = obj
            .get("user_agent")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        if let Some((matched_key, custom)) = explicit_ua {
            matched_ua_keys.insert(matched_key.to_string());
            let trimmed = custom.trim();
            if is_clear_user_agent_sentinel(trimmed) {
                if obj.remove("user_agent").is_some() {
                    modified = true;
                }
            } else if trimmed != existing_ua {
                obj.insert("user_agent".to_string(), Value::String(trimmed.to_string()));
                modified = true;
            }
        } else if (req.assign_default_user_agents && existing_ua.is_empty())
            || req.overwrite_existing_user_agent
        {
            let default_ua = select_machine_user_agent(idx);
            if default_ua != existing_ua {
                obj.insert("user_agent".to_string(), Value::String(default_ua.to_string()));
                modified = true;
            }
        }

        // 2. Optional proxy_url assignment
        if let Some((matched_key, proxy_val)) =
            lookup_credential_override(&req.proxies, entry, &file_name)
        {
            matched_proxy_keys.insert(matched_key.to_string());
            let trimmed = proxy_val.trim();
            let existing_proxy = obj
                .get("proxy_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("direct")
                || trimmed.eq_ignore_ascii_case("none")
            {
                if obj.remove("proxy_url").is_some() {
                    modified = true;
                }
            } else if trimmed != existing_proxy {
                obj.insert("proxy_url".to_string(), Value::String(trimmed.to_string()));
                modified = true;
            }
        }

        let final_ua = obj
            .get("user_agent")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let final_proxy_host = obj
            .get("proxy_url")
            .and_then(Value::as_str)
            .map(redact_proxy_host)
            .unwrap_or_default();

        if !modified {
            results.push(json!({
                "name": file_name,
                "id": entry.id,
                "status": "unchanged",
                "user_agent": final_ua,
                "proxy_host": final_proxy_host,
            }));
            continue;
        }

        if req.dry_run {
            updated_count += 1;
            results.push(json!({
                "name": file_name,
                "id": entry.id,
                "status": "would_update",
                "user_agent": final_ua,
                "proxy_host": final_proxy_host,
            }));
            continue;
        }

        match host_call_json::<_, HostAuthSaveResponse>(
            METHOD_HOST_AUTH_SAVE,
            &HostAuthSaveRequest {
                name: &file_name,
                json: &doc,
            },
        ) {
            Ok(_) => {
                updated_count += 1;
                let prov = if !entry.provider.is_empty() {
                    entry.provider.as_str()
                } else {
                    entry.auth_type.as_str()
                };
                if is_antigravity_provider(prov) {
                    saved_antigravity_file = true;
                }
                results.push(json!({
                    "name": file_name,
                    "id": entry.id,
                    "status": "updated",
                    "user_agent": final_ua,
                    "proxy_host": final_proxy_host,
                }));
            }
            Err(err) => {
                results.push(json!({
                    "name": file_name,
                    "id": entry.id,
                    "status": "error",
                    "message": err,
                }));
            }
        }
    }

    if !req.dry_run && updated_count > 0 {
        rt.with_advisor(|advisor| advisor.invalidate_isolation_cache());
    }

    let unmatched_proxies: Vec<&String> = req
        .proxies
        .keys()
        .filter(|k| !matched_proxy_keys.contains(*k))
        .collect();
    let unmatched_user_agents: Vec<&String> = req
        .user_agents
        .keys()
        .filter(|k| !matched_ua_keys.contains(*k))
        .collect();

    let mut payload = json!({
        "dry_run": req.dry_run,
        "provider": target_provider,
        "updated": updated_count,
        "total": matching_entries.len(),
        "unmatched_overrides": {
            "proxies": unmatched_proxies,
            "user_agents": unmatched_user_agents,
        },
        "results": results,
    });
    if !req.dry_run
        && saved_antigravity_file
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert(
            "warning".to_string(),
            Value::String(
                "Saved Antigravity credential file on disk via host.auth.save. In CLIProxyAPI, in-memory Antigravity auth ProxyURL reloads when the auth file watcher picks up the change (or after reload/restart). Verify via GET /v0/management/agy-bridge/status."
                    .to_string(),
            ),
        );
    }

    json_response(200, &payload)
}

fn handle_recommended_config() -> ManagementResponse {
    const SNIPPET: &str = include_str!("../config.example.yaml");
    json_response(
        200,
        &json!({
            "plugin": PLUGIN_NAME,
            "version": PLUGIN_VERSION,
            "yaml": SNIPPET,
        }),
    )
}

fn render_public_resource_html(rt: &PluginRuntime) -> ManagementResponse {
    let cfg = rt.config_snapshot();
    let negotiated_schema = rt.negotiated_schema();
    let (advice_calls, advice_handled, applied) = rt.with_advisor(|advisor| {
        (
            advisor.total_advice_calls,
            advisor.total_advice_handled,
            advisor.total_outcomes_applied,
        )
    });
    let effective_schema = if negotiated_schema == 0 {
        crate::abi::SCHEMA_VERSION
    } else {
        negotiated_schema
    };
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{PLUGIN_NAME} v{PLUGIN_VERSION}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 2rem auto; padding: 0 1rem; color: #e5e7eb; background: #0f172a; line-height: 1.5; }}
  h1, h2 {{ color: #f8fafc; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #1e293b; border-radius: 6px; }}
  code {{ padding: 0.15rem 0.35rem; }}
  pre {{ padding: 0.9rem; overflow-x: auto; }}
  .card {{ background: #111827; border: 1px solid #334155; border-radius: 10px; padding: 1rem 1.25rem; margin: 1rem 0; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 0.75rem; }}
  .stat {{ background: #1e293b; padding: 0.75rem; border-radius: 8px; }}
  .stat .label {{ font-size: 0.8rem; color: #94a3b8; }}
  .stat .val {{ font-size: 1.25rem; font-weight: 700; color: #38bdf8; }}
</style>
</head>
<body>
  <h1>{PLUGIN_NAME} <small>v{PLUGIN_VERSION} (Schema v{effective_schema})</small></h1>
  <p>Native CLIProxyAPI companion plugin for <strong>agy-bridge</strong>: Google Gemini/Antigravity <code>/v1beta/models</code> parity, response/SSE cleanup, and multi-auth session isolation advisor.</p>
  <div class="card">
    <h2>Active Runtime Counters</h2>
    <div class="grid">
      <div class="stat"><div class="label">Advisor Calls</div><div class="val">{advice_calls}</div></div>
      <div class="stat"><div class="label">Advisor Handled</div><div class="val">{advice_handled}</div></div>
      <div class="stat"><div class="label">Bindings Applied</div><div class="val">{applied}</div></div>
      <div class="stat"><div class="label">Thinking Parity</div><div class="val">{thinking}</div></div>
    </div>
  </div>
  <div class="card">
    <h2>Authenticated Management Endpoints</h2>
    <p>Detailed per-credential isolation audits and profile updates require your CPA Management API key:</p>
    <pre>GET  /v0/management/agy-bridge/status
GET  /v0/management/agy-bridge/recommended-config
POST /v0/management/agy-bridge/profiles/apply</pre>
  </div>
</body>
</html>"#,
        thinking = if cfg.inject_thinking_metadata {
            "ON"
        } else {
            "OFF"
        },
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type".to_string(),
        vec!["text/html; charset=utf-8".to_string()],
    );
    ManagementResponse {
        status_code: 200,
        headers: Some(headers),
        body: Some(html.into_bytes()),
    }
}

fn is_clear_user_agent_sentinel(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("default")
}

pub fn is_valid_user_agent_setting(raw: &str) -> bool {
    let trimmed = raw.trim();
    if is_clear_user_agent_sentinel(trimmed) {
        return true;
    }
    trimmed.len() <= 256 && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn lookup_credential_override<'a>(
    map: &'a BTreeMap<String, String>,
    entry: &crate::abi::HostAuthFileEntry,
    file_name: &str,
) -> Option<(&'a str, &'a str)> {
    let candidates = [
        file_name,
        entry.name.as_str(),
        entry.id.as_str(),
        entry.auth_index.as_str(),
        entry.email.as_str(),
    ];
    for candidate in candidates {
        if !candidate.is_empty()
            && let Some((k, v)) = map.get_key_value(candidate)
        {
            return Some((k.as_str(), v.as_str()));
        }
    }
    for candidate in candidates {
        if candidate.is_empty() {
            continue;
        }
        for (k, v) in map {
            if k.eq_ignore_ascii_case(candidate) {
                return Some((k.as_str(), v.as_str()));
            }
        }
    }
    None
}

pub fn select_machine_user_agent(index: usize) -> &'static str {
    MACHINE_USER_AGENT_PROFILES[index % MACHINE_USER_AGENT_PROFILES.len()]
}

fn json_response(status_code: i32, payload: &Value) -> ManagementResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type".to_string(),
        vec!["application/json; charset=utf-8".to_string()],
    );
    let body = serde_json::to_vec_pretty(payload).unwrap_or_else(|_| b"{}".to_vec());
    ManagementResponse {
        status_code,
        headers: Some(headers),
        body: Some(body),
    }
}
