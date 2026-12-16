//! Management API & browser Resource routes for multi-auth isolation auditing and provisioning.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::abi::{
    HeaderMap, HostAuthGetRequest, HostAuthGetResponse, HostAuthListResponse, HostAuthSaveRequest,
    HostAuthSaveResponse, METHOD_HOST_AUTH_GET, METHOD_HOST_AUTH_LIST, METHOD_HOST_AUTH_SAVE,
    ManagementRegistrationResponse, ManagementRequest, ManagementResponse, ManagementRoute,
    ResourceRoute, host_call_json,
};
use crate::advisor::{AdvisorState, is_antigravity_provider, redact_proxy_host};
use crate::config::{PLUGIN_NAME, PLUGIN_VERSION, PluginConfig};

const ROUTE_STATUS: &str = "/agy-bridge/status";
const ROUTE_PROFILES_APPLY: &str = "/agy-bridge/profiles/apply";
const ROUTE_RECOMMENDED_CONFIG: &str = "/agy-bridge/recommended-config";
const RESOURCE_STATUS: &str = "/status";

/// Official Antigravity Hub client User-Agent profiles using verified CPA v8.1.29 `(version, cl)` pairs.
pub const MACHINE_USER_AGENT_PROFILES: &[&str] = &[
    "antigravity/hub/2.40.0 (aidev_client; os_type=darwin; arch=arm64; cl=1042482837)",
    "antigravity/hub/2.40.0 (aidev_client; os_type=windows; arch=amd64; cl=1042482837)",
    "antigravity/hub/2.40.0 (aidev_client; os_type=linux; arch=amd64; cl=1042482837)",
    "antigravity/hub/2.40.0 (aidev_client; os_type=darwin; arch=amd64; cl=1042482837)",
    "antigravity/hub/2.40.0 (aidev_client; os_type=windows; arch=arm64; cl=1042482837)",
    "antigravity/hub/2.40.0 (aidev_client; os_type=linux; arch=arm64; cl=1042482837)",
    "antigravity/hub/2.39.0 (aidev_client; os_type=darwin; arch=arm64; cl=1038497264)",
    "antigravity/hub/2.39.0 (aidev_client; os_type=windows; arch=amd64; cl=1038497264)",
    "antigravity/hub/2.39.0 (aidev_client; os_type=linux; arch=amd64; cl=1038497264)",
    "antigravity/hub/2.38.0 (aidev_client; os_type=darwin; arch=arm64; cl=1035709027)",
    "antigravity/hub/2.38.0 (aidev_client; os_type=windows; arch=amd64; cl=1035709027)",
    "antigravity/hub/2.38.0 (aidev_client; os_type=linux; arch=amd64; cl=1035709027)",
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

pub fn handle_management(
    req: &ManagementRequest,
    cfg: &PluginConfig,
    advisor: &mut AdvisorState,
    negotiated_schema: u32,
) -> ManagementResponse {
    let method = req.method.trim().to_ascii_uppercase();
    let path = req.path.trim().trim_end_matches('/');

    // Browser resource route (/v0/resource/plugins/<id>/status) is NOT management-authenticated:
    // never expose credential identifiers, emails, or proxy hosts here.
    if path.contains("/v0/resource/plugins/") || path == RESOURCE_STATUS {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}));
        }
        return render_public_resource_html(cfg, advisor, negotiated_schema);
    }

    if path.ends_with(ROUTE_STATUS) {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}));
        }
        return handle_status(cfg, advisor, negotiated_schema);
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
        return handle_profiles_apply(&req.body, advisor);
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

fn handle_status(
    cfg: &PluginConfig,
    advisor: &mut AdvisorState,
    negotiated_schema: u32,
) -> ManagementResponse {
    let profiles = advisor.refresh_isolation_profiles(true);
    let now = std::time::Instant::now();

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
            let stats = advisor.auth_stats.get_mut(&p.id);
            let (in_flight, bindings_applied, total_requests, recent_failures, last_failure_status) =
                match stats {
                    Some(s) => (
                        s.in_flight,
                        s.bindings_applied,
                        s.total_requests,
                        s.recent_failure_count(now),
                        s.last_failure_status,
                    ),
                    None => (0, 0, 0, 0, None),
                };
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
                    "in_flight": in_flight,
                    "bindings_applied": bindings_applied,
                    "total_requests": total_requests,
                    "recent_failures": recent_failures,
                    "last_failure_status": last_failure_status,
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
            "config": cfg,
            "advisor": {
                "advice_calls": advisor.total_advice_calls,
                "advice_handled": advisor.total_advice_handled,
                "outcomes_applied": advisor.total_outcomes_applied,
                "outcomes_superseded": advisor.total_outcomes_superseded,
                "outcomes_unbound": advisor.total_outcomes_unbound,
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
    overwrite_existing_user_agent: bool,
    provider: Option<String>,
    proxies: BTreeMap<String, String>,
    user_agents: BTreeMap<String, String>,
}

fn handle_profiles_apply(body: &[u8], advisor: &mut AdvisorState) -> ManagementResponse {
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
                    "message": "proxy_url must use http://, https://, socks5://, socks5h://, or be empty/direct/none",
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

    let mut results = Vec::new();
    let mut updated_count = 0usize;

    for (idx, entry) in matching_entries.iter().enumerate() {
        if entry.auth_index.is_empty() {
            results.push(json!({
                "name": entry.name,
                "status": "skipped",
                "reason": "missing auth_index",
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

        // 1. User-Agent assignment
        let explicit_ua = lookup_credential_override(&req.user_agents, entry, &file_name);
        let existing_ua = obj
            .get("user_agent")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        let desired_ua = if let Some(custom) = explicit_ua {
            Some(custom.trim().to_string())
        } else if existing_ua.is_empty() || req.overwrite_existing_user_agent {
            Some(select_machine_user_agent(idx).to_string())
        } else {
            None
        };

        if let Some(ua) = desired_ua
            && !ua.is_empty()
            && ua != existing_ua
        {
            obj.insert("user_agent".to_string(), Value::String(ua));
            modified = true;
        }

        // 2. Optional proxy_url assignment
        if let Some(proxy_val) = lookup_credential_override(&req.proxies, entry, &file_name) {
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
        advisor.invalidate_isolation_cache();
    }

    json_response(
        200,
        &json!({
            "dry_run": req.dry_run,
            "provider": target_provider,
            "updated": updated_count,
            "total": matching_entries.len(),
            "results": results,
        }),
    )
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

fn render_public_resource_html(
    cfg: &PluginConfig,
    advisor: &AdvisorState,
    negotiated_schema: u32,
) -> ManagementResponse {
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
        advice_calls = advisor.total_advice_calls,
        advice_handled = advisor.total_advice_handled,
        applied = advisor.total_outcomes_applied,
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

fn lookup_credential_override<'a>(
    map: &'a BTreeMap<String, String>,
    entry: &crate::abi::HostAuthFileEntry,
    file_name: &str,
) -> Option<&'a str> {
    for candidate in [
        file_name,
        entry.name.as_str(),
        entry.id.as_str(),
        entry.auth_index.as_str(),
        entry.email.as_str(),
    ] {
        if !candidate.is_empty()
            && let Some(val) = map.get(candidate)
        {
            return Some(val.as_str());
        }
    }
    None
}

pub fn select_machine_user_agent(index: usize) -> &'static str {
    MACHINE_USER_AGENT_PROFILES[index % MACHINE_USER_AGENT_PROFILES.len()]
}

pub fn is_valid_proxy_setting(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return true;
    }
    match url::Url::parse(trimmed) {
        Ok(parsed) => {
            matches!(
                parsed.scheme().to_ascii_lowercase().as_str(),
                "http" | "https" | "socks5" | "socks5h"
            ) && parsed.host_str().is_some()
        }
        Err(_) => false,
    }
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
