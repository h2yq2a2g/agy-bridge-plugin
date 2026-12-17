//! Read-only Management API & browser Resource routes for multi-auth isolation auditing.
//!
//! By design, this plugin NEVER calls `host.auth.save` or mutates credential files on disk/in-memory.
//! Operators assign per-auth `proxy_url` values directly in auth JSON files (followed by CPA restart)
//! so CLIProxyAPI's native file synthesizer always populates in-memory `auth.ProxyURL` safely.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::PluginRuntime;
use crate::abi::{
    HeaderMap, ManagementRegistrationResponse, ManagementRequest, ManagementResponse,
    ManagementRoute, ResourceRoute,
};
pub use crate::advisor::is_valid_proxy_setting;
use crate::advisor::is_antigravity_provider;
use crate::config::{PLUGIN_NAME, PLUGIN_VERSION};

const ROUTE_STATUS: &str = "/agy-bridge/status";
const ROUTE_RECOMMENDED_CONFIG: &str = "/agy-bridge/recommended-config";
const RESOURCE_STATUS: &str = "/status";

pub fn register_management() -> ManagementRegistrationResponse {
    ManagementRegistrationResponse {
        routes: vec![
            ManagementRoute {
                method: "GET".to_string(),
                path: ROUTE_STATUS.to_string(),
                description: "Returns agy-bridge-plugin runtime metrics and read-only per-credential isolation audit (pass ?refresh=1 to force re-scan).".to_string(),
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
            return json_response(405, &json!({"error": "method not allowed"}), true);
        }
        return render_public_resource_html(rt);
    }

    if path.ends_with(ROUTE_STATUS) {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}), true);
        }
        let force_refresh = query_flag_truthy(req.query.as_ref(), "refresh");
        return handle_status(rt, force_refresh);
    }

    if path.ends_with(ROUTE_RECOMMENDED_CONFIG) {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}), true);
        }
        return handle_recommended_config();
    }

    json_response(
        404,
        &json!({
            "error": "route_not_found",
            "path": req.path,
            "method": req.method,
        }),
        true,
    )
}

fn query_flag_truthy(query: Option<&crate::abi::QueryMap>, key: &str) -> bool {
    let Some(map) = query else {
        return false;
    };
    for (k, values) in map {
        if k.eq_ignore_ascii_case(key) {
            for v in values {
                let t = v.trim();
                if t == "1"
                    || t.eq_ignore_ascii_case("true")
                    || t.eq_ignore_ascii_case("yes")
                {
                    return true;
                }
            }
        }
    }
    false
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

fn handle_status(rt: &PluginRuntime, force_refresh: bool) -> ManagementResponse {
    let cfg = rt.config_snapshot();
    let negotiated_schema = rt.negotiated_schema();

    // Reuse shared single-flight incremental cache so concurrent /status polls never
    // trigger an O(N^2) host.auth.get storm on 500-account fleets.
    let fresh_profiles = rt.refresh_isolation_profiles_for_status(&cfg, force_refresh);

    let (
        mut profiles,
        advice_calls,
        advice_handled,
        outcomes_applied,
        outcomes_superseded,
        outcomes_unbound,
        credentials_blocked,
        web_search_normalized,
        stats_by_id,
    ) = rt.with_advisor(|advisor| {
        let profiles = fresh_profiles.unwrap_or_else(|| advisor.cached_isolation_profiles_cloned());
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
            advisor.total_credentials_blocked,
            advisor.total_web_search_normalized,
            stats_by_id,
        )
    });

    // Sort and serialize completely outside the advisor lock.
    profiles.sort_by(|a, b| a.id.cmp(&b.id));

    let mut isolated_count = 0usize;
    let mut missing_proxy_count = 0usize;
    let mut invalid_proxy_count = 0usize;
    let mut shared_proxy_count = 0usize;
    let mut missing_ua_count = 0usize;
    let mut shared_ua_count = 0usize;
    let mut read_error_count = 0usize;
    let mut legacy_pinned_ua_count = 0usize;

    let credentials: Vec<Value> = profiles
        .iter()
        .map(|p| {
            if is_antigravity_provider(&p.provider) && !p.disabled {
                if !cfg.require_per_auth_user_agent && !p.user_agent.is_empty() {
                    legacy_pinned_ua_count += 1;
                }
                match p.isolation_status.as_str() {
                    "isolated" => isolated_count += 1,
                    "missing_proxy" => missing_proxy_count += 1,
                    "invalid_proxy" => invalid_proxy_count += 1,
                    "shared_proxy" => shared_proxy_count += 1,
                    "missing_user_agent" => missing_ua_count += 1,
                    "shared_user_agent" => shared_ua_count += 1,
                    "read_error" => read_error_count += 1,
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
                "proxy_invalid": p.proxy_invalid,
                "proxy_host": p.proxy_host,
                "proxy_shared_count": p.proxy_shared_count,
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
    if invalid_proxy_count > 0 {
        warnings.push(format!(
            "CRITICAL: {invalid_proxy_count} active antigravity credential(s) have a malformed/unroutable proxy_url (<invalid-proxy-url>). CLIProxyAPI fails OPEN to the bare host IP when proxy_url fails to parse! Fix these auth JSON files and restart CPA immediately."
        ));
    }
    if missing_proxy_count > 0 {
        warnings.push(format!(
            "{missing_proxy_count} active antigravity credential(s) have no dedicated proxy_url (fall back to global requests.proxy-url or bare host egress IP). Set proxy_url in each auth JSON file and restart CPA."
        ));
    }
    if shared_proxy_count > 0 {
        warnings.push(format!(
            "{shared_proxy_count} active antigravity credential(s) share a proxy route with another credential."
        ));
    }
    if missing_ua_count > 0 {
        warnings.push(format!(
            "{missing_ua_count} active antigravity credential(s) have no pinned user_agent while require_per_auth_user_agent=true. Either set require_per_auth_user_agent=false to use CPA's native oauth.providers.antigravity.user-agent-platform auto-updater, or add user_agent in each auth JSON."
        ));
    }
    if shared_ua_count > 0 {
        warnings.push(format!(
            "{shared_ua_count} active antigravity credential(s) share an identical pinned user_agent string."
        ));
    }
    if legacy_pinned_ua_count > 0 {
        warnings.push(format!(
            "{legacy_pinned_ua_count} active antigravity credential(s) have a static per-file user_agent field that overrides CPA's native oauth.providers.antigravity.user-agent-platform auto-updater. Remove user_agent from auth JSON files unless intentionally pinned."
        ));
    }
    if read_error_count > 0 {
        warnings.push(format!(
            "{read_error_count} active antigravity credential(s) could not be read via host.auth.get during audit; retry with ?refresh=1."
        ));
    }

    let effective_schema = if negotiated_schema == 0 {
        crate::abi::SCHEMA_VERSION
    } else {
        negotiated_schema
    };
    let pretty = profiles.len() <= 50;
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
                "audit_source": "disk_json_metadata",
                "audit_note": "Isolation audit reads on-disk auth JSON metadata via host.auth.get. Always restart CLIProxyAPI after bulk-editing proxy_url on disk so in-memory auth.ProxyURL matches.",
            },
            "config": *cfg,
            "advisor": {
                "advice_calls": advice_calls,
                "advice_handled": advice_handled,
                "outcomes_applied": outcomes_applied,
                "outcomes_superseded": outcomes_superseded,
                "outcomes_unbound": outcomes_unbound,
                "credentials_blocked": credentials_blocked,
                "web_search_normalized": web_search_normalized,
            },
            "summary": {
                "total_credentials": profiles.len(),
                "antigravity_isolated": isolated_count,
                "antigravity_missing_proxy": missing_proxy_count,
                "antigravity_invalid_proxy": invalid_proxy_count,
                "antigravity_shared_proxy": shared_proxy_count,
                "antigravity_missing_user_agent": missing_ua_count,
                "antigravity_shared_user_agent": shared_ua_count,
                "antigravity_read_error": read_error_count,
            },
            "warnings": warnings,
            "credentials": credentials,
        }),
        pretty,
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
        true,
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
  <p>Read-only native CLIProxyAPI companion plugin for <strong>agy-bridge</strong>: Google Gemini/Antigravity <code>/v1beta/models</code> parity, response/SSE cleanup, and fleet-scale multi-auth isolation advisor.</p>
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
    <h2>Authenticated Management Endpoints (Read-Only)</h2>
    <p>Detailed per-credential isolation audits require your CPA Management API key:</p>
    <pre>GET  /v0/management/agy-bridge/status
GET  /v0/management/agy-bridge/status?refresh=1
GET  /v0/management/agy-bridge/recommended-config</pre>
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

fn json_response(status_code: i32, payload: &Value, pretty: bool) -> ManagementResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type".to_string(),
        vec!["application/json; charset=utf-8".to_string()],
    );
    let body = if pretty {
        serde_json::to_vec_pretty(payload)
    } else {
        serde_json::to_vec(payload)
    }
    .unwrap_or_else(|_| b"{}".to_vec());
    ManagementResponse {
        status_code,
        headers: Some(headers),
        body: Some(body),
    }
}
