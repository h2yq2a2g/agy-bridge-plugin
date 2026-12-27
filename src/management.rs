//! Read-only Management API route (`GET /v0/management/agy-bridge/status`) for fleet auditing.
//!
//! By design, this plugin NEVER calls `host.auth.save` or mutates credential files on disk/in-memory.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use url::Url;

use crate::PluginRuntime;
use crate::abi::{
    HeaderMap, ManagementRegistrationResponse, ManagementRequest, ManagementResponse,
    ManagementRoute, QueryMap,
};
use crate::advisor::is_antigravity_provider;
use crate::config::{PLUGIN_NAME, PLUGIN_VERSION, PluginConfig};

const ROUTE_STATUS: &str = "/agy-bridge/status";
const REFRESH_MIN_COOLDOWN: Duration = Duration::from_secs(5);

pub fn register_management() -> ManagementRegistrationResponse {
    ManagementRegistrationResponse {
        routes: vec![ManagementRoute {
            method: "GET".to_string(),
            path: ROUTE_STATUS.to_string(),
            description: "Returns agy-bridge-plugin runtime metrics and read-only per-credential proxy isolation audit (pass ?refresh=1 to force re-scan).".to_string(),
        }],
    }
}

pub fn handle_management(req: &ManagementRequest, rt: &PluginRuntime) -> ManagementResponse {
    let method = req.method.trim().to_ascii_uppercase();
    let path = req.path.trim().trim_end_matches('/');

    if path == ROUTE_STATUS
        || path == format!("/v0/management{ROUTE_STATUS}")
        || path == format!("/v8/management{ROUTE_STATUS}")
    {
        if method != "GET" {
            return json_response(405, &json!({"error": "method not allowed"}), true);
        }
        let force_refresh = query_flag_truthy(req.query.as_ref(), "refresh");
        return handle_status(rt, force_refresh);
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

fn query_flag_truthy(query: Option<&QueryMap>, key: &str) -> bool {
    let Some(map) = query else {
        return false;
    };
    for (k, values) in map {
        if k.eq_ignore_ascii_case(key) {
            for v in values {
                let t = v.trim();
                if t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes") {
                    return true;
                }
            }
        }
    }
    false
}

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

    let do_refresh = force_refresh
        && rt.with_advisor(|advisor| {
            advisor.try_claim_management_refresh(Instant::now(), REFRESH_MIN_COOLDOWN)
        });
    let refresh_throttled = force_refresh && !do_refresh;
    let fresh_profiles = rt.refresh_isolation_profiles_for_status(do_refresh);
    let refreshed = fresh_profiles.is_some();
    if do_refresh && cfg.inject_thinking_metadata {
        let _ = rt.thinking_catalog().resolve_for_model_list(&cfg, true);
    }
    if do_refresh {
        rt.load_quota_state_if_needed(true);
        rt.seed_quota_from_cds_if_needed(true);
        rt.persist_quota_state_if_dirty(true);
    }
    let thinking_catalog_status = rt.thinking_catalog().status_json();
    let restore_status = rt.with_restore(|r| r.status_json());

    let (
        mut profiles,
        advice_calls,
        advice_handled,
        outcomes_applied,
        outcomes_superseded,
        outcomes_unbound,
        credentials_blocked,
        web_search_normalized,
        sticky_active_sessions,
        sticky_bindings_created,
        sticky_hits,
        sticky_failovers,
        sticky_failover_rejects,
        quota_snapshot,
        stats_by_id,
    ) = rt.with_advisor(|advisor| {
        let now = Instant::now();
        advisor.prune_stale(now);
        let profiles = fresh_profiles.unwrap_or_else(|| advisor.cached_isolation_profiles_cloned());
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
            advisor.active_sticky_session_count(now),
            advisor.total_sticky_bindings_created,
            advisor.total_sticky_hits,
            advisor.total_sticky_failovers,
            advisor.total_sticky_failover_rejects,
            advisor.quota_bucket_snapshot(now),
            stats_by_id,
        )
    });

    // Sort and serialize completely outside the advisor lock.
    profiles.sort_by(|a, b| a.id.cmp(&b.id));

    let mut isolated_count = 0usize;
    let mut missing_proxy_count = 0usize;
    let mut invalid_proxy_count = 0usize;
    let mut shared_proxy_count = 0usize;
    let mut read_error_count = 0usize;
    let mut legacy_pinned_ua_count = 0usize;

    let credentials: Vec<Value> = profiles
        .iter()
        .map(|p| {
            if is_antigravity_provider(&p.provider) && !p.disabled {
                if p.has_legacy_user_agent {
                    legacy_pinned_ua_count += 1;
                }
                match p.isolation_status.as_str() {
                    "isolated" => isolated_count += 1,
                    "missing_proxy" => missing_proxy_count += 1,
                    "invalid_proxy" => invalid_proxy_count += 1,
                    "shared_proxy" => shared_proxy_count += 1,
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
                "has_legacy_user_agent": p.has_legacy_user_agent,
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
            "CRITICAL: {invalid_proxy_count} active antigravity credential(s) have a malformed/unroutable proxy_url (<invalid-proxy-url>). Fix these auth JSON files and restart CPA immediately."
        ));
    }
    if missing_proxy_count > 0 {
        warnings.push(format!(
            "{missing_proxy_count} active antigravity credential(s) have no dedicated proxy_url. Set proxy_url in each auth JSON file and restart CPA."
        ));
    }
    if shared_proxy_count > 0 {
        warnings.push(format!(
            "{shared_proxy_count} active antigravity credential(s) share a proxy route with another credential."
        ));
    }
    if legacy_pinned_ua_count > 0 {
        warnings.push(format!(
            "{legacy_pinned_ua_count} active antigravity credential(s) have a static per-file user_agent that overrides CPA's native oauth.providers.antigravity.user-agent-platform auto-updater."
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
    let scheduler_mode = if cfg.sticky_session_scheduler {
        "sticky_scheduler"
    } else if effective_schema >= 14 {
        "session_binding_advisor"
    } else {
        "disabled"
    };
    let pretty = profiles.len() <= 50;
    let restorer_active = restore_status["enabled"].as_bool().unwrap_or(false);
    json_response(
        200,
        &json!({
            "plugin": {
                "name": PLUGIN_NAME,
                "version": PLUGIN_VERSION,
                "abi_version": crate::abi::active_abi_version(),
                "schema_version": effective_schema,
                "max_schema_version": crate::abi::SCHEMA_VERSION,
                "scheduler_mode": scheduler_mode,
                "sticky_session_scheduler_active": cfg.sticky_session_scheduler,
                "session_binding_advisor_active": !cfg.sticky_session_scheduler && effective_schema >= 14,
                "session_binding_outcome_observer_active": !cfg.sticky_session_scheduler && effective_schema >= 15,
                "session_binding_restorer_active": restorer_active,
                "refreshed": refreshed,
                "refresh_throttled": refresh_throttled,
                "audit_source": "disk_json_metadata",
                "audit_note": "Isolation audit reads on-disk auth JSON metadata via host.auth.get. Always restart CLIProxyAPI after bulk-editing proxy_url on disk so in-memory auth.ProxyURL matches.",
            },
            "config": redacted_config_json(&cfg),
            "thinking_catalog": thinking_catalog_status,
            "advisor": {
                "advice_calls": advice_calls,
                "advice_handled": advice_handled,
                "outcomes_applied": outcomes_applied,
                "outcomes_superseded": outcomes_superseded,
                "outcomes_unbound": outcomes_unbound,
                "credentials_blocked": credentials_blocked,
                "web_search_normalized": web_search_normalized,
            },
            "sticky_scheduler": {
                "enabled": cfg.sticky_session_scheduler,
                "active_sessions": sticky_active_sessions,
                "bindings_created": sticky_bindings_created,
                "hits": sticky_hits,
                "failovers": sticky_failovers,
                "failover_rejects": sticky_failover_rejects,
                "ttl_sec": cfg.sticky_session_ttl_sec,
                "max_failover_hops": cfg.sticky_max_failover_hops,
                "subagents_inherit_parent": cfg.sticky_session_subagents,
            },
            "quota_buckets": {
                "enabled": cfg.share_quota_bucket_cooldown,
                "active_exhausted_entries": quota_snapshot.active_exhausted_entries,
                "active_exhausted_auths": quota_snapshot.active_exhausted_auths,
                "recorded": quota_snapshot.recorded,
                "avoided": quota_snapshot.avoided,
                "cleared": quota_snapshot.cleared,
                "cds_seed_enabled": cfg.share_quota_bucket_cooldown && cfg.seed_quota_from_cds,
                "cds_seeded": quota_snapshot.cds_seeded,
                "cds_files_scanned": quota_snapshot.cds_files_scanned,
                "cds_dirs": quota_snapshot.cds_dirs,
                "cds_last_error": quota_snapshot.cds_last_error,
                "state_persist_enabled": quota_snapshot.state_persist_enabled,
                "state_path_configured": quota_snapshot.state_path.is_some(),
                "state_loaded": quota_snapshot.state_loaded,
                "state_saves": quota_snapshot.state_saves,
                "state_last_error": quota_snapshot.state_last_error,
            },
            "session_restore": restore_status,
            "summary": {
                "total_credentials": profiles.len(),
                "antigravity_isolated": isolated_count,
                "antigravity_missing_proxy": missing_proxy_count,
                "antigravity_invalid_proxy": invalid_proxy_count,
                "antigravity_shared_proxy": shared_proxy_count,
                "antigravity_legacy_pinned_ua": legacy_pinned_ua_count,
                "antigravity_read_error": read_error_count,
            },
            "warnings": warnings,
            "credentials": credentials,
        }),
        pretty,
    )
}

fn redact_catalog_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.eq_ignore_ascii_case("disabled")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
    {
        return "disabled".to_string();
    }
    if let Ok(mut parsed) = Url::parse(trimmed)
        && matches!(parsed.scheme(), "http" | "https")
    {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("redacted");
            let _ = parsed.set_password(None);
        }
        let has_query = parsed.query().is_some_and(|q| !q.is_empty());
        parsed.set_query(None);
        parsed.set_fragment(None);
        let mut out = parsed.to_string();
        if has_query {
            out.push_str("?***");
        }
        return out;
    }
    "<redacted-path>".to_string()
}

fn redacted_config_json(cfg: &PluginConfig) -> Value {
    json!({
        "inject_thinking_metadata": cfg.inject_thinking_metadata,
        "thinking_catalog_url": redact_catalog_url(&cfg.thinking_catalog_url),
        "thinking_catalog_url_configured": !cfg.thinking_catalog_url.is_empty(),
        "thinking_catalog_refresh_sec": cfg.thinking_catalog_refresh_sec,
        "normalize_gemini_web_search": cfg.normalize_gemini_web_search,
        "max_in_flight_per_auth": cfg.max_in_flight_per_auth,
        "session_spread_window_sec": cfg.session_spread_window_sec,
        "prefer_isolated_proxy_auths": cfg.prefer_isolated_proxy_auths,
        "block_unproxied_antigravity_auths": cfg.block_unproxied_antigravity_auths,
        "block_shared_proxy_antigravity_auths": cfg.block_shared_proxy_antigravity_auths,
        "sticky_session_scheduler": cfg.sticky_session_scheduler,
        "sticky_session_ttl_sec": cfg.sticky_session_ttl_sec,
        "sticky_session_subagents": cfg.sticky_session_subagents,
        "sticky_max_failover_hops": cfg.sticky_max_failover_hops,
        "share_quota_bucket_cooldown": cfg.share_quota_bucket_cooldown,
        "seed_quota_from_cds": cfg.seed_quota_from_cds,
        "cooldown_state_dir_configured": !cfg.cooldown_state_dir.is_empty(),
        "quota_state_path_configured": !cfg.quota_state_path.is_empty(),
        "session_restore_state_path_configured": !cfg.session_restore_state_path.is_empty(),
    })
}

fn json_response(status_code: i32, payload: &Value, pretty: bool) -> ManagementResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type".to_string(),
        vec!["application/json; charset=utf-8".to_string()],
    );
    let encoded = if pretty {
        serde_json::to_vec_pretty(payload)
    } else {
        serde_json::to_vec(payload)
    };
    let (final_status, body) = match encoded {
        Ok(bytes) => (status_code, bytes),
        Err(_) => (500, br#"{"error":"json_encode_failed"}"#.to_vec()),
    };
    ManagementResponse {
        status_code: final_status,
        headers: Some(headers),
        body: Some(body),
    }
}
