//! Multi-auth isolation tracking and CPA Schema v14/v15 `SessionBindingAdvisor` + outcome observer.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::abi::{
    HostAuthFileEntry, HostAuthGetRequest, HostAuthGetResponse, HostAuthListResponse,
    METHOD_HOST_AUTH_GET, METHOD_HOST_AUTH_LIST, RequestCompletion, RequestInterceptRequest,
    SchedulerAuthCandidate, SchedulerPickRequest, SchedulerPickResponse,
    SessionBindingOutcomeEvent, UsageRecord, host_call_json, is_agy_bridge_request,
};
use crate::config::PluginConfig;

const ACTIVE_REQUEST_TTL: Duration = Duration::from_secs(30 * 60);
const FAILURE_WINDOW: Duration = Duration::from_secs(5 * 60);
const PENDING_RECOMMENDATION_TTL: Duration = Duration::from_secs(5 * 60);
const ISOLATION_CACHE_TTL: Duration = Duration::from_secs(30);
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);
const PRUNE_SIZE_THRESHOLD: usize = 256;

#[derive(Debug, Clone)]
struct ActiveRequest {
    auth_id: Option<String>,
    is_agy_bridge: bool,
    started_at: Instant,
}

#[derive(Debug, Clone)]
struct PendingRecommendation {
    auth_id: String,
    created_at: Instant,
}

#[derive(Debug, Default, Clone)]
pub struct AuthRuntimeStats {
    pub in_flight: usize,
    pub last_bound_at: Option<Instant>,
    pub bindings_applied: u64,
    pub bindings_superseded: u64,
    pub bindings_unbound: u64,
    pub total_requests: u64,
    pub failed_requests: u64,
    pub last_failure_status: Option<i32>,
    pub recent_failures: VecDeque<Instant>,
}

impl AuthRuntimeStats {
    fn prune_failures(&mut self, now: Instant) {
        while let Some(&front) = self.recent_failures.front() {
            if now.saturating_duration_since(front) > FAILURE_WINDOW {
                self.recent_failures.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn recent_failure_count(&mut self, now: Instant) -> usize {
        self.prune_failures(now);
        self.recent_failures.len()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthIsolationProfile {
    pub id: String,
    pub auth_index: String,
    pub name: String,
    pub provider: String,
    pub label: String,
    pub email: String,
    pub status: String,
    pub disabled: bool,
    pub unavailable: bool,
    pub priority: i32,
    pub has_proxy: bool,
    pub proxy_host: String,
    pub proxy_shared_with: Vec<String>,
    pub user_agent: String,
    pub user_agent_unique: bool,
    pub isolation_status: String,
}

#[derive(Debug, Default)]
struct IsolationCache {
    refreshed_at: Option<Instant>,
    profiles_by_id: HashMap<String, AuthIsolationProfile>,
}

#[derive(Debug, Default)]
pub struct AdvisorState {
    active_requests: HashMap<String, ActiveRequest>,
    pending_recommendations: HashMap<String, PendingRecommendation>,
    pub auth_stats: HashMap<String, AuthRuntimeStats>,
    isolation_cache: IsolationCache,
    last_pruned_at: Option<Instant>,
    pub total_advice_calls: u64,
    pub total_advice_handled: u64,
    pub total_outcomes_applied: u64,
    pub total_outcomes_superseded: u64,
    pub total_outcomes_unbound: u64,
}

impl AdvisorState {
    pub fn record_request_before(&mut self, req: &RequestInterceptRequest) {
        let now = Instant::now();
        self.prune_stale(now);
        if req.request_id.is_empty() {
            return;
        }
        let is_bridge = is_agy_bridge_request(req.headers.as_ref());
        self.active_requests.insert(
            req.request_id.clone(),
            ActiveRequest {
                auth_id: None,
                is_agy_bridge: is_bridge,
                started_at: now,
            },
        );
    }

    pub fn is_tracked_agy_bridge(&self, request_id: &str) -> bool {
        if request_id.is_empty() {
            return false;
        }
        self.active_requests
            .get(request_id)
            .map(|r| r.is_agy_bridge)
            .unwrap_or(false)
    }

    pub fn record_request_after(&mut self, req: &RequestInterceptRequest) {
        let auth_id = extract_selected_auth_id(req.metadata.as_ref());
        let Some(auth_id) = auth_id else {
            return;
        };

        let now = Instant::now();
        if !req.request_id.is_empty() {
            let entry = self
                .active_requests
                .entry(req.request_id.clone())
                .or_insert(ActiveRequest {
                    auth_id: None,
                    is_agy_bridge: is_agy_bridge_request(req.headers.as_ref()),
                    started_at: now,
                });
            if entry.auth_id.as_deref() == Some(auth_id.as_str()) {
                return;
            }
            if let Some(prev_auth) = entry.auth_id.take()
                && let Some(prev_stats) = self.auth_stats.get_mut(&prev_auth)
            {
                prev_stats.in_flight = prev_stats.in_flight.saturating_sub(1);
            }
            entry.auth_id = Some(auth_id.clone());
        }

        let stats = self.auth_stats.entry(auth_id).or_default();
        stats.in_flight = stats.in_flight.saturating_add(1);
    }

    pub fn record_request_complete(&mut self, completion: &RequestCompletion) {
        let now = Instant::now();
        let tracked_auth = if !completion.request_id.is_empty() {
            self.active_requests
                .remove(&completion.request_id)
                .and_then(|r| r.auth_id)
        } else {
            None
        };
        let auth_id = tracked_auth.or_else(|| extract_selected_auth_id(completion.metadata.as_ref()));

        if let Some(auth_id) = auth_id {
            let stats = self.auth_stats.entry(auth_id).or_default();
            stats.in_flight = stats.in_flight.saturating_sub(1);
            if completion.outcome.eq_ignore_ascii_case("failed")
                || matches!(completion.status_code, 403 | 429 | 500..=599)
            {
                stats.recent_failures.push_back(now);
                stats.prune_failures(now);
                if completion.status_code > 0 {
                    stats.last_failure_status = Some(completion.status_code);
                }
            }
        }
    }

    pub fn record_usage(&mut self, record: &UsageRecord) {
        if record.auth_id.trim().is_empty() {
            return;
        }
        let now = Instant::now();
        let stats = self.auth_stats.entry(record.auth_id.clone()).or_default();
        stats.total_requests = stats.total_requests.saturating_add(1);
        if record.failed {
            stats.failed_requests = stats.failed_requests.saturating_add(1);
            let status = record.failure.as_ref().map(|f| f.status_code).unwrap_or(0);
            if status == 0 || matches!(status, 403 | 429 | 500..=599) {
                stats.recent_failures.push_back(now);
                stats.prune_failures(now);
            }
            if status > 0 {
                stats.last_failure_status = Some(status);
            }
        }
    }

    pub fn observe_binding_outcome(&mut self, event: &SessionBindingOutcomeEvent) {
        let now = Instant::now();
        let auth_id = if !event.selection_id.is_empty() {
            self.pending_recommendations
                .remove(&event.selection_id)
                .map(|r| r.auth_id)
        } else {
            None
        };

        match event.result.trim().to_ascii_lowercase().as_str() {
            "applied" => {
                self.total_outcomes_applied = self.total_outcomes_applied.saturating_add(1);
                if let Some(aid) = auth_id {
                    let stats = self.auth_stats.entry(aid).or_default();
                    stats.bindings_applied = stats.bindings_applied.saturating_add(1);
                    stats.last_bound_at = Some(now);
                }
            }
            "superseded" => {
                self.total_outcomes_superseded = self.total_outcomes_superseded.saturating_add(1);
                if let Some(aid) = auth_id {
                    let stats = self.auth_stats.entry(aid).or_default();
                    stats.bindings_superseded = stats.bindings_superseded.saturating_add(1);
                }
            }
            "unbound" => {
                self.total_outcomes_unbound = self.total_outcomes_unbound.saturating_add(1);
                if let Some(aid) = auth_id {
                    let stats = self.auth_stats.entry(aid).or_default();
                    stats.bindings_unbound = stats.bindings_unbound.saturating_add(1);
                }
            }
            _ => {}
        }
    }

    pub fn invalidate_isolation_cache(&mut self) {
        self.isolation_cache.refreshed_at = None;
    }

    pub fn needs_isolation_refresh(&self) -> bool {
        let now = Instant::now();
        !self
            .isolation_cache
            .refreshed_at
            .map(|ts| now.saturating_duration_since(ts) < ISOLATION_CACHE_TTL)
            .unwrap_or(false)
    }

    pub fn store_isolation_profiles(&mut self, profiles: Vec<AuthIsolationProfile>) {
        self.isolation_cache.profiles_by_id.clear();
        for p in profiles {
            self.isolation_cache
                .profiles_by_id
                .insert(p.id.clone(), p);
        }
        self.isolation_cache.refreshed_at = Some(Instant::now());
    }

    pub fn cached_isolation_profiles(&self) -> Vec<AuthIsolationProfile> {
        self.sorted_cached_profiles()
    }

    /// Injects isolation profiles directly (for unit tests without a live CPA host).
    #[cfg(test)]
    pub fn set_isolation_profiles_for_test(&mut self, profiles: Vec<AuthIsolationProfile>) {
        self.store_isolation_profiles(profiles);
    }

    fn sorted_cached_profiles(&self) -> Vec<AuthIsolationProfile> {
        let mut out: Vec<AuthIsolationProfile> =
            self.isolation_cache.profiles_by_id.values().cloned().collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Implements CPA Schema v14/v15 `SessionBindingAdvisor` via `scheduler.pick`.
    pub fn pick_session_binding(
        &mut self,
        req: &SchedulerPickRequest,
        cfg: &PluginConfig,
    ) -> SchedulerPickResponse {
        self.total_advice_calls = self.total_advice_calls.saturating_add(1);

        let candidates = match req.candidates.as_ref() {
            Some(list) if list.len() >= 2 => list,
            _ => return SchedulerPickResponse::default(),
        };

        // Only advise when the request includes antigravity candidates.
        let agy_candidates: Vec<&SchedulerAuthCandidate> = candidates
            .iter()
            .filter(|c| !c.id.trim().is_empty() && is_antigravity_provider(&c.provider))
            .collect();
        if agy_candidates.len() < 2 {
            return SchedulerPickResponse::default();
        }

        let now = Instant::now();
        self.prune_stale(now);

        let highest_priority = agy_candidates
            .iter()
            .map(|c| c.priority)
            .max()
            .unwrap_or(0);

        let best = agy_candidates
            .iter()
            .filter(|c| c.priority == highest_priority)
            .max_by(|a, b| {
                let score_a = self.score_candidate(a.id.as_str(), cfg, now);
                let score_b = self.score_candidate(b.id.as_str(), cfg, now);
                score_a
                    .cmp(&score_b)
                    .then_with(|| b.id.cmp(&a.id)) // deterministic tie-break
            })
            .copied();

        let Some(chosen) = best else {
            return SchedulerPickResponse::default();
        };

        self.total_advice_handled = self.total_advice_handled.saturating_add(1);
        let stats = self.auth_stats.entry(chosen.id.clone()).or_default();
        stats.last_bound_at = Some(now);

        if let Some(selection_id) = extract_selection_id(req) {
            self.pending_recommendations.insert(
                selection_id,
                PendingRecommendation {
                    auth_id: chosen.id.clone(),
                    created_at: now,
                },
            );
        }

        SchedulerPickResponse {
            auth_id: chosen.id.clone(),
            handled: true,
        }
    }

    fn score_candidate(&mut self, auth_id: &str, cfg: &PluginConfig, now: Instant) -> i64 {
        let mut score: i64 = 0;

        let (in_flight, recent_failures, secs_since_bind) = {
            let stats = self.auth_stats.entry(auth_id.to_string()).or_default();
            let failures = stats.recent_failure_count(now);
            let since_bind = stats
                .last_bound_at
                .map(|t| now.saturating_duration_since(t).as_secs());
            (stats.in_flight, failures, since_bind)
        };

        // 1. Strongly penalize credentials with recent upstream errors (429 / 403 / 5xx).
        score -= (recent_failures as i64) * 5_000;

        // 2. Respect soft in-flight concurrency cap per credential.
        if in_flight >= cfg.max_in_flight_per_auth {
            score -= 4_000 + ((in_flight - cfg.max_in_flight_per_auth) as i64) * 1_500;
        } else {
            score -= (in_flight as i64) * 900;
        }

        // 3. Spread newly created sessions across distinct auths inside the spread window.
        if let Some(elapsed) = secs_since_bind {
            if elapsed < cfg.session_spread_window_sec {
                let remaining = (cfg.session_spread_window_sec - elapsed) as i64;
                score -= 2_000 + remaining * 10;
            } else {
                // Favor least-recently-bound credentials up to a modest bonus cap.
                score += (elapsed.min(3_600) as i64) / 6;
            }
        } else {
            // Never bound yet in this process: strong preference to spread load.
            score += 1_500;
        }

        // 4. Isolation bonus for dedicated non-shared proxy + unique user_agent.
        if cfg.prefer_isolated_proxy_auths
            && let Some(profile) = self.isolation_cache.profiles_by_id.get(auth_id)
        {
            if profile.has_proxy && profile.proxy_shared_with.is_empty() {
                score += 2_000;
            } else if profile.has_proxy && !profile.proxy_shared_with.is_empty() {
                score -= 500;
            }
            if (!profile.user_agent.is_empty() && profile.user_agent_unique)
                || (!cfg.require_per_auth_user_agent && profile.user_agent.is_empty())
            {
                score += 500;
            }
        }

        score
    }

    fn prune_stale(&mut self, now: Instant) {
        let due_by_time = self
            .last_pruned_at
            .map(|ts| now.saturating_duration_since(ts) >= PRUNE_INTERVAL)
            .unwrap_or(true);
        let due_by_size = self.active_requests.len() >= PRUNE_SIZE_THRESHOLD
            || self.pending_recommendations.len() >= PRUNE_SIZE_THRESHOLD;
        if !due_by_time && !due_by_size {
            return;
        }
        self.last_pruned_at = Some(now);
        self.active_requests
            .retain(|_, v| now.saturating_duration_since(v.started_at) < ACTIVE_REQUEST_TTL);
        self.pending_recommendations
            .retain(|_, v| now.saturating_duration_since(v.created_at) < PENDING_RECOMMENDATION_TTL);
    }
}

pub fn is_antigravity_provider(provider: &str) -> bool {
    provider.trim().eq_ignore_ascii_case("antigravity")
}

fn extract_selected_auth_id(metadata: Option<&serde_json::Map<String, Value>>) -> Option<String> {
    let map = metadata?;
    for key in ["selected_auth_id", "auth_id"] {
        if let Some(val) = map.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_selection_id(req: &SchedulerPickRequest) -> Option<String> {
    req.options
        .as_ref()?
        .metadata
        .as_ref()?
        .get("selection_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Fetches all credentials from CPA host and audits per-auth `proxy_url` & `user_agent` isolation.
pub fn fetch_live_isolation_profiles(
    require_per_auth_ua: bool,
) -> Result<Vec<AuthIsolationProfile>, String> {
    let list: HostAuthListResponse = host_call_json(METHOD_HOST_AUTH_LIST, &serde_json::json!({}))?;
    build_isolation_profiles_from_entries(&list.files, require_per_auth_ua, |auth_index| {
        host_call_json::<_, HostAuthGetResponse>(
            METHOD_HOST_AUTH_GET,
            &HostAuthGetRequest { auth_index },
        )
        .ok()
        .map(|r| r.json)
    })
}

pub fn build_isolation_profiles_from_entries<F>(
    entries: &[HostAuthFileEntry],
    require_per_auth_ua: bool,
    mut fetch_json: F,
) -> Result<Vec<AuthIsolationProfile>, String>
where
    F: FnMut(&str) -> Option<Value>,
{
    struct RawProfile {
        entry: HostAuthFileEntry,
        proxy_route_key: String,
        proxy_host: String,
        user_agent: String,
    }

    let mut raw_list = Vec::with_capacity(entries.len());
    let mut proxy_owners: HashMap<String, Vec<String>> = HashMap::new();
    let mut ua_counts: HashMap<String, usize> = HashMap::new();

    for entry in entries {
        let provider = if !entry.provider.is_empty() {
            entry.provider.clone()
        } else {
            entry.auth_type.clone()
        };
        let doc = if !entry.auth_index.is_empty() {
            fetch_json(&entry.auth_index)
        } else {
            None
        };

        let proxy_url = doc
            .as_ref()
            .and_then(|v| v.get("proxy_url").and_then(Value::as_str))
            .map(str::trim)
            .unwrap_or("");
        let proxy_route_key = proxy_route_key(proxy_url);
        let proxy_host = redact_proxy_host(proxy_url);

        let user_agent = doc
            .as_ref()
            .and_then(|v| v.get("user_agent").and_then(Value::as_str))
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        let owner_key = if !entry.id.is_empty() {
            entry.id.clone()
        } else {
            entry.name.clone()
        };

        if !proxy_route_key.is_empty() && !entry.disabled {
            proxy_owners
                .entry(proxy_route_key.clone())
                .or_default()
                .push(owner_key.clone());
        }
        if !user_agent.is_empty() && !entry.disabled {
            *ua_counts.entry(user_agent.to_ascii_lowercase()).or_insert(0) += 1;
        }

        let mut normalized_entry = entry.clone();
        normalized_entry.provider = provider;
        raw_list.push(RawProfile {
            entry: normalized_entry,
            proxy_route_key,
            proxy_host,
            user_agent,
        });
    }

    let mut profiles = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let id = if !raw.entry.id.is_empty() {
            raw.entry.id.clone()
        } else {
            raw.entry.name.clone()
        };
        let has_proxy = !raw.proxy_route_key.is_empty();
        let proxy_shared_with: Vec<String> = if has_proxy {
            proxy_owners
                .get(&raw.proxy_route_key)
                .map(|owners| {
                    owners
                        .iter()
                        .filter(|o| o.as_str() != id.as_str())
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let ua_unique = !raw.user_agent.is_empty()
            && ua_counts
                .get(&raw.user_agent.to_ascii_lowercase())
                .copied()
                .unwrap_or(0)
                <= 1;

        let isolation_status = if !has_proxy {
            "missing_proxy".to_string()
        } else if !proxy_shared_with.is_empty() {
            "shared_proxy".to_string()
        } else if raw.user_agent.is_empty() {
            if require_per_auth_ua {
                "missing_user_agent".to_string()
            } else {
                "isolated".to_string()
            }
        } else if !ua_unique {
            "shared_user_agent".to_string()
        } else {
            "isolated".to_string()
        };

        profiles.push(AuthIsolationProfile {
            id,
            auth_index: raw.entry.auth_index,
            name: raw.entry.name,
            provider: raw.entry.provider,
            label: raw.entry.label,
            email: raw.entry.email,
            status: raw.entry.status,
            disabled: raw.entry.disabled,
            unavailable: raw.entry.unavailable,
            priority: raw.entry.priority,
            has_proxy,
            proxy_host: raw.proxy_host,
            proxy_shared_with,
            user_agent: raw.user_agent,
            user_agent_unique: ua_unique,
            isolation_status,
        });
    }

    Ok(profiles)
}

/// Computes a canonical proxy egress route key (`scheme://[username@]host[:port]`)
/// with passwords stripped so multi-exit SOCKS5/HTTP gateways that route by username
/// (e.g. sticky residential proxies or multi-WARP routers) are recognized as distinct routes.
pub fn proxy_route_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return String::new();
    }
    if let Ok(parsed) = Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host_lower = host.to_ascii_lowercase();
        let host_port = match parsed.port() {
            Some(port) => format!("{host_lower}:{port}"),
            None => host_lower,
        };
        let username = parsed.username().trim();
        if !username.is_empty() {
            return format!("{scheme}://{username}@{host_port}");
        }
        return format!("{scheme}://{host_port}");
    }
    // Fallback: strip any userinfo before `@`
    if let Some((_, right)) = trimmed.rsplit_once('@') {
        right.to_ascii_lowercase()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Formats a display-safe proxy identifier (`scheme://[user@]host[:port]`) with passwords
/// always redacted and long token-like usernames (>16 chars) masked.
pub fn redact_proxy_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return String::new();
    }
    if let Ok(parsed) = Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host_port = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let username = parsed.username().trim();
        if !username.is_empty() {
            let safe_user = mask_proxy_username(username);
            return format!("{scheme}://{safe_user}@{host_port}");
        }
        return format!("{scheme}://{host_port}");
    }
    // Fallback: strip any userinfo before `@`
    if let Some((_, right)) = trimmed.rsplit_once('@') {
        right.to_string()
    } else {
        trimmed.to_string()
    }
}

fn mask_proxy_username(username: &str) -> String {
    let chars: Vec<char> = username.chars().collect();
    if chars.len() <= 16 {
        return username.to_string();
    }
    let prefix: String = chars[..3].iter().collect();
    let suffix: String = chars[chars.len() - 3..].iter().collect();
    format!("{prefix}...{suffix}")
}
