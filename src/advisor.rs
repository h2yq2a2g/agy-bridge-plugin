//! Multi-auth isolation tracking and CPA Schema v14/v15 `SessionBindingAdvisor` + outcome observer.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::abi::{
    HeaderMap, HostAuthFileEntry, HostAuthGetRequest, HostAuthGetResponse, HostAuthListResponse,
    METHOD_HOST_AUTH_GET, METHOD_HOST_AUTH_LIST, RequestCompletion, RequestInterceptRequest,
    RequestInterceptResponse, SchedulerAuthCandidate, SchedulerPickRequest, SchedulerPickResponse,
    SessionBindingOutcomeEvent, UsageRecord, host_call_json, host_log,
};
use crate::config::PluginConfig;

const ACTIVE_REQUEST_TTL: Duration = Duration::from_secs(30 * 60);
const FAILURE_WINDOW: Duration = Duration::from_secs(5 * 60);
const CORRELATION_TTL: Duration = Duration::from_secs(5 * 60);
const ISOLATION_CACHE_TTL: Duration = Duration::from_secs(180);
const ISOLATION_ERROR_BACKOFF: Duration = Duration::from_secs(15);
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);
const PRUNE_SIZE_THRESHOLD: usize = 256;
const MAX_ACTIVE_REQUESTS: usize = 16_384;
const MAX_CORRELATION_ENTRIES: usize = 16_384;
const MAX_RECENT_FAILURES: usize = 64;
const MAX_AUTH_STATS: usize = 2_048;
const AUTH_STATS_IDLE_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_SHARED_PROXY_PEERS_SHOWN: usize = 8;
const NO_ISOLATED_WARN_INTERVAL: Duration = Duration::from_secs(60);

const TIER_MISSING_OR_INVALID_PROXY: u8 = 0;
const TIER_SHARED_PROXY: u8 = 1;
const TIER_UNKNOWN_UNCACHED: u8 = 2;
const TIER_ISOLATED_PROXY: u8 = 3;

#[derive(Debug, Clone)]
struct ActiveRequest {
    auth_id: String,
    started_at: Instant,
}

#[derive(Debug, Clone)]
struct SelectionAuthMapping {
    auth_id: String,
    created_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindingOutcomeKind {
    Applied,
    Superseded,
    Unbound,
}

#[derive(Debug, Clone)]
struct PendingOutcome {
    kind: BindingOutcomeKind,
    created_at: Instant,
}

#[derive(Debug, Default, Clone)]
pub struct AuthRuntimeStats {
    pub in_flight: usize,
    pub last_bound_at: Option<Instant>,
    pub last_activity_at: Option<Instant>,
    pub bindings_applied: u64,
    pub bindings_superseded: u64,
    pub bindings_unbound: u64,
    pub total_requests: u64,
    pub failed_requests: u64,
    pub last_failure_status: Option<i32>,
    pub recent_failures: VecDeque<Instant>,
}

impl AuthRuntimeStats {
    fn touch(&mut self, now: Instant) {
        if self.last_activity_at.is_none_or(|prev| now >= prev) {
            self.last_activity_at = Some(now);
        }
    }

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

    pub fn recent_failure_count_ro(&self, now: Instant) -> usize {
        self.recent_failures
            .iter()
            .filter(|&&ts| now.saturating_duration_since(ts) <= FAILURE_WINDOW)
            .count()
    }

    fn push_failure(&mut self, now: Instant) {
        self.touch(now);
        self.recent_failures.push_back(now);
        self.prune_failures(now);
        while self.recent_failures.len() > MAX_RECENT_FAILURES {
            self.recent_failures.pop_front();
        }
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
    pub proxy_invalid: bool,
    pub proxy_host: String,
    pub proxy_shared_count: usize,
    pub proxy_shared_with: Vec<String>,
    pub user_agent: String,
    pub user_agent_unique: bool,
    pub isolation_status: String,
}

#[derive(Debug, Clone)]
pub struct CachedAuthFileMeta {
    pub path: String,
    pub size: i64,
    pub modtime: String,
    pub proxy_url: String,
    pub user_agent: String,
}

#[derive(Debug, Default)]
struct IsolationCache {
    generation: u64,
    refreshed_at: Option<Instant>,
    last_failed_at: Option<Instant>,
    profiles_by_id: HashMap<String, AuthIsolationProfile>,
}

fn generate_tie_break_seed() -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(0x9E37_79B9_7F4A_7C15);
    hasher.finish()
}

fn tie_break_hash(seed: u64, auth_id: &str) -> u64 {
    let mut h = seed ^ 0xCBF2_9CE4_8422_2325;
    for b in auth_id.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 33;
    h
}

#[derive(Debug)]
pub struct AdvisorState {
    active_requests: HashMap<String, ActiveRequest>,
    selection_to_auth: HashMap<String, SelectionAuthMapping>,
    pending_outcomes: HashMap<String, Vec<PendingOutcome>>,
    pub auth_stats: HashMap<String, AuthRuntimeStats>,
    isolation_cache: IsolationCache,
    last_pruned_at: Option<Instant>,
    prune_watermark: usize,
    stats_prune_watermark: usize,
    max_seen_candidates: usize,
    tie_break_seed: u64,
    last_no_isolated_warn: Option<Instant>,
    last_blocked_warn: Option<Instant>,
    pub total_advice_calls: u64,
    pub total_advice_handled: u64,
    pub total_outcomes_applied: u64,
    pub total_outcomes_superseded: u64,
    pub total_outcomes_unbound: u64,
    pub total_credentials_blocked: u64,
    pub total_web_search_normalized: u64,
}

impl Default for AdvisorState {
    fn default() -> Self {
        Self {
            active_requests: HashMap::new(),
            selection_to_auth: HashMap::new(),
            pending_outcomes: HashMap::new(),
            auth_stats: HashMap::new(),
            isolation_cache: IsolationCache::default(),
            last_pruned_at: None,
            prune_watermark: 0,
            stats_prune_watermark: 0,
            max_seen_candidates: 0,
            tie_break_seed: generate_tie_break_seed(),
            last_no_isolated_warn: None,
            last_blocked_warn: None,
            total_advice_calls: 0,
            total_advice_handled: 0,
            total_outcomes_applied: 0,
            total_outcomes_superseded: 0,
            total_outcomes_unbound: 0,
            total_credentials_blocked: 0,
            total_web_search_normalized: 0,
        }
    }
}

impl AdvisorState {
    pub fn reset(&mut self) {
        self.active_requests.clear();
        self.selection_to_auth.clear();
        self.pending_outcomes.clear();
        self.auth_stats.clear();
        self.isolation_cache.generation = self.isolation_cache.generation.wrapping_add(1);
        self.isolation_cache.refreshed_at = None;
        self.isolation_cache.last_failed_at = None;
        self.isolation_cache.profiles_by_id.clear();
        self.last_pruned_at = None;
        self.prune_watermark = 0;
        self.stats_prune_watermark = 0;
        self.max_seen_candidates = 0;
        self.tie_break_seed = generate_tie_break_seed();
        self.last_no_isolated_warn = None;
        self.last_blocked_warn = None;
        self.total_advice_calls = 0;
        self.total_advice_handled = 0;
        self.total_outcomes_applied = 0;
        self.total_outcomes_superseded = 0;
        self.total_outcomes_unbound = 0;
        self.total_credentials_blocked = 0;
        self.total_web_search_normalized = 0;
    }

    /// Outbound fail-closed proxy guard executed inside `request.intercept_after` before CPA dials Google.
    ///
    /// Rejects only credentials positively verified as Antigravity with `missing_proxy` / `invalid_proxy`
    /// (and `shared_proxy` when `block_shared_proxy_antigravity_auths` is enabled) using
    /// `TerminateScope: "credential"` so CPA immediately advances to the next clean credential or
    /// aborts with HTTP 503 instead of failing open onto the bare host IP.
    pub fn check_outbound_proxy_guard(
        &mut self,
        req: &RequestInterceptRequest,
        cfg: &PluginConfig,
    ) -> Option<(RequestInterceptResponse, Option<String>)> {
        if !cfg.block_unproxied_antigravity_auths && !cfg.block_shared_proxy_antigravity_auths {
            return None;
        }
        if !req.to_format.is_empty() && !is_antigravity_provider(&req.to_format) {
            return None;
        }
        let auth_id = extract_selected_auth_id(req.metadata.as_ref())?;
        let profile = self.isolation_cache.profiles_by_id.get(&auth_id)?;
        if !is_antigravity_provider(&profile.provider) {
            return None;
        }
        if profile.isolation_status == "read_error" {
            return None;
        }

        let block_reason: Option<&'static str> = if cfg.block_unproxied_antigravity_auths
            && profile.proxy_invalid
        {
            Some("invalid_proxy")
        } else if cfg.block_unproxied_antigravity_auths && !profile.has_proxy {
            Some("missing_proxy")
        } else if cfg.block_shared_proxy_antigravity_auths && profile.proxy_shared_count > 0 {
            Some("shared_proxy")
        } else {
            None
        };

        let reason = block_reason?;
        self.total_credentials_blocked = self.total_credentials_blocked.saturating_add(1);

        let now = Instant::now();
        let warn_msg = if self
            .last_blocked_warn
            .is_none_or(|ts| now.saturating_duration_since(ts) >= NO_ISOLATED_WARN_INTERVAL)
        {
            self.last_blocked_warn = Some(now);
            Some(format!(
                "agy-bridge-plugin: fail-closed blocked Antigravity credential '{auth_id}' ({reason}) before outbound dial to Google"
            ))
        } else {
            None
        };

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            "Content-Type".to_string(),
            vec!["application/json; charset=utf-8".to_string()],
        );
        let body = serde_json::to_vec(&serde_json::json!({
            "error": {
                "code": 503,
                "message": format!("blocked antigravity credential with {reason} (fail-closed proxy isolation guard)"),
                "status": "UNAVAILABLE"
            }
        }))
        .unwrap_or_else(|_| b"{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\"}}".to_vec());

        Some((
            RequestInterceptResponse {
                headers: None,
                body: None,
                clear_headers: Vec::new(),
                terminate: true,
                terminate_scope: "credential".to_string(),
                status_code: 503,
                response_headers: Some(resp_headers),
                response_body: Some(body),
            },
            warn_msg,
        ))
    }

    pub fn record_request_after(&mut self, req: &RequestInterceptRequest) {
        let now = Instant::now();
        self.prune_stale(now);

        let auth_id = extract_selected_auth_id(req.metadata.as_ref());
        let selection_id = extract_selection_id_from_metadata(req.metadata.as_ref());

        let Some(auth_id) = auth_id else {
            return;
        };

        // Correlate CPA's post-pick `selection_id` with the chosen `auth_id` so
        // `SessionBindingOutcomeObserver` events credit the right credential even when
        // `session_binding.outcome` arrived before `request.intercept_after`.
        if let Some(sel_id) = selection_id {
            self.record_selection_auth(&sel_id, &auth_id, now);
        }

        // Never increment `in_flight` without a trackable `request_id` to pair with `request.complete`.
        if req.request_id.is_empty() {
            return;
        }

        if let Some(existing) = self.active_requests.get_mut(&req.request_id) {
            existing.started_at = now;
            if existing.auth_id == auth_id {
                return;
            }
            let prev_auth = std::mem::replace(&mut existing.auth_id, auth_id.clone());
            if let Some(prev_stats) = self.auth_stats.get_mut(&prev_auth) {
                prev_stats.in_flight = prev_stats.in_flight.saturating_sub(1);
            }
        } else {
            self.active_requests.insert(
                req.request_id.clone(),
                ActiveRequest {
                    auth_id: auth_id.clone(),
                    started_at: now,
                },
            );
        }

        let stats = self.auth_stats.entry(auth_id).or_default();
        stats.in_flight = stats.in_flight.saturating_add(1);
        stats.touch(now);
    }

    pub fn record_request_complete(&mut self, completion: &RequestCompletion) {
        let now = Instant::now();
        if let (Some(sel_id), Some(auth_id)) = (
            extract_selection_id_from_metadata(completion.metadata.as_ref()),
            extract_selected_auth_id(completion.metadata.as_ref()),
        ) {
            self.record_selection_auth(&sel_id, &auth_id, now);
        }

        // Only decrement `in_flight` when this exact `request_id` was actively tracked,
        // preventing negative drift or stealing slots from sibling concurrent streams.
        let tracked_auth = if !completion.request_id.is_empty() {
            self.active_requests
                .remove(&completion.request_id)
                .map(|r| r.auth_id)
        } else {
            None
        };

        if let Some(auth_id) = tracked_auth
            && let Some(stats) = self.auth_stats.get_mut(&auth_id)
        {
            stats.in_flight = stats.in_flight.saturating_sub(1);
            stats.touch(now);
        }
    }

    pub fn record_usage(&mut self, record: &UsageRecord) {
        let auth_id = record.auth_id.trim();
        if auth_id.is_empty() {
            return;
        }
        let now = Instant::now();
        self.prune_stale(now);

        let sel_id = record.selection_id.trim();
        if !sel_id.is_empty() {
            self.record_selection_auth(sel_id, auth_id, now);
        }

        let stats = self.auth_stats.entry(auth_id.to_string()).or_default();
        stats.total_requests = stats.total_requests.saturating_add(1);
        stats.touch(now);
        if record.failed {
            stats.failed_requests = stats.failed_requests.saturating_add(1);
            let status = record.failure.as_ref().map(|f| f.status_code).unwrap_or(0);
            // Penalize network errors (0), revoked auth (401), forbidden/ToS (403),
            // broken proxy auth (407), rate-limit/quota (429), and upstream 5xx.
            if status == 0 || matches!(status, 401 | 403 | 407 | 429 | 500..=599) {
                stats.push_failure(now);
            }
            if status > 0 {
                stats.last_failure_status = Some(status);
            }
        }
    }

    pub fn observe_binding_outcome(&mut self, event: &SessionBindingOutcomeEvent) {
        let now = Instant::now();
        self.prune_stale(now);

        let Some(kind) = parse_binding_outcome_kind(&event.result) else {
            return;
        };

        match kind {
            BindingOutcomeKind::Applied => {
                self.total_outcomes_applied = self.total_outcomes_applied.saturating_add(1);
            }
            BindingOutcomeKind::Superseded => {
                self.total_outcomes_superseded = self.total_outcomes_superseded.saturating_add(1);
            }
            BindingOutcomeKind::Unbound => {
                self.total_outcomes_unbound = self.total_outcomes_unbound.saturating_add(1);
            }
        }

        let sel_id = event.selection_id.trim();
        if sel_id.is_empty() {
            return;
        }

        // Consume matched selection_id immediately (CPA outcome reporter is single-use sync.Once)
        // so selection_to_auth stays small even under 500-account burst load.
        if let Some(mapping) = self.selection_to_auth.remove(sel_id) {
            self.apply_outcome_to_auth(&mapping.auth_id, kind, now);
        } else {
            if self.pending_outcomes.len() >= MAX_CORRELATION_ENTRIES {
                self.evict_oldest_pending_outcomes();
            }
            let queue = self.pending_outcomes.entry(sel_id.to_string()).or_default();
            if queue.len() < 4 {
                queue.push(PendingOutcome {
                    kind,
                    created_at: now,
                });
            }
        }
    }

    fn record_selection_auth(&mut self, selection_id: &str, auth_id: &str, now: Instant) {
        let sel = selection_id.trim();
        let aid = auth_id.trim();
        if sel.is_empty() || aid.is_empty() {
            return;
        }
        if let Some(pending) = self.pending_outcomes.remove(sel) {
            for item in pending {
                self.apply_outcome_to_auth(aid, item.kind, item.created_at);
            }
            // Outcomes already reconciled; no need to retain selection_id mapping.
            return;
        }
        if self.selection_to_auth.len() >= MAX_CORRELATION_ENTRIES
            && !self.selection_to_auth.contains_key(sel)
        {
            self.evict_oldest_selection_mappings();
        }
        self.selection_to_auth.insert(
            sel.to_string(),
            SelectionAuthMapping {
                auth_id: aid.to_string(),
                created_at: now,
            },
        );
    }

    fn apply_outcome_to_auth(&mut self, auth_id: &str, kind: BindingOutcomeKind, at: Instant) {
        let stats = self.auth_stats.entry(auth_id.to_string()).or_default();
        stats.touch(at);
        match kind {
            BindingOutcomeKind::Applied => {
                stats.bindings_applied = stats.bindings_applied.saturating_add(1);
                if stats.last_bound_at.is_none_or(|prev| at >= prev) {
                    stats.last_bound_at = Some(at);
                }
            }
            BindingOutcomeKind::Superseded => {
                stats.bindings_superseded = stats.bindings_superseded.saturating_add(1);
            }
            BindingOutcomeKind::Unbound => {
                stats.bindings_unbound = stats.bindings_unbound.saturating_add(1);
            }
        }
    }

    pub fn isolation_cache_generation(&self) -> u64 {
        self.isolation_cache.generation
    }

    pub fn has_cached_isolation_profiles(&self) -> bool {
        !self.isolation_cache.profiles_by_id.is_empty()
    }

    pub fn invalidate_isolation_cache(&mut self) {
        self.isolation_cache.generation = self.isolation_cache.generation.wrapping_add(1);
        self.isolation_cache.refreshed_at = None;
        self.isolation_cache.last_failed_at = None;
    }

    pub fn needs_isolation_refresh(&self) -> bool {
        let now = Instant::now();
        if self
            .isolation_cache
            .refreshed_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < ISOLATION_CACHE_TTL)
        {
            return false;
        }
        if self
            .isolation_cache
            .last_failed_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < ISOLATION_ERROR_BACKOFF)
        {
            return false;
        }
        true
    }

    /// Swaps a pre-built profile map into the cache in O(1) and returns the previous map
    /// so the caller can drop it AFTER releasing the advisor mutex.
    pub fn swap_isolation_profiles_if_gen(
        &mut self,
        mut new_map: HashMap<String, AuthIsolationProfile>,
        expected_gen: u64,
    ) -> Option<HashMap<String, AuthIsolationProfile>> {
        if self.isolation_cache.generation != expected_gen {
            return None;
        }
        std::mem::swap(&mut self.isolation_cache.profiles_by_id, &mut new_map);
        self.isolation_cache.refreshed_at = Some(Instant::now());
        self.isolation_cache.last_failed_at = None;
        Some(new_map)
    }

    pub fn record_isolation_refresh_failure(&mut self, expected_gen: u64) {
        if self.isolation_cache.generation == expected_gen {
            self.isolation_cache.last_failed_at = Some(Instant::now());
        }
    }

    pub fn cached_isolation_profiles_cloned(&self) -> Vec<AuthIsolationProfile> {
        self.isolation_cache
            .profiles_by_id
            .values()
            .cloned()
            .collect()
    }

    /// Injects isolation profiles directly (for unit tests without a live CPA host).
    #[cfg(test)]
    pub fn set_isolation_profiles_for_test(&mut self, profiles: Vec<AuthIsolationProfile>) {
        let map = build_profile_map(profiles);
        self.isolation_cache.profiles_by_id = map;
        self.isolation_cache.refreshed_at = Some(Instant::now());
        self.isolation_cache.last_failed_at = None;
    }

    /// Implements CPA Schema v14/v15 `SessionBindingAdvisor` via `scheduler.pick`.
    /// Returns the pick response plus an optional warning message to log outside the advisor lock.
    pub fn pick_session_binding(
        &mut self,
        req: &SchedulerPickRequest,
        cfg: &PluginConfig,
    ) -> (SchedulerPickResponse, Option<String>) {
        self.total_advice_calls = self.total_advice_calls.saturating_add(1);

        let candidates = match req.candidates.as_ref() {
            Some(list) if list.len() >= 2 => list,
            _ => return (SchedulerPickResponse::default(), None),
        };

        let non_empty: Vec<&SchedulerAuthCandidate> = candidates
            .iter()
            .filter(|c| !c.id.trim().is_empty())
            .collect();
        if non_empty.len() < 2 {
            return (SchedulerPickResponse::default(), None);
        }

        if non_empty.len() > self.max_seen_candidates {
            self.max_seen_candidates = non_empty.len();
        }

        // Compute `highest_priority` across ALL candidates before provider filtering so
        // higher-priority non-antigravity credentials are never inverted or starved.
        let highest_priority = non_empty.iter().map(|c| c.priority).max().unwrap_or(0);
        let top_candidates: Vec<&SchedulerAuthCandidate> = non_empty
            .into_iter()
            .filter(|c| c.priority == highest_priority)
            .collect();
        if top_candidates
            .iter()
            .any(|c| !is_antigravity_provider(&c.provider))
        {
            return (SchedulerPickResponse::default(), None);
        }
        if top_candidates.len() < 2 {
            return (SchedulerPickResponse::default(), None);
        }

        let now = Instant::now();
        self.prune_stale(now);

        let seed = self.tie_break_seed;
        let top_count = top_candidates.len();
        let best = top_candidates
            .into_iter()
            .map(|c| (self.score_candidate(c.id.as_str(), cfg, now), c))
            .max_by(|(score_a, a), (score_b, b)| {
                score_a
                    .cmp(score_b)
                    .then_with(|| tie_break_hash(seed, &a.id).cmp(&tie_break_hash(seed, &b.id)))
                    .then_with(|| b.id.cmp(&a.id))
            });

        let Some(((chosen_tier, _), chosen)) = best else {
            return (SchedulerPickResponse::default(), None);
        };

        let mut warning = None;
        if cfg.prefer_isolated_proxy_auths
            && chosen_tier < TIER_UNKNOWN_UNCACHED
            && self
                .last_no_isolated_warn
                .is_none_or(|ts| now.saturating_duration_since(ts) >= NO_ISOLATED_WARN_INTERVAL)
        {
            self.last_no_isolated_warn = Some(now);
            warning = Some(format!(
                "agy-bridge-plugin: 0/{top_count} top-priority antigravity candidates have a dedicated isolated proxy_url; selected {} (tier={chosen_tier})",
                chosen.id
            ));
        }

        self.total_advice_handled = self.total_advice_handled.saturating_add(1);
        let stats = self.auth_stats.entry(chosen.id.clone()).or_default();
        stats.last_bound_at = Some(now);
        stats.touch(now);

        if let Some(selection_id) = extract_selection_id(req) {
            self.record_selection_auth(&selection_id, &chosen.id, now);
        }

        (
            SchedulerPickResponse {
                auth_id: chosen.id.clone(),
                handled: true,
            },
            warning,
        )
    }

    /// Scores a candidate using strict lexical `(isolation_tier, intra_tier_score)`.
    /// Under `prefer_isolated_proxy_auths`, a dedicated isolated proxy credential (tier 3)
    /// NEVER loses to a shared-proxy (tier 1) or missing/invalid-proxy (tier 0) credential,
    /// even when the isolated credential has in-flight load, spread penalty, or a transient 429.
    fn score_candidate(&self, auth_id: &str, cfg: &PluginConfig, now: Instant) -> (u8, i64) {
        let mut score: i64 = 0;

        let (in_flight, recent_failures, secs_since_bind) =
            if let Some(stats) = self.auth_stats.get(auth_id) {
                let failures = stats.recent_failure_count_ro(now);
                let since_bind = stats
                    .last_bound_at
                    .map(|t| now.saturating_duration_since(t).as_secs());
                (stats.in_flight, failures, since_bind)
            } else {
                (0, 0, None)
            };

        // 1. Strongly penalize credentials with recent upstream/proxy errors (401/403/407/429/5xx).
        score = score.saturating_sub((recent_failures as i64).saturating_mul(5_000));

        // 2. Respect soft in-flight concurrency cap per credential.
        if in_flight >= cfg.max_in_flight_per_auth {
            let overflow = (in_flight - cfg.max_in_flight_per_auth) as i64;
            score = score.saturating_sub(4_000_i64.saturating_add(overflow.saturating_mul(1_500)));
        } else {
            score = score.saturating_sub((in_flight as i64).saturating_mul(900));
        }

        // 3. Bounded spread penalty in [-3_000, -2_000] so large `session_spread_window_sec`
        //    values never overpower in-flight overflow (-4_000) or recent error penalties (-5_000).
        if let Some(elapsed) = secs_since_bind {
            if elapsed < cfg.session_spread_window_sec {
                let window = cfg.session_spread_window_sec.max(1);
                let remaining = window.saturating_sub(elapsed);
                let scaled = ((u128::from(remaining) * 1_000) / u128::from(window)) as i64;
                score = score.saturating_sub(2_000_i64.saturating_add(scaled));
            } else {
                // Favor least-recently-bound credentials up to a modest bonus cap.
                score = score.saturating_add((elapsed.min(3_600) as i64) / 6);
            }
        } else {
            // Never bound yet in this process: strong preference to spread load.
            score = score.saturating_add(1_500);
        }

        // 4. Lexical isolation tier + User-Agent hygiene tie-break.
        let tier = if cfg.prefer_isolated_proxy_auths {
            match self.isolation_cache.profiles_by_id.get(auth_id) {
                Some(profile) => {
                    if (!profile.user_agent.is_empty() && profile.user_agent_unique)
                        || (!cfg.require_per_auth_user_agent && profile.user_agent.is_empty())
                    {
                        score = score.saturating_add(500);
                    }
                    if profile.isolation_status == "read_error" {
                        TIER_UNKNOWN_UNCACHED
                    } else if profile.has_proxy && profile.proxy_shared_count == 0 {
                        TIER_ISOLATED_PROXY
                    } else if profile.has_proxy {
                        TIER_SHARED_PROXY
                    } else {
                        TIER_MISSING_OR_INVALID_PROXY
                    }
                }
                None => TIER_UNKNOWN_UNCACHED,
            }
        } else {
            0
        };

        (tier, score)
    }

    fn auth_stats_cap(&self) -> usize {
        MAX_AUTH_STATS
            .max(self.isolation_cache.profiles_by_id.len().saturating_mul(2))
            .max(self.max_seen_candidates.saturating_mul(2))
    }

    fn prune_stale(&mut self, now: Instant) {
        let due_by_time = self
            .last_pruned_at
            .map(|ts| now.saturating_duration_since(ts) >= PRUNE_INTERVAL)
            .unwrap_or(true);
        let watermark = self.prune_watermark.max(PRUNE_SIZE_THRESHOLD);
        let max_len = self
            .active_requests
            .len()
            .max(self.selection_to_auth.len())
            .max(self.pending_outcomes.len());
        let stats_cap = self.auth_stats_cap();
        let stats_watermark = self
            .stats_prune_watermark
            .max(stats_cap.saturating_add(64));
        let due_by_size = max_len >= watermark || self.auth_stats.len() > stats_watermark;
        if !due_by_time && !due_by_size {
            return;
        }
        self.last_pruned_at = Some(now);

        // Decrement `in_flight` for any active request evicted by TTL so credentials never stay starved.
        let mut expired_auths = Vec::new();
        self.active_requests.retain(|_, v| {
            let keep = now.saturating_duration_since(v.started_at) < ACTIVE_REQUEST_TTL;
            if !keep {
                expired_auths.push(v.auth_id.clone());
            }
            keep
        });
        for aid in expired_auths {
            if let Some(stats) = self.auth_stats.get_mut(&aid) {
                stats.in_flight = stats.in_flight.saturating_sub(1);
            }
        }
        if self.active_requests.len() > MAX_ACTIVE_REQUESTS {
            self.evict_oldest_active_requests();
        }

        self.selection_to_auth
            .retain(|_, v| now.saturating_duration_since(v.created_at) < CORRELATION_TTL);
        if self.selection_to_auth.len() > MAX_CORRELATION_ENTRIES {
            self.evict_oldest_selection_mappings();
        }

        self.pending_outcomes.retain(|_, list| {
            list.retain(|v| now.saturating_duration_since(v.created_at) < CORRELATION_TTL);
            !list.is_empty()
        });
        if self.pending_outcomes.len() > MAX_CORRELATION_ENTRIES {
            self.evict_oldest_pending_outcomes();
        }

        if self.auth_stats.len() > stats_cap {
            self.prune_idle_auth_stats(now, stats_cap);
        }

        let after_max = self
            .active_requests
            .len()
            .max(self.selection_to_auth.len())
            .max(self.pending_outcomes.len());
        self.prune_watermark = after_max
            .saturating_add(PRUNE_SIZE_THRESHOLD)
            .min(MAX_ACTIVE_REQUESTS.saturating_add(1));
        self.stats_prune_watermark = self
            .auth_stats
            .len()
            .max(stats_cap)
            .saturating_add(64);
    }

    fn evict_oldest_active_requests(&mut self) {
        let target = MAX_ACTIVE_REQUESTS.saturating_sub(MAX_ACTIVE_REQUESTS / 8);
        let excess = self.active_requests.len().saturating_sub(target);
        if excess == 0 {
            return;
        }
        let mut entries: Vec<(String, Instant)> = self
            .active_requests
            .iter()
            .map(|(k, v)| (k.clone(), v.started_at))
            .collect();
        entries.sort_by_key(|(_, ts)| *ts);
        for (key, _) in entries.into_iter().take(excess) {
            if let Some(removed) = self.active_requests.remove(&key)
                && let Some(stats) = self.auth_stats.get_mut(&removed.auth_id)
            {
                stats.in_flight = stats.in_flight.saturating_sub(1);
            }
        }
    }

    fn evict_oldest_selection_mappings(&mut self) {
        let target = MAX_CORRELATION_ENTRIES.saturating_sub(MAX_CORRELATION_ENTRIES / 8);
        let excess = self.selection_to_auth.len().saturating_sub(target);
        if excess == 0 {
            return;
        }
        let mut entries: Vec<(String, Instant)> = self
            .selection_to_auth
            .iter()
            .map(|(k, v)| (k.clone(), v.created_at))
            .collect();
        entries.sort_by_key(|(_, ts)| *ts);
        for (key, _) in entries.into_iter().take(excess) {
            self.selection_to_auth.remove(&key);
        }
    }

    fn evict_oldest_pending_outcomes(&mut self) {
        let target = MAX_CORRELATION_ENTRIES.saturating_sub(MAX_CORRELATION_ENTRIES / 8);
        let excess = self.pending_outcomes.len().saturating_sub(target);
        if excess == 0 {
            return;
        }
        let mut entries: Vec<(String, Instant)> = self
            .pending_outcomes
            .iter()
            .filter_map(|(k, list)| list.first().map(|v| (k.clone(), v.created_at)))
            .collect();
        entries.sort_by_key(|(_, ts)| *ts);
        for (key, _) in entries.into_iter().take(excess) {
            self.pending_outcomes.remove(&key);
        }
    }

    fn prune_idle_auth_stats(&mut self, now: Instant, cap: usize) {
        let cached_ids = &self.isolation_cache.profiles_by_id;
        self.auth_stats.retain(|id, stats| {
            if stats.in_flight > 0 || cached_ids.contains_key(id) {
                return true;
            }
            if stats.recent_failure_count_ro(now) > 0 {
                return true;
            }
            stats
                .last_activity_at
                .or(stats.last_bound_at)
                .is_some_and(|ts| now.saturating_duration_since(ts) < AUTH_STATS_IDLE_TTL)
        });
        if self.auth_stats.len() <= cap {
            return;
        }
        let excess = self.auth_stats.len().saturating_sub(cap);
        // Protect in-flight, cached, AND recently failed auths from eviction so failure
        // penalties are never erased during cache-empty bursts.
        let mut removable: Vec<(String, Option<Instant>)> = self
            .auth_stats
            .iter()
            .filter(|(id, stats)| {
                stats.in_flight == 0
                    && stats.recent_failure_count_ro(now) == 0
                    && !self.isolation_cache.profiles_by_id.contains_key(*id)
            })
            .map(|(id, stats)| (id.clone(), stats.last_activity_at.or(stats.last_bound_at)))
            .collect();
        removable.sort_by_key(|(_, ts)| *ts);
        for (id, _) in removable.into_iter().take(excess) {
            self.auth_stats.remove(&id);
        }
    }

    #[cfg(test)]
    pub fn expire_active_request_for_test(&mut self, request_id: &str) {
        if let Some(entry) = self.active_requests.get_mut(request_id) {
            entry.started_at = Instant::now()
                .checked_sub(ACTIVE_REQUEST_TTL + Duration::from_secs(5))
                .unwrap_or_else(Instant::now);
        }
        self.last_pruned_at = None;
        self.prune_stale(Instant::now());
    }
}

pub fn build_profile_map(
    profiles: Vec<AuthIsolationProfile>,
) -> HashMap<String, AuthIsolationProfile> {
    let mut map = HashMap::with_capacity(profiles.len());
    for p in profiles {
        map.insert(p.id.clone(), p);
    }
    map
}

pub fn is_antigravity_provider(provider: &str) -> bool {
    provider.trim().eq_ignore_ascii_case("antigravity")
}

pub fn has_multiple_antigravity_candidates(req: &SchedulerPickRequest) -> bool {
    req.candidates.as_ref().is_some_and(|list| {
        list.iter()
            .filter(|c| !c.id.trim().is_empty() && is_antigravity_provider(&c.provider))
            .count()
            >= 2
    })
}

fn parse_binding_outcome_kind(raw: &str) -> Option<BindingOutcomeKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "applied" => Some(BindingOutcomeKind::Applied),
        "superseded" => Some(BindingOutcomeKind::Superseded),
        "unbound" => Some(BindingOutcomeKind::Unbound),
        _ => None,
    }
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

fn extract_selection_id_from_metadata(
    metadata: Option<&serde_json::Map<String, Value>>,
) -> Option<String> {
    let map = metadata?;
    for key in ["selection_id", "session_selection_id"] {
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
    extract_selection_id_from_metadata(req.options.as_ref()?.metadata.as_ref())
}

fn has_valid_file_fingerprint(entry: &HostAuthFileEntry) -> bool {
    !entry.modtime.is_empty() || entry.size > 0
}

/// Fetches credentials from CPA host using an incremental `(auth_index, path, size, modtime)` cache
/// so steady-state refreshes across 500+ accounts make **1 `host.auth.list` + 0 `host.auth.get`**
/// RPCs when files have not changed.
pub fn fetch_live_isolation_profiles_incremental(
    require_per_auth_ua: bool,
    include_non_active: bool,
    meta_cache: &mut HashMap<String, CachedAuthFileMeta>,
) -> Result<Vec<AuthIsolationProfile>, String> {
    let list: HostAuthListResponse = host_call_json(METHOD_HOST_AUTH_LIST, &serde_json::json!({}))?;
    let mut read_errors = 0usize;
    let profiles = build_isolation_profiles_incremental(
        &list.files,
        require_per_auth_ua,
        include_non_active,
        meta_cache,
        |auth_index| {
            host_call_json::<_, HostAuthGetResponse>(
                METHOD_HOST_AUTH_GET,
                &HostAuthGetRequest { auth_index },
            )
            .map(|r| r.json)
        },
        &mut read_errors,
    );
    if read_errors > 0 {
        host_log(
            "warn",
            &format!(
                "agy-bridge-plugin: {read_errors} credential file(s) failed host.auth.get during isolation refresh; retained prior cached metadata where available"
            ),
            None,
            None,
        );
    }
    Ok(profiles)
}

/// Testable core for incremental isolation auditing over `HostAuthFileEntry` slices.
pub fn build_isolation_profiles_incremental<F>(
    entries: &[HostAuthFileEntry],
    require_per_auth_ua: bool,
    include_non_active: bool,
    meta_cache: &mut HashMap<String, CachedAuthFileMeta>,
    mut fetch_json: F,
    read_errors: &mut usize,
) -> Vec<AuthIsolationProfile>
where
    F: FnMut(&str) -> Result<Value, String>,
{
    let live_indices: HashSet<&str> = entries
        .iter()
        .map(|e| e.auth_index.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    meta_cache.retain(|k, _| live_indices.contains(k.as_str()));

    struct RawProfile {
        entry: HostAuthFileEntry,
        proxy_route_key: String,
        proxy_host: String,
        proxy_invalid: bool,
        user_agent: String,
        read_error: bool,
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

        let should_inspect = !entry.auth_index.is_empty()
            && !entry.runtime_only
            && (include_non_active || (!entry.disabled && is_antigravity_provider(&provider)));

        let (proxy_url, user_agent, read_error) = if !should_inspect {
            if let Some(cached) = meta_cache.get(&entry.auth_index) {
                (cached.proxy_url.clone(), cached.user_agent.clone(), false)
            } else {
                (String::new(), String::new(), false)
            }
        } else {
            let cache_hit = has_valid_file_fingerprint(entry)
                && meta_cache.get(&entry.auth_index).is_some_and(|cached| {
                    cached.path == entry.path
                        && cached.size == entry.size
                        && cached.modtime == entry.modtime
                });
            if cache_hit && let Some(cached) = meta_cache.get(&entry.auth_index) {
                (cached.proxy_url.clone(), cached.user_agent.clone(), false)
            } else {
                match fetch_json(&entry.auth_index) {
                    Ok(doc) => {
                        let proxy = doc
                            .get("proxy_url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("")
                            .to_string();
                        let ua = doc
                            .get("user_agent")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("")
                            .to_string();
                        meta_cache.insert(
                            entry.auth_index.clone(),
                            CachedAuthFileMeta {
                                path: entry.path.clone(),
                                size: entry.size,
                                modtime: entry.modtime.clone(),
                                proxy_url: proxy.clone(),
                                user_agent: ua.clone(),
                            },
                        );
                        (proxy, ua, false)
                    }
                    Err(_) => {
                        *read_errors = read_errors.saturating_add(1);
                        if let Some(prev) = meta_cache.get(&entry.auth_index) {
                            // Retain last-known-good metadata on transient disk/RPC error
                            // instead of falsely downgrading an isolated auth to missing_proxy.
                            (prev.proxy_url.clone(), prev.user_agent.clone(), false)
                        } else {
                            (String::new(), String::new(), true)
                        }
                    }
                }
            }
        };

        let proxy_route_key = proxy_route_key(&proxy_url);
        let proxy_host = redact_proxy_host(&proxy_url);
        let proxy_invalid = proxy_host == "<invalid-proxy-url>";

        let owner_key = if !entry.id.is_empty() {
            entry.id.clone()
        } else {
            entry.name.clone()
        };

        if !proxy_route_key.is_empty() && !entry.disabled {
            proxy_owners
                .entry(proxy_route_key.clone())
                .or_default()
                .push(owner_key);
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
            proxy_invalid,
            user_agent,
            read_error,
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
        let (proxy_shared_count, proxy_shared_with) = if has_proxy {
            proxy_owners
                .get(&raw.proxy_route_key)
                .map(|owners| {
                    let count = owners
                        .iter()
                        .filter(|o| o.as_str() != id.as_str())
                        .count();
                    let sample = owners
                        .iter()
                        .filter(|o| o.as_str() != id.as_str())
                        .take(MAX_SHARED_PROXY_PEERS_SHOWN)
                        .cloned()
                        .collect();
                    (count, sample)
                })
                .unwrap_or((0, Vec::new()))
        } else {
            (0, Vec::new())
        };

        let ua_unique = !raw.user_agent.is_empty()
            && ua_counts
                .get(&raw.user_agent.to_ascii_lowercase())
                .copied()
                .unwrap_or(0)
                <= 1;

        let isolation_status = if raw.read_error {
            "read_error".to_string()
        } else if raw.proxy_invalid {
            "invalid_proxy".to_string()
        } else if !has_proxy {
            "missing_proxy".to_string()
        } else if proxy_shared_count > 0 {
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
            proxy_invalid: raw.proxy_invalid,
            proxy_host: raw.proxy_host,
            proxy_shared_count,
            proxy_shared_with,
            user_agent: raw.user_agent,
            user_agent_unique: ua_unique,
            isolation_status,
        });
    }

    profiles
}

pub fn build_isolation_profiles_from_entries<F>(
    entries: &[HostAuthFileEntry],
    require_per_auth_ua: bool,
    mut fetch_json: F,
) -> Result<Vec<AuthIsolationProfile>, String>
where
    F: FnMut(&str) -> Option<Value>,
{
    let mut cache = HashMap::new();
    let mut read_errors = 0usize;
    let profiles = build_isolation_profiles_incremental(
        entries,
        require_per_auth_ua,
        true,
        &mut cache,
        |idx| fetch_json(idx).ok_or_else(|| "missing json".to_string()),
        &mut read_errors,
    );
    Ok(profiles)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode_fixed_point(input: &str) -> Option<String> {
    let mut decoded = input.to_string();
    for _ in 0..16 {
        let next = percent_decode_once(&decoded);
        if next == decoded {
            return Some(decoded);
        }
        decoded = next;
    }
    None
}

fn canonicalize_proxy_host(raw_host: &str) -> Option<String> {
    if raw_host.is_empty() || raw_host.contains('%') || raw_host.contains('@') {
        return None;
    }
    if raw_host.starts_with('[') {
        if !raw_host.ends_with(']') {
            return None;
        }
        let inner = &raw_host[1..raw_host.len() - 1];
        let ipv6 = inner.parse::<Ipv6Addr>().ok()?;
        if let Some(mapped_v4) = ipv6.to_ipv4_mapped() {
            return Some(mapped_v4.to_string());
        }
        return Some(format!("[{ipv6}]"));
    }
    if raw_host.contains(':') {
        return None;
    }

    let trimmed = raw_host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }

    // Reject non-canonical numeric/octal/shorthand IPv4 forms (e.g. `01.2.3.4`, `127.1`)
    // that `url::Url` leaves unnormalized on non-special schemes like `socks5://`.
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let all_numeric = labels
        .iter()
        .all(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if all_numeric {
        if labels.len() != 4 || labels.iter().any(|l| l.len() > 1 && l.starts_with('0')) {
            return None;
        }
        let v4 = trimmed.parse::<Ipv4Addr>().ok()?;
        return Some(v4.to_string());
    }

    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        return Some(v4.to_string());
    }

    Some(trimmed.to_ascii_lowercase())
}

fn parse_strict_proxy_url(raw: &str) -> Option<(Url, String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('\\')
        || trimmed.contains('#')
        || trimmed.contains('?')
    {
        return None;
    }
    let has_exact_scheme_prefix = ["http://", "https://", "socks5://", "socks5h://"]
        .iter()
        .any(|prefix| {
            trimmed
                .get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
                && !trimmed.as_bytes().get(prefix.len()).is_some_and(|&b| b == b'/')
        });
    if !has_exact_scheme_prefix {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let raw_host = parsed.host_str()?;
    let canonical_host = canonicalize_proxy_host(raw_host)?;

    if parsed.fragment().is_some() || parsed.query().is_some() {
        return None;
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return None;
    }

    // Reject port 0 everywhere, and require an explicit port on socks5/socks5h because
    // Go `proxy.SOCKS5` fails to dial portless addresses and CPA fails open to host IP.
    if parsed.port() == Some(0) {
        return None;
    }
    let scheme = parsed.scheme();
    let effective_port = if scheme.eq_ignore_ascii_case("socks5")
        || scheme.eq_ignore_ascii_case("socks5h")
    {
        parsed.port()?
    } else {
        parsed.port_or_known_default()?
    };

    // Ensure username is decodable to a fixed point (rejects deeply nested percent obfuscation).
    let _ = percent_decode_fixed_point(parsed.username().trim())?;

    Some((parsed, canonical_host, effective_port))
}

pub fn is_valid_proxy_setting(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return true;
    }
    parse_strict_proxy_url(trimmed).is_some()
}

fn extract_clean_username(parsed: &Url, split_colon_without_password: bool) -> String {
    let raw_user = parsed.username().trim();
    if raw_user.is_empty() {
        return String::new();
    }
    let Some(decoded) = percent_decode_fixed_point(raw_user) else {
        return String::new();
    };
    if split_colon_without_password && parsed.password().is_none() {
        decoded
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    } else {
        decoded.trim().to_string()
    }
}

/// Computes a canonical proxy egress route key (`scheme://[username@]host:port`)
/// with passwords stripped so multi-exit SOCKS5/HTTP gateways that route by username
/// (e.g. sticky residential proxies or multi-WARP routers) are recognized as distinct routes.
/// Unifies `socks5://` and `socks5h://`, explicit/default ports, trailing DNS dots,
/// IPv6-mapped IPv4 addresses, and ASCII case.
pub fn proxy_route_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return String::new();
    }
    let Some((parsed, canonical_host, effective_port)) = parse_strict_proxy_url(trimmed) else {
        return String::new();
    };
    let scheme = match parsed.scheme().to_ascii_lowercase().as_str() {
        "socks5h" => "socks5".to_string(),
        other => other.to_string(),
    };
    let username = extract_clean_username(&parsed, true).to_ascii_lowercase();
    if !username.is_empty() {
        format!("{scheme}://{username}@{canonical_host}:{effective_port}")
    } else {
        format!("{scheme}://{canonical_host}:{effective_port}")
    }
}

/// Formats a display-safe proxy identifier (`scheme://[masked-user@]host:port`) with passwords
/// always stripped, all usernames unconditionally masked (preventing short token-as-username leaks),
/// and malformed/unroutable URLs replaced by `<invalid-proxy-url>`.
pub fn redact_proxy_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return String::new();
    }
    let Some((parsed, canonical_host, effective_port)) = parse_strict_proxy_url(trimmed) else {
        return "<invalid-proxy-url>".to_string();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    let username = extract_clean_username(&parsed, true);
    if !username.is_empty() {
        let safe_user = mask_proxy_username(&username);
        return format!("{scheme}://{safe_user}@{canonical_host}:{effective_port}");
    }
    format!("{scheme}://{canonical_host}:{effective_port}")
}

fn mask_proxy_username(username: &str) -> String {
    let chars: Vec<char> = username.chars().collect();
    if chars.len() <= 4 {
        return "***".to_string();
    }
    let prefix: String = chars[..2].iter().collect();
    format!("{prefix}***")
}
