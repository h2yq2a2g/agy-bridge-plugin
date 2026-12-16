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
const CORRELATION_TTL: Duration = Duration::from_secs(5 * 60);
const ISOLATION_CACHE_TTL: Duration = Duration::from_secs(30);
const ISOLATION_ERROR_BACKOFF: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);
const PRUNE_SIZE_THRESHOLD: usize = 256;
const MAX_ACTIVE_REQUESTS: usize = 4_096;
const MAX_CORRELATION_ENTRIES: usize = 2_048;
const MAX_RECENT_FAILURES: usize = 64;
const MAX_AUTH_STATS: usize = 256;
const AUTH_STATS_IDLE_TTL: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone)]
struct ActiveRequest {
    auth_id: Option<String>,
    is_agy_bridge: bool,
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

    pub fn recent_failure_count_ro(&self, now: Instant) -> usize {
        self.recent_failures
            .iter()
            .filter(|&&ts| now.saturating_duration_since(ts) <= FAILURE_WINDOW)
            .count()
    }

    fn push_failure(&mut self, now: Instant) {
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
    pub proxy_host: String,
    pub proxy_shared_with: Vec<String>,
    pub user_agent: String,
    pub user_agent_unique: bool,
    pub isolation_status: String,
}

#[derive(Debug, Default)]
struct IsolationCache {
    generation: u64,
    refreshed_at: Option<Instant>,
    last_failed_at: Option<Instant>,
    profiles_by_id: HashMap<String, AuthIsolationProfile>,
}

#[derive(Debug, Default)]
pub struct AdvisorState {
    active_requests: HashMap<String, ActiveRequest>,
    selection_to_auth: HashMap<String, SelectionAuthMapping>,
    pending_outcomes: HashMap<String, Vec<PendingOutcome>>,
    pub auth_stats: HashMap<String, AuthRuntimeStats>,
    isolation_cache: IsolationCache,
    last_pruned_at: Option<Instant>,
    prune_watermark: usize,
    pub total_advice_calls: u64,
    pub total_advice_handled: u64,
    pub total_outcomes_applied: u64,
    pub total_outcomes_superseded: u64,
    pub total_outcomes_unbound: u64,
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
        self.total_advice_calls = 0;
        self.total_advice_handled = 0;
        self.total_outcomes_applied = 0;
        self.total_outcomes_superseded = 0;
        self.total_outcomes_unbound = 0;
    }

    pub fn record_request_before(&mut self, req: &RequestInterceptRequest) {
        let now = Instant::now();
        self.prune_stale(now);
        if req.request_id.is_empty() {
            return;
        }
        let is_bridge = is_agy_bridge_request(req.headers.as_ref());
        self.active_requests
            .entry(req.request_id.clone())
            .and_modify(|existing| {
                // Preserve existing `auth_id` and sticky `is_agy_bridge` flag across retries.
                existing.is_agy_bridge |= is_bridge;
                existing.started_at = now;
            })
            .or_insert(ActiveRequest {
                auth_id: None,
                is_agy_bridge: is_bridge,
                started_at: now,
            });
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

        let is_bridge = is_agy_bridge_request(req.headers.as_ref());
        let entry = self
            .active_requests
            .entry(req.request_id.clone())
            .or_insert(ActiveRequest {
                auth_id: None,
                is_agy_bridge: is_bridge,
                started_at: now,
            });
        entry.is_agy_bridge |= is_bridge;
        if entry.auth_id.as_deref() == Some(auth_id.as_str()) {
            return;
        }
        if let Some(prev_auth) = entry.auth_id.take()
            && let Some(prev_stats) = self.auth_stats.get_mut(&prev_auth)
        {
            prev_stats.in_flight = prev_stats.in_flight.saturating_sub(1);
        }
        entry.auth_id = Some(auth_id.clone());

        let stats = self.auth_stats.entry(auth_id).or_default();
        stats.in_flight = stats.in_flight.saturating_add(1);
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
                .and_then(|r| r.auth_id)
        } else {
            None
        };

        if let Some(auth_id) = tracked_auth
            && let Some(stats) = self.auth_stats.get_mut(&auth_id)
        {
            stats.in_flight = stats.in_flight.saturating_sub(1);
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
        if record.failed {
            stats.failed_requests = stats.failed_requests.saturating_add(1);
            let status = record.failure.as_ref().map(|f| f.status_code).unwrap_or(0);
            if status == 0 || matches!(status, 403 | 429 | 500..=599) {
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

        if let Some(auth_id) = self
            .selection_to_auth
            .get(sel_id)
            .map(|mapping| mapping.auth_id.clone())
        {
            self.apply_outcome_to_auth(&auth_id, kind, now);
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
        if let Some(pending) = self.pending_outcomes.remove(sel) {
            for item in pending {
                self.apply_outcome_to_auth(aid, item.kind, item.created_at);
            }
        }
    }

    fn apply_outcome_to_auth(&mut self, auth_id: &str, kind: BindingOutcomeKind, at: Instant) {
        let stats = self.auth_stats.entry(auth_id.to_string()).or_default();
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

    pub fn store_isolation_profiles(&mut self, profiles: Vec<AuthIsolationProfile>) {
        self.isolation_cache.profiles_by_id.clear();
        for p in profiles {
            self.isolation_cache
                .profiles_by_id
                .insert(p.id.clone(), p);
        }
        self.isolation_cache.refreshed_at = Some(Instant::now());
        self.isolation_cache.last_failed_at = None;
    }

    pub fn store_isolation_profiles_if_gen(
        &mut self,
        profiles: Vec<AuthIsolationProfile>,
        expected_gen: u64,
    ) -> bool {
        if self.isolation_cache.generation != expected_gen {
            return false;
        }
        self.store_isolation_profiles(profiles);
        true
    }

    pub fn record_isolation_refresh_failure(&mut self, expected_gen: u64) {
        if self.isolation_cache.generation == expected_gen {
            self.isolation_cache.last_failed_at = Some(Instant::now());
        }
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

        let non_empty: Vec<&SchedulerAuthCandidate> = candidates
            .iter()
            .filter(|c| !c.id.trim().is_empty())
            .collect();
        if non_empty.len() < 2 {
            return SchedulerPickResponse::default();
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
            return SchedulerPickResponse::default();
        }
        if top_candidates.len() < 2 {
            return SchedulerPickResponse::default();
        }

        let now = Instant::now();
        self.prune_stale(now);

        let best = top_candidates
            .into_iter()
            .map(|c| (self.score_candidate(c.id.as_str(), cfg, now), c))
            .max_by(|(score_a, a), (score_b, b)| {
                score_a
                    .cmp(score_b)
                    .then_with(|| b.id.cmp(&a.id)) // deterministic tie-break
            })
            .map(|(_, c)| c);

        let Some(chosen) = best else {
            return SchedulerPickResponse::default();
        };

        self.total_advice_handled = self.total_advice_handled.saturating_add(1);
        let stats = self.auth_stats.entry(chosen.id.clone()).or_default();
        stats.last_bound_at = Some(now);

        if let Some(selection_id) = extract_selection_id(req) {
            self.record_selection_auth(&selection_id, &chosen.id, now);
        }

        SchedulerPickResponse {
            auth_id: chosen.id.clone(),
            handled: true,
        }
    }

    fn score_candidate(&self, auth_id: &str, cfg: &PluginConfig, now: Instant) -> i64 {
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

        // 1. Strongly penalize credentials with recent upstream errors (429 / 403 / 5xx).
        score = score.saturating_sub((recent_failures as i64).saturating_mul(5_000));

        // 2. Respect soft in-flight concurrency cap per credential.
        if in_flight >= cfg.max_in_flight_per_auth {
            let overflow = (in_flight - cfg.max_in_flight_per_auth) as i64;
            score = score.saturating_sub(4_000_i64.saturating_add(overflow.saturating_mul(1_500)));
        } else {
            score = score.saturating_sub((in_flight as i64).saturating_mul(900));
        }

        // 3. Spread newly created sessions across distinct auths inside the spread window.
        if let Some(elapsed) = secs_since_bind {
            if elapsed < cfg.session_spread_window_sec {
                let remaining = (cfg.session_spread_window_sec - elapsed).min(86_400) as i64;
                score = score.saturating_sub(2_000_i64.saturating_add(remaining.saturating_mul(10)));
            } else {
                // Favor least-recently-bound credentials up to a modest bonus cap.
                score = score.saturating_add((elapsed.min(3_600) as i64) / 6);
            }
        } else {
            // Never bound yet in this process: strong preference to spread load.
            score = score.saturating_add(1_500);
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

    fn auth_stats_cap(&self) -> usize {
        MAX_AUTH_STATS.max(self.isolation_cache.profiles_by_id.len().saturating_mul(2))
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
        let due_by_size = max_len >= watermark || self.auth_stats.len() > stats_cap.saturating_add(64);
        if !due_by_time && !due_by_size {
            return;
        }
        self.last_pruned_at = Some(now);

        // Decrement `in_flight` for any active request evicted by TTL so credentials never stay starved.
        let mut expired_auths = Vec::new();
        self.active_requests.retain(|_, v| {
            let keep = now.saturating_duration_since(v.started_at) < ACTIVE_REQUEST_TTL;
            if !keep && let Some(aid) = &v.auth_id {
                expired_auths.push(aid.clone());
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
                && let Some(aid) = removed.auth_id
                && let Some(stats) = self.auth_stats.get_mut(&aid)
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
                .last_bound_at
                .is_some_and(|ts| now.saturating_duration_since(ts) < AUTH_STATS_IDLE_TTL)
        });
        if self.auth_stats.len() <= cap {
            return;
        }
        let excess = self.auth_stats.len().saturating_sub(cap);
        let mut removable: Vec<(String, Option<Instant>)> = self
            .auth_stats
            .iter()
            .filter(|(id, stats)| stats.in_flight == 0 && !self.isolation_cache.profiles_by_id.contains_key(*id))
            .map(|(id, stats)| (id.clone(), stats.last_bound_at))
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

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_str(input: &str) -> String {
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

fn parse_strict_proxy_url(raw: &str) -> Option<Url> {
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
    let host = parsed.host_str()?;
    // Reject opaque/malformed hosts carrying embedded credentials or percent-escapes (e.g. socks5 opaque host).
    if host.is_empty() || host.contains('%') || host.contains('@') {
        return None;
    }
    if !host.starts_with('[') && host.contains(':') {
        return None;
    }
    if parsed.fragment().is_some() || parsed.query().is_some() {
        return None;
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return None;
    }
    Some(parsed)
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

fn extract_clean_username(parsed: &Url) -> String {
    let raw_user = parsed.username().trim();
    if raw_user.is_empty() {
        return String::new();
    }
    // Iteratively percent-decode (up to 3 passes) so double-encoded `%253A` cannot smuggle passwords.
    let mut decoded = raw_user.to_string();
    for _ in 0..3 {
        let next = percent_decode_str(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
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
    let Some(parsed) = parse_strict_proxy_url(trimmed) else {
        return String::new();
    };
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host_lower = host.to_ascii_lowercase();
    let host_port = match parsed.port() {
        Some(port) => format!("{host_lower}:{port}"),
        None => host_lower,
    };
    let username = extract_clean_username(&parsed);
    if !username.is_empty() {
        format!("{scheme}://{username}@{host_port}")
    } else {
        format!("{scheme}://{host_port}")
    }
}

/// Formats a display-safe proxy identifier (`scheme://[user@]host[:port]`) with passwords
/// always redacted, malformed/suspicious URLs replaced by `<invalid-proxy-url>`, and
/// long token-like usernames (>12 chars) masked to prefix-only (`abc***`).
pub fn redact_proxy_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return String::new();
    }
    let Some(parsed) = parse_strict_proxy_url(trimmed) else {
        return "<invalid-proxy-url>".to_string();
    };
    let Some(host) = parsed.host_str() else {
        return "<invalid-proxy-url>".to_string();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host_port = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let username = extract_clean_username(&parsed);
    if !username.is_empty() {
        let safe_user = mask_proxy_username(&username);
        if !safe_user.is_empty() {
            return format!("{scheme}://{safe_user}@{host_port}");
        }
    }
    format!("{scheme}://{host_port}")
}

fn mask_proxy_username(username: &str) -> String {
    let chars: Vec<char> = username.chars().collect();
    if chars.len() <= 12 {
        return username.to_string();
    }
    let prefix: String = chars[..3].iter().collect();
    format!("{prefix}***")
}
