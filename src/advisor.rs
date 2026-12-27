//! Multi-auth proxy isolation tracking, fail-closed outbound guard, and CPA Schema v14/v15
//! `SessionBindingAdvisor` + `SessionBindingOutcomeObserver`.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;
use url::Url;

use crate::abi::{
    HeaderMap, HostAuthFileEntry, HostAuthGetRequest, HostAuthGetResponse, HostAuthListResponse,
    METHOD_HOST_AUTH_GET, METHOD_HOST_AUTH_LIST, RequestCompletion, RequestInterceptRequest,
    RequestInterceptResponse, SchedulerAuthCandidate, SchedulerPickRequest, SchedulerPickResponse,
    SessionBindingOutcomeEvent, UsageRecord, header_first, host_call_json, host_log,
};
use crate::config::PluginConfig;
use crate::quota::{
    CdsSeedEntry, CdsSeedReport, MAX_QUOTA_TOMBSTONES, PersistedQuotaRecord,
    PersistedQuotaTombstone, QuotaStatePayload, antigravity_quota_bucket, parse_quota_exhaustion,
    parse_rfc3339_system_time, tombstone_is_fresh,
};

const ACTIVE_REQUEST_TTL: Duration = Duration::from_secs(30 * 60);
const FAILURE_WINDOW: Duration = Duration::from_secs(10 * 60);
const CORRELATION_TTL: Duration = Duration::from_secs(5 * 60);
const DEFAULT_STICKY_SESSION_TTL: Duration = Duration::from_secs(5_400);
const ISOLATION_CACHE_TTL: Duration = Duration::from_secs(180);
const ISOLATION_ERROR_BACKOFF: Duration = Duration::from_secs(15);
const UNKNOWN_AUTH_NEGATIVE_TTL: Duration = Duration::from_secs(30);
const MAX_UNKNOWN_AUTH_CACHE: usize = 512;
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);
const PRUNE_SIZE_THRESHOLD: usize = 256;
const MAX_ACTIVE_REQUESTS: usize = 16_384;
const MAX_CORRELATION_ENTRIES: usize = 16_384;
const MAX_STICKY_SESSIONS: usize = 16_384;
const MAX_SESSION_ID_BYTES: usize = 512;
const MAX_RECENT_FAILURES: usize = 64;
const MAX_AUTH_STATS: usize = 2_048;
const AUTH_STATS_IDLE_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_QUOTA_COOLDOWN_BUCKETS_PER_AUTH: usize = 32;
const MAX_SHARED_PROXY_PEERS_SHOWN: usize = 8;
const WARN_RATE_LIMIT: Duration = Duration::from_secs(60);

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

#[derive(Debug, Clone)]
struct StickyProviderBinding {
    provider: String,
    auth_id: String,
    last_used_at: Instant,
    failover_hops: usize,
}

#[derive(Debug, Clone)]
struct StickySessionEntry {
    bindings: Vec<StickyProviderBinding>,
    last_used_at: Instant,
}

#[derive(Debug, Clone)]
struct QuotaBucketEntry {
    reset_at: Instant,
    reset_wall: SystemTime,
    recorded_at: Instant,
    recorded_wall: SystemTime,
}

#[derive(Debug, Clone)]
pub struct PendingQuotaPersistSnapshot {
    pub path: PathBuf,
    pub path_gen: u64,
    pub seq: u64,
    pub payload: QuotaStatePayload,
}

#[derive(Debug)]
pub struct QuotaBucketSnapshot {
    pub active_exhausted_entries: usize,
    pub active_exhausted_auths: usize,
    pub recorded: u64,
    pub avoided: u64,
    pub cleared: u64,
    pub cds_seeded: u64,
    pub cds_files_scanned: usize,
    pub cds_dirs: Vec<String>,
    pub cds_last_error: Option<String>,
    pub state_persist_enabled: bool,
    pub state_path: Option<String>,
    pub state_loaded: u64,
    pub state_saves: u64,
    pub state_last_error: Option<String>,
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

#[derive(Debug, Clone)]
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
    pub has_legacy_user_agent: bool,
    pub isolation_status: String,
}

#[derive(Debug, Clone)]
pub struct CachedAuthFileMeta {
    pub path: String,
    pub size: i64,
    pub modtime: String,
    pub proxy_url: String,
    pub has_legacy_user_agent: bool,
}

#[derive(Debug, Default)]
struct IsolationCache {
    generation: u64,
    refreshed_at: Option<Instant>,
    last_failed_at: Option<Instant>,
    unknown_auth_checked_at: HashMap<String, Instant>,
    unknown_auth_overflow_at: Option<Instant>,
    profiles_by_id: HashMap<String, AuthIsolationProfile>,
}

impl IsolationCache {
    fn has_attempted_load(&self) -> bool {
        self.refreshed_at.is_some() || self.last_failed_at.is_some()
    }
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

fn evict_oldest_entries<V>(
    map: &mut HashMap<String, V>,
    max_entries: usize,
    timestamp: impl Fn(&V) -> Option<Instant>,
    mut on_evict: impl FnMut(&V),
) {
    let target = max_entries.saturating_sub(max_entries / 8);
    let excess = map.len().saturating_sub(target);
    if excess == 0 {
        return;
    }
    let mut entries: Vec<(String, Option<Instant>)> = map
        .iter()
        .map(|(k, v)| (k.clone(), timestamp(v)))
        .collect();
    entries.sort_by_key(|(_, ts)| *ts);
    for (key, _) in entries.into_iter().take(excess) {
        if let Some(removed) = map.remove(&key) {
            on_evict(&removed);
        }
    }
}

#[derive(Debug)]
pub struct AdvisorState {
    active_requests: HashMap<String, ActiveRequest>,
    selection_to_auth: HashMap<String, SelectionAuthMapping>,
    pending_outcomes: HashMap<String, Vec<PendingOutcome>>,
    observe_binding_outcomes: bool,
    sticky_sessions: HashMap<String, StickySessionEntry>,
    sticky_req_session: HashMap<String, (String, String, Instant)>,
    sticky_ttl: Duration,
    last_management_refresh_at: Option<Instant>,
    quota_cooldowns: HashMap<String, HashMap<String, QuotaBucketEntry>>,
    quota_tombstones: HashMap<(String, String), SystemTime>,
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
    pub total_sticky_bindings_created: u64,
    pub total_sticky_hits: u64,
    pub total_sticky_failovers: u64,
    pub total_sticky_failover_rejects: u64,
    pub total_quota_bucket_recorded: u64,
    pub total_quota_bucket_avoided: u64,
    pub total_quota_bucket_cleared: u64,
    pub total_quota_cds_seeded: u64,
    pub last_cds_files_scanned: usize,
    pub last_cds_dirs: Vec<String>,
    pub last_cds_error: Option<String>,
    cds_seed_generation: u64,
    cds_seed_done: bool,
    cds_seed_in_flight: bool,
    cds_seed_last_failed_at: Option<Instant>,
    quota_state_path: Option<PathBuf>,
    quota_state_path_gen: u64,
    quota_state_dirty: bool,
    quota_state_seq: u64,
    quota_state_loaded_path: Option<PathBuf>,
    quota_state_load_blocked_write: bool,
    quota_state_last_save_failed_at: Option<Instant>,
    quota_state_last_warn_at: Option<Instant>,
    pub total_quota_state_loaded: u64,
    pub total_quota_state_saves: u64,
    pub last_quota_state_error: Option<String>,
}

impl Default for AdvisorState {
    fn default() -> Self {
        Self {
            active_requests: HashMap::new(),
            selection_to_auth: HashMap::new(),
            pending_outcomes: HashMap::new(),
            observe_binding_outcomes: true,
            sticky_sessions: HashMap::new(),
            sticky_req_session: HashMap::new(),
            sticky_ttl: DEFAULT_STICKY_SESSION_TTL,
            last_management_refresh_at: None,
            quota_cooldowns: HashMap::new(),
            quota_tombstones: HashMap::new(),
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
            total_sticky_bindings_created: 0,
            total_sticky_hits: 0,
            total_sticky_failovers: 0,
            total_sticky_failover_rejects: 0,
            total_quota_bucket_recorded: 0,
            total_quota_bucket_avoided: 0,
            total_quota_bucket_cleared: 0,
            total_quota_cds_seeded: 0,
            last_cds_files_scanned: 0,
            last_cds_dirs: Vec::new(),
            last_cds_error: None,
            cds_seed_generation: 0,
            cds_seed_done: false,
            cds_seed_in_flight: false,
            cds_seed_last_failed_at: None,
            quota_state_path: None,
            quota_state_path_gen: 0,
            quota_state_dirty: false,
            quota_state_seq: 0,
            quota_state_loaded_path: None,
            quota_state_load_blocked_write: false,
            quota_state_last_save_failed_at: None,
            quota_state_last_warn_at: None,
            total_quota_state_loaded: 0,
            total_quota_state_saves: 0,
            last_quota_state_error: None,
        }
    }
}

impl AdvisorState {
    pub fn reset(&mut self) {
        let next_gen = self.isolation_cache.generation.wrapping_add(1);
        let next_quota_path_gen = self.quota_state_path_gen.wrapping_add(1);
        *self = Self::default();
        self.isolation_cache.generation = next_gen;
        self.quota_state_path_gen = next_quota_path_gen;
    }

    pub fn sync_sticky_config(&mut self, cfg: &PluginConfig) {
        self.sticky_ttl = Duration::from_secs(cfg.sticky_session_ttl_sec.max(60));
        self.observe_binding_outcomes = !cfg.sticky_session_scheduler;
        if cfg.sticky_session_scheduler {
            self.selection_to_auth.clear();
            self.pending_outcomes.clear();
        } else {
            self.sticky_sessions.clear();
            self.sticky_req_session.clear();
        }
    }

    pub(crate) fn try_claim_management_refresh(
        &mut self,
        now: Instant,
        cooldown: Duration,
    ) -> bool {
        if self
            .last_management_refresh_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < cooldown)
        {
            return false;
        }
        self.last_management_refresh_at = Some(now);
        true
    }

    pub fn sync_quota_config(&mut self, cfg: &PluginConfig) {
        if !cfg.share_quota_bucket_cooldown {
            self.quota_cooldowns.clear();
            self.quota_tombstones.clear();
            self.quota_state_path = None;
            self.quota_state_path_gen = self.quota_state_path_gen.wrapping_add(1);
            self.quota_state_dirty = false;
            self.quota_state_loaded_path = None;
            self.quota_state_load_blocked_write = false;
            self.quota_state_last_save_failed_at = None;
            self.quota_state_last_warn_at = None;
            self.last_quota_state_error = None;
            self.cds_seed_generation = self.cds_seed_generation.wrapping_add(1);
            self.cds_seed_done = false;
            self.cds_seed_in_flight = false;
            self.cds_seed_last_failed_at = None;
            self.last_cds_files_scanned = 0;
            self.last_cds_dirs.clear();
            self.last_cds_error = None;
            return;
        }
        if !cfg.seed_quota_from_cds {
            self.cds_seed_generation = self.cds_seed_generation.wrapping_add(1);
            self.cds_seed_done = false;
            self.cds_seed_in_flight = false;
            self.cds_seed_last_failed_at = None;
            self.last_cds_error = None;
        }
    }

    /// Configures the plugin-owned quota state file path. Returns `(path_gen, target_path)` when
    /// the caller should read and merge the file outside the advisor lock.
    pub fn configure_quota_state_path(
        &mut self,
        cfg: &PluginConfig,
        next_path: Option<PathBuf>,
        force_reload_if_blocked: bool,
    ) -> Option<(u64, PathBuf)> {
        if !cfg.share_quota_bucket_cooldown {
            if self.quota_state_path.is_some() {
                self.quota_state_path = None;
                self.quota_state_path_gen = self.quota_state_path_gen.wrapping_add(1);
                self.quota_state_dirty = false;
                self.quota_state_loaded_path = None;
                self.quota_state_load_blocked_write = false;
                self.quota_state_last_save_failed_at = None;
                self.quota_state_last_warn_at = None;
            }
            return None;
        }
        if self.quota_state_path != next_path {
            self.quota_state_path = next_path.clone();
            self.quota_state_path_gen = self.quota_state_path_gen.wrapping_add(1);
            self.quota_state_dirty = false;
            self.quota_state_seq = 0;
            self.quota_state_loaded_path = None;
            // Fail closed: block disk writes until initial load succeeds (or reports NotFound).
            self.quota_state_load_blocked_write = next_path.is_some();
            self.quota_state_last_save_failed_at = None;
            self.quota_state_last_warn_at = None;
            self.last_quota_state_error = None;
        }
        let target = next_path?;
        if self.quota_state_loaded_path.as_ref() == Some(&target) {
            if force_reload_if_blocked && self.quota_state_load_blocked_write {
                self.quota_state_loaded_path = None;
                self.quota_state_path_gen = self.quota_state_path_gen.wrapping_add(1);
                return Some((self.quota_state_path_gen, target));
            }
            return None;
        }
        if force_reload_if_blocked && self.quota_state_load_blocked_write {
            self.quota_state_path_gen = self.quota_state_path_gen.wrapping_add(1);
        }
        Some((self.quota_state_path_gen, target))
    }

    /// Applies a loaded plugin-owned quota state file (merging tombstones and active cooldowns).
    /// Returns `(should_persist, should_log_warn)`.
    pub fn apply_quota_state_load(
        &mut self,
        expected_gen: u64,
        loaded_path: PathBuf,
        result: Result<Option<QuotaStatePayload>, String>,
        now: Instant,
        now_wall: SystemTime,
    ) -> (bool, bool) {
        if self.quota_state_path_gen != expected_gen {
            return (false, false);
        }
        let had_live_before = self.has_live_quota_entries(now);
        let had_tombstones_before = !self.quota_tombstones.is_empty();
        match result {
            Ok(None) => {
                self.quota_state_loaded_path = Some(loaded_path);
                self.quota_state_load_blocked_write = false;
                self.quota_state_last_save_failed_at = None;
                self.last_quota_state_error = None;
                if had_live_before || had_tombstones_before {
                    self.quota_state_dirty = true;
                    return (true, false);
                }
                (false, false)
            }
            Ok(Some(payload)) => {
                self.quota_state_loaded_path = Some(loaded_path);
                self.quota_state_load_blocked_write = false;
                self.quota_state_last_save_failed_at = None;
                self.last_quota_state_error = None;
                let file_entries: HashMap<(String, String), (SystemTime, SystemTime)> = payload
                    .entries
                    .iter()
                    .map(|e| ((e.auth_id.clone(), e.bucket.clone()), (e.reset_wall, e.recorded_wall)))
                    .collect();
                let file_tombstones: HashMap<(String, String), SystemTime> = payload
                    .tombstones
                    .iter()
                    .map(|t| ((t.auth_id.clone(), t.bucket.clone()), t.cleared_wall))
                    .collect();
                // Merge tombstones without per-item eviction overhead, then trim once at the end.
                for t in payload.tombstones {
                    let key = (t.auth_id, t.bucket);
                    let replace = self
                        .quota_tombstones
                        .get(&key)
                        .is_none_or(|&prev| t.cleared_wall > prev);
                    if replace {
                        self.quota_tombstones.insert(key, t.cleared_wall);
                    }
                }
                self.trim_quota_tombstones(now_wall);
                // Purge any already-in-RAM entry (e.g. from earlier `.cds` scan) superseded by a tombstone.
                let tombstones = &self.quota_tombstones;
                self.quota_cooldowns.retain(|auth_id, buckets| {
                    buckets.retain(|bucket, entry| {
                        entry.reset_at > now
                            && tombstones
                                .get(&(auth_id.clone(), bucket.clone()))
                                .is_none_or(|&cleared| entry.recorded_wall > cleared)
                    });
                    !buckets.is_empty()
                });
                for e in payload.entries {
                    let Ok(remaining) = e.reset_wall.duration_since(now_wall) else {
                        continue;
                    };
                    let Some(reset_at) = now.checked_add(remaining) else {
                        continue;
                    };
                    if self.record_quota_bucket_cooldown_internal(
                        &e.auth_id,
                        e.bucket,
                        reset_at,
                        e.reset_wall,
                        now,
                        e.recorded_wall,
                        true,
                        false,
                    ) {
                        self.total_quota_state_loaded =
                            self.total_quota_state_loaded.saturating_add(1);
                    }
                }
                let ram_has_newer_entry = had_live_before
                    && self.quota_cooldowns.iter().any(|(auth_id, buckets)| {
                        buckets.iter().any(|(bucket, entry)| {
                            entry.reset_at > now
                                && file_entries
                                    .get(&(auth_id.clone(), bucket.clone()))
                                    .is_none_or(|&(file_reset, file_rec)| {
                                        entry.reset_wall > file_reset
                                            || entry.recorded_wall > file_rec
                                    })
                        })
                    });
                let ram_has_newer_tombstone = had_tombstones_before
                    && self.quota_tombstones.iter().any(|(key, &cleared)| {
                        tombstone_is_fresh(cleared, now_wall)
                            && file_tombstones
                                .get(key)
                                .is_none_or(|&file_cleared| cleared > file_cleared)
                    });
                if ram_has_newer_entry || ram_has_newer_tombstone {
                    self.quota_state_dirty = true;
                    return (true, false);
                }
                (false, false)
            }
            Err(err) => {
                // Keep in-memory entries working and never silently overwrite an unreadable or
                // corrupt state file; surface `state_last_error` until fixed/removed and reloaded.
                self.quota_state_load_blocked_write = true;
                self.last_quota_state_error = Some(err);
                let should_warn = self.quota_state_last_warn_at.is_none_or(|ts| {
                    now.saturating_duration_since(ts) >= WARN_RATE_LIMIT
                });
                if should_warn {
                    self.quota_state_last_warn_at = Some(now);
                }
                (false, should_warn)
            }
        }
    }

    pub fn take_quota_persist_snapshot(
        &mut self,
        now: Instant,
        now_wall: SystemTime,
        bypass_backoff: bool,
    ) -> Option<PendingQuotaPersistSnapshot> {
        let path = self.quota_state_path.clone()?;
        if self.quota_state_load_blocked_write
            || self.quota_state_loaded_path.as_ref() != Some(&path)
            || !self.quota_state_dirty
        {
            return None;
        }
        if !bypass_backoff
            && self
                .quota_state_last_save_failed_at
                .is_some_and(|ts| now.saturating_duration_since(ts) < ISOLATION_ERROR_BACKOFF)
        {
            return None;
        }
        self.quota_state_dirty = false;
        self.quota_state_seq = self.quota_state_seq.wrapping_add(1);
        let seq = self.quota_state_seq;

        let mut entries = Vec::new();
        for (auth_id, buckets) in &self.quota_cooldowns {
            for (bucket, entry) in buckets {
                if entry.reset_at <= now || entry.reset_wall <= now_wall {
                    continue;
                }
                entries.push(PersistedQuotaRecord {
                    auth_id: auth_id.clone(),
                    bucket: bucket.clone(),
                    reset_wall: entry.reset_wall,
                    recorded_wall: entry.recorded_wall,
                });
            }
        }
        let tombstones: Vec<PersistedQuotaTombstone> = self
            .quota_tombstones
            .iter()
            .filter(|(_, cleared)| tombstone_is_fresh(**cleared, now_wall))
            .map(|((auth_id, bucket), &cleared_wall)| PersistedQuotaTombstone {
                auth_id: auth_id.clone(),
                bucket: bucket.clone(),
                cleared_wall: cleared_wall.min(now_wall),
            })
            .collect();

        Some(PendingQuotaPersistSnapshot {
            path,
            path_gen: self.quota_state_path_gen,
            seq,
            payload: QuotaStatePayload {
                entries,
                tombstones,
            },
        })
    }

    /// Completes a save attempt. Returns `true` when the caller should emit a rate-limited warn log.
    pub fn finish_quota_persist(
        &mut self,
        path_gen: u64,
        seq: u64,
        now: Instant,
        result: Result<(), String>,
    ) -> bool {
        if self.quota_state_path_gen != path_gen {
            return false;
        }
        match result {
            Ok(()) => {
                self.quota_state_last_save_failed_at = None;
                self.total_quota_state_saves = self.total_quota_state_saves.saturating_add(1);
                if seq >= self.quota_state_seq {
                    self.last_quota_state_error = None;
                }
                false
            }
            Err(err) => {
                self.quota_state_last_save_failed_at = Some(now);
                self.last_quota_state_error = Some(err);
                if seq >= self.quota_state_seq {
                    self.quota_state_dirty = true;
                }
                let should_warn = self.quota_state_last_warn_at.is_none_or(|ts| {
                    now.saturating_duration_since(ts) >= WARN_RATE_LIMIT
                });
                if should_warn {
                    self.quota_state_last_warn_at = Some(now);
                }
                should_warn
            }
        }
    }

    fn has_live_quota_entries(&self, now: Instant) -> bool {
        self.quota_cooldowns
            .values()
            .any(|buckets| buckets.values().any(|e| e.reset_at > now))
    }

    fn trim_quota_tombstones(&mut self, now_wall: SystemTime) {
        if self.quota_tombstones.len() <= MAX_QUOTA_TOMBSTONES {
            return;
        }
        self.quota_tombstones
            .retain(|_, ts| tombstone_is_fresh(*ts, now_wall));
        if self.quota_tombstones.len() <= MAX_QUOTA_TOMBSTONES {
            return;
        }
        let target = MAX_QUOTA_TOMBSTONES.saturating_sub(MAX_QUOTA_TOMBSTONES / 8);
        let excess = self.quota_tombstones.len().saturating_sub(target);
        let mut pairs: Vec<((String, String), SystemTime)> = self
            .quota_tombstones
            .iter()
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        pairs.sort_by_key(|(_, ts)| *ts);
        for (k, _) in pairs.into_iter().take(excess) {
            self.quota_tombstones.remove(&k);
        }
    }

    fn record_quota_tombstone(&mut self, auth_id: &str, bucket: &str, cleared_wall: SystemTime) {
        let key = (auth_id.to_string(), bucket.to_string());
        if let Some(prev) = self.quota_tombstones.get_mut(&key) {
            if cleared_wall > *prev {
                *prev = cleared_wall;
            }
            return;
        }
        if self.quota_tombstones.len() >= MAX_QUOTA_TOMBSTONES {
            self.trim_quota_tombstones(SystemTime::now());
        }
        self.quota_tombstones.insert(key, cleared_wall);
    }

    pub fn mark_cds_seed_needed(&mut self) {
        self.cds_seed_generation = self.cds_seed_generation.wrapping_add(1);
        self.cds_seed_done = false;
        self.cds_seed_in_flight = false;
        self.cds_seed_last_failed_at = None;
    }

    pub fn begin_cds_seed(&mut self, cfg: &PluginConfig, force: bool, now: Instant) -> Option<u64> {
        if !cfg.share_quota_bucket_cooldown || !cfg.seed_quota_from_cds || self.cds_seed_in_flight {
            return None;
        }
        // Wait until plugin-owned quota state (including tombstones) has finished loading
        // cleanly so stale `.cds` records can never resurrect cleared buckets.
        if self.quota_state_path.is_some()
            && (self.quota_state_loaded_path != self.quota_state_path
                || self.quota_state_load_blocked_write)
        {
            return None;
        }
        if !force {
            if self.cds_seed_done {
                return None;
            }
            if self
                .cds_seed_last_failed_at
                .is_some_and(|ts| now.saturating_duration_since(ts) < ISOLATION_ERROR_BACKOFF)
            {
                return None;
            }
        }
        self.cds_seed_in_flight = true;
        Some(self.cds_seed_generation)
    }

    pub fn finish_cds_seed_aborted(&mut self, expected_gen: u64, now: Instant) {
        if self.cds_seed_generation == expected_gen {
            self.cds_seed_in_flight = false;
            self.cds_seed_last_failed_at = Some(now);
        }
    }

    pub fn apply_cds_seed_report(
        &mut self,
        expected_gen: u64,
        cfg: &PluginConfig,
        report: CdsSeedReport,
        now: Instant,
        now_wall: SystemTime,
    ) -> (bool, bool) {
        if self.cds_seed_generation != expected_gen {
            return (false, false);
        }
        self.cds_seed_in_flight = false;
        if !cfg.share_quota_bucket_cooldown || !cfg.seed_quota_from_cds {
            return (false, false);
        }
        self.cds_seed_done = true;
        self.cds_seed_last_failed_at = None;
        self.last_cds_files_scanned = report.files_scanned;
        self.last_cds_dirs = report.searched_dirs;
        self.last_cds_error = report.last_error;

        let mut changed = false;
        for CdsSeedEntry {
            auth_id,
            bucket,
            reset_wall,
            recorded_wall,
        } in report.entries
        {
            let Ok(remaining) = reset_wall.duration_since(now_wall) else {
                continue;
            };
            let Some(reset_at) = now.checked_add(remaining) else {
                continue;
            };
            if self.record_quota_bucket_cooldown_internal(
                &auth_id,
                bucket,
                reset_at,
                reset_wall,
                now,
                recorded_wall,
                true,
                true,
            ) {
                self.total_quota_cds_seeded = self.total_quota_cds_seeded.saturating_add(1);
                changed = true;
            }
        }
        (true, changed)
    }

    pub fn quota_bucket_snapshot(&self, now: Instant) -> QuotaBucketSnapshot {
        let mut active_entries = 0usize;
        let mut active_auths = 0usize;
        for buckets in self.quota_cooldowns.values() {
            let live = buckets.values().filter(|e| e.reset_at > now).count();
            if live > 0 {
                active_auths += 1;
                active_entries += live;
            }
        }
        QuotaBucketSnapshot {
            active_exhausted_entries: active_entries,
            active_exhausted_auths: active_auths,
            recorded: self.total_quota_bucket_recorded,
            avoided: self.total_quota_bucket_avoided,
            cleared: self.total_quota_bucket_cleared,
            cds_seeded: self.total_quota_cds_seeded,
            cds_files_scanned: self.last_cds_files_scanned,
            cds_dirs: self.last_cds_dirs.clone(),
            cds_last_error: self.last_cds_error.clone(),
            state_persist_enabled: self.quota_state_path.is_some(),
            state_path: self
                .quota_state_path
                .as_ref()
                .map(|p| p.display().to_string()),
            state_loaded: self.total_quota_state_loaded,
            state_saves: self.total_quota_state_saves,
            state_last_error: self.last_quota_state_error.clone(),
        }
    }

    fn quota_reset_at_for_bucket(
        &self,
        auth_id: &str,
        provider: &str,
        bucket: Option<&str>,
        now: Instant,
    ) -> Option<Instant> {
        let bucket_key = bucket?;
        if !is_antigravity_provider(provider) {
            return None;
        }
        let entry = self.quota_cooldowns.get(auth_id)?.get(bucket_key)?;
        if entry.reset_at > now {
            Some(entry.reset_at)
        } else {
            None
        }
    }

    fn is_quota_exhausted_for_bucket(
        &self,
        auth_id: &str,
        provider: &str,
        bucket: Option<&str>,
        now: Instant,
    ) -> bool {
        self.quota_reset_at_for_bucket(auth_id, provider, bucket, now)
            .is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_quota_bucket_cooldown_internal(
        &mut self,
        auth_id: &str,
        bucket: String,
        reset_at: Instant,
        reset_wall: SystemTime,
        now: Instant,
        recorded_wall: SystemTime,
        respect_tombstone: bool,
        mark_dirty: bool,
    ) -> bool {
        let tkey = (auth_id.to_string(), bucket.clone());
        if respect_tombstone
            && self
                .quota_tombstones
                .get(&tkey)
                .is_some_and(|&cleared| recorded_wall <= cleared)
        {
            return false;
        }

        let cap = self.auth_stats_cap();
        if !self.quota_cooldowns.contains_key(auth_id) && self.quota_cooldowns.len() >= cap {
            self.quota_cooldowns.retain(|_, buckets| {
                buckets.retain(|_, entry| entry.reset_at > now);
                !buckets.is_empty()
            });
            if self.quota_cooldowns.len() >= cap {
                evict_oldest_entries(
                    &mut self.quota_cooldowns,
                    cap,
                    |buckets| buckets.values().map(|e| e.recorded_at).max(),
                    |_| {},
                );
            }
        }
        let buckets = self
            .quota_cooldowns
            .entry(auth_id.to_string())
            .or_default();
        buckets.retain(|_, e| e.reset_at > now);
        if !buckets.contains_key(&bucket) && buckets.len() >= MAX_QUOTA_COOLDOWN_BUCKETS_PER_AUTH
            && let Some(oldest_key) = buckets
                .iter()
                .min_by_key(|(_, e)| e.recorded_at)
                .map(|(k, _)| k.clone())
        {
            buckets.remove(&oldest_key);
        }
        // Never let an older record overwrite a fresher observation, and ignore minor scan jitter
        // (< 2s) when the entry already covers virtually the same reset timestamp.
        let should_update = match buckets.get(&bucket) {
            None => true,
            Some(prev) => {
                if recorded_wall < prev.recorded_wall {
                    false
                } else {
                    reset_at > prev.reset_at.checked_add(Duration::from_secs(2)).unwrap_or(prev.reset_at)
                        || (recorded_wall > prev.recorded_wall && reset_at > prev.reset_at)
                }
            }
        };
        if should_update {
            if !respect_tombstone {
                self.quota_tombstones.remove(&tkey);
            }
            buckets.insert(
                bucket,
                QuotaBucketEntry {
                    reset_at,
                    reset_wall,
                    recorded_at: now,
                    recorded_wall,
                },
            );
            self.total_quota_bucket_recorded = self.total_quota_bucket_recorded.saturating_add(1);
            if mark_dirty && self.quota_state_path.is_some() {
                self.quota_state_dirty = true;
            }
            return true;
        }
        false
    }

    fn clear_quota_bucket_cooldown_if_fresh(
        &mut self,
        auth_id: &str,
        bucket: &str,
        req_started_wall: Option<SystemTime>,
        req_started_mono: Option<Instant>,
        now: Instant,
    ) -> bool {
        let mut cleared_wall: Option<SystemTime> = None;
        let mut remove_auth = false;
        if let Some(buckets) = self.quota_cooldowns.get_mut(auth_id) {
            if let Some(entry) = buckets.get(bucket) {
                if entry.reset_at <= now {
                    buckets.remove(bucket);
                } else {
                    let now_wall = SystemTime::now();
                    let fresh_by_wall = req_started_wall.map(|ts| ts >= entry.recorded_wall);
                    let fresh_by_mono = req_started_mono.map(|ts| ts >= entry.recorded_at);
                    // Only clear if the succeeding request actually started after this 429 was
                    // recorded (preventing an already in-flight request from wiping a fresh 429).
                    // Prefer monotonic proof so NTP clock steps cannot block recovery or let a
                    // skewed future `requested_at` clear a live cooldown early.
                    let should_clear = match (fresh_by_mono, fresh_by_wall) {
                        (Some(ok), _) => ok,
                        (None, Some(ok)) => ok,
                        (None, None) => true,
                    };
                    if should_clear {
                        let cw = req_started_wall
                            .unwrap_or(now_wall)
                            .max(entry.recorded_wall)
                            .min(now_wall);
                        buckets.remove(bucket);
                        self.total_quota_bucket_cleared =
                            self.total_quota_bucket_cleared.saturating_add(1);
                        cleared_wall = Some(cw);
                    }
                }
            }
            remove_auth = buckets.is_empty();
        }
        if remove_auth {
            self.quota_cooldowns.remove(auth_id);
        }
        if let Some(cw) = cleared_wall {
            self.record_quota_tombstone(auth_id, bucket, cw);
            if self.quota_state_path.is_some() {
                self.quota_state_dirty = true;
            }
            return true;
        }
        false
    }

    #[cfg(test)]
    pub fn expire_quota_cooldown_for_test(&mut self, auth_id: &str, model: &str) {
        if let Some(bucket) = antigravity_quota_bucket(model)
            && let Some(buckets) = self.quota_cooldowns.get_mut(auth_id)
            && let Some(entry) = buckets.get_mut(&bucket)
        {
            entry.reset_at = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
        }
        self.last_pruned_at = None;
        self.prune_stale(Instant::now());
    }

    #[cfg(test)]
    pub fn selection_correlation_len_for_test(&self) -> usize {
        self.selection_to_auth.len() + self.pending_outcomes.len()
    }

    pub fn active_sticky_session_count(&self, now: Instant) -> usize {
        self.sticky_sessions
            .values()
            .filter(|entry| now.saturating_duration_since(entry.last_used_at) < self.sticky_ttl)
            .count()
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
        let reason: &'static str = match self.isolation_cache.profiles_by_id.get(&auth_id) {
            Some(profile) => {
                if !is_antigravity_provider(&profile.provider) {
                    return None;
                }
                match profile.isolation_status.as_str() {
                    "read_error" => "read_error",
                    "uninspected" => "uninspected",
                    _ if cfg.block_unproxied_antigravity_auths && profile.proxy_invalid => {
                        "invalid_proxy"
                    }
                    _ if cfg.block_unproxied_antigravity_auths && !profile.has_proxy => {
                        "missing_proxy"
                    }
                    _ if cfg.block_shared_proxy_antigravity_auths
                        && profile.proxy_shared_count > 0 =>
                    {
                        "shared_proxy"
                    }
                    _ => return None,
                }
            }
            None => {
                // Only fail closed once the cache has attempted at least one load; cold-cache
                // callers refresh first via `refresh_isolation_cache_for_auth_id`.
                if !self.isolation_cache.has_attempted_load() {
                    return None;
                }
                "uncached_profile"
            }
        };

        self.total_credentials_blocked = self.total_credentials_blocked.saturating_add(1);

        let now = Instant::now();
        let warn_msg = if self
            .last_blocked_warn
            .is_none_or(|ts| now.saturating_duration_since(ts) >= WARN_RATE_LIMIT)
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
                terminate: true,
                terminate_scope: "credential".to_string(),
                status_code: 503,
                response_headers: Some(resp_headers),
                response_body: Some(body),
                ..RequestInterceptResponse::default()
            },
            warn_msg,
        ))
    }

    pub fn record_request_after(&mut self, req: &RequestInterceptRequest) {
        let now = Instant::now();
        self.prune_stale(now);

        let Some(auth_id) = extract_selected_auth_id(req.metadata.as_ref()) else {
            return;
        };
        if let Some(sel_id) = extract_selection_id_from_metadata(req.metadata.as_ref()) {
            self.record_selection_auth(&sel_id, &auth_id, now);
        }

        // Never increment `in_flight` without a trackable `request_id` to pair with `request.complete`.
        if req.request_id.is_empty() {
            return;
        }

        if !self.sticky_sessions.is_empty()
            && let Some(sid) = extract_primary_sticky_session_from_headers(req.headers.as_ref())
            && self.sticky_sessions.contains_key(&sid)
        {
            if !self.sticky_req_session.contains_key(&req.request_id)
                && self.sticky_req_session.len() >= MAX_CORRELATION_ENTRIES
            {
                evict_oldest_entries(
                    &mut self.sticky_req_session,
                    MAX_CORRELATION_ENTRIES,
                    |v| Some(v.2),
                    |_| {},
                );
            }
            self.sticky_req_session
                .insert(req.request_id.clone(), (sid, auth_id.clone(), now));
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
        self.prune_stale(now);
        let completion_auth_id = extract_selected_auth_id_ref(completion.metadata.as_ref());
        if let (Some(sel_id), Some(auth_id)) = (
            extract_selection_id_from_metadata(completion.metadata.as_ref()),
            completion_auth_id,
        ) {
            self.record_selection_auth(&sel_id, auth_id, now);
        }

        // Only decrement `in_flight` when this exact `request_id` was actively tracked
        // and (when provided) matches the completing credential's `selected_auth_id`.
        let tracked_auth = if !completion.request_id.is_empty() {
            let matches_auth = match (
                self.active_requests.get(&completion.request_id),
                completion_auth_id,
            ) {
                (Some(active), Some(auth_id)) => active.auth_id == auth_id,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if matches_auth {
                self.active_requests
                    .remove(&completion.request_id)
                    .map(|r| r.auth_id)
            } else {
                None
            }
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

    pub fn record_usage(&mut self, record: &UsageRecord, cfg: &PluginConfig) -> bool {
        let auth_id = record.auth_id.trim();
        if auth_id.is_empty() {
            return false;
        }
        let now = Instant::now();
        self.prune_stale(now);

        let sel_id = record.selection_id.trim();
        if !sel_id.is_empty() {
            self.record_selection_auth(sel_id, auth_id, now);
        }

        let is_ag_provider = is_antigravity_provider(&record.provider)
            || (record.provider.trim().is_empty()
                && self
                    .isolation_cache
                    .profiles_by_id
                    .get(auth_id)
                    .is_some_and(|p| is_antigravity_provider(&p.provider)));

        let stats = self.auth_stats.entry(auth_id.to_string()).or_default();
        stats.total_requests = stats.total_requests.saturating_add(1);
        stats.touch(now);
        let sticky_req = if !record.request_id.is_empty() {
            self.sticky_req_session.remove(&record.request_id)
        } else {
            None
        };
        let mut quota_changed = false;
        if record.failed {
            let (status, body) = match record.failure.as_ref() {
                Some(f) => (f.status_code, f.body.as_str()),
                None => (0, ""),
            };
            // Penalize network errors (0), revoked auth (401), forbidden/ToS (403),
            // broken proxy auth (407), rate-limit/quota (429), and upstream 5xx.
            if status == 0 || matches!(status, 401 | 403 | 407 | 429 | 500..=599) {
                stats.push_failure(now);
            }
            if status > 0 {
                stats.last_failure_status = Some(status);
            }
            if cfg.share_quota_bucket_cooldown
                && is_ag_provider
                && status == 429
            {
                let now_wall = SystemTime::now();
                if let Some(exhaustion) = parse_quota_exhaustion(status, body, now_wall)
                    && let Some(reset_at) = now.checked_add(exhaustion.duration)
                    && let Some(reset_wall) = now_wall.checked_add(exhaustion.duration)
                {
                    let record_model = if !record.model.trim().is_empty() {
                        record.model.as_str()
                    } else {
                        exhaustion.metadata_model.as_deref().unwrap_or("")
                    };
                    if let Some(bucket) = antigravity_quota_bucket(record_model) {
                        quota_changed |= self.record_quota_bucket_cooldown_internal(
                            auth_id,
                            bucket,
                            reset_at,
                            reset_wall,
                            now,
                            now_wall,
                            false,
                            true,
                        );
                    }
                    if let Some(meta_model) = exhaustion.metadata_model.as_deref()
                        && let Some(meta_bucket) = antigravity_quota_bucket(meta_model)
                    {
                        quota_changed |= self.record_quota_bucket_cooldown_internal(
                            auth_id,
                            meta_bucket,
                            reset_at,
                            reset_wall,
                            now,
                            now_wall,
                            false,
                            true,
                        );
                    }
                }
            }
        } else {
            if let Some((sid, req_auth, _)) = sticky_req
                && req_auth == auth_id
                && let Some(entry) = self.sticky_sessions.get_mut(&sid)
            {
                let canon_prov = canonical_provider(&record.provider);
                let match_any_provider = record.provider.trim().is_empty();
                for b in &mut entry.bindings {
                    if b.auth_id == auth_id
                        && (match_any_provider || b.provider == canon_prov)
                        && b.failover_hops > 0
                    {
                        b.failover_hops = 0;
                    }
                }
            }
            if cfg.share_quota_bucket_cooldown
                && is_ag_provider
                && let Some(bucket) = antigravity_quota_bucket(&record.model)
            {
                let req_started_wall = parse_rfc3339_system_time(&record.requested_at);
                let req_started_mono = if !record.request_id.is_empty() {
                    self.active_requests
                        .get(&record.request_id)
                        .map(|r| r.started_at)
                } else {
                    None
                };
                quota_changed |= self.clear_quota_bucket_cooldown_if_fresh(
                    auth_id,
                    &bucket,
                    req_started_wall,
                    req_started_mono,
                    now,
                );
            }
        }
        quota_changed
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

        if let Some(mapping) = self.selection_to_auth.remove(sel_id) {
            self.apply_outcome_to_auth(&mapping.auth_id, kind, now);
        } else {
            if self.pending_outcomes.len() >= MAX_CORRELATION_ENTRIES {
                evict_oldest_entries(
                    &mut self.pending_outcomes,
                    MAX_CORRELATION_ENTRIES,
                    |list| list.first().map(|v| v.created_at),
                    |_| {},
                );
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
        if !self.observe_binding_outcomes {
            return;
        }
        let sel = selection_id.trim();
        let aid = auth_id.trim();
        if sel.is_empty() || aid.is_empty() {
            return;
        }
        if let Some(pending) = self.pending_outcomes.remove(sel) {
            for item in pending {
                self.apply_outcome_to_auth(aid, item.kind, item.created_at);
            }
            return;
        }
        if self.selection_to_auth.contains_key(sel) {
            return;
        }
        if self.selection_to_auth.len() >= MAX_CORRELATION_ENTRIES {
            evict_oldest_entries(
                &mut self.selection_to_auth,
                MAX_CORRELATION_ENTRIES,
                |v| Some(v.created_at),
                |_| {},
            );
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
        self.isolation_cache.unknown_auth_checked_at.clear();
        self.isolation_cache.unknown_auth_overflow_at = None;
    }

    pub fn needs_isolation_refresh(&self) -> bool {
        self.needs_isolation_refresh_at(Instant::now())
    }

    fn needs_isolation_refresh_at(&self, now: Instant) -> bool {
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

    /// Checks whether the isolation cache should be refreshed for a single selected `auth_id`
    /// (zero-alloc on warm cache hits). Triggers an immediate incremental refresh when an
    /// Antigravity `auth_id` was hot-added since the last refresh, bounded by a 30s per-ID
    /// negative cache here and a 2s global minimum gap inside `RefreshCoordinator`.
    ///
    /// Returns `(needs_refresh, wait_if_in_flight, generation, missing_ids)`.
    pub fn plan_isolation_refresh_for_auth_id(
        &self,
        auth_id: Option<&str>,
        now: Instant,
    ) -> (bool, bool, u64, Vec<String>) {
        if self.needs_isolation_refresh_at(now) {
            return (
                true,
                !self.has_cached_isolation_profiles(),
                self.isolation_cache.generation,
                Vec::new(),
            );
        }
        let Some(raw_id) = auth_id else {
            return (false, false, self.isolation_cache.generation, Vec::new());
        };
        let id = raw_id.trim();
        if id.is_empty()
            || self.isolation_cache.profiles_by_id.contains_key(id)
            || self.is_unknown_auth_suppressed(id, now)
            || self.in_isolation_error_or_overflow_backoff(now)
        {
            return (false, false, self.isolation_cache.generation, Vec::new());
        }
        (
            true,
            true,
            self.isolation_cache.generation,
            vec![id.to_string()],
        )
    }

    /// Same as [`Self::plan_isolation_refresh_for_auth_id`], scanning candidate lists for any
    /// hot-added Antigravity credential not yet in `profiles_by_id` (zero-alloc on warm cache hits).
    pub fn plan_isolation_refresh_for_candidates(
        &self,
        candidates: Option<&[SchedulerAuthCandidate]>,
        now: Instant,
    ) -> (bool, bool, u64, Vec<String>) {
        if self.needs_isolation_refresh_at(now) {
            return (
                true,
                !self.has_cached_isolation_profiles(),
                self.isolation_cache.generation,
                Vec::new(),
            );
        }
        let Some(list) = candidates else {
            return (false, false, self.isolation_cache.generation, Vec::new());
        };
        if self.in_isolation_error_or_overflow_backoff(now) {
            return (false, false, self.isolation_cache.generation, Vec::new());
        }
        let mut seen: Option<HashSet<&str>> = None;
        let mut missing_ids: Vec<String> = Vec::new();
        for cand in list {
            if !is_antigravity_provider(&cand.provider) {
                continue;
            }
            let id = cand.id.trim();
            if id.is_empty()
                || self.isolation_cache.profiles_by_id.contains_key(id)
                || self.is_unknown_auth_suppressed(id, now)
            {
                continue;
            }
            let set = seen.get_or_insert_with(HashSet::new);
            if set.insert(id) {
                missing_ids.push(id.to_string());
                if missing_ids.len() >= MAX_UNKNOWN_AUTH_CACHE {
                    break;
                }
            }
        }
        if missing_ids.is_empty() {
            return (false, false, self.isolation_cache.generation, Vec::new());
        }
        (true, true, self.isolation_cache.generation, missing_ids)
    }

    fn is_unknown_auth_suppressed(&self, id: &str, now: Instant) -> bool {
        self.isolation_cache
            .unknown_auth_checked_at
            .get(id)
            .is_some_and(|ts| now.saturating_duration_since(*ts) < UNKNOWN_AUTH_NEGATIVE_TTL)
    }

    fn in_isolation_error_or_overflow_backoff(&self, now: Instant) -> bool {
        self.isolation_cache
            .last_failed_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < ISOLATION_ERROR_BACKOFF)
            || self
                .isolation_cache
                .unknown_auth_overflow_at
                .is_some_and(|ts| now.saturating_duration_since(ts) < UNKNOWN_AUTH_NEGATIVE_TTL)
    }

    /// Swaps a pre-built profile map into the cache in O(1) and returns the previous map
    /// so the caller can drop it AFTER releasing the advisor mutex.
    pub fn swap_isolation_profiles_if_gen(
        &mut self,
        new_map: HashMap<String, AuthIsolationProfile>,
        expected_gen: u64,
    ) -> Option<HashMap<String, AuthIsolationProfile>> {
        self.swap_isolation_profiles_with_checked_missing(new_map, expected_gen, &[])
    }

    pub fn swap_isolation_profiles_with_checked_missing(
        &mut self,
        mut new_map: HashMap<String, AuthIsolationProfile>,
        expected_gen: u64,
        checked_missing_ids: &[String],
    ) -> Option<HashMap<String, AuthIsolationProfile>> {
        if self.isolation_cache.generation != expected_gen {
            return None;
        }
        let now = Instant::now();
        // Clear any previously negative-cached IDs that are now present in the refreshed map,
        // and prune expired negative-cache entries.
        self.isolation_cache
            .unknown_auth_checked_at
            .retain(|id, ts| {
                !new_map.contains_key(id)
                    && now.saturating_duration_since(*ts) < UNKNOWN_AUTH_NEGATIVE_TTL
            });
        if self
            .isolation_cache
            .unknown_auth_overflow_at
            .is_some_and(|ts| now.saturating_duration_since(ts) >= UNKNOWN_AUTH_NEGATIVE_TTL)
        {
            self.isolation_cache.unknown_auth_overflow_at = None;
        }
        for id in checked_missing_ids {
            if !new_map.contains_key(id)
                && !self.isolation_cache.unknown_auth_checked_at.contains_key(id)
            {
                if self.isolation_cache.unknown_auth_checked_at.len() >= MAX_UNKNOWN_AUTH_CACHE {
                    // Stop inserting rather than evicting live entries (which would thrash on
                    // >512 missing IDs); suppress further unknown-ID probes for UNKNOWN_AUTH_NEGATIVE_TTL.
                    self.isolation_cache.unknown_auth_overflow_at = Some(now);
                    break;
                }
                self.isolation_cache
                    .unknown_auth_checked_at
                    .insert(id.clone(), now);
            }
        }
        std::mem::swap(&mut self.isolation_cache.profiles_by_id, &mut new_map);
        self.isolation_cache.refreshed_at = Some(now);
        self.isolation_cache.last_failed_at = None;
        Some(new_map)
    }

    #[cfg(test)]
    pub fn set_isolation_cache_failed_at_for_test(&mut self, last_failed_at: Option<Instant>) {
        self.isolation_cache.last_failed_at = last_failed_at;
    }

    #[cfg(test)]
    pub fn has_unknown_auth_negative_entry_for_test(&self, id: &str) -> bool {
        self.isolation_cache.unknown_auth_checked_at.contains_key(id)
    }

    #[cfg(test)]
    pub fn unknown_auth_overflow_active_for_test(&self, now: Instant) -> bool {
        self.isolation_cache
            .unknown_auth_overflow_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < UNKNOWN_AUTH_NEGATIVE_TTL)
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

    #[cfg(test)]
    pub fn set_isolation_profiles_for_test(&mut self, profiles: Vec<AuthIsolationProfile>) {
        self.isolation_cache.profiles_by_id = build_profile_map(profiles);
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
            || top_candidates.len() < 2
        {
            return (SchedulerPickResponse::default(), None);
        }

        // Never steer non-sticky advisor picks onto credentials positively blocked by the
        // outbound proxy guard (otherwise quota_ok outranking tier 0 triggers an avoidable 503).
        let mut eligible: Vec<&SchedulerAuthCandidate> = Vec::with_capacity(top_candidates.len());
        let mut blocked_ids: Vec<String> = Vec::new();
        for cand in &top_candidates {
            if self.is_positively_proxy_blocked(cand, cfg) {
                blocked_ids.push(cand.id.clone());
            } else {
                eligible.push(*cand);
            }
        }
        if eligible.is_empty() {
            return (decline_with_exclusions(blocked_ids), None);
        }

        let now = Instant::now();
        self.prune_stale(now);

        let req_bucket = if cfg.share_quota_bucket_cooldown {
            antigravity_quota_bucket(&req.model)
        } else {
            None
        };
        let (chosen, _, warning) =
            self.select_best_scored(&eligible, req_bucket.as_deref(), cfg, now, false);
        let Some(chosen) = chosen else {
            return (decline_with_exclusions(blocked_ids), None);
        };

        self.total_advice_handled = self.total_advice_handled.saturating_add(1);
        let chosen_id = chosen.id.clone();
        let stats = self.auth_stats.entry(chosen_id.clone()).or_default();
        stats.last_bound_at = Some(now);
        stats.touch(now);

        if let Some(selection_id) = extract_selection_id(req) {
            self.record_selection_auth(&selection_id, &chosen_id, now);
        }

        (
            SchedulerPickResponse {
                auth_id: chosen_id,
                handled: true,
                exclude_candidates: blocked_ids,
                ..SchedulerPickResponse::default()
            },
            warning,
        )
    }

    /// Implements full plugin-managed sticky session affinity (`capabilities.scheduler`) with
    /// unlimited (or configurable) cross-account failover across healthy candidates.
    ///
    /// - Preserves sticky `session_id -> auth_id` per provider family while the bound account is healthy.
    /// - When the bound account fails or enters cooldown (removed from `req.candidates` by CPA),
    ///   immediately rebinds to the best remaining healthy candidate (Acc #1 -> #2 -> #3 -> ... -> #N).
    /// - Respects `pinned_auth_id`, read-only `_count_tokens_operation`, `sticky_session_subagents`,
    ///   isolated-proxy tiering, fail-closed proxy exclusion, in-flight cap, and recent failure penalties.
    pub fn pick_sticky_session(
        &mut self,
        req: &SchedulerPickRequest,
        cfg: &PluginConfig,
    ) -> (SchedulerPickResponse, Option<String>) {
        self.total_advice_calls = self.total_advice_calls.saturating_add(1);
        let ttl = Duration::from_secs(cfg.sticky_session_ttl_sec.max(60));
        self.sticky_ttl = ttl;

        let candidates = match req.candidates.as_ref() {
            Some(list) if !list.is_empty() => list,
            _ => return (SchedulerPickResponse::default(), None),
        };

        let non_empty: Vec<&SchedulerAuthCandidate> = candidates
            .iter()
            .filter(|c| !c.id.trim().is_empty())
            .collect();
        if non_empty.is_empty() {
            return (SchedulerPickResponse::default(), None);
        }

        if non_empty.len() > self.max_seen_candidates {
            self.max_seen_candidates = non_empty.len();
        }

        let now = Instant::now();
        self.prune_stale(now);

        let metadata = req.options.as_ref().and_then(|o| o.metadata.as_ref());

        // Respect explicit caller-pinned credential without mutating sticky session state.
        if let Some(pinned_id) = extract_pinned_auth_id(metadata) {
            if let Some(cand) = non_empty.iter().copied().find(|c| c.id == pinned_id) {
                if self.is_positively_proxy_blocked(cand, cfg) {
                    return (SchedulerPickResponse::default(), None);
                }
                self.total_advice_handled = self.total_advice_handled.saturating_add(1);
                return (
                    SchedulerPickResponse {
                        auth_id: cand.id.clone(),
                        handled: true,
                        ..SchedulerPickResponse::default()
                    },
                    None,
                );
            }
            return (SchedulerPickResponse::default(), None);
        }

        // Preserve host priority tiers (CPA already filters unless scheduler_across_priorities).
        let highest_priority = non_empty.iter().map(|c| c.priority).max().unwrap_or(0);
        let top_candidates: Vec<&SchedulerAuthCandidate> = non_empty
            .into_iter()
            .filter(|c| c.priority == highest_priority)
            .collect();

        // Filter out Antigravity credentials positively known to violate the outbound proxy guard.
        let mut eligible: Vec<&SchedulerAuthCandidate> = Vec::with_capacity(top_candidates.len());
        let mut blocked_ids: Vec<String> = Vec::new();
        for cand in &top_candidates {
            if self.is_positively_proxy_blocked(cand, cfg) {
                blocked_ids.push(cand.id.clone());
            } else {
                eligible.push(*cand);
            }
        }
        if eligible.is_empty() {
            self.total_credentials_blocked = self.total_credentials_blocked.saturating_add(1);
            let warn = if self
                .last_blocked_warn
                .is_none_or(|ts| now.saturating_duration_since(ts) >= WARN_RATE_LIMIT)
            {
                self.last_blocked_warn = Some(now);
                Some(format!(
                    "agy-bridge-plugin: sticky scheduler excluded all {} top-priority Antigravity credential(s) due to proxy isolation guard",
                    blocked_ids.len()
                ))
            } else {
                None
            };
            return (
                SchedulerPickResponse {
                    handled: false,
                    exclude_candidates: blocked_ids,
                    ..SchedulerPickResponse::default()
                },
                warn,
            );
        }

        let eligible_providers: HashSet<String> = eligible
            .iter()
            .map(|c| canonical_provider(&c.provider))
            .collect();
        let has_ag_candidate = eligible.iter().any(|c| is_antigravity_provider(&c.provider));
        let req_bucket = if cfg.share_quota_bucket_cooldown && has_ag_candidate {
            antigravity_quota_bucket(&req.model)
        } else {
            None
        };
        let is_count_tokens = is_count_tokens_operation(metadata);
        let (primary_sid, parent_sid) = extract_sticky_session_ids(req);

        // Read-only path for countTokens: honor an existing healthy sticky binding if present
        // (unless exhausted for this model while a healthy candidate exists), otherwise pick
        // the best scored candidate without creating or mutating any binding.
        if is_count_tokens {
            let mut count_pool_override: Option<Vec<&SchedulerAuthCandidate>> = None;
            if let Some(ref sid) = primary_sid
                && let Some((bound_id, bound_provider)) =
                    self.peek_healthy_sticky_binding(sid, &eligible_providers, &eligible, now, ttl)
            {
                let bound_exhausted = self.is_quota_exhausted_for_bucket(
                    &bound_id,
                    &bound_provider,
                    req_bucket.as_deref(),
                    now,
                );
                let has_healthy_alt = bound_exhausted
                    && eligible.iter().any(|c| {
                        c.id != bound_id
                            && !self.is_quota_exhausted_for_bucket(
                                &c.id,
                                &c.provider,
                                req_bucket.as_deref(),
                                now,
                            )
                    });
                if !has_healthy_alt {
                    self.total_advice_handled = self.total_advice_handled.saturating_add(1);
                    return (
                        SchedulerPickResponse {
                            auth_id: bound_id,
                            handled: true,
                            ..SchedulerPickResponse::default()
                        },
                        None,
                    );
                }
                let same_provider: Vec<&SchedulerAuthCandidate> = eligible
                    .iter()
                    .copied()
                    .filter(|c| canonical_provider(&c.provider) == bound_provider)
                    .collect();
                if same_provider.iter().any(|c| {
                    !self.is_quota_exhausted_for_bucket(
                        &c.id,
                        &c.provider,
                        req_bucket.as_deref(),
                        now,
                    )
                }) {
                    count_pool_override = Some(same_provider);
                }
            }
            if has_ag_candidate {
                let pool: &[&SchedulerAuthCandidate] =
                    count_pool_override.as_deref().unwrap_or(&eligible);
                let (chosen, _, warning) = self.select_best_scored(
                    pool,
                    req_bucket.as_deref(),
                    cfg,
                    now,
                    count_pool_override.is_some(),
                );
                if let Some(chosen) = chosen {
                    self.total_advice_handled = self.total_advice_handled.saturating_add(1);
                    return (
                        SchedulerPickResponse {
                            auth_id: chosen.id.clone(),
                            handled: true,
                            ..SchedulerPickResponse::default()
                        },
                        warning,
                    );
                }
            }
            return (decline_with_exclusions(blocked_ids), None);
        }

        // Resolve effective session key (falling back to parent session only when subagent
        // pinning is enabled and no explicit primary session ID was supplied).
        let effective_sid = match primary_sid {
            Some(sid) => Some(sid),
            None if cfg.sticky_session_subagents => parent_sid.clone(),
            None => None,
        };

        let Some(sid) = effective_sid else {
            // Stateless request without a session ID: still apply isolation/load/quota scoring for
            // Antigravity pools, otherwise delegate to CPA's native routing.strategy.
            let has_ag = eligible.iter().any(|c| is_antigravity_provider(&c.provider));
            if !has_ag || (eligible.len() < 2 && blocked_ids.is_empty()) {
                return (decline_with_exclusions(blocked_ids), None);
            }
            let (chosen, _, warning) =
                self.select_best_scored(&eligible, req_bucket.as_deref(), cfg, now, false);
            let Some(chosen) = chosen else {
                return (decline_with_exclusions(blocked_ids), None);
            };
            let chosen_id = chosen.id.clone();
            self.total_advice_handled = self.total_advice_handled.saturating_add(1);
            let stats = self.auth_stats.entry(chosen_id.clone()).or_default();
            stats.last_bound_at = Some(now);
            stats.touch(now);
            return (
                SchedulerPickResponse {
                    auth_id: chosen_id,
                    handled: true,
                    ..SchedulerPickResponse::default()
                },
                warning,
            );
        };

        // 1. Check existing non-expired binding for this session within the eligible providers.
        let existing_match = self.lookup_live_binding_state(&sid, &eligible_providers, now, ttl);
        if let Some((bound_auth_id, bound_provider, failover_hops)) = existing_match {
            let mut bound_quota_bypassed = false;
            if let Some(hit) = eligible.iter().copied().find(|c| c.id == bound_auth_id) {
                let bound_exhausted = self.is_quota_exhausted_for_bucket(
                    &hit.id,
                    &hit.provider,
                    req_bucket.as_deref(),
                    now,
                );
                let has_healthy_same_or_any = bound_exhausted
                    && eligible.iter().any(|c| {
                        c.id != hit.id
                            && !self.is_quota_exhausted_for_bucket(
                                &c.id,
                                &c.provider,
                                req_bucket.as_deref(),
                                now,
                            )
                    });
                if !has_healthy_same_or_any {
                    self.touch_sticky_binding(
                        &sid,
                        &hit.id,
                        &canonical_provider(&hit.provider),
                        now,
                    );
                    self.total_sticky_hits = self.total_sticky_hits.saturating_add(1);
                    self.total_advice_handled = self.total_advice_handled.saturating_add(1);
                    if let Some(stats) = self.auth_stats.get_mut(&hit.id) {
                        stats.touch(now);
                    }
                    return (
                        SchedulerPickResponse {
                            auth_id: hit.id.clone(),
                            handled: true,
                            ..SchedulerPickResponse::default()
                        },
                        None,
                    );
                }
                // Passive shared quota-bucket hit: bypass the exhausted bound credential
                // immediately so this request hits a healthy account on the very first attempt.
                // `select_best_scored` increments `total_quota_bucket_avoided` once when selecting.
                bound_quota_bypassed = true;
            }

            // Bound account is unavailable (failed / cooldown / already tried / proxy-blocked /
            // quota-bucket exhausted with a healthy alternative available).
            if cfg.sticky_max_failover_hops > 0 && failover_hops >= cfg.sticky_max_failover_hops {
                self.total_sticky_failover_rejects =
                    self.total_sticky_failover_rejects.saturating_add(1);
                self.total_advice_handled = self.total_advice_handled.saturating_add(1);
                return (
                    SchedulerPickResponse {
                        handled: true,
                        reject: true,
                        reject_code: "session_failover_limit_reached".to_string(),
                        reject_reason: format!(
                            "sticky session reached sticky_max_failover_hops ({})",
                            cfg.sticky_max_failover_hops
                        ),
                        reject_http_status: 429,
                        ..SchedulerPickResponse::default()
                    },
                    None,
                );
            }

            // Prefer same-provider candidates first on mixed routes so Antigravity requests
            // carrying thought signatures stay within Antigravity (avoiding CPA's cross-provider
            // replay rejection) whenever another healthy same-provider credential exists.
            // If every remaining same-provider candidate is quota-exhausted (whether the
            // originally bound auth is still in `eligible` or already dropped by CPA) while
            // another provider in `eligible` is healthy, fall through to `&eligible`.
            let same_provider: Vec<&SchedulerAuthCandidate> = eligible
                .iter()
                .copied()
                .filter(|c| canonical_provider(&c.provider) == bound_provider)
                .collect();
            let same_provider_has_healthy = same_provider.iter().any(|c| {
                !self.is_quota_exhausted_for_bucket(
                    &c.id,
                    &c.provider,
                    req_bucket.as_deref(),
                    now,
                )
            });
            let eligible_has_healthy = eligible.iter().any(|c| {
                !self.is_quota_exhausted_for_bucket(
                    &c.id,
                    &c.provider,
                    req_bucket.as_deref(),
                    now,
                )
            });
            let failover_pool: &[&SchedulerAuthCandidate] =
                if same_provider.is_empty() || (!same_provider_has_healthy && eligible_has_healthy)
                {
                    &eligible
                } else {
                    &same_provider
                };

            // Rebind seamlessly to the next best healthy candidate (Acc #1 -> #2 -> #3 -> ... -> #N).
            let (chosen, _, warning) = self.select_best_scored(
                failover_pool,
                req_bucket.as_deref(),
                cfg,
                now,
                bound_quota_bypassed,
            );
            let Some(chosen) = chosen else {
                return (decline_with_exclusions(blocked_ids), None);
            };
            let chosen_id = chosen.id.clone();
            let chosen_provider = canonical_provider(&chosen.provider);
            // Model-scoped passive quota bypass does not consume the session-wide failover hop budget.
            let next_hops = if bound_quota_bypassed {
                failover_hops
            } else {
                failover_hops.saturating_add(1)
            };
            self.upsert_sticky_binding(
                &sid,
                &eligible_providers,
                &chosen_provider,
                &chosen_id,
                next_hops,
                now,
            );
            self.total_sticky_failovers = self.total_sticky_failovers.saturating_add(1);
            self.total_advice_handled = self.total_advice_handled.saturating_add(1);
            let stats = self.auth_stats.entry(chosen_id.clone()).or_default();
            stats.last_bound_at = Some(now);
            stats.bindings_applied = stats.bindings_applied.saturating_add(1);
            stats.touch(now);

            return (
                SchedulerPickResponse {
                    auth_id: chosen_id,
                    handled: true,
                    ..SchedulerPickResponse::default()
                },
                warning,
            );
        }

        // 2. New session binding: optionally inherit parent session's healthy binding for subagents.
        if cfg.sticky_session_subagents
            && let Some(ref psid) = parent_sid
            && psid != &sid
            && let Some((parent_auth_id, parent_provider)) =
                self.peek_healthy_sticky_binding(psid, &eligible_providers, &eligible, now, ttl)
            && !self.is_quota_exhausted_for_bucket(
                &parent_auth_id,
                &parent_provider,
                req_bucket.as_deref(),
                now,
            )
        {
            self.touch_sticky_binding(psid, &parent_auth_id, &parent_provider, now);
            self.upsert_sticky_binding(
                &sid,
                &eligible_providers,
                &parent_provider,
                &parent_auth_id,
                0,
                now,
            );
            self.total_sticky_bindings_created =
                self.total_sticky_bindings_created.saturating_add(1);
            self.total_advice_handled = self.total_advice_handled.saturating_add(1);
            let stats = self.auth_stats.entry(parent_auth_id.clone()).or_default();
            stats.bindings_applied = stats.bindings_applied.saturating_add(1);
            stats.touch(now);
            return (
                SchedulerPickResponse {
                    auth_id: parent_auth_id,
                    handled: true,
                    ..SchedulerPickResponse::default()
                },
                None,
            );
        }

        // 3. Brand-new session: score candidates and pin to the best healthy credential.
        let (chosen, _, warning) =
            self.select_best_scored(&eligible, req_bucket.as_deref(), cfg, now, false);
        let Some(chosen) = chosen else {
            return (decline_with_exclusions(blocked_ids), None);
        };
        let chosen_id = chosen.id.clone();
        let chosen_provider = canonical_provider(&chosen.provider);
        self.upsert_sticky_binding(
            &sid,
            &eligible_providers,
            &chosen_provider,
            &chosen_id,
            0,
            now,
        );
        self.total_sticky_bindings_created = self.total_sticky_bindings_created.saturating_add(1);
        self.total_advice_handled = self.total_advice_handled.saturating_add(1);
        let stats = self.auth_stats.entry(chosen_id.clone()).or_default();
        stats.last_bound_at = Some(now);
        stats.bindings_applied = stats.bindings_applied.saturating_add(1);
        stats.touch(now);

        (
            SchedulerPickResponse {
                auth_id: chosen_id,
                handled: true,
                ..SchedulerPickResponse::default()
            },
            warning,
        )
    }

    fn select_best_scored<'a>(
        &mut self,
        candidates: &[&'a SchedulerAuthCandidate],
        req_bucket: Option<&str>,
        cfg: &PluginConfig,
        now: Instant,
        force_quota_avoided: bool,
    ) -> (Option<&'a SchedulerAuthCandidate>, u8, Option<String>) {
        let seed = self.tie_break_seed;
        let cand_count = candidates.len();
        let mut best_exhausted_raw: Option<(u8, i64, u64)> = None;
        let mut has_isolated_or_uncached = false;
        let best = candidates
            .iter()
            .copied()
            .map(|c| {
                let scored =
                    self.score_candidate(c.id.as_str(), c.provider.as_str(), req_bucket, cfg, now);
                if scored.1 >= TIER_UNKNOWN_UNCACHED {
                    has_isolated_or_uncached = true;
                }
                if !scored.0 {
                    // Compare against the exhausted candidate's underlying (tier, normal_score)
                    // only to detect whether quota avoidance actually changed the winner.
                    let raw = (scored.1, self.intra_tier_load_score(c.id.as_str(), cfg, now), tie_break_hash(seed, &c.id));
                    if best_exhausted_raw.is_none_or(|prev| raw > prev) {
                        best_exhausted_raw = Some(raw);
                    }
                }
                (scored, c)
            })
            .max_by(|(score_a, a), (score_b, b)| {
                score_a
                    .cmp(score_b)
                    .then_with(|| tie_break_hash(seed, &a.id).cmp(&tie_break_hash(seed, &b.id)))
                    .then_with(|| b.id.cmp(&a.id))
            });

        let Some(((chosen_quota_ok, chosen_tier, chosen_score), chosen)) = best else {
            return (None, 0, None);
        };
        if chosen_quota_ok {
            let chosen_raw = (chosen_tier, chosen_score, tie_break_hash(seed, &chosen.id));
            let changed_winner = best_exhausted_raw.is_some_and(|exh| exh > chosen_raw);
            if force_quota_avoided || changed_winner {
                self.total_quota_bucket_avoided = self.total_quota_bucket_avoided.saturating_add(1);
            }
        }

        let mut warning = None;
        if cfg.prefer_isolated_proxy_auths
            && is_antigravity_provider(&chosen.provider)
            && !has_isolated_or_uncached
            && chosen_tier < TIER_UNKNOWN_UNCACHED
            && self
                .last_no_isolated_warn
                .is_none_or(|ts| now.saturating_duration_since(ts) >= WARN_RATE_LIMIT)
        {
            self.last_no_isolated_warn = Some(now);
            warning = Some(format!(
                "agy-bridge-plugin: 0/{cand_count} top-priority antigravity candidates have a dedicated isolated proxy_url; selected {} (tier={chosen_tier})",
                chosen.id
            ));
        }

        (Some(chosen), chosen_tier, warning)
    }

    fn is_positively_proxy_blocked(
        &self,
        candidate: &SchedulerAuthCandidate,
        cfg: &PluginConfig,
    ) -> bool {
        if !cfg.block_unproxied_antigravity_auths && !cfg.block_shared_proxy_antigravity_auths {
            return false;
        }
        if !is_antigravity_provider(&candidate.provider) {
            return false;
        }
        let Some(profile) = self.isolation_cache.profiles_by_id.get(candidate.id.as_str()) else {
            return self.isolation_cache.has_attempted_load();
        };
        if !is_antigravity_provider(&profile.provider) {
            return false;
        }
        if matches!(
            profile.isolation_status.as_str(),
            "read_error" | "uninspected"
        ) {
            return true;
        }
        (cfg.block_unproxied_antigravity_auths && (profile.proxy_invalid || !profile.has_proxy))
            || (cfg.block_shared_proxy_antigravity_auths && profile.proxy_shared_count > 0)
    }

    fn lookup_live_binding_state(
        &mut self,
        sid: &str,
        eligible_providers: &HashSet<String>,
        now: Instant,
        ttl: Duration,
    ) -> Option<(String, String, usize)> {
        let entry = self.sticky_sessions.get_mut(sid)?;
        entry
            .bindings
            .retain(|b| now.saturating_duration_since(b.last_used_at) < ttl);
        if entry.bindings.is_empty() {
            self.sticky_sessions.remove(sid);
            return None;
        }
        entry
            .bindings
            .iter()
            .filter(|b| eligible_providers.contains(&b.provider))
            .max_by_key(|b| b.last_used_at)
            .map(|b| (b.auth_id.clone(), b.provider.clone(), b.failover_hops))
    }

    fn peek_healthy_sticky_binding(
        &self,
        sid: &str,
        eligible_providers: &HashSet<String>,
        eligible: &[&SchedulerAuthCandidate],
        now: Instant,
        ttl: Duration,
    ) -> Option<(String, String)> {
        let entry = self.sticky_sessions.get(sid)?;
        let binding = entry
            .bindings
            .iter()
            .filter(|b| {
                now.saturating_duration_since(b.last_used_at) < ttl
                    && eligible_providers.contains(&b.provider)
            })
            .max_by_key(|b| b.last_used_at)?;
        let matched = eligible.iter().copied().find(|c| c.id == binding.auth_id)?;
        Some((matched.id.clone(), canonical_provider(&matched.provider)))
    }

    fn touch_sticky_binding(&mut self, sid: &str, auth_id: &str, provider: &str, now: Instant) {
        if let Some(entry) = self.sticky_sessions.get_mut(sid) {
            entry.last_used_at = now;
            if let Some(binding) = entry
                .bindings
                .iter_mut()
                .find(|b| b.auth_id == auth_id && b.provider == provider)
            {
                binding.last_used_at = now;
            }
        }
    }

    fn upsert_sticky_binding(
        &mut self,
        sid: &str,
        eligible_providers: &HashSet<String>,
        provider: &str,
        auth_id: &str,
        failover_hops: usize,
        now: Instant,
    ) {
        if !self.sticky_sessions.contains_key(sid)
            && self.sticky_sessions.len() >= MAX_STICKY_SESSIONS
        {
            evict_oldest_entries(
                &mut self.sticky_sessions,
                MAX_STICKY_SESSIONS,
                |v| Some(v.last_used_at),
                |_| {},
            );
        }
        let entry = self
            .sticky_sessions
            .entry(sid.to_string())
            .or_insert_with(|| StickySessionEntry {
                bindings: Vec::with_capacity(2),
                last_used_at: now,
            });
        entry.last_used_at = now;
        // Replace any prior binding within the eligible provider group so mixed-route
        // failovers never leave duplicate stale bindings for the same route group.
        entry
            .bindings
            .retain(|b| !eligible_providers.contains(&b.provider) && b.provider != provider);
        entry.bindings.push(StickyProviderBinding {
            provider: provider.to_string(),
            auth_id: auth_id.to_string(),
            last_used_at: now,
            failover_hops,
        });
    }

    #[cfg(test)]
    pub fn expire_sticky_session_for_test(&mut self, session_id: &str) {
        let expired_ts = Instant::now()
            .checked_sub(self.sticky_ttl + Duration::from_secs(5))
            .unwrap_or_else(Instant::now);
        if let Some(entry) = self.sticky_sessions.get_mut(session_id) {
            entry.last_used_at = expired_ts;
            for b in &mut entry.bindings {
                b.last_used_at = expired_ts;
            }
        }
        self.last_pruned_at = None;
        self.prune_stale(Instant::now());
    }

    /// Scores a candidate using strict lexical `(quota_ok, isolation_tier, intra_tier_score)`.
    /// Under `share_quota_bucket_cooldown`, any Antigravity credential whose shared quota bucket
    /// is actively exhausted (`quota_ok = false`) strictly loses to healthy credentials; when ALL
    /// candidates are exhausted, proxy isolation `tier` is still preserved first and the credential
    /// with the earliest `reset_at` wins within that tier (higher negative seconds-until-reset).
    /// Under `prefer_isolated_proxy_auths`, a dedicated isolated proxy Antigravity credential
    /// (tier 3) NEVER loses to a shared-proxy (tier 1) or missing/invalid-proxy (tier 0) credential.
    /// Non-Antigravity credentials stay neutral (quota_ok=true, tier 3) so mixed routes are never distorted.
    fn score_candidate(
        &self,
        auth_id: &str,
        provider: &str,
        req_bucket: Option<&str>,
        cfg: &PluginConfig,
        now: Instant,
    ) -> (bool, u8, i64) {
        if let Some(reset_at) = self.quota_reset_at_for_bucket(auth_id, provider, req_bucket, now) {
            let remaining_secs = reset_at.saturating_duration_since(now).as_secs() as i64;
            let tier = if cfg.prefer_isolated_proxy_auths {
                self.isolation_tier_for(auth_id, provider)
            } else {
                0
            };
            return (false, tier, -remaining_secs);
        }

        let score = self.intra_tier_load_score(auth_id, cfg, now);

        // 4. Lexical isolation tier (applied to Antigravity credentials; non-Antigravity stays neutral).
        let tier = if cfg.prefer_isolated_proxy_auths {
            self.isolation_tier_for(auth_id, provider)
        } else {
            0
        };

        (true, tier, score)
    }

    fn intra_tier_load_score(&self, auth_id: &str, cfg: &PluginConfig, now: Instant) -> i64 {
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
                score = score.saturating_add((elapsed.min(3_600) as i64) / 6);
            }
        } else {
            score = score.saturating_add(1_500);
        }

        score
    }

    fn isolation_tier_for(&self, auth_id: &str, provider: &str) -> u8 {
        if !is_antigravity_provider(provider) {
            return TIER_ISOLATED_PROXY;
        }
        match self.isolation_cache.profiles_by_id.get(auth_id) {
            Some(profile) => {
                if matches!(
                    profile.isolation_status.as_str(),
                    "read_error" | "uninspected"
                ) {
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
    }

    fn auth_stats_cap(&self) -> usize {
        MAX_AUTH_STATS
            .max(self.isolation_cache.profiles_by_id.len().saturating_mul(2))
            .max(self.max_seen_candidates.saturating_mul(2))
    }

    pub(crate) fn prune_stale(&mut self, now: Instant) {
        let due_by_time = self
            .last_pruned_at
            .map(|ts| now.saturating_duration_since(ts) >= PRUNE_INTERVAL)
            .unwrap_or(true);
        let watermark = self.prune_watermark.max(PRUNE_SIZE_THRESHOLD);
        let max_len = self
            .active_requests
            .len()
            .max(self.selection_to_auth.len())
            .max(self.pending_outcomes.len())
            .max(self.sticky_sessions.len())
            .max(self.sticky_req_session.len());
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
            let auth_stats = &mut self.auth_stats;
            evict_oldest_entries(
                &mut self.active_requests,
                MAX_ACTIVE_REQUESTS,
                |v| Some(v.started_at),
                |removed| {
                    if let Some(stats) = auth_stats.get_mut(&removed.auth_id) {
                        stats.in_flight = stats.in_flight.saturating_sub(1);
                    }
                },
            );
        }

        self.selection_to_auth
            .retain(|_, v| now.saturating_duration_since(v.created_at) < CORRELATION_TTL);
        if self.selection_to_auth.len() > MAX_CORRELATION_ENTRIES {
            evict_oldest_entries(
                &mut self.selection_to_auth,
                MAX_CORRELATION_ENTRIES,
                |v| Some(v.created_at),
                |_| {},
            );
        }

        self.pending_outcomes.retain(|_, list| {
            list.retain(|v| now.saturating_duration_since(v.created_at) < CORRELATION_TTL);
            !list.is_empty()
        });
        if self.pending_outcomes.len() > MAX_CORRELATION_ENTRIES {
            evict_oldest_entries(
                &mut self.pending_outcomes,
                MAX_CORRELATION_ENTRIES,
                |list| list.first().map(|v| v.created_at),
                |_| {},
            );
        }

        let sticky_ttl = self.sticky_ttl;
        self.sticky_sessions.retain(|_, entry| {
            entry
                .bindings
                .retain(|b| now.saturating_duration_since(b.last_used_at) < sticky_ttl);
            !entry.bindings.is_empty()
                && now.saturating_duration_since(entry.last_used_at) < sticky_ttl
        });
        if self.sticky_sessions.len() > MAX_STICKY_SESSIONS {
            evict_oldest_entries(
                &mut self.sticky_sessions,
                MAX_STICKY_SESSIONS,
                |v| Some(v.last_used_at),
                |_| {},
            );
        }

        self.sticky_req_session
            .retain(|_, v| now.saturating_duration_since(v.2) < CORRELATION_TTL);
        if self.sticky_req_session.len() > MAX_CORRELATION_ENTRIES {
            evict_oldest_entries(
                &mut self.sticky_req_session,
                MAX_CORRELATION_ENTRIES,
                |v| Some(v.2),
                |_| {},
            );
        }

        self.isolation_cache
            .unknown_auth_checked_at
            .retain(|_, ts| now.saturating_duration_since(*ts) < UNKNOWN_AUTH_NEGATIVE_TTL);
        if self
            .isolation_cache
            .unknown_auth_overflow_at
            .is_some_and(|ts| now.saturating_duration_since(ts) >= UNKNOWN_AUTH_NEGATIVE_TTL)
        {
            self.isolation_cache.unknown_auth_overflow_at = None;
        }

        self.quota_cooldowns.retain(|_, buckets| {
            buckets.retain(|_, entry| entry.reset_at > now);
            !buckets.is_empty()
        });
        let now_wall = SystemTime::now();
        self.quota_tombstones
            .retain(|_, cleared| tombstone_is_fresh(*cleared, now_wall));
        if self.quota_cooldowns.len() > stats_cap {
            evict_oldest_entries(
                &mut self.quota_cooldowns,
                stats_cap,
                |buckets| buckets.values().map(|e| e.recorded_at).max(),
                |_| {},
            );
        }

        if self.auth_stats.len() > stats_cap {
            self.prune_idle_auth_stats(now, stats_cap);
        }

        let after_max = self
            .active_requests
            .len()
            .max(self.selection_to_auth.len())
            .max(self.pending_outcomes.len())
            .max(self.sticky_sessions.len())
            .max(self.sticky_req_session.len());
        self.prune_watermark = after_max
            .saturating_add(PRUNE_SIZE_THRESHOLD)
            .min(MAX_ACTIVE_REQUESTS.saturating_add(1));
        self.stats_prune_watermark = self
            .auth_stats
            .len()
            .max(stats_cap)
            .saturating_add(64);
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

pub fn has_any_antigravity_candidate(req: &SchedulerPickRequest) -> bool {
    req.candidates.as_ref().is_some_and(|list| {
        list.iter()
            .any(|c| !c.id.trim().is_empty() && is_antigravity_provider(&c.provider))
    })
}

pub fn has_multiple_antigravity_candidates(req: &SchedulerPickRequest) -> bool {
    req.candidates.as_ref().is_some_and(|list| {
        list.iter()
            .filter(|c| !c.id.trim().is_empty() && is_antigravity_provider(&c.provider))
            .count()
            >= 2
    })
}

fn decline_with_exclusions(blocked_ids: Vec<String>) -> SchedulerPickResponse {
    SchedulerPickResponse {
        handled: false,
        exclude_candidates: blocked_ids,
        ..SchedulerPickResponse::default()
    }
}

fn canonical_provider(provider: &str) -> String {
    let trimmed = provider.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed
    }
}

fn bound_session_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_SESSION_ID_BYTES {
        return Some(trimmed.to_string());
    }
    // Hash oversized identifiers to keep map keys bounded without dropping stickiness.
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for b in trimmed.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    Some(format!("sha_fnv:{h:016x}:{}", trimmed.len()))
}

fn extract_primary_sticky_session_from_headers(headers: Option<&HeaderMap>) -> Option<String> {
    for hdr in [
        "x-claude-code-session-id",
        "session-id",
        "session_id",
        "x-session-id",
        "x-session-affinity",
        "x-conversation-id",
    ] {
        if let Some(val) = header_first(headers, hdr).and_then(bound_session_id) {
            return Some(val);
        }
    }
    None
}

fn extract_sticky_session_ids(req: &SchedulerPickRequest) -> (Option<String>, Option<String>) {
    let headers = req.options.as_ref().and_then(|o| o.headers.as_ref());
    let metadata = req.options.as_ref().and_then(|o| o.metadata.as_ref());

    let mut primary = extract_primary_sticky_session_from_headers(headers);
    if primary.is_none()
        && let Some(map) = metadata
    {
        for key in [
            "canonical_session_id",
            "lcp_affinity_session_id",
            "execution_session_id",
            "derived_session_id",
        ] {
            if let Some(val) = map.get(key).and_then(Value::as_str).and_then(bound_session_id) {
                primary = Some(val);
                break;
            }
        }
    }

    let mut parent = header_first(headers, "x-parent-session-id").and_then(bound_session_id);
    if parent.is_none()
        && let Some(map) = metadata
    {
        parent = map
            .get("parent_session_id")
            .and_then(Value::as_str)
            .and_then(bound_session_id);
    }
    if parent.is_some() && parent == primary {
        parent = None;
    }

    (primary, parent)
}

fn extract_pinned_auth_id(metadata: Option<&serde_json::Map<String, Value>>) -> Option<String> {
    let map = metadata?;
    let val = map.get("pinned_auth_id")?.as_str()?.trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn is_count_tokens_operation(metadata: Option<&serde_json::Map<String, Value>>) -> bool {
    metadata
        .and_then(|map| map.get("_count_tokens_operation"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn parse_binding_outcome_kind(raw: &str) -> Option<BindingOutcomeKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "applied" => Some(BindingOutcomeKind::Applied),
        "superseded" => Some(BindingOutcomeKind::Superseded),
        "unbound" => Some(BindingOutcomeKind::Unbound),
        _ => None,
    }
}

pub fn extract_selected_auth_id_ref(
    metadata: Option<&serde_json::Map<String, Value>>,
) -> Option<&str> {
    let map = metadata?;
    for key in ["selected_auth_id", "auth_id"] {
        if let Some(val) = map.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn extract_selected_auth_id(metadata: Option<&serde_json::Map<String, Value>>) -> Option<String> {
    extract_selected_auth_id_ref(metadata).map(str::to_string)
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
    let modtime = entry.modtime.trim();
    let has_real_modtime = !modtime.is_empty() && !modtime.starts_with("0001-01-01");
    has_real_modtime || entry.size > 0
}

/// Fetches credentials from CPA host using an incremental `(auth_index, path, size, modtime)` cache
/// so steady-state refreshes across 500+ accounts make **1 `host.auth.list` + 0 `host.auth.get`**
/// RPCs when files have not changed.
pub fn fetch_live_isolation_profiles_incremental(
    include_non_active: bool,
    meta_cache: &mut HashMap<String, CachedAuthFileMeta>,
) -> Result<Vec<AuthIsolationProfile>, String> {
    let list: HostAuthListResponse = host_call_json(METHOD_HOST_AUTH_LIST, &serde_json::json!({}))?;
    let mut read_errors = 0usize;
    let profiles = build_isolation_profiles_incremental(
        &list.files,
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
        );
    }
    Ok(profiles)
}

/// Testable core for incremental proxy isolation auditing over `HostAuthFileEntry` slices.
pub fn build_isolation_profiles_incremental<F>(
    entries: &[HostAuthFileEntry],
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
        has_legacy_user_agent: bool,
        read_error: bool,
        uninspected: bool,
    }

    let mut raw_list = Vec::with_capacity(entries.len());
    let mut proxy_owners: HashMap<String, Vec<String>> = HashMap::new();

    for entry in entries {
        let provider = if !entry.provider.is_empty() {
            entry.provider.clone()
        } else {
            entry.auth_type.clone()
        };

        let should_inspect = !entry.auth_index.is_empty()
            && !entry.runtime_only
            && (include_non_active || (!entry.disabled && is_antigravity_provider(&provider)));

        let (proxy_url, has_legacy_user_agent, read_error, uninspected) = if !should_inspect {
            if (include_non_active || is_antigravity_provider(&provider))
                && let Some(cached) = meta_cache.get(&entry.auth_index)
            {
                (
                    cached.proxy_url.clone(),
                    cached.has_legacy_user_agent,
                    false,
                    false,
                )
            } else {
                (String::new(), false, false, true)
            }
        } else {
            let cache_hit = has_valid_file_fingerprint(entry)
                && meta_cache.get(&entry.auth_index).is_some_and(|cached| {
                    cached.path == entry.path
                        && cached.size == entry.size
                        && cached.modtime == entry.modtime
                });
            if cache_hit && let Some(cached) = meta_cache.get(&entry.auth_index) {
                (
                    cached.proxy_url.clone(),
                    cached.has_legacy_user_agent,
                    false,
                    false,
                )
            } else {
                match fetch_json(&entry.auth_index) {
                    Ok(doc) => {
                        let proxy = doc
                            .get("proxy_url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("")
                            .to_string();
                        let has_legacy_ua = doc
                            .get("user_agent")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.trim().is_empty());
                        meta_cache.insert(
                            entry.auth_index.clone(),
                            CachedAuthFileMeta {
                                path: entry.path.clone(),
                                size: entry.size,
                                modtime: entry.modtime.clone(),
                                proxy_url: proxy.clone(),
                                has_legacy_user_agent: has_legacy_ua,
                            },
                        );
                        (proxy, has_legacy_ua, false, false)
                    }
                    Err(_) => {
                        *read_errors = read_errors.saturating_add(1);
                        if let Some(prev) = meta_cache.get(&entry.auth_index) {
                            (
                                prev.proxy_url.clone(),
                                prev.has_legacy_user_agent,
                                false,
                                false,
                            )
                        } else {
                            (String::new(), false, true, false)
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

        if !proxy_route_key.is_empty()
            && !entry.disabled
            && (include_non_active || is_antigravity_provider(&provider))
        {
            proxy_owners
                .entry(proxy_route_key.clone())
                .or_default()
                .push(owner_key);
        }

        let mut normalized_entry = entry.clone();
        normalized_entry.provider = provider;
        raw_list.push(RawProfile {
            entry: normalized_entry,
            proxy_route_key,
            proxy_host,
            proxy_invalid,
            has_legacy_user_agent,
            read_error,
            uninspected,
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
                    let count = owners.iter().filter(|o| o.as_str() != id.as_str()).count();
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

        let isolation_status = if raw.read_error {
            "read_error"
        } else if raw.uninspected {
            "uninspected"
        } else if raw.proxy_invalid {
            "invalid_proxy"
        } else if !has_proxy {
            "missing_proxy"
        } else if proxy_shared_count > 0 {
            "shared_proxy"
        } else {
            "isolated"
        }
        .to_string();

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
            has_legacy_user_agent: raw.has_legacy_user_agent,
            isolation_status,
        });
    }

    profiles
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
    // Match schemes case-sensitively lowercase only to align with CPA's `proxyutil.Parse`
    // (uppercase schemes like `HTTP://` return ModeInvalid and fall back to the bare host IP).
    let has_exact_scheme_prefix = ["http://", "https://", "socks5://", "socks5h://"]
        .iter()
        .any(|prefix| {
            trimmed.starts_with(prefix)
                && !trimmed.as_bytes().get(prefix.len()).is_some_and(|&b| b == b'/')
        });
    if !has_exact_scheme_prefix {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let raw_host = parsed.host_str()?;
    let canonical_host = canonicalize_proxy_host(raw_host)?;

    if !parsed.path().is_empty() && parsed.path() != "/" {
        return None;
    }

    // Reject port 0 everywhere, and require an explicit port on socks5/socks5h because
    // Go `proxy.SOCKS5` fails to dial portless addresses and CPA fails open to host IP.
    if parsed.port() == Some(0) {
        return None;
    }
    let scheme = parsed.scheme();
    let effective_port = if scheme == "socks5" || scheme == "socks5h" {
        parsed.port()?
    } else {
        parsed.port_or_known_default()?
    };

    let _ = percent_decode_fixed_point(parsed.username().trim())?;

    Some((parsed, canonical_host, effective_port))
}

fn extract_clean_username(parsed: &Url) -> String {
    let raw_user = parsed.username().trim();
    if raw_user.is_empty() {
        return String::new();
    }
    let Some(decoded) = percent_decode_fixed_point(raw_user) else {
        return String::new();
    };
    if parsed.password().is_none() {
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

/// Computes a canonical proxy egress route key (`scheme://[username@]host:port`) with passwords
/// stripped so multi-exit gateways that route by username are recognized as distinct egress routes.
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
    let lower_scheme = parsed.scheme().to_ascii_lowercase();
    let scheme = if lower_scheme == "socks5h" {
        "socks5"
    } else {
        lower_scheme.as_str()
    };
    let username = extract_clean_username(&parsed).to_ascii_lowercase();
    if !username.is_empty() {
        format!("{scheme}://{username}@{canonical_host}:{effective_port}")
    } else {
        format!("{scheme}://{canonical_host}:{effective_port}")
    }
}

/// Formats a display-safe proxy identifier (`scheme://[masked-user@]host:port`) with passwords
/// stripped, usernames masked, and malformed/unroutable URLs replaced by `<invalid-proxy-url>`.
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
    let username = extract_clean_username(&parsed);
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
