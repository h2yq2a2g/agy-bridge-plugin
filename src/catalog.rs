//! Gemini `/v1beta/models` catalog enrichment (`thinking`, `supportedThinkingLevels`,
//! `defaultThinkingLevel`, and standard generation methods).
//!
//! Thinking-level metadata is sourced directly from CLIProxyAPI's official `models.json`
//! (+ `devin_models.json`) catalog — fetched live via `host.http.do` with a 3-hour cache and
//! backed by an embedded offline snapshot — and intersected conservatively across active
//! provider routes discovered via `host.auth.models`. Budget-only thinking models (`min`/`max`)
//! are converted into discrete levels using the exact same budget-clamping rules as CLIProxyAPI.
//! Models absent from CPA's catalog or explicitly lacking thinking support never receive
//! `supportedThinkingLevels`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::abi::{
    HeaderMap, HostAuthModelsRequest, HostAuthModelsResponse, HostHttpRequest, HostHttpResponse,
    METHOD_HOST_AUTH_MODELS, METHOD_HOST_HTTP_DO, ResponseInterceptResponse, has_host_api,
    host_call_json, host_log,
};
use crate::config::PluginConfig;

const DEFAULT_METHODS: &[&str] = &["generateContent", "streamGenerateContent", "countTokens"];
const EMBED_METHODS: &[&str] = &["embedContent"];

const EMBEDDED_MODELS_SNAPSHOT: &str = include_str!("models_snapshot.json");

const DEFAULT_MODELS_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/router-for-me/models/refs/heads/main/models.json",
    "https://models.router-for.me/models.json",
];
const DEFAULT_DEVIN_MODELS_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/router-for-me/models/refs/heads/main/devin_models.json",
    "https://models.router-for.me/devin_models.json",
];

const CATALOG_FAILURE_BACKOFF: Duration = Duration::from_secs(60);
const CATALOG_COLD_WAIT: Duration = Duration::from_millis(2_500);
const AUTH_MODELS_CACHE_TTL: Duration = Duration::from_secs(60);
const AUTH_MODELS_ERROR_BACKOFF: Duration = Duration::from_secs(15);
const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;

/// Discrete thinking levels recognized by both Antigravity Desktop and CLIProxyAPI, ordered
/// from lowest to highest reasoning effort.
pub const CANONICAL_THINKING_LEVELS: &[&str] =
    &["minimal", "low", "medium", "high", "xhigh", "max"];

/// Matches `CLIProxyAPI/internal/thinking/convert.go` (`levelToBudgetMap`).
const BUDGET_CANDIDATE_LEVELS: &[(&str, i64)] = &[
    ("minimal", 512),
    ("low", 1_024),
    ("medium", 8_192),
    ("high", 24_576),
    ("xhigh", 32_768),
    ("max", 128_000),
];

/// Fallback section priority when active provider ownership is unavailable (e.g. CPA Home mode).
/// `devin` is intentionally last because Devin strips thinking on several upstream Claude IDs.
const GLOBAL_SECTION_PRIORITY: &[&str] = &[
    "claude",
    "codex-pro",
    "codex-plus",
    "codex-team",
    "codex-free",
    "gemini",
    "vertex",
    "gemini-cli",
    "aistudio",
    "xai",
    "kimi",
    "meta",
    "google-ultra",
    "copilot",
    "antigravity",
    "devin",
];

#[derive(Debug, Default, Clone, Deserialize)]
pub struct ThinkingSpec {
    #[serde(default)]
    pub levels: Vec<String>,
    #[serde(default)]
    pub min: i64,
    #[serde(default)]
    pub max: i64,
}

#[derive(Debug, Default, Deserialize)]
struct CatalogModelRecord {
    #[serde(default)]
    id: String,
    #[serde(default)]
    thinking: Option<ThinkingSpec>,
}

/// Outcome of looking up a model ID in CLIProxyAPI's thinking catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThinkingLookup {
    /// Model is known in `models.json` and supports thinking with these canonical levels.
    WithLevels(Vec<String>),
    /// Model is known in `models.json` and explicitly has no thinking support (`thinking: null`).
    NoThinking,
    /// Model is not listed in `models.json` (e.g. unknown custom model).
    Unknown,
}

/// Indexed per-section and global thinking capability catalog parsed from CPA's `models.json`.
#[derive(Debug, Clone)]
pub struct ThinkingCatalog {
    source: String,
    /// `section_lower -> model_id_lower -> Option<canonical_levels>` (`None` = explicit no thinking).
    by_section: HashMap<String, HashMap<String, Option<Vec<String>>>>,
    /// Global fallback lookup (`model_id_lower -> Option<canonical_levels>`) resolved by section priority.
    by_model_id: HashMap<String, Option<Vec<String>>>,
    models_with_levels: usize,
}

impl ThinkingCatalog {
    /// Loads the compiled-in offline snapshot built from CLIProxyAPI's `models.json` + `devin_models.json`.
    pub fn from_embedded_snapshot() -> Self {
        Self::from_json_slices_inner(
            EMBEDDED_MODELS_SNAPSHOT.as_bytes(),
            None,
            "embedded".to_string(),
            false,
        )
        .unwrap_or_else(|_| Self {
            source: "empty".to_string(),
            by_section: HashMap::new(),
            by_model_id: HashMap::new(),
            models_with_levels: 0,
        })
    }

    /// Parses one primary `models.json` payload and an optional `devin_models.json` payload.
    ///
    /// Rejects empty/malformed catalogs containing zero valid models.
    pub fn from_json_slices(
        primary: &[u8],
        devin: Option<&[u8]>,
        source: String,
    ) -> Result<Self, String> {
        Self::from_json_slices_inner(primary, devin, source, false)
    }

    fn from_json_slices_with_embedded_devin_fallback(
        primary: &[u8],
        devin: Option<&[u8]>,
        source: String,
    ) -> Result<Self, String> {
        Self::from_json_slices_inner(primary, devin, source, true)
    }

    fn from_json_slices_inner(
        primary: &[u8],
        devin: Option<&[u8]>,
        source: String,
        fallback_embedded_devin: bool,
    ) -> Result<Self, String> {
        let mut by_section: HashMap<String, HashMap<String, Option<Vec<String>>>> = HashMap::new();
        Self::ingest_json(primary, None, &mut by_section)?;
        if let Some(devin_bytes) = devin {
            let _ = Self::ingest_json(devin_bytes, Some("devin"), &mut by_section);
        }
        if fallback_embedded_devin
            && !by_section.contains_key("devin")
            && let Some(embedded_devin) = embedded_thinking_catalog().by_section.get("devin")
            && !embedded_devin.is_empty()
        {
            by_section.insert("devin".to_string(), embedded_devin.clone());
        }

        let mut by_model_id: HashMap<String, Option<Vec<String>>> = HashMap::new();
        let mut seen_sections: HashSet<&str> = HashSet::new();

        for &section in GLOBAL_SECTION_PRIORITY {
            seen_sections.insert(section);
            if let Some(entries) = by_section.get(section) {
                for (model_id, record) in entries {
                    by_model_id
                        .entry(model_id.clone())
                        .or_insert_with(|| record.clone());
                }
            }
        }

        // Deterministically fold any newly added future sections not yet in GLOBAL_SECTION_PRIORITY.
        let mut extra_sections: Vec<&String> = by_section
            .keys()
            .filter(|s| !seen_sections.contains(s.as_str()))
            .collect();
        extra_sections.sort();
        for section in extra_sections {
            if let Some(entries) = by_section.get(section) {
                for (model_id, record) in entries {
                    by_model_id
                        .entry(model_id.clone())
                        .or_insert_with(|| record.clone());
                }
            }
        }

        if by_model_id.is_empty() {
            return Err("models catalog contained no valid model definitions".to_string());
        }

        let models_with_levels = by_model_id
            .values()
            .filter(|v| v.as_ref().is_some_and(|lvls| !lvls.is_empty()))
            .count();

        Ok(Self {
            source,
            by_section,
            by_model_id,
            models_with_levels,
        })
    }

    fn ingest_json(
        raw: &[u8],
        default_section: Option<&str>,
        out: &mut HashMap<String, HashMap<String, Option<Vec<String>>>>,
    ) -> Result<(), String> {
        let parsed: Value =
            serde_json::from_slice(raw).map_err(|e| format!("parse models.json: {e}"))?;

        if let Some(arr) = parsed.as_array() {
            if let Some(section) = default_section {
                Self::ingest_array(section, arr, out);
                return Ok(());
            }
            return Err("models catalog root must be a JSON object".to_string());
        }

        let Some(root) = parsed.as_object() else {
            return Err("models catalog root must be a JSON object".to_string());
        };
        for (section_raw, val) in root {
            let Some(arr) = val.as_array() else {
                continue;
            };
            let normalized = section_raw.trim().to_ascii_lowercase();
            let section = if let Some(def) = default_section
                && normalized == "models"
            {
                def
            } else {
                normalized.as_str()
            };
            if section.is_empty() {
                continue;
            }
            Self::ingest_array(section, arr, out);
        }
        Ok(())
    }

    fn ingest_array(
        section: &str,
        arr: &[Value],
        out: &mut HashMap<String, HashMap<String, Option<Vec<String>>>>,
    ) {
        let mut parsed_entries: Vec<(String, Option<Vec<String>>)> = Vec::new();
        for item in arr {
            let Ok(rec) = serde_json::from_value::<CatalogModelRecord>(item.clone()) else {
                continue;
            };
            let id = rec.id.trim().to_ascii_lowercase();
            if id.is_empty() {
                continue;
            }
            let resolved = rec.thinking.as_ref().and_then(|spec| {
                let levels = resolve_thinking_levels(spec);
                if levels.is_empty() {
                    None
                } else {
                    Some(levels)
                }
            });
            parsed_entries.push((id, resolved));
        }
        if !parsed_entries.is_empty() {
            let section_map = out.entry(section.to_string()).or_default();
            for (id, resolved) in parsed_entries {
                section_map.insert(id, resolved);
            }
        }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn models_indexed(&self) -> usize {
        self.by_model_id.len()
    }

    pub fn models_with_levels(&self) -> usize {
        self.models_with_levels
    }

    /// Resolves thinking capabilities for `model_id`, preferring active provider section(s)
    /// reported by `host.auth.models` (intersected across multiple routes) and falling back
    /// to global section-priority lookup when provider ownership is unknown (e.g. Home mode).
    pub fn lookup(&self, model_id: &str, active_providers: Option<&[String]>) -> ThinkingLookup {
        let clean = normalize_lookup_id(model_id);
        if clean.is_empty() {
            return ThinkingLookup::Unknown;
        }

        let (prefix_provider, unprefixed) = match clean.split_once('/') {
            Some((prefix, rest)) if !prefix.is_empty() && !rest.is_empty() => {
                (Some(prefix), Some(rest))
            }
            _ => (None, None),
        };

        // 1. Provider-scoped lookup when CPA reported which credential provider(s) own this model.
        if let Some(providers) = active_providers
            && !providers.is_empty()
            && let Some(resolved) = self.lookup_across_providers(&clean, unprefixed, providers)
        {
            return resolved;
        }

        // 2. Prefix-scoped lookup for explicit channel-prefixed IDs (e.g. `devin/swe-2-1`, `copilot/gpt-5.4`).
        if let (Some(prefix), Some(rest)) = (prefix_provider, unprefixed)
            && let Some(resolved) = self.lookup_in_provider(rest, prefix)
        {
            return resolved;
        }

        // 3. Global fallback lookup (exact ID first, then unprefixed ID).
        if let Some(record) = self.by_model_id.get(&clean) {
            return record_to_lookup(record);
        }
        if let Some(rest) = unprefixed
            && let Some(record) = self.by_model_id.get(rest)
        {
            return record_to_lookup(record);
        }

        ThinkingLookup::Unknown
    }

    fn lookup_across_providers(
        &self,
        full_id: &str,
        unprefixed: Option<&str>,
        providers: &[String],
    ) -> Option<ThinkingLookup> {
        let mut matched_any = false;
        let mut intersection: Option<Vec<String>> = None;

        for provider in providers {
            let found = self
                .lookup_in_provider(full_id, provider)
                .or_else(|| unprefixed.and_then(|rest| self.lookup_in_provider(rest, provider)));
            let Some(lookup) = found else {
                continue;
            };
            matched_any = true;
            match lookup {
                ThinkingLookup::NoThinking => return Some(ThinkingLookup::NoThinking),
                ThinkingLookup::WithLevels(levels) => {
                    intersection = Some(match intersection {
                        None => levels,
                        Some(prev) => intersect_levels(&prev, &levels),
                    });
                }
                ThinkingLookup::Unknown => {}
            }
        }

        if !matched_any {
            return None;
        }
        match intersection {
            Some(levels) if !levels.is_empty() => Some(ThinkingLookup::WithLevels(levels)),
            _ => Some(ThinkingLookup::NoThinking),
        }
    }

    fn lookup_in_provider(&self, id: &str, provider: &str) -> Option<ThinkingLookup> {
        for &section in provider_to_sections(provider) {
            if let Some(entries) = self.by_section.get(section)
                && let Some(record) = entries.get(id)
            {
                return Some(record_to_lookup(record));
            }
        }
        None
    }
}

fn record_to_lookup(record: &Option<Vec<String>>) -> ThinkingLookup {
    match record {
        Some(levels) if !levels.is_empty() => ThinkingLookup::WithLevels(levels.clone()),
        _ => ThinkingLookup::NoThinking,
    }
}

fn provider_to_sections(provider: &str) -> &'static [&'static str] {
    match provider.trim().to_ascii_lowercase().as_str() {
        "codex-free" => &["codex-free", "codex-plus", "codex-team", "codex-pro"],
        "codex-plus" => &["codex-plus", "codex-team", "codex-pro", "codex-free"],
        "codex-team" => &["codex-team", "codex-pro", "codex-plus", "codex-free"],
        "codex" | "codex-pro" => &["codex-pro", "codex-plus", "codex-team", "codex-free"],
        "claude" | "anthropic" => &["claude"],
        "gemini" | "gemini-interactions" => &["gemini"],
        "gemini-cli" => &["gemini-cli"],
        "vertex" | "vertex-compat" => &["vertex"],
        "aistudio" | "ai-studio" => &["aistudio"],
        "copilot" | "github-copilot" => &["copilot"],
        "xai" | "x-ai" | "grok" => &["xai"],
        "kimi" | "kimi-ai" | "kimi.ai" | "kimi.com" | "moonshot" => &["kimi"],
        "antigravity" => &["antigravity"],
        "meta" | "muse" => &["meta"],
        "google-ultra" => &["google-ultra"],
        "devin" => &["devin"],
        _ => &[],
    }
}

fn intersect_levels(a: &[String], b: &[String]) -> Vec<String> {
    let b_set: HashSet<&str> = b.iter().map(String::as_str).collect();
    CANONICAL_THINKING_LEVELS
        .iter()
        .filter(|&&lvl| a.iter().any(|x| x == lvl) && b_set.contains(lvl))
        .map(|&lvl| lvl.to_string())
        .collect()
}

fn split_paren_suffix(raw: &str) -> (&str, Option<&str>) {
    let bare = strip_models_prefix(raw).trim();
    if let Some(open) = bare.rfind('(')
        && bare.ends_with(')')
        && open > 0
    {
        let inner = bare[open + 1..bare.len() - 1].trim();
        if !inner.is_empty() {
            return (bare[..open].trim(), Some(inner));
        }
    }
    (bare, None)
}

fn is_paren_thinking_directive(raw_suffix: &str) -> bool {
    let lower = raw_suffix.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "none" | "auto" | "-1" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
    ) {
        return true;
    }
    lower.parse::<u64>().is_ok()
}

fn has_disabled_thinking_paren_suffix(model_id: &str) -> bool {
    let (_, Some(suffix)) = split_paren_suffix(model_id) else {
        return false;
    };
    let lower = suffix.trim().to_ascii_lowercase();
    lower == "none" || lower.parse::<u64>().is_ok_and(|n| n == 0)
}

fn normalize_lookup_id(model_id: &str) -> String {
    let (base, suffix) = split_paren_suffix(model_id);
    if suffix.is_some_and(is_paren_thinking_directive) {
        base.to_ascii_lowercase()
    } else {
        strip_models_prefix(model_id).trim().to_ascii_lowercase()
    }
}

/// Returns `true` when `model_id` already pins a specific thinking level or budget via either
/// a dash suffix (`-minimal`..`-max`) or a parenthesized CPA thinking suffix (`(high)`, `(none)`, `(8192)`).
pub fn has_effort_suffix(model_id: &str) -> bool {
    let (_, paren) = split_paren_suffix(model_id);
    if paren.is_some_and(is_paren_thinking_directive) {
        return true;
    }
    let lower = normalize_lookup_id(model_id);
    let Some((prefix, tail)) = lower.rsplit_once('-') else {
        return false;
    };
    !prefix.is_empty() && CANONICAL_THINKING_LEVELS.contains(&tail)
}

/// Converts a `models.json` `ThinkingSpec` (either explicit discrete `levels` or budget-only
/// `min`/`max`) into canonical Antigravity/CLIProxyAPI thinking levels (`minimal`..`max`).
///
/// Matches `CLIProxyAPI/internal/client/musecode/models.go::resolveReasoningLevels` and
/// `CLIProxyAPI/internal/thinking/convert.go::ConvertLevelToBudget`.
pub fn resolve_thinking_levels(spec: &ThinkingSpec) -> Vec<String> {
    if !spec.levels.is_empty() {
        let present: HashSet<String> = spec
            .levels
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        return CANONICAL_THINKING_LEVELS
            .iter()
            .filter(|&&lvl| present.contains(lvl))
            .map(|&lvl| lvl.to_string())
            .collect();
    }

    if spec.min <= 0 && spec.max <= 0 {
        return Vec::new();
    }

    // Clamp each standard level's canonical budget into [min, max] and deduplicate collisions
    // by keeping the level whose canonical budget is closest to the clamped value.
    let mut by_clamped: HashMap<i64, (&'static str, u64)> = HashMap::new();

    for &(level, raw_budget) in BUDGET_CANDIDATE_LEVELS {
        let mut clamped = raw_budget;
        if spec.min > 0 && clamped < spec.min {
            clamped = spec.min;
        }
        if spec.max > 0 && clamped > spec.max {
            clamped = spec.max;
        }
        let dist = raw_budget.abs_diff(clamped);
        if let Some(prev) = by_clamped.get_mut(&clamped) {
            if dist < prev.1 {
                *prev = (level, dist);
            }
        } else {
            by_clamped.insert(clamped, (level, dist));
        }
    }

    let chosen: HashSet<&str> = by_clamped.values().map(|(lvl, _)| *lvl).collect();
    CANONICAL_THINKING_LEVELS
        .iter()
        .filter(|&&lvl| chosen.contains(lvl))
        .map(|&lvl| lvl.to_string())
        .collect()
}

/// Picks the default thinking level from a resolved canonical list (`medium` → `high` → first).
pub fn select_default_thinking_level(levels: &[String]) -> Option<&str> {
    for pref in ["medium", "high"] {
        if let Some(found) = levels.iter().find(|lvl| lvl.as_str() == pref) {
            return Some(found.as_str());
        }
    }
    levels.first().map(String::as_str)
}

/// Global embedded fallback catalog used by stateless helpers and tests.
pub fn embedded_thinking_catalog() -> &'static ThinkingCatalog {
    static EMBEDDED: OnceLock<ThinkingCatalog> = OnceLock::new();
    EMBEDDED.get_or_init(ThinkingCatalog::from_embedded_snapshot)
}

// ---------------------------------------------------------------------------
// Runtime live-refreshing thinking catalog + provider ownership cache
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CatalogRefreshState {
    in_flight: bool,
    generation: u64,
    last_ok: Option<Instant>,
    last_attempt: Option<Instant>,
    last_error: Option<String>,
    config_source: String,
}

struct CatalogRefreshGuard<'a> {
    lock: &'a Mutex<CatalogRefreshState>,
    condvar: &'a Condvar,
    generation: u64,
    succeeded: bool,
    error: Option<String>,
    config_source: String,
}

impl Drop for CatalogRefreshGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.generation == self.generation {
            let now = Instant::now();
            guard.last_attempt = Some(now);
            guard.config_source = self.config_source.clone();
            if self.succeeded {
                guard.last_ok = Some(now);
                guard.last_error = None;
            } else if let Some(err) = self.error.take() {
                guard.last_error = Some(err);
            }
            guard.in_flight = false;
            self.condvar.notify_all();
        }
    }
}

#[derive(Default)]
struct AuthModelsCache {
    fetched_at: Option<Instant>,
    last_failed: bool,
    providers_by_model: Arc<HashMap<String, Vec<String>>>,
}

/// Lock-partitioned runtime cache for CPA `models.json` thinking metadata and `host.auth.models`.
pub struct ThinkingCatalogCache {
    catalog: RwLock<Arc<ThinkingCatalog>>,
    refresh: (Mutex<CatalogRefreshState>, Condvar),
    auth_models: Mutex<AuthModelsCache>,
}

impl Default for ThinkingCatalogCache {
    fn default() -> Self {
        Self {
            catalog: RwLock::new(Arc::new(embedded_thinking_catalog().clone())),
            refresh: (Mutex::new(CatalogRefreshState::default()), Condvar::new()),
            auth_models: Mutex::new(AuthModelsCache::default()),
        }
    }
}

impl ThinkingCatalogCache {
    pub fn snapshot(&self) -> Arc<ThinkingCatalog> {
        match self.catalog.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    fn write_catalog(&self, next: Arc<ThinkingCatalog>) {
        match self.catalog.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }

    pub fn invalidate(&self) {
        {
            let mut guard = self.refresh.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.generation = guard.generation.wrapping_add(1);
            guard.in_flight = false;
            guard.last_ok = None;
            guard.last_attempt = None;
            guard.last_error = None;
            self.refresh.1.notify_all();
        }
        {
            let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
            guard.fetched_at = None;
            guard.last_failed = false;
        }
    }

    pub fn reset(&self) {
        {
            let mut guard = self.refresh.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.generation = guard.generation.wrapping_add(1);
            guard.in_flight = false;
            guard.last_ok = None;
            guard.last_attempt = None;
            guard.last_error = None;
            guard.config_source.clear();
            self.refresh.1.notify_all();
        }
        self.write_catalog(Arc::new(embedded_thinking_catalog().clone()));
        {
            let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
            guard.providers_by_model = Arc::new(HashMap::new());
            guard.fetched_at = None;
            guard.last_failed = false;
        }
    }

    /// Returns a fresh-enough `(ThinkingCatalog, providers_by_model)` pair for `/v1beta/models`
    /// enrichment, performing bounded single-flight live refresh via `host.http.do` when stale.
    pub fn resolve_for_model_list(
        &self,
        cfg: &PluginConfig,
        force_refresh: bool,
    ) -> (Arc<ThinkingCatalog>, Arc<HashMap<String, Vec<String>>>) {
        self.maybe_refresh_catalog(cfg, force_refresh);
        let providers = self.resolve_auth_providers(force_refresh);
        (self.snapshot(), providers)
    }

    pub fn status_json(&self) -> Value {
        let cat = self.snapshot();
        let (last_ok_age_sec, last_error) = {
            let guard = self.refresh.0.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.last_ok.map(|t| t.elapsed().as_secs()),
                guard.last_error.clone(),
            )
        };
        let auth_model_count = self
            .auth_models
            .lock()
            .map(|g| g.providers_by_model.len())
            .unwrap_or(0);
        json!({
            "source": cat.source(),
            "models_indexed": cat.models_indexed(),
            "models_with_levels": cat.models_with_levels(),
            "auth_models_mapped": auth_model_count,
            "last_refresh_age_sec": last_ok_age_sec,
            "last_error": last_error,
        })
    }

    fn maybe_refresh_catalog(&self, cfg: &PluginConfig, force_refresh: bool) {
        let source_cfg = cfg.thinking_catalog_url.trim();
        if source_cfg.eq_ignore_ascii_case("disabled") {
            let needs_revert = self.snapshot().source() != "embedded";
            if needs_revert {
                self.write_catalog(Arc::new(embedded_thinking_catalog().clone()));
            }
            let mut guard = self.refresh.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.config_source = source_cfg.to_string();
            guard.last_ok = None;
            guard.last_error = None;
            return;
        }
        let is_local_file = is_local_catalog_path(source_cfg);
        if !is_local_file && !has_host_api() {
            return;
        }

        let ttl = Duration::from_secs(cfg.thinking_catalog_refresh_sec.max(60));
        let (lock, condvar) = &self.refresh;
        let start_gen = {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let source_changed = guard.config_source != source_cfg;
            let fresh = !force_refresh
                && !source_changed
                && guard.last_ok.is_some_and(|t| t.elapsed() < ttl);
            if fresh {
                return;
            }
            let in_backoff = !force_refresh
                && !source_changed
                && guard
                    .last_attempt
                    .is_some_and(|t| t.elapsed() < CATALOG_FAILURE_BACKOFF);
            if in_backoff {
                return;
            }
            if guard.in_flight {
                if force_refresh {
                    let deadline = Instant::now() + CATALOG_COLD_WAIT;
                    while guard.in_flight {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let (next, res) = condvar
                            .wait_timeout(guard, rem)
                            .unwrap_or_else(|e| e.into_inner());
                        guard = next;
                        if res.timed_out() {
                            break;
                        }
                    }
                }
                return;
            }
            guard.in_flight = true;
            guard.generation
        };

        let mut refresh_guard = CatalogRefreshGuard {
            lock,
            condvar,
            generation: start_gen,
            succeeded: false,
            error: None,
            config_source: source_cfg.to_string(),
        };

        let fetched = if is_local_file {
            load_catalog_from_file(Path::new(source_cfg))
        } else {
            fetch_catalog_via_host_http(source_cfg)
        };

        match fetched {
            Ok(next_catalog) => {
                // Only publish if no reconfigure/reset invalidated this refresh generation.
                let still_current = lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .generation
                    == start_gen;
                if still_current {
                    let count = next_catalog.models_with_levels();
                    let source = next_catalog.source().to_string();
                    self.write_catalog(Arc::new(next_catalog));
                    refresh_guard.succeeded = true;
                    host_log(
                        "info",
                        "refreshed thinking levels catalog from CLIProxyAPI models.json",
                        Some(json!({
                            "source": source,
                            "models_with_levels": count,
                        })),
                    );
                }
            }
            Err(err) => {
                refresh_guard.error = Some(err.clone());
                host_log(
                    "warn",
                    "failed refreshing live models.json thinking catalog; keeping cached snapshot",
                    Some(json!({ "error": err })),
                );
            }
        }
    }

    fn resolve_auth_providers(&self, force_refresh: bool) -> Arc<HashMap<String, Vec<String>>> {
        if !has_host_api() {
            return Arc::new(HashMap::new());
        }
        {
            let guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
            let ttl = if guard.last_failed {
                AUTH_MODELS_ERROR_BACKOFF
            } else {
                AUTH_MODELS_CACHE_TTL
            };
            if !force_refresh && guard.fetched_at.is_some_and(|t| t.elapsed() < ttl) {
                return Arc::clone(&guard.providers_by_model);
            }
        }

        let fetched = match host_call_json::<HostAuthModelsRequest, HostAuthModelsResponse>(
            METHOD_HOST_AUTH_MODELS,
            &HostAuthModelsRequest {},
        ) {
            Ok(resp) => build_providers_by_model(&resp),
            Err(_) => {
                let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
                guard.fetched_at = Some(Instant::now());
                guard.last_failed = true;
                return Arc::clone(&guard.providers_by_model);
            }
        };

        let shared = Arc::new(fetched);
        let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
        guard.providers_by_model = Arc::clone(&shared);
        guard.fetched_at = Some(Instant::now());
        guard.last_failed = false;
        shared
    }
}

fn build_providers_by_model(resp: &HostAuthModelsResponse) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for cred in &resp.credentials {
        let provider = cred.provider.trim().to_ascii_lowercase();
        if provider.is_empty() {
            continue;
        }
        for model in &cred.models {
            let key = normalize_lookup_id(model);
            if key.is_empty() {
                continue;
            }
            let entry = map.entry(key).or_default();
            if !entry.contains(&provider) {
                entry.push(provider.clone());
            }
        }
    }
    map
}

fn is_local_catalog_path(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    !lower.is_empty() && !lower.starts_with("http://") && !lower.starts_with("https://")
}

fn load_catalog_from_file(path: &Path) -> Result<ThinkingCatalog, String> {
    let primary = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if primary.len() > MAX_CATALOG_BYTES {
        return Err(format!("catalog file exceeded {MAX_CATALOG_BYTES} bytes"));
    }
    let devin = path
        .parent()
        .map(|dir| dir.join("devin_models.json"))
        .and_then(|p| fs::read(p).ok())
        .filter(|b| b.len() <= MAX_CATALOG_BYTES);
    ThinkingCatalog::from_json_slices_with_embedded_devin_fallback(
        &primary,
        devin.as_deref(),
        format!("file:{}", path.display()),
    )
}

fn host_http_get(url: &str) -> Result<Vec<u8>, String> {
    let mut headers: HeaderMap = BTreeMap::new();
    headers.insert("Accept".to_string(), vec!["application/json".to_string()]);
    let req = HostHttpRequest {
        method: "GET",
        url,
        headers: Some(headers),
    };
    let resp: HostHttpResponse = host_call_json(METHOD_HOST_HTTP_DO, &req)?;
    if !(200..300).contains(&resp.status_code) {
        return Err(format!("HTTP {} from {url}", resp.status_code));
    }
    if resp.body.is_empty() {
        return Err(format!("empty response body from {url}"));
    }
    if resp.body.len() > MAX_CATALOG_BYTES {
        return Err(format!("catalog exceeded {MAX_CATALOG_BYTES} bytes from {url}"));
    }
    Ok(resp.body)
}

fn fetch_catalog_via_host_http(custom_url: &str) -> Result<ThinkingCatalog, String> {
    let primary_urls: Vec<&str> = if custom_url.is_empty() {
        DEFAULT_MODELS_URLS.to_vec()
    } else {
        vec![custom_url]
    };

    let mut last_err = String::from("no catalog URL configured");
    let mut primary_payload: Option<(Vec<u8>, String)> = None;
    for url in primary_urls {
        match host_http_get(url) {
            Ok(bytes) => {
                primary_payload = Some((bytes, url.to_string()));
                break;
            }
            Err(err) => last_err = err,
        }
    }
    let Some((primary_bytes, source_url)) = primary_payload else {
        return Err(last_err);
    };

    let devin_bytes = if custom_url.is_empty() {
        DEFAULT_DEVIN_MODELS_URLS
            .iter()
            .find_map(|url| host_http_get(url).ok())
    } else {
        None
    };

    ThinkingCatalog::from_json_slices_with_embedded_devin_fallback(
        &primary_bytes,
        devin_bytes.as_deref(),
        source_url,
    )
}

// ---------------------------------------------------------------------------
// `/v1beta/models` entry enrichment
// ---------------------------------------------------------------------------

pub fn strip_models_prefix(name: &str) -> &str {
    let trimmed = name.trim();
    trimmed
        .strip_prefix("models/")
        .or_else(|| trimmed.strip_prefix("publishers/google/models/"))
        .unwrap_or(trimmed)
}

fn is_o_series_reasoning_model(lower: &str) -> bool {
    matches!(lower, "o1" | "o3" | "o4")
        || lower.starts_with("o1-")
        || lower.starts_with("o3-")
        || lower.starts_with("o4-")
}

/// Infers Google Gemini `thinking` capability boolean from a model ID when the model is absent
/// from CLIProxyAPI's `models.json` catalog.
pub fn infer_thinking_support(model_id: &str) -> bool {
    if has_disabled_thinking_paren_suffix(model_id) {
        return false;
    }
    let norm = normalize_lookup_id(model_id);
    let lower = norm
        .split_once('/')
        .map(|(_, rest)| rest)
        .filter(|rest| !rest.is_empty())
        .unwrap_or(norm.as_str());
    if lower.contains("embed")
        || lower.contains("imagen")
        || lower.contains("veo")
        || lower.contains("tts")
        || lower.contains("whisper")
        || lower.contains("non-thinking")
        || lower.starts_with("gpt-oss-")
    {
        return false;
    }
    // Check explicit thinking/reasoner markers before legacy generation exclusions
    // so e.g. `gemini-2.0-flash-thinking-exp` is classified as thinking-capable.
    if lower.contains("thinking") || lower.contains("reasoner") {
        return true;
    }
    if lower.starts_with("gemini-2.0-")
        || lower.starts_with("gemini-1.5-")
        || lower.starts_with("gemini-1.0-")
    {
        return false;
    }
    lower.starts_with("gemini-2.5-")
        || lower.starts_with("gemini-3")
        || lower.starts_with("gemini-4")
        || lower.starts_with("claude-sonnet-4")
        || lower.starts_with("claude-opus-4")
        || lower.starts_with("claude-sonnet-5")
        || lower.starts_with("claude-opus-5")
        || lower.starts_with("claude-haiku-4.5")
        || lower.starts_with("claude-haiku-4-5")
        || lower.starts_with("claude-haiku-5")
        || lower.starts_with("claude-fable-")
        || lower.starts_with("gpt-5")
        || lower.starts_with("gpt-6")
        || lower.starts_with("grok-4")
        || lower.starts_with("kimi-k")
        || is_o_series_reasoning_model(lower)
        || lower.starts_with("qwq")
        || lower.contains("-r1")
}

/// Set `thinking` boolean only when absent (or when upgrading an explicit boolean `false` -> `true`
/// for a catalog-verified thinking model), preserving any structured object `"thinking": { ... }`.
fn set_thinking_bool_preserving_object(obj: &mut Map<String, Value>, value: bool, upgrade_false: bool) -> bool {
    match obj.get("thinking") {
        Some(Value::Object(_)) => false,
        Some(Value::Bool(cur)) => {
            if upgrade_false && value && !*cur {
                obj.insert("thinking".to_string(), Value::Bool(true));
                true
            } else {
                false
            }
        }
        _ => {
            obj.insert("thinking".to_string(), Value::Bool(value));
            true
        }
    }
}

fn supported_levels_missing_or_empty(obj: &Map<String, Value>) -> bool {
    match obj.get("supportedThinkingLevels") {
        None | Some(Value::Null) => true,
        Some(Value::Array(arr)) => arr.is_empty(),
        _ => false,
    }
}

/// Enriches a single Gemini `/v1beta/models` model entry in-place using `catalog` and optional
/// active provider ownership from `host.auth.models`.
pub fn enrich_gemini_model_entry_with_catalog(
    obj: &mut Map<String, Value>,
    inject_thinking: bool,
    catalog: &ThinkingCatalog,
    providers_by_model: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    let raw_name = obj
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| obj.get("id").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    let bare_id = strip_models_prefix(&raw_name);
    if bare_id.is_empty() {
        return false;
    }

    let canonical_name = format!("models/{bare_id}");
    let mut changed = false;

    if obj.get("name").and_then(Value::as_str) != Some(canonical_name.as_str()) {
        obj.insert("name".to_string(), Value::String(canonical_name));
        changed = true;
    }

    let is_embedding = bare_id.to_ascii_lowercase().contains("embed");
    if is_embedding {
        let missing = obj
            .get("supportedGenerationMethods")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if missing {
            obj.insert(
                "supportedGenerationMethods".to_string(),
                json!(EMBED_METHODS),
            );
            changed = true;
        }
    } else {
        let needs_methods = obj
            .get("supportedGenerationMethods")
            .and_then(Value::as_array)
            .is_none_or(|arr| {
                arr.is_empty()
                    || (arr.len() == 1
                        && arr[0]
                            .as_str()
                            .is_some_and(|m| m.eq_ignore_ascii_case("generateContent")))
            });
        if needs_methods {
            obj.insert(
                "supportedGenerationMethods".to_string(),
                json!(DEFAULT_METHODS),
            );
            changed = true;
        }
    }

    if inject_thinking {
        if has_disabled_thinking_paren_suffix(bare_id) {
            if set_thinking_bool_preserving_object(obj, false, false) {
                changed = true;
            }
            return changed;
        }

        let lookup_key = normalize_lookup_id(bare_id);
        let active_providers = providers_by_model
            .and_then(|map| map.get(&lookup_key))
            .map(Vec::as_slice);
        let lookup = catalog.lookup(bare_id, active_providers);

        match lookup {
            ThinkingLookup::WithLevels(levels) => {
                if set_thinking_bool_preserving_object(obj, true, true) {
                    changed = true;
                }
                if !has_effort_suffix(bare_id) && levels.len() >= 2 {
                    if supported_levels_missing_or_empty(obj) {
                        obj.insert("supportedThinkingLevels".to_string(), json!(levels));
                        changed = true;
                    }
                    if let Some(def) = select_default_thinking_level(&levels)
                        && obj
                            .get("defaultThinkingLevel")
                            .and_then(Value::as_str)
                            .is_none_or(|s| s.trim().is_empty())
                    {
                        obj.insert(
                            "defaultThinkingLevel".to_string(),
                            Value::String(def.to_string()),
                        );
                        changed = true;
                    }
                }
            }
            ThinkingLookup::NoThinking => {
                if set_thinking_bool_preserving_object(obj, false, false) {
                    changed = true;
                }
            }
            ThinkingLookup::Unknown => {
                if set_thinking_bool_preserving_object(obj, infer_thinking_support(bare_id), false) {
                    changed = true;
                }
            }
        }
    }

    changed
}

/// Rewrites a `/v1beta/models` (or single `/v1beta/models/{id}`) JSON payload in place using
/// the embedded thinking catalog snapshot. Returns `None` when nothing changed.
#[cfg(test)]
pub fn rewrite_model_list_bytes(
    body: &[u8],
    cfg: &PluginConfig,
) -> Option<ResponseInterceptResponse> {
    rewrite_model_list_bytes_with_catalog(body, cfg, embedded_thinking_catalog(), None)
}

/// Rewrites a `/v1beta/models` (or single `/v1beta/models/{id}`) JSON payload in place using
/// the provided `catalog` and optional active provider map. Returns `None` when nothing changed.
pub fn rewrite_model_list_bytes_with_catalog(
    body: &[u8],
    cfg: &PluginConfig,
    catalog: &ThinkingCatalog,
    providers_by_model: Option<&HashMap<String, Vec<String>>>,
) -> Option<ResponseInterceptResponse> {
    if body.is_empty() {
        return None;
    }

    let mut parsed: Value = serde_json::from_slice(body).ok()?;
    let mut changed = false;

    if let Some(models) = parsed.get_mut("models").and_then(Value::as_array_mut) {
        for item in models.iter_mut() {
            if let Some(obj) = item.as_object_mut()
                && enrich_gemini_model_entry_with_catalog(
                    obj,
                    cfg.inject_thinking_metadata,
                    catalog,
                    providers_by_model,
                )
            {
                changed = true;
            }
        }
    } else if let Some(obj) = parsed.as_object_mut()
        && obj.contains_key("name")
        && enrich_gemini_model_entry_with_catalog(
            obj,
            cfg.inject_thinking_metadata,
            catalog,
            providers_by_model,
        )
    {
        changed = true;
    }

    if !changed {
        return None;
    }

    let encoded = serde_json::to_vec(&parsed).ok()?;
    Some(ResponseInterceptResponse {
        body: Some(encoded),
    })
}
