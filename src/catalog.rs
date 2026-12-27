//! Gemini `/v1beta/models` catalog enrichment (`thinking`, `supportedThinkingLevels`,
//! `defaultThinkingLevel`, and CPA Home metadata backfill).
//!
//! Model metadata and thinking-level capabilities are sourced primarily from CLIProxyAPI's live
//! `host.model.catalog` callback, backed by an embedded offline `models.json` (+ `devin_models.json`)
//! snapshot — with zero outbound `host.http.do` fetches on `/v1beta/models` when
//! `thinking_catalog_url` is left empty. Users who explicitly configure `thinking_catalog_url`
//! (an `https://` URL on a public host or a canonical local `.json` file) get cached refreshes.
//! Budget-only thinking models (`min`/`max`) are converted into discrete levels using the exact
//! same budget-clamping rules as CLIProxyAPI. Models absent from CPA's catalog or explicitly
//! lacking thinking support never receive `supportedThinkingLevels`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::{Host, Url};

use crate::abi::{
    HeaderMap, HostAuthModelsRequest, HostAuthModelsResponse, HostHttpRequest,
    HostModelCatalogEntry, HostModelCatalogRequest, HostModelCatalogResponse,
    METHOD_HOST_AUTH_MODELS, METHOD_HOST_MODEL_CATALOG, ResponseInterceptResponse, has_host_api,
    host_call_json, host_http_do_raw, host_log,
};
use crate::config::PluginConfig;

const DEFAULT_METHODS: &[&str] = &["generateContent", "streamGenerateContent", "countTokens"];
const EMBED_METHODS: &[&str] = &["embedContent"];

const EMBEDDED_MODELS_SNAPSHOT: &str = include_str!("models_snapshot.json");

const CATALOG_FAILURE_BACKOFF: Duration = Duration::from_secs(60);
const CATALOG_COLD_WAIT: Duration = Duration::from_millis(2_500);
const AUTH_MODELS_CACHE_TTL: Duration = Duration::from_secs(60);
const AUTH_MODELS_ERROR_BACKOFF: Duration = Duration::from_secs(15);
const HOST_CATALOG_CACHE_TTL: Duration = Duration::from_secs(60);
const HOST_CATALOG_ERROR_BACKOFF: Duration = Duration::from_secs(15);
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

/// Outcome of looking up a model ID in `host.model.catalog` or CLIProxyAPI's `models.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThinkingLookup {
    /// Model is known and supports thinking with these canonical levels.
    WithLevels(Vec<String>),
    /// Model is known to support thinking (e.g. single fixed level or dynamic budget without discrete dropdown).
    BooleanTrue,
    /// Model is known and explicitly has no thinking support (`thinking: null`).
    NoThinking,
    /// Model is not listed (e.g. unknown custom model).
    Unknown,
}

#[derive(Debug, Clone, Default)]
struct HostCatalogMetadata {
    display_name: Option<String>,
    version: Option<String>,
    description: Option<String>,
    input_token_limit: Option<i64>,
    output_token_limit: Option<i64>,
    supported_generation_methods: Vec<String>,
    supported_parameters: Vec<String>,
    supported_input_modalities: Vec<String>,
    supported_output_modalities: Vec<String>,
    supports_web_search: bool,
    supports_decisions: bool,
}

impl HostCatalogMetadata {
    fn from_entry(entry: &HostModelCatalogEntry) -> Self {
        let non_empty = |s: &str| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };
        let clean_vec = |items: &[String]| -> Vec<String> {
            items
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let input_token_limit = if entry.input_token_limit > 0 {
            Some(entry.input_token_limit)
        } else if entry.max_context_length > 0 {
            Some(entry.max_context_length)
        } else if entry.context_length > 0 {
            Some(entry.context_length)
        } else {
            None
        };
        let output_token_limit = if entry.output_token_limit > 0 {
            Some(entry.output_token_limit)
        } else if entry.max_completion_tokens > 0 {
            Some(entry.max_completion_tokens)
        } else {
            None
        };
        Self {
            display_name: non_empty(&entry.display_name),
            version: non_empty(&entry.version),
            description: non_empty(&entry.description),
            input_token_limit,
            output_token_limit,
            supported_generation_methods: clean_vec(&entry.supported_generation_methods),
            supported_parameters: clean_vec(&entry.supported_parameters),
            supported_input_modalities: clean_vec(&entry.supported_input_modalities),
            supported_output_modalities: clean_vec(&entry.supported_output_modalities),
            supports_web_search: entry.supports_web_search.unwrap_or(false),
            supports_decisions: entry.supports_decisions.unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone)]
struct HostCatalogRecord {
    providers: Vec<String>,
    levels: Option<Vec<String>>,
    supports_thinking: bool,
    meta: HostCatalogMetadata,
}

pub type ProvidersByModelMap = HashMap<String, Vec<String>>;
pub type ResolvedModelListCatalog = (
    Arc<ThinkingCatalog>,
    Arc<ProvidersByModelMap>,
    Arc<HostCatalogSnapshot>,
);

#[derive(Debug, Clone, Default)]
pub struct HostCatalogSnapshot {
    /// `model_id_lower -> Vec<HostCatalogRecord>` carrying thinking flags and full model metadata.
    by_model_id: HashMap<String, Vec<HostCatalogRecord>>,
    /// `entry_name_lower -> unique canonical IDs` (only where `entry.name` differs from `entry.id`).
    by_entry_name: HashMap<String, Vec<String>>,
    /// `display_name_lower -> unique canonical IDs` (only where `entry.display_name` differs from `entry.id`).
    by_display_name: HashMap<String, Vec<String>>,
    pub model_count: usize,
    pub thinking_count: usize,
}

fn push_unique_alias(
    map: &mut HashMap<String, Vec<String>>,
    raw_alias: &str,
    canonical_id: &str,
    id_lower: &str,
) {
    let alias = strip_models_prefix(raw_alias).trim().to_ascii_lowercase();
    if alias.is_empty() || alias == id_lower {
        return;
    }
    let list = map.entry(alias).or_default();
    if !list.iter().any(|existing| existing.eq_ignore_ascii_case(canonical_id)) {
        list.push(canonical_id.to_string());
    }
}

impl HostCatalogSnapshot {
    pub fn from_entries(entries: &[HostModelCatalogEntry]) -> Self {
        let mut by_model_id: HashMap<String, Vec<HostCatalogRecord>> = HashMap::new();
        let mut by_entry_name: HashMap<String, Vec<String>> = HashMap::new();
        let mut by_display_name: HashMap<String, Vec<String>> = HashMap::new();
        let mut thinking_ids: HashSet<String> = HashSet::new();
        let mut all_ids: HashSet<String> = HashSet::new();

        for entry in entries {
            // Preserve parenthesized thinking directives (e.g. `model(none)`, `model(high)`)
            // in the host catalog key so they never collide with the base model entry.
            let canonical_id = strip_models_prefix(&entry.id).trim();
            let id = canonical_id.to_ascii_lowercase();
            if id.is_empty() {
                continue;
            }
            push_unique_alias(&mut by_entry_name, &entry.name, canonical_id, &id);
            push_unique_alias(&mut by_display_name, &entry.display_name, canonical_id, &id);
            all_ids.insert(id.clone());
            let (levels_opt, is_thinking) = match entry.thinking.as_ref() {
                Some(t) => {
                    let spec = ThinkingSpec {
                        levels: t.levels.clone(),
                        min: t.min,
                        max: t.max,
                    };
                    let levels = resolve_thinking_levels(&spec);
                    let supports = !levels.is_empty()
                        || t.min > 0
                        || t.max > 0
                        || t.dynamic_allowed
                        || t.zero_allowed;
                    let lvls = if levels.is_empty() { None } else { Some(levels) };
                    (lvls, supports)
                }
                None => (None, false),
            };
            if is_thinking {
                thinking_ids.insert(id.clone());
            }
            let providers: Vec<String> = entry
                .providers
                .iter()
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect();
            let meta = HostCatalogMetadata::from_entry(entry);
            by_model_id.entry(id).or_default().push(HostCatalogRecord {
                providers,
                levels: levels_opt,
                supports_thinking: is_thinking,
                meta,
            });
        }

        Self {
            by_model_id,
            by_entry_name,
            by_display_name,
            model_count: all_ids.len(),
            thinking_count: thinking_ids.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.by_model_id.is_empty()
    }

    /// Resolves a non-ID `/v1beta/models` `name` (emitted when a CPA provider puts a human
    /// label in `ModelInfo.Name` / `DisplayName`) back to its unique canonical `ModelInfo.ID`.
    /// Never rewrites real model IDs or ambiguous aliases shared by distinct IDs.
    pub fn resolve_canonical_id(
        &self,
        raw_name: &str,
        entry_display_name: Option<&str>,
    ) -> Option<String> {
        let trimmed = strip_models_prefix(raw_name).trim();
        let raw_clean = trimmed.to_ascii_lowercase();
        if raw_clean.is_empty() || self.by_model_id.contains_key(&raw_clean) {
            return None;
        }
        if let Some(ids) = self.by_entry_name.get(&raw_clean) {
            return (ids.len() == 1).then(|| ids[0].clone());
        }
        let matches_display = entry_display_name
            .map(str::trim)
            .is_some_and(|dn| !dn.is_empty() && dn.eq_ignore_ascii_case(trimmed));
        if matches_display && let Some(ids) = self.by_display_name.get(&raw_clean) {
            return (ids.len() == 1).then(|| ids[0].clone());
        }
        None
    }

    pub fn lookup(&self, model_id: &str, active_providers: Option<&[String]>) -> ThinkingLookup {
        let raw_clean = strip_models_prefix(model_id).trim().to_ascii_lowercase();
        if raw_clean.is_empty() {
            return ThinkingLookup::Unknown;
        }
        let entries = match self.by_model_id.get(&raw_clean) {
            Some(list) if !list.is_empty() => list,
            _ => return ThinkingLookup::Unknown,
        };

        let mut matched_any = false;
        let mut intersection: Option<Vec<String>> = None;

        for rec in entries {
            if !record_matches_providers(&rec.providers, active_providers) {
                continue;
            }
            matched_any = true;
            if !rec.supports_thinking {
                return ThinkingLookup::NoThinking;
            }
            if let Some(levels) = &rec.levels
                && !levels.is_empty()
            {
                intersection = Some(match intersection {
                    None => levels.clone(),
                    Some(prev) => intersect_levels(&prev, levels),
                });
            }
        }

        if !matched_any {
            return ThinkingLookup::Unknown;
        }
        match intersection {
            Some(levels) if levels.len() >= 2 => ThinkingLookup::WithLevels(levels),
            Some(levels) if levels.is_empty() => ThinkingLookup::NoThinking,
            _ => ThinkingLookup::BooleanTrue,
        }
    }

    fn lookup_metadata(
        &self,
        model_id: &str,
        active_providers: Option<&[String]>,
    ) -> Option<HostCatalogMetadata> {
        let raw_clean = strip_models_prefix(model_id).trim().to_ascii_lowercase();
        if raw_clean.is_empty() {
            return None;
        }
        let entries = self.by_model_id.get(&raw_clean)?;
        let mut matched_any = false;
        let mut merged = HostCatalogMetadata {
            supports_web_search: true,
            supports_decisions: true,
            ..HostCatalogMetadata::default()
        };
        for rec in entries {
            if !record_matches_providers(&rec.providers, active_providers) {
                continue;
            }
            matched_any = true;
            if merged.display_name.is_none() {
                merged.display_name = rec.meta.display_name.clone();
            }
            if merged.version.is_none() {
                merged.version = rec.meta.version.clone();
            }
            if merged.description.is_none() {
                merged.description = rec.meta.description.clone();
            }
            if merged.input_token_limit.is_none() {
                merged.input_token_limit = rec.meta.input_token_limit;
            }
            if merged.output_token_limit.is_none() {
                merged.output_token_limit = rec.meta.output_token_limit;
            }
            if merged.supported_generation_methods.is_empty() {
                merged.supported_generation_methods =
                    rec.meta.supported_generation_methods.clone();
            }
            if merged.supported_parameters.is_empty() {
                merged.supported_parameters = rec.meta.supported_parameters.clone();
            }
            if merged.supported_input_modalities.is_empty() {
                merged.supported_input_modalities = rec.meta.supported_input_modalities.clone();
            }
            if merged.supported_output_modalities.is_empty() {
                merged.supported_output_modalities = rec.meta.supported_output_modalities.clone();
            }
            // Conservatively intersect boolean capability flags across matching providers.
            merged.supports_web_search &= rec.meta.supports_web_search;
            merged.supports_decisions &= rec.meta.supports_decisions;
        }
        if matched_any { Some(merged) } else { None }
    }

    fn collect_thinking_bases(&self, out: &mut HashSet<String>) {
        for (id, entries) in &self.by_model_id {
            if entries.iter().any(|rec| rec.supports_thinking) {
                out.insert(id.clone());
            }
        }
    }
}

fn record_matches_providers(
    entry_providers: &[String],
    active_providers: Option<&[String]>,
) -> bool {
    match active_providers {
        Some(active) if !active.is_empty() && !entry_providers.is_empty() => {
            entry_providers.iter().any(|p| active.iter().any(|a| a == p))
        }
        _ => true,
    }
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

    fn collect_thinking_bases(&self, out: &mut HashSet<String>) {
        for (id, record) in &self.by_model_id {
            if record.as_ref().is_some_and(|lvls| !lvls.is_empty()) {
                out.insert(id.clone());
            }
        }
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
            && let Some(record) = self.lookup_in_provider(rest, prefix)
        {
            return record_to_lookup(record);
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
            let Some(record) = found else {
                continue;
            };
            matched_any = true;
            match record {
                Some(levels) if !levels.is_empty() => {
                    intersection = Some(match intersection {
                        None => levels.clone(),
                        Some(prev) => intersect_levels(&prev, levels),
                    });
                }
                _ => return Some(ThinkingLookup::NoThinking),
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

    fn lookup_in_provider(&self, id: &str, provider: &str) -> Option<&Option<Vec<String>>> {
        for &section in provider_to_sections(provider) {
            if let Some(entries) = self.by_section.get(section)
                && let Some(record) = entries.get(id)
            {
                return Some(record);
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
    last_failed_source: Option<String>,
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
            if self.succeeded {
                guard.config_source = self.config_source.clone();
                guard.last_ok = Some(now);
                guard.last_error = None;
                guard.last_failed_source = None;
            } else if let Some(err) = self.error.take() {
                guard.last_error = Some(err);
                guard.last_failed_source = Some(self.config_source.clone());
            }
            guard.in_flight = false;
            self.condvar.notify_all();
        }
    }
}

#[derive(Default)]
struct AuthModelsCache {
    generation: u64,
    in_flight: bool,
    fetched_at: Option<Instant>,
    last_failed: bool,
    providers_by_model: Arc<HashMap<String, Vec<String>>>,
}

#[derive(Default)]
struct HostModelCatalogCache {
    generation: u64,
    in_flight: bool,
    last_ok: Option<Instant>,
    last_attempt: Option<Instant>,
    last_error: Option<String>,
    snapshot: Arc<HostCatalogSnapshot>,
}

/// Lock-partitioned runtime cache for live `host.model.catalog`, CPA `models.json`, and `host.auth.models`.
pub struct ThinkingCatalogCache {
    catalog: RwLock<Arc<ThinkingCatalog>>,
    refresh: (Mutex<CatalogRefreshState>, Condvar),
    auth_models: Mutex<AuthModelsCache>,
    host_catalog: Mutex<HostModelCatalogCache>,
}

impl Default for ThinkingCatalogCache {
    fn default() -> Self {
        Self {
            catalog: RwLock::new(Arc::new(embedded_thinking_catalog().clone())),
            refresh: (Mutex::new(CatalogRefreshState::default()), Condvar::new()),
            auth_models: Mutex::new(AuthModelsCache::default()),
            host_catalog: Mutex::new(HostModelCatalogCache::default()),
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
            guard.last_failed_source = None;
            self.refresh.1.notify_all();
        }
        {
            let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
            guard.generation = guard.generation.wrapping_add(1);
            guard.in_flight = false;
            guard.fetched_at = None;
            guard.last_failed = false;
        }
        {
            let mut guard = self.host_catalog.lock().unwrap_or_else(|e| e.into_inner());
            guard.generation = guard.generation.wrapping_add(1);
            guard.in_flight = false;
            guard.last_ok = None;
            guard.last_attempt = None;
            guard.last_error = None;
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
            guard.last_failed_source = None;
            guard.config_source.clear();
            self.refresh.1.notify_all();
        }
        self.write_catalog(Arc::new(embedded_thinking_catalog().clone()));
        {
            let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
            guard.generation = guard.generation.wrapping_add(1);
            guard.in_flight = false;
            guard.providers_by_model = Arc::new(HashMap::new());
            guard.fetched_at = None;
            guard.last_failed = false;
        }
        {
            let mut guard = self.host_catalog.lock().unwrap_or_else(|e| e.into_inner());
            guard.generation = guard.generation.wrapping_add(1);
            guard.in_flight = false;
            guard.snapshot = Arc::new(HostCatalogSnapshot::default());
            guard.last_ok = None;
            guard.last_attempt = None;
            guard.last_error = None;
        }
    }

    /// Returns `(ThinkingCatalog, providers_by_model, host_catalog_snapshot)` for `/v1beta/models`
    /// enrichment, preferring live `host.model.catalog` (CPA v8.1.36+) with `models.json` fallback.
    pub fn resolve_for_model_list(
        &self,
        cfg: &PluginConfig,
        force_refresh: bool,
    ) -> ResolvedModelListCatalog {
        self.maybe_refresh_catalog(cfg, force_refresh);
        let providers = self.resolve_auth_providers(force_refresh);
        let host_cat = self.resolve_host_catalog(force_refresh);
        (self.snapshot(), providers, host_cat)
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
        let (host_models, host_thinking, host_age, host_err) = self
            .host_catalog
            .lock()
            .map(|g| {
                (
                    g.snapshot.model_count,
                    g.snapshot.thinking_count,
                    g.last_ok.map(|t| t.elapsed().as_secs()),
                    g.last_error.clone(),
                )
            })
            .unwrap_or((0, 0, None, None));
        json!({
            "source": cat.source(),
            "models_indexed": cat.models_indexed(),
            "models_with_levels": cat.models_with_levels(),
            "auth_models_mapped": auth_model_count,
            "last_refresh_age_sec": last_ok_age_sec,
            "last_error": last_error,
            "host_catalog": {
                "models": host_models,
                "thinking_models": host_thinking,
                "last_refresh_age_sec": host_age,
                "last_error": host_err,
            }
        })
    }

    fn maybe_refresh_catalog(&self, cfg: &PluginConfig, force_refresh: bool) {
        let source_cfg = cfg.thinking_catalog_url.trim();
        // Default empty URL and explicit "disabled" rely solely on live `host.model.catalog`
        // plus the embedded snapshot, avoiding blocking outbound `host.http.do` fetches on
        // the `/v1beta/models` hot path.
        if source_cfg.is_empty() || source_cfg.eq_ignore_ascii_case("disabled") {
            let needs_revert = self.snapshot().source() != "embedded";
            if needs_revert {
                self.write_catalog(Arc::new(embedded_thinking_catalog().clone()));
            }
            let mut guard = self.refresh.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.config_source = source_cfg.to_string();
            guard.last_ok = None;
            guard.last_error = None;
            guard.last_failed_source = None;
            return;
        }
        let is_local_file = is_local_catalog_path(source_cfg);
        let url_validation_err = if !is_local_file {
            validate_remote_catalog_url(source_cfg).err()
        } else {
            None
        };
        if url_validation_err.is_none() && !is_local_file && !has_host_api() {
            return;
        }

        let ttl = Duration::from_secs(cfg.thinking_catalog_refresh_sec.clamp(60, 86_400));
        let (lock, condvar) = &self.refresh;
        let start_gen = {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let source_changed = guard.config_source != source_cfg;
            let same_failed_source = guard.last_failed_source.as_deref() == Some(source_cfg);
            let fresh = !force_refresh
                && !source_changed
                && guard.last_ok.is_some_and(|t| t.elapsed() < ttl);
            if fresh {
                return;
            }
            let in_backoff = !force_refresh
                && (same_failed_source || !source_changed)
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

        let fetched = if let Some(err) = url_validation_err {
            Err(err)
        } else if is_local_file {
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
        let start_gen = {
            let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
            let ttl = if guard.last_failed {
                AUTH_MODELS_ERROR_BACKOFF
            } else {
                AUTH_MODELS_CACHE_TTL
            };
            if (!force_refresh && guard.fetched_at.is_some_and(|t| t.elapsed() < ttl))
                || guard.in_flight
            {
                return Arc::clone(&guard.providers_by_model);
            }
            guard.in_flight = true;
            guard.generation
        };

        let fetched = host_call_json::<HostAuthModelsRequest, HostAuthModelsResponse>(
            METHOD_HOST_AUTH_MODELS,
            &HostAuthModelsRequest {},
        );
        let mut guard = self.auth_models.lock().unwrap_or_else(|e| e.into_inner());
        if guard.generation != start_gen {
            return Arc::clone(&guard.providers_by_model);
        }
        guard.in_flight = false;
        guard.fetched_at = Some(Instant::now());
        match fetched {
            Ok(resp) => {
                let shared = Arc::new(build_providers_by_model(&resp));
                guard.providers_by_model = Arc::clone(&shared);
                guard.last_failed = false;
                shared
            }
            Err(_) => {
                guard.last_failed = true;
                Arc::clone(&guard.providers_by_model)
            }
        }
    }

    fn resolve_host_catalog(&self, force_refresh: bool) -> Arc<HostCatalogSnapshot> {
        if !has_host_api() {
            return Arc::new(HostCatalogSnapshot::default());
        }
        let start_gen = {
            let mut guard = self.host_catalog.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = !force_refresh
                && guard
                    .last_ok
                    .is_some_and(|t| t.elapsed() < HOST_CATALOG_CACHE_TTL);
            let in_backoff = !force_refresh
                && guard
                    .last_attempt
                    .is_some_and(|t| t.elapsed() < HOST_CATALOG_ERROR_BACKOFF)
                && guard.last_error.is_some();
            if fresh || in_backoff || guard.in_flight {
                return Arc::clone(&guard.snapshot);
            }
            guard.in_flight = true;
            guard.generation
        };

        let fetched = host_call_json::<HostModelCatalogRequest, HostModelCatalogResponse>(
            METHOD_HOST_MODEL_CATALOG,
            &HostModelCatalogRequest::default(),
        );
        let mut guard = self.host_catalog.lock().unwrap_or_else(|e| e.into_inner());
        if guard.generation != start_gen {
            return Arc::clone(&guard.snapshot);
        }
        guard.in_flight = false;
        let now = Instant::now();
        guard.last_attempt = Some(now);
        match fetched {
            Ok(resp) => {
                let shared = Arc::new(HostCatalogSnapshot::from_entries(&resp.models));
                guard.snapshot = Arc::clone(&shared);
                guard.last_ok = Some(now);
                guard.last_error = None;
                shared
            }
            Err(err) => {
                guard.last_error = Some(err);
                Arc::clone(&guard.snapshot)
            }
        }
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

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(mapped));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xffc0) == 0xfe80
                || (first & 0xfe00) == 0xfc00
        }
    }
}

pub(crate) fn validate_remote_catalog_url(raw: &str) -> Result<(), String> {
    let parsed = Url::parse(raw).map_err(|e| format!("invalid thinking_catalog_url: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(
            "thinking_catalog_url must use https:// (cleartext http:// and other schemes are disallowed)"
                .to_string(),
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("thinking_catalog_url must not contain userinfo".to_string());
    }
    let Some(host) = parsed.host() else {
        return Err("thinking_catalog_url is missing host".to_string());
    };
    match host {
        Host::Ipv4(v4) => {
            if is_disallowed_ip(IpAddr::V4(v4)) {
                return Err(format!("thinking_catalog_url host {v4} is disallowed"));
            }
        }
        Host::Ipv6(v6) => {
            if is_disallowed_ip(IpAddr::V6(v6)) {
                return Err(format!("thinking_catalog_url host [{v6}] is disallowed"));
            }
        }
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
            {
                return Err(format!("thinking_catalog_url host {domain} is disallowed"));
            }
            if let Ok(ip) = lower.parse::<IpAddr>()
                && is_disallowed_ip(ip)
            {
                return Err(format!("thinking_catalog_url host {domain} is disallowed"));
            }
        }
    }
    Ok(())
}

fn has_json_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

pub(crate) fn validate_catalog_url_syntax(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("disabled") {
        return Ok(());
    }
    if trimmed.contains("://") {
        return validate_remote_catalog_url(trimmed);
    }
    if !has_json_extension(Path::new(trimmed)) {
        return Err("local thinking_catalog_url path must end with .json".to_string());
    }
    Ok(())
}

fn is_local_catalog_path(source: &str) -> bool {
    !source.is_empty() && !source.contains("://")
}

fn read_validated_json_file(path: &Path) -> Result<(PathBuf, Vec<u8>), String> {
    if !has_json_extension(path) {
        return Err("local catalog path must end with .json".to_string());
    }
    let link_meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(format!(
            "catalog path {} must be an existing regular non-symlink file",
            path.display()
        ));
    }
    let canon =
        fs::canonicalize(path).map_err(|e| format!("canonicalize {}: {e}", path.display()))?;
    if !has_json_extension(&canon) {
        return Err("canonical catalog path must end with .json".to_string());
    }
    let canon_meta =
        fs::symlink_metadata(&canon).map_err(|e| format!("stat {}: {e}", canon.display()))?;
    if canon_meta.file_type().is_symlink() || !canon_meta.file_type().is_file() {
        return Err(format!(
            "canonical catalog path {} must be a regular non-symlink file",
            canon.display()
        ));
    }
    if canon_meta.len() > MAX_CATALOG_BYTES as u64 {
        return Err(format!("catalog file exceeded {MAX_CATALOG_BYTES} bytes"));
    }
    let file = fs::File::open(&canon).map_err(|e| format!("open {}: {e}", canon.display()))?;
    let mut bytes = Vec::new();
    file.take((MAX_CATALOG_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", canon.display()))?;
    if bytes.len() > MAX_CATALOG_BYTES {
        return Err(format!("catalog file exceeded {MAX_CATALOG_BYTES} bytes"));
    }
    Ok((canon, bytes))
}

fn load_catalog_from_file(path: &Path) -> Result<ThinkingCatalog, String> {
    let (canon, primary) = read_validated_json_file(path)?;
    let devin = canon
        .parent()
        .map(|dir| dir.join("devin_models.json"))
        .and_then(|p| read_validated_json_file(&p).ok())
        .filter(|(devin_canon, _)| devin_canon.parent() == canon.parent())
        .map(|(_, bytes)| bytes);
    ThinkingCatalog::from_json_slices_with_embedded_devin_fallback(
        &primary,
        devin.as_deref(),
        format!("file:{}", canon.display()),
    )
}

fn host_http_get(url: &str) -> Result<Vec<u8>, String> {
    validate_remote_catalog_url(url)?;
    let mut headers: HeaderMap = BTreeMap::new();
    headers.insert("Accept".to_string(), vec!["application/json".to_string()]);
    let req = HostHttpRequest {
        method: "GET",
        url,
        headers: Some(headers),
    };
    let (status_code, body) = host_http_do_raw(&req)?;
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP {status_code} from {url}"));
    }
    if body.is_empty() {
        return Err(format!("empty response body from {url}"));
    }
    if body.len() > MAX_CATALOG_BYTES {
        return Err(format!("catalog exceeded {MAX_CATALOG_BYTES} bytes from {url}"));
    }
    Ok(body)
}

fn fetch_catalog_via_host_http(custom_url: &str) -> Result<ThinkingCatalog, String> {
    let primary_bytes = host_http_get(custom_url)?;
    ThinkingCatalog::from_json_slices_with_embedded_devin_fallback(
        &primary_bytes,
        None,
        custom_url.to_string(),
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

/// Set `thinking` boolean only when absent, when upgrading an explicit `false` -> `true`
/// (`upgrade_false`), or when explicitly downgrading `true` -> `false` (`downgrade_true`,
/// used only for disabled directives like `(none)`/`(0)`). Preserves structured `"thinking": { ... }`.
fn set_thinking_bool_preserving_object(
    obj: &mut Map<String, Value>,
    value: bool,
    upgrade_false: bool,
    downgrade_true: bool,
) -> bool {
    match obj.get("thinking") {
        Some(Value::Object(_)) => false,
        Some(Value::Bool(cur)) => {
            if (upgrade_false && value && !*cur) || (downgrade_true && !value && *cur) {
                obj.insert("thinking".to_string(), Value::Bool(value));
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

/// Returns `true` when stripping effort / `-tiered` / `(...)` modifiers yields a base model ID
/// that is present in `thinking_bases` (dynamically discovered from `host.model.catalog`, the
/// live `/v1beta/models` list, or `models.json` — zero hardcoded model names).
fn inherits_thinking_from_base(bare_id: &str, thinking_bases: &HashSet<String>) -> bool {
    if thinking_bases.is_empty() {
        return false;
    }
    let mut cur = normalize_lookup_id(bare_id);
    let mut stripped_any = cur != strip_models_prefix(bare_id).trim().to_ascii_lowercase();
    loop {
        if stripped_any && thinking_bases.contains(&cur) {
            return true;
        }
        let mut changed = false;
        for level in CANONICAL_THINKING_LEVELS {
            let suffix = format!("-{level}");
            if let Some(base) = cur.strip_suffix(&suffix)
                && !base.is_empty()
            {
                cur = base.to_string();
                stripped_any = true;
                changed = true;
                break;
            }
        }
        if !changed
            && let Some(base) = cur.strip_suffix("-tiered")
            && !base.is_empty()
        {
            cur = base.to_string();
            stripped_any = true;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    false
}

fn entry_already_declares_thinking(obj: &Map<String, Value>) -> bool {
    match obj.get("thinking") {
        Some(Value::Bool(true)) => return true,
        Some(Value::Object(map)) if !map.is_empty() => return true,
        _ => {}
    }
    obj.get("supportedThinkingLevels")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

/// Enriches a single Gemini `/v1beta/models` model entry in-place using live `host.model.catalog`
/// first, dynamic base-model inheritance second, `models.json` catalog third, and heuristic last.
pub fn enrich_gemini_model_entry_with_catalog(
    obj: &mut Map<String, Value>,
    inject_thinking: bool,
    catalog: &ThinkingCatalog,
    providers_by_model: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    let mut thinking_bases = HashSet::new();
    catalog.collect_thinking_bases(&mut thinking_bases);
    enrich_gemini_model_entry_full(
        obj,
        inject_thinking,
        catalog,
        providers_by_model,
        None,
        &thinking_bases,
    )
}

fn is_only_chat_completions_str(methods: &[String]) -> bool {
    methods.len() == 1 && methods[0].eq_ignore_ascii_case("chat.completions")
}

fn allows_gemini_text_output(obj: &Map<String, Value>) -> bool {
    obj.get("supportedOutputModalities")
        .and_then(Value::as_array)
        .is_none_or(|mods| {
            mods.is_empty()
                || mods
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|m| m.eq_ignore_ascii_case("text"))
        })
}

fn needs_generation_methods_backfill(obj: &Map<String, Value>) -> bool {
    obj.get("supportedGenerationMethods")
        .and_then(Value::as_array)
        .is_none_or(|arr| {
            arr.is_empty()
                || (arr.len() == 1
                    && arr[0].as_str().is_some_and(|m| {
                        m.eq_ignore_ascii_case("generateContent")
                            || (m.eq_ignore_ascii_case("chat.completions")
                                && allows_gemini_text_output(obj))
                    }))
        })
}

fn backfill_from_host_metadata(
    obj: &mut Map<String, Value>,
    bare_id: &str,
    meta: &HostCatalogMetadata,
) -> bool {
    let mut changed = false;

    let display_empty = obj
        .get("displayName")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty());
    if display_empty && let Some(name) = &meta.display_name {
        obj.insert("displayName".to_string(), Value::String(name.clone()));
        changed = true;
    }

    let version_empty = obj
        .get("version")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty());
    if version_empty && let Some(version) = &meta.version {
        obj.insert("version".to_string(), Value::String(version.clone()));
        changed = true;
    }

    if let Some(desc) = &meta.description {
        let current_desc = obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let current_display = obj
            .get("displayName")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let is_stubbed = current_desc.is_empty()
            || ((current_desc == bare_id
                || (!current_display.is_empty() && current_desc == current_display))
                && desc != current_desc);
        if is_stubbed {
            obj.insert("description".to_string(), Value::String(desc.clone()));
            changed = true;
        }
    }

    if obj
        .get("inputTokenLimit")
        .and_then(Value::as_i64)
        .is_none_or(|v| v <= 0)
        && let Some(limit) = meta.input_token_limit
    {
        obj.insert("inputTokenLimit".to_string(), json!(limit));
        changed = true;
    }

    if obj
        .get("outputTokenLimit")
        .and_then(Value::as_i64)
        .is_none_or(|v| v <= 0)
        && let Some(limit) = meta.output_token_limit
    {
        obj.insert("outputTokenLimit".to_string(), json!(limit));
        changed = true;
    }

    if !meta.supported_generation_methods.is_empty()
        && !is_only_chat_completions_str(&meta.supported_generation_methods)
        && needs_generation_methods_backfill(obj)
    {
        obj.insert(
            "supportedGenerationMethods".to_string(),
            json!(meta.supported_generation_methods),
        );
        changed = true;
    }

    if !meta.supported_input_modalities.is_empty()
        && obj
            .get("supportedInputModalities")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    {
        obj.insert(
            "supportedInputModalities".to_string(),
            json!(meta.supported_input_modalities),
        );
        changed = true;
    }

    if !meta.supported_output_modalities.is_empty()
        && obj
            .get("supportedOutputModalities")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    {
        obj.insert(
            "supportedOutputModalities".to_string(),
            json!(meta.supported_output_modalities),
        );
        changed = true;
    }

    if !meta.supported_parameters.is_empty()
        && obj
            .get("supportedParameters")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    {
        obj.insert(
            "supportedParameters".to_string(),
            json!(meta.supported_parameters),
        );
        changed = true;
    }

    if meta.supports_web_search && obj.get("supports_web_search").is_none() {
        obj.insert("supports_web_search".to_string(), Value::Bool(true));
        changed = true;
    }

    if meta.supports_decisions && obj.get("supports_decisions").is_none() {
        obj.insert("supports_decisions".to_string(), Value::Bool(true));
        changed = true;
    }

    changed
}

pub fn enrich_gemini_model_entry_full(
    obj: &mut Map<String, Value>,
    inject_thinking: bool,
    catalog: &ThinkingCatalog,
    providers_by_model: Option<&HashMap<String, Vec<String>>>,
    host_catalog: Option<&HostCatalogSnapshot>,
    thinking_bases: &HashSet<String>,
) -> bool {
    let raw_name = obj
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| obj.get("id").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    let raw_bare_id = strip_models_prefix(&raw_name);
    if raw_bare_id.is_empty() {
        return false;
    }

    let resolved_id = host_catalog
        .filter(|hc| !hc.is_empty())
        .and_then(|hc| {
            let display_name = obj.get("displayName").and_then(Value::as_str);
            hc.resolve_canonical_id(raw_bare_id, display_name)
        });
    let bare_id = resolved_id.as_deref().unwrap_or(raw_bare_id);

    let canonical_name = format!("models/{bare_id}");
    let mut changed = false;

    if obj.get("name").and_then(Value::as_str) != Some(canonical_name.as_str()) {
        obj.insert("name".to_string(), Value::String(canonical_name));
        changed = true;
    }

    let lookup_key = normalize_lookup_id(bare_id);
    let active_providers = providers_by_model
        .and_then(|map| map.get(&lookup_key))
        .map(Vec::as_slice);

    // Backfill stripped/missing `/v1beta/models` metadata (especially CPA Home mode) from live
    // `host.model.catalog` before applying generic method defaults.
    if let Some(hc) = host_catalog.filter(|hc| !hc.is_empty())
        && let Some(meta) = hc.lookup_metadata(bare_id, active_providers)
        && backfill_from_host_metadata(obj, bare_id, &meta)
    {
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
    } else if needs_generation_methods_backfill(obj) {
        obj.insert(
            "supportedGenerationMethods".to_string(),
            json!(DEFAULT_METHODS),
        );
        changed = true;
    }

    if inject_thinking {
        if has_disabled_thinking_paren_suffix(bare_id) {
            if set_thinking_bool_preserving_object(obj, false, false, true) {
                changed = true;
            }
            return changed;
        }

        // Tier 1: Live CPA registry (`host.model.catalog`). Explicit `NoThinking` from
        // `host.model.catalog` is authoritative and is never overridden by base-model
        // inheritance or stale `models.json`.
        let host_lookup = host_catalog
            .filter(|hc| !hc.is_empty())
            .map(|hc| hc.lookup(bare_id, active_providers))
            .unwrap_or(ThinkingLookup::Unknown);

        let effective = match host_lookup {
            ThinkingLookup::WithLevels(levels) => ThinkingLookup::WithLevels(levels),
            ThinkingLookup::BooleanTrue => ThinkingLookup::BooleanTrue,
            ThinkingLookup::NoThinking => ThinkingLookup::NoThinking,
            ThinkingLookup::Unknown => match catalog.lookup(bare_id, active_providers) {
                ThinkingLookup::WithLevels(levels) => ThinkingLookup::WithLevels(levels),
                ThinkingLookup::BooleanTrue => ThinkingLookup::BooleanTrue,
                other => {
                    if inherits_thinking_from_base(bare_id, thinking_bases) {
                        ThinkingLookup::BooleanTrue
                    } else {
                        other
                    }
                }
            },
        };

        match effective {
            ThinkingLookup::WithLevels(levels) => {
                if set_thinking_bool_preserving_object(obj, true, true, false) {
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
            ThinkingLookup::BooleanTrue => {
                if set_thinking_bool_preserving_object(obj, true, true, false) {
                    changed = true;
                }
            }
            ThinkingLookup::NoThinking => {
                // Do not downgrade an upstream `thinking: true` when it already carries levels.
                let has_levels = !supported_levels_missing_or_empty(obj);
                if !has_levels && set_thinking_bool_preserving_object(obj, false, false, false) {
                    changed = true;
                }
            }
            ThinkingLookup::Unknown => {
                // Never clobber an explicit upstream `thinking: true` on unknown/custom models.
                if set_thinking_bool_preserving_object(
                    obj,
                    infer_thinking_support(bare_id),
                    false,
                    false,
                ) {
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
    rewrite_model_list_bytes_full(body, cfg, catalog, providers_by_model, None)
}

/// Rewrites `/v1beta/models` using live `host.model.catalog` (Tier 1), dynamic base-model
/// inheritance across live host catalog + response list + `models.json` (Tier 2),
/// `models.json` snapshot (Tier 3), and name heuristic (Tier 4).
pub fn rewrite_model_list_bytes_full(
    body: &[u8],
    cfg: &PluginConfig,
    catalog: &ThinkingCatalog,
    providers_by_model: Option<&HashMap<String, Vec<String>>>,
    host_catalog: Option<&HostCatalogSnapshot>,
) -> Option<ResponseInterceptResponse> {
    if body.is_empty() {
        return None;
    }

    let mut parsed: Value = serde_json::from_slice(body).ok()?;
    let mut changed = false;

    let mut thinking_bases = HashSet::new();
    if cfg.inject_thinking_metadata {
        catalog.collect_thinking_bases(&mut thinking_bases);
        if let Some(hc) = host_catalog {
            hc.collect_thinking_bases(&mut thinking_bases);
        }
        if let Some(models) = parsed.get("models").and_then(Value::as_array) {
            for item in models {
                if let Some(obj) = item.as_object()
                    && entry_already_declares_thinking(obj)
                    && let Some(raw) = obj
                        .get("name")
                        .and_then(Value::as_str)
                        .or_else(|| obj.get("id").and_then(Value::as_str))
                    && !has_effort_suffix(raw)
                {
                    let base = strip_models_prefix(raw).trim().to_ascii_lowercase();
                    if !base.is_empty() {
                        thinking_bases.insert(base);
                    }
                }
            }
        }
    }

    if let Some(models) = parsed.get_mut("models").and_then(Value::as_array_mut) {
        for item in models.iter_mut() {
            if let Some(obj) = item.as_object_mut()
                && enrich_gemini_model_entry_full(
                    obj,
                    cfg.inject_thinking_metadata,
                    catalog,
                    providers_by_model,
                    host_catalog,
                    &thinking_bases,
                )
            {
                changed = true;
            }
        }
    } else if let Some(obj) = parsed.as_object_mut()
        && obj.contains_key("name")
        && enrich_gemini_model_entry_full(
            obj,
            cfg.inject_thinking_metadata,
            catalog,
            providers_by_model,
            host_catalog,
            &thinking_bases,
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
