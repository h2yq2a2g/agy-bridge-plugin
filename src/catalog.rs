//! Google Gemini / Antigravity `/v1beta/models` catalog parity enrichment & filtering.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use crate::abi::{
    HostAuthModelsRequest, HostAuthModelsResponse, METHOD_HOST_AUTH_MODELS,
    ResponseInterceptRequest, ResponseInterceptResponse, host_call_json, host_log,
    is_agy_bridge_request,
};
use crate::config::PluginConfig;

const ALLOWED_MODELS_CACHE_TTL: Duration = Duration::from_secs(45);

#[derive(Debug, Default)]
pub struct AllowedModelsCache {
    providers: Vec<String>,
    models: Option<Arc<HashSet<String>>>,
    refreshed_at: Option<Instant>,
}

impl AllowedModelsCache {
    pub fn invalidate(&mut self) {
        self.providers.clear();
        self.models = None;
        self.refreshed_at = None;
    }

    pub fn fresh_for(&self, filter_providers: &[String]) -> Option<Arc<HashSet<String>>> {
        if self.providers == filter_providers
            && self
                .refreshed_at
                .is_some_and(|ts| ts.elapsed() < ALLOWED_MODELS_CACHE_TTL)
        {
            return self.models.as_ref().map(Arc::clone);
        }
        None
    }

    pub fn stale_for(&self, filter_providers: &[String]) -> Option<Arc<HashSet<String>>> {
        if self.providers == filter_providers {
            return self.models.as_ref().map(Arc::clone);
        }
        None
    }

    pub fn store(&mut self, filter_providers: &[String], models: Arc<HashSet<String>>) {
        self.providers = filter_providers.to_vec();
        self.models = Some(models);
        self.refreshed_at = Some(Instant::now());
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ModelSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub version: &'static str,
    pub input_token_limit: u64,
    pub output_token_limit: u64,
    pub thinking: bool,
    pub input_modalities: &'static [&'static str],
    pub output_modalities: &'static [&'static str],
    pub methods: &'static [&'static str],
}

const DEFAULT_METHODS: &[&str] = &["generateContent", "streamGenerateContent", "countTokens"];
const EMBED_METHODS: &[&str] = &["embedContent"];
const TEXT_IMAGE_AUDIO_VIDEO: &[&str] = &["text", "image", "audio", "video"];
const TEXT_IMAGE: &[&str] = &["text", "image"];
const TEXT_ONLY: &[&str] = &["text"];
const IMAGE_ONLY: &[&str] = &["image"];
const VIDEO_ONLY: &[&str] = &["video"];
const AUDIO_ONLY: &[&str] = &["audio"];

/// Curated Google Gemini & Antigravity model specifications aligned with CPA v8.1.29 `models.json`.
static KNOWN_MODELS: &[ModelSpec] = &[
    // Antigravity Claude models
    ModelSpec {
        id: "claude-opus-4-6-thinking",
        display_name: "Claude Opus 4.6 (Thinking)",
        description: "Claude Opus 4.6 (Thinking)",
        version: "4.6",
        input_token_limit: 200_000,
        output_token_limit: 64_000,
        thinking: true,
        input_modalities: TEXT_IMAGE,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "claude-sonnet-4-6",
        display_name: "Claude Sonnet 4.6 (Thinking)",
        description: "Claude Sonnet 4.6 (Thinking)",
        version: "4.6",
        input_token_limit: 200_000,
        output_token_limit: 64_000,
        thinking: true,
        input_modalities: TEXT_IMAGE,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "claude-opus-5-5-high",
        display_name: "Claude Opus 5.5 (High)",
        description: "Claude Opus 5.5 (High)",
        version: "5.5",
        input_token_limit: 1_000_000,
        output_token_limit: 128_000,
        thinking: true,
        input_modalities: TEXT_IMAGE,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "claude-sonnet-5-5-high",
        display_name: "Claude Sonnet 5.5 (High)",
        description: "Claude Sonnet 5.5 (High)",
        version: "5.5",
        input_token_limit: 1_000_000,
        output_token_limit: 128_000,
        thinking: true,
        input_modalities: TEXT_IMAGE,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    // Antigravity Gemini 4 family
    ModelSpec {
        id: "gemini-4-argon-high",
        display_name: "Gemini 4 Argon",
        description: "Gemini 4 Argon (High)",
        version: "4.0",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-4-carbon-high",
        display_name: "Gemini 4 Carbon",
        description: "Gemini 4 Carbon (High)",
        version: "4.0",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-4-hydrogen-xhigh",
        display_name: "Gemini 4 Hydrogen",
        description: "Gemini 4 Hydrogen (XHigh)",
        version: "4.0",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-4-neon-xhigh",
        display_name: "Gemini 4 Neon",
        description: "Gemini 4 Neon (XHigh)",
        version: "4.0",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    // Antigravity Gemini 3.x family
    ModelSpec {
        id: "gemini-3.8-flash-high",
        display_name: "Gemini 3.8 Flash",
        description: "Gemini 3.8 Flash (High)",
        version: "3.8",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3.8-flash-tiered",
        display_name: "Gemini 3.8 Flash (Tiered)",
        description: "Gemini 3.8 Flash (Tiered)",
        version: "3.8",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3.5-flash-lite",
        display_name: "Gemini 3.5 Flash Lite",
        description: "Gemini 3.5 Flash Lite",
        version: "3.5",
        input_token_limit: 1_048_576,
        output_token_limit: 65_535,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3.1-pro-high",
        display_name: "Gemini 3.1 Pro (High)",
        description: "Gemini 3.1 Pro (High)",
        version: "3.1",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3.1-pro-low",
        display_name: "Gemini 3.1 Pro (Low)",
        description: "Gemini 3.1 Pro (Low)",
        version: "3.1",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3.1-flash-lite",
        display_name: "Gemini 3.1 Flash Lite",
        description: "Gemini 3.1 Flash Lite",
        version: "3.1",
        input_token_limit: 1_048_576,
        output_token_limit: 65_535,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3.1-flash-image",
        display_name: "Gemini 3.1 Flash Image",
        description: "Gemini 3.1 Flash Image",
        version: "3.1",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE,
        output_modalities: TEXT_IMAGE,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3-flash",
        display_name: "Gemini 3 Flash",
        description: "Gemini 3 Flash",
        version: "3.0",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3-pro-high",
        display_name: "Gemini 3 Pro (High)",
        description: "Gemini 3 Pro (High)",
        version: "3.0",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-3-pro-low",
        display_name: "Gemini 3 Pro (Low)",
        description: "Gemini 3 Pro (Low)",
        version: "3.0",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gpt-oss-120b-medium",
        display_name: "GPT-OSS 120B (Medium)",
        description: "GPT-OSS 120B (Medium)",
        version: "1.0",
        input_token_limit: 114_000,
        output_token_limit: 32_768,
        thinking: false,
        input_modalities: TEXT_ONLY,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    // Standard Google Gemini 2.5 / 2.0 models
    ModelSpec {
        id: "gemini-2.5-pro",
        display_name: "Gemini 2.5 Pro",
        description: "Gemini 2.5 Pro",
        version: "2.5",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-2.5-flash",
        display_name: "Gemini 2.5 Flash",
        description: "Gemini 2.5 Flash",
        version: "2.5",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-2.5-flash-lite",
        display_name: "Gemini 2.5 Flash-Lite",
        description: "Gemini 2.5 Flash-Lite",
        version: "2.5",
        input_token_limit: 1_048_576,
        output_token_limit: 65_536,
        thinking: true,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
    ModelSpec {
        id: "gemini-2.0-flash",
        display_name: "Gemini 2.0 Flash",
        description: "Gemini 2.0 Flash",
        version: "2.0",
        input_token_limit: 1_048_576,
        output_token_limit: 8_192,
        thinking: false,
        input_modalities: TEXT_IMAGE_AUDIO_VIDEO,
        output_modalities: TEXT_ONLY,
        methods: DEFAULT_METHODS,
    },
];

fn strip_effort_suffix(id: &str) -> &str {
    for suffix in ["-xhigh", "-high", "-medium", "-low", "-minimal"] {
        if let Some(prefix) = id
            .len()
            .checked_sub(suffix.len())
            .filter(|&i| id.is_char_boundary(i) && id[i..].eq_ignore_ascii_case(suffix))
            .map(|i| &id[..i])
            && !prefix.is_empty()
        {
            return prefix;
        }
    }
    id
}

pub fn lookup_model_spec(model_id: &str) -> Option<&'static ModelSpec> {
    lookup_model_spec_with_exact(model_id).map(|(spec, _)| spec)
}

fn lookup_model_spec_with_exact(model_id: &str) -> Option<(&'static ModelSpec, bool)> {
    let normalized = strip_models_prefix(model_id);
    if let Some(exact) = KNOWN_MODELS
        .iter()
        .find(|spec| spec.id.eq_ignore_ascii_case(normalized))
    {
        return Some((exact, true));
    }
    let base = strip_effort_suffix(normalized);
    if base.len() != normalized.len() {
        return KNOWN_MODELS
            .iter()
            .find(|spec| {
                spec.id.eq_ignore_ascii_case(base)
                    || strip_effort_suffix(spec.id).eq_ignore_ascii_case(base)
            })
            .map(|spec| (spec, false));
    }
    None
}

pub fn strip_models_prefix(name: &str) -> &str {
    name.trim()
        .strip_prefix("models/")
        .or_else(|| name.trim().strip_prefix("publishers/google/models/"))
        .unwrap_or_else(|| name.trim())
}

fn is_o_series_reasoning_model(lower: &str) -> bool {
    matches!(lower, "o1" | "o3" | "o4")
        || lower.starts_with("o1-")
        || lower.starts_with("o3-")
        || lower.starts_with("o4-")
}

/// Heuristic fallback for reasoning/thinking capability on unlisted models.
pub fn infer_thinking_support(model_id: &str) -> bool {
    let lower = strip_models_prefix(model_id).to_ascii_lowercase();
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
        || is_o_series_reasoning_model(&lower)
        || lower.starts_with("qwq")
        || lower.contains("-r1")
}

/// Simple wildcard matcher supporting `*` (case-insensitive).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_excluded(model_id: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let bare = strip_models_prefix(model_id);
    let prefixed = format!("models/{bare}");
    patterns
        .iter()
        .any(|pat| wildcard_match(pat, bare) || wildcard_match(pat, &prefixed))
}

/// Queries CPA `host.auth.models` to determine which model IDs belong to `filter_providers`.
/// Returns `Ok(allowed_models)` when the host RPC succeeds, or `Err(msg)` on RPC failure
/// so the caller can fall back to last-known-good cache or fail closed with an empty set.
pub fn fetch_allowed_provider_models(
    filter_providers: &[String],
) -> Result<HashSet<String>, String> {
    let resp: HostAuthModelsResponse =
        host_call_json(METHOD_HOST_AUTH_MODELS, &HostAuthModelsRequest::default())?;
    let allowed_providers: HashSet<&str> = filter_providers.iter().map(String::as_str).collect();
    let mut allowed_models = HashSet::new();
    for cred in resp.credentials {
        let provider = cred.provider.trim().to_ascii_lowercase();
        if allowed_providers.contains(provider.as_str()) {
            for model in cred.models {
                let bare = strip_models_prefix(&model).to_ascii_lowercase();
                if !bare.is_empty() {
                    allowed_models.insert(bare);
                }
            }
        }
    }
    Ok(allowed_models)
}

pub fn resolve_allowed_provider_models_cached(
    cache: &std::sync::RwLock<AllowedModelsCache>,
    filter_providers: &[String],
) -> Option<Arc<HashSet<String>>> {
    if filter_providers.is_empty() {
        return None;
    }
    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = guard.fresh_for(filter_providers) {
            return Some(hit);
        }
    }
    match fetch_allowed_provider_models(filter_providers) {
        Ok(models) => {
            let arc = Arc::new(models);
            let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
            guard.store(filter_providers, Arc::clone(&arc));
            Some(arc)
        }
        Err(err) => {
            host_log(
                "warn",
                &format!("host.auth.models failed while enforcing filter_providers; using fail-closed fallback: {err}"),
                None,
                None,
            );
            let guard = cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(stale) = guard.stale_for(filter_providers) {
                return Some(stale);
            }
            // Fail closed when filter_providers is configured and no prior snapshot exists.
            Some(Arc::new(HashSet::new()))
        }
    }
}

fn is_missing_str(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key)
        .and_then(Value::as_str)
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
}

fn is_missing_array(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| arr.is_empty())
        .unwrap_or(true)
}

fn is_missing_bool(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).is_none()
}

fn infer_unlisted_modalities(lower: &str) -> (&'static [&'static str], &'static [&'static str]) {
    let input = if lower.contains("embed") {
        TEXT_ONLY
    } else if lower.starts_with("gemini-") {
        TEXT_IMAGE_AUDIO_VIDEO
    } else if lower.starts_with("claude-") || lower.contains("image") || lower.contains("vision") {
        TEXT_IMAGE
    } else {
        TEXT_ONLY
    };

    let output = if lower.contains("imagen") {
        IMAGE_ONLY
    } else if lower.contains("image") {
        TEXT_IMAGE
    } else if lower.contains("veo") {
        VIDEO_ONLY
    } else if lower.contains("tts") || lower.contains("audio") {
        AUDIO_ONLY
    } else {
        TEXT_ONLY
    };

    (input, output)
}

fn infer_unlisted_token_limits(lower: &str) -> (u64, u64) {
    if lower.contains("embed") {
        return (2_048, 0);
    }
    if lower.starts_with("gemini-2.5-")
        || lower.starts_with("gemini-3")
        || lower.starts_with("gemini-4")
    {
        return (1_048_576, 65_536);
    }
    if lower.starts_with("gemini-") {
        return (1_048_576, 8_192);
    }
    if lower.starts_with("claude-") {
        return (200_000, 64_000);
    }
    (128_000, 16_384)
}

/// Enriches a single Gemini `/v1beta/models` model entry in-place for Google server parity.
pub fn enrich_gemini_model_entry(obj: &mut Map<String, Value>, inject_thinking: bool) -> bool {
    let raw_name = obj
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| obj.get("id").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    if raw_name.is_empty() {
        return false;
    }

    let bare_id = strip_models_prefix(&raw_name).to_string();
    let canonical_name = format!("models/{bare_id}");
    let mut changed = false;

    if obj.get("name").and_then(Value::as_str) != Some(canonical_name.as_str()) {
        obj.insert("name".to_string(), Value::String(canonical_name));
        changed = true;
    }

    if let Some((spec, exact_match)) = lookup_model_spec_with_exact(&bare_id) {
        if exact_match {
            let missing_display = obj
                .get("displayName")
                .and_then(Value::as_str)
                .map(|s| s.trim().is_empty() || s.eq_ignore_ascii_case(&bare_id))
                .unwrap_or(true);
            if missing_display {
                obj.insert(
                    "displayName".to_string(),
                    Value::String(spec.display_name.to_string()),
                );
                changed = true;
            }
            let missing_desc = obj
                .get("description")
                .and_then(Value::as_str)
                .map(|s| s.trim().is_empty() || s.eq_ignore_ascii_case(&bare_id))
                .unwrap_or(true);
            if missing_desc {
                obj.insert(
                    "description".to_string(),
                    Value::String(spec.description.to_string()),
                );
                changed = true;
            }
        } else {
            if is_missing_str(obj, "displayName") {
                obj.insert("displayName".to_string(), Value::String(bare_id.clone()));
                changed = true;
            }
            if is_missing_str(obj, "description") {
                obj.insert("description".to_string(), Value::String(bare_id.clone()));
                changed = true;
            }
        }
        if is_missing_str(obj, "version") {
            obj.insert("version".to_string(), Value::String(spec.version.to_string()));
            changed = true;
        }
        if obj.get("inputTokenLimit").and_then(Value::as_u64).unwrap_or(0) == 0 {
            obj.insert("inputTokenLimit".to_string(), json!(spec.input_token_limit));
            changed = true;
        }
        if obj.get("outputTokenLimit").and_then(Value::as_u64).unwrap_or(0) == 0 {
            obj.insert(
                "outputTokenLimit".to_string(),
                json!(spec.output_token_limit),
            );
            changed = true;
        }
        if is_missing_array(obj, "supportedInputModalities") {
            obj.insert(
                "supportedInputModalities".to_string(),
                json!(spec.input_modalities),
            );
            changed = true;
        }
        if is_missing_array(obj, "supportedOutputModalities") {
            obj.insert(
                "supportedOutputModalities".to_string(),
                json!(spec.output_modalities),
            );
            changed = true;
        }
        let needs_methods = obj
            .get("supportedGenerationMethods")
            .and_then(Value::as_array)
            .map(|arr| arr.len() <= 1)
            .unwrap_or(true);
        if needs_methods {
            obj.insert(
                "supportedGenerationMethods".to_string(),
                json!(spec.methods),
            );
            changed = true;
        }
        if inject_thinking && is_missing_bool(obj, "thinking") {
            obj.insert("thinking".to_string(), Value::Bool(spec.thinking));
            changed = true;
        }
    } else {
        let lower = bare_id.to_ascii_lowercase();
        let is_embedding = lower.contains("embed");

        if is_missing_str(obj, "displayName") {
            obj.insert("displayName".to_string(), Value::String(bare_id.clone()));
            changed = true;
        }
        if is_missing_str(obj, "description") {
            let desc = obj
                .get("displayName")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&bare_id)
                .to_string();
            obj.insert("description".to_string(), Value::String(desc));
            changed = true;
        }
        if is_missing_str(obj, "version") {
            obj.insert("version".to_string(), Value::String("1.0".to_string()));
            changed = true;
        }

        let (default_in_limit, default_out_limit) = infer_unlisted_token_limits(&lower);
        if obj.get("inputTokenLimit").and_then(Value::as_u64).unwrap_or(0) == 0
            && default_in_limit > 0
        {
            obj.insert("inputTokenLimit".to_string(), json!(default_in_limit));
            changed = true;
        }
        if obj.get("outputTokenLimit").and_then(Value::as_u64).unwrap_or(0) == 0
            && default_out_limit > 0
        {
            obj.insert("outputTokenLimit".to_string(), json!(default_out_limit));
            changed = true;
        }

        let (in_mod, out_mod) = infer_unlisted_modalities(&lower);
        if is_missing_array(obj, "supportedInputModalities") {
            obj.insert("supportedInputModalities".to_string(), json!(in_mod));
            changed = true;
        }
        if is_missing_array(obj, "supportedOutputModalities") {
            obj.insert("supportedOutputModalities".to_string(), json!(out_mod));
            changed = true;
        }

        if is_embedding {
            if is_missing_array(obj, "supportedGenerationMethods") {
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
                .map(|arr| {
                    arr.is_empty()
                        || (arr.len() == 1
                            && arr[0]
                                .as_str()
                                .is_some_and(|m| m.eq_ignore_ascii_case("generateContent")))
                })
                .unwrap_or(true);
            if needs_methods {
                obj.insert(
                    "supportedGenerationMethods".to_string(),
                    json!(DEFAULT_METHODS),
                );
                changed = true;
            }
        }

        if inject_thinking && is_missing_bool(obj, "thinking") {
            obj.insert(
                "thinking".to_string(),
                Value::Bool(infer_thinking_support(&bare_id)),
            );
            changed = true;
        }
    }

    changed
}

/// Rewrites a Gemini `model_list` response (`/v1beta/models` or `/v1beta/models/{id}`).
pub fn rewrite_model_list_response(
    req: &ResponseInterceptRequest,
    cfg: &PluginConfig,
    tracked_agy_bridge: bool,
    allowed_models_cache: &std::sync::RwLock<AllowedModelsCache>,
) -> Option<ResponseInterceptResponse> {
    if !req.source_format.eq_ignore_ascii_case("gemini") {
        return None;
    }
    if cfg.only_agy_bridge_clients
        && !tracked_agy_bridge
        && !is_agy_bridge_request(req.request_headers.as_ref())
    {
        return None;
    }
    if req.body.is_empty() {
        return None;
    }

    let allowed_models =
        resolve_allowed_provider_models_cached(allowed_models_cache, &cfg.filter_providers);
    rewrite_model_list_bytes(&req.body, cfg, allowed_models.as_deref())
}

pub fn rewrite_model_list_bytes(
    body: &[u8],
    cfg: &PluginConfig,
    allowed_models: Option<&HashSet<String>>,
) -> Option<ResponseInterceptResponse> {
    let mut root: Value = serde_json::from_slice(body).ok()?;
    let mut changed = false;

    if let Some(models) = root.get_mut("models").and_then(Value::as_array_mut) {
        let original_len = models.len();
        models.retain(|entry| {
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| entry.get("id").and_then(Value::as_str))
                .unwrap_or("");
            let bare = strip_models_prefix(name);
            if bare.is_empty() {
                return true;
            }
            if is_excluded(bare, &cfg.exclude_model_patterns) {
                return false;
            }
            if let Some(allowed) = allowed_models {
                return allowed.contains(&bare.to_ascii_lowercase());
            }
            true
        });
        if models.len() != original_len {
            changed = true;
        }

        for entry in models.iter_mut() {
            if let Some(obj) = entry.as_object_mut()
                && enrich_gemini_model_entry(obj, cfg.inject_thinking_metadata)
            {
                changed = true;
            }
        }
    } else if let Some(obj) = root.as_object_mut()
        && obj.contains_key("name")
        && enrich_gemini_model_entry(obj, cfg.inject_thinking_metadata)
    {
        changed = true;
    } else {
        return None;
    }

    if !changed {
        return None;
    }

    let encoded = serde_json::to_vec(&root).ok()?;
    Some(ResponseInterceptResponse {
        headers: None,
        body: Some(encoded),
        clear_headers: Vec::new(),
    })
}
