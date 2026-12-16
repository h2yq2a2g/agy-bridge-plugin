//! Google Gemini / Antigravity `/v1beta/models` catalog parity enrichment & filtering.

use std::collections::HashSet;

use serde_json::{Map, Value, json};

use crate::abi::{
    HeaderMap, HostAuthModelsRequest, HostAuthModelsResponse, METHOD_HOST_AUTH_MODELS,
    ResponseInterceptRequest, ResponseInterceptResponse, host_call_json, is_agy_bridge_request,
};
use crate::config::{PLUGIN_NAME, PLUGIN_VERSION, PluginConfig};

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
const TEXT_IMAGE_AUDIO_VIDEO: &[&str] = &["text", "image", "audio", "video"];
const TEXT_IMAGE: &[&str] = &["text", "image"];
const TEXT_ONLY: &[&str] = &["text"];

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

pub fn lookup_model_spec(model_id: &str) -> Option<&'static ModelSpec> {
    let normalized = strip_models_prefix(model_id);
    KNOWN_MODELS
        .iter()
        .find(|spec| spec.id.eq_ignore_ascii_case(normalized))
}

pub fn strip_models_prefix(name: &str) -> &str {
    name.trim()
        .strip_prefix("models/")
        .or_else(|| name.trim().strip_prefix("publishers/google/models/"))
        .unwrap_or_else(|| name.trim())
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
        || lower.starts_with("gemini-2.0-")
        || lower.starts_with("gemini-1.5-")
        || lower.starts_with("gemini-1.0-")
        || lower.starts_with("gpt-oss-")
    {
        return false;
    }
    lower.contains("thinking")
        || lower.contains("reasoner")
        || lower.starts_with("gemini-2.5-")
        || lower.starts_with("gemini-3")
        || lower.starts_with("gemini-4")
        || lower.starts_with("claude-sonnet-4")
        || lower.starts_with("claude-opus-4")
        || lower.starts_with("claude-sonnet-5")
        || lower.starts_with("claude-opus-5")
        || lower.starts_with("claude-haiku-4.5")
        || lower.starts_with("claude-haiku-5")
        || lower.starts_with("claude-fable-")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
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
/// Returns `None` if filtering is disabled or host callback is unavailable/empty (safe fallback).
fn resolve_allowed_provider_models(filter_providers: &[String]) -> Option<HashSet<String>> {
    if filter_providers.is_empty() {
        return None;
    }
    let resp: HostAuthModelsResponse =
        host_call_json(METHOD_HOST_AUTH_MODELS, &HostAuthModelsRequest::default()).ok()?;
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
    if allowed_models.is_empty() {
        None
    } else {
        Some(allowed_models)
    }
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

    let spec = lookup_model_spec(&bare_id);

    if let Some(spec) = spec {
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
        if !obj.contains_key("version") {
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
        if !obj.contains_key("supportedInputModalities") {
            obj.insert(
                "supportedInputModalities".to_string(),
                json!(spec.input_modalities),
            );
            changed = true;
        }
        if !obj.contains_key("supportedOutputModalities") {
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
        if inject_thinking && !obj.contains_key("thinking") {
            obj.insert("thinking".to_string(), Value::Bool(spec.thinking));
            changed = true;
        }
    } else {
        if obj
            .get("displayName")
            .and_then(Value::as_str)
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            obj.insert("displayName".to_string(), Value::String(bare_id.clone()));
            changed = true;
        }
        let needs_methods = obj
            .get("supportedGenerationMethods")
            .and_then(Value::as_array)
            .map(|arr| arr.is_empty())
            .unwrap_or(true);
        if needs_methods {
            obj.insert(
                "supportedGenerationMethods".to_string(),
                json!(DEFAULT_METHODS),
            );
            changed = true;
        }
        if inject_thinking && !obj.contains_key("thinking") {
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
) -> Option<ResponseInterceptResponse> {
    if !req.source_format.eq_ignore_ascii_case("gemini") {
        return None;
    }
    if cfg.only_agy_bridge_clients && !is_agy_bridge_request(req.request_headers.as_ref()) {
        return None;
    }
    if req.body.is_empty() {
        return None;
    }

    let allowed_models = resolve_allowed_provider_models(&cfg.filter_providers);
    rewrite_model_list_bytes(&req.body, cfg, allowed_models.as_ref())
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
    let mut headers = HeaderMap::new();
    headers.insert(
        "X-Agy-Bridge-Plugin".to_string(),
        vec![format!("{PLUGIN_NAME}/{PLUGIN_VERSION}")],
    );
    Some(ResponseInterceptResponse {
        headers: Some(headers),
        body: Some(encoded),
        clear_headers: Vec::new(),
    })
}
