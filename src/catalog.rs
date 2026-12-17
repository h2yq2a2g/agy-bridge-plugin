//! Lightweight Gemini `/v1beta/models` catalog enrichment (`thinking` boolean + generation methods).
//!
//! CPA v8.1.29's model registry already supplies dynamic `displayName`, `description`, token limits,
//! and modalities directly from `models.json`, so this module only injects the missing Google Gemini
//! `thinking` capability boolean and ensures standard `supportedGenerationMethods`.

use serde_json::{Map, Value, json};

use crate::abi::ResponseInterceptResponse;
use crate::config::PluginConfig;

const DEFAULT_METHODS: &[&str] = &["generateContent", "streamGenerateContent", "countTokens"];
const EMBED_METHODS: &[&str] = &["embedContent"];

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

/// Infers Google Gemini `thinking` capability boolean from a model ID.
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

/// Enriches a single Gemini `/v1beta/models` model entry in-place.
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

    let bare_id = strip_models_prefix(&raw_name);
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

    if inject_thinking && obj.get("thinking").and_then(Value::as_bool).is_none() {
        obj.insert(
            "thinking".to_string(),
            Value::Bool(infer_thinking_support(bare_id)),
        );
        changed = true;
    }

    changed
}

/// Rewrites a `/v1beta/models` (or single `/v1beta/models/{id}`) JSON payload in place.
/// Returns `None` when nothing changed.
pub fn rewrite_model_list_bytes(
    body: &[u8],
    cfg: &PluginConfig,
) -> Option<ResponseInterceptResponse> {
    if body.is_empty() {
        return None;
    }

    let mut parsed: Value = serde_json::from_slice(body).ok()?;
    let mut changed = false;

    if let Some(models) = parsed.get_mut("models").and_then(Value::as_array_mut) {
        for item in models.iter_mut() {
            if let Some(obj) = item.as_object_mut()
                && enrich_gemini_model_entry(obj, cfg.inject_thinking_metadata)
            {
                changed = true;
            }
        }
    } else if let Some(obj) = parsed.as_object_mut()
        && obj.contains_key("name")
        && enrich_gemini_model_entry(obj, cfg.inject_thinking_metadata)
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
