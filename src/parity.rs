//! Request header normalization and Gemini JSON / SSE response parity hooks.

use serde_json::Value;

use crate::abi::{
    HeaderMap, RequestInterceptRequest, RequestInterceptResponse, ResponseInterceptRequest,
    ResponseInterceptResponse, STREAM_CHUNK_HEADER_INIT_INDEX, StreamChunkInterceptRequest,
    StreamChunkInterceptResponse, header_first, is_agy_bridge_request,
};
use crate::catalog::strip_models_prefix;
use crate::config::PluginConfig;

const INTERNAL_USAGE_KEYS: [&str; 2] = ["cpaUsageMetadata", "cpa_usage_metadata"];

/// Normalizes inbound request headers before CPA credential selection & session affinity:
/// - Promotes `X-Conversation-Id` to `X-Session-Id` when `X-Session-Id` is absent.
/// - Clears self-referential `X-Parent-Session-Id` (when identical to `X-Session-Id`).
/// - Removes bridge-internal diagnostic headers (`X-Agy-Bridge-*`) so they never leak upstream.
pub fn intercept_request_before(req: &RequestInterceptRequest) -> RequestInterceptResponse {
    let headers = req.headers.as_ref();
    let session_id = header_first(headers, "x-session-id");
    let conversation_id = header_first(headers, "x-conversation-id");
    let parent_session_id = header_first(headers, "x-parent-session-id");

    let mut out_headers = HeaderMap::new();
    let mut clear_headers = Vec::new();

    let effective_session = if let Some(sid) = session_id {
        Some(sid)
    } else if let Some(cid) = conversation_id {
        out_headers.insert("X-Session-Id".to_string(), vec![cid.to_string()]);
        Some(cid)
    } else {
        None
    };

    if let (Some(sid), Some(pid)) = (effective_session, parent_session_id)
        && sid == pid
    {
        clear_headers.push("X-Parent-Session-Id".to_string());
    }

    // Strip agy-bridge diagnostic headers so upstream Google/Cloud Code servers never see them.
    if header_first(headers, "x-agy-bridge-client").is_some() {
        clear_headers.push("X-Agy-Bridge-Client".to_string());
    }
    if header_first(headers, "x-agy-bridge-request-type").is_some() {
        clear_headers.push("X-Agy-Bridge-Request-Type".to_string());
    }

    RequestInterceptResponse {
        headers: if out_headers.is_empty() {
            None
        } else {
            Some(out_headers)
        },
        body: None,
        clear_headers,
    }
}

/// Cleans non-streaming Gemini execution JSON responses for Google wire parity.
pub fn intercept_execution_response(
    req: &ResponseInterceptRequest,
    cfg: &PluginConfig,
    tracked_agy_bridge: bool,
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
    if !cfg.strip_internal_usage_fields && !cfg.preserve_stream_parity {
        return None;
    }

    let fallback_model = effective_model_version(&req.model, &req.requested_model);
    let rewritten = rewrite_gemini_json_payload(
        &req.body,
        cfg.strip_internal_usage_fields,
        cfg.preserve_stream_parity,
        fallback_model.as_deref(),
    )?;

    Some(ResponseInterceptResponse {
        headers: None,
        body: Some(rewritten),
        clear_headers: Vec::new(),
    })
}

/// Fast-path SSE stream chunk cleaner for Gemini streaming responses.
/// Does zero JSON parsing when the chunk already matches Google wire format.
pub fn intercept_stream_chunk(
    req: &StreamChunkInterceptRequest,
    cfg: &PluginConfig,
    tracked_agy_bridge: bool,
) -> Option<StreamChunkInterceptResponse> {
    if req.chunk_index == STREAM_CHUNK_HEADER_INIT_INDEX {
        return None;
    }
    if !req.source_format.eq_ignore_ascii_case("gemini") {
        return None;
    }
    if cfg.only_agy_bridge_clients
        && !tracked_agy_bridge
        && !is_agy_bridge_request(req.request_headers.as_ref())
    {
        return None;
    }
    if req.body.is_empty() || !cfg.strip_internal_usage_fields {
        return None;
    }

    // Ultra-fast byte scan: skip parsing completely unless an internal key appears.
    if !contains_internal_usage_key(&req.body) {
        return None;
    }

    let rewritten = rewrite_sse_chunk(&req.body)?;
    Some(StreamChunkInterceptResponse {
        headers: None,
        body: Some(rewritten),
        clear_headers: Vec::new(),
        drop_chunk: false,
    })
}

fn contains_internal_usage_key(bytes: &[u8]) -> bool {
    bytes
        .windows(b"cpaUsageMetadata".len())
        .any(|w| w == b"cpaUsageMetadata")
        || bytes
            .windows(b"cpa_usage_metadata".len())
            .any(|w| w == b"cpa_usage_metadata")
}

fn effective_model_version(model: &str, requested_model: &str) -> Option<String> {
    let candidate = if !model.trim().is_empty() {
        model.trim()
    } else {
        requested_model.trim()
    };
    let bare = strip_models_prefix(candidate);
    if bare.is_empty() {
        None
    } else {
        Some(bare.to_string())
    }
}

fn strip_internal_keys_from_object(value: &mut Value) -> bool {
    let mut changed = false;
    if let Some(obj) = value.as_object_mut() {
        for key in INTERNAL_USAGE_KEYS {
            if obj.remove(key).is_some() {
                changed = true;
            }
        }
        if let Some(inner) = obj.get_mut("response").and_then(Value::as_object_mut) {
            for key in INTERNAL_USAGE_KEYS {
                if inner.remove(key).is_some() {
                    changed = true;
                }
            }
        }
    }
    changed
}

fn rewrite_gemini_json_payload(
    body: &[u8],
    strip_internal: bool,
    fill_model_version: bool,
    fallback_model: Option<&str>,
) -> Option<Vec<u8>> {
    // Fast-path check before parsing JSON
    let has_internal = strip_internal && contains_internal_usage_key(body);
    let might_need_model_version = fill_model_version
        && fallback_model.is_some()
        && !body
            .windows(b"\"modelVersion\"".len())
            .any(|w| w == b"\"modelVersion\"");

    if !has_internal && !might_need_model_version {
        return None;
    }

    let mut value: Value = serde_json::from_slice(body).ok()?;
    let mut changed = false;

    if strip_internal && strip_internal_keys_from_object(&mut value) {
        changed = true;
    }

    if fill_model_version
        && let Some(model_ver) = fallback_model
        && let Some(obj) = value.as_object_mut()
        && obj.contains_key("candidates")
        && !obj.contains_key("modelVersion")
    {
        obj.insert(
            "modelVersion".to_string(),
            Value::String(model_ver.to_string()),
        );
        changed = true;
    }

    if !changed {
        return None;
    }
    serde_json::to_vec(&value).ok()
}

fn rewrite_sse_chunk(chunk: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(chunk).ok()?;

    // Handle raw JSON chunk (non-SSE framed) just in case
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let mut value: Value = serde_json::from_str(trimmed).ok()?;
        if !strip_internal_keys_from_object(&mut value) {
            return None;
        }
        let mut out = serde_json::to_vec(&value).ok()?;
        if text.ends_with("\r\n") {
            out.extend_from_slice(b"\r\n");
        } else if text.ends_with('\n') {
            out.push(b'\n');
        }
        return Some(out);
    }

    let mut changed = false;
    let mut output = String::with_capacity(text.len());

    for segment in text.split_inclusive('\n') {
        let (line_no_nl, newline) = if let Some(s) = segment.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = segment.strip_suffix('\n') {
            (s, "\n")
        } else {
            (segment, "")
        };

        if let Some(rest) = line_no_nl.strip_prefix("data:") {
            let trimmed_data = rest.trim_start();
            if trimmed_data.starts_with('{')
                && contains_internal_usage_key(trimmed_data.as_bytes())
                && let Ok(mut value) = serde_json::from_str::<Value>(trimmed_data)
                && strip_internal_keys_from_object(&mut value)
                && let Ok(serialized) = serde_json::to_string(&value)
            {
                output.push_str("data: ");
                output.push_str(&serialized);
                output.push_str(newline);
                changed = true;
                continue;
            }
        }

        output.push_str(segment);
    }

    if changed {
        Some(output.into_bytes())
    } else {
        None
    }
}
