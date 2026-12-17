//! Request header normalization and Gemini JSON / SSE response parity hooks.

use serde_json::{Map, Value};

use crate::abi::{
    HeaderMap, PayloadResponse, RequestInterceptRequest, RequestInterceptResponse,
    RequestTransformRequest, ResponseInterceptRequest, ResponseInterceptResponse,
    STREAM_CHUNK_HEADER_INIT_INDEX, StreamChunkInterceptRequest, StreamChunkInterceptResponse,
    header_first, is_agy_bridge_request,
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

    // Strip all agy-bridge diagnostic headers (`X-Agy-Bridge` and `X-Agy-Bridge-*`, including empty values)
    // so upstream Google/Cloud Code servers never see bridge-internal headers.
    const BRIDGE_HEADER_EXACT: &str = "x-agy-bridge";
    const BRIDGE_HEADER_PREFIX: &str = "x-agy-bridge-";
    if let Some(map) = headers {
        for key in map.keys() {
            let is_bridge_header = key.eq_ignore_ascii_case(BRIDGE_HEADER_EXACT)
                || (key.len() >= BRIDGE_HEADER_PREFIX.len()
                    && key
                        .get(..BRIDGE_HEADER_PREFIX.len())
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(BRIDGE_HEADER_PREFIX)));
            if is_bridge_header {
                clear_headers.push(key.clone());
            }
        }
    }

    RequestInterceptResponse {
        headers: if out_headers.is_empty() {
            None
        } else {
            Some(out_headers)
        },
        body: None,
        clear_headers,
        ..RequestInterceptResponse::default()
    }
}

/// Normalizes outbound Gemini -> Antigravity translated envelopes (`request.normalize`):
/// promotes dedicated Google Search grounding requests (containing `googleSearch` or
/// `googleSearchRetrieval` without `functionDeclarations`) to native Antigravity
/// `requestType: "web_search"`, matching CPA's Claude/OpenAI Antigravity translators.
///
/// Uses a zero-allocation byte scan so normal chat/agent payloads skip JSON parsing completely.
pub fn normalize_antigravity_request(
    req: &RequestTransformRequest,
    cfg: &PluginConfig,
) -> Option<PayloadResponse> {
    if !cfg.normalize_gemini_web_search {
        return None;
    }
    if !req.from_format.eq_ignore_ascii_case("gemini")
        || !req.to_format.eq_ignore_ascii_case("antigravity")
    {
        return None;
    }
    if req.body.is_empty() || req.model.to_ascii_lowercase().contains("image") {
        return None;
    }
    let mentions_search = contains_bytes(&req.body, b"googleSearch")
        || contains_bytes(&req.body, b"google_search");
    if !mentions_search {
        return None;
    }

    let mut root: Value = serde_json::from_slice(&req.body).ok()?;
    let root_obj = root.as_object_mut()?;

    // Respect any explicit top-level `requestType` / `request_type`.
    let has_explicit_req_type = root_obj
        .get("requestType")
        .or_else(|| root_obj.get("request_type"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if has_explicit_req_type {
        return None;
    }

    let request_obj = root_obj.get_mut("request")?.as_object_mut()?;
    let tools = request_obj.get_mut("tools")?.as_array_mut()?;

    let mut has_search_tool = false;
    let mut has_function_declarations = false;
    for tool in tools.iter() {
        let Some(tool_obj) = tool.as_object() else {
            continue;
        };
        if tool_obj.contains_key("googleSearch")
            || tool_obj.contains_key("google_search")
            || tool_obj.contains_key("googleSearchRetrieval")
            || tool_obj.contains_key("google_search_retrieval")
        {
            has_search_tool = true;
        }
        for decl_key in ["functionDeclarations", "function_declarations"] {
            if tool_obj
                .get(decl_key)
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
            {
                has_function_declarations = true;
            }
        }
    }

    // Antigravity only supports native search in dedicated `web_search` envelopes and
    // rejects envelopes mixing `googleSearch` with callable `functionDeclarations`.
    if !has_search_tool || has_function_declarations {
        return None;
    }

    // Canonicalize snake_case search keys to camelCase so CPA's executor & Google proto match natively.
    for tool in tools.iter_mut() {
        if let Some(tool_obj) = tool.as_object_mut() {
            if !tool_obj.contains_key("googleSearch")
                && let Some(val) = tool_obj.remove("google_search")
            {
                tool_obj.insert("googleSearch".to_string(), val);
            }
            if !tool_obj.contains_key("googleSearchRetrieval")
                && let Some(val) = tool_obj.remove("google_search_retrieval")
            {
                tool_obj.insert("googleSearchRetrieval".to_string(), val);
            }
        }
    }

    // Strip any conflicting functionCallingConfig inside toolConfig on dedicated web_search requests.
    let mut remove_tool_config = false;
    if let Some(tc) = request_obj
        .get_mut("toolConfig")
        .and_then(Value::as_object_mut)
    {
        tc.remove("functionCallingConfig");
        tc.remove("function_calling_config");
        if tc.is_empty() {
            remove_tool_config = true;
        }
    }
    if remove_tool_config {
        request_obj.remove("toolConfig");
    }

    root_obj.insert(
        "requestType".to_string(),
        Value::String("web_search".to_string()),
    );

    let encoded = serde_json::to_vec(&root).ok()?;
    Some(PayloadResponse {
        body: Some(encoded),
    })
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
    if req.body.is_empty() || (!cfg.strip_internal_usage_fields && !cfg.preserve_stream_parity) {
        return None;
    }

    let fallback_model = effective_model_version(&req.model, &req.requested_model);

    // Ultra-fast byte scan: skip parsing completely unless an internal key appears
    // or stream parity needs to backfill a missing/null/empty `modelVersion`.
    let has_internal = cfg.strip_internal_usage_fields && contains_internal_usage_key(&req.body);
    let needs_model_version = cfg.preserve_stream_parity
        && fallback_model.is_some()
        && might_need_model_version(&req.body);

    if !has_internal && !needs_model_version {
        return None;
    }

    let rewritten = rewrite_sse_chunk(
        &req.body,
        cfg.strip_internal_usage_fields,
        cfg.preserve_stream_parity,
        fallback_model.as_deref(),
    )?;
    Some(StreamChunkInterceptResponse {
        headers: None,
        body: Some(rewritten),
        clear_headers: Vec::new(),
        drop_chunk: false,
    })
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn count_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if &haystack[i..i + needle.len()] == needle {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

fn contains_internal_usage_key(bytes: &[u8]) -> bool {
    contains_bytes(bytes, b"cpaUsageMetadata") || contains_bytes(bytes, b"cpa_usage_metadata")
}

fn has_null_or_blank_model_version(bytes: &[u8]) -> bool {
    const KEY: &[u8] = b"\"modelVersion\"";
    if bytes.len() < KEY.len() {
        return false;
    }
    let mut i = 0usize;
    let limit = bytes.len() - KEY.len();
    while i <= limit {
        if &bytes[i..i + KEY.len()] == KEY {
            let mut j = i + KEY.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b':' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes[j..].starts_with(b"null") {
                    return true;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        return true;
                    }
                }
            }
            i += KEY.len();
        } else {
            i += 1;
        }
    }
    false
}

fn might_need_model_version(bytes: &[u8]) -> bool {
    let candidates_count = count_bytes(bytes, b"\"candidates\"");
    if candidates_count == 0 {
        return false;
    }
    let model_version_count = count_bytes(bytes, b"\"modelVersion\"");
    if model_version_count < candidates_count {
        return true;
    }
    has_null_or_blank_model_version(bytes)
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

fn is_missing_model_version(obj: &Map<String, Value>) -> bool {
    obj.get("modelVersion")
        .and_then(Value::as_str)
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
}

fn apply_parity_to_object(
    obj: &mut Map<String, Value>,
    strip_internal: bool,
    fill_model_version: bool,
    fallback_model: Option<&str>,
) -> bool {
    let mut changed = false;
    if strip_internal {
        for key in INTERNAL_USAGE_KEYS {
            if obj.remove(key).is_some() {
                changed = true;
            }
        }
    }
    if fill_model_version
        && let Some(model_ver) = fallback_model
        && obj.contains_key("candidates")
        && is_missing_model_version(obj)
    {
        obj.insert(
            "modelVersion".to_string(),
            Value::String(model_ver.to_string()),
        );
        changed = true;
    }
    if let Some(inner) = obj.get_mut("response").and_then(Value::as_object_mut)
        && apply_parity_to_object(inner, strip_internal, fill_model_version, fallback_model)
    {
        changed = true;
    }
    changed
}

fn apply_parity_to_value(
    value: &mut Value,
    strip_internal: bool,
    fill_model_version: bool,
    fallback_model: Option<&str>,
) -> bool {
    match value {
        Value::Object(obj) => {
            apply_parity_to_object(obj, strip_internal, fill_model_version, fallback_model)
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if apply_parity_to_value(item, strip_internal, fill_model_version, fallback_model) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

fn rewrite_gemini_json_payload(
    body: &[u8],
    strip_internal: bool,
    fill_model_version: bool,
    fallback_model: Option<&str>,
) -> Option<Vec<u8>> {
    // Fast-path check before parsing JSON
    let has_internal = strip_internal && contains_internal_usage_key(body);
    let needs_model_version =
        fill_model_version && fallback_model.is_some() && might_need_model_version(body);

    if !has_internal && !needs_model_version {
        return None;
    }

    let mut value: Value = serde_json::from_slice(body).ok()?;
    if !apply_parity_to_value(&mut value, strip_internal, fill_model_version, fallback_model) {
        return None;
    }
    serde_json::to_vec(&value).ok()
}

fn rewrite_sse_chunk(
    chunk: &[u8],
    strip_internal: bool,
    fill_model_version: bool,
    fallback_model: Option<&str>,
) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(chunk).ok()?;

    // Handle raw JSON object or array chunk (non-SSE framed), preserving exact trailing suffix.
    let trimmed_end = text.trim_end();
    let trimmed = trimmed_end.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let mut value: Value = serde_json::from_str(trimmed).ok()?;
        if !apply_parity_to_value(&mut value, strip_internal, fill_model_version, fallback_model) {
            return None;
        }
        let leading_ws = &text[..text.len() - text.trim_start().len()];
        let trailing_ws = &text[trimmed_end.len()..];
        let mut out = Vec::with_capacity(text.len());
        out.extend_from_slice(leading_ws.as_bytes());
        out.extend_from_slice(&serde_json::to_vec(&value).ok()?);
        out.extend_from_slice(trailing_ws.as_bytes());
        return Some(out);
    }

    let mut changed = false;
    let mut output = String::with_capacity(text.len());

    // Buffer consecutive `data:` lines belonging to the same SSE event so multi-line JSON payloads work.
    let mut pending_raw_lines: Vec<&str> = Vec::new();
    let mut pending_data_lines: Vec<&str> = Vec::new();
    let mut pending_newline: &str = "\n";

    let flush_data_block = |pending_raw: &mut Vec<&str>,
                            pending_data: &mut Vec<&str>,
                            newline: &str,
                            out: &mut String,
                            changed: &mut bool| {
        if pending_raw.is_empty() {
            return;
        }
        let joined = if pending_data.len() == 1 {
            std::borrow::Cow::Borrowed(pending_data[0])
        } else {
            std::borrow::Cow::Owned(pending_data.join("\n"))
        };
        let payload = joined.trim();
        let payload_bytes = payload.as_bytes();
        let should_try_parse = (payload.starts_with('{') || payload.starts_with('['))
            && ((strip_internal && contains_internal_usage_key(payload_bytes))
                || (fill_model_version
                    && fallback_model.is_some()
                    && might_need_model_version(payload_bytes)));

        if should_try_parse
            && let Ok(mut value) = serde_json::from_str::<Value>(payload)
            && apply_parity_to_value(&mut value, strip_internal, fill_model_version, fallback_model)
            && let Ok(serialized) = serde_json::to_string(&value)
        {
            out.push_str("data: ");
            out.push_str(&serialized);
            out.push_str(newline);
            *changed = true;
        } else {
            for raw_seg in pending_raw.iter() {
                out.push_str(raw_seg);
            }
        }
        pending_raw.clear();
        pending_data.clear();
    };

    for segment in text.split_inclusive('\n') {
        let (line_no_nl, newline) = if let Some(s) = segment.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = segment.strip_suffix('\n') {
            (s, "\n")
        } else {
            (segment, "")
        };

        if let Some(rest) = line_no_nl.strip_prefix("data:") {
            // Per SSE spec, strip at most one leading space after `data:`.
            let data_part = rest.strip_prefix(' ').unwrap_or(rest);
            pending_raw_lines.push(segment);
            pending_data_lines.push(data_part);
            pending_newline = newline;
        } else {
            flush_data_block(
                &mut pending_raw_lines,
                &mut pending_data_lines,
                pending_newline,
                &mut output,
                &mut changed,
            );
            output.push_str(segment);
        }
    }

    flush_data_block(
        &mut pending_raw_lines,
        &mut pending_data_lines,
        pending_newline,
        &mut output,
        &mut changed,
    );

    if changed {
        Some(output.into_bytes())
    } else {
        None
    }
}
