//! Inbound request header hygiene and outbound Gemini -> Antigravity `web_search` normalization.

use serde_json::Value;

use crate::abi::{
    HeaderMap, PayloadResponse, RequestInterceptRequest, RequestInterceptResponse,
    RequestTransformRequest, decode_base64_opt, header_first,
};
use crate::config::PluginConfig;

/// Normalizes inbound request headers before CPA credential selection & session affinity:
/// - Promotes `X-Conversation-Id` to `X-Session-Id` when `X-Session-Id` is absent.
/// - Clears self-referential `X-Parent-Session-Id` (when identical to `X-Session-Id`).
/// - Removes bridge-internal diagnostic headers (`X-Agy-Bridge*`) so they never leak upstream.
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
        clear_headers,
        ..RequestInterceptResponse::default()
    }
}

/// Normalizes outbound Gemini -> Antigravity translated envelopes (`request.normalize`):
/// promotes dedicated Google Search grounding requests (containing `googleSearch` or
/// `googleSearchRetrieval` without `functionDeclarations`) to native Antigravity
/// `requestType: "web_search"`, matching CPA's Claude/OpenAI Antigravity translators.
///
/// Checks format/model BEFORE base64-decoding and uses a zero-parse byte scan so normal
/// chat/agent payloads skip JSON parsing completely.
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
    if req.model.to_ascii_lowercase().contains("image") {
        return None;
    }

    let body = decode_base64_opt(req.body_b64.as_deref())?;
    normalize_antigravity_request_raw(&req.from_format, &req.to_format, &req.model, &body, cfg)
}

/// Raw-byte entry point shared by ABI v2 (`SegmentRef`) and ABI v1 (`request.normalize`).
pub fn normalize_antigravity_request_raw(
    from_format: &str,
    to_format: &str,
    model: &str,
    body: &[u8],
    cfg: &PluginConfig,
) -> Option<PayloadResponse> {
    if !cfg.normalize_gemini_web_search {
        return None;
    }
    if !from_format.eq_ignore_ascii_case("gemini")
        || !to_format.eq_ignore_ascii_case("antigravity")
    {
        return None;
    }
    if model.to_ascii_lowercase().contains("image") {
        return None;
    }
    let mentions_search =
        contains_bytes(body, b"googleSearch") || contains_bytes(body, b"google_search");
    if !mentions_search {
        return None;
    }

    let mut root: Value = serde_json::from_slice(body).ok()?;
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
    // Convert only an empty legacy `googleSearchRetrieval: {}` to `googleSearch: {}` (matching
    // `antigravity_executor.go` `hasAntigravityGoogleSearchTool` without dropping semantics);
    // leave non-empty `googleSearchRetrieval` (e.g. `dynamicRetrievalConfig`) untouched.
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
            if !tool_obj.contains_key("googleSearch")
                && tool_obj
                    .get("googleSearchRetrieval")
                    .and_then(Value::as_object)
                    .is_some_and(serde_json::Map::is_empty)
                && let Some(val) = tool_obj.remove("googleSearchRetrieval")
            {
                tool_obj.insert("googleSearch".to_string(), val);
            }
        }
    }

    // Strip any conflicting functionCallingConfig inside toolConfig / tool_config on dedicated web_search requests.
    for tc_key in ["toolConfig", "tool_config"] {
        let mut remove_tc = false;
        if let Some(tc) = request_obj.get_mut(tc_key).and_then(Value::as_object_mut) {
            tc.remove("functionCallingConfig");
            tc.remove("function_calling_config");
            if tc.is_empty() {
                remove_tc = true;
            }
        }
        if remove_tc {
            request_obj.remove(tc_key);
        }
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

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}
