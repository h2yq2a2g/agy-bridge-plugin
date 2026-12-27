//! Native CLIProxyAPI Binary ABI v2 (`cliproxy_plugin_init_v2`) adapter.
//!
//! Uses vendored Protobuf metadata (`src/abi_v2_contract.rs`) and borrowed/owned raw `SegmentRef`
//! payload buffers so large bodies (`config_yaml`, `request.normalize`, `response.intercept_after`,
//! `management.handle`, `host.http.do`, `host.auth.get`) bypass JSON/Base64 wrapping entirely on
//! CPA v8.1.36+. ABI v1 (`cliproxy_plugin_init`) remains exported alongside v2 for compatibility.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::abi::{
    HeaderMap, HostHttpRequest, METHOD_HOST_AUTH_GET, METHOD_HOST_AUTH_LIST,
    METHOD_HOST_AUTH_MODELS, METHOD_HOST_HTTP_DO, METHOD_HOST_LOG, METHOD_HOST_MODEL_CATALOG,
    METHOD_PLUGIN_RECONFIGURE, METHOD_PLUGIN_REGISTER, ManagementRequest, ManagementResponse,
    PayloadResponse, RequestCompletion, RequestInterceptRequest, RequestInterceptResponse,
    ResponseInterceptResponse, SchedulerAuthCandidate, SchedulerOptions, SchedulerPickRequest,
    SchedulerPickResponse, SessionBindingOutcomeEvent, SessionBindingRestoreEvent,
    SessionBindingRestoreLookupRequest, SessionBindingRestoreLookupResponse,
    SessionBindingRestoreReleaseEvent, StoredHostV2, UsageFailure, UsageRecord,
    is_plugin_instance_active_v2, register_host_api_v2, unregister_host_api_v2,
};
use crate::abi_v2_contract::{
    self as pb, HostMethod, PluginMethod, value::Kind,
};
use crate::PluginRuntime;
use crate::quota::parse_rfc3339_system_time;
use crate::restore::format_system_time_rfc3339;

pub const CPA_ABI_V2: u32 = 2;
pub const CPA_V2_REQUEST: u32 = 1;
pub const CPA_V2_RESULT: u32 = 2;
pub const CPA_V2_FAILURE: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CpaViewV2 {
    pub ptr: *const u8,
    pub len: u64,
}

impl CpaViewV2 {
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self {
            ptr: if bytes.is_empty() {
                ptr::null()
            } else {
                bytes.as_ptr()
            },
            len: bytes.len() as u64,
        }
    }
}

#[repr(C)]
pub struct CpaFrameV2 {
    pub size: u32,
    pub kind: u32,
    pub flags: u32,
    pub count: u32,
    pub metadata: CpaViewV2,
    pub segments: *const CpaViewV2,
}

pub type CpaReplyV2 = unsafe extern "system" fn(u64, *const CpaFrameV2) -> i32;
pub type CpaCallV2 =
    unsafe extern "system" fn(u64, u32, *const CpaFrameV2, Option<CpaReplyV2>, u64) -> i32;
pub type CpaShutdownV2 = unsafe extern "system" fn(u64);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CpaHostV2 {
    pub version: u32,
    pub size: u32,
    pub features: u64,
    pub instance: u64,
    pub call: Option<CpaCallV2>,
}

#[repr(C)]
pub struct CpaPluginV2 {
    pub version: u32,
    pub size: u32,
    pub features: u64,
    pub instance: u64,
    pub call: Option<CpaCallV2>,
    pub shutdown: Option<CpaShutdownV2>,
}

/// CLIProxyAPI C ABI v2 initialization entry point (preferred over ABI v1 on CPA v8.1.36+).
///
/// # Safety
/// Invoked by CLIProxyAPI with valid readable `host` and writable `plugin` pointers whose
/// `size` fields report the caller's struct sizes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn cliproxy_plugin_init_v2(
    host: *const CpaHostV2,
    plugin: *mut CpaPluginV2,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if host.is_null() || plugin.is_null() || !host.is_aligned() || !plugin.is_aligned() {
            return 1;
        }
        // SAFETY: Read caller-reported header fields via raw pointer projection before forming `&CpaHostV2`.
        let h_version = unsafe { ptr::addr_of!((*host).version).read() };
        let h_size = unsafe { ptr::addr_of!((*host).size).read() };
        let p_size = unsafe { ptr::addr_of!((*plugin).size).read() };
        if h_version != CPA_ABI_V2
            || (h_size as usize) < std::mem::size_of::<CpaHostV2>()
            || (p_size as usize) < std::mem::size_of::<CpaPluginV2>()
        {
            return 1;
        }
        // SAFETY: Checked non-null, aligned, and caller-reported size covers `CpaHostV2`.
        let h = unsafe { &*host };
        if (h.features >> 32) != 0 || h.instance == 0 {
            return 1;
        }
        let Some(call_fn) = h.call else {
            return 1;
        };
        let plugin_instance = register_host_api_v2(StoredHostV2 {
            instance: h.instance,
            call: call_fn,
        });
        let _ = crate::runtime();

        // SAFETY: `plugin` was checked non-null, aligned, and large enough above.
        unsafe {
            (*plugin).version = CPA_ABI_V2;
            (*plugin).size = std::mem::size_of::<CpaPluginV2>() as u32;
            (*plugin).features = 0;
            (*plugin).instance = plugin_instance;
            (*plugin).call = Some(plugin_call_v2);
            (*plugin).shutdown = Some(plugin_shutdown_v2);
        }
        0
    }));
    res.unwrap_or(1)
}

unsafe extern "system" fn plugin_call_v2(
    instance: u64,
    method: u32,
    input: *const CpaFrameV2,
    reply: Option<CpaReplyV2>,
    ticket: u64,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if input.is_null() || !input.is_aligned() || !is_plugin_instance_active_v2(instance) {
            return 1;
        }
        // SAFETY: Read caller-reported `size` via raw pointer projection before forming `&CpaFrameV2`.
        let frame_size = unsafe { ptr::addr_of!((*input).size).read() };
        if (frame_size as usize) < std::mem::size_of::<CpaFrameV2>() {
            return 1;
        }
        // SAFETY: Guaranteed non-null, aligned, and full-size for the synchronous duration of this call.
        let frame = unsafe { &*input };
        if frame.flags != 0 || frame.kind != CPA_V2_REQUEST {
            return 1;
        }
        let meta_bytes = match unsafe { read_view(frame.metadata) } {
            Some(b) => b,
            None => return 1,
        };
        let req_msg = match pb::Message::decode(meta_bytes) {
            Ok(m) => m,
            Err(_) => {
                return send_failure(
                    reply,
                    ticket,
                    "invalid_request",
                    "failed decoding protobuf metadata",
                    Some(400),
                );
            }
        };

        let Some(pm) = i32::try_from(method)
            .ok()
            .and_then(|m| PluginMethod::try_from(m).ok())
        else {
            return send_failure(
                reply,
                ticket,
                "unknown_method",
                &format!("unsupported ABI v2 plugin method: {method}"),
                Some(404),
            );
        };
        if pm == PluginMethod::PPluginQuiesce {
            if let Some(rt) = crate::runtime_if_initialized() {
                rt.flush_quota_state_sync();
            }
            return 0;
        }

        let rt = crate::runtime();
        match dispatch_v2_message(rt, pm, &req_msg, frame) {
            Ok((out_msg, segments)) => send_success(reply, ticket, &out_msg, &segments),
            Err(fail) => send_failure(
                reply,
                ticket,
                &fail.code,
                &fail.message,
                fail.http_status,
            ),
        }
    }));
    match res {
        Ok(rc) => rc,
        Err(_) => {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = send_failure(
                    reply,
                    ticket,
                    "plugin_panic",
                    "internal panic inside agy-bridge-plugin",
                    Some(500),
                );
            }));
            1
        }
    }
}

unsafe extern "system" fn plugin_shutdown_v2(instance: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // Only reset the shared runtime when the last active instance shuts down; shutting down
        // a failed replacement instance restores the prior host transport without wiping state.
        if unregister_host_api_v2(instance)
            && let Some(rt) = crate::runtime_if_initialized()
        {
            rt.reset_for_shutdown();
        }
    }));
}

#[derive(Debug)]
pub struct V2Error {
    pub code: String,
    pub message: String,
    pub http_status: Option<i32>,
}

impl V2Error {
    fn new(code: &str, message: impl Into<String>, http_status: Option<i32>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            http_status,
        }
    }
}

/// Dispatches a decoded ABI v2 `pb::Message` directly against `PluginRuntime` with zero Base64.
/// Returns `(response_message, owned_raw_segments)`.
pub fn dispatch_v2_message(
    rt: &PluginRuntime,
    method: PluginMethod,
    req_msg: &pb::Message,
    frame: &CpaFrameV2,
) -> Result<(pb::Message, Vec<Vec<u8>>), V2Error> {
    let r = req_msg.fields.as_ref();
    let empty = || Ok((pb::Message::default(), Vec::new()));

    match method {
        PluginMethod::PPluginRegister | PluginMethod::PPluginReconfigure => {
            let rpc_name = if method == PluginMethod::PPluginRegister {
                METHOD_PLUGIN_REGISTER
            } else {
                METHOD_PLUGIN_RECONFIGURE
            };
            let config_yaml = match get_segment_field(r, frame, "config_yaml") {
                SegmentField::Absent => Vec::new(),
                SegmentField::Valid(bytes) => bytes.to_vec(),
                SegmentField::Invalid => {
                    return Err(V2Error::new(
                        "invalid_request",
                        "invalid config_yaml segment reference",
                        Some(400),
                    ));
                }
            };
            let schema_version = u32::try_from(get_u64(r, "schema_version").unwrap_or(0)).map_err(
                |_| V2Error::new("invalid_request", "schema_version out of range", Some(400)),
            )?;
            let reg = rt
                .handle_register(rpc_name, &config_yaml, schema_version)
                .map_err(|msg| V2Error::new("invalid_config", msg, Some(400)))?;
            let val = serde_json::to_value(&reg)
                .map_err(|e| V2Error::new("internal_error", e.to_string(), Some(500)))?;
            Ok((json_object_to_message(&val)?, Vec::new()))
        }

        PluginMethod::PPluginQuiesce => {
            rt.flush_quota_state_sync();
            empty()
        }

        PluginMethod::PPluginShutdown => {
            rt.reset_for_shutdown();
            empty()
        }

        PluginMethod::PRequestNormalize => {
            let from_format = get_text(r, "FromFormat").unwrap_or_default().to_string();
            let to_format = get_text(r, "ToFormat").unwrap_or_default().to_string();
            if !from_format.trim().eq_ignore_ascii_case("gemini")
                || (!to_format.trim().is_empty()
                    && !to_format.trim().eq_ignore_ascii_case("antigravity"))
            {
                return empty();
            }
            let model = get_text(r, "Model").unwrap_or_default().to_string();
            let body = match get_segment_field(r, frame, "Body") {
                SegmentField::Absent => &[],
                SegmentField::Valid(bytes) => bytes,
                SegmentField::Invalid => {
                    return Err(V2Error::new(
                        "invalid_request",
                        "invalid Body segment reference",
                        Some(400),
                    ));
                }
            };
            match rt.handle_request_normalize(&from_format, &to_format, &model, body) {
                Some(PayloadResponse { body: Some(out) }) if !out.is_empty() => {
                    Ok(single_segment_response("Body", out))
                }
                _ => empty(),
            }
        }

        PluginMethod::PRequestInterceptBefore => {
            let req = RequestInterceptRequest {
                request_id: get_text(r, "RequestID").unwrap_or_default().to_string(),
                to_format: get_text(r, "ToFormat").unwrap_or_default().to_string(),
                headers: get_headers(r, "Headers"),
                metadata: get_json_object(r, frame, "Metadata"),
            };
            let resp = rt.handle_request_intercept_before(&req);
            if resp.headers.is_none()
                && resp.clear_headers.is_empty()
                && !resp.terminate
                && resp.status_code == 0
                && resp.response_headers.is_none()
                && resp.response_body.is_none()
            {
                empty()
            } else {
                Ok(encode_request_intercept_response(resp))
            }
        }

        PluginMethod::PRequestInterceptAfter => {
            let req = RequestInterceptRequest {
                request_id: get_text(r, "RequestID").unwrap_or_default().to_string(),
                to_format: get_text(r, "ToFormat").unwrap_or_default().to_string(),
                headers: get_headers(r, "Headers"),
                metadata: get_json_object(r, frame, "Metadata"),
            };
            match rt.handle_request_intercept_after(&req) {
                Some(resp) => Ok(encode_request_intercept_response(resp)),
                None => empty(),
            }
        }

        PluginMethod::PRequestComplete => {
            let completion = RequestCompletion {
                request_id: get_text(r, "RequestID").unwrap_or_default().to_string(),
                metadata: get_json_object(r, frame, "Metadata"),
            };
            rt.handle_request_complete(&completion);
            empty()
        }

        PluginMethod::PResponseInterceptAfter => {
            let kind = get_text(r, "Kind").unwrap_or_default().trim().to_string();
            let source_format = get_text(r, "SourceFormat")
                .unwrap_or_default()
                .trim()
                .to_string();
            // Skip reading segment bytes completely for non-model-list or non-Gemini responses.
            let body_opt = if (!kind.is_empty() && !kind.eq_ignore_ascii_case("model_list"))
                || (!source_format.is_empty() && !source_format.eq_ignore_ascii_case("gemini"))
            {
                None
            } else {
                match get_segment_field(r, frame, "Body") {
                    SegmentField::Absent => None,
                    SegmentField::Valid(bytes) => Some(bytes),
                    SegmentField::Invalid => {
                        return Err(V2Error::new(
                            "invalid_request",
                            "invalid Body segment reference",
                            Some(400),
                        ));
                    }
                }
            };
            match body_opt.and_then(|b| rt.handle_response_intercept_after(&kind, &source_format, b))
            {
                Some(ResponseInterceptResponse { body: Some(out) }) if !out.is_empty() => {
                    Ok(single_segment_response("Body", out))
                }
                _ => empty(),
            }
        }

        PluginMethod::PSchedulerPick => {
            let req = SchedulerPickRequest {
                provider: get_text(r, "Provider").unwrap_or_default().to_string(),
                providers: get_string_list(r, "Providers"),
                model: get_text(r, "Model").unwrap_or_default().to_string(),
                options: get_record(r, "Options").map(|o| SchedulerOptions {
                    headers: get_headers(Some(o), "Headers"),
                    metadata: get_json_object(Some(o), frame, "Metadata"),
                }),
                candidates: get_candidates(r, "Candidates"),
            };
            let resp = rt.handle_scheduler_pick(&req);
            Ok((encode_scheduler_pick_response(resp), Vec::new()))
        }

        PluginMethod::PSessionBindingOutcome => {
            let event = SessionBindingOutcomeEvent {
                result: get_text(r, "result").unwrap_or_default().to_string(),
                selection_id: get_text(r, "selection_id").unwrap_or_default().to_string(),
            };
            rt.handle_session_binding_outcome(&event);
            empty()
        }

        PluginMethod::PSessionBindingRestoreLookup => {
            let req = SessionBindingRestoreLookupRequest {
                binding_key: get_text(r, "binding_key").unwrap_or_default().to_string(),
                session_key: get_text(r, "session_key").unwrap_or_default().to_string(),
                alias_session_keys: get_string_list(r, "alias_session_keys"),
                provider: get_text(r, "provider").unwrap_or_default().to_string(),
                model: get_text(r, "model").unwrap_or_default().to_string(),
                affinity_ttl: get_i64(r, "affinity_ttl").unwrap_or(0),
                host_started_at: get_timestamp_rfc3339(r, "host_started_at").unwrap_or_default(),
                now: get_timestamp_rfc3339(r, "now").unwrap_or_default(),
                candidates: get_candidates(r, "candidates").unwrap_or_default(),
            };
            let resp = rt.handle_session_restore_lookup(&req);
            Ok((encode_restore_lookup_response(resp), Vec::new()))
        }

        PluginMethod::PSessionBindingRestoreEvent => {
            let ev = SessionBindingRestoreEvent {
                kind: get_text(r, "kind").unwrap_or_default().to_string(),
                binding_key: get_text(r, "binding_key").unwrap_or_default().to_string(),
                session_key: get_text(r, "session_key").unwrap_or_default().to_string(),
                alias_session_keys: get_string_list(r, "alias_session_keys"),
                provider: get_text(r, "provider").unwrap_or_default().to_string(),
                model: get_text(r, "model").unwrap_or_default().to_string(),
                auth_id: get_text(r, "auth_id").unwrap_or_default().to_string(),
                affinity_ttl: get_i64(r, "affinity_ttl").unwrap_or(0),
                observed_at: get_timestamp_rfc3339(r, "observed_at").unwrap_or_default(),
                expires_at: get_timestamp_rfc3339(r, "expires_at").unwrap_or_default(),
                host_started_at: get_timestamp_rfc3339(r, "host_started_at").unwrap_or_default(),
                cross_account: get_bool(r, "cross_account").unwrap_or(false),
                committed: get_bool(r, "committed").unwrap_or(false),
                sequence: get_u64(r, "sequence").unwrap_or(0),
            };
            rt.handle_session_restore_event(&ev);
            empty()
        }

        PluginMethod::PSessionBindingRestoreRelease => {
            let ev = SessionBindingRestoreReleaseEvent {
                session_keys: get_string_list(r, "session_keys"),
                binding_keys: get_string_list(r, "binding_keys"),
                auth_id: get_text(r, "auth_id").unwrap_or_default().to_string(),
                exclude_models: get_string_list(r, "exclude_models"),
                released_at: get_timestamp_rfc3339(r, "released_at").unwrap_or_default(),
                sequence: get_u64(r, "sequence").unwrap_or(0),
            };
            rt.handle_session_restore_release(&ev);
            empty()
        }

        PluginMethod::PUsageHandle => {
            let failure = match get_record(r, "Failure") {
                Some(f) => {
                    let status_code = i32::try_from(get_i64(Some(f), "StatusCode").unwrap_or(0))
                        .map_err(|_| {
                            V2Error::new(
                                "invalid_request",
                                "Failure.StatusCode out of range",
                                Some(400),
                            )
                        })?;
                    Some(UsageFailure {
                        status_code,
                        body: get_text(Some(f), "Body").unwrap_or_default().to_string(),
                    })
                }
                None => None,
            };
            let record = UsageRecord {
                request_id: get_text(r, "RequestID").unwrap_or_default().to_string(),
                selection_id: get_text(r, "SelectionID").unwrap_or_default().to_string(),
                provider: get_text(r, "Provider").unwrap_or_default().to_string(),
                model: get_text(r, "Model").unwrap_or_default().to_string(),
                auth_id: get_text(r, "AuthID").unwrap_or_default().to_string(),
                requested_at: get_timestamp_rfc3339(r, "RequestedAt").unwrap_or_default(),
                failed: get_bool(r, "Failed").unwrap_or(false),
                failure,
            };
            rt.handle_usage(&record);
            empty()
        }

        PluginMethod::PManagementRegister => {
            let reg = crate::management::register_management();
            let val = serde_json::to_value(&reg)
                .map_err(|e| V2Error::new("internal_error", e.to_string(), Some(500)))?;
            Ok((json_object_to_message(&val)?, Vec::new()))
        }

        PluginMethod::PManagementHandle => {
            let req = ManagementRequest {
                method: get_text(r, "Method").unwrap_or_default().to_string(),
                path: get_text(r, "Path").unwrap_or_default().to_string(),
                query: get_headers(r, "Query"),
            };
            let resp = crate::management::handle_management(&req, rt);
            Ok(encode_management_response(resp))
        }

        other => Err(V2Error::new(
            "unknown_method",
            format!("unsupported plugin RPC method: {}", other.as_str_name()),
            Some(404),
        )),
    }
}

// ---------------------------------------------------------------------------
// Host callbacks routed over ABI v2
// ---------------------------------------------------------------------------

fn host_method_id(method: &str) -> Option<HostMethod> {
    match method {
        METHOD_HOST_HTTP_DO => Some(HostMethod::HHttpDo),
        METHOD_HOST_LOG => Some(HostMethod::HLog),
        METHOD_HOST_AUTH_LIST => Some(HostMethod::HAuthList),
        METHOD_HOST_AUTH_GET => Some(HostMethod::HAuthGet),
        METHOD_HOST_AUTH_MODELS => Some(HostMethod::HAuthModels),
        METHOD_HOST_MODEL_CATALOG => Some(HostMethod::HModelCatalog),
        _ => None,
    }
}

struct CapturedReply {
    used: bool,
    result: Option<Result<Value, String>>,
    raw_http: Option<(i32, Vec<u8>)>,
    raw_mode: bool,
    parse_raw_json_field: bool,
}

unsafe extern "system" fn capture_host_reply(ticket: u64, frame: *const CpaFrameV2) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if ticket == 0 || frame.is_null() {
            return 1;
        }
        // SAFETY: Caller (`invoke_host_v2`) owns `CapturedReply` on its stack for this call.
        let slot = unsafe { &mut *(ticket as *mut CapturedReply) };
        if slot.used {
            slot.result = Some(Err("duplicate ABI v2 host reply".to_string()));
            return 1;
        }
        slot.used = true;
        if frame.is_null() || !frame.is_aligned() {
            slot.result = Some(Err("invalid ABI v2 host reply frame".to_string()));
            return 1;
        }
        // SAFETY: Read caller-reported `size` via raw pointer projection before forming `&CpaFrameV2`.
        let frame_size = unsafe { ptr::addr_of!((*frame).size).read() };
        if (frame_size as usize) < std::mem::size_of::<CpaFrameV2>() {
            slot.result = Some(Err("invalid ABI v2 host reply frame".to_string()));
            return 1;
        }
        // SAFETY: CPA guarantees `frame` is non-null, aligned, and full-size during synchronous `reply`.
        let f = unsafe { &*frame };
        if f.flags != 0 {
            slot.result = Some(Err("invalid ABI v2 host reply frame".to_string()));
            return 1;
        }
        let meta = match unsafe { read_view(f.metadata) } {
            Some(b) => b,
            None => {
                slot.result = Some(Err("invalid ABI v2 host reply metadata view".to_string()));
                return 1;
            }
        };
        if f.kind == CPA_V2_FAILURE {
            let msg = pb::Failure::decode(meta)
                .map(|fail| format!("{}: {}", fail.code, fail.message))
                .unwrap_or_else(|_| "ABI v2 host call failed".to_string());
            slot.result = Some(Err(msg));
            return 0;
        }
        if f.kind != CPA_V2_RESULT {
            slot.result = Some(Err(format!("unexpected ABI v2 reply kind: {}", f.kind)));
            return 1;
        }
        let decoded = match pb::Message::decode(meta) {
            Ok(m) => m,
            Err(e) => {
                slot.result = Some(Err(format!("decode ABI v2 host reply: {e}")));
                return 1;
            }
        };
        if slot.raw_mode {
            let r = decoded.fields.as_ref();
            let status = match i32::try_from(get_i64(r, "StatusCode").unwrap_or(0)) {
                Ok(v) => v,
                Err(_) => {
                    slot.result = Some(Err("host.http.do StatusCode out of range".to_string()));
                    return 1;
                }
            };
            let body = match get_segment_field(r, f, "Body") {
                SegmentField::Absent => Vec::new(),
                SegmentField::Valid(bytes) => bytes.to_vec(),
                SegmentField::Invalid => {
                    slot.result = Some(Err(
                        "invalid host.http.do Body segment reference".to_string(),
                    ));
                    return 1;
                }
            };
            slot.raw_http = Some((status, body));
            slot.result = Some(Ok(Value::Null));
            return 0;
        }
        // CPA encodes `rpcHostAuthGetResponse.JSON` (`json.RawMessage` = `[]byte`) as a raw
        // `Kind::Segment` in ABI v2. Validate and skip eager lossy UTF-8 decoding in `record_to_json`.
        let raw_json_override = if slot.parse_raw_json_field {
            match get_segment_field(decoded.fields.as_ref(), f, "json") {
                SegmentField::Absent => None,
                SegmentField::Invalid => {
                    slot.result = Some(Err(
                        "invalid host.auth.get json segment reference".to_string(),
                    ));
                    return 1;
                }
                SegmentField::Valid(raw_bytes) => match serde_json::from_slice::<Value>(raw_bytes) {
                    Ok(parsed) => Some(parsed),
                    Err(e) => {
                        slot.result =
                            Some(Err(format!("decode host.auth.get raw json segment: {e}")));
                        return 1;
                    }
                },
            }
        } else {
            None
        };
        let skip_field = raw_json_override.is_some().then_some("json");
        let mut val = match decoded.fields.as_ref() {
            Some(rec) => record_to_json_with_skip(rec, f, skip_field),
            None => Value::Object(Map::new()),
        };
        if let Some(parsed) = raw_json_override
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert("json".to_string(), parsed);
        }
        slot.result = Some(Ok(val));
        0
    }));
    res.unwrap_or(1)
}

fn invoke_host_v2(
    host: StoredHostV2,
    hm: HostMethod,
    req_msg: &pb::Message,
    raw_mode: bool,
    parse_raw_json_field: bool,
) -> Result<CapturedReply, String> {
    let meta = req_msg.encode_to_vec();
    let frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_REQUEST,
        flags: 0,
        count: 0,
        metadata: CpaViewV2::from_slice(&meta),
        segments: ptr::null(),
    };
    let mut captured = CapturedReply {
        used: false,
        result: None,
        raw_http: None,
        raw_mode,
        parse_raw_json_field,
    };
    let ticket = (&mut captured as *mut CapturedReply) as usize as u64;
    // SAFETY: `host.call` was validated at init; `captured` stays alive for the synchronous call.
    let rc = unsafe {
        (host.call)(
            host.instance,
            hm as u32,
            &frame,
            Some(capture_host_reply),
            ticket,
        )
    };
    if matches!(captured.result, Some(Err(_)))
        && let Some(Err(msg)) = captured.result.take()
    {
        return Err(msg);
    }
    if rc != 0 {
        return Err(format!("ABI v2 host call {} failed (rc={rc})", hm.as_str_name()));
    }
    if captured.result.is_none() {
        if hm == HostMethod::HLog {
            // Void method `host.log` is permitted to return 0 with no reply frame.
            captured.result = Some(Ok(Value::Object(Map::new())));
        } else {
            return Err(format!(
                "ABI v2 host call {} returned without reply",
                hm.as_str_name()
            ));
        }
    }
    Ok(captured)
}

pub fn host_call_v2_json<Req: Serialize, Resp: DeserializeOwned>(
    host: StoredHostV2,
    method: &str,
    request: &Req,
) -> Result<Resp, String> {
    let hm = host_method_id(method)
        .ok_or_else(|| format!("unsupported ABI v2 host callback: {method}"))?;
    let val = serde_json::to_value(request).map_err(|e| format!("encode host request: {e}"))?;
    let msg = json_object_to_message(&val).map_err(|e| e.message)?;
    let parse_raw_json = hm == HostMethod::HAuthGet;
    let mut captured = invoke_host_v2(host, hm, &msg, false, parse_raw_json)?;
    let out_val = captured
        .result
        .take()
        .unwrap_or_else(|| Ok(Value::Object(Map::new())))?;
    serde_json::from_value(out_val).map_err(|e| format!("decode host response: {e}"))
}

pub fn host_http_do_v2(host: StoredHostV2, req: &HostHttpRequest<'_>) -> Result<(i32, Vec<u8>), String> {
    let mut fields = vec![
        text_field("method", req.method),
        text_field("url", req.url),
    ];
    if let Some(hdrs) = req.headers.as_ref() {
        fields.push(pb::Field {
            name: "headers".to_string(),
            value: headers_to_pb(hdrs),
        });
    }
    let msg = pb::Message {
        fields: Some(pb::Record { fields }),
        ..Default::default()
    };
    let captured = invoke_host_v2(host, HostMethod::HHttpDo, &msg, true, false)?;
    captured
        .raw_http
        .ok_or_else(|| "host.http.do returned empty ABI v2 reply".to_string())
}

// ---------------------------------------------------------------------------
// Response / value conversion helpers
// ---------------------------------------------------------------------------

unsafe fn read_view<'a>(view: CpaViewV2) -> Option<&'a [u8]> {
    if view.len > isize::MAX as u64 {
        return None;
    }
    if view.len == 0 {
        return Some(&[]);
    }
    if view.ptr.is_null() {
        return None;
    }
    let _ = (view.ptr as usize).checked_add(view.len as usize)?;
    // SAFETY: Caller verified non-null, non-overflowing, and bounded length within current frame.
    Some(unsafe { std::slice::from_raw_parts(view.ptr, view.len as usize) })
}

fn send_success(
    reply: Option<CpaReplyV2>,
    ticket: u64,
    msg: &pb::Message,
    segments: &[Vec<u8>],
) -> i32 {
    let Some(reply_fn) = reply else {
        return 1;
    };
    let Ok(count) = u32::try_from(segments.len()) else {
        return send_failure(
            reply,
            ticket,
            "internal_error",
            "too many ABI v2 segments",
            Some(500),
        );
    };
    let meta = msg.encode_to_vec();
    let views: Vec<CpaViewV2> = segments.iter().map(|s| CpaViewV2::from_slice(s)).collect();
    let frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_RESULT,
        flags: 0,
        count,
        metadata: CpaViewV2::from_slice(&meta),
        segments: if views.is_empty() {
            ptr::null()
        } else {
            views.as_ptr()
        },
    };
    // SAFETY: Valid synchronous reply invocation for current ticket.
    unsafe { reply_fn(ticket, &frame) }
}

fn send_failure(
    reply: Option<CpaReplyV2>,
    ticket: u64,
    code: &str,
    message: &str,
    http_status: Option<i32>,
) -> i32 {
    let Some(reply_fn) = reply else {
        return 1;
    };
    let fail = pb::Failure {
        code: code.to_string(),
        message: message.to_string(),
        retryable: None,
        http_status,
        retry_after_seconds: None,
        credential_scoped: None,
    };
    let meta = fail.encode_to_vec();
    let frame = CpaFrameV2 {
        size: std::mem::size_of::<CpaFrameV2>() as u32,
        kind: CPA_V2_FAILURE,
        flags: 0,
        count: 0,
        metadata: CpaViewV2::from_slice(&meta),
        segments: ptr::null(),
    };
    // SAFETY: Valid synchronous reply invocation for current ticket.
    unsafe { reply_fn(ticket, &frame) }
}

fn single_segment_response(field_name: &str, bytes: Vec<u8>) -> (pb::Message, Vec<Vec<u8>>) {
    let len = bytes.len() as u64;
    let msg = pb::Message {
        fields: Some(pb::Record {
            fields: vec![pb::Field {
                name: field_name.to_string(),
                value: pb::Value {
                    kind: Some(Kind::Segment(pb::SegmentRef {
                        index: 0,
                        offset: 0,
                        length: len,
                    })),
                },
            }],
        }),
        ..Default::default()
    };
    (msg, vec![bytes])
}

fn encode_request_intercept_response(resp: RequestInterceptResponse) -> (pb::Message, Vec<Vec<u8>>) {
    let mut fields = Vec::new();
    let mut segments = Vec::new();
    if let Some(hdrs) = resp.headers.as_ref() {
        fields.push(pb::Field {
            name: "Headers".to_string(),
            value: headers_to_pb(hdrs),
        });
    }
    if !resp.clear_headers.is_empty() {
        fields.push(pb::Field {
            name: "ClearHeaders".to_string(),
            value: string_list_to_pb(&resp.clear_headers),
        });
    }
    if resp.terminate {
        fields.push(bool_field("Terminate", true));
    }
    if !resp.terminate_scope.is_empty() {
        fields.push(text_field("TerminateScope", &resp.terminate_scope));
    }
    if resp.status_code != 0 {
        fields.push(int_field("StatusCode", i64::from(resp.status_code)));
    }
    if let Some(hdrs) = resp.response_headers.as_ref() {
        fields.push(pb::Field {
            name: "ResponseHeaders".to_string(),
            value: headers_to_pb(hdrs),
        });
    }
    if let Some(body) = resp.response_body
        && !body.is_empty()
        && let Ok(idx) = u32::try_from(segments.len())
    {
        let len = body.len() as u64;
        segments.push(body);
        fields.push(pb::Field {
            name: "ResponseBody".to_string(),
            value: pb::Value {
                kind: Some(Kind::Segment(pb::SegmentRef {
                    index: idx,
                    offset: 0,
                    length: len,
                })),
            },
        });
    }
    (
        pb::Message {
            fields: Some(pb::Record { fields }),
            ..Default::default()
        },
        segments,
    )
}

fn encode_scheduler_pick_response(resp: SchedulerPickResponse) -> pb::Message {
    let mut fields = vec![bool_field("Handled", resp.handled)];
    if !resp.auth_id.is_empty() {
        fields.push(text_field("AuthID", &resp.auth_id));
    }
    if resp.reject {
        fields.push(bool_field("Reject", true));
    }
    if !resp.reject_reason.is_empty() {
        fields.push(text_field("RejectReason", &resp.reject_reason));
    }
    if !resp.reject_code.is_empty() {
        fields.push(text_field("RejectCode", &resp.reject_code));
    }
    if resp.reject_http_status != 0 {
        fields.push(int_field(
            "RejectHTTPStatus",
            i64::from(resp.reject_http_status),
        ));
    }
    if !resp.exclude_candidates.is_empty() {
        fields.push(pb::Field {
            name: "ExcludeCandidates".to_string(),
            value: string_list_to_pb(&resp.exclude_candidates),
        });
    }
    pb::Message {
        fields: Some(pb::Record { fields }),
        ..Default::default()
    }
}

fn encode_restore_lookup_response(resp: SessionBindingRestoreLookupResponse) -> pb::Message {
    let mut fields = Vec::new();
    if resp.handled {
        fields.push(bool_field("handled", true));
    }
    if !resp.auth_id.is_empty() {
        fields.push(text_field("auth_id", &resp.auth_id));
    }
    if let Some(ts) = parse_rfc3339_system_time(&resp.last_active_at) {
        fields.push(pb::Field {
            name: "last_active_at".to_string(),
            value: pb::Value {
                kind: Some(Kind::Timestamp(encode_go_time_binary_v1(ts))),
            },
        });
    }
    if let Some(ts) = parse_rfc3339_system_time(&resp.expires_at) {
        fields.push(pb::Field {
            name: "expires_at".to_string(),
            value: pb::Value {
                kind: Some(Kind::Timestamp(encode_go_time_binary_v1(ts))),
            },
        });
    }
    if resp.cross_account {
        fields.push(bool_field("cross_account", true));
    }
    pb::Message {
        fields: Some(pb::Record { fields }),
        ..Default::default()
    }
}

fn encode_management_response(resp: ManagementResponse) -> (pb::Message, Vec<Vec<u8>>) {
    let mut fields = vec![int_field("StatusCode", i64::from(resp.status_code))];
    let mut segments = Vec::new();
    if let Some(hdrs) = resp.headers.as_ref() {
        fields.push(pb::Field {
            name: "Headers".to_string(),
            value: headers_to_pb(hdrs),
        });
    }
    if let Some(body) = resp.body
        && !body.is_empty()
    {
        let len = body.len() as u64;
        segments.push(body);
        fields.push(pb::Field {
            name: "Body".to_string(),
            value: pb::Value {
                kind: Some(Kind::Segment(pb::SegmentRef {
                    index: 0,
                    offset: 0,
                    length: len,
                })),
            },
        });
    }
    (
        pb::Message {
            fields: Some(pb::Record { fields }),
            ..Default::default()
        },
        segments,
    )
}

fn get_field<'a>(r: Option<&'a pb::Record>, name: &str) -> Option<&'a Kind> {
    r?.fields
        .iter()
        .find(|f| f.name == name)?
        .value
        .kind
        .as_ref()
}

fn get_text<'a>(r: Option<&'a pb::Record>, name: &str) -> Option<&'a str> {
    match get_field(r, name) {
        Some(Kind::Text(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_bool(r: Option<&pb::Record>, name: &str) -> Option<bool> {
    match get_field(r, name) {
        Some(Kind::Boolean(b)) => Some(*b),
        _ => None,
    }
}

fn get_i64(r: Option<&pb::Record>, name: &str) -> Option<i64> {
    match get_field(r, name) {
        Some(Kind::Integer(i)) => Some(*i),
        Some(Kind::Unsigned(u)) => i64::try_from(*u).ok(),
        _ => None,
    }
}

fn get_u64(r: Option<&pb::Record>, name: &str) -> Option<u64> {
    match get_field(r, name) {
        Some(Kind::Unsigned(u)) => Some(*u),
        Some(Kind::Integer(i)) if *i >= 0 => Some(*i as u64),
        _ => None,
    }
}

fn get_record<'a>(r: Option<&'a pb::Record>, name: &str) -> Option<&'a pb::Record> {
    match get_field(r, name) {
        Some(Kind::Object(obj)) => Some(obj),
        _ => None,
    }
}

enum SegmentField<'a> {
    Absent,
    Valid(&'a [u8]),
    Invalid,
}

fn frame_segments_slice(frame: &CpaFrameV2) -> Option<&[CpaViewV2]> {
    if frame.count == 0 {
        return Some(&[]);
    }
    if frame.segments.is_null() || !frame.segments.is_aligned() {
        return None;
    }
    let count = usize::try_from(frame.count).ok()?;
    let total_bytes = count.checked_mul(std::mem::size_of::<CpaViewV2>())?;
    if total_bytes > isize::MAX as usize {
        return None;
    }
    let _ = (frame.segments as usize).checked_add(total_bytes)?;
    // SAFETY: Verified non-null, aligned, non-overflowing, and `<= isize::MAX` bytes.
    Some(unsafe { std::slice::from_raw_parts(frame.segments, count) })
}

fn read_segment_ref<'a>(frame: &'a CpaFrameV2, seg: &pb::SegmentRef) -> Option<&'a [u8]> {
    let segments = frame_segments_slice(frame)?;
    let view = *segments.get(usize::try_from(seg.index).ok()?)?;
    let slice = unsafe { read_view(view) }?;
    let start = usize::try_from(seg.offset).ok()?;
    let end_u64 = seg.offset.checked_add(seg.length)?;
    let end = usize::try_from(end_u64).ok()?;
    slice.get(start..end)
}

fn get_segment_field<'a>(
    r: Option<&'a pb::Record>,
    frame: &'a CpaFrameV2,
    name: &str,
) -> SegmentField<'a> {
    match get_field(r, name) {
        Some(Kind::Segment(seg)) => match read_segment_ref(frame, seg) {
            Some(bytes) => SegmentField::Valid(bytes),
            None => SegmentField::Invalid,
        },
        _ => SegmentField::Absent,
    }
}

fn get_string_list(r: Option<&pb::Record>, name: &str) -> Vec<String> {
    let Some(Kind::List(list)) = get_field(r, name) else {
        return Vec::new();
    };
    list.values
        .iter()
        .filter_map(|v| match v.kind.as_ref() {
            Some(Kind::Text(s)) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn get_headers(r: Option<&pb::Record>, name: &str) -> Option<HeaderMap> {
    let obj = get_record(r, name)?;
    let mut map = BTreeMap::new();
    for field in &obj.fields {
        if let Some(Kind::List(list)) = field.value.kind.as_ref() {
            let values: Vec<String> = list
                .values
                .iter()
                .filter_map(|v| match v.kind.as_ref() {
                    Some(Kind::Text(s)) => Some(s.clone()),
                    _ => None,
                })
                .collect();
            if !values.is_empty() {
                map.insert(field.name.clone(), values);
            }
        }
    }
    Some(map)
}

fn get_candidates(r: Option<&pb::Record>, name: &str) -> Option<Vec<SchedulerAuthCandidate>> {
    let Kind::List(list) = get_field(r, name)? else {
        return None;
    };
    let mut out = Vec::with_capacity(list.values.len());
    for v in &list.values {
        if let Some(Kind::Object(obj)) = v.kind.as_ref() {
            out.push(SchedulerAuthCandidate {
                id: get_text(Some(obj), "ID").unwrap_or_default().to_string(),
                provider: get_text(Some(obj), "Provider")
                    .unwrap_or_default()
                    .to_string(),
                priority: i32::try_from(
                    get_i64(Some(obj), "Priority")
                        .unwrap_or(0)
                        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)),
                )
                .unwrap_or(0),
            });
        }
    }
    Some(out)
}

fn get_timestamp_rfc3339(r: Option<&pb::Record>, name: &str) -> Option<String> {
    match get_field(r, name)? {
        Kind::Timestamp(raw) => decode_go_time_binary(raw).map(format_system_time_rfc3339),
        Kind::Text(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

fn get_json_object(
    r: Option<&pb::Record>,
    frame: &CpaFrameV2,
    name: &str,
) -> Option<Map<String, Value>> {
    let obj = get_record(r, name)?;
    match record_to_json(obj, frame) {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn record_to_json(rec: &pb::Record, frame: &CpaFrameV2) -> Value {
    record_to_json_with_skip(rec, frame, None)
}

fn record_to_json_with_skip(
    rec: &pb::Record,
    frame: &CpaFrameV2,
    skip_field: Option<&str>,
) -> Value {
    let mut map = Map::with_capacity(rec.fields.len());
    for field in &rec.fields {
        if skip_field == Some(field.name.as_str()) {
            continue;
        }
        let val = value_to_json(&field.value, frame);
        map.insert(field.name.clone(), val);
    }
    Value::Object(map)
}

fn value_to_json(v: &pb::Value, frame: &CpaFrameV2) -> Value {
    match v.kind.as_ref() {
        Some(Kind::Null(_)) | None => Value::Null,
        Some(Kind::Boolean(b)) => Value::Bool(*b),
        Some(Kind::Integer(i)) => Value::from(*i),
        Some(Kind::Unsigned(u)) => Value::from(*u),
        Some(Kind::Number(n)) => serde_json::Number::from_f64(*n)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Some(Kind::Text(s)) => Value::String(s.clone()),
        Some(Kind::Segment(seg)) => match read_segment_ref(frame, seg) {
            Some(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
            None => Value::Null,
        },
        Some(Kind::Object(obj)) => record_to_json(obj, frame),
        Some(Kind::List(list)) => {
            Value::Array(list.values.iter().map(|item| value_to_json(item, frame)).collect())
        }
        Some(Kind::Timestamp(raw)) => decode_go_time_binary(raw)
            .map(|ts| Value::String(format_system_time_rfc3339(ts)))
            .unwrap_or_else(|| Value::String(String::new())),
        Some(Kind::Error(fail)) => serde_json::json!({
            "code": fail.code,
            "message": fail.message,
            "http_status": fail.http_status,
        }),
    }
}

fn json_object_to_message(val: &Value) -> Result<pb::Message, V2Error> {
    match val {
        Value::Object(map) => Ok(pb::Message {
            fields: Some(json_map_to_record(map)),
            ..Default::default()
        }),
        Value::Null => Ok(pb::Message::default()),
        _ => Err(V2Error::new(
            "internal_error",
            "expected JSON object for ABI v2 record",
            Some(500),
        )),
    }
}

fn json_map_to_record(map: &Map<String, Value>) -> pb::Record {
    pb::Record {
        fields: map
            .iter()
            .map(|(k, v)| pb::Field {
                name: k.clone(),
                value: json_to_pb_value(v),
            })
            .collect(),
    }
}

fn json_to_pb_value(v: &Value) -> pb::Value {
    let kind = match v {
        Value::Null => Kind::Null(true),
        Value::Bool(b) => Kind::Boolean(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Kind::Integer(i)
            } else if let Some(u) = n.as_u64() {
                Kind::Unsigned(u)
            } else {
                Kind::Number(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => Kind::Text(s.clone()),
        Value::Array(arr) => Kind::List(pb::List {
            values: arr.iter().map(json_to_pb_value).collect(),
        }),
        Value::Object(map) => Kind::Object(json_map_to_record(map)),
    };
    pb::Value { kind: Some(kind) }
}

fn headers_to_pb(hdrs: &HeaderMap) -> pb::Value {
    pb::Value {
        kind: Some(Kind::Object(pb::Record {
            fields: hdrs
                .iter()
                .map(|(k, vals)| pb::Field {
                    name: k.clone(),
                    value: string_list_to_pb(vals),
                })
                .collect(),
        })),
    }
}

fn string_list_to_pb(vals: &[String]) -> pb::Value {
    pb::Value {
        kind: Some(Kind::List(pb::List {
            values: vals
                .iter()
                .map(|s| pb::Value {
                    kind: Some(Kind::Text(s.clone())),
                })
                .collect(),
        })),
    }
}

fn text_field(name: &str, value: &str) -> pb::Field {
    pb::Field {
        name: name.to_string(),
        value: pb::Value {
            kind: Some(Kind::Text(value.to_string())),
        },
    }
}

fn bool_field(name: &str, value: bool) -> pb::Field {
    pb::Field {
        name: name.to_string(),
        value: pb::Value {
            kind: Some(Kind::Boolean(value)),
        },
    }
}

fn int_field(name: &str, value: i64) -> pb::Field {
    pb::Field {
        name: name.to_string(),
        value: pb::Value {
            kind: Some(Kind::Integer(value)),
        },
    }
}

// ---------------------------------------------------------------------------
// Go `time.Time.MarshalBinary` (version 1 & 2) codec
// ---------------------------------------------------------------------------

/// Seconds between Go's internal epoch (0001-01-01T00:00:00Z) and Unix epoch (1970-01-01T00:00:00Z).
const GO_TIME_UNIX_TO_INTERNAL_SECS: i64 = (1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * 86_400;

/// Encodes a `SystemTime` into Go's 15-byte `time.Time.MarshalBinary()` format (version 1, UTC).
pub fn encode_go_time_binary_v1(ts: SystemTime) -> Vec<u8> {
    let dur = ts.duration_since(UNIX_EPOCH).unwrap_or_default();
    let sec = dur.as_secs() as i64 + GO_TIME_UNIX_TO_INTERNAL_SECS;
    let nsec = dur.subsec_nanos();
    let mut out = Vec::with_capacity(15);
    out.push(1u8); // version 1
    out.extend_from_slice(&sec.to_be_bytes());
    out.extend_from_slice(&nsec.to_be_bytes());
    out.extend_from_slice(&(-1i16).to_be_bytes()); // UTC (-1 sentinel)
    out
}

/// Decodes Go's `time.Time.MarshalBinary()` (version 1: 15 bytes, version 2: 16 bytes).
pub fn decode_go_time_binary(raw: &[u8]) -> Option<SystemTime> {
    if raw.len() < 15 {
        return None;
    }
    let version = raw[0];
    if (version == 1 && raw.len() != 15) || (version == 2 && raw.len() != 16) || (version != 1 && version != 2) {
        return None;
    }
    let sec_internal = i64::from_be_bytes([
        raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8],
    ]);
    let nsec = u32::from_be_bytes([raw[9], raw[10], raw[11], raw[12]]);
    if nsec >= 1_000_000_000 {
        return None;
    }
    let unix_secs = sec_internal.checked_sub(GO_TIME_UNIX_TO_INTERNAL_SECS)?;
    if unix_secs < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::new(unix_secs as u64, nsec))
}
