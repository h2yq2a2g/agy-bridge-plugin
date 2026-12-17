//! CLIProxyAPI C ABI v1 & Schema v15 RPC wire definitions and host callback helpers.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::RwLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

pub const ABI_VERSION: u32 = 1;
pub const SCHEMA_VERSION: u32 = 15;

// Plugin RPC methods
pub const METHOD_PLUGIN_REGISTER: &str = "plugin.register";
pub const METHOD_PLUGIN_RECONFIGURE: &str = "plugin.reconfigure";
pub const METHOD_PLUGIN_QUIESCE: &str = "plugin.quiesce";
pub const METHOD_PLUGIN_SHUTDOWN: &str = "plugin.shutdown";

pub const METHOD_REQUEST_NORMALIZE: &str = "request.normalize";
pub const METHOD_REQUEST_INTERCEPT_BEFORE: &str = "request.intercept_before";
pub const METHOD_REQUEST_INTERCEPT_AFTER: &str = "request.intercept_after";
pub const METHOD_REQUEST_COMPLETE: &str = "request.complete";

pub const METHOD_RESPONSE_INTERCEPT_AFTER: &str = "response.intercept_after";
pub const METHOD_RESPONSE_INTERCEPT_STREAM_CHUNK: &str = "response.intercept_stream_chunk";

pub const METHOD_SCHEDULER_PICK: &str = "scheduler.pick";
pub const METHOD_SESSION_BINDING_OUTCOME: &str = "session_binding.outcome";
pub const METHOD_USAGE_HANDLE: &str = "usage.handle";

pub const METHOD_MANAGEMENT_REGISTER: &str = "management.register";
pub const METHOD_MANAGEMENT_HANDLE: &str = "management.handle";

// Host callback RPC methods
pub const METHOD_HOST_LOG: &str = "host.log";
pub const METHOD_HOST_AUTH_LIST: &str = "host.auth.list";
pub const METHOD_HOST_AUTH_GET: &str = "host.auth.get";
pub const METHOD_HOST_AUTH_MODELS: &str = "host.auth.models";

pub const STREAM_CHUNK_HEADER_INIT_INDEX: i32 = -1;

pub type HeaderMap = BTreeMap<String, Vec<String>>;
pub type QueryMap = BTreeMap<String, Vec<String>>;

#[repr(C)]
pub struct CliproxyBuffer {
    pub ptr: *mut u8,
    pub len: usize,
}

pub type HostCallFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const u8, usize, *mut CliproxyBuffer) -> i32;
pub type HostFreeFn = unsafe extern "C" fn(*mut c_void, usize);
pub type PluginCallFn =
    unsafe extern "C" fn(*const c_char, *const u8, usize, *mut CliproxyBuffer) -> i32;
pub type PluginFreeFn = unsafe extern "C" fn(*mut c_void, usize);
pub type PluginShutdownFn = unsafe extern "C" fn();

#[repr(C)]
pub struct CliproxyHostApi {
    pub abi_version: u32,
    pub host_ctx: *mut c_void,
    pub call: Option<HostCallFn>,
    pub free_buffer: Option<HostFreeFn>,
}

#[repr(C)]
pub struct CliproxyPluginApi {
    pub abi_version: u32,
    pub call: Option<PluginCallFn>,
    pub free_buffer: Option<PluginFreeFn>,
    pub shutdown: Option<PluginShutdownFn>,
}

#[derive(Clone, Copy)]
struct StoredHostApi {
    host_ctx: usize,
    call: HostCallFn,
    free_buffer: Option<HostFreeFn>,
}

static HOST_API: RwLock<Option<StoredHostApi>> = RwLock::new(None);

/// Stores the host callback table provided during `cliproxy_plugin_init`.
///
/// Returns `Err` if a non-null host table declares an unsupported `abi_version`.
///
/// # Safety
/// The caller must pass either a null pointer or a valid `CliproxyHostApi` pointer
/// whose `host_ctx` and function pointers remain valid until shutdown.
pub unsafe fn install_host_api(host: *const CliproxyHostApi) -> Result<(), &'static str> {
    let stored = if host.is_null() {
        None
    } else {
        // SAFETY: Checked non-null above and guaranteed readable by CPA host during init.
        let api = unsafe { &*host };
        if api.abi_version != ABI_VERSION {
            return Err("unsupported host ABI version");
        }
        api.call.map(|call| StoredHostApi {
            host_ctx: api.host_ctx as usize,
            call,
            free_buffer: api.free_buffer,
        })
    };
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    *guard = stored;
    Ok(())
}

pub fn clear_host_api() {
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

/// Allocates a buffer owned across the C ABI boundary and writes its pointer + length to `out`.
///
/// # Safety
/// `out` must be either null or a valid writable pointer to a `CliproxyBuffer`.
pub unsafe fn write_buffer(out: *mut CliproxyBuffer, bytes: &[u8]) {
    if out.is_null() {
        return;
    }
    if bytes.is_empty() {
        // SAFETY: `out` is non-null and writable per caller contract.
        unsafe {
            (*out).ptr = ptr::null_mut();
            (*out).len = 0;
        }
        return;
    }
    let boxed: Box<[u8]> = bytes.to_vec().into_boxed_slice();
    let len = boxed.len();
    let raw = Box::into_raw(boxed) as *mut u8;
    // SAFETY: `out` is non-null and writable per caller contract.
    unsafe {
        (*out).ptr = raw;
        (*out).len = len;
    }
}

/// Frees a buffer previously allocated by [`write_buffer`].
///
/// # Safety
/// `ptr` and `len` must match a previous non-empty allocation from [`write_buffer`].
pub unsafe fn free_buffer(ptr: *mut c_void, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let slice_ptr = ptr::slice_from_raw_parts_mut(ptr as *mut u8, len);
    // SAFETY: Reclaims the exact `Box<[u8]>` leaked by `write_buffer`.
    unsafe {
        let _ = Box::from_raw(slice_ptr);
    }
}

struct HostBufferGuard {
    ptr: *mut u8,
    len: usize,
    free_fn: Option<HostFreeFn>,
}

impl Drop for HostBufferGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null()
            && let Some(free_fn) = self.free_fn
        {
            // SAFETY: Matches buffer allocated by `api.call`.
            unsafe {
                free_fn(self.ptr as *mut c_void, self.len);
            }
        }
    }
}

/// Invokes a CPA host callback RPC method (e.g., `host.auth.list`, `host.log`).
pub fn host_call_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    method: &str,
    request: &Req,
) -> Result<Resp, String> {
    let api = (*HOST_API.read().unwrap_or_else(|e| e.into_inner()))
        .ok_or_else(|| "host callback api unavailable".to_string())?;

    let c_method = CString::new(method).map_err(|_| "invalid host method name".to_string())?;
    let payload = serde_json::to_vec(request).map_err(|e| format!("encode host request: {e}"))?;

    let mut out = CliproxyBuffer {
        ptr: ptr::null_mut(),
        len: 0,
    };

    // SAFETY: `api.call` and `api.host_ctx` were supplied by the CPA host at init.
    let rc = unsafe {
        (api.call)(
            api.host_ctx as *mut c_void,
            c_method.as_ptr(),
            if payload.is_empty() {
                ptr::null()
            } else {
                payload.as_ptr()
            },
            payload.len(),
            &mut out as *mut CliproxyBuffer,
        )
    };

    let buf_guard = HostBufferGuard {
        ptr: out.ptr,
        len: out.len,
        free_fn: api.free_buffer,
    };

    let raw_bytes = if !buf_guard.ptr.is_null() && buf_guard.len > 0 {
        // SAFETY: Host populated `out.ptr` with `out.len` valid bytes.
        let slice = unsafe { std::slice::from_raw_parts(buf_guard.ptr, buf_guard.len) };
        slice.to_vec()
    } else {
        Vec::new()
    };

    drop(buf_guard);

    if raw_bytes.is_empty() {
        return Err(format!("host call {method} returned empty response (rc={rc})"));
    }

    let envelope: RpcEnvelope<Resp> =
        serde_json::from_slice(&raw_bytes).map_err(|e| format!("decode host response: {e}"))?;
    if !envelope.ok {
        let msg = envelope
            .error
            .map(|err| format!("{}: {}", err.code, err.message))
            .unwrap_or_else(|| format!("host call {method} failed (rc={rc})"));
        return Err(msg);
    }
    envelope
        .result
        .ok_or_else(|| format!("host call {method} missing result"))
}

pub fn host_log(level: &str, message: &str, host_callback_id: Option<&str>, fields: Option<Value>) {
    #[derive(Serialize)]
    struct LogReq<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        host_callback_id: Option<&'a str>,
        level: &'a str,
        message: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        fields: Option<Value>,
    }
    let req = LogReq {
        host_callback_id: host_callback_id.filter(|s| !s.is_empty()),
        level,
        message,
        fields,
    };
    let _: Result<Value, String> = host_call_json(METHOD_HOST_LOG, &req);
}

/// Converts a C string pointer into a Rust `&str`.
///
/// # Safety
/// `ptr` must be null or a valid NUL-terminated UTF-8 C string.
pub unsafe fn c_str_to_str<'a>(ptr: *const c_char) -> Result<&'a str, &'static str> {
    if ptr.is_null() {
        return Err("method is required");
    }
    // SAFETY: Non-null C string supplied by CPA host.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| "method is not utf-8")
}

// ---------------------------------------------------------------------------
// Base64 helpers for Go `[]byte` JSON fields
// ---------------------------------------------------------------------------

pub mod base64_bytes {
    use super::*;

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = BASE64_STANDARD.encode(bytes);
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(Vec::new()),
            Some(s) if s.is_empty() => Ok(Vec::new()),
            Some(s) => BASE64_STANDARD
                .decode(s.as_bytes())
                .map_err(serde::de::Error::custom),
        }
    }
}

pub mod base64_opt_bytes {
    use super::*;

    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(data) if !data.is_empty() => {
                let encoded = BASE64_STANDARD.encode(data);
                serializer.serialize_str(&encoded)
            }
            _ => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(s) if s.is_empty() => Ok(None),
            Some(s) => BASE64_STANDARD
                .decode(s.as_bytes())
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }
}

// ---------------------------------------------------------------------------
// Envelope & Lifecycle RPC types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcEnvelope<T> {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

pub fn ok_envelope_bytes<T: Serialize>(result: T) -> Vec<u8> {
    let env = RpcEnvelope {
        ok: true,
        result: Some(result),
        error: None,
    };
    serde_json::to_vec(&env).unwrap_or_else(|_| br#"{"ok":true,"result":{}}"#.to_vec())
}

pub fn err_envelope_bytes(code: &str, message: &str, http_status: Option<u16>) -> Vec<u8> {
    let env = RpcEnvelope::<Value> {
        ok: false,
        result: None,
        error: Some(RpcError {
            code: code.to_string(),
            message: message.to_string(),
            http_status,
        }),
    };
    serde_json::to_vec(&env).unwrap_or_else(|_| {
        br#"{"ok":false,"error":{"code":"internal_error","message":"serialization error"}}"#
            .to_vec()
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct RpcLifecycleRequest {
    #[serde(default, with = "base64_bytes")]
    pub config_yaml: Vec<u8>,
    #[serde(default)]
    pub schema_version: u32,
}

#[derive(Debug, Serialize)]
pub struct RpcRegistration {
    pub schema_version: u32,
    pub metadata: PluginMetadata,
    pub capabilities: RpcCapabilities,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PluginMetadata {
    pub name: String,
    pub version: String,
    pub author: String,
    pub git_hub_repository: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub logo: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub config_fields: Vec<ConfigField>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ConfigField {
    pub name: String,
    #[serde(rename = "Type")]
    pub field_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    pub description: String,
}

#[derive(Debug, Default, Serialize)]
pub struct RpcCapabilities {
    #[serde(skip_serializing_if = "is_false")]
    pub request_normalizer: bool,
    pub request_interceptor: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub request_interceptor_omit_body_before: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub request_interceptor_omit_body_after: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub request_lifecycle_plugin: bool,
    pub response_interceptor: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub response_interceptor_omit_request_bodies: bool,
    pub response_stream_interceptor: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub stream_chunk_omit_request_bodies_on_header_init: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub session_binding_advisor: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub session_binding_outcome_observer: bool,
    pub usage_plugin: bool,
    pub management_api: bool,
}

// ---------------------------------------------------------------------------
// Request / Response / Stream Intercept RPC types (PascalCase Go struct wire)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct RequestInterceptRequest {
    #[serde(rename = "RequestID", default)]
    pub request_id: String,
    #[serde(rename = "TraceID", default)]
    pub trace_id: String,
    #[serde(rename = "SourceFormat", default)]
    pub source_format: String,
    #[serde(rename = "ToFormat", default)]
    pub to_format: String,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "RequestedModel", default)]
    pub requested_model: String,
    #[serde(rename = "Stream", default)]
    pub stream: bool,
    #[serde(rename = "Headers", default)]
    pub headers: Option<HeaderMap>,
    #[serde(rename = "Metadata", default)]
    pub metadata: Option<Map<String, Value>>,
    #[serde(default)]
    pub host_callback_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct RequestTransformRequest {
    #[serde(rename = "FromFormat", default)]
    pub from_format: String,
    #[serde(rename = "ToFormat", default)]
    pub to_format: String,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "Stream", default)]
    pub stream: bool,
    #[serde(rename = "Body", default, with = "base64_bytes")]
    pub body: Vec<u8>,
}

#[derive(Debug, Default, Serialize)]
pub struct PayloadResponse {
    #[serde(
        rename = "Body",
        default,
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Default, Serialize)]
pub struct RequestInterceptResponse {
    #[serde(rename = "Headers", skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderMap>,
    #[serde(
        rename = "Body",
        default,
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Vec<u8>>,
    #[serde(rename = "ClearHeaders", skip_serializing_if = "Vec::is_empty")]
    pub clear_headers: Vec<String>,
    #[serde(rename = "Terminate", skip_serializing_if = "is_false")]
    pub terminate: bool,
    #[serde(rename = "TerminateScope", skip_serializing_if = "String::is_empty")]
    pub terminate_scope: String,
    #[serde(rename = "StatusCode", skip_serializing_if = "is_zero_i32")]
    pub status_code: i32,
    #[serde(rename = "ResponseHeaders", skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<HeaderMap>,
    #[serde(
        rename = "ResponseBody",
        default,
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub response_body: Option<Vec<u8>>,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Default, Deserialize)]
pub struct RequestCompletion {
    #[serde(rename = "RequestID", default)]
    pub request_id: String,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "Outcome", default)]
    pub outcome: String,
    #[serde(rename = "StatusCode", default)]
    pub status_code: i32,
    #[serde(rename = "Metadata", default)]
    pub metadata: Option<Map<String, Value>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ResponseInterceptRequest {
    #[serde(rename = "Kind", default)]
    pub kind: String,
    #[serde(rename = "RequestID", default)]
    pub request_id: String,
    #[serde(rename = "SourceFormat", default)]
    pub source_format: String,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "RequestedModel", default)]
    pub requested_model: String,
    #[serde(rename = "Stream", default)]
    pub stream: bool,
    #[serde(rename = "RequestHeaders", default)]
    pub request_headers: Option<HeaderMap>,
    #[serde(rename = "ResponseHeaders", default)]
    pub response_headers: Option<HeaderMap>,
    #[serde(rename = "Body", default, with = "base64_bytes")]
    pub body: Vec<u8>,
    #[serde(rename = "StatusCode", default)]
    pub status_code: i32,
    #[serde(rename = "Metadata", default)]
    pub metadata: Option<Map<String, Value>>,
    #[serde(default)]
    pub host_callback_id: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ResponseInterceptResponse {
    #[serde(rename = "Headers", skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderMap>,
    #[serde(
        rename = "Body",
        default,
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Vec<u8>>,
    #[serde(rename = "ClearHeaders", skip_serializing_if = "Vec::is_empty")]
    pub clear_headers: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct StreamChunkInterceptRequest {
    #[serde(rename = "RequestID", default)]
    pub request_id: String,
    #[serde(rename = "SourceFormat", default)]
    pub source_format: String,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "RequestedModel", default)]
    pub requested_model: String,
    #[serde(rename = "RequestHeaders", default)]
    pub request_headers: Option<HeaderMap>,
    #[serde(rename = "ResponseHeaders", default)]
    pub response_headers: Option<HeaderMap>,
    #[serde(rename = "Body", default, with = "base64_bytes")]
    pub body: Vec<u8>,
    #[serde(rename = "ChunkIndex", default)]
    pub chunk_index: i32,
    #[serde(rename = "Metadata", default)]
    pub metadata: Option<Map<String, Value>>,
}

#[derive(Debug, Default, Serialize)]
pub struct StreamChunkInterceptResponse {
    #[serde(rename = "Headers", skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderMap>,
    #[serde(
        rename = "Body",
        default,
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Vec<u8>>,
    #[serde(rename = "ClearHeaders", skip_serializing_if = "Vec::is_empty")]
    pub clear_headers: Vec<String>,
    #[serde(rename = "DropChunk", skip_serializing_if = "is_false")]
    pub drop_chunk: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

// ---------------------------------------------------------------------------
// SessionBindingAdvisor, Outcome Observer & Usage RPC types
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct SchedulerPickRequest {
    #[serde(rename = "Provider", default)]
    pub provider: String,
    #[serde(rename = "Providers", default)]
    pub providers: Option<Vec<String>>,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "Stream", default)]
    pub stream: bool,
    #[serde(rename = "Options", default)]
    pub options: Option<SchedulerOptions>,
    #[serde(rename = "Candidates", default)]
    pub candidates: Option<Vec<SchedulerAuthCandidate>>,
    #[serde(default)]
    pub host_callback_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct SchedulerOptions {
    #[serde(rename = "Metadata", default)]
    pub metadata: Option<Map<String, Value>>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct SchedulerAuthCandidate {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "Provider", default)]
    pub provider: String,
    #[serde(rename = "Priority", default)]
    pub priority: i32,
}

#[derive(Debug, Default, Serialize)]
pub struct SchedulerPickResponse {
    #[serde(rename = "AuthID", skip_serializing_if = "String::is_empty")]
    pub auth_id: String,
    #[serde(rename = "Handled")]
    pub handled: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct SessionBindingOutcomeEvent {
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub selection_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct UsageRecord {
    #[serde(rename = "RequestID", default)]
    pub request_id: String,
    #[serde(rename = "SelectionID", default)]
    pub selection_id: String,
    #[serde(rename = "Provider", default)]
    pub provider: String,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "SessionID", default)]
    pub session_id: String,
    #[serde(rename = "ParentSessionID", default)]
    pub parent_session_id: String,
    #[serde(rename = "AuthID", default)]
    pub auth_id: String,
    #[serde(rename = "AuthIndex", default)]
    pub auth_index: String,
    #[serde(rename = "Failed", default)]
    pub failed: bool,
    #[serde(rename = "Failure", default)]
    pub failure: Option<UsageFailure>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UsageFailure {
    #[serde(rename = "StatusCode", default)]
    pub status_code: i32,
}

// ---------------------------------------------------------------------------
// Management API & Resource Route RPC types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ManagementRegistrationResponse {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ManagementRoute>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourceRoute>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ManagementRoute {
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ResourceRoute {
    pub path: String,
    pub menu: String,
    pub description: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct ManagementRequest {
    #[serde(rename = "Method", default)]
    pub method: String,
    #[serde(rename = "Path", default)]
    pub path: String,
    #[serde(rename = "Headers", default)]
    pub headers: Option<HeaderMap>,
    #[serde(rename = "Query", default)]
    pub query: Option<QueryMap>,
    #[serde(rename = "Body", default, with = "base64_bytes")]
    pub body: Vec<u8>,
    #[serde(default)]
    pub host_callback_id: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ManagementResponse {
    #[serde(rename = "StatusCode")]
    pub status_code: i32,
    #[serde(rename = "Headers", skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderMap>,
    #[serde(
        rename = "Body",
        default,
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Host Auth Callback RPC types (snake_case)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct HostAuthListResponse {
    #[serde(default)]
    pub files: Vec<HostAuthFileEntry>,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct HostAuthFileEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub auth_index: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub modtime: String,
    #[serde(default)]
    pub runtime_only: bool,
    #[serde(rename = "type", default)]
    pub auth_type: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub unavailable: bool,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub success: i64,
    #[serde(default)]
    pub failed: i64,
}

#[derive(Debug, Serialize)]
pub struct HostAuthGetRequest<'a> {
    pub auth_index: &'a str,
}

#[derive(Debug, Default, Deserialize)]
pub struct HostAuthGetResponse {
    #[serde(default)]
    pub auth_index: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub json: Value,
}

#[derive(Debug, Default, Serialize)]
pub struct HostAuthModelsRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_index: Option<&'a str>,
}

#[derive(Debug, Default, Deserialize)]
pub struct HostAuthModelsResponse {
    #[serde(default)]
    pub credentials: Vec<HostAuthModels>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct HostAuthModels {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub auth_index: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub models: Vec<String>,
}

/// Case-insensitive lookup for the first non-empty value of an HTTP header map.
pub fn header_first<'a>(headers: Option<&'a HeaderMap>, name: &str) -> Option<&'a str> {
    let map = headers?;
    for (k, values) in map {
        if k.eq_ignore_ascii_case(name) {
            for v in values {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    None
}

/// Returns true if the request carries `X-Agy-Bridge-Client`.
pub fn is_agy_bridge_request(headers: Option<&HeaderMap>) -> bool {
    header_first(headers, "x-agy-bridge-client").is_some()
}
