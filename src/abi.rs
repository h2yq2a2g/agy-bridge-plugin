//! CLIProxyAPI C ABI v1 & Schema v16 RPC wire definitions and dual-ABI host callback helpers.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::RwLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

pub const ABI_VERSION: u32 = 1;
pub const SCHEMA_VERSION: u32 = 16;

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

pub const METHOD_SCHEDULER_PICK: &str = "scheduler.pick";
pub const METHOD_SESSION_BINDING_OUTCOME: &str = "session_binding.outcome";
pub const METHOD_SESSION_BINDING_RESTORE_LOOKUP: &str = "session_binding.restore.lookup";
pub const METHOD_SESSION_BINDING_RESTORE_EVENT: &str = "session_binding.restore.event";
pub const METHOD_SESSION_BINDING_RESTORE_RELEASE: &str = "session_binding.restore.release";
pub const METHOD_USAGE_HANDLE: &str = "usage.handle";

pub const METHOD_MANAGEMENT_REGISTER: &str = "management.register";
pub const METHOD_MANAGEMENT_HANDLE: &str = "management.handle";

// Host callback RPC methods
pub const METHOD_HOST_LOG: &str = "host.log";
pub const METHOD_HOST_HTTP_DO: &str = "host.http.do";
pub const METHOD_HOST_AUTH_LIST: &str = "host.auth.list";
pub const METHOD_HOST_AUTH_GET: &str = "host.auth.get";
pub const METHOD_HOST_AUTH_MODELS: &str = "host.auth.models";
pub const METHOD_HOST_MODEL_CATALOG: &str = "host.model.catalog";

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

#[derive(Clone, Copy)]
pub struct StoredHostV2 {
    pub instance: u64,
    pub call: crate::abi_v2::CpaCallV2,
}

#[derive(Clone, Copy)]
enum StoredHostTransport {
    V1(StoredHostApi),
    V2(StoredHostV2),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InstanceToken {
    V1(u64),
    V2 {
        plugin_instance: u64,
        host_instance: u64,
    },
}

#[derive(Default)]
struct HostRegistry {
    active: Option<StoredHostTransport>,
    instances: Vec<(InstanceToken, StoredHostTransport)>,
    next_plugin_instance: u64,
}

impl HostRegistry {
    fn sync_active(&mut self) {
        self.active = self.instances.last().map(|(_, transport)| *transport);
    }

    fn upsert(&mut self, token: InstanceToken, transport: StoredHostTransport) {
        self.instances.retain(|(existing, _)| *existing != token);
        self.instances.push((token, transport));
        self.sync_active();
    }

    fn remove_matching<F>(&mut self, predicate: F) -> (bool, bool)
    where
        F: Fn(InstanceToken) -> bool,
    {
        let before = self.instances.len();
        self.instances.retain(|(token, _)| !predicate(*token));
        let removed = self.instances.len() < before;
        self.sync_active();
        (removed, self.active.is_none())
    }
}

static HOST_API: std::sync::LazyLock<RwLock<HostRegistry>> =
    std::sync::LazyLock::new(|| RwLock::new(HostRegistry::default()));

/// Stores the host callback table provided during `cliproxy_plugin_init`.
///
/// # Safety
/// The caller must pass either a null pointer or a valid `CliproxyHostApi` pointer
/// whose `host_ctx` and function pointers remain valid until shutdown.
pub unsafe fn install_host_api(host: *const CliproxyHostApi) -> Result<(), &'static str> {
    let stored = if host.is_null() {
        None
    } else {
        if !host.is_aligned() {
            return Err("misaligned host API pointer");
        }
        // SAFETY: Checked non-null and aligned above; guaranteed readable by CPA host during init.
        let api = unsafe { &*host };
        if api.abi_version != ABI_VERSION {
            return Err("unsupported host ABI version");
        }
        api.call.map(|call| {
            StoredHostTransport::V1(StoredHostApi {
                host_ctx: api.host_ctx as usize,
                call,
                free_buffer: api.free_buffer,
            })
        })
    };
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    match stored {
        Some(transport) => guard.upsert(InstanceToken::V1(0), transport),
        None => {
            let _ = guard.remove_matching(|tok| tok == InstanceToken::V1(0));
        }
    }
    Ok(())
}

/// Registers an ABI v2 host callback table under a unique plugin instance ID inside the single
/// `HOST_API` lock so overlapping inits and failed-reload rollbacks cannot lose the prior handle.
pub(crate) fn register_host_api_v2(host: StoredHostV2) -> u64 {
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    guard.next_plugin_instance = guard.next_plugin_instance.checked_add(1).unwrap_or(1);
    let plugin_instance = guard.next_plugin_instance;
    guard.upsert(
        InstanceToken::V2 {
            plugin_instance,
            host_instance: host.instance,
        },
        StoredHostTransport::V2(host),
    );
    plugin_instance
}

/// Returns `true` if `plugin_instance` is currently registered and active.
pub(crate) fn is_plugin_instance_active_v2(plugin_instance: u64) -> bool {
    let guard = HOST_API.read().unwrap_or_else(|e| e.into_inner());
    guard.instances.iter().any(|(tok, _)| {
        matches!(tok, InstanceToken::V2 { plugin_instance: id, .. } if *id == plugin_instance)
    })
}

/// Unregisters an ABI v2 plugin instance, restoring the previous active host transport if one
/// remains. Returns `true` only when this call removed the instance AND no active instance remains.
pub(crate) fn unregister_host_api_v2(plugin_instance: u64) -> bool {
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    let (removed, empty) = guard.remove_matching(
        |tok| matches!(tok, InstanceToken::V2 { plugin_instance: id, .. } if id == plugin_instance),
    );
    removed && empty
}

/// Unregisters the ABI v1 host slot, restoring any remaining active transport.
/// Returns `true` only when this call removed the v1 slot AND no active instance remains.
pub(crate) fn unregister_host_api_v1() -> bool {
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    let (removed, empty) = guard.remove_matching(|tok| tok == InstanceToken::V1(0));
    removed && empty
}

/// Stores the ABI v2 host callback table provided during `cliproxy_plugin_init_v2`.
pub fn install_host_api_v2(host: StoredHostV2) {
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    guard.upsert(
        InstanceToken::V2 {
            plugin_instance: 0,
            host_instance: host.instance,
        },
        StoredHostTransport::V2(host),
    );
}

pub fn clear_host_api_v1_if_active() {
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    if matches!(guard.active, Some(StoredHostTransport::V1(_))) {
        let _ = guard.remove_matching(|tok| matches!(tok, InstanceToken::V1(_)));
    }
}

pub fn clear_host_api_v2_if_instance(instance: u64) {
    let mut guard = HOST_API.write().unwrap_or_else(|e| e.into_inner());
    let _ = guard.remove_matching(
        |tok| matches!(tok, InstanceToken::V2 { host_instance, .. } if host_instance == instance),
    );
}

pub fn active_abi_version() -> u32 {
    match HOST_API.read().unwrap_or_else(|e| e.into_inner()).active {
        Some(StoredHostTransport::V2(_)) => 2,
        Some(StoredHostTransport::V1(_)) => 1,
        None => 0,
    }
}

pub fn has_host_api() -> bool {
    HOST_API
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .active
        .is_some()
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

/// Invokes a CPA host callback RPC method (e.g., `host.auth.list`, `host.log`, `host.model.catalog`),
/// transparently routing over whichever native ABI (v1 JSON or v2 Protobuf) initialized this plugin.
pub fn host_call_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    method: &str,
    request: &Req,
) -> Result<Resp, String> {
    let transport = HOST_API
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .active
        .ok_or_else(|| "host callback api unavailable".to_string())?;

    let api = match transport {
        StoredHostTransport::V2(v2) => {
            return crate::abi_v2::host_call_v2_json(v2, method, request);
        }
        StoredHostTransport::V1(v1) => v1,
    };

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
        if buf_guard.len > isize::MAX as usize
            || (buf_guard.ptr as usize).checked_add(buf_guard.len).is_none()
        {
            return Err(format!("host call {method} returned invalid buffer bounds"));
        }
        // SAFETY: Host populated `out.ptr` with `out.len` valid bytes within bounds.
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
    if rc != 0 {
        return Err(format!("host call {method} failed (rc={rc})"));
    }
    envelope
        .result
        .ok_or_else(|| format!("host call {method} missing result"))
}

pub fn host_http_do_raw(req: &HostHttpRequest<'_>) -> Result<(i32, Vec<u8>), String> {
    let transport = HOST_API
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .active
        .ok_or_else(|| "host callback api unavailable".to_string())?;
    if let StoredHostTransport::V2(v2) = transport {
        return crate::abi_v2::host_http_do_v2(v2, req);
    }
    let resp: HostHttpResponse = host_call_json(METHOD_HOST_HTTP_DO, req)?;
    Ok((resp.status_code, resp.body))
}

pub fn host_log(level: &str, message: &str, fields: Option<Value>) {
    #[derive(Serialize)]
    struct LogReq<'a> {
        level: &'a str,
        message: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        fields: Option<Value>,
    }
    let req = LogReq {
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

/// Lazily decodes an optional base64 JSON string only when a hook actually needs the payload.
pub fn decode_base64_opt(encoded: Option<&str>) -> Option<Vec<u8>> {
    let raw = encoded?.trim();
    if raw.is_empty() {
        return None;
    }
    BASE64_STANDARD.decode(raw.as_bytes()).ok()
}

pub mod base64_bytes {
    use super::*;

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
    pub scheduler: bool,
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
    #[serde(skip_serializing_if = "is_false")]
    pub session_binding_advisor: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub session_binding_outcome_observer: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub session_binding_restorer: bool,
    pub usage_plugin: bool,
    pub management_api: bool,
}

// ---------------------------------------------------------------------------
// Request / Response Intercept RPC types (PascalCase Go struct wire)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct RequestInterceptRequest {
    #[serde(rename = "RequestID", default)]
    pub request_id: String,
    #[serde(rename = "ToFormat", default)]
    pub to_format: String,
    #[serde(rename = "Headers", default)]
    pub headers: Option<HeaderMap>,
    #[serde(rename = "Metadata", default)]
    pub metadata: Option<Map<String, Value>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RequestTransformRequest {
    #[serde(rename = "FromFormat", default)]
    pub from_format: String,
    #[serde(rename = "ToFormat", default)]
    pub to_format: String,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "Body", default)]
    pub body_b64: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct PayloadResponse {
    #[serde(
        rename = "Body",
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Default, Serialize)]
pub struct RequestInterceptResponse {
    #[serde(rename = "Headers", skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderMap>,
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
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub response_body: Option<Vec<u8>>,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Default, Deserialize)]
pub struct RequestCompletion {
    #[serde(rename = "RequestID", default)]
    pub request_id: String,
    #[serde(rename = "Metadata", default)]
    pub metadata: Option<Map<String, Value>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ResponseInterceptRequest {
    #[serde(rename = "Kind", default)]
    pub kind: String,
    #[serde(rename = "SourceFormat", default)]
    pub source_format: String,
    #[serde(rename = "Body", default)]
    pub body_b64: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ResponseInterceptResponse {
    #[serde(
        rename = "Body",
        with = "base64_opt_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// SessionBindingAdvisor, Outcome Observer & Usage RPC types
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct SchedulerPickRequest {
    #[serde(rename = "Provider", default)]
    pub provider: String,
    #[serde(rename = "Providers", default)]
    pub providers: Vec<String>,
    #[serde(rename = "Model", default)]
    pub model: String,
    #[serde(rename = "Options", default)]
    pub options: Option<SchedulerOptions>,
    #[serde(rename = "Candidates", default)]
    pub candidates: Option<Vec<SchedulerAuthCandidate>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SchedulerOptions {
    #[serde(rename = "Headers", default)]
    pub headers: Option<HeaderMap>,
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
    #[serde(rename = "Reject", skip_serializing_if = "is_false")]
    pub reject: bool,
    #[serde(rename = "RejectReason", skip_serializing_if = "String::is_empty")]
    pub reject_reason: String,
    #[serde(rename = "RejectCode", skip_serializing_if = "String::is_empty")]
    pub reject_code: String,
    #[serde(rename = "RejectHTTPStatus", skip_serializing_if = "is_zero_i32")]
    pub reject_http_status: i32,
    #[serde(rename = "ExcludeCandidates", skip_serializing_if = "Vec::is_empty")]
    pub exclude_candidates: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SessionBindingOutcomeEvent {
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub selection_id: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct SessionBindingRestoreLookupRequest {
    #[serde(default)]
    pub binding_key: String,
    #[serde(default)]
    pub session_key: String,
    #[serde(default)]
    pub alias_session_keys: Vec<String>,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub affinity_ttl: i64,
    #[serde(default)]
    pub host_started_at: String,
    #[serde(default)]
    pub now: String,
    #[serde(default)]
    pub candidates: Vec<SchedulerAuthCandidate>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct SessionBindingRestoreLookupResponse {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub auth_id: String,
    #[serde(skip_serializing_if = "is_false")]
    pub handled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_active_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
    #[serde(skip_serializing_if = "is_false")]
    pub cross_account: bool,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct SessionBindingRestoreEvent {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub binding_key: String,
    #[serde(default)]
    pub session_key: String,
    #[serde(default)]
    pub alias_session_keys: Vec<String>,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub auth_id: String,
    #[serde(default)]
    pub affinity_ttl: i64,
    #[serde(default)]
    pub observed_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub host_started_at: String,
    #[serde(default)]
    pub cross_account: bool,
    #[serde(default)]
    pub committed: bool,
    #[serde(default)]
    pub sequence: u64,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct SessionBindingRestoreReleaseEvent {
    #[serde(default)]
    pub session_keys: Vec<String>,
    #[serde(default)]
    pub binding_keys: Vec<String>,
    #[serde(default)]
    pub auth_id: String,
    #[serde(default)]
    pub exclude_models: Vec<String>,
    #[serde(default)]
    pub released_at: String,
    #[serde(default)]
    pub sequence: u64,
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
    #[serde(rename = "AuthID", default)]
    pub auth_id: String,
    #[serde(rename = "RequestedAt", default)]
    pub requested_at: String,
    #[serde(rename = "Failed", default)]
    pub failed: bool,
    #[serde(rename = "Failure", default)]
    pub failure: Option<UsageFailure>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UsageFailure {
    #[serde(rename = "StatusCode", default)]
    pub status_code: i32,
    #[serde(rename = "Body", default)]
    pub body: String,
}

// ---------------------------------------------------------------------------
// Management API RPC types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ManagementRegistrationResponse {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ManagementRoute>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ManagementRoute {
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct ManagementRequest {
    #[serde(rename = "Method", default)]
    pub method: String,
    #[serde(rename = "Path", default)]
    pub path: String,
    #[serde(rename = "Query", default)]
    pub query: Option<QueryMap>,
}

#[derive(Debug, Default, Serialize)]
pub struct ManagementResponse {
    #[serde(rename = "StatusCode")]
    pub status_code: i32,
    #[serde(rename = "Headers", skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderMap>,
    #[serde(
        rename = "Body",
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

#[derive(Debug, Default, Clone, Deserialize)]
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
    pub priority: i32,
}

#[derive(Debug, Serialize)]
pub struct HostAuthGetRequest<'a> {
    pub auth_index: &'a str,
}

#[derive(Debug, Default, Deserialize)]
pub struct HostAuthGetResponse {
    #[serde(default)]
    pub json: Value,
}

#[derive(Debug, Default, Serialize)]
pub struct HostAuthModelsRequest {}

#[derive(Debug, Default, Deserialize)]
pub struct HostAuthModelsResponse {
    #[serde(default)]
    pub credentials: Vec<HostAuthModelsEntry>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct HostAuthModelsEntry {
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub models: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct HostModelCatalogRequest {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub provider: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct HostModelCatalogResponse {
    #[serde(default)]
    pub models: Vec<HostModelCatalogEntry>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct HostModelCatalogThinking {
    #[serde(default)]
    pub min: i64,
    #[serde(default)]
    pub max: i64,
    #[serde(default)]
    pub zero_allowed: bool,
    #[serde(default)]
    pub dynamic_allowed: bool,
    #[serde(default)]
    pub disable_type: String,
    #[serde(default)]
    pub levels: Vec<String>,
    #[serde(default)]
    pub modes: Vec<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct HostModelCatalogEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub input_token_limit: i64,
    #[serde(default)]
    pub output_token_limit: i64,
    #[serde(default)]
    pub context_length: i64,
    #[serde(default)]
    pub max_context_length: i64,
    #[serde(default)]
    pub max_completion_tokens: i64,
    #[serde(default)]
    pub supported_generation_methods: Vec<String>,
    #[serde(default)]
    pub supported_parameters: Vec<String>,
    #[serde(default)]
    pub supported_input_modalities: Vec<String>,
    #[serde(default)]
    pub supported_output_modalities: Vec<String>,
    #[serde(default)]
    pub supports_web_search: Option<bool>,
    #[serde(default)]
    pub supports_decisions: Option<bool>,
    #[serde(default)]
    pub thinking: Option<HostModelCatalogThinking>,
    #[serde(default)]
    pub providers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct HostHttpRequest<'a> {
    pub method: &'a str,
    pub url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderMap>,
}

#[derive(Debug, Default, Deserialize)]
pub struct HostHttpResponse {
    #[serde(rename = "StatusCode", default)]
    pub status_code: i32,
    #[serde(rename = "Body", default, with = "base64_bytes")]
    pub body: Vec<u8>,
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
