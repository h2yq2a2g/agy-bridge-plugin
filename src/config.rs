//! Plugin configuration, YAML parsing, and Schema v15 metadata declaration.

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::abi::{ConfigField, PluginMetadata, RpcCapabilities, RpcRegistration, SCHEMA_VERSION};

pub const PLUGIN_NAME: &str = "agy-bridge-plugin";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PLUGIN_AUTHOR: &str = "h2yq2a2g";
pub const PLUGIN_REPO: &str = "https://github.com/h2yq2a2g/agy-bridge-plugin";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PluginConfig {
    /// When true, model-list filtering and response parity apply only to requests
    /// bearing `X-Agy-Bridge-Client`. Defaults to false so any Gemini client benefits.
    pub only_agy_bridge_clients: bool,

    /// Optional allow-list of CPA providers whose models appear in `/v1beta/models`
    /// (for example `["antigravity"]`). Empty means keep all providers.
    pub filter_providers: Vec<String>,

    /// Case-insensitive glob patterns (supporting `*`) excluded from `/v1beta/models`.
    pub exclude_model_patterns: Vec<String>,

    /// Inject Google Gemini `thinking` capability boolean plus missing token/modality metadata.
    pub inject_thinking_metadata: bool,

    /// Strip CPA-internal `cpaUsageMetadata` / `cpa_usage_metadata` from Gemini responses and SSE chunks.
    pub strip_internal_usage_fields: bool,

    /// Fill missing `modelVersion` on Gemini responses while preserving thought signatures verbatim.
    pub preserve_stream_parity: bool,

    /// Soft concurrency ceiling per credential used by `SessionBindingAdvisor` for new sessions.
    pub max_in_flight_per_auth: usize,

    /// Window (in seconds) during which newly created sessions prefer other credentials.
    pub session_spread_window_sec: u64,

    /// Prefer credentials configured with a dedicated (non-shared) `proxy_url`.
    pub prefer_isolated_proxy_auths: bool,

    /// Fail-closed outbound guard: block any selected Antigravity credential whose `proxy_url`
    /// is missing or malformed (`<invalid-proxy-url>`) inside `request.intercept_after` via
    /// `TerminateScope: "credential"` before CPA can fail open to the bare host IP.
    pub block_unproxied_antigravity_auths: bool,

    /// Optional stricter fail-closed guard: also reject Antigravity credentials sharing a
    /// proxy route with another active credential inside `request.intercept_after`.
    pub block_shared_proxy_antigravity_auths: bool,

    /// Promote dedicated Gemini `/v1beta/models` Google Search grounding requests (carrying
    /// `googleSearch` / `googleSearchRetrieval` without `functionDeclarations`) to native
    /// Antigravity `requestType: "web_search"` via `request.normalize`.
    pub normalize_gemini_web_search: bool,

    /// Flag credentials without a per-file `user_agent` override as `missing_user_agent`.
    /// Leave false (default) when using CPA's native `oauth.providers.antigravity.user-agent-platform`
    /// so CPA's built-in Hub version auto-updater keeps User-Agent versions fresh automatically.
    pub require_per_auth_user_agent: bool,
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            only_agy_bridge_clients: false,
            filter_providers: Vec::new(),
            exclude_model_patterns: Vec::new(),
            inject_thinking_metadata: true,
            strip_internal_usage_fields: true,
            preserve_stream_parity: true,
            max_in_flight_per_auth: 2,
            session_spread_window_sec: 120,
            prefer_isolated_proxy_auths: true,
            block_unproxied_antigravity_auths: true,
            block_shared_proxy_antigravity_auths: false,
            normalize_gemini_web_search: true,
            require_per_auth_user_agent: false,
        }
    }
}

impl PluginConfig {
    /// Parses plugin YAML configuration bytes from CPA `plugin.register` / `plugin.reconfigure`.
    pub fn from_yaml_bytes(raw: &[u8]) -> Result<Self, String> {
        let trimmed = std::str::from_utf8(raw)
            .map_err(|e| format!("config_yaml is not valid utf-8: {e}"))?
            .trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let mut parsed: Self = serde_yaml::from_str::<Option<Self>>(trimmed)
            .map_err(|e| format!("parse config_yaml: {e}"))?
            .unwrap_or_default();
        parsed.normalize();
        Ok(parsed)
    }

    pub fn normalize(&mut self) {
        self.filter_providers = self
            .filter_providers
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        self.exclude_model_patterns = self
            .exclude_model_patterns
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        if self.max_in_flight_per_auth == 0 {
            self.max_in_flight_per_auth = 1;
        }
    }
}

/// Negotiates the highest RPC schema version supported by both this plugin and the CPA host.
///
/// CPA hosts reject registrations whose `schema_version` exceeds their own `pluginabi.SchemaVersion`
/// (e.g., CPA v8.1.28 supports Schema v13; CPA v8.1.29+ supports Schema v15).
pub fn negotiate_schema_version(host_schema_version: u32) -> u32 {
    if host_schema_version == 0 {
        SCHEMA_VERSION
    } else {
        host_schema_version.min(SCHEMA_VERSION)
    }
}

/// Builds the `plugin.register` / `plugin.reconfigure` response payload tailored to `host_schema_version`.
pub fn build_registration(host_schema_version: u32) -> RpcRegistration {
    let effective_schema = negotiate_schema_version(host_schema_version);
    RpcRegistration {
        schema_version: effective_schema,
        metadata: PluginMetadata {
            name: PLUGIN_NAME.to_string(),
            version: PLUGIN_VERSION.to_string(),
            author: PLUGIN_AUTHOR.to_string(),
            git_hub_repository: PLUGIN_REPO.to_string(),
            logo: String::new(),
            config_fields: vec![
                ConfigField {
                    name: "only_agy_bridge_clients".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(false)),
                    enum_values: Vec::new(),
                    description: "Apply model filtering and response parity only to requests carrying X-Agy-Bridge-Client.".to_string(),
                },
                ConfigField {
                    name: "filter_providers".to_string(),
                    field_type: "array".to_string(),
                    default: Some(json!([])),
                    enum_values: Vec::new(),
                    description: "Optional list of CPA provider keys (e.g. [\"antigravity\"]) allowed in /v1beta/models.".to_string(),
                },
                ConfigField {
                    name: "exclude_model_patterns".to_string(),
                    field_type: "array".to_string(),
                    default: Some(json!([])),
                    enum_values: Vec::new(),
                    description: "Optional wildcard patterns (supporting `*`) excluded from /v1beta/models.".to_string(),
                },
                ConfigField {
                    name: "inject_thinking_metadata".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Inject Google Gemini `thinking` capability boolean and missing token/modality metadata into /v1beta/models.".to_string(),
                },
                ConfigField {
                    name: "strip_internal_usage_fields".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Remove CPA-internal cpaUsageMetadata / cpa_usage_metadata keys from Gemini responses and SSE chunks.".to_string(),
                },
                ConfigField {
                    name: "preserve_stream_parity".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Ensure Google Gemini response parity (such as modelVersion) while leaving thoughtSignature untouched.".to_string(),
                },
                ConfigField {
                    name: "max_in_flight_per_auth".to_string(),
                    field_type: "integer".to_string(),
                    default: Some(json!(2)),
                    enum_values: Vec::new(),
                    description: "Soft per-credential in-flight concurrency ceiling used by SessionBindingAdvisor when assigning new sessions.".to_string(),
                },
                ConfigField {
                    name: "session_spread_window_sec".to_string(),
                    field_type: "integer".to_string(),
                    default: Some(json!(120)),
                    enum_values: Vec::new(),
                    description: "Seconds within which newly created sessions prefer spreading across distinct credentials.".to_string(),
                },
                ConfigField {
                    name: "prefer_isolated_proxy_auths".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Prefer credentials with a dedicated non-shared proxy_url during new session assignment.".to_string(),
                },
                ConfigField {
                    name: "block_unproxied_antigravity_auths".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Fail-closed outbound guard: reject Antigravity credentials with missing or invalid proxy_url in request.intercept_after before CPA dials Google.".to_string(),
                },
                ConfigField {
                    name: "block_shared_proxy_antigravity_auths".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(false)),
                    enum_values: Vec::new(),
                    description: "Stricter fail-closed outbound guard: also reject Antigravity credentials sharing a proxy route with another credential.".to_string(),
                },
                ConfigField {
                    name: "normalize_gemini_web_search".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Promote dedicated Gemini /v1beta/models Google Search requests (without functionDeclarations) to native Antigravity requestType=web_search.".to_string(),
                },
                ConfigField {
                    name: "require_per_auth_user_agent".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(false)),
                    enum_values: Vec::new(),
                    description: "Flag credentials without a per-file user_agent override as missing_user_agent. Leave false (default) when delegating to CPA's native user-agent-platform auto-updater.".to_string(),
                },
            ],
        },
        capabilities: RpcCapabilities {
            request_normalizer: true,
            request_interceptor: true,
            request_interceptor_omit_body_before: effective_schema >= 7,
            request_interceptor_omit_body_after: effective_schema >= 7,
            request_lifecycle_plugin: effective_schema >= 2,
            response_interceptor: true,
            response_interceptor_omit_request_bodies: effective_schema >= 13,
            response_stream_interceptor: true,
            stream_chunk_omit_request_bodies_on_header_init: effective_schema >= 13,
            session_binding_advisor: effective_schema >= 14,
            session_binding_outcome_observer: effective_schema >= 15,
            usage_plugin: true,
            management_api: true,
        },
    }
}
