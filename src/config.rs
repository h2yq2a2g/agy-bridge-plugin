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
    /// Inject Google Gemini `thinking` capability boolean, `supportedThinkingLevels`,
    /// `defaultThinkingLevel`, and missing generation methods into `/v1beta/models` responses
    /// so `agy-bridge` discovers thinking models and discrete thinking levels accurately.
    pub inject_thinking_metadata: bool,

    /// Optional custom URL or local file path for CLIProxyAPI's `models.json` catalog used
    /// to resolve exact per-model `supportedThinkingLevels`. Leave empty to use CPA's official
    /// GitHub and mirror URLs (with an embedded offline snapshot fallback), or set `"disabled"`
    /// to use only the embedded snapshot without outbound HTTP fetches.
    pub thinking_catalog_url: String,

    /// Cache refresh interval (in seconds) for live `models.json` thinking catalog fetches.
    pub thinking_catalog_refresh_sec: u64,

    /// Promote dedicated Gemini `/v1beta/models` Google Search grounding requests (carrying
    /// `googleSearch` / `googleSearchRetrieval` without `functionDeclarations`) to native
    /// Antigravity `requestType: "web_search"` via `request.normalize`.
    pub normalize_gemini_web_search: bool,

    /// Soft concurrency ceiling per credential used by `SessionBindingAdvisor` for new sessions.
    pub max_in_flight_per_auth: usize,

    /// Window (in seconds) during which newly created sessions prefer spreading across credentials.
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
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            inject_thinking_metadata: true,
            thinking_catalog_url: String::new(),
            thinking_catalog_refresh_sec: 10_800,
            normalize_gemini_web_search: true,
            max_in_flight_per_auth: 2,
            session_spread_window_sec: 120,
            prefer_isolated_proxy_auths: true,
            block_unproxied_antigravity_auths: true,
            block_shared_proxy_antigravity_auths: false,
        }
    }
}

impl PluginConfig {
    /// Parses plugin YAML configuration bytes from CPA `plugin.register` / `plugin.reconfigure`.
    /// Unknown keys from older plugin versions are silently ignored for seamless upgrades.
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
        if parsed.max_in_flight_per_auth == 0 {
            parsed.max_in_flight_per_auth = 1;
        }
        parsed.thinking_catalog_url = parsed.thinking_catalog_url.trim().to_string();
        if parsed.thinking_catalog_refresh_sec == 0 {
            parsed.thinking_catalog_refresh_sec = 10_800;
        } else if parsed.thinking_catalog_refresh_sec < 60 {
            parsed.thinking_catalog_refresh_sec = 60;
        }
        Ok(parsed)
    }
}

/// Negotiates the highest RPC schema version supported by both this plugin and the CPA host.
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
                    name: "inject_thinking_metadata".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Inject Google Gemini `thinking`, `supportedThinkingLevels`, `defaultThinkingLevel`, and missing generation methods into /v1beta/models.".to_string(),
                },
                ConfigField {
                    name: "thinking_catalog_url".to_string(),
                    field_type: "string".to_string(),
                    default: Some(json!("")),
                    enum_values: Vec::new(),
                    description: "Optional custom URL or local path for CPA models.json (empty = official GitHub + mirror with embedded fallback; 'disabled' = embedded snapshot only).".to_string(),
                },
                ConfigField {
                    name: "thinking_catalog_refresh_sec".to_string(),
                    field_type: "integer".to_string(),
                    default: Some(json!(10_800)),
                    enum_values: Vec::new(),
                    description: "Refresh cadence in seconds for live models.json thinking level metadata (default 10800 = 3h).".to_string(),
                },
                ConfigField {
                    name: "normalize_gemini_web_search".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Promote dedicated Gemini /v1beta/models Google Search requests (without functionDeclarations) to native Antigravity requestType=web_search.".to_string(),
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
            session_binding_advisor: effective_schema >= 14,
            session_binding_outcome_observer: effective_schema >= 15,
            usage_plugin: true,
            management_api: true,
        },
    }
}
