//! Plugin configuration, YAML parsing, and Schema v16 metadata declaration.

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

    /// Optional custom HTTPS URL or local `.json` file path for CLIProxyAPI's `models.json` catalog
    /// used to resolve exact per-model `supportedThinkingLevels`. Leave empty (default) to use live
    /// `host.model.catalog` plus the embedded offline snapshot with zero outbound `host.http.do`
    /// calls inside `/v1beta/models`, or set `"disabled"` to use only the embedded snapshot.
    pub thinking_catalog_url: String,

    /// Cache refresh interval (in seconds) for an explicitly configured `thinking_catalog_url`
    /// (default 10800 = 3h; `0` resets to 10800, otherwise clamped to `60..=86_400`).
    pub thinking_catalog_refresh_sec: u64,

    /// Promote dedicated Gemini `/v1beta/models` Google Search grounding requests (carrying
    /// `googleSearch` / `googleSearchRetrieval` without `functionDeclarations`) to native
    /// Antigravity `requestType: "web_search"` via `request.normalize`.
    pub normalize_gemini_web_search: bool,

    /// Soft concurrency ceiling per credential used by `SessionBindingAdvisor` for new sessions
    /// (clamped to `1..=64`).
    pub max_in_flight_per_auth: usize,

    /// Window (in seconds) during which newly created sessions prefer spreading across credentials
    /// (`0` disables spread penalty; values `> 0` are clamped to `10..=3_600`).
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

    /// Enable full plugin-managed sticky session affinity (`capabilities.scheduler`) with
    /// unlimited cross-account failover across healthy candidates (bypassing CPA's hardcoded
    /// 1-failover pin for Antigravity). Pair with `routing.session-affinity: false` and
    /// `routing.retry.max-retry-credentials: 0` (or 15-20) in CLIProxyAPI's config.yaml.
    pub sticky_session_scheduler: bool,

    /// Sliding idle TTL (in seconds) for plugin-managed sticky session bindings
    /// (default 5400 = 90m; `0` resets to 5400, otherwise clamped to `60..=86_400`).
    pub sticky_session_ttl_sec: u64,

    /// Whether subagent requests carrying `X-Parent-Session-Id` inherit their parent session's
    /// sticky credential binding (false = spread subagents across separate accounts).
    pub sticky_session_subagents: bool,

    /// Maximum cross-account failover hops allowed per sticky session before returning HTTP 429.
    /// `0` (default) means unlimited failover across all healthy accounts (clamped to `0..=1_000`).
    pub sticky_max_failover_hops: usize,

    /// Passively share Antigravity HTTP 429 `QUOTA_EXHAUSTED` cooldowns (and long >= 5m
    /// `RATE_LIMIT_EXCEEDED` resets) across model variants that share the same quota bucket
    /// in RAM, avoiding repeated 429 probes with zero extra outbound RPCs.
    pub share_quota_bucket_cooldown: bool,

    /// Read-only startup seeding: scan CLIProxyAPI `.cds` cooldown files (when
    /// `save-cooldown-status: true`) to pre-populate shared quota buckets in RAM across restarts.
    /// Never modifies, creates, or deletes `.cds` files.
    pub seed_quota_from_cds: bool,

    /// Optional explicit directory containing CLIProxyAPI `.cds` cooldown files when stored
    /// outside the auth directory. Leave empty for automatic read-only discovery from auth paths.
    pub cooldown_state_dir: String,

    /// Optional JSON file path where this plugin persists its own shared quota-bucket cooldowns
    /// (and clear tombstones) independently of CLIProxyAPI's `.cds` files so cooldowns survive
    /// restarts even when CPA cleans up `.cds` files.
    /// - `""` (default): auto-use `./plugins/agy-bridge-quota-state.json` when `./plugins` exists.
    /// - `"disabled"` / `"none"` / `"off"`: disable plugin-side quota file persistence (RAM only).
    /// - any other path: persist atomically to that file.
    pub quota_state_path: String,

    /// Optional local JSON file path for persisting Schema v16 `session_binding_restorer`
    /// opaque session hints across CLIProxyAPI restarts (used when `sticky_session_scheduler`
    /// is `false`). Leave empty to keep restore hints in memory only.
    pub session_restore_state_path: String,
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
            sticky_session_scheduler: false,
            sticky_session_ttl_sec: 5_400,
            sticky_session_subagents: false,
            sticky_max_failover_hops: 0,
            share_quota_bucket_cooldown: true,
            seed_quota_from_cds: true,
            cooldown_state_dir: String::new(),
            quota_state_path: String::new(),
            session_restore_state_path: String::new(),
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
        // Clamp numeric knobs into safe operational bounds:
        // - max_in_flight_per_auth: 1..=64
        // - session_spread_window_sec: 0 (disabled) or 10..=3_600
        // - thinking_catalog_refresh_sec: 0 -> 10_800, else 60..=86_400
        // - sticky_session_ttl_sec: 0 -> 5_400, else 60..=86_400
        // - sticky_max_failover_hops: 0 (unlimited)..=1_000
        parsed.max_in_flight_per_auth = parsed.max_in_flight_per_auth.clamp(1, 64);
        if parsed.session_spread_window_sec > 0 {
            parsed.session_spread_window_sec = parsed.session_spread_window_sec.clamp(10, 3_600);
        }
        parsed.thinking_catalog_url = parsed.thinking_catalog_url.trim().to_string();
        crate::catalog::validate_catalog_url_syntax(&parsed.thinking_catalog_url)?;
        parsed.cooldown_state_dir = parsed.cooldown_state_dir.trim().to_string();
        parsed.quota_state_path = parsed.quota_state_path.trim().to_string();
        parsed.session_restore_state_path = parsed.session_restore_state_path.trim().to_string();
        if parsed.thinking_catalog_refresh_sec == 0 {
            parsed.thinking_catalog_refresh_sec = 10_800;
        } else {
            parsed.thinking_catalog_refresh_sec = parsed.thinking_catalog_refresh_sec.clamp(60, 86_400);
        }
        if parsed.sticky_session_ttl_sec == 0 {
            parsed.sticky_session_ttl_sec = 5_400;
        } else {
            parsed.sticky_session_ttl_sec = parsed.sticky_session_ttl_sec.clamp(60, 86_400);
        }
        parsed.sticky_max_failover_hops = parsed.sticky_max_failover_hops.min(1_000);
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

/// Builds the `plugin.register` / `plugin.reconfigure` response payload tailored to
/// `host_schema_version` and active `PluginConfig`.
pub fn build_registration(host_schema_version: u32, cfg: &PluginConfig) -> RpcRegistration {
    let effective_schema = negotiate_schema_version(host_schema_version);
    let use_sticky_scheduler = cfg.sticky_session_scheduler;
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
                    description: "Inject Google Gemini thinking, supportedThinkingLevels, defaultThinkingLevel, and missing metadata into /v1beta/models.".to_string(),
                },
                ConfigField {
                    name: "thinking_catalog_url".to_string(),
                    field_type: "string".to_string(),
                    default: Some(json!("")),
                    enum_values: Vec::new(),
                    description: "Optional custom HTTPS URL or local .json path for CPA models.json (empty = live host.model.catalog + embedded snapshot with no remote HTTP fetch; disabled = embedded snapshot only).".to_string(),
                },
                ConfigField {
                    name: "thinking_catalog_refresh_sec".to_string(),
                    field_type: "integer".to_string(),
                    default: Some(json!(10_800)),
                    enum_values: Vec::new(),
                    description: "Refresh cadence in seconds for an explicitly configured thinking_catalog_url (default 10800 = 3h; clamped 60..86400).".to_string(),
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
                    description: "Soft per-credential in-flight concurrency ceiling used when assigning new sessions or failing over (clamped 1..64).".to_string(),
                },
                ConfigField {
                    name: "session_spread_window_sec".to_string(),
                    field_type: "integer".to_string(),
                    default: Some(json!(120)),
                    enum_values: Vec::new(),
                    description: "Seconds within which newly created sessions prefer spreading across distinct credentials (0 = disabled; otherwise clamped 10..3600).".to_string(),
                },
                ConfigField {
                    name: "prefer_isolated_proxy_auths".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Prefer Antigravity credentials with a dedicated non-shared proxy_url during session assignment and failover.".to_string(),
                },
                ConfigField {
                    name: "block_unproxied_antigravity_auths".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Fail-closed outbound guard: reject Antigravity credentials with missing or invalid proxy_url before CPA dials Google.".to_string(),
                },
                ConfigField {
                    name: "block_shared_proxy_antigravity_auths".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(false)),
                    enum_values: Vec::new(),
                    description: "Stricter fail-closed outbound guard: also reject Antigravity credentials sharing a proxy route with another credential.".to_string(),
                },
                ConfigField {
                    name: "sticky_session_scheduler".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(false)),
                    enum_values: Vec::new(),
                    description: "Enable full plugin-managed sticky session affinity (capabilities.scheduler) with unlimited failover across healthy accounts. Recommended with routing.session-affinity: false and max-retry-credentials: 0 for large account pools.".to_string(),
                },
                ConfigField {
                    name: "sticky_session_ttl_sec".to_string(),
                    field_type: "integer".to_string(),
                    default: Some(json!(5_400)),
                    enum_values: Vec::new(),
                    description: "Sliding idle TTL in seconds for sticky session bindings when sticky_session_scheduler is enabled (default 5400 = 90m; clamped 60..86400).".to_string(),
                },
                ConfigField {
                    name: "sticky_session_subagents".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(false)),
                    enum_values: Vec::new(),
                    description: "When sticky_session_scheduler is enabled, pin subagent sessions (X-Parent-Session-Id) to their parent account instead of spreading across separate accounts.".to_string(),
                },
                ConfigField {
                    name: "sticky_max_failover_hops".to_string(),
                    field_type: "integer".to_string(),
                    default: Some(json!(0)),
                    enum_values: Vec::new(),
                    description: "Max cross-account failovers per sticky session before returning HTTP 429 (0 = unlimited, clamped 0..1000).".to_string(),
                },
                ConfigField {
                    name: "share_quota_bucket_cooldown".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Passively share Antigravity 429 QUOTA_EXHAUSTED cooldowns across model variants in the same quota bucket (e.g. gemini-4-hydrogen & gemini-helium, effort suffixes) in RAM with zero extra Google probes.".to_string(),
                },
                ConfigField {
                    name: "seed_quota_from_cds".to_string(),
                    field_type: "boolean".to_string(),
                    default: Some(json!(true)),
                    enum_values: Vec::new(),
                    description: "Read-only: seed shared quota buckets from CLIProxyAPI .cds cooldown files on startup/reload (never writes or deletes .cds files).".to_string(),
                },
                ConfigField {
                    name: "cooldown_state_dir".to_string(),
                    field_type: "string".to_string(),
                    default: Some(json!("")),
                    enum_values: Vec::new(),
                    description: "Optional directory containing CPA .cds cooldown files if stored outside the auth directory (empty = auto-discover from auth paths and nearby cooldown folders).".to_string(),
                },
                ConfigField {
                    name: "quota_state_path".to_string(),
                    field_type: "string".to_string(),
                    default: Some(json!("")),
                    enum_values: Vec::new(),
                    description: "Optional JSON file path where this plugin persists shared quota-bucket cooldowns independently of CPA .cds files (empty = auto ./plugins/agy-bridge-quota-state.json when running under CPA; disabled = RAM only).".to_string(),
                },
                ConfigField {
                    name: "session_restore_state_path".to_string(),
                    field_type: "string".to_string(),
                    default: Some(json!("")),
                    enum_values: Vec::new(),
                    description: "Optional JSON file path to persist Schema v16 native session-affinity restore hints across restarts (only active when sticky_session_scheduler is false; empty or disabled = RAM only).".to_string(),
                },
            ],
        },
        capabilities: RpcCapabilities {
            scheduler: use_sticky_scheduler,
            request_normalizer: true,
            request_interceptor: true,
            request_interceptor_omit_body_before: effective_schema >= 7,
            request_interceptor_omit_body_after: effective_schema >= 7,
            request_lifecycle_plugin: effective_schema >= 2,
            response_interceptor: true,
            response_interceptor_omit_request_bodies: effective_schema >= 13,
            session_binding_advisor: !use_sticky_scheduler && effective_schema >= 14,
            session_binding_outcome_observer: !use_sticky_scheduler && effective_schema >= 15,
            session_binding_restorer: !use_sticky_scheduler && effective_schema >= 16,
            usage_plugin: true,
            management_api: true,
        },
    }
}
