# agy-bridge-plugin

Lean native **CLIProxyAPI (v8.1.36+, Dual ABI v1/v2, Plugin Schema v16)** dynamic-library plugin written in Rust, designed as the companion backend optimizer for [**agy-bridge**](https://github.com/h2yq2a2g/agy-bridge).

## What This Plugin Does

1. **Fail-Closed Outbound Proxy Guard (`request.intercept_after`, Zero-Copy)**
   - Rejects any selected Antigravity credential with a missing or malformed `proxy_url` via `TerminateScope: "credential"` (HTTP 503) *before* CPA can fail open to the bare host IP, letting CPA advance immediately to the next isolated credential (`request_interceptor_omit_body_after: true`).
   - Optional stricter mode (`block_shared_proxy_antigravity_auths: true`) also rejects credentials sharing an egress proxy route.

2. **Native Gemini `web_search` Envelope Normalizer (`request.normalize`)**
   - Promotes dedicated Gemini `/v1beta/models` Google Search grounding requests (`googleSearch` / `googleSearchRetrieval` without `functionDeclarations`) to native Antigravity `requestType: "web_search"`, normalizing snake_case search keys and stripping conflicting `toolConfig.functionCallingConfig`.
   - Non-Gemini requests skip base64 decoding completely; normal Gemini chat payloads skip JSON parsing via a zero-parse byte scan.

3. **Sticky Session Scheduler (`capabilities.scheduler`) & Multi-Auth Isolation Advisor**
   - **Unlimited-Failover Sticky Scheduler (`sticky_session_scheduler: true`, recommended for large fleets):** Takes full `capabilities.scheduler` control to pin sessions (`session_id -> auth_id` per provider family, sliding `sticky_session_ttl_sec`, optional `sticky_session_subagents`) while seamlessly failing over across **all** healthy accounts (`Acc #1 → #2 → #3 → ... → #N`, configurable via `sticky_max_failover_hops`, `0` = unlimited) instead of stopping at CPA's hardcoded 1-failover Antigravity cap. Pair with CPA `routing.session-affinity: false` and `routing.retry.max-retry-credentials: 0`.
   - **Native Advisor Mode (`sticky_session_scheduler: false`, default):** Warm session hits stay 100% native inside CPA (`session-affinity`) with zero RPC overhead via `SessionBindingAdvisor` + `SessionBindingOutcomeObserver`.
   - **Passive Shared Quota-Bucket Failover (`share_quota_bucket_cooldown: true`, default):** Learns `QUOTA_EXHAUSTED` (and `RATE_LIMIT_EXCEEDED` with reset ≥ 5m) from `usage.handle` 429 payloads with **zero** extra probes to Google, immediately skipping exhausted credentials across shared quota buckets (`gemini-4-hydrogen*` ↔ `gemini-helium*`, plus effort/`-tiered` variants like `gemini-4-neon-*` and `claude-opus-5-5-*`). Persists active buckets + clear tombstones atomically to its own JSON file (`quota_state_path`: empty auto-uses `./plugins/agy-bridge-quota-state.json` only when `./plugins` exists relative to CPA's cwd, silently falling back to RAM-only otherwise; `"disabled"`/`"none"`/`"off"` for RAM only) so cooldowns survive restarts even if CPA deletes `.cds` files. With `seed_quota_from_cds: true` (default), it also performs **read-only** auto-discovery of CPA's `.cds` cooldown files (`cooldown_state_dir` optional) on startup/reload to merge any cooldowns missed while stopped. Pair with CPA `routing.cooldown.save-cooldown-status: true`.
   - Both modes strictly tier dedicated isolated proxies above shared/missing/invalid proxies, spread new sessions across credentials (`session_spread_window_sec`), respect soft concurrency (`max_in_flight_per_auth`), penalize recent `401`/`403`/`407`/`429`/`5xx` failures, normalize `X-Conversation-Id` → `X-Session-Id`, clear self-referential `X-Parent-Session-Id`, and strip `X-Agy-Bridge*` headers before credential selection.

4. **Lightweight `/v1beta/models` Thinking & Effort Levels Parity (`response.intercept_after`)**
   - Dynamically prioritizes CPA's live `host.model.catalog` callback (`v8.1.36+`), automatically inherits `thinking: true` from confirmed base models across effort/`-tiered` variants (e.g. `gemini-helium` → `gemini-helium-xhigh`, no hardcoded model names), and falls back to the embedded catalog snapshot with no blocking `host.http.do` call when `thinking_catalog_url` is empty (optional custom `https://` URLs are validated against private/loopback IPs; local paths require a canonical `.json` file).
   - Injects Google Gemini's `thinking` boolean, exact `supportedThinkingLevels` / `defaultThinkingLevel` (intersected across active providers via `host.auth.models`), and missing `supportedGenerationMethods` on `/v1beta/models`.
   - Models without thinking support in CPA's catalog (or unlisted custom models) never receive `supportedThinkingLevels`.
   - **Dual Native ABI v1/v2 & Zero SSE stream overhead:** Exports both `cliproxy_plugin_init_v2` (Protobuf + raw `SegmentRef` payloads, zero Base64) and `cliproxy_plugin_init` (ABI v1 JSON fallback for older hosts). `response_stream_interceptor` is intentionally not registered.

5. **Schema v16 Session Binding Restore (`session_binding_restorer`)**
   - Opts in automatically when `sticky_session_scheduler: false` and host supports Schema v16 (`session_binding.restore.{lookup,event,release}`), keeping opaque hints in RAM or persisting atomically when `session_restore_state_path` is set (empty or `"disabled"`/`"none"`/`"off"` keeps hints in RAM only).

6. **Read-Only Fleet Isolation Audit (`GET /v0/management/agy-bridge/status`)**
   - Incremental `(path, size, modtime)` cache avoids redundant `host.auth.get` RPCs across 500+ account fleets (pass `?refresh=1` to force a rescan).
   - Reports per-credential proxy isolation status (with proxy credentials unconditionally masked), stale per-file `user_agent` warnings, `credentials_blocked`, `web_search_normalized`, and live `in_flight` stats.
   - Strictly read-only: **never** writes auth files or calls `host.auth.save`.

## Quick Start

### 1. Build from Source

Requires Rust `1.88+` (`cargo`):

```bash
cargo build --release
```

Output library:
- **Windows:** `target/release/agy_bridge_plugin.dll`
- **Linux:** `target/release/libagy_bridge_plugin.so` *(prebuilt release artifacts are built on `ubuntu-22.04` and require **glibc >= 2.35**; incompatible with older glibc or musl/Alpine — build from source there)*
- **macOS:** `target/release/libagy_bridge_plugin.dylib`

### 2. Install via CPA Plugin Store or Manually

> **Note on CPA `config.yaml`:** CLIProxyAPI intentionally does not expose a config-write callback to plugins, and different deployments require opposite safety defaults (for example, `block_unproxied_antigravity_auths` must be `true` on proxied multi-account servers but `false` on unproxied local installs). Merge the matching profile below into CPA's `config.yaml` (full annotated reference in [`config.example.yaml`](./config.example.yaml)).

> **Upgrade warning (manual installs):** Remove any older versioned plugin binaries (`agy-bridge-plugin-v*.dll`, `agy-bridge-plugin-v*.so`, or `agy-bridge-plugin-v*.dylib`) from your CPA `plugins/` directory before copying in an unversioned `agy-bridge-plugin.{dll,so,dylib}`. CPA's `pluginFilePreferred` always prefers a versioned filename (such as a stale `agy-bridge-plugin-v0.2.0.so`) over an unversioned file, silently keeping the old release loaded.

#### Profile A — Local / EasyCLIProxyAPI (no per-account `proxy_url`)

- **Important:** The plugin defaults `block_unproxied_antigravity_auths: true` to protect bare server IPs. If your local Antigravity auth JSON has no `proxy_url`, you **must** set `block_unproxied_antigravity_auths: false` or requests will be rejected with HTTP 503.
- **Installing manually on EasyCLIProxyAPI (Windows):** Extract the release `.zip` first (EasyCLIProxyAPI's local installer requires a `.dll`, not a `.zip`), delete any old `agy-bridge-plugin-v*.dll` files first (see upgrade warning above), then either pick `agy-bridge-plugin.dll` in the UI or copy it to:
  `%LOCALAPPDATA%\EasyCLIProxyAPI\cpa-core\plugins\windows\amd64\agy-bridge-plugin-v<version>.dll`
- **GitHub API `429` (`plugin_store_rate_limited`) when installing from the Store:** Unauthenticated GitHub API requests share a `60/hour` IP limit. Wait until `retry_at`, set `server.github-token` in CPA, or install the extracted binary manually above.

```yaml
routing:
  # Native Advisor Mode (`sticky_session_scheduler: false`) pairs with CPA session affinity:
  session-affinity: true
  session-affinity-rebind-on: "quota"
  # EasyCLIProxyAPI's desktop client defaults to disable-cooling: true / save-cooldown-status: false
  # (CPA core defaults to false / false). Enable cooling + persistence to remember 429 resets.
  cooldown:
    disable-cooling: false
    save-cooldown-status: true

plugins:
  enabled: true
  dir: "plugins"
  store-sources:
    - "https://raw.githubusercontent.com/h2yq2a2g/agy-bridge-plugin/main/registry.json"
  configs:
    agy-bridge-plugin:
      enabled: true
      inject_thinking_metadata: true
      normalize_gemini_web_search: true
      block_unproxied_antigravity_auths: false
      sticky_session_scheduler: false
      share_quota_bucket_cooldown: true
      seed_quota_from_cds: true
      quota_state_path: ""
      session_restore_state_path: ""
```

#### Profile B — Server / Multi-Account Fleet (dedicated per-account `proxy_url`)

Recommended for fleets with tens or hundreds of proxied Antigravity accounts (unlimited cross-account failover, strict proxy-isolation guard, and persistent shared quota buckets). Note that the plugin's compiled default for `sticky_session_scheduler` is `false`; this profile explicitly enables `true`.

```yaml
routing:
  strategy: "weighted-round-robin"
  # CPA ignores session-affinity-ttl and session-affinity-subagents when session-affinity is false.
  session-affinity: false
  cooldown:
    disable-cooling: false
    save-cooldown-status: true
  retry:
    request-retry: 3
    max-retry-credentials: 0   # 0 = unlimited credentials per retry round
    max-retry-interval: 30

oauth:
  providers:
    antigravity:
      # Intentionally spoof the Windows Antigravity Hub client User-Agent even on Linux fleets.
      user-agent-platform: "windows/amd64"
      refresh-mode: "proactive"
      skip-refresh-on-tos-violation: true
      # Set "6h" to pause the whole pool on first TOS_VIOLATION, or "0" to disable fleet-wide pause.
      tos-pause-window: "6h"
      gzip-request-min-bytes: 1024   # Matches Antigravity Hub 2.43.1 threshold (0 = compress all; -1 = off)
      strict-hub-envelope: true
      connection-pool:
        enabled: true
        # Note: reuse-within-turn is a silent NO-OP when enabled: true.
        share-with-probes: true

plugins:
  enabled: true
  dir: "plugins"
  store-sources:
    - "https://raw.githubusercontent.com/h2yq2a2g/agy-bridge-plugin/main/registry.json"
  configs:
    agy-bridge-plugin:
      enabled: true
      inject_thinking_metadata: true
      normalize_gemini_web_search: true
      max_in_flight_per_auth: 2
      session_spread_window_sec: 120
      prefer_isolated_proxy_auths: true
      block_unproxied_antigravity_auths: true
      block_shared_proxy_antigravity_auths: false
      sticky_session_scheduler: true
      sticky_session_ttl_sec: 5400
      sticky_session_subagents: false
      sticky_max_failover_hops: 0
      share_quota_bucket_cooldown: true
      seed_quota_from_cds: true
      cooldown_state_dir: ""
      quota_state_path: ""
      session_restore_state_path: ""
      thinking_catalog_url: ""
      thinking_catalog_refresh_sec: 10800
```

### 3. Configuration Behavior (Sentinels, Clamping & Overrides)

- **Thinking catalog overrides:**
  - `thinking_catalog_url` (default `""`): When empty, uses live `host.model.catalog` + the embedded snapshot with **no** blocking `host.http.do` call. A custom `https://` URL is validated against private/loopback IPs; a local path must resolve to a canonical `.json` file. Setting `"disabled"` uses only the embedded snapshot (plus live `host.model.catalog`).
  - `thinking_catalog_refresh_sec` (default `10800`): Refresh interval in seconds for a configured custom `thinking_catalog_url`.
- **Silent clamping bounds in `PluginConfig::from_yaml_bytes`:**
  - `max_in_flight_per_auth`: `0` → `1`; clamped to `1..=64`
  - `session_spread_window_sec`: `0` (disabled) or clamped to `10..=3600`
  - `thinking_catalog_refresh_sec`: `0` → `10800`; otherwise clamped to `60..=86400`
  - `sticky_session_ttl_sec`: `0` → `5400`; otherwise clamped to `60..=86400`
  - `sticky_max_failover_hops`: `0` (unlimited) or clamped to `0..=1000`
- **State-file path sentinels & cwd behavior:**
  - Both `quota_state_path` and `session_restore_state_path` accept `"disabled"`, `"none"`, or `"off"` (case-insensitive, trimmed) to force RAM-only storage without creating a literal file.
  - When `quota_state_path` is `""` (empty), auto-persistence to `./plugins/agy-bridge-quota-state.json` activates **only if `./plugins` exists relative to CPA's current working directory**; launching CPA from another cwd or configuring an absolute `plugins.dir` silently falls back to RAM-only unless you set an explicit `quota_state_path`.

### 4. Audit Isolation Status

```bash
curl -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" \
  http://127.0.0.1:8317/v0/management/agy-bridge/status
```

## License

MIT
