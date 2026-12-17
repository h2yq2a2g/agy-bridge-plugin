# agy-bridge-plugin

Native **CLIProxyAPI (v8.1.29+, Plugin Schema v15)** dynamic-library plugin written in Rust, designed as the companion backend optimizer for [**agy-bridge**](https://github.com/h2yq2a2g/agy-bridge).

## What This Plugin Does

1. **Google Gemini / Antigravity Model Directory Parity (`GET /v1beta/models`)**
   - CPA's built-in Gemini model list omits Google's `thinking` capability metadata. `agy-bridge-plugin` enriches `/v1beta/models` (and `/v1beta/models/{id}`) with accurate `thinking: true/false`, `displayName`, `description`, `inputTokenLimit`, `outputTokenLimit`, `supportedGenerationMethods`, and input/output modalities aligned with CPA `v8.1.29`.
   - Supports optional provider filtering (`filter_providers`, via `host.auth.models`) and wildcard model exclusions (`exclude_model_patterns`).

2. **Google Gemini JSON & SSE Wire Parity (Zero-Copy Fast Path)**
   - Uses CPA Schema v15 opt-in flags (`request_interceptor_omit_body_before/after`, `response_interceptor_omit_request_bodies`, `stream_chunk_omit_request_bodies_on_header_init`) so request bodies are never copied or base64-encoded across the plugin boundary.
   - Strips CPA-internal `cpaUsageMetadata` / `cpa_usage_metadata` keys from non-streaming JSON responses and SSE chunks while leaving `thoughtSignature`, `candidates`, `usageMetadata`, and `responseId` byte-for-byte intact.
   - Clean SSE chunks skip JSON parsing entirely.

3. **Outbound Google Hardening, Session Continuity & Multi-Auth Isolation**
   - Normalizes `X-Conversation-Id` → `X-Session-Id` before CPA credential selection, guards against self-referential `X-Parent-Session-Id`, and strips `agy-bridge` diagnostic headers (`X-Agy-Bridge*`) so they never leak to upstream Google endpoints.
   - **Fail-Closed Outbound Proxy Guard (`request.intercept_after`):** Rejects any selected Antigravity credential with a missing or malformed `proxy_url` via `TerminateScope: "credential"` (HTTP 503) *before* CPA can fail open to the bare host IP, letting CPA advance immediately to the next isolated credential (zero-copy, `omit_body_after: true`).
   - **Native `web_search` Envelope Normalization (`request.normalize`):** Promotes dedicated Gemini `/v1beta/models` Google Search grounding requests (`googleSearch` / `googleSearchRetrieval` without `functionDeclarations`) to native Antigravity `requestType: "web_search"`, matching CPA's Claude/OpenAI Antigravity translators while skipping normal chat requests via a zero-parse byte scan.
   - Implements CPA Schema v14/v15 **`SessionBindingAdvisor`** + **`SessionBindingOutcomeObserver`**:
     - Warm session hits stay 100% native inside CPA (`session-affinity` + `session-affinity-subagents`) with zero RPC overhead.
     - When assigning a *new* or *replacement* Antigravity session binding, the advisor strictly tiers isolated proxy credentials above shared/missing/invalid proxies, spreads sessions across distinct credentials, respects per-auth soft concurrency (`max_in_flight_per_auth`), and penalizes recent `401`/`403`/`407`/`429`/`5xx` failures.

4. **Read-Only Multi-Auth Isolation Audit (Management API)**
   - CPA isolates TCP/TLS connection pools per auth (`proxy_url` + `auth.ID`) and resolves platform `user_agent` via `oauth.providers.antigravity.user-agent-platform`.
   - `GET /v0/management/agy-bridge/status` (pass `?refresh=1` to force a rescan) performs a strictly read-only incremental audit of every credential for missing, malformed (`<invalid-proxy-url>`), or shared `proxy_url` (with credentials unconditionally masked), stale per-file `user_agent` overrides, plus live in-flight & binding stats.
   - `GET /v0/management/agy-bridge/recommended-config` returns the optimal `config.yaml` snippet for CPA `v8.1.29+`.
   - The plugin **never** writes auth files or calls `host.auth.save`: always assign `"proxy_url"` directly in your auth `.json` files and restart CPA so in-memory `auth.ProxyURL` is loaded cleanly.

> **Important note on multi-account isolation:** No plugin can guarantee 100% immunity against upstream server-side heuristics if multiple credentials egress from the same IP address or violate provider terms. For strong per-machine isolation across 200–500+ accounts, assign a **distinct, validated `proxy_url` directly in each auth JSON file** (followed by CPA restart), leave per-file `user_agent` unset to delegate to CPA's native `user-agent-platform` auto-updater, enable `tos-pause-window`, and keep CPA's native `session-affinity` enabled.

## Quick Start

### 1. Build from Source

Requires Rust `1.88+` (`cargo`):

```bash
cargo build --release
```

Output library:
- **Windows:** `target/release/agy_bridge_plugin.dll`
- **Linux:** `target/release/libagy_bridge_plugin.so`
- **macOS:** `target/release/libagy_bridge_plugin.dylib`

### 2. Install into CLIProxyAPI

Copy and rename the compiled library into your CPA `plugins/` directory so CPA discovers its plugin ID as `agy-bridge-plugin`:
- **Windows:** `target/release/agy_bridge_plugin.dll` → `plugins/agy-bridge-plugin.dll`
- **Linux:** `target/release/libagy_bridge_plugin.so` → `plugins/agy-bridge-plugin.so`
- **macOS:** `target/release/libagy_bridge_plugin.dylib` → `plugins/agy-bridge-plugin.dylib`

Then enable it in CPA's `config.yaml` (see [`config.example.yaml`](./config.example.yaml)):

```yaml
routing:
  strategy: round-robin
  session-affinity: true
  session-affinity-ttl: "90m"
  session-affinity-subagents: false
  session-affinity-rebind-on: "quota"

plugins:
  enabled: true
  dir: "./plugins"
  configs:
    agy-bridge-plugin:
      enabled: true
      inject_thinking_metadata: true
      strip_internal_usage_fields: true
      preserve_stream_parity: true
      max_in_flight_per_auth: 2
      session_spread_window_sec: 120
      prefer_isolated_proxy_auths: true
```

### 3. Audit Isolation Status

Check isolation status (pass `?refresh=1` to force re-reading changed files):

```bash
curl -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" \
  http://127.0.0.1:8317/v0/management/agy-bridge/status
```

## License

MIT
