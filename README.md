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

3. **Session Continuity & Multi-Auth Isolation Optimization**
   - Normalizes `X-Conversation-Id` → `X-Session-Id` before CPA credential selection, guards against self-referential `X-Parent-Session-Id`, and strips `agy-bridge` diagnostic headers (`X-Agy-Bridge-*`) so they never leak to upstream Google endpoints.
   - Implements CPA Schema v14/v15 **`SessionBindingAdvisor`** + **`SessionBindingOutcomeObserver`**:
     - Warm session hits stay 100% native inside CPA (`session-affinity` + `session-affinity-subagents`) with zero RPC overhead.
     - When assigning a *new* or *replacement* Antigravity session binding, the advisor spreads sessions across distinct credentials, respects per-auth soft concurrency (`max_in_flight_per_auth`), avoids credentials with recent upstream 429/403/5xx errors, and prioritizes credentials with dedicated non-shared `proxy_url` + unique `user_agent`.

4. **Per-Auth Machine Profile Provisioner & Isolation Audit (Management API)**
   - CPA already isolates TCP/TLS connection pools per auth (`proxy_url` + `auth.ID`) and resolves per-credential `user_agent` from each auth JSON file.
   - `GET /v0/management/agy-bridge/status` audits every credential for missing/shared `proxy_url` (with credentials redacted) and missing/duplicate `user_agent`, plus live in-flight & binding stats.
   - `POST /v0/management/agy-bridge/profiles/apply` updates explicit per-auth `proxy_url` and/or `user_agent` overrides (or deterministically assigns default Antigravity Hub OS/arch `user_agent` profiles when `"assign_default_user_agents": true` is requested) directly into auth `.json` files via CPA `host.auth.get` / `host.auth.save` without touching OAuth tokens. Set a `user_agents` entry to `""`/`"default"`/`"none"` to clear an override and delegate back to CPA's native `user-agent-platform` auto-updater.
   - `GET /v0/management/agy-bridge/recommended-config` returns the optimal `config.yaml` snippet for CPA `v8.1.29+`.

> **Important note on multi-account isolation:** No plugin can guarantee 100% immunity against upstream server-side heuristics if multiple credentials egress from the same IP address or violate provider terms. For strong per-machine isolation, pair this plugin with a **distinct residential/ISP `proxy_url` per credential**, pinned `user_agent` profiles (`profiles/apply`), and CPA's native `session-affinity` + `session-affinity-subagents`.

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

### 3. Audit & Provision Per-Auth Machine Profiles

Check isolation status:

```bash
curl -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" \
  http://127.0.0.1:8317/v0/management/agy-bridge/status
```

Preview (`dry_run: true`) or apply distinct `user_agent` + per-auth `proxy_url` profiles:

```bash
curl -X POST \
  -H "Authorization: Bearer <CPA_MANAGEMENT_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "dry_run": false,
    "provider": "antigravity",
    "proxies": {
      "antigravity-account1.json": "socks5h://user:pass@proxy1.example:1080",
      "antigravity-account2.json": "socks5h://user:pass@proxy2.example:1080"
    }
  }' \
  http://127.0.0.1:8317/v0/management/agy-bridge/profiles/apply
```

## License

MIT
