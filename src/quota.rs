//! Passive quota-bucket exhaustion parser and model-family classifier for Antigravity.
//!
//! Learns exhausted quota buckets strictly from upstream HTTP 429 `UsageRecord` failure payloads
//! delivered to `usage.handle` (zero extra outbound probes to Google).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

pub const MIN_QUOTA_COOLDOWN: Duration = Duration::from_secs(10);
pub const MAX_QUOTA_COOLDOWN: Duration = Duration::from_secs(8 * 24 * 3_600);
pub const DEFAULT_HARD_QUOTA_COOLDOWN: Duration = Duration::from_secs(15 * 60);
/// Matches CLIProxyAPI's `antigravityShortQuotaCooldownThreshold`: `RATE_LIMIT_EXCEEDED` only
/// marks the shared quota bucket exhausted when Google specifies a reset/retry delay >= 5m.
pub const LONG_RATE_LIMIT_THRESHOLD: Duration = Duration::from_secs(5 * 60);

const HARD_QUOTA_REASONS: &[&str] = &[
    "QUOTA_EXHAUSTED",
    "QUOTA_ENDPOINT_EXHAUSTED",
    "QUOTA_PRODUCT_EXHAUSTED",
    "QUOTA_RECIPE_EXHAUSTED",
];

const EFFORT_SUFFIXES: &[&str] = &[
    "-minimal",
    "-low",
    "-medium",
    "-high",
    "-xhigh",
    "-max",
    "-none",
    "-thinking",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaExhaustion {
    pub reason: String,
    pub duration: Duration,
    /// Optional upstream metadata model name (e.g. `metadata.model` inside `ErrorInfo`).
    pub metadata_model: Option<String>,
}

/// Maps an Antigravity model ID to its conservative quota bucket key.
///
/// Empirically verified against live `cloudcode-pa.googleapis.com` `quotaResetTimeStamp` deltas:
/// - `gemini-4-hydrogen*`, `gemini-helium*`, and `gemini-4-helium*` share one exact weekly reset
///   timestamp (0–1s delta across 100% of observed pairs).
/// - All other Antigravity models group only across their effort/tiered spelling variants (e.g.
///   `gemini-4-neon-xhigh` / `gemini-4-neon-high` -> `gemini-4-neon`;
///   `claude-opus-5-5-high` / `claude-opus-5-5-max` -> `claude-opus-5-5`) so independent buckets
///   like Claude vs Gemini vs Neon are never falsely merged.
pub fn antigravity_quota_bucket(model: &str) -> Option<String> {
    let mut normalized = model.trim().to_ascii_lowercase();
    if let Some(stripped) = normalized.strip_prefix("models/") {
        normalized = stripped.to_string();
    }
    if normalized.is_empty() {
        return None;
    }

    // Strip parenthesized effort/budget suffix, e.g. `claude-opus-4-6(high)`.
    if let Some(open) = normalized.rfind('(')
        && normalized.ends_with(')')
        && open > 0
    {
        let inner = &normalized[open + 1..normalized.len() - 1];
        if !inner.is_empty()
            && (inner.bytes().all(|b| b.is_ascii_digit())
                || matches!(
                    inner,
                    "minimal"
                        | "low"
                        | "medium"
                        | "high"
                        | "xhigh"
                        | "max"
                        | "none"
                        | "auto"
                        | "thinking"
                ))
        {
            normalized.truncate(open);
            normalized = normalized.trim_end().to_string();
        }
    }

    // Iteratively strip trailing effort and `-tiered` modifiers.
    loop {
        let mut changed = false;
        for suffix in EFFORT_SUFFIXES {
            if let Some(base) = normalized.strip_suffix(suffix)
                && !base.is_empty()
            {
                normalized = base.to_string();
                changed = true;
                break;
            }
        }
        if !changed
            && let Some(base) = normalized.strip_suffix("-tiered")
            && !base.is_empty()
        {
            normalized = base.to_string();
            changed = true;
        }
        if !changed {
            break;
        }
    }

    if normalized.is_empty() {
        return None;
    }

    // Proven shared weekly quota bucket on Antigravity.
    if normalized.starts_with("gemini-4-hydrogen")
        || normalized.starts_with("gemini-helium")
        || normalized.starts_with("gemini-4-helium")
    {
        return Some("ag-gemini-hydrogen-helium".to_string());
    }

    Some(normalized)
}

/// Parses an Antigravity HTTP 429 failure body into a [`QuotaExhaustion`] when the failure
/// represents a real quota-bucket exhaustion rather than transient capacity contention.
pub fn parse_quota_exhaustion(
    status_code: i32,
    body: &str,
    now_wall: SystemTime,
) -> Option<QuotaExhaustion> {
    if status_code != 429 {
        return None;
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }

    let parsed = serde_json::from_str::<Value>(trimmed).ok();
    if let Some(val) = parsed {
        if let Some(inner_str) = val.as_str()
            && let Ok(inner_val) = serde_json::from_str::<Value>(inner_str)
        {
            return parse_quota_exhaustion_value(&inner_val, inner_str, now_wall);
        }
        // Never fall through to text fallback when JSON parsed cleanly, so explicit
        // JSON rejections (e.g. short RATE_LIMIT_EXCEEDED or past timestamps) stay final.
        return parse_quota_exhaustion_value(&val, trimmed, now_wall);
    }

    parse_quota_exhaustion_text_fallback(trimmed, now_wall)
}

fn parse_quota_exhaustion_value(
    val: &Value,
    raw_text: &str,
    now_wall: SystemTime,
) -> Option<QuotaExhaustion> {
    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(res) = parse_quota_exhaustion_json(item, raw_text, now_wall) {
                return Some(res);
            }
        }
        return None;
    }
    parse_quota_exhaustion_json(val, raw_text, now_wall)
}

fn parse_quota_exhaustion_json(
    val: &Value,
    raw_text: &str,
    now_wall: SystemTime,
) -> Option<QuotaExhaustion> {
    let err_obj = val.get("error").unwrap_or(val);
    let message = err_obj
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or(raw_text);
    let details = err_obj.get("details").and_then(Value::as_array);

    let mut matched_reason: Option<String> = None;
    let mut is_hard_quota = false;
    let mut is_rate_limit = false;
    let mut is_capacity = false;
    let mut metadata_model: Option<String> = None;
    let mut reset_timestamp_dur: Option<Option<Duration>> = None;
    let mut quota_reset_delay_dur: Option<Duration> = None;
    let mut retry_delay_dur: Option<Duration> = None;

    if let Some(items) = details {
        for item in items {
            if let Some(reason_raw) = item.get("reason").and_then(Value::as_str) {
                let reason_upper = reason_raw.trim().to_ascii_uppercase();
                if reason_upper == "MODEL_CAPACITY_EXHAUSTED" {
                    is_capacity = true;
                } else if HARD_QUOTA_REASONS.contains(&reason_upper.as_str()) {
                    is_hard_quota = true;
                    if matched_reason.is_none() {
                        matched_reason = Some(reason_upper);
                    }
                } else if reason_upper == "RATE_LIMIT_EXCEEDED" {
                    is_rate_limit = true;
                    if matched_reason.is_none() {
                        matched_reason = Some(reason_upper);
                    }
                }
            }
            if let Some(meta) = item.get("metadata").and_then(Value::as_object) {
                if metadata_model.is_none()
                    && let Some(m) = meta.get("model").and_then(Value::as_str)
                {
                    let mt = m.trim();
                    if !mt.is_empty() {
                        metadata_model = Some(mt.to_string());
                    }
                }
                if reset_timestamp_dur.is_none()
                    && let Some(ts_str) = meta.get("quotaResetTimeStamp").and_then(Value::as_str)
                    && let Some(ts_wall) = parse_rfc3339_system_time(ts_str)
                {
                    reset_timestamp_dur = Some(remaining_from_system_time(ts_wall, now_wall));
                }
                if quota_reset_delay_dur.is_none()
                    && let Some(delay_str) = meta.get("quotaResetDelay").and_then(Value::as_str)
                {
                    quota_reset_delay_dur = parse_go_duration_secs(delay_str);
                }
            }
            if retry_delay_dur.is_none()
                && let Some(delay_str) = item.get("retryDelay").and_then(Value::as_str)
            {
                retry_delay_dur = parse_go_duration_secs(delay_str);
            }
        }
    }

    // Never turn transient MODEL_CAPACITY_EXHAUSTED into a long quota-bucket cooldown.
    if is_capacity && !is_hard_quota {
        return None;
    }

    if !is_hard_quota && !is_rate_limit {
        if message
            .to_ascii_uppercase()
            .contains("INDIVIDUAL QUOTA REACHED")
        {
            is_hard_quota = true;
            matched_reason = Some("QUOTA_EXHAUSTED".to_string());
        } else {
            return None;
        }
    }

    // If Google gave an explicit reset timestamp that has already passed, ignore it.
    if let Some(None) = reset_timestamp_dur {
        return None;
    }

    let raw_duration = reset_timestamp_dur
        .flatten()
        .or(quota_reset_delay_dur)
        .or(retry_delay_dur)
        .or_else(|| parse_resets_in_message(message));

    if is_rate_limit && !is_hard_quota {
        let dur = raw_duration?;
        if dur < LONG_RATE_LIMIT_THRESHOLD {
            return None;
        }
        return Some(QuotaExhaustion {
            reason: matched_reason.unwrap_or_else(|| "RATE_LIMIT_EXCEEDED".to_string()),
            duration: dur.min(MAX_QUOTA_COOLDOWN),
            metadata_model,
        });
    }

    let duration = raw_duration
        .unwrap_or(DEFAULT_HARD_QUOTA_COOLDOWN)
        .clamp(MIN_QUOTA_COOLDOWN, MAX_QUOTA_COOLDOWN);
    Some(QuotaExhaustion {
        reason: matched_reason.unwrap_or_else(|| "QUOTA_EXHAUSTED".to_string()),
        duration,
        metadata_model,
    })
}

fn contains_reason_token(upper: &str, token: &str) -> bool {
    let bytes = upper.as_bytes();
    let needle = token.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel) = upper[start..].find(token) {
        let idx = start + rel;
        let end = idx + needle.len();
        let left_ok = idx == 0 || !is_ident(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_ident(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn parse_quota_exhaustion_text_fallback(
    text: &str,
    now_wall: SystemTime,
) -> Option<QuotaExhaustion> {
    let upper = text.to_ascii_uppercase();
    let has_hard_reason = HARD_QUOTA_REASONS
        .iter()
        .copied()
        .find(|r| contains_reason_token(&upper, r));
    if contains_reason_token(&upper, "MODEL_CAPACITY_EXHAUSTED") && has_hard_reason.is_none() {
        return None;
    }

    let matched_hard = has_hard_reason
        .or_else(|| upper.contains("INDIVIDUAL QUOTA REACHED").then_some("QUOTA_EXHAUSTED"));
    let has_rate_limit = contains_reason_token(&upper, "RATE_LIMIT_EXCEEDED");

    if matched_hard.is_none() && !has_rate_limit {
        return None;
    }

    let ts_result = extract_json_string_field(text, "quotaResetTimeStamp")
        .and_then(|s| parse_rfc3339_system_time(&s))
        .map(|ts| remaining_from_system_time(ts, now_wall));
    if let Some(None) = ts_result {
        return None;
    }

    let raw_duration = ts_result
        .flatten()
        .or_else(|| {
            extract_json_string_field(text, "quotaResetDelay")
                .and_then(|s| parse_go_duration_secs(&s))
        })
        .or_else(|| {
            extract_json_string_field(text, "retryDelay").and_then(|s| parse_go_duration_secs(&s))
        })
        .or_else(|| parse_resets_in_message(text));

    let metadata_model = extract_json_string_field(text, "model").filter(|m| !m.trim().is_empty());

    if let Some(reason) = matched_hard {
        let duration = raw_duration
            .unwrap_or(DEFAULT_HARD_QUOTA_COOLDOWN)
            .clamp(MIN_QUOTA_COOLDOWN, MAX_QUOTA_COOLDOWN);
        return Some(QuotaExhaustion {
            reason: reason.to_string(),
            duration,
            metadata_model,
        });
    }

    let dur = raw_duration?;
    if dur < LONG_RATE_LIMIT_THRESHOLD {
        return None;
    }
    Some(QuotaExhaustion {
        reason: "RATE_LIMIT_EXCEEDED".to_string(),
        duration: dur.min(MAX_QUOTA_COOLDOWN),
        metadata_model,
    })
}

/// Returns `None` if `reset_at` is already at or before `now_wall`, else `Some(remaining)`.
fn remaining_from_system_time(reset_at: SystemTime, now_wall: SystemTime) -> Option<Duration> {
    let remaining = reset_at.duration_since(now_wall).ok()?;
    if remaining.is_zero() {
        return None;
    }
    Some(remaining)
}

fn extract_json_string_field(text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let idx = text.find(&needle)?;
    let rest = text[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].trim().to_string())
}

fn parse_resets_in_message(text: &str) -> Option<Duration> {
    let lower = text.to_ascii_lowercase();
    let marker = "resets in ";
    let idx = lower.find(marker)?;
    let mut rest = text[idx + marker.len()..].trim_start();
    let mut compact = String::new();
    while !rest.is_empty() {
        let token_end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != 'µ' && c != 'μ')
            .unwrap_or(rest.len());
        if token_end == 0 {
            break;
        }
        let token = &rest[..token_end];
        if !token.as_bytes()[0].is_ascii_digit() {
            break;
        }
        compact.push_str(token);
        rest = rest[token_end..].trim_start();
    }
    parse_go_duration_secs(&compact)
}

/// Parses compound Go/protobuf duration strings like `"158h48m39.257s"`, `"571719.25s"`, `"1h30m"`, or `"500µs"`.
fn parse_go_duration_secs(raw: &str) -> Option<Duration> {
    let s = raw.trim().trim_end_matches('.');
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_secs: f64 = 0.0;
    let mut saw_part = false;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let val = s[num_start..i].parse::<f64>().ok()?;
        let rest_unit = &s[i..];
        let unit_end_offset = rest_unit
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest_unit.len());
        let unit = &rest_unit[..unit_end_offset];
        i += unit_end_offset;
        let mult = match unit {
            "d" => 86_400.0,
            "h" => 3_600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 0.001,
            "us" | "µs" | "μs" => 0.000_001,
            "ns" => 0.000_000_001,
            _ => return None,
        };
        total_secs += val * mult;
        saw_part = true;
    }

    if !saw_part || !total_secs.is_finite() || total_secs <= 0.0 {
        return None;
    }
    let rounded = total_secs.ceil();
    let clamped = rounded.min(MAX_QUOTA_COOLDOWN.as_secs() as f64) as u64;
    Some(Duration::from_secs(clamped.max(1)))
}

fn parse_ascii_uint(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Zero-dependency parser for RFC3339 timestamps (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`).
pub fn parse_rfc3339_system_time(raw: &str) -> Option<SystemTime> {
    let s = raw.trim();
    if s.len() < 20 || !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = parse_ascii_uint(&s[0..4])?;
    let month = parse_ascii_uint(&s[5..7])? as u32;
    let day = parse_ascii_uint(&s[8..10])? as u32;
    let hour = parse_ascii_uint(&s[11..13])?;
    let min = parse_ascii_uint(&s[14..16])?;
    let sec = parse_ascii_uint(&s[17..19])?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return None;
    }

    let mut idx = 19usize;
    let mut nanos: u32 = 0;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
        let frac = &s[frac_start..idx];
        let mut mul = 100_000_000u32;
        for byte in frac.bytes().take(9) {
            nanos += u32::from(byte - b'0') * mul;
            mul /= 10;
        }
    }
    let tz = &s[idx..];
    let offset_secs: i64 = if tz == "Z" || tz == "z" {
        0
    } else if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && tz.as_bytes()[3] == b':' {
        let sign = if tz.starts_with('-') { -1 } else { 1 };
        let oh = parse_ascii_uint(&tz[1..3])?;
        let om = parse_ascii_uint(&tz[4..6])?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3_600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let epoch_secs = days * 86_400 + hour * 3_600 + min * 60 + sec - offset_secs;
    if epoch_secs < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::new(epoch_secs as u64, nanos))
}

// ---------------------------------------------------------------------------
// Read-only CLIProxyAPI `.cds` cooldown-state discovery & quota-bucket seeding
// ---------------------------------------------------------------------------

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_CDS_SCAN_DEPTH: usize = 3;
const MAX_CDS_FILES: usize = 4_096;
const MAX_CDS_ENTRIES_WALKED: usize = 16_384;
const MAX_CDS_FILE_BYTES: u64 = 4 * 1024 * 1024;
const CDS_SIBLING_DIR_NAMES: &[&str] = &[
    "cooldowns",
    "cooldown-state",
    "cooldown_state",
    "cds",
];
const CDS_CWD_CANDIDATE_DIRS: &[&str] = &[
    "auths",
    "cooldowns",
    "cooldown-state",
    "cooldown_state",
    "cds",
];

#[derive(Debug, Clone)]
pub struct CdsSeedEntry {
    pub auth_id: String,
    pub bucket: String,
    pub reset_wall: SystemTime,
    pub recorded_wall: SystemTime,
}

#[derive(Debug, Clone, Default)]
pub struct CdsSeedReport {
    pub searched_dirs: Vec<String>,
    pub files_scanned: usize,
    pub entries: Vec<CdsSeedEntry>,
    pub last_error: Option<String>,
}

fn null_as_default<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(de)?.unwrap_or_default())
}

#[derive(Debug, Default, Deserialize)]
struct CdsFileEnvelope {
    #[serde(default, deserialize_with = "null_as_default")]
    auth_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    provider: String,
    #[serde(default, deserialize_with = "null_as_default")]
    updated_at: String,
    #[serde(default, deserialize_with = "null_as_default")]
    records: Vec<CdsRecord>,
}

#[derive(Debug, Default, Deserialize)]
struct CdsRecord {
    #[serde(default, deserialize_with = "null_as_default")]
    provider: String,
    #[serde(default, deserialize_with = "null_as_default")]
    auth_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    model: String,
    #[serde(default, deserialize_with = "null_as_default")]
    next_retry_after: String,
    #[serde(default, deserialize_with = "null_as_default")]
    reason: String,
    #[serde(default)]
    quota: Option<CdsQuotaState>,
    #[serde(default)]
    last_error: Option<CdsLastError>,
    #[serde(default, deserialize_with = "null_as_default")]
    updated_at: String,
    #[serde(default, deserialize_with = "null_as_default")]
    last_observed_at: String,
    #[serde(default)]
    credential_quota_propagated: bool,
}

#[derive(Debug, Default, Deserialize)]
struct CdsQuotaState {
    #[serde(default)]
    exceeded: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    reason: String,
    #[serde(default, deserialize_with = "null_as_default")]
    next_recover_at: String,
}

#[derive(Debug, Default, Deserialize)]
struct CdsLastError {
    #[serde(default, deserialize_with = "null_as_default")]
    message: String,
    #[serde(default)]
    http_status: i32,
}

/// Discovers candidate directories holding CLIProxyAPI `.cds` cooldown files strictly read-only.
///
/// Order:
/// 1. Explicit `configured_dir` (when non-empty).
/// 2. Parent directories derived from `auth_paths` (never auto-expanding to drive roots or
///    unrelated shared ancestors like `/home`, `/srv`, or `C:\`).
/// 3. If no `.cds` files live inside `auth_dirs`, check dedicated cooldown sibling folders
///    (`cooldowns`, `cooldown-state`, `cooldown_state`, `cds`) next to each auth dir and cwd.
pub fn discover_cds_dirs(configured_dir: &str, auth_paths: &[String]) -> Vec<PathBuf> {
    let explicit = configured_dir.trim();
    if !explicit.is_empty() {
        return vec![PathBuf::from(explicit)];
    }
    if auth_paths.is_empty() {
        return Vec::new();
    }

    let cwd = std::env::current_dir().ok();
    let mut auth_dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for raw in auth_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = Path::new(trimmed);
        let candidate = if p.is_absolute() {
            p.parent().map(Path::to_path_buf)
        } else {
            cwd.as_ref()
                .map(|base| base.join(p))
                .and_then(|joined| joined.parent().map(Path::to_path_buf))
        };
        let Some(dir) = candidate else {
            continue;
        };
        let key = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if dir.is_dir() && seen.insert(key) {
            auth_dirs.push(dir);
        }
    }

    // Only keep auth subdirs that directly (or within depth 3) contain `.cds` files.
    if auth_dirs.iter().any(|d| dir_has_cds_file(d, MAX_CDS_SCAN_DEPTH)) {
        return auth_dirs;
    }

    // Fallback discovery when `.cds` files live outside `auth-dir`.
    let mut fallback_dirs: Vec<PathBuf> = Vec::new();
    for dir in &auth_dirs {
        if let Some(parent) = dir.parent()
            && !is_shallow_system_root(parent)
        {
            for name in CDS_SIBLING_DIR_NAMES {
                let sib = parent.join(name);
                if sib.is_dir() {
                    let key = sib.canonicalize().unwrap_or_else(|_| sib.clone());
                    if seen.insert(key) && dir_has_cds_file(&sib, MAX_CDS_SCAN_DEPTH) {
                        fallback_dirs.push(sib);
                    }
                }
            }
        }
    }
    if fallback_dirs.is_empty()
        && let Some(ref base) = cwd
        && !is_shallow_system_root(base)
    {
        for name in CDS_CWD_CANDIDATE_DIRS {
            let cand = base.join(name);
            if cand.is_dir() {
                let key = cand.canonicalize().unwrap_or_else(|_| cand.clone());
                if seen.insert(key) && dir_has_cds_file(&cand, MAX_CDS_SCAN_DEPTH) {
                    fallback_dirs.push(cand);
                }
            }
        }
    }

    if !fallback_dirs.is_empty() {
        return fallback_dirs;
    }
    auth_dirs
}

fn is_shallow_system_root(path: &Path) -> bool {
    let normal_count = path
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    normal_count <= 1
}

pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata, ft: &fs::FileType) -> bool {
    if ft.is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    let _ = meta;
    false
}

fn dir_has_cds_file(root: &Path, max_depth: usize) -> bool {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut inspected = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        for item in read_dir.flatten() {
            inspected += 1;
            if inspected > MAX_CDS_ENTRIES_WALKED {
                return false;
            }
            let Ok(ft) = item.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = item.path();
            if ft.is_dir() {
                if let Ok(meta) = fs::symlink_metadata(&path)
                    && is_reparse_or_symlink(&meta, &ft)
                {
                    continue;
                }
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            } else if ft.is_file() && is_cds_path(&path) {
                return true;
            }
        }
    }
    false
}

fn is_cds_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cds"))
}

/// Scans the given directories read-only for CPA `.cds` files and extracts active Antigravity
/// model-scoped quota-bucket cooldowns (never creating, modifying, or deleting any file).
pub fn scan_cds_dirs(dirs: &[PathBuf], now_wall: SystemTime) -> CdsSeedReport {
    let mut report = CdsSeedReport {
        searched_dirs: dirs.iter().map(|d| d.display().to_string()).collect(),
        ..CdsSeedReport::default()
    };
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    let mut read_errors = 0usize;
    let mut entries_walked = 0usize;

    for root in dirs {
        if !root.is_dir() {
            read_errors += 1;
            continue;
        }
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if report.files_scanned >= MAX_CDS_FILES || entries_walked >= MAX_CDS_ENTRIES_WALKED {
                break;
            }
            let Ok(read_dir) = fs::read_dir(&dir) else {
                read_errors += 1;
                continue;
            };
            for item in read_dir.flatten() {
                entries_walked += 1;
                if report.files_scanned >= MAX_CDS_FILES
                    || entries_walked > MAX_CDS_ENTRIES_WALKED
                {
                    break;
                }
                let Ok(ft) = item.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let path = item.path();
                if ft.is_dir() {
                    if let Ok(meta) = fs::symlink_metadata(&path)
                        && is_reparse_or_symlink(&meta, &ft)
                    {
                        continue;
                    }
                    if depth < MAX_CDS_SCAN_DEPTH {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                if !ft.is_file() || !is_cds_path(&path) {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    read_errors += 1;
                    continue;
                };
                if is_reparse_or_symlink(&meta, &ft) {
                    continue;
                }
                let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
                if !seen_files.insert(canon) {
                    continue;
                }
                if meta.len() == 0 {
                    continue;
                }
                if meta.len() > MAX_CDS_FILE_BYTES {
                    read_errors += 1;
                    continue;
                }
                let Ok(bytes) = fs::read(&path) else {
                    read_errors += 1;
                    continue;
                };
                report.files_scanned += 1;
                match parse_cds_bytes(&bytes, now_wall) {
                    Ok(mut entries) => report.entries.append(&mut entries),
                    Err(_) => read_errors += 1,
                }
            }
        }
    }

    if read_errors > 0 {
        report.last_error = Some(format!("{read_errors} .cds file/dir read or parse error(s)"));
    }
    report
}

pub fn parse_cds_bytes(bytes: &[u8], now_wall: SystemTime) -> Result<Vec<CdsSeedEntry>, String> {
    let trimmed = std::str::from_utf8(bytes)
        .map_err(|e| format!("cds utf-8 error: {e}"))?
        .trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let env: CdsFileEnvelope =
        serde_json::from_str(trimmed).map_err(|e| format!("cds json error: {e}"))?;
    let mut best_by_key: std::collections::HashMap<(String, String), CdsSeedEntry> =
        std::collections::HashMap::new();

    for rec in env.records {
        let provider = if !rec.provider.trim().is_empty() {
            rec.provider.trim()
        } else {
            env.provider.trim()
        };
        if !provider.eq_ignore_ascii_case("antigravity") {
            continue;
        }
        // Skip wrapped account-level credential_quota entries; only seed directly reported model records.
        if rec.credential_quota_propagated {
            continue;
        }
        let auth_id = if !rec.auth_id.trim().is_empty() {
            rec.auth_id.trim()
        } else {
            env.auth_id.trim()
        };
        if auth_id.is_empty() {
            continue;
        }

        // Only inspect `last_error` when CPA recorded an explicit HTTP 429 (never default <=0 to 429).
        let exhaustion = rec.last_error.as_ref().and_then(|err| {
            if err.http_status != 429 {
                return None;
            }
            parse_quota_exhaustion(429, &err.message, now_wall)
        });
        let quota_reason_is_quota = rec.quota.as_ref().is_some_and(|q| {
            q.exceeded
                && (q.reason.trim().is_empty() || q.reason.trim().eq_ignore_ascii_case("quota"))
        });
        let rec_reason_is_quota = rec.reason.trim().eq_ignore_ascii_case("quota");
        if exhaustion.is_none() && !quota_reason_is_quota && !rec_reason_is_quota {
            continue;
        }

        // Only seed model-scoped buckets so an account-wide record with no model name
        // can never falsely mark unrelated model families (e.g. Claude vs Gemini).
        let rec_model = rec.model.trim();
        let meta_model = exhaustion
            .as_ref()
            .and_then(|e| e.metadata_model.as_deref())
            .map(str::trim)
            .unwrap_or("");
        if rec_model.is_empty() && meta_model.is_empty() {
            continue;
        }

        // Skip records explicitly marked as not exceeded or whose `quota.next_recover_at` already expired.
        if let Some(q) = rec.quota.as_ref() {
            if !q.exceeded {
                continue;
            }
            if !q.next_recover_at.trim().is_empty()
                && parse_rfc3339_system_time(&q.next_recover_at).is_some_and(|ts| ts <= now_wall)
            {
                continue;
            }
        }

        let updated_ts = parse_rfc3339_system_time(&rec.updated_at).filter(|&ts| ts <= now_wall);
        let observed_ts =
            parse_rfc3339_system_time(&rec.last_observed_at).filter(|&ts| ts <= now_wall);
        let env_updated_ts =
            parse_rfc3339_system_time(&env.updated_at).filter(|&ts| ts <= now_wall);
        // Never fall back missing/future timestamps to `now_wall`, which would resurrect expired
        // cooldowns and bypass older clear tombstones.
        let Some(recorded_wall) = (match (updated_ts, observed_ts) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => env_updated_ts,
        }) else {
            continue;
        };

        // Strictly trust explicit future quota recovery timestamps; never use `quota_reset_at`
        // (which is CPA's reset-fence timestamp) and never anchor relative delays at `now_wall`
        // (which would resurrect expired cooldowns).
        let candidate_reset = rec
            .quota
            .as_ref()
            .filter(|q| {
                q.exceeded
                    && (q.reason.trim().is_empty() || q.reason.trim().eq_ignore_ascii_case("quota"))
            })
            .and_then(|q| parse_rfc3339_system_time(&q.next_recover_at))
            .filter(|&ts| ts > now_wall)
            .or_else(|| {
                rec_reason_is_quota
                    .then(|| parse_rfc3339_system_time(&rec.next_retry_after))
                    .flatten()
                    .filter(|&ts| ts > now_wall)
            })
            .or_else(|| {
                exhaustion.as_ref().and_then(|e| {
                    let anchored = recorded_wall.checked_add(e.duration)?;
                    (anchored > now_wall).then_some(anchored)
                })
            });
        let Some(raw_reset) = candidate_reset else {
            continue;
        };
        let Ok(remaining) = raw_reset.duration_since(now_wall) else {
            continue;
        };
        if remaining < MIN_QUOTA_COOLDOWN {
            continue;
        }
        let clamped_reset = now_wall
            .checked_add(remaining.min(MAX_QUOTA_COOLDOWN))
            .unwrap_or(raw_reset);

        for model in [rec_model, meta_model] {
            if let Some(bucket) = antigravity_quota_bucket(model) {
                let key = (auth_id.to_string(), bucket.clone());
                let replace = best_by_key
                    .get(&key)
                    .is_none_or(|prev| {
                        clamped_reset > prev.reset_wall
                            || (clamped_reset == prev.reset_wall
                                && recorded_wall > prev.recorded_wall)
                    });
                if replace {
                    best_by_key.insert(
                        key,
                        CdsSeedEntry {
                            auth_id: auth_id.to_string(),
                            bucket,
                            reset_wall: clamped_reset,
                            recorded_wall,
                        },
                    );
                }
            }
        }
    }

    Ok(best_by_key.into_values().collect())
}

// ---------------------------------------------------------------------------
// Plugin-owned persistent shared quota-bucket state file (atomic JSON)
// ---------------------------------------------------------------------------

pub const DEFAULT_QUOTA_STATE_FILENAME: &str = "agy-bridge-quota-state.json";
const QUOTA_STATE_VERSION: u32 = 1;
const MAX_QUOTA_STATE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_QUOTA_STATE_ENTRIES: usize = 16_384;
pub const MAX_QUOTA_TOMBSTONES: usize = 16_384;

/// Returns true unless `cleared` is strictly older than `MAX_QUOTA_COOLDOWN` behind `now_wall`.
/// Backward wall-clock steps (`cleared > now_wall`) are treated as age 0 so active tombstones are
/// never prematurely dropped by NTP slew or slightly skewed `requested_at` headers.
pub fn tombstone_is_fresh(cleared: SystemTime, now_wall: SystemTime) -> bool {
    match now_wall.duration_since(cleared) {
        Ok(age) => age <= MAX_QUOTA_COOLDOWN,
        Err(_) => true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedQuotaRecord {
    pub auth_id: String,
    pub bucket: String,
    pub reset_wall: SystemTime,
    pub recorded_wall: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedQuotaTombstone {
    pub auth_id: String,
    pub bucket: String,
    pub cleared_wall: SystemTime,
}

#[derive(Debug, Default, Clone)]
pub struct QuotaStatePayload {
    pub entries: Vec<PersistedQuotaRecord>,
    pub tombstones: Vec<PersistedQuotaTombstone>,
}

#[derive(Debug, Serialize, Deserialize)]
struct QuotaStateFileEnvelope {
    #[serde(default)]
    version: u32,
    #[serde(default, deserialize_with = "null_as_default")]
    updated_at: String,
    #[serde(default, deserialize_with = "null_as_default")]
    entries: Vec<QuotaStateFileEntry>,
    #[serde(default, deserialize_with = "null_as_default")]
    tombstones: Vec<QuotaStateFileTombstone>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuotaStateFileEntry {
    auth_id: String,
    bucket: String,
    reset_at: String,
    #[serde(default, deserialize_with = "null_as_default")]
    recorded_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuotaStateFileTombstone {
    auth_id: String,
    bucket: String,
    cleared_at: String,
}

#[derive(Debug, Serialize)]
struct QuotaStateFileEnvelopeRef<'a> {
    version: u32,
    updated_at: &'a str,
    entries: &'a [QuotaStateFileEntry],
    tombstones: &'a [QuotaStateFileTombstone],
}

/// Resolves the plugin-owned quota-bucket persistence file path.
///
/// - When `configured` is `"disabled"`, `"none"`, or `"off"` (case-insensitive), returns `None`.
/// - When `configured` is non-empty, returns that explicit path.
/// - When `configured` is empty and `allow_auto` is true, returns `./plugins/agy-bridge-quota-state.json`
///   only if `./plugins` already exists as a real directory (so non-CPA contexts and unit tests never
///   create stray folders).
pub fn resolve_quota_state_path(configured: &str, allow_auto: bool) -> Option<PathBuf> {
    let trimmed = configured.trim();
    if !trimmed.is_empty() {
        if trimmed.eq_ignore_ascii_case("disabled")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return None;
        }
        return Some(PathBuf::from(trimmed));
    }
    if !allow_auto {
        return None;
    }
    let plugins_dir = Path::new("plugins");
    if let Ok(meta) = fs::symlink_metadata(plugins_dir)
        && !is_reparse_or_symlink(&meta, &meta.file_type())
        && meta.is_dir()
    {
        return Some(plugins_dir.join(DEFAULT_QUOTA_STATE_FILENAME));
    }
    None
}

/// Loads and validates persisted shared quota-bucket entries and clear tombstones.
/// Returns `Ok(None)` when the file does not yet exist.
pub fn load_quota_state_file(
    path: &Path,
    now_wall: SystemTime,
) -> Result<Option<QuotaStatePayload>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("stat {}: {err}", path.display())),
    };
    if is_reparse_or_symlink(&meta, &meta.file_type()) {
        return Err(format!(
            "refusing to read symlink/reparse quota state file {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "quota state path is not a regular file: {}",
            path.display()
        ));
    }
    if meta.len() > MAX_QUOTA_STATE_BYTES as u64 {
        return Err(format!(
            "quota state file exceeds {MAX_QUOTA_STATE_BYTES} bytes: {}",
            path.display()
        ));
    }
    let bytes = fs::read(path).map_err(|err| format!("read {}: {err}", path.display()))?;
    parse_quota_state_bytes(&bytes, now_wall)
        .map(Some)
        .map_err(|err| format!("parse {}: {err}", path.display()))
}

pub fn parse_quota_state_bytes(
    bytes: &[u8],
    now_wall: SystemTime,
) -> Result<QuotaStatePayload, String> {
    let trimmed = std::str::from_utf8(bytes)
        .map_err(|e| format!("utf-8 error: {e}"))?
        .trim();
    if trimmed.is_empty() {
        return Err("empty quota state file".to_string());
    }
    let env: QuotaStateFileEnvelope =
        serde_json::from_str(trimmed).map_err(|e| format!("json error: {e}"))?;
    if env.version > QUOTA_STATE_VERSION {
        return Err(format!("unsupported version {}", env.version));
    }

    let mut tombstones_by_key: std::collections::HashMap<(String, String), SystemTime> =
        std::collections::HashMap::new();
    for t in env.tombstones {
        let auth_id = t.auth_id.trim();
        let bucket = t.bucket.trim().to_ascii_lowercase();
        if auth_id.is_empty() || bucket.is_empty() {
            continue;
        }
        let Some(cleared_wall) = parse_rfc3339_system_time(&t.cleared_at) else {
            continue;
        };
        let clamped_cleared = cleared_wall.min(now_wall);
        if !tombstone_is_fresh(clamped_cleared, now_wall) {
            continue;
        }
        let key = (auth_id.to_string(), bucket);
        let replace = tombstones_by_key
            .get(&key)
            .is_none_or(|&prev| clamped_cleared > prev);
        if replace {
            tombstones_by_key.insert(key, clamped_cleared);
        }
    }

    let mut best_entries: std::collections::HashMap<(String, String), PersistedQuotaRecord> =
        std::collections::HashMap::new();
    for e in env.entries {
        let auth_id = e.auth_id.trim();
        let bucket = e.bucket.trim().to_ascii_lowercase();
        if auth_id.is_empty() || bucket.is_empty() {
            continue;
        }
        let Some(raw_reset) = parse_rfc3339_system_time(&e.reset_at) else {
            continue;
        };
        let Ok(remaining) = raw_reset.duration_since(now_wall) else {
            continue;
        };
        if remaining < MIN_QUOTA_COOLDOWN {
            continue;
        }
        let clamped_reset = now_wall
            .checked_add(remaining.min(MAX_QUOTA_COOLDOWN))
            .unwrap_or(raw_reset);
        let Some(recorded_wall) =
            parse_rfc3339_system_time(&e.recorded_at).filter(|&ts| ts <= now_wall)
        else {
            continue;
        };
        let key = (auth_id.to_string(), bucket.clone());
        if tombstones_by_key
            .get(&key)
            .is_some_and(|&cleared| recorded_wall <= cleared)
        {
            continue;
        }
        let replace = best_entries.get(&key).is_none_or(|prev| {
            clamped_reset > prev.reset_wall
                || (clamped_reset == prev.reset_wall && recorded_wall > prev.recorded_wall)
        });
        if replace {
            best_entries.insert(
                key,
                PersistedQuotaRecord {
                    auth_id: auth_id.to_string(),
                    bucket,
                    reset_wall: clamped_reset,
                    recorded_wall,
                },
            );
        }
    }

    let mut entries: Vec<PersistedQuotaRecord> = best_entries.into_values().collect();
    if entries.len() > MAX_QUOTA_STATE_ENTRIES {
        entries.sort_by_key(|e| std::cmp::Reverse(e.reset_wall));
        entries.truncate(MAX_QUOTA_STATE_ENTRIES);
    }
    let mut tombstones: Vec<PersistedQuotaTombstone> = tombstones_by_key
        .into_iter()
        .map(|((auth_id, bucket), cleared_wall)| PersistedQuotaTombstone {
            auth_id,
            bucket,
            cleared_wall,
        })
        .collect();
    if tombstones.len() > MAX_QUOTA_TOMBSTONES {
        tombstones.sort_by_key(|t| std::cmp::Reverse(t.cleared_wall));
        tombstones.truncate(MAX_QUOTA_TOMBSTONES);
    }

    Ok(QuotaStatePayload {
        entries,
        tombstones,
    })
}

/// Atomically writes shared quota-bucket state to `path` (temp file + rename, mode `0o600` on Unix).
pub fn save_quota_state_file(
    path: &Path,
    payload: &QuotaStatePayload,
    now_wall: SystemTime,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("mkdir {}: {err}", parent.display()))?;
    }

    // Prioritize longest-remaining cooldowns and freshest tombstones before truncating, then
    // sort deterministically by `(auth_id, bucket)` for clean diffs.
    let mut live_entries: Vec<&PersistedQuotaRecord> = payload
        .entries
        .iter()
        .filter(|e| e.reset_wall > now_wall)
        .collect();
    if live_entries.len() > MAX_QUOTA_STATE_ENTRIES {
        live_entries.sort_by_key(|e| std::cmp::Reverse(e.reset_wall));
        live_entries.truncate(MAX_QUOTA_STATE_ENTRIES);
    }
    let mut entries: Vec<QuotaStateFileEntry> = live_entries
        .iter()
        .copied()
        .map(|e| QuotaStateFileEntry {
            auth_id: e.auth_id.clone(),
            bucket: e.bucket.clone(),
            reset_at: crate::restore::format_system_time_rfc3339(e.reset_wall),
            recorded_at: crate::restore::format_system_time_rfc3339(e.recorded_wall.min(now_wall)),
        })
        .collect();
    entries.sort_by(|a, b| a.auth_id.cmp(&b.auth_id).then_with(|| a.bucket.cmp(&b.bucket)));

    let mut fresh_tombstones: Vec<(&PersistedQuotaTombstone, SystemTime)> = payload
        .tombstones
        .iter()
        .filter(|t| tombstone_is_fresh(t.cleared_wall, now_wall))
        .map(|t| (t, t.cleared_wall.min(now_wall)))
        .collect();
    if fresh_tombstones.len() > MAX_QUOTA_TOMBSTONES {
        fresh_tombstones.sort_by_key(|(_, cw)| std::cmp::Reverse(*cw));
        fresh_tombstones.truncate(MAX_QUOTA_TOMBSTONES);
    }
    let mut tombstones: Vec<QuotaStateFileTombstone> = fresh_tombstones
        .iter()
        .copied()
        .map(|(t, cw)| QuotaStateFileTombstone {
            auth_id: t.auth_id.clone(),
            bucket: t.bucket.clone(),
            cleared_at: crate::restore::format_system_time_rfc3339(cw),
        })
        .collect();
    tombstones.sort_by(|a, b| a.auth_id.cmp(&b.auth_id).then_with(|| a.bucket.cmp(&b.bucket)));

    let updated_at = crate::restore::format_system_time_rfc3339(now_wall);
    let mut encoded = serde_json::to_vec(&QuotaStateFileEnvelopeRef {
        version: QUOTA_STATE_VERSION,
        updated_at: &updated_at,
        entries: &entries,
        tombstones: &tombstones,
    })
    .map_err(|err| format!("encode quota state: {err}"))?;
    if encoded.len() > MAX_QUOTA_STATE_BYTES {
        // Shrink oldest tombstones first (keeping newest), then earliest-expiring entries using
        // parsed `SystemTime` ordering (not lexicographical RFC3339 strings).
        let mut tombstones_by_recency: Vec<QuotaStateFileTombstone> = {
            let mut sorted = fresh_tombstones;
            sorted.sort_by_key(|(_, cw)| std::cmp::Reverse(*cw));
            sorted
                .into_iter()
                .map(|(t, cw)| QuotaStateFileTombstone {
                    auth_id: t.auth_id.clone(),
                    bucket: t.bucket.clone(),
                    cleared_at: crate::restore::format_system_time_rfc3339(cw),
                })
                .collect()
        };
        while encoded.len() > MAX_QUOTA_STATE_BYTES && !tombstones_by_recency.is_empty() {
            let keep = tombstones_by_recency.len() / 2;
            tombstones_by_recency.truncate(keep);
            encoded = serde_json::to_vec(&QuotaStateFileEnvelopeRef {
                version: QUOTA_STATE_VERSION,
                updated_at: &updated_at,
                entries: &entries,
                tombstones: &tombstones_by_recency,
            })
            .map_err(|err| format!("encode quota state: {err}"))?;
        }
        if encoded.len() > MAX_QUOTA_STATE_BYTES {
            let mut entries_by_reset: Vec<QuotaStateFileEntry> = {
                let mut sorted = live_entries;
                sorted.sort_by_key(|e| std::cmp::Reverse(e.reset_wall));
                sorted
                    .into_iter()
                    .map(|e| QuotaStateFileEntry {
                        auth_id: e.auth_id.clone(),
                        bucket: e.bucket.clone(),
                        reset_at: crate::restore::format_system_time_rfc3339(e.reset_wall),
                        recorded_at: crate::restore::format_system_time_rfc3339(
                            e.recorded_wall.min(now_wall),
                        ),
                    })
                    .collect()
            };
            while encoded.len() > MAX_QUOTA_STATE_BYTES && !entries_by_reset.is_empty() {
                let keep = entries_by_reset.len() / 2;
                entries_by_reset.truncate(keep);
                encoded = serde_json::to_vec(&QuotaStateFileEnvelopeRef {
                    version: QUOTA_STATE_VERSION,
                    updated_at: &updated_at,
                    entries: &entries_by_reset,
                    tombstones: &[],
                })
                .map_err(|err| format!("encode quota state: {err}"))?;
            }
        }
        if encoded.len() > MAX_QUOTA_STATE_BYTES {
            return Err(format!(
                "quota state payload exceeds {MAX_QUOTA_STATE_BYTES} bytes"
            ));
        }
    }

    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let nonce = now_wall
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_name = bounded_tmp_file_name(
        path,
        DEFAULT_QUOTA_STATE_FILENAME,
        std::process::id(),
        nonce,
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|err| format!("create {}: {err}", tmp_path.display()))?;
    let write_res = (|| -> Result<(), std::io::Error> {
        use std::io::Write;
        file.write_all(&encoded)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {err}", tmp_path.display()));
    }

    if let Ok(meta) = fs::symlink_metadata(path)
        && is_reparse_or_symlink(&meta, &meta.file_type())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "refusing to replace symlink/reparse quota state file {}",
            path.display()
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {err}",
            tmp_path.display(),
            path.display()
        ));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Builds a unique temp filename bounded below common 255-byte `NAME_MAX` limits.
pub(crate) fn bounded_tmp_file_name(
    path: &Path,
    fallback: &str,
    pid: u32,
    nonce: u128,
    seq: u64,
) -> String {
    let raw_base = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    let suffix = format!(".tmp.{pid}.{nonce}.{seq}");
    const MAX_TMP_FILENAME_BYTES: usize = 240;
    let max_base_bytes = MAX_TMP_FILENAME_BYTES.saturating_sub(1 + suffix.len());
    let mut end = raw_base.len().min(max_base_bytes);
    while end > 0 && !raw_base.is_char_boundary(end) {
        end -= 1;
    }
    let base = &raw_base[..end];
    format!(".{base}{suffix}")
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil`: returns days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = m + if m > 2 { -3 } else { 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}
