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
