//! Schema v16 `session_binding_restorer` implementation with optional atomic JSON persistence.
//!
//! Only active when `sticky_session_scheduler: false` and `effective_schema >= 16` (CPA disables
//! native restore when a full scheduler plugin is active). Stores only opaque keys supplied by
//! CPA (`binding_key`, `session_key`, `alias_session_keys`, `auth_id`, timestamps, `cross_account`)
//! and never reads or writes credential files.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::abi::{
    SessionBindingRestoreEvent, SessionBindingRestoreLookupRequest,
    SessionBindingRestoreLookupResponse, SessionBindingRestoreReleaseEvent,
};
use crate::config::PluginConfig;
use crate::quota::{bounded_tmp_file_name, is_reparse_or_symlink, parse_rfc3339_system_time};

const RESTORE_STATE_VERSION: u32 = 1;
const MAX_RESTORE_ENTRIES: usize = 16_384;
const MAX_ALIAS_KEYS_PER_ENTRY: usize = 16;
const MAX_RESTORE_STATE_BYTES: usize = 8 * 1024 * 1024;

fn resolve_restore_state_path(configured: &str) -> Option<PathBuf> {
    let trimmed = configured.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("disabled")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
    {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

fn binding_is_live(entry: &PersistedBinding, now: SystemTime) -> bool {
    parse_rfc3339_system_time(&entry.expires_at).is_some_and(|exp| exp > now)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedBinding {
    binding_key: String,
    session_key: String,
    #[serde(default)]
    alias_session_keys: Vec<String>,
    provider: String,
    #[serde(default)]
    model: String,
    auth_id: String,
    observed_at: String,
    #[serde(default)]
    expires_at: String,
    #[serde(default)]
    cross_account: bool,
    #[serde(default)]
    sequence: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedStore {
    version: u32,
    #[serde(default)]
    max_sequence: u64,
    #[serde(default)]
    bindings: HashMap<String, PersistedBinding>,
}

#[derive(Debug, Default)]
pub struct SessionRestoreStore {
    enabled: bool,
    state_path: Option<PathBuf>,
    write_blocked: bool,
    max_sequence: u64,
    bindings: HashMap<String, PersistedBinding>,
    /// Tracks release sequences by key/auth so stale out-of-order commits cannot resurrect entries.
    released_seq_by_binding: HashMap<String, u64>,
    released_seq_by_session: HashMap<String, u64>,
    pub total_lookups: u64,
    pub total_restored: u64,
    pub total_events: u64,
    pub total_releases: u64,
    pub last_error: Option<String>,
}

impl SessionRestoreStore {
    pub fn configure(&mut self, cfg: &PluginConfig, effective_schema: u32) {
        let next_enabled = !cfg.sticky_session_scheduler && effective_schema >= 16;
        let next_path = if next_enabled {
            resolve_restore_state_path(&cfg.session_restore_state_path)
        } else {
            None
        };

        let path_changed = self.state_path != next_path;
        self.enabled = next_enabled;
        self.state_path = next_path;

        if !self.enabled {
            self.bindings.clear();
            self.released_seq_by_binding.clear();
            self.released_seq_by_session.clear();
            self.max_sequence = 0;
            self.write_blocked = false;
            self.last_error = None;
            return;
        }

        if path_changed {
            self.bindings.clear();
            self.released_seq_by_binding.clear();
            self.released_seq_by_session.clear();
            self.max_sequence = 0;
            self.write_blocked = self.state_path.is_some();
            if let Some(path) = self.state_path.clone() {
                self.load_from_path(&path);
            }
        }
    }

    pub fn reset_in_memory(&mut self) {
        // Mutations are already persisted synchronously when `state_path` is set; never delete disk state.
        self.bindings.clear();
        self.released_seq_by_binding.clear();
        self.released_seq_by_session.clear();
        self.max_sequence = 0;
        self.enabled = false;
        self.state_path = None;
        self.write_blocked = false;
        self.last_error = None;
    }

    pub fn lookup(
        &mut self,
        req: &SessionBindingRestoreLookupRequest,
    ) -> SessionBindingRestoreLookupResponse {
        self.total_lookups = self.total_lookups.saturating_add(1);
        if !self.enabled {
            return SessionBindingRestoreLookupResponse::default();
        }
        let bkey = req.binding_key.trim();
        let skey = req.session_key.trim();
        if bkey.is_empty() || skey.is_empty() || req.candidates.is_empty() {
            return SessionBindingRestoreLookupResponse::default();
        }

        let Some(entry) = self.bindings.get(bkey) else {
            return SessionBindingRestoreLookupResponse::default();
        };

        // Ensure candidate still exists in host's live candidate set (CPA matches by ID).
        let candidate_live = req.candidates.iter().any(|c| c.id == entry.auth_id);
        if !candidate_live {
            return SessionBindingRestoreLookupResponse::default();
        }

        let observed = match parse_rfc3339_system_time(&entry.observed_at) {
            Some(ts) => ts,
            None => return SessionBindingRestoreLookupResponse::default(),
        };

        // CPA enforces that restored bindings strictly predate `host_started_at`.
        if let Some(host_start) = parse_rfc3339_system_time(&req.host_started_at)
            && observed >= host_start
        {
            return SessionBindingRestoreLookupResponse::default();
        }

        let now = parse_rfc3339_system_time(&req.now).unwrap_or_else(SystemTime::now);
        if !binding_is_live(entry, now) {
            return SessionBindingRestoreLookupResponse::default();
        }
        if req.affinity_ttl > 0 {
            let ttl = Duration::from_nanos(req.affinity_ttl as u64);
            if now.duration_since(observed).is_ok_and(|age| age >= ttl) {
                return SessionBindingRestoreLookupResponse::default();
            }
        }

        self.total_restored = self.total_restored.saturating_add(1);
        SessionBindingRestoreLookupResponse {
            auth_id: entry.auth_id.clone(),
            handled: true,
            last_active_at: entry.observed_at.clone(),
            expires_at: entry.expires_at.clone(),
            cross_account: entry.cross_account,
        }
    }

    pub fn observe_event(&mut self, ev: &SessionBindingRestoreEvent) {
        self.total_events = self.total_events.saturating_add(1);
        if !self.enabled || !ev.committed {
            return;
        }
        let bkey = ev.binding_key.trim();
        let skey = ev.session_key.trim();
        let auth_id = ev.auth_id.trim();
        if bkey.is_empty() || skey.is_empty() || auth_id.is_empty() {
            return;
        }

        // Ignore stale events that predate a newer commit or release sequence.
        if ev.sequence > 0 {
            if let Some(prev) = self.bindings.get(bkey)
                && prev.sequence > ev.sequence
            {
                return;
            }
            if let Some(&rel_seq) = self.released_seq_by_binding.get(bkey)
                && rel_seq >= ev.sequence
            {
                return;
            }
            if let Some(&rel_seq) = self.released_seq_by_session.get(skey)
                && rel_seq >= ev.sequence
            {
                return;
            }
            for alias in &ev.alias_session_keys {
                if let Some(&rel_seq) = self.released_seq_by_session.get(alias.trim())
                    && rel_seq >= ev.sequence
                {
                    return;
                }
            }
            if ev.sequence > self.max_sequence {
                self.max_sequence = ev.sequence;
            }
        }

        let observed_at = if !ev.observed_at.trim().is_empty() {
            ev.observed_at.trim().to_string()
        } else {
            format_system_time_rfc3339(SystemTime::now())
        };
        let expires_at = if !ev.expires_at.trim().is_empty() {
            ev.expires_at.trim().to_string()
        } else if ev.affinity_ttl > 0 {
            parse_rfc3339_system_time(&observed_at)
                .and_then(|ts| ts.checked_add(Duration::from_nanos(ev.affinity_ttl as u64)))
                .map(format_system_time_rfc3339)
                .unwrap_or_default()
        } else {
            String::new()
        };

        // Union previous verified `alias_session_keys` (and prior `session_key` if changed) per CPA contract.
        let mut aliases: Vec<String> = self
            .bindings
            .get(bkey)
            .map(|prev| {
                let mut list = prev.alias_session_keys.clone();
                if !prev.session_key.is_empty()
                    && prev.session_key != skey
                    && !list.iter().any(|existing| existing == &prev.session_key)
                    && list.len() < MAX_ALIAS_KEYS_PER_ENTRY
                {
                    list.push(prev.session_key.clone());
                }
                list
            })
            .unwrap_or_default();
        for raw_alias in &ev.alias_session_keys {
            let trimmed = raw_alias.trim();
            if !trimmed.is_empty()
                && !aliases.iter().any(|existing| existing == trimmed)
                && aliases.len() < MAX_ALIAS_KEYS_PER_ENTRY
            {
                aliases.push(trimmed.to_string());
            }
        }

        if !self.bindings.contains_key(bkey) && self.bindings.len() >= MAX_RESTORE_ENTRIES {
            self.evict_expired_or_oldest();
        }

        self.bindings.insert(
            bkey.to_string(),
            PersistedBinding {
                binding_key: bkey.to_string(),
                session_key: skey.to_string(),
                alias_session_keys: aliases,
                provider: ev.provider.trim().to_ascii_lowercase(),
                model: ev.model.trim().to_ascii_lowercase(),
                auth_id: auth_id.to_string(),
                observed_at,
                expires_at,
                cross_account: ev.cross_account,
                sequence: ev.sequence,
            },
        );
        self.persist_if_configured();
    }

    pub fn release(&mut self, ev: &SessionBindingRestoreReleaseEvent) {
        self.total_releases = self.total_releases.saturating_add(1);
        if !self.enabled {
            return;
        }
        let seq = ev.sequence;
        if seq > self.max_sequence {
            self.max_sequence = seq;
        }

        let binding_set: HashSet<&str> = ev
            .binding_keys
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let session_set: HashSet<&str> = ev
            .session_keys
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let auth_filter = ev.auth_id.trim();
        let exclude_models: HashSet<String> = ev
            .exclude_models
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        if seq > 0 {
            for b in &binding_set {
                let entry = self
                    .released_seq_by_binding
                    .entry((*b).to_string())
                    .or_insert(0);
                if seq > *entry {
                    *entry = seq;
                }
            }
            for s in &session_set {
                let entry = self
                    .released_seq_by_session
                    .entry((*s).to_string())
                    .or_insert(0);
                if seq > *entry {
                    *entry = seq;
                }
            }
            for (bkey, existing) in &self.bindings {
                if existing.sequence > seq {
                    continue;
                }
                let matches_session = session_set.contains(existing.session_key.as_str())
                    || existing
                        .alias_session_keys
                        .iter()
                        .any(|a| session_set.contains(a.as_str()));
                let matches_auth = !auth_filter.is_empty()
                    && existing.auth_id == auth_filter
                    && !exclude_models.contains(&existing.model);
                if matches_session || binding_set.contains(bkey.as_str()) || matches_auth {
                    let b_entry = self
                        .released_seq_by_binding
                        .entry(bkey.clone())
                        .or_insert(0);
                    if seq > *b_entry {
                        *b_entry = seq;
                    }
                    let s_entry = self
                        .released_seq_by_session
                        .entry(existing.session_key.clone())
                        .or_insert(0);
                    if seq > *s_entry {
                        *s_entry = seq;
                    }
                    for alias in &existing.alias_session_keys {
                        let a_entry = self
                            .released_seq_by_session
                            .entry(alias.clone())
                            .or_insert(0);
                        if seq > *a_entry {
                            *a_entry = seq;
                        }
                    }
                }
            }
            self.trim_release_seq_maps();
        }

        let before = self.bindings.len();
        self.bindings.retain(|bkey, entry| {
            if seq > 0 && entry.sequence > seq {
                return true;
            }
            if binding_set.contains(bkey.as_str()) {
                return false;
            }
            if session_set.contains(entry.session_key.as_str())
                || entry
                    .alias_session_keys
                    .iter()
                    .any(|a| session_set.contains(a.as_str()))
            {
                return false;
            }
            if !auth_filter.is_empty()
                && entry.auth_id == auth_filter
                && !exclude_models.contains(&entry.model)
            {
                return false;
            }
            true
        });

        if self.bindings.len() != before {
            self.persist_if_configured();
        }
    }

    pub fn status_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "state_path_configured": self.state_path.is_some(),
            "entries": self.bindings.len(),
            "lookups": self.total_lookups,
            "restored": self.total_restored,
            "events": self.total_events,
            "releases": self.total_releases,
            "last_error": self.last_error,
        })
    }

    fn trim_release_seq_maps(&mut self) {
        if self.released_seq_by_binding.len() > MAX_RESTORE_ENTRIES {
            let mut pairs: Vec<(String, u64)> = self
                .released_seq_by_binding
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            pairs.sort_by_key(|(_, seq)| *seq);
            let excess = pairs.len().saturating_sub(MAX_RESTORE_ENTRIES / 2);
            for (k, _) in pairs.into_iter().take(excess) {
                self.released_seq_by_binding.remove(&k);
            }
        }
        if self.released_seq_by_session.len() > MAX_RESTORE_ENTRIES {
            let mut pairs: Vec<(String, u64)> = self
                .released_seq_by_session
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            pairs.sort_by_key(|(_, seq)| *seq);
            let excess = pairs.len().saturating_sub(MAX_RESTORE_ENTRIES / 2);
            for (k, _) in pairs.into_iter().take(excess) {
                self.released_seq_by_session.remove(&k);
            }
        }
    }

    fn evict_expired_or_oldest(&mut self) {
        let now = SystemTime::now();
        self.bindings.retain(|_, entry| binding_is_live(entry, now));
        if self.bindings.len() < MAX_RESTORE_ENTRIES {
            return;
        }
        let target = MAX_RESTORE_ENTRIES.saturating_sub(MAX_RESTORE_ENTRIES / 8);
        let excess = self.bindings.len().saturating_sub(target);
        let mut keys: Vec<(String, Option<SystemTime>)> = self
            .bindings
            .iter()
            .map(|(k, v)| (k.clone(), parse_rfc3339_system_time(&v.observed_at)))
            .collect();
        keys.sort_by_key(|(_, ts)| *ts);
        for (k, _) in keys.into_iter().take(excess) {
            self.bindings.remove(&k);
        }
    }

    fn load_from_path(&mut self, path: &Path) {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.write_blocked = false;
                self.last_error = None;
                return;
            }
            Err(err) => {
                self.write_blocked = true;
                self.last_error = Some(format!("stat {}: {err}", path.display()));
                return;
            }
        };
        if is_reparse_or_symlink(&meta, &meta.file_type()) {
            self.write_blocked = true;
            self.last_error = Some(format!(
                "refusing to read symlink/reparse restore state file {}",
                path.display()
            ));
            return;
        }
        if !meta.is_file() {
            self.write_blocked = true;
            self.last_error = Some(format!(
                "restore state path is not a regular file: {}",
                path.display()
            ));
            return;
        }
        if meta.len() > MAX_RESTORE_STATE_BYTES as u64 {
            self.write_blocked = true;
            self.last_error = Some(format!(
                "restore state file exceeds {MAX_RESTORE_STATE_BYTES} bytes: {}",
                path.display()
            ));
            return;
        }
        let raw = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.write_blocked = true;
                self.last_error = Some(format!("read {}: {err}", path.display()));
                return;
            }
        };
        match serde_json::from_slice::<PersistedStore>(&raw) {
            Ok(store) => {
                if store.version != RESTORE_STATE_VERSION {
                    self.bindings.clear();
                    self.write_blocked = true;
                    self.last_error = Some(format!(
                        "unsupported restore state version {} in {}",
                        store.version,
                        path.display()
                    ));
                    return;
                }
                let now = SystemTime::now();
                // CPA's `sessionBindingRestoreSeq` restarts at 0 on every new host process.
                // Zero out loaded sequences so post-restart updates and releases are never blocked
                // by a higher sequence persisted by the previous host process.
                self.max_sequence = 0;
                let mut live: Vec<(String, PersistedBinding)> = store
                    .bindings
                    .into_iter()
                    .filter(|(_, e)| binding_is_live(e, now))
                    .map(|(k, mut e)| {
                        e.sequence = 0;
                        (k, e)
                    })
                    .collect();
                if live.len() > MAX_RESTORE_ENTRIES {
                    live.sort_by_key(|(_, e)| {
                        std::cmp::Reverse(parse_rfc3339_system_time(&e.observed_at))
                    });
                    live.truncate(MAX_RESTORE_ENTRIES);
                }
                self.bindings = live.into_iter().collect();
                self.write_blocked = false;
                self.last_error = None;
            }
            Err(err) => {
                self.bindings.clear();
                self.write_blocked = true;
                self.last_error = Some(format!("parse {}: {err}", path.display()));
            }
        }
    }

    fn persist_if_configured(&mut self) {
        let Some(ref path) = self.state_path else {
            return;
        };
        if self.write_blocked {
            return;
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            self.last_error = Some(format!("mkdir {}: {err}", parent.display()));
            return;
        }
        let store = PersistedStore {
            version: RESTORE_STATE_VERSION,
            max_sequence: self.max_sequence,
            bindings: self.bindings.clone(),
        };
        let encoded = match serde_json::to_vec(&store) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.last_error = Some(format!("encode restore state: {err}"));
                return;
            }
        };
        if encoded.len() > MAX_RESTORE_STATE_BYTES {
            self.last_error = Some(format!(
                "restore state payload exceeds {MAX_RESTORE_STATE_BYTES} bytes"
            ));
            return;
        }
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp_name = bounded_tmp_file_name(
            path,
            "session-restore.json",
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
        let mut file = match opts.open(&tmp_path) {
            Ok(f) => f,
            Err(err) => {
                let msg = format!("create {}: {err}", tmp_path.display());
                crate::abi::host_log(
                    "warn",
                    &format!("agy-bridge-plugin: session_restore {msg}"),
                    None,
                );
                self.last_error = Some(msg);
                return;
            }
        };
        let write_res = (|| -> Result<(), std::io::Error> {
            use std::io::Write;
            file.write_all(&encoded)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            let msg = format!("write {}: {err}", tmp_path.display());
            crate::abi::host_log("warn", &format!("agy-bridge-plugin: session_restore {msg}"), None);
            self.last_error = Some(msg);
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && is_reparse_or_symlink(&meta, &meta.file_type())
        {
            let _ = fs::remove_file(&tmp_path);
            let msg = format!(
                "refusing to replace symlink/reparse restore state file {}",
                path.display()
            );
            crate::abi::host_log("warn", &format!("agy-bridge-plugin: session_restore {msg}"), None);
            self.last_error = Some(msg);
            return;
        }
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            let msg = format!("rename {} -> {}: {err}", tmp_path.display(), path.display());
            crate::abi::host_log("warn", &format!("agy-bridge-plugin: session_restore {msg}"), None);
            self.last_error = Some(msg);
            return;
        }
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        self.last_error = None;
    }
}

pub fn format_system_time_rfc3339(ts: SystemTime) -> String {
    let dur = ts.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
    } else {
        let trimmed = format!("{nanos:09}");
        let frac = trimmed.trim_end_matches('0');
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{frac}Z")
    }
}

/// Howard Hinnant's `civil_from_days`: inverse of `days_from_civil` (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}
