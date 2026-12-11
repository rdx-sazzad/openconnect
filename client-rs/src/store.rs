use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use chrono::{Local, NaiveDate};

use crate::policy::{
    AppPolicy, HistoryFilter, ProfileAdblockConfig, ProfileDnsConfig, RoutingPolicy, SpeedUnit,
};
use crate::v2ray::Subscription;

pub const ARCHIVED_PROFILE_KEY: &str = "__archived__";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static CACHED_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn atomic_write_file(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!("{fname}.{}.{seq}.tmp", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        let _ = f.sync_all();
    }
    for attempt in 0..3 {
        if std::fs::rename(&tmp, path).is_ok() {
            return Ok(());
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }
    let res = std::fs::copy(&tmp, path).map(|_| ());
    let _ = std::fs::remove_file(&tmp);
    res
}

pub fn mark_system_proxy_active() {
    let p = data_dir().join("proxy.active.lock");
    let _ = std::fs::write(p, "1");
}

pub fn clear_system_proxy_active() {
    let p = data_dir().join("proxy.active.lock");
    let _ = std::fs::remove_file(p);
}

/// If a previous session crashed while OS System Proxy was enabled, clear the stale
/// proxy setting on startup so the user never stays locked offline.
pub fn recover_stale_system_proxy() -> bool {
    let p = data_dir().join("proxy.active.lock");
    if p.exists() {
        crate::platform::set_system_proxy(false, "");
        let _ = std::fs::remove_file(p);
        true
    } else {
        false
    }
}

fn dir_is_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".oc_probe_{}", std::process::id()));
    if std::fs::write(&probe, b"").is_ok() {
        let _ = std::fs::remove_file(&probe);
        true
    } else {
        false
    }
}

pub fn data_dir() -> PathBuf {
    CACHED_DATA_DIR.get_or_init(resolve_data_dir).clone()
}

fn resolve_data_dir() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            // Installed builds (and macOS .app / Linux .deb & .AppImage) store user data in the OS config dir.
            if !exe_dir.join("installed.flag").exists() {
                if exe_dir.join("profiles.json").exists() && dir_is_writable(exe_dir) {
                    return exe_dir.to_path_buf();
                }
                let portable_hint = if cfg!(windows) {
                    exe_dir.join("portable.flag").exists() || exe_dir.join("bin").exists()
                } else {
                    exe_dir.join("portable.flag").exists()
                };
                if portable_hint {
                    let data = exe_dir.join("data");
                    if dir_is_writable(&data) {
                        return data;
                    }
                }
            }
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        if !cwd.join("installed.flag").exists() {
            if cwd.join("profiles.json").exists() && dir_is_writable(&cwd) {
                return cwd;
            }
            if cwd.join("portable.flag").exists() {
                let data = cwd.join("data");
                if dir_is_writable(&data) {
                    return data;
                }
            }
        }
    }

    let dir = os_config_root().join("openconnect-rs");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn os_config_root() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string()))
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support");
        }
        PathBuf::from(".")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config");
        }
        PathBuf::from(".")
    }
}

pub fn blocklists_dir() -> PathBuf {
    let dir = data_dir().join("blocklists");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    System,
    Tun,
    Both,
}

impl Default for RoutingMode {
    fn default() -> Self {
        Self::System
    }
}

impl RoutingMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::System => "SYSTEM",
            Self::Tun => "TUN",
            Self::Both => "BOTH",
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub selected_profile: String,
    pub primary_profile: String,
    pub active_mode: crate::profiles::ProtocolMode,
    pub routing_mode: RoutingMode,
    pub show_hud: bool,
    pub reduce_motion: bool,
    pub close_to_tray: bool,
    pub auto_start: bool,
    pub log_autoscroll: bool,
    pub window_pos: Option<[f32; 2]>,
    pub window_size: Option<[f32; 2]>,
    pub hud_pos: Option<[f32; 2]>,
    pub multi_profile_mode: bool,
    pub preferred_speed_unit: SpeedUnit,
    pub global_app_rules: BTreeMap<String, AppPolicy>,
    /// Unified single-source-of-truth routing policy used in Multi-Profile mode.
    pub routing_policy: RoutingPolicy,
    pub routing_migrated_v2: bool,
    /// V2Ray / Xray / sing-box subscription sources.
    pub subscriptions: Vec<Subscription>,
    pub local_proxy_port: u16,
    pub allow_lan_proxy: bool,
    pub block_quic_on_cap: bool,
    pub block_quic_on_tcp: bool,
    pub auto_optimize_network: bool,
    pub default_dns: ProfileDnsConfig,
    pub default_adblock: ProfileAdblockConfig,
    pub history_filter: HistoryFilter,
    pub history_days: i64,
    pub blocklist_auto_update: bool,
}

#[cfg(windows)]
#[allow(dead_code)]
fn system_reduce_motion() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION};
    let mut enabled: windows_sys::Win32::Foundation::BOOL = 1;
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            &mut enabled as *mut _ as *mut _,
            0,
        );
    }
    enabled == 0
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn system_reduce_motion() -> bool {
    false
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            selected_profile: "OpenConnect Default".to_string(),
            primary_profile: String::new(),
            active_mode: crate::profiles::ProtocolMode::OpenConnect,
            routing_mode: RoutingMode::System,
            show_hud: false,
            reduce_motion: false,
            close_to_tray: true,
            auto_start: false,
            log_autoscroll: true,
            window_pos: None,
            window_size: None,
            hud_pos: None,
            multi_profile_mode: false,
            preferred_speed_unit: SpeedUnit::MBytesPerSec,
            global_app_rules: BTreeMap::new(),
            routing_policy: RoutingPolicy::default(),
            routing_migrated_v2: false,
            subscriptions: Vec::new(),
            local_proxy_port: 10890,
            allow_lan_proxy: false,
            block_quic_on_cap: true,
            block_quic_on_tcp: true,
            auto_optimize_network: false,
            default_dns: ProfileDnsConfig::default(),
            default_adblock: ProfileAdblockConfig::default(),
            history_filter: HistoryFilter::AllProfiles,
            history_days: 30,
            blocklist_auto_update: true,
        }
    }
}

#[allow(dead_code)]
pub fn sync_auto_start(enabled: bool) -> Result<(), String> {
    crate::platform::sync_auto_start(enabled)
}

impl AppSettings {
    pub fn load() -> Self {
        let path = data_dir().join("settings.json");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(settings) = serde_json::from_str::<AppSettings>(&text) {
                return settings;
            } else if !text.trim().is_empty() {
                let _ = std::fs::copy(&path, path.with_extension("json.corrupt.bak"));
            }
        }
        let def = Self::default();
        def.save();
        def
    }

    pub fn save(&self) {
        let path = data_dir().join("settings.json");
        if let Ok(text) = serde_json::to_string_pretty(self) {
            let _ = atomic_write_file(&path, &text);
        }
    }
}

pub struct Store {
    conn: Option<rusqlite::Connection>,
}

impl Store {
    pub fn open() -> Self {
        let path = data_dir().join("history.db");
        Self::open_at(&path)
    }

    pub fn open_at(path: &Path) -> Self {
        let conn = rusqlite::Connection::open(path).ok();
        if let Some(ref c) = conn {
            let _ = c.busy_timeout(std::time::Duration::from_secs(5));
        }
        let store = Self { conn };
        store.init_schema();
        store
    }

    fn init_schema(&self) {
        let Some(c) = &self.conn else { return };
        let _ = c.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS meta(
                 k TEXT PRIMARY KEY,
                 v TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS daily(
                 day TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 tx INTEGER NOT NULL,
                 rx INTEGER NOT NULL,
                 PRIMARY KEY(day, scope)
             );
             CREATE TABLE IF NOT EXISTS daily_app(
                 day TEXT NOT NULL,
                 exe TEXT NOT NULL,
                 tx INTEGER NOT NULL,
                 rx INTEGER NOT NULL,
                 PRIMARY KEY(day, exe)
             );
             CREATE TABLE IF NOT EXISTS daily_profile(
                 day TEXT NOT NULL,
                 profile TEXT NOT NULL,
                 tx INTEGER NOT NULL,
                 rx INTEGER NOT NULL,
                 PRIMARY KEY(day, profile)
             );
             CREATE TABLE IF NOT EXISTS daily_profile_app(
                 day TEXT NOT NULL,
                 profile TEXT NOT NULL,
                 exe TEXT NOT NULL,
                 tx INTEGER NOT NULL,
                 rx INTEGER NOT NULL,
                 PRIMARY KEY(day, profile, exe)
             );",
        );
        self.migrate_legacy_v1();
    }

    fn migrate_legacy_v1(&self) {
        let Some(c) = &self.conn else { return };
        if c.execute("BEGIN IMMEDIATE", []).is_err() {
            return;
        }
        let res: rusqlite::Result<()> = (|| {
            let already = match c.query_row(
                "SELECT 1 FROM meta WHERE k = 'legacy_migrated_v1'",
                [],
                |_| Ok(true),
            ) {
                Ok(v) => v,
                Err(rusqlite::Error::QueryReturnedNoRows) => false,
                Err(e) => return Err(e),
            };
            if already {
                return Ok(());
            }
            let prof_rows: i64 =
                c.query_row("SELECT COUNT(*) FROM daily_profile", [], |r| r.get(0))?;
            if prof_rows == 0 {
                c.execute(
                    "INSERT INTO daily_profile(day, profile, tx, rx)
                     SELECT day, ?1, tx, rx FROM daily WHERE scope = 'vpn'
                     ON CONFLICT(day, profile) DO UPDATE SET tx = daily_profile.tx + excluded.tx, rx = daily_profile.rx + excluded.rx",
                    rusqlite::params![ARCHIVED_PROFILE_KEY],
                )?;
            }
            let app_rows: i64 =
                c.query_row("SELECT COUNT(*) FROM daily_profile_app", [], |r| r.get(0))?;
            if app_rows == 0 {
                c.execute(
                    "INSERT INTO daily_profile_app(day, profile, exe, tx, rx)
                     SELECT day, ?1, exe, tx, rx FROM daily_app WHERE 1
                     ON CONFLICT(day, profile, exe) DO UPDATE SET tx = daily_profile_app.tx + excluded.tx, rx = daily_profile_app.rx + excluded.rx",
                    rusqlite::params![ARCHIVED_PROFILE_KEY],
                )?;
            }
            c.execute(
                "INSERT OR REPLACE INTO meta(k, v) VALUES ('legacy_migrated_v1', '1')",
                [],
            )?;
            Ok(())
        })();
        if res.is_ok() {
            if c.execute("COMMIT", []).is_err() {
                let _ = c.execute("ROLLBACK", []);
            }
        } else {
            let _ = c.execute("ROLLBACK", []);
        }
    }

    pub fn add_today(&self, scope: &str, tx: u64, rx: u64) {
        let Some(conn) = &self.conn else { return };
        let day = Local::now().format("%Y-%m-%d").to_string();
        let _ = conn.execute(
            "INSERT INTO daily(day, scope, tx, rx) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(day, scope) DO UPDATE SET tx = tx + excluded.tx, rx = rx + excluded.rx",
            rusqlite::params![day, scope, tx as i64, rx as i64],
        );
    }

    pub fn add_app_today(&self, exe: &str, tx: u64, rx: u64) {
        let Some(conn) = &self.conn else { return };
        let day = Local::now().format("%Y-%m-%d").to_string();
        let _ = conn.execute(
            "INSERT INTO daily_app(day, exe, tx, rx) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(day, exe) DO UPDATE SET tx = tx + excluded.tx, rx = rx + excluded.rx",
            rusqlite::params![day, exe, tx as i64, rx as i64],
        );
    }

    pub fn add_profile_today(&self, profile: &str, tx: u64, rx: u64) {
        if tx == 0 && rx == 0 {
            return;
        }
        self.add_today("vpn", tx, rx);
        let Some(conn) = &self.conn else { return };
        let prof = if profile.trim().is_empty() {
            ARCHIVED_PROFILE_KEY
        } else {
            profile.trim()
        };
        let day = Local::now().format("%Y-%m-%d").to_string();
        let _ = conn.execute(
            "INSERT INTO daily_profile(day, profile, tx, rx) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(day, profile) DO UPDATE SET tx = tx + excluded.tx, rx = rx + excluded.rx",
            rusqlite::params![day, prof, tx as i64, rx as i64],
        );
    }

    pub fn add_profile_app_today(&self, profile: &str, exe: &str, tx: u64, rx: u64) {
        if tx == 0 && rx == 0 {
            return;
        }
        self.add_app_today(exe, tx, rx);
        let Some(conn) = &self.conn else { return };
        let prof = if profile.trim().is_empty() {
            ARCHIVED_PROFILE_KEY
        } else {
            profile.trim()
        };
        let day = Local::now().format("%Y-%m-%d").to_string();
        let _ = conn.execute(
            "INSERT INTO daily_profile_app(day, profile, exe, tx, rx) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(day, profile, exe) DO UPDATE SET tx = daily_profile_app.tx + excluded.tx, rx = daily_profile_app.rx + excluded.rx",
            rusqlite::params![day, prof, exe, tx as i64, rx as i64],
        );
    }

    pub fn rename_profile(&self, old_name: &str, new_name: &str) {
        let Some(conn) = &self.conn else { return };
        let old_n = old_name.trim();
        let new_n = new_name.trim();
        if old_n.is_empty() || new_n.is_empty() || old_n == new_n {
            return;
        }
        if conn.execute("BEGIN IMMEDIATE", []).is_err() {
            return;
        }
        let res: rusqlite::Result<()> = (|| {
            let mut prof_rows: Vec<(String, i64, i64)> = Vec::new();
            {
                let mut stmt = conn.prepare("SELECT day, tx, rx FROM daily_profile WHERE profile = ?1")?;
                let iter = stmt.query_map(rusqlite::params![old_n], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
                for row in iter {
                    prof_rows.push(row?);
                }
            }
            for (day, tx, rx) in prof_rows {
                conn.execute(
                    "INSERT INTO daily_profile(day, profile, tx, rx) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(day, profile) DO UPDATE SET tx = daily_profile.tx + excluded.tx, rx = daily_profile.rx + excluded.rx",
                    rusqlite::params![day, new_n, tx, rx],
                )?;
            }
            conn.execute(
                "DELETE FROM daily_profile WHERE profile = ?1",
                rusqlite::params![old_n],
            )?;

            let mut app_rows: Vec<(String, String, i64, i64)> = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT day, exe, tx, rx FROM daily_profile_app WHERE profile = ?1",
                )?;
                let iter = stmt.query_map(rusqlite::params![old_n], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?;
                for row in iter {
                    app_rows.push(row?);
                }
            }
            for (day, exe, tx, rx) in app_rows {
                conn.execute(
                    "INSERT INTO daily_profile_app(day, profile, exe, tx, rx) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(day, profile, exe) DO UPDATE SET tx = daily_profile_app.tx + excluded.tx, rx = daily_profile_app.rx + excluded.rx",
                    rusqlite::params![day, new_n, exe, tx, rx],
                )?;
            }
            conn.execute(
                "DELETE FROM daily_profile_app WHERE profile = ?1",
                rusqlite::params![old_n],
            )?;
            Ok(())
        })();
        if res.is_ok() {
            if conn.execute("COMMIT", []).is_err() {
                let _ = conn.execute("ROLLBACK", []);
            }
        } else {
            let _ = conn.execute("ROLLBACK", []);
        }
    }

    /// Move deleted profile history into Archived so `All Profiles` totals stay exact.
    pub fn archive_profile(&self, name: &str) {
        if name.trim().is_empty() || name.trim() == ARCHIVED_PROFILE_KEY {
            return;
        }
        self.rename_profile(name, ARCHIVED_PROFILE_KEY);
    }

    pub fn has_archived(&self) -> bool {
        let Some(conn) = &self.conn else { return false };
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM daily_profile WHERE profile = ?1 AND (tx + rx) > 0)",
            rusqlite::params![ARCHIVED_PROFILE_KEY],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(false as i64)
            != 0
    }

    #[allow(dead_code)]
    pub fn app_totals(&self, days: i64) -> Vec<(String, u64, u64)> {
        self.app_totals_for(&HistoryFilter::AllProfiles, days)
    }

    pub fn app_totals_for(&self, filter: &HistoryFilter, days: i64) -> Vec<(String, u64, u64)> {
        let today = Local::now().date_naive();
        let mut rows: Vec<(String, u64, u64)> = Vec::new();
        if let Some(conn) = &self.conn {
            let from = (today - chrono::Duration::days(days - 1))
                .format("%Y-%m-%d")
                .to_string();
            match filter {
                HistoryFilter::AllProfiles => {
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT exe, COALESCE(SUM(tx), 0), COALESCE(SUM(rx), 0)
                         FROM daily_profile_app WHERE day >= ?1
                         GROUP BY exe
                         ORDER BY (COALESCE(SUM(tx), 0) + COALESCE(SUM(rx), 0)) DESC
                         LIMIT 30",
                    ) {
                        if let Ok(iter) = stmt.query_map([from], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1).unwrap_or(0) as u64,
                                r.get::<_, i64>(2).unwrap_or(0) as u64,
                            ))
                        }) {
                            rows.extend(iter.flatten());
                        }
                    }
                }
                HistoryFilter::Profile(name) => {
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT exe, COALESCE(SUM(tx), 0), COALESCE(SUM(rx), 0)
                         FROM daily_profile_app WHERE profile = ?1 AND day >= ?2
                         GROUP BY exe
                         ORDER BY (COALESCE(SUM(tx), 0) + COALESCE(SUM(rx), 0)) DESC
                         LIMIT 30",
                    ) {
                        if let Ok(iter) = stmt.query_map(rusqlite::params![name, from], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1).unwrap_or(0) as u64,
                                r.get::<_, i64>(2).unwrap_or(0) as u64,
                            ))
                        }) {
                            rows.extend(iter.flatten());
                        }
                    }
                }
                HistoryFilter::Archived => {
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT exe, COALESCE(SUM(tx), 0), COALESCE(SUM(rx), 0)
                         FROM daily_profile_app WHERE profile = ?1 AND day >= ?2
                         GROUP BY exe
                         ORDER BY (COALESCE(SUM(tx), 0) + COALESCE(SUM(rx), 0)) DESC
                         LIMIT 30",
                    ) {
                        if let Ok(iter) =
                            stmt.query_map(rusqlite::params![ARCHIVED_PROFILE_KEY, from], |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, i64>(1).unwrap_or(0) as u64,
                                    r.get::<_, i64>(2).unwrap_or(0) as u64,
                                ))
                            })
                        {
                            rows.extend(iter.flatten());
                        }
                    }
                }
            }
        }
        rows
    }

    /// Last `days` calendar days, oldest first, zero-filled.
    #[allow(dead_code)]
    pub fn history(&self, days: i64) -> Vec<(String, u64, u64)> {
        self.history_for(&HistoryFilter::AllProfiles, days)
    }

    pub fn history_for(&self, filter: &HistoryFilter, days: i64) -> Vec<(String, u64, u64)> {
        let days = days.clamp(1, 3650);
        let today = Local::now().date_naive();
        let mut out: Vec<(String, u64, u64)> = Vec::with_capacity(days as usize);
        let mut rows: Vec<(String, u64, u64)> = Vec::new();
        if let Some(conn) = &self.conn {
            let from = (today - chrono::Duration::days(days - 1))
                .format("%Y-%m-%d")
                .to_string();
            match filter {
                HistoryFilter::AllProfiles => {
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT day, COALESCE(SUM(tx), 0), COALESCE(SUM(rx), 0)
                         FROM daily_profile WHERE day >= ?1 GROUP BY day ORDER BY day",
                    ) {
                        if let Ok(iter) = stmt.query_map([from], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1).unwrap_or(0) as u64,
                                r.get::<_, i64>(2).unwrap_or(0) as u64,
                            ))
                        }) {
                            rows.extend(iter.flatten());
                        }
                    }
                }
                HistoryFilter::Profile(name) => {
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT day, tx, rx FROM daily_profile
                         WHERE profile = ?1 AND day >= ?2 ORDER BY day",
                    ) {
                        if let Ok(iter) = stmt.query_map(rusqlite::params![name, from], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1).unwrap_or(0) as u64,
                                r.get::<_, i64>(2).unwrap_or(0) as u64,
                            ))
                        }) {
                            rows.extend(iter.flatten());
                        }
                    }
                }
                HistoryFilter::Archived => {
                    if let Ok(mut stmt) = conn.prepare(
                        "SELECT day, tx, rx FROM daily_profile
                         WHERE profile = ?1 AND day >= ?2 ORDER BY day",
                    ) {
                        if let Ok(iter) =
                            stmt.query_map(rusqlite::params![ARCHIVED_PROFILE_KEY, from], |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, i64>(1).unwrap_or(0) as u64,
                                    r.get::<_, i64>(2).unwrap_or(0) as u64,
                                ))
                            })
                        {
                            rows.extend(iter.flatten());
                        }
                    }
                }
            }
        }

        for i in 0..days {
            let date: NaiveDate = today - chrono::Duration::days(days - 1 - i);
            let key = date.format("%Y-%m-%d").to_string();
            let found = rows.iter().find(|(d, _, _)| *d == key);
            out.push(match found {
                Some((_, tx, rx)) => (key, *tx, *rx),
                None => (key, 0, 0),
            });
        }
        out
    }

    pub fn total(&self, days: i64) -> (u64, u64) {
        self.total_for(&HistoryFilter::AllProfiles, days)
    }

    pub fn total_for(&self, filter: &HistoryFilter, days: i64) -> (u64, u64) {
        self.history_for(filter, days)
            .into_iter()
            .fold((0, 0), |acc, (_, tx, rx)| (acc.0 + tx, acc.1 + rx))
    }

    pub fn clear_history(&self) {
        let Some(conn) = &self.conn else { return };
        let _ = conn.execute_batch(
            "DELETE FROM daily;
             DELETE FROM daily_app;
             DELETE FROM daily_profile;
             DELETE FROM daily_profile_app;",
        );
    }

    pub fn export_csv(&self, filter: &HistoryFilter, days: i64) -> String {
        let mut out = String::from("day,upload_bytes,download_bytes,total_bytes\n");
        for (day, tx, rx) in self.history_for(filter, days) {
            out.push_str(&format!("{day},{tx},{rx},{}\n", tx + rx));
        }
        out.push_str("\napplication,upload_bytes,download_bytes,total_bytes\n");
        for (exe, tx, rx) in self.app_totals_for(filter, days) {
            let safe = exe.replace(',', "_");
            out.push_str(&format!("{safe},{tx},{rx},{}\n", tx + rx));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_settings_auto_start_defaults_false() {
        let json = r#"{
            "selected_profile": "Test",
            "reduce_motion": false,
            "close_to_tray": true,
            "log_autoscroll": true
        }"#;
        let settings: AppSettings = serde_json::from_str(json).unwrap();
        assert!(!settings.auto_start);
        assert!(settings.close_to_tray);
        assert!(!settings.multi_profile_mode);
        assert_eq!(settings.preferred_speed_unit, SpeedUnit::MBytesPerSec);
    }

    #[test]
    fn legacy_history_migrates_once_and_preserves_archived_totals() {
        let db_path = std::env::temp_dir().join(format!("oc_store_mig_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let today = Local::now().format("%Y-%m-%d").to_string();

        // Populate legacy schema before opening via Store
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE daily(day TEXT NOT NULL, scope TEXT NOT NULL, tx INTEGER NOT NULL, rx INTEGER NOT NULL, PRIMARY KEY(day, scope));
                 CREATE TABLE daily_app(day TEXT NOT NULL, exe TEXT NOT NULL, tx INTEGER NOT NULL, rx INTEGER NOT NULL, PRIMARY KEY(day, exe));",
            ).unwrap();
            conn.execute(
                "INSERT INTO daily VALUES (?1, 'vpn', 1000, 2000)",
                [&today],
            ).unwrap();
            conn.execute(
                "INSERT INTO daily_app VALUES (?1, 'legacy.exe', 1000, 2000)",
                [&today],
            ).unwrap();
        }

        let store = Store::open_at(&db_path);
        assert_eq!(store.total_for(&HistoryFilter::AllProfiles, 7), (1000, 2000));
        assert!(store.has_archived());

        store.add_profile_today("Work", 500, 1500);
        store.add_profile_app_today("Work", "chrome.exe", 500, 1500);
        assert_eq!(store.total_for(&HistoryFilter::Profile("Work".into()), 7), (500, 1500));
        assert_eq!(store.total_for(&HistoryFilter::AllProfiles, 7), (1500, 3500));

        store.rename_profile("Work", "Office");
        assert_eq!(store.total_for(&HistoryFilter::Profile("Work".into()), 7), (0, 0));
        assert_eq!(store.total_for(&HistoryFilter::Profile("Office".into()), 7), (500, 1500));

        store.archive_profile("Office");
        assert_eq!(store.total_for(&HistoryFilter::Profile("Office".into()), 7), (0, 0));
        assert_eq!(store.total_for(&HistoryFilter::Archived, 7), (1500, 3500));
        assert_eq!(store.total_for(&HistoryFilter::AllProfiles, 7), (1500, 3500));
        let archived_apps = store.app_totals_for(&HistoryFilter::Archived, 7);
        assert!(
            archived_apps
                .iter()
                .any(|(e, tx, rx)| e == "chrome.exe" && *tx == 500 && *rx == 1500),
            "unexpected archived_apps: {archived_apps:?}, all_apps: {:?}",
            store.app_totals_for(&HistoryFilter::AllProfiles, 7)
        );

        drop(store);
        let _ = std::fs::remove_file(&db_path);
    }
}
