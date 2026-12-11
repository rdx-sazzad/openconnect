use chrono::Local;
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::policy::{AdblockLevel, ProfileAdblockConfig};

#[derive(Clone, Debug)]
pub struct BlockedEvent {
    pub timestamp: String,
    pub domain: String,
    pub profile: String,
    pub app: Option<String>,
    pub reason: String,
}

pub const DEFAULT_FILTER_LISTS: [(&str, &str); 2] = [
    ("OISD Small", "https://small.oisd.nl/domainswild"),
    ("HaGeZi Light", "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/light.txt"),
];

const BUILTIN_ADS: &[&str] = &[
    "doubleclick.net",
    "googleadservices.com",
    "googlesyndication.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "ads.youtube.com",
    "ads.yahoo.com",
    "adnxs.com",
    "adsystem.com",
    "amazon-adsystem.com",
    "criteo.com",
    "criteo.net",
    "taboola.com",
    "outbrain.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "adform.net",
    "adroll.com",
    "bidswitch.net",
    "lijit.com",
    "revcontent.com",
    "mgid.com",
    "teads.tv",
    "yieldmo.com",
    "sharethrough.com",
    "triplelift.com",
    "33across.com",
    "media.net",
    "serving-sys.com",
    "adsrvr.org",
    "smartadserver.com",
    "ads.tiktok.com",
    "ads-api.tiktok.com",
    "ads.twitter.com",
    "ads-twitter.com",
    "ads.linkedin.com",
    "ads.pinterest.com",
    "an.facebook.com",
    "pixel.facebook.com",
    "ads.reddit.com",
    "alb.reddit.com",
    "unityads.unity3d.com",
    "applovin.com",
    "vungle.com",
    "ironsrc.com",
    "chartboost.com",
    "inmobi.com",
    "mopub.com",
    "flurry.com",
];

const BUILTIN_TRACKERS: &[&str] = &[
    "google-analytics.com",
    "ssl.google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "app-measurement.com",
    "firebase-settings.crashlytics.com",
    "crashlyticsreports-pa.googleapis.com",
    "scorecardresearch.com",
    "quantserve.com",
    "demdex.net",
    "omtrdc.net",
    "2o7.net",
    "branch.io",
    "app.link",
    "appsflyer.com",
    "adjust.com",
    "kochava.com",
    "singular.net",
    "mixpanel.com",
    "api.mixpanel.com",
    "amplitude.com",
    "api.amplitude.com",
    "segment.io",
    "segment.com",
    "hotjar.com",
    "fullstory.com",
    "mouseflow.com",
    "clarity.ms",
    "analytics.tiktok.com",
    "log.tiktokv.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com",
    "metrics.icloud.com",
    "metrics.mzstatic.com",
    "browser-intake-datadoghq.com",
    "sentry.io",
    "bugsnag.com",
    "newrelic.com",
    "nr-data.net",
];

const BUILTIN_STRICT_TELEMETRY: &[&str] = &[
    "advertising.com",
    "bluekai.com",
    "krxd.net",
    "exelator.com",
    "rlcdn.com",
    "tapad.com",
    "lotame.com",
    "mathtag.com",
    "turn.com",
    "eyeota.net",
    "agkn.com",
    "liadm.com",
    "id5-sync.com",
    "liveintent.com",
    "bounceexchange.com",
    "everesttech.net",
    "narrativ.com",
    "skimresources.com",
    "viglink.com",
    "narrativ.io",
    "pipe.aria.microsoft.com",
    "events.data.microsoft.com",
    "self.events.data.microsoft.com",
    "telemetry.mozilla.org",
    "incoming.telemetry.mozilla.org",
];

const BUILTIN_MALWARE: &[&str] = &[
    "coinhive.com",
    "coin-hive.com",
    "jsecoin.com",
    "cryptoloot.pro",
    "authedmine.com",
    "webminepool.com",
    "minero.cc",
    "malware.wicar.org",
    "amtso.eicar.org",
];

#[derive(Default)]
struct DomainSet {
    domains: HashSet<String>,
}

impl DomainSet {
    fn from_slices(slices: &[&[&str]]) -> Self {
        let mut domains = HashSet::new();
        for s in slices {
            for d in *s {
                domains.insert(normalize_domain(d));
            }
        }
        Self { domains }
    }

    fn insert(&mut self, domain: &str) {
        let norm = normalize_domain(domain);
        if is_valid_domain(&norm) {
            self.domains.insert(norm);
        }
    }

    /// Suffix match against normalized domain labels (e.g. `ads.example.com` blocks `sub.ads.example.com`).
    fn matches(&self, host: &str) -> bool {
        let h = normalize_domain(host);
        if h.is_empty() || self.domains.is_empty() {
            return false;
        }
        if self.domains.contains(&h) {
            return true;
        }
        let bytes = h.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'.' && idx + 1 < bytes.len() {
                if self.domains.contains(&h[idx + 1..]) {
                    return true;
                }
            }
        }
        false
    }
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_valid_domain(dom: &str) -> bool {
    if dom.is_empty() || dom.len() > 253 || !dom.contains('.') {
        return false;
    }
    if dom == "localhost" || dom.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if dom.split('.').any(|lbl| lbl.is_empty()) {
        return false;
    }
    dom.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Parse standard filter list lines (`||domain^`, `0.0.0.0 domain`, `127.0.0.1 domain`, bare `domain`).
pub fn parse_filter_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let trimmed_raw = raw.trim();
        if trimmed_raw.is_empty()
            || trimmed_raw.starts_with('!')
            || trimmed_raw.starts_with('#')
            || trimmed_raw.starts_with('[')
            || trimmed_raw.starts_with("@@")
        {
            continue;
        }
        // Skip EasyList/AdGuard cosmetic/element-hiding rules (`youtube.com##.ad-slot`, `#@#`, `#?#`, `#$#`)
        // before stripping `#` comments so legitimate sites are never added as domain blocks.
        if trimmed_raw.contains("##")
            || trimmed_raw.contains("#@#")
            || trimmed_raw.contains("#?#")
            || trimmed_raw.contains("#$#")
        {
            continue;
        }
        let line = trimmed_raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("||") {
            // Skip badfilter/exception/site-scoped modifiers that cannot be expressed as global DNS blocks.
            if let Some((_, opts)) = rest.split_once('$') {
                let lo = opts.to_ascii_lowercase();
                if lo.contains("badfilter") || lo.contains("domain=") || lo.contains("important") && lo.contains("~") {
                    continue;
                }
            }
            let cand = rest
                .split('^')
                .next()
                .unwrap_or("")
                .split('$')
                .next()
                .unwrap_or("");
            let norm = normalize_domain(cand);
            if is_valid_domain(&norm) {
                out.push(norm);
            }
        } else {
            let mut toks = line.split_whitespace();
            let first = toks.next().unwrap_or("");
            if matches!(first, "0.0.0.0" | "127.0.0.1" | "::1" | "::") {
                for cand in toks {
                    let norm = normalize_domain(cand);
                    if is_valid_domain(&norm) {
                        out.push(norm);
                    }
                }
            } else {
                let norm = normalize_domain(first);
                if is_valid_domain(&norm) {
                    out.push(norm);
                }
            }
        }
    }
    out
}

struct MatcherState {
    external_domains: DomainSet,
    loaded_files: usize,
    last_updated: Option<String>,
}

#[derive(Clone)]
pub struct AdblockEngine {
    inner: Arc<AdblockInner>,
}

struct AdblockInner {
    blocklists_dir: PathBuf,
    ads: DomainSet,
    trackers: DomainSet,
    strict: DomainSet,
    malware: DomainSet,
    external: RwLock<MatcherState>,
    blocked_count: AtomicU64,
    recent: Mutex<VecDeque<BlockedEvent>>,
    pause_until: Mutex<Option<Instant>>,
}

impl AdblockEngine {
    pub fn new(blocklists_dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&blocklists_dir);
        let ads = DomainSet::from_slices(&[BUILTIN_ADS]);
        let trackers = DomainSet::from_slices(&[BUILTIN_TRACKERS]);
        let strict = DomainSet::from_slices(&[BUILTIN_STRICT_TELEMETRY]);
        let malware = DomainSet::from_slices(&[BUILTIN_MALWARE]);

        let engine = Self {
            inner: Arc::new(AdblockInner {
                blocklists_dir,
                ads,
                trackers,
                strict,
                malware,
                external: RwLock::new(MatcherState {
                    external_domains: DomainSet::default(),
                    loaded_files: 0,
                    last_updated: None,
                }),
                blocked_count: AtomicU64::new(0),
                recent: Mutex::new(VecDeque::with_capacity(200)),
                pause_until: Mutex::new(None),
            }),
        };
        engine.reload_cached_lists();
        engine
    }

    pub fn pause_for(&self, dur: Duration) {
        if let Ok(mut guard) = self.inner.pause_until.lock() {
            *guard = Some(Instant::now() + dur);
        }
    }

    pub fn resume(&self) {
        if let Ok(mut guard) = self.inner.pause_until.lock() {
            *guard = None;
        }
    }

    pub fn paused_remaining(&self) -> Option<Duration> {
        let mut guard = self.inner.pause_until.lock().ok()?;
        let now = Instant::now();
        match *guard {
            Some(until) if until > now => Some(until.saturating_duration_since(now)),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    /// Returns `true` once when a timed adblock pause expires so the caller can rebuild `sing-box`.
    pub fn take_expired_pause(&self) -> bool {
        let Ok(mut guard) = self.inner.pause_until.lock() else {
            return false;
        };
        let now = Instant::now();
        if let Some(until) = *guard {
            if until <= now {
                *guard = None;
                return true;
            }
        }
        false
    }

    pub fn is_paused(&self) -> bool {
        self.paused_remaining().is_some()
    }

    pub fn reload_cached_lists(&self) {
        let mut ext = DomainSet::default();
        let mut files = 0usize;
        if let Ok(entries) = std::fs::read_dir(&self.inner.blocklists_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("txt") {
                    if let Ok(text) = std::fs::read_to_string(&p) {
                        for dom in parse_filter_list(&text) {
                            ext.insert(&dom);
                        }
                        files += 1;
                    }
                }
            }
        }
        if let Ok(mut guard) = self.inner.external.write() {
            guard.external_domains = ext;
            guard.loaded_files = files;
        }
    }

    pub fn stats(&self) -> (u64, usize, usize, Option<String>) {
        let count = self.inner.blocked_count.load(Ordering::Relaxed);
        let base_count = self.inner.ads.domains.len()
            + self.inner.trackers.domains.len()
            + self.inner.strict.domains.len()
            + self.inner.malware.domains.len();
        if let Ok(guard) = self.inner.external.read() {
            (
                count,
                base_count + guard.external_domains.domains.len(),
                guard.loaded_files,
                guard.last_updated.clone(),
            )
        } else {
            (count, base_count, 0, None)
        }
    }

    pub fn recent_events(&self) -> Vec<BlockedEvent> {
        self.inner
            .recent
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_recent(&self) {
        if let Ok(mut q) = self.inner.recent.lock() {
            q.clear();
        }
        self.inner.blocked_count.store(0, Ordering::Relaxed);
    }

    pub fn record_blocked(
        &self,
        domain: &str,
        profile: &str,
        app: Option<&str>,
        reason: &str,
    ) {
        self.inner.blocked_count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut q) = self.inner.recent.lock() {
            if q.len() >= 200 {
                q.pop_front();
            }
            q.push_back(BlockedEvent {
                timestamp: Local::now().format("%H:%M:%S").to_string(),
                domain: domain.to_string(),
                profile: profile.to_string(),
                app: app.map(|s| s.to_string()),
                reason: reason.to_string(),
            });
        }
    }

    /// Evaluate whether `host` should be blocked for a profile & optional per-app override.
    pub fn check_host(
        &self,
        host: &str,
        cfg: &ProfileAdblockConfig,
        app_override: Option<bool>,
    ) -> Option<&'static str> {
        if self.is_paused() {
            return None;
        }
        let dom = normalize_domain(host);
        if dom.is_empty() || dom.parse::<std::net::IpAddr>().is_ok() {
            return None;
        }

        // Allowlist always wins.
        if cfg
            .allowlist
            .iter()
            .any(|a| domain_matches_suffix(&dom, a))
        {
            return None;
        }

        if app_override == Some(false) {
            return None;
        }

        if cfg
            .denylist
            .iter()
            .any(|d| domain_matches_suffix(&dom, d))
        {
            return Some("denylist");
        }

        let active = if let Some(forced) = app_override {
            forced
        } else {
            cfg.enabled && cfg.level != AdblockLevel::Off
        };
        if !active {
            return None;
        }

        if self.inner.ads.matches(&dom) {
            return Some("ads");
        }
        if cfg.block_trackers && self.inner.trackers.matches(&dom) {
            return Some("tracker");
        }
        if cfg.block_malware && self.inner.malware.matches(&dom) {
            return Some("malware");
        }
        if cfg.level == AdblockLevel::Strict && self.inner.strict.matches(&dom) {
            return Some("strict-telemetry");
        }
        if let Ok(guard) = self.inner.external.read() {
            if guard.external_domains.matches(&dom) {
                return Some("filter-list");
            }
        }
        None
    }

    /// Collect all blocked domain suffixes deterministically for emitting native `sing-box`
    /// binary `.srs` DNS & route rule-sets (no random HashSet truncation).
    pub fn collect_singbox_suffixes(&self, cfg: &ProfileAdblockConfig) -> Vec<String> {
        if self.is_paused() {
            return Vec::new();
        }
        if !cfg.enabled || cfg.level == AdblockLevel::Off {
            let mut out: Vec<String> = cfg
                .denylist
                .iter()
                .map(|d| normalize_domain(d))
                .filter(|d| is_valid_domain(d))
                .filter(|d| !cfg.allowlist.iter().any(|a| domain_matches_suffix(d, a)))
                .collect();
            out.sort();
            out.dedup();
            return out;
        }

        let mut set: HashSet<String> = HashSet::new();
        for d in &self.inner.ads.domains {
            set.insert(d.clone());
        }
        if cfg.block_trackers {
            for d in &self.inner.trackers.domains {
                set.insert(d.clone());
            }
        }
        if cfg.block_malware {
            for d in &self.inner.malware.domains {
                set.insert(d.clone());
            }
        }
        if cfg.level == AdblockLevel::Strict {
            for d in &self.inner.strict.domains {
                set.insert(d.clone());
            }
        }
        if let Ok(guard) = self.inner.external.read() {
            for d in &guard.external_domains.domains {
                set.insert(d.clone());
            }
        }
        for d in &cfg.denylist {
            let n = normalize_domain(d);
            if is_valid_domain(&n) {
                set.insert(n);
            }
        }
        // Apply allowlist removal.
        set.retain(|d| !cfg.allowlist.iter().any(|a| domain_matches_suffix(d, a)));
        let mut out: Vec<String> = set.into_iter().collect();
        out.sort();
        out
    }

    /// Download / refresh filter lists via system `curl` with ETag support in a background thread.
    pub fn spawn_update_lists(&self, custom_urls: Vec<String>) -> std::sync::mpsc::Receiver<Result<usize, String>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let this = self.clone();
        std::thread::spawn(move || {
            let mut urls: Vec<(String, String)> = DEFAULT_FILTER_LISTS
                .iter()
                .enumerate()
                .map(|(i, (_, u))| (format!("builtin_{i}.txt"), (*u).to_string()))
                .collect();
            for (idx, u) in custom_urls.into_iter().enumerate() {
                let u = u.trim().to_string();
                if u.starts_with("http://") || u.starts_with("https://") {
                    urls.push((format!("custom_{idx}.txt"), u));
                }
            }

            let mut total_downloaded = 0usize;
            for (fname, url) in urls {
                let out_path = this.inner.blocklists_dir.join(&fname);
                let tmp_path = this.inner.blocklists_dir.join(format!("{fname}.dl.tmp"));
                let etag_path = this.inner.blocklists_dir.join(format!("{fname}.etag"));
                let run_curl = |use_etag: bool| {
                    let mut cmd = Command::new("curl");
                    cmd.args([
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--location",
                        "--max-time",
                        "25",
                    ]);
                    if use_etag {
                        cmd.arg("--etag-save")
                            .arg(&etag_path)
                            .arg("--etag-compare")
                            .arg(&etag_path);
                    }
                    cmd.arg("-o").arg(&tmp_path).arg(&url);

                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(0x0800_0000);
                    }
                    cmd.output()
                };

                // Fall back cleanly if an older Windows 10/Linux curl (< 7.68) lacks `--etag-*`.
                let res = match run_curl(true) {
                    Ok(out) if !out.status.success() => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        if stderr.contains("etag") || stderr.contains("unknown") {
                            run_curl(false)
                        } else {
                            Ok(out)
                        }
                    }
                    other => other,
                };

                match res {
                    Ok(out) if out.status.success() => {
                        if tmp_path.exists() {
                            if std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0) > 0 {
                                let _ = std::fs::rename(&tmp_path, &out_path).or_else(|_| {
                                    std::fs::copy(&tmp_path, &out_path).map(|_| ())
                                });
                            }
                            let _ = std::fs::remove_file(&tmp_path);
                        }
                        if let Ok(text) = std::fs::read_to_string(&out_path) {
                            total_downloaded += parse_filter_list(&text).len();
                        }
                    }
                    Ok(out) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        if !msg.is_empty() && !out_path.exists() {
                            this.reload_cached_lists();
                            let _ = tx.send(Err(format!("Failed fetching {url}: {msg}")));
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        this.reload_cached_lists();
                        let _ = tx.send(Err(format!("Cannot run curl: {e}")));
                        return;
                    }
                }
            }

            this.reload_cached_lists();
            if let Ok(mut guard) = this.inner.external.write() {
                guard.last_updated = Some(Local::now().format("%Y-%m-%d %H:%M").to_string());
            }
            let _ = tx.send(Ok(total_downloaded));
        });
        rx
    }
}

pub fn domain_matches_suffix(host: &str, rule: &str) -> bool {
    let h = normalize_domain(host);
    let r = normalize_domain(rule);
    if h.is_empty() || r.is_empty() {
        return false;
    }
    h == r || h.ends_with(&format!(".{r}"))
}

fn fnv1a_domains_hash(domains: &[String]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for d in domains {
        for &b in d.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0x0a;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Write a `sing-box` local `source` rule-set JSON file.
pub fn write_singbox_ruleset(domains: &[String], path: &Path) -> Result<(), String> {
    let payload = serde_json::json!({
        "version": 3,
        "rules": [
            {
                "domain_suffix": domains
            }
        ]
    });
    let s = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, s).map_err(|e| format!("cannot write ruleset {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).or_else(|_| {
        std::fs::copy(&tmp, path)?;
        let _ = std::fs::remove_file(&tmp);
        Ok::<(), std::io::Error>(())
    })
    .map_err(|e| format!("cannot finalize ruleset {}: {e}", path.display()))
}

/// Write and compile the adblock domain list into a fast `sing-box` binary `.srs` rule-set
/// (hash-cached so identical lists skip recompilation), falling back to `source` JSON if
/// `sing-box` is unavailable.
pub fn write_compiled_singbox_ruleset(
    domains: &[String],
    data_dir: &Path,
) -> Result<(PathBuf, &'static str), String> {
    let src_path = data_dir.join("runtime-adblock.json");
    let srs_path = data_dir.join("runtime-adblock.srs");
    let hash_path = data_dir.join("runtime-adblock.hash");
    let hash_str = format!("{:016x}:{}", fnv1a_domains_hash(domains), domains.len());

    if srs_path.exists() {
        if let Ok(prev) = std::fs::read_to_string(&hash_path) {
            if prev.trim() == hash_str {
                return Ok((srs_path, "binary"));
            }
        }
    }

    write_singbox_ruleset(domains, &src_path)?;

    if let Some(sb) = crate::engine::find_singbox() {
        let srs_tmp = data_dir.join(format!("runtime-adblock.{}.srs.tmp", std::process::id()));
        let mut cmd = Command::new(&sb);
        cmd.args(["rule-set", "compile"])
            .arg(&src_path)
            .arg("-o")
            .arg(&srs_tmp);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        if let Ok(out) = cmd.output() {
            if out.status.success() && srs_tmp.exists() {
                if std::fs::rename(&srs_tmp, &srs_path)
                    .or_else(|_| std::fs::copy(&srs_tmp, &srs_path).map(|_| ()))
                    .is_ok()
                {
                    let _ = std::fs::remove_file(&srs_tmp);
                    let _ = std::fs::write(&hash_path, &hash_str);
                    return Ok((srs_path, "binary"));
                }
            }
        }
        let _ = std::fs::remove_file(&srs_tmp);
    }

    Ok((src_path, "source"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adblock_suffix_allowlist_and_overrides() {
        let dir = std::env::temp_dir().join(format!("oc_ab_test_{}", std::process::id()));
        let engine = AdblockEngine::new(dir.clone());
        let mut cfg = ProfileAdblockConfig {
            enabled: true,
            level: AdblockLevel::Standard,
            block_trackers: true,
            block_malware: true,
            allowlist: vec!["doubleclick.net".into()],
            denylist: vec!["bad-custom.org".into()],
            ..Default::default()
        };

        assert_eq!(engine.check_host("pagead2.googlesyndication.com", &cfg, None), Some("ads"));
        assert_eq!(engine.check_host("ad.doubleclick.net", &cfg, None), None);
        assert_eq!(engine.check_host("sub.bad-custom.org", &cfg, None), Some("denylist"));
        assert_eq!(engine.check_host("example.com", &cfg, None), None);

        // App override can bypass adblock even when profile enables it
        assert_eq!(
            engine.check_host("pagead2.googlesyndication.com", &cfg, Some(false)),
            None
        );

        // App override can enforce adblock even when profile disables it
        cfg.enabled = false;
        assert_eq!(
            engine.check_host("pagead2.googlesyndication.com", &cfg, Some(true)),
            Some("ads")
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn filter_list_parser_supports_hosts_adguard_and_plain() {
        let sample = r#"
! Title: Sample
# comment
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.org
||promo.bad.net^$third-party
@@||whitelist.example.com^
bare.ad.io
localhost
"#;
        let parsed = parse_filter_list(sample);
        assert_eq!(
            parsed,
            vec![
                "ads.example.com",
                "tracker.example.org",
                "promo.bad.net",
                "bare.ad.io"
            ]
        );
    }

    #[test]
    fn adblock_pause_and_compiled_srs_ruleset() {
        let dir = std::env::temp_dir().join("oc_adblock_srs_test");
        let _ = std::fs::remove_dir_all(&dir);
        let engine = AdblockEngine::new(dir.clone());
        let cfg = ProfileAdblockConfig {
            enabled: true,
            level: AdblockLevel::Standard,
            block_trackers: true,
            block_malware: true,
            ..Default::default()
        };

        assert!(!engine.is_paused());
        assert!(!engine.collect_singbox_suffixes(&cfg).is_empty());

        // Pausing temporarily empties suffixes and returns None for check_host
        engine.pause_for(std::time::Duration::from_secs(300));
        assert!(engine.is_paused());
        assert!(engine.paused_remaining().is_some());
        assert!(engine.collect_singbox_suffixes(&cfg).is_empty());
        assert_eq!(engine.check_host("doubleclick.net", &cfg, None), None);

        engine.resume();
        assert!(!engine.is_paused());
        let suffixes = engine.collect_singbox_suffixes(&cfg);
        assert!(!suffixes.is_empty());

        // Verify hash-cached compiled binary .srs (or JSON fallback if sing-box absent)
        let (path, fmt) = write_compiled_singbox_ruleset(&suffixes, &dir)
            .expect("write_compiled_singbox_ruleset");
        assert!(path.exists());
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
        if crate::engine::find_singbox().is_some() {
            assert_eq!(fmt, "binary", "should compile binary .srs with sing-box");
            assert_eq!(path.extension().and_then(|e| e.to_str()), Some("srs"));
        }

        let _ = std::fs::remove_dir_all(dir);
    }
}


