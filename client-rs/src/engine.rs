use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub enum EngineEvent {
    Status(String),
    Info(String, String),
    Stats { tx: u64, rx: u64 },
    RouterStats {
        tx: u64,
        rx: u64,
        per_outbound: Vec<(String, u64, u64)>,
        per_app_outbound: Vec<(String, String, u64, u64)>,
    },
    AdblockHit { domain: String, reason: String },
    Log(String),
}

pub struct Engine {
    child: Option<Child>,
    stop: Option<Arc<AtomicBool>>,
    pub rx: Receiver<EngineEvent>,
}

impl Engine {
    pub fn from_custom(
        child: Option<Child>,
        stop: Option<Arc<AtomicBool>>,
        rx: Receiver<EngineEvent>,
    ) -> Self {
        Self { child, stop, rx }
    }

    pub fn spawn(
        exe: &Path,
        bin_dir: &Path,
        args: Vec<String>,
        extra_env: &[(&str, &str)],
    ) -> Result<Self, String> {
        let mut cmd = Command::new(exe);
        let sep = if cfg!(windows) { ";" } else { ":" };
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if cfg!(windows) {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .env(
                "PATH",
                format!(
                    "{}{}{}",
                    bin_dir.display(),
                    sep,
                    std::env::var("PATH").unwrap_or_default()
                ),
            );

        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| {
            if e.raw_os_error() == Some(740) {
                "the engine needs administrator rights — restart the app elevated".to_string()
            } else {
                format!("failed to launch engine: {e}")
            }
        })?;
        crate::platform::attach_child_to_job(&child);

        let stdout = child.stdout.take().ok_or("engine stdout unavailable")?;
        let stderr_opt = child.stderr.take();
        let (tx, rx) = channel();

        if let Some(stderr) = stderr_opt {
            let tx_err = tx.clone();
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                let mut sent_connected = false;
                for line in reader.lines() {
                    let Ok(line) = line else { break };
                    let line = line.trim_end().to_string();
                    if line.is_empty() {
                        continue;
                    }
                    if let Some(ip) = line
                        .split("Connected as ")
                        .nth(1)
                        .or_else(|| line.split("Configured as ").nth(1))
                        .and_then(|rest| rest.split([',', ' ', '\t']).next())
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && s.parse::<std::net::IpAddr>().is_ok())
                    {
                        let _ = tx_err.send(EngineEvent::Info("IP".to_string(), ip.to_string()));
                    }
                    let is_conn_line = line.contains("Connected as ")
                        || line.contains("Configured as ")
                        || line.contains("Established DTLS connection")
                        || line.contains("CSTP connected");
                    let ev = if is_conn_line && !sent_connected {
                        sent_connected = true;
                        let _ = tx_err.send(EngineEvent::Log(line));
                        EngineEvent::Status("CONNECTED".to_string())
                    } else if line.to_ascii_lowercase().contains("failed")
                        || line.to_ascii_lowercase().contains("error")
                    {
                        EngineEvent::Log(format!("ERROR: {line}"))
                    } else {
                        EngineEvent::Log(line)
                    };
                    if tx_err.send(ev).is_err() {
                        break;
                    }
                }
            });
        }

        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let line = line.trim_end().to_string();
                if line.is_empty() {
                    continue;
                }
                if line.contains("VPN Interface Identifiers :") {
                    if let Some((dev, idx)) = parse_tun_identifiers(&line) {
                        let _ = tx.send(EngineEvent::Info("TUNDEV".to_string(), dev));
                        let _ = tx.send(EngineEvent::Info("TUNIDX".to_string(), idx));
                    }
                }
                let event = if let Some(rest) = line.strip_prefix("STATUS:") {
                    EngineEvent::Status(rest.trim().to_string())
                } else if let Some(rest) = line.strip_prefix("INFO:") {
                    let rest = rest.trim();
                    match rest.split_once('=') {
                        Some((k, v)) => EngineEvent::Info(k.to_string(), v.to_string()),
                        None => EngineEvent::Log(rest.to_string()),
                    }
                } else if let Some(rest) = line.strip_prefix("STATS:") {
                    let mut txb = 0u64;
                    let mut rxb = 0u64;
                    for part in rest.split_whitespace() {
                        if let Some((k, v)) = part.split_once('=') {
                            match k {
                                "TX_BYTES" => txb = v.parse().unwrap_or(0),
                                "RX_BYTES" => rxb = v.parse().unwrap_or(0),
                                _ => {}
                            }
                        }
                    }
                    EngineEvent::Stats { tx: txb, rx: rxb }
                } else if let Some(rest) = line.strip_prefix("LOG:") {
                    EngineEvent::Log(rest.trim().to_string())
                } else {
                    EngineEvent::Log(line)
                };

                if tx.send(event).is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            child: Some(child),
            stop: None,
            rx,
        })
    }

    pub fn spawn_singbox(
        exe: &Path,
        config_path: &Path,
        clash_api_port: u16,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(exe);
        cmd.args(["run", "-c"])
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(bin_dir) = exe.parent() {
            let sep = if cfg!(windows) { ";" } else { ":" };
            cmd.current_dir(bin_dir).env(
                "PATH",
                format!(
                    "{}{}{}",
                    bin_dir.display(),
                    sep,
                    std::env::var("PATH").unwrap_or_default()
                ),
            );
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| format!("failed to launch sing-box: {e}"))?;
        crate::platform::attach_child_to_job(&child);
        let stdout = child.stdout.take().ok_or("sing-box stdout unavailable")?;
        let stderr = child.stderr.take().ok_or("sing-box stderr unavailable")?;
        let (tx, rx) = channel();
        let stop_stats = Arc::new(AtomicBool::new(false));

        let tx_out = tx.clone();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let line = strip_ansi_codes(line.trim());
                if line.is_empty() {
                    continue;
                }
                if line.contains("sing-box started") {
                    let _ = tx_out.send(EngineEvent::Status("CONNECTED".to_string()));
                }
                if let Some((domain, reason)) = parse_singbox_adblock_line(&line) {
                    let _ = tx_out.send(EngineEvent::AdblockHit { domain, reason });
                }
                let _ = tx_out.send(EngineEvent::Log(format!("[sing-box] {line}")));
            }
        });

        let tx_err = tx.clone();
        thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let line = strip_ansi_codes(line.trim());
                if line.is_empty() {
                    continue;
                }
                let lower = line.to_ascii_lowercase();
                if lower.contains("sing-box started") {
                    let _ = tx_err.send(EngineEvent::Status("CONNECTED".to_string()));
                } else if lower.contains("fatal") || lower.contains("error") {
                    let _ = tx_err.send(EngineEvent::Log(format!("ERROR: [sing-box] {line}")));
                    continue;
                }
                if let Some((domain, reason)) = parse_singbox_adblock_line(&line) {
                    let _ = tx_err.send(EngineEvent::AdblockHit { domain, reason });
                }
                let _ = tx_err.send(EngineEvent::Log(format!("[sing-box] {line}")));
            }
        });

        // Poll real live byte counters from sing-box clash_api `/connections` at 1 Hz
        let tx_stats = tx.clone();
        let stop_poll = stop_stats.clone();
        thread::spawn(move || {
            let mut last_tx = 0u64;
            let mut last_rx = 0u64;
            let mut cum_hop_tx = 0u64;
            let mut cum_hop_rx = 0u64;
            let mut conn_last: HashMap<String, (u64, u64)> = HashMap::new();
            while !stop_poll.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(1));
                if stop_poll.load(Ordering::Relaxed) {
                    break;
                }
                let mut per_outbound = Vec::new();
                let mut per_app_outbound = Vec::new();
                if clash_api_port > 0 {
                    if let Some(delta) = query_clash_totals(clash_api_port, &mut conn_last) {
                        cum_hop_tx = cum_hop_tx.saturating_add(delta.hop_tx);
                        cum_hop_rx = cum_hop_rx.saturating_add(delta.hop_rx);
                        let adj_tx = delta.upload_total.saturating_sub(cum_hop_tx);
                        let adj_rx = delta.download_total.saturating_sub(cum_hop_rx);
                        last_tx = last_tx.max(adj_tx);
                        last_rx = last_rx.max(adj_rx);
                        per_outbound = delta.per_outbound;
                        per_app_outbound = delta.per_app_outbound;
                    }
                }
                if tx_stats
                    .send(EngineEvent::RouterStats {
                        tx: last_tx,
                        rx: last_rx,
                        per_outbound,
                        per_app_outbound,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        Ok(Self {
            child: Some(child),
            stop: Some(stop_stats),
            rx,
        })
    }

    pub fn spawn_xray(exe: &Path, config_path: &Path) -> Result<Self, String> {
        let mut cmd = Command::new(exe);
        cmd.args(["run", "-c"])
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(bin_dir) = exe.parent() {
            let sep = if cfg!(windows) { ";" } else { ":" };
            cmd.current_dir(bin_dir).env(
                "PATH",
                format!(
                    "{}{}{}",
                    bin_dir.display(),
                    sep,
                    std::env::var("PATH").unwrap_or_default()
                ),
            );
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to launch xray-core: {e}"))?;
        crate::platform::attach_child_to_job(&child);
        let stdout = child.stdout.take().ok_or("xray stdout unavailable")?;
        let stderr = child.stderr.take().ok_or("xray stderr unavailable")?;
        let (tx, rx) = channel();

        let tx_out = tx.clone();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let line = strip_ansi_codes(line.trim());
                if line.is_empty() {
                    continue;
                }
                if line.contains("started") {
                    let _ = tx_out.send(EngineEvent::Status("CONNECTED".to_string()));
                }
                let _ = tx_out.send(EngineEvent::Log(format!("[xray] {line}")));
            }
        });

        let tx_err = tx;
        thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let line = strip_ansi_codes(line.trim());
                if line.is_empty() {
                    continue;
                }
                if line.to_ascii_lowercase().contains("failed")
                    || line.to_ascii_lowercase().contains("error")
                {
                    let _ = tx_err.send(EngineEvent::Log(format!("ERROR: [xray] {line}")));
                } else {
                    let _ = tx_err.send(EngineEvent::Log(format!("[xray] {line}")));
                }
            }
        });

        Ok(Self {
            child: Some(child),
            stop: None,
            rx,
        })
    }

    /// Briefly drain remaining stdout/stderr events after a child process exits so
    /// final `FATAL` / `ERROR` lines from reader threads are never lost before teardown.
    pub fn drain_remaining(&self, max_wait: Duration) -> Vec<EngineEvent> {
        let mut out = Vec::new();
        let deadline = std::time::Instant::now() + max_wait;
        loop {
            while let Ok(ev) = self.rx.try_recv() {
                out.push(ev);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            let slice = (deadline - now).min(Duration::from_millis(15));
            match self.rx.recv_timeout(slice) {
                Ok(ev) => out.push(ev),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if !out.is_empty() {
                        break;
                    }
                }
            }
        }
        out
    }

    pub fn supports_graceful_quit(&self) -> bool {
        #[cfg(windows)]
        {
            self.child
                .as_ref()
                .and_then(|c| c.stdin.as_ref())
                .is_some()
        }
        #[cfg(not(windows))]
        {
            self.child.is_some()
        }
    }

    pub fn request_graceful_stop(&mut self) {
        #[cfg(windows)]
        {
            self.send_line("quit");
        }
        #[cfg(not(windows))]
        {
            if let Some(child) = self.child.as_ref() {
                let pid = child.id().to_string();
                let _ = Command::new("kill")
                    .args(["-INT", &pid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    pub fn send_line(&mut self, line: &str) {
        if let Some(child) = self.child.as_mut() {
            if let Some(stdin) = child.stdin.as_mut() {
                let _ = writeln!(stdin, "{line}");
                let _ = stdin.flush();
            }
        }
    }

    pub fn try_exit(&mut self) -> Option<i32> {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let code = status.code().unwrap_or(-1);
                    self.child = None;
                    if let Some(stop) = &self.stop {
                        stop.store(true, Ordering::Relaxed);
                    }
                    return Some(code);
                }
                _ => return None,
            }
        }
        if let Some(stop) = &self.stop {
            if stop.load(Ordering::Relaxed) {
                return Some(0);
            }
        }
        None
    }

    pub fn kill(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Terminate any orphaned backend engine processes (e.g. from a crashed or backgrounded
/// previous instance) so exclusive adapters like OpenConnectTUN can open cleanly.
pub fn cleanup_stale_engines() -> bool {
    crate::platform::cleanup_stale_engines()
}

fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for nc in chars.by_ref() {
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn parse_tun_identifiers(line: &str) -> Option<(String, String)> {
    let (_, after) = line.split_once(':')?;
    let (dev_part, idx_part) = after.rsplit_once('/')?;
    let dev = dev_part.trim().trim_matches('"').to_string();
    let idx = idx_part.trim().to_string();
    if dev.is_empty() && idx.is_empty() {
        None
    } else {
        Some((dev, idx))
    }
}

/// Parse sing-box stdout/stderr lines for adblock or DNS NXDOMAIN rejections.
pub fn parse_singbox_adblock_line(line: &str) -> Option<(String, String)> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("fatal")
        || lower.contains("error:")
        || lower.contains("failed to ")
        || lower.contains("no such file")
    {
        return None;
    }

    let has_nxdomain = lower.contains("nxdomain")
        && (lower.contains("predefined")
            || lower.contains("adblock-0")
            || lower.contains("rejected")
            || lower.contains("dns:"));
    let has_adblock_reject = lower.contains("adblock-0")
        || lower.contains("action=reject")
        || (lower.contains("rejected")
            && (lower.contains("router:")
                || lower.contains("dns:")
                || lower.contains("inbound/")
                || lower.contains("=> reject")
                || lower.contains("connection to")));

    if !has_nxdomain && !has_adblock_reject {
        return None;
    }

    let domain = extract_domain_from_log_line(line)?;
    let reason = if has_nxdomain {
        "DNS NXDOMAIN".to_string()
    } else {
        "sing-box adblock".to_string()
    };
    Some((domain, reason))
}

fn extract_domain_from_log_line(line: &str) -> Option<String> {
    for raw_tok in line.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';' | '<' | '>')
        });
        let candidate = if let Some((k, v)) = tok.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if matches!(kl.as_str(), "host" | "domain" | "qname" | "addr" | "target") {
                v
            } else {
                continue;
            }
        } else {
            tok
        };

        let host_part = if let Some((h, p)) = candidate.rsplit_once(':') {
            if !h.contains(':') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                h
            } else {
                candidate
            }
        } else {
            candidate
        };

        let clean = host_part.trim_end_matches('.').to_ascii_lowercase();
        if is_valid_log_domain(&clean) {
            return Some(clean);
        }
    }
    None
}

fn is_valid_log_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if s.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    if s.ends_with(".json")
        || s.ends_with(".exe")
        || s.ends_with(".txt")
        || s.ends_with(".db")
        || s.ends_with(".log")
    {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return false;
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

struct ClashConnectionsDelta {
    upload_total: u64,
    download_total: u64,
    hop_tx: u64,
    hop_rx: u64,
    per_outbound: Vec<(String, u64, u64)>,
    per_app_outbound: Vec<(String, String, u64, u64)>,
}

fn is_internal_hop_conn(conn: &serde_json::Value) -> bool {
    let Some(meta) = conn.get("metadata") else {
        return false;
    };
    if let Some(inb) = meta
        .get("inboundName")
        .or_else(|| meta.get("inbound"))
        .and_then(|v| v.as_str())
    {
        if inb.starts_with("prof-hop-") {
            return true;
        }
    }
    if let Some(ty) = meta.get("type").and_then(|v| v.as_str()) {
        if ty.contains("prof-hop-") {
            return true;
        }
    }
    // Loopback connections originated by our own ShaperRouter process into prof-hop-*
    if let Some(proc_path) = meta.get("processPath").and_then(|v| v.as_str()) {
        let base = proc_path
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim();
        let src_ip = meta.get("sourceIP").and_then(|v| v.as_str()).unwrap_or("");
        if (src_ip == "127.0.0.1" || src_ip == "::1")
            && crate::policy::is_internal_vpn_process(base)
        {
            return true;
        }
    }
    false
}

fn pick_relevant_outbound(chains: &[serde_json::Value]) -> Option<String> {
    let mut has_direct = false;
    for c in chains {
        if let Some(tag) = c.as_str() {
            if tag.starts_with("backend-")
                || tag.starts_with("wg-ep-")
                || tag.starts_with("shaper-prof-")
                || tag.starts_with("shaper-app-")
            {
                return Some(tag.to_string());
            }
            if tag == "direct" {
                has_direct = true;
            }
        }
    }
    if has_direct {
        Some("direct".to_string())
    } else {
        None
    }
}

fn parse_clash_connections_delta(
    body: &str,
    conn_last: &mut HashMap<String, (u64, u64)>,
) -> Option<ClashConnectionsDelta> {
    let val: serde_json::Value = serde_json::from_str(body).ok()?;
    let upload_total = val.get("uploadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
    let download_total = val.get("downloadTotal").and_then(|v| v.as_u64()).unwrap_or(0);

    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut out_map: HashMap<String, (u64, u64)> = HashMap::new();
    let mut app_map: HashMap<(String, String), (u64, u64)> = HashMap::new();
    let mut hop_tx = 0u64;
    let mut hop_rx = 0u64;

    if let Some(conns) = val.get("connections").and_then(|v| v.as_array()) {
        for conn in conns {
            let Some(id) = conn.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            seen_ids.insert(id.to_string());

            let up = conn.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
            let dn = conn.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
            let (prev_up, prev_dn) = conn_last.get(id).copied().unwrap_or((0, 0));
            let dtx = up.saturating_sub(prev_up);
            let drx = dn.saturating_sub(prev_dn);
            conn_last.insert(id.to_string(), (prev_up.max(up), prev_dn.max(dn)));

            if dtx == 0 && drx == 0 {
                continue;
            }

            // Exclude internal ShaperRouter -> prof-hop-* second leg to avoid 2x double-counting!
            if is_internal_hop_conn(conn) {
                hop_tx = hop_tx.saturating_add(dtx);
                hop_rx = hop_rx.saturating_add(drx);
                continue;
            }

            let Some(chains) = conn.get("chains").and_then(|v| v.as_array()) else {
                continue;
            };
            let Some(outbound_tag) = pick_relevant_outbound(chains) else {
                continue;
            };

            let oe = out_map.entry(outbound_tag.clone()).or_insert((0, 0));
            oe.0 += dtx;
            oe.1 += drx;

            if let Some(proc_path) = conn
                .get("metadata")
                .and_then(|m| m.get("processPath"))
                .and_then(|v| v.as_str())
            {
                let base = proc_path
                    .trim()
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or("")
                    .trim();
                if !base.is_empty() {
                    let ae = app_map
                        .entry((outbound_tag, base.to_string()))
                        .or_insert((0, 0));
                    ae.0 += dtx;
                    ae.1 += drx;
                }
            }
        }
    }

    conn_last.retain(|k, _| seen_ids.contains(k));

    let mut per_outbound: Vec<(String, u64, u64)> = out_map
        .into_iter()
        .map(|(tag, (tx, rx))| (tag, tx, rx))
        .collect();
    per_outbound.sort_by(|a, b| a.0.cmp(&b.0));

    let mut per_app_outbound: Vec<(String, String, u64, u64)> = app_map
        .into_iter()
        .map(|((tag, app), (tx, rx))| (tag, app, tx, rx))
        .collect();
    per_app_outbound.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    Some(ClashConnectionsDelta {
        upload_total,
        download_total,
        hop_tx,
        hop_rx,
        per_outbound,
        per_app_outbound,
    })
}

fn decode_http_response_body(raw: &str) -> Option<String> {
    let (headers, body) = raw.split_once("\r\n\r\n")?;
    let is_chunked = headers
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    if !is_chunked {
        return Some(body.to_string());
    }
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    loop {
        let Some((size_line, after)) = rest.split_once("\r\n") else {
            break;
        };
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        if after.len() < len {
            out.push_str(after);
            break;
        }
        out.push_str(&after[..len]);
        rest = after[len..].strip_prefix("\r\n").unwrap_or(&after[len..]);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn query_clash_totals(
    port: u16,
    conn_last: &mut HashMap<String, (u64, u64)>,
) -> Option<ClashConnectionsDelta> {
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(350)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(450)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(450)));
    // Use HTTP/1.0 so Go's net/http never wraps large `/connections` JSON in chunked transfer encoding.
    let req = format!("GET /connections HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(8192);
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let body = decode_http_response_body(&text)?;
    parse_clash_connections_delta(&body, conn_last)
}

/// Instantly switch a `sing-box` `selector` outbound target via Clash API without restarting
/// `sing-box` or dropping active connections.
pub fn clash_select_proxy(port: u16, selector_tag: &str, target_tag: &str) -> Result<(), String> {
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(400))
        .map_err(|e| format!("clash api unreachable: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));

    let body = serde_json::json!({ "name": target_tag }).to_string();
    let encoded_tag = crate::v2ray::percent_encode(selector_tag);
    let req = format!(
        "PUT /proxies/{encoded_tag} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("clash api write failed: {e}"))?;
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    let first_line = text.lines().next().unwrap_or("");
    if first_line.contains(" 204") || first_line.contains(" 200") {
        Ok(())
    } else {
        Err(format!("clash selector update rejected: {first_line}"))
    }
}

/// Measure real end-to-end HTTP 204 latency (`ms`) through a live `sing-box` outbound via Clash API.
pub fn clash_test_delay(port: u16, proxy_tag: &str, timeout_ms: u32) -> Option<u32> {
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    let wait = Duration::from_millis(timeout_ms as u64 + 800);
    let _ = stream.set_read_timeout(Some(wait));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let encoded = crate::v2ray::percent_encode(proxy_tag);
    let req = format!(
        "GET /proxies/{encoded}/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout={timeout_ms} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let body = decode_http_response_body(&text)?;
    let val: serde_json::Value = serde_json::from_str(&body).ok()?;
    val.get("delay").and_then(|v| v.as_u64()).map(|d| d as u32)
}

fn candidate_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..=4 {
            let Some(d) = dir else { break };
            roots.push(d.clone());
            dir = d.parent().map(|p| p.to_path_buf());
        }
    }
    #[cfg(all(windows, debug_assertions))]
    {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(repo_root) = manifest_dir.parent() {
            roots.push(repo_root.join("OpenConnectClient"));
            roots.push(repo_root.to_path_buf());
        }
    }
    #[cfg(not(windows))]
    {
        roots.push(crate::store::data_dir());
        roots.push(PathBuf::from("/opt/openconnect"));
        roots.push(PathBuf::from("/opt/openconnect-client"));
        roots.push(PathBuf::from("/opt/homebrew"));
        roots.push(PathBuf::from("/usr/local"));
        roots.push(PathBuf::from("/usr"));
    }
    #[cfg(windows)]
    {
        roots.push(crate::store::data_dir());
    }
    roots
}

fn find_binary_from_env(env_key: &str) -> Option<(PathBuf, PathBuf)> {
    let raw = std::env::var(env_key).ok()?;
    let exe = PathBuf::from(raw.trim());
    if exe.is_file() {
        let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        return Some((exe, dir));
    }
    None
}

fn find_binary_and_dir(binary_name: &str) -> Option<(PathBuf, PathBuf)> {
    for root in candidate_roots() {
        #[cfg_attr(windows, allow(unused_mut))]
        let mut dirs = vec![
            root.join("bin"),
            root.join("OpenConnectClient").join("bin"),
            root.join("Resources").join("bin"),
            root.clone(),
        ];
        #[cfg(not(windows))]
        dirs.push(root.join("sbin"));
        for dir in dirs {
            let exe = dir.join(binary_name);
            if exe.is_file() {
                return Some((exe, dir));
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        let sep = if cfg!(windows) { ';' } else { ':' };
        for dir_str in path_var.split(sep) {
            let dir = PathBuf::from(dir_str);
            let exe = dir.join(binary_name);
            if exe.is_file() {
                return Some((exe, dir));
            }
        }
    }
    None
}

pub fn find_singbox() -> Option<PathBuf> {
    if let Some((exe, _)) = find_binary_from_env("SINGBOX_BIN") {
        return Some(exe);
    }
    find_binary_and_dir(crate::platform::singbox_binary_name()).map(|(exe, _)| exe)
}

pub fn find_xray() -> Option<PathBuf> {
    if let Some((exe, _)) = find_binary_from_env("XRAY_BIN") {
        return Some(exe);
    }
    let user_xray = crate::store::data_dir()
        .join("bin")
        .join(crate::platform::xray_binary_name());
    if user_xray.is_file() {
        return Some(user_xray);
    }
    find_binary_and_dir(crate::platform::xray_binary_name()).map(|(exe, _)| exe)
}

pub fn find_engine() -> Option<(PathBuf, PathBuf)> {
    if let Some(pair) = find_binary_from_env("OPENCONNECT_CORE_BIN") {
        return Some(pair);
    }
    find_binary_and_dir(crate::platform::openconnect_binary_name())
}

pub fn preferred_bin_dir() -> PathBuf {
    // On installed packages (Linux .deb/.AppImage, macOS .app, or Windows Program Files without admin),
    // download user-managed cores (like xray-core) into a guaranteed writable user data `bin/` folder
    // so we never fail on read-only install dirs or invalidate macOS code signatures.
    let user_bin = crate::store::data_dir().join("bin");
    #[cfg(windows)]
    {
        if let Some((_, dir)) = find_binary_and_dir(crate::platform::singbox_binary_name()) {
            let probe = dir.join(format!(".oc_w_{}", std::process::id()));
            if std::fs::write(&probe, b"").is_ok() {
                let _ = std::fs::remove_file(&probe);
                return dir;
            }
        }
    }
    let _ = std::fs::create_dir_all(&user_bin);
    user_bin
}

pub fn detect_singbox_version() -> Option<String> {
    let exe = find_singbox()?;
    let mut cmd = Command::new(exe);
    cmd.arg("version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let first = txt.lines().next()?.trim();
    let ver = first
        .strip_prefix("sing-box version ")
        .unwrap_or(first)
        .trim();
    if ver.is_empty() {
        None
    } else {
        Some(ver.to_string())
    }
}

pub fn detect_xray_version() -> Option<String> {
    let exe = find_xray()?;
    let mut cmd = Command::new(exe);
    cmd.arg("version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let first = txt.lines().next()?.trim();
    let ver = first
        .split_whitespace()
        .nth(1)
        .unwrap_or(first)
        .trim();
    if ver.is_empty() {
        None
    } else {
        Some(ver.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_locator_finds_openconnect_client_binaries() {
        let (exe, dir) = find_engine().expect("openconnect binary should be found");
        assert!(exe.is_file());
        assert!(dir.is_dir());
        #[cfg(windows)]
        assert!(dir.ends_with("bin"));
        let sb = find_singbox().expect("sing-box binary should be found");
        assert!(sb.is_file());
    }

    #[test]
    fn tun_identifier_parser_extracts_dev_and_idx() {
        let line = "VPN Interface Identifiers : \"OpenConnectTUN\" / 42";
        assert_eq!(
            parse_tun_identifiers(line),
            Some(("OpenConnectTUN".to_string(), "42".to_string()))
        );
    }

    #[test]
    fn singbox_adblock_line_parser_detects_route_and_dns_rejections() {
        assert_eq!(
            parse_singbox_adblock_line(
                "INFO [12345 0ms] router: match[2] rule_set=[adblock-0] => action=reject doubleclick.net:443"
            ),
            Some(("doubleclick.net".to_string(), "sing-box adblock".to_string()))
        );
        assert_eq!(
            parse_singbox_adblock_line(
                "INFO [12345 1ms] router: rejected connection to ads.youtube.com:443"
            ),
            Some(("ads.youtube.com".to_string(), "sing-box adblock".to_string()))
        );
        assert_eq!(
            parse_singbox_adblock_line(
                "INFO [99 0ms] dns: match[0] rule_set=[adblock-0] => predefined NXDOMAIN pagead2.googlesyndication.com."
            ),
            Some((
                "pagead2.googlesyndication.com".to_string(),
                "DNS NXDOMAIN".to_string()
            ))
        );
        assert_eq!(
            parse_singbox_adblock_line(
                "ERROR: failed to load rule_set adblock-0 runtime-adblock.json"
            ),
            None
        );
        assert_eq!(
            parse_singbox_adblock_line(
                "INFO [12 0ms] router: inbound/tun[tun-in]: connection to example.com:443"
            ),
            None
        );
    }

    #[test]
    fn clash_connections_delta_tracks_monotonic_per_outbound_and_per_app() {
        let mut conn_last = HashMap::new();
        let tick1 = r#"{
            "uploadTotal": 1500,
            "downloadTotal": 6000,
            "connections": [
                {
                    "id": "c1",
                    "upload": 1000,
                    "download": 4000,
                    "chains": ["backend-0"],
                    "metadata": { "processPath": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" }
                },
                {
                    "id": "c2",
                    "upload": 500,
                    "download": 2000,
                    "chains": ["wg-ep-1", "direct"],
                    "metadata": { "processPath": "/usr/bin/firefox" }
                }
            ]
        }"#;
        let d1 = parse_clash_connections_delta(tick1, &mut conn_last).unwrap();
        assert_eq!(d1.upload_total, 1500);
        assert_eq!(d1.download_total, 6000);
        assert_eq!(
            d1.per_outbound,
            vec![
                ("backend-0".to_string(), 1000, 4000),
                ("wg-ep-1".to_string(), 500, 2000),
            ]
        );
        assert_eq!(
            d1.per_app_outbound,
            vec![
                ("backend-0".to_string(), "chrome.exe".to_string(), 1000, 4000),
                ("wg-ep-1".to_string(), "firefox".to_string(), 500, 2000),
            ]
        );

        let tick2 = r#"{
            "uploadTotal": 2100,
            "downloadTotal": 8500,
            "connections": [
                {
                    "id": "c1",
                    "upload": 1600,
                    "download": 6500,
                    "chains": ["backend-0"],
                    "metadata": { "processPath": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" }
                },
                {
                    "id": "c2",
                    "upload": 500,
                    "download": 2000,
                    "chains": ["wg-ep-1", "direct"],
                    "metadata": { "processPath": "/usr/bin/firefox" }
                }
            ]
        }"#;
        let d2 = parse_clash_connections_delta(tick2, &mut conn_last).unwrap();
        assert_eq!(d2.per_outbound, vec![("backend-0".to_string(), 600, 2500)]);
        assert_eq!(
            d2.per_app_outbound,
            vec![("backend-0".to_string(), "chrome.exe".to_string(), 600, 2500)]
        );
    }

    #[test]
    fn clash_connections_delta_excludes_internal_shaper_hop_connections() {
        let mut conn_last = HashMap::new();
        // Simulates a single 10 KB download going through shaper-prof-0 AND re-entering prof-hop-0
        let payload = r#"{
            "uploadTotal": 4000,
            "downloadTotal": 20000,
            "connections": [
                {
                    "id": "user-leg",
                    "upload": 2000,
                    "download": 10000,
                    "chains": ["shaper-prof-0"],
                    "metadata": {
                        "inboundName": "tun-in",
                        "processPath": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                        "sourceIP": "172.19.0.1"
                    }
                },
                {
                    "id": "shaper-hop-leg",
                    "upload": 2000,
                    "download": 10000,
                    "chains": ["backend-0"],
                    "metadata": {
                        "inboundName": "prof-hop-0",
                        "processPath": "D:\\openconnect\\OpenConnect.exe",
                        "sourceIP": "127.0.0.1"
                    }
                }
            ]
        }"#;
        let d = parse_clash_connections_delta(payload, &mut conn_last).unwrap();
        // Hop leg bytes are separated so total - hop == exact user traffic (no 2x inflation!)
        assert_eq!(d.hop_tx, 2000);
        assert_eq!(d.hop_rx, 10000);
        assert_eq!(d.upload_total - d.hop_tx, 2000);
        assert_eq!(d.download_total - d.hop_rx, 10000);
        assert_eq!(
            d.per_outbound,
            vec![("shaper-prof-0".to_string(), 2000, 10000)]
        );
        assert_eq!(
            d.per_app_outbound,
            vec![(
                "shaper-prof-0".to_string(),
                "chrome.exe".to_string(),
                2000,
                10000
            )]
        );
    }
}

