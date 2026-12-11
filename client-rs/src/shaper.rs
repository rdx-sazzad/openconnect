use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::adblock::AdblockEngine;
use crate::policy::{BandwidthLimit, ProfileAdblockConfig};

/// Shared leaky/token-debt rate limiter allowing multiple sockets per app/profile
/// to share a single smooth aggregate cap and update rates live without reconnecting.
pub struct TokenBucket {
    state: Mutex<BucketInner>,
}

struct BucketInner {
    rate_bps: u64,
    tokens: f64,
    capacity: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate_bps: u64) -> Self {
        let capacity = Self::capacity_for(rate_bps);
        Self {
            state: Mutex::new(BucketInner {
                rate_bps,
                tokens: capacity,
                capacity,
                last: Instant::now(),
            }),
        }
    }

    fn capacity_for(rate_bps: u64) -> f64 {
        if rate_bps == 0 {
            0.0
        } else {
            (rate_bps as f64 * 0.25).clamp(4096.0, 262_144.0)
        }
    }

    pub fn set_rate(&self, rate_bps: u64) {
        if let Ok(mut inner) = self.state.lock() {
            inner.rate_bps = rate_bps;
            inner.capacity = Self::capacity_for(rate_bps);
            inner.tokens = inner.tokens.min(inner.capacity).max(0.0);
            inner.last = Instant::now();
        }
    }

    pub fn recommended_chunk(&self) -> usize {
        if let Ok(inner) = self.state.lock() {
            if inner.rate_bps == 0 {
                return 32 * 1024;
            }
            ((inner.rate_bps / 20) as usize).clamp(1024, 32 * 1024)
        } else {
            16 * 1024
        }
    }

    /// Consume `bytes`, sleeping outside the mutex only if token debt is positive.
    pub fn throttle(&self, bytes: usize, stop: &AtomicBool) {
        if bytes == 0 || stop.load(Ordering::Relaxed) {
            return;
        }
        let sleep_dur = {
            let Ok(mut inner) = self.state.lock() else {
                return;
            };
            if inner.rate_bps == 0 {
                return;
            }
            let now = Instant::now();
            let elapsed = now.duration_since(inner.last).as_secs_f64();
            inner.last = now;
            inner.tokens = (inner.tokens + elapsed * inner.rate_bps as f64).min(inner.capacity);
            inner.tokens -= bytes as f64;
            // Clamp negative debt to avoid multi-second stalls on burst teardown.
            let min_debt = -(inner.rate_bps as f64 * 0.5).max(8192.0);
            if inner.tokens < min_debt {
                inner.tokens = min_debt;
            }
            if inner.tokens < 0.0 {
                let secs = (-inner.tokens) / inner.rate_bps as f64;
                Duration::from_secs_f64(secs.min(0.25))
            } else {
                Duration::ZERO
            }
        };
        if !sleep_dur.is_zero() && !stop.load(Ordering::Relaxed) {
            thread::sleep(sleep_dur);
        }
    }

    /// Non-blocking allowance check for multiplexed relay workers.
    /// Returns how many bytes (0..=max_bytes) may be read/forwarded right now.
    pub fn try_budget(&self, max_bytes: usize) -> usize {
        if max_bytes == 0 {
            return 0;
        }
        let Ok(mut inner) = self.state.lock() else {
            return max_bytes;
        };
        if inner.rate_bps == 0 {
            return max_bytes;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(inner.last).as_secs_f64();
        inner.last = now;
        inner.tokens = (inner.tokens + elapsed * inner.rate_bps as f64).min(inner.capacity);
        // Require a sensible minimum burst before granting tokens so rate-limited sockets never
        // emit 1-byte TCP micro-packets or peg CPU in a 100% busy-spin loop.
        let min_grant = ((inner.rate_bps / 200) as usize)
            .clamp(512, 4096)
            .min(max_bytes)
            .min((inner.capacity.floor() as usize).max(1));
        if (inner.tokens as usize) < min_grant {
            return 0;
        }
        let grant = (inner.tokens.floor() as usize).min(max_bytes);
        inner.tokens -= grant as f64;
        grant
    }

    /// Refund unused bytes from a non-blocking budget if `read()` returned fewer bytes or `WouldBlock`.
    pub fn refund(&self, unused_bytes: usize) {
        if unused_bytes == 0 {
            return;
        }
        if let Ok(mut inner) = self.state.lock() {
            if inner.rate_bps > 0 {
                inner.tokens = (inner.tokens + unused_bytes as f64).min(inner.capacity);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum ShaperRouteTarget {
    Direct {
        iface: Option<String>,
        bind_ip: Option<IpAddr>,
    },
    OpenConnectIface {
        iface: String,
        bind_ip: Option<IpAddr>,
    },
    Socks5Upstream {
        addr: String,
        user: String,
        pass: String,
        iface: Option<String>,
        bind_ip: Option<IpAddr>,
    },
    #[allow(dead_code)]
    HttpConnectUpstream {
        addr: String,
        user: String,
        pass: String,
        iface: Option<String>,
        bind_ip: Option<IpAddr>,
    },
    #[allow(dead_code)]
    Reject,
}

#[derive(Clone, Debug)]
pub struct ShaperRuleSpec {
    pub key: String,
    pub profile_name: String,
    pub app_name: Option<String>,
    pub target: ShaperRouteTarget,
    pub bandwidth: BandwidthLimit,
    pub adblock_config: Option<ProfileAdblockConfig>,
    pub app_adblock_override: Option<bool>,
}

struct RuleSlot {
    profile_name: Mutex<String>,
    app_name: Mutex<Option<String>>,
    target: RwLock<ShaperRouteTarget>,
    adblock: RwLock<(Option<ProfileAdblockConfig>, Option<bool>)>,
    rx_bucket: TokenBucket,
    tx_bucket: TokenBucket,
    pending_tx: AtomicU64,
    pending_rx: AtomicU64,
}

impl RuleSlot {
    fn from_spec(spec: ShaperRuleSpec) -> Self {
        Self {
            profile_name: Mutex::new(spec.profile_name),
            app_name: Mutex::new(spec.app_name),
            target: RwLock::new(spec.target),
            adblock: RwLock::new((spec.adblock_config, spec.app_adblock_override)),
            rx_bucket: TokenBucket::new(spec.bandwidth.effective_down()),
            tx_bucket: TokenBucket::new(spec.bandwidth.effective_up()),
            pending_tx: AtomicU64::new(0),
            pending_rx: AtomicU64::new(0),
        }
    }

    fn update_from_spec(&self, spec: &ShaperRuleSpec) {
        if let Ok(mut p) = self.profile_name.lock() {
            *p = spec.profile_name.clone();
        }
        if let Ok(mut a) = self.app_name.lock() {
            *a = spec.app_name.clone();
        }
        if let Ok(mut t) = self.target.write() {
            *t = spec.target.clone();
        }
        if let Ok(mut ab) = self.adblock.write() {
            *ab = (spec.adblock_config.clone(), spec.app_adblock_override);
        }
        self.rx_bucket.set_rate(spec.bandwidth.effective_down());
        self.tx_bucket.set_rate(spec.bandwidth.effective_up());
    }
}

/// Shared local SOCKS5 relay enforcing per-app/per-profile speed caps,
/// OpenConnectTUN interface binding, and domain-level adblock checks.
#[derive(Clone)]
pub struct ShaperRouter {
    inner: Arc<ShaperInner>,
}

struct ShaperInner {
    port: u16,
    stop: Arc<AtomicBool>,
    slots: RwLock<HashMap<String, Arc<RuleSlot>>>,
    adblock: AdblockEngine,
    relay_pool: RelayPool,
}

impl ShaperRouter {
    pub fn start(adblock: AdblockEngine) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("cannot bind shaper listener: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("cannot set shaper nonblocking: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| e.to_string())?
            .port();

        let stop = Arc::new(AtomicBool::new(false));
        let relay_pool = RelayPool::start(stop.clone());

        let inner = Arc::new(ShaperInner {
            port,
            stop,
            slots: RwLock::new(HashMap::new()),
            adblock,
            relay_pool,
        });

        let bg = inner.clone();
        thread::spawn(move || {
            while !bg.stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nodelay(true);
                        let ctx = bg.clone();
                        thread::spawn(move || {
                            handle_socks5_client(stream, &ctx);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        Ok(Self { inner })
    }

    pub fn port(&self) -> u16 {
        self.inner.port
    }

    /// Replace active rule table cleanly while preserving live TokenBuckets for existing keys
    /// so speed limits adjust seamlessly without breaking ongoing downloads.
    pub fn set_rules(&self, specs: Vec<ShaperRuleSpec>) {
        let Ok(mut map) = self.inner.slots.write() else {
            return;
        };
        let mut keep = std::collections::HashSet::with_capacity(specs.len());
        for spec in specs {
            keep.insert(spec.key.clone());
            if let Some(existing) = map.get(&spec.key) {
                existing.update_from_spec(&spec);
            } else {
                map.insert(spec.key.clone(), Arc::new(RuleSlot::from_spec(spec)));
            }
        }
        map.retain(|k, _| keep.contains(k));
    }

    /// Hot-update bandwidth limit for a single rule key (e.g. from Session controls).
    pub fn update_bandwidth(&self, key: &str, bw: &BandwidthLimit) {
        if let Ok(map) = self.inner.slots.read() {
            if let Some(slot) = map.get(key) {
                slot.rx_bucket.set_rate(bw.effective_down());
                slot.tx_bucket.set_rate(bw.effective_up());
            }
        }
    }

    pub fn shutdown(&self) {
        self.inner.stop.store(true, Ordering::Relaxed);
    }

    /// Drain byte deltas transferred through each `(profile_name, app_name)` rule.
    pub fn drain_byte_deltas(&self) -> Vec<(String, String, u64, u64)> {
        let Ok(map) = self.inner.slots.read() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for slot in map.values() {
            let tx = slot.pending_tx.swap(0, Ordering::Relaxed);
            let rx = slot.pending_rx.swap(0, Ordering::Relaxed);
            if tx > 0 || rx > 0 {
                let prof = slot
                    .profile_name
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let app = slot
                    .app_name
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| "Proxy / Tunneled Traffic".to_string());
                out.push((prof, app, tx, rx));
            }
        }
        out
    }
}

impl Drop for ShaperInner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn handle_socks5_client(mut client: TcpStream, ctx: &ShaperInner) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(30)));

    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
        return;
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).is_err() {
        return;
    }

    // Negotiate Username/Password (0x02) when client supports it so sing-box passes rule key.
    let mut rule_key = String::from("default");
    if methods.contains(&0x02) {
        if client.write_all(&[0x05, 0x02]).is_err() {
            return;
        }
        let mut ver = [0u8; 2];
        if client.read_exact(&mut ver).is_err() || ver[0] != 0x01 {
            return;
        }
        let ulen = ver[1] as usize;
        let mut ubuf = vec![0u8; ulen];
        if client.read_exact(&mut ubuf).is_err() {
            return;
        }
        let mut plen = [0u8; 1];
        if client.read_exact(&mut plen).is_err() {
            return;
        }
        let mut pbuf = vec![0u8; plen[0] as usize];
        if client.read_exact(&mut pbuf).is_err() {
            return;
        }
        let parsed = String::from_utf8_lossy(&ubuf).trim().to_string();
        if !parsed.is_empty() {
            rule_key = parsed;
        }
        if client.write_all(&[0x01, 0x00]).is_err() {
            return;
        }
    } else if methods.contains(&0x00) {
        if client.write_all(&[0x05, 0x00]).is_err() {
            return;
        }
    } else {
        let _ = client.write_all(&[0x05, 0xFF]);
        return;
    }

    // Read SOCKS5 CONNECT request
    let mut req = [0u8; 4];
    if client.read_exact(&mut req).is_err() || req[0] != 0x05 || req[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return;
    }

    let (host, port) = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            let mut prt = [0u8; 2];
            if client.read_exact(&mut ip).is_err() || client.read_exact(&mut prt).is_err() {
                return;
            }
            (
                IpAddr::V4(Ipv4Addr::from(ip)).to_string(),
                u16::from_be_bytes(prt),
            )
        }
        0x03 => {
            let mut len = [0u8; 1];
            if client.read_exact(&mut len).is_err() {
                return;
            }
            let mut dom = vec![0u8; len[0] as usize];
            let mut prt = [0u8; 2];
            if client.read_exact(&mut dom).is_err() || client.read_exact(&mut prt).is_err() {
                return;
            }
            (
                String::from_utf8_lossy(&dom).to_string(),
                u16::from_be_bytes(prt),
            )
        }
        0x04 => {
            let mut ip = [0u8; 16];
            let mut prt = [0u8; 2];
            if client.read_exact(&mut ip).is_err() || client.read_exact(&mut prt).is_err() {
                return;
            }
            (
                IpAddr::V6(Ipv6Addr::from(ip)).to_string(),
                u16::from_be_bytes(prt),
            )
        }
        _ => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return;
        }
    };

    let slot = {
        let Ok(map) = ctx.slots.read() else { return };
        map.get(&rule_key)
            .cloned()
            .or_else(|| map.get("default").cloned())
    };
    let Some(slot) = slot else {
        let _ = client.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return;
    };

    // Adblock host check
    if let Ok(ab_guard) = slot.adblock.read() {
        if let (Some(cfg), app_ov) = &*ab_guard {
            if let Some(reason) = ctx.adblock.check_host(&host, cfg, *app_ov) {
                let prof = slot.profile_name.lock().map(|g| g.clone()).unwrap_or_default();
                let app = slot.app_name.lock().ok().and_then(|g| g.clone());
                ctx.adblock.record_blocked(&host, &prof, app.as_deref(), reason);
                let _ = client.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                return;
            }
        }
    }

    let target = match slot.target.read() {
        Ok(g) => g.clone(),
        Err(_) => return,
    };

    let upstream = match connect_target(&target, &host, port) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return;
        }
    };

    if client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .is_err()
    {
        return;
    }

    ctx.relay_pool.submit(client, upstream, slot);
}

fn connect_target(
    target: &ShaperRouteTarget,
    host: &str,
    port: u16,
) -> std::io::Result<TcpStream> {
    let timeout = Duration::from_secs(10);
    match target {
        ShaperRouteTarget::Reject => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "blocked by rule",
        )),
        ShaperRouteTarget::Direct { iface, bind_ip } => {
            let addr = resolve_first(host, port)?;
            crate::platform::connect_tcp_bound(addr, timeout, iface.as_deref(), *bind_ip)
        }
        ShaperRouteTarget::OpenConnectIface { iface, bind_ip } => {
            let addr = resolve_first(host, port)?;
            crate::platform::connect_tcp_bound(addr, timeout, Some(iface.as_str()), *bind_ip)
        }
        ShaperRouteTarget::Socks5Upstream {
            addr,
            user,
            pass,
            iface,
            bind_ip,
        } => {
            let up_addr = resolve_host_port(addr)?;
            let mut s = crate::platform::connect_tcp_bound(
                up_addr,
                timeout,
                iface.as_deref(),
                *bind_ip,
            )?;
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
            socks5_client_handshake(&mut s, user, pass, host, port)?;
            Ok(s)
        }
        ShaperRouteTarget::HttpConnectUpstream {
            addr,
            user,
            pass,
            iface,
            bind_ip,
        } => {
            let up_addr = resolve_host_port(addr)?;
            let mut s = crate::platform::connect_tcp_bound(
                up_addr,
                timeout,
                iface.as_deref(),
                *bind_ip,
            )?;
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
            http_connect_handshake(&mut s, user, pass, host, port)?;
            Ok(s)
        }
    }
}

fn resolve_first(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = (host, port).to_socket_addrs()?;
    addrs
        .find(|a| a.is_ipv4())
        .or_else(|| (host, port).to_socket_addrs().ok()?.next())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "resolve failed"))
}

fn resolve_host_port(addr: &str) -> std::io::Result<SocketAddr> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(sa);
    }
    addr.to_socket_addrs()?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "resolve proxy failed"))
}

fn socks5_client_handshake(
    stream: &mut TcpStream,
    user: &str,
    pass: &str,
    host: &str,
    port: u16,
) -> std::io::Result<()> {
    let has_auth = !user.is_empty() || !pass.is_empty();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02])?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00])?;
    }
    let mut chosen = [0u8; 2];
    stream.read_exact(&mut chosen)?;
    if chosen[0] != 0x05 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad socks5 version"));
    }
    if chosen[1] == 0x02 {
        let u = user.as_bytes();
        let p = pass.as_bytes();
        if u.len() > 255 || p.len() > 255 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "creds too long"));
        }
        let mut msg = Vec::with_capacity(3 + u.len() + p.len());
        msg.push(0x01);
        msg.push(u.len() as u8);
        msg.extend_from_slice(u);
        msg.push(p.len() as u8);
        msg.extend_from_slice(p);
        stream.write_all(&msg)?;
        let mut res = [0u8; 2];
        stream.read_exact(&mut res)?;
        if res[1] != 0x00 {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "socks5 auth rejected"));
        }
    } else if chosen[1] != 0x00 {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "unsupported auth method"));
    }

    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(IpAddr::V6(v6)) = host.parse::<IpAddr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "host too long"));
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req)?;

    let mut rep = [0u8; 4];
    stream.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "socks5 connect failed"));
    }
    match rep[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l)?;
            let mut skip = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut skip)?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip)?;
        }
        _ => {}
    }
    Ok(())
}

fn http_connect_handshake(
    stream: &mut TcpStream,
    user: &str,
    pass: &str,
    host: &str,
    port: u16,
) -> std::io::Result<()> {
    let auth_header = if !user.is_empty() || !pass.is_empty() {
        let raw = format!("{user}:{pass}");
        format!("Proxy-Authorization: Basic {}\r\n", base64_encode(raw.as_bytes()))
    } else {
        String::new()
    };
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let req = format!(
        "CONNECT {host_fmt}:{port} HTTP/1.1\r\nHost: {host_fmt}:{port}\r\n{auth_header}\r\n"
    );
    stream.write_all(req.as_bytes())?;

    // Read headers strictly up to `\r\n\r\n` so fragmented responses work and server-speaks-first
    // banners (SSH/SMTP/IMAP) are never consumed and discarded.
    let mut header_bytes = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while header_bytes.len() < 8192 {
        stream.read_exact(&mut byte)?;
        header_bytes.push(byte[0]);
        if header_bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&header_bytes);
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "http connect failed",
        ));
    }
    Ok(())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3F) as usize] as char } else { '=' });
    }
    out
}

const RELAY_WORKERS: usize = 8;

struct RelayConn {
    client: TcpStream,
    upstream: TcpStream,
    slot: Arc<RuleSlot>,
    c2u_buf: Vec<u8>,
    c2u_pos: usize,
    u2c_buf: Vec<u8>,
    u2c_pos: usize,
    client_eof: bool,
    upstream_eof: bool,
}

struct RelayPool {
    txs: Vec<std::sync::mpsc::Sender<RelayConn>>,
    next: std::sync::atomic::AtomicUsize,
}

impl RelayPool {
    fn start(stop: Arc<AtomicBool>) -> Self {
        let mut txs = Vec::with_capacity(RELAY_WORKERS);
        for _ in 0..RELAY_WORKERS {
            let (tx, rx) = std::sync::mpsc::channel::<RelayConn>();
            let stop_w = stop.clone();
            thread::spawn(move || run_relay_worker(rx, stop_w));
            txs.push(tx);
        }
        Self {
            txs,
            next: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn submit(&self, client: TcpStream, upstream: TcpStream, slot: Arc<RuleSlot>) {
        if client.set_nonblocking(true).is_err() || upstream.set_nonblocking(true).is_err() {
            return;
        }
        let _ = client.set_nodelay(true);
        let _ = upstream.set_nodelay(true);
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.txs.len();
        let _ = self.txs[idx].send(RelayConn {
            client,
            upstream,
            slot,
            c2u_buf: Vec::new(),
            c2u_pos: 0,
            u2c_buf: Vec::new(),
            u2c_pos: 0,
            client_eof: false,
            upstream_eof: false,
        });
    }
}

fn pump_direction(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    eof: &mut bool,
    bucket: &TokenBucket,
    counter: &AtomicU64,
    scratch: &mut [u8],
) -> (bool, bool) {
    let mut made_progress = false;

    // 1. Flush any pending partial write first.
    if *pos < buf.len() {
        match writer.write(&buf[*pos..]) {
            Ok(0) => return (false, true),
            Ok(w) => {
                *pos += w;
                counter.fetch_add(w as u64, Ordering::Relaxed);
                made_progress = true;
                if *pos >= buf.len() {
                    buf.clear();
                    *pos = 0;
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                return (made_progress, false);
            }
            Err(_) => return (false, true),
        }
    }

    if *eof || *pos < buf.len() {
        return (made_progress, false);
    }

    // 2. Read up to current token budget.
    let chunk = bucket.recommended_chunk().min(scratch.len());
    let budget = bucket.try_budget(chunk);
    if budget == 0 {
        return (made_progress, false);
    }

    match reader.read(&mut scratch[..budget]) {
        Ok(0) => {
            bucket.refund(budget);
            *eof = true;
            let _ = writer.shutdown(std::net::Shutdown::Write);
            (true, false)
        }
        Ok(n) => {
            if n < budget {
                bucket.refund(budget - n);
            }
            made_progress = true;
            match writer.write(&scratch[..n]) {
                Ok(0) => return (false, true),
                Ok(w) => {
                    counter.fetch_add(w as u64, Ordering::Relaxed);
                    if w < n {
                        buf.clear();
                        buf.extend_from_slice(&scratch[w..n]);
                        *pos = 0;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    buf.clear();
                    buf.extend_from_slice(&scratch[..n]);
                    *pos = 0;
                }
                Err(_) => return (false, true),
            }
            (made_progress, false)
        }
        Err(ref e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::Interrupted =>
        {
            bucket.refund(budget);
            (made_progress, false)
        }
        Err(_) => {
            bucket.refund(budget);
            (false, true)
        }
    }
}

fn run_relay_worker(rx: std::sync::mpsc::Receiver<RelayConn>, stop: Arc<AtomicBool>) {
    let mut conns: Vec<RelayConn> = Vec::new();
    let mut scratch = vec![0u8; 32 * 1024];
    let mut idle_spins: u32 = 0;
    let mut rr_offset: usize = 0;

    while !stop.load(Ordering::Relaxed) {
        if conns.is_empty() {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(c) => {
                    conns.push(c);
                    idle_spins = 0;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        while let Ok(c) = rx.try_recv() {
            conns.push(c);
        }

        let mut any_progress = false;
        let len = conns.len();
        let start = if len > 0 { rr_offset % len } else { 0 };
        rr_offset = rr_offset.wrapping_add(1);
        let mut to_remove: Vec<usize> = Vec::new();

        for step in 0..len {
            let idx = (start + step) % len;
            let conn = &mut conns[idx];
            let (p_up, err_up) = pump_direction(
                &mut conn.client,
                &mut conn.upstream,
                &mut conn.c2u_buf,
                &mut conn.c2u_pos,
                &mut conn.client_eof,
                &conn.slot.tx_bucket,
                &conn.slot.pending_tx,
                &mut scratch,
            );
            let (p_dn, err_dn) = pump_direction(
                &mut conn.upstream,
                &mut conn.client,
                &mut conn.u2c_buf,
                &mut conn.u2c_pos,
                &mut conn.upstream_eof,
                &conn.slot.rx_bucket,
                &conn.slot.pending_rx,
                &mut scratch,
            );

            if p_up || p_dn {
                any_progress = true;
            }

            let both_done = conn.client_eof
                && conn.upstream_eof
                && conn.c2u_pos >= conn.c2u_buf.len()
                && conn.u2c_pos >= conn.u2c_buf.len();

            if err_up || err_dn || both_done {
                to_remove.push(idx);
            }
        }
        to_remove.sort_unstable_by(|a, b| b.cmp(a));
        for idx in to_remove {
            conns.swap_remove(idx);
        }

        if any_progress {
            idle_spins = 0;
        } else {
            idle_spins = idle_spins.saturating_add(1);
            let sleep_ms = if idle_spins < 4 { 1 } else if idle_spins < 20 { 3 } else { 8 };
            thread::sleep(Duration::from_millis(sleep_ms));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_throttles_deterministically() {
        let bucket = TokenBucket::new(40_000); // 40 KB/s, initial burst ~10 KB
        let stop = AtomicBool::new(false);
        let start = Instant::now();
        // Consume 24 KB total -> must exceed burst and incur measurable wait (>= 150ms)
        for _ in 0..6 {
            bucket.throttle(4096, &stop);
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(120),
            "expected throttle wait >= 120ms, got {:?}",
            elapsed
        );
    }

    #[test]
    fn token_bucket_live_rate_update_unlocks_immediately() {
        let bucket = TokenBucket::new(16_384);
        let stop = AtomicBool::new(false);
        bucket.set_rate(0);
        let start = Instant::now();
        for _ in 0..50 {
            bucket.throttle(32_768, &stop);
        }
        assert!(start.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn base64_encodes_basic_auth() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }
}
