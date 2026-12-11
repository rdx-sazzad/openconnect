use std::collections::HashMap;
use std::ffi::CString;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const SOL_SOCKET: i32 = 1;
const SO_ERROR: i32 = 4;
const SO_BINDTODEVICE: i32 = 25;
const O_NONBLOCK: i32 = 0x800;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const POLLOUT: i16 = 0x0004;

#[repr(C)]
struct InAddr {
    s_addr: u32,
}

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: InAddr,
    sin_zero: [u8; 8],
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

extern "C" {
    fn geteuid() -> u32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const core::ffi::c_void, optlen: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut core::ffi::c_void, optlen: *mut u32) -> i32;
    fn bind(fd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn connect(fd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
}

pub struct PlatformTrafficState {
    exe_paths: HashMap<String, String>,
}

impl PlatformTrafficState {
    pub fn new() -> Self {
        Self {
            exe_paths: HashMap::new(),
        }
    }

    pub fn cached_exe_path(&self, exe_name: &str) -> Option<&str> {
        self.exe_paths.get(exe_name).map(|s| s.as_str())
    }
}

pub fn is_elevated() -> bool {
    unsafe { geteuid() == 0 }
}

pub fn relaunch_elevated(connect_after: bool, minimized: bool) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let mut args = vec![exe.to_string_lossy().to_string()];
    if minimized {
        args.push("--minimized".to_string());
    }
    if connect_after {
        args.push("--connect".to_string());
    }
    args.push("--no-elevate".to_string());

    Command::new("pkexec").args(&args).spawn().is_ok()
}

pub fn cleanup_stale_engines() -> bool {
    let mut killed = false;
    for name in ["openconnect", "sing-box", "xray"] {
        if let Ok(st) = Command::new("pkill")
            .args(["-x", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            if st.success() {
                killed = true;
            }
        }
    }
    killed
}

pub fn attach_child_to_job(_child: &std::process::Child) {}

pub fn set_system_proxy(enable: bool, server: &str) {
    let clean = server
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let kde_tool = if Command::new("kwriteconfig6")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
    {
        Some("kwriteconfig6")
    } else if Command::new("kwriteconfig5")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
    {
        Some("kwriteconfig5")
    } else {
        None
    };

    if enable {
        if let Some((host, port)) = clean.rsplit_once(':') {
            // GNOME / GTK desktop environments
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .status();
            for proto in ["http", "https", "socks"] {
                let schema = format!("org.gnome.system.proxy.{proto}");
                let _ = Command::new("gsettings")
                    .args(["set", &schema, "host", host])
                    .status();
                let _ = Command::new("gsettings")
                    .args(["set", &schema, "port", port])
                    .status();
            }
            let _ = Command::new("gsettings")
                .args([
                    "set",
                    "org.gnome.system.proxy",
                    "ignore-hosts",
                    "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']",
                ])
                .status();

            // KDE Plasma (kioslaverc)
            if let Some(kw) = kde_tool {
                let http_url = format!("http://{host}:{port}");
                let socks_url = format!("socks://{host}:{port}");
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"])
                    .status();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &http_url])
                    .status();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &http_url])
                    .status();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &socks_url])
                    .status();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "NoProxyFor", "localhost,127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"])
                    .status();
            }
        }
    } else {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
        if let Some(kw) = kde_tool {
            let _ = Command::new(kw)
                .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                .status();
        }
    }
}

pub fn sync_auto_start(enabled: bool) -> Result<(), String> {
    let home = std::env::var_os("HOME").ok_or("HOME environment variable missing")?;
    let autostart_dir = PathBuf::from(home).join(".config").join("autostart");
    let desktop_file = autostart_dir.join("openconnect.desktop");
    if enabled {
        std::fs::create_dir_all(&autostart_dir).map_err(|e| e.to_string())?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=OpenConnect\nExec=\"{}\" --minimized\nX-GNOME-Autostart-enabled=true\n",
            exe.display()
        );
        std::fs::write(&desktop_file, content).map_err(|e| e.to_string())?;
    } else if desktop_file.exists() {
        let _ = std::fs::remove_file(&desktop_file);
    }
    Ok(())
}

pub fn open_folder(path: &Path) {
    let _ = Command::new("xdg-open").arg(path).spawn();
}

pub fn reveal_file(path: &Path) {
    let dir = path.parent().unwrap_or(path);
    let _ = Command::new("xdg-open").arg(dir).spawn();
}

pub fn resolve_process_exe_path(exe_name: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(exe_name);
    if direct.is_absolute() && direct.exists() {
        return Some(direct);
    }
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                if comm.trim().eq_ignore_ascii_case(exe_name) {
                    if let Ok(exe_path) = std::fs::read_link(entry.path().join("exe")) {
                        if exe_path.exists() {
                            return Some(exe_path);
                        }
                    }
                }
            }
        }
    }
    if let Ok(out) = Command::new("which").arg(exe_name).output() {
        if out.status.success() {
            let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

pub fn connect_tcp_bound(
    target: SocketAddr,
    timeout: Duration,
    iface: Option<&str>,
    bind_ip: Option<IpAddr>,
) -> std::io::Result<TcpStream> {
    let SocketAddr::V4(v4) = target else {
        return TcpStream::connect_timeout(&target, timeout);
    };

    unsafe {
        let fd = socket(AF_INET, SOCK_STREAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let res: std::io::Result<TcpStream> = (|| {
            if let Some(dev) = iface {
                if let Ok(cstr) = CString::new(dev.trim()) {
                    let _ = setsockopt(
                        fd,
                        SOL_SOCKET,
                        SO_BINDTODEVICE,
                        cstr.as_ptr() as *const core::ffi::c_void,
                        cstr.as_bytes_with_nul().len() as u32,
                    );
                }
            }
            if let Some(IpAddr::V4(lip)) = bind_ip {
                let sa = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: 0,
                    sin_addr: InAddr {
                        s_addr: u32::from_ne_bytes(lip.octets()),
                    },
                    sin_zero: [0; 8],
                };
                if bind(fd, &sa, std::mem::size_of::<SockAddrIn>() as u32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }

            let flags = fcntl(fd, F_GETFL, 0);
            let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            let dst = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: InAddr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            let rc = connect(fd, &dst, std::mem::size_of::<SockAddrIn>() as u32);
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(115) {
                    return Err(err);
                }
                let mut pfd = PollFd {
                    fd,
                    events: POLLOUT,
                    revents: 0,
                };
                let pr = poll(&mut pfd, 1, timeout.as_millis() as i32);
                if pr <= 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "bound TCP connect timed out",
                    ));
                }
                let mut so_err: i32 = 0;
                let mut optlen = std::mem::size_of::<i32>() as u32;
                getsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_ERROR,
                    &mut so_err as *mut i32 as *mut core::ffi::c_void,
                    &mut optlen,
                );
                if so_err != 0 {
                    return Err(std::io::Error::from_raw_os_error(so_err));
                }
            }
            let _ = fcntl(fd, F_SETFL, flags);
            Ok(TcpStream::from_raw_fd(fd))
        })();

        if res.is_err() {
            close(fd);
        }
        res
    }
}

pub fn sample_process_traffic(
    total_dtx: u64,
    total_drx: u64,
    state: &mut PlatformTrafficState,
) -> Vec<(String, u64, u64)> {
    // Attribute active established sockets from /proc/net/tcp when available;
    // ShaperRouter also contributes exact per-app proxy bytes via per_app.rs.
    let mut inode_counts: HashMap<String, usize> = HashMap::new();
    let mut inode_to_proc: HashMap<u64, (String, Option<String>)> = HashMap::new();

    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let pid_str = entry.file_name();
            if !pid_str.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let proc_dir = entry.path();
            let Ok(comm) = std::fs::read_to_string(proc_dir.join("comm")) else {
                continue;
            };
            let proc_name = comm.trim().to_string();
            let exe_path = std::fs::read_link(proc_dir.join("exe"))
                .ok()
                .map(|p| p.to_string_lossy().to_string());
            if let Some(ref ep) = exe_path {
                state.exe_paths.entry(proc_name.clone()).or_insert_with(|| ep.clone());
            }
            if let Ok(fds) = std::fs::read_dir(proc_dir.join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(target) = std::fs::read_link(fd.path()) {
                        let s = target.to_string_lossy();
                        if let Some(rest) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                            if let Ok(inode) = rest.parse::<u64>() {
                                inode_to_proc.insert(inode, (proc_name.clone(), exe_path.clone()));
                            }
                        }
                    }
                }
            }
        }
    }

    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 10 && cols[3] == "01" {
                    if let Ok(inode) = cols[9].parse::<u64>() {
                        if let Some((name, _)) = inode_to_proc.get(&inode) {
                            *inode_counts.entry(name.clone()).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }

    if total_dtx == 0 && total_drx == 0 {
        return Vec::new();
    }
    let total_sockets: usize = inode_counts.values().sum();
    if total_sockets == 0 {
        return vec![("System / Network".to_string(), total_dtx, total_drx)];
    }

    let mut out = Vec::new();
    for (name, cnt) in inode_counts {
        let tx = total_dtx.saturating_mul(cnt as u64) / total_sockets as u64;
        let rx = total_drx.saturating_mul(cnt as u64) / total_sockets as u64;
        if tx > 0 || rx > 0 {
            out.push((name, tx, rx));
        }
    }
    out.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)));
    out
}

#[allow(dead_code)]
pub fn list_running_applications() -> Vec<(String, Option<String>)> {
    let mut by_key: HashMap<String, (String, Option<String>)> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let pid_str = entry.file_name();
            if !pid_str.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let proc_dir = entry.path();
            let exe_path = std::fs::read_link(proc_dir.join("exe"))
                .ok()
                .map(|p| p.to_string_lossy().to_string());
            let name = exe_path
                .as_deref()
                .and_then(|p| Path::new(p).file_name().map(|f| f.to_string_lossy().to_string()))
                .or_else(|| {
                    std::fs::read_to_string(proc_dir.join("comm"))
                        .ok()
                        .map(|c| c.trim().to_string())
                });
            let Some(display_name) = name else {
                continue;
            };
            if display_name.is_empty() || crate::policy::is_internal_vpn_process(&display_name) {
                continue;
            }
            let key = crate::policy::normalize_app_key(&display_name);
            if key.is_empty() {
                continue;
            }
            match by_key.get_mut(&key) {
                Some(existing) => {
                    if existing.1.is_none() && exe_path.is_some() {
                        existing.1 = exe_path;
                    }
                }
                None => {
                    by_key.insert(key, (display_name, exe_path));
                }
            }
        }
    }
    let mut apps: Vec<(String, Option<String>)> = by_key.into_values().collect();
    apps.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    apps
}

#[allow(dead_code)]
pub fn spawn_pick_executable_dialog() -> std::sync::mpsc::Receiver<Option<(String, PathBuf)>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let chosen = Command::new("zenity")
            .args(["--file-selection", "--title=Select Application"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .or_else(|| {
                Command::new("kdialog")
                    .args(["--getopenfilename", "."])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            })
            .and_then(|out| {
                let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if raw.is_empty() {
                    return None;
                }
                let pb = PathBuf::from(raw);
                let base = pb.file_name()?.to_string_lossy().to_string();
                if base.is_empty() {
                    None
                } else {
                    Some((base, pb))
                }
            });
        let _ = tx.send(chosen);
    });
    rx
}

pub fn spawn_pick_config_files_dialog() -> std::sync::mpsc::Receiver<Vec<PathBuf>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = Command::new("zenity")
            .args([
                "--file-selection",
                "--multiple",
                "--separator=\n",
                "--title=Select Config File(s)",
                "--file-filter=VPN & Proxy Configs | *.json *.conf *.txt",
                "--file-filter=All Files | *",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .or_else(|| {
                Command::new("kdialog")
                    .args([
                        "--getopenfilename",
                        "--multiple",
                        "--separate-output",
                        ".",
                        "*.json *.conf *.txt|VPN & Proxy Configs",
                    ])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            });
        let paths = out
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_default();
        let _ = tx.send(paths);
    });
    rx
}

pub fn spawn_pick_single_config_file_dialog(
    title_str: &str,
) -> std::sync::mpsc::Receiver<Option<PathBuf>> {
    let title_arg = format!("--title={title_str}");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let chosen = Command::new("zenity")
            .args([
                "--file-selection",
                &title_arg,
                "--file-filter=VPN & Proxy Configs | *.json *.conf *.txt",
                "--file-filter=All Files | *",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .or_else(|| {
                Command::new("kdialog")
                    .args([
                        "--getopenfilename",
                        ".",
                        "*.json *.conf *.txt|VPN & Proxy Configs",
                    ])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            })
            .and_then(|o| {
                let raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if raw.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(raw))
                }
            });
        let _ = tx.send(chosen);
    });
    rx
}

pub fn spawn_optimize_network(
    _target_host: Option<String>,
    _allow_nic_reset: bool,
) -> std::sync::mpsc::Receiver<Result<super::NetworkOptimizeReport, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = tx.send(Ok(super::NetworkOptimizeReport {
        adapter: None,
        changes: Vec::new(),
        already_optimal: true,
    }));
    rx
}

pub fn spawn_restore_network_defaults() -> std::sync::mpsc::Receiver<Result<String, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = tx.send(Ok("No Windows network overrides to restore on Linux.".to_string()));
    rx
}


