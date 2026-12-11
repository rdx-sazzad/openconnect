use std::collections::HashMap;
use std::ffi::CString;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const IPPROTO_IP: i32 = 0;
const IP_BOUND_IF: i32 = 25;
const SOL_SOCKET: i32 = 0xffff;
const SO_ERROR: i32 = 0x1007;
const O_NONBLOCK: i32 = 0x0004;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const POLLOUT: i16 = 0x0004;

#[repr(C)]
struct InAddr {
    s_addr: u32,
}

#[repr(C)]
struct SockAddrIn {
    sin_len: u8,
    sin_family: u8,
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
    fn if_nametoindex(ifname: *const core::ffi::c_char) -> u32;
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
    let mut flags = Vec::new();
    if minimized {
        flags.push("--minimized");
    }
    if connect_after {
        flags.push("--connect");
    }
    flags.push("--no-elevate");
    let script = format!(
        "do shell script \"'{}' {} >/dev/null 2>&1 &\" with administrator privileges",
        exe.display(),
        flags.join(" ")
    );
    Command::new("osascript").args(["-e", &script]).spawn().is_ok()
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

fn active_network_service() -> String {
    // 1. Find the real default-route BSD device (e.g. "en0") via `route -n get default`.
    let default_dev = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find_map(|l| l.trim().strip_prefix("interface:").map(|v| v.trim().to_string()))
        });

    // 2. Map that BSD device to its macOS network service name via `networksetup -listallhardwareports`.
    if let Some(ref dev) = default_dev {
        if let Ok(out) = Command::new("networksetup")
            .arg("-listallhardwareports")
            .output()
        {
            let mut last_port: Option<String> = None;
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let trimmed = line.trim();
                if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
                    last_port = Some(port.trim().to_string());
                } else if let Some(d) = trimmed.strip_prefix("Device:") {
                    if d.trim() == dev {
                        if let Some(port_name) = last_port.take() {
                            return port_name;
                        }
                    }
                }
            }
        }
    }

    // 3. Fallback: prefer Wi-Fi if enabled, else first enabled non-bridge service.
    if let Ok(out) = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    {
        let services: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('*'))
            .map(|s| s.to_string())
            .collect();
        if let Some(wifi) = services.iter().find(|s| s.eq_ignore_ascii_case("Wi-Fi")) {
            return wifi.clone();
        }
        if let Some(first) = services
            .iter()
            .find(|s| !s.to_ascii_lowercase().contains("bridge"))
        {
            return first.clone();
        }
        if let Some(first) = services.into_iter().next() {
            return first;
        }
    }
    "Wi-Fi".to_string()
}

pub fn set_system_proxy(enable: bool, server: &str) {
    let service = active_network_service();
    let clean = server
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    if enable {
        if let Some((host, port)) = clean.rsplit_once(':') {
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", &service, host, port])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", &service, "on"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", &service, host, port])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", &service, "on"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", &service, host, port])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", &service, "on"])
                .status();
            let _ = Command::new("networksetup")
                .args([
                    "-setproxybypassdomains",
                    &service,
                    "localhost",
                    "127.0.0.1",
                    "::1",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "*.local",
                ])
                .status();
        }
    } else {
        let _ = Command::new("networksetup")
            .args(["-setsocksfirewallproxystate", &service, "off"])
            .status();
        let _ = Command::new("networksetup")
            .args(["-setwebproxystate", &service, "off"])
            .status();
        let _ = Command::new("networksetup")
            .args(["-setsecurewebproxystate", &service, "off"])
            .status();
    }
}

pub fn sync_auto_start(enabled: bool) -> Result<(), String> {
    let home = std::env::var_os("HOME").ok_or("HOME environment variable missing")?;
    let agents_dir = PathBuf::from(home).join("Library").join("LaunchAgents");
    let plist = agents_dir.join("com.openconnect.client.plist");
    if enabled {
        std::fs::create_dir_all(&agents_dir).map_err(|e| e.to_string())?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.openconnect.client</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>--minimized</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#,
            exe.display()
        );
        std::fs::write(&plist, content).map_err(|e| e.to_string())?;
    } else if plist.exists() {
        let _ = std::fs::remove_file(&plist);
    }
    Ok(())
}

pub fn open_folder(path: &Path) {
    let _ = Command::new("open").arg(path).spawn();
}

pub fn reveal_file(path: &Path) {
    let _ = Command::new("open").args(["-R"]).arg(path).spawn();
}

pub fn resolve_process_exe_path(exe_name: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(exe_name);
    if direct.is_absolute() && direct.exists() {
        return Some(direct);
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
                let idx = if let Ok(n) = dev.trim().parse::<u32>() {
                    n
                } else if let Ok(cstr) = CString::new(dev.trim()) {
                    if_nametoindex(cstr.as_ptr())
                } else {
                    0
                };
                if idx > 0 {
                    let _ = setsockopt(
                        fd,
                        IPPROTO_IP,
                        IP_BOUND_IF,
                        &idx as *const u32 as *const core::ffi::c_void,
                        std::mem::size_of::<u32>() as u32,
                    );
                }
            }
            if let Some(IpAddr::V4(lip)) = bind_ip {
                let sa = SockAddrIn {
                    sin_len: std::mem::size_of::<SockAddrIn>() as u8,
                    sin_family: AF_INET as u8,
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
                sin_len: std::mem::size_of::<SockAddrIn>() as u8,
                sin_family: AF_INET as u8,
                sin_port: v4.port().to_be(),
                sin_addr: InAddr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            let rc = connect(fd, &dst, std::mem::size_of::<SockAddrIn>() as u32);
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(36) {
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
    _state: &mut PlatformTrafficState,
) -> Vec<(String, u64, u64)> {
    if total_dtx > 0 || total_drx > 0 {
        vec![("System / Network".to_string(), total_dtx, total_drx)]
    } else {
        Vec::new()
    }
}

#[allow(dead_code)]
pub fn list_running_applications() -> Vec<(String, Option<String>)> {
    let mut by_key: HashMap<String, (String, Option<String>)> = HashMap::new();
    let Ok(out) = Command::new("ps").args(["-Ao", "comm="]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pb = Path::new(trimmed);
        let Some(display_name) = pb.file_name().map(|f| f.to_string_lossy().to_string()) else {
            continue;
        };
        if display_name.is_empty() || crate::policy::is_internal_vpn_process(&display_name) {
            continue;
        }
        let full_path = if pb.is_absolute() {
            Some(trimmed.to_string())
        } else {
            None
        };
        let key = crate::policy::normalize_app_key(&display_name);
        if key.is_empty() {
            continue;
        }
        match by_key.get_mut(&key) {
            Some(existing) => {
                if existing.1.is_none() && full_path.is_some() {
                    existing.1 = full_path;
                }
            }
            None => {
                by_key.insert(key, (display_name, full_path));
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
        let chosen = Command::new("osascript")
            .args([
                "-e",
                r#"POSIX path of (choose file with prompt "Select Application")"#,
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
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
        let script = r#"
set chosenFiles to choose file with prompt "Select Config File(s)" of type {"json", "conf", "txt"} with multiple selections allowed
set outText to ""
repeat with f in chosenFiles
    set outText to outText & (POSIX path of f) & linefeed
end repeat
return outText
"#;
        let paths = Command::new("osascript")
            .args(["-e", script])
            .output()
            .ok()
            .filter(|o| o.status.success())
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
    let safe_title = title_str.replace('"', "'");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let script = format!(
            r#"POSIX path of (choose file with prompt "{safe_title}" of type {{"json", "conf", "txt"}})"#
        );
        let chosen = Command::new("osascript")
            .args(["-e", &script])
            .output()
            .ok()
            .filter(|o| o.status.success())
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
    let _ = tx.send(Ok("No Windows network overrides to restore on macOS.".to_string()));
    rx
}


