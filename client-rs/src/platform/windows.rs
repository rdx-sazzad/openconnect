use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::FromRawSocket;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Once;
use std::time::Duration;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_SHOWMINNOACTIVE, SW_SHOWNORMAL};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const AUTOSTART_NAME: &str = "OpenConnectPortable";
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut core::ffi::c_void,
        dw_option: u32,
        lp_buffer: *const core::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn K32EnumProcesses(lpid_process: *mut u32, cb: u32, lpcb_needed: *mut u32) -> i32;
}

#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: *mut core::ffi::c_void,
    h_instance: *mut core::ffi::c_void,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_custom_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: *const core::ffi::c_void,
    lp_template_name: *const u16,
    pv_reserved: *mut core::ffi::c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[link(name = "comdlg32")]
extern "system" {
    fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;

    fn SetPerTcpConnectionEStats(
        row: *const MibTcpRowOwnerPid,
        estats_type: u32,
        rw: *const u8,
        rw_version: u32,
        rw_size: u32,
        offset: u32,
    ) -> u32;

    fn GetPerTcpConnectionEStats(
        row: *const MibTcpRowOwnerPid,
        estats_type: u32,
        rw: *mut u8,
        rw_version: u32,
        rw_size: u32,
        ros: *mut u8,
        ros_version: u32,
        ros_size: u32,
        rod: *mut u8,
        rod_version: u32,
        rod_size: u32,
    ) -> u32;
}

#[allow(non_camel_case_types)]
mod ws2 {
    use core::ffi::c_int;

    pub type SOCKET = usize;
    pub const INVALID_SOCKET: SOCKET = !0usize;
    pub const AF_INET: c_int = 2;
    pub const SOCK_STREAM: c_int = 1;
    pub const IPPROTO_IP: c_int = 0;
    pub const IPPROTO_TCP: c_int = 6;
    pub const IP_UNICAST_IF: c_int = 31;
    pub const FIONBIO: u32 = 0x8004_667e;
    pub const SOL_SOCKET: c_int = 0xffff;
    pub const SO_ERROR: c_int = 0x1007;

    #[repr(C)]
    pub struct InAddr {
        pub s_addr: u32,
    }

    #[repr(C)]
    pub struct SockAddrIn {
        pub sin_family: u16,
        pub sin_port: u16,
        pub sin_addr: InAddr,
        pub sin_zero: [u8; 8],
    }

    #[repr(C)]
    pub struct TimeVal {
        pub tv_sec: i32,
        pub tv_usec: i32,
    }

    #[repr(C)]
    pub struct FdSet {
        pub fd_count: u32,
        pub fd_array: [SOCKET; 64],
    }

    #[link(name = "ws2_32")]
    extern "system" {
        pub fn WSAStartup(wVersionRequested: u16, lpWSAData: *mut u8) -> c_int;
        pub fn WSAGetLastError() -> c_int;
        pub fn socket(af: c_int, sock_type: c_int, protocol: c_int) -> SOCKET;
        pub fn closesocket(s: SOCKET) -> c_int;
        pub fn setsockopt(
            s: SOCKET,
            level: c_int,
            optname: c_int,
            optval: *const u8,
            optlen: c_int,
        ) -> c_int;
        pub fn getsockopt(
            s: SOCKET,
            level: c_int,
            optname: c_int,
            optval: *mut u8,
            optlen: *mut c_int,
        ) -> c_int;
        pub fn bind(s: SOCKET, name: *const SockAddrIn, namelen: c_int) -> c_int;
        pub fn connect(s: SOCKET, name: *const SockAddrIn, namelen: c_int) -> c_int;
        pub fn ioctlsocket(s: SOCKET, cmd: u32, argp: *mut u32) -> c_int;
        pub fn select(
            nfds: c_int,
            readfds: *mut FdSet,
            writefds: *mut FdSet,
            exceptfds: *mut FdSet,
            timeout: *const TimeVal,
        ) -> c_int;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

#[repr(C)]
struct TcpEstatsDataRwV0 {
    enable_collection: u8,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct TcpEstatsDataRodV0 {
    data_bytes_out: u64,
    data_segs_out: u64,
    data_bytes_in: u64,
    data_segs_in: u64,
    segs_out: u64,
    segs_in: u64,
    thru_bytes_acked: u64,
    thru_bytes_received: u64,
    coeffs: [u64; 4],
}

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct SockKey {
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
}

pub struct PlatformTrafficState {
    last_socket_bytes: HashMap<SockKey, (u64, u64)>,
    enabled_sockets: HashSet<SockKey>,
    pid_cache: HashMap<u32, String>,
    pid_path_cache: HashMap<u32, String>,
}

impl PlatformTrafficState {
    pub fn new() -> Self {
        Self {
            last_socket_bytes: HashMap::new(),
            enabled_sockets: HashSet::new(),
            pid_cache: HashMap::new(),
            pid_path_cache: HashMap::new(),
        }
    }

    pub fn cached_exe_path(&self, exe_name: &str) -> Option<&str> {
        self.pid_path_cache
            .iter()
            .find_map(|(pid, path)| {
                self.pid_cache
                    .get(pid)
                    .filter(|n| n.eq_ignore_ascii_case(exe_name))
                    .map(|_| path.as_str())
            })
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn relaunch_elevated(connect_after: bool, minimized: bool) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let path: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let mut parts = Vec::new();
    if minimized {
        parts.push("--minimized");
    }
    if connect_after {
        parts.push("--connect");
    }
    parts.push("--no-elevate");
    let mut arg_str = parts.join(" ");
    arg_str.push('\0');
    let params: Vec<u16> = arg_str.encode_utf16().collect();

    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            path.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            if minimized {
                SW_SHOWMINNOACTIVE
            } else {
                SW_SHOWNORMAL
            },
        )
    };
    result as isize > 32
}

fn run_hidden(program: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

pub fn cleanup_stale_engines() -> bool {
    let mut killed_any = false;
    for proc_name in ["openconnect_core.exe", "sing-box.exe", "xray.exe"] {
        if let Ok(out) = Command::new("taskkill")
            .args(["/F", "/IM", proc_name, "/T"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
        {
            if out.success() {
                killed_any = true;
            }
        }
    }
    if killed_any {
        std::thread::sleep(Duration::from_millis(200));
    }
    killed_any
}

/// Assign spawned child engine processes to a process-wide Windows Job Object configured
/// with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so `sing-box.exe`, `openconnect_core.exe`,
/// and `xray.exe` automatically terminate if the GUI crashes or is force-killed.
pub fn attach_child_to_job(child: &std::process::Child) {
    use std::os::windows::io::AsRawHandle;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    static JOB_HANDLE: AtomicIsize = AtomicIsize::new(0);

    let mut job = JOB_HANDLE.load(Ordering::Acquire);
    if job == 0 {
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if !h.is_null() {
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const core::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                let prev = JOB_HANDLE.compare_exchange(
                    0,
                    h as isize,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                job = match prev {
                    Ok(_) => h as isize,
                    Err(existing) => {
                        CloseHandle(h);
                        existing
                    }
                };
            }
        }
    }
    if job != 0 {
        unsafe {
            let proc_handle = child.as_raw_handle() as HANDLE;
            let _ = AssignProcessToJobObject(job as HANDLE, proc_handle);
        }
    }
}

pub fn set_system_proxy(enable: bool, server: &str) {
    let d_val = if enable { "1" } else { "0" };
    let _ = run_hidden(
        "reg",
        &[
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            d_val,
            "/f",
        ],
    );

    if enable && !server.is_empty() {
        // Strip scheme prefixes (e.g. `http://`) so Windows WinINET/WinHTTP, Brave, Chrome,
        // curl, Go, and Python all treat `host:port` uniformly for HTTP + HTTPS.
        let clean_server = server
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        let _ = run_hidden(
            "reg",
            &[
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                clean_server,
                "/f",
            ],
        );
        let _ = run_hidden(
            "reg",
            &[
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>",
                "/f",
            ],
        );
    }

    unsafe {
        // INTERNET_OPTION_SETTINGS_CHANGED = 39, INTERNET_OPTION_REFRESH = 37
        InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null(), 0);
    }
}

pub fn sync_auto_start(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let tr = format!("\"{}\" --minimized", exe.display());

        let task_res = run_hidden(
            "schtasks",
            &[
                "/Create",
                "/TN",
                AUTOSTART_NAME,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
                "/TR",
                &tr,
            ],
        );

        if let Ok(out) = task_res {
            if out.status.success() {
                let _ = run_hidden("reg", &["delete", RUN_KEY, "/v", AUTOSTART_NAME, "/f"]);
                return Ok(());
            }
        }

        if let Ok(q) = run_hidden("schtasks", &["/Query", "/TN", AUTOSTART_NAME]) {
            if q.status.success() {
                return Err(
                    "Auto-start task exists with administrator privileges; restart as Admin to update it."
                        .into(),
                );
            }
        }

        let reg_out = run_hidden(
            "reg",
            &[
                "add",
                RUN_KEY,
                "/v",
                AUTOSTART_NAME,
                "/t",
                "REG_SZ",
                "/d",
                &tr,
                "/f",
            ],
        )
        .map_err(|e| e.to_string())?;
        if reg_out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&reg_out.stderr).trim().to_string();
            Err(if err.is_empty() {
                "Failed to register Windows startup entry.".into()
            } else {
                err
            })
        }
    } else {
        let _ = run_hidden("reg", &["delete", RUN_KEY, "/v", AUTOSTART_NAME, "/f"]);
        let _ = run_hidden("schtasks", &["/Delete", "/TN", AUTOSTART_NAME, "/F"]);
        if let Ok(q) = run_hidden("schtasks", &["/Query", "/TN", AUTOSTART_NAME]) {
            if q.status.success() {
                return Err(
                    "Run as Administrator to remove the elevated Windows startup task.".into(),
                );
            }
        }
        Ok(())
    }
}

pub fn open_folder(path: &Path) {
    let mut cmd = Command::new("explorer");
    cmd.arg(path);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.spawn();
}

pub fn reveal_file(path: &Path) {
    let mut cmd = Command::new("explorer");
    cmd.arg(format!("/select,{}", path.display()));
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.spawn();
}

pub fn resolve_process_exe_path(exe_name: &str) -> Option<PathBuf> {
    let target = exe_name.trim();
    if target.is_empty() {
        return None;
    }
    let direct = PathBuf::from(target);
    if direct.is_absolute() && direct.exists() {
        return Some(direct);
    }

    // Check active TCP table PIDs first using QueryFullProcessImageNameW
    let rows = read_tcp_rows();
    let mut checked_pids = HashSet::new();
    for row in rows {
        let pid = row.owning_pid;
        if pid == 0 || pid == 4 || !checked_pids.insert(pid) {
            continue;
        }
        if let Some((name, Some(full))) = query_pid_name_and_path(pid) {
            if name.eq_ignore_ascii_case(target) {
                let pb = PathBuf::from(full);
                if pb.exists() {
                    return Some(pb);
                }
            }
        }
    }

    // Fallback: ask `where.exe`
    if let Ok(out) = run_hidden("where", &[target]) {
        if out.status.success() {
            if let Some(first) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let pb = PathBuf::from(first.trim());
                if pb.exists() {
                    return Some(pb);
                }
            }
        }
    }
    None
}

fn ensure_wsa() {
    static INIT: Once = Once::new();
    INIT.call_once(|| unsafe {
        let mut buf = [0u8; 512];
        let _ = ws2::WSAStartup(0x0202, buf.as_mut_ptr());
    });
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
    ensure_wsa();

    unsafe {
        let sock = ws2::socket(ws2::AF_INET, ws2::SOCK_STREAM, ws2::IPPROTO_TCP);
        if sock == ws2::INVALID_SOCKET {
            return Err(std::io::Error::from_raw_os_error(ws2::WSAGetLastError()));
        }

        let res: std::io::Result<TcpStream> = (|| {
            if let Some(if_str) = iface {
                if let Ok(if_idx) = if_str.trim().parse::<u32>() {
                    if if_idx > 0 {
                        // Windows IP_UNICAST_IF expects the interface index in network byte order.
                        let be_idx = if_idx.to_be();
                        let rc = ws2::setsockopt(
                            sock,
                            ws2::IPPROTO_IP,
                            ws2::IP_UNICAST_IF,
                            &be_idx as *const u32 as *const u8,
                            std::mem::size_of::<u32>() as i32,
                        );
                        if rc != 0 {
                            return Err(std::io::Error::from_raw_os_error(ws2::WSAGetLastError()));
                        }
                    }
                }
            }

            if let Some(IpAddr::V4(lip)) = bind_ip {
                let local_sa = ws2::SockAddrIn {
                    sin_family: ws2::AF_INET as u16,
                    sin_port: 0,
                    sin_addr: ws2::InAddr {
                        s_addr: u32::from_ne_bytes(lip.octets()),
                    },
                    sin_zero: [0; 8],
                };
                if ws2::bind(sock, &local_sa, std::mem::size_of::<ws2::SockAddrIn>() as i32) != 0 {
                    return Err(std::io::Error::from_raw_os_error(ws2::WSAGetLastError()));
                }
            }

            let mut nonblock: u32 = 1;
            let _ = ws2::ioctlsocket(sock, ws2::FIONBIO, &mut nonblock);

            let dst_sa = ws2::SockAddrIn {
                sin_family: ws2::AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: ws2::InAddr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            let rc = ws2::connect(sock, &dst_sa, std::mem::size_of::<ws2::SockAddrIn>() as i32);
            if rc != 0 {
                let err = ws2::WSAGetLastError();
                const WSAEWOULDBLOCK: i32 = 10035;
                if err != WSAEWOULDBLOCK {
                    return Err(std::io::Error::from_raw_os_error(err));
                }

                let mut write_set = ws2::FdSet {
                    fd_count: 1,
                    fd_array: [0; 64],
                };
                write_set.fd_array[0] = sock;
                let mut err_set = ws2::FdSet {
                    fd_count: 1,
                    fd_array: [0; 64],
                };
                err_set.fd_array[0] = sock;
                let tv = ws2::TimeVal {
                    tv_sec: timeout.as_secs() as i32,
                    tv_usec: timeout.subsec_micros() as i32,
                };
                let sel = ws2::select(
                    0,
                    std::ptr::null_mut(),
                    &mut write_set,
                    &mut err_set,
                    &tv,
                );
                if sel <= 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "bound TCP connect timed out",
                    ));
                }
                let mut so_err: i32 = 0;
                let mut opt_len = std::mem::size_of::<i32>() as i32;
                ws2::getsockopt(
                    sock,
                    ws2::SOL_SOCKET,
                    ws2::SO_ERROR,
                    &mut so_err as *mut i32 as *mut u8,
                    &mut opt_len,
                );
                if so_err != 0 {
                    return Err(std::io::Error::from_raw_os_error(so_err));
                }
            }

            let mut block: u32 = 0;
            let _ = ws2::ioctlsocket(sock, ws2::FIONBIO, &mut block);
            Ok(TcpStream::from_raw_socket(sock as u64))
        })();

        if res.is_err() {
            ws2::closesocket(sock);
        }
        res
    }
}

fn read_tcp_rows() -> Vec<MibTcpRowOwnerPid> {
    let mut size: u32 = 64 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    unsafe {
        let mut ret = GetExtendedTcpTable(
            buf.as_mut_ptr(),
            &mut size,
            0,
            2, // AF_INET
            5, // TCP_TABLE_OWNER_PID_ALL
            0,
        );
        if ret == 122 {
            buf.resize(size as usize + 4096, 0);
            ret = GetExtendedTcpTable(buf.as_mut_ptr(), &mut size, 0, 2, 5, 0);
        }
        if ret != 0 || size < 4 {
            return Vec::new();
        }
        let num_entries = *(buf.as_ptr() as *const u32) as usize;
        let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
        if buf.len() < 4 + num_entries * row_size {
            return Vec::new();
        }
        let rows_ptr = buf.as_ptr().add(4) as *const MibTcpRowOwnerPid;
        let mut out = Vec::with_capacity(num_entries);
        for i in 0..num_entries {
            out.push(*rows_ptr.add(i));
        }
        out
    }
}

fn query_pid_name_and_path(pid: u32) -> Option<(String, Option<String>)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok != 0 && len > 0 {
            let s = std::ffi::OsString::from_wide(&buf[..len as usize]);
            let full = s.to_string_lossy().to_string();
            let short = Path::new(&full)
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or_else(|| full.clone());
            Some((short, Some(full)))
        } else {
            None
        }
    }
}

fn get_process_name(pid: u32, state: &mut PlatformTrafficState) -> String {
    if pid == 0 {
        return "System Idle".to_string();
    }
    if pid == 4 {
        return "System".to_string();
    }
    if let Some(name) = state.pid_cache.get(&pid) {
        return name.clone();
    }

    let (name, full_path) = match query_pid_name_and_path(pid) {
        Some((short, full)) => (short, full),
        None => (format!("pid:{pid}"), None),
    };
    state.pid_cache.insert(pid, name.clone());
    if let Some(p) = full_path {
        state.pid_path_cache.insert(pid, p);
    }
    name
}

pub fn sample_process_traffic(
    total_dtx: u64,
    total_drx: u64,
    state: &mut PlatformTrafficState,
) -> Vec<(String, u64, u64)> {
    let rows = read_tcp_rows();
    let mut active_keys = HashSet::new();
    let mut app_deltas: HashMap<String, (u64, u64)> = HashMap::new();

    unsafe {
        for row in rows {
            if row.state != 2 {
                let remote_ip = u32::from_be(row.remote_addr);
                if (remote_ip >> 24) == 127 || remote_ip == 0 {
                    continue;
                }

                let key = SockKey {
                    local_addr: row.local_addr,
                    local_port: row.local_port,
                    remote_addr: row.remote_addr,
                    remote_port: row.remote_port,
                };
                active_keys.insert(key);

                let pid = row.owning_pid;
                if !state.enabled_sockets.contains(&key) {
                    let rw = TcpEstatsDataRwV0 {
                        enable_collection: 1,
                    };
                    let _ = SetPerTcpConnectionEStats(
                        &row,
                        1,
                        &rw as *const _ as *const u8,
                        0,
                        std::mem::size_of::<TcpEstatsDataRwV0>() as u32,
                        0,
                    );
                    state.enabled_sockets.insert(key);
                }

                let mut rod = TcpEstatsDataRodV0::default();
                let res = GetPerTcpConnectionEStats(
                    &row,
                    1,
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null_mut(),
                    0,
                    0,
                    &mut rod as *mut _ as *mut u8,
                    0,
                    std::mem::size_of::<TcpEstatsDataRodV0>() as u32,
                );

                if res == 0 {
                    let cur_out = rod.data_bytes_out;
                    let cur_in = rod.data_bytes_in;
                    if let Some(&(prev_out, prev_in)) = state.last_socket_bytes.get(&key) {
                        let dtx = cur_out.saturating_sub(prev_out);
                        let drx = cur_in.saturating_sub(prev_in);
                        if dtx > 0 || drx > 0 {
                            let exe = get_process_name(pid, state);
                            let entry = app_deltas.entry(exe).or_insert((0, 0));
                            entry.0 += dtx;
                            entry.1 += drx;
                        }
                    }
                    state.last_socket_bytes.insert(key, (cur_out, cur_in));
                }
            }
        }
    }

    state.last_socket_bytes.retain(|k, _| active_keys.contains(k));
    state.enabled_sockets.retain(|k| active_keys.contains(k));

    let sum_tx: u64 = app_deltas.values().map(|(tx, _)| *tx).sum();
    let sum_rx: u64 = app_deltas.values().map(|(_, rx)| *rx).sum();

    let rem_tx = total_dtx.saturating_sub(sum_tx);
    let rem_rx = total_drx.saturating_sub(sum_rx);

    if rem_tx > 0 || rem_rx > 0 {
        let entry = app_deltas
            .entry("System / Network".to_string())
            .or_insert((0, 0));
        entry.0 += rem_tx;
        entry.1 += rem_rx;
    }

    let mut out: Vec<(String, u64, u64)> = app_deltas
        .into_iter()
        .filter(|(_, (tx, rx))| *tx > 0 || *rx > 0)
        .map(|(exe, (tx, rx))| (exe, tx, rx))
        .collect();
    out.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)));
    out
}

#[allow(dead_code)]
pub fn list_running_applications() -> Vec<(String, Option<String>)> {
    let mut pids: Vec<u32> = vec![0u32; 2048];
    let mut needed: u32 = 0;

    loop {
        let cb = (pids.len() * std::mem::size_of::<u32>()) as u32;
        let ok = unsafe { K32EnumProcesses(pids.as_mut_ptr(), cb, &mut needed) };
        if ok == 0 {
            pids.clear();
            break;
        }
        let returned = (needed as usize) / std::mem::size_of::<u32>();
        if returned < pids.len() || pids.len() >= 16384 {
            pids.truncate(returned.min(pids.len()));
            break;
        }
        pids.resize(pids.len() * 2, 0);
    }

    let mut seen_pids: HashSet<u32> = pids.into_iter().collect();
    for row in read_tcp_rows() {
        seen_pids.insert(row.owning_pid);
    }

    let mut by_key: HashMap<String, (String, Option<String>)> = HashMap::new();
    for pid in seen_pids {
        if pid == 0 || pid == 4 {
            continue;
        }
        if let Some((display_name, full_path)) = query_pid_name_and_path(pid) {
            if crate::policy::is_internal_vpn_process(&display_name) {
                continue;
            }
            let lower = display_name.trim().to_ascii_lowercase();
            if lower.is_empty()
                || matches!(
                    lower.as_str(),
                    "system" | "system idle" | "registry" | "memory compression"
                )
            {
                continue;
            }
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
    }

    let mut apps: Vec<(String, Option<String>)> = by_key.into_values().collect();
    apps.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    apps
}

#[allow(dead_code)]
pub fn spawn_pick_executable_dialog() -> std::sync::mpsc::Receiver<Option<(String, PathBuf)>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;

        let filter: Vec<u16> = "Executable Files (*.exe)\0*.exe\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title: Vec<u16> = "Select Application\0".encode_utf16().collect();
        let mut file_buf = vec![0u16; 4096];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: std::ptr::null_mut(),
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_custom_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title.as_ptr(),
            flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let result = unsafe { GetOpenFileNameW(&mut ofn) };
        if result != 0 {
            let end = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            let path_os = std::ffi::OsString::from_wide(&file_buf[..end]);
            let pb = PathBuf::from(path_os);
            let basename = pb
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or_default();
            if !basename.is_empty() {
                let _ = tx.send(Some((basename, pb)));
                return;
            }
        }
        let _ = tx.send(None);
    });
    rx
}

/// Native Windows file picker supporting single or multiple `.json` / `.conf` / `.txt` selection.
pub fn spawn_pick_config_files_dialog() -> std::sync::mpsc::Receiver<Vec<PathBuf>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
        const OFN_ALLOWMULTISELECT: u32 = 0x0000_0200;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
        const OFN_EXPLORER: u32 = 0x0008_0000;

        let filter: Vec<u16> = concat!(
            "VPN & Proxy Configs (*.json;*.conf;*.txt)\0*.json;*.conf;*.txt\0",
            "JSON Configs (*.json)\0*.json\0",
            "WireGuard Configs (*.conf)\0*.conf\0",
            "Share Links (*.txt)\0*.txt\0",
            "All Files (*.*)\0*.*\0\0"
        )
        .encode_utf16()
        .collect();
        let title: Vec<u16> = "Select Config File(s)\0".encode_utf16().collect();
        let mut file_buf = vec![0u16; 32768];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: std::ptr::null_mut(),
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_custom_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title.as_ptr(),
            flags: OFN_FILEMUSTEXIST
                | OFN_PATHMUSTEXIST
                | OFN_NOCHANGEDIR
                | OFN_ALLOWMULTISELECT
                | OFN_EXPLORER,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let mut paths = Vec::new();
        let result = unsafe { GetOpenFileNameW(&mut ofn) };
        if result != 0 {
            // Double-NUL terminated list:
            // - Single selection: ["C:\path\file.json"]
            // - Multi selection:  ["C:\path", "file1.json", "file2.json"]
            let mut parts: Vec<std::ffi::OsString> = Vec::new();
            let mut start = 0;
            while start < file_buf.len() {
                if file_buf[start] == 0 {
                    break;
                }
                let end = file_buf[start..]
                    .iter()
                    .position(|&c| c == 0)
                    .map(|p| start + p)
                    .unwrap_or(file_buf.len());
                parts.push(std::ffi::OsString::from_wide(&file_buf[start..end]));
                start = end + 1;
            }
            if parts.len() == 1 {
                paths.push(PathBuf::from(&parts[0]));
            } else if parts.len() > 1 {
                let dir = PathBuf::from(&parts[0]);
                for name in &parts[1..] {
                    paths.push(dir.join(name));
                }
            }
        }
        let _ = tx.send(paths);
    });
    rx
}

/// Native Windows single config file picker (`.json`, `.conf`, `.txt`).
pub fn spawn_pick_single_config_file_dialog(
    title_str: &str,
) -> std::sync::mpsc::Receiver<Option<PathBuf>> {
    let title_owned = format!("{title_str}\0");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;

        let filter: Vec<u16> = concat!(
            "VPN & Proxy Configs (*.json;*.conf;*.txt)\0*.json;*.conf;*.txt\0",
            "JSON Configs (*.json)\0*.json\0",
            "WireGuard Configs (*.conf)\0*.conf\0",
            "Share Links (*.txt)\0*.txt\0",
            "All Files (*.*)\0*.*\0\0"
        )
        .encode_utf16()
        .collect();
        let title: Vec<u16> = title_owned.encode_utf16().collect();
        let mut file_buf = vec![0u16; 4096];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: std::ptr::null_mut(),
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_custom_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title.as_ptr(),
            flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let result = unsafe { GetOpenFileNameW(&mut ofn) };
        if result != 0 {
            let end = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            let pb = PathBuf::from(std::ffi::OsString::from_wide(&file_buf[..end]));
            if pb.exists() {
                let _ = tx.send(Some(pb));
                return;
            }
        }
        let _ = tx.send(None);
    });
    rx
}

/// Returns `(adapter_name, ipv4_ip, current_mtu, is_wifi, vpn_default_route_active)`.
/// Uses `HardwareInterface -eq $true` (same as `Get-NetAdapter -Physical`) so ALL virtual/VPN/VM
/// adapters (Wintun, WireGuard, Tailscale, WARP, Hyper-V, WSL, VMware, VirtualBox, OpenVPN) are ignored.
fn detect_primary_physical_adapter() -> Option<(String, String, u32, bool, bool)> {
    let ps = r#"
$routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Sort-Object RouteMetric, InterfaceMetric
$vpnActive = '0'
$firstRoute = $routes | Select-Object -First 1
if ($firstRoute) {
  $fa = Get-NetAdapter -InterfaceIndex $firstRoute.InterfaceIndex -ErrorAction SilentlyContinue
  if ($fa -and (-not $fa.HardwareInterface -or $fa.InterfaceDescription -match 'Wintun|sing-tun|OpenConnect|WireGuard|TAP|TUN|Tailscale|ZeroTier|WARP|OpenVPN|AnyConnect|NordLynx')) {
    $vpnActive = '1'
  }
}
$cand = $routes | ForEach-Object {
    $a = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
    if ($a -and $a.Status -eq 'Up' -and $a.HardwareInterface -eq $true -and $a.InterfaceDescription -notmatch 'Wintun|sing-tun|OpenConnect|WireGuard|TAP|Hyper-V|Virtual|Loopback|OpenVPN|Bluetooth') {
      $ip = (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
      $mtu = (Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).NlMtu
      $wifi = if ($a.PhysicalMediaType -match '802\.11|Wireless' -or $a.MediaType -match '802\.11' -or $a.Name -match 'Wi-Fi|WLAN|Wireless' -or $a.InterfaceDescription -match 'Wi-Fi|Wireless|802\.11') { '1' } else { '0' }
      if ($ip -and $mtu) { "$($a.Name)|$ip|$mtu|$wifi|$vpnActive" }
    }
  } | Select-Object -First 1
if (-not $cand) {
  $a = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
    $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Bluetooth|Virtual|Loopback'
  } | Select-Object -First 1
  if ($a) {
    $ip = (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
    $mtu = (Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).NlMtu
    $wifi = if ($a.PhysicalMediaType -match '802\.11|Wireless' -or $a.MediaType -match '802\.11' -or $a.Name -match 'Wi-Fi|WLAN|Wireless' -or $a.InterfaceDescription -match 'Wi-Fi|Wireless|802\.11') { '1' } else { '0' }
    if ($ip -and $mtu) { $cand = "$($a.Name)|$ip|$mtu|$wifi|$vpnActive" }
  }
}
Write-Output $cand
"#;
    let out = run_hidden("powershell", &["-NoProfile", "-Command", ps]).ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let line = txt.lines().map(str::trim).find(|l| l.contains('|'))?;
    let mut parts = line.splitn(5, '|');
    let name = parts.next()?.trim().to_string();
    let ip = parts.next()?.trim().to_string();
    let mtu = parts.next()?.trim().parse::<u32>().ok()?;
    let is_wifi = parts.next().map(|s| s.trim() == "1").unwrap_or(false);
    let vpn_active = parts.next().map(|s| s.trim() == "1").unwrap_or(false);
    if name.is_empty() || ip.is_empty() {
        None
    } else {
        Some((name, ip, mtu, is_wifi, vpn_active))
    }
}

/// Locale-independent parser for `powercfg /q` output: extracts the last two `0xXXXXXXXX`
/// values (AC power setting index, DC power setting index) regardless of Windows display language.
fn parse_powercfg_ac_dc_hex(output: &str) -> Option<(u32, u32)> {
    let mut hex_vals: Vec<u32> = Vec::new();
    for line in output.lines() {
        if let Some(tok) = line.split_whitespace().last() {
            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                if hex.len() == 8 {
                    if let Ok(v) = u32::from_str_radix(hex, 16) {
                        hex_vals.push(v);
                    }
                }
            }
        }
    }
    if hex_vals.len() >= 2 {
        let n = hex_vals.len();
        Some((hex_vals[n - 2], hex_vals[n - 1]))
    } else {
        None
    }
}

fn resolve_ipv4_probe_target(host_hint: Option<&str>) -> String {
    use std::net::ToSocketAddrs;
    if let Some(raw) = host_hint {
        let host = raw
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim();
        if !host.is_empty() && host != "xray-json" && host != "127.0.0.1" && host != "localhost" {
            if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                return ip.to_string();
            }
            if let Ok(addrs) = (host, 443u16).to_socket_addrs() {
                for addr in addrs {
                    if let IpAddr::V4(v4) = addr.ip() {
                        return v4.to_string();
                    }
                }
            }
        }
    }
    "1.1.1.1".to_string()
}

fn ping_df_succeeds(source_ip: &str, target_ip: &str, payload_bytes: u32) -> bool {
    let payload_s = payload_bytes.to_string();
    let Ok(out) = run_hidden(
        "ping",
        &[
            "-S", source_ip, "-f", "-l", &payload_s, "-n", "1", "-w", "650", target_ip,
        ],
    ) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout.contains("TTL=") || stdout.contains("ttl=")
}

/// Detect and fix common Windows VPN / PPPoE throughput bottlenecks safely across all PCs:
/// 1. ISP Path MTU blackhole clamping (only runs when no TUN/VPN default route is active and DF=1 1500B fails)
/// 2. Windows TCP PMTUD Black-Hole Detection (`EnablePMTUBHDetect = 1`)
/// 3. Wi-Fi Receive Segment Coalescing (`Disable-NetAdapterRsc`, strictly Wi-Fi only — Ethernet untouched)
/// 4. Windows Wireless Power Mode (AC only in auto mode; AC + Battery + adapter Power Saving on manual click)
pub fn spawn_optimize_network(
    target_host: Option<String>,
    allow_nic_reset: bool,
) -> std::sync::mpsc::Receiver<Result<super::NetworkOptimizeReport, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if !is_elevated() {
            let _ = tx.send(Err(
                "Administrator privileges are required to optimize Windows network settings."
                    .to_string(),
            ));
            return;
        }

        let mut report = super::NetworkOptimizeReport::default();
        let mut active_is_wifi = false;

        // 1. Detect active physical uplink adapter (Wi-Fi / Ethernet)
        if let Some((iface, local_ip, current_mtu, is_wifi, vpn_route_active)) =
            detect_primary_physical_adapter()
        {
            active_is_wifi = is_wifi;
            report.adapter = Some(iface.clone());

            // 1a. Live Path MTU probe using DF=1 pings bound to the physical adapter IP.
            //     Skip when a TUN/VPN default route is active so the virtual adapter's 1400 MTU
            //     never causes a false physical NIC MTU clamp on a healthy 1500-MTU connection.
            if !vpn_route_active {
                let probe_target = resolve_ipv4_probe_target(target_host.as_deref());
                let baseline_ok = ping_df_succeeds(&local_ip, &probe_target, 32);
                if baseline_ok && !ping_df_succeeds(&local_ip, &probe_target, 1472) {
                    let mut discovered_mtu = None;
                    for payload in [1464u32, 1452, 1432, 1412, 1372] {
                        if ping_df_succeeds(&local_ip, &probe_target, payload) {
                            discovered_mtu = Some(payload + 28);
                            break;
                        }
                    }
                    if let Some(path_mtu) = discovered_mtu {
                        // Leave 20B safety margin for PPPoE/MPLS/VLAN fluctuations
                        let safe_mtu = path_mtu.saturating_sub(20).clamp(1360, 1480);
                        if current_mtu > safe_mtu {
                            let mtu_arg = format!("mtu={safe_mtu}");
                            if let Ok(out) = run_hidden(
                                "netsh",
                                &[
                                    "interface",
                                    "ipv4",
                                    "set",
                                    "subinterface",
                                    &iface,
                                    &mtu_arg,
                                    "store=persistent",
                                ],
                            ) {
                                if out.status.success() {
                                    report.changes.push(format!(
                                        "{iface} MTU {current_mtu} -> {safe_mtu} (ISP path MTU {path_mtu})"
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            // 1b. Disable Receive Segment Coalescing (RSC) on Wi-Fi adapters only
            //     (leaves wired multi-gigabit Ethernet desktops untouched).
            let safe_iface = iface.replace('\'', "''");
            if is_wifi {
                let rsc_ps = format!(
                    "$r = Get-NetAdapterRsc -Name '{safe_iface}' -ErrorAction SilentlyContinue; \
                     if ($r -and ($r.IPv4Enabled -or $r.IPv6Enabled)) {{ \
                       Disable-NetAdapterRsc -Name '{safe_iface}' -ErrorAction SilentlyContinue; \
                       Write-Output 'DISABLED' \
                     }}"
                );
                if let Ok(out) = run_hidden("powershell", &["-NoProfile", "-Command", &rsc_ps]) {
                    if String::from_utf8_lossy(&out.stdout).contains("DISABLED") {
                        report.changes.push(format!("Disabled Wi-Fi RSC on {iface}"));
                    }
                }
            }

            // 1c. Optionally disable Wi-Fi driver Power Saving (only when user clicks manually,
            //     because changing an advanced NIC property briefly reconnects Wi-Fi for ~2s).
            if allow_nic_reset && is_wifi {
                let ps_nic = format!(
                    "$p = Get-NetAdapterAdvancedProperty -Name '{safe_iface}' -DisplayName 'Power Saving' -ErrorAction SilentlyContinue; \
                     if ($p -and $p.DisplayValue -ne 'Disabled') {{ \
                       Set-NetAdapterAdvancedProperty -Name '{safe_iface}' -DisplayName 'Power Saving' -DisplayValue 'Disabled' -ErrorAction SilentlyContinue; \
                       Write-Output 'UPDATED' \
                     }}"
                );
                if let Ok(out) = run_hidden("powershell", &["-NoProfile", "-Command", &ps_nic]) {
                    if String::from_utf8_lossy(&out.stdout).contains("UPDATED") {
                        report
                            .changes
                            .push(format!("Disabled Wi-Fi Power Saving on {iface}"));
                    }
                }
            }
        }

        // 2. Enable Windows TCP PMTUD Black-Hole Detection
        let pmtud_key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
        let already_bh = run_hidden("reg", &["query", pmtud_key, "/v", "EnablePMTUBHDetect"])
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                o.status.success() && s.contains("0x1")
            })
            .unwrap_or(false);
        if !already_bh {
            if let Ok(out) = run_hidden(
                "reg",
                &[
                    "add",
                    pmtud_key,
                    "/v",
                    "EnablePMTUBHDetect",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
            ) {
                if out.status.success() {
                    report
                        .changes
                        .push("Enabled TCP PMTUD black-hole detection".to_string());
                }
            }
        }

        // 3. Set Windows Wireless Adapter Power Mode to Maximum Performance
        //    - Auto mode (`allow_nic_reset == false`): AC (plugged in) only so laptop battery life is preserved.
        //    - Manual mode (`allow_nic_reset == true`): both AC and Battery (DC).
        if active_is_wifi {
            let wlan_sub = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1";
            let wlan_set = "12bbebe6-58d6-4636-95bb-3217ef867c1a";
            let (ac_needs, dc_needs) =
                run_hidden("powercfg", &["/q", "SCHEME_CURRENT", wlan_sub, wlan_set])
                    .ok()
                    .and_then(|o| {
                        let s = String::from_utf8_lossy(&o.stdout);
                        parse_powercfg_ac_dc_hex(&s).map(|(ac, dc)| (ac != 0, dc != 0))
                    })
                    .unwrap_or((false, false));

            let apply_dc = allow_nic_reset && dc_needs;
            if ac_needs || apply_dc {
                if ac_needs {
                    let _ = run_hidden(
                        "powercfg",
                        &["/setacvalueindex", "SCHEME_CURRENT", wlan_sub, wlan_set, "0"],
                    );
                }
                if apply_dc {
                    let _ = run_hidden(
                        "powercfg",
                        &["/setdcvalueindex", "SCHEME_CURRENT", wlan_sub, wlan_set, "0"],
                    );
                }
                let _ = run_hidden("powercfg", &["/setactive", "SCHEME_CURRENT"]);
                report.changes.push(if apply_dc {
                    "Set Wireless power mode to Max Performance (AC & Battery)".to_string()
                } else {
                    "Set Wireless power mode to Max Performance (AC)".to_string()
                });
            }
        }

        report.already_optimal = report.changes.is_empty();
        let _ = tx.send(Ok(report));
    });
    rx
}

/// Restore Windows active physical adapter MTU (1500), Wi-Fi RSC (enabled),
/// Wi-Fi Power Saving / wireless DC power mode, and PMTUD default.
pub fn spawn_restore_network_defaults() -> std::sync::mpsc::Receiver<Result<String, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if !is_elevated() {
            let _ = tx.send(Err(
                "Administrator privileges are required to restore Windows network defaults."
                    .to_string(),
            ));
            return;
        }
        let mut restored = Vec::new();
        if let Some((iface, _, _, is_wifi, _)) = detect_primary_physical_adapter() {
            let _ = run_hidden(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    &iface,
                    "mtu=1500",
                    "store=persistent",
                ],
            );
            if is_wifi {
                let safe_iface = iface.replace('\'', "''");
                let ps = format!(
                    "Enable-NetAdapterRsc -Name '{safe_iface}' -ErrorAction SilentlyContinue; \
                     $p = Get-NetAdapterAdvancedProperty -Name '{safe_iface}' -DisplayName 'Power Saving' -ErrorAction SilentlyContinue; \
                     if ($p -and $p.DisplayValue -eq 'Disabled') {{ \
                       Set-NetAdapterAdvancedProperty -Name '{safe_iface}' -DisplayName 'Power Saving' -DisplayValue 'Enabled' -ErrorAction SilentlyContinue \
                     }}"
                );
                let _ = run_hidden("powershell", &["-NoProfile", "-Command", &ps]);
                let wlan_sub = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1";
                let wlan_set = "12bbebe6-58d6-4636-95bb-3217ef867c1a";
                let _ = run_hidden(
                    "powercfg",
                    &["/setdcvalueindex", "SCHEME_CURRENT", wlan_sub, wlan_set, "2"],
                );
                let _ = run_hidden("powercfg", &["/setactive", "SCHEME_CURRENT"]);
                restored.push(format!("{iface} MTU=1500, Wi-Fi RSC & power defaults restored"));
            } else {
                restored.push(format!("{iface} MTU=1500 restored"));
            }
        }
        let _ = run_hidden(
            "reg",
            &[
                "delete",
                r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                "/v",
                "EnablePMTUBHDetect",
                "/f",
            ],
        );
        restored.push("PMTUD default restored".to_string());
        let _ = tx.send(Ok(restored.join("; ")));
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powercfg_parser_works_across_english_and_non_english_locales() {
        let en = "\
            Subgroup GUID: 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1  (Wireless Adapter Settings)\n\
              Power Setting GUID: 12bbebe6-58d6-4636-95bb-3217ef867c1a  (Power Saving Mode)\n\
                Possible Setting Index: 000\n\
                Possible Setting Friendly Name: Maximum Performance\n\
                Possible Setting Index: 002\n\
                Possible Setting Friendly Name: Medium Power Saving\n\
              Current AC Power Setting Index: 0x00000000\n\
              Current DC Power Setting Index: 0x00000002\n";
        assert_eq!(parse_powercfg_ac_dc_hex(en), Some((0, 2)));

        let de = "\
            Untergruppen-GUID: 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1\n\
              Aktueller Index für Wechselstromeinstellung: 0x00000001\n\
              Aktueller Index für Gleichstromeinstellung: 0x00000003\n";
        assert_eq!(parse_powercfg_ac_dc_hex(de), Some((1, 3)));
    }
}

