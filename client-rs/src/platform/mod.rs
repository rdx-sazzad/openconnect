use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
use windows as imp;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
mod fallback {
    use super::*;
    pub type PlatformTrafficState = ();
    pub fn is_elevated() -> bool { false }
    pub fn relaunch_elevated(_c: bool, _m: bool) -> bool { false }
    pub fn cleanup_stale_engines() -> bool { false }
    pub fn attach_child_to_job(_child: &std::process::Child) {}
    pub fn set_system_proxy(_enable: bool, _server: &str) {}
    pub fn sync_auto_start(_enabled: bool) -> Result<(), String> { Ok(()) }
    pub fn open_folder(_path: &Path) {}
    pub fn reveal_file(_path: &Path) {}
    pub fn resolve_process_exe_path(_exe_name: &str) -> Option<PathBuf> { None }
    pub fn list_running_applications() -> Vec<(String, Option<String>)> { Vec::new() }
    pub fn spawn_pick_executable_dialog() -> std::sync::mpsc::Receiver<Option<(String, PathBuf)>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(None);
        rx
    }
    pub fn spawn_pick_config_files_dialog() -> std::sync::mpsc::Receiver<Vec<PathBuf>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(Vec::new());
        rx
    }
    pub fn spawn_pick_single_config_file_dialog(
        _title: &str,
    ) -> std::sync::mpsc::Receiver<Option<PathBuf>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(None);
        rx
    }
    pub fn spawn_optimize_network(
        _target_host: Option<String>,
        _allow_nic_reset: bool,
    ) -> std::sync::mpsc::Receiver<Result<NetworkOptimizeReport, String>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(Ok(NetworkOptimizeReport {
            adapter: None,
            changes: Vec::new(),
            already_optimal: true,
        }));
        rx
    }
    pub fn spawn_restore_network_defaults() -> std::sync::mpsc::Receiver<Result<String, String>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(Ok("No platform network overrides to restore.".to_string()));
        rx
    }
    pub fn connect_tcp_bound(
        target: SocketAddr,
        timeout: Duration,
        _iface: Option<&str>,
        _bind_ip: Option<IpAddr>,
    ) -> std::io::Result<TcpStream> {
        TcpStream::connect_timeout(&target, timeout)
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
}
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
use fallback as imp;

pub use imp::PlatformTrafficState;

#[derive(Clone, Debug, Default)]
pub struct NetworkOptimizeReport {
    pub adapter: Option<String>,
    pub changes: Vec<String>,
    pub already_optimal: bool,
}

pub fn openconnect_binary_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "openconnect_core.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "openconnect"
    }
}

pub fn singbox_binary_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "sing-box.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "sing-box"
    }
}

pub fn xray_binary_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "xray.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "xray"
    }
}

pub fn vpnc_script_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "vpnc-script.js"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "vpnc-script"
    }
}

pub fn is_elevated() -> bool {
    imp::is_elevated()
}

pub fn relaunch_elevated(connect_after: bool, minimized: bool) -> bool {
    imp::relaunch_elevated(connect_after, minimized)
}

pub fn cleanup_stale_engines() -> bool {
    imp::cleanup_stale_engines()
}

pub fn attach_child_to_job(child: &std::process::Child) {
    imp::attach_child_to_job(child);
}

pub fn set_system_proxy(enable: bool, server: &str) {
    imp::set_system_proxy(enable, server);
}

pub fn sync_auto_start(enabled: bool) -> Result<(), String> {
    imp::sync_auto_start(enabled)
}

pub fn open_folder(path: &Path) {
    imp::open_folder(path);
}

pub fn reveal_file(path: &Path) {
    imp::reveal_file(path);
}

pub fn resolve_process_exe_path(exe_name: &str) -> Option<PathBuf> {
    imp::resolve_process_exe_path(exe_name)
}

pub fn connect_tcp_bound(
    target: SocketAddr,
    timeout: Duration,
    iface: Option<&str>,
    bind_ip: Option<IpAddr>,
) -> std::io::Result<TcpStream> {
    if iface.is_none() && bind_ip.is_none() {
        return TcpStream::connect_timeout(&target, timeout);
    }
    imp::connect_tcp_bound(target, timeout, iface, bind_ip)
}

pub fn sample_process_traffic(
    total_dtx: u64,
    total_drx: u64,
    state: &mut PlatformTrafficState,
) -> Vec<(String, u64, u64)> {
    imp::sample_process_traffic(total_dtx, total_drx, state)
}

pub fn resolve_process_display_path(exe_name: &str, cached_path: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = cached_path {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    resolve_process_exe_path(exe_name)
}

pub fn list_running_applications() -> Vec<(String, Option<String>)> {
    imp::list_running_applications()
}

pub fn spawn_pick_executable_dialog() -> std::sync::mpsc::Receiver<Option<(String, PathBuf)>> {
    imp::spawn_pick_executable_dialog()
}

pub fn spawn_pick_config_files_dialog() -> std::sync::mpsc::Receiver<Vec<PathBuf>> {
    imp::spawn_pick_config_files_dialog()
}

pub fn spawn_pick_single_config_file_dialog(
    title: &str,
) -> std::sync::mpsc::Receiver<Option<PathBuf>> {
    imp::spawn_pick_single_config_file_dialog(title)
}

pub fn spawn_optimize_network(
    target_host: Option<String>,
    allow_nic_reset: bool,
) -> std::sync::mpsc::Receiver<Result<NetworkOptimizeReport, String>> {
    imp::spawn_optimize_network(target_host, allow_nic_reset)
}

pub fn spawn_restore_network_defaults() -> std::sync::mpsc::Receiver<Result<String, String>> {
    imp::spawn_restore_network_defaults()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_applications_excludes_internal_vpn_binaries() {
        let apps = list_running_applications();
        for (name, _) in &apps {
            assert!(
                !crate::policy::is_internal_vpn_process(name),
                "internal process leaked: {name}"
            );
        }
    }
}

