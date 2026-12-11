use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use eframe::egui;
use tray_icon::{
    menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu},
    MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

use crate::icon::{self, IconState};
use crate::store::RoutingMode;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TrayAction {
    Show,
    Toggle,
    ConnectProfile(String),
    SetRoutingMode(RoutingMode),
    PauseAdblock5m,
    Quit,
}

pub struct Tray {
    icon: TrayIcon,
    toggle: MenuItem,
    adblock_pause: MenuItem,
    mode_sys: CheckMenuItem,
    mode_tun: CheckMenuItem,
    mode_both: CheckMenuItem,
    actions: Arc<Mutex<Vec<TrayAction>>>,
    id_map: Arc<Mutex<HashMap<MenuId, TrayAction>>>,
    last_tooltip: String,
    last_state: Option<IconState>,
    last_profiles_sig: Vec<(String, bool)>,
    last_mode: RoutingMode,
    last_adblock_paused: bool,
    #[cfg(windows)]
    tray_hwnd: isize,
}

struct BuiltMenu {
    menu: Menu,
    toggle: MenuItem,
    adblock_pause: MenuItem,
    mode_sys: CheckMenuItem,
    mode_tun: CheckMenuItem,
    mode_both: CheckMenuItem,
    map: HashMap<MenuId, TrayAction>,
}

fn build_tray_menu(
    toggle_label: &str,
    profiles: &[(String, bool)],
    routing_mode: RoutingMode,
    adblock_paused: bool,
) -> Option<BuiltMenu> {
    let menu = Menu::new();
    let mut map = HashMap::new();

    let open = MenuItem::new("Open Dashboard", true, None);
    let toggle = MenuItem::new(toggle_label, true, None);
    map.insert(open.id().clone(), TrayAction::Show);
    map.insert(toggle.id().clone(), TrayAction::Toggle);

    let prof_sub = Submenu::new("Profiles", !profiles.is_empty());
    for (name, is_live) in profiles.iter().take(24) {
        let lbl = if *is_live {
            format!("● {name} (connected)")
        } else {
            name.clone()
        };
        let item = MenuItem::new(&lbl, true, None);
        map.insert(item.id().clone(), TrayAction::ConnectProfile(name.clone()));
        let _ = prof_sub.append(&item);
    }

    let mode_sub = Submenu::new("Routing Mode", true);
    let mode_sys = CheckMenuItem::new(
        "System Proxy",
        true,
        routing_mode == RoutingMode::System,
        None,
    );
    let mode_tun = CheckMenuItem::new(
        "TUN Virtual Adapter",
        true,
        routing_mode == RoutingMode::Tun,
        None,
    );
    let mode_both = CheckMenuItem::new(
        "Both (TUN + System)",
        true,
        routing_mode == RoutingMode::Both,
        None,
    );
    map.insert(
        mode_sys.id().clone(),
        TrayAction::SetRoutingMode(RoutingMode::System),
    );
    map.insert(
        mode_tun.id().clone(),
        TrayAction::SetRoutingMode(RoutingMode::Tun),
    );
    map.insert(
        mode_both.id().clone(),
        TrayAction::SetRoutingMode(RoutingMode::Both),
    );
    let _ = mode_sub.append_items(&[&mode_sys, &mode_tun, &mode_both]);

    let adblock_lbl = if adblock_paused {
        "Resume Adblock"
    } else {
        "Pause Adblock (5m)"
    };
    let adblock_pause = MenuItem::new(adblock_lbl, true, None);
    map.insert(adblock_pause.id().clone(), TrayAction::PauseAdblock5m);

    let quit = MenuItem::new("Quit", true, None);
    map.insert(quit.id().clone(), TrayAction::Quit);

    let sep1 = PredefinedMenuItem::separator();
    let sep2 = PredefinedMenuItem::separator();
    menu.append_items(&[
        &open,
        &toggle,
        &sep1,
        &prof_sub,
        &mode_sub,
        &adblock_pause,
        &sep2,
        &quit,
    ])
    .ok()?;

    Some(BuiltMenu {
        menu,
        toggle,
        adblock_pause,
        mode_sys,
        mode_tun,
        mode_both,
        map,
    })
}

impl Tray {
    pub fn new(ctx: &egui::Context, on_wake: Arc<dyn Fn() + Send + Sync>) -> Option<Self> {
        #[cfg(target_os = "linux")]
        if gtk::init().is_err() {
            return None;
        }
        let built = build_tray_menu("Connect", &[], RoutingMode::System, false)?;
        let id_map = Arc::new(Mutex::new(built.map));
        let actions = Arc::new(Mutex::new(Vec::new()));

        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(built.menu))
            .with_menu_on_left_click(false)
            .with_tooltip("OpenConnect — disconnected")
            .with_icon(
                tray_icon::Icon::from_rgba(
                    icon::rgba_state(64, IconState::Disconnected),
                    64,
                    64,
                )
                .ok()?,
            )
            .build()
            .ok()?;

        let map_ref = id_map.clone();
        let queue = actions.clone();
        let repaint = ctx.clone();
        let wake_menu = on_wake.clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let action = map_ref
                .lock()
                .ok()
                .and_then(|m| m.get(&event.id).cloned());
            if let Some(action) = action {
                if let Ok(mut q) = queue.lock() {
                    q.push(action);
                }
                wake_menu();
                repaint.request_repaint();
            }
        }));

        let queue = actions.clone();
        let repaint = ctx.clone();
        let wake_icon = on_wake;
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                if let Ok(mut q) = queue.lock() {
                    q.push(TrayAction::Show);
                }
                wake_icon();
                repaint.request_repaint();
            }
        }));

        Some(Self {
            icon,
            toggle: built.toggle,
            adblock_pause: built.adblock_pause,
            mode_sys: built.mode_sys,
            mode_tun: built.mode_tun,
            mode_both: built.mode_both,
            actions,
            id_map,
            last_tooltip: String::new(),
            last_state: Some(IconState::Disconnected),
            last_profiles_sig: Vec::new(),
            last_mode: RoutingMode::System,
            last_adblock_paused: false,
            #[cfg(windows)]
            tray_hwnd: find_tray_icon_hwnd(),
        })
    }

    /// Synchronize profile switcher submenu, routing mode checks, and Adblock pause text.
    /// Only rebuilds the native menu when the profile list/connection state actually changes.
    pub fn sync_menu_state(
        &mut self,
        toggle_label: &str,
        profiles: &[(String, bool)],
        routing_mode: RoutingMode,
        adblock_paused: bool,
    ) {
        if profiles != self.last_profiles_sig.as_slice() {
            if let Some(built) =
                build_tray_menu(toggle_label, profiles, routing_mode, adblock_paused)
            {
                if let Ok(mut map) = self.id_map.lock() {
                    *map = built.map;
                }
                self.icon.set_menu(Some(Box::new(built.menu)));
                self.toggle = built.toggle;
                self.adblock_pause = built.adblock_pause;
                self.mode_sys = built.mode_sys;
                self.mode_tun = built.mode_tun;
                self.mode_both = built.mode_both;
                self.last_profiles_sig = profiles.to_vec();
                self.last_mode = routing_mode;
                self.last_adblock_paused = adblock_paused;
                return;
            }
        }

        self.toggle.set_text(toggle_label);
        if routing_mode != self.last_mode {
            self.mode_sys.set_checked(routing_mode == RoutingMode::System);
            self.mode_tun.set_checked(routing_mode == RoutingMode::Tun);
            self.mode_both.set_checked(routing_mode == RoutingMode::Both);
            self.last_mode = routing_mode;
        }
        if adblock_paused != self.last_adblock_paused {
            self.adblock_pause.set_text(if adblock_paused {
                "Resume Adblock"
            } else {
                "Pause Adblock (5m)"
            });
            self.last_adblock_paused = adblock_paused;
        }
    }

    /// Show a Windows tray balloon/toast notification on our existing tray icon.
    /// Returns `true` if Windows accepted the notification update.
    pub fn notify(&self, title: &str, body: &str) -> bool {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::Shell::{
                Shell_NotifyIconW, NIF_INFO, NIIF_ERROR, NIIF_LARGE_ICON, NIM_MODIFY,
                NOTIFYICONDATAW, NOTIFYICONDATAW_0,
            };
            if self.tray_hwnd == 0 {
                return false;
            }
            let hwnd = self.tray_hwnd as HWND;
            let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uFlags = NIF_INFO;
            nid.dwInfoFlags = NIIF_ERROR | NIIF_LARGE_ICON;
            nid.Anonymous = NOTIFYICONDATAW_0 { uTimeout: 8000 };
            copy_wide_trunc(&mut nid.szInfoTitle, title);
            copy_wide_trunc(&mut nid.szInfo, body);

            for uid in [1u32, 2, 0, 3] {
                nid.uID = uid;
                if unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) } != 0 {
                    return true;
                }
            }
            false
        }
        #[cfg(not(windows))]
        {
            let _ = (title, body);
            false
        }
    }

    pub fn drain(&self) -> Vec<TrayAction> {
        #[cfg(target_os = "linux")]
        while gtk::events_pending() {
            gtk::main_iteration_do(false);
        }
        self.actions
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn set_toggle(&self, label: &str) {
        self.toggle.set_text(label);
    }

    pub fn set_tooltip(&mut self, text: &str) {
        if text != self.last_tooltip {
            let _ = self.icon.set_tooltip(Some(text));
            self.last_tooltip = text.to_string();
        }
    }

    pub fn set_state(&mut self, state: IconState) {
        if self.last_state != Some(state) {
            self.last_state = Some(state);
            if let Ok(icon) = tray_icon::Icon::from_rgba(icon::rgba_state(64, state), 64, 64) {
                let _ = self.icon.set_icon(Some(icon));
            }
        }
    }
}

#[cfg(windows)]
fn copy_wide_trunc(dst: &mut [u16], s: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max = dst.len() - 1;
    for (i, unit) in s.encode_utf16().take(max).enumerate() {
        dst[i] = unit;
    }
}

#[cfg(windows)]
fn find_tray_icon_hwnd() -> isize {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{EnumThreadWindows, GetClassNameW};

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let mut buf = [0u16; 64];
        let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len > 0 {
            let name = String::from_utf16_lossy(&buf[..len as usize]);
            if name == "tray_icon_app" {
                let out = lparam as *mut isize;
                unsafe {
                    *out = hwnd as isize;
                }
                return 0;
            }
        }
        1
    }

    let mut found: isize = 0;
    unsafe {
        EnumThreadWindows(
            GetCurrentThreadId(),
            Some(enum_cb),
            (&mut found as *mut isize) as LPARAM,
        );
    }
    found
}
