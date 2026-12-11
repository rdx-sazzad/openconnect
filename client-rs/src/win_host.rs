//! Platform window hosting, single-instance locking, DPI monitor fitting,
//! dark titlebar, and tray wake messaging.

#[cfg(not(windows))]
use std::cell::RefCell;
#[cfg(not(windows))]
use std::rc::Rc;

#[cfg(not(windows))]
use eframe::egui;

use crate::app::AppState;

#[cfg(windows)]
mod single_instance {
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::thread::JoinHandle;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent,
        WaitForSingleObject,
    };

    const MUTEX_NAME: &str = "Local\\OpenConnectPortable_Mutex_v2\0";
    const WAKE_NAME: &str = "Local\\OpenConnectPortable_Wake_v2\0";

    static WAKE_EVENT: AtomicIsize = AtomicIsize::new(0);
    static WAKE_PENDING: AtomicBool = AtomicBool::new(false);
    static WAKE_STOP: AtomicBool = AtomicBool::new(false);
    static WAKE_THREAD: OnceLock<Mutex<Option<JoinHandle<()>>>> = OnceLock::new();
    static GUARD_SLOT: Mutex<Option<SingleInstanceGuard>> = Mutex::new(None);

    pub(crate) struct SingleInstanceGuard {
        mutex: isize,
        wake_event: isize,
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            WAKE_STOP.store(true, Ordering::Release);
            let h = WAKE_EVENT.swap(0, Ordering::SeqCst);
            if h != 0 {
                unsafe {
                    SetEvent(h as HANDLE);
                }
            }
            if let Some(lock) = WAKE_THREAD.get() {
                if let Ok(mut guard) = lock.lock() {
                    if let Some(handle) = guard.take() {
                        let _ = handle.join();
                    }
                }
            }
            unsafe {
                if self.wake_event != 0 {
                    CloseHandle(self.wake_event as HANDLE);
                }
                if self.mutex != 0 {
                    CloseHandle(self.mutex as HANDLE);
                }
            }
        }
    }

    /// Detect if an instance is already running, wake its window (across tray-hide or elevation),
    /// and return `true` so the duplicate launch can exit without prompting UAC.
    pub(crate) fn wake_existing_instance() -> bool {
        use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};

        let mutex_name: Vec<u16> = MUTEX_NAME.encode_utf16().collect();
        let wake_name: Vec<u16> = WAKE_NAME.encode_utf16().collect();

        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
        let err = unsafe { GetLastError() };
        if mutex.is_null() {
            if err == ERROR_ACCESS_DENIED {
                unsafe {
                    let _ = AllowSetForegroundWindow(ASFW_ANY);
                }
                signal_wake(&wake_name);
                super::post_wake_to_existing_msg_window();
                return true;
            }
            return false;
        }
        unsafe {
            CloseHandle(mutex);
        }
        if err == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = AllowSetForegroundWindow(ASFW_ANY);
            }
            signal_wake(&wake_name);
            super::post_wake_to_existing_msg_window();
            return true;
        }
        false
    }

    pub(crate) fn try_acquire_single_instance() -> Option<SingleInstanceGuard> {
        let mutex_name: Vec<u16> = MUTEX_NAME.encode_utf16().collect();
        let wake_name: Vec<u16> = WAKE_NAME.encode_utf16().collect();

        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
        let err = unsafe { GetLastError() };

        if mutex.is_null() {
            if err == ERROR_ACCESS_DENIED {
                signal_wake(&wake_name);
                super::post_wake_to_existing_msg_window();
                return None;
            }
            return Some(SingleInstanceGuard {
                mutex: 0,
                wake_event: 0,
            });
        }

        if err == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(mutex);
            }
            signal_wake(&wake_name);
            super::post_wake_to_existing_msg_window();
            return None;
        }

        let wake_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, wake_name.as_ptr()) };
        if !wake_event.is_null() {
            WAKE_STOP.store(false, Ordering::Release);
            WAKE_EVENT.store(wake_event as isize, Ordering::SeqCst);
        }

        Some(SingleInstanceGuard {
            mutex: mutex as isize,
            wake_event: wake_event as isize,
        })
    }

    pub(crate) fn install_single_instance_guard(guard: SingleInstanceGuard) {
        if let Ok(mut slot) = GUARD_SLOT.lock() {
            *slot = Some(guard);
        }
    }

    pub(crate) fn release_single_instance_guard() {
        if let Ok(mut slot) = GUARD_SLOT.lock() {
            slot.take();
        }
    }

    fn signal_wake(wake_name: &[u16]) {
        unsafe {
            let ev = OpenEventW(EVENT_MODIFY_STATE, 0, wake_name.as_ptr());
            if !ev.is_null() {
                SetEvent(ev);
                CloseHandle(ev);
            }
        }
    }

    pub(crate) fn trigger_wake_flag() {
        WAKE_PENDING.store(true, Ordering::Release);
    }

    pub(crate) fn register_wake_ctx(ctx: &eframe::egui::Context) {
        let h = WAKE_EVENT.load(Ordering::Acquire);
        if h == 0 {
            return;
        }
        let slot = WAKE_THREAD.get_or_init(|| Mutex::new(None));
        let Ok(mut guard) = slot.lock() else {
            return;
        };
        if guard.is_some() {
            return;
        }
        let ctx = ctx.clone();
        let handle = std::thread::spawn(move || loop {
            let cur = WAKE_EVENT.load(Ordering::Acquire);
            if cur == 0 || WAKE_STOP.load(Ordering::Acquire) {
                break;
            }
            let wait = unsafe { WaitForSingleObject(cur as HANDLE, INFINITE) };
            if WAKE_STOP.load(Ordering::Acquire) || WAKE_EVENT.load(Ordering::Acquire) == 0 {
                break;
            }
            if wait == WAIT_OBJECT_0 {
                WAKE_PENDING.store(true, Ordering::Release);
                super::post_wake_message();
                ctx.request_repaint();
            } else {
                break;
            }
        });
        *guard = Some(handle);
    }

    pub(crate) fn poll_wake_signal() -> bool {
        WAKE_PENDING.swap(false, Ordering::AcqRel)
    }
}

#[cfg(windows)]
pub(crate) use single_instance::{
    SingleInstanceGuard, install_single_instance_guard, poll_wake_signal, register_wake_ctx,
    release_single_instance_guard, try_acquire_single_instance, wake_existing_instance,
};

#[cfg(not(windows))]
pub(crate) struct SingleInstanceGuard;

#[cfg(not(windows))]
pub(crate) fn wake_existing_instance() -> bool {
    false
}

#[cfg(not(windows))]
pub(crate) fn try_acquire_single_instance() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}

#[cfg(not(windows))]
pub(crate) fn install_single_instance_guard(_guard: SingleInstanceGuard) {}

#[cfg(not(windows))]
pub(crate) fn release_single_instance_guard() {}

#[cfg(not(windows))]
pub(crate) fn register_wake_ctx(_ctx: &eframe::egui::Context) {}

#[cfg(not(windows))]
pub(crate) fn poll_wake_signal() -> bool {
    false
}

#[cfg(windows)]
mod win32_host {
    use std::cell::{Cell, RefCell};
    use std::rc::{Rc, Weak};
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

    use eframe::egui;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_ERROR, NIIF_LARGE_ICON, NIM_ADD,
        NIM_DELETE, NOTIFYICONDATAW, NOTIFYICONDATAW_0,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ChangeWindowMessageFilterEx, CreateWindowExW, DefWindowProcW, DestroyWindow,
        FindWindowExW, HWND_MESSAGE, HWND_TOP, IDI_ERROR, IsIconic, IsWindowVisible, KillTimer,
        LoadIconW, MSGFLT_ALLOW, PostMessageW, RegisterClassW, SetForegroundWindow, SetTimer,
        SetWindowPos, ShowWindow, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOMOVE, SWP_NOSIZE,
        SWP_SHOWWINDOW, WM_APP, WM_DESTROY, WM_TIMER, WNDCLASSW,
    };

    use super::{AppState, release_single_instance_guard, single_instance};

    const MSG_CLASS_NAME: &str = "OpenConnectPortable_MsgWin\0";
    const WM_APP_WAKE: u32 = WM_APP + 1;
    const WM_APP_HIDE_STARTUP: u32 = WM_APP + 2;
    const WM_APP_TRAY_TICK: u32 = WM_APP + 3;
    const TIMER_TICK: usize = 1;
    const TIMER_NOTIFY_CLEANUP: usize = 2;
    const FALLBACK_NOTIFY_UID: u32 = 42;

    static GLOBAL_MSG_HWND: AtomicIsize = AtomicIsize::new(0);
    static CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);

    thread_local! {
        static ACTIVE_STATE: RefCell<Option<Weak<RefCell<AppState>>>> = const { RefCell::new(None) };
        static LOCAL_MSG_HWND: Cell<isize> = const { Cell::new(0) };
    }

    pub(crate) fn win32_hwnd_from_cc(cc: &eframe::CreationContext<'_>) -> isize {
        let Ok(handle) = cc.window_handle() else {
            return 0;
        };
        let RawWindowHandle::Win32(win32) = handle.as_raw() else {
            return 0;
        };
        win32.hwnd.get()
    }

    pub(crate) fn setup_message_window(state: &Rc<RefCell<AppState>>) {
        ACTIVE_STATE.with(|s| *s.borrow_mut() = Some(Rc::downgrade(state)));
        let class_wide: Vec<u16> = MSG_CLASS_NAME.encode_utf16().collect();
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            if !CLASS_REGISTERED.swap(true, Ordering::AcqRel) {
                let mut wc: WNDCLASSW = std::mem::zeroed();
                wc.lpfnWndProc = Some(msg_wnd_proc);
                wc.hInstance = hinst;
                wc.lpszClassName = class_wide.as_ptr();
                RegisterClassW(&wc);
            }
            let hwnd = CreateWindowExW(
                0,
                class_wide.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if !hwnd.is_null() {
                let raw = hwnd as isize;
                LOCAL_MSG_HWND.with(|c| c.set(raw));
                GLOBAL_MSG_HWND.store(raw, Ordering::Release);
                let _ = ChangeWindowMessageFilterEx(
                    hwnd,
                    WM_APP_WAKE,
                    MSGFLT_ALLOW,
                    std::ptr::null_mut(),
                );
                SetTimer(hwnd, TIMER_TICK, 250, None);
            }
        }
    }

    pub(crate) fn destroy_message_window() {
        ACTIVE_STATE.with(|s| *s.borrow_mut() = None);
        let h = LOCAL_MSG_HWND.with(|c| c.replace(0));
        GLOBAL_MSG_HWND.store(0, Ordering::Release);
        if h != 0 {
            unsafe {
                let hwnd = h as HWND;
                KillTimer(hwnd, TIMER_TICK);
                KillTimer(hwnd, TIMER_NOTIFY_CLEANUP);
                remove_fallback_balloon(hwnd);
                DestroyWindow(hwnd);
            }
        }
    }

    pub(crate) fn post_wake_message() {
        let h = GLOBAL_MSG_HWND.load(Ordering::Acquire);
        if h != 0 {
            unsafe {
                PostMessageW(h as HWND, WM_APP_WAKE, 0, 0);
            }
        }
    }

    /// Wake the message window to drain tray actions without popping open the main window.
    pub(crate) fn post_tray_tick_message() {
        let h = GLOBAL_MSG_HWND.load(Ordering::Acquire);
        if h != 0 {
            unsafe {
                PostMessageW(h as HWND, WM_APP_TRAY_TICK, 0, 0);
            }
        }
    }

    pub(crate) fn post_hide_startup_message() {
        let h = GLOBAL_MSG_HWND.load(Ordering::Acquire);
        if h != 0 {
            unsafe {
                PostMessageW(h as HWND, WM_APP_HIDE_STARTUP, 0, 0);
            }
        }
    }

    pub(super) fn post_wake_to_existing_msg_window() {
        let class_wide: Vec<u16> = MSG_CLASS_NAME.encode_utf16().collect();
        unsafe {
            let hwnd = FindWindowExW(
                HWND_MESSAGE,
                std::ptr::null_mut(),
                class_wide.as_ptr(),
                std::ptr::null(),
            );
            if !hwnd.is_null() {
                PostMessageW(hwnd, WM_APP_WAKE, 0, 0);
            }
        }
    }

    pub(crate) fn is_main_window_visible(hwnd: isize) -> bool {
        if hwnd == 0 {
            return true;
        }
        unsafe { IsWindowVisible(hwnd as HWND) != 0 && IsIconic(hwnd as HWND) == 0 }
    }

    pub(crate) fn hide_main_window_hwnd(hwnd: isize, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        if hwnd != 0 {
            unsafe {
                ShowWindow(hwnd as HWND, SW_HIDE);
            }
        }
    }

    pub(crate) fn show_main_window_hwnd(hwnd: isize, ctx: &egui::Context) {
        if hwnd != 0 {
            let h = hwnd as HWND;
            unsafe {
                if IsIconic(h) != 0 {
                    ShowWindow(h, SW_RESTORE);
                } else {
                    ShowWindow(h, SW_SHOW);
                }
                SetWindowPos(
                    h,
                    HWND_TOP,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
                );
                let _ = SetForegroundWindow(h);
            }
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }

    pub(crate) fn notify_failure(tray: Option<&crate::tray::Tray>, title: &str, body: &str) {
        unsafe {
            MessageBeep(0x0000_0030);
        }
        if let Some(t) = tray {
            if t.notify(title, body) {
                return;
            }
        }
        let msg_h = LOCAL_MSG_HWND.with(|c| c.get());
        if msg_h == 0 {
            return;
        }
        let hwnd = msg_h as HWND;
        unsafe {
            remove_fallback_balloon(hwnd);
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = FALLBACK_NOTIFY_UID;
            nid.uFlags = NIF_ICON | NIF_INFO | NIF_TIP;
            nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_ERROR);
            nid.dwInfoFlags = NIIF_ERROR | NIIF_LARGE_ICON;
            nid.Anonymous = NOTIFYICONDATAW_0 { uTimeout: 8000 };
            copy_wide_trunc(&mut nid.szTip, "OpenConnect");
            copy_wide_trunc(&mut nid.szInfoTitle, title);
            copy_wide_trunc(&mut nid.szInfo, body);
            if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
                SetTimer(hwnd, TIMER_NOTIFY_CLEANUP, 9000, None);
            }
        }
    }

    unsafe fn remove_fallback_balloon(hwnd: HWND) {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = FALLBACK_NOTIFY_UID;
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }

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

    fn with_active_state<F>(f: F)
    where
        F: FnOnce(&mut AppState),
    {
        let weak = ACTIVE_STATE.with(|s| s.borrow().clone());
        let Some(weak) = weak else {
            return;
        };
        let Some(rc) = weak.upgrade() else {
            return;
        };
        let mut should_exit = false;
        if let Ok(mut st) = rc.try_borrow_mut() {
            f(&mut st);
            should_exit = st.pending_exit;
            if should_exit {
                drop(st.tray.take());
            }
        }
        if should_exit {
            destroy_message_window();
            release_single_instance_guard();
            std::process::exit(0);
        }
    }

    unsafe extern "system" fn msg_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TIMER if wparam == TIMER_TICK => {
                with_active_state(|st| st.tick_background());
                0
            }
            WM_TIMER if wparam == TIMER_NOTIFY_CLEANUP => {
                KillTimer(hwnd, TIMER_NOTIFY_CLEANUP);
                remove_fallback_balloon(hwnd);
                0
            }
            WM_APP_WAKE => {
                single_instance::trigger_wake_flag();
                with_active_state(|st| st.tick_background());
                0
            }
            WM_APP_TRAY_TICK => {
                with_active_state(|st| st.tick_background());
                0
            }
            WM_APP_HIDE_STARTUP => {
                with_active_state(|st| {
                    if st.start_minimized_pending {
                        st.start_minimized_pending = false;
                        if st.tray.is_some() {
                            hide_main_window_hwnd(st.main_hwnd, &st.ctx);
                        }
                    }
                });
                0
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER_TICK);
                KillTimer(hwnd, TIMER_NOTIFY_CLEANUP);
                remove_fallback_balloon(hwnd);
                GLOBAL_MSG_HWND.store(0, Ordering::Release);
                LOCAL_MSG_HWND.with(|c| c.set(0));
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

#[cfg(windows)]
pub(crate) use win32_host::{
    destroy_message_window, hide_main_window_hwnd, is_main_window_visible, notify_failure,
    post_hide_startup_message, post_tray_tick_message, post_wake_message, setup_message_window,
    show_main_window_hwnd, win32_hwnd_from_cc,
};

#[cfg(windows)]
use win32_host::post_wake_to_existing_msg_window;

#[cfg(not(windows))]
pub(crate) fn win32_hwnd_from_cc(_cc: &eframe::CreationContext<'_>) -> isize {
    0
}
#[cfg(not(windows))]
pub(crate) fn setup_message_window(_state: &Rc<RefCell<AppState>>) {}
#[cfg(not(windows))]
pub(crate) fn destroy_message_window() {}
#[cfg(not(windows))]
pub(crate) fn post_wake_message() {}
#[cfg(not(windows))]
pub(crate) fn post_tray_tick_message() {}
#[cfg(not(windows))]
pub(crate) fn post_hide_startup_message() {}
#[cfg(not(windows))]
pub(crate) fn is_main_window_visible(_hwnd: isize) -> bool {
    true
}
#[cfg(not(windows))]
pub(crate) fn hide_main_window_hwnd(_hwnd: isize, ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
}
#[cfg(not(windows))]
pub(crate) fn show_main_window_hwnd(_hwnd: isize, ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
}
#[cfg(not(windows))]
pub(crate) fn notify_failure(_tray: Option<&crate::tray::Tray>, _title: &str, _body: &str) {}

#[cfg(windows)]
pub(crate) fn dark_titlebar(cc: &eframe::CreationContext<'_>) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE,
    };

    let Ok(handle) = cc.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
    let enabled: i32 = 1;
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &enabled as *const _ as *const core::ffi::c_void,
            std::mem::size_of_val(&enabled) as u32,
        );
    }
}

#[cfg(not(windows))]
pub(crate) fn dark_titlebar(_cc: &eframe::CreationContext<'_>) {}

/// Resize and centre the window inside the monitor work area, in physical
/// pixels, so it stays on-screen on high-DPI displays.
#[cfg(windows)]
pub(crate) fn fit_to_monitor(cc: &eframe::CreationContext<'_>) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let Ok(handle) = cc.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    fit_hwnd_to_monitor(win32.hwnd.get());
}

#[cfg(windows)]
pub(crate) fn fit_hwnd_to_monitor(raw_hwnd: isize) {
    use windows_sys::Win32::Foundation::{HWND, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    };
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClientRect, GetWindowRect, IsIconic, SetWindowPos, SWP_NOACTIVATE, SWP_NOZORDER,
    };

    if raw_hwnd == 0 {
        return;
    }
    let hwnd = raw_hwnd as HWND;

    unsafe {
        if IsIconic(hwnd) != 0 {
            return;
        }
        let mut info = std::mem::zeroed::<MONITORINFO>();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return;
        }

        let scale = GetDpiForWindow(hwnd) as f32 / 96.0;
        let work_w = info.rcWork.right - info.rcWork.left;
        let work_h = info.rcWork.bottom - info.rcWork.top;

        let client_w = ((work_w as f32 / scale - 24.0).clamp(700.0, 980.0) * scale) as i32;
        let client_h = ((work_h as f32 / scale - 56.0).clamp(420.0, 640.0) * scale) as i32;

        let mut wr = std::mem::zeroed::<RECT>();
        let mut cr = std::mem::zeroed::<RECT>();
        GetWindowRect(hwnd, &mut wr);
        GetClientRect(hwnd, &mut cr);
        let border_w = ((wr.right - wr.left) - (cr.right - cr.left)).max(0);
        let border_h = ((wr.bottom - wr.top) - (cr.bottom - cr.top)).max(0);

        let outer_w = client_w + border_w;
        let outer_h = client_h + border_h;
        let x = info.rcWork.left + (work_w - outer_w) / 2;
        let y = info.rcWork.top + (work_h - outer_h) / 2;

        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            x,
            y,
            outer_w,
            outer_h,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

#[cfg(not(windows))]
pub(crate) fn fit_to_monitor(_cc: &eframe::CreationContext<'_>) {}
#[cfg(not(windows))]
pub(crate) fn fit_hwnd_to_monitor(_hwnd: isize) {}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn win32_hide_and_restore_cycle_works_after_close_to_tray() {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, PM_REMOVE,
            PeekMessageW, RegisterClassW, TranslateMessage, WNDCLASSW, WS_OVERLAPPEDWINDOW,
            WS_VISIBLE,
        };

        let class_wide: Vec<u16> = "OpenConnect_TestHostWin\0".encode_utf16().collect();
        let hwnd = unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(DefWindowProcW);
            wc.hInstance = hinst;
            wc.lpszClassName = class_wide.as_ptr();
            RegisterClassW(&wc);
            CreateWindowExW(
                0,
                class_wide.as_ptr(),
                std::ptr::null(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                -32000,
                -32000,
                320,
                200,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            )
        };
        assert!(!hwnd.is_null());
        let raw_hwnd = hwnd as isize;
        let ctx = egui::Context::default();

        assert!(is_main_window_visible(raw_hwnd));
        hide_main_window_hwnd(raw_hwnd, &ctx);
        assert!(!is_main_window_visible(raw_hwnd));

        show_main_window_hwnd(raw_hwnd, &ctx);
        unsafe {
            let mut msg = std::mem::zeroed();
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        assert!(is_main_window_visible(raw_hwnd));

        unsafe {
            DestroyWindow(hwnd as HWND);
        }
    }
}
