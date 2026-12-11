#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod adblock;
mod app;
mod engine;
mod icon;
mod orchestrator;
mod per_app;
mod platform;
mod policy;
mod profiles;
mod proxy;
mod shaper;
mod store;
mod theme;
mod tray;
mod ui;
mod v2ray;
mod widgets;
mod win_host;

fn main() -> eframe::Result<()> {
    #[cfg(windows)]
    if win_host::wake_existing_instance() {
        return Ok(());
    }

    // Recover Windows system proxy if a previous session crashed unexpectedly
    store::recover_stale_system_proxy();

    let connect_after = std::env::args().any(|a| a == "--connect");
    let minimized_arg = std::env::args().any(|a| a == "--minimized");
    let has_autoconnect = profiles::has_auto_connect_profile();
    let start_minimized = minimized_arg || has_autoconnect;

    #[cfg(windows)]
    {
        let no_elevate = std::env::args().any(|a| a == "--no-elevate");
        if !no_elevate
            && !platform::is_elevated()
            && platform::relaunch_elevated(connect_after, start_minimized)
        {
            return Ok(());
        }
    }

    let Some(single_instance): Option<win_host::SingleInstanceGuard> =
        win_host::try_acquire_single_instance()
    else {
        return Ok(());
    };
    win_host::install_single_instance_guard(single_instance);

    let saved = store::AppSettings::load();
    let (default_w, default_h) = initial_size();
    let (width, height) = saved
        .window_size
        .map(|[w, h]| (w.clamp(700.0, 2400.0), h.clamp(420.0, 1600.0)))
        .unwrap_or((default_w, default_h));

    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_inner_size([width, height])
        .with_min_inner_size([700.0, 420.0])
        .with_icon(eframe::egui::IconData {
            rgba: icon::rgba(64),
            width: 64,
            height: 64,
        })
        .with_title("OpenConnect");

    if let Some([x, y]) = saved.window_pos {
        if x.is_finite() && y.is_finite() && x > -2000.0 && y > -2000.0 && x < 8000.0 && y < 4000.0
        {
            viewport = viewport.with_position([x, y]);
        }
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let res = eframe::run_native(
        "OpenConnect",
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, start_minimized, connect_after)))),
    );
    win_host::release_single_instance_guard();
    res
}

/// Fit the window to the monitor's work area in logical points.
///
/// Without an explicit DPI-awareness call the process is virtualised by
/// Windows: on a 150 % display the window is stretched to 1.5x its requested
/// size and ends up hanging off the screen.
fn initial_size() -> (f32, f32) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::UI::HiDpi::{
            GetDpiForSystem, SetProcessDpiAwarenessContext,
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SystemParametersInfoW, SPI_GETWORKAREA,
        };

        unsafe {
            SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

            let mut rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                &mut rect as *mut _ as *mut core::ffi::c_void,
                0,
            );

            let scale = GetDpiForSystem() as f32 / 96.0;
            let avail_w = (rect.right - rect.left) as f32 / scale;
            let avail_h = (rect.bottom - rect.top) as f32 / scale;

            let width = (avail_w - 24.0).clamp(700.0, 980.0);
            let height = (avail_h - 30.0).clamp(420.0, 640.0);
            return (width, height);
        }
    }

    #[cfg(not(windows))]
    {
        (980.0, 640.0)
    }
}
