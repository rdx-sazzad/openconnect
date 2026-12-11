#![windows_subsystem = "windows"]

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

use eframe::egui::{
    self, Align, Align2, Color32, FontData, FontDefinitions, FontFamily, FontId, Frame, Layout,
    Margin, RichText, Sense, Stroke, Vec2,
};
use flate2::read::GzDecoder;

const PAYLOAD_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload.bin.gz"));
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const APP_VERSION: &str = "0.2.0";

const BG: Color32 = Color32::from_rgb(0x0B, 0x0E, 0x13);
const PANEL: Color32 = Color32::from_rgb(0x11, 0x16, 0x1D);
const PANEL2: Color32 = Color32::from_rgb(0x1A, 0x21, 0x2B);
const BORDER: Color32 = Color32::from_rgb(0x1E, 0x25, 0x30);
const BORDER_STRONG: Color32 = Color32::from_rgb(0x2A, 0x34, 0x41);
const TEXT: Color32 = Color32::from_rgb(0xD6, 0xDE, 0xE8);
const MUTED: Color32 = Color32::from_rgb(0x7C, 0x88, 0x99);
const PRIMARY: Color32 = Color32::from_rgb(0xE6, 0xED, 0xF3);
const RX: Color32 = Color32::from_rgb(0x22, 0xD3, 0xEE);
const TX: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
const OK: Color32 = Color32::from_rgb(0x3F, 0xB9, 0x50);
const DANGER: Color32 = Color32::from_rgb(0xF8, 0x51, 0x49);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Opts {
    uninstall: bool,
    silent: bool,
    per_user: bool,
    no_elevate: bool,
    no_shortcuts: bool,
    no_kill: bool,
    custom_dir: Option<PathBuf>,
}

impl Opts {
    fn parse() -> Self {
        let exe_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        Self::parse_from(std::env::args().skip(1), exe_name.as_deref())
    }

    fn parse_from<I: IntoIterator<Item = String>>(args: I, exe_name: Option<&str>) -> Self {
        let exe_is_uninstall = exe_name
            .map(|n| n.to_ascii_lowercase().starts_with("uninstall"))
            .unwrap_or(false);

        let mut opts = Self {
            uninstall: exe_is_uninstall,
            silent: false,
            per_user: false,
            no_elevate: false,
            no_shortcuts: false,
            no_kill: false,
            custom_dir: None,
        };

        let mut it = args.into_iter();
        while let Some(arg) = it.next() {
            let lower = arg.to_ascii_lowercase();
            match lower.as_str() {
                "--uninstall" | "/uninstall" => opts.uninstall = true,
                "--silent" | "/s" | "-s" => opts.silent = true,
                "--per-user" | "/per-user" => opts.per_user = true,
                "--no-elevate" => opts.no_elevate = true,
                "--no-shortcuts" | "/no-shortcuts" => opts.no_shortcuts = true,
                "--no-kill" | "/no-kill" => opts.no_kill = true,
                "--dir" | "/dir" => {
                    if let Some(d) = it.next() {
                        opts.custom_dir = Some(PathBuf::from(d));
                    }
                }
                _ => {}
            }
        }
        opts
    }
}

fn is_per_user_install_dir(dir: &Path) -> bool {
    fs::read_to_string(dir.join("installed.flag"))
        .map(|s| s.lines().any(|l| l.trim() == "scope=user"))
        .unwrap_or(false)
}

fn main() -> eframe::Result<()> {
    let mut opts = Opts::parse();

    if opts.uninstall && !opts.per_user {
        let probe_dir = opts.custom_dir.clone().or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        });
        if probe_dir
            .as_deref()
            .is_some_and(is_per_user_install_dir)
        {
            opts.per_user = true;
        }
    }

    if !opts.no_elevate && !opts.per_user && !is_admin() {
        if relaunch_as_admin(&opts) {
            return Ok(());
        }
        if opts.silent {
            std::process::exit(1);
        }
        if !opts.uninstall {
            opts.per_user = true;
        }
    }

    let admin = is_admin();
    let scope_per_user = opts.per_user || !admin;
    let install_dir = opts
        .custom_dir
        .clone()
        .unwrap_or_else(|| default_install_dir(opts.uninstall, scope_per_user));

    if opts.silent {
        let status = Arc::new(Mutex::new(ProgressState::default()));
        let create_shortcuts = !opts.no_shortcuts;
        let stop_procs = !opts.no_kill;
        let res = if opts.uninstall {
            perform_uninstall(&install_dir, false, create_shortcuts, stop_procs, &status)
        } else {
            perform_install(
                &install_dir,
                !scope_per_user,
                create_shortcuts,
                create_shortcuts,
                stop_procs,
                &status,
            )
        };
        if let Err(e) = res {
            eprintln!("Setup failed: {e}");
            std::process::exit(1);
        }
        if opts.uninstall {
            schedule_self_cleanup(&install_dir);
        }
        return Ok(());
    }

    let title = if opts.uninstall {
        "OpenConnect Uninstall"
    } else {
        "OpenConnect Setup"
    };

    let native_opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([560.0, 410.0])
            .with_min_inner_size([520.0, 380.0])
            .with_resizable(false)
            .with_icon(egui::IconData {
                rgba: render_logo_rgba(64),
                width: 64,
                height: 64,
            })
            .with_title(title),
        ..Default::default()
    };

    eframe::run_native(
        title,
        native_opts,
        Box::new(move |cc| {
            install_theme(&cc.egui_ctx);
            dark_titlebar(cc);
            Ok(Box::new(SetupApp::new(opts, install_dir, admin, scope_per_user)))
        }),
    )
}

fn default_install_dir(is_uninstall: bool, per_user: bool) -> PathBuf {
    if is_uninstall {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if dir.join("installed.flag").exists() || dir.join("OpenConnect.exe").exists() {
                    return dir.to_path_buf();
                }
            }
        }
    }
    if per_user {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
        PathBuf::from(local).join("Programs").join("OpenConnect")
    } else {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        PathBuf::from(pf).join("OpenConnect")
    }
}

#[derive(Default)]
struct ProgressState {
    fraction: f32,
    message: String,
    done: bool,
    error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Ready,
    Working,
    Finished,
    Failed,
}

struct SetupApp {
    opts: Opts,
    install_dir_str: String,
    admin: bool,
    per_user: bool,
    desktop_shortcut: bool,
    start_menu_shortcut: bool,
    launch_after: bool,
    remove_user_data: bool,
    stage: Stage,
    progress: Arc<Mutex<ProgressState>>,
    final_dir: PathBuf,
}

impl SetupApp {
    fn new(opts: Opts, install_dir: PathBuf, admin: bool, per_user: bool) -> Self {
        let install_dir_str = install_dir.display().to_string();
        Self {
            opts,
            install_dir_str,
            admin,
            per_user,
            desktop_shortcut: true,
            start_menu_shortcut: true,
            launch_after: true,
            remove_user_data: false,
            stage: Stage::Ready,
            progress: Arc::new(Mutex::new(ProgressState::default())),
            final_dir: install_dir,
        }
    }

    fn start_work(&mut self, ctx: &egui::Context) {
        self.stage = Stage::Working;
        let dir = PathBuf::from(self.install_dir_str.trim());
        self.final_dir = dir.clone();
        let system_wide = self.admin && !self.per_user;
        let desktop = self.desktop_shortcut;
        let start_menu = self.start_menu_shortcut;
        let uninstall = self.opts.uninstall;
        let remove_shortcuts = !self.opts.no_shortcuts;
        let stop_procs = !self.opts.no_kill;
        let remove_data = self.remove_user_data;
        let progress = Arc::clone(&self.progress);
        let repaint = ctx.clone();

        thread::spawn(move || {
            let res = if uninstall {
                perform_uninstall(&dir, remove_data, remove_shortcuts, stop_procs, &progress)
            } else {
                perform_install(&dir, system_wide, desktop, start_menu, stop_procs, &progress)
            };
            if let Ok(mut st) = progress.lock() {
                match res {
                    Ok(()) => {
                        st.fraction = 1.0;
                        st.done = true;
                        st.message = if uninstall {
                            "OpenConnect has been removed.".into()
                        } else {
                            "OpenConnect installed successfully.".into()
                        };
                    }
                    Err(e) => {
                        st.error = Some(e);
                        st.done = true;
                    }
                }
            }
            repaint.request_repaint();
        });
    }
}

impl eframe::App for SetupApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.stage == Stage::Working {
            if ctx.input(|i| i.viewport().close_requested()) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
            if let Ok(st) = self.progress.lock() {
                if st.done {
                    self.stage = if st.error.is_some() {
                        Stage::Failed
                    } else {
                        Stage::Finished
                    };
                }
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(40));
        } else if self.stage == Stage::Finished
            && self.opts.uninstall
            && ctx.input(|i| i.viewport().close_requested())
        {
            schedule_self_cleanup(&self.final_dir);
        }

        egui::CentralPanel::default()
            .frame(Frame::none().fill(BG).inner_margin(Margin::same(22.0)))
            .show(ctx, |ui| {
                // Header with logo + title
                ui.horizontal(|ui| {
                    draw_logo(ui, 36.0);
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(if self.opts.uninstall {
                                "OPENCONNECT UNINSTALLER"
                            } else {
                                "OPENCONNECT INSTALLER"
                            })
                            .font(FontId::new(15.0, FontFamily::Name("jbm-bold".into())))
                            .color(PRIMARY),
                        );
                        let sub = format!(
                            "v{APP_VERSION} · {} · OpenConnect · WireGuard · Shadowsocks · Proxy",
                            if self.admin { "Administrator" } else { "Per-User" }
                        );
                        ui.label(RichText::new(sub).font(mono(10.0)).color(MUTED));
                    });
                });

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(14.0);

                match self.stage {
                    Stage::Ready if !self.opts.uninstall => {
                        ui.label(
                            RichText::new("INSTALLATION FOLDER")
                                .font(mono(10.0))
                                .color(MUTED),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.install_dir_str)
                                .desired_width(ui.available_width()),
                        );

                        if self.admin {
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if small_btn(ui, "PROGRAM FILES (ALL USERS)", !self.per_user)
                                    .clicked()
                                {
                                    self.per_user = false;
                                    self.install_dir_str =
                                        default_install_dir(false, false).display().to_string();
                                }
                                if small_btn(ui, "USER APPDATA (CURRENT USER)", self.per_user)
                                    .clicked()
                                {
                                    self.per_user = true;
                                    self.install_dir_str =
                                        default_install_dir(false, true).display().to_string();
                                }
                            });
                        }

                        ui.add_space(14.0);
                        ui.label(RichText::new("OPTIONS").font(mono(10.0)).color(MUTED));
                        ui.add_space(6.0);
                        ui.checkbox(&mut self.desktop_shortcut, "Create Desktop shortcut");
                        ui.checkbox(&mut self.start_menu_shortcut, "Create Start Menu shortcut");
                        ui.checkbox(&mut self.launch_after, "Launch OpenConnect after installation");

                        ui.add_space(12.0);
                        Frame::none()
                            .fill(PANEL)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(4.0)
                            .inner_margin(Margin::same(10.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(
                                        "Includes OpenConnect core, sing-box (WireGuard/Shadowsocks/TUN), native proxy relay, and Add/Remove Programs uninstaller.",
                                    )
                                    .font(FontId::new(11.5, FontFamily::Proportional))
                                    .color(MUTED),
                                );
                            });

                        ui.with_layout(Layout::bottom_up(Align::RIGHT), |ui| {
                            ui.horizontal(|ui| {
                                if action_btn(ui, "CANCEL", false).clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                ui.add_space(8.0);
                                let can_install = !self.install_dir_str.trim().is_empty();
                                ui.add_enabled_ui(can_install, |ui| {
                                    if action_btn(ui, "INSTALL NOW", true).clicked() {
                                        self.start_work(ctx);
                                    }
                                });
                            });
                        });
                    }
                    Stage::Ready => {
                        Frame::none()
                            .fill(PANEL)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(4.0)
                            .inner_margin(Margin::same(14.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("Remove OpenConnect from your computer?")
                                        .font(FontId::new(13.5, FontFamily::Proportional))
                                        .color(TEXT),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!("Target: {}", self.install_dir_str))
                                        .font(mono(10.5))
                                        .color(MUTED),
                                );
                                ui.add_space(10.0);
                                ui.checkbox(
                                    &mut self.remove_user_data,
                                    "Also delete saved VPN profiles and traffic history",
                                );
                            });

                        ui.with_layout(Layout::bottom_up(Align::RIGHT), |ui| {
                            ui.horizontal(|ui| {
                                if action_btn(ui, "CANCEL", false).clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                ui.add_space(8.0);
                                if action_btn(ui, "UNINSTALL", true).clicked() {
                                    self.start_work(ctx);
                                }
                            });
                        });
                    }
                    Stage::Working => {
                        let (frac, msg) = self
                            .progress
                            .lock()
                            .map(|s| (s.fraction, s.message.clone()))
                            .unwrap_or((0.0, "Working...".into()));

                        ui.add_space(28.0);
                        ui.label(
                            RichText::new(if msg.is_empty() { "Preparing..." } else { &msg })
                                .font(mono(11.0))
                                .color(TEXT),
                        );
                        ui.add_space(10.0);

                        let (rect, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 12.0),
                            Sense::hover(),
                        );
                        ui.painter().rect_filled(rect, 3.0, PANEL2);
                        ui.painter()
                            .rect_stroke(rect, 3.0, Stroke::new(1.0_f32, BORDER_STRONG));
                        let fill_w = (rect.width() * frac.clamp(0.0, 1.0)).max(4.0);
                        let fill_rect =
                            egui::Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
                        ui.painter().rect_filled(fill_rect, 3.0, RX);
                    }
                    Stage::Finished => {
                        Frame::none()
                            .fill(PANEL)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(4.0)
                            .inner_margin(Margin::same(16.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(if self.opts.uninstall {
                                        "UNINSTALL COMPLETE"
                                    } else {
                                        "INSTALLATION COMPLETE"
                                    })
                                    .font(FontId::new(13.0, FontFamily::Name("jbm-bold".into())))
                                    .color(OK),
                                );
                                ui.add_space(8.0);
                                ui.label(
                                    RichText::new(if self.opts.uninstall {
                                        "OpenConnect has been removed from this system."
                                    } else {
                                        "OpenConnect has been installed and registered in Windows Apps & Features."
                                    })
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(TEXT),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!("Location: {}", self.final_dir.display()))
                                        .font(mono(10.0))
                                        .color(MUTED),
                                );
                            });

                        ui.with_layout(Layout::bottom_up(Align::RIGHT), |ui| {
                            if action_btn(ui, "FINISH", true).clicked() {
                                if !self.opts.uninstall && self.launch_after {
                                    let exe = self.final_dir.join("OpenConnect.exe");
                                    let _ = Command::new(exe).spawn();
                                }
                                if self.opts.uninstall {
                                    schedule_self_cleanup(&self.final_dir);
                                }
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        });
                    }
                    Stage::Failed => {
                        let err = self
                            .progress
                            .lock()
                            .ok()
                            .and_then(|s| s.error.clone())
                            .unwrap_or_else(|| "Unknown error".into());
                        Frame::none()
                            .fill(PANEL)
                            .stroke(Stroke::new(1.0_f32, DANGER))
                            .rounding(4.0)
                            .inner_margin(Margin::same(16.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("SETUP FAILED")
                                        .font(mono(12.0))
                                        .color(DANGER),
                                );
                                ui.add_space(8.0);
                                ui.label(RichText::new(err).font(mono(10.5)).color(TEXT));
                            });
                        ui.with_layout(Layout::bottom_up(Align::RIGHT), |ui| {
                            if action_btn(ui, "CLOSE", false).clicked() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        });
                    }
                }
            });
    }
}

fn perform_install(
    install_dir: &Path,
    system_wide: bool,
    desktop_shortcut: bool,
    start_menu_shortcut: bool,
    stop_procs: bool,
    progress: &Arc<Mutex<ProgressState>>,
) -> Result<(), String> {
    if stop_procs {
        update_progress(progress, 0.05, "Stopping running OpenConnect processes...");
        stop_running_processes();
    }

    update_progress(progress, 0.12, "Preparing destination directory...");
    fs::create_dir_all(install_dir)
        .map_err(|e| format!("Cannot create {}: {e}", install_dir.display()))?;

    extract_payload(install_dir, progress)?;

    update_progress(progress, 0.86, "Writing installation metadata...");
    fs::write(
        install_dir.join("installed.flag"),
        format!(
            "version={APP_VERSION}\nscope={}\n",
            if system_wide { "machine" } else { "user" }
        ),
    )
    .map_err(|e| format!("Failed to write installed.flag: {e}"))?;

    let uninst_dst = install_dir.join("Uninstall.exe");
    if let Ok(cur_exe) = std::env::current_exe() {
        if cur_exe != uninst_dst {
            fs::copy(&cur_exe, &uninst_dst)
                .map_err(|e| format!("Failed to copy uninstaller: {e}"))?;
        }
    }

    let app_exe = install_dir.join("OpenConnect.exe");
    if start_menu_shortcut {
        update_progress(progress, 0.90, "Creating Start Menu shortcut...");
        if let Some(sm) = start_menu_dir(system_wide) {
            let _ = fs::create_dir_all(&sm);
            let _ = create_shortcut(&sm.join("OpenConnect.lnk"), &app_exe, install_dir);
        }
    }
    if desktop_shortcut {
        update_progress(progress, 0.93, "Creating Desktop shortcut...");
        if let Some(dk) = desktop_dir(system_wide) {
            let _ = create_shortcut(&dk.join("OpenConnect.lnk"), &app_exe, install_dir);
        }
    }

    update_progress(progress, 0.96, "Registering in Windows Apps & Features...");
    register_uninstall_entry(install_dir, &uninst_dst, &app_exe, system_wide)?;
    Ok(())
}

fn clear_windows_system_proxy() {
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
            "0",
            "/f",
        ],
    );
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut core::ffi::c_void,
            dw_option: u32,
            lp_buffer: *const core::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    unsafe {
        let _ = InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null(), 0);
        let _ = InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null(), 0);
    }
}

fn perform_uninstall(
    install_dir: &Path,
    remove_user_data: bool,
    remove_shortcuts: bool,
    stop_procs: bool,
    progress: &Arc<Mutex<ProgressState>>,
) -> Result<(), String> {
    // Always disable Windows System Proxy before killing running engines so uninstalling
    // while connected never leaves Windows stuck pointing at a dead localhost proxy.
    clear_windows_system_proxy();

    if stop_procs {
        update_progress(progress, 0.15, "Stopping running OpenConnect processes...");
        stop_running_processes();
    }

    update_progress(progress, 0.30, "Removing startup entries...");
    let _ = run_hidden("schtasks", &["/Delete", "/TN", "OpenConnectPortable", "/F"]);
    let _ = run_hidden(
        "reg",
        &[
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "OpenConnectPortable",
            "/f",
        ],
    );

    update_progress(progress, 0.50, "Removing shortcuts & registry entries...");
    if remove_shortcuts {
        for wide in [true, false] {
            if let Some(sm) = start_menu_dir(wide) {
                let _ = fs::remove_file(sm.join("OpenConnect.lnk"));
            }
            if let Some(dk) = desktop_dir(wide) {
                let _ = fs::remove_file(dk.join("OpenConnect.lnk"));
            }
        }
    }
    let _ = run_hidden(
        "reg",
        &[
            "delete",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnect",
            "/f",
        ],
    );
    let _ = run_hidden(
        "reg",
        &[
            "delete",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnect",
            "/f",
        ],
    );

    update_progress(progress, 0.75, "Deleting installed files...");
    for rel in ["OpenConnect.exe", "README.txt", "installed.flag"] {
        let p = install_dir.join(rel);
        if p.exists() {
            fs::remove_file(&p).map_err(|e| {
                format!(
                    "Could not remove {} ({e}). Close OpenConnect or run the uninstaller as Administrator.",
                    p.display()
                )
            })?;
        }
    }
    if let Ok(entries) = fs::read_dir(install_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".old") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    let bin_dir = install_dir.join("bin");
    if bin_dir.exists() {
        fs::remove_dir_all(&bin_dir).map_err(|e| {
            format!(
                "Could not remove {} ({e}). Ensure OpenConnect is closed and try again as Administrator.",
                bin_dir.display()
            )
        })?;
    }

    if remove_user_data {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let _ = fs::remove_dir_all(PathBuf::from(local).join("openconnect-rs"));
        }
    }

    if let Ok(cur_exe) = std::env::current_exe() {
        let cur_dir = cur_exe.parent().map(|p| p.to_path_buf());
        if cur_dir.as_deref() != Some(install_dir) {
            let _ = fs::remove_file(install_dir.join("Uninstall.exe"));
            let _ = fs::remove_dir(install_dir);
        }
    }

    update_progress(progress, 1.0, "Uninstall finished.");
    Ok(())
}

fn is_safe_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.starts_with('\\')
        && !rel.contains(':')
        && !Path::new(rel).is_absolute()
        && rel
            .split(&['/', '\\'][..])
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn extract_payload(
    install_dir: &Path,
    progress: &Arc<Mutex<ProgressState>>,
) -> Result<(), String> {
    extract_payload_from_bytes(install_dir, PAYLOAD_GZ, progress)
}

fn extract_payload_from_bytes(
    install_dir: &Path,
    payload_gz: &[u8],
    progress: &Arc<Mutex<ProgressState>>,
) -> Result<(), String> {
    let mut gz = GzDecoder::new(BufReader::new(payload_gz));
    let mut magic = [0u8; 8];
    gz.read_exact(&mut magic)
        .map_err(|e| format!("Corrupt payload header: {e}"))?;
    if &magic != b"OCPKG01\0" {
        return Err("Invalid payload archive format.".into());
    }

    let mut count_buf = [0u8; 4];
    gz.read_exact(&mut count_buf)
        .map_err(|e| format!("Failed reading file count: {e}"))?;
    let count = u32::from_le_bytes(count_buf) as usize;

    for idx in 0..count {
        let mut len_buf = [0u8; 2];
        gz.read_exact(&mut len_buf)
            .map_err(|e| format!("Failed reading path length: {e}"))?;
        let path_len = u16::from_le_bytes(len_buf) as usize;
        let mut path_bytes = vec![0u8; path_len];
        gz.read_exact(&mut path_bytes)
            .map_err(|e| format!("Failed reading path: {e}"))?;
        let rel = String::from_utf8(path_bytes)
            .map_err(|e| format!("Invalid UTF-8 path: {e}"))?;
        if !is_safe_rel_path(&rel) {
            return Err(format!("Unsafe path in archive: {rel}"));
        }

        let mut size_buf = [0u8; 8];
        gz.read_exact(&mut size_buf)
            .map_err(|e| format!("Failed reading file size: {e}"))?;
        let file_size = u64::from_le_bytes(size_buf) as usize;
        let mut data = vec![0u8; file_size];
        gz.read_exact(&mut data)
            .map_err(|e| format!("Failed reading {rel}: {e}"))?;

        update_progress(
            progress,
            0.15 + 0.68 * ((idx + 1) as f32 / count.max(1) as f32),
            &format!("Extracting {rel}..."),
        );

        let mut target = install_dir.to_path_buf();
        for seg in rel.split('/') {
            target.push(seg);
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
        write_with_replace_fallback(&target, &data)?;
    }
    Ok(())
}

fn write_with_replace_fallback(target: &Path, data: &[u8]) -> Result<(), String> {
    if fs::write(target, data).is_ok() {
        return Ok(());
    }
    let old = PathBuf::from(format!("{}.old", target.display()));
    let _ = fs::remove_file(&old);
    if fs::rename(target, &old).is_ok() {
        if let Err(e) = fs::write(target, data) {
            let _ = fs::rename(&old, target);
            return Err(format!("Failed writing {}: {e}", target.display()));
        }
        let _ = fs::remove_file(&old);
        return Ok(());
    }
    Err(format!(
        "Cannot overwrite {} (file may be locked by another process)",
        target.display()
    ))
}

fn register_uninstall_entry(
    install_dir: &Path,
    uninst_exe: &Path,
    app_exe: &Path,
    system_wide: bool,
) -> Result<(), String> {
    let key = if system_wide {
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnect"
    } else {
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnect"
    };
    let size_kb = dir_size_bytes(install_dir) / 1024;
    let icon_val = format!("{},0", app_exe.display());
    let scope_flag = if system_wide { "" } else { " --per-user" };
    let uninst_cmd = format!("\"{}\" --uninstall{scope_flag}", uninst_exe.display());
    let quiet_cmd = format!("\"{}\" --uninstall{scope_flag} --silent", uninst_exe.display());
    let loc = install_dir.display().to_string();
    let kb_str = size_kb.max(1).to_string();

    for (name, ty, val) in [
        ("DisplayName", "REG_SZ", "OpenConnect"),
        ("DisplayVersion", "REG_SZ", APP_VERSION),
        ("Publisher", "REG_SZ", "OpenConnect Portable"),
        ("DisplayIcon", "REG_SZ", &icon_val),
        ("InstallLocation", "REG_SZ", &loc),
        ("UninstallString", "REG_SZ", &uninst_cmd),
        ("QuietUninstallString", "REG_SZ", &quiet_cmd),
        ("EstimatedSize", "REG_DWORD", &kb_str),
        ("NoModify", "REG_DWORD", "1"),
        ("NoRepair", "REG_DWORD", "1"),
    ] {
        let out = run_hidden("reg", &["add", key, "/v", name, "/t", ty, "/d", val, "/f"])
            .map_err(|e| format!("reg.exe failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
    }
    Ok(())
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                sum += dir_size_bytes(&p);
            } else if let Ok(m) = File::open(&p).and_then(|f| f.metadata()) {
                sum += m.len();
            }
        }
    }
    sum
}

fn create_shortcut(lnk_path: &Path, target: &Path, work_dir: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:OC_LNK); $s.TargetPath=$env:OC_TGT; $s.WorkingDirectory=$env:OC_DIR; $s.IconLocation=$env:OC_ICO; $s.Save()",
        ])
        .env("OC_LNK", lnk_path)
        .env("OC_TGT", target)
        .env("OC_DIR", work_dir)
        .env("OC_ICO", format!("{},0", target.display()))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).to_string())
    }
}

fn start_menu_dir(system_wide: bool) -> Option<PathBuf> {
    if system_wide {
        std::env::var_os("ProgramData")
            .map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs"))
    } else {
        std::env::var_os("APPDATA")
            .map(|p| PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs"))
    }
}

fn desktop_dir(system_wide: bool) -> Option<PathBuf> {
    if system_wide {
        std::env::var_os("PUBLIC").map(|p| PathBuf::from(p).join("Desktop"))
    } else {
        std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Desktop"))
    }
}

fn stop_running_processes() {
    for exe in [
        "OpenConnect.exe",
        "openconnect-rs.exe",
        "openconnect_core.exe",
        "sing-box.exe",
        "xray.exe",
    ] {
        let _ = run_hidden("taskkill", &["/F", "/IM", exe]);
    }
    std::thread::sleep(std::time::Duration::from_millis(250));
}

fn schedule_self_cleanup(install_dir: &Path) {
    use std::os::windows::process::CommandExt;
    let Ok(cur_exe) = std::env::current_exe() else {
        return;
    };
    let same_dir = cur_exe
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .zip(fs::canonicalize(install_dir).ok())
        .is_some_and(|(a, b)| a == b);
    if !same_dir {
        return;
    }
    let exe_escaped = cur_exe.to_string_lossy().replace('\'', "''");
    let dir_escaped = install_dir.to_string_lossy().replace('\'', "''");
    let ps = format!(
        "Start-Sleep -Seconds 2; Remove-Item -LiteralPath '{exe_escaped}' -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath '{dir_escaped}' -Force -ErrorAction SilentlyContinue"
    );
    let _ = Command::new("powershell")
        .current_dir(std::env::temp_dir())
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

fn run_hidden(prog: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    Command::new(prog)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

fn update_progress(slot: &Arc<Mutex<ProgressState>>, fraction: f32, msg: &str) {
    if let Ok(mut st) = slot.lock() {
        st.fraction = fraction;
        st.message = msg.to_string();
    }
}

fn is_admin() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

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

fn relaunch_as_admin(opts: &Opts) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let path: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let mut parts: Vec<String> = vec!["--no-elevate".into()];
    if opts.uninstall {
        parts.push("--uninstall".into());
    }
    if opts.silent {
        parts.push("--silent".into());
    }
    if opts.no_shortcuts {
        parts.push("--no-shortcuts".into());
    }
    if opts.no_kill {
        parts.push("--no-kill".into());
    }
    if let Some(d) = &opts.custom_dir {
        parts.push("--dir".into());
        let cleaned = d.to_string_lossy();
        let trimmed = cleaned.trim_end_matches(['\\', '/']);
        parts.push(format!("\"{trimmed}\""));
    }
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
            if opts.silent { SW_HIDE } else { SW_SHOWNORMAL },
        )
    };
    result as isize > 32
}

fn dark_titlebar(cc: &eframe::CreationContext<'_>) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};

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

fn install_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "jbm-regular".into(),
        FontData::from_static(include_bytes!("../../client-rs/assets/JetBrainsMono-Regular.ttf")),
    );
    fonts.font_data.insert(
        "jbm-bold".into(),
        FontData::from_static(include_bytes!("../../client-rs/assets/JetBrainsMono-Bold.ttf")),
    );
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "jbm-regular".into());
    fonts
        .families
        .entry(FontFamily::Name("jbm-bold".into()))
        .or_default()
        .insert(0, "jbm-bold".into());
    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe-ui".into(), FontData::from_owned(bytes));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe-ui".into());
    }
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = BG;
    style.visuals.window_fill = PANEL;
    style.visuals.extreme_bg_color = PANEL2;
    style.visuals.faint_bg_color = PANEL2;
    style.visuals.override_text_color = Some(TEXT);
    ctx.set_style(style);
}

fn mono(sz: f32) -> FontId {
    FontId::new(sz, FontFamily::Monospace)
}

fn small_btn(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(label.into(), mono(10.0), TEXT);
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(galley.size().x + 16.0, 26.0), Sense::click());
    let fill = if active {
        PANEL2
    } else if resp.hovered() {
        Color32::from_rgb(0x16, 0x1C, 0x24)
    } else {
        Color32::TRANSPARENT
    };
    let border = if active { RX } else { BORDER_STRONG };
    ui.painter().rect_filled(rect, 3.0, fill);
    ui.painter()
        .rect_stroke(rect, 3.0, Stroke::new(1.0_f32, border));
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        mono(10.0),
        if active { TEXT } else { MUTED },
    );
    resp
}

fn action_btn(ui: &mut egui::Ui, label: &str, primary: bool) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(label.into(), mono(11.5), TEXT);
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(galley.size().x + 28.0, 34.0), Sense::click());
    let (fill, border, col) = if primary {
        let f = if resp.hovered() {
            Color32::WHITE
        } else {
            PRIMARY
        };
        (f, f, BG)
    } else {
        let f = if resp.hovered() { PANEL2 } else { Color32::TRANSPARENT };
        (f, BORDER_STRONG, MUTED)
    };
    ui.painter().rect_filled(rect, 3.0, fill);
    ui.painter()
        .rect_stroke(rect, 3.0, Stroke::new(1.0_f32, border));
    ui.painter()
        .text(rect.center(), Align2::CENTER_CENTER, label, mono(11.5), col);
    resp
}

fn draw_logo(ui: &mut egui::Ui, sz: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(sz), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, sz * 0.2, BG);
    p.rect_stroke(rect, sz * 0.2, Stroke::new(1.5_f32, BORDER_STRONG));
    let pt = |nx: f32, ny: f32| egui::pos2(rect.left() + nx * sz, rect.top() + ny * sz);
    let dl = vec![
        pt(0.30, 0.18),
        pt(0.42, 0.18),
        pt(0.42, 0.52),
        pt(0.50, 0.52),
        pt(0.36, 0.72),
        pt(0.22, 0.52),
        pt(0.30, 0.52),
    ];
    let ul = vec![
        pt(0.70, 0.82),
        pt(0.58, 0.82),
        pt(0.58, 0.48),
        pt(0.50, 0.48),
        pt(0.64, 0.28),
        pt(0.78, 0.48),
        pt(0.70, 0.48),
    ];
    p.add(egui::Shape::convex_polygon(dl, RX, Stroke::NONE));
    p.add(egui::Shape::convex_polygon(ul, TX, Stroke::NONE));
}

fn render_logo_rgba(size: u32) -> Vec<u8> {
    let s = size as f32;
    let dl = [
        (0.30, 0.18),
        (0.42, 0.18),
        (0.42, 0.52),
        (0.50, 0.52),
        (0.36, 0.72),
        (0.22, 0.52),
        (0.30, 0.52),
    ];
    let ul = [
        (0.70, 0.82),
        (0.58, 0.82),
        (0.58, 0.48),
        (0.50, 0.48),
        (0.64, 0.28),
        (0.78, 0.48),
        (0.70, 0.48),
    ];
    let mut out = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let mut acc = [0u32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = (x as f32 + (sx as f32 + 0.5) * 0.25) / s;
                    let py = (y as f32 + (sy as f32 + 0.5) * 0.25) / s;
                    if !in_round_rect(px, py, 0.02, 0.20) {
                        continue;
                    }
                    let c = if in_poly(px, py, &dl) {
                        [0x22, 0xD3, 0xEE, 255]
                    } else if in_poly(px, py, &ul) {
                        [0xF5, 0x9E, 0x0B, 255]
                    } else if in_round_rect(px, py, 0.055, 0.17) {
                        [0x0B, 0x0E, 0x13, 255]
                    } else {
                        [0x2A, 0x34, 0x41, 255]
                    };
                    acc[0] += c[0];
                    acc[1] += c[1];
                    acc[2] += c[2];
                    acc[3] += c[3];
                }
            }
            let i = ((y * size + x) * 4) as usize;
            out[i] = (acc[0] / 16) as u8;
            out[i + 1] = (acc[1] / 16) as u8;
            out[i + 2] = (acc[2] / 16) as u8;
            out[i + 3] = (acc[3] / 16) as u8;
        }
    }
    out
}

fn in_round_rect(x: f32, y: f32, margin: f32, radius: f32) -> bool {
    let (x0, y0, x1, y1) = (margin, margin, 1.0 - margin, 1.0 - margin);
    if x < x0 || x > x1 || y < y0 || y > y1 {
        return false;
    }
    let cx = x.clamp(x0 + radius, x1 - radius);
    let cy = y.clamp(y0 + radius, y1 - radius);
    (x - cx).powi(2) + (y - cy).powi(2) <= radius * radius
}

fn in_poly(x: f32, y: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if (yi > y) != (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn make_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(b"OCPKG01\0").unwrap();
        gz.write_all(&(entries.len() as u32).to_le_bytes()).unwrap();
        for (rel, data) in entries {
            let b = rel.as_bytes();
            gz.write_all(&(b.len() as u16).to_le_bytes()).unwrap();
            gz.write_all(b).unwrap();
            gz.write_all(&(data.len() as u64).to_le_bytes()).unwrap();
            gz.write_all(data).unwrap();
        }
        gz.finish().unwrap()
    }

    #[test]
    fn opts_parse_handles_flags_and_uninstall_exe_name() {
        let args = [
            "--per-user",
            "--no-elevate",
            "--silent",
            "--no-shortcuts",
            "--no-kill",
            "--dir",
            r"C:\Temp\oc",
        ]
        .into_iter()
        .map(str::to_string);
        let opts = Opts::parse_from(args, Some("OpenConnectSetup.exe"));
        assert!(!opts.uninstall);
        assert!(opts.per_user);
        assert!(opts.no_elevate);
        assert!(opts.silent);
        assert!(opts.no_shortcuts);
        assert!(opts.no_kill);
        assert_eq!(opts.custom_dir, Some(PathBuf::from(r"C:\Temp\oc")));

        let uninst = Opts::parse_from(std::iter::empty::<String>(), Some("Uninstall.exe"));
        assert!(uninst.uninstall);
    }

    #[test]
    fn archive_extract_round_trips_and_rejects_unsafe_paths() {
        let tmp = std::env::temp_dir().join(format!("oc_setup_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let pkg = make_archive(&[
            ("OpenConnect.exe", b"MZ_FAKE"),
            ("bin/sing-box.exe", b"SB_FAKE"),
        ]);
        let prog = Arc::new(Mutex::new(ProgressState::default()));
        extract_payload_from_bytes(&tmp, &pkg, &prog).unwrap();
        assert_eq!(fs::read(tmp.join("OpenConnect.exe")).unwrap(), b"MZ_FAKE");
        assert_eq!(
            fs::read(tmp.join("bin").join("sing-box.exe")).unwrap(),
            b"SB_FAKE"
        );

        for bad in ["../evil.exe", r"C:\evil.exe", r"bin\..\evil.exe", "/abs"] {
            let bad_pkg = make_archive(&[(bad, b"x")]);
            let err = extract_payload_from_bytes(&tmp, &bad_pkg, &prog).unwrap_err();
            assert!(err.contains("Unsafe path"), "unexpected err for {bad}: {err}");
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
