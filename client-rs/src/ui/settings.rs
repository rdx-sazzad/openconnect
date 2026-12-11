use eframe::egui::{
    self, Align, Align2, Color32, Frame, Layout, Margin, Rect, RichText, Sense, Stroke, Vec2,
};

use crate::app::{AppState, Conn, SettingsTab};
use crate::engine;
use crate::platform;
use crate::policy::{AdblockLevel, DefaultRoute, DnsMode, ResolvedAppTarget};
use crate::theme::*;
use crate::ui::fmt_bytes;
use crate::v2ray::Subscription;
use crate::widgets::{self, Btn};

impl AppState {
    pub(crate) fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }

        if widgets::modal_backdrop(ctx, "settings_modal_backdrop") {
            self.show_settings = false;
            return;
        }

        let mut keep_open = true;
        let mut settings_dirty = false;
        let mut live_reload = false;
        let mut pending_default_route: Option<DefaultRoute> = None;
        let mut pending_app_target: Option<(String, ResolvedAppTarget)> = None;
        let mut pending_app_edit: Option<String> = None;
        let mut pending_app_remove: Option<String> = None;
        let mut open_select_app = false;
        let mut sync_sub_id: Option<String> = None;
        let mut delete_sub_id: Option<String> = None;
        let mut add_and_sync_sub = false;
        let mut do_download_xray = false;
        let mut do_refresh_cores = false;
        let mut do_open_data_dir = false;
        let mut do_export_backup = false;
        let mut do_import_file = false;
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut do_optimize_net = false;
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut do_restore_net = false;

        let max_h = (ctx.screen_rect().height() - 48.0).clamp(380.0, 620.0);
        let win_w = (ctx.screen_rect().width() - 48.0).clamp(520.0, 680.0);

        egui::Window::new("Settings")
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([win_w, max_h])
            .show(ctx, |ui| {
                let tab_opts: Vec<(SettingsTab, &'static str, Color32)> = SettingsTab::ALL
                    .iter()
                    .copied()
                    .map(|t| (t, t.label(), PRIMARY))
                    .collect();
                widgets::sliding_segmented(
                    ui,
                    "settings_tabs",
                    &tab_opts,
                    &mut self.settings_tab,
                    28.0,
                    9.5,
                    true,
                );
                ui.add_space(10.0);

                let scroll_h = (max_h - 102.0).max(200.0);
                egui::ScrollArea::vertical()
                    .id_salt("settings_body_scroll")
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.settings_tab {
                        SettingsTab::General => {
                            widgets::section_label(ui, "BEHAVIOR");
                            ui.add_space(6.0);
                            if widgets::checkbox(
                                ui,
                                &mut self.close_to_tray,
                                "Close button hides window to system tray",
                            )
                            .changed()
                            {
                                settings_dirty = true;
                            }
                            if widgets::checkbox(
                                ui,
                                &mut self.reduce_motion,
                                "Reduce UI motion & transitions",
                            )
                            .changed()
                            {
                                settings_dirty = true;
                            }
                            let mut auto_start = self.settings.auto_start;
                            if widgets::checkbox(
                                ui,
                                &mut auto_start,
                                "Start automatically at OS login",
                            )
                            .changed()
                            {
                                match platform::sync_auto_start(auto_start) {
                                    Ok(()) => {
                                        self.settings.auto_start = auto_start;
                                        settings_dirty = true;
                                    }
                                    Err(e) => {
                                        self.toast(format!("Auto-start error: {e}"));
                                    }
                                }
                            }
                            if widgets::checkbox(
                                ui,
                                &mut self.settings.blocklist_auto_update,
                                "Auto-download Adblock filter lists when enabled",
                            )
                            .changed()
                            {
                                settings_dirty = true;
                            }

                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(10.0);
                            widgets::section_label(ui, "PREFERRED THROUGHPUT UNIT");
                            ui.add_space(6.0);
                            if widgets::speed_unit_picker(
                                ui,
                                &mut self.settings.preferred_speed_unit,
                            ) {
                                settings_dirty = true;
                            }
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("Applies uniformly across live throughput, peak speeds, charts, and tray tooltip.")
                                    .font(sans(11.0))
                                    .color(DIM),
                            );

                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(10.0);
                            widgets::section_label(ui, "KEYBOARD SHORTCUTS");
                            ui.add_space(6.0);
                            let kb_w = ui.available_width();
                            for (k, desc) in [
                                ("Ctrl + Space", "Connect / Disconnect active profile"),
                                ("Ctrl + V", "Quick import VPN / V2Ray link from clipboard"),
                                ("Ctrl + 1 / 2 / 3", "Switch Overview / History / Logs"),
                                ("Ctrl + ,", "Open Settings"),
                                ("Ctrl + Q", "Quit OpenConnect"),
                                ("Esc", "Close active modal"),
                            ] {
                                let (r, _) =
                                    ui.allocate_exact_size(Vec2::new(kb_w, 20.0), Sense::hover());
                                let r_key = Rect::from_min_size(r.min, Vec2::new(136.0, 20.0));
                                let r_desc = Rect::from_min_max(
                                    egui::pos2(r_key.right() + 10.0, r.top()),
                                    r.max,
                                );
                                let p = ui.painter();
                                widgets::paint_text_clipped(
                                    p,
                                    r_key,
                                    k,
                                    mono(10.0),
                                    RX,
                                    Align2::LEFT_CENTER,
                                );
                                widgets::paint_text_clipped(
                                    p,
                                    r_desc,
                                    desc,
                                    sans(11.5),
                                    MUTED,
                                    Align2::LEFT_CENTER,
                                );
                            }
                        }
                        SettingsTab::Network => {
                            widgets::section_label(ui, "LOCAL MIXED PROXY (SOCKS5 + HTTP)");
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Listen Port:").font(sans(12.0)).color(TEXT));
                                let r = ui.add(
                                    egui::TextEdit::singleline(&mut self.settings_port_buf)
                                        .desired_width(86.0)
                                        .font(mono(11.0)),
                                );
                                let commit_port = r.lost_focus()
                                    || ui.input(|i| i.key_pressed(egui::Key::Enter) && r.has_focus());
                                if commit_port {
                                    if let Ok(p) = self.settings_port_buf.trim().parse::<u16>() {
                                        if p >= 1024 && p != self.settings.local_proxy_port {
                                            self.settings.local_proxy_port = p;
                                            settings_dirty = true;
                                            live_reload = true;
                                        }
                                    } else {
                                        self.settings_port_buf =
                                            self.settings.local_proxy_port.to_string();
                                    }
                                }
                                ui.label(
                                    RichText::new("(default 10890)")
                                        .font(mono(9.5))
                                        .color(DIM),
                                );
                            });
                            ui.add_space(4.0);
                            if widgets::checkbox(
                                ui,
                                &mut self.settings.allow_lan_proxy,
                                "Allow LAN devices to share proxy (bind 0.0.0.0 instead of 127.0.0.1)",
                            )
                            .changed()
                            {
                                settings_dirty = true;
                                live_reload = true;
                            }

                            ui.add_space(10.0);
                            ui.separator();
                            ui.add_space(10.0);
                            #[cfg(windows)]
                            widgets::section_label(ui, "THROUGHPUT & WINDOWS NETWORK OPTIMIZER");
                            #[cfg(not(windows))]
                            widgets::section_label(ui, "THROUGHPUT & QUIC OPTIMIZATION");
                            ui.add_space(6.0);
                            #[cfg(windows)]
                            if widgets::checkbox(
                                ui,
                                &mut self.settings.auto_optimize_network,
                                "Auto-optimize Windows network on launch/connect (Path MTU, Wi-Fi RSC, AC Power)",
                            )
                            .changed()
                            {
                                settings_dirty = true;
                            }
                            if widgets::checkbox(
                                ui,
                                &mut self.settings.block_quic_on_tcp,
                                "Reject UDP QUIC/HTTP3 on TCP proxies (prevents browser UDP-over-TCP slowdown)",
                            )
                            .changed()
                            {
                                settings_dirty = true;
                                live_reload = true;
                            }
                            if widgets::checkbox(
                                ui,
                                &mut self.settings.block_quic_on_cap,
                                "Reject UDP QUIC/HTTP3 when Speed Cap is active (forces browsers onto TCP cap)",
                            )
                            .changed()
                            {
                                settings_dirty = true;
                                live_reload = true;
                            }
                            #[cfg(windows)]
                            {
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    let opt_busy = self.pending_net_opt_rx.is_some();
                                    let rst_busy = self.pending_net_restore_rx.is_some();
                                    if widgets::key_enabled(
                                        ui,
                                        if opt_busy {
                                            "OPTIMIZING…"
                                        } else {
                                            "OPTIMIZE NETWORK NOW"
                                        },
                                        Btn::Secondary,
                                        !opt_busy && !rst_busy,
                                    )
                                    .on_hover_text("Probes ISP Path MTU to your active server, clamps Wi-Fi/NIC MTU persistently, disables Wi-Fi RSC, enables PMTUD black-hole detection & sets Max Wireless Performance")
                                    .clicked()
                                        && !opt_busy
                                        && !rst_busy
                                    {
                                        do_optimize_net = true;
                                    }
                                    if widgets::key_enabled(
                                        ui,
                                        if rst_busy {
                                            "RESTORING…"
                                        } else {
                                            "RESTORE DEFAULTS"
                                        },
                                        Btn::Ghost,
                                        !opt_busy && !rst_busy,
                                    )
                                    .on_hover_text("Restore active adapter MTU to 1500, re-enable RSC, and clear PMTUD override")
                                    .clicked()
                                        && !opt_busy
                                        && !rst_busy
                                    {
                                        do_restore_net = true;
                                    }
                                });
                                if let Some(ref summary) = self.last_net_opt_summary {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!("Status: {summary}"))
                                            .font(mono(9.5))
                                            .color(OK),
                                    );
                                }
                            }

                            ui.add_space(10.0);
                            ui.separator();
                            ui.add_space(10.0);
                            widgets::section_label(ui, "DEFAULTS FOR NEW PROFILES");
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Default DNS:").font(sans(12.0)).color(TEXT));
                                let dns_items: Vec<(DnsMode, String, Color32)> = DnsMode::ALL
                                    .iter()
                                    .copied()
                                    .map(|m| (m, m.label().to_string(), RX))
                                    .collect();
                                if let Some(p) = widgets::themed_dropdown(
                                    ui,
                                    "settings_def_dns",
                                    self.settings.default_dns.mode.label(),
                                    230.0,
                                    28.0,
                                    RX,
                                    &dns_items,
                                    &self.settings.default_dns.mode,
                                ) {
                                    self.settings.default_dns.mode = p;
                                    settings_dirty = true;
                                }
                            });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Default Adblock:").font(sans(12.0)).color(TEXT),
                                );
                                let opts = [
                                    (AdblockLevel::Off, "OFF", MUTED),
                                    (AdblockLevel::Standard, "STANDARD", OK),
                                    (AdblockLevel::Strict, "STRICT", TX),
                                ];
                                if widgets::sliding_segmented(
                                    ui,
                                    "settings_def_ab",
                                    &opts,
                                    &mut self.settings.default_adblock.level,
                                    26.0,
                                    9.5,
                                    false,
                                ) {
                                    self.settings.default_adblock.enabled =
                                        self.settings.default_adblock.level != AdblockLevel::Off;
                                    settings_dirty = true;
                                }
                            });
                        }
                        SettingsTab::Routing => {
                            let eff_primary = self.orchestrator.effective_primary();
                            ui.label(
                                RichText::new("Unified Multi-Mode Routing Policy: pick one Default Route for all traffic, then override specific apps below with a single dropdown.")
                                    .font(sans(11.5))
                                    .color(MUTED),
                            );
                            ui.add_space(8.0);

                            ui.horizontal_wrapped(|ui| {
                                widgets::section_label(ui, "DEFAULT ROUTE");
                                ui.add_space(6.0);
                                let mut def_items: Vec<(DefaultRoute, String, Color32)> =
                                    Vec::new();
                                def_items.push((
                                    DefaultRoute::ActivePrimary,
                                    "AUTO (ACTIVE TUNNEL)".to_string(),
                                    PRIMARY,
                                ));
                                for name in self.profiles.map.keys() {
                                    let live = self.orchestrator.slot_conn(name) == Conn::Connected;
                                    def_items.push((
                                        DefaultRoute::Profile(name.clone()),
                                        if live {
                                            format!("● {name}")
                                        } else {
                                            format!("○ {name}")
                                        },
                                        if live { OK } else { MUTED },
                                    ));
                                }
                                def_items.push((
                                    DefaultRoute::Direct,
                                    "DIRECT (Bypass All)".to_string(),
                                    WARN,
                                ));
                                let cur_def = &self.settings.routing_policy.default_route;
                                if let Some(picked) = widgets::themed_dropdown(
                                    ui,
                                    "settings_def_route_dd",
                                    &cur_def.label(eff_primary.as_deref()),
                                    220.0,
                                    28.0,
                                    RX,
                                    &def_items,
                                    cur_def,
                                ) {
                                    if &picked != cur_def {
                                        pending_default_route = Some(picked);
                                    }
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if widgets::key(ui, "+ ADD APP", Btn::Secondary).clicked() {
                                        open_select_app = true;
                                    }
                                });
                            });

                            ui.add_space(10.0);
                            ui.separator();
                            ui.add_space(8.0);
                            widgets::section_label(ui, "PER-APPLICATION OVERRIDES");
                            ui.add_space(6.0);

                            if self.settings.routing_policy.app_rules.is_empty() {
                                ui.label(
                                    RichText::new("No per-app routing overrides yet. All applications follow the Default Route.")
                                        .font(sans(11.5))
                                        .color(DIM),
                                );
                            } else {
                                let def_lbl = self
                                    .settings
                                    .routing_policy
                                    .default_route
                                    .label(eff_primary.as_deref());
                                let mut target_items = vec![
                                    (
                                        ResolvedAppTarget::Default,
                                        format!("DEFAULT ({def_lbl})"),
                                        MUTED,
                                    ),
                                    (
                                        ResolvedAppTarget::Direct,
                                        "DIRECT (Bypass)".to_string(),
                                        WARN,
                                    ),
                                ];
                                for name in self.profiles.map.keys() {
                                    let live = self.orchestrator.slot_conn(name) == Conn::Connected;
                                    target_items.push((
                                        ResolvedAppTarget::Profile(name.clone()),
                                        if live {
                                            format!("● {name}")
                                        } else {
                                            format!("○ {name}")
                                        },
                                        if live { OK } else { DIM },
                                    ));
                                }
                                target_items.push((
                                    ResolvedAppTarget::Block,
                                    "BLOCK".to_string(),
                                    DANGER,
                                ));

                                let keys: Vec<String> = self
                                    .settings
                                    .routing_policy
                                    .app_rules
                                    .keys()
                                    .cloned()
                                    .collect();
                                let matrix_w = ui.available_width();
                                let pad_x = 8.0_f32;
                                let dd_w = 164.0_f32;
                                let edit_w = 50.0_f32;
                                let del_w = 44.0_f32;
                                let gap = 8.0_f32;

                                // Header aligned to every rule row
                                let (hdr_r, _) = ui
                                    .allocate_exact_size(Vec2::new(matrix_w, 18.0), Sense::hover());
                                {
                                    let r_del_h = Rect::from_min_size(
                                        egui::pos2(hdr_r.right() - pad_x - del_w, hdr_r.top()),
                                        Vec2::new(del_w, hdr_r.height()),
                                    );
                                    let r_edit_h = Rect::from_min_size(
                                        egui::pos2(r_del_h.left() - gap - edit_w, hdr_r.top()),
                                        Vec2::new(edit_w, hdr_r.height()),
                                    );
                                    let r_dd_h = Rect::from_min_size(
                                        egui::pos2(r_edit_h.left() - gap * 1.5 - dd_w, hdr_r.top()),
                                        Vec2::new(dd_w, hdr_r.height()),
                                    );
                                    let r_app_h = Rect::from_min_max(
                                        egui::pos2(hdr_r.left() + pad_x, hdr_r.top()),
                                        egui::pos2(
                                            (r_dd_h.left() - gap).max(hdr_r.left() + pad_x + 60.0),
                                            hdr_r.bottom(),
                                        ),
                                    );
                                    let p = ui.painter();
                                    widgets::paint_text_clipped(
                                        p,
                                        r_app_h,
                                        "APPLICATION",
                                        mono(9.0),
                                        DIM,
                                        Align2::LEFT_CENTER,
                                    );
                                    widgets::paint_text_clipped(
                                        p,
                                        r_dd_h,
                                        "ROUTE",
                                        mono(9.0),
                                        DIM,
                                        Align2::LEFT_CENTER,
                                    );
                                    widgets::paint_text_clipped(
                                        p,
                                        Rect::from_min_max(r_edit_h.min, r_del_h.max),
                                        "ACTIONS",
                                        mono(9.0),
                                        DIM,
                                        Align2::RIGHT_CENTER,
                                    );
                                }
                                ui.add_space(2.0);
                                let (sep_r, _) =
                                    ui.allocate_exact_size(Vec2::new(matrix_w, 1.0), Sense::hover());
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(sep_r.left(), sep_r.center().y),
                                        egui::pos2(sep_r.right(), sep_r.center().y),
                                    ],
                                    Stroke::new(1.0_f32, BORDER),
                                );
                                ui.add_space(4.0);

                                for (idx, exe) in keys.iter().enumerate() {
                                    let target = self.settings.routing_policy.effective_target(exe);
                                    let pill_lbl = match &target {
                                        ResolvedAppTarget::Default => "DEFAULT".to_string(),
                                        ResolvedAppTarget::Direct => "DIRECT".to_string(),
                                        ResolvedAppTarget::Block => "BLOCK".to_string(),
                                        ResolvedAppTarget::Profile(p) => p.clone(),
                                    };
                                    let pill_col = match &target {
                                        ResolvedAppTarget::Default => MUTED,
                                        ResolvedAppTarget::Direct => WARN,
                                        ResolvedAppTarget::Block => DANGER,
                                        ResolvedAppTarget::Profile(_) => OK,
                                    };
                                    let row_h = 30.0_f32;
                                    let (row_rect, row_resp) = ui.allocate_exact_size(
                                        Vec2::new(matrix_w, row_h),
                                        Sense::hover(),
                                    );
                                    let bg_idx = ui.painter().add(egui::Shape::Noop);

                                    let r_del = Rect::from_min_size(
                                        egui::pos2(
                                            row_rect.right() - pad_x - del_w,
                                            row_rect.center().y - 12.0,
                                        ),
                                        Vec2::new(del_w, 24.0),
                                    );
                                    let r_edit = Rect::from_min_size(
                                        egui::pos2(
                                            r_del.left() - gap - edit_w,
                                            row_rect.center().y - 12.0,
                                        ),
                                        Vec2::new(edit_w, 24.0),
                                    );
                                    let r_dd = Rect::from_min_size(
                                        egui::pos2(
                                            r_edit.left() - gap * 1.5 - dd_w,
                                            row_rect.center().y - 12.0,
                                        ),
                                        Vec2::new(dd_w, 24.0),
                                    );
                                    let r_app = Rect::from_min_max(
                                        egui::pos2(row_rect.left() + pad_x, row_rect.top()),
                                        egui::pos2(
                                            (r_dd.left() - gap).max(row_rect.left() + pad_x + 60.0),
                                            row_rect.bottom(),
                                        ),
                                    );

                                    widgets::paint_text_clipped(
                                        ui.painter(),
                                        r_app,
                                        exe,
                                        mono(10.5),
                                        TEXT,
                                        Align2::LEFT_CENTER,
                                    );

                                    let mut dd_ui = ui.new_child(
                                        egui::UiBuilder::new()
                                            .max_rect(r_dd)
                                            .layout(Layout::left_to_right(Align::Center)),
                                    );
                                    if let Some(new_t) = widgets::themed_dropdown(
                                        &mut dd_ui,
                                        ("matrix_app_dd", exe.as_str(), idx),
                                        &pill_lbl,
                                        dd_w,
                                        24.0,
                                        pill_col,
                                        &target_items,
                                        &target,
                                    ) {
                                        pending_app_target = Some((exe.clone(), new_t));
                                    }

                                    let mut edit_ui = ui.new_child(
                                        egui::UiBuilder::new()
                                            .max_rect(r_edit)
                                            .layout(Layout::left_to_right(Align::Center)),
                                    );
                                    let edit_resp = widgets::key_compact(
                                        &mut edit_ui,
                                        "EDIT",
                                        Btn::Secondary,
                                        edit_w,
                                        24.0,
                                    );
                                    if edit_resp.clicked() {
                                        pending_app_edit = Some(exe.clone());
                                    }

                                    let mut del_ui = ui.new_child(
                                        egui::UiBuilder::new()
                                            .max_rect(r_del)
                                            .layout(Layout::left_to_right(Align::Center)),
                                    );
                                    let del_resp = widgets::key_compact(
                                        &mut del_ui,
                                        "DEL",
                                        Btn::Ghost,
                                        del_w,
                                        24.0,
                                    );
                                    if del_resp.clicked() {
                                        pending_app_remove = Some(exe.clone());
                                    }

                                    let row_hot = row_resp.hovered()
                                        || edit_resp.hovered()
                                        || del_resp.hovered()
                                        || ui
                                            .ctx()
                                            .pointer_hover_pos()
                                            .is_some_and(|p| r_dd.contains(p));
                                    let bg = if row_hot {
                                        PANEL2
                                    } else if idx % 2 == 1 {
                                        Color32::from_rgba_unmultiplied(22, 27, 34, 120)
                                    } else {
                                        Color32::TRANSPARENT
                                    };
                                    ui.painter()
                                        .set(bg_idx, egui::Shape::rect_filled(row_rect, 3.0, bg));
                                }
                            }
                        }
                        SettingsTab::Subscriptions => {
                            widgets::section_label(ui, "ADD V2RAY / XRAY SUBSCRIPTION");
                            ui.add_space(6.0);
                            let w = ui.available_width();
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.sub_draft_name)
                                        .hint_text("Name (e.g. Provider A)")
                                        .desired_width(150.0)
                                        .font(mono(10.5)),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.sub_draft_url)
                                        .hint_text("https://provider.example/sub/token")
                                        .desired_width((w - 270.0).max(160.0))
                                        .font(mono(10.5)),
                                );
                                let can_add = !self.sub_draft_url.trim().is_empty()
                                    && self.pending_sub_rx.is_none();
                                if widgets::key_enabled(ui, "ADD & SYNC", Btn::Secondary, can_add)
                                    .clicked()
                                    && can_add
                                {
                                    add_and_sync_sub = true;
                                }
                            });

                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(8.0);
                            widgets::section_label(ui, "CONFIGURED SUBSCRIPTIONS");
                            ui.add_space(6.0);

                            if self.settings.subscriptions.is_empty() {
                                ui.label(
                                    RichText::new("No subscriptions added yet. Paste a V2Ray/Xray/Clash subscription URL above to auto-sync nodes and traffic quotas.")
                                        .font(sans(11.5))
                                        .color(DIM),
                                );
                            } else {
                                let busy = self.pending_sub_rx.is_some();
                                for sub in &self.settings.subscriptions {
                                    Frame::none()
                                        .fill(Color32::from_rgb(0x0E, 0x13, 0x1A))
                                        .stroke(Stroke::new(1.0_f32, BORDER))
                                        .rounding(3.0)
                                        .inner_margin(Margin::same(10.0))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new(&sub.name)
                                                        .font(mono(11.5))
                                                        .color(TEXT),
                                                );
                                                widgets::badge_pill(
                                                    ui,
                                                    &format!("{} NODES", sub.node_count),
                                                    RX,
                                                );
                                                ui.with_layout(
                                                    Layout::right_to_left(Align::Center),
                                                    |ui| {
                                                        if widgets::key_compact(
                                                            ui,
                                                            "DELETE",
                                                            Btn::Danger,
                                                            64.0,
                                                            24.0,
                                                        )
                                                        .clicked()
                                                        {
                                                            delete_sub_id = Some(sub.id.clone());
                                                        }
                                                        if widgets::key_compact(
                                                            ui,
                                                            if busy { "SYNCING…" } else { "SYNC" },
                                                            Btn::Secondary,
                                                            64.0,
                                                            24.0,
                                                        )
                                                        .clicked()
                                                            && !busy
                                                        {
                                                            sync_sub_id = Some(sub.id.clone());
                                                        }
                                                    },
                                                );
                                            });
                                            ui.label(
                                                RichText::new(&sub.url)
                                                    .font(mono(9.5))
                                                    .color(DIM),
                                            );
                                            let mut meta = Vec::new();
                                            if let Some(ref lu) = sub.last_updated {
                                                meta.push(format!("Updated: {lu}"));
                                            }
                                            if sub.total_bytes > 0 {
                                                let used = sub.upload_bytes.saturating_add(sub.download_bytes);
                                                meta.push(format!(
                                                    "Traffic: {} / {}",
                                                    fmt_bytes(used),
                                                    fmt_bytes(sub.total_bytes)
                                                ));
                                            }
                                            if sub.expire_ts > 0 {
                                                if let Some(dt) =
                                                    chrono::DateTime::from_timestamp(sub.expire_ts, 0)
                                                {
                                                    meta.push(format!(
                                                        "Expires: {}",
                                                        dt.format("%Y-%m-%d")
                                                    ));
                                                }
                                            }
                                            if !meta.is_empty() {
                                                ui.label(
                                                    RichText::new(meta.join(" · "))
                                                        .font(mono(9.5))
                                                        .color(MUTED),
                                                );
                                            }
                                        });
                                    ui.add_space(6.0);
                                }
                            }
                        }
                        SettingsTab::Cores => {
                            widgets::section_label(ui, "ROUTING & TUNNEL CORES");
                            ui.add_space(6.0);

                            let oc_found = self.engine_path.as_ref().map(|(p, _)| p.display().to_string());
                            let sb_found = engine::find_singbox().map(|p| p.display().to_string());
                            let xr_found = engine::find_xray().map(|p| p.display().to_string());

                            core_status_card(
                                ui,
                                "OpenConnect Core",
                                Some(self.orchestrator.engine_version.as_str()),
                                oc_found.as_deref(),
                                "Cisco AnyConnect / SSL VPN",
                            );
                            ui.add_space(6.0);
                            core_status_card(
                                ui,
                                "sing-box Engine",
                                self.orchestrator.singbox_version.as_deref(),
                                sb_found.as_deref(),
                                "WireGuard, VLESS/Reality, VMess, Trojan, Hysteria2, TUIC, SS, TUN Router & Adblock",
                            );
                            ui.add_space(6.0);
                            core_status_card(
                                ui,
                                "xray-core Sidecar (Optional)",
                                self.orchestrator.xray_version.as_deref(),
                                xr_found.as_deref(),
                                "Required only for XHTTP transport, Xray Raw JSON, or explicit Xray Core preference",
                            );

                            ui.add_space(10.0);
                            ui.horizontal_wrapped(|ui| {
                                let dl_busy = self.pending_xray_dl_rx.is_some();
                                let lbl = if dl_busy {
                                    "DOWNLOADING XRAY-CORE…"
                                } else if xr_found.is_some() {
                                    "UPDATE XRAY-CORE"
                                } else {
                                    "INSTALL XRAY-CORE (1-CLICK)"
                                };
                                if widgets::key_enabled(ui, lbl, Btn::Secondary, !dl_busy).clicked()
                                    && !dl_busy
                                {
                                    do_download_xray = true;
                                }
                                if widgets::key(ui, "RESCAN CORES", Btn::Ghost).clicked() {
                                    do_refresh_cores = true;
                                }
                            });

                            ui.add_space(14.0);
                            ui.separator();
                            ui.add_space(10.0);
                            widgets::section_label(ui, "DATA & BACKUP");
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!(
                                    "Data directory: {}",
                                    crate::store::data_dir().display()
                                ))
                                .font(mono(9.5))
                                .color(DIM),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if widgets::key(ui, "OPEN DATA FOLDER", Btn::Secondary).clicked() {
                                    do_open_data_dir = true;
                                }
                                let picking = self.settings_import_pick_rx.is_some();
                                if widgets::key_enabled(
                                    ui,
                                    if picking { "OPENING…" } else { "IMPORT CONFIG / BACKUP…" },
                                    Btn::Secondary,
                                    !picking,
                                )
                                .on_hover_text("Select .json (sing-box / Xray / OpenConnect backup), .conf, or .txt config files")
                                .clicked()
                                    && !picking
                                {
                                    do_import_file = true;
                                }
                                if widgets::key(ui, "EXPORT BACKUP JSON", Btn::Secondary).clicked()
                                {
                                    do_export_backup = true;
                                }
                            });
                        }
                    });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::key(ui, "CLOSE", Btn::Primary).clicked() {
                            keep_open = false;
                        }
                    });
                });
            });

        if settings_dirty {
            self.save_settings();
        }
        if live_reload && self.orchestrator.has_connected_or_working() {
            self.apply_live_profile_changes();
        }
        if let Some(def) = pending_default_route {
            self.set_default_route(def);
        }
        if let Some((exe, target)) = pending_app_target {
            self.set_unified_app_target(&exe, target);
        }
        if let Some(exe) = pending_app_remove {
            self.settings.routing_policy.remove(&exe);
            self.save_settings();
            self.apply_live_profile_changes();
            self.toast(format!("Removed override for {exe}."));
        }
        if let Some(exe) = pending_app_edit {
            self.show_settings = false;
            self.open_app_config_modal(&exe, false);
            return;
        }
        if open_select_app {
            self.show_settings = false;
            self.open_select_app_modal();
            return;
        }
        if add_and_sync_sub {
            let url = self.sub_draft_url.trim().to_string();
            let name = if self.sub_draft_name.trim().is_empty() {
                url.split("://")
                    .nth(1)
                    .and_then(|s| s.split('/').next())
                    .unwrap_or("Subscription")
                    .to_string()
            } else {
                self.sub_draft_name.trim().to_string()
            };
            let id = crate::v2ray::generate_short_id("sub");
            let sub = Subscription {
                id,
                name,
                url,
                ..Default::default()
            };
            self.settings.subscriptions.push(sub.clone());
            self.save_settings();
            self.sub_draft_name.clear();
            self.sub_draft_url.clear();
            self.start_sync_subscription(&sub);
        }
        if let Some(id) = sync_sub_id {
            if let Some(sub) = self
                .settings
                .subscriptions
                .iter()
                .find(|s| s.id == id)
                .cloned()
            {
                self.start_sync_subscription(&sub);
            }
        }
        if let Some(id) = delete_sub_id {
            self.settings.subscriptions.retain(|s| s.id != id);
            let removed = self.profiles.remove_subscription_nodes(&id);
            self.profiles.save();
            self.save_settings();
            self.toast(format!("Deleted subscription and {removed} synced node(s)."));
        }
        if do_download_xray {
            self.start_download_xray();
        }
        if do_refresh_cores {
            self.engine_path = engine::find_engine();
            self.orchestrator.refresh_core_versions();
            self.toast("Rescanned VPN & proxy core binaries.");
        }
        if do_open_data_dir {
            platform::open_folder(&crate::store::data_dir());
        }
        if do_import_file {
            self.settings_import_pick_rx = Some(platform::spawn_pick_config_files_dialog());
        }
        if do_optimize_net {
            let host = self
                .profile()
                .map(|p| p.server.clone())
                .filter(|s| !s.trim().is_empty());
            self.start_network_optimize(host, true, false);
        }
        if do_restore_net {
            self.start_restore_network_defaults();
        }
        if do_export_backup {
            let path = crate::store::data_dir().join(format!(
                "openconnect_backup_{}.json",
                chrono::Local::now().format("%Y%m%d_%H%M%S")
            ));
            let bundle = serde_json::json!({
                "profiles": &self.profiles.map,
                "settings": &self.settings,
            });
            match serde_json::to_string_pretty(&bundle)
                .map_err(|e| e.to_string())
                .and_then(|s| {
                    crate::store::atomic_write_file(&path, &s).map_err(|e| e.to_string())
                })
            {
                Ok(()) => self.toast(format!("Backup saved to {}", path.display())),
                Err(e) => self.toast(format!("Backup failed: {e}")),
            }
        }
        if !keep_open {
            self.show_settings = false;
        }
    }
}

fn core_status_card(
    ui: &mut egui::Ui,
    name: &str,
    version: Option<&str>,
    path: Option<&str>,
    desc: &str,
) {
    let found = path.is_some();
    Frame::none()
        .fill(Color32::from_rgb(0x0E, 0x13, 0x1A))
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(3.0)
        .inner_margin(Margin::same(10.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(name).font(mono(11.5)).color(TEXT));
                if found {
                    widgets::badge_pill(
                        ui,
                        version.unwrap_or("INSTALLED"),
                        OK,
                    );
                } else {
                    widgets::badge_pill(ui, "NOT FOUND", WARN);
                }
            });
            ui.label(RichText::new(desc).font(sans(11.0)).color(MUTED));
            if let Some(p) = path {
                ui.label(RichText::new(p).font(mono(9.0)).color(DIM));
            }
        });
}
