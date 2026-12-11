use eframe::egui::{self, Align, Align2, Color32, Layout, Rect, RichText, Sense, Stroke, Vec2};

use crate::app::AppState;
use crate::platform;
use crate::policy::{self, AppRouteAction, PolicyScope};
use crate::theme::*;
use crate::widgets::{self, Btn};

impl AppState {
    pub(crate) fn delete_confirmation_modal(&mut self, ctx: &egui::Context) {
        let Some(target) = self.confirm_delete_profile.clone() else {
            return;
        };
        let dt = self.del_modal_at.elapsed().as_secs_f32();
        let t = if dt < 0.12 && !self.reduce_motion {
            ctx.request_repaint();
            ease_out_cubic(dt / 0.12)
        } else {
            1.0
        };

        if widgets::modal_backdrop(ctx, "delete_modal_backdrop") {
            self.confirm_delete_profile = None;
            return;
        }

        egui::Window::new("Delete Profile")
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([380.0, 148.0])
            .show(ctx, |ui| {
                ui.multiply_opacity(t);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Delete profile '{target}'?"))
                        .font(mono(12.0))
                        .color(TEXT),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Traffic history for this profile is archived and preserved.")
                        .font(sans(11.5))
                        .color(MUTED),
                );
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::key(ui, "DELETE", Btn::Danger).clicked() {
                            if self.orchestrator.slots.contains_key(&target) {
                                self.disconnect_profile_named(&target);
                            }
                            if !self.profiles.remove(&target) {
                                self.confirm_delete_profile = None;
                                self.toast("Cannot delete the last remaining profile.");
                                return;
                            }
                            self.profiles.save();
                            self.store.archive_profile(&target);
                            self.settings.routing_policy.remove_profile(&target);
                            if self.orchestrator.primary_profile.as_deref() == Some(target.as_str()) {
                                self.orchestrator.primary_profile = None;
                            }
                            if self.settings.history_filter == policy::HistoryFilter::Profile(target.clone()) {
                                self.settings.history_filter = policy::HistoryFilter::AllProfiles;
                            }
                            if self.selected == target {
                                self.selected = self
                                    .profiles
                                    .map
                                    .keys()
                                    .next()
                                    .cloned()
                                    .unwrap_or_default();
                                if let Some(p) = self.profiles.map.get(&self.selected) {
                                    self.active_mode = p.protocol;
                                }
                            }
                            self.save_settings();
                            self.confirm_delete_profile = None;
                            self.toast(format!("Deleted profile '{target}'."));
                        }
                        if widgets::key(ui, "CANCEL", Btn::Secondary).clicked() {
                            self.confirm_delete_profile = None;
                        }
                    });
                });
            });
    }

    pub(crate) fn tls_warning_modal(&mut self, ctx: &egui::Context) {
        if !self.confirm_tls_connect {
            return;
        }
        let dt = self.tls_modal_at.elapsed().as_secs_f32();
        let t = if dt < 0.12 && !self.reduce_motion {
            ctx.request_repaint();
            ease_out_cubic(dt / 0.12)
        } else {
            1.0
        };

        if widgets::modal_backdrop(ctx, "tls_modal_backdrop") {
            self.confirm_tls_connect = false;
            self.pending_connect_target = None;
            return;
        }

        egui::Window::new("TLS Verify Off")
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([390.0, 158.0])
            .show(ctx, |ui| {
                ui.multiply_opacity(t);
                ui.add_space(4.0);
                ui.label(
                    RichText::new("TLS VERIFY OFF")
                        .font(mono(12.0))
                        .color(DANGER),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Server identity is not verified. Anyone able to intercept traffic can read your credentials.")
                        .font(sans(12.0))
                        .color(TEXT),
                );
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::key(ui, "CONNECT ANYWAY", Btn::Danger).clicked() {
                            self.confirm_tls_connect = false;
                            self.connect_internal(ctx, true);
                        }
                        if widgets::key(ui, "CANCEL", Btn::Secondary).clicked() {
                            self.confirm_tls_connect = false;
                            self.pending_connect_target = None;
                        }
                    });
                });
            });
    }

    pub(crate) fn select_app_window(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.select_app_modal.take() else {
            return;
        };

        if let Some(ref rx) = modal.pick_rx {
            match rx.try_recv() {
                Ok(picked) => {
                    modal.pick_rx = None;
                    if let Some((exe, path)) = picked {
                        self.select_and_add_app(&exe, Some(path));
                        return;
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    modal.pick_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }

        let dt = modal.opened_at.elapsed().as_secs_f32();
        let t = if dt < 0.12 && !self.reduce_motion {
            ctx.request_repaint();
            ease_out_cubic(dt / 0.12)
        } else {
            1.0
        };

        if widgets::modal_backdrop(ctx, "select_app_backdrop") {
            return;
        }

        let mut keep_open = true;
        let mut chosen: Option<(String, Option<std::path::PathBuf>)> = None;
        let mut do_refresh = false;
        let mut do_browse = false;

        egui::Window::new("Add Application")
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([560.0, 460.0])
            .show(ctx, |ui| {
                ui.multiply_opacity(t);
                let modal_w = ui.available_width().max(520.0);
                ui.set_width(modal_w);

                let browse_w = 100.0_f32;
                let refresh_w = 76.0_f32;
                let top_gap = 6.0_f32;
                let search_w = (modal_w - browse_w - refresh_w - top_gap * 2.0).max(180.0);

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = top_gap;
                    ui.add(
                        egui::TextEdit::singleline(&mut modal.search)
                            .hint_text("Search running apps or type process.exe…")
                            .min_size(Vec2::new(search_w, 26.0))
                            .desired_width(search_w)
                            .font(mono(10.5)),
                    );
                    let browse_busy = modal.pick_rx.is_some();
                    if widgets::key_compact(
                        ui,
                        if browse_busy { "BROWSING…" } else { "BROWSE .EXE" },
                        Btn::Secondary,
                        browse_w,
                        26.0,
                    )
                    .clicked()
                        && !browse_busy
                    {
                        do_browse = true;
                    }
                    if widgets::key_compact(ui, "REFRESH", Btn::Ghost, refresh_w, 26.0).clicked() {
                        do_refresh = true;
                    }
                });

                ui.add_space(6.0);
                let q = modal.search.trim().to_ascii_lowercase();
                if !q.is_empty()
                    && !modal
                        .running_apps
                        .iter()
                        .any(|(n, _)| n.to_ascii_lowercase() == q)
                {
                    let (custom_rect, _) =
                        ui.allocate_exact_size(Vec2::new(modal_w, 28.0), Sense::hover());
                    ui.painter().rect_filled(
                        custom_rect,
                        3.0,
                        Color32::from_rgba_unmultiplied(RX.r(), RX.g(), RX.b(), 18),
                    );
                    let add_custom_w = 108.0_f32;
                    let btn_rect = Rect::from_min_size(
                        egui::pos2(
                            custom_rect.right() - 8.0 - add_custom_w,
                            custom_rect.center().y - 11.0,
                        ),
                        Vec2::new(add_custom_w, 22.0),
                    );
                    let lbl_rect = Rect::from_min_max(
                        egui::pos2(custom_rect.left() + 8.0, custom_rect.top()),
                        egui::pos2(btn_rect.left() - 10.0, custom_rect.bottom()),
                    );
                    widgets::paint_text_clipped(
                        ui.painter(),
                        lbl_rect,
                        &format!("Custom process: {}", modal.search.trim()),
                        mono(10.5),
                        RX,
                        Align2::LEFT_CENTER,
                    );
                    let mut btn_ui = ui.new_child(
                        egui::UiBuilder::new()
                            .max_rect(btn_rect)
                            .layout(Layout::left_to_right(Align::Center)),
                    );
                    if widgets::key_compact(
                        &mut btn_ui,
                        "+ ADD CUSTOM",
                        Btn::Secondary,
                        add_custom_w,
                        22.0,
                    )
                    .clicked()
                    {
                        chosen = Some((modal.search.trim().to_string(), None));
                    }
                    ui.add_space(4.0);
                }

                // Column header aligned identically to every running-app row
                let pad_l = 8.0_f32;
                let pad_r = 16.0_f32;
                let exe_w = 172.0_f32;
                let btn_w = 60.0_f32;
                let col_gap = 10.0_f32;

                let (hdr_rect, _) =
                    ui.allocate_exact_size(Vec2::new(modal_w, 18.0), Sense::hover());
                {
                    let r_exe = Rect::from_min_size(
                        egui::pos2(hdr_rect.left() + pad_l, hdr_rect.top()),
                        Vec2::new(exe_w, hdr_rect.height()),
                    );
                    let r_btn = Rect::from_min_size(
                        egui::pos2(hdr_rect.right() - pad_r - btn_w, hdr_rect.top()),
                        Vec2::new(btn_w, hdr_rect.height()),
                    );
                    let r_path = Rect::from_min_max(
                        egui::pos2(r_exe.right() + col_gap, hdr_rect.top()),
                        egui::pos2((r_btn.left() - col_gap).max(r_exe.right() + col_gap), hdr_rect.bottom()),
                    );
                    let p = ui.painter();
                    widgets::paint_text_clipped(p, r_exe, "PROCESS", mono(9.0), DIM, Align2::LEFT_CENTER);
                    widgets::paint_text_clipped(p, r_path, "EXECUTABLE PATH", mono(9.0), DIM, Align2::LEFT_CENTER);
                }

                ui.add_space(2.0);
                let (sep1, _) = ui.allocate_exact_size(Vec2::new(modal_w, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [
                        egui::pos2(sep1.left(), sep1.center().y),
                        egui::pos2(sep1.right(), sep1.center().y),
                    ],
                    Stroke::new(1.0_f32, BORDER),
                );
                ui.add_space(4.0);

                let filtered_apps: Vec<&(String, Option<String>)> = modal
                    .running_apps
                    .iter()
                    .filter(|(exe, _)| q.is_empty() || exe.to_ascii_lowercase().contains(&q))
                    .collect();
                let visible_count = filtered_apps.len();

                egui::ScrollArea::vertical()
                    .id_salt("select_app_scroll")
                    .max_height(312.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let row_w = ui.available_width();
                        if filtered_apps.is_empty() {
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new("No matching running processes.")
                                    .font(sans(11.5))
                                    .color(DIM),
                            );
                        }
                        for (idx, (exe, path)) in filtered_apps.iter().enumerate() {
                            let row_h = 28.0_f32;
                            let (row_rect, row_resp) =
                                ui.allocate_exact_size(Vec2::new(row_w, row_h), Sense::hover());
                            let bg_idx = ui.painter().add(egui::Shape::Noop);

                            let btn_rect = Rect::from_min_size(
                                egui::pos2(
                                    row_rect.right() - pad_r - btn_w,
                                    row_rect.center().y - 11.0,
                                ),
                                Vec2::new(btn_w, 22.0),
                            );
                            let exe_rect = Rect::from_min_size(
                                egui::pos2(row_rect.left() + pad_l, row_rect.top()),
                                Vec2::new(exe_w, row_h),
                            );
                            let path_rect = Rect::from_min_max(
                                egui::pos2(exe_rect.right() + col_gap, row_rect.top()),
                                egui::pos2(
                                    (btn_rect.left() - col_gap).max(exe_rect.right() + col_gap),
                                    row_rect.bottom(),
                                ),
                            );

                            {
                                let p = ui.painter();
                                widgets::paint_text_clipped(
                                    p,
                                    exe_rect,
                                    exe,
                                    mono(10.5),
                                    TEXT,
                                    Align2::LEFT_CENTER,
                                );
                                if let Some(ref full_path) = path {
                                    widgets::paint_text_clipped(
                                        p,
                                        path_rect,
                                        full_path,
                                        mono(9.0),
                                        DIM,
                                        Align2::LEFT_CENTER,
                                    );
                                }
                            }

                            let mut btn_ui = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(btn_rect)
                                    .layout(Layout::left_to_right(Align::Center)),
                            );
                            let btn_resp =
                                widgets::key_compact(&mut btn_ui, "+ ADD", Btn::Secondary, btn_w, 22.0);
                            if btn_resp.clicked() {
                                chosen = Some((
                                    exe.clone(),
                                    path.as_deref().map(std::path::PathBuf::from),
                                ));
                            }

                            let hovered = row_resp.hovered() || btn_resp.hovered();
                            let bg = if hovered {
                                PANEL2
                            } else if idx % 2 == 1 {
                                Color32::from_rgba_unmultiplied(22, 27, 34, 120)
                            } else {
                                Color32::TRANSPARENT
                            };
                            ui.painter()
                                .set(bg_idx, egui::Shape::rect_filled(row_rect, 3.0, bg));

                            if let Some(ref full_path) = path {
                                row_resp.on_hover_text(full_path);
                            }
                        }
                    });

                ui.add_space(6.0);
                let (sep2, _) = ui.allocate_exact_size(Vec2::new(modal_w, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [
                        egui::pos2(sep2.left(), sep2.center().y),
                        egui::pos2(sep2.right(), sep2.center().y),
                    ],
                    Stroke::new(1.0_f32, BORDER),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{visible_count} running processes"))
                            .font(mono(9.5))
                            .color(DIM),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::key(ui, "CLOSE", Btn::Secondary).clicked() {
                            keep_open = false;
                        }
                    });
                });
            });

        if do_refresh {
            modal.running_apps = self.gather_select_app_candidates();
        }
        if do_browse {
            modal.pick_rx = Some(platform::spawn_pick_executable_dialog());
        }
        if let Some((exe, path)) = chosen {
            self.select_and_add_app(&exe, path);
            return;
        }
        if keep_open {
            self.select_app_modal = Some(modal);
        }
    }

    pub(crate) fn quick_import_window(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.quick_import_modal.take() else {
            return;
        };

        // Poll native multi-file picker result
        if let Some(rx) = modal.pick_rx.take() {
            match rx.try_recv() {
                Ok(paths) => {
                    if !paths.is_empty() {
                        modal.load_errors.clear();
                        let (new_files, new_errors) = crate::v2ray::read_config_files(&paths);
                        modal.loaded_files.extend(new_files);
                        modal.load_errors.extend(new_errors);
                        if modal.loaded_files.len() == 1 {
                            modal.raw_text = modal.loaded_files[0].2.clone();
                        } else if modal.loaded_files.len() > 1 {
                            modal.raw_text.clear();
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    modal.pick_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        let dt = modal.opened_at.elapsed().as_secs_f32();
        let t = if dt < 0.12 && !self.reduce_motion {
            ctx.request_repaint();
            ease_out_cubic(dt / 0.12)
        } else {
            1.0
        };

        if widgets::modal_backdrop(ctx, "quick_import_backdrop") {
            return;
        }

        let parsed = if modal.loaded_files.len() > 1 {
            let mut all = Vec::new();
            for (_fname, stem, content) in &modal.loaded_files {
                let hint = if stem.is_empty() { None } else { Some(stem.as_str()) };
                all.extend(crate::v2ray::parse_import_bundle_named(
                    content,
                    hint,
                    modal.force_raw_xray_json,
                ));
            }
            all
        } else {
            let hint = modal
                .loaded_files
                .first()
                .map(|(_, stem, _)| stem.as_str())
                .filter(|s| !s.is_empty());
            crate::v2ray::parse_import_bundle_named(
                &modal.raw_text,
                hint,
                modal.force_raw_xray_json,
            )
        };

        let has_json = crate::v2ray::looks_like_json_payload(&modal.raw_text)
            || modal
                .loaded_files
                .iter()
                .any(|(_, _, c)| crate::v2ray::looks_like_json_payload(c));

        let mut keep_open = true;
        let mut do_import = false;
        let mut do_paste = false;
        let mut do_pick_files = false;
        let mut remove_file_idx: Option<usize> = None;
        let mut clear_files = false;

        egui::Window::new("Import Config (File / JSON / .conf / URI)")
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([600.0, 490.0])
            .show(ctx, |ui| {
                ui.multiply_opacity(t);
                ui.label(
                    RichText::new("Select or drag & drop .json (sing-box / Xray / backup), WireGuard .conf, or .txt files — or paste share links / base64 below:")
                        .font(sans(11.5))
                        .color(MUTED),
                );
                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    let picking = modal.pick_rx.is_some();
                    if widgets::key_enabled(
                        ui,
                        if picking { "OPENING…" } else { "SELECT FILE(S)…" },
                        Btn::Secondary,
                        !picking,
                    )
                    .on_hover_text("Browse for one or more .json, .conf, or .txt config files")
                    .clicked()
                        && !picking
                    {
                        do_pick_files = true;
                    }
                    if widgets::key(ui, "PASTE CLIPBOARD", Btn::Secondary).clicked() {
                        do_paste = true;
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new("Group:").font(mono(10.0)).color(MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut modal.group_name)
                            .hint_text("optional group")
                            .desired_width(148.0)
                            .font(mono(10.5)),
                    );
                });

                if !modal.loaded_files.is_empty() {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("FILES ({}):", modal.loaded_files.len()))
                                .font(mono(9.5))
                                .color(RX),
                        );
                        for (idx, (fname, _, _)) in modal.loaded_files.iter().enumerate() {
                            if widgets::key_compact(
                                ui,
                                &format!("{fname} ×"),
                                Btn::Ghost,
                                0.0,
                                22.0,
                            )
                            .on_hover_text("Remove this file from import batch")
                            .clicked()
                            {
                                remove_file_idx = Some(idx);
                            }
                        }
                        if modal.loaded_files.len() > 1
                            && widgets::key_compact(ui, "CLEAR ALL", Btn::Ghost, 0.0, 22.0)
                                .clicked()
                        {
                            clear_files = true;
                        }
                    });
                }

                if !modal.load_errors.is_empty() {
                    ui.add_space(4.0);
                    for err in modal.load_errors.iter().take(3) {
                        ui.label(RichText::new(err).font(mono(9.5)).color(DANGER));
                    }
                }

                ui.add_space(6.0);
                if modal.loaded_files.len() > 1 {
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(0x0E, 0x13, 0x1A))
                        .stroke(egui::Stroke::new(1.0_f32, BORDER))
                        .rounding(3.0)
                        .inner_margin(egui::Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "Batch file import active: {} files selected. Click SELECT FILE(S)… to add more, or CLEAR ALL to paste text.",
                                    modal.loaded_files.len()
                                ))
                                .font(sans(11.5))
                                .color(MUTED),
                            );
                        });
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("quick_import_text_scroll")
                        .max_height(150.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut modal.raw_text)
                                    .desired_rows(8)
                                    .desired_width(ui.available_width())
                                    .font(mono(10.0))
                                    .hint_text("vless://uuid@host:443?security=reality&pbk=...#Tokyo\n— or select a sing-box / Xray .json or WireGuard .conf file"),
                            );
                        });
                }

                if has_json {
                    ui.add_space(6.0);
                    widgets::checkbox(
                        ui,
                        &mut modal.force_raw_xray_json,
                        "Keep JSON verbatim as Raw Xray config (Custom Config mode)",
                    );
                }

                ui.add_space(8.0);
                if parsed.is_empty() {
                    if !modal.raw_text.trim().is_empty() || !modal.loaded_files.is_empty() {
                        ui.label(
                            RichText::new("No recognized links or configs detected yet.")
                                .font(mono(10.0))
                                .color(WARN),
                        );
                    }
                } else {
                    ui.label(
                        RichText::new(format!("Detected {} profile(s):", parsed.len()))
                            .font(mono(10.5))
                            .color(OK),
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("quick_import_preview")
                        .max_height(104.0)
                        .show(ui, |ui| {
                            for (name, p) in parsed.iter().take(30) {
                                ui.horizontal(|ui| {
                                    widgets::badge_pill(
                                        ui,
                                        p.protocol.short_tag(),
                                        protocol_color(p.protocol),
                                    );
                                    ui.label(RichText::new(name).font(mono(10.5)).color(TEXT));
                                    ui.label(
                                        RichText::new(format!(
                                            "{}:{}",
                                            p.server,
                                            p.effective_port()
                                        ))
                                        .font(mono(9.5))
                                        .color(DIM),
                                    );
                                });
                            }
                            if parsed.len() > 30 {
                                ui.label(
                                    RichText::new(format!("… and {} more", parsed.len() - 30))
                                        .font(mono(9.5))
                                        .color(DIM),
                                );
                            }
                        });
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_imp = !parsed.is_empty();
                        if widgets::key_enabled(
                            ui,
                            &format!("IMPORT ({})", parsed.len()),
                            Btn::Primary,
                            can_imp,
                        )
                        .clicked()
                            && can_imp
                        {
                            do_import = true;
                        }
                        if widgets::key(ui, "CANCEL", Btn::Secondary).clicked() {
                            keep_open = false;
                        }
                    });
                });
            });

        if do_pick_files {
            modal.pick_rx = Some(platform::spawn_pick_config_files_dialog());
        }
        if let Some(idx) = remove_file_idx {
            if idx < modal.loaded_files.len() {
                modal.loaded_files.remove(idx);
                if modal.loaded_files.len() == 1 {
                    modal.raw_text = modal.loaded_files[0].2.clone();
                } else if modal.loaded_files.is_empty() {
                    modal.raw_text.clear();
                }
            }
        }
        if clear_files {
            modal.loaded_files.clear();
            modal.load_errors.clear();
            modal.raw_text.clear();
        }
        if do_paste {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(s) = cb.get_text() {
                    modal.loaded_files.clear();
                    modal.load_errors.clear();
                    modal.raw_text = s;
                }
            }
        }

        if do_import {
            let group = modal.group_name.trim().to_string();
            let count = parsed.len();
            let def_dns = crate::policy::ProfileDnsConfig::default();
            let def_ab = crate::policy::ProfileAdblockConfig::default();
            let mut batch = Vec::with_capacity(count);
            for (name, mut prof) in parsed {
                if !group.is_empty() {
                    prof.group = Some(group.clone());
                }
                if prof.dns == def_dns {
                    prof.dns = self.settings.default_dns.clone();
                }
                if prof.adblock == def_ab {
                    prof.adblock = self.settings.default_adblock.clone();
                }
                prof.default_bandwidth.display_unit = self.settings.preferred_speed_unit;
                batch.push((name, prof));
            }
            let added = self.profiles.import_unique(batch);
            if let Some(last) = added.last().cloned() {
                if let Some(p) = self.profiles.map.get(&last) {
                    self.selected = last.clone();
                    self.active_mode = p.protocol;
                    self.save_settings();
                }
            }
            self.toast(format!("Imported {count} profile(s)."));
            return;
        }

        if keep_open {
            self.quick_import_modal = Some(modal);
        }
    }

    pub(crate) fn app_config_window(&mut self, ctx: &egui::Context) {
        let Some(mut draft) = self.app_config_modal.take() else {
            return;
        };

        if widgets::modal_backdrop(ctx, "app_config_backdrop") {
            return;
        }

        let mut keep_open = true;
        let mut do_save = false;
        let mut do_reset = false;

        egui::Window::new(format!("Configure App: {}", draft.exe_name))
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([520.0, 480.0])
            .show(ctx, |ui| {
                if draft.editable_exe {
                    widgets::section_label(ui, "EXECUTABLE NAME");
                    ui.add(
                        egui::TextEdit::singleline(&mut draft.exe_name)
                            .desired_width(ui.available_width())
                            .font(mono(11.0)),
                    );
                    ui.add_space(6.0);
                }

                if !draft.unified_mode {
                    widgets::section_label(ui, "RULE SCOPE");
                    ui.add_space(4.0);
                    let scope_opts = [
                        (PolicyScope::Profile, "THIS PROFILE ONLY", RX),
                        (PolicyScope::Global, "GLOBAL (ALL PROFILES)", PRIMARY),
                    ];
                    widgets::sliding_segmented(
                        ui,
                        "app_cfg_scope",
                        &scope_opts,
                        &mut draft.scope,
                        26.0,
                        9.5,
                        true,
                    );
                    ui.add_space(8.0);
                }

                widgets::section_label(ui, "ROUTING ACTION");
                ui.add_space(4.0);
                let route_opts = [
                    (AppRouteAction::Default, "DEFAULT", MUTED),
                    (AppRouteAction::Vpn, "VPN TUNNEL", OK),
                    (AppRouteAction::Direct, "DIRECT BYPASS", WARN),
                    (AppRouteAction::Block, "BLOCK", DANGER),
                ];
                widgets::sliding_segmented(
                    ui,
                    "app_cfg_route",
                    &route_opts,
                    &mut draft.policy.route,
                    28.0,
                    9.5,
                    true,
                );

                if draft.policy.route == AppRouteAction::Vpn {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        widgets::section_label(ui, "TARGET PROFILE");
                        let mut prof_items = vec![(
                            String::new(),
                            "Default Active Tunnel".to_string(),
                            PRIMARY,
                        )];
                        for name in self.profiles.map.keys() {
                            prof_items.push((name.clone(), name.clone(), OK));
                        }
                        let lbl = if draft.target_profile_buf.is_empty() {
                            "Default Active Tunnel"
                        } else {
                            draft.target_profile_buf.as_str()
                        };
                        if let Some(p) = widgets::themed_dropdown(
                            ui,
                            "app_cfg_target_prof",
                            lbl,
                            220.0,
                            26.0,
                            OK,
                            &prof_items,
                            &draft.target_profile_buf,
                        ) {
                            draft.target_profile_buf = p;
                        }
                    });
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);
                widgets::section_label(ui, "PER-APP SPEED CAP");
                ui.add_space(4.0);
                widgets::bandwidth_editor(ui, &mut draft.policy.bandwidth, "app_cfg_bw", false);

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);
                widgets::section_label(ui, "PER-APP DNS OVERRIDE (OPTIONAL)");
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut draft.custom_dns_buf)
                        .hint_text("Leave blank to inherit profile DNS (e.g. 1.1.1.1)")
                        .desired_width(ui.available_width())
                        .font(mono(10.5)),
                );

                ui.add_space(8.0);
                widgets::section_label(ui, "PER-APP ADBLOCK");
                ui.add_space(4.0);
                let ab_opts = [
                    (0i8, "INHERIT PROFILE", MUTED),
                    (1i8, "FORCE ON", OK),
                    (2i8, "BYPASS ADBLOCK", WARN),
                ];
                widgets::sliding_segmented(
                    ui,
                    "app_cfg_ab",
                    &ab_opts,
                    &mut draft.adblock_choice,
                    26.0,
                    9.5,
                    true,
                );

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if (draft.has_existing_profile || draft.has_existing_global)
                        && widgets::key(ui, "RESET RULE", Btn::Danger).clicked()
                    {
                        do_reset = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let valid = !draft.exe_name.trim().is_empty();
                        if widgets::key_enabled(ui, "SAVE RULE", Btn::Primary, valid).clicked()
                            && valid
                        {
                            do_save = true;
                        }
                        if widgets::key(ui, "CANCEL", Btn::Secondary).clicked() {
                            keep_open = false;
                        }
                    });
                });
            });

        let key = policy::normalize_app_key(&draft.exe_name);
        if do_reset && !key.is_empty() {
            if draft.unified_mode {
                self.settings.routing_policy.remove(&key);
            } else {
                let sel = self.selected.clone();
                if let Some(p) = self.profiles.map.get_mut(&sel) {
                    p.remove_app_policy(&key);
                }
                self.settings.global_app_rules.remove(&key);
                self.profiles.save();
            }
            self.save_settings();
            self.apply_live_profile_changes();
            self.toast(format!("Reset rule for {key}."));
            return;
        }

        if do_save && !key.is_empty() {
            let mut pol = draft.policy;
            pol.target_profile = if pol.route == AppRouteAction::Vpn
                && !draft.target_profile_buf.trim().is_empty()
            {
                Some(draft.target_profile_buf.trim().to_string())
            } else {
                None
            };
            let dns_trim = draft.custom_dns_buf.trim();
            pol.custom_dns = if dns_trim.is_empty() {
                None
            } else {
                Some(dns_trim.to_string())
            };
            pol.adblock_override = match draft.adblock_choice {
                1 => Some(true),
                2 => Some(false),
                _ => None,
            };
            if let Some(ref p) = draft.exe_path {
                pol.exe_path = Some(p.display().to_string());
            }

            if draft.unified_mode {
                self.settings.routing_policy.set(&key, pol);
                self.save_settings();
            } else {
                match draft.scope {
                    PolicyScope::Profile => {
                        let sel = self.selected.clone();
                        if let Some(p) = self.profiles.map.get_mut(&sel) {
                            p.set_app_policy(&key, pol.clone());
                        }
                        if let Some((_, ref mut edit_prof)) = self.editing {
                            edit_prof.set_app_policy(&key, pol);
                        }
                        self.profiles.save();
                    }
                    PolicyScope::Global => {
                        // Remove any per-profile shadow rule on the active profile so the new Global rule takes effect.
                        let sel = self.selected.clone();
                        if let Some(p) = self.profiles.map.get_mut(&sel) {
                            p.remove_app_policy(&key);
                        }
                        if let Some((_, ref mut edit_prof)) = self.editing {
                            edit_prof.remove_app_policy(&key);
                        }
                        self.profiles.save();
                        if pol.is_noop() {
                            self.settings.global_app_rules.remove(&key);
                        } else {
                            self.settings.global_app_rules.insert(key.clone(), pol);
                        }
                        self.save_settings();
                    }
                }
            }
            self.apply_live_profile_changes();
            self.toast(format!("Saved rule for {key}."));
            return;
        }

        if keep_open {
            self.app_config_modal = Some(draft);
        }
    }

    pub(crate) fn adblock_log_window(&mut self, ctx: &egui::Context) {
        if !self.show_adblock_log {
            return;
        }
        if widgets::modal_backdrop(ctx, "adblock_modal_backdrop") {
            self.show_adblock_log = false;
            return;
        }

        let mut keep_open = true;
        let mut do_update = false;
        let mut do_clear = false;
        let mut do_pause_toggle = false;
        let mut whitelist_domain: Option<String> = None;

        let (blocked_count, rules_count, files_count, last_upd) = self.orchestrator.adblock.stats();
        let pause_rem = self.orchestrator.adblock.paused_remaining();
        let events = self.orchestrator.adblock.recent_events();

        egui::Window::new("Adblock Activity")
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([620.0, 480.0])
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{blocked_count} blocked · {rules_count} rules ({files_count} lists) · updated {}",
                            last_upd.as_deref().unwrap_or("never")
                        ))
                        .font(mono(9.5))
                        .color(MUTED),
                    );
                });
                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.adblock_search)
                            .hint_text("Search blocked domains…")
                            .desired_width(210.0)
                            .font(mono(10.5)),
                    );
                    let pause_lbl = if let Some(rem) = pause_rem {
                        let s = rem.as_secs();
                        format!("RESUME ({}:{:02})", s / 60, s % 60)
                    } else {
                        "PAUSE 5M".to_string()
                    };
                    if widgets::key(ui, &pause_lbl, Btn::Secondary).clicked() {
                        do_pause_toggle = true;
                    }
                    if widgets::key(ui, "UPDATE LISTS", Btn::Secondary).clicked() {
                        do_update = true;
                    }
                    if widgets::key(ui, "CLEAR LOG", Btn::Ghost).clicked() {
                        do_clear = true;
                    }
                });

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);

                let q = self.adblock_search.trim().to_ascii_lowercase();
                let filtered: Vec<_> = events
                    .iter()
                    .rev()
                    .filter(|ev| {
                        q.is_empty()
                            || ev.domain.to_ascii_lowercase().contains(&q)
                            || ev.reason.to_ascii_lowercase().contains(&q)
                    })
                    .collect();

                if filtered.is_empty() {
                    ui.label(
                        RichText::new("No blocked queries matching filter.")
                            .font(sans(12.0))
                            .color(DIM),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("adblock_events_scroll")
                        .max_height(330.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let row_w = ui.available_width();
                            let pad_l = 6.0_f32;
                            let pad_r = 14.0_f32;
                            let time_w = 62.0_f32;
                            let btn_w = 68.0_f32;
                            let ctx_w = 148.0_f32;
                            let gap = 8.0_f32;
                            for (idx, ev) in filtered.iter().take(200).enumerate() {
                                let row_h = 26.0_f32;
                                let (row_rect, row_resp) =
                                    ui.allocate_exact_size(Vec2::new(row_w, row_h), Sense::hover());
                                let bg_idx = ui.painter().add(egui::Shape::Noop);

                                let r_time = Rect::from_min_size(
                                    egui::pos2(row_rect.left() + pad_l, row_rect.top()),
                                    Vec2::new(time_w, row_h),
                                );
                                let r_btn = Rect::from_min_size(
                                    egui::pos2(
                                        row_rect.right() - pad_r - btn_w,
                                        row_rect.center().y - 10.0,
                                    ),
                                    Vec2::new(btn_w, 20.0),
                                );
                                let r_ctx = Rect::from_min_size(
                                    egui::pos2(r_btn.left() - gap - ctx_w, row_rect.top()),
                                    Vec2::new(ctx_w, row_h),
                                );
                                let r_dom = Rect::from_min_max(
                                    egui::pos2(r_time.right() + gap, row_rect.top()),
                                    egui::pos2(
                                        (r_ctx.left() - gap).max(r_time.right() + gap),
                                        row_rect.bottom(),
                                    ),
                                );

                                let ctx_lbl = if let Some(ref app) = ev.app {
                                    format!("{} · {} ({})", ev.reason, app, ev.profile)
                                } else if !ev.profile.is_empty() {
                                    format!("{} ({})", ev.reason, ev.profile)
                                } else {
                                    ev.reason.clone()
                                };

                                {
                                    let p = ui.painter();
                                    widgets::paint_text_clipped(
                                        p,
                                        r_time,
                                        &ev.timestamp,
                                        mono(9.5),
                                        DIM,
                                        Align2::LEFT_CENTER,
                                    );
                                    widgets::paint_text_clipped(
                                        p,
                                        r_dom,
                                        &ev.domain,
                                        mono(10.5),
                                        DANGER,
                                        Align2::LEFT_CENTER,
                                    );
                                    widgets::paint_text_clipped(
                                        p,
                                        r_ctx,
                                        &ctx_lbl,
                                        mono(9.0),
                                        MUTED,
                                        Align2::RIGHT_CENTER,
                                    );
                                }

                                let mut btn_ui = ui.new_child(
                                    egui::UiBuilder::new()
                                        .max_rect(r_btn)
                                        .layout(Layout::left_to_right(Align::Center)),
                                );
                                let allow_resp = widgets::key_compact(
                                    &mut btn_ui,
                                    "+ ALLOW",
                                    Btn::Secondary,
                                    btn_w,
                                    20.0,
                                )
                                .on_hover_text("Add domain to current profile allowlist and reload");
                                if allow_resp.clicked() {
                                    whitelist_domain = Some(ev.domain.clone());
                                }

                                let bg = if row_resp.hovered() || allow_resp.hovered() {
                                    PANEL2
                                } else if idx % 2 == 1 {
                                    Color32::from_rgba_unmultiplied(22, 27, 34, 120)
                                } else {
                                    Color32::TRANSPARENT
                                };
                                ui.painter()
                                    .set(bg_idx, egui::Shape::rect_filled(row_rect, 3.0, bg));
                            }
                        });
                }

                ui.add_space(6.0);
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

        if do_pause_toggle {
            self.toggle_adblock_pause_5m();
        }
        if do_clear {
            self.orchestrator.adblock.clear_recent();
            self.toast("Cleared adblock activity log.");
        }
        if do_update {
            let custom = self
                .profile()
                .map(|p| p.adblock.custom_lists.clone())
                .unwrap_or_default();
            self.start_update_blocklists(custom);
        }
        if let Some(domain) = whitelist_domain {
            let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let sel = self.selected.clone();
            if let Some(prof) = self.profiles.map.get_mut(&sel) {
                if !prof.adblock.allowlist.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
                    prof.adblock.allowlist.push(clean.clone());
                }
                self.profiles.save();
                self.apply_live_profile_changes();
                self.toast(format!("Whitelisted '{clean}' on '{sel}'."));
            }
        }
        if !keep_open {
            self.show_adblock_log = false;
        }
    }
}
