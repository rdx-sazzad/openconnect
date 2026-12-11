use std::collections::BTreeMap;
use std::time::Instant;

use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Vec2};

use crate::app::{AppState, Conn, Tab};
use crate::policy::DefaultRoute;
use crate::theme::*;
use crate::ui::{nav_row, profile_nav_row};
use crate::widgets::{self, Btn};

impl AppState {
    pub(crate) fn rail(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("rail")
            .exact_width(232.0)
            .resizable(false)
            .frame(
                Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(14.0, 12.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    widgets::section_label(ui, "PROFILES");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let mut is_multi = self.orchestrator.multi_profile_mode;
                        let mode_opts = [(false, "SINGLE", MUTED), (true, "MULTI", RX)];
                        if widgets::sliding_segmented(
                            ui,
                            "sidebar_mode_slider",
                            &mode_opts,
                            &mut is_multi,
                            22.0,
                            9.0,
                            false,
                        ) {
                            self.orchestrator.multi_profile_mode = is_multi;
                            if !self.orchestrator.multi_profile_mode
                                && self.orchestrator.active_count() > 0
                            {
                                let keep = self
                                    .orchestrator
                                    .effective_primary()
                                    .unwrap_or_else(|| self.selected.clone());
                                let extras: Vec<String> = self
                                    .orchestrator
                                    .slots
                                    .keys()
                                    .filter(|k| *k != &keep)
                                    .cloned()
                                    .collect();
                                for ex in extras {
                                    self.disconnect_profile_named(&ex);
                                }
                                if let Some(prof) = self.profiles.map.get(&keep) {
                                    if self.selected != keep {
                                        self.profile_changed_at = Instant::now();
                                    }
                                    self.selected = keep;
                                    self.active_mode = prof.protocol;
                                }
                                // Reload router rules for Single-Profile mode even when only 1 tunnel was live
                                self.apply_live_profile_changes();
                            } else if self.orchestrator.multi_profile_mode
                                && self.orchestrator.has_connected_or_working()
                            {
                                // Rebuild router with unified Multi-Mode RoutingPolicy & selector
                                self.apply_live_profile_changes();
                            }
                            self.save_settings();
                            self.toast(if self.orchestrator.multi_profile_mode {
                                "Multi-Profile mode enabled."
                            } else {
                                "Single-Profile mode enabled."
                            });
                        }
                    });
                });
                ui.add_space(6.0);

                // Auto-hiding filter search bar (only appears when > 8 profiles so small lists stay uncluttered)
                if self.profiles.map.len() > 8 {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sidebar_search)
                            .hint_text("Filter profiles…")
                            .desired_width(ui.available_width())
                            .font(mono(10.0)),
                    );
                    ui.add_space(4.0);
                } else if !self.sidebar_search.is_empty() {
                    self.sidebar_search.clear();
                }

                if self.profiles.map.is_empty() {
                    ui.label(
                        RichText::new("No profiles configured")
                            .font(mono(10.0))
                            .color(DIM),
                    );
                } else {
                    let mut selected_to_set = None;
                    let mut edit_to_open = None;
                    let mut duplicate_target: Option<String> = None;
                    let mut copy_link_target: Option<String> = None;
                    let mut del_to_confirm = None;
                    let mut toggle_slot: Option<(String, bool)> = None;
                    let mut primary_to_set: Option<String> = None;

                    let is_multi = self.orchestrator.multi_profile_mode;
                    let eff_primary = self.orchestrator.effective_primary();
                    let default_profile_name: Option<String> = match &self.settings.routing_policy.default_route {
                        DefaultRoute::Profile(p) => Some(p.clone()),
                        DefaultRoute::ActivePrimary => eff_primary.clone(),
                        DefaultRoute::Direct => None,
                    };

                    let query = self.sidebar_search.trim().to_ascii_lowercase();
                    let has_groups = self
                        .profiles
                        .map
                        .values()
                        .any(|p| p.group.as_deref().is_some_and(|g| !g.trim().is_empty()));

                    // Organize profiles by group (only showing group headers when groups exist)
                    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for (name, prof) in &self.profiles.map {
                        let g_str = prof.group.as_deref().unwrap_or("");
                        if !query.is_empty()
                            && !name.to_ascii_lowercase().contains(&query)
                            && !prof.server.to_ascii_lowercase().contains(&query)
                            && !g_str.to_ascii_lowercase().contains(&query)
                            && !prof.protocol.label().to_ascii_lowercase().contains(&query)
                        {
                            continue;
                        }
                        let g = if has_groups {
                            if g_str.trim().is_empty() {
                                "Manual".to_string()
                            } else {
                                g_str.trim().to_string()
                            }
                        } else {
                            String::new()
                        };
                        grouped.entry(g).or_default().push(name.clone());
                    }

                    let reserve_h = if self.profiles.map.len() > 8 { 226.0 } else { 196.0 };
                    let list_max_h = (ui.available_height() - reserve_h).max(120.0);

                    egui::ScrollArea::vertical()
                        .id_salt("rail_profiles_scroll")
                        .auto_shrink([false, true])
                        .max_height(list_max_h)
                        .show(ui, |ui| {
                            for (group_name, names) in &grouped {
                                if !group_name.is_empty() {
                                    let collapsed = self.collapsed_groups.contains(group_name);
                                    let arrow_ch = if collapsed { "▸" } else { "▾" };
                                    let hdr_resp = ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{arrow_ch} {} ({})",
                                                group_name.to_uppercase(),
                                                names.len()
                                            ))
                                            .font(mono(9.0))
                                            .color(DIM),
                                        )
                                        .sense(egui::Sense::click()),
                                    );
                                    if hdr_resp.clicked() {
                                        if collapsed {
                                            self.collapsed_groups.remove(group_name);
                                        } else {
                                            self.collapsed_groups.insert(group_name.clone());
                                        }
                                    }
                                    if collapsed {
                                        continue;
                                    }
                                }

                                for name in names {
                                    let Some(prof) = self.profiles.map.get(name) else {
                                        continue;
                                    };
                                    let selected = *name == self.selected;
                                    let slot_conn = self.orchestrator.slot_conn(name);
                                    let live = slot_conn == Conn::Connected;
                                    let working = matches!(
                                        slot_conn,
                                        Conn::Connecting
                                            | Conn::Authenticating
                                            | Conn::Establishing
                                            | Conn::Disconnecting
                                    );
                                    let tag = prof.protocol.short_tag();
                                    let tag_color = protocol_color(prof.protocol);
                                    let is_def = is_multi
                                        && default_profile_name.as_deref() == Some(name.as_str());
                                    let latency = self
                                        .orchestrator
                                        .slots
                                        .get(name)
                                        .and_then(|s| s.latency_ms.map(Some))
                                        .or_else(|| self.profile_latencies.get(name).copied());
                                    let tip = if prof.server.trim().is_empty() {
                                        format!("{name} ({})", prof.protocol.label())
                                    } else {
                                        format!(
                                            "{name}\n{} · {}:{}",
                                            prof.protocol.label(),
                                            prof.server,
                                            prof.effective_port()
                                        )
                                    };

                                    let resp = if is_multi {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            let row_w = (ui.available_width() - 36.0).max(110.0);
                                            let r = ui
                                                .allocate_ui(Vec2::new(row_w, 28.0), |ui| {
                                                    profile_nav_row(
                                                        ui, tag, tag_color, name, selected, live,
                                                        is_def, latency, &tip,
                                                    )
                                                })
                                                .inner;
                                            let (btn_lbl, btn_style, target_connect) = if live {
                                                ("ON", Btn::Secondary, false)
                                            } else if working {
                                                ("...", Btn::Ghost, false)
                                            } else {
                                                ("OFF", Btn::Ghost, true)
                                            };
                                            // Exact 28px height so toggle aligns cleanly with profile_nav_row
                                            if widgets::key_compact(ui, btn_lbl, btn_style, 32.0, 28.0)
                                                .on_hover_text(if target_connect {
                                                    "Connect this profile"
                                                } else {
                                                    "Disconnect this profile"
                                                })
                                                .clicked()
                                            {
                                                toggle_slot = Some((name.clone(), target_connect));
                                            }
                                            r
                                        })
                                        .inner
                                    } else {
                                        profile_nav_row(
                                            ui, tag, tag_color, name, selected, live, false,
                                            latency, &tip,
                                        )
                                    };

                                    if resp.clicked() {
                                        selected_to_set = Some((name.clone(), prof.protocol));
                                    }

                                    let item_name = name.clone();
                                    let can_share = crate::v2ray::export_share_link(name, prof).is_some();
                                    resp.context_menu(|ui| {
                                        if live || working {
                                            if ui.button("Disconnect").clicked() {
                                                toggle_slot = Some((item_name.clone(), false));
                                                ui.close_menu();
                                            }
                                        } else if ui.button("Connect").clicked() {
                                            toggle_slot = Some((item_name.clone(), true));
                                            ui.close_menu();
                                        }
                                        if is_multi && !is_def {
                                            if ui.button("Set as Default Route").clicked() {
                                                primary_to_set = Some(item_name.clone());
                                                ui.close_menu();
                                            }
                                        }
                                        ui.separator();
                                        if ui.button("Edit Profile").clicked() {
                                            edit_to_open = Some(item_name.clone());
                                            ui.close_menu();
                                        }
                                        if can_share && ui.button("Copy Share Link").clicked() {
                                            copy_link_target = Some(item_name.clone());
                                            ui.close_menu();
                                        }
                                        if ui.button("Duplicate Profile").clicked() {
                                            duplicate_target = Some(item_name.clone());
                                            ui.close_menu();
                                        }
                                        if ui
                                            .button(RichText::new("Delete Profile").color(DANGER))
                                            .clicked()
                                        {
                                            del_to_confirm = Some(item_name.clone());
                                            ui.close_menu();
                                        }
                                    });
                                }
                            }
                        });

                    if let Some((sel_name, sel_proto)) = selected_to_set {
                        if sel_name != self.selected {
                            self.profile_changed_at = Instant::now();
                        }
                        self.selected = sel_name;
                        self.active_mode = sel_proto;
                        if self.tab != Tab::Overview {
                            self.tab = Tab::Overview;
                            self.tab_changed_at = Instant::now();
                        }
                        self.save_settings();
                    }
                    if let Some((slot_name, should_connect)) = toggle_slot {
                        if should_connect {
                            self.connect_profile_named(ctx, slot_name, false);
                        } else {
                            self.disconnect_profile_named(&slot_name);
                        }
                    }
                    if let Some(prim) = primary_to_set {
                        self.set_default_route(DefaultRoute::Profile(prim));
                    }
                    if let Some(target_edit) = edit_to_open {
                        self.open_editor_for(&target_edit);
                    }
                    if let Some(src_name) = copy_link_target {
                        if let Some(p) = self.profiles.map.get(&src_name) {
                            if let Some(link) = crate::v2ray::export_share_link(&src_name, p) {
                                ctx.copy_text(link);
                                self.toast(format!("Copied share link for '{src_name}'."));
                            }
                        }
                    }
                    if let Some(src_name) = duplicate_target {
                        if let Some(mut copy) = self.profiles.map.get(&src_name).cloned() {
                            copy.id.clear();
                            copy.auto_connect = false;
                            copy.subscription_id = None;
                            let added = self
                                .profiles
                                .import_unique(vec![(format!("{src_name} Copy"), copy)]);
                            if let Some(new_name) = added.into_iter().next() {
                                self.active_mode = self
                                    .profiles
                                    .map
                                    .get(&new_name)
                                    .map(|p| p.protocol)
                                    .unwrap_or(self.active_mode);
                                self.selected = new_name.clone();
                                self.save_settings();
                                self.toast(format!("Duplicated as '{new_name}'."));
                            }
                        }
                    }
                    if let Some(target_del) = del_to_confirm {
                        self.del_modal_at = Instant::now();
                        self.confirm_delete_profile = Some(target_del);
                    }
                }

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::key_compact(ui, "+ NEW", Btn::Ghost, 60.0, 26.0)
                        .on_hover_text("Create a new profile")
                        .clicked()
                    {
                        self.open_new_profile_editor(self.active_mode);
                    }
                    if widgets::key_compact(ui, "+ IMPORT", Btn::Ghost, 74.0, 26.0)
                        .on_hover_text("Import .json / .conf / .txt files, share links, or drag & drop configs (Ctrl+V)")
                        .clicked()
                    {
                        let initial = arboard::Clipboard::new()
                            .ok()
                            .and_then(|mut c| c.get_text().ok())
                            .filter(|s| {
                                let t = s.trim();
                                t.contains("://") || t.contains("[Interface]") || t.starts_with('{')
                            })
                            .unwrap_or_default();
                        self.open_quick_import_modal(initial);
                    }
                    let ping_lbl = if self.pending_ping_rx.is_some() {
                        "..."
                    } else {
                        "PING"
                    };
                    if widgets::key_compact(ui, ping_lbl, Btn::Ghost, 54.0, 26.0)
                        .on_hover_text("Test TCP latency to all configured servers")
                        .clicked()
                    {
                        self.start_ping_all();
                    }
                });

                if self.orchestrator.multi_profile_mode && self.orchestrator.active_count() > 1 {
                    ui.add_space(4.0);
                    if widgets::key_compact(
                        ui,
                        "DISCONNECT ALL",
                        Btn::Secondary,
                        ui.available_width(),
                        28.0,
                    )
                    .clicked()
                    {
                        self.disconnect_all();
                    }
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);
                widgets::section_label(ui, "view");
                ui.add_space(6.0);

                for (tab, label, bold) in [
                    (Tab::History, "History", false),
                    (Tab::Logs, "Logs", false),
                ] {
                    if nav_row(ui, label, self.tab == tab, false, bold).clicked() {
                        if self.tab == tab {
                            self.tab = Tab::Overview;
                        } else {
                            self.tab = tab;
                        }
                        self.tab_changed_at = Instant::now();
                    }
                }

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    if widgets::key(ui, "settings", Btn::Ghost).clicked() {
                        self.show_settings = true;
                        self.settings_port_buf = self.settings.local_proxy_port.to_string();
                    }
                });
            });
    }
}
