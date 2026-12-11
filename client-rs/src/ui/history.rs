use eframe::egui::{self, Align, Color32, Frame, Layout, Margin, RichText, Stroke};

use crate::app::AppState;
use crate::policy::HistoryFilter;
use crate::theme::*;
use crate::ui::{fmt_bytes, stat_block};
use crate::widgets::{self, Btn};

impl AppState {
    pub(crate) fn history_view(&mut self, ui: &mut egui::Ui) {
        let mut filter_changed = false;
        let has_archived = self.store.has_archived();
        let n_days = self.settings.history_days.clamp(7, 90);
        let mut pending_app_action: Option<widgets::AppTableAction> = None;

        Frame::none()
            .fill(PANEL)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(4.0)
            .inner_margin(Margin::same(16.0))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    widgets::section_label(ui, "HISTORY SCOPE");
                    ui.add_space(4.0);

                    #[derive(Clone, Copy, PartialEq, Eq)]
                    enum ScopeTab {
                        All,
                        Profile,
                        Archived,
                    }
                    let mut scope_tab = match &self.settings.history_filter {
                        HistoryFilter::AllProfiles => ScopeTab::All,
                        HistoryFilter::Profile(_) => ScopeTab::Profile,
                        HistoryFilter::Archived => ScopeTab::Archived,
                    };
                    let default_prof = self.selected.clone();
                    if has_archived {
                        let scope_opts = [
                            (ScopeTab::All, "ALL PROFILES", PRIMARY),
                            (ScopeTab::Profile, "PROFILE", RX),
                            (ScopeTab::Archived, "ARCHIVED", WARN),
                        ];
                        if widgets::sliding_segmented(
                            ui,
                            "history_scope_slider_3",
                            &scope_opts,
                            &mut scope_tab,
                            28.0,
                            9.5,
                            false,
                        ) {
                            self.settings.history_filter = match scope_tab {
                                ScopeTab::All => HistoryFilter::AllProfiles,
                                ScopeTab::Profile => HistoryFilter::Profile(default_prof.clone()),
                                ScopeTab::Archived => HistoryFilter::Archived,
                            };
                            filter_changed = true;
                        }
                    } else {
                        let scope_opts = [
                            (ScopeTab::All, "ALL PROFILES", PRIMARY),
                            (ScopeTab::Profile, "PROFILE", RX),
                        ];
                        if widgets::sliding_segmented(
                            ui,
                            "history_scope_slider_2",
                            &scope_opts,
                            &mut scope_tab,
                            28.0,
                            9.5,
                            false,
                        ) {
                            self.settings.history_filter = match scope_tab {
                                ScopeTab::All => HistoryFilter::AllProfiles,
                                ScopeTab::Profile | ScopeTab::Archived => {
                                    HistoryFilter::Profile(default_prof.clone())
                                }
                            };
                            filter_changed = true;
                        }
                    }

                    // Only show profile selector dropdown when PROFILE scope is selected
                    if let HistoryFilter::Profile(ref cur_prof) = self.settings.history_filter {
                        let prof_items: Vec<(String, String, Color32)> = self
                            .profiles
                            .map
                            .iter()
                            .map(|(n, p)| (n.clone(), n.clone(), protocol_color(p.protocol)))
                            .collect();
                        if let Some(picked_prof) = widgets::themed_dropdown(
                            ui,
                            "history_profile_dd",
                            cur_prof,
                            164.0,
                            28.0,
                            RX,
                            &prof_items,
                            cur_prof,
                        ) {
                            self.settings.history_filter = HistoryFilter::Profile(picked_prof);
                            filter_changed = true;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let mut range_val = n_days;
                        let range_opts = [
                            (7i64, "7D", PRIMARY),
                            (30, "30D", PRIMARY),
                            (90, "90D", PRIMARY),
                        ];
                        if widgets::sliding_segmented(
                            ui,
                            "history_range_slider",
                            &range_opts,
                            &mut range_val,
                            28.0,
                            10.0,
                            false,
                        ) {
                            self.settings.history_days = range_val;
                            filter_changed = true;
                        }
                    });
                });

                if filter_changed {
                    self.save_settings();
                }

                let days = self.store.history_for(&self.settings.history_filter, n_days);
                let (tx, rx) = self.store.total_for(&self.settings.history_filter, n_days);

                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    widgets::section_label(
                        ui,
                        &format!(
                            "{} · {} DAYS",
                            self.settings.history_filter.label().to_uppercase(),
                            n_days
                        ),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.confirm_clear_history {
                            if widgets::key(ui, "CANCEL", Btn::Ghost).clicked() {
                                self.confirm_clear_history = false;
                            }
                            if widgets::key(ui, "CONFIRM CLEAR", Btn::Danger).clicked() {
                                self.store.clear_history();
                                if self.settings.history_filter == HistoryFilter::Archived {
                                    self.settings.history_filter = HistoryFilter::AllProfiles;
                                    self.save_settings();
                                }
                                self.confirm_clear_history = false;
                                self.toast("Cleared all recorded traffic history.");
                            }
                        } else {
                            if widgets::key(ui, "CLEAR", Btn::Ghost)
                                .on_hover_text("Clear recorded traffic history")
                                .clicked()
                            {
                                self.confirm_clear_history = true;
                            }
                            if widgets::key(ui, "EXPORT CSV", Btn::Secondary)
                                .on_hover_text("Export daily usage to CSV file")
                                .clicked()
                            {
                                let path = crate::store::data_dir().join(format!(
                                    "usage_{}.csv",
                                    chrono::Local::now().format("%Y%m%d_%H%M%S")
                                ));
                                let csv = self
                                    .store
                                    .export_csv(&self.settings.history_filter, n_days);
                                match crate::store::atomic_write_file(&path, &csv) {
                                    Ok(()) => {
                                        self.toast(format!("Exported CSV to {}", path.display()));
                                    }
                                    Err(e) => {
                                        self.toast(format!("CSV export failed: {e}"));
                                    }
                                }
                            }
                        }
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!(
                                "avg {} / day",
                                fmt_bytes((tx + rx) / n_days.max(1) as u64)
                            ))
                            .font(mono(9.0))
                            .color(DIM),
                        );
                    });
                });

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    stat_block(ui, "DOWNLOAD", &fmt_bytes(rx), RX);
                    ui.add_space(32.0);
                    stat_block(ui, "UPLOAD", &fmt_bytes(tx), TX);
                    ui.add_space(32.0);
                    stat_block(ui, "TOTAL", &fmt_bytes(rx + tx), MUTED);
                });
                ui.add_space(16.0);

                if days.iter().all(|(_, tx, rx)| *tx + *rx == 0) {
                    ui.label(
                        RichText::new("No recorded traffic for this period yet.")
                            .font(sans(12.0))
                            .color(MUTED),
                    );
                    ui.add_space(8.0);
                }

                widgets::day_bars(ui, &days, 170.0);
                ui.add_space(8.0);
                widgets::legend(ui);
            });

        ui.add_space(12.0);

        // Per-Application Breakdown Card
        Frame::none()
            .fill(PANEL)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(4.0)
            .inner_margin(Margin::same(16.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    widgets::section_label(
                        ui,
                        &format!("top applications · last {n_days} days"),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("Right-click app to configure")
                                .font(mono(9.0))
                                .color(DIM),
                        );
                    });
                });
                ui.add_space(8.0);
                let app_rows = self.store.app_totals_for(&self.settings.history_filter, n_days);
                if let Some(act) =
                    widgets::app_traffic_table(ui, &app_rows, |exe| self.lookup_app_policy(exe))
                {
                    pending_app_action = Some(act);
                }
            });

        if let Some(act) = pending_app_action {
            self.handle_app_table_action(act, ui.ctx());
        }
    }
}
