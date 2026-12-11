use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Stroke};

use crate::app::{AppState, Level, LogSource};
use crate::theme::*;
use crate::widgets::{self, Btn};

impl AppState {
    pub(crate) fn logs_view(&mut self, ui: &mut egui::Ui) {
        let mut do_copy = false;
        let mut do_clear = false;
        let mut do_export = false;

        Frame::none()
            .fill(PANEL)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(4.0)
            .inner_margin(Margin::same(12.0))
            .show(ui, |ui| {
                // Row 1: Source filter + Search + Action buttons
                ui.horizontal_wrapped(|ui| {
                    let src_opts = [
                        (None, "ALL", PRIMARY),
                        (Some(LogSource::Core), "CORE", MUTED),
                        (Some(LogSource::SingBox), "SING-BOX", RX),
                        (Some(LogSource::Xray), "XRAY", TX),
                        (Some(LogSource::Adblock), "ADBLOCK", OK),
                    ];
                    widgets::sliding_segmented(
                        ui,
                        "log_source_filter",
                        &src_opts,
                        &mut self.log_source_filter,
                        26.0,
                        9.0,
                        false,
                    );

                    ui.add_space(6.0);
                    let lvl_opts = [
                        (None, "ANY", PRIMARY),
                        (Some(Level::Info), "INFO", MUTED),
                        (Some(Level::Ok), "OK", OK),
                        (Some(Level::Warn), "WARN", WARN),
                        (Some(Level::Err), "ERR", DANGER),
                    ];
                    widgets::sliding_segmented(
                        ui,
                        "log_level_filter",
                        &lvl_opts,
                        &mut self.filter,
                        26.0,
                        9.0,
                        false,
                    );
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.log_search)
                            .hint_text("Filter log text…")
                            .desired_width(210.0)
                            .font(mono(10.5)),
                    );
                    if widgets::checkbox(ui, &mut self.log_autoscroll, "Auto-scroll").changed() {
                        self.save_settings();
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::key(ui, "EXPORT", Btn::Secondary).clicked() {
                            do_export = true;
                        }
                        if widgets::key(ui, "COPY", Btn::Secondary).clicked() {
                            do_copy = true;
                        }
                        if widgets::key(ui, "CLEAR", Btn::Ghost).clicked() {
                            do_clear = true;
                        }
                    });
                });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);

                let q = self.log_search.trim().to_ascii_lowercase();
                let filtered: Vec<usize> = self
                    .logs
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| {
                        if let Some(lvl) = self.filter {
                            if e.level != lvl {
                                return false;
                            }
                        }
                        if let Some(src) = self.log_source_filter {
                            if e.source != src {
                                return false;
                            }
                        }
                        if !q.is_empty() && !e.text.to_ascii_lowercase().contains(&q) {
                            return false;
                        }
                        true
                    })
                    .map(|(i, _)| i)
                    .collect();

                if do_copy {
                    let text: String = filtered
                        .iter()
                        .filter_map(|&idx| self.logs.get(idx))
                        .map(|e| format!("{} [{}] {}", e.time, e.source.label(), e.text))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.ctx().copy_text(text);
                    self.toast(format!("Copied {} log lines.", filtered.len()));
                }
                if do_export {
                    let path = crate::store::data_dir().join(format!(
                        "openconnect_logs_{}.txt",
                        chrono::Local::now().format("%Y%m%d_%H%M%S")
                    ));
                    let text: String = filtered
                        .iter()
                        .filter_map(|&idx| self.logs.get(idx))
                        .map(|e| format!("{} [{}] {}", e.time, e.source.label(), e.text))
                        .collect::<Vec<_>>()
                        .join("\n");
                    match std::fs::write(&path, text) {
                        Ok(()) => self.toast(format!("Exported logs to {}", path.display())),
                        Err(e) => self.toast(format!("Log export failed: {e}")),
                    }
                }

                // Dynamic full available height + virtualized show_rows (smooth at 5,000+ lines)
                let avail_h = ui.available_height().max(180.0);
                let row_h = 18.0;
                egui::ScrollArea::vertical()
                    .id_salt("logs_virtual_scroll")
                    .max_height(avail_h)
                    .auto_shrink([false, false])
                    .stick_to_bottom(self.log_autoscroll)
                    .show_rows(ui, row_h, filtered.len(), |ui, row_range| {
                        for pos in row_range {
                            let Some(&idx) = filtered.get(pos) else {
                                continue;
                            };
                            let Some(entry) = self.logs.get(idx) else {
                                continue;
                            };
                            let (lvl_color, lvl_tag) = match entry.level {
                                Level::Info => (MUTED, "INF"),
                                Level::Ok => (OK, "OK "),
                                Level::Warn => (WARN, "WRN"),
                                Level::Err => (DANGER, "ERR"),
                            };
                            let src_color = match entry.source {
                                LogSource::Core => DIM,
                                LogSource::SingBox => RX,
                                LogSource::Xray => TX,
                                LogSource::Adblock => OK,
                            };
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(RichText::new(&entry.time).font(mono(10.0)).color(DIM));
                                ui.label(
                                    RichText::new(lvl_tag).font(mono(10.0)).color(lvl_color),
                                );
                                ui.label(
                                    RichText::new(format!("[{}]", entry.source.label()))
                                        .font(mono(9.5))
                                        .color(src_color),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&entry.text)
                                            .font(mono(10.5))
                                            .color(if entry.level == Level::Err {
                                                DANGER
                                            } else {
                                                TEXT
                                            }),
                                    )
                                    .truncate(),
                                );
                            });
                        }
                    });
            });

        if do_clear {
            self.logs.clear();
            self.toast("Logs cleared.");
        }
    }
}
