pub mod dashboard;
pub mod editor;
pub mod history;
pub mod logs;
pub mod modals;
pub mod settings;
pub mod sidebar;

use std::collections::VecDeque;

use eframe::egui::{
    self, Align, Align2, Color32, Frame, Layout, Margin, Rect, RichText, Sense, Stroke, Vec2,
};

use crate::app::{AppState, Conn, Tab};
use crate::policy::DnsMode;
use crate::theme::*;
use crate::widgets;

pub(crate) fn fmt_bytes(bytes: u64) -> String {
    widgets::fmt_bytes(bytes)
}

impl AppState {
    pub(crate) fn header(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .exact_height(44.0)
            .frame(
                Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(16.0, 0.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.label(
                        RichText::new("OPENCONNECT")
                            .font(mono(13.0))
                            .color(TEXT),
                    );
                    ui.add_space(14.0);
                    self.status_pill(ui);
                    if self.orchestrator.multi_profile_mode {
                        ui.add_space(6.0);
                        let active = self.orchestrator.connected_count();
                        widgets::badge_pill(
                            ui,
                            &format!("MULTI · {active} LIVE"),
                            if active > 0 { OK } else { RX },
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let connected_at = self
                            .orchestrator
                            .slots
                            .get(&self.selected)
                            .and_then(|s| s.connected_at)
                            .or_else(|| {
                                self.orchestrator
                                    .slots
                                    .values()
                                    .filter_map(|s| s.connected_at)
                                    .min()
                            });
                        if let Some(t) = connected_at {
                            let secs = t.elapsed().as_secs();
                            ui.label(
                                RichText::new(format!(
                                    "{:02}:{:02}:{:02}",
                                    secs / 3600,
                                    (secs % 3600) / 60,
                                    secs % 60
                                ))
                                .font(mono(13.0))
                                .color(MUTED),
                            );
                        } else {
                            ui.label(RichText::new("00:00:00").font(mono(13.0)).color(DIM));
                        }
                    });
                });
            });
    }

    pub(crate) fn status_pill(&self, ui: &mut egui::Ui) {
        let conn = if self.orchestrator.multi_profile_mode {
            self.orchestrator.slot_conn(&self.selected)
        } else {
            self.conn()
        };
        let (color, label) = match conn {
            Conn::Disconnected => (MUTED, "DISCONNECTED"),
            Conn::Connecting => (WARN, "CONNECTING"),
            Conn::Authenticating => (WARN, "AUTHENTICATING"),
            Conn::Establishing => (WARN, "SETTING UP"),
            Conn::Connected => (OK, "CONNECTED"),
            Conn::Disconnecting => (MUTED, "DISCONNECTING"),
            Conn::Error => (DANGER, "FAILED"),
        };

        // Measure exact glyph width via painter instead of fixed character multiplier
        let galley = ui
            .painter()
            .layout_no_wrap(label.to_string(), mono(10.0), color);
        let width = 22.0 + galley.size().x + 10.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 22.0), Sense::hover());
        ui.painter().rect_filled(rect, 3.0, PANEL);
        ui.painter()
            .rect_stroke(rect, 3.0, Stroke::new(1.0_f32, BORDER));

        let time = ui.input(|i| i.time);
        let is_transitioning = matches!(
            conn,
            Conn::Connecting | Conn::Authenticating | Conn::Establishing
        );
        let dot_color = if is_transitioning && !self.reduce_motion {
            let t = (time as f32 * (std::f32::consts::TAU / 1.6)).sin() * 0.5 + 0.5;
            let alpha = (0.35 + 0.65 * t).clamp(0.0, 1.0);
            Color32::from_rgba_unmultiplied(
                color.r(),
                color.g(),
                color.b(),
                (255.0 * alpha) as u8,
            )
        } else {
            color
        };

        ui.painter().circle_filled(
            egui::pos2(rect.left() + 12.0, rect.center().y),
            3.0,
            dot_color,
        );
        ui.painter().text(
            egui::pos2(rect.left() + 22.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            mono(10.0),
            color,
        );
    }

    pub(crate) fn footer(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("footer")
            .exact_height(24.0)
            .frame(
                Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(16.0, 0.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let ip_str = self
                        .orchestrator
                        .slots
                        .get(&self.selected)
                        .and_then(|s| s.assigned_ip.as_deref())
                        .or_else(|| {
                            self.orchestrator
                                .slots
                                .values()
                                .find_map(|s| s.assigned_ip.as_deref())
                        })
                        .unwrap_or("—");
                    let proxy_suffix = self
                        .orchestrator
                        .router_mixed_port
                        .map(|p| {
                            if self.settings.allow_lan_proxy {
                                format!(" · lan :{p}")
                            } else {
                                format!(" · proxy :{p}")
                            }
                        })
                        .unwrap_or_default();

                    let engine_label = self
                        .orchestrator
                        .active_engine_label(&self.selected, self.active_mode);
                    let dns_suffix = self
                        .profile()
                        .map(|p| {
                            if p.dns.mode == DnsMode::Auto {
                                String::new()
                            } else {
                                format!(" · dns {}", p.dns.mode.short_label())
                            }
                        })
                        .unwrap_or_default();

                    let left_txt = format!(
                        "v0.2.0 · {engine_label} · vpn {ip_str}{proxy_suffix}{dns_suffix}"
                    );
                    ui.label(RichText::new(left_txt).font(mono(10.0)).color(MUTED));

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let right_txt = format!(
                            "{} · {} · {:.1}x",
                            self.selected.to_uppercase(),
                            self.routing_mode.label(),
                            ui.ctx().pixels_per_point()
                        );
                        ui.label(RichText::new(right_txt).font(mono(9.0)).color(DIM));
                    });
                });
            });
    }

    pub(crate) fn content(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(
                Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(16.0, 8.0)),
            )
            .show(ctx, |ui| {
                let dt = self.tab_changed_at.elapsed().as_secs_f32();
                let tab_t = if dt < 0.13 && !self.reduce_motion {
                    ctx.request_repaint();
                    ease_out_cubic(dt / 0.13)
                } else {
                    1.0
                };
                ui.multiply_opacity(tab_t);
                if tab_t < 1.0 {
                    ui.add_space(6.0 * (1.0 - tab_t));
                }
                if self.tab == Tab::Logs {
                    // Logs manages its own full-height virtualized scroll area
                    self.logs_view(ui);
                } else {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| match self.tab {
                            Tab::Overview => self.overview(ui),
                            Tab::History => self.history_view(ui),
                            Tab::Logs => {}
                        });
                }
            });
    }

    pub(crate) fn render_toast(&self, ctx: &egui::Context) {
        if let Some((text, at)) = &self.toast {
            let age = at.elapsed().as_secs_f32();
            let alpha = if self.reduce_motion {
                1.0
            } else if age < 0.16 {
                ctx.request_repaint();
                ease_out_cubic(age / 0.16)
            } else if age > 3.6 {
                ctx.request_repaint();
                ((4.0 - age) / 0.4).clamp(0.0, 1.0)
            } else {
                1.0
            };
            egui::Area::new(egui::Id::new("toast"))
                .order(egui::Order::Tooltip)
                .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-20.0, -44.0))
                .show(ctx, |ui| {
                    ui.multiply_opacity(alpha);
                    Frame::none()
                        .fill(PANEL2)
                        .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                        .rounding(3.0)
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new(text).font(sans(12.0)).color(TEXT));
                        });
                });
        }
    }
}

pub(crate) fn profile_nav_row(
    ui: &mut egui::Ui,
    tag: &str,
    tag_color: Color32,
    label: &str,
    selected: bool,
    live: bool,
    is_default: bool,
    latency: Option<Option<u32>>,
    hover_tip: &str,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), 28.0),
        Sense::click(),
    );
    let hover_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("hov"), resp.hovered() && !selected, 0.10);
    let sel_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("sel"), selected, 0.12);
    let p = ui.painter();

    if sel_t > 0.01 {
        let fill = Color32::from_rgba_unmultiplied(
            PANEL2.r(),
            PANEL2.g(),
            PANEL2.b(),
            (255.0 * sel_t) as u8,
        );
        let stroke_col = Color32::from_rgba_unmultiplied(0x28, 0x33, 0x42, (255.0 * sel_t) as u8);
        p.rect_filled(rect, 3.0, fill);
        p.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, stroke_col));
    }
    if hover_t > 0.01 {
        p.rect_filled(
            rect,
            3.0,
            Color32::from_rgba_unmultiplied(0x1A, 0x21, 0x2B, (165.0 * hover_t) as u8),
        );
    }

    // Protocol prefix tag
    p.text(
        egui::pos2(rect.left() + 8.0, rect.center().y),
        Align2::LEFT_CENTER,
        tag,
        mono(9.5),
        tag_color,
    );

    let text_x = if live {
        p.circle_filled(
            egui::pos2(rect.left() + 44.0, rect.center().y),
            3.0,
            OK,
        );
        rect.left() + 52.0
    } else {
        rect.left() + 42.0
    };

    // Right-aligned badges: optional latency ms + optional DEF badge
    let mut right_edge = rect.right() - 6.0;
    if let Some(lat_opt) = latency {
        let (lat_txt, lat_col) = match lat_opt {
            Some(ms) if ms < 120 => (format!("{ms}ms"), OK),
            Some(ms) if ms < 300 => (format!("{ms}ms"), WARN),
            Some(ms) => (format!("{ms}ms"), DANGER),
            None => ("×".to_string(), DIM),
        };
        let g = p.layout_no_wrap(lat_txt.clone(), mono(8.5), lat_col);
        p.text(
            egui::pos2(right_edge, rect.center().y),
            Align2::RIGHT_CENTER,
            lat_txt,
            mono(8.5),
            lat_col,
        );
        right_edge -= g.size().x + 5.0;
    }
    if is_default {
        let def_w = 24.0;
        let def_rect = Rect::from_min_size(
            egui::pos2(right_edge - def_w, rect.center().y - 7.0),
            Vec2::new(def_w, 14.0),
        );
        p.rect_filled(
            def_rect,
            2.0,
            Color32::from_rgba_unmultiplied(RX.r(), RX.g(), RX.b(), 28),
        );
        p.rect_stroke(
            def_rect,
            2.0,
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(RX.r(), RX.g(), RX.b(), 100)),
        );
        p.text(
            def_rect.center(),
            Align2::CENTER_CENTER,
            "DEF",
            mono(7.5),
            RX,
        );
        right_edge -= def_w + 5.0;
    }

    let text_col = lerp_color(MUTED, TEXT, (sel_t + hover_t * 0.45).min(1.0));
    let avail_w = (right_edge - text_x).max(20.0);
    let display_label = truncate_with_ellipsis(p, label, mono(11.0), avail_w);
    let clip = Rect::from_min_max(
        egui::pos2(text_x, rect.top()),
        egui::pos2(right_edge.max(text_x + 4.0), rect.bottom()),
    );
    p.with_clip_rect(clip).text(
        egui::pos2(text_x, rect.center().y),
        Align2::LEFT_CENTER,
        display_label,
        mono(11.0),
        text_col,
    );

    if !hover_tip.is_empty() {
        resp.on_hover_text(hover_tip)
    } else {
        resp
    }
}

fn truncate_with_ellipsis(
    painter: &egui::Painter,
    text: &str,
    font: egui::FontId,
    max_w: f32,
) -> String {
    if painter
        .layout_no_wrap(text.to_string(), font.clone(), TEXT)
        .size()
        .x
        <= max_w
    {
        return text.to_string();
    }
    let mut out = String::new();
    for ch in text.chars() {
        let mut candidate = out.clone();
        candidate.push(ch);
        candidate.push('…');
        if painter
            .layout_no_wrap(candidate, font.clone(), TEXT)
            .size()
            .x
            > max_w
        {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "…".to_string()
    } else {
        out.push('…');
        out
    }
}

pub(crate) fn nav_row(
    ui: &mut egui::Ui,
    label: &str,
    selected: bool,
    live: bool,
    bold: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), 28.0),
        Sense::click(),
    );
    let hover_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("hov"), resp.hovered() && !selected, 0.10);
    let sel_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("sel"), selected, 0.12);
    let p = ui.painter();

    if sel_t > 0.01 {
        p.rect_filled(
            rect,
            3.0,
            Color32::from_rgba_unmultiplied(
                PANEL2.r(),
                PANEL2.g(),
                PANEL2.b(),
                (255.0 * sel_t) as u8,
            ),
        );
    }
    if hover_t > 0.01 {
        p.rect_filled(
            rect,
            3.0,
            Color32::from_rgba_unmultiplied(0x1A, 0x21, 0x2B, (150.0 * hover_t) as u8),
        );
    }
    if live {
        p.circle_filled(
            egui::pos2(rect.left() + 12.0, rect.center().y),
            3.0,
            OK,
        );
    }
    let text_col = lerp_color(MUTED, TEXT, (sel_t + hover_t * 0.45).min(1.0));
    p.text(
        egui::pos2(rect.left() + if live { 24.0 } else { 10.0 }, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        if bold { mono_bold(11.5) } else { mono(11.0) },
        text_col,
    );
    resp
}

pub(crate) fn stat_block(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).font(mono(9.0)).color(MUTED));
        ui.label(RichText::new(value).font(mono(18.0)).color(color));
    });
}

pub(crate) fn arrow(ui: &mut egui::Ui, up: bool, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
    let c = rect.center();
    let stroke = Stroke::new(2.0_f32, color);
    if up {
        ui.painter()
            .line_segment([egui::pos2(c.x - 4.0, c.y - 2.0), egui::pos2(c.x, c.y - 6.0)], stroke);
        ui.painter()
            .line_segment([egui::pos2(c.x + 4.0, c.y - 2.0), egui::pos2(c.x, c.y - 6.0)], stroke);
        ui.painter()
            .line_segment([egui::pos2(c.x, c.y - 6.0), egui::pos2(c.x, c.y + 6.0)], stroke);
    } else {
        ui.painter()
            .line_segment([egui::pos2(c.x - 4.0, c.y + 2.0), egui::pos2(c.x, c.y + 6.0)], stroke);
        ui.painter()
            .line_segment([egui::pos2(c.x + 4.0, c.y + 2.0), egui::pos2(c.x, c.y + 6.0)], stroke);
        ui.painter()
            .line_segment([egui::pos2(c.x, c.y - 6.0), egui::pos2(c.x, c.y + 6.0)], stroke);
    }
}

pub(crate) fn sparkline(ui: &mut egui::Ui, rect: Rect, data: &VecDeque<f32>, color: Color32) {
    let max = data.iter().fold(0.1f32, |a, b| a.max(*b));
    if data.len() < 2 {
        return;
    }
    let n = data.len();
    let step = rect.width() / (n as f32 - 1.0);
    let pts: Vec<egui::Pos2> = data
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let norm = (v / max).clamp(0.0, 1.0);
            egui::pos2(
                rect.left() + i as f32 * step,
                rect.bottom() - norm * rect.height(),
            )
        })
        .collect();
    ui.painter().add(egui::Shape::line(pts, Stroke::new(1.2_f32, color)));
}
