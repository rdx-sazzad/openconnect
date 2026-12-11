use eframe::egui::{self, Align2, Color32, Rect, Response, Sense, Stroke, Ui, Vec2};

use crate::policy::{
    AppPolicy, AppRouteAction, BandwidthLimit, PolicyBadgeKind, ResolvedAppTarget, SpeedUnit,
    format_throughput,
};
use crate::theme::*;

#[derive(Clone, Copy, PartialEq)]
pub enum Btn {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

pub fn fmt_bytes(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.0} KB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

/// A key-cap style button: 1 px border, uppercase mono label, no shadow.
pub fn key(ui: &mut Ui, label: &str, kind: Btn) -> Response {
    key_sized(ui, label, kind, 0.0)
}

pub fn key_enabled(ui: &mut Ui, label: &str, kind: Btn, enabled: bool) -> Response {
    key_sized_enabled(ui, label, kind, 0.0, enabled)
}

pub fn key_sized(ui: &mut Ui, label: &str, kind: Btn, width: f32) -> Response {
    key_sized_enabled(ui, label, kind, width, true)
}

/// Key-cap button with explicit width & height (fixes `28px` sidebar compact rows).
pub fn key_compact(ui: &mut Ui, label: &str, kind: Btn, width: f32, height: f32) -> Response {
    let font_size = if height >= 34.0 { 12.0 } else { 10.5 };
    key_custom(ui, label, kind, width, height, font_size, true)
}

fn was_activated(ui: &Ui, rect: Rect, resp: &Response) -> bool {
    resp.clicked()
        || (resp.drag_stopped_by(egui::PointerButton::Primary)
            && resp
                .interact_pointer_pos()
                .or_else(|| ui.input(|i| i.pointer.interact_pos()))
                .is_some_and(|pos| rect.contains(pos)))
}

pub fn key_sized_enabled(ui: &mut Ui, label: &str, kind: Btn, width: f32, enabled: bool) -> Response {
    let large = kind == Btn::Primary || width > 0.0;
    let height = if large { 36.0 } else { 28.0 };
    let font_size = if large { 12.0 } else { 11.0 };
    key_custom(ui, label, kind, width, height, font_size, enabled)
}

fn key_custom(
    ui: &mut Ui,
    label: &str,
    kind: Btn,
    width: f32,
    height: f32,
    font_size: f32,
    enabled: bool,
) -> Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_uppercase(),
        mono(font_size),
        TEXT,
    );
    let w = if width > 0.0 {
        width
    } else {
        galley.size().x + 28.0
    };

    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, height), sense);
    let hovered = enabled && resp.hovered();
    let pressed = enabled && resp.is_pointer_button_down_on();
    let hov_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), hovered, 0.10);
    let en_t = ui.ctx().animate_bool_with_time(resp.id.with("en"), enabled, 0.12);
    let painter = ui.painter();

    let (fill, stroke, text) = match kind {
        Btn::Primary => {
            let active_fill = if pressed {
                Color32::from_rgb(0xC7, 0xD0, 0xDA)
            } else {
                lerp_color(PRIMARY, Color32::WHITE, hov_t)
            };
            let fill = lerp_color(PANEL2, active_fill, en_t);
            let border = lerp_color(BORDER, active_fill, en_t);
            let text_col = lerp_color(DIM, Color32::from_rgb(0x0B, 0x0E, 0x13), en_t);
            (fill, Stroke::new(1.0_f32, border), text_col)
        }
        Btn::Secondary => (
            lerp_color(Color32::from_rgb(0x14, 0x1A, 0x22), PANEL2, hov_t),
            Stroke::new(1.0_f32, lerp_color(BORDER, BORDER_STRONG, hov_t)),
            if enabled { TEXT } else { DIM },
        ),
        Btn::Ghost => (
            lerp_color(Color32::TRANSPARENT, PANEL2, hov_t),
            Stroke::NONE,
            if enabled {
                lerp_color(MUTED, TEXT, hov_t)
            } else {
                DIM
            },
        ),
        Btn::Danger => (
            lerp_color(
                Color32::TRANSPARENT,
                Color32::from_rgba_unmultiplied(0xF8, 0x51, 0x49, 34),
                hov_t,
            ),
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0xF8, 0x51, 0x49, 130)),
            DANGER,
        ),
    };

    painter.rect_filled(rect, 3.0, fill);
    if stroke.width > 0.0 {
        painter.rect_stroke(rect, 3.0, stroke);
    }
    if resp.has_focus() {
        painter.rect_stroke(rect.expand(2.0), 3.0, Stroke::new(2.0_f32, FOCUS));
    }
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label.to_uppercase(),
        mono(font_size),
        text,
    );

    resp
}

/// Compact themed toggle button (`28px` tall) with `3px` rounding and status dot.
#[allow(dead_code)]
pub fn state_toggle_btn(ui: &mut Ui, label: &str, active: bool, accent: Color32) -> Response {
    let upper = label.to_uppercase();
    let font = mono(10.0);
    let galley = ui.painter().layout_no_wrap(upper.clone(), font.clone(), TEXT);
    let dot_r = 3.0_f32;
    let pad_x = 10.0_f32;
    let dot_gap = 6.0_f32;
    let w = pad_x + dot_r * 2.0 + dot_gap + galley.size().x + pad_x;
    let height = 28.0_f32;

    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(w, height), Sense::click_and_drag());
    if was_activated(ui, rect, &resp) && !resp.clicked() {
        resp.mark_changed();
    }

    let hovered = resp.hovered();
    let pressed = resp.is_pointer_button_down_on();
    let hov_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), hovered, 0.10);
    let act_t = ui.ctx().animate_bool_with_time(resp.id.with("act"), active, 0.12);

    let inact_fill = lerp_color(Color32::from_rgb(0x14, 0x1A, 0x22), PANEL2, hov_t);
    let inact_border = lerp_color(BORDER, BORDER_STRONG, hov_t);
    let inact_text = lerp_color(MUTED, TEXT, hov_t);
    let inact_dot = lerp_color(DIM, MUTED, hov_t);

    let act_fill = lerp_color(
        lerp_color(PANEL2, accent, 0.18),
        lerp_color(PANEL2, accent, if pressed { 0.30 } else { 0.25 }),
        hov_t,
    );
    let act_border = lerp_color(lerp_color(BORDER_STRONG, accent, 0.65), accent, hov_t * 0.45);
    let act_text = lerp_color(lerp_color(PRIMARY, accent, 0.22), Color32::WHITE, hov_t * 0.25);
    let act_dot = lerp_color(accent, Color32::WHITE, hov_t * 0.18);

    let fill = lerp_color(inact_fill, act_fill, act_t);
    let border = lerp_color(inact_border, act_border, act_t);
    let text_col = lerp_color(inact_text, act_text, act_t);
    let dot_col = lerp_color(inact_dot, act_dot, act_t);

    let painter = ui.painter();
    painter.rect_filled(rect, 3.0, fill);
    painter.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, border));
    if resp.has_focus() {
        painter.rect_stroke(rect.expand(2.0), 3.0, Stroke::new(2.0_f32, FOCUS));
    }
    let dot_center = egui::pos2(rect.left() + pad_x + dot_r, rect.center().y);
    painter.circle_filled(dot_center, dot_r, dot_col);
    painter.text(
        egui::pos2(rect.left() + pad_x + dot_r * 2.0 + dot_gap, rect.center().y),
        Align2::LEFT_CENTER,
        &upper,
        font,
        text_col,
    );

    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Custom checkbox using `Sense::click_and_drag()` so clicking inside a movable
/// `egui::Window` with micro mouse movements never drags the window.
pub fn checkbox(ui: &mut Ui, checked: &mut bool, label: &str) -> Response {
    let font = sans(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font.clone(), TEXT);
    let box_sz = 15.0_f32;
    let gap = 8.0_f32;
    let total_w = (box_sz + gap + galley.size().x + 4.0).min(ui.available_width().max(60.0));
    let height = 22.0_f32;

    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(total_w, height), Sense::click_and_drag());
    if was_activated(ui, rect, &resp) {
        *checked = !*checked;
        resp.mark_changed();
    }

    let chk_t = ui.ctx().animate_bool_with_time(resp.id.with("chk"), *checked, 0.10);
    let hov_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.10);

    let box_rect = Rect::from_center_size(
        egui::pos2(rect.left() + box_sz * 0.5, rect.center().y),
        Vec2::splat(box_sz),
    );
    let bg = lerp_color(PANEL2, PRIMARY, chk_t * 0.18 + hov_t * 0.08);
    let border = lerp_color(lerp_color(BORDER_STRONG, TEXT, hov_t * 0.45), PRIMARY, chk_t);
    let p = ui.painter();
    p.rect_filled(box_rect, 3.0, bg);
    p.rect_stroke(box_rect, 3.0, Stroke::new(1.0_f32, border));

    if chk_t > 0.05 {
        let tick_col = Color32::from_rgba_unmultiplied(
            PRIMARY.r(),
            PRIMARY.g(),
            PRIMARY.b(),
            (255.0 * ease_out_cubic(chk_t)) as u8,
        );
        let s = Stroke::new(1.8_f32, tick_col);
        let c = box_rect.center();
        p.line_segment([egui::pos2(c.x - 3.5, c.y + 0.2), egui::pos2(c.x - 1.0, c.y + 3.0)], s);
        p.line_segment([egui::pos2(c.x - 1.0, c.y + 3.0), egui::pos2(c.x + 4.0, c.y - 3.0)], s);
    }

    p.text(
        egui::pos2(box_rect.right() + gap, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        lerp_color(MUTED, TEXT, chk_t.max(hov_t * 0.7).max(0.55)),
    );

    resp
}

pub fn section_label(ui: &mut Ui, text: &str) {
    ui.label(egui::RichText::new(text.to_uppercase()).font(mono(10.0)).color(MUTED));
}

/// Filled area chart drawn as a smooth spline with GPU-accelerated gradient mesh fill.
#[allow(dead_code)]
pub fn area_chart(ui: &mut Ui, label: &str, data: &[f32], color: Color32, max: f32, height: f32) {
    area_chart_unit(ui, label, data, color, max, height, SpeedUnit::Mbps);
}

/// Filled area chart formatted in the user's preferred throughput unit (`Mbps`, `MB/s`, `KB/s`).
pub fn area_chart_unit(
    ui: &mut Ui,
    label: &str,
    data: &[f32],
    color: Color32,
    max: f32,
    height: f32,
    unit: SpeedUnit,
) {
    let total_h = height + 26.0;
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), total_h),
        Sense::hover(),
    );
    let painter = ui.painter_at(rect);

    let header_rect = Rect::from_min_size(rect.min, Vec2::new(rect.width(), 22.0));
    let plot_rect = Rect::from_min_max(
        egui::pos2(rect.left(), rect.top() + 24.0),
        rect.max,
    );

    // Recessed instrument well
    painter.rect_filled(plot_rect, 4.0, Color32::from_rgb(0x0D, 0x11, 0x17));
    painter.rect_stroke(plot_rect, 4.0, Stroke::new(1.0_f32, BORDER));

    // Header strip (outside the plot, preventing text collisions)
    let current = data.last().copied().unwrap_or(0.0) as f64;
    let (cur_v, cur_u) = format_throughput(current, unit);
    let (max_v, max_u) = format_throughput(max as f64, unit);
    painter.text(
        egui::pos2(header_rect.left() + 4.0, header_rect.center().y),
        Align2::LEFT_CENTER,
        format!("{label}  {cur_v} {cur_u}"),
        mono(11.0),
        color,
    );
    painter.text(
        egui::pos2(header_rect.right() - 4.0, header_rect.center().y),
        Align2::RIGHT_CENTER,
        format!("peak {max_v} {max_u}"),
        mono(10.0),
        MUTED,
    );

    let base_y = plot_rect.bottom() - 1.0;

    // Subtle guidelines
    painter.line_segment(
        [egui::pos2(plot_rect.left(), base_y), egui::pos2(plot_rect.right(), base_y)],
        Stroke::new(1.0_f32, BORDER_STRONG),
    );
    painter.line_segment(
        [egui::pos2(plot_rect.left(), plot_rect.center().y), egui::pos2(plot_rect.right(), plot_rect.center().y)],
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0x2A, 0x34, 0x41, 70)),
    );

    let n = data.len();
    if n < 2 || max <= 0.0 {
        return;
    }

    let usable_h = (plot_rect.height() - 12.0).max(8.0);
    let step = plot_rect.width() / (n as f32 - 1.0);
    let mut raw_pts = Vec::with_capacity(n);
    for (i, v) in data.iter().enumerate() {
        let x = plot_rect.left() + i as f32 * step;
        let norm = (v / max).clamp(0.0, 1.0);
        let y = base_y - norm * usable_h;
        raw_pts.push(egui::pos2(x, y));
    }

    // Catmull-Rom spline subdivision for perfectly smooth curve
    let mut pts = Vec::with_capacity(n * 3);
    for i in 0..n {
        let p0 = if i == 0 { raw_pts[0] } else { raw_pts[i - 1] };
        let p1 = raw_pts[i];
        let p2 = if i + 1 < n { raw_pts[i + 1] } else { raw_pts[n - 1] };
        let p3 = if i + 2 < n { raw_pts[i + 2] } else { raw_pts[n - 1] };

        pts.push(p1);
        if i + 1 < n {
            for step_idx in 1..=2 {
                let t = step_idx as f32 / 3.0;
                let t2 = t * t;
                let t3 = t2 * t;
                let x = 0.5 * ((2.0 * p1.x) + (-p0.x + p2.x) * t + (2.0 * p0.x - 5.0 * p1.x + 4.0 * p2.x - p3.x) * t2 + (-p0.x + 3.0 * p1.x - 3.0 * p2.x + p3.x) * t3);
                let y = 0.5 * ((2.0 * p1.y) + (-p0.y + p2.y) * t + (2.0 * p0.y - 5.0 * p1.y + 4.0 * p2.y - p3.y) * t2 + (-p0.y + 3.0 * p1.y - 3.0 * p2.y + p3.y) * t3);
                let clamped_y = y.clamp(plot_rect.top() + 4.0, base_y);
                pts.push(egui::pos2(x, clamped_y));
            }
        }
    }

    // GPU-accelerated gradient mesh fill
    let mut mesh = egui::Mesh::default();
    let top_color = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 65);
    let bot_color = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 0);

    for p in &pts {
        mesh.vertices.push(egui::epaint::Vertex {
            pos: *p,
            uv: egui::epaint::WHITE_UV,
            color: top_color,
        });
        mesh.vertices.push(egui::epaint::Vertex {
            pos: egui::pos2(p.x, base_y),
            uv: egui::epaint::WHITE_UV,
            color: bot_color,
        });
    }
    for i in 0..(pts.len() as u32 - 1) {
        let tl = 2 * i;
        let bl = 2 * i + 1;
        let tr = 2 * i + 2;
        let br = 2 * i + 3;
        mesh.add_triangle(tl, bl, tr);
        mesh.add_triangle(tr, bl, br);
    }
    painter.add(egui::Shape::mesh(mesh));

    // Soft glow line
    painter.add(egui::Shape::line(
        pts.clone(),
        Stroke::new(3.2_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 35)),
    ));
    // Foreground crisp line
    painter.add(egui::Shape::line(pts, Stroke::new(1.75_f32, color)));

    // Live dot at head
    if let Some(last_pt) = raw_pts.last() {
        painter.circle_filled(*last_pt, 3.0, color);
    }

    // Interactive crosshair & hover readout
    if resp.hovered() {
        if let Some(pos) = ui.input(|i| i.pointer.hover_pos()) {
            if plot_rect.contains(pos) && n >= 2 {
                let rel_x = (pos.x - plot_rect.left()).clamp(0.0, plot_rect.width());
                let idx = ((rel_x / plot_rect.width()) * (n - 1) as f32).round() as usize;
                if idx < n {
                    let sample_pt = raw_pts[idx];
                    painter.line_segment(
                        [egui::pos2(sample_pt.x, plot_rect.top() + 2.0), egui::pos2(sample_pt.x, base_y)],
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(214, 222, 232, 90)),
                    );
                    painter.circle_stroke(sample_pt, 4.0, Stroke::new(1.5_f32, color));
                    let val = data[idx] as f64;
                    let (v_s, v_u) = format_throughput(val, unit);
                    let secs_ago = (n - 1).saturating_sub(idx);
                    resp.show_tooltip_ui(|ui| {
                        ui.label(
                            egui::RichText::new(format!("{label}: {v_s} {v_u}  ({secs_ago}s ago)"))
                                .font(mono(11.0))
                                .color(TEXT),
                        );
                    });
                }
            }
        }
    }
}

/// Stacked 30-day bars: download on the bottom (RX cyan), upload on top (TX amber).
pub fn day_bars(ui: &mut Ui, days: &[(String, u64, u64)], height: f32) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let painter = ui.painter_at(rect);

    // Left Y-axis margin for 3-tick labels
    let y_axis_w = 54.0;
    let chart_rect = Rect::from_min_max(
        egui::pos2(rect.left() + y_axis_w, rect.top()),
        egui::pos2(rect.right(), rect.bottom()),
    );

    let max_val = days
        .iter()
        .map(|(_, tx, rx)| *tx + *rx)
        .max()
        .unwrap_or(0);

    let is_empty = max_val == 0;
    let max = if is_empty { 100.0 } else { max_val as f32 };

    // 3 ticks and grid lines: top, mid, bottom
    let y_top = chart_rect.top() + 6.0;
    let y_mid = chart_rect.center().y;
    let y_bot = chart_rect.bottom();

    // Top tick
    painter.line_segment(
        [egui::pos2(chart_rect.left(), y_top), egui::pos2(chart_rect.right(), y_top)],
        Stroke::new(1.0_f32, GRID),
    );
    painter.text(
        egui::pos2(chart_rect.left() - 6.0, y_top),
        Align2::RIGHT_CENTER,
        if is_empty { "-".to_string() } else { fmt_bytes(max as u64) },
        mono(9.0),
        DIM,
    );

    // Mid tick
    painter.line_segment(
        [egui::pos2(chart_rect.left(), y_mid), egui::pos2(chart_rect.right(), y_mid)],
        Stroke::new(1.0_f32, GRID),
    );
    painter.text(
        egui::pos2(chart_rect.left() - 6.0, y_mid),
        Align2::RIGHT_CENTER,
        if is_empty { "-".to_string() } else { fmt_bytes((max * 0.5) as u64) },
        mono(9.0),
        DIM,
    );

    // Baseline (bottom)
    painter.line_segment(
        [egui::pos2(chart_rect.left(), y_bot), egui::pos2(chart_rect.right(), y_bot)],
        Stroke::new(1.0_f32, BORDER_STRONG),
    );
    painter.text(
        egui::pos2(chart_rect.left() - 6.0, y_bot),
        Align2::RIGHT_CENTER,
        "0 B",
        mono(9.0),
        DIM,
    );

    let n = days.len().max(1);
    let slot = chart_rect.width() / n as f32;
    let bar_w = (slot - 3.0).clamp(2.0, 16.0);

    if is_empty {
        // Draw ghost bars at 4% opacity (DESIGN.md §4.2)
        let ghost_color = Color32::from_rgba_unmultiplied(0xD6, 0xDE, 0xE8, 10);
        for i in 0..n {
            let x = chart_rect.left() + i as f32 * slot + (slot - bar_w) / 2.0;
            let h = chart_rect.height() * (0.15 + 0.1 * ((i as f32 * 0.4).sin() + 1.0) / 2.0);
            let bar_rect = Rect::from_min_max(
                egui::pos2(x, chart_rect.bottom() - h),
                egui::pos2(x + bar_w, chart_rect.bottom()),
            );
            painter.rect_filled(bar_rect, 1.0, ghost_color);
        }
        return;
    }

    // Hover state tracking
    let hover_pos = if resp.hovered() {
        ui.input(|i| i.pointer.hover_pos())
    } else {
        None
    };
    let mut hovered_day: Option<(&str, u64, u64)> = None;

    for (i, (day, tx, rx)) in days.iter().enumerate() {
        let x = chart_rect.left() + i as f32 * slot + (slot - bar_w) / 2.0;
        let total = (*rx + *tx) as f32;
        let h = (total / max) * (chart_rect.height() - 6.0);
        let rx_h = (*rx as f32 / total.max(1.0)) * h;
        let tx_h = h - rx_h;

        let rx_rect = Rect::from_min_max(
            egui::pos2(x, chart_rect.bottom() - rx_h),
            egui::pos2(x + bar_w, chart_rect.bottom()),
        );
        let tx_rect = Rect::from_min_max(
            egui::pos2(x, chart_rect.bottom() - h),
            egui::pos2(x + bar_w, chart_rect.bottom() - rx_h),
        );

        // Check if pointer is over this bar's slot
        let slot_rect = Rect::from_min_max(
            egui::pos2(chart_rect.left() + i as f32 * slot, chart_rect.top()),
            egui::pos2(chart_rect.left() + (i + 1) as f32 * slot, chart_rect.bottom()),
        );
        if let Some(pos) = hover_pos {
            if slot_rect.contains(pos) {
                hovered_day = Some((day.as_str(), *tx, *rx));
                painter.rect_filled(slot_rect, 0.0, Color32::from_rgba_unmultiplied(214, 222, 232, 12));
            }
        }

        if rx_h > 0.5 {
            painter.rect_filled(rx_rect, 1.0, RX);
        }
        if tx_h > 0.5 {
            painter.rect_filled(tx_rect, 1.0, TX);
        }
    }

    if let Some((day, tx, rx)) = hovered_day {
        resp.show_tooltip_ui(|ui| {
            ui.label(egui::RichText::new(day).font(mono(11.0)).color(PRIMARY));
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(format!("↓ {}", fmt_bytes(rx))).font(mono(11.0)).color(RX));
                ui.add_space(8.0);
                ui.label(egui::RichText::new(format!("↑ {}", fmt_bytes(tx))).font(mono(11.0)).color(TX));
            });
            ui.label(egui::RichText::new(format!("Total: {}", fmt_bytes(rx + tx))).font(mono(10.0)).color(MUTED));
        });
    }
}

pub fn legend(ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
        ui.painter().rect_filled(r, 1.0, RX);
        ui.label(egui::RichText::new("download").font(mono(10.0)).color(MUTED));
        ui.add_space(12.0);
        let (r2, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
        ui.painter().rect_filled(r2, 1.0, TX);
        ui.label(egui::RichText::new("upload").font(mono(10.0)).color(MUTED));
    });
}

/// Generic animated sliding segmented control matching the theme's key-cap design.
///
/// `options` lists `(value, label, accent_color)` tuples. When `fill_width` is `true`, segments
/// expand to fill `ui.available_width()`; otherwise compact/uniform widths are chosen from labels.
pub fn sliding_segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    options: &[(T, &str, Color32)],
    current: &mut T,
    height: f32,
    font_size: f32,
    fill_width: bool,
) -> bool {
    let min_w = if fill_width {
        Some(ui.available_width())
    } else {
        None
    };
    sliding_segmented_with_width(ui, id_salt, options, current, height, font_size, min_w)
}

pub fn sliding_segmented_with_width<T: Copy + PartialEq>(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    options: &[(T, &str, Color32)],
    current: &mut T,
    height: f32,
    font_size: f32,
    target_total_w: Option<f32>,
) -> bool {
    if options.is_empty() {
        return false;
    }

    let font = mono(font_size);
    let upper_labels: Vec<String> = options.iter().map(|(_, lbl, _)| lbl.to_uppercase()).collect();
    let label_widths: Vec<f32> = upper_labels
        .iter()
        .map(|lbl| {
            ui.painter()
                .layout_no_wrap(lbl.clone(), font.clone(), TEXT)
                .size()
                .x
        })
        .collect();
    let max_lbl = label_widths.iter().copied().fold(0.0_f32, f32::max);

    let seg_widths: Vec<f32> = if let Some(target_w) = target_total_w {
        let base_widths: Vec<f32> = label_widths.iter().map(|w| w + 16.0).collect();
        let sum_w: f32 = base_widths.iter().sum::<f32>().max(1.0);
        let extra = (target_w - sum_w).max(0.0) / options.len() as f32;
        base_widths.into_iter().map(|w| w + extra).collect()
    } else if options.len() <= 3 && max_lbl <= 56.0 {
        let uniform = (max_lbl + 20.0).max(40.0);
        vec![uniform; options.len()]
    } else {
        label_widths.iter().map(|w| w + 20.0).collect()
    };

    let actual_total_w: f32 = seg_widths.iter().sum();
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(actual_total_w, height), Sense::click_and_drag());
    let mut changed = false;

    let mut seg_bounds: Vec<(f32, f32)> = Vec::with_capacity(options.len());
    let mut cursor_x = 0.0_f32;
    for w in &seg_widths {
        seg_bounds.push((cursor_x, cursor_x + *w));
        cursor_x += *w;
    }

    if was_activated(ui, rect, &resp) {
        if let Some(pos) = resp
            .interact_pointer_pos()
            .or_else(|| ui.input(|i| i.pointer.interact_pos()))
        {
            let rel_x = (pos.x - rect.left()).clamp(0.0, actual_total_w - 0.5);
            for (idx, (l, r)) in seg_bounds.iter().enumerate() {
                if rel_x >= *l && rel_x <= *r {
                    if options[idx].0 != *current {
                        *current = options[idx].0;
                        changed = true;
                    }
                    break;
                }
            }
        }
    }

    let active_idx = options
        .iter()
        .position(|(v, _, _)| *v == *current)
        .unwrap_or(0);
    let (target_l, target_r) = seg_bounds[active_idx];
    let anim_base = ui.id().with(&id_salt);
    let anim_l = ui
        .ctx()
        .animate_value_with_time(anim_base.with("l"), target_l, 0.10);
    let anim_r = ui
        .ctx()
        .animate_value_with_time(anim_base.with("r"), target_r, 0.10);
    let hov_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.10);

    let accent = options[active_idx].2;
    let thumb_stroke = if accent == MUTED {
        Color32::from_rgb(0x38, 0x48, 0x5C)
    } else {
        lerp_color(Color32::from_rgb(0x38, 0x48, 0x5C), accent, 0.65)
    };

    let p = ui.painter();
    p.rect_filled(rect, 3.5, Color32::from_rgb(0x0E, 0x13, 0x1A));
    p.rect_stroke(
        rect,
        3.5,
        Stroke::new(1.0_f32, lerp_color(BORDER, BORDER_STRONG, hov_t)),
    );

    let inset = if height >= 32.0 { 3.0 } else { 2.0 };
    let active_rect = Rect::from_min_max(
        egui::pos2(rect.left() + anim_l + inset, rect.top() + inset),
        egui::pos2(rect.left() + anim_r - inset, rect.bottom() - inset),
    );
    p.rect_filled(active_rect, 2.5, Color32::from_rgb(0x1E, 0x26, 0x33));
    p.rect_stroke(active_rect, 2.5, Stroke::new(1.0_f32, thumb_stroke));

    for (i, (_, _, seg_accent)) in options.iter().enumerate() {
        let (l, r) = seg_bounds[i];
        let seg_w = (r - l).max(1.0);
        let overlap = ((anim_r.min(r) - anim_l.max(l)) / seg_w).clamp(0.0, 1.0);
        let c_x = rect.left() + (l + r) * 0.5;
        let c_y = rect.center().y;
        let active_txt = if *seg_accent == MUTED {
            PRIMARY
        } else {
            lerp_color(PRIMARY, *seg_accent, 0.25)
        };
        let color = lerp_color(MUTED, active_txt, overlap);
        p.text(
            egui::pos2(c_x, c_y),
            Align2::CENTER_CENTER,
            &upper_labels[i],
            font.clone(),
            color,
        );
    }

    changed
}

pub fn sliding_switch_routing(ui: &mut Ui, current: &mut crate::store::RoutingMode) -> bool {
    let options = [
        (crate::store::RoutingMode::System, "SYSTEM", PRIMARY),
        (crate::store::RoutingMode::Tun, "TUN", PRIMARY),
        (crate::store::RoutingMode::Both, "BOTH", PRIMARY),
    ];
    sliding_segmented_with_width(
        ui,
        "routing_slider_pos",
        &options,
        current,
        36.0,
        10.5,
        Some(216.0),
    )
}

#[allow(dead_code)]
pub fn sliding_switch_protocols(ui: &mut Ui, current: &mut crate::profiles::ProtocolMode) -> bool {
    protocol_picker(ui, current)
}

/// Clean 2-row grouped protocol picker: Row 1 = Group (`VPN` | `V2RAY / XRAY` | `PROXY`),
/// Row 2 = Protocols inside that group. Scales effortlessly to 12+ protocols without overflow.
pub fn protocol_picker(ui: &mut Ui, current: &mut crate::profiles::ProtocolMode) -> bool {
    use crate::profiles::{ProtocolGroup, ProtocolMode};

    let mut changed = false;
    let mut group = current.group();
    let group_opts = [
        (ProtocolGroup::Vpn, ProtocolGroup::Vpn.label(), PRIMARY),
        (ProtocolGroup::V2Ray, ProtocolGroup::V2Ray.label(), RX),
        (ProtocolGroup::Proxy, ProtocolGroup::Proxy.label(), WARN),
    ];
    let target_w = ui.available_width().max(340.0);
    if sliding_segmented_with_width(
        ui,
        "proto_group_slider",
        &group_opts,
        &mut group,
        28.0,
        10.0,
        Some(target_w),
    ) {
        if current.group() != group {
            if let Some(&first) = ProtocolMode::for_group(group).first() {
                *current = first;
                changed = true;
            }
        }
    }

    ui.add_space(6.0);

    let protos: Vec<(ProtocolMode, &'static str, Color32)> = ProtocolMode::for_group(group)
        .iter()
        .copied()
        .map(|m| (m, m.label(), protocol_color(m)))
        .collect();
    if sliding_segmented_with_width(
        ui,
        ("proto_item_slider", group),
        &protos,
        current,
        28.0,
        9.5,
        Some(target_w),
    ) {
        changed = true;
    }

    changed
}

/// Custom-styled dark dropdown matching the key-cap theme without stock egui grey combo chrome.
/// Stores its own open/close state in `egui` temporary memory keyed by `id_salt`.
pub fn themed_dropdown<T: Clone + PartialEq>(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    selected_label: &str,
    width: f32,
    height: f32,
    accent: Color32,
    items: &[(T, String, Color32)],
    current: &T,
) -> Option<T> {
    let state_id = ui.id().with(&id_salt).with("dd_open");
    let mut open = ui.ctx().data_mut(|d| d.get_temp::<bool>(state_id).unwrap_or(false));
    let picked = themed_dropdown_with_state(
        ui,
        id_salt,
        selected_label,
        width,
        height,
        accent,
        items,
        current,
        &mut open,
    );
    ui.ctx().data_mut(|d| d.insert_temp(state_id, open));
    picked
}

/// Custom-styled dark dropdown backed by an explicit caller-managed `open` flag.
pub fn themed_dropdown_with_state<T: Clone + PartialEq>(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    selected_label: &str,
    width: f32,
    height: f32,
    accent: Color32,
    items: &[(T, String, Color32)],
    current: &T,
    open: &mut bool,
) -> Option<T> {
    let base_id = ui.id().with(&id_salt);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
    let trigger_clicked = was_activated(ui, rect, &resp);
    if trigger_clicked {
        *open = !*open;
    }

    let hov_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("hov"), resp.hovered() || *open, 0.10);
    let open_t = ui
        .ctx()
        .animate_bool_with_time(base_id.with("open_t"), *open, 0.12);

    let bg = lerp_color(
        Color32::from_rgb(0x14, 0x1B, 0x25),
        Color32::from_rgb(0x1C, 0x25, 0x33),
        hov_t,
    );
    let border = lerp_color(lerp_color(BORDER_STRONG, accent, 0.45), accent, hov_t);

    let p = ui.painter();
    p.rect_filled(rect, 3.0, bg);
    p.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, border));

    let text_clip = Rect::from_min_max(
        egui::pos2(rect.left() + 10.0, rect.top() + 2.0),
        egui::pos2((rect.right() - 24.0).max(rect.left() + 24.0), rect.bottom() - 2.0),
    );
    let font_sz = if height >= 34.0 { 11.0 } else { 10.5 };
    p.with_clip_rect(text_clip).text(
        egui::pos2(rect.left() + 12.0, rect.center().y),
        Align2::LEFT_CENTER,
        selected_label,
        mono(font_sz),
        lerp_color(PRIMARY, Color32::WHITE, hov_t),
    );

    let chev_x = rect.right() - 13.0;
    let chev_y = rect.center().y;
    let flip = 1.0 - 2.0 * open_t;
    let chev_stroke = Stroke::new(1.5_f32, lerp_color(MUTED, accent, hov_t.max(0.5)));
    p.line_segment(
        [
            egui::pos2(chev_x - 4.0, chev_y - 2.0 * flip),
            egui::pos2(chev_x, chev_y + 2.5 * flip),
        ],
        chev_stroke,
    );
    p.line_segment(
        [
            egui::pos2(chev_x + 4.0, chev_y - 2.0 * flip),
            egui::pos2(chev_x, chev_y + 2.5 * flip),
        ],
        chev_stroke,
    );

    let mut picked = None;
    if (*open || open_t > 0.01) && !items.is_empty() {
        let popup_id = base_id.with("popup");
        let max_item_w = items
            .iter()
            .map(|(_, lbl, _)| {
                ui.painter()
                    .layout_no_wrap(lbl.clone(), mono(10.5), TEXT)
                    .size()
                    .x
                    + 28.0
            })
            .fold(width, f32::max)
            .clamp(width, 420.0);
        let screen = ui.ctx().screen_rect();
        let est_h = (items.len() as f32) * 30.0 + 10.0;
        let open_upward = rect.bottom() + 4.0 + est_h > screen.bottom() - 8.0
            && rect.top() - 4.0 - est_h >= screen.top() + 8.0;
        let raw_y = if open_upward {
            rect.top() - 4.0 - est_h + (1.0 - open_t) * 4.0
        } else {
            rect.bottom() + 4.0 + (1.0 - open_t) * -4.0
        };
        let clamped_x = rect.left().min((screen.right() - max_item_w - 8.0).max(8.0));
        let popup_pos = egui::pos2(clamped_x, raw_y.max(8.0));

        let area_resp = egui::Area::new(popup_id)
            .order(egui::Order::Tooltip)
            .fixed_pos(popup_pos)
            .show(ui.ctx(), |ui| {
                ui.multiply_opacity(open_t);
                egui::Frame::none()
                    .fill(Color32::from_rgb(0x11, 0x16, 0x1E))
                    .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                    .rounding(4.0)
                    .inner_margin(egui::Margin::same(4.0))
                    .shadow(egui::epaint::Shadow {
                        offset: [0.0, 6.0].into(),
                        blur: 14.0,
                        spread: 0.0,
                        color: Color32::from_rgba_unmultiplied(0, 0, 0, 140),
                    })
                    .show(ui, |ui| {
                        ui.set_width(max_item_w - 8.0);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for (idx, (val, label, item_accent)) in items.iter().enumerate() {
                                let is_cur = val == current;
                                let (r_rect, r_resp) = ui.allocate_exact_size(
                                    Vec2::new(max_item_w - 8.0, 28.0),
                                    if *open {
                                        Sense::click_and_drag()
                                    } else {
                                        Sense::hover()
                                    },
                                );
                                let r_hov = ui.ctx().animate_bool_with_time(
                                    r_resp.id.with(("rhov", idx)),
                                    r_resp.hovered(),
                                    0.10,
                                );
                                let row_bg = if is_cur {
                                    lerp_color(PANEL2, Color32::from_rgb(0x21, 0x2A, 0x38), r_hov)
                                } else {
                                    lerp_color(Color32::TRANSPARENT, PANEL2, r_hov)
                                };
                                let rp = ui.painter();
                                rp.rect_filled(r_rect, 3.0, row_bg);
                                if is_cur {
                                    let bar = Rect::from_min_size(
                                        egui::pos2(r_rect.left() + 2.0, r_rect.top() + 5.0),
                                        Vec2::new(2.0, r_rect.height() - 10.0),
                                    );
                                    rp.rect_filled(bar, 1.0, *item_accent);
                                }
                                rp.text(
                                    egui::pos2(r_rect.left() + 12.0, r_rect.center().y),
                                    Align2::LEFT_CENTER,
                                    label,
                                    mono(10.5),
                                    if is_cur {
                                        PRIMARY
                                    } else {
                                        lerp_color(MUTED, TEXT, r_hov)
                                    },
                                );
                                if *open && was_activated(ui, r_rect, &r_resp) {
                                    picked = Some(val.clone());
                                    *open = false;
                                }
                            }
                        });
                    });
            });

        if *open {
            let esc = ui.input(|i| i.key_pressed(egui::Key::Escape));
            let clicked_outside = !trigger_clicked
                && ui.input(|i| {
                    i.pointer.any_pressed()
                        && i.pointer
                            .interact_pos()
                            .is_some_and(|pos| {
                                !rect.contains(pos) && !area_resp.response.rect.contains(pos)
                            })
                });
            if esc || clicked_outside {
                *open = false;
            }
        }
    }

    picked
}

#[allow(dead_code)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AppToggleVisual {
    On,
    Off,
    LockedByOther(String),
    NotApplicable,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AppTableAction {
    Configure(String),
    ToggleQuickBypass(String),
    TogglePauseLimit(String),
    BlockApp(String),
    ResetRule(String),
    CopyName(String),
    OpenFolder(String),
    #[allow(dead_code)]
    ToggleAppTunnel(String),
    #[allow(dead_code)]
    SwitchLockedApp(String, String),
    SetAppTarget(String, ResolvedAppTarget),
}

pub fn badge_color(kind: PolicyBadgeKind) -> Color32 {
    match kind {
        PolicyBadgeKind::Ok => OK,
        PolicyBadgeKind::Accent => PRIMARY,
        PolicyBadgeKind::Warn => WARN,
        PolicyBadgeKind::Danger => DANGER,
        PolicyBadgeKind::Tx => TX,
        PolicyBadgeKind::Info => RX,
        PolicyBadgeKind::Muted => MUTED,
    }
}

fn draw_badge_pill(
    ui: &Ui,
    rect: Rect,
    text: &str,
    bg: Color32,
    stroke: Color32,
    text_color: Color32,
) {
    let p = ui.painter();
    p.rect_filled(rect, 3.0, bg);
    p.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, stroke));
    p.text(rect.center(), Align2::CENTER_CENTER, text, mono(8.5), text_color);
}

/// Paint single-line text strictly clipped to `rect`, truncating cleanly with `…` when wider.
pub fn paint_text_clipped(
    painter: &egui::Painter,
    rect: Rect,
    text: &str,
    font_id: egui::FontId,
    color: Color32,
    align: Align2,
) {
    if rect.width() <= 2.0 {
        return;
    }
    let mut job = egui::text::LayoutJob::single_section(
        text.to_string(),
        egui::TextFormat {
            font_id,
            color,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: rect.width(),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = painter.layout_job(job);
    let y = rect.center().y - galley.size().y * 0.5;
    let x = match align {
        Align2::LEFT_CENTER | Align2::LEFT_TOP | Align2::LEFT_BOTTOM => rect.left(),
        Align2::RIGHT_CENTER | Align2::RIGHT_TOP | Align2::RIGHT_BOTTOM => {
            (rect.right() - galley.size().x).max(rect.left())
        }
        _ => rect.center().x - galley.size().x * 0.5,
    };
    painter
        .with_clip_rect(rect)
        .galley(egui::pos2(x, y), galley, color);
}

/// Paint an application name + optional status badge pills strictly within `col_rect`.
fn paint_app_cell(
    ui: &Ui,
    col_rect: Rect,
    exe: &str,
    badges: &[(String, PolicyBadgeKind)],
    max_badges: usize,
) {
    let p = ui.painter();
    let badge_specs: Vec<(&str, Color32, f32)> = badges
        .iter()
        .take(max_badges)
        .map(|(txt, kind)| {
            let col = badge_color(*kind);
            let w = p.layout_no_wrap(txt.clone(), mono(8.5), col).size().x + 8.0;
            (txt.as_str(), col, w)
        })
        .collect();

    let badges_total_w: f32 = if badge_specs.is_empty() {
        0.0
    } else {
        badge_specs.iter().map(|(_, _, w)| *w).sum::<f32>()
            + 6.0
            + 4.0 * (badge_specs.len().saturating_sub(1) as f32)
    };

    let exe_max_w = (col_rect.width() - badges_total_w).max(48.0);
    let mut job = egui::text::LayoutJob::single_section(
        exe.to_string(),
        egui::TextFormat {
            font_id: mono(10.5),
            color: TEXT,
            ..Default::default()
        },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: exe_max_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = p.layout_job(job);
    let text_w = galley.size().x;
    let text_y = col_rect.center().y - galley.size().y * 0.5;
    p.with_clip_rect(col_rect)
        .galley(egui::pos2(col_rect.left(), text_y), galley, TEXT);

    let mut bx = col_rect.left() + text_w + 6.0;
    for (b_text, b_col, bw) in badge_specs {
        if bx + bw > col_rect.right() + 1.0 {
            break;
        }
        let b_rect = Rect::from_min_size(
            egui::pos2(bx, col_rect.center().y - 8.0),
            Vec2::new(bw, 16.0),
        );
        let bg = Color32::from_rgba_unmultiplied(b_col.r(), b_col.g(), b_col.b(), 26);
        let stroke = Color32::from_rgba_unmultiplied(b_col.r(), b_col.g(), b_col.b(), 95);
        draw_badge_pill(ui, b_rect, b_text, bg, stroke, b_col);
        bx += bw + 4.0;
    }
}

/// Paint a fixed-width RX/TX proportion bar inside `col_rect`.
fn paint_share_bar(painter: &egui::Painter, col_rect: Rect, rx: u64, tx: u64, max_bytes: f32) {
    let bar_h = 8.0_f32;
    let bar_rect = Rect::from_min_size(
        egui::pos2(col_rect.left(), col_rect.center().y - bar_h * 0.5),
        Vec2::new(col_rect.width().max(8.0), bar_h),
    );
    painter.rect_filled(bar_rect, 2.0, Color32::from_rgb(20, 26, 34));
    let total = rx + tx;
    if total > 0 {
        let frac = (total as f32 / max_bytes).clamp(0.02, 1.0);
        let fill_w = (bar_rect.width() * frac).max(3.0);
        let rx_w = (rx as f32 / total as f32) * fill_w;
        let tx_w = (tx as f32 / total as f32) * fill_w;

        if rx_w > 0.25 {
            painter.rect_filled(
                Rect::from_min_size(bar_rect.min, Vec2::new(rx_w, bar_h)),
                2.0,
                RX,
            );
        }
        if tx_w > 0.25 {
            painter.rect_filled(
                Rect::from_min_size(
                    egui::pos2(bar_rect.min.x + rx_w, bar_rect.min.y),
                    Vec2::new(tx_w, bar_h),
                ),
                2.0,
                TX,
            );
        }
    }
}

pub fn badge_pill(ui: &mut Ui, text: &str, color: Color32) {
    let galley = ui.painter().layout_no_wrap(text.to_string(), mono(8.5), color);
    let pad = Vec2::new(8.0, 4.0);
    let size = galley.size() + pad;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(size.x, 16.0), Sense::hover());
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    let stroke = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 95);
    draw_badge_pill(ui, rect, text, bg, stroke, color);
}

/// Interactive badge pill (`18px` tall) with hover brighten and `was_activated`-compatible click feel.
pub fn clickable_badge_pill(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let label = text.to_uppercase();
    let galley = ui.painter().layout_no_wrap(label.clone(), mono(8.5), color);
    let pad = Vec2::new(8.0, 4.0);
    let size = galley.size() + pad;
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(size.x, 18.0), Sense::click_and_drag());
    if was_activated(ui, rect, &resp) && !resp.clicked() {
        resp.mark_changed();
    }
    let hovered = resp.hovered();
    let pressed = resp.is_pointer_button_down_on();
    let hov_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), hovered, 0.10);
    let base_bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    let hot_bg = Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        if pressed { 72 } else { 52 },
    );
    let bg = lerp_color(base_bg, hot_bg, hov_t);
    let base_stroke = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 95);
    let hot_stroke = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 180);
    let stroke = lerp_color(base_stroke, hot_stroke, hov_t);
    let text_col = lerp_color(color, Color32::WHITE, hov_t * 0.28);
    draw_badge_pill(ui, rect, &label, bg, stroke, text_col);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn speed_unit_picker(ui: &mut Ui, unit: &mut SpeedUnit) -> bool {
    let options: Vec<(SpeedUnit, &'static str, Color32)> = SpeedUnit::ALL
        .iter()
        .copied()
        .map(|u| (u, u.label(), RX))
        .collect();
    sliding_segmented(ui, "speed_unit_slider", &options, unit, 28.0, 10.0, false)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BandwidthEditOutcome {
    pub changed: bool,
    pub submitted: bool,
}

fn rate_input_field(
    ui: &mut Ui,
    id: egui::Id,
    bytes_per_sec: &mut u64,
    unit: SpeedUnit,
    width: f32,
) -> BandwidthEditOutcome {
    let mut changed = false;
    let fmt_val = if *bytes_per_sec == 0 {
        String::new()
    } else {
        let v = unit.from_bytes_per_sec(*bytes_per_sec);
        if (v - v.round()).abs() < 0.01 {
            format!("{:.0}", v.round())
        } else {
            format!("{v:.2}")
        }
    };

    let mut draft: String = ui
        .ctx()
        .data_mut(|d| d.get_temp::<String>(id).unwrap_or_else(|| fmt_val.clone()));

    let resp = ui.add(
        egui::TextEdit::singleline(&mut draft)
            .hint_text("∞")
            .desired_width(width)
            .margin(egui::Margin::symmetric(8.0, 5.0))
            .font(mono(10.5)),
    );

    let submitted = ui.input(|i| i.key_pressed(egui::Key::Enter))
        && (resp.has_focus() || resp.lost_focus());

    if resp.changed() {
        let trimmed = draft.trim();
        if trimmed.is_empty() {
            *bytes_per_sec = 0;
            changed = true;
        } else if let Ok(v) = trimmed.parse::<f64>() {
            *bytes_per_sec = unit.to_bytes_per_sec(v);
            changed = true;
        }
        ui.ctx().data_mut(|d| d.insert_temp(id, draft));
    } else if resp.lost_focus() || !resp.has_focus() {
        ui.ctx().data_mut(|d| d.remove::<String>(id));
    }
    BandwidthEditOutcome { changed, submitted }
}

/// Shared Download / Upload bandwidth limit editor (`MB/s` & `KB/s` default + `Mbps` toggle),
/// returning both whether values changed and whether `Enter` was pressed in a rate input field.
pub fn bandwidth_editor_ex(
    ui: &mut Ui,
    bw: &mut BandwidthLimit,
    id_prefix: &str,
    compact: bool,
) -> BandwidthEditOutcome {
    let mut outcome = BandwidthEditOutcome::default();
    let base_id = ui.id().with(id_prefix);

    if !compact {
        let cap_opts = [
            (false, "UNLIMITED", MUTED),
            (true, "LIMITED (VPN + DIRECT)", TX),
        ];
        if sliding_segmented(
            ui,
            base_id.with("cap_mode"),
            &cap_opts,
            &mut bw.enabled,
            28.0,
            10.0,
            false,
        ) {
            outcome.changed = true;
        }
        ui.add_space(6.0);
    }

    ui.horizontal_wrapped(|ui| {
        if compact {
            let cap_opts = [(false, "OFF", MUTED), (true, "CAP", TX)];
            if sliding_segmented(
                ui,
                base_id.with("cap_compact"),
                &cap_opts,
                &mut bw.enabled,
                28.0,
                10.0,
                false,
            ) {
                outcome.changed = true;
            }
            ui.add_space(4.0);
        }

        ui.scope(|ui| {
            if !bw.enabled {
                ui.multiply_opacity(0.55);
            }
            ui.label(egui::RichText::new("↓").font(mono(11.0)).color(RX));
            let dl = rate_input_field(
                ui,
                base_id.with("dl"),
                &mut bw.down_bytes_per_sec,
                bw.display_unit,
                if compact { 58.0 } else { 76.0 },
            );
            if dl.changed {
                if bw.down_bytes_per_sec > 0 {
                    bw.enabled = true;
                    bw.paused = false;
                }
                outcome.changed = true;
            }
            if dl.submitted {
                outcome.submitted = true;
            }

            ui.add_space(4.0);
            ui.label(egui::RichText::new("↑").font(mono(11.0)).color(TX));
            let ul = rate_input_field(
                ui,
                base_id.with("ul"),
                &mut bw.up_bytes_per_sec,
                bw.display_unit,
                if compact { 58.0 } else { 76.0 },
            );
            if ul.changed {
                if bw.up_bytes_per_sec > 0 {
                    bw.enabled = true;
                    bw.paused = false;
                }
                outcome.changed = true;
            }
            if ul.submitted {
                outcome.submitted = true;
            }

            ui.add_space(6.0);
            if speed_unit_picker(ui, &mut bw.display_unit) {
                outcome.changed = true;
            }
        });
    });

    if bw.enabled && (bw.down_bytes_per_sec > 0 || bw.up_bytes_per_sec > 0) && !compact {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let pause_opts = [(false, "ACTIVE", OK), (true, "PAUSED", WARN)];
            if sliding_segmented(
                ui,
                base_id.with("pause_mode"),
                &pause_opts,
                &mut bw.paused,
                26.0,
                9.5,
                false,
            ) {
                outcome.changed = true;
            }
            ui.add_space(8.0);
            if key(ui, "RESET LIMIT", Btn::Secondary).clicked() {
                bw.enabled = false;
                bw.down_bytes_per_sec = 0;
                bw.up_bytes_per_sec = 0;
                bw.paused = false;
                outcome.changed = true;
            }
        });
    }

    outcome
}

/// Shared Download / Upload bandwidth limit editor (`MB/s` & `KB/s` default + `Mbps` toggle).
pub fn bandwidth_editor(
    ui: &mut Ui,
    bw: &mut BandwidthLimit,
    id_prefix: &str,
    compact: bool,
) -> bool {
    bandwidth_editor_ex(ui, bw, id_prefix, compact).changed
}

fn draw_inline_app_toggle(
    ui: &mut Ui,
    exe: &str,
    visual: &AppToggleVisual,
) -> (Option<AppTableAction>, bool) {
    let p_size = Vec2::new(74.0, 18.0);
    match visual {
        AppToggleVisual::NotApplicable => {
            let (rect, _) = ui.allocate_exact_size(p_size, Sense::hover());
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                "—",
                mono(10.0),
                DIM,
            );
            (None, false)
        }
        AppToggleVisual::On | AppToggleVisual::Off => {
            let is_on = matches!(visual, AppToggleVisual::On);
            let (rect, mut resp) = ui.allocate_exact_size(p_size, Sense::click_and_drag());
            let activated = was_activated(ui, rect, &resp);
            if activated && !resp.clicked() {
                resp.mark_changed();
            }

            let hovered = resp.hovered();
            let pressed = resp.is_pointer_button_down_on();
            let hov_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), hovered, 0.10);
            let slide_t = ui.ctx().animate_bool_with_time(resp.id.with("on"), is_on, 0.10);

            let off_bg = lerp_color(Color32::from_rgb(0x0E, 0x13, 0x1A), PANEL2, hov_t);
            let on_bg = lerp_color(
                lerp_color(Color32::from_rgb(0x0E, 0x13, 0x1A), OK, 0.14),
                lerp_color(
                    Color32::from_rgb(0x0E, 0x13, 0x1A),
                    OK,
                    if pressed { 0.28 } else { 0.22 },
                ),
                hov_t,
            );
            let bg = lerp_color(off_bg, on_bg, slide_t);

            let off_border = lerp_color(BORDER, BORDER_STRONG, hov_t);
            let on_border = lerp_color(lerp_color(BORDER_STRONG, OK, 0.65), OK, hov_t * 0.45);
            let border = lerp_color(off_border, on_border, slide_t);

            let p = ui.painter();
            p.rect_filled(rect, 3.0, bg);
            p.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, border));

            let thumb_w = 18.0_f32;
            let thumb_x = rect.left() + 3.0 + slide_t * (rect.width() - thumb_w - 6.0);
            let thumb_rect = Rect::from_min_size(
                egui::pos2(thumb_x, rect.top() + 3.0),
                Vec2::new(thumb_w, rect.height() - 6.0),
            );
            let thumb_fill = lerp_color(
                Color32::from_rgb(0x18, 0x1F, 0x29),
                lerp_color(Color32::from_rgb(0x1E, 0x26, 0x33), OK, 0.28),
                slide_t,
            );
            let thumb_stroke = lerp_color(BORDER_STRONG, OK, slide_t * 0.85);
            p.rect_filled(thumb_rect, 2.0, thumb_fill);
            p.rect_stroke(thumb_rect, 2.0, Stroke::new(1.0_f32, thumb_stroke));

            let dot_col = lerp_color(lerp_color(MUTED, TEXT, hov_t * 0.5), OK, slide_t);
            p.circle_filled(thumb_rect.center(), 2.5, dot_col);

            if slide_t >= 0.5 {
                let lbl_x = (rect.left() + 3.0 + thumb_x) * 0.5;
                let txt_col = lerp_color(PRIMARY, Color32::WHITE, hov_t * 0.25);
                p.text(
                    egui::pos2(lbl_x, rect.center().y),
                    Align2::CENTER_CENTER,
                    "ON",
                    mono(9.0),
                    txt_col,
                );
            } else {
                let lbl_x = (thumb_x + thumb_w + rect.right() - 3.0) * 0.5;
                let txt_col = lerp_color(MUTED, TEXT, hov_t);
                p.text(
                    egui::pos2(lbl_x, rect.center().y),
                    Align2::CENTER_CENTER,
                    "OFF",
                    mono(9.0),
                    txt_col,
                );
            }

            let tip = if is_on {
                "Tunneled in this profile — click to turn OFF"
            } else {
                "Not tunneled in this profile — click to turn ON"
            };
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(tip);

            let act = if activated {
                Some(AppTableAction::ToggleAppTunnel(exe.to_string()))
            } else {
                None
            };
            (act, hovered || activated)
        }
        AppToggleVisual::LockedByOther(owner) => {
            let (rect, mut resp) = ui.allocate_exact_size(p_size, Sense::click_and_drag());
            let activated = was_activated(ui, rect, &resp);
            if activated && !resp.clicked() {
                resp.mark_changed();
            }

            let hovered = resp.hovered();
            let hov_t = ui.ctx().animate_bool_with_time(resp.id.with("hov"), hovered, 0.10);

            let bg = lerp_color(
                Color32::from_rgb(0x12, 0x16, 0x1C),
                Color32::from_rgb(0x17, 0x1C, 0x24),
                hov_t,
            );
            let border = lerp_color(Color32::from_rgb(0x1C, 0x22, 0x2B), DIM, 0.55 + hov_t * 0.35);
            let fg = lerp_color(DIM, MUTED, hov_t);

            let p = ui.painter();
            p.rect_filled(rect, 3.0, bg);
            p.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, border));

            // Crisp vector mini-padlock on the left
            let lx = rect.left() + 11.0;
            let cy = rect.center().y;
            let shackle_rect = Rect::from_center_size(egui::pos2(lx, cy - 2.0), Vec2::new(5.0, 4.5));
            p.rect_stroke(shackle_rect, 2.0, Stroke::new(1.0_f32, fg));
            let body_rect = Rect::from_center_size(egui::pos2(lx, cy + 1.5), Vec2::new(7.5, 5.0));
            p.rect_filled(body_rect, 1.0, fg);

            p.text(
                egui::pos2(rect.left() + 44.0, cy),
                Align2::CENTER_CENTER,
                "OFF",
                mono(9.0),
                fg,
            );

            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(format!("Tunneled via {owner} — click to switch"));

            let act = if activated {
                Some(AppTableAction::SwitchLockedApp(
                    exe.to_string(),
                    owner.clone(),
                ))
            } else {
                None
            };
            (act, hovered || activated)
        }
    }
}

pub fn app_traffic_table<F>(
    ui: &mut Ui,
    rows: &[(String, u64, u64)],
    policy_lookup: F,
) -> Option<AppTableAction>
where
    F: Fn(&str) -> AppPolicy,
{
    app_traffic_table_multi(
        ui,
        rows,
        false,
        policy_lookup,
        |_| AppToggleVisual::NotApplicable,
    )
}

pub fn app_traffic_table_multi<F, G>(
    ui: &mut Ui,
    rows: &[(String, u64, u64)],
    show_multi_toggle: bool,
    policy_lookup: F,
    toggle_lookup: G,
) -> Option<AppTableAction>
where
    F: Fn(&str) -> AppPolicy,
    G: Fn(&str) -> AppToggleVisual,
{
    if rows.is_empty() {
        ui.label(
            egui::RichText::new("No application activity recorded yet.")
                .font(sans(12.0))
                .color(MUTED),
        );
        return None;
    }

    let row_cap = if show_multi_toggle { 30 } else { 15 };
    let visible_rows: Vec<&(String, u64, u64)> = rows.iter().take(row_cap).collect();

    let mut action: Option<AppTableAction> = None;
    let max_bytes = visible_rows
        .iter()
        .map(|(_, tx, rx)| tx + rx)
        .max()
        .unwrap_or(1)
        .max(1) as f32;

    // Deterministic full-width column layout shared identically by header and every data row
    let table_w = ui.available_width().max(420.0);
    let pad_x = 8.0_f32;
    let inner_w = (table_w - pad_x * 2.0).max(380.0);
    let gap = 12.0_f32;
    let share_gap = 16.0_f32;
    let (rate_w, share_w, tunnel_w, app_w) = if show_multi_toggle {
        let rate_w = 72.0_f32;
        let tunnel_w = 76.0_f32;
        let share_w = (inner_w * 0.14).clamp(64.0, 112.0);
        let app_w = (inner_w - rate_w * 3.0 - share_w - tunnel_w - gap * 4.0 - share_gap).max(120.0);
        (rate_w, share_w, tunnel_w, app_w)
    } else {
        let rate_w = 78.0_f32;
        let share_w = (inner_w * 0.20).clamp(96.0, 150.0);
        let app_w = (inner_w - rate_w * 3.0 - share_w - gap * 3.0 - share_gap).max(140.0);
        (rate_w, share_w, 0.0_f32, app_w)
    };

    let col_offsets = |row_rect: Rect| {
        let x0 = row_rect.left() + pad_x;
        let y0 = row_rect.top();
        let h = row_rect.height();
        let r_app = Rect::from_min_size(egui::pos2(x0, y0), Vec2::new(app_w, h));
        let x_down = r_app.right() + gap;
        let r_down = Rect::from_min_size(egui::pos2(x_down, y0), Vec2::new(rate_w, h));
        let x_up = r_down.right() + gap;
        let r_up = Rect::from_min_size(egui::pos2(x_up, y0), Vec2::new(rate_w, h));
        let x_tot = r_up.right() + gap;
        let r_tot = Rect::from_min_size(egui::pos2(x_tot, y0), Vec2::new(rate_w, h));
        let x_share = r_tot.right() + share_gap;
        let r_share = Rect::from_min_size(egui::pos2(x_share, y0), Vec2::new(share_w, h));
        let x_tun = r_share.right() + gap;
        let r_tun = Rect::from_min_size(egui::pos2(x_tun, y0), Vec2::new(tunnel_w, h));
        (r_app, r_down, r_up, r_tot, r_share, r_tun)
    };

    // Header row (pixel-aligned to data columns)
    let (hdr_rect, _) = ui.allocate_exact_size(Vec2::new(table_w, 20.0), Sense::hover());
    {
        let (r_app, r_down, r_up, r_tot, r_share, r_tun) = col_offsets(hdr_rect);
        let p = ui.painter();
        paint_text_clipped(p, r_app, "APPLICATION", mono(9.5), DIM, Align2::LEFT_CENTER);
        paint_text_clipped(p, r_down, "DOWN", mono(9.5), RX, Align2::RIGHT_CENTER);
        paint_text_clipped(p, r_up, "UP", mono(9.5), TX, Align2::RIGHT_CENTER);
        paint_text_clipped(p, r_tot, "TOTAL", mono(9.5), DIM, Align2::RIGHT_CENTER);
        paint_text_clipped(p, r_share, "SHARE", mono(9.5), DIM, Align2::LEFT_CENTER);
        if show_multi_toggle {
            paint_text_clipped(p, r_tun, "TUNNEL", mono(9.5), DIM, Align2::CENTER_CENTER);
        }
    }
    ui.add_space(2.0);
    let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(table_w, 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            egui::pos2(sep_rect.left(), sep_rect.center().y),
            egui::pos2(sep_rect.right(), sep_rect.center().y),
        ],
        Stroke::new(1.0_f32, BORDER),
    );
    ui.add_space(4.0);

    for (idx, (exe, tx, rx)) in visible_rows.iter().enumerate() {
        let total = tx + rx;
        let policy = policy_lookup(exe);
        let badges = policy.status_badges();

        let row_h = 26.0;
        let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(table_w, row_h), Sense::click());
        let bg_shape_idx = ui.painter().add(egui::Shape::Noop);
        let (r_app, r_down, r_up, r_tot, r_share, r_tun) = col_offsets(row_rect);

        paint_app_cell(ui, r_app, exe, &badges, 2);

        let rx_col = if total == 0 { DIM } else { RX };
        let tx_col = if total == 0 { DIM } else { TX };
        let tot_col = if total == 0 { DIM } else { MUTED };
        {
            let p = ui.painter();
            paint_text_clipped(p, r_down, &fmt_bytes(*rx), mono(10.5), rx_col, Align2::RIGHT_CENTER);
            paint_text_clipped(p, r_up, &fmt_bytes(*tx), mono(10.5), tx_col, Align2::RIGHT_CENTER);
            paint_text_clipped(p, r_tot, &fmt_bytes(total), mono(10.5), tot_col, Align2::RIGHT_CENTER);
            paint_share_bar(p, r_share, *rx, *tx, max_bytes);
        }

        let mut toggle_action: Option<AppTableAction> = None;
        let mut toggle_interacted = false;
        if show_multi_toggle {
            let visual = toggle_lookup(exe);
            let tun_rect = Rect::from_center_size(r_tun.center(), Vec2::new(66.0, 20.0));
            let mut tun_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(tun_rect)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
            );
            let (t_act, t_hit) = draw_inline_app_toggle(&mut tun_ui, exe, &visual);
            toggle_action = t_act;
            toggle_interacted = t_hit;
        }

        let bg = if row_resp.hovered() || toggle_interacted {
            PANEL2
        } else if idx % 2 == 1 {
            Color32::from_rgba_unmultiplied(22, 27, 34, 120)
        } else {
            Color32::TRANSPARENT
        };
        ui.painter()
            .set(bg_shape_idx, egui::Shape::rect_filled(row_rect, 3.0, bg));

        let exe_clone = exe.clone();
        if let Some(t_act) = toggle_action {
            action = Some(t_act);
        } else if !toggle_interacted && row_resp.double_clicked() {
            action = Some(AppTableAction::Configure(exe_clone.clone()));
        }

        row_resp.context_menu(|ui| {
            ui.label(egui::RichText::new(&exe_clone).font(mono(10.5)).color(PRIMARY));
            ui.separator();
            if ui.button("Configure… (Speed, DNS, Split, Adblock)").clicked() {
                action = Some(AppTableAction::Configure(exe_clone.clone()));
                ui.close_menu();
            }
            let bypass_label = if policy.route == AppRouteAction::Direct {
                "Restore Default VPN Routing"
            } else {
                "Quick Bypass VPN (Direct)"
            };
            if ui.button(bypass_label).clicked() {
                action = Some(AppTableAction::ToggleQuickBypass(exe_clone.clone()));
                ui.close_menu();
            }
            if policy.bandwidth.enabled
                && (policy.bandwidth.down_bytes_per_sec > 0 || policy.bandwidth.up_bytes_per_sec > 0)
            {
                let pause_label = if policy.bandwidth.paused {
                    "Resume Speed Limit"
                } else {
                    "Pause Speed Limit"
                };
                if ui.button(pause_label).clicked() {
                    action = Some(AppTableAction::TogglePauseLimit(exe_clone.clone()));
                    ui.close_menu();
                }
            }
            if ui.button(egui::RichText::new("Block App Traffic").color(DANGER)).clicked() {
                action = Some(AppTableAction::BlockApp(exe_clone.clone()));
                ui.close_menu();
            }
            if !policy.is_noop() && ui.button("Reset Rule to Default").clicked() {
                action = Some(AppTableAction::ResetRule(exe_clone.clone()));
                ui.close_menu();
            }
            ui.separator();
            if ui.button("Copy Process Name").clicked() {
                action = Some(AppTableAction::CopyName(exe_clone.clone()));
                ui.close_menu();
            }
            if ui.button("Open Executable Location").clicked() {
                action = Some(AppTableAction::OpenFolder(exe_clone.clone()));
                ui.close_menu();
            }
        });
    }

    action
}

/// Dimmed full-window backdrop rendered behind centered secondary modals.
/// Returns `true` if the user clicked the dimmed backdrop outside the modal.
pub fn modal_backdrop(ctx: &egui::Context, id_salt: impl std::hash::Hash) -> bool {
    let screen = ctx.screen_rect();
    let mut clicked = false;
    egui::Area::new(egui::Id::new(id_salt))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter()
                .rect_filled(rect, 0.0, Color32::from_rgba_unmultiplied(5, 8, 13, 172));
            if resp.clicked() {
                clicked = true;
            }
        });
    clicked
}

/// Sleek dark collapsible section with animated disclosure chevron for advanced settings.
pub fn collapsible_section(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    title: &str,
    summary: Option<&str>,
    default_open: bool,
    body: impl FnOnce(&mut Ui),
) {
    let state_id = ui.id().with(&id_salt).with("coll_open");
    let mut open = ui
        .ctx()
        .data_mut(|d| d.get_temp::<bool>(state_id).unwrap_or(default_open));

    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 28.0), Sense::click_and_drag());
    if was_activated(ui, rect, &resp) {
        open = !open;
        ui.ctx().data_mut(|d| d.insert_temp(state_id, open));
    }

    let hov_t = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("hov"), resp.hovered(), 0.10);
    let open_t = ui
        .ctx()
        .animate_bool_with_time(state_id.with("anim"), open, 0.12);

    let bg = lerp_color(
        Color32::from_rgb(0x0F, 0x14, 0x1C),
        Color32::from_rgb(0x16, 0x1E, 0x28),
        hov_t,
    );
    let border = lerp_color(BORDER, BORDER_STRONG, hov_t.max(open_t * 0.6));
    let p = ui.painter();
    p.rect_filled(rect, 3.0, bg);
    p.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, border));

    let cx = rect.left() + 13.0;
    let cy = rect.center().y;
    let chev_col = lerp_color(MUTED, PRIMARY, hov_t.max(open_t * 0.7));
    let stroke = Stroke::new(1.5_f32, chev_col);
    if open {
        p.line_segment([egui::pos2(cx - 3.5, cy - 1.5), egui::pos2(cx, cy + 2.5)], stroke);
        p.line_segment([egui::pos2(cx + 3.5, cy - 1.5), egui::pos2(cx, cy + 2.5)], stroke);
    } else {
        p.line_segment([egui::pos2(cx - 1.5, cy - 3.5), egui::pos2(cx + 2.5, cy)], stroke);
        p.line_segment([egui::pos2(cx - 1.5, cy + 3.5), egui::pos2(cx + 2.5, cy)], stroke);
    }

    p.text(
        egui::pos2(rect.left() + 26.0, cy),
        Align2::LEFT_CENTER,
        title.to_uppercase(),
        mono(10.0),
        lerp_color(MUTED, PRIMARY, hov_t.max(open_t * 0.8)),
    );

    if let Some(sum) = summary {
        p.text(
            egui::pos2(rect.right() - 10.0, cy),
            Align2::RIGHT_CENTER,
            sum,
            mono(9.5),
            DIM,
        );
    }

    resp.on_hover_cursor(egui::CursorIcon::PointingHand);

    if open {
        egui::Frame::none()
            .fill(Color32::from_rgb(0x0D, 0x11, 0x18))
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(3.0)
            .inner_margin(egui::Margin::symmetric(12.0, 10.0))
            .show(ui, |ui| {
                ui.set_width((w - 24.0).max(120.0));
                body(ui);
            });
    }
}

/// Unified Multi-Mode live applications table with a 1-click inline `ROUTE` dropdown pill
/// (`DEFAULT`, `DIRECT`, `<Profile>`, `BLOCK`) — replaces the old ON/OFF padlock UX.
pub fn app_traffic_table_routed<F, G>(
    ui: &mut Ui,
    rows: &[(String, u64, u64)],
    default_label: &str,
    available_profiles: &[(String, bool)],
    policy_lookup: F,
    target_lookup: G,
) -> Option<AppTableAction>
where
    F: Fn(&str) -> AppPolicy,
    G: Fn(&str) -> ResolvedAppTarget,
{
    if rows.is_empty() {
        ui.label(
            egui::RichText::new("No application activity recorded yet.")
                .font(sans(12.0))
                .color(MUTED),
        );
        return None;
    }

    let visible_rows: Vec<&(String, u64, u64)> = rows.iter().take(30).collect();
    let mut action: Option<AppTableAction> = None;
    let max_bytes = visible_rows
        .iter()
        .map(|(_, tx, rx)| tx + rx)
        .max()
        .unwrap_or(1)
        .max(1) as f32;

    // Deterministic full-width column layout shared identically by header and every data row
    let table_w = ui.available_width().max(480.0);
    let pad_x = 8.0_f32;
    let inner_w = (table_w - pad_x * 2.0).max(460.0);
    let gap = 10.0_f32;
    let share_gap = 14.0_f32;
    let rate_w = 72.0_f32;
    let route_w = 132.0_f32;
    let share_w = (inner_w * 0.14).clamp(56.0, 112.0);
    let app_w = (inner_w - rate_w * 3.0 - share_w - route_w - gap * 4.0 - share_gap).max(120.0);

    let col_offsets = |row_rect: Rect| {
        let x0 = row_rect.left() + pad_x;
        let y0 = row_rect.top();
        let h = row_rect.height();
        let r_app = Rect::from_min_size(egui::pos2(x0, y0), Vec2::new(app_w, h));
        let x_down = r_app.right() + gap;
        let r_down = Rect::from_min_size(egui::pos2(x_down, y0), Vec2::new(rate_w, h));
        let x_up = r_down.right() + gap;
        let r_up = Rect::from_min_size(egui::pos2(x_up, y0), Vec2::new(rate_w, h));
        let x_tot = r_up.right() + gap;
        let r_tot = Rect::from_min_size(egui::pos2(x_tot, y0), Vec2::new(rate_w, h));
        let x_share = r_tot.right() + share_gap;
        let r_share = Rect::from_min_size(egui::pos2(x_share, y0), Vec2::new(share_w, h));
        let x_route = r_share.right() + gap;
        let r_route = Rect::from_min_size(egui::pos2(x_route, y0), Vec2::new(route_w, h));
        (r_app, r_down, r_up, r_tot, r_share, r_route)
    };

    // Build shared route options once
    let mut route_items: Vec<(ResolvedAppTarget, String, Color32)> = Vec::with_capacity(available_profiles.len() + 3);
    route_items.push((
        ResolvedAppTarget::Default,
        format!("DEFAULT ({default_label})"),
        MUTED,
    ));
    route_items.push((ResolvedAppTarget::Direct, "DIRECT (Bypass)".to_string(), WARN));
    for (pname, is_live) in available_profiles {
        let lbl = if *is_live {
            format!("● {pname}")
        } else {
            format!("○ {pname} (offline)")
        };
        route_items.push((
            ResolvedAppTarget::Profile(pname.clone()),
            lbl,
            if *is_live { OK } else { DIM },
        ));
    }
    route_items.push((ResolvedAppTarget::Block, "BLOCK".to_string(), DANGER));

    // Header row (pixel-aligned to data columns)
    let (hdr_rect, _) = ui.allocate_exact_size(Vec2::new(table_w, 20.0), Sense::hover());
    {
        let (r_app, r_down, r_up, r_tot, r_share, r_route) = col_offsets(hdr_rect);
        let p = ui.painter();
        paint_text_clipped(p, r_app, "APPLICATION", mono(9.5), DIM, Align2::LEFT_CENTER);
        paint_text_clipped(p, r_down, "DOWN", mono(9.5), RX, Align2::RIGHT_CENTER);
        paint_text_clipped(p, r_up, "UP", mono(9.5), TX, Align2::RIGHT_CENTER);
        paint_text_clipped(p, r_tot, "TOTAL", mono(9.5), DIM, Align2::RIGHT_CENTER);
        paint_text_clipped(p, r_share, "SHARE", mono(9.5), DIM, Align2::LEFT_CENTER);
        paint_text_clipped(p, r_route, "ROUTE", mono(9.5), DIM, Align2::LEFT_CENTER);
    }
    ui.add_space(2.0);
    let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(table_w, 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            egui::pos2(sep_rect.left(), sep_rect.center().y),
            egui::pos2(sep_rect.right(), sep_rect.center().y),
        ],
        Stroke::new(1.0_f32, BORDER),
    );
    ui.add_space(4.0);

    for (idx, (exe, tx, rx)) in visible_rows.iter().enumerate() {
        let total = tx + rx;
        let policy = policy_lookup(exe);
        let target = target_lookup(exe);

        // Keep only non-route status badges (e.g. speed cap, DNS, adblock) since ROUTE pill shows target cleanly
        let extra_badges: Vec<(String, PolicyBadgeKind)> = policy
            .status_badges()
            .into_iter()
            .filter(|(txt, _)| !matches!(txt.as_str(), "DIRECT" | "BLOCK") && !txt.starts_with("VIA "))
            .collect();

        let row_h = 28.0;
        let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(table_w, row_h), Sense::click());
        let bg_shape_idx = ui.painter().add(egui::Shape::Noop);
        let (r_app, r_down, r_up, r_tot, r_share, r_route) = col_offsets(row_rect);

        paint_app_cell(ui, r_app, exe, &extra_badges, 1);

        let rx_col = if total == 0 { DIM } else { RX };
        let tx_col = if total == 0 { DIM } else { TX };
        let tot_col = if total == 0 { DIM } else { MUTED };
        {
            let p = ui.painter();
            paint_text_clipped(p, r_down, &fmt_bytes(*rx), mono(10.5), rx_col, Align2::RIGHT_CENTER);
            paint_text_clipped(p, r_up, &fmt_bytes(*tx), mono(10.5), tx_col, Align2::RIGHT_CENTER);
            paint_text_clipped(p, r_tot, &fmt_bytes(total), mono(10.5), tot_col, Align2::RIGHT_CENTER);
            paint_share_bar(p, r_share, *rx, *tx, max_bytes);
        }

        // 1-click inline route target selector pill anchored strictly inside `r_route`
        let (pill_label, pill_accent) = match &target {
            ResolvedAppTarget::Default => ("DEFAULT".to_string(), MUTED),
            ResolvedAppTarget::Direct => ("DIRECT".to_string(), WARN),
            ResolvedAppTarget::Block => ("BLOCK".to_string(), DANGER),
            ResolvedAppTarget::Profile(p) => {
                let is_live = available_profiles
                    .iter()
                    .find(|(n, _)| n == p)
                    .map(|(_, live)| *live)
                    .unwrap_or(false);
                let dot = if is_live { "● " } else { "○ " };
                (format!("{dot}{p}"), if is_live { OK } else { WARN })
            }
        };
        let dd_rect = Rect::from_min_size(
            egui::pos2(r_route.left(), r_route.center().y - 11.0),
            Vec2::new(route_w, 22.0),
        );
        let mut route_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(dd_rect)
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        let picked_target = themed_dropdown(
            &mut route_ui,
            ("app_route_dd", exe.as_str(), idx),
            &pill_label,
            route_w,
            22.0,
            pill_accent,
            &route_items,
            &target,
        );
        let route_hovered = ui
            .ctx()
            .pointer_hover_pos()
            .is_some_and(|pos| dd_rect.contains(pos));

        let bg = if row_resp.hovered() || route_hovered {
            PANEL2
        } else if idx % 2 == 1 {
            Color32::from_rgba_unmultiplied(22, 27, 34, 120)
        } else {
            Color32::TRANSPARENT
        };
        ui.painter()
            .set(bg_shape_idx, egui::Shape::rect_filled(row_rect, 3.0, bg));

        let exe_clone = exe.clone();
        if let Some(new_t) = picked_target {
            action = Some(AppTableAction::SetAppTarget(exe_clone.clone(), new_t));
        } else if !route_hovered && row_resp.double_clicked() {
            action = Some(AppTableAction::Configure(exe_clone.clone()));
        }

        row_resp.context_menu(|ui| {
            ui.label(egui::RichText::new(&exe_clone).font(mono(10.5)).color(PRIMARY));
            ui.separator();
            if ui.button("Configure… (Speed, DNS, Split, Adblock)").clicked() {
                action = Some(AppTableAction::Configure(exe_clone.clone()));
                ui.close_menu();
            }
            if ui.button("Route via Default").clicked() {
                action = Some(AppTableAction::SetAppTarget(
                    exe_clone.clone(),
                    ResolvedAppTarget::Default,
                ));
                ui.close_menu();
            }
            if ui.button("Direct Bypass").clicked() {
                action = Some(AppTableAction::SetAppTarget(
                    exe_clone.clone(),
                    ResolvedAppTarget::Direct,
                ));
                ui.close_menu();
            }
            if ui.button(egui::RichText::new("Block App Traffic").color(DANGER)).clicked() {
                action = Some(AppTableAction::SetAppTarget(
                    exe_clone.clone(),
                    ResolvedAppTarget::Block,
                ));
                ui.close_menu();
            }
            if !policy.is_noop() && ui.button("Reset Rule to Default").clicked() {
                action = Some(AppTableAction::ResetRule(exe_clone.clone()));
                ui.close_menu();
            }
            ui.separator();
            if ui.button("Copy Process Name").clicked() {
                action = Some(AppTableAction::CopyName(exe_clone.clone()));
                ui.close_menu();
            }
            if ui.button("Open Executable Location").clicked() {
                action = Some(AppTableAction::OpenFolder(exe_clone.clone()));
                ui.close_menu();
            }
        });
    }

    action
}

