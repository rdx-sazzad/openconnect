//! Procedurally drawn application icon: a dark tile with directional
//! arrows matching connection state and in-app traffic colours.

const BG: [u8; 4] = [11, 14, 19, 255];
const BORDER: [u8; 4] = [42, 52, 65, 255];
const RX: [u8; 4] = [34, 211, 238, 255];
const TX: [u8; 4] = [245, 158, 11, 255];
const MUTED: [u8; 4] = [124, 136, 153, 255];
const WARN: [u8; 4] = [210, 153, 34, 255];
const DANGER: [u8; 4] = [248, 81, 73, 255];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IconState {
    Connected,
    Connecting,
    Disconnected,
    Error,
}

pub fn rgba(size: u32) -> Vec<u8> {
    rgba_state(size, IconState::Connected)
}

pub fn rgba_state(size: u32, state: IconState) -> Vec<u8> {
    let s = size as f32;
    let mut out = vec![0u8; (size * size * 4) as usize];

    let outer = margin_radius(0.02, 0.20);
    let inner = margin_radius(0.055, 0.17);

    // Down arrow (download), left half.
    let dl = [
        (0.30, 0.18),
        (0.42, 0.18),
        (0.42, 0.52),
        (0.50, 0.52),
        (0.36, 0.72),
        (0.22, 0.52),
        (0.30, 0.52),
    ];
    // Up arrow (upload), right half.
    let ul = [
        (0.70, 0.82),
        (0.58, 0.82),
        (0.58, 0.48),
        (0.50, 0.48),
        (0.64, 0.28),
        (0.78, 0.48),
        (0.70, 0.48),
    ];

    let (down_color, up_color) = match state {
        IconState::Connected => (RX, TX),
        IconState::Connecting => (WARN, WARN),
        IconState::Disconnected => (MUTED, MUTED),
        IconState::Error => (DANGER, DANGER),
    };

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0u32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = (x as f32 + (sx as f32 + 0.5) * 0.25) / s;
                    let py = (y as f32 + (sy as f32 + 0.5) * 0.25) / s;
                    if !in_round_rect(px, py, outer) {
                        continue;
                    }
                    let color = if point_in_poly(px, py, &dl) {
                        down_color
                    } else if point_in_poly(px, py, &ul) {
                        up_color
                    } else if in_round_rect(px, py, inner) {
                        BG
                    } else {
                        BORDER
                    };
                    acc[0] += color[0] as u32;
                    acc[1] += color[1] as u32;
                    acc[2] += color[2] as u32;
                    acc[3] += color[3] as u32;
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

fn margin_radius(margin: f32, radius: f32) -> RoundRect {
    RoundRect {
        x0: margin,
        y0: margin,
        x1: 1.0 - margin,
        y1: 1.0 - margin,
        r: radius,
    }
}

#[derive(Clone, Copy)]
struct RoundRect {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    r: f32,
}

fn in_round_rect(x: f32, y: f32, r: RoundRect) -> bool {
    let cx = x.clamp(r.x0 + r.r, r.x1 - r.r);
    let cy = y.clamp(r.y0 + r.r, r.y1 - r.r);
    if x < r.x0 || x > r.x1 || y < r.y0 || y > r.y1 {
        return false;
    }
    let dx = x - cx;
    let dy = y - cy;
    dx * dx + dy * dy <= r.r * r.r
}

fn point_in_poly(x: f32, y: f32, poly: &[(f32, f32)]) -> bool {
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
