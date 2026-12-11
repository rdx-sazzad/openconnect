use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/app.ico");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let ico_asset = manifest_dir.join("assets").join("app.ico");

    // Generate crisp multi-resolution OpenConnect logo ICO matching icon.rs geometry.
    let ico_bytes = build_multi_res_ico(&[16, 24, 32, 48, 64, 128, 256]);
    if fs::read(&ico_asset).map_or(true, |existing| existing != ico_bytes) {
        let _ = fs::create_dir_all(ico_asset.parent().unwrap());
        fs::write(&ico_asset, &ico_bytes).expect("failed to write assets/app.ico");
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_ico = out_dir.join("app.ico");
    fs::write(&out_ico, &ico_bytes).expect("failed to write OUT_DIR/app.ico");

    let rc_path = out_dir.join("app.rc");
    let res_path = out_dir.join("app.res");
    let ico_escaped = out_ico.to_string_lossy().replace('\\', "\\\\");
    let rc_content = format!(
        r#"1 ICON "{ico_escaped}"
1 VERSIONINFO
FILEVERSION 0,2,0,0
PRODUCTVERSION 0,2,0,0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904E4"
    BEGIN
      VALUE "CompanyName", "OpenConnect Portable\0"
      VALUE "FileDescription", "OpenConnect VPN Client\0"
      VALUE "FileVersion", "0.2.0.0\0"
      VALUE "InternalName", "OpenConnect\0"
      VALUE "OriginalFilename", "OpenConnect.exe\0"
      VALUE "ProductName", "OpenConnect\0"
      VALUE "ProductVersion", "0.2.0.0\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1252
  END
END
"#
    );
    fs::write(&rc_path, rc_content).expect("failed to write app.rc");

    let rc_exe = find_rc_exe().expect("Windows SDK rc.exe not found");
    let status = Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .expect("failed to run rc.exe");
    assert!(status.success(), "rc.exe failed with {status}");

    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            let cand = dir.join("rc.exe");
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    let arch = if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86") {
        "x86"
    } else {
        "x64"
    };
    let kit_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kit_bin) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join(arch).join("rc.exe"))
            .filter(|p| p.exists())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest);
        }
    }
    None
}

fn build_multi_res_ico(sizes: &[u32]) -> Vec<u8> {
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        images.push((sz, build_bmp_entry(sz)));
    }

    let count = images.len() as u16;
    let mut out = Vec::new();
    // ICONDIR header
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + 16u32 * images.len() as u32;
    for (sz, bmp) in &images {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0); // bColorCount
        out.push(0); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(bmp.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += bmp.len() as u32;
    }
    for (_, bmp) in images {
        out.extend_from_slice(&bmp);
    }
    out
}

fn build_bmp_entry(size: u32) -> Vec<u8> {
    let rgba = render_logo_rgba(size);
    let and_row_bytes = (size.div_ceil(32) * 4) as usize;
    let and_size = and_row_bytes * size as usize;
    let mut buf = Vec::with_capacity(40 + (size * size * 4) as usize + and_size);

    // BITMAPINFOHEADER
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(size as i32).to_le_bytes());
    buf.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&32u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&(size * size * 4).to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up BGRA rows
    for y in (0..size).rev() {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            buf.push(rgba[idx + 2]);
            buf.push(rgba[idx + 1]);
            buf.push(rgba[idx]);
            buf.push(rgba[idx + 3]);
        }
    }
    // 1-bpp AND mask (32-bit alpha channel supplies full transparency)
    buf.resize(buf.len() + and_size, 0);
    buf
}

fn render_logo_rgba(size: u32) -> Vec<u8> {
    const BG: [u8; 4] = [11, 14, 19, 255];
    const BORDER: [u8; 4] = [42, 52, 65, 255];
    const RX: [u8; 4] = [34, 211, 238, 255];
    const TX: [u8; 4] = [245, 158, 11, 255];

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

    let s = size as f32;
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
                    let color = if point_in_poly(px, py, &dl) {
                        RX
                    } else if point_in_poly(px, py, &ul) {
                        TX
                    } else if in_round_rect(px, py, 0.055, 0.17) {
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

fn in_round_rect(x: f32, y: f32, margin: f32, radius: f32) -> bool {
    let x0 = margin;
    let y0 = margin;
    let x1 = 1.0 - margin;
    let y1 = 1.0 - margin;
    if x < x0 || x > x1 || y < y0 || y > y1 {
        return false;
    }
    let cx = x.clamp(x0 + radius, x1 - radius);
    let cy = y.clamp(y0 + radius, y1 - radius);
    let dx = x - cx;
    let dy = y - cy;
    dx * dx + dy * dy <= radius * radius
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

