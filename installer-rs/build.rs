use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::write::GzEncoder;
use flate2::Compression;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root_dir = manifest_dir.parent().expect("workspace root");
    let client_dir = root_dir.join("OpenConnectClient");
    let ico_path = root_dir.join("client-rs").join("assets").join("app.ico");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", ico_path.display());
    println!(
        "cargo:rerun-if-changed={}",
        client_dir.join("OpenConnect.exe").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        client_dir.join("bin").display()
    );

    // Pack application payload (OpenConnect.exe + bin/* + README.txt) into OUT_DIR/payload.bin.gz
    let payload_path = out_dir.join("payload.bin.gz");
    let files = collect_payload_files(&client_dir);
    assert!(
        files.iter().any(|(rel, _)| rel == "OpenConnect.exe"),
        "OpenConnect.exe missing in {}; build and deploy client-rs first",
        client_dir.display()
    );

    {
        let f = File::create(&payload_path).expect("create payload.bin.gz");
        let buf = BufWriter::new(f);
        let mut gz = GzEncoder::new(buf, Compression::best());
        gz.write_all(b"OCPKG01\0").unwrap();
        gz.write_all(&(files.len() as u32).to_le_bytes()).unwrap();
        for (rel, full) in &files {
            let rel_bytes = rel.as_bytes();
            let data = fs::read(full).unwrap_or_else(|e| panic!("read {}: {e}", full.display()));
            gz.write_all(&(rel_bytes.len() as u16).to_le_bytes())
                .unwrap();
            gz.write_all(rel_bytes).unwrap();
            gz.write_all(&(data.len() as u64).to_le_bytes()).unwrap();
            gz.write_all(&data).unwrap();
        }
        gz.finish().expect("finish gzip payload");
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // Copy icon into OUT_DIR for rc.exe
    let out_ico = out_dir.join("setup.ico");
    fs::copy(&ico_path, &out_ico).expect("copy app.ico for setup resource");

    let rc_path = out_dir.join("setup.rc");
    let res_path = out_dir.join("setup.res");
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
      VALUE "FileDescription", "OpenConnect Installer\0"
      VALUE "FileVersion", "0.2.0.0\0"
      VALUE "InternalName", "OpenConnectSetup\0"
      VALUE "OriginalFilename", "OpenConnectSetup.exe\0"
      VALUE "ProductName", "OpenConnect Setup\0"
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
    fs::write(&rc_path, rc_content).expect("write setup.rc");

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

fn collect_payload_files(client_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for top in ["OpenConnect.exe", "README.txt"] {
        let p = client_dir.join(top);
        if p.is_file() {
            out.push((top.to_string(), p));
        }
    }
    let bin_dir = client_dir.join("bin");
    if bin_dir.is_dir() {
        walk_dir(&bin_dir, "bin", &mut out);
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn walk_dir(dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains(".old") {
            continue;
        }
        let rel = format!("{prefix}/{name}");
        if path.is_dir() {
            walk_dir(&path, &rel, out);
        } else if path.is_file() {
            out.push((rel, path));
        }
    }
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

