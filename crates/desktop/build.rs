//! Embeds the Windhop minimalist line-art icon (`assets/AppIcon.ico`) and a Win32
//! `asInvoker` UAC manifest into `windhop.exe` so Windows shows the crisp app icon
//! and launches normally without requiring Administrator elevation.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ico_path = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("AppIcon.ico");

    println!("cargo:rerun-if-changed={}", ico_path.display());
    println!("cargo:rerun-if-changed=build.rs");

    if !ico_path.exists() {
        println!(
            "cargo:warning=AppIcon.ico not found at {}; skipping Windows resource embedding",
            ico_path.display()
        );
        return;
    }

    let win_manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="com.windhop.desktop" type="win32"/>
  <description>Windhop Proxy Client</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#;

    let manifest_path = out_dir.join("windhop.manifest");
    fs::write(&manifest_path, win_manifest).expect("write windhop.manifest");

    // Use forward slashes inside .rc so both `zig rc` and Microsoft `rc.exe` parse cleanly.
    let ico_rc = ico_path.to_string_lossy().replace('\\', "/");
    let manifest_rc = manifest_path.to_string_lossy().replace('\\', "/");
    let rc_content = format!("1 ICON \"{ico_rc}\"\n1 24 \"{manifest_rc}\"\n");
    let rc_path = out_dir.join("windhop.rc");
    fs::write(&rc_path, rc_content).expect("write windhop.rc");

    let res_path = out_dir.join("windhop.res");
    let compiled = compile_rc(&rc_path, &res_path);
    if compiled {
        // Both GNU lld (used by zigbuild) and MSVC link.exe accept `.res` directly!
        println!("cargo:rustc-link-arg-bin=windhop={}", res_path.display());
    } else {
        println!(
            "cargo:warning=Could not find `zig rc` or `rc.exe`; Windows .exe built without embedded icon/manifest"
        );
    }
}

fn compile_rc(rc_path: &PathBuf, res_path: &PathBuf) -> bool {
    // 1. Prefer `zig rc` (works cross-platform on macOS/Linux/Windows with cargo-zigbuild)
    if let Ok(status) = Command::new("zig")
        .args([
            "rc",
            "/fo",
            &res_path.to_string_lossy(),
            &rc_path.to_string_lossy(),
        ])
        .status()
    {
        if status.success() && res_path.exists() {
            return true;
        }
    }

    // 2. Fallback to native Windows `rc.exe`
    if let Ok(status) = Command::new("rc.exe")
        .args([
            "/nologo",
            "/fo",
            &res_path.to_string_lossy(),
            &rc_path.to_string_lossy(),
        ])
        .status()
    {
        if status.success() && res_path.exists() {
            return true;
        }
    }

    false
}
