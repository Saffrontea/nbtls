// SPDX-License-Identifier: MIT
//! Locate libnbtls (static) and link it with OpenSSL. In order:
//! 1. NBTLS_LIB_DIR=<dir with libnbtls.a>
//! 2. pkg-config nbtls (an installed nbtls)
//! 3. NBTLS_SRC=<nbtls source tree>, or ../nbtls next to this crate: build it with zig
//!
//! With the feature `quic`, the zig build gets -Dquic and an installed nbtls must say quic=yes.
use std::path::PathBuf;
use std::process::Command;

fn pkg_config_var(var: &str) -> Option<String> {
    let out = Command::new("pkg-config")
        .args([&format!("--variable={var}"), "nbtls"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}

fn pkg_config_libdir() -> Option<PathBuf> {
    let out = Command::new("pkg-config")
        .args(["--variable=libdir", "nbtls"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let d = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!d.is_empty()).then(|| PathBuf::from(d))
}

fn main() {
    println!("cargo:rerun-if-env-changed=NBTLS_LIB_DIR");
    println!("cargo:rerun-if-env-changed=NBTLS_SRC");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    // with NBTLS_LIB_DIR the library is not inspected: a build without -Dquic
    // fails to link (no nbtls_quic_* symbols); quic::available() also checks at run time
    let quic = std::env::var_os("CARGO_FEATURE_QUIC").is_some();
    let lib_dir = if let Ok(d) = std::env::var("NBTLS_LIB_DIR") {
        PathBuf::from(d)
    } else if let Some(d) = pkg_config_libdir() {
        // B2: an installed nbtls says whether it has the QUIC part
        if quic {
            assert_eq!(
                pkg_config_var("quic").as_deref(),
                Some("yes"),
                "feature `quic`: the installed nbtls (pkg-config) was built without -Dquic"
            );
        }
        d
    } else {
        let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let src = std::env::var("NBTLS_SRC")
            .map(PathBuf::from)
            .unwrap_or_else(|_| manifest.join("../nbtls"));
        assert!(
            src.join("build.zig").exists(),
            "libnbtls not found: set NBTLS_LIB_DIR, install nbtls (pkg-config), or set NBTLS_SRC to its source tree"
        );
        for p in ["src", "abi", "include", "build.zig"] {
            println!("cargo:rerun-if-changed={}", src.join(p).display());
        }
        let prefix = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("nbtls");
        let zig = std::env::var("ZIG").unwrap_or_else(|_| "zig".into());
        let mut extra: Vec<String> = std::env::var("NBTLS_ZIG_ARGS")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if quic && !extra.iter().any(|a| a == "-Dquic") {
            extra.push("-Dquic".into());
        }
        let st = Command::new(zig)
            .args(["build", "--release=safe", "--prefix"])
            .arg(&prefix)
            .args(&extra)
            .current_dir(&src)
            .status()
            .expect("run zig");
        assert!(st.success(), "zig build of nbtls failed");
        prefix.join("lib")
    };
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=nbtls");
    println!("cargo:rerun-if-env-changed=NBTLS_ZIG_ARGS");
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");
    if let Ok(d) = std::env::var("OPENSSL_LIB_DIR") {
        println!("cargo:rustc-link-search=native={d}");
    }
    println!("cargo:rustc-link-lib=dylib=ssl");
    println!("cargo:rustc-link-lib=dylib=crypto");
}
