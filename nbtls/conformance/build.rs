// SPDX-License-Identifier: BSD-2-Clause
//! Builds libnbtls.a with `zig build` (or uses NBTLS_LIB_DIR) and links it.
use std::path::PathBuf;
use std::process::Command;

fn main() {
    // QUIC tests only against a library built with -Dquic (CONTRACT-quic.md B1)
    println!("cargo::rustc-check-cfg=cfg(nbtls_quic)");
    println!("cargo:rerun-if-env-changed=NBTLS_QUIC");
    let quic = std::env::var("NBTLS_ZIG_ARGS")
        .unwrap_or_default()
        .split_whitespace()
        .any(|a| a == "-Dquic")
        || std::env::var("NBTLS_QUIC").is_ok_and(|v| v == "1");
    if quic {
        println!("cargo:rustc-cfg=nbtls_quic");
    }
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("..");
    for p in ["src", "abi", "include", "build.zig"] {
        println!("cargo:rerun-if-changed={}", root.join(p).display());
    }
    println!("cargo:rerun-if-env-changed=NBTLS_LIB_DIR");
    println!("cargo:rerun-if-env-changed=ZIG");
    let lib_dir = match std::env::var("NBTLS_LIB_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => {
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
                .current_dir(&root)
                .status()
                .expect("run zig");
            assert!(st.success(), "zig build failed");
            prefix.join("lib")
        }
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
