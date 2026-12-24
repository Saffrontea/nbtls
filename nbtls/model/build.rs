// SPDX-License-Identifier: BSD-2-Clause
//! Builds libzt_model.a (nbtls.zig + scripted OpenSSL double) with zig and links it.
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("..");
    for p in ["src", "abi", "include", "build.zig"] {
        println!("cargo:rerun-if-changed={}", root.join(p).display());
    }
    let prefix = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("nbtls");
    let zig = std::env::var("ZIG").unwrap_or_else(|_| "zig".into());
    let extra: Vec<String> = std::env::var("NBTLS_ZIG_ARGS")
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let st = Command::new(zig)
        .args(["build", "model", "--release=safe", "--prefix"])
        .arg(&prefix)
        .args(&extra)
        .current_dir(&root)
        .status()
        .expect("run zig");
    assert!(st.success(), "zig build failed");
    println!(
        "cargo:rustc-link-search=native={}",
        prefix.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=nbtls_model");
}
