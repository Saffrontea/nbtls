// SPDX-License-Identifier: BSD-2-Clause
//! QUIC tests only against a -Dquic library (CONTRACT-quic.md B1); the library
//! itself is built and linked by nbtls-conformance's build script.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(nbtls_quic)");
    println!("cargo:rerun-if-env-changed=NBTLS_QUIC");
    println!("cargo:rerun-if-env-changed=NBTLS_ZIG_ARGS");
    let quic = std::env::var("NBTLS_ZIG_ARGS")
        .unwrap_or_default()
        .split_whitespace()
        .any(|a| a == "-Dquic")
        || std::env::var("NBTLS_QUIC").is_ok_and(|v| v == "1");
    if quic {
        println!("cargo:rustc-cfg=nbtls_quic");
    }
}
