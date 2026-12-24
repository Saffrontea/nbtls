# nbtls

A small non-blocking TLS I/O engine over a socket fd (OpenSSL socket BIO, FreeBSD kernel TLS), with a C ABI,
and its bindings. They share one ABI contract and are versioned together.

| directory | what | license |
|---|---|---|
| [`nbtls/`](nbtls) | the engine (Zig, C ABI): contract, conformance suite, model, oracle | BSD-2-Clause |
| [`nbtls-rs/`](nbtls-rs) | Rust binding (crate `nbtls`); builds `../nbtls` with zig unless an installed nbtls is found | MIT |
| [`nbtls-quinn/`](nbtls-quinn) | quinn crypto provider on nbtls (QUIC TLS, OpenSSL ≥ 3.5) | MIT |

Verification: `nbtls/ci.sh`. See each directory's README for details.
