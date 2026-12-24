# nbtls-rs

Rust binding for [nbtls](../nbtls), a non-blocking TLS I/O engine over a socket fd (OpenSSL socket BIO, FreeBSD
kernel TLS). The C ABI is the trust boundary; this crate adds guarantees on top (nbtls CONTRACT.md, "Bindings"):

- `Session` owns your `openssl::ssl::Ssl` and the fd owner; drop order is nbtls → `Ssl` → fd.
- The SSL is only reachable as `&SslRef` (read-only queries), and `Session` is `Send + !Sync`.
- `TlsStream` (tokio): `AsyncRead + AsyncWrite` over a `tokio::net::TcpStream` (owned or `&mut`). It waits only
  after nbtls reports `WANT_*` and clears exactly that readiness, so edge-triggered mio is safe. After a blocked
  write it keeps the pending bytes itself and retries them verbatim, so callers get ordinary `AsyncWrite`
  semantics even if they offer different buffers.
- `Ktls::{Off, Tls12 (default), Full (experimental)}` selects the kernel TLS mode.

```rust
let ssl = Ssl::new(&acceptor_ctx)?;                  // configure with openssl as usual
let tls = nbtls::TlsStream::accept(ssl, tcp, nbtls::Ktls::Tls12).await?;
println!("{} kernel TLS: {}", tls.version(), tls.ktls());
```

## QUIC (feature `quic`)

`nbtls::quic` wraps nbtls's QUIC part (`nbtls_quic.h`, CONTRACT-quic.md) 1:1 with types: `quic::Session` owns the
`Ssl` (read-only `&SslRef` view, `Send + !Sync`); keys are `KeyId`s inside it, and a stale, retired or foreign id
is `Error::Misuse`, never UB; secrets never leave nbtls. Standalone `initial_open` / `retry_tag` / `retry_verify`.
It has no QUIC logic of its own (packets, frames, recovery are the caller's — e.g. a quinn adapter).
The feature builds nbtls with `-Dquic` (OpenSSL ≥ 3.5); an installed nbtls must report `quic=yes` in pkg-config;
`quic::available()` checks the linked library at run time.

## Linking libnbtls

`build.rs` looks, in order, at `NBTLS_LIB_DIR`, `pkg-config nbtls`, then `NBTLS_SRC` (or `../nbtls`) which it
builds with zig. OpenSSL is linked dynamically.

## License

MIT, see [LICENSE](LICENSE). nbtls itself is BSD-2-Clause.
