# nbtls

*nbtls* ("nb" as in *noble*: "noble TLS") is a small **non-blocking TLS I/O engine over a socket fd**, with a C ABI.

You configure TLS with OpenSSL as usual (certificates, verification, SNI, ALPN) and hand nbtls an `SSL *`
and a non-blocking socket. nbtls drives the handshake, reads, writes and shutdown, classifies every outcome
into a small, documented status set, and tells you when to wait for readability, writability or either — it never
waits itself. Because OpenSSL works directly on the socket (socket BIO), it can hand the record layer to the
kernel: **FreeBSD kernel TLS (KTLS)**.

```c
nbtls_session *s = nbtls_new(ssl, fd, NBTLS_ROLE_CLIENT, NBTLS_F_KTLS_TLS12);
nbtls_status st;
while ((st = nbtls_handshake(s)) == NBTLS_WANT_READ || st == NBTLS_WANT_WRITE)
    wait_for(fd, st);                    /* poll/kqueue/your event loop */
st = nbtls_read(s, buf, sizeof buf, &n); /* OK, WANT_*, EOF, TRUNCATED, ERROR, MISUSE */
```

See `examples/https_get.c` for a complete client.

## What you can rely on

Everything is written down as numbered properties in [`CONTRACT.md`](CONTRACT.md) and backed by evidence in
[`VERIFICATION.md`](VERIFICATION.md). Highlights:

- **Ownership**: nbtls takes its *own* reference to your `SSL` (`SSL_up_ref`); it never consumes yours, and on
  failure changes nothing. It never closes your fd. (M1, M2)
- **One status per outcome**: a peer that closes without `close_notify` is `NBTLS_TRUNCATED`, never `NBTLS_EOF`;
  protocol errors are sticky; calls that break the contract return `NBTLS_MISUSE` without doing I/O. (E1–E3, S1–S8)
- **Edge-trigger safe**: `NBTLS_WANT_*` is reported only after the socket said `EAGAIN`, so kqueue `EV_CLEAR`,
  epoll `EPOLLET` or tokio/mio can wait for a new edge without hanging. (S10, O6)
- **Bounded progress**: one call does at most one OpenSSL I/O operation; a write reports progress at least every
  64 KiB. (S6, S9)
- **One thread at a time, checked**: overlapping calls on a session (two threads, or re-entry) are refused with
  `NBTLS_MISUSE` instead of racing inside OpenSSL; freeing a session that is in use aborts. (O2)
- **Error queue hygiene**: OpenSSL's per-thread error queue is empty whenever an nbtls call returns. (M6)

## Kernel TLS modes

| flag | effect |
|---|---|
| none | userland TLS only |
| `NBTLS_F_KTLS_TLS12` (recommended) | KTLS (TX+RX) only when TLS 1.2 is negotiated; TLS 1.3 stays in userland |
| `NBTLS_F_KTLS` (**experimental**) | KTLS for any version |

Why TLS 1.3 is experimental: FreeBSD KTLS sets keys once per direction (`ktls(4)`), so a TLS 1.3 **KeyUpdate**
— which a peer may send at any time and which must be accepted — ends a KTLS session (K4). RFC 9846 §5.5 (2026)
makes "key update or close before the AES-GCM usage limit" a MUST, so such updates will become more common on
long, high-volume connections. With `NBTLS_F_KTLS_TLS12` nbtls decides at ServerHello: TLS 1.3 sessions never
touch KTLS (KeyUpdate works), TLS 1.2 sessions get KTLS for both directions; renegotiation is refused (K6).

Known environment issue: on FreeBSD 15.1-RELEASE-p8, KTLS RX rejects records produced by KTLS TX **on the same
kernel** (loopback, epair) — FreeBSD PR 296498, fixed by commit 815976ee1412 (L1).

## Build and install

Requirements: Zig 0.16, OpenSSL ≥ 3.5 (the LTS; FreeBSD 15 base OpenSSL is fine), with or without KTLS, a C
compiler (`zig cc` is enough). Older OpenSSL is refused at build time: 3.0–3.4 are out of upstream support,
lack the post-quantum groups and certificates nbtls is built around, and behave differently in ways the tests
do not cover (3.0–3.4's `SSL_get_negotiated_group` crashes before the handshake, a bug distributions' 3.0
packages still carry).

```sh
zig build --release=safe --prefix /usr/local   # lib/libnbtls.a, include/nbtls.h, lib/pkgconfig/nbtls.pc
zig build example                              # zig-out/bin/https_get
cc app.c $(pkg-config --cflags --libs nbtls)   # link it
```

The static library is built position-independent (usable from PIE executables). OpenSSL is not bundled; link
`-lssl -lcrypto` (the `.pc` file does). OpenSSL outside the default paths:
`zig build -Dopenssl-include=DIR -Dopenssl-lib=DIR` (repeatable); the Rust crates take the same flags from
`NBTLS_ZIG_ARGS` and the library directory from `OPENSSL_LIB_DIR`.

## Layout

```
include/nbtls.h          public C ABI — the trust boundary
abi/nbtls_sys.{h,c}      the only C in the library: header-checked values and 1:1 OpenSSL forwarders
src/nbtls.zig            implementation (Zig, ReleaseSafe); exported signatures checked against nbtls.h at comptime
src/sys_model.zig        scripted OpenSSL double behind the same nbtls_sys.h (model checking)
conformance/             black-box tests through nbtls.h only + tests of OpenSSL assumptions (Rust, real sockets)
oracle/                  nbtls against rustls + aws-lc-rs (no OpenSSL code): PQ groups, ML-DSA, TCP and QUIC
model/                   executable spec of CONTRACT.md vs nbtls.zig on the double (Rust)
examples/https_get.c     a client, and a compile check of the header as consumers see it
examples/check.sh        builds it with ASan + UBSan and runs edge inputs (ci.sh calls it)
ci.sh                    runs everything
```

Language bindings live in separate repositories (Rust: `nbtls-rs`, MIT).

## Verification

`./ci.sh` runs:

- `zig build test` — unit tests
- `conformance` — OpenSSL assumption tests (A1–A21) and the boundary suite twice: level-triggered (poll) and
  edge-triggered (kqueue `EV_CLEAR`, tokio-style readiness; BSD only). Kernel-TLS-dependent tests are skipped
  when KTLS is not active on the host
- `oracle` — nbtls against an independent implementation (rustls + aws-lc-rs) over TCP and QUIC: every
  post-quantum group × EC / ML-DSA certificates, both roles, HRR; the oracle's view of the connection decides
- `model` — every sequence of ≤ 3 calls × every OpenSSL outcome (6,126 sequences) and 200,000 random sequences,
  checked call-by-call against a Rust spec written from CONTRACT.md only; mutation-checked (4/4 injected bugs caught)

Status:

| platform | OpenSSL | result |
|---|---|---|
| FreeBSD 15.1 (arm64), KTLS (`ossl.ko`) | 3.5 (base) | everything, poll + kqueue |
| Debian 13, Linux 6.12 (arm64), `tls` module not loaded | 3.5 | everything except KTLS-dependent tests (skipped), poll only |

Linux kernel TLS itself (`modprobe tls`) is untested; KeyUpdate under KTLS (A12) is asserted only on FreeBSD and
recorded elsewhere. Other platforms should build (KTLS flags become no-ops without KTLS support).

## License

BSD-2-Clause, see [LICENSE](LICENSE).
