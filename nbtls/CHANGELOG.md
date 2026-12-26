# Changelog

## 0.1.0 — unreleased

First standalone version (previously developed as `zt` inside a lab project).

- C ABI (`nbtls.h`, ABI version 1): `nbtls_new/free/handshake/read/write/shutdown`, `nbtls_ktls`,
  `nbtls_last_error/errno`.
- KTLS modes: `NBTLS_F_KTLS_TLS12` (TLS 1.2 only, recommended) and `NBTLS_F_KTLS` (experimental).
- Writes are handed to OpenSSL in chunks of at most 64 KiB (progress is reported at least that often).
- Verification: CONTRACT.md / VERIFICATION.md, conformance (poll + kqueue), model, OpenSSL assumption tests.
- `nbtls_new` takes `struct ssl_st *` (OpenSSL's `SSL`) instead of `void *`, so callers get type checking
  without nbtls.h including OpenSSL headers.
- `nbtls_last_error` returns the number of bytes written (< len), not the untruncated length; `NBTLS_ERROR_MAX`
  sizes a buffer that never truncates.
- `nbtls_shutdown`: `NBTLS_TRUNCATED` without I/O after a TRUNCATED read/write (was ERROR or TRUNCATED depending
  on OS and timing); the final status (OK or TRUNCATED) is sticky (a retry after TRUNCATED returned OK).
- O2 is checked: overlapping calls on one session return `NBTLS_MISUSE` (introspection: 0); `nbtls_free` of a
  session in use aborts. Before, a reader and a writer thread on one session raced inside OpenSSL (6/20 runs
  broke under KeyUpdates, one with SIGSEGV).
- Build: `-Dopenssl-include` / `-Dopenssl-lib`; pkg-config file; no libpthread dependency (own panic handler).
- Tested on FreeBSD 15.1 and Linux 6.12 (Debian 13), both arm64.
- Performance: QUIC keys keep their OpenSSL cipher contexts (made once per key, not per packet); ciphers and
  the HKDF are fetched once per process. AES-128 seal+hp of a 1200 B packet 911 → 249 ns. The error queue is
  cleared only when it is non-empty (A16, ~100 ns per call saved).
- `nbtls_group` / `nbtls_quic_group` (negotiated key exchange group as its IANA codepoint, G1/QG1) and
  `nbtls_group_name` (registry name, G2); ABI version unchanged (unreleased). Assumption A22 pins how OpenSSL
  reports groups; the oracle checks the codepoints against rustls.
- Oracle (`oracle/`): nbtls against rustls on aws-lc-rs, TCP and QUIC, every ML-KEM group × EC / ML-DSA
  chains, both roles, mutual authentication, HRR; the QUIC interop and fuzz tests moved there. ring is no
  longer used anywhere (conformance, nbtls-quinn's tests).
- W2 revised for post-quantum certificates: the spill is a FIFO of 16 KiB chunks (no copying), and each
  write is classified by `SSL_get_state` (A20). Ordinary bytes keep the 32,029 B limit; the client's answer
  to a post-handshake CertificateRequest may use up to 16,865,496 B (the protocol's largest answer), one
  answer at a time. An ML-DSA-87 answer (19.5 KB) could fail with `ENOBUFS` when it met a full socket, an
  answer under an SLH-DSA CA always did. No caller configuration. New assumption tests A17–A21
  (`pq_assumptions`) and QA13.
- W1, S11: new status `NBTLS_WANT_EITHER` (7): `nbtls_read` returns it while the spill still holds bytes the
  socket refuses; wait for readable or writable, whichever comes first. `NBTLS_WANT_READ` hung a client whose
  answer to a post-handshake CertificateRequest did not fit into the socket (the server waited for the rest of
  the certificate); `NBTLS_WANT_WRITE`, returned for a while, hung any reader whose own write was blocked by a
  peer that reads only after its data has been read. Callers must handle the new status.
  Regression tests: `w1_read_with_held_bytes_wants_either` (model), `w1_pha_answer_peer_waits`,
  `s11_read_while_write_blocked` (boundary), both peers under poll and kqueue.
- nbtls-rs: `Want::Either`. `TlsStream` wakes both the reading and the writing task when a direction both wait
  for becomes ready: tokio keeps one waker per direction, so with `tokio::io::split` in two tasks a blocked read
  took the writer's wakeup away.
- OpenSSL ≥ 3.5 is required (a build against an older one stops with `#error`). 3.0–3.4 are out of upstream
  support and lack what nbtls is built around (post-quantum groups and certificates); they broke in untested
  ways: missing TLS 1.3 brainpool NIDs (build error on 3.0/3.1), and `nbtls_group` / `nbtls_quic_group`
  before the handshake crashing in their `SSL_get_negotiated_group` (3.0.13: SIGSEGV; Ubuntu 22.04's and
  Debian 12's 3.0 packages carry the bug).
- Build: OpenSSL without KTLS compiles (`BIO_get_ktls_send` is `(0)` there, which left a parameter unused
  under `-Werror`).
- W2: the TLS 1.3 spill buffer exists only while it holds bytes, so an idle session no longer holds 40 KiB
  (idle connection pair 168 → 95 KiB). An allocation failure there fails the write with `ENOMEM`, like
  `ENOBUFS`.
