# nbtls contract

nbtls is a non-blocking TLS I/O engine over a socket BIO (so OpenSSL can use
FreeBSD KTLS). Its public surface is `include/nbtls.h` (C ABI). This document is
the specification that verification is done against (see `VERIFICATION.md`);
the implementation (Zig) and the conformance suite (Rust) are written
separately from it.

Terms: *session* = one `nbtls_session`; *I/O call* = `nbtls_handshake`, `nbtls_read`,
`nbtls_write`, `nbtls_shutdown`; *caller* = whoever links against nbtls.

## Caller obligations (violations are undefined unless stated)

- **O1** `fd` is a connected, non-blocking stream socket that stays open until `nbtls_free`.
- **O2** A session is used by at most one thread at a time; calls on one session are not reentrant.
  Different sessions are independent. A session may move between threads between calls.
  Checked: a call that overlaps another call on the same session (another thread, or re-entry) does nothing
  and returns `NBTLS_MISUSE` (I/O functions) or 0 (`nbtls_ktls`, `nbtls_last_errno`; `nbtls_last_error` returns 0
  and writes an empty string). `nbtls_free` of a session that is in use aborts the process with a message
  (continuing would be a use-after-free in the other call). The check uses an atomic flag with acquire/release,
  so calls made from different threads one after the other are also ordered (no data race on the session or
  its SSL). Not covered: the caller using its own `SSL *` concurrently (O4). Full-duplex use from one thread
  (a read while a write is pending, and the reverse) is allowed and tested.
- **O3** After `NBTLS_WANT_*`, the caller retries the *same* call (same len and same bytes for `nbtls_write`)
  once the fd is readable / writable, or abandons the session (`nbtls_free`).
- **O4** No use of a session after `nbtls_free`. Between `nbtls_new` and `nbtls_free` the caller uses its own `SSL *`
  reference for **read-only queries only** (e.g. `SSL_get0_alpn_selected`, `SSL_get_verify_result`,
  `SSL_get0_peer_certificate`): no I/O (`SSL_read*`, `SSL_write*`, `SSL_do_handshake`, `SSL_shutdown`, …),
  no BIO / fd changes, no mode / option changes. After `nbtls_free` the caller's reference is unrestricted.
  (The Rust binding enforces this by type: it only hands out `&SslRef`; see "Bindings".)
- **O5** Buffers passed in are valid for the stated length for the duration of the call.
- **O6** The caller waits for fd readiness only after an I/O call returned `NBTLS_WANT_*` ("try first, then
  wait"). Data may already be decrypted inside OpenSSL while the socket is empty (e.g. after a short
  `nbtls_read`); waiting for readability first can then block forever, with poll as with kqueue.

## Memory and ownership

- **M1** `nbtls_new` never consumes the caller's `SSL` reference.
  - On success it holds one extra reference (`SSL_up_ref`), released by `nbtls_free`, and configures the
    shared SSL object: attaches a socket BIO on `fd` (`SSL_set_fd`, `BIO_NOCLOSE`), sets
    `SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`, sets the accept/connect state,
    sets `SSL_OP_ENABLE_KTLS` iff a KTLS flag is given, sets `SSL_OP_NO_RENEGOTIATION` iff a KTLS flag is given
    (K6), with `NBTLS_F_KTLS_TLS12` installs nbtls's handler with `SSL_set_msg_callback` (replacing any the caller
    set), and **clears** `SSL_OP_IGNORE_UNEXPECTED_EOF` (with it, a truncated stream is indistinguishable from
    close_notify; A5). These changes stay visible through the caller's reference.
  - On failure (the SSL already has a BIO, invalid fd, allocation failure, …) it returns NULL having changed
    nothing: no reference taken, no BIO attached, no mode, option or state set.
- **M2** nbtls never closes the fd, never calls `shutdown(2)` on it, and never changes its file status flags.
  (OpenSSL may set `TCP_TXTLS_ENABLE` / `TCP_RXTLS_ENABLE` on it when `NBTLS_F_KTLS` is given; see K1.)
- **M3** `nbtls_read` writes only within `buf[0..len)`, and on `NBTLS_OK` sets `*out_n <= len`.
  `*out_n` is written only on `NBTLS_OK`.
- **M4** `nbtls_write` reads only within `buf[0..len)`; on `NBTLS_OK` sets `*out_n <= len`.
- **M5** `nbtls_free(NULL)` is a no-op. `nbtls_free` releases everything nbtls allocated.
- **M6** nbtls leaves OpenSSL's per-thread error queue empty when any nbtls function returns. It clears the queue
  before each OpenSSL I/O call (required for `SSL_get_error`), so errors the caller left queued on that
  thread before calling nbtls are discarded; callers must collect their own errors before calling nbtls.
- **M7** `nbtls_last_error` writes at most `len` bytes, NUL-terminates when `len > 0`, and returns the number of
  bytes written before the NUL (always `< len`; `0` when `len == 0`). Unlike `snprintf`, the result is safe to use
  as a length. The text is at most `NBTLS_ERROR_MAX - 1` bytes, so a buffer of `NBTLS_ERROR_MAX` never truncates.

## State machine

States: `NEW → HANDSHAKING → ESTABLISHED → {READ_CLOSED, WRITE_CLOSED} → …`, plus terminal `FAILED`.

- **S1** `nbtls_handshake` moves NEW/HANDSHAKING → ESTABLISHED on `NBTLS_OK`; on ESTABLISHED it returns `NBTLS_OK`
  without I/O. A handshake that ends in anything other than `NBTLS_OK` / `NBTLS_WANT_*` (including `NBTLS_EOF` /
  `NBTLS_TRUNCATED`) leaves the session FAILED (S3).
- **S2** `nbtls_read` / `nbtls_write` / `nbtls_shutdown` before ESTABLISHED return `NBTLS_MISUSE` and perform no I/O.
- **S3** After any I/O call returns `NBTLS_ERROR`, the session is FAILED: every later I/O call returns
  `NBTLS_ERROR` without calling OpenSSL I/O. Introspection still works.
- **S4** After `nbtls_read` returns `NBTLS_EOF` (or `NBTLS_TRUNCATED`), every later `nbtls_read` returns the same status
  and never data. Writing remains possible after `NBTLS_EOF` (half-close) unless OpenSSL reports otherwise.
- **S5** `NBTLS_WANT_READ` / `NBTLS_WANT_WRITE` cause no state change visible to the caller; the retried call
  continues the same operation. Either may be returned by any I/O call (e.g. `NBTLS_WANT_WRITE` from
  `nbtls_read` during a key update). `NBTLS_WANT_EITHER` (only from `nbtls_read`, W1) is the same for both
  directions at once: retry when the fd is readable **or** writable, whichever comes first.
- **S6** `nbtls_write` with `len == 0` returns `NBTLS_OK`, `*out_n = 0`, no I/O. With `len > 0`, `NBTLS_OK` means
  `1 <= *out_n <= min(len, C)` bytes were accepted; they will be sent in order and exactly once.
  C = 16 KiB for a session with the spill wbio (W1), else 64 KiB: nbtls hands at most C to one
  `SSL_write_ex`, so progress is reported at least every C bytes.
- **S7** `nbtls_read` with `len == 0` returns `NBTLS_OK`, `*out_n = 0`, no I/O. With `len > 0`, `NBTLS_OK` means
  `*out_n >= 1`; end of stream is never reported as `NBTLS_OK` with 0.
- **S8** `nbtls_shutdown` sends close_notify once: `NBTLS_WANT_WRITE` until fully sent, then `NBTLS_OK`; later calls
  return the same final status (`NBTLS_OK` or `NBTLS_TRUNCATED`) without I/O. After it, `nbtls_write` returns
  `NBTLS_MISUSE`. It does not wait for the peer. `NBTLS_OK` means the close_notify was handed to the transport, not
  that the peer received it: a peer that closed without nbtls noticing yet may still yield `NBTLS_OK` (TCP accepts
  the write; whether the reset is already back is timing- and OS-dependent, observed in the S8 matrix).
  If a read or write already returned `NBTLS_TRUNCATED`, `nbtls_shutdown` returns `NBTLS_TRUNCATED` without I/O:
  the peer is gone, or (FIN) OpenSSL has already sent it a fatal alert, after which no close_notify may follow;
  calling `SSL_shutdown` there yields `NBTLS_ERROR` ("shutdown while in init") or `NBTLS_TRUNCATED` depending on
  which path reported the truncation.
  While a `nbtls_write` is pending (its last result was `NBTLS_WANT_*` and it has not been retried to `NBTLS_OK`),
  `nbtls_shutdown` returns `NBTLS_MISUSE` and performs no I/O: OpenSSL would report the shutdown as progressing
  while the pending record and the close_notify never leave its buffer (A6b).
  "Fully sent" = `SSL_shutdown` returned 0 or 1, or returned −1 with `SSL_ERROR_WANT_READ` with no write
  pending (A10). If `SSL_shutdown` finds the peer gone (`NBTLS_TRUNCATED` / `NBTLS_EOF` per E1), `NBTLS_TRUNCATED`
  is returned and the shutdown counts as done.
- **S9** Every I/O call terminates (no internal loop without progress); with a peer that keeps
  making progress, a retried operation completes. A retried `nbtls_write` completes once at most C (S6)
  (plus TLS overhead) has left the socket, however large `len` is.
- **S10** (edge-trigger safety) `NBTLS_WANT_*` are returned only after the underlying socket operation
  (`NBTLS_WANT_EITHER`: both, the read and the write) reported `EAGAIN` (via OpenSSL's socket BIO, A11, or
  nbtls's own `write(2)` of the spill, W1). So a caller that waits for a *new*
  readiness edge (kqueue `EV_CLEAR`, tokio/mio) after `NBTLS_WANT_*` cannot wait forever on data that is
  already in the socket buffer. Exception: `SSL_shutdown`'s WANT_READ is not surfaced (S8, A10).
- **S11** (liveness) `NBTLS_WANT_*` names every readiness event that lets the call make progress. If two can, naming
  one would leave the caller asleep when only the other comes, and which one comes is the peer's choice.

## Write path (TLS 1.3)

- **W1** When the handshake of a TLS 1.3 session completes without KTLS TX, nbtls replaces the SSL's
  write BIO (`SSL_set0_wbio`) by its own: every write goes to the socket with `write(2)`, and only what the
  socket does not take (`EAGAIN`) is kept in a fixed buffer (the *spill*). That BIO never reports a retry
  to OpenSSL, so OpenSSL never has a write pending, and records OpenSSL writes by itself (the answer to
  the peer's KeyUpdate, alerts) can always be written, also from inside `SSL_read` (A15).
  - `nbtls_write` hands OpenSSL at most 16 KiB (one record), and only when the spill is empty. If the
    record does not fully leave the socket, the call returns `NBTLS_WANT_WRITE` (O3 applies); the retry
    writes the spill and returns `NBTLS_OK` with the count of that record once it is out. So a write is
    reported `NBTLS_OK` only when its bytes have been handed to the transport, as with the socket BIO.
  - `nbtls_read` first writes the spill as far as the socket takes it (errors show on the next write).
    If OpenSSL then asks for more input while bytes are still held (e.g. the answer to a post-handshake
    CertificateRequest, written inside `SSL_read`), `nbtls_read` writes the spill once more and, if that
    write says `EAGAIN`, returns `NBTLS_WANT_EITHER` (S10, S11). `NBTLS_WANT_READ` would hang with a peer that
    sends nothing until it has those bytes, `NBTLS_WANT_WRITE` with a peer that reads nothing until its own
    data has been read (any duplex protocol; the held bytes are then usually a blocked `nbtls_write`'s).
  - `nbtls_shutdown`: close_notify goes into the spill; `NBTLS_WANT_WRITE` until the spill is empty.
  - Allocation failure when installing it: `nbtls_handshake` returns `NBTLS_ERROR` (session FAILED).
  TLS 1.2 sessions and KTLS-TX sessions keep the socket BIO. (TLS 1.2 renegotiation while a write is
  pending therefore keeps OpenSSL's own limitation; renegotiation is refused with any KTLS flag, K6.)

- **W2** The spill's storage and limits (revised 2026-12-22). Post-quantum certificates make the client's
  answer to a post-handshake CertificateRequest larger than the former fixed 16 KiB of room (A17: ML-DSA-87
  19,519 B; under an SLH-DSA CA 67–108 KB), and such an answer overflowed when it met a full socket
  (`ENOBUFS`). The caller declares nothing (no flag, no size): nbtls tells the bytes apart itself (A20).
  - **W2a** Storage: a FIFO of 16 KiB chunks, allocated as refused bytes arrive and freed as soon as they are
    written; held bytes are never copied. An empty spill holds no chunk, so an idle session holds none.
    Allocated memory ≤ held bytes + 2 × 16 KiB (partly used first and last chunk).
  - **W2b** Classes: each write OpenSSL hands the spill wbio is classified by `SSL_get_state` at that moment
    (A20): *answer* = `TLS_ST_CW_CERT`, `CW_COMP_CERT`, `CW_CERT_VRFY`, `CW_FINISHED`; *ordinary* = any
    other state (application record, close_notify, KeyUpdate answer, alerts).
  - **W2c** Limits on the bytes held, as written on the wire, checked before anything is allocated:
    - ordinary ≤ 32,029 B (one TLS 1.3 record at its largest, 5 + 2^14 + 256, plus 16 KiB; the application
      part stays ≤ one record by W1 and A21);
    - answer ≤ **16,865,496 B**: the largest answer the protocol allows — Certificate or
      CompressedCertificate ≤ 4 + (2^24 − 1), CertificateVerify ≤ 4 + 2 + 2 + (2^16 − 1), Finished ≤ 4 + 48
      — in records of 2^14 (1,031 records × 22 B). Nothing is ever allocated beyond it. An answer cut into
      smaller records by the caller's settings (A21) counts with its real size and fails above the limit;
    - one answer at a time: an answer-class write in `CW_CERT` / `CW_COMP_CERT` that begins a new answer (the
      previous answer-class write was in `CW_FINISHED`) while bytes of the previous answer are still held
      is refused; an answer's writes come back to back (A20), so answer bytes that follow ordinary bytes
      while the answer is still held are refused too.

    A refused write fails with `ENOBUFS`: the call returns `NBTLS_ERROR` (session FAILED). Allocation
    failure: `ENOMEM`, same outcome.
  - **W2d** What a peer can make nbtls hold: whether and how often an answer is requested (A18), and the choice among locally
    enabled certificate compression algorithms. The answer uses the local chain and is always bounded by W2c;
    two answers are never held at once. Per session at most
    32,029 B + the caller's own answer (≤ 16,865,496 B) + chunk rounding. An OpenSSL server cannot request
    a second answer before reading the first (A18), so the one-answer rule only fails peers that
    misbehave.
- **W3** The spill BIO belongs to the SSL and is freed with it. `nbtls_free` restores the socket BIO as the
  write BIO if the spill is empty, so the caller's reference is unrestricted afterwards (O4); if bytes are
  left (the session was abandoned mid-write), the spill BIO stays and writes them before the SSL's next
  write.

## Errors

- **E1** Status is derived from OpenSSL as follows (`ret` = OpenSSL return, `e = SSL_get_error`):
  | condition | status |
  |---|---|
  | success | `NBTLS_OK` |
  | `e = SSL_ERROR_WANT_READ` | `NBTLS_WANT_READ` |
  | `e = SSL_ERROR_WANT_WRITE` | `NBTLS_WANT_WRITE` |
  | `e = SSL_ERROR_ZERO_RETURN` | `NBTLS_EOF` |
  | `e = SSL_ERROR_SSL`, reason `SSL_R_UNEXPECTED_EOF_WHILE_READING` (FIN without close_notify, A5) | `NBTLS_TRUNCATED` |
  | `e = SSL_ERROR_SYSCALL`, errno ∈ {ECONNRESET, EPIPE} (RST / peer gone, A5) | `NBTLS_TRUNCATED` |
  | `e = SSL_ERROR_SYSCALL`, errno = 0 and error queue empty | `NBTLS_TRUNCATED` |
  | `e = SSL_ERROR_SYSCALL`, errno ∈ {EAGAIN, EWOULDBLOCK, EINTR} | the matching `NBTLS_WANT_*` of the call direction |
  | anything else | `NBTLS_ERROR` |
  errno and the error queue are captured immediately after the failing OpenSSL call.
- **E2** A transport close without close_notify (FIN or RST) is never reported as `NBTLS_EOF`.
- **E3** After `NBTLS_ERROR` / `NBTLS_TRUNCATED`, `nbtls_last_error` describes the cause (OpenSSL error string
  and/or errno); `nbtls_last_errno` returns the captured errno.

## KTLS

- **K1** KTLS modes (at most one flag; both → `nbtls_new` fails):
  - none: nbtls never enables KTLS.
  - `NBTLS_F_KTLS_TLS12` (recommended): KTLS only if TLS 1.2 is negotiated (K6).
  - `NBTLS_F_KTLS` (**experimental**): KTLS for any version; TLS 1.3 sessions are subject to K4.
  Whether the kernel takes over is up to OpenSSL and the kernel (cipher support etc.).
- **K2** `nbtls_ktls` reports what is in effect (`BIO_get_ktls_send` / `BIO_get_ktls_recv`).
- **K3** The byte stream seen through `nbtls_read` / `nbtls_write` is identical with and without KTLS, as long as
  no key change happens after the handshake (see K4).
- **K4** (environment) FreeBSD KTLS sets the session keys once per direction (`ktls(4)`: applications must not
  rekey). So with `NBTLS_F_KTLS`, a TLS 1.3 KeyUpdate in either direction — which the protocol requires accepting
  from the peer — ends the session: the current call returns `NBTLS_ERROR` promptly (observed ≤ 4 ms; never a
  hang), with `nbtls_last_error` "no suitable record layer" (OpenSSL refuses the rekey) or `errno 89` / EBADMSG
  (the kernel fails to decrypt the next record, sent under the new key). This can surface in `nbtls_handshake`
  when the peer updates right after its own handshake. TLS 1.2 renegotiation with `NBTLS_F_KTLS` is declined by
  OpenSSL (no_renegotiation alert): nbtls keeps the data, but a peer that insists may close. Without `NBTLS_F_KTLS`,
  KeyUpdate (both kinds, both roles) and renegotiation work.

- **K6** With `NBTLS_F_KTLS_TLS12`: the version is decided at ServerHello (sent by a server, received by a client);
  nbtls's msg callback then clears `SSL_OP_ENABLE_KTLS` for TLS 1.3, before any traffic key is installed, so a TLS
  1.3 session never uses KTLS and handles KeyUpdate normally. A TLS 1.2 session gets KTLS for TX and RX. TLS 1.2
  has no KeyUpdate; renegotiation is refused (`SSL_OP_NO_RENEGOTIATION`): nbtls keeps reading, a peer that
  insists may close. Note RFC 9846 §5.5 (MUST close or rekey before the AES-GCM limit, 2^24.5 full records
  per key set) concerns TLS 1.3; for TLS 1.2 there is no rekey at all.

## Introspection

- **G1** `nbtls_group` returns the key exchange group the session negotiated as its IANA TLS Supported Groups
  codepoint (4588 X25519MLKEM768, 4587 SecP256r1MLKEM768, 4589 SecP384r1MLKEM1024, 512–514 MLKEM512/768/1024,
  29 x25519, 23–25 secp256r1/384r1/521r1, …), the same number on both ends and the number the peer's
  implementation uses (checked against rustls by the oracle). 0 before a group is chosen, for a TLS 1.2 key
  exchange without a group, or for a group nbtls cannot name (OpenSSL reports by NID a group nbtls has no
  codepoint for; A22). Read-only, no I/O; valid at any time on a live session; 0 while another call is in
  progress (O2). Callers log and match on the codepoint, not on a name (OpenSSL's spelling varies, A22).
- **G2** `nbtls_group_name(id)` returns the IANA registry's name of `id` (static, NUL-terminated) for every
  codepoint G1 can return except unlisted ones from OpenSSL's unknown-NID path, which give NULL. For display.

## Assumptions about OpenSSL (checked against the real library, not assumed)

- **A1** `SSL_set_fd` creates a socket BIO with `BIO_NOCLOSE` (freeing the SSL does not close the fd).
- **A2** `SSL_read_ex` / `SSL_write_ex` return 1 on success with the count in the out parameter, 0 otherwise.
- **A3** A successful `SSL_write_ex` reports `0 < n <= len`; without `SSL_MODE_ENABLE_PARTIAL_WRITE`, always
  `n == len`. With the mode, a call that gets at least one whole record onto the socket returns at once with
  that much (observed: 16384 of 4 MiB when `SO_SNDBUF` ≥ one record). A call retried after WANT_WRITE keeps
  writing until the buffer is done or blocks again (observed: all 4 MiB in one success with an 8 KiB
  `SO_SNDBUF`). Not a network-path effect: it depends on send-buffer room vs. record size and on whether
  the call is a retry. nbtls must account correctly on both paths (S6).
- **A4** With `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`, a retried write may pass a different pointer to the
  same bytes.
- **A5** Observed on OpenSSL 3.5: peer FIN without close_notify → `SSL_ERROR_SSL` with
  `unexpected eof while reading`, errno 0; with `SSL_OP_IGNORE_UNEXPECTED_EOF` → `SSL_ERROR_ZERO_RETURN`;
  peer RST → `SSL_ERROR_SYSCALL` with errno `ECONNRESET` (FreeBSD), or `EPIPE` (Linux, when the
  first OS call after the RST is a write).
- **A6a** With no write pending, `SSL_shutdown` returns 0 after sending close_notify when the peer's has not
  arrived, and the peer reads `SSL_ERROR_ZERO_RETURN`.
- **A6b** Observed: with an `SSL_write` pending (WANT_WRITE, not retried), `SSL_shutdown` returns
  WANT_WRITE, WANT_WRITE, then WANT_READ and sets `SSL_SENT_SHUTDOWN`, yet the pending record and the
  close_notify never reach the peer.
- **A7** With `SSL_OP_ENABLE_KTLS` and a socket BIO, KTLS is enabled during the handshake for supported
  ciphers, and `BIO_get_ktls_send/recv` reflect it.
- **A8** OpenSSL's error queue is per thread.
- **A9** `SSL_up_ref` / `SSL_free` behave as a reference count: resources (BIOs, ex_data) are released only
  when the last reference is freed, whichever side frees last.
- **A13** A msg callback that clears `SSL_OP_ENABLE_KTLS` when it sees the ServerHello of a TLS 1.3 session
  prevents KTLS for that session (KeyUpdate then works); a TLS 1.2 session still gets KTLS TX+RX. (An info
  callback is too early: before ServerHello `SSL_version` already reports the maximum version.)
- **A14** (informational, not used) Clearing the option on a TLS 1.3 server when the client's Finished arrives
  gives TX-only KTLS; it survives a peer's update_not_requested KeyUpdate but not update_requested.
- **A12** (observed, pinned) One-sided KTLS + TLS 1.3 KeyUpdate (sent or received, requested or not) fails
  with "no suitable record layer"; without KTLS it works.
- **A11** With a socket BIO and no read-ahead, `SSL_read_ex` returns `SSL_ERROR_WANT_READ` only after
  `read(2)` returned `EAGAIN`: right after it, the socket has no unread bytes (`FIONREAD == 0`).
  (Write side, `SSL_ERROR_WANT_WRITE` after `EAGAIN` from `write(2)`, is covered behaviourally by the
  edge-triggered conformance runs.)
- **A15** (observed, pinned) OpenSSL answers a peer's KeyUpdate (update_requested) lazily: the first
  request sets `key_update`, and the answer is sent by the next `SSL_write` that finds no write pending.
  A second request read while an application record is still pending (WANT_WRITE, not retried to
  completion) makes `SSL_read` write the answer at once: `ssl3_write_bytes` rejects it
  (`rec_layer_s3.c:301`, "bad length", fatal internal_error alert), since the write path has a
  pending-write guard and this path has none. Also, while writes keep pending, no answer is ever sent.
  Reproduced deterministically with the socket BIO; the cause of W1.
- **A16** `ERR_peek_error() == 0` means nothing in the queue is visible: no `ERR_peek_*` / `ERR_get_*`
  call returns a code (also after the 16-slot ring wrapped, after `ERR_pop_to_mark`, and for an entry
  raised with code 0), so `SSL_get_error` is unaffected. nbtls clears the queue (M6) only when
  `ERR_peek_error() != 0`: `ERR_clear_error` costs ~100 ns per call (OpenSSL 3.5, arm64), the peek ~12 ns.
- **A17** (post-quantum sizes; `conformance/tests/pq_assumptions.rs`; the sizes in A17–A21 were measured with
  certificates without extensions — the test certificates since carry basicConstraints, keyUsage and a SAN,
  about 100 B more each; the tests check relations, not these numbers) A TLS 1.3 client's answer to a
  post-handshake CertificateRequest (Certificate, CertificateVerify, Finished) is written inside the
  `SSL_read` that reads the request, never deferred to a later write. Without certificate compression, its Certificate message is exactly
  4 + 1 + context + 3 + Σ(3 + DER + 2) (context 32 B from an OpenSSL server), CertificateVerify ≤
  8 + `EVP_PKEY_get_size`, each message in records of ≤ 2^14 + 22 B. Upper bound from local facts and
  protocol maxima only (context ≤ 255, hash ≤ 48): `pha_bound`, 223 B above the measured uncompressed flight.
  With certificate compression negotiated the message is CompressedCertificate (type 25); compression may
  expand the message (observed +26 B with OpenSSL 3.5.10), so W2c's protocol bound applies. Measured
  (leaf/CA, flight on the wire): EC 795 B; ML-DSA-44 10,338; ML-DSA-65 14,285; ML-DSA-87 19,519;
  ML-DSA-65/SLH-DSA-SHA2-128s 21,476; ML-DSA-87/SLH-DSA-SHA2-256s 67,382; ML-DSA-87/SLH-DSA-SHA2-256f
  107,576. With the spill wbio (W1) all of it goes through the spill when the socket is full. Before the W2
  revision the room left was 32,029 − (what was already in the spill, up to 16,406): ML-DSA-87 did not fit in
  the worst case, a flight over 32,029 never did (ML-DSA-87/SLH-DSA-SHA2-256s → `NBTLS_ERROR`, `ENOBUFS`).
- **A18** The client answers every CertificateRequest with a full flight, with no limit on how many: after
  its Finished, OpenSSL's client returns from `SSL_PHA_REQUESTED` to `SSL_PHA_EXT_SENT`, the state that
  accepts the next request (3.6.3 `statem_lib.c`, `statem_clnt.c`; observed: 3 requests → 3 flights). An
  OpenSSL server cannot send the next request before reading the answer, but a peer that sends several
  without reading gets one flight per request, all written inside the client's read. A client without
  post-handshake auth enabled does not answer (unexpected message: fatal alert; by the source).
- **A19** The one large handshake message whose size the peer chooses, its Certificate, is bounded by
  `max_cert_list` (caller's `SSL_CTX_set_max_cert_list`; default 102,400 B of message body), over TCP and
  over the QUIC TLS API alike (QA13); larger → "excessive message size", illegal_parameter alert. ML-DSA
  chains fit the default (ML-DSA-87 leaf + CA 14,730 B body); an SLH-DSA-SHA2-256f CA does not (102,655 B).
  nbtls does not change it: the caller's memory limit for what a peer can make OpenSSL hold.
- **A20** Inside the write BIO, `SSL_get_state` names the message whose records are being written: a
  post-handshake-auth answer arrives as writes in `TLS_ST_CW_CERT` (or `CW_COMP_CERT`), `CW_CERT_VRFY`,
  `CW_FINISHED`, in that order (ML-DSA-87: one write each, 14,788 / 4,657 / 74 B); a KeyUpdate answer in
  `CW_KEY_UPDATE`; application data in `TLS_ST_OK`. A write BIO can therefore tell the bytes of one answer
  apart without taking a callback slot (msg / info callbacks belong to the caller) and without predicting
  the chain OpenSSL sends (it may build it from the store, `ssl_add_cert_chain`, or compress it).
- **A21** How finely OpenSSL cuts a handshake message into records is local configuration: records carry
  min(`max_send_fragment`, `split_send_fragment`) bytes of the message. `max_send_fragment` refuses < 512,
  `split_send_fragment` takes anything ≥ 1 and applies to handshake messages with or without pipelines
  (split 1: one record per message byte, the ML-DSA-87 answer 447,419 B instead of 19,519 B, measured once alone; the test uses an EC answer for split 1, since every tiny record is an mbuf on the test host). Padding fills
  records up to the fragment limit, never adds one. Wire size = Σ message bytes + 22 per record (+ padding).
  Application writes are not affected in nbtls's mode: with `SSL_MODE_ENABLE_PARTIAL_WRITE` an
  `SSL_write_ex` returns after its first record (split 64 → 64 B per call, split 1 → 1 B per call; probe
  `w2_split_send_fragment_probe`), so W1's "one record per write" holds.
- **A22** `SSL_get_negotiated_group` reports a NID for the TLS groups OpenSSL has one for (x25519 1034, x448
  1035, secp256r1 415, secp384r1 715, secp521r1 716, ffdhe2048–8192 1126–1130, brainpool…tls13 1285–1287)
  and `TLSEXT_nid_unknown` (0x1000000) | the IANA codepoint for the others: every ML-KEM group (MLKEM512/768/
  1024 0x0200–0x0202, SecP256r1MLKEM768 0x11eb, X25519MLKEM768 0x11ec, SecP384r1MLKEM1024 0x11ed). Both ends
  report the same. `SSL_get0_group_name` spells some names differently from IANA ("x25519" vs rustls's
  "X25519", "SecP256r1MLKEM768" vs "secp256r1MLKEM768"). Before the handshake (no session yet) it returns 0;
  this needs 3.5: 3.0–3.4 read `s->session->kex_group` without checking `session` and crash there (3.0.13:
  SIGSEGV), one reason nbtls requires OpenSSL ≥ 3.5.
  (`a22_negotiated_group_reporting`, OpenSSL 3.5.9;
  X448MLKEM1024 and curveSM2MLKEM768 are not in this build.)
- **A10** (open) With no write pending, `SSL_shutdown` returning −1 / `SSL_ERROR_WANT_READ` means the
  close_notify has been written to the socket. Not yet demonstrated with a blocked send path and nothing
  pending (hard to construct deterministically).

## Bindings

The C ABI is the trust boundary; bindings may add guarantees on top, never remove them.

- **Rust** (`bindings/rust`, planned): `Session` owns the caller's `openssl::ssl::Ssl` and the fd's owner,
  and exposes the SSL only as `&SslRef` (OpenSSL's mutating setters need `&mut`, I/O lives on
  `SslStream`) → O4 by type. `Session: Send + !Sync` → O2 by type. Drop order: `nbtls_free`, then the `Ssl`,
  then the fd → O1/O4 by construction. O3 is kept by the async adapter (retries the same call).

## Known environment limitations (not nbtls defects)

- **L1** FreeBSD PR 296498: on 15.1-RELEASE-p8, KTLS RX rejects records produced by KTLS TX on the same
  kernel (loopback / epair). Tests that put KTLS on both ends of an in-host connection are expected to fail
  there until 815976ee1412 is in the running kernel.
