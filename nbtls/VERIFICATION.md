# nbtls verification matrix

One row per property in `CONTRACT.md`. Evidence kinds:

- **conf** — black-box conformance test (Rust, `conformance/`, through `nbtls.h` only, real OpenSSL + sockets)
- **model** — `model/`: the real `nbtls.zig` linked to a scripted OpenSSL double (`src/sys_model.zig`, same
  `abi/nbtls_sys.h`), checked call-by-call against an executable spec of this contract written in Rust from
  CONTRACT.md only (`model/tests/spec.rs`): exhaustive over all sequences of ≤ 3 calls × all outcomes
  (6,126 sequences, with and without errors left on the queue by the caller), plus 200,000 random
  sequences of ≤ 9 calls. Mutation check: 4/4 injected bugs killed (E1 row, 64 KiB cap, S8 pending check,
  S4 stickiness).
- **assume** — test that checks an OpenSSL assumption (A*) against the real libssl
- **unit** — Zig `test` blocks (implementation-internal)
- **rt** — runtime checks (Zig ReleaseSafe; shim built with `-Wall -Wextra -Werror`)
- **fuzz** — fuzzing (peer bytes / call sequences)
- **audit** — reviewed by reading; note where

Status: `—` not yet · `red` evidence exists and currently fails · `ok` passes · `n/a`

Runs (build jail, FreeBSD 15.1): `cd conformance && cargo test --release --test assumptions` (A1–A16),
`cargo test --release --test pq_assumptions` (A17–A21, post-quantum sizes; 5/5 on 2026-12-22),
`cargo test --release --test boundary` (M/S/E/K; builds libnbtls.a via `zig build --release=safe`), and the
same boundary suite again with `NBTLS_DRIVER=kqueue` (edge-triggered waiting, S10).
State 2026-12-11: boundary 23/23 under poll and kqueue (3 repeated runs each, 8 threads), assumptions 11/11,
model 4/4 (`cd model && cargo test --release`), `zig build test` 2/2. Earlier: skeleton → 3 ok / 17 red.
The model run found one real defect (M6: early-return paths left the caller's errors on the queue); fixed.

| ID | property (short) | evidence (planned) | status |
|---|---|---|---|
| M1 | nbtls_new takes its own ref, never touches caller's ref; failure = no change | conf `m1_*`; model `m1_new_failure_paths_change_nothing` (has BIO, bad fd, up_ref/set_fd failure, null, bad role/flags) | ok |
| M2 | fd never closed / flags untouched | conf `m2_fd_untouched` | ok |
| M3 | nbtls_read bounds, out_n only on OK | conf `m3_read_bounds`; model (out_n untouched unless OK) | ok |
| M4 | nbtls_write bounds | conf (guarded read-only mapping): —; model: —; rt: `n <= chunk` assert (ReleaseSafe) | — |
| M5 | nbtls_free(NULL), frees all | conf `m5_free_null_is_noop` | ok |
| M6 | error queue clean on return | conf `m6_error_queue_clean`; model `m6_metadata_queries_clear_error_queue` and every modeled I/O call (no I/O with a dirty queue, empty on return, incl. early returns) | ok |
| M7 | nbtls_last_error bounds / NUL | conf `m7_last_error_bounds` | ok |
| S1 | handshake → ESTABLISHED | conf `s1_handshake_and_echo` | ok |
| S2 | MISUSE before ESTABLISHED, no I/O | conf `s2_misuse_before_handshake`; model | ok |
| S3 | FAILED is sticky, no I/O | model (sticky FAILED, no I/O after ERROR) | ok |
| S4 | EOF/TRUNCATED sticky on read | conf `s4_eof_sticky`; model | ok |
| S5 | WANT_* in any direction, retry continues | conf `s5_bulk_tiny_buffers`, `s5_key_update_during_read`; model: — | ok |
| S6 | write len 0 / partial / exactly once | conf `s5_bulk_*`, `s6_s7_zero_length`, `s6_write_progress_is_bounded`; model (out_n = OpenSSL n incl. partial, chunk = min(len, 64 KiB); 16 KiB with the spill, `w1_spill_wbio`) | ok |
| S7 | read len 0 / never OK+0 | conf `s6_s7_zero_length`, `read_exact` asserts never OK+0 | ok |
| S8 | shutdown sends close_notify, WANT_WRITE while blocked, idempotent | conf `s8_shutdown`, `s8_shutdown_refused_while_write_pending`; model (0/1/WANT_READ → OK, pending → MISUSE, peer gone, idempotent) | ok |
| S10 | WANT_* only after EAGAIN → safe for edge-triggered waiters | conf: whole boundary suite under `NBTLS_DRIVER=kqueue` (EV_CLEAR, tokio-style cached readiness) | ok |
| S11 | WANT_* names every event that allows progress | conf `s11_read_while_write_blocked` (peer reads only after we have), `w1_pha_answer_peer_waits` (peer sends only after it has our answer), order fixed, poll + kqueue; model `w1_read_with_held_bytes_wants_either`; nbtls-rs `s11_read_wakes_for_data_while_a_write_is_blocked`, `split_reader_leaves_the_writer_its_wakeup` | ok |
| W1 | TLS 1.3: spill wbio after the handshake, OpenSSL never has a write pending; KeyUpdate answers safe during a pending write | conf `w1_keyupdate_while_write_pending` (two update_requested while a write is blocked: fails with the socket BIO, A15; passes now), `o2_concurrent_calls_are_refused`, whole boundary suite poll + kqueue; model `w1_spill_wbio` (installed iff TLS 1.3 and no KTLS TX, chunk 16 KiB); `nbtls_read` with bytes held → WANT_EITHER: model `w1_read_with_held_bytes_wants_either`, conf `w1_pha_answer_peer_waits` (peer sends only the CertificateRequest and waits for the answer: hung before, EC and an SLH-DSA-SHA2-256f chain) | ok |
| W2 | chunk FIFO, held only while non-empty (W2a); classes by `SSL_get_state` (W2b); ordinary ≤ 32,029, answer ≤ 16,865,496, one answer at a time, contiguous; refused → ENOBUFS before allocating (W2c) | model `w2_ordinary_limit`, `w2_answer_limit` (both limits at the boundary byte, COMP_CERT), `w2_one_answer_at_a_time` (second answer with / without a KeyUpdate between, partial and full drain, one Certificate in several writes, interleaving refused), `w2_fifo_keeps_order` (200 × 50 random writes and socket room around 16 KiB: every byte once, in order); mutation 6/6 (no new-answer rule, no contiguity, answer limit +1, ordinary counting answer bytes, head offset not reset, held answer ignoring drained bytes); conf `w2_pha_answer_with_full_socket` (EC … ML-DSA-87/SLH-DSA-SHA2-256f with the path full: read OK, peer gets every byte; ML-DSA-87/SLH-DSA-256s failed with ENOBUFS before), `s5_bulk_tiny_buffers`, `w1_keyupdate_while_write_pending`, poll + kqueue; sizing A17–A21; idle cost: nbtls-rs `load_concurrent_echo` (1000 idle TLS 1.3 pairs 96.0 KiB/pair after the revision, 95.2 before; peak mbuf zone 3.7 %); full ci.sh 2026-12-22 (max 755 mbufs in use, watched every 50 ms) | ok |
| G1/G2 | negotiated group as IANA codepoint; registry name | model `g1_g2_group_mapping` (every NID of A22, unknown \| codepoint, unlisted, none, no I/O, M6); conf `g1_g2_negotiated_group` (9 groups vs an OpenSSL peer incl. TLS 1.2, 0 before the handshake, NULL session, unlisted names), `quic_boundary` (QG1, both qsessions); oracle: nbtls's codepoint and name = rustls's for all 6 groups, TCP and QUIC; assume A22; nbtls-rs `TlsStream::group`, `quic::Session::group`, nbtls-quinn `HandshakeData::group` | ok |
| W3 | spill BIO owned by the SSL; nbtls_free restores the socket wbio when the spill is empty | model `w1_spill_wbio` (restored / freed on free); audit | partial |
| O6 | try-first: buffered plaintext is returned without socket readiness | conf `o6_buffered_plaintext_without_readiness` | ok |
| S9 | termination / progress | model (each call does 0 or 1 OpenSSL I/O, as the spec says); conf `s6_write_progress_is_bounded`; soak: — | partial |
| E1 | status mapping table | model (every row incl. EPIPE, SYSCALL+0 with/without queue, EAGAIN/EINTR by direction, unknown); conf (FIN/RST/ZERO_RETURN) | ok |
| E2 | truncation ≠ EOF | conf `e2_truncated_fin`, `e2_truncated_rst` | ok |
| E3 | last_error / last_errno | conf `e2_truncated_rst`, `m7_last_error_bounds`; model `e3_last_error` | ok |
| K1 | NBTLS_F_KTLS controls offload | conf `k_ktls_one_sided` | ok |
| K2 | nbtls_ktls reports BIO state | conf `k_ktls_one_sided` | ok |
| K3 | stream identical with/without KTLS (no rekey) | conf `k_ktls_one_sided` (8 MiB each way with NBTLS_F_KTLS) | ok |
| K6 | NBTLS_F_KTLS_TLS12: TLS 1.3 → no KTLS + KeyUpdate OK; TLS 1.2 → KTLS tx+rx; renegotiation refused | model `k1_k6_ktls_mode_configuration`, `k6_gate_decision_table` (every msg type × version × direction × role); conf `k6_ktls_only_for_tls12` (both roles, both KeyUpdate kinds, 8 MiB each way under TLS 1.2, poll + kqueue) | ok |
| A13 | ServerHello msg-callback gate works (info callback is too early) | assume `a13_ktls_gated_to_tls12` | ok |
| A14 | TX-only KTLS: survives update_not_requested only (informational) | assume `a14_ktls_tx_only_server` | ok |
| K4 | KTLS + KeyUpdate → prompt NBTLS_ERROR, no hang; renegotiation declined | conf `k4_key_update_with_ktls_is_fatal_not_hanging` (both roles × both kinds, poll + kqueue), `tls12_renegotiation_observe` | ok (limit pinned) |
| S5 (rekey) | KeyUpdate without KTLS: both kinds, nbtls as server and client, 20 rounds, data both ways | conf `s5_key_update_matrix_userland`, `s5_key_update_during_read` (poll + kqueue) | ok |
| A1 | SSL_set_fd is BIO_NOCLOSE | assume `a1_set_fd_is_noclose` | ok |
| A2 | *_ex return convention | assume `a2_ex_return_convention` | ok |
| A3 | partial mode: fresh call returns after ≥1 record; retry continues; full without the mode | assume `a3_partial_write` (64K: 16384/4MiB; 8K retry path: 4MiB) | ok |
| A4 | moving buffer only with the mode (else bad write retry) | assume `a4_moving_write_buffer` | ok |
| A5 | FIN → SSL_ERROR_SSL "unexpected eof"; IGNORE_UNEXPECTED_EOF → ZERO_RETURN; RST → SYSCALL/ECONNRESET | assume `a5_peer_close_without_close_notify` | ok |
| A6a | clean SSL_shutdown → 0, peer sees ZERO_RETURN | assume `a6a_shutdown_clean` | ok |
| A6b | shutdown with a pending write strands close_notify | assume `a6b_shutdown_with_pending_write_strands_close_notify` | ok |
| A7 | KTLS on after handshake (one-sided), data intact | assume `a7_ktls_after_handshake` | ok |
| A8 | error queue per thread | assume `a8_error_queue_per_thread` | ok |
| A9 | SSL_up_ref / SSL_free refcount, either order | assume `a9_up_ref_is_refcount` | ok |
| A11 | WANT_READ only after EAGAIN (FIONREAD == 0) | assume `a11_want_read_means_socket_empty` | ok |
| A12 | one-sided KTLS + KeyUpdate fails; userland works | assume `a12_key_update_with_ktls` (8 cases) | ok |
| A15 | lazy KeyUpdate answer; a second request during a pending app write → SSL_read "bad length" (rec_layer_s3.c:301) | conf `w1_keyupdate_while_write_pending` run against the socket-BIO build (error site via `ERR_peek_error_all`) | ok (observed) |
| A16 | ERR_peek_error() == 0 ⇒ nothing in the queue to clear (nbtls skips ERR_clear_error, ~100 ns) | assume `a16_peek_zero_means_nothing_to_clear` (one error, 40-error ring wrap, clear, mark/pop on empty queue, code-0 entry) | ok |
| A10 | WANT_READ from SSL_shutdown (no write pending) = close_notify on the wire | — (open) | — |
| O2/O4 | Rust binding enforces by type (Send + !Sync, only &SslRef) | `bindings/rust`: static assertions (Send, !Sync) at compile time; audit: only `&SslRef` is exposed | ok |
| O3 (binding) | tokio adapter keeps O3 although AsyncWrite callers may change buffers after Pending | `bindings/rust/tests/tokio.rs` `o3_new_buffer_after_pending` (thousands of Pending, byte-exact) | ok |
| L1 | PR 296498 | conf test marked expected-fail on affected kernels | — |

## QUIC (`-Dquic`, CONTRACT-quic.md)

Runs: `zig build test -Dquic` (unit), `cargo test --test quic_assumptions` (QA*, real libssl, no nbtls),
`NBTLS_ZIG_ARGS=-Dquic cargo test --test quic_boundary` (nbtls ↔ nbtls), and in `oracle/`
`... --test quic_interop` (nbtls ↔ rustls `quic` on aws-lc-rs) and `... --test quic_fuzz`. All in ci.sh.
State 2026-12-22 (FreeBSD 15.1, libssl 3.5.9): unit 8/8, assumptions 12/12, boundary 12/12, interop 7/7,
fuzz 2/2.

| ID | property (short) | evidence | status |
|---|---|---|---|
| B1/B2/B3 | `-Dquic` only adds; features bit, `.pc` `quic=`, ABI version | conf `b1_b2_features`; build check (non-quic build: no header, no `nbtls_quic_*` symbols, `quic=no`) | ok |
| QM1 | preconditions checked before any change | conf `qm1_preconditions` | ok |
| QM3 | provide / output bounds | conf `qs3_qm3_provide_rules` | ok |
| QM4 | key material in dedicated allocations, wiped on retirement | unit `live key allocations do not move when other keys are retired`; audit | ok |
| QM6 | error queue clean on return | conf `qm6_metadata_and_drains_clear_error_queue` | ok |
| QM5 | qsession is the only owned object; caller's SSL safe after free | conf `qm5_caller_ref_after_free` | ok |
| QS1/QS2 | pull model; keys before CRYPTO | conf `qs2_keys_before_crypto`, `qs_handshake_suites_by_groups`; interop (both roles) | ok |
| QS3 | provide only at the current read level | conf `qs3_qm3_provide_rules` | ok |
| QS4 | post-handshake (tickets) | conf `qs4_tickets`; interop (tickets nbtls→rustls and rustls→nbtls) | ok |
| QS5 | alert, sticky FAILED | conf `qs5_alert_and_failed_state`; interop `interop_wrong_certificate_fails_cleanly` (peer side) | ok |
| QS6 | no 0-RTT keys | conf `qs_handshake_suites_by_groups`; interop `check_keys` | ok |
| QS7 | transport parameters both ways | conf `qs_handshake_suites_by_groups`, `qs7_empty_transport_params`; interop (both roles) | ok |
| QK1–QK3 | key ids; stale / foreign / retired → MISUSE | conf `qk3_stale_and_foreign_ids` | ok |
| QK2 | seal / open / HP interoperable, forgeries refused | unit (RFC 9001 A.1, A.4, A.5); conf `qs_handshake_suites_by_groups` (`cross`); interop: every level, every suite, both roles | ok |
| QK2 (contexts) | per-key EVP contexts (made when the key is issued, freed when retired) = the one-shot primitives; usable after a forgery | unit `keyed contexts = one-shot primitives; usable after a forgery (QK2)` (3 suites × pn {0, 1, 654360564, 2^62−1} × len {0, 1, 17, 1200}, forged then genuine open, HP masks equal); interop / boundary as QK2 | ok |
| QK5 | key update | conf `qk5_key_update`; interop (generations 1–3 vs rustls) | ok |
| QK6 | Initial keys, `initial_open`, Retry | unit (A.1); conf `qk6_initial_open`; interop `initial_open_on_rustls_packets` | ok |
| QK7 | Initial protection without a qsession | interop `qk7_standalone_initial_vs_rustls` (both senders × DCID 0..=20 × both directions vs rustls, = `set_initial` keys, DCID-sensitivity, MISUSE) | ok |
| QX1/QX2 | suite filter keeps order; groups unrestricted; HRR | conf `qs_handshake_suites_by_groups` (3 suites × X25519 / X25519MLKEM768 / SecP384r1MLKEM1024), `qx2_hello_retry`; oracle `quic_groups_by_signatures`, `quic_defaults_and_hello_retry` (see "Oracle") | ok |
| QX3 | signature algorithms are the caller's; nbtls carries the bytes | oracle `quic_groups_by_signatures` (EC, ML-DSA-44/65/87 chains, mutual authentication, each side verifying the other) | ok |
| QA1–QA13 | OpenSSL third-party QUIC API assumptions | assume `qa1_*` … `qa13_*` | ok |
| — | independent peer catches self-consistent bugs | mutation check (2026-12-15, then with ring as the peer's crypto): wrong "quic ku" label, AES-256 HP key cut to 16 B — boundary passes, interop fails (both) | ok (2 mutations) |
| — | ML-KEM groups and ML-DSA certificates against an independent peer | oracle (rustls + aws-lc-rs), TCP and QUIC, see "Oracle" | ok |
| QK6 (untrusted) | `initial_open` on hostile input: bounds, results, MISUSE leaves pkt, OK iff intact | fuzz `qk6_initial_open_fuzz` (100k structured cases from rustls-built Initials, guards, ReleaseSafe; mutation check 2/2), `qk6_retry_verify_fuzz`; coverage-guided: — | ok (structured) |

## Oracle (`oracle/`, rustls + aws-lc-rs)

The oracle is an implementation that shares no code with OpenSSL: rustls (its own TLS 1.3 state machine,
key schedule, QUIC packet protection) on aws-lc crypto (its own ML-KEM and ML-DSA). No ring anywhere
(removed 2026-12-22, also from nbtls-quinn's tests). nbtls is used through its C headers only; the test
helpers are conformance's (`tests/common`, the ABI declarations and the readiness driver). Every verdict is
the oracle's view of the connection, and nbtls's own SSL (read-only, O4) must agree with it:

- the group the oracle negotiated (`negotiated_key_exchange_group`) = the group OpenSSL reports
  (`SSL_get0_group_name`): a post-quantum configuration that silently fell back would fail here;
- whether the oracle saw a HelloRetryRequest (`handshake_kind`);
- the chain the oracle verified (webpki, signatures in aws-lc: ML-DSA verified independently of OpenSSL), and
  the nbtls side verifying the oracle's chain (OpenSSL, `X509_V_OK`, host name);
- TCP: the bytes received (64 KiB echo across two oracle KeyUpdates, W1) and how the stream ended (the
  oracle reads close_notify after `nbtls_shutdown`; nbtls reads `NBTLS_EOF` after the oracle's close_notify,
  `NBTLS_TRUNCATED` when the oracle drops TCP, E2);
- QUIC: every level's packets cross-protected (one implementation seals, the other opens), 1-RTT, key update.

Matrix: groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, X25519 (control)
× certificate keys EC, ML-DSA-44, ML-DSA-65, ML-DSA-87 (leaf and CA) × nbtls as server and as client, mutual
authentication; both sides' defaults (they agree on X25519MLKEM768 unconfigured); HelloRetryRequest both
ways (client's first share X25519, server only SecP384r1MLKEM1024). Negative checks: a chain under a CA the
oracle does not trust is refused by it (`InvalidCertificate(BadSignature)`, nbtls ERROR); with no common
group the handshake fails on both sides (no silent fallback).

State 2026-12-22 (FreeBSD 15.1, libssl 3.5.9, rustls 0.23.49, aws-lc-rs 1.20): TCP `tcp_interop` 5/5 (54
connections + 2 refusals), QUIC `quic_interop` 7/7 (52 PQ connections + the earlier interop tests),
`quic_fuzz` 2/2. Budget on the FreeBSD test host: connections run one after another per test, each with at most
2 × 64 KiB in flight in records of up to 16 KiB (no tiny records, cf. A21).

Not covered by the oracle: post-handshake authentication (rustls has none; W2 against OpenSSL peers),
TLS 1.2 (no post-quantum groups), KTLS.

## Interop matrix (conf)

| nbtls side | peer | KTLS (nbtls / peer) |
|---|---|---|
| server, client | OpenSSL userland (Rust `openssl`) | off/off, on/off |
| server | curl | on/off |
| server, client | nbtls | off/off, on/off, off/on, (on/on: L1) |

## Packaging (consumer view)

| check | how | status |
|---|---|---|
| plain install contains only lib, header, .pc | `zig build --prefix X` → `lib/libnbtls.a`, `include/nbtls.h`, `lib/pkgconfig/nbtls.pc` (model lib only via `zig build model`) | ok |
| a plain C program links with pkg-config alone | `cc app.c $(pkg-config --cflags --libs nbtls)` (no -lpthread needed: custom panic handler keeps std.Io / Io.Threaded out; `nm` shows 0 pthread refs) | ok |
| example against real servers | `https_get www.freebsd.org` (EOF via close_notify), `www.google.com` (reports truncation: server closes without close_notify) | ok |
| Rust binding finds the library | `nbtls-rs` tests via pkg-config only, and via `../nbtls` source build | ok |

## S8 shutdown matrix

`conformance` `s8_shutdown_matrix`: role (server/client) × {TLS 1.3, TLS 1.2, TLS 1.2 + KTLS} × peer end
(alive, close_notify, close_notify + close, FIN, RST) × prior call (none, read to end, write), 84 cases, repeated.
Observed before the S8 change (10 reps, FreeBSD and Linux): after a read-side TRUNCATED, shutdown returned ERROR
("shutdown while in init": OpenSSL is in its fatal state after "unexpected eof") or TRUNCATED depending on OS, role
and timing; a second call after TRUNCATED returned OK; with a peer gone but not yet noticed, OK on FreeBSD and
TRUNCATED on Linux (TCP timing). Now asserted: final status OK or TRUNCATED, sticky, never ERROR; TRUNCATED after a
TRUNCATED read/write. `s8_half_close_peer_gets_alert`: a half-closed peer still receiving gets OpenSSL's fatal
alert (decode_error) on the FIN, so no close_notify is lost. KTLS rows behave like userland ones.
Mutations of the change (5) are all caught by `model`; 2 also by the matrix.

## O2: overlapping calls

- `model` `o2_overlapping_calls_are_refused`: the scripted OpenSSL re-enters nbtls from inside the I/O of each
  call kind (a deterministic stand-in for a second thread); every nbtls function must refuse (MISUSE / 0 / "")
  with no I/O and no state change, and the outer call then completes per the spec.
- `model` `o2_free_in_use_aborts`: `nbtls_free` from inside a call aborts (SIGABRT, message), checked in a child
  process.
- `conformance` `o2_concurrent_calls_are_refused`: a reader and a writer thread on one session, 8 MiB echoed,
  the peer requesting a KeyUpdate every 8 records. Linux, 20 runs each: without the check 6 broke (write
  TRUNCATED ×4, ERROR ×1, SIGSEGV ×1); with it 20/20 intact, with thousands of refused overlaps per run.
  (A first version of this test closed the peer with unread data, so its RST discarded echo data: that
  inflated the "before" failures; fixed before the numbers above.)
- `conformance` `o3_read_while_write_pending_*`: full-duplex use from one thread (read while a write is pending,
  then retry it), TLS 1.3 with/without peer KeyUpdate, TLS 1.2, TLS 1.2 + KTLS; poll and kqueue.
- Mutations (4): no refusal, flag never released, free unchecked, refused last_error leaving the buffer: all
  caught by `model` (the second aborts the test process at the first free).

## Portability

| check | FreeBSD 15.1 arm64 | Debian 13 / Linux 6.12 arm64 (no `tls` module) |
|---|---|---|
| library, example, C consumer | ok | ok (example needed `_POSIX_C_SOURCE` for glibc) |
| zig test / model | 2/2, 6/6 | 2/2, 6/6 |
| assumptions | 14/14 | 13/13 (A13, A14 skipped: no KTLS; A12 userland half only) |
| boundary poll / kqueue | 27/27, 27/27 | 24/24 (KTLS cases are FreeBSD-only), kqueue n/a |
| nbtls-rs | 4/4 | 4/4 |

Finding: after a peer RST, Linux reports `EPIPE` where FreeBSD reports `ECONNRESET` (the TLS 1.3 server's lazy
NewSessionTicket write hits the reset socket first). E1 already maps both to `TRUNCATED`; the e2 test had pinned
the FreeBSD value and now accepts either.

## Performance and load (not in CI; FreeBSD 15.1 arm64 VM, 4 vCPU, 1 GB)

All `#[ignore]`, run one at a time. `conformance/tests/quic_perf.rs`: packet protection, standalone Initial,
handshake, many sessions, key-update churn. nbtls-rs `tests/load.rs`: concurrent echo, bulk, churn.
nbtls-quinn `tests/load.rs`: bulk, concurrent (vs rustls). The two binding suites check their plan against the
host's mbuf limits first and exit as soon as a kernel mbuf zone passes half full (`tests/guard`): on this
host a full zone stops the network stack, and that has needed resets.

State 2026-12-16:
- QUIC seal+hp, AES-128, 1200 B: 911 → 249 ns; 40 B: 867 → 104 ns (keyed EVP contexts; A16). Initial
  seal+hp 9.5 → 6.8 µs (HKDF-bound). Per pair of qsessions +4 KiB for the contexts.
- TLS idle cost per connection pair: 167.9 → 95.2 KiB (W2, buffer only while non-empty).
- nbtls-rs: 1000 concurrent connections, 0 failed; churn 20,000 and 60,000 connections: fds constant, RSS
  +4.0 / +1.2 MiB (no growth with count). Found by these runs: a lost wakeup in the tokio adapter (fixed
  there; deterministic test `tests/readiness.rs`).
- Timings drift on this VM by up to 2× between runs (later the same day): compare within a run only.

## Not covered yet

- M4 (nbtls_write reads only buf[0..len)): no guarded read-only-mapping test yet.
- S9 soak (long-running), fuzzing (peer bytes / call sequences beyond the model alphabet).
- Model alphabet limits: one OpenSSL outcome per call; read lens {0, 16}; write lens {0, 16, 100000}.
