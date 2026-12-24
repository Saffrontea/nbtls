# nbtls contract — QUIC (DRAFT, build option `-Dquic`)

Status: **draft; implemented** (`src/quic.zig`, `abi/nbtls_sys_quic.{h,c}`, `include/nbtls_quic.h`), verified as
listed under "Verification" below. When agreed, this becomes a section of
`CONTRACT.md` (or stays a separate file referenced from it) and gets rows in `VERIFICATION.md`.

Scope: the TLS 1.3 handshake for a QUIC connection (RFC 9001) on top of OpenSSL ≥ 3.5's third-party QUIC
API (`SSL_set_quic_tls_cbs`), plus QUIC packet protection (AEAD and header protection) with keys derived
inside nbtls. nbtls does **not** implement QUIC itself (packets, frames, CRYPTO reassembly, loss recovery,
transport parameters' encoding): that is the caller's QUIC stack. Like the socket API, nbtls performs no
waiting and no I/O of its own; unlike it, there is no fd: CRYPTO bytes are passed in and out as memory.

The same rules as the rest of nbtls apply: `include/nbtls_quic.h` is the trust boundary; this document is the
specification verification is done against; the implementation (Zig) and the conformance suite (Rust,
through the C header only) are written separately from it. Verification does not use nbtls-rs or any QUIC
library built on nbtls.

Terms: *qsession* = one `nbtls_quic`; *key id* = a `nbtls_quic_key_id` naming one key inside a qsession (QK1);
*level* = encryption level
(`NBTLS_QUIC_INITIAL`, `_EARLY`, `_HANDSHAKE`, `_APPLICATION`, numerically equal to OpenSSL's
`OSSL_RECORD_PROTECTION_LEVEL_*`); *drive call* = `nbtls_quic_handshake`.

## Build and discovery

- **B1** Without `-Dquic` the library, header set, symbols and OpenSSL requirement are exactly those of the
  socket-only build. With `-Dquic`, `include/nbtls_quic.h` is installed, the `nbtls_quic_*` symbols exist, and
  OpenSSL ≥ 3.5 is required at build time.
- **B2** `nbtls_features()` (present in both builds) returns a bit set; `NBTLS_FEATURE_QUIC` is set iff the
  library was built with `-Dquic`. `nbtls.pc` carries the same fact (`quic=yes|no`) so build tools can check
  before linking.
- **B3** `NBTLS_QUIC_ABI_VERSION` / `nbtls_quic_abi_version()` version the QUIC surface independently of
  `NBTLS_ABI_VERSION`.

## Model of operation (pull, no caller callbacks)

nbtls installs OpenSSL's QUIC callbacks itself and keeps their results in the qsession. The caller never
receives a callback; it

1. hands in CRYPTO bytes it received, in order, per level (`nbtls_quic_provide`),
2. calls the drive call,
3. pulls what became available: new keys (`nbtls_quic_take_key`) and CRYPTO bytes to send
   (`nbtls_quic_take_crypto`), until both report nothing,

and repeats when more CRYPTO data arrives. This keeps the socket API's rule "nbtls reports, the caller acts":
no reentrancy into the caller, and every OpenSSL callback runs inside a drive call.

## Caller obligations

- **QO1** `ssl` passed to `nbtls_quic_new` is a TLS (not OpenSSL-QUIC) `SSL` with no BIO and no handshake
  started. The caller configures it beforehand (certificates, verification, ALPN, SNI, servername
  callback).
- **QO2** = O2: one thread at a time per qsession; overlapping calls are refused with `NBTLS_MISUSE`
  (introspection: 0), `nbtls_quic_free` of a qsession in use aborts. Packet protection goes through the
  qsession (QK2), so it falls under the same rule; there is no second kind of object to share.
- **QO3** Transport parameters are set (`nbtls_quic_set_transport_params`) before the first drive call.
- **QO4** = O4 for the caller's `SSL` reference: read-only queries only until `nbtls_quic_free` (ALPN,
  `SSL_get_servername`, peer certificate, verify result, `SSL_export_keying_material`).
- **QO5** `nbtls_quic_provide` receives each level's CRYPTO stream contiguously, in order, without gaps or
  duplicates (reassembly is the caller's job), and only at the qsession's current read level (QS3).
- **QO6** = O5: buffers are valid for the stated length for the duration of the call; nbtls keeps no pointer
  to caller memory after a call returns.

## Memory, ownership and secrets

- **QM1** `nbtls_quic_new` never consumes the caller's reference (as M1): on success it holds its own
  (`SSL_up_ref`) and configures the shared `SSL`: QUIC callbacks (`SSL_set_quic_tls_cbs`, which also sets
  minimum version TLS 1.3 and clears middlebox compatibility), accept/connect state, and the TLS 1.3 cipher
  suites filtered per QX1. Key exchange groups and signature algorithms are left as the caller set them (QX2).
  0-RTT stays disabled (QS6). The role (accept/connect state) is set **before** the callbacks, because
  OpenSSL reads it at that moment (QA12). Preconditions (TLS `SSL`, no BIO, handshake not started, at least one
  usable suite) are checked before anything is changed: failing one returns NULL with nothing changed.
  A failure inside OpenSSL after that point (allocation) returns NULL too, but the `SSL` may then be
  partially configured (OpenSSL keeps callbacks registered before the failure, QA9): the caller must discard
  that `SSL`.
- **QM2** nbtls copies everything it keeps: provided CRYPTO bytes, transport parameters, CRYPTO bytes OpenSSL
  gives to `crypto_send`. Two of these are pointed to by OpenSSL and must not move while it may read them:
  the transport parameters (OpenSSL keeps nbtls's pointer, not a copy, until they are sent: QA5) and the
  record handed out by `crypto_recv_rcd` until its `release_rcd` (QA6). nbtls keeps both in storage that
  later provides never reallocate, even though today's OpenSSL always releases within the same drive call.
- **QM3** Buffer limits: pending provided bytes per qsession ≤ `NBTLS_QUIC_MAX_PENDING_IN` (64 KiB);
  pending outgoing CRYPTO bytes ≤ `NBTLS_QUIC_MAX_PENDING_OUT` (256 KiB). A provide beyond the limit fails with
  `NBTLS_QUIC_BUFFER_EXCEEDED` and changes nothing (the caller maps it to QUIC `CRYPTO_BUFFER_EXCEEDED`); output
  beyond the limit makes the drive call fail (`NBTLS_ERROR`, QS5).
- **QM4** Secrets and keys never cross the ABI, as values or as pointers. A traffic secret given to
  `yield_secret` is turned into a key inside the callback; nbtls's copies of secrets and derived key material
  are wiped (explicit zeroing, not optimisable away) when the key is retired (QK4) and when the qsession is
  freed. OpenSSL's own copies are outside this guarantee.
- **QM5** The qsession is the only object the caller owns: no function returns any other allocation (keys
  are named by id, QK1; standalone functions allocate nothing, QK6). `nbtls_quic_free(NULL)` is a no-op;
  `nbtls_quic_free` releases everything, all keys included. So the only use-after-free a caller can commit is
  using a freed qsession, the same single obligation as O4 for the socket API.
  The caller's own `SSL` reference stays safe after `nbtls_quic_free`: OpenSSL's callbacks point to a small
  link object owned by the `SSL` (ex_data, freed with it), which also holds what OpenSSL may still point to
  (transport parameters, an outstanding record). After the free, the callbacks report failure, so OpenSSL I/O
  on the caller's reference fails instead of touching freed memory.
- **QM6** = M6 (error queue empty on return), M7 (`nbtls_quic_last_error` bounds).

## State machine

States: `NEW → HANDSHAKING → ESTABLISHED`, terminal `FAILED`.

- **QS1** The first drive call starts the handshake (client: produces the ClientHello at `INITIAL`). The drive
  call returns `NBTLS_OK` once the handshake is complete and all provided bytes are consumed;
  `NBTLS_QUIC_WANT_DATA` when OpenSSL needs more CRYPTO bytes than were provided. Neither is an error; the
  caller may pull in both cases.
- **QS2** Ordering of what the caller pulls: for every level, the **write key of that level is available
  from `nbtls_quic_take_key` before any CRYPTO byte of that level is returned** by `nbtls_quic_take_crypto`
  (so the caller can always protect what it is about to send). `nbtls_quic_take_crypto` returns bytes in the
  order OpenSSL produced them, each chunk tagged with its level, never mixing levels in one chunk. Keys are
  returned in the order they were established. Enforced: `nbtls_quic_take_crypto` returns `NBTLS_QUIC_MISUSE`
  while keys are waiting in `nbtls_quic_take_key`.
- **QS3** Current read level = `INITIAL` until the read key of a higher level was established, then that
  level. `nbtls_quic_provide` at another level returns `NBTLS_MISUSE` and consumes nothing (data at a
  lower level after the switch is a peer protocol violation the caller detects; at a higher one the caller
  cannot have decrypted it yet).
- **QS4** After ESTABLISHED, the caller keeps providing `APPLICATION`-level CRYPTO bytes (e.g.
  NewSessionTicket) and calling the drive call, which then processes them (`SSL_read_ex` with length 0, as
  OpenSSL requires; QA8: it returns `SSL_ERROR_WANT_READ` after consuming everything, which nbtls reports as
  `NBTLS_OK`).
- **QS5** `NBTLS_ERROR` from a drive call makes the qsession FAILED (sticky, no OpenSSL calls afterwards, as
  S3). If OpenSSL raised an alert, `nbtls_quic_alert` returns it (`0..255`, else `-1`); the caller sends QUIC
  `CONNECTION_CLOSE` with error code `0x0100 + alert` (RFC 9001 §4.8). Packet protection keeps working with the
  keys that exist (QK3), so the close can be protected; FAILED blocks only TLS processing.
- **QS6** 0-RTT is not supported in this version: `EARLY` keys are never produced, early data is never
  accepted or offered.
- **QS7** Peer transport parameters: `nbtls_quic_peer_transport_params` copies them out once received
  (`NBTLS_OK`), `NBTLS_QUIC_WANT_DATA` before that. They are opaque to nbtls.
- **QS8** Every call terminates without waiting; a drive call makes progress on whatever was provided.

## Keys and packet protection

A key is one direction at one level and one key phase: AEAD key + IV + header-protection key, for the
negotiated suite. Keys live only inside the qsession.

- **QK1** `nbtls_quic_take_key` reports a new key as a `nbtls_quic_key_id`: an opaque 64-bit value that
  encodes the qsession's number, a per-qsession serial, level and direction. Ids are never reused within a
  qsession. The value 0 is never a valid id. An id of another qsession is recognised as foreign unless 2^32
  qsessions were created between the two (the qsession number wraps).
- **QK2** All packet protection takes `(qsession, key id)`:
  - `nbtls_quic_seal(q, id, pn, hdr, hdr_len, payload, len, tag)` encrypts `payload[0..len)` in place with
    nonce `IV xor pn` (RFC 9001 §5.3) and `hdr` as associated data and writes the 16-byte tag; deterministic
    for the same inputs.
  - `nbtls_quic_open(q, id, pn, hdr, hdr_len, buf, len, &out_len)` decrypts `buf[0..len)` (ciphertext then
    tag) in place. Authentication failure returns `NBTLS_QUIC_AUTH_FAILED`; `buf` is then unspecified within
    bounds and the key is unchanged and usable (a forged packet must not kill the connection).
  - `nbtls_quic_hp_mask(q, id, sample[16], mask[5])`: header-protection mask (AES-ECB or ChaCha20 per suite,
    RFC 9001 §5.4).
  - `nbtls_quic_get_key_info(q, id, &info)`: suite, level, direction, generation, tag length (16), AEAD
    confidentiality / integrity limits (RFC 9001 §6.6).
  - Implementation note (no interface change): each key holds its own OpenSSL cipher contexts, made when the
    key is issued (the AEAD key bytes then live only inside them) and freed when it is retired. The ciphers
    and the HKDF are fetched from OpenSSL once per process: a provider configuration changed after the
    first QUIC key is not seen.
- **QK3** A call with an id that is not live in this qsession (never issued, retired, or from another
  qsession) returns `NBTLS_MISUSE` and touches no buffer. Stale ids are therefore detected, never undefined.
  Keys stay usable in FAILED (QS5) until `nbtls_quic_free`.
- **QK4** `nbtls_quic_retire(q, id)` wipes the key (QM4); later use of `id` is QK3. Retiring an already
  retired id is `NBTLS_MISUSE`. When to retire (old Initial / Handshake keys, previous key phase) is the
  caller's decision (RFC 9001 §4.9, §6.1).
- **QK5** `nbtls_quic_key_update(q, id, &next_id)` derives the next key phase of the same direction from
  `id`: packet key and IV via `HKDF-Expand-Label(secret, "quic ku")`, header-protection key unchanged
  (RFC 9001 §6). Only for `APPLICATION` keys; `id` stays live.
- **QK6** Initial keys: `nbtls_quic_set_initial(q, version, dcid, dcid_len, &tx_id, &rx_id)` derives them in the
  qsession (RFC 9001 §5.2); calling it again (after Retry: new DCID) issues new ids and retires the previous
  Initial ids. Standalone, without a qsession and allocating nothing:
  - `nbtls_quic_initial_open(version, dcid, dcid_len, sender, pkt, len, &info)`: removes header protection
    from the first packet in `pkt[0..len)` (an Initial; coalesced packets may follow) and decrypts its payload
    in place (for observers such as a gateway reading a ClientHello). `dcid` NULL: the DCID is taken from the
    packet (a client's first Initial). `pkt` is untrusted input:
    - it reads and writes only `pkt[0..len)`, keeps no state and allocates nothing;
    - result `NBTLS_QUIC_OK`, `NBTLS_QUIC_AUTH_FAILED` or `NBTLS_QUIC_MISUSE` (not an Initial of `version`,
      malformed, lengths beyond `len`, `dcid_len` > 20, unknown version); `NBTLS_QUIC_ERROR` only if OpenSSL
      itself fails;
    - `MISUSE`: `pkt` unchanged. `AUTH_FAILED`: the bytes of that packet are unspecified (header protection
      was removed), the bytes after it unchanged. `info` is written only on `OK`;
    - `OK`: `info.payload_off + info.payload_len + 16 == info.packet_len <= len`, `1 <= info.pn_len <= 4`,
      `info.pn` the truncated packet number; only when the packet's bytes are exactly what the sender sealed
      (any change within `[0, packet_len)`, the header included, gives `AUTH_FAILED` or `MISUSE`);
  - `nbtls_quic_retry_tag(version, odcid, odcid_len, pkt, len, tag)` / `nbtls_quic_retry_verify(...)`
    (RFC 9001 §5.8).
  Supported versions: QUIC v1 (`0x00000001`); others return `NBTLS_MISUSE` (v2, RFC 9369, can be added
  without changing the shape).

- **QK7** Initial packet protection without a qsession: `nbtls_quic_initial_seal`,
  `nbtls_quic_initial_open_payload`, `nbtls_quic_initial_hp_mask` take `(version, dcid, dcid_len, sender)` in
  place of a key id, with the semantics of `nbtls_quic_seal` / `_open` / `_hp_mask` (QK2). For QUIC stacks that
  protect Initial packets before any handshake state exists (a server's first reply, a Retry's follow-up, a
  version-negotiation-free close). Each call derives the Initial key material (RFC 9001 §5.2) on the stack,
  uses it once and wipes it; nothing is allocated or kept, so QM5 (the qsession is the only owned object) holds.
  Initial keys are derived from the DCID, which is on the wire, so holding `dcid` in the caller is not holding
  a secret. `dcid_len` > 20, NULL with a length, an unknown version or sender: `NBTLS_QUIC_MISUSE`. The result is
  identical to the qsession's Initial keys for the same DCID (`nbtls_quic_set_initial`).

## Cipher suites and key exchange

- **QX1** Packet protection supports `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` and
  `TLS_AES_128_GCM_SHA256` (RFC 9001 §5.3; `TLS_AES_128_CCM_SHA256` is not supported, `_CCM_8` is forbidden by
  the RFC). `nbtls_quic_new` removes only the suites it cannot protect packets with; it does not otherwise
  change the caller's list or its order, and never adds a suite. If nothing remains, `nbtls_quic_new` fails
  (QM1).
- **QX2** Key exchange is not restricted by nbtls: whatever groups the caller configures are used, including
  OpenSSL 3.5's hybrid post-quantum groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and
  pure ML-KEM. Consequences nbtls must handle and that are verified (QA10): a ClientHello of several KiB that
  spans several CRYPTO records and Initial packets, HelloRetryRequest when the client offered no share for the
  server's group, and large certificate chains (QA13). A peer's chain is not bounded by QM3 (the
  provide limit counts only bytes not yet handed to OpenSSL) but by OpenSSL's `max_cert_list`, the
  caller's configuration (CONTRACT.md A19). nbtls's own outgoing flight counts against
  `NBTLS_QUIC_MAX_PENDING_OUT`: 19,440 B for an ML-DSA-87 chain, 107,365 B for ML-DSA-87 under an
  SLH-DSA-SHA2-256f CA (QA13), within 256 KiB.
- **QX3** Signature algorithms (incl. ML-DSA if the caller's certificates use it) are the caller's
  configuration; nbtls only carries the bytes.

## Introspection

- **QG1** `nbtls_quic_group` is G1 (CONTRACT.md) on the qsession's SSL: the negotiated group's IANA
  codepoint, 0 before it is chosen; read-only; 0 while another call on the qsession is in progress.

## Errors

- **QE1** Status values are their own enum `nbtls_quic_status`: `OK`, `WANT_DATA`, `ERROR`, `MISUSE`,
  `AUTH_FAILED`, `BUFFER_EXCEEDED`, `SHORT_BUFFER` (an output buffer too small: `*out_n` = size needed,
  nothing copied). A callback that nbtls fails
  (e.g. QM3 output limit) is fatal to OpenSSL's connection by design (callbacks return 0) and surfaces as
  `NBTLS_ERROR`.
- **QE2** `nbtls_quic_last_error` describes the last `NBTLS_ERROR` (OpenSSL error string, or nbtls's own
  reason such as a QM3 limit); bounds as M7.

## Assumptions about OpenSSL (checked: `conformance/tests/quic_assumptions.rs`, libssl 3.5.9, FreeBSD 15.1)

All 12 tests pass (2026-12-14; QA13 2026-12-22). Read together with the 3.6.3 source (`ssl/quic/quic_tls_api.c`, `quic_tls.c`).

- **QA1** ok — `crypto_recv_rcd` returning 1 with `*bytes_read = 0` → `SSL_do_handshake` −1 /
  `SSL_ERROR_WANT_READ`, error queue empty, asked again on each call.
- **QA2** ok — a level's write secret is yielded before any `crypto_send` at that level; strict routing of
  received bytes by the latest read level completes the handshake. HANDSHAKE and APPLICATION secrets come
  both ways; EARLY never (no 0-RTT).
- **QA3** ok — `yield_secret` carries no suite for third-party stacks (source comment: the stack is to find
  out itself), but inside the callback both `SSL_get_pending_cipher` and `SSL_get_current_cipher` name the
  negotiated suite, for all three suites, both roles, both levels; secret length 32 / 48 matches the hash.
  nbtls uses `SSL_get_pending_cipher`.
- **QA4** ok — fatal error: `alert` is called (client distrusting the certificate: 48 unknown_ca; server
  given garbage: 50 decode_error), no `crypto_send` follows, the call fails with `SSL_ERROR_SSL`. The alert is
  not sent as CRYPTO bytes: it reaches the caller only through `nbtls_quic_alert` (QS5).
- **QA5** ok — OpenSSL keeps the pointer to the transport parameters (bytes changed after the set call are
  what the peer receives); setting them again after they were sent fails.
- **QA6** ok — one record outstanding at a time, released with its full size; splits of 1, 7, 100, 1000 bytes
  and whole flights all complete. In every run each record was released in the same drive call it was read
  (not guaranteed by the source, which releases only once fully consumed: QM2 does not rely on it).
- **QA7** ok — the client's ClientHello is sent before any secret is yielded (INITIAL).
- **QA8** ok — after the handshake, `SSL_read_ex(len 0)` consumes the 466 bytes of NewSessionTicket (2
  tickets reach the client's new-session callback) and returns 0 / `SSL_ERROR_WANT_READ` each time.
- **QA9** ok — success: min version TLS 1.3, `SSL_OP_ENABLE_MIDDLEBOX_COMPAT` cleared, a null BIO attached
  (so the `SSL` must not have a BIO before). Failure (incomplete table): `missing quic tls functions`, no
  BIO attached; by the source the entries given before the failure stay registered (only empty slots are
  filled), so a failed `SSL` is not reusable (QM1).
- **QA10** ok — ClientHello: X25519MLKEM768 1369 B, SecP384r1MLKEM1024 1818 B (one `crypto_send` each, more
  than one Initial packet's worth), X25519 193 B. Handshakes complete with 512-byte records. HRR (client
  shares X25519, server accepts only SecP384r1MLKEM1024): a second ClientHello in the next drive call, done.
- **QA11** ok — the TLS 1.3 suite list set on the `SSL` reads back in order through `SSL_get_ciphers` and
  survives `SSL_set_quic_tls_cbs` (basis of QX1's filter).
- **QA12** ok, weaker than expected — the source reads the role when the callbacks are set, but a client from
  the generic method (`SSL_is_server` = 1 initially) completed the handshake with the role set either before
  or after. nbtls sets it before anyway (QM1); not relied on.
- **QA13** ok (2026-12-22) — post-quantum chains, CRYPTO in 1,200-byte records: ML-DSA-87 leaf + CA and
  ML-DSA-87 under an SLH-DSA-SHA2-256s CA complete with OpenSSL's default `max_cert_list`; under an
  SLH-DSA-SHA2-256f CA (Certificate body 102,655 B) the client fails with alert 47 (illegal_parameter, the
  "excessive message size" of A19) and completes with the limit raised. Server HANDSHAKE flight 19,440 /
  67,237 / 107,365 B.

## Verification (2026-12-14, FreeBSD 15.1 build jail, libssl 3.5.9)

- **vectors** (`zig build test -Dquic`, in `src/quic.zig`): RFC 9001 A.1 Initial keys (client and server),
  A.4 Retry tag (and a flipped byte → AUTH_FAILED, unknown version → MISUSE), A.5 ChaCha20-Poly1305 short
  header end to end (keys, `quic ku`, sealed + header-protected packet byte for byte, open, wrong AAD).
  7/7 with the socket tests.
- **conf** (`NBTLS_ZIG_ARGS=-Dquic cargo test --release --test quic_boundary`, through `nbtls_quic.h` only):
  12/12 —
  `b1_b2_features`; `qs_handshake_suites_by_groups` (3 suites × {X25519, X25519MLKEM768,
  SecP384r1MLKEM1024}: every level's keys pair up both ways by seal/open and HP mask, forged and wrong-pn
  packets AUTH_FAILED with the key still working, peer transport parameters, SHORT_BUFFER, no EARLY);
  `qx2_hello_retry`; `qk3_stale_and_foreign_ids` (retired, 0, other qsession's, unknown; read/write direction;
  set_initial again retires the old Initial ids); `qk5_key_update` (3 generations both sides);
  `qs2_keys_before_crypto`; `qs3_qm3_provide_rules`; `qs5_alert_and_failed_state` (alert 48, sticky FAILED,
  keys still usable); `qs4_tickets`; `qm1_preconditions` (flags, role, BIO attached, CCM-only, QX1 filter);
  `qm5_caller_ref_after_free` (caller drives its SSL after free, with and without a prior drive call);
  `qk6_initial_open` (a packet sealed with a qsession's Initial key read back standalone, coalesced tail
  ignored, wrong sender → AUTH_FAILED).
- **build** (B1/B2): without `-Dquic` no `nbtls_quic.h`, no `nbtls_quic_*` symbol, `.pc` `quic=no`; with it the
  header, 21 exported functions, `quic=yes`.
- **assume**: QA1–QA12 above.

Independent peer (`oracle/tests/quic_interop.rs`): rustls's `quic` module (own TLS 1.3, key schedule and
packet protection; aws-lc crypto) as client and as server, each of the three suites. Every CRYPTO flight travels
in a packet sealed and header-protected by one implementation and opened by the other, at each level; then
1-RTT both ways, forged packets refused on both sides, three key updates (generations 1–3 against rustls's
`Secrets::next_packet_keys`), ALPN, transport parameters, tickets in both directions (QS4), a rustls client
refusing a wrong certificate, and `nbtls_quic_initial_open` on real v1 Initials built by rustls (client's first
with the DCID taken from the packet, server's reply, forgery, wrong sender). Mutation check (2026-12-15): a
wrong key-update label and an AES-256 header-protection key cut to 16 bytes both pass `quic_boundary`
(nbtls on both ends) and both fail `quic_interop` (then with ring crypto). Groups and certificates (2026-12-22):
every ML-KEM hybrid, pure ML-KEM and X25519 × EC / ML-DSA-44/65/87 chains, both roles, mutual
authentication, HelloRetryRequest both ways (VERIFICATION.md "Oracle").

Untrusted input (`oracle/tests/quic_fuzz.rs`): `nbtls_quic_initial_open` under structured mutation, 100,000
deterministic cases per run (seed and count from `NBTLS_FUZZ_SEED` / `NBTLS_FUZZ_ITERS`). Genuine Initials come
from rustls (random DCID / SCID / token lengths, packet number lengths 1–4, non-minimal varints, coalesced
bytes), then are changed, cut or replaced; every QK6 property above is checked per call, with guards around the
buffer, on the ReleaseSafe library. Outcomes are balanced (≈30 % OK / 35 % AUTH_FAILED / 35 % MISUSE).
Mutation check: dropping the Length bound aborts the run (ReleaseSafe bounds check); applying the short-header
mask (0x1f) to the long header fails at the 5th case. Also `nbtls_quic_retry_verify` on random input.
Not coverage-guided.

Not yet:
- coverage-guided fuzzing of `initial_open` (the structured run above is deterministic, not guided).
- **model** for the QUIC callbacks (the scripted double has no QUIC; the model build is socket-only).
- a full mutation run of the QUIC tests (four done: two for interop, two for the fuzz test) (it parses untrusted packets).
- per-packet cost: each seal/open builds an `EVP_CIPHER_CTX` (correct, not fast); caching contexts per key
  comes with a benchmark.
