/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * nbtls.h — non-blocking TLS I/O engine over a socket BIO (KTLS-capable).
 *
 * This header is the trust boundary. Everything a caller may rely on is
 * stated in CONTRACT.md; property IDs are cited in brackets.
 *
 * Threads [O2]: a session is used by one thread at a time (it may move
 * between threads between calls). A call that overlaps another call on the
 * same session does nothing and returns NBTLS_MISUSE (introspection: 0);
 * nbtls_free of a session in use aborts. For a reader thread and a writer
 * thread, serialize the calls yourself (nbtls never blocks, so a lock is held
 * only for the call) or, better, drive the session from one event loop.
 *
 * Division of labour: the caller configures the SSL_CTX / SSL (certificates,
 * verification, ALPN, SNI) with OpenSSL; nbtls owns the I/O on one connection:
 * handshake, read, write, shutdown, error classification, KTLS reporting.
 * nbtls performs no waiting: it reports what it needs (WANT_READ / WANT_WRITE / WANT_EITHER)
 * and the caller waits for socket readiness and retries.
 */
#ifndef NBTLS_H
#define NBTLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NBTLS_ABI_VERSION 1u

typedef struct nbtls_session nbtls_session; /* opaque */

/* OpenSSL's SSL (`typedef struct ssl_st SSL`), declared here so that callers
 * get type checking without nbtls.h depending on OpenSSL's headers. */
struct ssl_st;

/* A nbtls_last_error buffer of this size never truncates. */
#define NBTLS_ERROR_MAX 256u

typedef enum nbtls_status {
    NBTLS_OK = 0,          /* call completed */
    NBTLS_WANT_READ = 1,   /* retry the same call once the fd is readable [S5] */
    NBTLS_WANT_WRITE = 2,  /* retry the same call once the fd is writable [S5] */
    NBTLS_EOF = 3,         /* peer sent close_notify; no more data [S4] */
    NBTLS_TRUNCATED = 4,   /* transport closed without close_notify [E2] */
    NBTLS_ERROR = 5,       /* fatal; only nbtls_last_error / introspection / nbtls_free remain useful [S3] */
    NBTLS_MISUSE = 6,      /* caller broke the contract (e.g. read before handshake); no I/O done [S2] */
    NBTLS_WANT_EITHER = 7, /* nbtls_read only: retry once the fd is readable or writable, whichever comes first [S5][W1] */
} nbtls_status;

typedef enum nbtls_role {
    NBTLS_ROLE_SERVER = 0,
    NBTLS_ROLE_CLIENT = 1,
} nbtls_role;

/* nbtls_new flags (at most one KTLS flag) */
#define NBTLS_F_KTLS 0x1u       /* EXPERIMENTAL: offload to kernel TLS for any version; TLS 1.3 sessions die on KeyUpdate [K1][K4] */
#define NBTLS_F_KTLS_TLS12 0x2u /* offload only when TLS 1.2 is negotiated; TLS 1.3 stays in userland [K1][K6] */

/* nbtls_ktls() bits */
#define NBTLS_KTLS_TX 0x1u
#define NBTLS_KTLS_RX 0x2u

uint32_t nbtls_abi_version(void);

/* What this build of the library contains (CONTRACT-quic.md B2). */
#define NBTLS_FEATURE_QUIC 0x1u /* nbtls_quic.h / nbtls_quic_* (built with -Dquic) */
uint32_t nbtls_features(void);

/*
 * Create a session on a connected, non-blocking stream socket.
 *  - ssl: an `SSL *` with no BIO attached yet. nbtls takes its OWN reference
 *    (SSL_up_ref) and releases it in nbtls_free; the caller's reference is not
 *    consumed [M1]. On success nbtls configures the SSL object, which the
 *    caller's reference shares: it attaches a socket BIO on fd (BIO_NOCLOSE),
 *    sets SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER and
 *    the accept/connect state, clears SSL_OP_IGNORE_UNEXPECTED_EOF, and with a
 *    KTLS flag sets SSL_OP_ENABLE_KTLS and SSL_OP_NO_RENEGOTIATION. With
 *    NBTLS_F_KTLS_TLS12 it installs its own SSL_set_msg_callback, REPLACING any
 *    callback the caller set. On failure nbtls has changed nothing [M1].
 *    After nbtls_new the caller may only use its reference for read-only
 *    queries (ALPN, verify result, peer certificate, ...) until nbtls_free [O4].
 *  - fd: NOT owned; nbtls never closes it and the caller must keep it open
 *    until nbtls_free [M2].
 * Returns NULL on failure (nbtls_last_error is unavailable then).
 */
nbtls_session *nbtls_new(struct ssl_st *ssl, int fd, nbtls_role role, uint32_t flags);

/* Free the session and release nbtls's SSL reference. NULL is a no-op [M5]. Does not close fd. */
void nbtls_free(nbtls_session *s);

/* Drive the handshake. NBTLS_OK once established. */
nbtls_status nbtls_handshake(nbtls_session *s);

/*
 * Read up to len bytes into buf. On NBTLS_OK, *out_n is in 1..len, or 0 iff len == 0 [M3][S7].
 * *out_n is written only on NBTLS_OK.
 */
nbtls_status nbtls_read(nbtls_session *s, uint8_t *buf, size_t len, size_t *out_n);

/*
 * Write up to len bytes from buf. On NBTLS_OK, *out_n is in 1..len (partial
 * writes allowed), or 0 iff len == 0 [M4][S6]. After NBTLS_WANT_*, retry with
 * the same len and the same bytes (the buffer may move) [S5].
 */
nbtls_status nbtls_write(nbtls_session *s, const uint8_t *buf, size_t len, size_t *out_n);

/*
 * Send close_notify [S8]. NBTLS_WANT_WRITE until it is handed to the transport,
 * then NBTLS_OK; NBTLS_OK does not mean the peer received it. NBTLS_TRUNCATED if
 * the peer is gone, and without I/O if a read or write already returned
 * NBTLS_TRUNCATED. Later calls return the same final status (OK or TRUNCATED).
 * Does not wait for the peer's close_notify.
 * NBTLS_MISUSE before the handshake completes [S2] or while a write is pending
 * (finish it first: OpenSSL would mark close_notify as sent without sending it).
 * NBTLS_ERROR once the session has failed [S3].
 */
nbtls_status nbtls_shutdown(nbtls_session *s);

/* Introspection: valid at any time on a live session. ALPN, verification
 * result, peer certificate etc. are read by the caller from its own SSL
 * reference with OpenSSL's read-only getters. */
uint32_t nbtls_ktls(const nbtls_session *s); /* NBTLS_KTLS_* bits [K2] */
/*
 * Last NBTLS_ERROR / NBTLS_TRUNCATED cause as text [E3]. Writes at most len
 * bytes, always NUL-terminated when len > 0, and returns the number of bytes
 * written before the NUL (so the result is < len, and 0 when len == 0) [M7].
 * With len >= NBTLS_ERROR_MAX the text is never truncated.
 */
size_t nbtls_last_error(const nbtls_session *s, char *buf, size_t len);
/*
 * Key exchange group the session negotiated, as its IANA TLS Supported Groups
 * codepoint (e.g. 4588 = X25519MLKEM768, 29 = x25519); 0 before the handshake
 * has chosen one, without a group (TLS 1.2 RSA key exchange), or for a group
 * nbtls cannot name [G1].
 */
uint16_t nbtls_group(const nbtls_session *s);
/* The IANA registry's name of a codepoint, or NULL if nbtls does not list it;
 * a static string, for display (log and match on the codepoint) [G2]. */
const char *nbtls_group_name(uint16_t id);
int nbtls_last_errno(const nbtls_session *s); /* errno captured with the last NBTLS_ERROR / NBTLS_TRUNCATED, else 0 */

#ifdef __cplusplus
}
#endif
#endif /* NBTLS_H */
