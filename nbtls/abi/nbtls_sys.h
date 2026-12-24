/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * nbtls_sys.h — the only C surface the Zig code sees (no OpenSSL / system headers
 * beyond stdint/stddef, so Zig's translate-c handles it). nbtls_sys.c implements
 * it against the real headers, so the C compiler checks every value and
 * prototype here. A scripted double (tests) can implement the same header.
 * Rule for nbtls_sys.c: values and 1:1 forwarders only — no decisions.
 */
#ifndef NBTLS_SYS_H
#define NBTLS_SYS_H
#include <stddef.h>
#include <stdint.h>

typedef struct ssl_st nbtls_sys_ssl; /* = SSL, checked in nbtls_sys.c */

/* values from <openssl/ssl.h>, <errno.h> */
extern const int NBTLS_SYS_SSL_ERROR_NONE, NBTLS_SYS_SSL_ERROR_SSL, NBTLS_SYS_SSL_ERROR_WANT_READ, NBTLS_SYS_SSL_ERROR_WANT_WRITE,
    NBTLS_SYS_SSL_ERROR_SYSCALL, NBTLS_SYS_SSL_ERROR_ZERO_RETURN;
extern const int NBTLS_SYS_SSL_R_UNEXPECTED_EOF_WHILE_READING;
extern const int NBTLS_SYS_EAGAIN, NBTLS_SYS_EWOULDBLOCK, NBTLS_SYS_EINTR, NBTLS_SYS_ECONNRESET, NBTLS_SYS_EPIPE, NBTLS_SYS_ENOBUFS, NBTLS_SYS_ENOMEM;

/* OpenSSL calls (1:1) */
int nbtls_sys_ssl_up_ref(nbtls_sys_ssl *s);
void nbtls_sys_ssl_free(nbtls_sys_ssl *s);
int nbtls_sys_ssl_has_bio(nbtls_sys_ssl *s);                  /* rbio or wbio set */
int nbtls_sys_ssl_set_fd(nbtls_sys_ssl *s, int fd);
/* modes, options, accept/connect state; ktls: 0 = no KTLS option, 1 = SSL_OP_ENABLE_KTLS;
 * no_reneg: SSL_OP_NO_RENEGOTIATION */
void nbtls_sys_ssl_prepare(nbtls_sys_ssl *s, int client, int ktls, int no_reneg);
int nbtls_sys_ssl_do_handshake(nbtls_sys_ssl *s);
int nbtls_sys_ssl_read_ex(nbtls_sys_ssl *s, void *buf, size_t num, size_t *readbytes);
int nbtls_sys_ssl_write_ex(nbtls_sys_ssl *s, const void *buf, size_t num, size_t *written);
int nbtls_sys_ssl_shutdown(nbtls_sys_ssl *s);
int nbtls_sys_ssl_get_error(const nbtls_sys_ssl *s, int ret);
int nbtls_sys_ssl_is_tls13(const nbtls_sys_ssl *s);           /* SSL_version(s) == TLS1_3_VERSION */
void nbtls_sys_ssl_clear_ktls(nbtls_sys_ssl *s);              /* SSL_clear_options(s, SSL_OP_ENABLE_KTLS) */
typedef void (*nbtls_sys_msg_cb)(int write_p, int version, int content_type, const void *buf, size_t len, nbtls_sys_ssl *s, void *arg);
void nbtls_sys_ssl_set_msg_callback(nbtls_sys_ssl *s, nbtls_sys_msg_cb cb); /* SSL_set_msg_callback */
extern const int NBTLS_SYS_SSL3_RT_HANDSHAKE, NBTLS_SYS_SSL3_MT_SERVER_HELLO;
/* SSL_get_state: the handshake state; inside the spill wbio it names the message
 * being written (CONTRACT W2b, A20). COMP_CERT is -1 before OpenSSL 3.2 (none). */
int nbtls_sys_ssl_get_state(const nbtls_sys_ssl *s);
extern const int NBTLS_SYS_TLS_ST_CW_CERT, NBTLS_SYS_TLS_ST_CW_COMP_CERT, NBTLS_SYS_TLS_ST_CW_CERT_VRFY, NBTLS_SYS_TLS_ST_CW_FINISHED;
/* SSL_get_negotiated_group (G1): a NID, or TLSEXT_nid_unknown | the IANA codepoint, or 0 (A22).
 * The NIDs of the TLS groups OpenSSL reports by NID. */
int nbtls_sys_ssl_negotiated_group(const nbtls_sys_ssl *s);
extern const int NBTLS_SYS_TLSEXT_NID_UNKNOWN;
extern const int NBTLS_SYS_NID_X25519, NBTLS_SYS_NID_X448, NBTLS_SYS_NID_X9_62_prime256v1, NBTLS_SYS_NID_secp384r1, NBTLS_SYS_NID_secp521r1, NBTLS_SYS_NID_ffdhe2048, NBTLS_SYS_NID_ffdhe3072, NBTLS_SYS_NID_ffdhe4096, NBTLS_SYS_NID_ffdhe6144, NBTLS_SYS_NID_ffdhe8192, NBTLS_SYS_NID_brainpoolP256r1, NBTLS_SYS_NID_brainpoolP384r1, NBTLS_SYS_NID_brainpoolP512r1, NBTLS_SYS_NID_brainpoolP256r1tls13, NBTLS_SYS_NID_brainpoolP384r1tls13, NBTLS_SYS_NID_brainpoolP512r1tls13;
int nbtls_sys_ssl_ktls_send(nbtls_sys_ssl *s);
int nbtls_sys_ssl_ktls_recv(nbtls_sys_ssl *s);

/* Write-side BIO whose writes go to `cb` (CONTRACT W1). The BIO never asks
 * OpenSSL to retry: cb returns 1 = all `len` bytes taken, 0 = error (errno set).
 * It answers BIO_CTRL_FLUSH (1) and BIO_C_GET_FD (fd), nothing else.
 * set_cb_wbio: replaces the SSL's wbio (SSL_set0_wbio); the BIO owns `arg` and
 * calls free_cb(arg) when it is freed. Returns 1, or 0 with nothing changed
 * (arg not taken). restore_wbio: wbio = rbio again (the socket BIO), which
 * frees the callback BIO. */
typedef int (*nbtls_sys_wbio_write)(void *arg, const void *buf, size_t len);
typedef void (*nbtls_sys_wbio_free)(void *arg);
int nbtls_sys_ssl_set_cb_wbio(nbtls_sys_ssl *s, int fd, nbtls_sys_wbio_write cb, nbtls_sys_wbio_free free_cb, void *arg);
void nbtls_sys_ssl_restore_wbio(nbtls_sys_ssl *s);

/* error queue / errno */
void nbtls_sys_err_clear(void);
unsigned long nbtls_sys_err_peek(void);
int nbtls_sys_err_reason(unsigned long e);
size_t nbtls_sys_err_string(unsigned long e, char *buf, size_t len); /* NUL-terminated, returns strlen */
int nbtls_sys_errno_get(void);
void nbtls_sys_errno_set(int v);

/* fd */
int nbtls_sys_fd_valid(int fd);
long nbtls_sys_fd_write(int fd, const void *buf, size_t len); /* write(2) */
#endif
