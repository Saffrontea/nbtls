/* SPDX-License-Identifier: BSD-2-Clause */
/* nbtls_sys.c — values and 1:1 forwarders only; compiled with -Wall -Wextra -Werror. */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include "nbtls_sys.h"

/* OpenSSL built without KTLS (OPENSSL_NO_KTLS / non-FreeBSD, non-Linux): the
 * KTLS flags are accepted but never take effect (CONTRACT K1). */
#ifndef SSL_OP_ENABLE_KTLS
#define SSL_OP_ENABLE_KTLS 0
#endif

const int NBTLS_SYS_SSL_ERROR_NONE = SSL_ERROR_NONE, NBTLS_SYS_SSL_ERROR_SSL = SSL_ERROR_SSL,
          NBTLS_SYS_SSL_ERROR_WANT_READ = SSL_ERROR_WANT_READ, NBTLS_SYS_SSL_ERROR_WANT_WRITE = SSL_ERROR_WANT_WRITE,
          NBTLS_SYS_SSL_ERROR_SYSCALL = SSL_ERROR_SYSCALL, NBTLS_SYS_SSL_ERROR_ZERO_RETURN = SSL_ERROR_ZERO_RETURN;
const int NBTLS_SYS_SSL_R_UNEXPECTED_EOF_WHILE_READING = SSL_R_UNEXPECTED_EOF_WHILE_READING;
const int NBTLS_SYS_EAGAIN = EAGAIN, NBTLS_SYS_EWOULDBLOCK = EWOULDBLOCK, NBTLS_SYS_EINTR = EINTR, NBTLS_SYS_ECONNRESET = ECONNRESET,
          NBTLS_SYS_EPIPE = EPIPE, NBTLS_SYS_ENOBUFS = ENOBUFS, NBTLS_SYS_ENOMEM = ENOMEM;

#define S(x) ((SSL *)(x))
/* nbtls.h declares nbtls_new with `struct ssl_st *`: that must be OpenSSL's SSL. */
_Static_assert(_Generic((SSL *)0, struct ssl_st *: 1, default: 0), "OpenSSL's SSL is not struct ssl_st");

int nbtls_sys_ssl_up_ref(nbtls_sys_ssl *s) { return SSL_up_ref(S(s)); }
void nbtls_sys_ssl_free(nbtls_sys_ssl *s) { SSL_free(S(s)); }
int nbtls_sys_ssl_has_bio(nbtls_sys_ssl *s) { return SSL_get_rbio(S(s)) != NULL || SSL_get_wbio(S(s)) != NULL; }
int nbtls_sys_ssl_set_fd(nbtls_sys_ssl *s, int fd) { return SSL_set_fd(S(s), fd); }
void nbtls_sys_ssl_prepare(nbtls_sys_ssl *s, int client, int ktls, int no_reneg) {
    SSL_set_mode(S(s), SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_clear_options(S(s), SSL_OP_IGNORE_UNEXPECTED_EOF | SSL_OP_ENABLE_KTLS);
    if (ktls)
        SSL_set_options(S(s), SSL_OP_ENABLE_KTLS);
    if (no_reneg)
        SSL_set_options(S(s), SSL_OP_NO_RENEGOTIATION);
    if (client)
        SSL_set_connect_state(S(s));
    else
        SSL_set_accept_state(S(s));
}
int nbtls_sys_ssl_do_handshake(nbtls_sys_ssl *s) { return SSL_do_handshake(S(s)); }
int nbtls_sys_ssl_read_ex(nbtls_sys_ssl *s, void *buf, size_t num, size_t *r) { return SSL_read_ex(S(s), buf, num, r); }
int nbtls_sys_ssl_write_ex(nbtls_sys_ssl *s, const void *buf, size_t num, size_t *w) { return SSL_write_ex(S(s), buf, num, w); }
int nbtls_sys_ssl_shutdown(nbtls_sys_ssl *s) { return SSL_shutdown(S(s)); }
int nbtls_sys_ssl_get_error(const nbtls_sys_ssl *s, int ret) { return SSL_get_error((const SSL *)s, ret); }
int nbtls_sys_ssl_is_tls13(const nbtls_sys_ssl *s) { return SSL_version((const SSL *)s) == TLS1_3_VERSION; }
void nbtls_sys_ssl_clear_ktls(nbtls_sys_ssl *s) { SSL_clear_options(S(s), SSL_OP_ENABLE_KTLS); }
void nbtls_sys_ssl_set_msg_callback(nbtls_sys_ssl *s, nbtls_sys_msg_cb cb) {
    SSL_set_msg_callback(S(s), (void (*)(int, int, int, const void *, size_t, SSL *, void *))cb);
}
int nbtls_sys_ssl_get_state(const nbtls_sys_ssl *s) { return (int)SSL_get_state((const SSL *)s); }
const int NBTLS_SYS_TLS_ST_CW_CERT = TLS_ST_CW_CERT, NBTLS_SYS_TLS_ST_CW_CERT_VRFY = TLS_ST_CW_CERT_VRFY,
          NBTLS_SYS_TLS_ST_CW_FINISHED = TLS_ST_CW_FINISHED;
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
const int NBTLS_SYS_TLS_ST_CW_COMP_CERT = TLS_ST_CW_COMP_CERT;
#else
const int NBTLS_SYS_TLS_ST_CW_COMP_CERT = -1; /* no certificate compression */
#endif
int nbtls_sys_ssl_negotiated_group(const nbtls_sys_ssl *s) { return (int)SSL_get_negotiated_group(S(s)); }
const int NBTLS_SYS_TLSEXT_NID_UNKNOWN = TLSEXT_nid_unknown;
const int NBTLS_SYS_NID_X25519 = NID_X25519,
          NBTLS_SYS_NID_X448 = NID_X448,
          NBTLS_SYS_NID_X9_62_prime256v1 = NID_X9_62_prime256v1,
          NBTLS_SYS_NID_secp384r1 = NID_secp384r1,
          NBTLS_SYS_NID_secp521r1 = NID_secp521r1,
          NBTLS_SYS_NID_ffdhe2048 = NID_ffdhe2048,
          NBTLS_SYS_NID_ffdhe3072 = NID_ffdhe3072,
          NBTLS_SYS_NID_ffdhe4096 = NID_ffdhe4096,
          NBTLS_SYS_NID_ffdhe6144 = NID_ffdhe6144,
          NBTLS_SYS_NID_ffdhe8192 = NID_ffdhe8192,
          NBTLS_SYS_NID_brainpoolP256r1 = NID_brainpoolP256r1,
          NBTLS_SYS_NID_brainpoolP384r1 = NID_brainpoolP384r1,
          NBTLS_SYS_NID_brainpoolP512r1 = NID_brainpoolP512r1;
#ifdef NID_brainpoolP256r1tls13
const int NBTLS_SYS_NID_brainpoolP256r1tls13 = NID_brainpoolP256r1tls13,
          NBTLS_SYS_NID_brainpoolP384r1tls13 = NID_brainpoolP384r1tls13,
          NBTLS_SYS_NID_brainpoolP512r1tls13 = NID_brainpoolP512r1tls13;
#else
/* before OpenSSL 3.2: no TLS 1.3 brainpool groups; -1 is never a negotiated group (G1) */
const int NBTLS_SYS_NID_brainpoolP256r1tls13 = -1, NBTLS_SYS_NID_brainpoolP384r1tls13 = -1,
          NBTLS_SYS_NID_brainpoolP512r1tls13 = -1;
#endif
const int NBTLS_SYS_SSL3_RT_HANDSHAKE = SSL3_RT_HANDSHAKE, NBTLS_SYS_SSL3_MT_SERVER_HELLO = SSL3_MT_SERVER_HELLO;
/* without KTLS, OpenSSL defines BIO_get_ktls_send(b) as (0) */
#if defined(BIO_get_ktls_send) && defined(BIO_get_ktls_recv) && !defined(OPENSSL_NO_KTLS)
int nbtls_sys_ssl_ktls_send(nbtls_sys_ssl *s) { return BIO_get_ktls_send(SSL_get_wbio(S(s))) != 0; }
int nbtls_sys_ssl_ktls_recv(nbtls_sys_ssl *s) { return BIO_get_ktls_recv(SSL_get_rbio(S(s))) != 0; }
#else
int nbtls_sys_ssl_ktls_send(nbtls_sys_ssl *s) { (void)s; return 0; }
int nbtls_sys_ssl_ktls_recv(nbtls_sys_ssl *s) { (void)s; return 0; }
#endif

/* Callback wbio (W1): plumbing only; what a write does is decided by cb. */
struct cb_wbio {
    nbtls_sys_wbio_write cb;
    nbtls_sys_wbio_free free_cb;
    void *arg;
    int fd;
};
static int cb_wbio_write_ex(BIO *b, const char *buf, size_t len, size_t *written) {
    struct cb_wbio *d = BIO_get_data(b);
    BIO_clear_retry_flags(b); /* never a retry (W1) */
    if (d->cb(d->arg, buf, len) != 1)
        return 0;
    *written = len;
    return 1;
}
static long cb_wbio_ctrl(BIO *b, int cmd, long num, void *ptr) {
    struct cb_wbio *d = BIO_get_data(b);
    (void)num;
    if (cmd == BIO_CTRL_FLUSH)
        return 1;
    if (cmd == BIO_C_GET_FD) {
        if (ptr != NULL)
            *(int *)ptr = d->fd;
        return d->fd;
    }
    return 0;
}
static int cb_wbio_destroy(BIO *b) {
    struct cb_wbio *d = BIO_get_data(b);
    if (d != NULL) {
        d->free_cb(d->arg);
        OPENSSL_free(d);
        BIO_set_data(b, NULL);
    }
    return 1;
}
static CRYPTO_ONCE cb_wbio_once = CRYPTO_ONCE_STATIC_INIT;
static BIO_METHOD *cb_wbio_meth;
static void cb_wbio_init(void) {
    BIO_METHOD *m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR, "nbtls wbio");
    if (m == NULL)
        return;
    if (!BIO_meth_set_write_ex(m, cb_wbio_write_ex) || !BIO_meth_set_ctrl(m, cb_wbio_ctrl) ||
        !BIO_meth_set_destroy(m, cb_wbio_destroy)) {
        BIO_meth_free(m);
        return;
    }
    cb_wbio_meth = m;
}
int nbtls_sys_ssl_set_cb_wbio(nbtls_sys_ssl *s, int fd, nbtls_sys_wbio_write cb, nbtls_sys_wbio_free free_cb, void *arg) {
    if (!CRYPTO_THREAD_run_once(&cb_wbio_once, cb_wbio_init) || cb_wbio_meth == NULL)
        return 0;
    struct cb_wbio *d = OPENSSL_zalloc(sizeof *d);
    if (d == NULL)
        return 0;
    BIO *b = BIO_new(cb_wbio_meth);
    if (b == NULL) {
        OPENSSL_free(d);
        return 0;
    }
    d->cb = cb;
    d->free_cb = free_cb;
    d->arg = arg;
    d->fd = fd;
    BIO_set_data(b, d);
    BIO_set_init(b, 1);
    SSL_set0_wbio(S(s), b);
    return 1;
}
void nbtls_sys_ssl_restore_wbio(nbtls_sys_ssl *s) {
    BIO *r = SSL_get_rbio(S(s));
    if (r != NULL && BIO_up_ref(r))
        SSL_set0_wbio(S(s), r);
}

/* A16: ERR_clear_error walks all 16 slots (~100 ns); with nothing visible
 * queued (ERR_peek_error == 0, ~12 ns) there is nothing to clear (M6). */
void nbtls_sys_err_clear(void) {
    if (ERR_peek_error() != 0)
        ERR_clear_error();
}
unsigned long nbtls_sys_err_peek(void) { return ERR_peek_error(); }
int nbtls_sys_err_reason(unsigned long e) { return ERR_GET_REASON(e); }
size_t nbtls_sys_err_string(unsigned long e, char *buf, size_t len) {
    if (len == 0)
        return 0;
    ERR_error_string_n(e, buf, len);
    return strlen(buf);
}
int nbtls_sys_errno_get(void) { return errno; }
void nbtls_sys_errno_set(int v) { errno = v; }
int nbtls_sys_fd_valid(int fd) { return fcntl(fd, F_GETFD) != -1; }
long nbtls_sys_fd_write(int fd, const void *buf, size_t len) { return (long)write(fd, buf, len); }
