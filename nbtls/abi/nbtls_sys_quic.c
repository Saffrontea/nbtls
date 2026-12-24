/* SPDX-License-Identifier: BSD-2-Clause */
/* nbtls_sys_quic.c — see nbtls_sys_quic.h; compiled with -Wall -Wextra -Werror, -Dquic only. */
#include <stdatomic.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/ssl.h>
#include "nbtls_sys_quic.h"

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "nbtls -Dquic needs OpenSSL >= 3.5 (SSL_set_quic_tls_cbs)"
#endif

#define S(x) ((SSL *)(x))

const uint32_t NBTLS_SYS_QUIC_LEVEL_NONE = OSSL_RECORD_PROTECTION_LEVEL_NONE,
               NBTLS_SYS_QUIC_LEVEL_EARLY = OSSL_RECORD_PROTECTION_LEVEL_EARLY,
               NBTLS_SYS_QUIC_LEVEL_HANDSHAKE = OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE,
               NBTLS_SYS_QUIC_LEVEL_APPLICATION = OSSL_RECORD_PROTECTION_LEVEL_APPLICATION;

/* The callback types must match OpenSSL's exactly (checked here, not cast away). */
_Static_assert(_Generic((nbtls_sys_qcb_send)0, OSSL_FUNC_SSL_QUIC_TLS_crypto_send_fn *: 1, default: 0), "send");
_Static_assert(_Generic((nbtls_sys_qcb_recv)0, OSSL_FUNC_SSL_QUIC_TLS_crypto_recv_rcd_fn *: 1, default: 0), "recv");
_Static_assert(_Generic((nbtls_sys_qcb_release)0, OSSL_FUNC_SSL_QUIC_TLS_crypto_release_rcd_fn *: 1, default: 0), "release");
_Static_assert(_Generic((nbtls_sys_qcb_yield)0, OSSL_FUNC_SSL_QUIC_TLS_yield_secret_fn *: 1, default: 0), "yield");
_Static_assert(_Generic((nbtls_sys_qcb_params)0, OSSL_FUNC_SSL_QUIC_TLS_got_transport_params_fn *: 1, default: 0), "params");
_Static_assert(_Generic((nbtls_sys_qcb_alert)0, OSSL_FUNC_SSL_QUIC_TLS_alert_fn *: 1, default: 0), "alert");

int nbtls_sys_ssl_set_quic_tls_cbs(nbtls_sys_ssl *s, nbtls_sys_qcb_send send, nbtls_sys_qcb_recv recv,
                                   nbtls_sys_qcb_release release, nbtls_sys_qcb_yield yield, nbtls_sys_qcb_params params,
                                   nbtls_sys_qcb_alert alert, void *arg) {
    const OSSL_DISPATCH t[] = {
        {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))send},
        {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))recv},
        {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))release},
        {OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))yield},
        {OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))params},
        {OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))alert},
        OSSL_DISPATCH_END,
    };
    return SSL_set_quic_tls_cbs(S(s), t, arg);
}
int nbtls_sys_ssl_set_quic_transport_params(nbtls_sys_ssl *s, const uint8_t *p, size_t len) {
    return SSL_set_quic_tls_transport_params(S(s), p, len);
}

int nbtls_sys_ssl_is_tls(nbtls_sys_ssl *s) { return SSL_is_tls(S(s)); }
int nbtls_sys_ssl_in_before(nbtls_sys_ssl *s) { return SSL_in_before(S(s)); }
void nbtls_sys_ssl_set_role(nbtls_sys_ssl *s, int client) {
    if (client)
        SSL_set_connect_state(S(s));
    else
        SSL_set_accept_state(S(s));
}
uint16_t nbtls_sys_ssl_pending_suite(nbtls_sys_ssl *s) {
    const SSL_CIPHER *c = SSL_get_pending_cipher(S(s));
    return c == NULL ? 0 : SSL_CIPHER_get_protocol_id(c);
}
size_t nbtls_sys_ssl_cipher_ids(nbtls_sys_ssl *s, uint16_t *ids, size_t max) {
    STACK_OF(SSL_CIPHER) *st = SSL_get_ciphers(S(s));
    int n = st == NULL ? 0 : sk_SSL_CIPHER_num(st);
    for (int i = 0; i < n && (size_t)i < max; i++)
        ids[i] = SSL_CIPHER_get_protocol_id(sk_SSL_CIPHER_value(st, i));
    return n < 0 ? 0 : (size_t)n;
}
int nbtls_sys_ssl_set_ciphersuites(nbtls_sys_ssl *s, const char *list) { return SSL_set_ciphersuites(S(s), list); }

/* ex_data: the release function is stored as argp of the index (one index per
 * release function; nbtls has exactly one). */
static void ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp) {
    (void)parent, (void)ad, (void)idx, (void)argl;
    if (ptr != NULL)
        ((nbtls_sys_release_fn)argp)(ptr);
}
static _Atomic int ex_index = -1;
int nbtls_sys_ssl_attach(nbtls_sys_ssl *s, void *ptr, nbtls_sys_release_fn release) {
    int idx = atomic_load(&ex_index);
    if (idx < 0) {
        /* racing first calls may each create an index; the loser's stays unused */
        int fresh = SSL_get_ex_new_index(0, (void *)release, NULL, NULL, ex_free);
        if (fresh < 0)
            return 0;
        int expected = -1;
        idx = atomic_compare_exchange_strong(&ex_index, &expected, fresh) ? fresh : expected;
    }
    return SSL_set_ex_data(S(s), idx, ptr);
}

/* Ciphers and the KDF are fetched once from the default library context and kept
 * for the life of the process (explicit fetches: an EVP_aes_*() handle would be
 * fetched again inside every *Init). Racing first calls may each fetch; the
 * loser frees its own. */
enum { C_AES128GCM, C_AES256GCM, C_CHACHAPOLY, C_AES128ECB, C_AES256ECB, C_CHACHA20, C_N };
static const char *const cipher_names[C_N] = {"AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305",
                                              "AES-128-ECB", "AES-256-ECB", "ChaCha20"};
static _Atomic(EVP_CIPHER *) cipher_cache[C_N];
static const EVP_CIPHER *cipher(int which) {
    if (which < 0 || which >= C_N)
        return NULL;
    EVP_CIPHER *c = atomic_load(&cipher_cache[which]);
    if (c != NULL)
        return c;
    EVP_CIPHER *fresh = EVP_CIPHER_fetch(NULL, cipher_names[which], NULL);
    if (fresh == NULL)
        return NULL;
    EVP_CIPHER *expected = NULL;
    if (atomic_compare_exchange_strong(&cipher_cache[which], &expected, fresh))
        return fresh;
    EVP_CIPHER_free(fresh);
    return expected;
}
static _Atomic(EVP_KDF *) kdf_cache;
static EVP_KDF *hkdf_kdf(void) {
    EVP_KDF *k = atomic_load(&kdf_cache);
    if (k != NULL)
        return k;
    EVP_KDF *fresh = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (fresh == NULL)
        return NULL;
    EVP_KDF *expected = NULL;
    if (atomic_compare_exchange_strong(&kdf_cache, &expected, fresh))
        return fresh;
    EVP_KDF_free(fresh);
    return expected;
}

static const EVP_CIPHER *aead(int alg) { return alg >= 0 && alg <= 2 ? cipher(alg) : NULL; }

/* ---- keyed contexts ---- */

#define AX(p) ((EVP_CIPHER_CTX *)(p))
struct nbtls_sys_hp {
    EVP_CIPHER_CTX *x;
    int chacha;
};

nbtls_sys_aead *nbtls_sys_aead_new(int alg, const uint8_t *key, int encrypt) {
    const EVP_CIPHER *c = aead(alg);
    EVP_CIPHER_CTX *x = c == NULL ? NULL : EVP_CIPHER_CTX_new();
    if (x == NULL)
        return NULL;
    if (EVP_CipherInit_ex2(x, c, key, NULL, encrypt ? 1 : 0, NULL) != 1) {
        EVP_CIPHER_CTX_free(x);
        return NULL;
    }
    return (nbtls_sys_aead *)x;
}
void nbtls_sys_aead_free(nbtls_sys_aead *x) { EVP_CIPHER_CTX_free(AX(x)); }

int nbtls_sys_aead_seal_ctx(nbtls_sys_aead *ctx, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, uint8_t *buf,
                            size_t len, uint8_t *tag) {
    EVP_CIPHER_CTX *x = AX(ctx);
    int n = 0;
    if (x == NULL || len > INT32_MAX || aad_len > INT32_MAX)
        return 0;
    if (EVP_EncryptInit_ex2(x, NULL, NULL, nonce, NULL) != 1)
        return 0;
    if (aad_len > 0 && EVP_EncryptUpdate(x, NULL, &n, aad, (int)aad_len) != 1)
        return 0;
    if (len > 0 && EVP_EncryptUpdate(x, buf, &n, buf, (int)len) != 1)
        return 0;
    if (EVP_EncryptFinal_ex(x, buf + len, &n) != 1)
        return 0;
    return EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
}

int nbtls_sys_aead_open_ctx(nbtls_sys_aead *ctx, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, uint8_t *buf,
                            size_t len, const uint8_t *tag) {
    EVP_CIPHER_CTX *x = AX(ctx);
    int n = 0;
    if (x == NULL || len > INT32_MAX || aad_len > INT32_MAX)
        return -1;
    if (EVP_DecryptInit_ex2(x, NULL, NULL, nonce, NULL) != 1)
        return -1;
    if (aad_len > 0 && EVP_DecryptUpdate(x, NULL, &n, aad, (int)aad_len) != 1)
        return -1;
    if (len > 0 && EVP_DecryptUpdate(x, buf, &n, buf, (int)len) != 1)
        return -1;
    if (EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) != 1)
        return -1;
    return EVP_DecryptFinal_ex(x, buf + len, &n) == 1 ? 1 : 0;
}

nbtls_sys_hp *nbtls_sys_hp_new(int alg, const uint8_t *key) {
    const EVP_CIPHER *c = alg == 0 ? cipher(C_AES128ECB) : alg == 1 ? cipher(C_AES256ECB) : alg == 2 ? cipher(C_CHACHA20) : NULL;
    nbtls_sys_hp *h = c == NULL ? NULL : OPENSSL_zalloc(sizeof *h);
    if (h == NULL)
        return NULL;
    h->chacha = alg == 2;
    h->x = EVP_CIPHER_CTX_new();
    if (h->x == NULL || EVP_EncryptInit_ex2(h->x, c, key, NULL, NULL) != 1 ||
        (!h->chacha && EVP_CIPHER_CTX_set_padding(h->x, 0) != 1)) {
        nbtls_sys_hp_free(h);
        return NULL;
    }
    return h;
}
void nbtls_sys_hp_free(nbtls_sys_hp *h) {
    if (h == NULL)
        return;
    EVP_CIPHER_CTX_free(h->x);
    OPENSSL_free(h);
}

int nbtls_sys_hp_mask(nbtls_sys_hp *h, const uint8_t *sample16, uint8_t *mask5) {
    int n = 0;
    if (h == NULL)
        return 0;
    if (h->chacha) {
        static const uint8_t zeros[5];
        /* RFC 9001 §5.4.4: counter || nonce = the sample (EVP_chacha20 IV layout) */
        if (EVP_EncryptInit_ex2(h->x, NULL, NULL, sample16, NULL) != 1)
            return 0;
        return EVP_EncryptUpdate(h->x, mask5, &n, zeros, 5) == 1 && n == 5;
    }
    uint8_t block[16];
    int ok = EVP_EncryptUpdate(h->x, block, &n, sample16, 16) == 1 && n == 16;
    if (ok)
        memcpy(mask5, block, 5);
    OPENSSL_cleanse(block, sizeof block);
    return ok;
}

/* ---- one-shot primitives (no qsession: Initial, Retry) ---- */

int nbtls_sys_aead_seal(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                        const uint8_t *aad2, size_t aad2_len, uint8_t *buf, size_t len, uint8_t *tag) {
    const EVP_CIPHER *c = aead(alg);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int ok = 0, n = 0;
    if (c == NULL || x == NULL || len > INT32_MAX || aad_len > INT32_MAX || aad2_len > INT32_MAX)
        goto out;
    if (EVP_EncryptInit_ex(x, c, NULL, key, nonce) != 1)
        goto out;
    if (aad_len > 0 && EVP_EncryptUpdate(x, NULL, &n, aad, (int)aad_len) != 1)
        goto out;
    if (aad2_len > 0 && EVP_EncryptUpdate(x, NULL, &n, aad2, (int)aad2_len) != 1)
        goto out;
    if (len > 0 && EVP_EncryptUpdate(x, buf, &n, buf, (int)len) != 1)
        goto out;
    if (EVP_EncryptFinal_ex(x, buf + len, &n) != 1)
        goto out;
    ok = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
out:
    EVP_CIPHER_CTX_free(x);
    return ok;
}

int nbtls_sys_aead_open(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                        const uint8_t *aad2, size_t aad2_len, uint8_t *buf, size_t len, const uint8_t *tag) {
    const EVP_CIPHER *c = aead(alg);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int r = -1, n = 0;
    if (c == NULL || x == NULL || len > INT32_MAX || aad_len > INT32_MAX || aad2_len > INT32_MAX)
        goto out;
    if (EVP_DecryptInit_ex(x, c, NULL, key, nonce) != 1)
        goto out;
    if (aad_len > 0 && EVP_DecryptUpdate(x, NULL, &n, aad, (int)aad_len) != 1)
        goto out;
    if (aad2_len > 0 && EVP_DecryptUpdate(x, NULL, &n, aad2, (int)aad2_len) != 1)
        goto out;
    if (len > 0 && EVP_DecryptUpdate(x, buf, &n, buf, (int)len) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) != 1)
        goto out;
    r = EVP_DecryptFinal_ex(x, buf + len, &n) == 1 ? 1 : 0;
out:
    EVP_CIPHER_CTX_free(x);
    return r;
}

int nbtls_sys_aes_ecb_block(const uint8_t *key, size_t key_len, const uint8_t *in, uint8_t *out) {
    const EVP_CIPHER *c = key_len == 16 ? cipher(C_AES128ECB) : key_len == 32 ? cipher(C_AES256ECB) : NULL;
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int ok = 0, n = 0;
    if (c == NULL || x == NULL)
        goto out;
    if (EVP_EncryptInit_ex(x, c, NULL, key, NULL) != 1 || EVP_CIPHER_CTX_set_padding(x, 0) != 1)
        goto out;
    ok = EVP_EncryptUpdate(x, out, &n, in, 16) == 1 && n == 16;
out:
    EVP_CIPHER_CTX_free(x);
    return ok;
}

int nbtls_sys_chacha20(const uint8_t *key, const uint8_t *iv16, const uint8_t *in, uint8_t *out, size_t len) {
    const EVP_CIPHER *c = cipher(C_CHACHA20);
    EVP_CIPHER_CTX *x = c == NULL ? NULL : EVP_CIPHER_CTX_new();
    int ok = 0, n = 0;
    if (x == NULL || len > INT32_MAX)
        goto out;
    if (EVP_EncryptInit_ex(x, c, NULL, key, iv16) != 1)
        goto out;
    ok = EVP_EncryptUpdate(x, out, &n, in, (int)len) == 1 && (size_t)n == len;
out:
    EVP_CIPHER_CTX_free(x);
    return ok;
}

static int hkdf(int mode, int md, const uint8_t *salt, size_t salt_len, const uint8_t *key, size_t key_len,
                const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len) {
    EVP_KDF *kdf = hkdf_kdf();
    EVP_KDF_CTX *x = kdf == NULL ? NULL : EVP_KDF_CTX_new(kdf);
    OSSL_PARAM p[6], *q = p;
    int ok = 0;
    if (x == NULL || (md != 0 && md != 1))
        goto out;
    *q++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    *q++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md == 0 ? "SHA256" : "SHA384", 0);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key, key_len);
    if (salt != NULL)
        *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    if (info != NULL)
        *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, info_len);
    *q = OSSL_PARAM_construct_end();
    ok = EVP_KDF_derive(x, out, out_len, p) == 1;
out:
    EVP_KDF_CTX_free(x);
    return ok;
}
int nbtls_sys_hkdf_extract(int md, const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                           uint8_t *out, size_t out_len) {
    return hkdf(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, md, salt, salt_len, ikm, ikm_len, NULL, 0, out, out_len);
}
int nbtls_sys_hkdf_expand(int md, const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,
                          uint8_t *out, size_t out_len) {
    return hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, md, NULL, 0, prk, prk_len, info, info_len, out, out_len);
}
void nbtls_sys_cleanse(void *p, size_t len) { OPENSSL_cleanse(p, len); }
int nbtls_sys_memeq_ct(const void *a, const void *b, size_t len) { return CRYPTO_memcmp(a, b, len) == 0; }
