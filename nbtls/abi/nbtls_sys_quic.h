/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * nbtls_sys_quic.h — OpenSSL surface for the QUIC part (built with -Dquic only).
 * Same rule as nbtls_sys.h: values and forwarders only, no decisions. A
 * "forwarder" here may be a fixed sequence of EVP calls for one primitive
 * (one AEAD seal, one HKDF expand): no branching beyond error checks.
 */
#ifndef NBTLS_SYS_QUIC_H
#define NBTLS_SYS_QUIC_H
#include <stddef.h>
#include <stdint.h>
#include "nbtls_sys.h"

/* OSSL_RECORD_PROTECTION_LEVEL_* */
extern const uint32_t NBTLS_SYS_QUIC_LEVEL_NONE, NBTLS_SYS_QUIC_LEVEL_EARLY, NBTLS_SYS_QUIC_LEVEL_HANDSHAKE,
    NBTLS_SYS_QUIC_LEVEL_APPLICATION;

/* SSL_set_quic_tls_cbs with a table of exactly these six callbacks, all called with `arg`. */
typedef int (*nbtls_sys_qcb_send)(nbtls_sys_ssl *s, const uint8_t *buf, size_t len, size_t *consumed, void *arg);
typedef int (*nbtls_sys_qcb_recv)(nbtls_sys_ssl *s, const uint8_t **buf, size_t *len, void *arg);
typedef int (*nbtls_sys_qcb_release)(nbtls_sys_ssl *s, size_t len, void *arg);
typedef int (*nbtls_sys_qcb_yield)(nbtls_sys_ssl *s, uint32_t level, int direction, const uint8_t *secret, size_t len,
                                   void *arg);
typedef int (*nbtls_sys_qcb_params)(nbtls_sys_ssl *s, const uint8_t *params, size_t len, void *arg);
typedef int (*nbtls_sys_qcb_alert)(nbtls_sys_ssl *s, uint8_t code, void *arg);
int nbtls_sys_ssl_set_quic_tls_cbs(nbtls_sys_ssl *s, nbtls_sys_qcb_send, nbtls_sys_qcb_recv, nbtls_sys_qcb_release,
                                   nbtls_sys_qcb_yield, nbtls_sys_qcb_params, nbtls_sys_qcb_alert, void *arg);
int nbtls_sys_ssl_set_quic_transport_params(nbtls_sys_ssl *s, const uint8_t *p, size_t len);

int nbtls_sys_ssl_is_tls(nbtls_sys_ssl *s);        /* SSL_is_tls */
int nbtls_sys_ssl_in_before(nbtls_sys_ssl *s);     /* SSL_in_before */
void nbtls_sys_ssl_set_role(nbtls_sys_ssl *s, int client); /* SSL_set_connect_state / SSL_set_accept_state */
/* protocol id of SSL_get_pending_cipher, 0 if none */
uint16_t nbtls_sys_ssl_pending_suite(nbtls_sys_ssl *s);
/* protocol ids of SSL_get_ciphers in order; returns the total count (may exceed max) */
size_t nbtls_sys_ssl_cipher_ids(nbtls_sys_ssl *s, uint16_t *ids, size_t max);
int nbtls_sys_ssl_set_ciphersuites(nbtls_sys_ssl *s, const char *list); /* SSL_set_ciphersuites */

/* ex_data link: one pointer stored on the SSL, released by `release` when the
 * SSL itself is freed (last reference), whoever frees it. */
typedef void (*nbtls_sys_release_fn)(void *ptr);
int nbtls_sys_ssl_attach(nbtls_sys_ssl *s, void *ptr, nbtls_sys_release_fn release);

/* primitives; AAD = aad || aad2 (aad2 may be NULL); alg: 0 AES-128-GCM, 1 AES-256-GCM, 2 ChaCha20-Poly1305 (key 16/32/32, nonce 12, tag 16) */
int nbtls_sys_aead_seal(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                        const uint8_t *aad2, size_t aad2_len, uint8_t *buf, size_t len, uint8_t *tag);
/* 1 ok, 0 authentication failure, -1 other error */
int nbtls_sys_aead_open(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                        const uint8_t *aad2, size_t aad2_len, uint8_t *buf, size_t len, const uint8_t *tag);
/* Keyed contexts: the key schedule is set up once per packet-protection key,
 * so a packet costs only the IV and the AEAD itself. A context is owned by one
 * nbtls key and used by one thread at a time (the qsession's QO2 check).
 * _free(NULL) is a no-op; freeing cleanses the key schedule. */
typedef struct nbtls_sys_aead nbtls_sys_aead;
typedef struct nbtls_sys_hp nbtls_sys_hp;
nbtls_sys_aead *nbtls_sys_aead_new(int alg, const uint8_t *key, int encrypt); /* NULL on failure */
void nbtls_sys_aead_free(nbtls_sys_aead *x);
int nbtls_sys_aead_seal_ctx(nbtls_sys_aead *x, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, uint8_t *buf,
                            size_t len, uint8_t *tag);
/* 1 ok, 0 authentication failure, -1 other error; the context stays usable either way */
int nbtls_sys_aead_open_ctx(nbtls_sys_aead *x, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, uint8_t *buf,
                            size_t len, const uint8_t *tag);
/* header protection: alg as above (AES-ECB for 0/1, ChaCha20 for 2) */
nbtls_sys_hp *nbtls_sys_hp_new(int alg, const uint8_t *key);
void nbtls_sys_hp_free(nbtls_sys_hp *x);
int nbtls_sys_hp_mask(nbtls_sys_hp *x, const uint8_t *sample16, uint8_t *mask5);
/* one AES-ECB block (key 16 or 32 bytes) */
int nbtls_sys_aes_ecb_block(const uint8_t *key, size_t key_len, const uint8_t *in, uint8_t *out);
/* ChaCha20 keystream XOR: iv16 = 32-bit little-endian counter || 96-bit nonce (OpenSSL EVP_chacha20 layout) */
int nbtls_sys_chacha20(const uint8_t *key, const uint8_t *iv16, const uint8_t *in, uint8_t *out, size_t len);
/* md: 0 SHA-256, 1 SHA-384 */
int nbtls_sys_hkdf_extract(int md, const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                           uint8_t *out, size_t out_len);
int nbtls_sys_hkdf_expand(int md, const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,
                          uint8_t *out, size_t out_len);
void nbtls_sys_cleanse(void *p, size_t len); /* OPENSSL_cleanse */
int nbtls_sys_memeq_ct(const void *a, const void *b, size_t len); /* CRYPTO_memcmp == 0 */
#endif
