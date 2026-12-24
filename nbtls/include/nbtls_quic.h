/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * nbtls_quic.h — TLS 1.3 handshake and packet protection for a QUIC stack
 * (RFC 9001), on OpenSSL >= 3.5. Present only in a library built with -Dquic
 * (check nbtls_features() & NBTLS_FEATURE_QUIC). Contract: CONTRACT-quic.md;
 * property IDs are cited in brackets.
 *
 * nbtls does not implement QUIC: packets, frames, CRYPTO reassembly and loss
 * recovery are the caller's. The caller hands in received CRYPTO bytes, calls
 * nbtls_quic_handshake, then pulls new keys first and CRYPTO bytes to send
 * second, until both report nothing [QS1][QS2]. nbtls calls nothing back.
 *
 * Ownership [QM5]: the qsession is the only object a caller owns. Keys live
 * inside it and are named by id; an id that is not live returns
 * NBTLS_QUIC_MISUSE, never undefined behaviour [QK3]. Secrets never leave
 * nbtls [QM4].
 */
#ifndef NBTLS_QUIC_H
#define NBTLS_QUIC_H

#include "nbtls.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NBTLS_QUIC_ABI_VERSION 1u

typedef struct nbtls_quic nbtls_quic; /* opaque */
typedef uint64_t nbtls_quic_key_id;   /* 0 is never a valid id [QK1] */

typedef enum nbtls_quic_status {
    NBTLS_QUIC_OK = 0,
    NBTLS_QUIC_WANT_DATA = 1,        /* more CRYPTO bytes needed (provide, then call again) [QS1] */
    NBTLS_QUIC_ERROR = 2,            /* fatal; nbtls_quic_alert / nbtls_quic_last_error say why [QS5] */
    NBTLS_QUIC_MISUSE = 3,           /* contract violation detected; nothing was done */
    NBTLS_QUIC_AUTH_FAILED = 4,      /* nbtls_quic_open: packet not authentic; key unchanged [QK2] */
    NBTLS_QUIC_BUFFER_EXCEEDED = 5,  /* provide over NBTLS_QUIC_MAX_PENDING_IN; nothing taken [QM3] */
    NBTLS_QUIC_SHORT_BUFFER = 6,     /* output buffer too small; *out_n = size needed, nothing copied */
} nbtls_quic_status;

/* encryption levels (= OpenSSL's OSSL_RECORD_PROTECTION_LEVEL_*) */
#define NBTLS_QUIC_INITIAL 0u
#define NBTLS_QUIC_EARLY 1u /* never used: no 0-RTT [QS6] */
#define NBTLS_QUIC_HANDSHAKE 2u
#define NBTLS_QUIC_APPLICATION 3u

#define NBTLS_QUIC_MAX_PENDING_IN (64u * 1024u)
#define NBTLS_QUIC_MAX_PENDING_OUT (256u * 1024u)

#define NBTLS_QUIC_V1 0x00000001u

/* suites (TLS protocol ids) [QX1] */
#define NBTLS_QUIC_AES_128_GCM_SHA256 0x1301u
#define NBTLS_QUIC_AES_256_GCM_SHA384 0x1302u
#define NBTLS_QUIC_CHACHA20_POLY1305_SHA256 0x1303u

#define NBTLS_QUIC_DIR_READ 0u
#define NBTLS_QUIC_DIR_WRITE 1u

typedef struct nbtls_quic_key_info {
    uint16_t suite;           /* NBTLS_QUIC_* suite id */
    uint32_t level;           /* NBTLS_QUIC_INITIAL .. APPLICATION */
    uint32_t direction;       /* NBTLS_QUIC_DIR_* */
    uint32_t generation;      /* key phase generation, 0 for the first key of a level */
    uint32_t tag_len;         /* 16 */
    uint64_t confidentiality_limit; /* packets, RFC 9001 §6.6 */
    uint64_t integrity_limit;       /* failed decryptions, RFC 9001 §6.6 */
} nbtls_quic_key_info;

uint32_t nbtls_quic_abi_version(void);

/*
 * Create a qsession [QM1]. ssl: TLS SSL, no BIO, handshake not started,
 * configured by the caller (certificate, verification, ALPN, SNI, groups).
 * nbtls takes its own reference; sets the role, filters the TLS 1.3 suites to
 * those of [QX1] (order kept), installs OpenSSL's QUIC callbacks. flags: 0.
 * NULL on failure: nothing changed if a precondition failed; if OpenSSL failed
 * inside, discard the SSL (it may be partially configured).
 */
nbtls_quic *nbtls_quic_new(struct ssl_st *ssl, nbtls_role role, uint32_t flags);
/* Free the qsession, all its keys (wiped), its reference [QM5]. NULL: no-op. */
void nbtls_quic_free(nbtls_quic *q);

/* Our transport parameters (opaque bytes, copied). Before the first handshake call [QO3]. */
nbtls_quic_status nbtls_quic_set_transport_params(nbtls_quic *q, const uint8_t *p, size_t len);
/* Initial keys for dcid (RFC 9001 §5.2) [QK6]. Again after Retry: previous Initial ids are retired. */
nbtls_quic_status nbtls_quic_set_initial(nbtls_quic *q, uint32_t version, const uint8_t *dcid, size_t dcid_len,
                                         nbtls_quic_key_id *tx, nbtls_quic_key_id *rx);

/* Received CRYPTO bytes, in order, at the current read level [QO5][QS3]. */
nbtls_quic_status nbtls_quic_provide(nbtls_quic *q, uint32_t level, const uint8_t *buf, size_t len);
/* Drive the handshake / post-handshake messages [QS1][QS4]: OK, WANT_DATA, ERROR, MISUSE. */
nbtls_quic_status nbtls_quic_handshake(nbtls_quic *q);
/* Next new key, *id = 0 when none [QS2]. Take all keys before nbtls_quic_take_crypto. */
nbtls_quic_status nbtls_quic_take_key(nbtls_quic *q, nbtls_quic_key_id *id);
/*
 * CRYPTO bytes to send, one level per call: *level, up to len bytes, *out_n
 * (0 = nothing). MISUSE while new keys are waiting in nbtls_quic_take_key [QS2].
 */
nbtls_quic_status nbtls_quic_take_crypto(nbtls_quic *q, uint32_t *level, uint8_t *buf, size_t len, size_t *out_n);
/* Peer's transport parameters [QS7]: WANT_DATA before received, SHORT_BUFFER if len too small. */
nbtls_quic_status nbtls_quic_peer_transport_params(nbtls_quic *q, uint8_t *buf, size_t len, size_t *out_n);
/* TLS alert of the failure (0..255), or -1 [QS5]; QUIC's CONNECTION_CLOSE code is 0x0100 + alert. */
int nbtls_quic_alert(const nbtls_quic *q);
/* As nbtls_last_error [QE2]. */
size_t nbtls_quic_last_error(const nbtls_quic *q, char *buf, size_t len);
/* As nbtls_group [QG1]; names: nbtls_group_name (nbtls.h). */
uint16_t nbtls_quic_group(const nbtls_quic *q);

/* Packet protection [QK2]. pn: full packet number. tag: 16 bytes. */
nbtls_quic_status nbtls_quic_seal(nbtls_quic *q, nbtls_quic_key_id id, uint64_t pn, const uint8_t *hdr, size_t hdr_len,
                                  uint8_t *payload, size_t len, uint8_t *tag);
/* buf = ciphertext || tag; on OK, *out_len = len - 16 plaintext bytes in place. */
nbtls_quic_status nbtls_quic_open(nbtls_quic *q, nbtls_quic_key_id id, uint64_t pn, const uint8_t *hdr, size_t hdr_len,
                                  uint8_t *buf, size_t len, size_t *out_len);
nbtls_quic_status nbtls_quic_hp_mask(nbtls_quic *q, nbtls_quic_key_id id, const uint8_t *sample16, uint8_t *mask5);
nbtls_quic_status nbtls_quic_get_key_info(nbtls_quic *q, nbtls_quic_key_id id, nbtls_quic_key_info *info);
nbtls_quic_status nbtls_quic_retire(nbtls_quic *q, nbtls_quic_key_id id);           /* [QK4] */
nbtls_quic_status nbtls_quic_key_update(nbtls_quic *q, nbtls_quic_key_id id, nbtls_quic_key_id *next); /* [QK5] */

/* Standalone, allocate nothing [QK6]. */
typedef struct nbtls_quic_initial_info {
    size_t packet_len;  /* bytes of this packet (coalesced packets may follow) */
    size_t payload_off; /* plaintext payload starts here (in place) */
    size_t payload_len;
    uint64_t pn;        /* truncated packet number as sent */
    size_t pn_len;
} nbtls_quic_initial_info;
/*
 * Remove header protection from one Initial packet at pkt[0..len) and decrypt
 * it in place. sender: whose Initial it is. dcid NULL: take it from the packet
 * (a client's first Initial). OK, AUTH_FAILED (pkt unspecified), or MISUSE
 * (not an Initial of `version`, malformed, unknown version).
 */
nbtls_quic_status nbtls_quic_initial_open(uint32_t version, const uint8_t *dcid, size_t dcid_len, nbtls_role sender,
                                          uint8_t *pkt, size_t len, nbtls_quic_initial_info *out);
/*
 * Initial packet protection without a qsession [QK7]: the keys are derived
 * from (version, dcid, sender) on every call, on the stack, and wiped;
 * nothing is allocated. dcid: the client's original Destination Connection ID
 * (dcid_len 0..20). sender: whose packets (client or server Initial keys).
 * Same semantics as nbtls_quic_seal / nbtls_quic_open / nbtls_quic_hp_mask.
 */
nbtls_quic_status nbtls_quic_initial_seal(uint32_t version, const uint8_t *dcid, size_t dcid_len, nbtls_role sender,
                                          uint64_t pn, const uint8_t *hdr, size_t hdr_len, uint8_t *payload,
                                          size_t len, uint8_t *tag16);
nbtls_quic_status nbtls_quic_initial_open_payload(uint32_t version, const uint8_t *dcid, size_t dcid_len,
                                                  nbtls_role sender, uint64_t pn, const uint8_t *hdr, size_t hdr_len,
                                                  uint8_t *buf, size_t len, size_t *out_len);
nbtls_quic_status nbtls_quic_initial_hp_mask(uint32_t version, const uint8_t *dcid, size_t dcid_len, nbtls_role sender,
                                             const uint8_t *sample16, uint8_t *mask5);

/* Retry integrity tag over the pseudo-packet (RFC 9001 §5.8); pkt excludes the tag. */
nbtls_quic_status nbtls_quic_retry_tag(uint32_t version, const uint8_t *odcid, size_t odcid_len, const uint8_t *pkt,
                                       size_t len, uint8_t *tag16);
/* pkt includes the 16-byte tag at its end: OK or AUTH_FAILED. */
nbtls_quic_status nbtls_quic_retry_verify(uint32_t version, const uint8_t *odcid, size_t odcid_len, const uint8_t *pkt,
                                          size_t len);

#ifdef __cplusplus
}
#endif
#endif /* NBTLS_QUIC_H */
