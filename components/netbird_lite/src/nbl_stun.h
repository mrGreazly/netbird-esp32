// SPDX-License-Identifier: Apache-2.0
// Pure STUN (RFC 5389) functions for ICE connectivity checks (RFC 8445): binding messages with
// short-term credentials (MESSAGE-INTEGRITY, HMAC-SHA1) and FINGERPRINT. No dependencies.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_STUN_HDR 20
#define NBL_STUN_COOKIE 0x2112A442u
#define NBL_STUN_TXID 12
/* Longest STUN message parsed; ICE checks are about 100 bytes */
#define NBL_STUN_MAX 548

/* Message types (class and method combined) */
#define NBL_STUN_BINDING_REQ 0x0001
#define NBL_STUN_BINDING_IND 0x0011
#define NBL_STUN_BINDING_OK 0x0101
#define NBL_STUN_BINDING_ERR 0x0111

/* Attributes */
#define NBL_STUN_A_MAPPED_ADDRESS 0x0001
#define NBL_STUN_A_USERNAME 0x0006
#define NBL_STUN_A_INTEGRITY 0x0008
#define NBL_STUN_A_XOR_MAPPED_ADDRESS 0x0020
#define NBL_STUN_A_PRIORITY 0x0024
#define NBL_STUN_A_USE_CANDIDATE 0x0025
#define NBL_STUN_A_FINGERPRINT 0x8028
#define NBL_STUN_A_ICE_CONTROLLED 0x8029
#define NBL_STUN_A_ICE_CONTROLLING 0x802A

typedef struct {
    uint16_t type;
    const uint8_t *txid;      /* NBL_STUN_TXID bytes inside the message */
    const uint8_t *username;  /* not NUL-terminated; NULL if absent */
    size_t username_len;
    bool has_priority;
    uint32_t priority;
    bool use_candidate;
    bool controlling, controlled; /* ICE-CONTROLLING / ICE-CONTROLLED present */
    bool has_addr;            /* XOR-MAPPED-ADDRESS (IPv4), or MAPPED-ADDRESS if that is absent */
    uint32_t addr_ip;         /* network byte order */
    uint16_t addr_port;       /* host byte order */
    size_t integrity_off;     /* offset of the MESSAGE-INTEGRITY attribute, 0 = absent */
    bool fingerprint;         /* FINGERPRINT present (last attribute) and correct */
} nbl_stun_msg_t;

/** Quick test for demultiplexing a UDP payload: STUN header with the magic cookie and a length
 *  that matches the datagram. WireGuard messages never pass (their bytes 4-7 are a sender index
 *  or a counter, not the cookie, and their first byte is 1..4 with three zero bytes). */
bool nbl_stun_is(const uint8_t *p, size_t len);

/** Parses a STUN message. Returns 0, or -1 if it is malformed (bad header, truncated attribute,
 *  a wrong FINGERPRINT). Attributes after MESSAGE-INTEGRITY other than FINGERPRINT are ignored,
 *  as RFC 5389 requires, and so are attributes after FINGERPRINT (NetBird's pion/ice fork appends
 *  one there). Unknown attributes are skipped. */
int nbl_stun_parse(const uint8_t *p, size_t len, nbl_stun_msg_t *m);

/** Checks MESSAGE-INTEGRITY of a parsed message with the short-term key (the ICE password). */
bool nbl_stun_check_integrity(const uint8_t *p, const nbl_stun_msg_t *m, const char *key, size_t key_len);

/* Message builder. Attributes are appended in order; finish() adds MESSAGE-INTEGRITY (if a key is
 * given) and FINGERPRINT. Any overflow is remembered and makes finish() return 0. */
typedef struct {
    uint8_t *buf;
    size_t cap, len;
    bool err;
} nbl_stun_wr_t;

void nbl_stun_begin(nbl_stun_wr_t *w, uint8_t *buf, size_t cap, uint16_t type, const uint8_t txid[NBL_STUN_TXID]);
void nbl_stun_put(nbl_stun_wr_t *w, uint16_t attr, const void *data, size_t len);
void nbl_stun_put_u32(nbl_stun_wr_t *w, uint16_t attr, uint32_t v);
void nbl_stun_put_u64(nbl_stun_wr_t *w, uint16_t attr, uint64_t v);
/** XOR-MAPPED-ADDRESS for an IPv4 address (network byte order) and port (host byte order). */
void nbl_stun_put_xor_addr(nbl_stun_wr_t *w, uint32_t ip, uint16_t port);
/** Returns the message length, or 0 if the buffer was too small. */
size_t nbl_stun_finish(nbl_stun_wr_t *w, const char *key, size_t key_len);

/* Primitives, exposed for the tests */
void nbl_sha1(const uint8_t *data, size_t len, uint8_t out[20]);
void nbl_hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t out[20]);
uint32_t nbl_crc32(const uint8_t *data, size_t len);
uint32_t nbl_crc32_update(uint32_t crc, const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif
