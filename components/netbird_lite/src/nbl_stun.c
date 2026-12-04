// SPDX-License-Identifier: Apache-2.0
#include "nbl_stun.h"

#include <string.h>

#define FINGERPRINT_XOR 0x5354554eu

/* ---------------- SHA-1 (FIPS 180-4), HMAC-SHA1 (RFC 2104), CRC-32 ---------------- */
/* Small and self-contained so that this module stays pure; only short STUN messages are hashed. */

typedef struct {
    uint32_t h[5];
    uint64_t total;
    uint8_t buf[64];
    size_t n;
} sha1_t;

static uint32_t rol(uint32_t x, int n)
{
    return x << n | x >> (32 - n);
}

static void sha1_block(uint32_t h[5], const uint8_t *b)
{
    uint32_t w[16];
    for (int i = 0; i < 16; i++) {
        w[i] = (uint32_t)b[4 * i] << 24 | (uint32_t)b[4 * i + 1] << 16 | (uint32_t)b[4 * i + 2] << 8 | b[4 * i + 3];
    }
    uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        if (i >= 16) {
            w[i & 15] = rol(w[(i + 13) & 15] ^ w[(i + 8) & 15] ^ w[(i + 2) & 15] ^ w[i & 15], 1);
        }
        uint32_t f, k;
        if (i < 20) {
            f = (bb & c) | (~bb & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = bb ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (bb & c) | (bb & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = bb ^ c ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t t = rol(a, 5) + f + e + k + w[i & 15];
        e = d;
        d = c;
        c = rol(bb, 30);
        bb = a;
        a = t;
    }
    h[0] += a;
    h[1] += bb;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

static void sha1_init(sha1_t *s)
{
    static const uint32_t iv[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    memcpy(s->h, iv, sizeof(iv));
    s->total = 0;
    s->n = 0;
}

static void sha1_update(sha1_t *s, const uint8_t *d, size_t len)
{
    s->total += len;
    while (len) {
        size_t k = 64 - s->n < len ? 64 - s->n : len;
        memcpy(s->buf + s->n, d, k);
        s->n += k;
        d += k;
        len -= k;
        if (s->n == 64) {
            sha1_block(s->h, s->buf);
            s->n = 0;
        }
    }
}

static void sha1_final(sha1_t *s, uint8_t out[20])
{
    uint64_t bits = s->total * 8;
    uint8_t pad = 0x80;
    sha1_update(s, &pad, 1);
    pad = 0;
    while (s->n != 56) {
        sha1_update(s, &pad, 1);
    }
    uint8_t l[8];
    for (int i = 0; i < 8; i++) {
        l[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha1_update(s, l, 8);
    for (int i = 0; i < 5; i++) {
        out[4 * i] = (uint8_t)(s->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(s->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)s->h[i];
    }
}

void nbl_sha1(const uint8_t *data, size_t len, uint8_t out[20])
{
    sha1_t s;
    sha1_init(&s);
    sha1_update(&s, data, len);
    sha1_final(&s, out);
}

/* HMAC over the concatenation a | b */
static void hmac2(const uint8_t *key, size_t key_len, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                  uint8_t out[20])
{
    uint8_t k[64] = {0}, pad[64], inner[20];
    if (key_len > 64) {
        nbl_sha1(key, key_len, k);
    } else if (key_len) {
        memcpy(k, key, key_len);
    }
    sha1_t s;
    for (int i = 0; i < 64; i++) {
        pad[i] = k[i] ^ 0x36;
    }
    sha1_init(&s);
    sha1_update(&s, pad, 64);
    sha1_update(&s, a, al);
    sha1_update(&s, b, bl);
    sha1_final(&s, inner);
    for (int i = 0; i < 64; i++) {
        pad[i] = k[i] ^ 0x5c;
    }
    sha1_init(&s);
    sha1_update(&s, pad, 64);
    sha1_update(&s, inner, 20);
    sha1_final(&s, out);
}

void nbl_hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t out[20])
{
    hmac2(key, key_len, data, len, NULL, 0, out);
}

uint32_t nbl_crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    uint32_t c = ~crc;
    for (size_t i = 0; i < len; i++) {
        c ^= data[i];
        for (int b = 0; b < 8; b++) {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
        }
    }
    return ~c;
}

uint32_t nbl_crc32(const uint8_t *data, size_t len)
{
    return nbl_crc32_update(0, data, len);
}

/* ---------------- Parsing ---------------- */

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

bool nbl_stun_is(const uint8_t *p, size_t len)
{
    return len >= NBL_STUN_HDR && (p[0] & 0xc0) == 0 && rd32(p + 4) == NBL_STUN_COOKIE &&
           (size_t)rd16(p + 2) + NBL_STUN_HDR == len && (len & 3) == 0;
}

int nbl_stun_parse(const uint8_t *p, size_t len, nbl_stun_msg_t *m)
{
    memset(m, 0, sizeof(*m));
    if (!nbl_stun_is(p, len)) {
        return -1;
    }
    m->type = rd16(p);
    m->txid = p + 8;
    bool after_integrity = false, xor_seen = false;
    size_t off = NBL_STUN_HDR;
    while (off < len) {
        if (len - off < 4) {
            return -1; /* truncated attribute header */
        }
        uint16_t at = rd16(p + off), al = rd16(p + off + 2);
        size_t padded = ((size_t)al + 3) & ~(size_t)3;
        if (padded > len - off - 4) {
            return -1;
        }
        const uint8_t *v = p + off + 4;
        if (m->fingerprint) {
            /* NetBird's pion/ice fork appends a candidate pair ID (0x8100) after FINGERPRINT,
             * against RFC 5389: skipped */
        } else if (at == NBL_STUN_A_FINGERPRINT) {
            /* the CRC covers the message up to FINGERPRINT, with the header length counting to
             * its end (as for MESSAGE-INTEGRITY, attributes appended later are excluded) */
            uint8_t hdr[4];
            size_t l = off + 8 - NBL_STUN_HDR;
            memcpy(hdr, p, 4);
            hdr[2] = (uint8_t)(l >> 8);
            hdr[3] = (uint8_t)l;
            uint32_t crc = nbl_crc32_update(nbl_crc32_update(0, hdr, 4), p + 4, off - 4);
            if (al != 4 || (crc ^ FINGERPRINT_XOR) != rd32(v)) {
                return -1;
            }
            m->fingerprint = true;
        } else if (!after_integrity) {
            switch (at) {
            case NBL_STUN_A_USERNAME:
                m->username = v;
                m->username_len = al;
                break;
            case NBL_STUN_A_INTEGRITY:
                if (al != 20) {
                    return -1;
                }
                m->integrity_off = off;
                after_integrity = true;
                break;
            case NBL_STUN_A_PRIORITY:
                if (al != 4) {
                    return -1;
                }
                m->has_priority = true;
                m->priority = rd32(v);
                break;
            case NBL_STUN_A_USE_CANDIDATE:
                m->use_candidate = true;
                break;
            case NBL_STUN_A_ICE_CONTROLLED:
            case NBL_STUN_A_ICE_CONTROLLING:
                if (al != 8) {
                    return -1;
                }
                if (at == NBL_STUN_A_ICE_CONTROLLED) {
                    m->controlled = true;
                } else {
                    m->controlling = true;
                }
                break;
            case NBL_STUN_A_XOR_MAPPED_ADDRESS:
            case NBL_STUN_A_MAPPED_ADDRESS:
                /* IPv4 only (family 1, 8 bytes); XOR-MAPPED-ADDRESS wins over MAPPED-ADDRESS */
                if (al == 8 && v[1] == 1 && !(at == NBL_STUN_A_MAPPED_ADDRESS && xor_seen)) {
                    uint8_t ip[4];
                    memcpy(ip, v + 4, 4);
                    m->addr_port = rd16(v + 2);
                    if (at == NBL_STUN_A_XOR_MAPPED_ADDRESS) {
                        m->addr_port ^= (uint16_t)(NBL_STUN_COOKIE >> 16);
                        for (int i = 0; i < 4; i++) {
                            ip[i] ^= p[4 + i]; /* the cookie in network byte order */
                        }
                        xor_seen = true;
                    }
                    memcpy(&m->addr_ip, ip, 4);
                    m->has_addr = true;
                }
                break;
            default:
                break;
            }
        }
        off += 4 + padded;
    }
    return 0;
}

bool nbl_stun_check_integrity(const uint8_t *p, const nbl_stun_msg_t *m, const char *key, size_t key_len)
{
    if (!m->integrity_off) {
        return false;
    }
    /* The HMAC covers the message up to MESSAGE-INTEGRITY, with the header length counting up to
     * the end of that attribute (a FINGERPRINT after it is excluded). */
    uint8_t hdr[NBL_STUN_HDR], mac[20];
    memcpy(hdr, p, NBL_STUN_HDR);
    size_t l = m->integrity_off + 24 - NBL_STUN_HDR;
    hdr[2] = (uint8_t)(l >> 8);
    hdr[3] = (uint8_t)l;
    hmac2((const uint8_t *)key, key_len, hdr, NBL_STUN_HDR, p + NBL_STUN_HDR, m->integrity_off - NBL_STUN_HDR, mac);
    const uint8_t *got = p + m->integrity_off + 4;
    uint8_t diff = 0;
    for (int i = 0; i < 20; i++) {
        diff |= (uint8_t)(mac[i] ^ got[i]);
    }
    return diff == 0;
}

/* ---------------- Building ---------------- */

static void set_len(nbl_stun_wr_t *w, size_t total)
{
    size_t l = total - NBL_STUN_HDR;
    w->buf[2] = (uint8_t)(l >> 8);
    w->buf[3] = (uint8_t)l;
}

void nbl_stun_begin(nbl_stun_wr_t *w, uint8_t *buf, size_t cap, uint16_t type, const uint8_t txid[NBL_STUN_TXID])
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->err = cap < NBL_STUN_HDR;
    if (w->err) {
        return;
    }
    buf[0] = (uint8_t)(type >> 8);
    buf[1] = (uint8_t)type;
    buf[2] = buf[3] = 0;
    buf[4] = (uint8_t)(NBL_STUN_COOKIE >> 24);
    buf[5] = (uint8_t)(NBL_STUN_COOKIE >> 16);
    buf[6] = (uint8_t)(NBL_STUN_COOKIE >> 8);
    buf[7] = (uint8_t)NBL_STUN_COOKIE;
    memcpy(buf + 8, txid, NBL_STUN_TXID);
    w->len = NBL_STUN_HDR;
}

void nbl_stun_put(nbl_stun_wr_t *w, uint16_t attr, const void *data, size_t len)
{
    size_t padded = (len + 3) & ~(size_t)3;
    if (w->err || len > 0xffff || padded + 4 > w->cap - w->len) {
        w->err = true;
        return;
    }
    uint8_t *a = w->buf + w->len;
    a[0] = (uint8_t)(attr >> 8);
    a[1] = (uint8_t)attr;
    a[2] = (uint8_t)(len >> 8);
    a[3] = (uint8_t)len;
    if (len) {
        memcpy(a + 4, data, len);
    }
    memset(a + 4 + len, 0, padded - len);
    w->len += 4 + padded;
}

void nbl_stun_put_u32(nbl_stun_wr_t *w, uint16_t attr, uint32_t v)
{
    uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    nbl_stun_put(w, attr, b, 4);
}

void nbl_stun_put_u64(nbl_stun_wr_t *w, uint16_t attr, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; i++) {
        b[i] = (uint8_t)(v >> (56 - 8 * i));
    }
    nbl_stun_put(w, attr, b, 8);
}

void nbl_stun_put_xor_addr(nbl_stun_wr_t *w, uint32_t ip, uint16_t port)
{
    uint8_t b[8], a[4];
    memcpy(a, &ip, 4);
    uint16_t xp = port ^ (uint16_t)(NBL_STUN_COOKIE >> 16);
    b[0] = 0;
    b[1] = 1; /* IPv4 */
    b[2] = (uint8_t)(xp >> 8);
    b[3] = (uint8_t)xp;
    for (int i = 0; i < 4; i++) {
        b[4 + i] = (uint8_t)(a[i] ^ (uint8_t)(NBL_STUN_COOKIE >> (24 - 8 * i)));
    }
    nbl_stun_put(w, NBL_STUN_A_XOR_MAPPED_ADDRESS, b, 8);
}

size_t nbl_stun_finish(nbl_stun_wr_t *w, const char *key, size_t key_len)
{
    if (key && !w->err && w->cap - w->len >= 24) {
        uint8_t mac[20];
        set_len(w, w->len + 24);
        nbl_hmac_sha1((const uint8_t *)key, key_len, w->buf, w->len, mac);
        nbl_stun_put(w, NBL_STUN_A_INTEGRITY, mac, 20);
    } else if (key) {
        w->err = true;
    }
    if (w->err || w->cap - w->len < 8) {
        return 0;
    }
    set_len(w, w->len + 8);
    nbl_stun_put_u32(w, NBL_STUN_A_FINGERPRINT, nbl_crc32(w->buf, w->len) ^ FINGERPRINT_XOR);
    return w->err ? 0 : w->len;
}
