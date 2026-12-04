// libFuzzer target for STUN parsing (nbl_stun.c), candidate lines and the ICE agent (nbl_ice.c).
// The input is used three ways: as a candidate line, as one STUN message, and as a sequence of
// datagrams fed into two agents (one controlling, one controlled) with a moving clock. Some
// messages are re-signed with the agent's password so that the authenticated paths are reached.
//
// Datagram records: [ctl][len][len bytes]
//   ctl bit 0: target agent; bit 1: re-sign as a valid request/response for the agent;
//   bits 2-4: clock step; bits 5-6: source address selector.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_ice.h"
#include "nbl_stun.h"

static uint32_t rng;
void nbl_random(void *buf, size_t n)
{
    uint8_t *b = buf;
    for (size_t i = 0; i < n; i++) {
        rng = rng * 1103515245u + 12345u;
        b[i] = (uint8_t)(rng >> 16);
    }
}

static size_t sent;
static void sink(void *ctx, uint32_t ip, uint16_t port, const uint8_t *msg, size_t len)
{
    (void)ctx;
    (void)ip;
    (void)port;
    nbl_stun_msg_t m;
    if (nbl_stun_parse(msg, len, &m) != 0 || !m.fingerprint) {
        abort(); /* everything the agent sends must be valid STUN */
    }
    sent++;
}

static const uint32_t addrs[4] = {0x0101a8c0u, 0x0201a8c0u, 0x01000a0au, 0};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    rng = 1;
    nbl_ice_cand_t c;
    if (nbl_ice_cand_parse((const char *)data, size, &c) == 0 && c.port == 0) {
        abort();
    }
    nbl_stun_msg_t m;
    if (nbl_stun_parse(data, size, &m) == 0) {
        (void)nbl_stun_check_integrity(data, &m, "pwd", 3);
        if (m.username_len > size) {
            abort();
        }
    }

    static nbl_ice_t ag[2];
    nbl_ice_reset(&ag[0]);
    nbl_ice_reset(&ag[1]);
    for (int i = 0; i < 3; i++) {
        nbl_ice_cand_t rc = {addrs[i], (uint16_t)(51820 + i), NBL_ICE_PRIO_HOST, NBL_CAND_HOST};
        nbl_ice_add_remote(&ag[0], &rc);
        nbl_ice_add_remote(&ag[1], &rc);
    }
    nbl_ice_start(&ag[0], "aaaaaaaaaaaaaaaa", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "bbbb", "BBBBBBBBBBBBBBBBBBBBBB", true, 0);
    nbl_ice_start(&ag[1], "bbbb", "BBBBBBBBBBBBBBBBBBBBBB", "aaaaaaaaaaaaaaaa", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", false, 0);

    static nbl_srflx_t sx; /* our server-reflexive address: the STUN server is addrs[0] */
    memset(&sx, 0, sizeof(sx));
    nbl_srflx_set_server(&sx, addrs[0], 51820, 0);

    static const uint32_t steps[8] = {0, 1, 49, 50, 250, 4000, 12000, 0x80000000u};
    uint32_t now = 0;
    size_t pos = 0;
    uint8_t buf[NBL_STUN_MAX + 64];
    while (size - pos >= 2) {
        uint8_t ctl = data[pos], len = data[pos + 1];
        pos += 2;
        if (len > size - pos) {
            len = (uint8_t)(size - pos);
        }
        nbl_ice_t *a = &ag[ctl & 1];
        now += steps[(ctl >> 2) & 7];
        uint32_t ip = addrs[(ctl >> 5) & 3];
        uint16_t port = (uint16_t)(51820 + ((ctl >> 5) & 3));
        size_t n = len;
        if (ctl & 2) {
            /* a well-formed message for this agent: request with its username or a response to
             * the last check of a pair; the payload bytes become attributes */
            nbl_stun_wr_t w;
            bool req = len & 1;
            const uint8_t *txid = (len & 8) ? sx.txid : a->npairs ? a->pairs[len % a->npairs].txid : data;
            uint8_t zero[12] = {0};
            nbl_stun_begin(&w, buf, sizeof(buf), req ? NBL_STUN_BINDING_REQ : NBL_STUN_BINDING_OK,
                           size - pos >= 12 && (len & 2) ? data + pos : (a->npairs || (len & 8) ? txid : zero));
            if (req) {
                char user[2 * NBL_ICE_CRED_CAP];
                size_t ul = strlen(a->lufrag);
                memcpy(user, a->lufrag, ul);
                user[ul++] = ':';
                memcpy(user + ul, a->rufrag, strlen(a->rufrag));
                ul += strlen(a->rufrag);
                nbl_stun_put(&w, NBL_STUN_A_USERNAME, user, ul);
                if (len & 4) {
                    nbl_stun_put(&w, NBL_STUN_A_USE_CANDIDATE, NULL, 0);
                }
            } else {
                nbl_stun_put_xor_addr(&w, ip, port);
            }
            const char *key = req ? a->lpwd : a->rpwd;
            n = nbl_stun_finish(&w, key, strlen(key));
        } else {
            memcpy(buf, data + pos, len);
        }
        pos += len;
        if (n && nbl_stun_parse(buf, n, &m) == 0) {
            if (!nbl_srflx_on_stun(&sx, &m, ip, port, now)) {
                nbl_ice_on_stun(a, buf, &m, ip, port, now, sink, NULL);
            }
        }
        nbl_srflx_tick(&sx, now, sink, NULL);
        uint32_t sip;
        uint16_t sport;
        if (nbl_srflx_get(&sx, now, &sip, &sport) && (!sip || !sport)) {
            abort();
        }
        nbl_ice_tick(&ag[0], now, sink, NULL);
        nbl_ice_tick(&ag[1], now, sink, NULL);
        for (int i = 0; i < 2; i++) {
            uint32_t pip;
            uint16_t pport;
            if (nbl_ice_path(&ag[i], &pip, &pport) && !nbl_ice_knows(&ag[i], pip, pport)) {
                abort(); /* the selected pair is always a known one */
            }
            if (ag[i].npairs > NBL_ICE_MAX_CANDS || ag[i].selected >= ag[i].npairs) {
                abort();
            }
        }
    }
    return 0;
}
