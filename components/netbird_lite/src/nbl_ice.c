// SPDX-License-Identifier: Apache-2.0
#include "nbl_ice.h"

#include <stdio.h>
#include <string.h>

#include "nbl_crypto.h"

/* ---------------- Candidates ---------------- */

/* Next space-separated token of s[0..len) from *pos; returns its length (0 at the end). */
static size_t token(const char *s, size_t len, size_t *pos, const char **t)
{
    while (*pos < len && s[*pos] == ' ') {
        (*pos)++;
    }
    *t = s + *pos;
    size_t n = 0;
    while (*pos < len && s[*pos] != ' ') {
        (*pos)++;
        n++;
    }
    return n;
}

static bool tok_eq(const char *t, size_t n, const char *lit)
{
    size_t l = strlen(lit);
    if (n != l) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = t[i];
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (c != lit[i]) {
            return false;
        }
    }
    return true;
}

/* Decimal number of 1..10 digits, at most max */
static bool tok_num(const char *t, size_t n, uint32_t max, uint32_t *out)
{
    if (n == 0 || n > 10) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (t[i] < '0' || t[i] > '9') {
            return false;
        }
        v = v * 10 + (uint64_t)(t[i] - '0');
    }
    if (v > max) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool tok_ip4(const char *t, size_t n, uint32_t *ip)
{
    uint8_t b[4];
    size_t i = 0;
    for (int part = 0; part < 4; part++) {
        size_t start = i;
        while (i < n && t[i] != '.') {
            i++;
        }
        uint32_t v;
        if (i - start > 3 || !tok_num(t + start, i - start, 255, &v)) {
            return false;
        }
        b[part] = (uint8_t)v;
        if (part < 3) {
            if (i >= n) {
                return false;
            }
            i++; /* the dot */
        }
    }
    if (i != n) {
        return false;
    }
    memcpy(ip, b, 4);
    return true;
}

int nbl_ice_cand_parse(const char *s, size_t len, nbl_ice_cand_t *c)
{
    static const char prefix[] = "candidate:";
    if (len >= sizeof(prefix) - 1 && !memcmp(s, prefix, sizeof(prefix) - 1)) {
        s += sizeof(prefix) - 1;
        len -= sizeof(prefix) - 1;
    }
    size_t pos = 0, n;
    const char *t;
    uint32_t v;
    memset(c, 0, sizeof(*c));
    /* foundation, component */
    if ((n = token(s, len, &pos, &t)) == 0 || n > 32) {
        return -1;
    }
    n = token(s, len, &pos, &t);
    if (!tok_num(t, n, 65535, &v) || v != 1) {
        return -1;
    }
    n = token(s, len, &pos, &t);
    if (!tok_eq(t, n, "udp")) {
        return -1;
    }
    n = token(s, len, &pos, &t);
    if (!tok_num(t, n, 0xffffffffu, &c->priority)) {
        return -1;
    }
    n = token(s, len, &pos, &t);
    if (!tok_ip4(t, n, &c->ip)) {
        return -1; /* IPv6, mDNS names */
    }
    n = token(s, len, &pos, &t);
    if (!tok_num(t, n, 65535, &v) || v == 0) {
        return -1;
    }
    c->port = (uint16_t)v;
    n = token(s, len, &pos, &t);
    if (!tok_eq(t, n, "typ")) {
        return -1;
    }
    n = token(s, len, &pos, &t);
    if (tok_eq(t, n, "host")) {
        c->type = NBL_CAND_HOST;
    } else if (tok_eq(t, n, "srflx")) {
        c->type = NBL_CAND_SRFLX;
    } else if (tok_eq(t, n, "prflx")) {
        c->type = NBL_CAND_PRFLX;
    } else if (tok_eq(t, n, "relay")) {
        c->type = NBL_CAND_RELAY;
    } else {
        return -1;
    }
    return 0; /* related address and extensions are not needed */
}

int nbl_ice_cand_format(char *out, size_t cap, uint32_t ip, uint16_t port)
{
    uint8_t b[4];
    memcpy(b, &ip, 4);
    int n = snprintf(out, cap, "1 1 udp %lu %u.%u.%u.%u %u typ host", (unsigned long)NBL_ICE_PRIO_HOST, b[0], b[1],
                     b[2], b[3], (unsigned)port);
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

int nbl_ice_cand_format_srflx(char *out, size_t cap, uint32_t ip, uint16_t port, uint32_t bip, uint16_t bport)
{
    uint8_t b[4], r[4];
    memcpy(b, &ip, 4);
    memcpy(r, &bip, 4);
    int n = snprintf(out, cap, "2 1 udp %lu %u.%u.%u.%u %u typ srflx raddr %u.%u.%u.%u rport %u",
                     (unsigned long)NBL_ICE_PRIO_SRFLX, b[0], b[1], b[2], b[3], (unsigned)port, r[0], r[1], r[2],
                     r[3], (unsigned)bport);
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

/* ---------------- Agent ---------------- */

void nbl_ice_gen_creds(char ufrag[NBL_ICE_UFRAG_LEN + 1], char pwd[NBL_ICE_PWD_LEN + 1])
{
    static const char al[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    uint8_t r[NBL_ICE_UFRAG_LEN + NBL_ICE_PWD_LEN];
    nbl_random(r, sizeof(r));
    for (int i = 0; i < NBL_ICE_UFRAG_LEN; i++) {
        ufrag[i] = al[r[i] % 52];
    }
    for (int i = 0; i < NBL_ICE_PWD_LEN; i++) {
        pwd[i] = al[r[NBL_ICE_UFRAG_LEN + i] % 52];
    }
    ufrag[NBL_ICE_UFRAG_LEN] = 0;
    pwd[NBL_ICE_PWD_LEN] = 0;
}

static uint32_t since(uint32_t now, uint32_t t)
{
    return now - t; /* wraps correctly */
}

static int find_pair(const nbl_ice_t *a, uint32_t ip, uint16_t port)
{
    for (int i = 0; i < a->npairs; i++) {
        if (a->pairs[i].ip == ip && a->pairs[i].port == port) {
            return i;
        }
    }
    return -1;
}

void nbl_ice_reset(nbl_ice_t *a)
{
    memset(a, 0, sizeof(*a));
    a->selected = -1;
}

static void fail(nbl_ice_t *a)
{
    a->state = NBL_ICE_FAILED;
    a->selected = -1;
}

static void select_pair(nbl_ice_t *a, int i, uint32_t now)
{
    a->selected = i;
    a->state = NBL_ICE_CONNECTED;
    a->last_rx_ms = a->last_ka_ms = now;
    for (int j = 0; j < a->npairs; j++) {
        a->pairs[j].nominating = false;
        a->pairs[j].nominate_on_success = false;
    }
}

int nbl_ice_start(nbl_ice_t *a, const char *lufrag, const char *lpwd, const char *rufrag, const char *rpwd,
                  bool controlling, uint32_t now_ms)
{
    size_t lu = strlen(lufrag), lp = strlen(lpwd), ru = strlen(rufrag), rp = strlen(rpwd);
    if (!lu || !lp || !ru || !rp || lu > NBL_ICE_UFRAG_LEN || lp > NBL_ICE_PWD_LEN || ru >= NBL_ICE_CRED_CAP ||
        rp >= NBL_ICE_CRED_CAP) {
        return -1;
    }
    memcpy(a->lufrag, lufrag, lu + 1);
    memcpy(a->lpwd, lpwd, lp + 1);
    memcpy(a->rufrag, rufrag, ru + 1);
    memcpy(a->rpwd, rpwd, rp + 1);
    a->controlling = controlling;
    nbl_random(&a->tiebreaker, sizeof(a->tiebreaker));
    for (int i = 0; i < a->npairs; i++) {
        nbl_ice_pair_t *p = &a->pairs[i];
        p->state = NBL_PAIR_WAITING;
        p->tries = 0;
        p->nominating = p->nominate_on_success = false;
    }
    a->selected = -1;
    a->state = NBL_ICE_CHECKING;
    a->n_checks = a->n_answers = a->n_requests = a->n_rejected = 0;
    a->start_ms = now_ms;
    a->last_check_ms = now_ms - NBL_ICE_CHECK_MS;
    return 0;
}

int nbl_ice_add_remote(nbl_ice_t *a, const nbl_ice_cand_t *c)
{
    if (c->type == NBL_CAND_RELAY || !c->port) {
        return -1; /* no TURN */
    }
    if (find_pair(a, c->ip, c->port) >= 0) {
        return 0;
    }
    int i = a->npairs;
    if (i == NBL_ICE_MAX_CANDS) {
        for (i = 0; i < a->npairs; i++) {
            if (a->pairs[i].state == NBL_PAIR_FAILED && i != a->selected) {
                break;
            }
        }
        if (i == a->npairs) {
            return -1;
        }
    } else {
        a->npairs++;
    }
    nbl_ice_pair_t *p = &a->pairs[i];
    memset(p, 0, sizeof(*p));
    p->ip = c->ip;
    p->port = c->port;
    p->priority = c->priority;
    p->state = NBL_PAIR_WAITING;
    return 0;
}

static void send_check(nbl_ice_t *a, nbl_ice_pair_t *p, uint32_t now, bool new_txid, nbl_ice_send_fn send, void *ctx)
{
    if (new_txid) {
        nbl_random(p->txid, sizeof(p->txid));
    }
    char user[2 * NBL_ICE_CRED_CAP];
    int ul = snprintf(user, sizeof(user), "%s:%s", a->rufrag, a->lufrag);
    uint8_t buf[200];
    nbl_stun_wr_t w;
    nbl_stun_begin(&w, buf, sizeof(buf), NBL_STUN_BINDING_REQ, p->txid);
    nbl_stun_put(&w, NBL_STUN_A_USERNAME, user, ul > 0 ? (size_t)ul : 0);
    nbl_stun_put_u32(&w, NBL_STUN_A_PRIORITY, NBL_ICE_PRIO_PRFLX);
    if (a->controlling) {
        nbl_stun_put_u64(&w, NBL_STUN_A_ICE_CONTROLLING, a->tiebreaker);
        if (p->nominating) {
            nbl_stun_put(&w, NBL_STUN_A_USE_CANDIDATE, NULL, 0);
        }
    } else {
        nbl_stun_put_u64(&w, NBL_STUN_A_ICE_CONTROLLED, a->tiebreaker);
    }
    size_t n = nbl_stun_finish(&w, a->rpwd, strlen(a->rpwd));
    p->last_tx_ms = now;
    if (p->tries < 255) {
        p->tries++;
    }
    if (p->state == NBL_PAIR_WAITING) {
        p->state = NBL_PAIR_INPROGRESS;
    }
    if (n) {
        a->n_checks++;
        send(ctx, p->ip, p->port, buf, n);
    }
}

/* Controlling agent: repeat the check on a succeeded pair with USE-CANDIDATE. */
static void nominate(nbl_ice_t *a, int i, uint32_t now, nbl_ice_send_fn send, void *ctx)
{
    nbl_ice_pair_t *p = &a->pairs[i];
    p->nominating = true;
    p->tries = 0;
    send_check(a, p, now, true, send, ctx);
}

static bool any_nominating(const nbl_ice_t *a)
{
    for (int i = 0; i < a->npairs; i++) {
        if (a->pairs[i].nominating) {
            return true;
        }
    }
    return false;
}

void nbl_ice_tick(nbl_ice_t *a, uint32_t now, nbl_ice_send_fn send, void *ctx)
{
    if (a->state == NBL_ICE_CONNECTED) {
        if (since(now, a->last_rx_ms) >= NBL_ICE_DEAD_MS) {
            fail(a);
        } else if (since(now, a->last_ka_ms) >= NBL_ICE_KEEPALIVE_MS) {
            a->last_ka_ms = now;
            send_check(a, &a->pairs[a->selected], now, true, send, ctx);
        }
        return;
    }
    if (a->state != NBL_ICE_CHECKING) {
        return;
    }
    if (since(now, a->start_ms) >= NBL_ICE_CONNECT_MS) {
        fail(a);
        return;
    }
    if (since(now, a->last_check_ms) < NBL_ICE_CHECK_MS) {
        return;
    }
    /* Pairs out of tries fail; a nominating pair that stops answering loses its nomination */
    int best = -1, best_rank = -1;
    for (int i = 0; i < a->npairs; i++) {
        nbl_ice_pair_t *p = &a->pairs[i];
        bool active = p->state == NBL_PAIR_INPROGRESS || (p->state == NBL_PAIR_SUCCEEDED && p->nominating);
        if (active && p->tries >= NBL_ICE_MAX_TRIES && since(now, p->last_tx_ms) >= NBL_ICE_RTO_MS) {
            p->state = NBL_PAIR_FAILED;
            p->nominating = false;
            continue;
        }
        /* rank: nomination first, then fresh pairs, then retransmissions; higher priority first */
        int rank;
        if (p->state == NBL_PAIR_WAITING) {
            rank = 1;
        } else if (active && since(now, p->last_tx_ms) >= NBL_ICE_RTO_MS) {
            rank = p->nominating ? 2 : 0;
        } else {
            continue;
        }
        if (rank > best_rank || (rank == best_rank && p->priority > a->pairs[best].priority)) {
            best = i;
            best_rank = rank;
        }
    }
    if (a->controlling && !any_nominating(a)) {
        /* the nominated pair failed: nominate the best other pair that succeeded */
        int s = -1;
        for (int i = 0; i < a->npairs; i++) {
            if (a->pairs[i].state == NBL_PAIR_SUCCEEDED && (s < 0 || a->pairs[i].priority > a->pairs[s].priority)) {
                s = i;
            }
        }
        if (s >= 0) {
            a->last_check_ms = now;
            nominate(a, s, now, send, ctx);
            return;
        }
    }
    if (best >= 0) {
        a->last_check_ms = now;
        nbl_ice_pair_t *p = &a->pairs[best];
        /* a retransmission keeps its transaction ID, so a late answer still counts */
        send_check(a, p, now, p->state == NBL_PAIR_WAITING, send, ctx);
    }
}

static void send_response(nbl_ice_t *a, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port, nbl_ice_send_fn send,
                          void *ctx)
{
    uint8_t buf[80];
    nbl_stun_wr_t w;
    nbl_stun_begin(&w, buf, sizeof(buf), NBL_STUN_BINDING_OK, m->txid);
    nbl_stun_put_xor_addr(&w, ip, port);
    size_t n = nbl_stun_finish(&w, a->lpwd, strlen(a->lpwd));
    if (n) {
        send(ctx, ip, port, buf, n);
    }
}

static bool username_is_ours(const nbl_ice_t *a, const nbl_stun_msg_t *m)
{
    size_t ll = strlen(a->lufrag), rl = strlen(a->rufrag);
    const uint8_t *u = m->username;
    return u && m->username_len == ll + 1 + rl && !memcmp(u, a->lufrag, ll) && u[ll] == ':' &&
           !memcmp(u + ll + 1, a->rufrag, rl);
}

static bool on_request(nbl_ice_t *a, const uint8_t *raw, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port,
                       uint32_t now, nbl_ice_send_fn send, void *ctx)
{
    if (!username_is_ours(a, m)) {
        return false;
    }
    if (!m->fingerprint || !nbl_stun_check_integrity(raw, m, a->lpwd, strlen(a->lpwd))) {
        a->n_rejected++;
        return true; /* ours, but not authentic: dropped */
    }
    a->n_requests++;
    int i = find_pair(a, ip, port);
    if (i < 0) {
        /* peer-reflexive: the remote side reaches us from an address it did not announce */
        nbl_ice_cand_t c = {ip, port, m->has_priority ? m->priority : NBL_ICE_PRIO_PRFLX, NBL_CAND_PRFLX};
        if (nbl_ice_add_remote(a, &c) == 0) {
            i = find_pair(a, ip, port);
        }
    }
    send_response(a, m, ip, port, send, ctx);
    if (i < 0) {
        return true;
    }
    /* a request does not prove the path alive (it may be a replay): only answers to our own
     * keepalive checks do */
    nbl_ice_pair_t *p = &a->pairs[i];
    if (!a->controlling && m->use_candidate) {
        if (p->state == NBL_PAIR_SUCCEEDED) {
            if (a->selected != i) {
                select_pair(a, i, now);
            }
            return true;
        }
        p->nominate_on_success = true;
    }
    /* triggered check: answer the remote's check with our own on the same pair */
    if (a->state == NBL_ICE_CHECKING && (p->state == NBL_PAIR_WAITING || p->state == NBL_PAIR_FAILED)) {
        p->state = NBL_PAIR_WAITING;
        p->tries = 0;
        send_check(a, p, now, true, send, ctx);
    }
    return true;
}

static int pair_by_txid(const nbl_ice_t *a, const uint8_t *txid)
{
    for (int i = 0; i < a->npairs; i++) {
        if (a->pairs[i].tries && !memcmp(a->pairs[i].txid, txid, NBL_STUN_TXID)) {
            return i;
        }
    }
    return -1;
}

bool nbl_ice_on_stun(nbl_ice_t *a, const uint8_t *raw, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port,
                     uint32_t now, nbl_ice_send_fn send, void *ctx)
{
    if (a->state != NBL_ICE_CHECKING && a->state != NBL_ICE_CONNECTED) {
        return false;
    }
    if (m->type == NBL_STUN_BINDING_REQ) {
        return on_request(a, raw, m, ip, port, now, send, ctx);
    }
    if (m->type != NBL_STUN_BINDING_OK && m->type != NBL_STUN_BINDING_ERR) {
        return false;
    }
    int i = pair_by_txid(a, m->txid);
    if (i < 0) {
        return false;
    }
    nbl_ice_pair_t *p = &a->pairs[i];
    if (m->type == NBL_STUN_BINDING_ERR || p->ip != ip || p->port != port || !m->fingerprint ||
        !nbl_stun_check_integrity(raw, m, a->rpwd, strlen(a->rpwd))) {
        a->n_rejected++;
        return true; /* ours, but rejected or not authentic: ignored (role conflicts cannot happen:
                      * both sides derive the roles from the same key comparison) */
    }
    a->n_answers++;
    p->state = NBL_PAIR_SUCCEEDED;
    p->tries = 0;
    if (a->selected == i) {
        a->last_rx_ms = now;
        return true;
    }
    if (a->state != NBL_ICE_CHECKING) {
        return true;
    }
    if (a->controlling) {
        if (p->nominating) {
            select_pair(a, i, now);
        } else if (!any_nominating(a)) {
            nominate(a, i, now, send, ctx);
        }
    } else if (p->nominate_on_success) {
        select_pair(a, i, now);
    }
    return true;
}

bool nbl_ice_path(const nbl_ice_t *a, uint32_t *ip, uint16_t *port)
{
    if (a->state != NBL_ICE_CONNECTED || a->selected < 0) {
        return false;
    }
    *ip = a->pairs[a->selected].ip;
    *port = a->pairs[a->selected].port;
    return true;
}

/* ---------------- Server-reflexive address ---------------- */

void nbl_srflx_set_server(nbl_srflx_t *s, uint32_t ip, uint16_t port, uint32_t now)
{
    if (s->server_ip == ip && s->server_port == port) {
        return;
    }
    memset(s, 0, sizeof(*s));
    s->server_ip = ip;
    s->server_port = port;
    s->last_ms = now; /* wait_ms 0: due now */
}

void nbl_srflx_tick(nbl_srflx_t *s, uint32_t now, nbl_ice_send_fn send, void *ctx)
{
    if (s->have && since(now, s->ok_ms) >= NBL_SRFLX_VALID_MS) {
        s->have = false;
    }
    if (!s->server_ip || since(now, s->last_ms) < s->wait_ms) {
        return;
    }
    nbl_random(s->txid, sizeof(s->txid));
    uint8_t buf[32];
    nbl_stun_wr_t w;
    nbl_stun_begin(&w, buf, sizeof(buf), NBL_STUN_BINDING_REQ, s->txid);
    size_t n = nbl_stun_finish(&w, NULL, 0);
    if (n) {
        send(ctx, s->server_ip, s->server_port, buf, n);
    }
    s->pending = true;
    s->last_ms = now;
    if (s->wait_ms < NBL_SRFLX_RETRY_MS) {
        s->wait_ms = NBL_SRFLX_RETRY_MS;
    } else if (s->wait_ms < NBL_SRFLX_REFRESH_MS) {
        s->wait_ms = s->wait_ms * 2 < NBL_SRFLX_REFRESH_MS ? s->wait_ms * 2 : NBL_SRFLX_REFRESH_MS;
    }
}

bool nbl_srflx_on_stun(nbl_srflx_t *s, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port, uint32_t now)
{
    if (!s->pending || ip != s->server_ip || port != s->server_port || memcmp(m->txid, s->txid, NBL_STUN_TXID)) {
        return false;
    }
    s->pending = false;
    if (m->type == NBL_STUN_BINDING_OK && m->has_addr && m->addr_ip && m->addr_port) {
        s->have = true;
        s->ip = m->addr_ip;
        s->port = m->addr_port;
        s->ok_ms = now;
        s->last_ms = now;
        s->wait_ms = NBL_SRFLX_REFRESH_MS;
    }
    return true;
}

bool nbl_srflx_get(const nbl_srflx_t *s, uint32_t now, uint32_t *ip, uint16_t *port)
{
    if (!s->have || since(now, s->ok_ms) >= NBL_SRFLX_VALID_MS) {
        return false;
    }
    *ip = s->ip;
    *port = s->port;
    return true;
}

bool nbl_ice_knows(const nbl_ice_t *a, uint32_t ip, uint16_t port)
{
    if (a->state != NBL_ICE_CHECKING && a->state != NBL_ICE_CONNECTED) {
        return false;
    }
    int i = find_pair(a, ip, port);
    return i >= 0 && (i == a->selected || a->pairs[i].state == NBL_PAIR_SUCCEEDED);
}
