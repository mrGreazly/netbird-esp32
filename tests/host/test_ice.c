// Host unit tests for STUN (nbl_stun.c) and the ICE agent (nbl_ice.c): hash primitives against
// published test vectors, the RFC 5769 sample messages, candidate lines as pion marshals them,
// and two agents talking to each other over a simulated network.
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_ice.h"
#include "nbl_stun.h"

static int fails, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

/* deterministic "random" bytes for the agents */
static uint32_t rng = 12345;
void nbl_random(void *buf, size_t n)
{
    uint8_t *b = buf;
    for (size_t i = 0; i < n; i++) {
        rng = rng * 1103515245u + 12345u;
        b[i] = (uint8_t)(rng >> 16);
    }
}

static void hex(const char *s, uint8_t *out, size_t *n)
{
    *n = 0;
    while (*s) {
        if (*s == ' ' || *s == '\n') {
            s++;
            continue;
        }
        unsigned v;
        sscanf(s, "%2x", &v);
        out[(*n)++] = (uint8_t)v;
        s += 2;
    }
}

static void test_primitives(void)
{
    uint8_t d[20], want[20];
    size_t n;
    nbl_sha1((const uint8_t *)"abc", 3, d);
    hex("a9993e364706816aba3e25717850c26c9cd0d89d", want, &n);
    CHECK(!memcmp(d, want, 20));
    /* two blocks */
    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    nbl_sha1((const uint8_t *)m2, strlen(m2), d);
    hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1", want, &n);
    CHECK(!memcmp(d, want, 20));
    /* RFC 2202 test cases 1 and 6 (key longer than the block) */
    uint8_t key[80];
    memset(key, 0x0b, 20);
    nbl_hmac_sha1(key, 20, (const uint8_t *)"Hi There", 8, d);
    hex("b617318655057264e28bc0b6fb378c8ef146be00", want, &n);
    CHECK(!memcmp(d, want, 20));
    memset(key, 0xaa, 80);
    const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    nbl_hmac_sha1(key, 80, (const uint8_t *)m6, strlen(m6), d);
    hex("aa4ae5e15272d00e95705637ce8a3b55ed402112", want, &n);
    CHECK(!memcmp(d, want, 20));
    CHECK(nbl_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u);
}

/* RFC 5769 2.1 and 2.2 */
static const char *PWD5769 = "VOkJxbRl1RmTxUk/WvJxBt";
static const char *REQ5769 =
    "00010058 2112a442 b7e7a701bc34d686fa87dfae"
    "80220010 5354554e207465737420636c69656e74"
    "00240004 6e0001ff"
    "80290008 932ff9b151263b36"
    "00060009 6576746a3a68367659202020"
    "00080014 9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2"
    "80280004 e57a3bcf";
static const char *RESP5769 =
    "0101003c 2112a442 b7e7a701bc34d686fa87dfae"
    "8022000b 7465737420766563746f7220"
    "00200008 0001a147e112a643"
    "00080014 2b91f599fd9e90c38c7489f92af9ba53f06be7d7"
    "80280004 c07d4c96";

static void test_rfc5769(void)
{
    uint8_t b[256];
    size_t n;
    nbl_stun_msg_t m;
    hex(REQ5769, b, &n);
    CHECK(n == 108);
    CHECK(nbl_stun_is(b, n));
    CHECK(nbl_stun_parse(b, n, &m) == 0);
    CHECK(m.type == NBL_STUN_BINDING_REQ);
    CHECK(m.fingerprint);
    CHECK(m.has_priority && m.priority == 0x6e0001ff);
    CHECK(m.controlled && !m.controlling && !m.use_candidate);
    CHECK(m.username && m.username_len == 9 && !memcmp(m.username, "evtj:h6vY", 9));
    CHECK(nbl_stun_check_integrity(b, &m, PWD5769, strlen(PWD5769)));
    CHECK(!nbl_stun_check_integrity(b, &m, "wrong", 5));
    /* a flipped bit breaks the fingerprint */
    b[30] ^= 1;
    CHECK(nbl_stun_parse(b, n, &m) != 0);
    b[30] ^= 1;
    /* wrong length in the header */
    CHECK(!nbl_stun_is(b, n - 4));

    hex(RESP5769, b, &n);
    CHECK(n == 80);
    CHECK(nbl_stun_parse(b, n, &m) == 0);
    CHECK(m.type == NBL_STUN_BINDING_OK);
    CHECK(m.has_addr && m.addr_port == 32853 && m.addr_ip == inet_addr("192.0.2.1"));
    CHECK(nbl_stun_check_integrity(b, &m, PWD5769, strlen(PWD5769)));
}

/* Captured from NetBird v0.80.0 (Windows): a binding response and a request from its pion/ice fork,
 * with a candidate pair ID attribute (0x8100) after FINGERPRINT */
static const char *PION_RESP =
    "010100742112a442e6a6ac084f467fe9ade42e0d002000080001eb7e2b5ca595"
    "0008001464b6ad4a2b0d6c2caf7f35145c8a6e47b572f3d58028000475b48939"
    "810000417a7248664c6f42614a58566746514f764b757a437570574552737469"
    "42476d523a613567722b36344a543374784e46756b4f5259676441592b5a4751"
    "654b494d6f000000";
static const char *PION_REQ =
    "000100a42112a442ed7ee62655fe542c2fd1d728000600217050674e61624f78"
    "65764c4b58424f793a4266544743745272416e7a64754a546500000080290008"
    "25f2deeee1f6c9e2002400047effffff0008001430331ae74c35f2de7d41b180"
    "e64e6266d6285d0280280004cf08705f810000417a7248664c6f42614a585667"
    "46514f764b757a43757057455273746942476d523a613567722b36344a543374"
    "784e46756b4f5259676441592b5a4751654b494d6f000000";

static void test_pion_fork(void)
{
    uint8_t b[256];
    size_t n;
    nbl_stun_msg_t m;
    hex(PION_RESP, b, &n);
    CHECK(n == 136);
    CHECK(nbl_stun_parse(b, n, &m) == 0);
    CHECK(m.type == NBL_STUN_BINDING_OK && m.fingerprint && m.integrity_off == 32);
    CHECK(m.has_addr && m.addr_ip == inet_addr("10.78.1.215") && m.addr_port == 51820);
    hex(PION_REQ, b, &n);
    CHECK(n == 184);
    CHECK(nbl_stun_parse(b, n, &m) == 0);
    CHECK(m.type == NBL_STUN_BINDING_REQ && m.fingerprint && m.controlled);
    CHECK(m.has_priority && m.priority == NBL_ICE_PRIO_HOST); /* pion sends its local priority */
    CHECK(m.username_len == 33 && !memcmp(m.username, "pPgNabOxevLKXBOy:BfTGCtRrAnzduJTe", 33));
    /* the fingerprint still protects the message */
    b[30] ^= 1;
    CHECK(nbl_stun_parse(b, n, &m) != 0);
}

static void test_build(void)
{
    uint8_t txid[12], b[128];
    memset(txid, 7, sizeof(txid));
    nbl_stun_wr_t w;
    nbl_stun_begin(&w, b, sizeof(b), NBL_STUN_BINDING_OK, txid);
    nbl_stun_put_xor_addr(&w, inet_addr("10.78.1.38"), 51820);
    size_t n = nbl_stun_finish(&w, "secret", 6);
    CHECK(n == 20 + 12 + 24 + 8);
    nbl_stun_msg_t m;
    CHECK(nbl_stun_parse(b, n, &m) == 0);
    CHECK(m.fingerprint && m.has_addr && m.addr_port == 51820 && m.addr_ip == inet_addr("10.78.1.38"));
    CHECK(!memcmp(m.txid, txid, 12));
    CHECK(nbl_stun_check_integrity(b, &m, "secret", 6));
    /* too small a buffer */
    nbl_stun_begin(&w, b, 40, NBL_STUN_BINDING_REQ, txid);
    nbl_stun_put(&w, NBL_STUN_A_USERNAME, "abcdefgh:ijklmnop", 17);
    CHECK(nbl_stun_finish(&w, "secret", 6) == 0);
    /* a WireGuard handshake initiation is never STUN */
    uint8_t wg[148] = {1, 0, 0, 0, 0x21, 0x12, 0xa4, 0x42};
    CHECK(!nbl_stun_is(wg, sizeof(wg)));
}

static void test_cands(void)
{
    nbl_ice_cand_t c;
    const char *l1 = "2836423012 1 udp 2130706431 10.78.1.38 51820 typ host";
    CHECK(nbl_ice_cand_parse(l1, strlen(l1), &c) == 0);
    CHECK(c.type == NBL_CAND_HOST && c.port == 51820 && c.priority == 2130706431u && c.ip == inet_addr("10.78.1.38"));
    const char *l2 = "candidate:1 1 UDP 1694498815 203.0.113.7 40000 typ srflx raddr 10.0.0.2 rport 51820 generation 0";
    CHECK(nbl_ice_cand_parse(l2, strlen(l2), &c) == 0);
    CHECK(c.type == NBL_CAND_SRFLX && c.port == 40000);
    const char *bad[] = {
        "1 1 udp 2130706431 fe80::1 51820 typ host",
        "1 1 tcp 2130706431 10.0.0.1 51820 typ host",
        "1 2 udp 2130706431 10.0.0.1 51820 typ host",
        "1 1 udp 2130706431 10.0.0.256 51820 typ host",
        "1 1 udp 2130706431 10.0.0.1 0 typ host",
        "1 1 udp 2130706431 10.0.0.1 51820 type host",
        "1 1 udp 2130706431 10.0.0.1 51820 typ",
        "1 1 udp 99999999999 10.0.0.1 51820 typ host",
        "1 1 udp 1 abcd.local 51820 typ host",
        "",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(nbl_ice_cand_parse(bad[i], strlen(bad[i]), &c) != 0);
    }
    char out[NBL_ICE_CAND_LINE_CAP];
    int n = nbl_ice_cand_format(out, sizeof(out), inet_addr("10.78.1.215"), 51820);
    CHECK(n > 0 && !strcmp(out, "1 1 udp 2130706431 10.78.1.215 51820 typ host"));
    CHECK(nbl_ice_cand_parse(out, (size_t)n, &c) == 0 && c.ip == inet_addr("10.78.1.215"));
    n = nbl_ice_cand_format_srflx(out, sizeof(out), inet_addr("92.255.102.2"), 40024, inet_addr("10.78.1.215"),
                                  51820);
    CHECK(n > 0 && n < NBL_ICE_CAND_LINE_CAP &&
          !strcmp(out, "2 1 udp 1694498815 92.255.102.2 40024 typ srflx raddr 10.78.1.215 rport 51820"));
    CHECK(nbl_ice_cand_parse(out, (size_t)n, &c) == 0 && c.ip == inet_addr("92.255.102.2") && c.port == 40024 &&
          c.type == NBL_CAND_SRFLX && c.priority == NBL_ICE_PRIO_SRFLX);
    /* the longest addresses still fit */
    n = nbl_ice_cand_format_srflx(out, sizeof(out), inet_addr("255.255.255.255"), 65535,
                                  inet_addr("255.255.255.254"), 65535);
    CHECK(n > 0 && n < NBL_ICE_CAND_LINE_CAP);
}

/* ---------------- our server-reflexive address ---------------- */

static uint8_t sent[64];
static size_t sent_len;
static int sent_n;
static uint32_t sent_ip;

static void cap_send(void *ctx, uint32_t ip, uint16_t port, const uint8_t *msg, size_t len)
{
    (void)ctx;
    (void)port;
    sent_ip = ip;
    sent_n++;
    sent_len = len < sizeof(sent) ? len : 0;
    memcpy(sent, msg, sent_len);
}

/* the server's answer to the last request: XOR-MAPPED-ADDRESS ip:port */
static size_t answer(uint8_t *buf, size_t cap, uint32_t ip, uint16_t port)
{
    nbl_stun_msg_t m;
    CHECK(nbl_stun_parse(sent, sent_len, &m) == 0 && m.type == NBL_STUN_BINDING_REQ);
    nbl_stun_wr_t w;
    nbl_stun_begin(&w, buf, cap, NBL_STUN_BINDING_OK, m.txid);
    nbl_stun_put_xor_addr(&w, ip, port);
    return nbl_stun_finish(&w, NULL, 0);
}

static void test_srflx(void)
{
    nbl_srflx_t s;
    memset(&s, 0, sizeof(s));
    uint32_t srv = inet_addr("3.3.3.3"), me = inet_addr("92.255.102.2"), ip;
    uint16_t port;
    uint8_t buf[64];
    nbl_stun_msg_t m;
    sent_n = 0;
    nbl_srflx_tick(&s, 1000, cap_send, NULL);
    CHECK(sent_n == 0); /* no server */
    nbl_srflx_set_server(&s, srv, 443, 1000);
    nbl_srflx_tick(&s, 1000, cap_send, NULL);
    CHECK(sent_n == 1 && sent_ip == srv && !nbl_srflx_get(&s, 1000, &ip, &port));
    /* no answer: retries after 0.5, 1, 2 ... s, at most every refresh interval */
    nbl_srflx_tick(&s, 1499, cap_send, NULL);
    CHECK(sent_n == 1);
    nbl_srflx_tick(&s, 1500, cap_send, NULL);
    CHECK(sent_n == 2);
    nbl_srflx_tick(&s, 2499, cap_send, NULL);
    nbl_srflx_tick(&s, 2500, cap_send, NULL);
    CHECK(sent_n == 3);
    for (uint32_t t = 2500; t < 300000; t += 100) {
        nbl_srflx_tick(&s, t, cap_send, NULL);
    }
    CHECK(sent_n < 3 + 300 / 25 + 8);
    /* an answer from someone else, or to another request, is not ours */
    uint32_t now = 300000;
    size_t n = answer(buf, sizeof(buf), me, 40024);
    CHECK(nbl_stun_parse(buf, n, &m) == 0);
    CHECK(!nbl_srflx_on_stun(&s, &m, inet_addr("4.4.4.4"), 443, now));
    CHECK(!nbl_srflx_on_stun(&s, &m, srv, 3478, now));
    CHECK(nbl_srflx_on_stun(&s, &m, srv, 443, now));
    CHECK(nbl_srflx_get(&s, now, &ip, &port) && ip == me && port == 40024);
    CHECK(!nbl_srflx_on_stun(&s, &m, srv, 443, now)); /* a duplicate */
    /* refreshed every 25 s; a new mapping replaces the old one */
    int before = sent_n;
    nbl_srflx_tick(&s, now + NBL_SRFLX_REFRESH_MS - 1, cap_send, NULL);
    CHECK(sent_n == before);
    now += NBL_SRFLX_REFRESH_MS;
    nbl_srflx_tick(&s, now, cap_send, NULL);
    CHECK(sent_n == before + 1);
    n = answer(buf, sizeof(buf), me, 40030);
    CHECK(nbl_stun_parse(buf, n, &m) == 0 && nbl_srflx_on_stun(&s, &m, srv, 443, now));
    CHECK(nbl_srflx_get(&s, now, &ip, &port) && port == 40030);
    /* the server stops answering: the address is dropped after NBL_SRFLX_VALID_MS */
    for (uint32_t t = now; t < now + NBL_SRFLX_VALID_MS - 100; t += 100) {
        nbl_srflx_tick(&s, t, cap_send, NULL);
    }
    CHECK(nbl_srflx_get(&s, now + NBL_SRFLX_VALID_MS - 100, &ip, &port));
    nbl_srflx_tick(&s, now + NBL_SRFLX_VALID_MS, cap_send, NULL);
    CHECK(!nbl_srflx_get(&s, now + NBL_SRFLX_VALID_MS, &ip, &port));
    /* another server: asked at once */
    before = sent_n;
    nbl_srflx_set_server(&s, inet_addr("5.5.5.5"), 3478, now);
    nbl_srflx_tick(&s, now, cap_send, NULL);
    CHECK(sent_n == before + 1 && sent_ip == inet_addr("5.5.5.5"));
}

/* ---------------- two agents over a simulated network ---------------- */

typedef struct {
    nbl_ice_t *agent;
    uint32_t ip;
    uint16_t port;
} host_t;

static host_t H[2];
static int drop_all;   /* the network loses everything */
static int delivered;

typedef struct {
    int to;
    uint32_t src_ip;
    uint16_t src_port;
    uint8_t data[256];
    size_t len;
} pkt_t;
static pkt_t q[64];
static int nq;

static void net_send(void *ctx, uint32_t ip, uint16_t port, const uint8_t *msg, size_t len)
{
    int from = (int)(intptr_t)ctx;
    for (int i = 0; i < 2; i++) {
        if (H[i].ip == ip && H[i].port == port && !drop_all && nq < 64) {
            q[nq].to = i;
            q[nq].src_ip = H[from].ip;
            q[nq].src_port = H[from].port;
            memcpy(q[nq].data, msg, len);
            q[nq].len = len;
            nq++;
        }
    }
}

static void net_run(uint32_t now)
{
    while (nq) {
        pkt_t p = q[0];
        memmove(q, q + 1, sizeof(q[0]) * (size_t)--nq);
        nbl_stun_msg_t m;
        if (nbl_stun_parse(p.data, p.len, &m) == 0 &&
            nbl_ice_on_stun(H[p.to].agent, p.data, &m, p.src_ip, p.src_port, now, net_send, (void *)(intptr_t)p.to)) {
            delivered++;
        }
    }
}

static void tick_all(uint32_t now)
{
    for (int i = 0; i < 2; i++) {
        nbl_ice_tick(H[i].agent, now, net_send, (void *)(intptr_t)i);
    }
    net_run(now);
}

static void setup(nbl_ice_t *a, nbl_ice_t *b, bool announce_b)
{
    char ua[17], pa[33], ub[17], pb[33];
    nbl_ice_gen_creds(ua, pa);
    nbl_ice_gen_creds(ub, pb);
    nbl_ice_reset(a);
    nbl_ice_reset(b);
    H[0] = (host_t){a, inet_addr("10.78.1.215"), 51820};
    H[1] = (host_t){b, inet_addr("10.78.1.38"), 51820};
    nq = 0;
    drop_all = 0;
    /* the remote also announces an unreachable candidate */
    nbl_ice_cand_t dead = {inet_addr("172.17.0.1"), 51820, NBL_ICE_PRIO_HOST, NBL_CAND_HOST};
    nbl_ice_cand_t cb = {H[1].ip, H[1].port, NBL_ICE_PRIO_HOST, NBL_CAND_HOST};
    nbl_ice_cand_t ca = {H[0].ip, H[0].port, NBL_ICE_PRIO_HOST, NBL_CAND_HOST};
    CHECK(nbl_ice_add_remote(a, &dead) == 0);
    CHECK(nbl_ice_add_remote(a, &cb) == 0);
    CHECK(nbl_ice_add_remote(a, &cb) == 0); /* duplicate */
    CHECK(a->npairs == 2);
    if (announce_b) {
        CHECK(nbl_ice_add_remote(b, &ca) == 0);
    }
    CHECK(nbl_ice_start(a, ua, pa, ub, pb, true, 1000) == 0);
    CHECK(nbl_ice_start(b, ub, pb, ua, pa, false, 1000) == 0);
}

static void test_agents(void)
{
    nbl_ice_t a, b;
    uint32_t ip;
    uint16_t port;
    for (int announce = 0; announce < 2; announce++) {
        setup(&a, &b, announce);
        uint32_t now = 1000;
        for (; now < 4000 && !(a.state == NBL_ICE_CONNECTED && b.state == NBL_ICE_CONNECTED); now += 10) {
            tick_all(now);
        }
        CHECK(a.state == NBL_ICE_CONNECTED && b.state == NBL_ICE_CONNECTED);
        CHECK(now < 1500); /* a LAN pair is found within a few checks */
        CHECK(nbl_ice_path(&a, &ip, &port) && ip == H[1].ip && port == 51820);
        CHECK(nbl_ice_path(&b, &ip, &port) && ip == H[0].ip && port == 51820);
        CHECK(nbl_ice_knows(&a, H[1].ip, 51820) && !nbl_ice_knows(&a, inet_addr("172.17.0.1"), 51820));
        /* keepalives hold the pair for a long time */
        for (uint32_t end = now + 60000; now < end; now += 50) {
            tick_all(now);
        }
        CHECK(a.state == NBL_ICE_CONNECTED && b.state == NBL_ICE_CONNECTED);
        /* the path dies: both sides give up after NBL_ICE_DEAD_MS, even while someone replays
         * a request b once sent */
        uint8_t rq[200], tx[12] = {1};
        char un[160];
        snprintf(un, sizeof(un), "%s:%s", a.lufrag, a.rufrag);
        nbl_stun_wr_t rw;
        nbl_stun_begin(&rw, rq, sizeof(rq), NBL_STUN_BINDING_REQ, tx);
        nbl_stun_put(&rw, NBL_STUN_A_USERNAME, un, strlen(un));
        size_t rn = nbl_stun_finish(&rw, a.lpwd, strlen(a.lpwd));
        nbl_stun_msg_t rm;
        CHECK(nbl_stun_parse(rq, rn, &rm) == 0);
        drop_all = 1;
        uint32_t t0 = now, req0 = a.n_requests;
        for (; now < t0 + NBL_ICE_DEAD_MS + 1000; now += 50) {
            if ((now - t0) % 1000 == 0) {
                nbl_ice_on_stun(&a, rq, &rm, H[1].ip, H[1].port, now, net_send, (void *)0);
            }
            tick_all(now);
        }
        CHECK(a.n_requests > req0); /* the replays were authentic */
        CHECK(a.state == NBL_ICE_FAILED && b.state == NBL_ICE_FAILED);
        CHECK(!nbl_ice_path(&a, &ip, &port));
    }

    /* nothing gets through: failed after NBL_ICE_CONNECT_MS, no endless checks */
    setup(&a, &b, true);
    drop_all = 1;
    uint32_t now;
    for (now = 1000; now < 1000 + NBL_ICE_CONNECT_MS + 1000; now += 10) {
        tick_all(now);
    }
    CHECK(a.state == NBL_ICE_FAILED && b.state == NBL_ICE_FAILED);

    /* a message with the right username but the wrong password is not accepted */
    setup(&a, &b, true);
    uint8_t txid[12] = {0}, buf[200];
    nbl_stun_wr_t w;
    char user[160];
    snprintf(user, sizeof(user), "%s:%s", a.lufrag, a.rufrag);
    nbl_stun_begin(&w, buf, sizeof(buf), NBL_STUN_BINDING_REQ, txid);
    nbl_stun_put(&w, NBL_STUN_A_USERNAME, user, strlen(user));
    nbl_stun_put(&w, NBL_STUN_A_USE_CANDIDATE, NULL, 0);
    size_t n = nbl_stun_finish(&w, "not-the-password", 16);
    nbl_stun_msg_t m;
    CHECK(nbl_stun_parse(buf, n, &m) == 0);
    nq = 0;
    CHECK(nbl_ice_on_stun(&a, buf, &m, inet_addr("10.9.9.9"), 1234, 1000, net_send, (void *)0));
    CHECK(nq == 0 && a.npairs == 2); /* no answer, no new candidate */
    /* someone else's username is not ours */
    snprintf(user, sizeof(user), "%s:other", a.lufrag);
    nbl_stun_begin(&w, buf, sizeof(buf), NBL_STUN_BINDING_REQ, txid);
    nbl_stun_put(&w, NBL_STUN_A_USERNAME, user, strlen(user));
    n = nbl_stun_finish(&w, a.lpwd, strlen(a.lpwd));
    CHECK(nbl_stun_parse(buf, n, &m) == 0);
    CHECK(!nbl_ice_on_stun(&a, buf, &m, inet_addr("10.9.9.9"), 1234, 1000, net_send, (void *)0));

    /* a full table: further candidates are dropped, failed pairs are replaced */
    nbl_ice_reset(&a);
    for (int i = 0; i < NBL_ICE_MAX_CANDS; i++) {
        nbl_ice_cand_t c = {htonl(0x0a000001u + (uint32_t)i), 1000, 1, NBL_CAND_HOST};
        CHECK(nbl_ice_add_remote(&a, &c) == 0);
    }
    nbl_ice_cand_t extra = {inet_addr("10.1.1.1"), 1, 1, NBL_CAND_HOST};
    CHECK(nbl_ice_add_remote(&a, &extra) != 0);
    a.pairs[3].state = NBL_PAIR_FAILED;
    CHECK(nbl_ice_add_remote(&a, &extra) == 0 && a.pairs[3].ip == extra.ip);
    nbl_ice_cand_t relay = {inet_addr("10.1.1.2"), 1, 1, NBL_CAND_RELAY};
    CHECK(nbl_ice_add_remote(&a, &relay) != 0);
}

int main(void)
{
    test_primitives();
    test_rfc5769();
    test_pion_fork();
    test_build();
    test_cands();
    test_srflx();
    test_agents();
    printf("test_ice: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
