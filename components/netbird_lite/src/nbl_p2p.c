// SPDX-License-Identifier: Apache-2.0
#include "nbl_p2p.h"

#include <stdatomic.h>
#include <string.h>

#include "esp_log.h"
#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcpip.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "nbl_wg.h"
#include "sdkconfig.h"

static const char *TAG = "nbl_p2p";

#define MAX_PEERS CONFIG_NBL_MAX_PEERS
#define IDLE_TICK_MS 500 /* keepalives and failure detection while no agent is checking */

/* TCP/IP thread only */
static struct udp_pcb *s_pcb;
static nbl_ice_t s_ice[MAX_PEERS];
static bool s_was_connected[MAX_PEERS];
static uint8_t s_stun[NBL_STUN_MAX]; /* receive buffer for STUN messages */

/* Read by other tasks */
static atomic_bool s_ready;
static _Atomic uint32_t s_tx, s_rx, s_rx_bad;

static void count(_Atomic uint32_t *c)
{
    atomic_fetch_add_explicit(c, 1, memory_order_relaxed);
}

/* ---------------- TCP/IP thread ---------------- */

/* A destination that lwIP routes into the tunnel (the peer's NetBird address, a network route)
 * would carry WireGuard inside WireGuard, and our own send would re-enter itself. Checked at
 * every send: routes change while a path is in use. */
static bool routed_outside(uint32_t ip)
{
    ip4_addr_t dst;
    ip4_addr_set_u32(&dst, ip);
    struct netif *out = ip4_route(&dst);
    return out && out != nbl_wg_netif();
}

static void udp_out(void *ctx, uint32_t ip, uint16_t port, const uint8_t *msg, size_t len)
{
    (void)ctx;
    if (!routed_outside(ip)) {
        return;
    }
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
    if (!p) {
        return;
    }
    memcpy(p->payload, msg, len);
    ip_addr_t a;
    ip_addr_set_ip4_u32_val(a, ip);
    udp_sendto(s_pcb, p, &a, port);
    pbuf_free(p);
}

/* A new direct path: WireGuard sends over it at once, so the remote side (which waits for our
 * packets before it switches) moves too. */
static void after_change(void)
{
    for (int i = 0; i < MAX_PEERS; i++) {
        bool c = s_ice[i].state == NBL_ICE_CONNECTED;
        if (c && !s_was_connected[i]) {
            nbl_wg_nudge(i + 1);
        }
        s_was_connected[i] = c;
    }
}

static void tick_cb(void *arg)
{
    (void)arg;
    uint32_t now = sys_now();
    bool checking = false;
    for (int i = 0; i < MAX_PEERS; i++) {
        nbl_ice_tick(&s_ice[i], now, udp_out, NULL);
        checking |= s_ice[i].state == NBL_ICE_CHECKING;
    }
    after_change();
    sys_timeout(checking ? NBL_ICE_CHECK_MS : IDLE_TICK_MS, tick_cb, NULL);
}

/* The socket carries ICE checks (STUN) and WireGuard messages (types 1-4). */
static void udp_in(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port)
{
    (void)arg;
    (void)pcb;
    if (!IP_IS_V4(addr) || ip_current_input_netif() == nbl_wg_netif()) { /* not through the tunnel */
        count(&s_rx_bad);
        pbuf_free(p);
        return;
    }
    uint32_t ip = ip4_addr_get_u32(ip_2_ip4(addr));
    uint8_t hdr[8];
    if (pbuf_copy_partial(p, hdr, sizeof(hdr), 0) == sizeof(hdr) && (hdr[0] & 0xc0) == 0 &&
        hdr[4] == 0x21 && hdr[5] == 0x12 && hdr[6] == 0xa4 && hdr[7] == 0x42) {
        nbl_stun_msg_t m;
        u16_t len = p->tot_len;
        bool ours = false;
        if (len <= sizeof(s_stun) && pbuf_copy_partial(p, s_stun, len, 0) == len &&
            nbl_stun_parse(s_stun, len, &m) == 0) {
            uint32_t now = sys_now();
            for (int i = 0; i < MAX_PEERS && !ours; i++) {
                ours = nbl_ice_on_stun(&s_ice[i], s_stun, &m, ip, port, now, udp_out, NULL);
            }
        }
        if (!ours) {
            count(&s_rx_bad);
        }
        after_change();
        pbuf_free(p);
        return;
    }
    if (p->tot_len >= 4 && hdr[0] >= 1 && hdr[0] <= 4) {
        for (int i = 0; i < MAX_PEERS; i++) {
            if (nbl_ice_knows(&s_ice[i], ip, port)) {
                count(&s_rx);
                nbl_wg_input(i + 1, p);
                return;
            }
        }
    }
    count(&s_rx_bad); /* e.g. the Go client's 2-byte punch packet to the WireGuard port */
    pbuf_free(p);
}

bool nbl_p2p_tx(int tag, struct pbuf *q)
{
    int i = tag - 1;
    uint32_t ip;
    uint16_t port;
    if (!s_pcb || i < 0 || i >= MAX_PEERS || !nbl_ice_path(&s_ice[i], &ip, &port) || !routed_outside(ip)) {
        return false;
    }
    ip_addr_t a;
    ip_addr_set_ip4_u32_val(a, ip);
    u16_t len = q->tot_len;
    if (udp_sendto(s_pcb, q, &a, port) != ERR_OK) {
        /* e.g. Wi-Fi busy: the relay takes it, without the UDP/IP headers a failed send can
         * leave in front of the packet */
        if (q->tot_len > len) {
            pbuf_remove_header(q, q->tot_len - len);
        }
        return false;
    }
    count(&s_tx);
    return true;
}

static void init_cb(void *a)
{
    esp_err_t *rc = a;
    *rc = ESP_FAIL;
    for (int i = 0; i < MAX_PEERS; i++) {
        nbl_ice_reset(&s_ice[i]);
    }
    s_pcb = udp_new_ip_type(IPADDR_TYPE_V4);
    if (!s_pcb) {
        *rc = ESP_ERR_NO_MEM;
        return;
    }
    if (udp_bind(s_pcb, IP4_ADDR_ANY, NBL_P2P_PORT) != ERR_OK) {
        udp_remove(s_pcb);
        s_pcb = NULL;
        *rc = ESP_ERR_INVALID_STATE;
        return;
    }
    udp_recv(s_pcb, udp_in, NULL);
    sys_timeout(IDLE_TICK_MS, tick_cb, NULL);
    *rc = ESP_OK;
}

/* ---------------- Calls from the control task ---------------- */

esp_err_t nbl_p2p_init(void)
{
    esp_err_t rc = ESP_ERR_NO_MEM;
    if (tcpip_callback_wait(init_cb, &rc) != ERR_OK || rc != ESP_OK) {
        ESP_LOGW(TAG, "UDP port %d not available (%s): relay only", NBL_P2P_PORT, esp_err_to_name(rc));
        return rc == ESP_OK ? ESP_ERR_NO_MEM : rc;
    }
    atomic_store(&s_ready, true);
    return ESP_OK;
}

bool nbl_p2p_ready(void)
{
    return atomic_load(&s_ready);
}

static void stop_cb(void *a)
{
    (void)a;
    sys_untimeout(tick_cb, NULL);
    if (s_pcb) {
        udp_remove(s_pcb);
        s_pcb = NULL;
    }
    for (int i = 0; i < MAX_PEERS; i++) {
        nbl_ice_reset(&s_ice[i]);
        s_was_connected[i] = false;
    }
}

void nbl_p2p_stop(void)
{
    if (atomic_exchange(&s_ready, false)) {
        tcpip_callback_wait(stop_cb, NULL);
    }
}

struct start_arg {
    int idx;
    const char *lu, *lp, *ru, *rp;
    bool controlling;
};

static void start_cb(void *a)
{
    struct start_arg *x = a;
    if (nbl_ice_start(&s_ice[x->idx], x->lu, x->lp, x->ru, x->rp, x->controlling, sys_now()) == 0) {
        /* check right away instead of at the next idle tick */
        sys_untimeout(tick_cb, NULL);
        tick_cb(NULL);
    }
}

void nbl_p2p_start(int idx, const char *lufrag, const char *lpwd, const char *rufrag, const char *rpwd,
                   bool controlling)
{
    if (!nbl_p2p_ready() || idx < 0 || idx >= MAX_PEERS) {
        return;
    }
    struct start_arg a = {idx, lufrag, lpwd, rufrag, rpwd, controlling};
    tcpip_callback_wait(start_cb, &a);
}

struct cand_arg {
    int idx;
    const nbl_ice_cand_t *c;
    bool ok;
};

static void cand_cb(void *a)
{
    struct cand_arg *x = a;
    ip4_addr_t dst;
    ip4_addr_set_u32(&dst, x->c->ip);
    if (ip4_addr_isany_val(dst) || ip4_addr_isloopback(&dst) || ip4_addr_ismulticast(&dst) ||
        ip4_addr_isbroadcast(&dst, netif_default)) {
        return;
    }
    if (!routed_outside(x->c->ip)) {
        return;
    }
    x->ok = nbl_ice_add_remote(&s_ice[x->idx], x->c) == 0;
}

bool nbl_p2p_add_cand(int idx, const nbl_ice_cand_t *c)
{
    if (!nbl_p2p_ready() || idx < 0 || idx >= MAX_PEERS) {
        return false;
    }
    struct cand_arg a = {idx, c, false};
    return tcpip_callback_wait(cand_cb, &a) == ERR_OK && a.ok;
}

static void reset_cb(void *a)
{
    nbl_ice_reset(&s_ice[*(int *)a]);
}

void nbl_p2p_reset(int idx)
{
    if (nbl_p2p_ready() && idx >= 0 && idx < MAX_PEERS) {
        tcpip_callback_wait(reset_cb, &idx);
    }
}

struct state_arg {
    int idx;
    nbl_ice_state_t st;
    uint32_t ip;
    uint16_t port;
    uint16_t counts[4];
};

static void state_cb(void *a)
{
    struct state_arg *x = a;
    const nbl_ice_t *ag = &s_ice[x->idx];
    x->st = ag->state;
    nbl_ice_path(ag, &x->ip, &x->port);
    x->counts[0] = ag->n_checks;
    x->counts[1] = ag->n_answers;
    x->counts[2] = ag->n_requests;
    x->counts[3] = ag->n_rejected;
}

nbl_ice_state_t nbl_p2p_state(int idx, uint32_t *ip, uint16_t *port, uint16_t counts[4])
{
    struct state_arg a = {idx, NBL_ICE_IDLE, 0, 0, {0}};
    if (nbl_p2p_ready() && idx >= 0 && idx < MAX_PEERS) {
        tcpip_callback_wait(state_cb, &a);
    }
    if (ip) {
        *ip = a.ip;
    }
    if (port) {
        *port = a.port;
    }
    if (counts) {
        memcpy(counts, a.counts, sizeof(a.counts));
    }
    return a.st;
}

struct local_arg {
    uint32_t ip;
};

static void local_cb(void *a)
{
    struct local_arg *x = a;
    struct netif *n = netif_default;
    x->ip = n && n != nbl_wg_netif() && netif_is_up(n) ? ip4_addr_get_u32(netif_ip4_addr(n)) : 0;
}

bool nbl_p2p_local_ip(uint32_t *ip)
{
    struct local_arg a = {0};
    if (!nbl_p2p_ready() || tcpip_callback_wait(local_cb, &a) != ERR_OK) {
        return false;
    }
    *ip = a.ip;
    return a.ip != 0;
}

void nbl_p2p_stats(nbl_p2p_stats_t *s)
{
    s->tx = atomic_load(&s_tx);
    s->rx = atomic_load(&s_rx);
    s->rx_bad = atomic_load(&s_rx_bad);
}
