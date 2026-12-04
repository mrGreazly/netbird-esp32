// SPDX-License-Identifier: Apache-2.0
// Direct (peer-to-peer) paths: one UDP socket for ICE checks and WireGuard, one ICE agent per
// peer table entry. All state lives in the TCP/IP thread; the functions below that the control
// task calls block until the TCP/IP thread has run them (tcpip_callback_wait).
#pragma once
#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "nbl_ice.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_P2P_PORT 51820 /* the WireGuard port NetBird peers expect */

/** Opens the UDP socket. ESP_OK, or an error if the port is taken (then no direct paths). */
esp_err_t nbl_p2p_init(void);
bool nbl_p2p_ready(void);
/** Closes the socket: no direct paths from here on (nbl_stop). */
void nbl_p2p_stop(void);

/* Agents by peer table index (0..CONFIG_NBL_MAX_PEERS-1) */
void nbl_p2p_start(int idx, const char *lufrag, const char *lpwd, const char *rufrag, const char *rpwd,
                   bool controlling);
/** Adds a remote candidate unless its address is unusable (loopback, multicast, routed into the
 *  NetBird tunnel). Returns true if it was added. */
bool nbl_p2p_add_cand(int idx, const nbl_ice_cand_t *c);
/** Stops the agent and forgets its candidates (peer removed, or the remote restarted ICE). */
void nbl_p2p_reset(int idx);
/** State of the agent; ip/port (may be NULL) receive the selected remote address if connected,
 *  counts (may be NULL) checks sent, answers, requests and rejected messages since the start. */
nbl_ice_state_t nbl_p2p_state(int idx, uint32_t *ip, uint16_t *port, uint16_t counts[4]);
/** Our own address on the default interface (Wi-Fi or Ethernet), for the host candidate. */
bool nbl_p2p_local_ip(uint32_t *ip);
/** The STUN server that tells us our address as seen from the internet (host name or IPv4
 *  address, resolved in the background). */
void nbl_p2p_set_stun(const char *host, uint16_t port);
/** That address (behind NAT: our router's public address and the port it maps our socket to), for
 *  the server-reflexive candidate. false while unknown. */
bool nbl_p2p_srflx(uint32_t *ip, uint16_t *port);

struct pbuf;
/** lwIP context only: sends a WireGuard packet of peer tag (index + 1) over its direct path.
 *  false = no direct path, the caller uses the relay. */
bool nbl_p2p_tx(int tag, struct pbuf *q);

typedef struct {
    uint32_t tx, rx;  /* WireGuard packets sent / received directly */
    uint32_t rx_bad;   /* datagrams on the socket that belonged to no peer */
} nbl_p2p_stats_t;
void nbl_p2p_stats(nbl_p2p_stats_t *s);

#ifdef __cplusplus
}
#endif
