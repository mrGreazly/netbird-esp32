// SPDX-License-Identifier: Apache-2.0
// Minimal ICE agent (RFC 8445) for one remote peer, as NetBird's Go client (pion/ice) expects it:
// IPv4 UDP only, a single local socket (every check leaves from it, so the local side of every
// pair is the same), regular nomination, no TURN. Pure: the caller provides time, sends packets
// and feeds received STUN messages; random bytes come from nbl_random() (nbl_crypto.h).
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nbl_stun.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_ICE_MAX_CANDS 8      /* remote candidates per peer; more are dropped */
#define NBL_ICE_UFRAG_LEN 16     /* local credentials, as pion generates them */
#define NBL_ICE_PWD_LEN 32
#define NBL_ICE_CRED_CAP 65      /* remote ufrag / pwd incl. NUL; longer ones disable ICE */
#define NBL_ICE_CAND_LINE_CAP 96 /* a formatted local candidate incl. NUL */

#define NBL_ICE_CHECK_MS 50        /* pacing: at most one check per tick of this length */
#define NBL_ICE_RTO_MS 250         /* retransmission interval of one check */
#define NBL_ICE_MAX_TRIES 8        /* checks per pair without an answer before it fails */
#define NBL_ICE_CONNECT_MS 15000   /* no selected pair after this long: failed */
#define NBL_ICE_KEEPALIVE_MS 4000  /* check on the selected pair, like the Go client */
#define NBL_ICE_DEAD_MS 12000      /* nothing authenticated from the selected pair: failed */

/* RFC 8445 5.1.2.1 priorities for component 1 (local preference 65535) */
#define NBL_ICE_PRIO(type_pref) (((uint32_t)(type_pref) << 24) | (65535u << 8) | 255u)
#define NBL_ICE_PRIO_HOST NBL_ICE_PRIO(126)
#define NBL_ICE_PRIO_PRFLX NBL_ICE_PRIO(110)
#define NBL_ICE_PRIO_SRFLX NBL_ICE_PRIO(100)

typedef enum { NBL_CAND_HOST, NBL_CAND_SRFLX, NBL_CAND_PRFLX, NBL_CAND_RELAY } nbl_cand_type_t;

typedef struct {
    uint32_t ip;   /* network byte order */
    uint16_t port; /* host byte order */
    uint32_t priority;
    uint8_t type;  /* nbl_cand_type_t */
} nbl_ice_cand_t;

/** Parses a candidate line as pion marshals it ("[candidate:]foundation component transport
 *  priority address port typ type [raddr .. rport ..] [extensions]"). Returns 0, or -1 if it is
 *  malformed or not usable here (not UDP, not component 1, not an IPv4 address). */
int nbl_ice_cand_parse(const char *s, size_t len, nbl_ice_cand_t *c);
/** Formats a host candidate. Returns the length, or -1 if cap is too small. */
int nbl_ice_cand_format(char *out, size_t cap, uint32_t ip, uint16_t port);
/** Formats a server-reflexive candidate ip:port whose base is the host address bip:bport. */
int nbl_ice_cand_format_srflx(char *out, size_t cap, uint32_t ip, uint16_t port, uint32_t bip, uint16_t bport);

typedef enum {
    NBL_ICE_IDLE,      /* no remote credentials yet */
    NBL_ICE_CHECKING,
    NBL_ICE_CONNECTED, /* a pair is selected: send WireGuard packets to it */
    NBL_ICE_FAILED,    /* gave up; start again with the next offer or answer */
} nbl_ice_state_t;

enum { NBL_PAIR_WAITING, NBL_PAIR_INPROGRESS, NBL_PAIR_SUCCEEDED, NBL_PAIR_FAILED };

typedef struct {
    uint32_t ip;
    uint16_t port;
    uint32_t priority;
    uint8_t state;
    uint8_t tries;
    bool nominating;          /* controlling: our checks on this pair carry USE-CANDIDATE */
    bool nominate_on_success; /* controlled: the peer nominated the pair before our check succeeded */
    uint32_t last_tx_ms;
    uint8_t txid[NBL_STUN_TXID]; /* of the last check sent */
} nbl_ice_pair_t;

typedef void (*nbl_ice_send_fn)(void *ctx, uint32_t ip, uint16_t port, const uint8_t *msg, size_t len);

typedef struct {
    nbl_ice_state_t state;
    bool controlling;
    char lufrag[NBL_ICE_UFRAG_LEN + 1], lpwd[NBL_ICE_PWD_LEN + 1];
    char rufrag[NBL_ICE_CRED_CAP], rpwd[NBL_ICE_CRED_CAP];
    uint64_t tiebreaker;
    nbl_ice_pair_t pairs[NBL_ICE_MAX_CANDS];
    int npairs;
    int selected; /* index into pairs or -1 */
    uint32_t start_ms, last_rx_ms, last_ka_ms, last_check_ms;
    /* since the last start, for the log */
    uint16_t n_checks, n_answers, n_requests, n_rejected;
} nbl_ice_t;

/** Random local credentials (letters only, like pion). */
void nbl_ice_gen_creds(char ufrag[NBL_ICE_UFRAG_LEN + 1], char pwd[NBL_ICE_PWD_LEN + 1]);

/** Forgets everything, including the remote candidates. */
void nbl_ice_reset(nbl_ice_t *a);
/** Starts (or restarts) the checks. Known remote candidates are kept and checked again. Returns
 *  -1 (agent unchanged) if a credential is empty or too long. */
int nbl_ice_start(nbl_ice_t *a, const char *lufrag, const char *lpwd, const char *rufrag, const char *rpwd,
                  bool controlling, uint32_t now_ms);
/** Adds a remote candidate (in any state). Duplicates are ignored; when the table is full a failed
 *  pair is replaced, otherwise the candidate is dropped (returns -1). */
int nbl_ice_add_remote(nbl_ice_t *a, const nbl_ice_cand_t *c);
/** Paces checks and keepalives; call at least every NBL_ICE_CHECK_MS while checking. */
void nbl_ice_tick(nbl_ice_t *a, uint32_t now_ms, nbl_ice_send_fn send, void *ctx);
/** Handles a parsed STUN message from ip:port if it belongs to this agent (a request with our
 *  username or a response to one of our checks). Returns true if it did. */
bool nbl_ice_on_stun(nbl_ice_t *a, const uint8_t *raw, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port,
                     uint32_t now_ms, nbl_ice_send_fn send, void *ctx);
/** The selected remote address, if connected. */
bool nbl_ice_path(const nbl_ice_t *a, uint32_t *ip, uint16_t *port);
/** True if ip:port is a remote candidate whose check succeeded (WireGuard packets from it belong
 *  to this peer, even before the pair is selected). */
bool nbl_ice_knows(const nbl_ice_t *a, uint32_t ip, uint16_t port);

/* Our server-reflexive address: how a STUN server on the internet sees our socket, i.e. the
 * address our NAT maps it to. Asked again every NBL_SRFLX_REFRESH_MS, which also keeps the NAT
 * mapping open while no peer uses it. */
#define NBL_SRFLX_RETRY_MS 500      /* first retry without an answer, doubling up to the refresh */
#define NBL_SRFLX_REFRESH_MS 25000
#define NBL_SRFLX_VALID_MS 60000    /* without a fresh answer for this long the address is dropped */

typedef struct {
    uint32_t server_ip; /* network byte order; 0: no server */
    uint16_t server_port;
    uint8_t txid[NBL_STUN_TXID]; /* of the outstanding request */
    bool pending;
    uint32_t last_ms, wait_ms;   /* the next request is due wait_ms after last_ms */
    bool have;
    uint32_t ip, ok_ms;
    uint16_t port;
} nbl_srflx_t;

/** Sets the STUN server (ip 0: none). A different server forgets the address and asks at once. */
void nbl_srflx_set_server(nbl_srflx_t *s, uint32_t ip, uint16_t port, uint32_t now_ms);
/** Sends the requests when due. */
void nbl_srflx_tick(nbl_srflx_t *s, uint32_t now_ms, nbl_ice_send_fn send, void *ctx);
/** Handles a parsed STUN message from ip:port if it answers our request. Returns true if it did. */
bool nbl_srflx_on_stun(nbl_srflx_t *s, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port, uint32_t now_ms);
/** Our current server-reflexive address, if known. */
bool nbl_srflx_get(const nbl_srflx_t *s, uint32_t now_ms, uint32_t *ip, uint16_t *port);

#ifdef __cplusplus
}
#endif
