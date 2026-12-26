/*
 * The Free Speech client, as a network extension calls it.
 *
 * The extension owns the operating system's packet flow. It starts a
 * tunnel, hands it every packet the system gives, and writes back every
 * packet the tunnel produces. The tunnel makes its own connection to the
 * server, on threads of its own.
 *
 * Written by hand to match core/fsp-ffi/src/c.rs. Keep the two together.
 */
#ifndef FSP_H
#define FSP_H

#include <stddef.h>
#include <stdint.h>

typedef struct fsp_tunnel fsp_tunnel;

/*
 * Called with each IP packet for the operating system. `packet` is valid
 * only during the call. Called from a thread of the tunnel's, never
 * after fsp_tunnel_stop has returned.
 */
typedef void (*fsp_packet_out)(void *context, const uint8_t *packet, size_t len);

/*
 * Starts a tunnel to the server whose contact record is `contact`, a
 * string of hexadecimal digits. Several records separated by commas make
 * a chain of servers, the first being the one connected to. `flags` is a sum of:
 *
 *   FSP_REQUIRE_TLS      refuse connections that are not TLS, which the
 *                        protocol does not carry; leave it out only to
 *                        test against a plain server
 *   FSP_ANSWER_IPV6      give names IPv6 addresses as well, which is right
 *                        only if the system routes the tunnel's IPv6
 *                        range into it
 *   FSP_CARRY_ADDRESSES  carry a connection made to an address rather
 *                        than a name, under the server name in its TLS
 *                        greeting; for when the system routes everything
 *                        into the tunnel
 *
 * `wallet` is what the tunnel pays a server that charges with, or NULL
 * for a tunnel that cannot pay. It is a JSON object in a string, with
 * the Solana node as "rpc", the payment program and the token as
 * "program" and "mint", and the key that signs tickets as "ticket_key",
 * in 64 hexadecimal digits.
 *
 * Returns the tunnel, or NULL with the reason written to `error` as a
 * string (cut short if it does not fit in `error_len` bytes).
 */
fsp_tunnel *fsp_tunnel_start(const char *contact, const char *wallet, int flags,
                             fsp_packet_out out, void *context,
                             char *error, size_t error_len);

/* Hands the tunnel one IP packet from the operating system. */
void fsp_tunnel_packet(fsp_tunnel *tunnel, const uint8_t *packet, size_t len);

/*
 * Writes the tunnel's state to `buffer` as a JSON object in a string, and
 * returns the length the whole string needs, not counting its end. If
 * that is `len` or more, the string was cut short.
 */
size_t fsp_tunnel_status(fsp_tunnel *tunnel, char *buffer, size_t len);

/*
 * Stops the tunnel and frees it. Waits until the packet callback can no
 * longer be called. `tunnel` must not be used afterward.
 */
void fsp_tunnel_stop(fsp_tunnel *tunnel);

/*
 * Writes the IP address of the server that `contact` names to `buffer`
 * as a string. Returns 1, or 0 if `contact` is not a contact record that
 * its own key signed.
 */
int fsp_contact_address(const char *contact, char *buffer, size_t len);

/*
 * Reads from the chain how a wallet stands, and writes it to `buffer` as
 * a JSON object in a string: "ok", and either "error" or "owner" (the
 * address that needs SOL and tokens), "lamports", "tokens", and
 * "deposit" (null, or its "fund", "escrow", and "claims"). Amounts are
 * in base units. `wallet` is as for fsp_tunnel_start, with the key that
 * owns the deposit as "owner_key" as well. Returns the length the whole
 * string needs. Waits on the network: not for the main thread.
 */
size_t fsp_wallet_standing(const char *wallet, char *buffer, size_t len);

/*
 * Moves tokens from the wallet into its deposit, opening the deposit if
 * there is none: `fund` to pay winning tickets from, `escrow` as the
 * penalty held against writing tickets the fund cannot pay. Returns 1,
 * or 0 with the reason in `error`. Waits on the network.
 */
int fsp_wallet_deposit(const char *wallet, uint64_t fund, uint64_t escrow,
                       char *error, size_t error_len);

/* The addresses the system must give the tunnel's interface. */
#define FSP_INTERFACE_ADDRESS "198.18.0.2"
#define FSP_INTERFACE_MASK "255.254.0.0"
#define FSP_ROUTE_ADDRESS "198.18.0.0"
#define FSP_DNS_ADDRESS "198.18.0.1"
#define FSP_MTU 1500
/* The interface's IPv6 address and the length of its prefix. */
#define FSP_INTERFACE_ADDRESS_V6 "fd8f:5e3a:91c4::2"
#define FSP_INTERFACE_PREFIX_V6 64

#define FSP_REQUIRE_TLS 1
#define FSP_ANSWER_IPV6 2
#define FSP_CARRY_ADDRESSES 4

#endif
