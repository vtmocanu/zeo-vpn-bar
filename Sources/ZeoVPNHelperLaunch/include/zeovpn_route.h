#ifndef ZEOVPN_ROUTE_H
#define ZEOVPN_ROUTE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * The helper's routing-socket primitives. Encoding and parsing are pure and
 * need no privilege; dump and send touch the kernel. Every call returns 0 on
 * success and -1 with errno set on failure unless stated otherwise.
 */

enum { ZEOVPN_ROUTE_GATEWAY_LINK = 1, ZEOVPN_ROUTE_GATEWAY_ADDRESS = 2 };
enum { ZEOVPN_ROUTE_GET = 1, ZEOVPN_ROUTE_ADD = 2, ZEOVPN_ROUTE_DELETE = 3, ZEOVPN_ROUTE_CHANGE = 4 };

/* Upper bounds: one reply or request message, and one family dump. */
enum { ZEOVPN_ROUTE_MESSAGE_MAX = 512 };
#define ZEOVPN_ROUTE_DUMP_MAX ((size_t)4 * 1024 * 1024)

/* A route the helper asks for. `family` is AF_INET or AF_INET6; addresses
 * are network order, 4 or 16 bytes used. A link gateway names `gateway_index`
 * (the interface route on a tunnel); an address gateway uses `gateway` with
 * `gateway_scope` for an IPv6 link-local next hop. `interface_index` is the
 * outgoing interface, and also the scope when `scoped` is set. The helper
 * marks every route it writes with RTF_PROTO1 and RTF_STATIC. */
struct zeovpn_route_spec {
    int family;
    uint8_t destination[16];
    unsigned prefix_length;
    int gateway_kind;
    uint8_t gateway[16];
    unsigned gateway_index;
    unsigned gateway_scope;
    unsigned interface_index;
    int scoped;
    /* M3 D1e: a loopback reject guard (RTF_REJECT). Accepted only for an
     * unscoped IPv4 /31 ADD or DELETE whose link gateway is also its
     * interface; zero for every other route. */
    int reject;
};

/* One parsed routing message. `gateway_kind` is 0 when the message has no
 * usable gateway. An IPv6 link-local gateway's embedded scope is cleared
 * from `gateway` and reported in `gateway_scope`. */
struct zeovpn_route_row {
    int type;
    int family;
    uint8_t destination[16];
    unsigned prefix_length;
    int gateway_kind;
    uint8_t gateway[16];
    unsigned gateway_index;
    unsigned gateway_scope;
    unsigned interface_index;
    unsigned flags;
    pid_t pid;
    int seq;
    int error;
};

/* Pure: encodes a request into `out`. `type` is one of ZEOVPN_ROUTE_*. GET
 * carries only the destination and mask (and the scope when `scoped`). */
int zeovpn_route_encode(const struct zeovpn_route_spec *spec, int type, pid_t pid, int seq,
                        unsigned char *out, size_t capacity, size_t *length);

/* Pure: parses one routing message of `length` bytes. EPROTO for a malformed
 * message, EAFNOSUPPORT for a destination outside AF_INET/AF_INET6, EINVAL
 * for a non-contiguous mask. */
int zeovpn_route_parse(const unsigned char *message, size_t length, struct zeovpn_route_row *row);

/* Pure: the length of the message at `offset` in a dump, or 0 at the end;
 * -1 with EPROTO when the framing is invalid. */
long zeovpn_route_dump_next(const unsigned char *dump, size_t length, size_t offset);

/* Kernel: a bounded routing-table dump of one family into a malloc'd buffer the
 * caller frees. EOVERFLOW beyond ZEOVPN_ROUTE_DUMP_MAX. */
int zeovpn_route_dump(int family, unsigned char **dump, size_t *length);

/* Kernel: changes need root; a GET does not. Sends one request on a fresh
 * routing socket and waits up to `timeout_ms` (1-10000) for the reply with this process's pid and `seq`. The reply's
 * rtm_errno is returned as errno with -1; a GET fills `reply`. */
int zeovpn_route_send(const struct zeovpn_route_spec *spec, int type, int seq, int timeout_ms,
                      struct zeovpn_route_row *reply);

/* Requests must be serialized per process and `seq` unique among them: the
 * reply is identified by this process's pid and `seq` only. */

/* Pure: 1 when `message` is the reply to (`type`, `pid`, `seq`), filling
 * `reply`; 0 when it belongs to someone else; -1 with EPROTO when it carries
 * our pid and seq but the wrong type or bad framing, or with the kernel's
 * rtm_errno. */
int zeovpn_route_reply_match(const unsigned char *message, size_t length, int type, pid_t pid, int seq,
                             struct zeovpn_route_row *reply);

/* Where a failure came from: the kernel's own reply to this request, or
 * anything else (socket setup, the write, a timeout, a malformed or foreign
 * reply), whose effect is unknown. */
enum { ZEOVPN_ROUTE_PROVENANCE_UNKNOWN = 0, ZEOVPN_ROUTE_PROVENANCE_KERNEL = 1 };

/* Like zeovpn_route_send, and also reports the failure's provenance. After a
 * failed write it still reads, within the timeout, for the kernel's reply:
 * KERNEL with that reply's rtm_errno when a valid reply to this request
 * carries one, otherwise UNKNOWN with the write's errno. Success leaves
 * `provenance` UNKNOWN. */
int zeovpn_route_send_detailed(const struct zeovpn_route_spec *spec, int type, int seq, int timeout_ms,
                               struct zeovpn_route_row *reply, int *provenance);

/* The exchange behind zeovpn_route_send_detailed on an open routing socket,
 * with the write injectable for tests. */
typedef long (*zeovpn_route_writer)(int fd, const void *bytes, size_t length);
int zeovpn_route_exchange(int fd, const unsigned char *request, size_t length, int type, pid_t pid, int seq,
                          int timeout_ms, struct zeovpn_route_row *reply, int *provenance, zeovpn_route_writer writer);

/* Reads messages from `fd` until the matching reply, its error, end of file
 * (EPIPE) or the deadline (ETIMEDOUT). */
int zeovpn_route_await(int fd, int type, pid_t pid, int seq, int timeout_ms, struct zeovpn_route_row *reply);

#endif
