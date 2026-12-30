#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

/* Measurement 18: a routing-socket watch over the whole case, so a change
 * that could move egress to an uncaptured link is seen while it happens.
 * Parsing is separate from the socket so it can be tested on synthetic
 * messages without privilege. */

int zeovpn_lane_route_monitor_open(void) {
    int fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
    if (fd < 0) return -1;
    /* Any setup step failing refuses the watch, so the case cannot grade quiet. */
    int size = 1 << 20;
    int flags = fcntl(fd, F_GETFL);
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 || setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) != 0
        || flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }
    return fd;
}

/* One message into one event. Returns the message length consumed, 0 when
 * the buffer holds no complete header, or -1 for a malformed message (the
 * event is then `unreadable` and the rest of the buffer cannot be trusted). */
/* The fields every routing message starts with. */
struct message_prefix { unsigned short msglen; unsigned char version; unsigned char type; };

static long parse_one(const unsigned char *bytes, size_t count, struct zeovpn_lane_route_event *event) {
    memset(event, 0, sizeof(*event));
    if (count < sizeof(struct message_prefix)) return 0;
    struct message_prefix prefix;
    memcpy(&prefix, bytes, sizeof(prefix));
    if (prefix.msglen < sizeof(prefix) || prefix.msglen > count || prefix.version != RTM_VERSION) {
        event->kind = ZEOVPN_ROUTE_EVENT_UNREADABLE;
        return -1;
    }
    event->type = prefix.type;
    switch (prefix.type) {
    /* A redirect changes the path like an add; the legacy forms count too. */
    case RTM_ADD: case RTM_DELETE: case RTM_CHANGE: case RTM_REDIRECT: case RTM_OLDADD: case RTM_OLDDEL: {
        struct rt_msghdr header;
        if (prefix.msglen < sizeof(header)) { event->kind = ZEOVPN_ROUTE_EVENT_UNREADABLE; return -1; }
        memcpy(&header, bytes, sizeof(header));
        event->kind = prefix.type == RTM_DELETE || prefix.type == RTM_OLDDEL ? ZEOVPN_ROUTE_EVENT_ROUTE_DELETE : ZEOVPN_ROUTE_EVENT_ROUTE_SET;
        event->index = header.rtm_index;
        event->flags = header.rtm_flags;
        break;
    }
    case RTM_IFINFO: {
        struct if_msghdr header;
        if (prefix.msglen < sizeof(header)) { event->kind = ZEOVPN_ROUTE_EVENT_UNREADABLE; return -1; }
        memcpy(&header, bytes, sizeof(header));
        event->kind = ZEOVPN_ROUTE_EVENT_INTERFACE;
        event->index = header.ifm_index;
        event->flags = header.ifm_flags;
        break;
    }
    case RTM_IFINFO2: {
        struct if_msghdr2 header;
        if (prefix.msglen < sizeof(header)) { event->kind = ZEOVPN_ROUTE_EVENT_UNREADABLE; return -1; }
        memcpy(&header, bytes, sizeof(header));
        event->kind = ZEOVPN_ROUTE_EVENT_INTERFACE;
        event->index = header.ifm_index;
        event->flags = header.ifm_flags;
        break;
    }
    case RTM_NEWADDR: case RTM_DELADDR: {
        struct ifa_msghdr header;
        if (prefix.msglen < sizeof(header)) { event->kind = ZEOVPN_ROUTE_EVENT_UNREADABLE; return -1; }
        memcpy(&header, bytes, sizeof(header));
        event->kind = prefix.type == RTM_NEWADDR ? ZEOVPN_ROUTE_EVENT_ADDRESS_ADD : ZEOVPN_ROUTE_EVENT_ADDRESS_DELETE;
        event->index = header.ifam_index;
        break;
    }
    /* The only types known not to move egress: lookups and their replies,
     * metric locks, link-layer resolution and multicast membership. */
    case RTM_GET: case RTM_GET2: case RTM_LOSING: case RTM_MISS: case RTM_LOCK: case RTM_RESOLVE:
    case RTM_NEWMADDR: case RTM_DELMADDR: case RTM_NEWMADDR2:
        event->kind = ZEOVPN_ROUTE_EVENT_OTHER;
        break;
    /* Anything else is unknown, so coverage cannot be claimed. */
    default:
        event->kind = ZEOVPN_ROUTE_EVENT_UNREADABLE;
        break;
    }
    return (long)prefix.msglen;
}

int zeovpn_lane_route_monitor_parse(const unsigned char *bytes, size_t count, struct zeovpn_lane_route_event *events, int capacity) {
    int produced = 0;
    size_t offset = 0;
    while (offset < count && produced < capacity) {
        long used = parse_one(bytes + offset, count - offset, &events[produced]);
        if (used == 0) {
            /* A truncated trailing header is unreadable too. */
            memset(&events[produced], 0, sizeof(events[produced]));
            events[produced].kind = ZEOVPN_ROUTE_EVENT_UNREADABLE;
            return produced + 1;
        }
        ++produced;
        if (used < 0) return produced;
        offset += (size_t)used;
    }
    if (offset < count) { errno = ENOSPC; return -1; }
    return produced;
}

int zeovpn_lane_route_monitor_absorb(long count, int error, int message_flags, const unsigned char *bytes,
                                     struct zeovpn_lane_route_event *events, int capacity, int *overflow, int *stop) {
    *stop = 1;
    if (count < 0) {
        if (error == EAGAIN || error == EWOULDBLOCK) return 0;
        if (error == EINTR) { *stop = 0; return 0; }
        /* The kernel dropped messages for this socket: coverage is lost now. */
        if (error == ENOBUFS) { *overflow = 1; return 0; }
        *overflow = 1;
        errno = error;
        return -1;
    }
    /* An empty or cut-short read cannot be trusted. */
    if (count == 0 || (message_flags & MSG_TRUNC)) { *overflow = 1; return 0; }
    int parsed = zeovpn_lane_route_monitor_parse(bytes, (size_t)count, events, capacity);
    if (parsed < 0) { *overflow = 1; return 0; }
    *stop = 0;
    return parsed;
}

int zeovpn_lane_route_monitor_read(int fd, struct zeovpn_lane_route_event *events, int capacity, int *overflow) {
    unsigned char buffer[8192];
    *overflow = 0;
    int produced = 0;
    while (produced < capacity) {
        struct iovec vector = {buffer, sizeof(buffer)};
        struct msghdr message = {0};
        message.msg_iov = &vector;
        message.msg_iovlen = 1;
        ssize_t count = recvmsg(fd, &message, 0);
        int stop = 0;
        int parsed = zeovpn_lane_route_monitor_absorb((long)count, count < 0 ? errno : 0, message.msg_flags, buffer,
                                                      events + produced, capacity - produced, overflow, &stop);
        if (parsed < 0) return -1;
        produced += parsed;
        if (stop) return produced;
    }
    /* Out of room with messages possibly left: reported as overflow, so it
     * is never silent. */
    *overflow = 1;
    return produced;
}
