#include "zeovpn_route.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

/* Darwin pads each routing-message sockaddr to a 4-byte boundary; a zero
 * length still occupies four bytes. */
static size_t padded(size_t length) { return length ? 1 + ((length - 1) | (sizeof(uint32_t) - 1)) : sizeof(uint32_t); }

static int width_of(int family) { return family == AF_INET ? 4 : family == AF_INET6 ? 16 : 0; }
static size_t address_offset(int family) { return family == AF_INET ? offsetof(struct sockaddr_in, sin_addr) : offsetof(struct sockaddr_in6, sin6_addr); }
static size_t sockaddr_length(int family) { return family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6); }
static int link_local(const uint8_t *a) { return a[0] == 0xfe && (a[1] & 0xc0) == 0x80; }

static int mask_bytes(int family, unsigned prefix, uint8_t *mask) {
    int width = width_of(family);
    if (!width || prefix > (unsigned)width * 8) return -1;
    memset(mask, 0, 16);
    for (int i = 0; i < width; ++i) {
        unsigned bits = prefix > (unsigned)i * 8 ? prefix - (unsigned)i * 8 : 0;
        mask[i] = bits >= 8 ? 0xff : (uint8_t)(0xff << (8 - bits));
    }
    return 0;
}

static int append(unsigned char *out, size_t capacity, size_t *offset, const void *value, size_t length) {
    size_t step = padded(length);
    if (step > capacity - *offset) return -1;
    memset(out + *offset, 0, step);
    memcpy(out + *offset, value, length);
    *offset += step;
    return 0;
}

static void ip_sockaddr(int family, const uint8_t *address, unsigned scope, struct sockaddr_storage *storage) {
    memset(storage, 0, sizeof(*storage));
    if (family == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)storage;
        v4->sin_len = sizeof(*v4); v4->sin_family = AF_INET;
        memcpy(&v4->sin_addr, address, 4);
    } else {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)storage;
        v6->sin6_len = sizeof(*v6); v6->sin6_family = AF_INET6;
        memcpy(&v6->sin6_addr, address, 16);
        v6->sin6_scope_id = scope;
    }
}

static void link_sockaddr(unsigned index, struct sockaddr_dl *link) {
    memset(link, 0, sizeof(*link));
    link->sdl_len = sizeof(*link); link->sdl_family = AF_LINK; link->sdl_index = (u_short)index;
}

int zeovpn_route_encode(const struct zeovpn_route_spec *spec, int type, pid_t pid, int seq,
                        unsigned char *out, size_t capacity, size_t *length) {
    if (!spec || !out || !length || capacity < sizeof(struct rt_msghdr)) { errno = EINVAL; return -1; }
    int width = width_of(spec->family);
    uint8_t mask[16];
    if (!width || mask_bytes(spec->family, spec->prefix_length, mask)) { errno = EINVAL; return -1; }
    int kinds[] = {0, RTM_GET, RTM_ADD, RTM_DELETE, RTM_CHANGE};
    if (type < ZEOVPN_ROUTE_GET || type > ZEOVPN_ROUTE_CHANGE) { errno = EINVAL; return -1; }
    int with_gateway = type != ZEOVPN_ROUTE_GET;
    if (with_gateway && spec->gateway_kind != ZEOVPN_ROUTE_GATEWAY_LINK && spec->gateway_kind != ZEOVPN_ROUTE_GATEWAY_ADDRESS) {
        errno = EINVAL; return -1;
    }
    if ((spec->scoped && !spec->interface_index) || spec->interface_index > USHRT_MAX || spec->gateway_index > USHRT_MAX
        || (spec->gateway_kind == ZEOVPN_ROUTE_GATEWAY_LINK && with_gateway && !spec->gateway_index)) {
        errno = EINVAL; return -1;
    }
    if (spec->reject && (spec->family != AF_INET || spec->prefix_length != 31 || spec->gateway_kind != ZEOVPN_ROUTE_GATEWAY_LINK
                         || spec->gateway_index != spec->interface_index || spec->scoped
                         || (type != ZEOVPN_ROUTE_ADD && type != ZEOVPN_ROUTE_DELETE))) {
        errno = EINVAL; return -1;
    }
    int host = spec->prefix_length == (unsigned)width * 8;
    struct rt_msghdr header;
    memset(&header, 0, sizeof(header));
    header.rtm_version = RTM_VERSION;
    header.rtm_type = (u_char)kinds[type];
    header.rtm_pid = pid;
    header.rtm_seq = seq;
    header.rtm_flags = RTF_UP | (with_gateway ? RTF_STATIC | RTF_PROTO1 : 0) | (host ? RTF_HOST : 0)
        | (with_gateway && spec->gateway_kind == ZEOVPN_ROUTE_GATEWAY_ADDRESS ? RTF_GATEWAY : 0)
        | (spec->scoped ? RTF_IFSCOPE : 0) | (spec->reject ? RTF_REJECT : 0);
    header.rtm_index = (u_short)(spec->scoped ? spec->interface_index
        : spec->gateway_kind == ZEOVPN_ROUTE_GATEWAY_LINK ? spec->gateway_index : spec->interface_index);
    header.rtm_addrs = RTA_DST | (with_gateway ? RTA_GATEWAY : 0) | (host ? 0 : RTA_NETMASK)
        | (with_gateway && spec->interface_index ? RTA_IFP : 0);

    size_t offset = sizeof(header);
    struct sockaddr_storage destination, gateway, netmask;
    struct sockaddr_dl link, interface;
    ip_sockaddr(spec->family, spec->destination, 0, &destination);
    if (append(out, capacity, &offset, &destination, sockaddr_length(spec->family))) { errno = EMSGSIZE; return -1; }
    if (with_gateway) {
        if (spec->gateway_kind == ZEOVPN_ROUTE_GATEWAY_LINK) {
            link_sockaddr(spec->gateway_index, &link);
            if (append(out, capacity, &offset, &link, sizeof(link))) { errno = EMSGSIZE; return -1; }
        } else {
            int scoped_hop = spec->family == AF_INET6 && link_local(spec->gateway);
            unsigned scope = spec->gateway_scope;
            /* Only an IPv6 link-local next hop carries a scope, and it must. */
            if (scoped_hop ? !scope || (spec->interface_index && spec->interface_index != scope) : scope != 0) {
                errno = EINVAL; return -1;
            }
            ip_sockaddr(spec->family, spec->gateway, scope, &gateway);
            if (append(out, capacity, &offset, &gateway, sockaddr_length(spec->family))) { errno = EMSGSIZE; return -1; }
        }
    }
    if (!host) {
        ip_sockaddr(spec->family, mask, 0, &netmask);
        if (append(out, capacity, &offset, &netmask, sockaddr_length(spec->family))) { errno = EMSGSIZE; return -1; }
    }
    if (with_gateway && spec->interface_index) {
        link_sockaddr(spec->interface_index, &interface);
        if (append(out, capacity, &offset, &interface, sizeof(interface))) { errno = EMSGSIZE; return -1; }
    }
    if (offset > ZEOVPN_ROUTE_MESSAGE_MAX) { errno = EMSGSIZE; return -1; }
    header.rtm_msglen = (u_short)offset;
    memcpy(out, &header, sizeof(header));
    *length = offset;
    return 0;
}

static int prefix_of(const uint8_t *mask, int width, unsigned *prefix) {
    unsigned count = 0;
    int ended = 0;
    for (int i = 0; i < width; ++i) {
        for (int bit = 7; bit >= 0; --bit) {
            int set = (mask[i] >> bit) & 1;
            if (set && ended) return -1;
            if (set) ++count; else ended = 1;
        }
    }
    *prefix = count;
    return 0;
}

int zeovpn_route_parse(const unsigned char *message, size_t length, struct zeovpn_route_row *row) {
    if (!message || !row) { errno = EINVAL; return -1; }
    memset(row, 0, sizeof(*row));
    struct rt_msghdr header;
    if (length < sizeof(header)) { errno = EPROTO; return -1; }
    memcpy(&header, message, sizeof(header));
    if (header.rtm_version != RTM_VERSION || header.rtm_msglen < sizeof(header) || header.rtm_msglen != length) {
        errno = EPROTO; return -1;
    }
    /* Exact framing: only known address bits, every sockaddr inside the
     * message, and nothing left over after the last one. */
    if (header.rtm_addrs & ~((1 << RTAX_MAX) - 1)) { errno = EPROTO; return -1; }
    const struct sockaddr *addresses[RTAX_MAX] = {0};
    size_t offset = sizeof(header);
    for (int i = 0; i < RTAX_MAX; ++i) {
        if (!(header.rtm_addrs & (1 << i))) continue;
        if (header.rtm_msglen - offset < 2) { errno = EPROTO; return -1; }
        const struct sockaddr *sa = (const struct sockaddr *)(message + offset);
        if (sa->sa_len == 1) { errno = EPROTO; return -1; }
        size_t step = padded(sa->sa_len);
        if (step > header.rtm_msglen - offset) { errno = EPROTO; return -1; }
        addresses[i] = sa;
        offset += step;
    }
    if (offset != header.rtm_msglen) { errno = EPROTO; return -1; }
    row->type = header.rtm_type;
    row->interface_index = header.rtm_index;
    row->flags = (unsigned)header.rtm_flags;
    row->pid = header.rtm_pid;
    row->seq = header.rtm_seq;
    row->error = header.rtm_errno;

    const struct sockaddr *destination = addresses[RTAX_DST];
    if (!destination) { errno = EPROTO; return -1; }
    int family = destination->sa_family, width = width_of(family);
    if (!width) { errno = EAFNOSUPPORT; return -1; }
    if (destination->sa_len < address_offset(family) + (size_t)width) { errno = EPROTO; return -1; }
    row->family = family;
    memcpy(row->destination, (const uint8_t *)destination + address_offset(family), (size_t)width);
    /* Clear a KAME-embedded scope from a link-local destination. */
    if (family == AF_INET6 && link_local(row->destination)) { row->destination[2] = 0; row->destination[3] = 0; }

    if (row->flags & RTF_HOST) row->prefix_length = (unsigned)width * 8;
    else if (addresses[RTAX_NETMASK]) {
        /* Masks are often compressed: bytes past sa_len are zero. */
        uint8_t mask[16] = {0};
        const struct sockaddr *sa = addresses[RTAX_NETMASK];
        size_t start = address_offset(family);
        if (sa->sa_len > start) {
            size_t count = sa->sa_len - start;
            if (count > (size_t)width) count = (size_t)width;
            memcpy(mask, (const uint8_t *)sa + start, count);
        }
        if (prefix_of(mask, width, &row->prefix_length)) { errno = EINVAL; return -1; }
    } else row->prefix_length = (unsigned)width * 8;

    const struct sockaddr *gateway = addresses[RTAX_GATEWAY];
    if (gateway && gateway->sa_family == AF_LINK && gateway->sa_len >= offsetof(struct sockaddr_dl, sdl_data)) {
        row->gateway_kind = ZEOVPN_ROUTE_GATEWAY_LINK;
        row->gateway_index = ((const struct sockaddr_dl *)gateway)->sdl_index;
    } else if (gateway && gateway->sa_family == family && gateway->sa_len >= sockaddr_length(family)) {
        row->gateway_kind = ZEOVPN_ROUTE_GATEWAY_ADDRESS;
        memcpy(row->gateway, (const uint8_t *)gateway + address_offset(family), (size_t)width);
        if (family == AF_INET6 && link_local(row->gateway)) {
            unsigned embedded = (unsigned)row->gateway[2] << 8 | row->gateway[3];
            unsigned scope = ((const struct sockaddr_in6 *)gateway)->sin6_scope_id;
            row->gateway_scope = scope ? scope : embedded;
            row->gateway[2] = 0; row->gateway[3] = 0;
        }
    }
    return 0;
}

long zeovpn_route_dump_next(const unsigned char *dump, size_t length, size_t offset) {
    if (offset == length) return 0;
    if (!dump || offset > length || length - offset < sizeof(struct rt_msghdr)) { errno = EPROTO; return -1; }
    struct rt_msghdr header;
    memcpy(&header, dump + offset, sizeof(header));
    if (header.rtm_version != RTM_VERSION || header.rtm_msglen < sizeof(header) || header.rtm_msglen > length - offset) {
        errno = EPROTO; return -1;
    }
    return (long)header.rtm_msglen;
}

int zeovpn_route_dump(int family, unsigned char **dump, size_t *length) {
    if (!dump || !length || !width_of(family)) { errno = EINVAL; return -1; }
    *dump = NULL; *length = 0;
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
    for (int attempt = 0; attempt < 4; ++attempt) {
        size_t count = 0;
        if (sysctl(mib, 6, NULL, &count, NULL, 0)) return -1;
        if (count > ZEOVPN_ROUTE_DUMP_MAX) { errno = EOVERFLOW; return -1; }
        if (count == 0) return 0;
        count += count / 8;
        if (count > ZEOVPN_ROUTE_DUMP_MAX) count = ZEOVPN_ROUTE_DUMP_MAX;
        unsigned char *bytes = malloc(count);
        if (!bytes) return -1;
        if (sysctl(mib, 6, bytes, &count, NULL, 0) == 0) { *dump = bytes; *length = count; return 0; }
        int code = errno;
        free(bytes);
        if (code != ENOMEM) { errno = code; return -1; }
    }
    errno = ENOMEM;
    return -1;
}

static long long now_ms(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) return -1;
    return (long long)value.tv_sec * 1000 + value.tv_nsec / 1000000;
}

static const int message_types[] = {0, RTM_GET, RTM_ADD, RTM_DELETE, RTM_CHANGE};

/* The matcher behind zeovpn_route_reply_match. `kernel`, when given, is set
 * only for a reply to this request with the right type and valid framing
 * that carries a nonzero rtm_errno: the kernel's own verdict. */
static int match_reply(const unsigned char *message, size_t length, int type, pid_t pid, int seq,
                       struct zeovpn_route_row *reply, int *kernel);

int zeovpn_route_reply_match(const unsigned char *message, size_t length, int type, pid_t pid, int seq,
                             struct zeovpn_route_row *reply) {
    return match_reply(message, length, type, pid, seq, reply, NULL);
}

static int match_reply(const unsigned char *message, size_t length, int type, pid_t pid, int seq,
                       struct zeovpn_route_row *reply, int *kernel) {
    if (type < ZEOVPN_ROUTE_GET || type > ZEOVPN_ROUTE_CHANGE || !message) { errno = EINVAL; return -1; }
    struct rt_msghdr header;
    if (length < sizeof(header)) return 0;
    memcpy(&header, message, sizeof(header));
    if (header.rtm_pid != pid || header.rtm_seq != seq) return 0;
    struct zeovpn_route_row row;
    if (header.rtm_type != message_types[type] || zeovpn_route_parse(message, length, &row)) { errno = EPROTO; return -1; }
    if (row.error) {
        if (kernel) *kernel = 1;
        errno = row.error;
        return -1;
    }
    if (reply) *reply = row;
    return 1;
}

/* Waits for this request's reply. `kernel`, when given, is set only when a
 * valid reply to this request carried rtm_errno. */
static int await_reply(int fd, int type, pid_t pid, int seq, int timeout_ms, struct zeovpn_route_row *reply, int *kernel);

int zeovpn_route_await(int fd, int type, pid_t pid, int seq, int timeout_ms, struct zeovpn_route_row *reply) {
    return await_reply(fd, type, pid, seq, timeout_ms, reply, NULL);
}

static int await_reply(int fd, int type, pid_t pid, int seq, int timeout_ms, struct zeovpn_route_row *reply, int *kernel) {
    if (timeout_ms <= 0 || timeout_ms > 10000) { errno = EINVAL; return -1; }
    long long deadline = now_ms();
    if (deadline < 0) return -1;
    deadline += timeout_ms;
    unsigned char buffer[4096];
    for (;;) {
        long long left = deadline - now_ms();
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd input = {.fd = fd, .events = POLLIN};
        int ready = poll(&input, 1, (int)left);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) return -1;
        if (ready == 0) { errno = ETIMEDOUT; return -1; }
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (count < 0) return -1;
        if (count == 0) { errno = EPIPE; return -1; }
        struct zeovpn_route_row row;
        int matched = match_reply(buffer, (size_t)count, type, pid, seq, &row, kernel);
        if (matched < 0) return -1;
        if (matched && reply) *reply = row;
        if (matched) return 0;
    }
}

int zeovpn_route_send(const struct zeovpn_route_spec *spec, int type, int seq, int timeout_ms,
                      struct zeovpn_route_row *reply) {
    if (timeout_ms <= 0 || timeout_ms > 10000) { errno = EINVAL; return -1; }
    unsigned char request[ZEOVPN_ROUTE_MESSAGE_MAX];
    size_t length = 0;
    pid_t pid = getpid();
    if (zeovpn_route_encode(spec, type, pid, seq, request, sizeof(request), &length)) return -1;
    /* Protocol 0 receives our own echo, which carries the kernel's verdict;
     * the socket also sees other processes' broadcasts, which never match. */
    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) return -1;
    int code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto done; }
    ssize_t written = write(fd, request, length);
    if (written < 0) { code = errno; goto done; }
    if ((size_t)written != length) { code = EIO; goto done; }
    if (zeovpn_route_await(fd, type, pid, seq, timeout_ms, reply)) code = errno;
done:
    close(fd);
    if (code) { errno = code; return -1; }
    return 0;
}

static long system_write(int fd, const void *bytes, size_t length) { return (long)write(fd, bytes, length); }

int zeovpn_route_exchange(int fd, const unsigned char *request, size_t length, int type, pid_t pid, int seq,
                          int timeout_ms, struct zeovpn_route_row *reply, int *provenance, zeovpn_route_writer writer) {
    if (!provenance || !writer || !request || type < ZEOVPN_ROUTE_GET || type > ZEOVPN_ROUTE_CHANGE
        || timeout_ms <= 0 || timeout_ms > 10000) {
        if (provenance) *provenance = ZEOVPN_ROUTE_PROVENANCE_UNKNOWN;
        errno = EINVAL; return -1;
    }
    *provenance = ZEOVPN_ROUTE_PROVENANCE_UNKNOWN;
    long written = writer(fd, request, length);
    if (written < 0 || (size_t)written != length) {
        int syscall = written < 0 && errno ? errno : EIO;
        /* The kernel echoes a refused request with rtm_errno and also fails
         * the write with it: only that echo makes the failure the kernel's. */
        int kernel = 0;
        if (written < 0 && await_reply(fd, type, pid, seq, timeout_ms, NULL, &kernel) && kernel) {
            *provenance = ZEOVPN_ROUTE_PROVENANCE_KERNEL;
            return -1;
        }
        errno = syscall;
        return -1;
    }
    int kernel = 0;
    if (await_reply(fd, type, pid, seq, timeout_ms, reply, &kernel)) {
        if (kernel) *provenance = ZEOVPN_ROUTE_PROVENANCE_KERNEL;
        return -1;
    }
    return 0;
}

int zeovpn_route_send_detailed(const struct zeovpn_route_spec *spec, int type, int seq, int timeout_ms,
                               struct zeovpn_route_row *reply, int *provenance) {
    if (!provenance || timeout_ms <= 0 || timeout_ms > 10000) { errno = EINVAL; return -1; }
    *provenance = ZEOVPN_ROUTE_PROVENANCE_UNKNOWN;
    unsigned char request[ZEOVPN_ROUTE_MESSAGE_MAX];
    size_t length = 0;
    pid_t pid = getpid();
    if (zeovpn_route_encode(spec, type, pid, seq, request, sizeof(request), &length)) return -1;
    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) return -1;
    int code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto done; }
    if (zeovpn_route_exchange(fd, request, length, type, pid, seq, timeout_ms, reply, provenance, system_write)) code = errno;
done:
    close(fd);
    if (code) { errno = code; return -1; }
    return 0;
}
