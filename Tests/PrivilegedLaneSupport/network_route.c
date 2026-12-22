#include "PrivilegedLaneSupport.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

static size_t padded(size_t n) { return n ? (n + 3) & ~(size_t)3 : 4; }
struct target { int family, width, offset, bits; unsigned char address[16], mask[16]; };

/* Closed tunnel-route ids 0-7, plus 10: 203.0.113.52/30, the covering route
 * that alone reaches the guard's neighbour (measurement 13 stage 2), 12:
 * 192.0.2.0/25, the more specific LAN collision route (measurement 7b), and
 * 13: 192.0.2.128/25, the upper half of a split prefix (measurement 7c).
 * Guard ids 8, 9 and 11 are not tunnel routes and are refused here. */
static int target_for(int id, struct target *t) {
    static const char *const addresses[] = {"198.51.100.53", "203.0.113.53", "198.51.100.0", "203.0.113.0", "192.0.2.0", "2001:db8::53", "2001:db8::", "2001:db8::54"};
    static const int lengths[] = {32, 32, 24, 24, 24, 128, 64, 128};
    if ((id < 0 || id > 7) && id != 10 && id != 12 && id != 13) { errno = EINVAL; return -1; }
    const int ipv4 = id < 5 || id == 10 || id == 12 || id == 13;
    memset(t, 0, sizeof(*t));
    t->family = ipv4 ? AF_INET : AF_INET6;
    t->width = ipv4 ? 4 : 16;
    t->offset = ipv4 ? (int)offsetof(struct sockaddr_in, sin_addr) : (int)offsetof(struct sockaddr_in6, sin6_addr);
    t->bits = id == 10 ? 30 : id == 12 || id == 13 ? 25 : lengths[id];
    const char *address = id == 10 ? "203.0.113.52" : id == 12 ? "192.0.2.0" : id == 13 ? "192.0.2.128" : addresses[id];
    if (inet_pton(t->family, address, t->address) != 1) { errno = EINVAL; return -1; }
    for (int i = 0; i < t->bits; ++i) t->mask[i / 8] |= (unsigned char)(0x80 >> (i % 8));
    return 0;
}

/* Accepted identities span the production unit range, wider than the spike's
 * own allocation window: helper-created tunnels are allocated by production.
 * Ownership is the exact name/index check below, never the range. */
static int spike_tunnel_name(const char *name) {
    if (!name || strnlen(name, IFNAMSIZ) >= IFNAMSIZ || strncmp(name, "utun", 4)) return -1;
    unsigned unit = 0;
    const char *p = name + 4;
    if (!*p || *p == '0') return -1;
    for (; *p; ++p) {
        if (*p < '0' || *p > '9' || unit > 1023) return -1;
        unit = unit * 10 + (unsigned)(*p - '0');
    }
    return unit < 256 || unit > 1023 ? -1 : 0;
}

static int root_target(const char *name, unsigned index, int id, struct target *t) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (spike_tunnel_name(name) || index == 0 || index > USHRT_MAX) { errno = EINVAL; return -1; }
    unsigned current = if_nametoindex(name);
    if (current && current != index) { errno = EACCES; return -1; }
    char indexed[IFNAMSIZ];
    if (if_indextoname(index, indexed) && strcmp(indexed, name)) { errno = EACCES; return -1; }
    return target_for(id, t);
}

static int addresses(const unsigned char *row, size_t count, const struct rt_msghdr *h, const struct sockaddr **out) {
    size_t offset = sizeof(*h);
    memset(out, 0, RTAX_MAX * sizeof(*out));
    for (int i = 0; i < RTAX_MAX; ++i) {
        if (!(h->rtm_addrs & (1 << i))) continue;
        if (count - offset < 2) return -1;
        const struct sockaddr *sa = (const struct sockaddr *)(row + offset);
        size_t step = padded(sa->sa_len);
        if (step > count - offset || (sa->sa_len != 0 && sa->sa_len < 2)) return -1;
        out[i] = sa; offset += step;
    }
    return 0;
}

static int same_prefix(const struct rt_msghdr *h, const struct sockaddr **sa, const struct target *t) {
    const struct sockaddr *dst = sa[RTAX_DST];
    if (!dst || dst->sa_family != t->family || dst->sa_len < t->offset + t->width) return 0;
    if (memcmp((const unsigned char *)dst + t->offset, t->address, t->width)) return 0;
    unsigned char mask[16] = {0};
    if (h->rtm_flags & RTF_HOST) memset(mask, 0xff, t->width);
    else if (sa[RTAX_NETMASK]) {
        int count = (int)sa[RTAX_NETMASK]->sa_len - t->offset;
        if (count > t->width) count = t->width;
        if (count > 0) memcpy(mask, (const unsigned char *)sa[RTAX_NETMASK] + t->offset, (size_t)count);
    }
    return !memcmp(mask, t->mask, t->width);
}

/* Pure dump parser, also exercised with synthetic records as desktop user. */
int zeovpn_lane_spike_route_snapshot(const unsigned char *dump, size_t count, unsigned index, int id) {
    return zeovpn_lane_spike_route_snapshot_report(dump, count, index, id, NULL);
}

int zeovpn_lane_spike_route_snapshot_report(const unsigned char *dump, size_t count, unsigned index, int id,
                                            struct zeovpn_lane_spike_route_report *report) {
    if (report) memset(report, 0, sizeof(*report));
    struct target t;
    int invalid = target_for(id, &t) ? errno
        : (!dump && count) || !index || index > USHRT_MAX || count > 4 * 1024 * 1024 ? EINVAL : 0;
    if (invalid) {
        if (report) { report->state = -1; report->stage = ZEOVPN_LANE_ROUTE_STAGE_IDENTITY; report->error = invalid; }
        errno = invalid; return -1;
    }
    int result = 0, code = 0;
    size_t offset = 0;
    unsigned rows = 0;
    while (offset < count) {
        struct rt_msghdr h;
        if (++rows > 32768 || count - offset < sizeof(h)) { code = EOVERFLOW; result = -1; goto done; }
        memcpy(&h, dump + offset, sizeof(h));
        if (h.rtm_version != RTM_VERSION || h.rtm_msglen < sizeof(h) || h.rtm_msglen > count - offset) {
            code = EPROTO; result = -1; goto done;
        }
        const struct sockaddr *sa[RTAX_MAX];
        if (addresses(dump + offset, h.rtm_msglen, &h, sa)) { code = EPROTO; result = -1; goto done; }
        if (same_prefix(&h, sa, &t)) {
            unsigned wanted = RTF_UP | RTF_STATIC | RTF_PROTO1 | (t.bits == t.width * 8 ? RTF_HOST : 0);
            unsigned semantic = RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_HOST | RTF_GATEWAY | RTF_IFSCOPE
                | RTF_REJECT | RTF_BLACKHOLE | RTF_DYNAMIC | RTF_MODIFIED | RTF_LOCAL;
            const struct sockaddr *gateway = sa[RTAX_GATEWAY];
            int owned = h.rtm_index == index && ((unsigned)h.rtm_flags & semantic) == wanted
                && gateway && gateway->sa_family == AF_LINK && gateway->sa_len >= offsetof(struct sockaddr_dl, sdl_data)
                && ((const struct sockaddr_dl *)gateway)->sdl_index == index;
            /* Only the observed host-cache shape; bookkeeping bits outside
             * `semantic` are ignored here as they are for ownership. */
            int scoped_clone = !owned && t.family == AF_INET && t.bits == t.width * 8
                && h.rtm_index != 0 && h.rtm_index != index
                && ((unsigned)h.rtm_flags & semantic) == (RTF_UP | RTF_HOST | RTF_GATEWAY | RTF_IFSCOPE)
                && ((unsigned)h.rtm_flags & RTF_WASCLONED)
                && gateway && gateway->sa_family == AF_INET && gateway->sa_len >= sizeof(struct sockaddr_in);
            if (owned) result = 1;
            else if (scoped_clone) { if (report && report->ignored < UINT_MAX) report->ignored++; }
            else if (result != 1) result = 2;
            if (report) {
                if (report->matching < UINT_MAX) report->matching++;
                if (report->recorded < ZEOVPN_LANE_ROUTE_REPORT_ROWS) {
                    struct zeovpn_lane_spike_route_row *row = &report->rows[report->recorded++];
                    row->index = h.rtm_index;
                    row->flags = (unsigned)h.rtm_flags;
                    row->gateway_family = gateway ? gateway->sa_family : AF_UNSPEC;
                    row->gateway_index = gateway && gateway->sa_family == AF_LINK
                        && gateway->sa_len >= offsetof(struct sockaddr_dl, sdl_data)
                        ? ((const struct sockaddr_dl *)gateway)->sdl_index : 0;
                    row->ignored_scoped_clone = scoped_clone;
                }
            }
        }
        offset += h.rtm_msglen;
    }
done:
    if (report) { report->state = result; report->error = code; report->stage = result < 0 ? ZEOVPN_LANE_ROUTE_STAGE_PARSE : 0; }
    errno = code; return result;
}

typedef int (*route_sysctl)(int *mib, unsigned count, void *old, size_t *length);
static int system_route_sysctl(int *mib, unsigned count, void *old, size_t *length) {
    return sysctl(mib, count, old, length, 0, 0);
}

enum { route_dump_limit = 4 * 1024 * 1024, route_dump_attempts = 8 };

/* XNU sizes NET_RT_DUMP without slack and fails a short buffer with ENOMEM,
 * so a table that grows between sizing and fetch (cloned or configd routes)
 * needs a fresh size. Other errors are never retried. *dump is NULL for no
 * routes. The limit matches zeovpn_lane_spike_route_snapshot's input bound. */
static int route_dump(int family, route_sysctl query, unsigned char **dump, size_t *length) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
    *dump = NULL; *length = 0;
    for (int attempt = 0; attempt < route_dump_attempts; ++attempt) {
        size_t count = 0;
        if (query(mib, 6, 0, &count)) return -1;
        if (count > route_dump_limit) { errno = EOVERFLOW; return -1; }
        if (count == 0) return 0;
        count += count / 8;
        if (count > route_dump_limit) count = route_dump_limit;
        unsigned char *bytes = malloc(count);
        if (!bytes) return -1;
        if (query(mib, 6, bytes, &count) == 0) { *dump = bytes; *length = count; return 0; }
        int code = errno; free(bytes);
        if (code != ENOMEM) { errno = code; return -1; }
    }
    errno = ENOMEM; return -1;
}

/* 0 absent, 1 exact owned fields, 2 another exact prefix, -1 unavailable.
 * PROTO1 alone never authorizes deletion: Swift requires an applied manifest. */
int zeovpn_lane_spike_route_state(const char *name, unsigned index, int id) {
    struct target t;
    if (root_target(name, index, id, &t)) return -1;
    unsigned char *dump; size_t count;
    if (route_dump(t.family, system_route_sysctl, &dump, &count)) return -1;
    if (!dump) return 0;
    int result = zeovpn_lane_spike_route_snapshot(dump, count, index, id), code = errno;
    free(dump); errno = code; return result;
}

int zeovpn_lane_spike_route_inspect(const char *name, unsigned index, int id,
                                    struct zeovpn_lane_spike_route_report *report) {
    memset(report, 0, sizeof(*report));
    struct target t;
    if (root_target(name, index, id, &t)) {
        report->state = -1; report->stage = ZEOVPN_LANE_ROUTE_STAGE_IDENTITY; report->error = errno; return -1;
    }
    unsigned char *dump; size_t count;
    if (route_dump(t.family, system_route_sysctl, &dump, &count)) {
        int code = errno;
        report->state = -1; report->stage = ZEOVPN_LANE_ROUTE_STAGE_DUMP; report->error = code; errno = code; return -1;
    }
    if (!dump) return 0;
    int result = zeovpn_lane_spike_route_snapshot_report(dump, count, index, id, report), code = errno;
    free(dump); errno = code; return result;
}

static long long milliseconds(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int route_socket(void) {
    /* XNU route_output leaves dst_sa_family zero for RTM_ADD with a full
     * sockaddr. raw_input therefore delivers its echo as protocol 0, which
     * AF_INET/AF_INET6-filtered sockets do not receive. Keep PID/seq matching
     * below: protocol 0 also receives unrelated routing notifications. */
    return socket(PF_ROUTE, SOCK_RAW, 0);
}

/* `kernel`, when given, is set to 1 only when the result is the kernel's own
 * rtm_errno from the matching reply (0 for success); every other result is a
 * local wait, read or protocol failure with the mutation's fate unknown. */
static int route_reply(int fd, const struct rt_msghdr *request, long long started, int *kernel) {
    if (kernel) *kernel = 0;
    for (unsigned replies = 0; replies < 64; ++replies) {
        long long now = milliseconds();
        if (now < 0 || now - started >= 1000) return ETIMEDOUT;
        struct pollfd ready = {.fd = fd, .events = POLLIN};
        int result = poll(&ready, 1, (int)(1000 - (now - started)));
        if (result < 0 && errno == EINTR) { --replies; continue; }
        if (result <= 0) return result == 0 ? ETIMEDOUT : errno;
        unsigned char response[2048];
        ssize_t n = read(fd, response, sizeof(response));
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) { --replies; continue; }
        if (n < (ssize_t)sizeof(struct rt_msghdr)) return EPROTO;
        struct rt_msghdr reply; memcpy(&reply, response, sizeof(reply));
        if (reply.rtm_pid != request->rtm_pid || reply.rtm_seq != request->rtm_seq) continue;
        if (reply.rtm_version != RTM_VERSION || reply.rtm_msglen != n || reply.rtm_type != request->rtm_type) return EPROTO;
        if (kernel) *kernel = 1;
        return reply.rtm_errno;
    }
    return EOVERFLOW;
}

static int route_send(const char *name, unsigned index, const struct target *t_in, int add, int *kernel);

/* The result of a write that did not take the whole request. errno is read
 * only for a failed write: XNU refuses some RTM_ADDs in the write itself
 * (EEXIST for an occupied key), the kernel's own answer for this request. A
 * short write is EIO with the request's fate unknown, never a refusal. */
static int route_write_outcome(ssize_t written, size_t expected, int error, int *kernel) {
    if (kernel) *kernel = 0;
    if (written >= 0) return written == (ssize_t)expected ? 0 : EIO;
    int code = error ? error : EIO;
    if (kernel && code == EEXIST) *kernel = 1;
    return code;
}

int zeovpn_lane_spike_route_write(const char *name, unsigned index, int id, int add) {
    struct target t;
    if (root_target(name, index, id, &t)) return -1;
    if (add != 0 && add != 1) { errno = EINVAL; return -1; }
    int state = zeovpn_lane_spike_route_state(name, index, id);
    if (state < 0) return -1;
    if ((add && state != 0) || (!add && state != 1)) { errno = add ? EEXIST : (state == 0 ? ESRCH : EACCES); return -1; }
    return route_send(name, index, &t, add, NULL);
}

/* A fixture fake-Ethernet interface by name and unit range only; never a
 * physical interface. */
static int fixture_lan(unsigned lan_index, unsigned tunnel_index) {
    char name[IFNAMSIZ] = {0};
    if (!lan_index || lan_index > USHRT_MAX || lan_index == tunnel_index || !if_indextoname(lan_index, name)) return -1;
    if (strncmp(name, "feth", 4) || strlen(name) != 8) return -1;
    unsigned unit = 0;
    for (const char *p = name + 4; *p; ++p) {
        if (*p < '0' || *p > '9') return -1;
        unit = unit * 10 + (unsigned)(*p - '0');
    }
    return unit < 4096 || unit > 4223 ? -1 : 0;
}

int zeovpn_lane_spike_lan_collision_route_add(const char *name, unsigned index, int id, unsigned lan_index, int *kernel) {
    if (kernel) *kernel = 0;
    struct target t;
    if (!kernel) { errno = EINVAL; return -1; }
    if (root_target(name, index, id, &t)) return -1;
    if (id != 4 && id != 12 && id != 13) { errno = EINVAL; return -1; }
    if (fixture_lan(lan_index, index)) { errno = EACCES; return -1; }
    struct zeovpn_lane_spike_route_report report;
    int state = zeovpn_lane_spike_route_inspect(name, index, id, &report);
    if (state < 0) return -1;
    if (state == 1) { errno = EEXIST; return -1; }
    /* Every row in the key must be seen, and each must be on the fixture LAN. */
    if (state == 2) {
        if (report.matching != report.recorded) { errno = EACCES; return -1; }
        for (unsigned i = 0; i < report.recorded; ++i) {
            if (report.rows[i].index != lan_index) { errno = EACCES; return -1; }
        }
    }
    return route_send(name, index, &t, 1, kernel);
}

static int route_send(const char *name, unsigned index, const struct target *t_in, int add, int *kernel) {
    if (kernel) *kernel = 0;
    const struct target t = *t_in;
    if (add && if_nametoindex(name) != index) { errno = EACCES; return -1; }
    unsigned char packet[512] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = add ? RTM_ADD : RTM_DELETE;
    h.rtm_index = (unsigned short)index;
    h.rtm_flags = RTF_UP | RTF_STATIC | RTF_PROTO1 | (t.bits == t.width * 8 ? RTF_HOST : 0);
    h.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK | RTA_IFP;
    /* One operation per fresh socket; callers serialize root mutations. */
    h.rtm_pid = getpid(); h.rtm_seq = 1;
    unsigned char dst[sizeof(struct sockaddr_in6)] = {0}, mask[sizeof(struct sockaddr_in6)] = {0};
    size_t length = t.family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    dst[0] = mask[0] = (unsigned char)length; dst[1] = mask[1] = (unsigned char)t.family;
    memcpy(dst + t.offset, t.address, t.width); memcpy(mask + t.offset, t.mask, t.width);
    struct sockaddr_dl link = { .sdl_len = sizeof(link), .sdl_family = AF_LINK, .sdl_index = (unsigned short)index };
    size_t offset = sizeof(h);
    memcpy(packet + offset, dst, length); offset += padded(length);
    memcpy(packet + offset, &link, sizeof(link)); offset += padded(sizeof(link));
    memcpy(packet + offset, mask, length); offset += padded(length);
    memcpy(packet + offset, &link, sizeof(link)); offset += padded(sizeof(link));
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    long long started = milliseconds();
    if (started < 0) { code = errno; goto close_fd; }
    ssize_t written = write(fd, packet, offset);
    if (written != (ssize_t)offset) {
        code = route_write_outcome(written, offset, errno, kernel);
        goto close_fd;
    }
    code = route_reply(fd, &h, started, kernel);
close_fd:
    close(fd); errno = code; return code ? -1 : 0;
}

int zeovpn_lane_lan_route_await(int fd, pid_t pid, int seq, int deadline_ms, unsigned *index) {
    if (!index || deadline_ms <= 0) { errno = EINVAL; return -1; }
    long long started = milliseconds();
    if (started < 0) return -1;
    for (unsigned replies = 0; replies < 64; ++replies) {
        long long now = milliseconds();
        if (now < 0) return -1;
        if (now - started >= deadline_ms) { errno = ETIMEDOUT; return -1; }
        struct pollfd ready = {.fd = fd, .events = POLLIN};
        int result = poll(&ready, 1, (int)(deadline_ms - (now - started)));
        if (result < 0 && errno == EINTR) { --replies; continue; }
        if (result < 0) return -1;
        if (result == 0) { errno = ETIMEDOUT; return -1; }
        unsigned char response[2048];
        ssize_t n = read(fd, response, sizeof(response));
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) { --replies; continue; }
        if (n < 0) return -1;
        if (n < (ssize_t)sizeof(struct rt_msghdr)) continue;
        struct rt_msghdr reply; memcpy(&reply, response, sizeof(reply));
        if (reply.rtm_pid != pid || reply.rtm_seq != seq) continue;
        if (reply.rtm_version != RTM_VERSION || reply.rtm_msglen != n || reply.rtm_type != RTM_GET) { errno = EPROTO; return -1; }
        if (reply.rtm_errno) { errno = reply.rtm_errno; return -1; }
        if (!reply.rtm_index) { errno = ENXIO; return -1; }
        *index = reply.rtm_index;
        return 0;
    }
    errno = EOVERFLOW;
    return -1;
}

int zeovpn_lane_lan_route_get(unsigned scope, unsigned *index) { return zeovpn_lane_lan_host_route_get(0, scope, index); }

static int lan_host_route_get(const unsigned char host[4], unsigned scope, unsigned *index);

int zeovpn_lane_lan_host_route_get(int host_id, unsigned scope, unsigned *index) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!index || scope > 0xffff || (host_id != 0 && host_id != 1)) { errno = EINVAL; return -1; }
    const unsigned char host[] = {192, 0, 2, host_id ? 130 : 30};
    return lan_host_route_get(host, scope, index);
}

/* Measurement 7c's fresh probe addresses: 192.0.2.40-79 and 192.0.2.168-207. */
int zeovpn_lane_lan_probe_route_get(unsigned octet, unsigned scope, unsigned *index) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!index || scope > 0xffff || !((octet >= 40 && octet <= 79) || (octet >= 168 && octet <= 207))) { errno = EINVAL; return -1; }
    const unsigned char host[] = {192, 0, 2, (unsigned char)octet};
    return lan_host_route_get(host, scope, index);
}

static int lan_host_route_get(const unsigned char host[4], unsigned scope, unsigned *index) {
    unsigned char packet[256] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = RTM_GET;
    h.rtm_flags = RTF_UP | RTF_HOST | (scope ? RTF_IFSCOPE : 0);
    h.rtm_index = (unsigned short)scope;
    h.rtm_addrs = RTA_DST;
    h.rtm_pid = getpid(); h.rtm_seq = 1;
    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET };
    memcpy(&dst.sin_addr, host, 4);
    size_t offset = sizeof(h);
    memcpy(packet + offset, &dst, sizeof(dst)); offset += padded(sizeof(dst));
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int result = -1, code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    /* A missing route is refused by the write itself with ESRCH. */
    ssize_t written = write(fd, packet, offset);
    if (written < 0) { code = errno; goto close_fd; }
    if (written != (ssize_t)offset) { code = EIO; goto close_fd; }
    result = zeovpn_lane_lan_route_await(fd, h.rtm_pid, h.rtm_seq, 1000, index);
    code = result ? errno : 0;
close_fd:
    close(fd); errno = code; return result;
}

static int server_id(int id) { return id == 0 || id == 1 || id == 5 || id == 7; }

/* RTM_GET for the measurement 13 stage 2 physical control address
 * 203.0.113.56, unscoped. Lookup only: there is no writer for it. Root only. */
int zeovpn_lane_echo_control_route_get(unsigned *index) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!index) { errno = EINVAL; return -1; }
    unsigned char packet[256] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = RTM_GET;
    h.rtm_flags = RTF_UP | RTF_HOST;
    h.rtm_addrs = RTA_DST;
    h.rtm_pid = getpid(); h.rtm_seq = 1;
    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET };
    const unsigned char control[] = {203, 0, 113, 56};
    memcpy(&dst.sin_addr, control, 4);
    size_t offset = sizeof(h);
    memcpy(packet + offset, &dst, sizeof(dst)); offset += padded(sizeof(dst));
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int result = -1, code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    ssize_t written = write(fd, packet, offset);
    if (written < 0) { code = errno; goto close_fd; }
    if (written != (ssize_t)offset) { code = EIO; goto close_fd; }
    result = zeovpn_lane_lan_route_await(fd, h.rtm_pid, h.rtm_seq, 1000, index);
    code = result ? errno : 0;
close_fd:
    close(fd); errno = code; return result;
}

/* Measurement 18's lookups take their sequence numbers from their own
 * range, one per lookup, so a concurrent query from this process (which
 * uses small fixed sequences) never shares a pid and sequence with them. */
static _Atomic int readiness_sequence = 0x18000000;

int zeovpn_lane_readiness_route_select(int family, const unsigned char *address, unsigned scope, unsigned *index) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!index || !address || scope > USHRT_MAX || (family != AF_INET && family != AF_INET6)) { errno = EINVAL; return -1; }
    unsigned char packet[256] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = RTM_GET;
    h.rtm_flags = RTF_UP | RTF_HOST | (scope ? RTF_IFSCOPE : 0);
    h.rtm_index = (unsigned short)scope;
    h.rtm_addrs = RTA_DST;
    h.rtm_pid = getpid(); h.rtm_seq = atomic_fetch_add(&readiness_sequence, 1);
    if (h.rtm_seq < 0x18000000) { errno = EOVERFLOW; return -1; }
    unsigned char dst[sizeof(struct sockaddr_in6)] = {0};
    size_t length = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    dst[0] = (unsigned char)length; dst[1] = (unsigned char)family;
    if (family == AF_INET) memcpy(dst + offsetof(struct sockaddr_in, sin_addr), address, 4);
    else memcpy(dst + offsetof(struct sockaddr_in6, sin6_addr), address, 16);
    size_t offset = sizeof(h);
    memcpy(packet + offset, dst, length); offset += padded(length);
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int result = -1, code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    /* A missing route is refused by the write itself with ESRCH. */
    ssize_t written = write(fd, packet, offset);
    if (written < 0) { code = errno; goto close_fd; }
    if (written != (ssize_t)offset) { code = EIO; goto close_fd; }
    result = zeovpn_lane_lan_route_await(fd, h.rtm_pid, h.rtm_seq, 1000, index);
    code = result ? errno : 0;
close_fd:
    close(fd); errno = code; return result;
}

int zeovpn_lane_spike_server_route_get(int id, unsigned scope, unsigned *index) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    struct target t;
    if (!index || !server_id(id) || scope > USHRT_MAX || target_for(id, &t)) { errno = EINVAL; return -1; }
    unsigned char packet[256] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = RTM_GET;
    h.rtm_flags = RTF_UP | RTF_HOST | (scope ? RTF_IFSCOPE : 0);
    h.rtm_index = (unsigned short)scope;
    h.rtm_addrs = RTA_DST;
    h.rtm_pid = getpid(); h.rtm_seq = 1;
    unsigned char dst[sizeof(struct sockaddr_in6)] = {0};
    size_t length = t.family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    dst[0] = (unsigned char)length; dst[1] = (unsigned char)t.family;
    memcpy(dst + t.offset, t.address, t.width);
    size_t offset = sizeof(h);
    memcpy(packet + offset, dst, length); offset += padded(length);
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int result = -1, code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    /* A missing route is refused by the write itself with ESRCH. */
    ssize_t written = write(fd, packet, offset);
    if (written < 0) { code = errno; goto close_fd; }
    if (written != (ssize_t)offset) { code = EIO; goto close_fd; }
    result = zeovpn_lane_lan_route_await(fd, h.rtm_pid, h.rtm_seq, 1000, index);
    code = result ? errno : 0;
close_fd:
    close(fd); errno = code; return result;
}

/* Every row whose prefix contains one fixture server address, classified by
 * interface (a listed fixture tunnel or anything else), scope and usability.
 * Pure over a dump. Any row it cannot read leaves the report incomplete and
 * returns -1: absence of a tunnel cover is only evidence from a whole table. */
/* An incomplete report never carries counts: absence is only evidence from a whole table. */
static void cover_reset(struct zeovpn_lane_spike_cover_report *report, int code) {
    memset(report, 0, sizeof(*report));
    report->fixture_longest = report->other_longest = 255;
    report->error = code;
}
static int cover_fail(struct zeovpn_lane_spike_cover_report *report, int code) {
    cover_reset(report, code); errno = code; return -1;
}

int zeovpn_lane_spike_cover_snapshot(const unsigned char *dump, size_t count, int id, const unsigned *fixtures,
                                     unsigned fixture_count, struct zeovpn_lane_spike_cover_report *report) {
    if (!report) { errno = EINVAL; return -1; }
    cover_reset(report, 0);
    struct target t;
    if (!server_id(id) || target_for(id, &t) || (!dump && count) || count > route_dump_limit
        || fixture_count > ZEOVPN_LANE_COVER_FIXTURES || (fixture_count && !fixtures)) return cover_fail(report, EINVAL);
    for (unsigned i = 0; i < fixture_count; ++i) {
        if (fixtures[i] == 0 || fixtures[i] > USHRT_MAX) return cover_fail(report, EINVAL);
    }
    size_t offset = 0;
    unsigned rows = 0;
    while (offset < count) {
        struct rt_msghdr h;
        if (++rows > 32768 || count - offset < sizeof(h)) return cover_fail(report, EOVERFLOW);
        memcpy(&h, dump + offset, sizeof(h));
        if (h.rtm_version != RTM_VERSION || h.rtm_msglen < sizeof(h) || h.rtm_msglen > count - offset) return cover_fail(report, EPROTO);
        const struct sockaddr *sa[RTAX_MAX];
        if (addresses(dump + offset, h.rtm_msglen, &h, sa)) return cover_fail(report, EPROTO);
        offset += h.rtm_msglen;
        /* A one-family dump: every row needs a full destination of that family
         * and a readable gateway before its absence of cover can count. Only
         * the netmask may be compressed. */
        const struct sockaddr *dst = sa[RTAX_DST], *gateway = sa[RTAX_GATEWAY];
        if (!dst || dst->sa_family != t.family || dst->sa_len < t.offset + t.width) return cover_fail(report, EPROTO);
        if (!gateway || gateway->sa_len < 2
            || (gateway->sa_family == AF_LINK && gateway->sa_len < offsetof(struct sockaddr_dl, sdl_data))) {
            return cover_fail(report, EPROTO);
        }
        unsigned char key[16] = {0}, mask[16] = {0};
        memcpy(key, (const unsigned char *)dst + t.offset, (size_t)t.width);
        if (h.rtm_flags & RTF_HOST) memset(mask, 0xff, (size_t)t.width);
        else if (sa[RTAX_NETMASK]) {
            int bytes = (int)sa[RTAX_NETMASK]->sa_len - t.offset;
            if (bytes > t.width) bytes = t.width;
            if (bytes > 0) memcpy(mask, (const unsigned char *)sa[RTAX_NETMASK] + t.offset, (size_t)bytes);
        }
        int bits = 0, ended = 0, covered = 1;
        for (int i = 0; i < t.width * 8; ++i) {
            int bit = (mask[i / 8] >> (7 - i % 8)) & 1;
            if (bit && ended) return cover_fail(report, EPROTO); /* non-contiguous mask */
            if (bit) ++bits; else ended = 1;
        }
        for (int i = 0; i < t.width; ++i) covered &= (t.address[i] & mask[i]) == (key[i] & mask[i]);
        if (!covered) continue;
        if (report->covers < UINT_MAX) report->covers++;
        if (!(h.rtm_flags & RTF_UP) || (h.rtm_flags & (RTF_REJECT | RTF_BLACKHOLE))) {
            if (report->unusable < UINT_MAX) report->unusable++;
            continue;
        }
        unsigned link = gateway->sa_family == AF_LINK ? ((const struct sockaddr_dl *)gateway)->sdl_index : 0;
        int fixture = 0;
        for (unsigned i = 0; i < fixture_count; ++i) fixture |= h.rtm_index == fixtures[i] || (link && link == fixtures[i]);
        int scoped = (h.rtm_flags & RTF_IFSCOPE) != 0;
        unsigned *counter = fixture ? (scoped ? &report->fixture_scoped : &report->fixture_unscoped)
                                    : (scoped ? &report->other_scoped : &report->other_unscoped);
        if (*counter < UINT_MAX) (*counter)++;
        unsigned char *longest = fixture ? &report->fixture_longest : &report->other_longest;
        if (*longest == 255 || bits > *longest) *longest = (unsigned char)bits;
    }
    report->complete = 1;
    return 0;
}

int zeovpn_lane_spike_cover_inspect(int id, const unsigned *fixtures, unsigned fixture_count,
                                    struct zeovpn_lane_spike_cover_report *report) {
    if (!report) { errno = EINVAL; return -1; }
    cover_reset(report, 0);
    if (getuid() != 0 || geteuid() != 0) return cover_fail(report, EPERM);
    struct target t;
    if (!server_id(id) || target_for(id, &t)) return cover_fail(report, EINVAL);
    unsigned char *dump; size_t count;
    if (route_dump(t.family, system_route_sysctl, &dump, &count)) return cover_fail(report, errno);
    int result = zeovpn_lane_spike_cover_snapshot(dump, count, id, fixtures, fixture_count, report), code = errno;
    free(dump); errno = code; return result;
}

/* Guard routes: closed, unscoped RTF_REJECT prefixes on lo0. Target ids 8 and
 * 9 are admitted only here; target_for and the tunnel route writer refuse them.
 * Id 8 is the measurement 10 /31 pilot: every row for its prefix is part of
 * its key. Id 9 is the measurement 13 host reject for 203.0.113.53/32: its key
 * is the unscoped row only, since an RTF_IFSCOPE row for the same host is a
 * distinct radix key (the scoped tunnel route it must coexist with). */
/* guard_flags is what the lane writes. XNU in_addroute adds RTF_PRCLONING to
 * every IPv4 route without RTF_HOST, RTF_CLONING or RTF_MULTICAST, so the
 * installed /31 reads back as guard_observed, exactly. */
enum { guard_flags = RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT, guard_observed = guard_flags | RTF_PRCLONING };
/* Id 9's readback is frozen to exactly what it writes: no kernel-added flag is
 * assumed for a host route, so any other flag reads as a changed row. */
enum { host_guard_flags = guard_flags | RTF_HOST };
static unsigned guard_written(int id) { return id == 9 ? host_guard_flags : guard_flags; }
static unsigned guard_expected(int id) { return id == 9 ? host_guard_flags : guard_observed; }
static const unsigned guard_semantic = RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_HOST | RTF_GATEWAY | RTF_IFSCOPE
    | RTF_REJECT | RTF_BLACKHOLE | RTF_DYNAMIC | RTF_MODIFIED | RTF_LOCAL | RTF_PROTO2 | RTF_PROTO3 | RTF_LLINFO
    | RTF_CLONING | RTF_PRCLONING | RTF_BROADCAST | RTF_MULTICAST | RTF_WASCLONED;

/* Every row must be interpretable before its key can count as different or
 * absent: a full IPv4 destination, a readable gateway and a contiguous mask
 * (only the netmask may be compressed). 0 when interpretable. */
static int interpretable_ipv4_row(const struct rt_msghdr *h, const struct sockaddr **sa) {
    const int offset = (int)offsetof(struct sockaddr_in, sin_addr);
    const struct sockaddr *dst = sa[RTAX_DST], *gateway = sa[RTAX_GATEWAY];
    if (!dst || dst->sa_family != AF_INET || dst->sa_len < offset + 4 || !gateway || gateway->sa_len < 2
        || (gateway->sa_family == AF_LINK && gateway->sa_len < offsetof(struct sockaddr_dl, sdl_data))) return -1;
    if (!(h->rtm_flags & RTF_HOST) && sa[RTAX_NETMASK]) {
        unsigned char mask[4] = {0};
        int bytes = (int)sa[RTAX_NETMASK]->sa_len - offset;
        if (bytes > 4) bytes = 4;
        if (bytes > 0) memcpy(mask, (const unsigned char *)sa[RTAX_NETMASK] + offset, (size_t)bytes);
        for (int i = 0, ended = 0; i < 32; ++i) {
            int bit = (mask[i / 8] >> (7 - i % 8)) & 1;
            if (bit && ended) return -1;
            if (!bit) ended = 1;
        }
    }
    return 0;
}

/* Closed guard ids: 8 is 203.0.113.52/31, 9 is 203.0.113.53/32 and 11 is
 * 198.51.100.52/31 (the first server's pair, measurement 14). */
static int guard_target(int id, struct target *t) {
    if (id != 8 && id != 9 && id != 11) { errno = EINVAL; return -1; }
    memset(t, 0, sizeof(*t));
    t->family = AF_INET; t->width = 4; t->offset = (int)offsetof(struct sockaddr_in, sin_addr); t->bits = id == 9 ? 32 : 31;
    const unsigned char second[] = {203, 0, 113, id == 9 ? 53 : 52}, first[] = {198, 51, 100, 52};
    memcpy(t->address, id == 11 ? first : second, 4);
    t->mask[0] = t->mask[1] = t->mask[2] = 0xff; t->mask[3] = id == 9 ? 0xff : 0xfe;
    return 0;
}

static int guard_loopback(unsigned loopback) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!loopback || loopback > USHRT_MAX) { errno = EINVAL; return -1; }
    char name[IFNAMSIZ];
    if (if_nametoindex("lo0") != loopback || !if_indextoname(loopback, name) || strcmp(name, "lo0")) { errno = EACCES; return -1; }
    return 0;
}

int zeovpn_lane_spike_guard_snapshot(const unsigned char *dump, size_t count, unsigned loopback, int id) {
    struct target t;
    if (guard_target(id, &t)) return -1;
    if ((!dump && count) || !loopback || loopback > USHRT_MAX || count > route_dump_limit) { errno = EINVAL; return -1; }
    size_t offset = 0;
    unsigned rows = 0, owned = 0, other = 0;
    while (offset < count) {
        struct rt_msghdr h;
        if (++rows > 32768 || count - offset < sizeof(h)) { errno = EOVERFLOW; return -1; }
        memcpy(&h, dump + offset, sizeof(h));
        if (h.rtm_version != RTM_VERSION || h.rtm_msglen < sizeof(h) || h.rtm_msglen > count - offset) { errno = EPROTO; return -1; }
        const struct sockaddr *sa[RTAX_MAX];
        if (addresses(dump + offset, h.rtm_msglen, &h, sa)) { errno = EPROTO; return -1; }
        offset += h.rtm_msglen;
        if (interpretable_ipv4_row(&h, sa)) { errno = EPROTO; return -1; }
        const struct sockaddr *gateway = sa[RTAX_GATEWAY];
        if (!same_prefix(&h, sa, &t)) continue;
        if (id == 9 && (h.rtm_flags & RTF_IFSCOPE)) continue;
        int exact = h.rtm_index == loopback && ((unsigned)h.rtm_flags & guard_semantic) == guard_expected(id)
            && gateway && gateway->sa_family == AF_LINK && gateway->sa_len >= offsetof(struct sockaddr_dl, sdl_data)
            && ((const struct sockaddr_dl *)gateway)->sdl_index == loopback;
        if (exact) owned++; else other++;
    }
    errno = 0;
    /* Any foreign or duplicate row for the prefix is a change, never adoption. */
    return other || owned > 1 ? 2 : owned;
}

int zeovpn_lane_spike_guard_state(unsigned loopback, int id) {
    struct target t;
    if (guard_loopback(loopback) || guard_target(id, &t)) return -1;
    unsigned char *dump; size_t count;
    if (route_dump(AF_INET, system_route_sysctl, &dump, &count)) return -1;
    if (!dump) return 0;
    int result = zeovpn_lane_spike_guard_snapshot(dump, count, loopback, id), code = errno;
    free(dump); errno = code; return result;
}

/* One routing message on `fd`, then its matching reply within the existing
 * one-second bound. The mutation is never retried. XNU can queue a reply
 * carrying rtm_errno and also fail the sending write with the same error, so a
 * failed write still checks for a validated matching reply: one found makes
 * the result the kernel's own (KERNEL); otherwise the syscall errno is kept and
 * the stage stays SEND, fate unknown. Returns 0 or an errno value. */
int zeovpn_lane_spike_route_send_staged(int fd, const unsigned char *packet, size_t length, int *stage) {
    struct rt_msghdr h;
    if (!packet || length < sizeof(h) || length > 512) { if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_SEND; return EINVAL; }
    memcpy(&h, packet, sizeof(h));
    if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_SEND;
    long long started = milliseconds();
    if (started < 0) return errno;
    int kernel = 0;
    if (write(fd, packet, length) != (ssize_t)length) {
        int syscall = errno ? errno : EIO;
        int reply = route_reply(fd, &h, started, &kernel);
        if (kernel && reply != 0) { if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_KERNEL; return reply; }
        return syscall;
    }
    if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_REPLY;
    int code = route_reply(fd, &h, started, &kernel);
    if (stage) *stage = code == 0 ? ZEOVPN_LANE_WRITE_STAGE_DONE : kernel ? ZEOVPN_LANE_WRITE_STAGE_KERNEL : ZEOVPN_LANE_WRITE_STAGE_REPLY;
    return code;
}

int zeovpn_lane_spike_guard_write(unsigned loopback, int id, int add) {
    return zeovpn_lane_spike_guard_write_detailed(loopback, id, add, NULL);
}

int zeovpn_lane_spike_guard_write_detailed(unsigned loopback, int id, int add, int *stage) {
    if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_PRECHECK;
    struct target t;
    if (guard_loopback(loopback) || guard_target(id, &t)) return -1;
    if (add != 0 && add != 1) { errno = EINVAL; return -1; }
    int state = zeovpn_lane_spike_guard_state(loopback, id);
    if (state < 0) return -1;
    if ((add && state != 0) || (!add && state != 1)) { errno = add ? EEXIST : (state == 0 ? ESRCH : EACCES); return -1; }
    if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_SEND;
    unsigned char packet[512] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = add ? RTM_ADD : RTM_DELETE;
    h.rtm_index = (unsigned short)loopback;
    h.rtm_flags = (int)guard_written(id);
    h.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK | RTA_IFP;
    h.rtm_pid = getpid(); h.rtm_seq = 1;
    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET }, mask = dst;
    memcpy(&dst.sin_addr, t.address, 4); memcpy(&mask.sin_addr, t.mask, 4);
    struct sockaddr_dl link = { .sdl_len = sizeof(link), .sdl_family = AF_LINK, .sdl_index = (unsigned short)loopback };
    size_t offset = sizeof(h);
    memcpy(packet + offset, &dst, sizeof(dst)); offset += padded(sizeof(dst));
    memcpy(packet + offset, &link, sizeof(link)); offset += padded(sizeof(link));
    memcpy(packet + offset, &mask, sizeof(mask)); offset += padded(sizeof(mask));
    memcpy(packet + offset, &link, sizeof(link)); offset += padded(sizeof(link));
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    code = zeovpn_lane_spike_route_send_staged(fd, packet, offset, stage);
close_fd:
    close(fd); errno = code; return code ? -1 : 0;
}

/* Measurement 13: the second server's host route via a fixture tunnel, scoped
 * to that tunnel (RTF_IFSCOPE with rtm_index as the scope). Its key is
 * (203.0.113.53/32, scope = the tunnel index): unscoped rows and rows scoped
 * to another interface are other keys and are skipped here. Readback is frozen
 * to exactly the written flags with the tunnel's link gateway; any other row in
 * the key, or a duplicate, reads as changed (2). Route id 1 only. */
enum { scoped_route_flags = RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_HOST | RTF_IFSCOPE };

int zeovpn_lane_spike_scoped_route_snapshot(const unsigned char *dump, size_t count, unsigned index, int id) {
    struct target t;
    if (id != 1) { errno = EINVAL; return -1; }
    if (target_for(id, &t)) return -1;
    if ((!dump && count) || !index || index > USHRT_MAX || count > route_dump_limit) { errno = EINVAL; return -1; }
    size_t offset = 0;
    unsigned rows = 0, owned = 0, other = 0;
    while (offset < count) {
        struct rt_msghdr h;
        if (++rows > 32768 || count - offset < sizeof(h)) { errno = EOVERFLOW; return -1; }
        memcpy(&h, dump + offset, sizeof(h));
        if (h.rtm_version != RTM_VERSION || h.rtm_msglen < sizeof(h) || h.rtm_msglen > count - offset) { errno = EPROTO; return -1; }
        const struct sockaddr *sa[RTAX_MAX];
        if (addresses(dump + offset, h.rtm_msglen, &h, sa)) { errno = EPROTO; return -1; }
        offset += h.rtm_msglen;
        /* Fail closed: a row that cannot be classified makes the whole dump
         * unknown, whatever its prefix or scope. */
        if (interpretable_ipv4_row(&h, sa)) { errno = EPROTO; return -1; }
        if (!same_prefix(&h, sa, &t)) continue;
        if (!(h.rtm_flags & RTF_IFSCOPE) || h.rtm_index != index) continue;
        const struct sockaddr *gateway = sa[RTAX_GATEWAY];
        int exact = ((unsigned)h.rtm_flags & guard_semantic) == scoped_route_flags
            && gateway && gateway->sa_family == AF_LINK && gateway->sa_len >= offsetof(struct sockaddr_dl, sdl_data)
            && ((const struct sockaddr_dl *)gateway)->sdl_index == index;
        if (exact) owned++; else other++;
    }
    errno = 0;
    return other || owned > 1 ? 2 : owned;
}

int zeovpn_lane_spike_scoped_route_state(const char *name, unsigned index, int id) {
    struct target t;
    if (id != 1) { errno = EINVAL; return -1; }
    if (root_target(name, index, id, &t)) return -1;
    unsigned char *dump; size_t count;
    if (route_dump(AF_INET, system_route_sysctl, &dump, &count)) return -1;
    if (!dump) return 0;
    int result = zeovpn_lane_spike_scoped_route_snapshot(dump, count, index, id), code = errno;
    free(dump); errno = code; return result;
}

int zeovpn_lane_spike_scoped_route_write(const char *name, unsigned index, int id, int add) {
    return zeovpn_lane_spike_scoped_route_write_detailed(name, index, id, add, NULL);
}

int zeovpn_lane_spike_scoped_route_write_detailed(const char *name, unsigned index, int id, int add, int *stage) {
    if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_PRECHECK;
    struct target t;
    if (id != 1) { errno = EINVAL; return -1; }
    if (root_target(name, index, id, &t)) return -1;
    if (add != 0 && add != 1) { errno = EINVAL; return -1; }
    int state = zeovpn_lane_spike_scoped_route_state(name, index, id);
    if (state < 0) return -1;
    if ((add && state != 0) || (!add && state != 1)) { errno = add ? EEXIST : (state == 0 ? ESRCH : EACCES); return -1; }
    if (add && if_nametoindex(name) != index) { errno = EACCES; return -1; }
    if (stage) *stage = ZEOVPN_LANE_WRITE_STAGE_SEND;
    unsigned char packet[512] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = add ? RTM_ADD : RTM_DELETE;
    h.rtm_index = (unsigned short)index;
    h.rtm_flags = scoped_route_flags;
    h.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK | RTA_IFP;
    h.rtm_pid = getpid(); h.rtm_seq = 1;
    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET }, mask = dst;
    memcpy(&dst.sin_addr, t.address, 4); memcpy(&mask.sin_addr, t.mask, 4);
    struct sockaddr_dl link = { .sdl_len = sizeof(link), .sdl_family = AF_LINK, .sdl_index = (unsigned short)index };
    size_t offset = sizeof(h);
    memcpy(packet + offset, &dst, sizeof(dst)); offset += padded(sizeof(dst));
    memcpy(packet + offset, &link, sizeof(link)); offset += padded(sizeof(link));
    memcpy(packet + offset, &mask, sizeof(mask)); offset += padded(sizeof(mask));
    memcpy(packet + offset, &link, sizeof(link)); offset += padded(sizeof(link));
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    code = zeovpn_lane_spike_route_send_staged(fd, packet, offset, stage);
close_fd:
    close(fd); errno = code; return code ? -1 : 0;
}

/* Measurement 13: one complete dump read for preflight and for coexistence.
 * Every row is validated first (an unreadable row makes the read
 * unavailable). Every exact host row for 203.0.113.53 is counted by scope,
 * whatever its flags or usability: unscoped, scoped to `index`, scoped
 * elsewhere, and kernel host clones scoped elsewhere (a distinct cache key). The
 * guard (id 9) and scoped route states come from the same dump. */
int zeovpn_lane_spike_coexistence_snapshot(const unsigned char *dump, size_t count, unsigned index, unsigned loopback,
                                           struct zeovpn_lane_spike_coexistence_report *report) {
    memset(report, 0, sizeof(*report));
    struct target t;
    if (target_for(1, &t) || !index || index > USHRT_MAX || !loopback || loopback > USHRT_MAX
        || (!dump && count) || count > route_dump_limit) { report->error = EINVAL; errno = EINVAL; return -1; }
    size_t offset = 0;
    unsigned rows = 0;
    while (offset < count) {
        struct rt_msghdr h;
        if (++rows > 32768 || count - offset < sizeof(h)) { report->error = EOVERFLOW; errno = EOVERFLOW; return -1; }
        memcpy(&h, dump + offset, sizeof(h));
        if (h.rtm_version != RTM_VERSION || h.rtm_msglen < sizeof(h) || h.rtm_msglen > count - offset) {
            report->error = EPROTO; errno = EPROTO; return -1;
        }
        const struct sockaddr *sa[RTAX_MAX];
        if (addresses(dump + offset, h.rtm_msglen, &h, sa) || interpretable_ipv4_row(&h, sa)) {
            report->error = EPROTO; errno = EPROTO; return -1;
        }
        offset += h.rtm_msglen;
        if (!same_prefix(&h, sa, &t)) continue;
        unsigned *counter;
        if (!(h.rtm_flags & RTF_IFSCOPE)) counter = &report->unscoped_host;
        else if (h.rtm_index == index) counter = &report->tunnel_scoped_host;
        else if (h.rtm_flags & RTF_WASCLONED) counter = &report->clones_elsewhere;
        else counter = &report->other_scoped_host;
        if (*counter < UINT_MAX) (*counter)++;
    }
    report->guard_state = zeovpn_lane_spike_guard_snapshot(dump, count, loopback, 9);
    report->route_state = zeovpn_lane_spike_scoped_route_snapshot(dump, count, index, 1);
    if (report->guard_state < 0 || report->route_state < 0) { report->error = errno ? errno : EPROTO; errno = report->error; return -1; }
    report->complete = 1;
    errno = 0;
    return 0;
}

int zeovpn_lane_spike_coexistence_inspect(const char *name, unsigned index, unsigned loopback,
                                          struct zeovpn_lane_spike_coexistence_report *report) {
    memset(report, 0, sizeof(*report));
    struct target t;
    if (root_target(name, index, 1, &t) || guard_loopback(loopback)) { report->error = errno; return -1; }
    unsigned char *dump; size_t count;
    if (route_dump(AF_INET, system_route_sysctl, &dump, &count)) { report->error = errno; return -1; }
    int result = zeovpn_lane_spike_coexistence_snapshot(dump, count, index, loopback, report), code = errno;
    free(dump); errno = code; return result;
}

/* Pure: one RTM_GET reply to a selection. 0 with *out filled, -1 with errno
 * (EPROTO malformed). A reply's own rtm_errno is reported in out->error. */
int zeovpn_lane_spike_selection_parse(const unsigned char *reply, size_t count, struct zeovpn_lane_spike_selection *out) {
    if (!out || !reply) { errno = EINVAL; return -1; }
    memset(out, 0, sizeof(*out));
    struct rt_msghdr h;
    if (count < sizeof(h)) { errno = EPROTO; return -1; }
    memcpy(&h, reply, sizeof(h));
    if (h.rtm_version != RTM_VERSION || h.rtm_type != RTM_GET || h.rtm_msglen != count) { errno = EPROTO; return -1; }
    out->error = h.rtm_errno;
    if (h.rtm_errno) return 0;
    const struct sockaddr *sa[RTAX_MAX];
    if (addresses(reply, count, &h, sa)) { errno = EPROTO; return -1; }
    const struct sockaddr *dst = sa[RTAX_DST], *gateway = sa[RTAX_GATEWAY];
    if (!dst || dst->sa_family != AF_INET || dst->sa_len < sizeof(struct sockaddr_in) || !gateway || gateway->sa_len < 2
        || (gateway->sa_family == AF_LINK && gateway->sa_len < offsetof(struct sockaddr_dl, sdl_data))) { errno = EPROTO; return -1; }
    out->index = h.rtm_index;
    out->flags = (unsigned)h.rtm_flags;
    memcpy(out->destination, &((const struct sockaddr_in *)dst)->sin_addr, 4);
    out->gateway_family = gateway->sa_family;
    out->gateway_index = gateway->sa_family == AF_LINK ? ((const struct sockaddr_dl *)gateway)->sdl_index : 0;
    int bits = 32;
    if (!(h.rtm_flags & RTF_HOST)) {
        unsigned char mask[4] = {0};
        if (sa[RTAX_NETMASK]) {
            int bytes = (int)sa[RTAX_NETMASK]->sa_len - (int)offsetof(struct sockaddr_in, sin_addr);
            if (bytes > 4) bytes = 4;
            if (bytes > 0) memcpy(mask, (const unsigned char *)sa[RTAX_NETMASK] + offsetof(struct sockaddr_in, sin_addr), (size_t)bytes);
        }
        bits = 0;
        int ended = 0;
        for (int i = 0; i < 32; ++i) {
            int bit = (mask[i / 8] >> (7 - i % 8)) & 1;
            if (bit && ended) { errno = EPROTO; return -1; }
            if (bit) ++bits; else ended = 1;
        }
    }
    out->prefix_length = bits;
    out->valid = 1;
    return 0;
}

/* RTM_GET for the guard pair's server (target 0, 203.0.113.53) or its
 * neighbour (target 1, 203.0.113.52), unscoped. Root only. */
int zeovpn_lane_spike_guard_select(int target, struct zeovpn_lane_spike_selection *out) {
    if (!out) { errno = EINVAL; return -1; }
    memset(out, 0, sizeof(*out));
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (target != 0 && target != 1) { errno = EINVAL; return -1; }
    unsigned char packet[256] = {0};
    struct rt_msghdr h = {0};
    h.rtm_version = RTM_VERSION; h.rtm_type = RTM_GET;
    h.rtm_flags = RTF_UP | RTF_HOST;
    h.rtm_addrs = RTA_DST;
    h.rtm_pid = getpid(); h.rtm_seq = 1;
    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET };
    const unsigned char host[] = {203, 0, 113, target ? 52 : 53};
    memcpy(&dst.sin_addr, host, 4);
    size_t offset = sizeof(h);
    memcpy(packet + offset, &dst, sizeof(dst)); offset += padded(sizeof(dst));
    h.rtm_msglen = (unsigned short)offset; memcpy(packet, &h, sizeof(h));
    int fd = route_socket();
    if (fd < 0) return -1;
    int code = 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) { code = errno; goto close_fd; }
    long long started = milliseconds();
    if (started < 0) { code = errno; goto close_fd; }
    if (write(fd, packet, offset) != (ssize_t)offset) {
        /* XNU route_output fails the write itself for a lookup error. */
        code = errno ? errno : EIO;
        if (code == ESRCH) { out->error = ESRCH; code = 0; }
        goto close_fd;
    }
    code = ETIMEDOUT;
    for (unsigned replies = 0; replies < 64; ++replies) {
        long long now = milliseconds();
        if (now < 0 || now - started >= 1000) { code = ETIMEDOUT; break; }
        struct pollfd ready = {.fd = fd, .events = POLLIN};
        int result = poll(&ready, 1, (int)(1000 - (now - started)));
        if (result < 0 && errno == EINTR) { --replies; continue; }
        if (result <= 0) { code = result == 0 ? ETIMEDOUT : errno; break; }
        unsigned char response[2048];
        ssize_t n = read(fd, response, sizeof(response));
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) { --replies; continue; }
        if (n < (ssize_t)sizeof(struct rt_msghdr)) { code = EPROTO; break; }
        struct rt_msghdr reply; memcpy(&reply, response, sizeof(reply));
        if (reply.rtm_pid != h.rtm_pid || reply.rtm_seq != h.rtm_seq) continue;
        code = zeovpn_lane_spike_selection_parse(response, (size_t)n, out) ? errno : 0;
        break;
    }
close_fd:
    close(fd); errno = code; return code ? -1 : 0;
}
