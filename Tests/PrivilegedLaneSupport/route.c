#include "PrivilegedLaneSupport.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Darwin routing sockaddrs use uint32_t alignment, including on arm64:
 * apple-oss-distributions/network_cmds, route.tproj/route.c ROUNDUP. */
static size_t aligned(size_t size) { return (size + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1); }
static int64_t milliseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* The target is frozen, not supplied by argv or a peer. The caller owns the
 * still-open utun and refuses an existing exact target before installing. */
int zeovpn_lane_documentation_route(const char *name, int add, int sequence) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!name || strncmp(name, "utun", 4) || (add != 0 && add != 1) || sequence <= 0) { errno = EINVAL; return -1; }
    unsigned unit = 0;
    const char *digits = name + 4;
    if (!*digits) { errno = EINVAL; return -1; }
    for (; *digits; ++digits) {
        if (*digits < '0' || *digits > '9' || unit > 383) { errno = EINVAL; return -1; }
        unit = unit * 10 + (unsigned)(*digits - '0');
    }
    unsigned index = if_nametoindex(name);
    if (unit < 256 || unit > 383 || !index || index > USHRT_MAX) { errno = EINVAL; return -1; }
    struct sockaddr_in destination = { .sin_len = sizeof(destination), .sin_family = AF_INET };
    if (inet_pton(AF_INET, "198.51.100.77", &destination.sin_addr) != 1) { errno = EINVAL; return -1; }
    struct sockaddr_dl link = { .sdl_len = sizeof(link), .sdl_family = AF_LINK, .sdl_index = (unsigned short)index };
    unsigned char packet[512] = {0};
    struct rt_msghdr header = {0};
    header.rtm_version = RTM_VERSION;
    header.rtm_type = add ? RTM_ADD : RTM_DELETE;
    header.rtm_index = (unsigned short)index;
    header.rtm_flags = RTF_UP | RTF_HOST | RTF_STATIC | RTF_IFSCOPE;
    header.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_IFP;
    header.rtm_pid = getpid();
    header.rtm_seq = sequence;
    size_t offset = sizeof(header);
    memcpy(packet + offset, &destination, sizeof(destination)); offset += aligned(sizeof(destination));
    memcpy(packet + offset, &link, sizeof(link)); offset += aligned(sizeof(link));
    memcpy(packet + offset, &link, sizeof(link)); offset += aligned(sizeof(link));
    header.rtm_msglen = (unsigned short)offset;
    memcpy(packet, &header, sizeof(header));
    int descriptor = socket(PF_ROUTE, SOCK_RAW, AF_INET);
    if (descriptor < 0) return -1;
    int code = 0;
    if (fcntl(descriptor, F_SETFD, FD_CLOEXEC) || fcntl(descriptor, F_SETFL, O_NONBLOCK)) { code = errno; goto done; }
    if (write(descriptor, packet, offset) != (ssize_t)offset) { code = errno ? errno : EIO; goto done; }
    int64_t start = milliseconds();
    if (start < 0) { code = EIO; goto done; }
    for (;;) {
        int64_t now = milliseconds();
        if (now < 0) { code = EIO; break; }
        if (now - start >= 5000) { code = ETIMEDOUT; break; }
        struct pollfd ready = { .fd = descriptor, .events = POLLIN };
        int result = poll(&ready, 1, (int)(5000 - (now - start)));
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) { code = result == 0 ? ETIMEDOUT : errno; break; }
        if (!(ready.revents & POLLIN)) { code = EIO; break; }
        unsigned char response[8192];
        ssize_t length = recv(descriptor, response, sizeof(response), MSG_DONTWAIT);
        if (length < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (length < 4) { code = EIO; break; }
        if (response[2] != RTM_VERSION) { code = EIO; break; }
        if (response[3] != header.rtm_type) continue;
        if (length < (ssize_t)sizeof(struct rt_msghdr)) { code = EIO; break; }
        struct rt_msghdr reply;
        memcpy(&reply, response, sizeof(reply));
        if (reply.rtm_version != RTM_VERSION || reply.rtm_msglen != length) { code = EIO; break; }
        if (reply.rtm_pid != getpid() || reply.rtm_seq != sequence) continue;
        if (reply.rtm_type != header.rtm_type || reply.rtm_index != index) { code = EIO; break; }
        code = reply.rtm_errno;
        break;
    }
done:
    close(descriptor);
    errno = code;
    return code == 0 ? 0 : -1;
}
