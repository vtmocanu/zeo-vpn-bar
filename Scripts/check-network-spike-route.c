/* Compile the actual private socket/reply implementation, not a test copy.
 * The only PF_ROUTE request sent here is RTM_GET with no destination: XNU
 * rejects it before lookup. No route, interface, DNS or capture mutation. */
#include "../Tests/PrivilegedLaneSupport/network_route.c"
#include <stdio.h>

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "route control failed at line %d: %s\n", __LINE__, #condition); exit(1); } } while (0)

static struct rt_msghdr header(int type) {
    struct rt_msghdr h = {0};
    h.rtm_msglen = sizeof(h); h.rtm_version = RTM_VERSION;
    h.rtm_type = type; h.rtm_pid = getpid(); h.rtm_seq = 1;
    return h;
}

static void kernel_delivery(void) {
    int protocols[] = {AF_INET, AF_INET6, 0};
    for (unsigned i = 0; i < sizeof(protocols) / sizeof(protocols[0]); ++i) {
        int fd = protocols[i] ? socket(PF_ROUTE, SOCK_RAW, protocols[i]) : route_socket();
        CHECK(fd >= 0);
        CHECK(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
        int loopback = 0; socklen_t size = sizeof(loopback);
        CHECK(getsockopt(fd, SOL_SOCKET, SO_USELOOPBACK, &loopback, &size) == 0 && loopback);
        struct rt_msghdr request = header(RTM_GET);
        CHECK(request.rtm_type == RTM_GET && request.rtm_addrs == 0);
        CHECK(write(fd, &request, sizeof(request)) == -1 && errno == EINVAL);
        if (!protocols[i]) {
            CHECK(route_reply(fd, &request, milliseconds()) == EINVAL);
        } else {
            /* Ignore unrelated traffic, but never accept a matching echo. */
            CHECK(route_reply(fd, &request, milliseconds() - 850) == ETIMEDOUT);
        }
        CHECK(close(fd) == 0);
    }
    puts("PASS kernel protocol-0 echo; IPv4/IPv6 filtered negative controls; loopback enabled");
}

static void send_header(int fd, struct rt_msghdr h) {
    CHECK(write(fd, &h, sizeof(h)) == sizeof(h));
}

static void reply_fixtures(void) {
    for (int type = RTM_ADD; type <= RTM_DELETE; ++type) {
        int fds[2]; CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) == 0);
        int capacity = 256 * 1024;
        CHECK(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)) == 0);
        CHECK(setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &capacity, sizeof(capacity)) == 0);
        CHECK(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);
        struct rt_msghdr request = header(type), reply = request;
        /* Foreign success must not satisfy the operation, nor may a foreign
         * error abort it. The matching error distinguishes both regressions. */
        reply.rtm_pid++; send_header(fds[0], reply);
        reply = request; reply.rtm_seq++; reply.rtm_errno = EPERM; send_header(fds[0], reply);
        reply = request; reply.rtm_errno = EEXIST; send_header(fds[0], reply);
        CHECK(route_reply(fds[1], &request, milliseconds()) == EEXIST);
        send_header(fds[0], request);
        CHECK(route_reply(fds[1], &request, milliseconds()) == 0);
        for (int field = 0; field < 3; ++field) {
            reply = request;
            if (field == 0) reply.rtm_version++;
            if (field == 1) reply.rtm_msglen--;
            if (field == 2) reply.rtm_type = RTM_GET;
            send_header(fds[0], reply);
            CHECK(route_reply(fds[1], &request, milliseconds()) == EPROTO);
        }
        CHECK(write(fds[0], &request, sizeof(request) - 1) == sizeof(request) - 1);
        CHECK(route_reply(fds[1], &request, milliseconds()) == EPROTO);
        long long before = milliseconds();
        CHECK(route_reply(fds[1], &request, milliseconds() - 990) == ETIMEDOUT);
        CHECK(milliseconds() - before < 200);
        CHECK(route_reply(fds[1], &request, milliseconds() - 1000) == ETIMEDOUT);
        reply = request; reply.rtm_seq++;
        for (unsigned n = 0; n < 64; ++n) send_header(fds[0], reply);
        CHECK(route_reply(fds[1], &request, milliseconds()) == EOVERFLOW);
        CHECK(close(fds[0]) == 0 && close(fds[1]) == 0);
    }
    puts("PASS ADD/DELETE fixtures: PID/sequence, errno, success, framing, deadline, reply bound");
}

int main(void) {
    CHECK(getuid() != 0 && geteuid() != 0);
    /* Root guard must still precede even malformed mutation inputs. */
    CHECK(zeovpn_lane_spike_route_write(NULL, 0, -1, 1) == -1 && errno == EPERM);
    kernel_delivery();
    reply_fixtures();
    return 0;
}
