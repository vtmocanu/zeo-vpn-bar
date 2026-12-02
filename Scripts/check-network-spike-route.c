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
            CHECK(route_reply(fd, &request, milliseconds(), NULL) == EINVAL);
        } else {
            /* Ignore unrelated traffic, but never accept a matching echo. */
            CHECK(route_reply(fd, &request, milliseconds() - 850, NULL) == ETIMEDOUT);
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
        CHECK(route_reply(fds[1], &request, milliseconds(), NULL) == EEXIST);
        send_header(fds[0], request);
        CHECK(route_reply(fds[1], &request, milliseconds(), NULL) == 0);
        for (int field = 0; field < 3; ++field) {
            reply = request;
            if (field == 0) reply.rtm_version++;
            if (field == 1) reply.rtm_msglen--;
            if (field == 2) reply.rtm_type = RTM_GET;
            send_header(fds[0], reply);
            CHECK(route_reply(fds[1], &request, milliseconds(), NULL) == EPROTO);
        }
        CHECK(write(fds[0], &request, sizeof(request) - 1) == sizeof(request) - 1);
        CHECK(route_reply(fds[1], &request, milliseconds(), NULL) == EPROTO);
        long long before = milliseconds();
        CHECK(route_reply(fds[1], &request, milliseconds() - 990, NULL) == ETIMEDOUT);
        CHECK(milliseconds() - before < 200);
        CHECK(route_reply(fds[1], &request, milliseconds() - 1000, NULL) == ETIMEDOUT);
        reply = request; reply.rtm_seq++;
        for (unsigned n = 0; n < 64; ++n) send_header(fds[0], reply);
        CHECK(route_reply(fds[1], &request, milliseconds(), NULL) == EOVERFLOW);
        CHECK(close(fds[0]) == 0 && close(fds[1]) == 0);
    }
    puts("PASS ADD/DELETE fixtures: PID/sequence, errno, success, framing, deadline, reply bound");
}

/* Modelled kernel: each sizing call reports the table, which then grows by
 * growth while growths remain; a fetch into a short buffer fails with ENOMEM
 * and copies nothing, as XNU's sysctl_old_user does. */
static int growths, fetch_error, size_calls, fetch_calls;
static size_t table_size, growth;
static int scripted_sysctl(int *mib, unsigned count, void *old, size_t *length) {
    (void)mib; (void)count;
    if (!old) {
        ++size_calls; *length = table_size;
        if (growths > 0) { --growths; table_size += growth; }
        return 0;
    }
    ++fetch_calls;
    if (fetch_error) { errno = fetch_error; fetch_error = 0; return -1; }
    if (*length < table_size) { errno = ENOMEM; return -1; }
    memset(old, 0, table_size); *length = table_size; return 0;
}

static void reset(size_t size, int grow_times, size_t grow_by) {
    table_size = size; growths = grow_times; growth = grow_by; fetch_error = 0; size_calls = fetch_calls = 0;
}

static void dump_retries(void) {
    unsigned char *dump; size_t length;
    /* Growth within the 1/8 slack needs no second attempt. */
    reset(512, 1, 48);
    CHECK(route_dump(AF_INET, scripted_sysctl, &dump, &length) == 0);
    CHECK(dump && length == 560 && size_calls == 1 && fetch_calls == 1);
    free(dump);
    /* Growth beyond the slack is resized and fetched again, not unavailable. */
    reset(512, 3, 200);
    CHECK(route_dump(AF_INET, scripted_sysctl, &dump, &length) == 0);
    CHECK(dump && length == 1112 && size_calls == 4 && fetch_calls == 4);
    free(dump);
    /* Persistent growth stays bounded and reports ENOMEM. */
    reset(512, INT_MAX, 4096);
    CHECK(route_dump(AF_INET, scripted_sysctl, &dump, &length) == -1 && errno == ENOMEM);
    CHECK(!dump && size_calls == route_dump_attempts && fetch_calls == route_dump_attempts);
    /* Any other fetch error is reported at once. */
    reset(512, 0, 0); fetch_error = EPERM;
    CHECK(route_dump(AF_INET, scripted_sysctl, &dump, &length) == -1 && errno == EPERM);
    CHECK(!dump && fetch_calls == 1);
    /* An empty table needs no fetch; an oversized table is refused. */
    reset(0, 0, 0);
    CHECK(route_dump(AF_INET, scripted_sysctl, &dump, &length) == 0 && !dump && length == 0 && fetch_calls == 0);
    reset(route_dump_limit + 1, 0, 0);
    CHECK(route_dump(AF_INET, scripted_sysctl, &dump, &length) == -1 && errno == EOVERFLOW && fetch_calls == 0);
    /* The real kernel dump succeeds unprivileged. */
    CHECK(route_dump(AF_INET, system_route_sysctl, &dump, &length) == 0);
    free(dump);
    puts("PASS route dump: slack, ENOMEM resize, bounded retries, other errors, empty and oversized tables");
}

static void tunnel_names(void) {
    const char *accepted[] = {"utun256", "utun383", "utun463", "utun768", "utun895", "utun1023"};
    for (unsigned i = 0; i < sizeof(accepted) / sizeof(accepted[0]); ++i) CHECK(spike_tunnel_name(accepted[i]) == 0);
    const char *refused[] = {NULL, "", "utun", "utun255", "utun1024", "utun0256", "utun00256", "utun25a",
        "utun-256", "utun 256", "tun256", "UTUN256", "feth256", "utun99999999999999"};
    for (unsigned i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i) CHECK(spike_tunnel_name(refused[i]) == -1);
    puts("PASS tunnel names: production unit bounds, no leading zero, closed syntax");
}

/* Measurement 7b: tunnel route id 12 is 192.0.2.0/25; measurement 7c: id 13
 * is 192.0.2.128/25; guard ids stay refused. */
static void lan_targets(void) {
    struct target t;
    const unsigned char half[16] = {192, 0, 2, 0}, half_mask[16] = {255, 255, 255, 128};
    CHECK(target_for(12, &t) == 0 && t.family == AF_INET && t.bits == 25);
    CHECK(!memcmp(t.address, half, 16) && !memcmp(t.mask, half_mask, 16));
    const unsigned char whole_mask[16] = {255, 255, 255, 0};
    CHECK(target_for(4, &t) == 0 && t.bits == 24 && !memcmp(t.address, half, 16) && !memcmp(t.mask, whole_mask, 16));
    const unsigned char upper[16] = {192, 0, 2, 128};
    CHECK(target_for(13, &t) == 0 && t.family == AF_INET && t.bits == 25);
    CHECK(!memcmp(t.address, upper, 16) && !memcmp(t.mask, half_mask, 16));
    const int refused[] = {-1, 8, 9, 11, 14};
    for (unsigned i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i) CHECK(target_for(refused[i], &t) == -1 && errno == EINVAL);
    int kernel = 1;
    CHECK(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 12, 8, &kernel) == -1 && errno == EPERM && kernel == 0);
    kernel = 1; CHECK(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 13, 8, &kernel) == -1 && errno == EPERM && kernel == 0);
    /* Only a failed write's EEXIST is the kernel's refusal; a short write
     * never reads errno, so a stale EEXIST cannot classify it. */
    kernel = 1; CHECK(route_write_outcome(-1, 96, EEXIST, &kernel) == EEXIST && kernel == 1);
    kernel = 1; CHECK(route_write_outcome(-1, 96, ENOBUFS, &kernel) == ENOBUFS && kernel == 0);
    kernel = 1; CHECK(route_write_outcome(-1, 96, 0, &kernel) == EIO && kernel == 0);
    for (ssize_t written = 0; written < 96; written += 32) {
        kernel = 1; CHECK(route_write_outcome(written, 96, EEXIST, &kernel) == EIO && kernel == 0);
    }
    kernel = 1; CHECK(route_write_outcome(96, 96, EEXIST, &kernel) == 0 && kernel == 0);
    CHECK(route_write_outcome(-1, 96, EEXIST, NULL) == EEXIST);
    puts("PASS LAN collision targets: the /24, lower /25 and upper /25 only, guard ids refused, root required; only a failed write's EEXIST is a refusal");
}

int main(void) {
    CHECK(getuid() != 0 && geteuid() != 0);
    /* Root guard must still precede even malformed mutation inputs. */
    CHECK(zeovpn_lane_spike_route_write(NULL, 0, -1, 1) == -1 && errno == EPERM);
    tunnel_names();
    lan_targets();
    kernel_delivery();
    reply_fixtures();
    dump_retries();
    return 0;
}
