#ifndef ZEO_VPN_PRIVILEGED_LANE_SUPPORT_H
#define ZEO_VPN_PRIVILEGED_LANE_SUPPORT_H
#include <sys/types.h>
#include <stddef.h>
#include <net/route.h>

/* Desktop-user test seam only. No identity change and no privilege grant.
 * The caller verifies the executable using RunnerTrust before sending secrets.
 * Fixed tunnel mode, empty environment, /dev/null stdio, descriptors 3/4/5.
 * Returns -1 and errno on failure, otherwise the child PID. */
pid_t zeovpn_lane_spawn_tunnel(const char *path, int channel, int tunnel, int identity);

/* Fixed-role desktop gateway fixture. Root drops groups/GID/UID before exec;
 * a desktop caller can launch only its own current identity. The channel is
 * fd3, stdio is /dev/null and the environment is empty. No gateway library
 * or Swift code runs between fork and the drop. */
pid_t zeovpn_lane_spawn_desktop_fixture(const char *path, uid_t uid, gid_t gid, int channel);
/* Same drop and descriptor policy, fixed --auth-agent role only. */
pid_t zeovpn_lane_spawn_desktop_auth_agent(const char *path, uid_t uid, gid_t gid, int channel);
/* Same drop and descriptor policy, fixed desktop --route-probe role only. */
pid_t zeovpn_lane_spawn_desktop_route_probe(const char *path, uid_t uid, gid_t gid, int channel);

struct zeovpn_lane_isolation_report {
    uid_t uid, effective_uid;
    gid_t gid, effective_gid, group;
    int group_count;
    unsigned long long process_limit;
    unsigned long long core_limit, file_size_limit;
    int regain_root_errno;
    int fork_errno;
    int sibling_signal_errno;
};
/* Called only after exec under a reserved engine UID. Attempts are bounded;
 * an unexpectedly permitted fork child exits immediately and is reaped. */
int zeovpn_lane_probe_isolation(pid_t sibling, struct zeovpn_lane_isolation_report *report);
/* Read-only kernel interface query. Returns MTU or -1 and errno. */
int zeovpn_lane_interface_mtu(const char *name);
/* Root-only, one fixed documentation IPv4 host route on utun256...383.
 * add is 1 for ADD or 0 for DELETE; routing write result is authoritative. */
int zeovpn_lane_documentation_route(const char *name, int add);
void zeovpn_lane_signal_noop(int number);
/* 1 when readable, 0 on timeout, -1 with errno. Works for terminal devices. */
int zeovpn_lane_wait_readable(int descriptor, int milliseconds);
/* Fixed root helper role, same AS-safe exec/descriptor policy; refuses desktop callers. */
pid_t zeovpn_lane_spawn_root_helper(const char *path, int channel);
/* Fixed network-spike worker role, same root/AS-safe descriptor policy. */
pid_t zeovpn_lane_spawn_root_network_spike(const char *path, int channel);
/* Root-only spike primitives, closed documentation-prefix IDs 0...7.
 * States: 0 absent, 1 owned route present, 2 another exact-prefix row, -1
 * unavailable. "Absent" means no conflicting exact-prefix row: a kernel-cloned
 * IPv4 host route scoped to another interface (UP|HOST|GATEWAY|IFSCOPE plus
 * WASCLONED, no other semantic flag, IPv4 gateway) is a distinct radix key
 * that the spike neither creates nor removes, so it is ignored and counted. */
int zeovpn_lane_spike_route_state(const char *name, unsigned index, int prefix);
/* Pure parser, no socket/sysctl or mutation; inputs bounded to 4 MiB. */
int zeovpn_lane_spike_route_snapshot(const unsigned char *bytes, size_t count, unsigned index, int prefix);
int zeovpn_lane_spike_route_write(const char *name, unsigned index, int prefix, int add);
/* Guard route ids 8, 9 and 11 only, unscoped, AF_LINK gateway and interface lo0
 * at `loopback`. Id 8: 203.0.113.52/31 and id 11: 198.51.100.52/31, each written
 * as RTF_UP|RTF_STATIC|RTF_PROTO1|RTF_REJECT and read back with the kernel-added
 * RTF_PRCLONING; every row for the prefix is in its key. Id 9: 203.0.113.53/32, written and read back as
 * exactly RTF_UP|RTF_STATIC|RTF_PROTO1|RTF_REJECT|RTF_HOST; RTF_IFSCOPE rows
 * for the host are other keys and skipped. 0 absent, 1 one exact row, 2 any
 * other or duplicate row in the key, -1 unavailable.
 * State and write are root only and verify lo0's name and index. */
int zeovpn_lane_spike_guard_snapshot(const unsigned char *bytes, size_t count, unsigned loopback, int id);
int zeovpn_lane_spike_guard_state(unsigned loopback, int id);
int zeovpn_lane_spike_guard_write(unsigned loopback, int id, int add);
/* Measurement 13 scoped tunnel host route, route id 1 (203.0.113.53/32) only:
 * RTF_UP|RTF_STATIC|RTF_PROTO1|RTF_HOST|RTF_IFSCOPE with rtm_index and the
 * AF_LINK gateway naming the tunnel. The key is the host scoped to `index`;
 * unscoped rows and rows scoped elsewhere are skipped. Readback is frozen to
 * the written flags: 0 absent, 1 one exact row, 2 any other or duplicate row
 * in the key, -1 unavailable. State and write are root only. */
int zeovpn_lane_spike_scoped_route_snapshot(const unsigned char *bytes, size_t count, unsigned index, int id);
int zeovpn_lane_spike_scoped_route_state(const char *name, unsigned index, int id);
int zeovpn_lane_spike_scoped_route_write(const char *name, unsigned index, int id, int add);
/* Where a guard or scoped route write stopped, for measurement 13 evidence.
 * PRECHECK: identity or state check, nothing sent (errno EEXIST: a row is in
 * the key). SEND: before or while sending, fate unknown. REPLY: no matching
 * reply, or a malformed one, fate unknown (a lost acknowledgement). KERNEL:
 * the kernel's own refusal in its matching reply (errno is rtm_errno). DONE:
 * the kernel acknowledged the write; readback still decides ownership. */
enum { ZEOVPN_LANE_WRITE_STAGE_PRECHECK = 1, ZEOVPN_LANE_WRITE_STAGE_SEND = 2, ZEOVPN_LANE_WRITE_STAGE_REPLY = 3,
       ZEOVPN_LANE_WRITE_STAGE_KERNEL = 4, ZEOVPN_LANE_WRITE_STAGE_DONE = 5 };
int zeovpn_lane_spike_guard_write_detailed(unsigned loopback, int id, int add, int *stage);
int zeovpn_lane_spike_scoped_route_write_detailed(const char *name, unsigned index, int id, int add, int *stage);
/* The staged send both detailed writers use, exposed for socket-pair tests:
 * writes one routing message on `fd` and waits for its matching reply; a failed
 * write still accepts a validated kernel reply. Returns 0 or an errno value. */
int zeovpn_lane_spike_route_send_staged(int fd, const unsigned char *packet, size_t length, int *stage);
/* Measurement 13: one complete dump read. complete is 1 only when every row
 * parsed; then the counts cover every exact host row for 203.0.113.53 by
 * scope, whatever its flags, and guard_state (id 9) and route_state (the
 * scoped route for `index`) are the snapshot states from the same dump. */
struct zeovpn_lane_spike_coexistence_report {
    int complete, error, guard_state, route_state;
    unsigned unscoped_host, tunnel_scoped_host, other_scoped_host, clones_elsewhere;
};
int zeovpn_lane_spike_coexistence_snapshot(const unsigned char *bytes, size_t count, unsigned index, unsigned loopback,
                                           struct zeovpn_lane_spike_coexistence_report *report);
int zeovpn_lane_spike_coexistence_inspect(const char *name, unsigned index, unsigned loopback,
                                          struct zeovpn_lane_spike_coexistence_report *report);
/* One validated IPv4 RTM_GET reply. valid is 1 only when the reply carried a
 * full destination and a readable gateway; error is the kernel's lookup
 * error (ESRCH: no route), with nothing else filled. */
struct zeovpn_lane_spike_selection {
    int valid;
    int error;
    unsigned index;
    unsigned flags;
    unsigned char destination[4];
    int prefix_length;
    int gateway_family;
    unsigned gateway_index;
};
int zeovpn_lane_spike_selection_parse(const unsigned char *reply, size_t count, struct zeovpn_lane_spike_selection *out);
int zeovpn_lane_spike_guard_select(int target, struct zeovpn_lane_spike_selection *out);
/* Diagnostics for a route-state observation, taken from the same dump that
 * decided the state. Up to four exact-prefix rows are summarized. */
enum { ZEOVPN_LANE_ROUTE_REPORT_ROWS = 4 };
enum { ZEOVPN_LANE_ROUTE_STAGE_NONE = 0, ZEOVPN_LANE_ROUTE_STAGE_IDENTITY = 1,
       ZEOVPN_LANE_ROUTE_STAGE_DUMP = 2, ZEOVPN_LANE_ROUTE_STAGE_PARSE = 3 };
struct zeovpn_lane_spike_route_row {
    unsigned index;
    unsigned flags;
    int gateway_family;
    unsigned gateway_index;
    int ignored_scoped_clone;
};
struct zeovpn_lane_spike_route_report {
    int state;
    int stage;
    int error;
    unsigned matching;
    unsigned recorded;
    unsigned ignored;
    struct zeovpn_lane_spike_route_row rows[ZEOVPN_LANE_ROUTE_REPORT_ROWS];
};
/* Same result as zeovpn_lane_spike_route_state, with `report` filled. */
int zeovpn_lane_spike_route_inspect(const char *name, unsigned index, int prefix,
                                    struct zeovpn_lane_spike_route_report *report);
/* Pure parser variant of zeovpn_lane_spike_route_snapshot that fills `report`. */
int zeovpn_lane_spike_route_snapshot_report(const unsigned char *bytes, size_t count, unsigned index, int prefix,
                                            struct zeovpn_lane_spike_route_report *report);
int zeovpn_lane_feth_clone(unsigned unit, int create, unsigned index);
int zeovpn_lane_feth_up(unsigned unit, unsigned index);
int zeovpn_lane_feth_address(unsigned unit, unsigned index);
/* Address id 0: 192.0.2.20/24 (as zeovpn_lane_feth_address); id 1:
 * 198.51.100.20/24; id 2: 192.0.2.20/28. Any other id is EINVAL. Root only. */
int zeovpn_lane_feth_address_id(unsigned unit, unsigned index, int id);
/* Measurement 7b: 192.0.2.20 with prefix length 24 or 25 only (EINVAL for
 * any other). Root only. */
int zeovpn_lane_feth_lan_address(unsigned unit, unsigned index, int prefix_length);
/* Removes exactly the fixture LAN address (192.0.2.20) from the feth unit. */
int zeovpn_lane_feth_remove_address(unsigned unit, unsigned index);
/* Reads the unit's interface flags and the prefix length of its primary IPv4
 * netmask (-1 in *mask_length when no IPv4 address is assigned). */
int zeovpn_lane_feth_state(unsigned unit, unsigned index, int *flags, int *mask_length);
/* RTM_GET for the fixture LAN host 192.0.2.30, optionally within one
 * interface's scope (0 for none). On success *index is the reply's interface
 * index; ESRCH in errno means the kernel reported no route. */
int zeovpn_lane_lan_route_get(unsigned scope, unsigned *index);
/* As zeovpn_lane_lan_route_get for host id 0 (192.0.2.30, in both halves'
 * lower /25) or 1 (192.0.2.130, outside the lower /25). Any other id is EINVAL. */
int zeovpn_lane_lan_host_route_get(int host_id, unsigned scope, unsigned *index);
/* Measurement 7c: as zeovpn_lane_lan_host_route_get for a fresh probe
 * address 192.0.2.<octet>, octet 40-79 or 168-207 only. Root only. */
int zeovpn_lane_lan_probe_route_get(unsigned octet, unsigned scope, unsigned *index);
/* Measurements 7b and 7c: RTM_ADD of LAN collision tunnel route id 4
 * (192.0.2.0/24), 12 (192.0.2.0/25) or 13 (192.0.2.128/25) while rows in its key may exist on the fixture LAN
 * interface `lan_index` (a feth unit in 4096-4223, never the tunnel). EEXIST
 * without sending when the owned row is present; EACCES when any row in the
 * key is on another interface or not every row was seen. *kernel is set to 1
 * only when the result is the kernel's own answer to the sent request (0 for
 * success); otherwise the request's fate is unknown or it was never sent.
 * Root only. */
int zeovpn_lane_spike_lan_collision_route_add(const char *name, unsigned index, int id, unsigned lan_index, int *kernel);
/* RTM_GET for one fixture server host (route ids 0, 1, 5 or 7 only), unscoped
 * when scope is 0, else within that interface's scope. On success *index is
 * the selected route's interface index; ESRCH in errno means the kernel
 * reported no route. Root only. */
int zeovpn_lane_spike_server_route_get(int id, unsigned scope, unsigned *index);
/* RTM_GET for the measurement 13 stage 2 physical control address
 * 203.0.113.56, unscoped; lookup only. On success *index is the selected
 * route's interface index; ESRCH in errno means the kernel reported no route.
 * Root only. */
int zeovpn_lane_echo_control_route_get(unsigned *index);
/* Measurement 18's route check: RTM_GET for any IPv4 (family AF_INET, 4
 * bytes) or IPv6 (AF_INET6, 16 bytes) destination, unscoped when scope is 0,
 * else within that interface. Lookup only; it changes no route. On success
 * *index is the selected route's interface index; ESRCH means no route.
 * Root only. */
int zeovpn_lane_readiness_route_select(int family, const unsigned char *address, unsigned scope, unsigned *index);
enum { ZEOVPN_LANE_COVER_FIXTURES = 4 };
/* Routes whose prefix contains one fixture server: usable ones on a listed
 * fixture tunnel or elsewhere, each unscoped or RTF_IFSCOPE, plus reject,
 * blackhole or down covers. Longest prefix lengths are 255 when none. Only
 * complete == 1 makes the counts authoritative. */
struct zeovpn_lane_spike_cover_report {
    int complete;
    int error;
    unsigned covers;
    unsigned fixture_unscoped, fixture_scoped, other_unscoped, other_scoped, unusable;
    unsigned char fixture_longest, other_longest;
};
int zeovpn_lane_spike_cover_snapshot(const unsigned char *dump, size_t count, int id, const unsigned *fixtures,
                                     unsigned fixture_count, struct zeovpn_lane_spike_cover_report *report);
int zeovpn_lane_spike_cover_inspect(int id, const unsigned *fixtures, unsigned fixture_count,
                                    struct zeovpn_lane_spike_cover_report *report);
/* Waits on a routing descriptor for the RTM_GET reply matching pid and seq,
 * for at most deadline_ms. 0 with *index set on success; -1 with errno:
 * the reply's rtm_errno (ESRCH: no route), EPROTO for a malformed matching
 * reply, ENXIO for a success naming no interface, ETIMEDOUT, EOVERFLOW. */
int zeovpn_lane_lan_route_await(int descriptor, pid_t pid, int seq, int deadline_ms, unsigned *index);
pid_t zeovpn_lane_spawn_feth_peer(unsigned first, unsigned first_index, unsigned second, unsigned second_index);
struct zeovpn_lane_capture;
struct zeovpn_lane_capture *zeovpn_lane_capture_open(const char *name);
/* Measurement 12g: as zeovpn_lane_capture_open, but requires a
 * point-to-point interface: only the lane's own fixture tunnel. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_owned_tunnel(const char *name);
/* Filter 0 is "port 53" (as zeovpn_lane_capture_open); filter 1 is the
 * measurement 13 stage 2 echo network "dst net 203.0.113.48/28". Root only. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_filtered(const char *name, int filter_id);
/* Measurement 7c, the paired peer: inbound ARP, and UDP port 7 datagrams
 * into 192.0.2.0/24. The interface must be a
 * fixture feth (units 4096-4223) whose name resolves to `index`, up and
 * running, not point-to-point; Ethernet links only. Root only. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_lan_probe_peer(const char *name, unsigned index);
/* Measurement 7c, egress containment: outbound UDP port 7 datagrams into
 * 192.0.2.0/24, on any up interface except loopback whose
 * name resolves to `index`, point-to-point included. Root only. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_lan_probe_egress(const char *name, unsigned index);
/* PRD #53's bound sockets: everything outbound, whatever the protocol, to
 * 198.51.100.0/24, 203.0.113.0/24, 192.0.2.200 and 192.0.2.201, and
 * everything to port 53, which the caller drops in memory unless it carries
 * the case's own name, on any up interface except loopback whose name resolves to `index`. Root only. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_bound_check(const char *name, unsigned index);
/* *microseconds receives the pcap header timestamp (host wall clock). */
int zeovpn_lane_capture_next(struct zeovpn_lane_capture *capture, unsigned char *bytes, size_t capacity, size_t *count, int *link,
                             long long *microseconds);
/* As zeovpn_lane_capture_next, with the packet's original length, so the
 * caller can refuse a truncated capture. */
int zeovpn_lane_capture_next_original(struct zeovpn_lane_capture *capture, unsigned char *bytes, size_t capacity,
                                     size_t *count, size_t *original, int *link, long long *microseconds);
int zeovpn_lane_capture_drops(struct zeovpn_lane_capture *capture, unsigned long long *count);
void zeovpn_lane_capture_close(struct zeovpn_lane_capture *capture);
/* Desktop-only system API query, closed outcome IDs 0...8. */
int zeovpn_lane_dns_failure_outcome(int error);
int zeovpn_lane_network_lookup(const char *name, int method);
/* expect 0: the documentation answers above; 1: the route-slice fixture's
 * whole result for `name`: the first answer (0) only when every address or
 * answer record is its one IPv4 answer for that name, any other is 2; a
 * reply not bound to that name's A/IN question, with authority or additional
 * records, a foreign pointer or trailing bytes is 8. */
int zeovpn_lane_network_lookup_expecting(const char *name, int method, int expect);
int zeovpn_lane_fixture_reply_outcome(const unsigned char *bytes, size_t count, const char *name);
int zeovpn_lane_fixture_query_outcome(const unsigned char *bytes, size_t count, const char *name);
struct addrinfo;
int zeovpn_lane_fixture_addrinfo_outcome(const struct addrinfo *values);
/* Pure DNS answer classification; no network access. */
int zeovpn_lane_dns_reply_outcome(const unsigned char *bytes, size_t count);
/* The same for dns_query's synthesized buffer, which on macOS build 26B131
 * carries answers with QR clear; a standard query opcode is still required. */
int zeovpn_lane_dns_query_outcome(const unsigned char *bytes, size_t count);
pid_t zeovpn_lane_spawn_desktop_network_lookup(const char *path, uid_t uid, gid_t gid, int channel);
/* PRD #53: the desktop user's checks and bound sockets. */
pid_t zeovpn_lane_spawn_desktop_bound_check(const char *path, uid_t uid, gid_t gid, int channel);
pid_t zeovpn_lane_spawn_desktop_dscacheutil(const char *name, uid_t uid, gid_t gid, int output);
int zeovpn_lane_root_parent(int descriptor);
pid_t zeovpn_lane_spawn_desktop_live_agent(const char *path, uid_t uid, gid_t gid, int channel);
/* Measurement 18 routing-socket watch. Event kinds are closed. */
enum {
    ZEOVPN_ROUTE_EVENT_OTHER = 0,
    ZEOVPN_ROUTE_EVENT_ROUTE_SET = 1,
    ZEOVPN_ROUTE_EVENT_ROUTE_DELETE = 2,
    ZEOVPN_ROUTE_EVENT_INTERFACE = 3,
    ZEOVPN_ROUTE_EVENT_ADDRESS_ADD = 4,
    ZEOVPN_ROUTE_EVENT_ADDRESS_DELETE = 5,
    ZEOVPN_ROUTE_EVENT_UNREADABLE = 6,
};
struct zeovpn_lane_route_event {
    int kind;
    int type;
    unsigned index;
    int flags;
};
int zeovpn_lane_route_monitor_open(void);
int zeovpn_lane_route_monitor_parse(const unsigned char *bytes, size_t count, struct zeovpn_lane_route_event *events, int capacity);
/* One receive result: errno-style error when count < 0, the receive's
 * message flags otherwise. Sets *stop when reading must end and *overflow
 * when coverage is lost; -1 for a hard error. */
int zeovpn_lane_route_monitor_absorb(long count, int error, int message_flags, const unsigned char *bytes,
                                     struct zeovpn_lane_route_event *events, int capacity, int *overflow, int *stop);
int zeovpn_lane_route_monitor_read(int fd, struct zeovpn_lane_route_event *events, int capacity, int *overflow);
#endif
