#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <pcap/pcap.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <unistd.h>

struct zeovpn_lane_capture { pcap_t *handle; };

/* Opener modes: physical (refuses point-to-point), owned tunnel (requires
 * it), probe peer (a fixture feth, inbound, Ethernet only) and probe egress
 * (any up non-loopback interface, point-to-point allowed, running not
 * required). */
enum { MODE_PHYSICAL = 0, MODE_OWNED_TUNNEL = 1, MODE_PROBE_PEER = 2, MODE_PROBE_EGRESS = 3 };
static struct zeovpn_lane_capture *capture_open(const char *name, int filter_id, int mode);

struct zeovpn_lane_capture *zeovpn_lane_capture_open(const char *name) { return capture_open(name, 0, MODE_PHYSICAL); }

/* Measurement 12g: the lane's own fixture tunnel. The interface must be
 * point-to-point; loopback stays refused. Same DNS filter and outbound
 * direction. The caller passes only an interface it created. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_owned_tunnel(const char *name) { return capture_open(name, 0, MODE_OWNED_TUNNEL); }

/* Closed filters: 0 is DNS ("port 53"), 1 is the measurement 13 stage 2 echo
 * network ("dst net 203.0.113.48/28"). Any other id is EINVAL. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_filtered(const char *name, int filter_id) {
    if (filter_id != 0 && filter_id != 1) { errno = EINVAL; return 0; }
    return capture_open(name, filter_id, MODE_PHYSICAL);
}

/* Measurement 7c's closed filters: 2 for the peer, 3 for egress. */
static int probe_identity(const char *name, unsigned index, int feth) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!name || !*name || strnlen(name, IFNAMSIZ) >= IFNAMSIZ || !index || if_nametoindex(name) != index) { errno = EINVAL; return -1; }
    if (!feth) return 0;
    if (strncmp(name, "feth", 4) || strlen(name) != 8) { errno = EINVAL; return -1; }
    unsigned unit = 0;
    for (const char *p = name + 4; *p; ++p) {
        if (*p < '0' || *p > '9') { errno = EINVAL; return -1; }
        unit = unit * 10 + (unsigned)(*p - '0');
    }
    if (unit < 4096 || unit > 4223) { errno = EINVAL; return -1; }
    return 0;
}

struct zeovpn_lane_capture *zeovpn_lane_capture_open_lan_probe_peer(const char *name, unsigned index) {
    if (probe_identity(name, index, 1)) return 0;
    return capture_open(name, 2, MODE_PROBE_PEER);
}

struct zeovpn_lane_capture *zeovpn_lane_capture_open_lan_probe_egress(const char *name, unsigned index) {
    if (probe_identity(name, index, 0)) return 0;
    return capture_open(name, 3, MODE_PROBE_EGRESS);
}

/* PRD #53's bound sockets: filter 4, everything outbound to the case's own
 * destinations and every question to a resolver, on any up interface except loopback. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_bound_check(const char *name, unsigned index) {
    if (probe_identity(name, index, 0)) return 0;
    return capture_open(name, 4, MODE_PROBE_EGRESS);
}

static struct zeovpn_lane_capture *capture_open(const char *name, int filter_id, int mode) {
    static const char *const expressions[] = {
        "port 53",
        "dst net 203.0.113.48/28",
        "arp or (udp and dst port 7 and dst net 192.0.2.0/24)",
        "udp and dst port 7 and dst net 192.0.2.0/24",
        "dst net 198.51.100.0/24 or dst net 203.0.113.0/24 or dst host 192.0.2.200 or dst host 192.0.2.201 or dst port 53",
    };
    if (filter_id < 0 || filter_id > 4) { errno = EINVAL; return 0; }
    const char *expression = expressions[filter_id];
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return 0; }
    if (!name || !*name || strnlen(name, IFNAMSIZ) >= IFNAMSIZ) { errno = EINVAL; return 0; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct ifreq request = {0}; strlcpy(request.ifr_name, name, sizeof(request.ifr_name));
    int code = ioctl(fd, SIOCGIFFLAGS, &request) ? errno : 0;
    close(fd);
    /* The physical and peer openers refuse point-to-point; the owned-tunnel
     * opener requires it; the egress opener allows it and needs only IFF_UP. */
    int refused = IFF_LOOPBACK | (mode == MODE_OWNED_TUNNEL || mode == MODE_PROBE_EGRESS ? 0 : IFF_POINTOPOINT);
    int required = mode == MODE_OWNED_TUNNEL ? IFF_POINTOPOINT : 0;
    int live = mode == MODE_PROBE_EGRESS ? IFF_UP : (IFF_UP | IFF_RUNNING);
    if (code || (request.ifr_flags & refused) || (request.ifr_flags & required) != required
        || (request.ifr_flags & live) != live) {
        errno = code ? code : EINVAL; return 0;
    }
    char error[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *handle = pcap_create(name, error);
    if (!handle) { errno = EIO; return 0; }
    if (pcap_set_snaplen(handle, 1024) || pcap_set_promisc(handle, 0) || pcap_set_timeout(handle, 10)
        || pcap_set_buffer_size(handle, 1024 * 1024) || pcap_set_immediate_mode(handle, 1)
        || pcap_activate(handle) < 0 || pcap_setdirection(handle, mode == MODE_PROBE_PEER ? PCAP_D_IN : PCAP_D_OUT)
        || pcap_setnonblock(handle, 1, error)) goto failed;
    int link = pcap_datalink(handle);
    if (link != DLT_EN10MB && link != DLT_RAW && link != DLT_NULL && link != DLT_LOOP) goto failed;
    if (mode == MODE_PROBE_PEER && link != DLT_EN10MB) goto failed;
    struct bpf_program filter;
    if (pcap_compile(handle, &filter, expression, 1, PCAP_NETMASK_UNKNOWN)) goto failed;
    int filtered = pcap_setfilter(handle, &filter);
    pcap_freecode(&filter);
    if (filtered) goto failed;
    struct zeovpn_lane_capture *capture = malloc(sizeof(*capture));
    if (!capture) { pcap_close(handle); return 0; }
    capture->handle = handle; return capture;
failed:
    pcap_close(handle); errno = EIO; return 0;
}

/* 1 packet, 0 none, -1 unavailable. The caller reduces bytes in memory and
 * reports counts only. There is no packet-file or dump API in this seam. */
int zeovpn_lane_capture_next(struct zeovpn_lane_capture *capture, unsigned char *bytes, size_t capacity,
                            size_t *count, int *link, long long *microseconds) {
    size_t original = 0;
    return zeovpn_lane_capture_next_original(capture, bytes, capacity, count, &original, link, microseconds);
}

int zeovpn_lane_capture_next_original(struct zeovpn_lane_capture *capture, unsigned char *bytes, size_t capacity,
                                     size_t *count, size_t *original, int *link, long long *microseconds) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!capture || !bytes || capacity < 1024 || !count || !original || !link || !microseconds) { errno = EINVAL; return -1; }
    struct pcap_pkthdr *header; const unsigned char *packet;
    int result = pcap_next_ex(capture->handle, &header, &packet);
    if (result == 0) return 0;
    if (result != 1 || header->caplen > capacity) { errno = EIO; return -1; }
    if (header->ts.tv_sec < 0 || (long long)header->ts.tv_sec > LLONG_MAX / 1000000LL - 1
        || header->ts.tv_usec < 0 || header->ts.tv_usec >= 1000000) { errno = EIO; return -1; }
    memcpy(bytes, packet, header->caplen); *count = header->caplen; *original = header->len; *link = pcap_datalink(capture->handle);
    *microseconds = (long long)header->ts.tv_sec * 1000000LL + header->ts.tv_usec;
    return 1;
}

int zeovpn_lane_capture_drops(struct zeovpn_lane_capture *capture, unsigned long long *count) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (!capture || !count) { errno = EINVAL; return -1; }
    struct pcap_stat stats;
    if (pcap_stats(capture->handle, &stats)) { errno = EIO; return -1; }
    *count = (unsigned long long)stats.ps_drop + stats.ps_ifdrop; return 0;
}

void zeovpn_lane_capture_close(struct zeovpn_lane_capture *capture) {
    if (!capture) return;
    pcap_close(capture->handle); free(capture);
}
