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

static struct zeovpn_lane_capture *capture_open(const char *name, int filter_id, int allow_point_to_point);

struct zeovpn_lane_capture *zeovpn_lane_capture_open(const char *name) { return capture_open(name, 0, 0); }

/* Measurement 12g: the lane's own fixture tunnel. The interface must be
 * point-to-point; loopback stays refused. Same DNS filter and outbound
 * direction. The caller passes only an interface it created. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_owned_tunnel(const char *name) { return capture_open(name, 0, 1); }

/* Closed filters: 0 is DNS ("port 53"), 1 is the measurement 13 stage 2 echo
 * network ("dst net 203.0.113.48/28"). Any other id is EINVAL. */
struct zeovpn_lane_capture *zeovpn_lane_capture_open_filtered(const char *name, int filter_id) {
    return capture_open(name, filter_id, 0);
}

static struct zeovpn_lane_capture *capture_open(const char *name, int filter_id, int allow_point_to_point) {
    if (filter_id != 0 && filter_id != 1) { errno = EINVAL; return 0; }
    const char *expression = filter_id ? "dst net 203.0.113.48/28" : "port 53";
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return 0; }
    if (!name || !*name || strnlen(name, IFNAMSIZ) >= IFNAMSIZ) { errno = EINVAL; return 0; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct ifreq request = {0}; strlcpy(request.ifr_name, name, sizeof(request.ifr_name));
    int code = ioctl(fd, SIOCGIFFLAGS, &request) ? errno : 0;
    close(fd);
    /* The physical openers refuse point-to-point; the owned-tunnel opener requires it. */
    int refused = IFF_LOOPBACK | (allow_point_to_point ? 0 : IFF_POINTOPOINT);
    int required = allow_point_to_point ? IFF_POINTOPOINT : 0;
    if (code || (request.ifr_flags & refused) || (request.ifr_flags & required) != required
        || (request.ifr_flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING)) {
        errno = code ? code : EINVAL; return 0;
    }
    char error[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *handle = pcap_create(name, error);
    if (!handle) { errno = EIO; return 0; }
    if (pcap_set_snaplen(handle, 1024) || pcap_set_promisc(handle, 0) || pcap_set_timeout(handle, 10)
        || pcap_set_buffer_size(handle, 1024 * 1024) || pcap_set_immediate_mode(handle, 1)
        || pcap_activate(handle) < 0 || pcap_setdirection(handle, PCAP_D_OUT) || pcap_setnonblock(handle, 1, error)) goto failed;
    int link = pcap_datalink(handle);
    if (link != DLT_EN10MB && link != DLT_RAW && link != DLT_NULL && link != DLT_LOOP) goto failed;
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
