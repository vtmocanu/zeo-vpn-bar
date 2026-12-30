#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <unistd.h>

static int named(unsigned unit, char *name) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    if (unit < 4096 || unit > 4223) { errno = EINVAL; return -1; }
    /* Decimal conversion without accepting any caller-supplied name. */
    memcpy(name, "feth", 4);
    name[4] = '0' + unit / 1000; name[5] = '0' + (unit / 100) % 10;
    name[6] = '0' + (unit / 10) % 10; name[7] = '0' + unit % 10; name[8] = 0;
    return 0;
}

int zeovpn_lane_feth_clone(unsigned unit, int create, unsigned index) {
    char name[IFNAMSIZ] = {0};
    if (named(unit, name)) return -1;
    if ((create != 0 && create != 1) || (!create && (!index || if_nametoindex(name) != index))) { errno = EACCES; return -1; }
    if (create && if_nametoindex(name)) { errno = EEXIST; return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq request = {0}; memcpy(request.ifr_name, name, strlen(name) + 1);
    int result = ioctl(fd, create ? SIOCIFCREATE : SIOCIFDESTROY, &request);
    int code = errno; close(fd); errno = code; return result;
}

int zeovpn_lane_feth_address(unsigned unit, unsigned index) { return zeovpn_lane_feth_address_id(unit, index, 0); }

/* 192.0.2.20 under a /24 or /25 mask only (measurement 7b), with the matching
 * broadcast address. */
int zeovpn_lane_feth_lan_address(unsigned unit, unsigned index, int prefix_length) {
    char name[IFNAMSIZ] = {0};
    if (prefix_length != 24 && prefix_length != 25) { errno = EINVAL; return -1; }
    if (named(unit, name)) return -1;
    if (!index || if_nametoindex(name) != index) { errno = EACCES; return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifaliasreq request = {0}; memcpy(request.ifra_name, name, strlen(name) + 1);
    struct sockaddr_in *address = (struct sockaddr_in *)&request.ifra_addr;
    struct sockaddr_in *mask = (struct sockaddr_in *)&request.ifra_mask;
    struct sockaddr_in *broadcast = (struct sockaddr_in *)&request.ifra_broadaddr;
    address->sin_len = mask->sin_len = broadcast->sin_len = sizeof(*address);
    address->sin_family = mask->sin_family = broadcast->sin_family = AF_INET;
    const unsigned char address_bytes[] = {192, 0, 2, 20};
    const unsigned char broadcast_bytes[] = {192, 0, 2, prefix_length == 25 ? 127 : 255};
    const unsigned char mask_bytes[] = {255, 255, 255, prefix_length == 25 ? 128 : 0};
    memcpy(&address->sin_addr, address_bytes, 4); memcpy(&mask->sin_addr, mask_bytes, 4); memcpy(&broadcast->sin_addr, broadcast_bytes, 4);
    int result = ioctl(fd, SIOCAIFADDR, &request);
    int code = errno; close(fd); errno = code; return result;
}

/* Closed address ids: 0 is 192.0.2.20/24 (the network spike), 1 is
 * 198.51.100.20/24 (the S7 LAN-precedence case, off the tunnel's host /24),
 * 2 is 192.0.2.20/28 (the M2 protection re-point case: 192.0.2.16/28 keeps
 * the fixture tunnel hosts 192.0.2.10 and .11 outside the LAN). */
int zeovpn_lane_feth_address_id(unsigned unit, unsigned index, int id) {
    char name[IFNAMSIZ] = {0};
    if (id != 0 && id != 1 && id != 2) { errno = EINVAL; return -1; }
    if (named(unit, name)) return -1;
    if (!index || if_nametoindex(name) != index) { errno = EACCES; return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifaliasreq request = {0}; memcpy(request.ifra_name, name, strlen(name) + 1);
    struct sockaddr_in *address = (struct sockaddr_in *)&request.ifra_addr;
    struct sockaddr_in *mask = (struct sockaddr_in *)&request.ifra_mask;
    struct sockaddr_in *broadcast = (struct sockaddr_in *)&request.ifra_broadaddr;
    address->sin_len = mask->sin_len = broadcast->sin_len = sizeof(*address);
    address->sin_family = mask->sin_family = broadcast->sin_family = AF_INET;
    const unsigned char spike_address[] = {192, 0, 2, 20}, spike_broadcast[] = {192, 0, 2, 255};
    const unsigned char lan_address[] = {198, 51, 100, 20}, lan_broadcast[] = {198, 51, 100, 255};
    const unsigned char narrow_broadcast[] = {192, 0, 2, 31};
    const unsigned char *address_bytes = id == 1 ? lan_address : spike_address;
    const unsigned char *broadcast_bytes = id == 1 ? lan_broadcast : id == 2 ? narrow_broadcast : spike_broadcast;
    const unsigned char mask_bytes[] = {255, 255, 255, id == 2 ? 240 : 0};
    memcpy(&address->sin_addr, address_bytes, 4); memcpy(&mask->sin_addr, mask_bytes, 4); memcpy(&broadcast->sin_addr, broadcast_bytes, 4);
    int result = ioctl(fd, SIOCAIFADDR, &request);
    int code = errno; close(fd); errno = code; return result;
}

int zeovpn_lane_feth_remove_address(unsigned unit, unsigned index) {
    char name[IFNAMSIZ] = {0};
    if (named(unit, name)) return -1;
    if (!index || if_nametoindex(name) != index) { errno = EACCES; return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq request = {0}; memcpy(request.ifr_name, name, strlen(name) + 1);
    struct sockaddr_in *address = (struct sockaddr_in *)&request.ifr_addr;
    address->sin_len = sizeof(*address); address->sin_family = AF_INET;
    const unsigned char address_bytes[] = {192, 0, 2, 20};
    memcpy(&address->sin_addr, address_bytes, 4);
    int result = ioctl(fd, SIOCDIFADDR, &request);
    int code = errno; close(fd); errno = code; return result;
}

int zeovpn_lane_feth_state(unsigned unit, unsigned index, int *flags, int *mask_length) {
    char name[IFNAMSIZ] = {0};
    if (named(unit, name)) return -1;
    if (!flags || !mask_length) { errno = EINVAL; return -1; }
    if (!index || if_nametoindex(name) != index) { errno = EACCES; return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq request = {0}; memcpy(request.ifr_name, name, strlen(name) + 1);
    int result = ioctl(fd, SIOCGIFFLAGS, &request);
    if (!result) {
        *flags = request.ifr_flags & 0xffff;
        struct ifreq mask = {0}; memcpy(mask.ifr_name, name, strlen(name) + 1);
        if (ioctl(fd, SIOCGIFNETMASK, &mask) == 0) {
            const unsigned char *bytes = (const unsigned char *)&((struct sockaddr_in *)&mask.ifr_addr)->sin_addr;
            int length = 0, ended = 0, contiguous = 1;
            for (int i = 0; i < 32; ++i) {
                int set = (bytes[i / 8] >> (7 - i % 8)) & 1;
                if (set && ended) contiguous = 0;
                if (set) ++length; else ended = 1;
            }
            *mask_length = contiguous ? length : -2;
        } else if (errno == EADDRNOTAVAIL) {
            *mask_length = -1;
        } else {
            result = -1;
        }
    }
    int code = errno; close(fd); errno = code; return result;
}

int zeovpn_lane_feth_up(unsigned unit, unsigned index) {
    char name[IFNAMSIZ] = {0};
    if (named(unit, name)) return -1;
    if (!index || if_nametoindex(name) != index) { errno = EACCES; return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq request = {0}; memcpy(request.ifr_name, name, strlen(name) + 1);
    int result = ioctl(fd, SIOCGIFFLAGS, &request);
    if (!result) { request.ifr_flags |= IFF_UP; result = ioctl(fd, SIOCSIFFLAGS, &request); }
    int code = errno; close(fd); errno = code; return result;
}

/* Fixed system peer command, no shell, PATH, environment or inherited lane
 * descriptors. The parent owns and reaps the PID with LaneChild. */
pid_t zeovpn_lane_spawn_feth_peer(unsigned first, unsigned first_index, unsigned second, unsigned second_index) {
    char a[IFNAMSIZ] = {0}, b[IFNAMSIZ] = {0};
    if (named(first, a) || named(second, b)) return -1;
    if (first == second || !first_index || !second_index || if_nametoindex(a) != first_index || if_nametoindex(b) != second_index) {
        errno = EACCES; return -1;
    }
    /* Refuse a symlink or any desktop-writable tool/ancestor. The program
     * path is fixed on the system volume, never supplied by argv or PATH. */
    const char *const ancestors[] = {"/", "/sbin"};
    for (unsigned i = 0; i < 2; ++i) {
        struct stat parent;
        if (lstat(ancestors[i], &parent) || !S_ISDIR(parent.st_mode) || parent.st_uid != 0 || (parent.st_mode & 022)) {
            errno = EACCES; return -1;
        }
    }
    int executable = open("/sbin/ifconfig", O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (executable < 0) return -1;
    struct stat tool;
    int safe = fstat(executable, &tool) == 0 && S_ISREG(tool.st_mode) && tool.st_uid == 0
        && !(tool.st_mode & 022) && (tool.st_mode & 0111);
    close(executable);
    if (!safe) { errno = EACCES; return -1; }
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    int code = posix_spawn_file_actions_init(&actions);
    if (code) { errno = code; return -1; }
    code = posix_spawnattr_init(&attributes);
    if (code) { posix_spawn_file_actions_destroy(&actions); errno = code; return -1; }
    for (int fd = 0; fd < 3 && !code; ++fd) code = posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", O_RDWR, 0);
    sigset_t mask, defaults;
    sigemptyset(&mask); sigfillset(&defaults); sigdelset(&defaults, SIGKILL); sigdelset(&defaults, SIGSTOP);
    if (!code) code = posix_spawnattr_setsigmask(&attributes, &mask);
    if (!code) code = posix_spawnattr_setsigdefault(&attributes, &defaults);
    if (!code) code = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    char *const arguments[] = {"ifconfig", a, "peer", b, 0};
    char *const environment[] = {0};
    pid_t pid = -1;
    if (!code) code = posix_spawn(&pid, "/sbin/ifconfig", &actions, &attributes, arguments, environment);
    posix_spawnattr_destroy(&attributes); posix_spawn_file_actions_destroy(&actions);
    errno = code; return code ? -1 : pid;
}
