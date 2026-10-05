#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <net/if.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <unistd.h>

int zeovpn_lane_interface_mtu(const char *name) {
    if (!name || strnlen(name, IFNAMSIZ) == 0 || strnlen(name, IFNAMSIZ) >= IFNAMSIZ) {
        errno = EINVAL;
        return -1;
    }
    int descriptor = socket(AF_INET, SOCK_DGRAM, 0);
    if (descriptor < 0) return -1;
    struct ifreq request = {0};
    memcpy(request.ifr_name, name, strlen(name) + 1);
    int result = ioctl(descriptor, SIOCGIFMTU, &request);
    int saved = errno;
    close(descriptor);
    errno = saved;
    return result == 0 ? request.ifr_mtu : -1;
}
