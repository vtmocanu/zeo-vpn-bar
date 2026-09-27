#include "zeovpn_interface.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>

int zeovpn_utun_open(int unit, char *name, size_t name_capacity) {
    if (unit < 0 || name == 0 || name_capacity < IFNAMSIZ) {
        errno = EINVAL;
        return -1;
    }
    int descriptor = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (descriptor < 0) {
        return -1;
    }
    if (fcntl(descriptor, F_SETFD, FD_CLOEXEC) != 0) {
        goto failed;
    }
    struct ctl_info info;
    memset(&info, 0, sizeof info);
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof info.ctl_name);
    if (ioctl(descriptor, CTLIOCGINFO, &info) != 0) {
        goto failed;
    }
    struct sockaddr_ctl address;
    memset(&address, 0, sizeof address);
    address.sc_len = sizeof address;
    address.sc_family = AF_SYSTEM;
    address.ss_sysaddr = AF_SYS_CONTROL;
    address.sc_id = info.ctl_id;
    address.sc_unit = (uint32_t)unit + 1;
    if (connect(descriptor, (const struct sockaddr *)&address, sizeof address) != 0) {
        goto failed;
    }
    memset(name, 0, name_capacity);
    socklen_t length = (socklen_t)name_capacity - 1;
    if (getsockopt(descriptor, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length) != 0) {
        goto failed;
    }
    return descriptor;

failed: {
        int saved = errno;
        (void)close(descriptor);
        errno = saved;
        return -1;
    }
}

static int interface_request(int family, unsigned long request, void *argument) {
    int descriptor = socket(family, SOCK_DGRAM, 0);
    if (descriptor < 0) {
        return -1;
    }
    int result = ioctl(descriptor, request, argument);
    int saved = errno;
    (void)close(descriptor);
    errno = saved;
    return result;
}

static int copy_name(char *destination, const char *name) {
    if (name == 0 || strlcpy(destination, name, IFNAMSIZ) >= IFNAMSIZ) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static void fill_ipv4(struct sockaddr_in *socket_address, const uint8_t *address) {
    memset(socket_address, 0, sizeof *socket_address);
    socket_address->sin_len = sizeof *socket_address;
    socket_address->sin_family = AF_INET;
    memcpy(&socket_address->sin_addr, address, 4);
}

static void fill_ipv6(struct sockaddr_in6 *socket_address, const uint8_t *address) {
    memset(socket_address, 0, sizeof *socket_address);
    socket_address->sin6_len = sizeof *socket_address;
    socket_address->sin6_family = AF_INET6;
    memcpy(&socket_address->sin6_addr, address, 16);
}

int zeovpn_interface_add_ipv4(const char *name, const uint8_t *address) {
    struct ifaliasreq request;
    memset(&request, 0, sizeof request);
    if (address == 0 || copy_name(request.ifra_name, name) != 0) {
        errno = EINVAL;
        return -1;
    }
    fill_ipv4((struct sockaddr_in *)&request.ifra_addr, address);
    fill_ipv4((struct sockaddr_in *)&request.ifra_broadaddr, address);
    const uint8_t host_mask[4] = { 255, 255, 255, 255 };
    fill_ipv4((struct sockaddr_in *)&request.ifra_mask, host_mask);
    return interface_request(AF_INET, SIOCAIFADDR, &request);
}

int zeovpn_interface_remove_ipv4(const char *name, const uint8_t *address) {
    struct ifreq request;
    memset(&request, 0, sizeof request);
    if (address == 0 || copy_name(request.ifr_name, name) != 0) {
        errno = EINVAL;
        return -1;
    }
    fill_ipv4((struct sockaddr_in *)&request.ifr_addr, address);
    return interface_request(AF_INET, SIOCDIFADDR, &request);
}

int zeovpn_interface_add_ipv6(const char *name, const uint8_t *address) {
    struct in6_aliasreq request;
    memset(&request, 0, sizeof request);
    if (address == 0 || copy_name(request.ifra_name, name) != 0) {
        errno = EINVAL;
        return -1;
    }
    fill_ipv6(&request.ifra_addr, address);
    uint8_t host_mask[16];
    memset(host_mask, 0xff, sizeof host_mask);
    fill_ipv6(&request.ifra_prefixmask, host_mask);
    request.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
    request.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
    return interface_request(AF_INET6, SIOCAIFADDR_IN6, &request);
}

int zeovpn_interface_remove_ipv6(const char *name, const uint8_t *address) {
    struct in6_ifreq request;
    memset(&request, 0, sizeof request);
    if (address == 0 || copy_name(request.ifr_name, name) != 0) {
        errno = EINVAL;
        return -1;
    }
    fill_ipv6(&request.ifr_addr, address);
    return interface_request(AF_INET6, SIOCDIFADDR_IN6, &request);
}

int zeovpn_interface_set_mtu(const char *name, int mtu) {
    struct ifreq request;
    memset(&request, 0, sizeof request);
    if (copy_name(request.ifr_name, name) != 0) {
        return -1;
    }
    request.ifr_mtu = mtu;
    return interface_request(AF_INET, SIOCSIFMTU, &request);
}
