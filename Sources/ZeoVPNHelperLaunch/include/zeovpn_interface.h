#ifndef ZEOVPN_INTERFACE_H
#define ZEOVPN_INTERFACE_H

#include <stdint.h>
#include <sys/types.h>

/*
 * The helper's tunnel-interface primitives. Every call needs root; each
 * returns 0 (or a descriptor) on success and -1 with errno set on failure.
 */

/* Connects a utun control socket with sc_unit = unit + 1, which creates
 * utun<unit>, and writes the name read back with UTUN_OPT_IFNAME into
 * `name` (NUL-terminated). EBUSY when the unit is taken. Returns the
 * close-on-exec descriptor. */
int zeovpn_utun_open(int unit, char *name, size_t name_capacity);

/* Adds an IPv4 address as a point-to-point host address: the address is
 * also the destination and the mask is 255.255.255.255. `address` is 4
 * bytes in network order. */
int zeovpn_interface_add_ipv4(const char *name, const uint8_t *address);
int zeovpn_interface_remove_ipv4(const char *name, const uint8_t *address);

/* Adds an IPv6 address with a /128 prefix and infinite lifetimes. `address`
 * is 16 bytes. */
int zeovpn_interface_add_ipv6(const char *name, const uint8_t *address);
int zeovpn_interface_remove_ipv6(const char *name, const uint8_t *address);

int zeovpn_interface_set_mtu(const char *name, int mtu);

#endif
