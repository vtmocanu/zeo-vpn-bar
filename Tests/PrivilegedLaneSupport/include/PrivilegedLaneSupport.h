#ifndef ZEO_VPN_PRIVILEGED_LANE_SUPPORT_H
#define ZEO_VPN_PRIVILEGED_LANE_SUPPORT_H
#include <sys/types.h>

/* Desktop-user test seam only. No identity change and no privilege grant.
 * The caller verifies the executable using RunnerTrust before sending secrets.
 * Fixed tunnel mode, empty environment, /dev/null stdio, descriptors 3/4/5.
 * Returns -1 and errno on failure, otherwise the child PID. */
pid_t zeovpn_lane_spawn_tunnel(const char *path, int channel, int tunnel, int identity);
#endif
