#ifndef SESSION_BROKER_SUPPORT_H
#define SESSION_BROKER_SUPPORT_H

#include <sys/types.h>

/* Starts the gateway fixture's scoped-DNS serving role as the desktop user
 * (PRD #4 M3 D2c-3): argv is fixed to
 * `ZeoVPNPrivilegedGatewayFixture --serve-live <state> --stop-on-eof --push-dns --answer-dns`
 * (the last runs each slot's in-tunnel DNS responder, D3b),
 * the environment is empty, and the child gets `input`, `output` and `error`
 * as its standard descriptors and nothing else, in a new process group.
 *
 * As root it drops to exactly (uid, gid) with gid as the only group and
 * verifies that it cannot regain root; any other caller may only start it
 * with its own ids. The uid rules match the session's invoking user: at
 * least 500, outside 34000-34127, and a nonzero gid. Returns the child pid,
 * or -1 with errno set; a child that fails before exec exits 200-207. */
pid_t zeovpn_broker_spawn_fixture(const char *path, const char *state_directory, uid_t uid, gid_t gid,
                                  int input, int output, int error);

#endif
