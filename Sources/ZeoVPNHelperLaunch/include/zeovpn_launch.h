#ifndef ZEOVPN_LAUNCH_H
#define ZEOVPN_LAUNCH_H

#include <sys/types.h>

/*
 * The helper's launch shim. It starts the tunnel runner, and the identity
 * sweeper, with the privilege drop done between process creation and program
 * load, so root never runs runner code. The child uses only direct system-call
 * wrappers: no allocation and no locks.
 */

/* The reserved engine identity range. Both calls refuse any UID or GID outside
 * it, in the parent and again in the child. */
enum {
    ZEOVPN_ENGINE_ID_FIRST = 34000,
    ZEOVPN_ENGINE_ID_LAST = 34127,
};

/* Descriptor numbers the runner inherits (EngineRunnerProtocolContract). */
enum {
    ZEOVPN_RUNNER_SOCKET_DESCRIPTOR = 3,
    ZEOVPN_RUNNER_TUNNEL_DESCRIPTOR = 4,
    ZEOVPN_RUNNER_IDENTITY_DESCRIPTOR = 5,
    ZEOVPN_RUNNER_CHANNEL_DESCRIPTOR = 6,
};

/* Fixed exit statuses of a child that failed before loading the runner, or a
 * sweeper that failed. A sweeper that completed exits 0. */
enum {
    ZEOVPN_CHILD_STATUS_SIGNALS = 200,
    ZEOVPN_CHILD_STATUS_DIRECTORY = 201,
    ZEOVPN_CHILD_STATUS_DESCRIPTORS = 202,
    ZEOVPN_CHILD_STATUS_STANDARD_STREAMS = 203,
    ZEOVPN_CHILD_STATUS_LIMITS = 204,
    ZEOVPN_CHILD_STATUS_IDENTITY_RANGE = 205,
    ZEOVPN_CHILD_STATUS_GROUPS = 206,
    ZEOVPN_CHILD_STATUS_GROUP_ID = 207,
    ZEOVPN_CHILD_STATUS_USER_ID = 208,
    ZEOVPN_CHILD_STATUS_DROP_CHECK = 209,
    ZEOVPN_CHILD_STATUS_PROGRAM_LOAD = 210,
    ZEOVPN_CHILD_STATUS_SWEEP = 211,
};

/* One descriptor to place at a fixed number in the child. */
struct zeovpn_descriptor_move {
    int source;
    int target;
};

/* At most this many moves per child. */
enum { ZEOVPN_MAXIMUM_MOVES = 4 };

struct zeovpn_tunnel_launch {
    /* The verified staged copy, an absolute path. */
    const char *executable_path;
    /* The fixed arguments: the executable name and the mode. */
    const char *argument_zero;
    const char *mode_argument;
    uid_t uid;
    gid_t gid;
    int socket_descriptor;
    int tunnel_descriptor;
    /* -1 when the engine has no client identity. */
    int identity_descriptor;
    /* The runner's end of its channel to the app, or -1. Never together with
     * an identity descriptor. */
    int channel_descriptor;
};

/*
 * Starts the tunnel runner. The child resets its signal mask and
 * dispositions, changes to "/", places the socket, tunnel and optional
 * identity or channel descriptors at the fixed numbers (each source first duplicated
 * above the highest target, so no move overwrites another's source), binds
 * 0-2 to /dev/null, closes every other descriptor below the larger of the
 * table size and the kernel's per-process ceiling, sets RLIMIT_CORE and
 * RLIMIT_FSIZE to 0 and RLIMIT_NPROC to 1, sets the single group, the GID
 * and the UID, checks the drop, and loads the runner with an empty
 * environment. Any failure ends the child with its fixed status. Returns the
 * child's process ID, or -1 with errno set (EINVAL for an invalid request).
 */
pid_t zeovpn_launch_tunnel(const struct zeovpn_tunnel_launch *launch);

/*
 * Starts a sweeper for one engine identity: the same drop without loading a
 * program, a check that the real and effective UIDs both equal the target
 * immediately before the call, then kill(-1, SIGKILL), which reaches every
 * other process of that UID and nothing else. Returns the sweeper's process
 * ID, or -1 with errno set (EINVAL for an identity outside the range).
 */
pid_t zeovpn_launch_sweeper(uid_t uid, gid_t gid);

/*
 * Test probes for the child's setup. The child runs exactly the setup a
 * runner child runs before the identity drop (signals, directory, the moves,
 * standard streams, closing the rest), then checks the result and exits: 0
 * when each target refers to its source's file, 0-2 are /dev/null, no other
 * descriptor is open, the directory is "/", the signal mask is empty and
 * every signal but SIGKILL and SIGSTOP has its default action; otherwise a
 * nonzero step number. They never drop privileges and never load a program.
 * Invalid moves (a negative number, a target below 3, a repeated target,
 * more than ZEOVPN_MAXIMUM_MOVES, a negative count, no moves array) are
 * refused before any child exists: -1 with errno EINVAL.
 *
 * zeovpn_probe_child_setup takes arbitrary moves; zeovpn_probe_tunnel_setup
 * builds them from a launch request with the same table
 * zeovpn_launch_tunnel uses, and checks the result against descriptors 3, 4,
 * 5 and 6 stated separately. The check scans up to the kernel's per-process
 * descriptor ceiling, read by the probe itself.
 */
pid_t zeovpn_probe_child_setup(const struct zeovpn_descriptor_move *moves, int count);
pid_t zeovpn_probe_tunnel_setup(const struct zeovpn_tunnel_launch *launch);

#endif
