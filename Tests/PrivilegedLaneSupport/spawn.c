#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>

pid_t zeovpn_lane_spawn_tunnel(const char *path, int channel, int tunnel, int identity) {
    if (!path || path[0] != '/' || channel < 0 || tunnel < 0 || identity < -1 || geteuid() == 0) {
        errno = EINVAL;
        return -1;
    }
    int originals[3] = {channel, tunnel, identity};
    int descriptors[3] = {-1, -1, -1};
    int count = identity >= 0 ? 3 : 2;
    int result = 0;
    pid_t child = -1;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    for (int i = 0; i < count; ++i) {
        descriptors[i] = fcntl(originals[i], F_DUPFD_CLOEXEC, 6);
        if (descriptors[i] < 0) { result = errno; goto close_descriptors; }
    }
    result = posix_spawn_file_actions_init(&actions);
    if (result) goto close_descriptors;
    result = posix_spawnattr_init(&attributes);
    if (result) goto destroy_actions;
    for (int i = 0; i < 3 && !result; ++i)
        result = posix_spawn_file_actions_addopen(&actions, i, "/dev/null", O_RDWR, 0);
    for (int i = 0; i < count && !result; ++i) {
        result = posix_spawn_file_actions_adddup2(&actions, descriptors[i], 3 + i);
        if (!result) result = posix_spawn_file_actions_addinherit_np(&actions, 3 + i);
    }
    sigset_t mask, defaults;
    sigemptyset(&mask);
    sigfillset(&defaults);
    sigdelset(&defaults, SIGKILL);
    sigdelset(&defaults, SIGSTOP);
    if (!result) result = posix_spawnattr_setsigmask(&attributes, &mask);
    if (!result) result = posix_spawnattr_setsigdefault(&attributes, &defaults);
    if (!result) result = posix_spawnattr_setflags(&attributes,
        POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    char *const arguments[] = {"io.github.vtmocanu.zeo-vpn-bar.openconnect-runner", "tunnel", 0};
    char *const environment[] = {0};
    if (!result) result = posix_spawn(&child, path, &actions, &attributes, arguments, environment);
    posix_spawnattr_destroy(&attributes);
destroy_actions:
    posix_spawn_file_actions_destroy(&actions);
close_descriptors:
    for (int i = 0; i < count; ++i) if (descriptors[i] >= 0) close(descriptors[i]);
    if (result) { errno = result; return -1; }
    return child;
}
