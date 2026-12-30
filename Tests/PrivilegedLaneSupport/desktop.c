#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#if defined(_DARWIN_C_SOURCE) || defined(_DARWIN_UNLIMITED_GETGROUPS)
#error "desktop.c requires the actual setgroups list"
#endif

static pid_t spawn_desktop(const char *path, uid_t uid, gid_t gid, int channel,
                          char *name, char *role, int root_helper) {
    int root = getuid() == 0 && geteuid() == 0;
    if (root_helper && (!root || getgid() != 0 || getegid() != 0)) { errno = EPERM; return -1; }
    if (!path || path[0] != '/' || channel < 0 || (!root_helper && (uid < 500 || gid == 0
        || (uid >= 34000 && uid <= 34127)
        || (!root && (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid))))) {
        errno = EINVAL;
        return -1;
    }
    int bound = 0;
    size_t size = sizeof(bound);
    if (sysctlbyname("kern.maxfilesperproc", &bound, &size, 0, 0) != 0 || bound <= 0) return -1;
    if (getdtablesize() > bound) bound = getdtablesize();
    int source = fcntl(channel, F_DUPFD_CLOEXEC, 6);
    if (source < 0) return -1;
    int cache_query = !strcmp(role, "--network-spike-dscacheutil");
    char *const lane_arguments[] = {name, role, 0};
    char *const cache_arguments[] = {"dscacheutil", "-q", "host", "-a", "name", name, 0};
    char *const *arguments = cache_query ? cache_arguments : lane_arguments;
    char *const environment[] = {0};
    sigset_t previous, all;
    sigfillset(&all);
    int signal_error = pthread_sigmask(SIG_SETMASK, &all, &previous);
    if (signal_error) { close(source); errno = signal_error; return -1; }
    pid_t child = fork();
    if (child != 0) {
        int saved = errno;
        pthread_sigmask(SIG_SETMASK, &previous, 0);
        close(source);
        errno = saved;
        return child;
    }
    if (root_helper && setsid() < 0) _exit(208);
    struct sigaction action = { .sa_handler = SIG_DFL, .sa_flags = 0 };
    sigemptyset(&action.sa_mask);
    for (int number = 1; number < NSIG; ++number) {
        if (number != SIGKILL && number != SIGSTOP && sigaction(number, &action, 0) != 0) _exit(200);
    }
    sigset_t empty;
    sigemptyset(&empty);
    if (sigprocmask(SIG_SETMASK, &empty, 0) != 0 || chdir("/") != 0) _exit(201);
    if (dup2(source, 3) < 0) _exit(202);
    int null_fd = open("/dev/null", O_RDWR);
    if (null_fd < 0) _exit(203);
    for (int descriptor = 0; descriptor < 3; ++descriptor) {
        if (dup2(null_fd, descriptor) < 0) _exit(203);
    }
    if (cache_query) { if (dup2(3, STDOUT_FILENO) < 0) _exit(203); close(3); }
    for (int descriptor = 4; descriptor < bound; ++descriptor) close(descriptor);
    struct rlimit no_core = { .rlim_cur = 0, .rlim_max = 0 };
    if (setrlimit(RLIMIT_CORE, &no_core) != 0) _exit(204);
    if (root) {
        if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0) _exit(205);
        gid_t groups[2];
        if (getgroups(2, groups) != 1 || groups[0] != gid) _exit(206);
    }
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) _exit(206);
    if (!root_helper && setuid(0) == 0) _exit(206);
    execve(path, arguments, environment);
    _exit(207);
}

pid_t zeovpn_lane_spawn_desktop_fixture(const char *path, uid_t uid, gid_t gid, int channel) {
    return spawn_desktop(path, uid, gid, channel, "ZeoVPNPrivilegedGatewayFixture", "--serve", 0);
}

pid_t zeovpn_lane_spawn_desktop_auth_agent(const char *path, uid_t uid, gid_t gid, int channel) {
    return spawn_desktop(path, uid, gid, channel, "ZeoVPNPrivilegedLane", "--auth-agent", 0);
}

pid_t zeovpn_lane_spawn_desktop_route_probe(const char *path, uid_t uid, gid_t gid, int channel) {
    return spawn_desktop(path, uid, gid, channel, "ZeoVPNPrivilegedGatewayFixture", "--route-probe", 0);
}

pid_t zeovpn_lane_spawn_root_helper(const char *path, int channel) {
    return spawn_desktop(path, 0, 0, channel, "ZeoVPNPrivilegedLane", "--helper-kill-driver", 1);
}

pid_t zeovpn_lane_spawn_root_network_spike(const char *path, int channel) {
    return spawn_desktop(path, 0, 0, channel, "ZeoVPNPrivilegedLane", "--network-spike-worker", 1);
}

pid_t zeovpn_lane_spawn_desktop_network_lookup(const char *path, uid_t uid, gid_t gid, int channel) {
    return spawn_desktop(path, uid, gid, channel, "ZeoVPNPrivilegedLane", "--network-spike-client", 0);
}

pid_t zeovpn_lane_spawn_desktop_bound_check(const char *path, uid_t uid, gid_t gid, int channel) {
    return spawn_desktop(path, uid, gid, channel, "ZeoVPNPrivilegedLane", "--bound-check-client", 0);
}

pid_t zeovpn_lane_spawn_desktop_live_agent(const char *path, uid_t uid, gid_t gid, int channel) {
    return spawn_desktop(path, uid, gid, channel, "ZeoVPNPrivilegedLane", "--live-agent", 0);
}

/* The tool itself is the owned desktop lookup child, so terminating that
 * client cannot leave a nested dscacheutil process behind. */
pid_t zeovpn_lane_spawn_desktop_dscacheutil(const char *name, uid_t uid, gid_t gid, int output) {
    if (!name || !*name || name[0] == '-' || strnlen(name, 256) >= 256) { errno = EINVAL; return -1; }
    for (const char *p = name; *p; ++p) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-' || *p == '.')) { errno = EINVAL; return -1; }
    }
    return spawn_desktop("/usr/bin/dscacheutil", uid, gid, output, (char *)name, "--network-spike-dscacheutil", 0);
}
