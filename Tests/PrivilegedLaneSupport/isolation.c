#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(_DARWIN_C_SOURCE) || defined(_DARWIN_UNLIMITED_GETGROUPS)
#error "isolation.c requires the actual setgroups list"
#endif

int zeovpn_lane_probe_isolation(pid_t sibling, struct zeovpn_lane_isolation_report *report) {
    if (!report || getuid() < 34000 || getuid() > 34127 || geteuid() != getuid()) {
        errno = EINVAL;
        return -1;
    }
    *report = (struct zeovpn_lane_isolation_report){0};
    report->uid = getuid(); report->effective_uid = geteuid();
    report->gid = getgid(); report->effective_gid = getegid();
    gid_t groups[2] = {0};
    report->group_count = getgroups(2, groups);
    report->group = groups[0];
    struct rlimit limit;
    if (getrlimit(RLIMIT_NPROC, &limit) != 0) return -1;
    report->process_limit = limit.rlim_cur;
    if (getrlimit(RLIMIT_CORE, &limit) != 0) return -1;
    report->core_limit = limit.rlim_cur;
    if (getrlimit(RLIMIT_FSIZE, &limit) != 0) return -1;
    report->file_size_limit = limit.rlim_cur;
    errno = 0;
    report->regain_root_errno = setuid(0) == 0 ? 0 : errno;
    /* Do not attempt a fork if an unexpected setup left root available. */
    if (getuid() == 0 || geteuid() == 0) { errno = EPERM; return -1; }
    errno = 0;
    pid_t child = fork();
    report->fork_errno = child < 0 ? errno : 0;
    if (child == 0) _exit(0);
    if (child > 0) {
        int status;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
    if (sibling > 0) {
        errno = 0;
        /* Signal zero checks permission without disturbing the sibling. */
        report->sibling_signal_errno = kill(sibling, 0) == 0 ? 0 : errno;
    }
    return 0;
}
