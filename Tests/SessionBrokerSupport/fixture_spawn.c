#include "SessionBrokerSupport.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sysctl.h>
#include <unistd.h>

#if defined(_DARWIN_C_SOURCE) || defined(_DARWIN_UNLIMITED_GETGROUPS)
#error "fixture_spawn.c requires the actual setgroups list"
#endif

/* Moves a caller descriptor above the standard three, close-on-exec, so the
 * child's dup2 onto 0-2 can never clobber another source. */
static int lifted(int descriptor) {
    return descriptor < 0 ? -1 : fcntl(descriptor, F_DUPFD_CLOEXEC, 3);
}

/* Puts the calling child into its own group. macOS can refuse this with EPERM
 * while the parent does the same for this child, so it is tried again for up
 * to a tenth of a second. Async-signal-safe. */
static int own_group(void) {
    for (int attempt = 0; attempt < 100; ++attempt) {
        if (setpgid(0, 0) == 0) return 0;
        if (errno != EPERM) return -1;
        struct timeval pause = { .tv_sec = 0, .tv_usec = 1000 };
        (void)select(0, 0, 0, 0, &pause);
    }
    return -1;
}

pid_t zeovpn_broker_spawn_fixture(const char *path, const char *state_directory, uid_t uid, gid_t gid,
                                  int input, int output, int error) {
    int root = getuid() == 0 && geteuid() == 0;
    if (!path || path[0] != '/' || !state_directory || state_directory[0] != '/'
        || strnlen(state_directory, 1024) >= 1024 || uid < 500 || gid == 0 || (uid >= 34000 && uid <= 34127)
        || (!root && (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid))) {
        errno = EINVAL;
        return -1;
    }
    int bound = 0;
    size_t size = sizeof(bound);
    if (sysctlbyname("kern.maxfilesperproc", &bound, &size, 0, 0) != 0 || bound <= 0) return -1;
    if (getdtablesize() > bound) bound = getdtablesize();
    int sources[3] = { lifted(input), lifted(output), lifted(error) };
    if (sources[0] < 0 || sources[1] < 0 || sources[2] < 0) {
        int saved = errno;
        for (int index = 0; index < 3; ++index) if (sources[index] >= 0) close(sources[index]);
        errno = saved == 0 ? EBADF : saved;
        return -1;
    }
    char *const arguments[] = {
        "ZeoVPNPrivilegedGatewayFixture", "--serve-live", (char *)state_directory, "--stop-on-eof", "--push-dns", "--answer-dns", 0,
    };
    char *const environment[] = {0};
    sigset_t previous, all;
    sigfillset(&all);
    int signal_error = pthread_sigmask(SIG_SETMASK, &all, &previous);
    if (signal_error) {
        for (int index = 0; index < 3; ++index) close(sources[index]);
        errno = signal_error;
        return -1;
    }
    pid_t child = fork();
    if (child != 0) {
        int saved = errno;
        /* Both sides set the group, so a signal sent right after the return
         * already reaches it. */
        if (child > 0) (void)setpgid(child, child);
        pthread_sigmask(SIG_SETMASK, &previous, 0);
        for (int index = 0; index < 3; ++index) close(sources[index]);
        errno = saved;
        return child;
    }
    /* Only async-signal-safe calls from here to exec. */
    if (own_group() != 0) _exit(200);
    struct sigaction action = { .sa_handler = SIG_DFL, .sa_flags = 0 };
    sigemptyset(&action.sa_mask);
    for (int number = 1; number < NSIG; ++number) {
        if (number != SIGKILL && number != SIGSTOP && sigaction(number, &action, 0) != 0) _exit(201);
    }
    sigset_t empty;
    sigemptyset(&empty);
    if (sigprocmask(SIG_SETMASK, &empty, 0) != 0 || chdir("/") != 0) _exit(202);
    for (int index = 0; index < 3; ++index) {
        if (dup2(sources[index], index) < 0) _exit(203);
    }
    for (int descriptor = 3; descriptor < bound; ++descriptor) close(descriptor);
    struct rlimit no_core = { .rlim_cur = 0, .rlim_max = 0 };
    if (setrlimit(RLIMIT_CORE, &no_core) != 0) _exit(204);
    if (root) {
        if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0) _exit(205);
        gid_t groups[2];
        if (getgroups(2, groups) != 1 || groups[0] != gid) _exit(206);
    }
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) _exit(206);
    if (setuid(0) == 0) _exit(206);
    execve(path, arguments, environment);
    _exit(207);
}
