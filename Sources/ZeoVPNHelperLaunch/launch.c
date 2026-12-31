#include "zeovpn_launch.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

/*
 * With either macro, getgroups reports the dynamic group membership instead
 * of the list setgroups set, and the drop check below would be meaningless.
 */
#if defined(_DARWIN_C_SOURCE) || defined(_DARWIN_UNLIMITED_GETGROUPS)
#error "launch.c must be compiled without _DARWIN_C_SOURCE and _DARWIN_UNLIMITED_GETGROUPS"
#endif

static int identity_in_range(uid_t uid, gid_t gid) {
    return uid >= ZEOVPN_ENGINE_ID_FIRST && uid <= ZEOVPN_ENGINE_ID_LAST
        && gid >= ZEOVPN_ENGINE_ID_FIRST && gid <= ZEOVPN_ENGINE_ID_LAST;
}

static int moves_valid(const struct zeovpn_descriptor_move *moves, int count) {
    if (count < 0 || count > ZEOVPN_MAXIMUM_MOVES || (count > 0 && moves == 0)) {
        return 0;
    }
    for (int i = 0; i < count; i++) {
        if (moves[i].source < 0 || moves[i].target < 3) {
            return 0;
        }
        for (int j = 0; j < i; j++) {
            if (moves[j].target == moves[i].target) {
                return 0;
            }
        }
    }
    return 1;
}

static int is_target(const struct zeovpn_descriptor_move *moves, int count, int descriptor) {
    for (int i = 0; i < count; i++) {
        if (moves[i].target == descriptor) {
            return 1;
        }
    }
    return 0;
}

/* Moves each source to its target. Every source is first duplicated above
 * the highest target, then each duplicate is placed with dup2, so no move
 * overwrites another move's source, including a source already at its own
 * target number. The duplicates are closed afterwards. Static: called in
 * process it would place descriptors over the helper's own. */
static int move_descriptors(const struct zeovpn_descriptor_move *moves, int count) {
    if (!moves_valid(moves, count)) {
        errno = EINVAL;
        return -1;
    }
    int highest = 2;
    for (int i = 0; i < count; i++) {
        if (moves[i].target > highest) {
            highest = moves[i].target;
        }
    }
    int duplicates[ZEOVPN_MAXIMUM_MOVES];
    for (int i = 0; i < count; i++) {
        duplicates[i] = fcntl(moves[i].source, F_DUPFD, highest + 1);
        if (duplicates[i] < 0) {
            return -1;
        }
    }
    for (int i = 0; i < count; i++) {
        if (dup2(duplicates[i], moves[i].target) < 0) {
            return -1;
        }
    }
    for (int i = 0; i < count; i++) {
        (void)close(duplicates[i]);
    }
    return 0;
}

/* Blocks every signal in the calling thread; the child resets its mask. */
static void block_all_signals(sigset_t *previous) {
    sigset_t all;
    (void)sigfillset(&all);
    (void)pthread_sigmask(SIG_SETMASK, &all, previous);
}

static void restore_signals(const sigset_t *previous) {
    (void)pthread_sigmask(SIG_SETMASK, previous, 0);
}

/* Every handler back to its default, then an empty mask. */
static int reset_signals(void) {
    struct sigaction action = { .sa_handler = SIG_DFL, .sa_flags = 0 };
    (void)sigemptyset(&action.sa_mask);
    for (int signal_number = 1; signal_number < NSIG; signal_number++) {
        if (signal_number == SIGKILL || signal_number == SIGSTOP) {
            continue;
        }
        if (sigaction(signal_number, &action, 0) != 0) {
            return -1;
        }
    }
    sigset_t empty;
    (void)sigemptyset(&empty);
    return sigprocmask(SIG_SETMASK, &empty, 0);
}

/*
 * One past the highest descriptor number the process can hold: the larger of
 * the current table size and the kernel's per-process ceiling, since a
 * descriptor opened before the soft limit was lowered keeps its number.
 * Computed in the parent (sysctl is not called in the child). -1 when the
 * ceiling cannot be read.
 */
static int descriptor_bound(void) {
    int ceiling = 0;
    size_t length = sizeof ceiling;
    if (sysctlbyname("kern.maxfilesperproc", &ceiling, &length, 0, 0) != 0 || ceiling <= 0) {
        return -1;
    }
    int table = getdtablesize();
    return table > ceiling ? table : ceiling;
}

/* Binds 0-2 to /dev/null, then closes every descriptor below `bound` that is
 * not a target. */
static int settle_descriptors(const struct zeovpn_descriptor_move *moves, int count, int bound) {
    int null_device = open("/dev/null", O_RDWR);
    if (null_device < 0) {
        return -1;
    }
    for (int descriptor = 0; descriptor <= 2; descriptor++) {
        if (dup2(null_device, descriptor) < 0) {
            return -1;
        }
    }
    for (int descriptor = 3; descriptor < bound; descriptor++) {
        if (!is_target(moves, count, descriptor)) {
            (void)close(descriptor);
        }
    }
    return 0;
}

/* The setup every child runs before the identity drop; returns 0 or a status. */
static int prepare_child(const struct zeovpn_descriptor_move *moves, int count, int bound) {
    if (reset_signals() != 0) {
        return ZEOVPN_CHILD_STATUS_SIGNALS;
    }
    if (chdir("/") != 0) {
        return ZEOVPN_CHILD_STATUS_DIRECTORY;
    }
    if (move_descriptors(moves, count) != 0) {
        return ZEOVPN_CHILD_STATUS_DESCRIPTORS;
    }
    if (settle_descriptors(moves, count, bound) != 0) {
        return ZEOVPN_CHILD_STATUS_STANDARD_STREAMS;
    }
    return 0;
}

static int set_limit(int resource, rlim_t value) {
    struct rlimit limit = { .rlim_cur = value, .rlim_max = value };
    return setrlimit(resource, &limit);
}

/* The limits, then the drop to one UID, one GID and a single group, then the
 * check that it held. Returns 0 or a status. */
static int drop_identity(uid_t uid, gid_t gid) {
    if (set_limit(RLIMIT_CORE, 0) != 0 || set_limit(RLIMIT_FSIZE, 0) != 0 || set_limit(RLIMIT_NPROC, 1) != 0) {
        return ZEOVPN_CHILD_STATUS_LIMITS;
    }
    if (!identity_in_range(uid, gid)) {
        return ZEOVPN_CHILD_STATUS_IDENTITY_RANGE;
    }
    if (setgroups(1, &gid) != 0) {
        return ZEOVPN_CHILD_STATUS_GROUPS;
    }
    if (setgid(gid) != 0) {
        return ZEOVPN_CHILD_STATUS_GROUP_ID;
    }
    if (setuid(uid) != 0) {
        return ZEOVPN_CHILD_STATUS_USER_ID;
    }
    gid_t groups[2];
    if (getgroups(2, groups) != 1 || groups[0] != gid) {
        return ZEOVPN_CHILD_STATUS_DROP_CHECK;
    }
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) {
        return ZEOVPN_CHILD_STATUS_DROP_CHECK;
    }
    if (setuid(0) == 0) {
        return ZEOVPN_CHILD_STATUS_DROP_CHECK;
    }
    return 0;
}

/* The runner's move table, shared by the launch and its probe. Returns the
 * number of moves, or -1 for an invalid request. */
static int tunnel_moves(const struct zeovpn_tunnel_launch *launch, struct zeovpn_descriptor_move *moves) {
    if (launch == 0 || launch->executable_path == 0 || launch->argument_zero == 0 || launch->mode_argument == 0
        || !identity_in_range(launch->uid, launch->gid)
        || (launch->identity_descriptor >= 0 && launch->channel_descriptor >= 0)) {
        return -1;
    }
    moves[0] = (struct zeovpn_descriptor_move){ launch->socket_descriptor, ZEOVPN_RUNNER_SOCKET_DESCRIPTOR };
    moves[1] = (struct zeovpn_descriptor_move){ launch->tunnel_descriptor, ZEOVPN_RUNNER_TUNNEL_DESCRIPTOR };
    int count = 2;
    if (launch->identity_descriptor >= 0) {
        moves[count++] = (struct zeovpn_descriptor_move){ launch->identity_descriptor, ZEOVPN_RUNNER_IDENTITY_DESCRIPTOR };
    }
    if (launch->channel_descriptor >= 0) {
        moves[count++] = (struct zeovpn_descriptor_move){ launch->channel_descriptor, ZEOVPN_RUNNER_CHANNEL_DESCRIPTOR };
    }
    return moves_valid(moves, count) ? count : -1;
}

pid_t zeovpn_launch_tunnel(const struct zeovpn_tunnel_launch *launch) {
    struct zeovpn_descriptor_move moves[ZEOVPN_MAXIMUM_MOVES];
    int count = tunnel_moves(launch, moves);
    int bound = descriptor_bound();
    if (count < 0 || bound < 0) {
        errno = EINVAL;
        return -1;
    }
    char *const arguments[] = { (char *)launch->argument_zero, (char *)launch->mode_argument, 0 };
    char *const environment[] = { 0 };

    sigset_t previous;
    block_all_signals(&previous);
    pid_t child = fork();
    if (child != 0) {
        int saved = errno;
        restore_signals(&previous);
        errno = saved;
        return child;
    }
    int status = prepare_child(moves, count, bound);
    if (status == 0) {
        status = drop_identity(launch->uid, launch->gid);
    }
    if (status == 0) {
        (void)execve(launch->executable_path, arguments, environment);
        status = ZEOVPN_CHILD_STATUS_PROGRAM_LOAD;
    }
    _exit(status);
}

pid_t zeovpn_launch_sweeper(uid_t uid, gid_t gid) {
    int bound = descriptor_bound();
    if (!identity_in_range(uid, gid) || bound < 0) {
        errno = EINVAL;
        return -1;
    }
    sigset_t previous;
    block_all_signals(&previous);
    pid_t child = fork();
    if (child != 0) {
        int saved = errno;
        restore_signals(&previous);
        errno = saved;
        return child;
    }
    int status = prepare_child(0, 0, bound);
    if (status == 0) {
        status = drop_identity(uid, gid);
    }
    if (status == 0) {
        /* Re-checked immediately before the call: signalling every process
         * is only safe as exactly the engine identity. */
        if (!identity_in_range(uid, gid) || getuid() != uid || geteuid() != uid) {
            status = ZEOVPN_CHILD_STATUS_DROP_CHECK;
        } else if (kill(-1, SIGKILL) != 0 && errno != ESRCH) {
            status = ZEOVPN_CHILD_STATUS_SWEEP;
        }
    }
    _exit(status);
}

/* Steps the probe reports; 0 is success. */
enum {
    PROBE_SETUP = 1,
    PROBE_TARGET = 2,
    PROBE_STANDARD_STREAM = 3,
    PROBE_EXTRA_DESCRIPTOR = 4,
    PROBE_DIRECTORY = 5,
    PROBE_SIGNAL_MASK = 6,
    PROBE_SIGNAL_ACTION = 7,
};

static int same_file(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/*
 * Runs the child setup with `moves` and checks the result against
 * `expected`, a layout the caller states independently of the move table.
 * The check scans descriptors up to the kernel ceiling it reads itself, not
 * up to the setup's own bound, so neither can hide the other's mistake.
 */
static pid_t probe(
    const struct zeovpn_descriptor_move *moves,
    int count,
    const struct zeovpn_descriptor_move *layout,
    int layout_count
) {
    int bound = descriptor_bound();
    int ceiling = 0;
    size_t length = sizeof ceiling;
    if (!moves_valid(moves, count) || !moves_valid(layout, layout_count) || bound < 0
        || sysctlbyname("kern.maxfilesperproc", &ceiling, &length, 0, 0) != 0 || ceiling <= 0) {
        errno = EINVAL;
        return -1;
    }
    int scan_limit = getdtablesize() > ceiling ? getdtablesize() : ceiling;
    struct stat expected[ZEOVPN_MAXIMUM_MOVES];
    for (int i = 0; i < layout_count; i++) {
        if (fstat(layout[i].source, &expected[i]) != 0) {
            return -1;
        }
    }
    struct stat null_device;
    struct stat root;
    if (stat("/dev/null", &null_device) != 0 || stat("/", &root) != 0) {
        return -1;
    }

    sigset_t previous;
    block_all_signals(&previous);
    pid_t child = fork();
    if (child != 0) {
        int saved = errno;
        restore_signals(&previous);
        errno = saved;
        return child;
    }
    if (prepare_child(moves, count, bound) != 0) {
        _exit(PROBE_SETUP);
    }
    struct stat found;
    for (int i = 0; i < layout_count; i++) {
        if (fstat(layout[i].target, &found) != 0 || !same_file(&found, &expected[i])) {
            _exit(PROBE_TARGET);
        }
    }
    for (int descriptor = 0; descriptor <= 2; descriptor++) {
        if (fstat(descriptor, &found) != 0 || !same_file(&found, &null_device)) {
            _exit(PROBE_STANDARD_STREAM);
        }
    }
    for (int descriptor = 3; descriptor < scan_limit; descriptor++) {
        if (!is_target(layout, layout_count, descriptor) && fcntl(descriptor, F_GETFD) != -1) {
            _exit(PROBE_EXTRA_DESCRIPTOR);
        }
    }
    if (stat(".", &found) != 0 || !same_file(&found, &root)) {
        _exit(PROBE_DIRECTORY);
    }
    sigset_t mask;
    if (sigprocmask(SIG_SETMASK, 0, &mask) != 0) {
        _exit(PROBE_SIGNAL_MASK);
    }
    for (int signal_number = 1; signal_number < NSIG; signal_number++) {
        if (sigismember(&mask, signal_number)) {
            _exit(PROBE_SIGNAL_MASK);
        }
    }
    for (int signal_number = 1; signal_number < NSIG; signal_number++) {
        if (signal_number == SIGKILL || signal_number == SIGSTOP) {
            continue;
        }
        struct sigaction action;
        if (sigaction(signal_number, 0, &action) != 0 || action.sa_handler != SIG_DFL) {
            _exit(PROBE_SIGNAL_ACTION);
        }
    }
    _exit(0);
}

pid_t zeovpn_probe_child_setup(const struct zeovpn_descriptor_move *moves, int count) {
    return probe(moves, count, moves, count);
}

pid_t zeovpn_probe_tunnel_setup(const struct zeovpn_tunnel_launch *launch) {
    struct zeovpn_descriptor_move moves[ZEOVPN_MAXIMUM_MOVES];
    int count = tunnel_moves(launch, moves);
    if (count < 0) {
        errno = EINVAL;
        return -1;
    }
    /* The runner contract, stated apart from the table under test. */
    struct zeovpn_descriptor_move layout[ZEOVPN_MAXIMUM_MOVES] = {
        { launch->socket_descriptor, 3 },
        { launch->tunnel_descriptor, 4 },
        { launch->identity_descriptor, 5 },
    };
    int layout_count = launch->identity_descriptor >= 0 ? 3 : 2;
    if (launch->channel_descriptor >= 0) {
        layout[2] = (struct zeovpn_descriptor_move){ launch->channel_descriptor, 6 };
        layout_count = 3;
    }
    return probe(moves, count, layout, layout_count);
}
