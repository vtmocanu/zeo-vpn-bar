#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <util.h>

/* Single-threaded desktop fixture: the monitor owns the PTY foreground while
 * the command can run in a distinct background group, as with a sudo PTY. */
struct reader_identity { pid_t pid; int foreground; };

enum scenario { foreground, background, cancelled, end_of_input, acknowledged, background_acknowledged, no_terminal, progress_control, typed_ahead };

static const char prompt_event[] = "\"event\":\"waitingForInput\"";

static double now(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) abort();
    return value.tv_sec + value.tv_nsec / 1000000000.0;
}

static void monitor(const char *lane, enum scenario mode, int master, int slave, int output[2], int identity[2]) {
    close(master); close(output[0]); close(identity[0]);
    if (setsid() < 0 || ioctl(slave, TIOCSCTTY, 0) < 0 || tcsetpgrp(slave, getpgrp()) < 0) _exit(90);
    pid_t child = fork();
    if (child < 0) _exit(91);
    if (child == 0) {
        if ((mode == background || mode == background_acknowledged) && setpgid(0, 0)) _exit(92);
        struct reader_identity actual = { getpid(), tcgetpgrp(slave) == getpgrp() };
        if (write(identity[1], &actual, sizeof(actual)) != sizeof(actual)) _exit(93);
        close(identity[1]);
        int input = mode == no_terminal ? open("/dev/null", O_RDONLY) : slave;
        if (input < 0 || dup2(input, STDIN_FILENO) < 0 || dup2(output[1], STDOUT_FILENO) < 0 || dup2(output[1], STDERR_FILENO) < 0) _exit(94);
        if (input != slave) close(input);
        close(slave); close(output[1]);
        const char *choice = mode == cancelled ? "cancelled" : mode == acknowledged || mode == background_acknowledged || mode == no_terminal ? "acknowledged" : "interactive";
        if (mode == progress_control) execl(lane, lane, "--network-spike-progress-control", (char *)NULL);
        else execl(lane, lane, "--network-spike-prompt-control", choice, (char *)NULL);
        _exit(95);
    }
    close(slave); close(output[1]); close(identity[1]);
    int status;
    while (waitpid(child, &status, 0) < 0) { if (errno != EINTR) _exit(96); }
    _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 97);
}

/* Reads the lane's output until its prompt event, so an answer is typed only
 * after the lane discards input typed ahead of the prompt. The event follows
 * that discard. Returns 0 at the end of the output, a full buffer or the
 * deadline. */
static int await_prompt(int output, char *buffer, size_t size, size_t *count, double deadline) {
    while (now() < deadline) {
        ssize_t n = read(output, buffer + *count, size - 1 - *count);
        if (n > 0) {
            *count += (size_t)n;
            buffer[*count] = 0;
            if (strstr(buffer, prompt_event)) return 1;
            if (*count == size - 1) return 0;
            continue;
        }
        if (n == 0 || (errno != EAGAIN && errno != EINTR)) return 0;
        struct pollfd input = { output, POLLIN, 0 };
        (void)poll(&input, 1, 20);
    }
    return 0;
}

static int run(const char *lane, enum scenario mode, int expected, const char *required, int expects_prompt) {
    int master, slave, output[2], identity[2];
    if (openpty(&master, &slave, NULL, NULL, NULL) || pipe(output) || pipe(identity)) return 1;
    /* Typed before the lane exists, so it is queued ahead of the prompt: a
     * stop that must be discarded, or it would answer the prompt itself. */
    if (mode == typed_ahead && write(master, "s\n", 2) != 2) return 1;
    pid_t owner = fork();
    if (owner < 0) return 1;
    if (owner == 0) monitor(lane, mode, master, slave, output, identity);
    close(slave); close(output[1]); close(identity[1]);
    struct reader_identity reader = { 0, 0 };
    struct pollfd ready = { identity[0], POLLIN, 0 };
    int failed = poll(&ready, 1, 5000) != 1 || read(identity[0], &reader, sizeof(reader)) != sizeof(reader);
    int expected_foreground = mode != background && mode != background_acknowledged;
    if (!failed && (reader.pid <= 0 || reader.foreground != expected_foreground)) failed = 1;
    close(identity[0]);
    int flags = fcntl(output[0], F_GETFL);
    if (flags < 0 || fcntl(output[0], F_SETFL, flags | O_NONBLOCK)) failed = 1;
    char buffer[32768]; size_t count = 0;
    int status = 0, reaped = 0;
    if (!failed && mode == background) {
        /* Never prompted: the lane refuses a background group even with an
         * answer waiting. */
        if (write(master, "r\n", 2) != 2) failed = 1;
    } else if (!failed && (mode == foreground || mode == typed_ahead)) {
        if (!await_prompt(output[0], buffer, sizeof(buffer), &count, now() + 5) || write(master, "r\n", 2) != 2) failed = 1;
    } else if (!failed && mode == end_of_input) {
        const unsigned char eof = 4;
        if (!await_prompt(output[0], buffer, sizeof(buffer), &count, now() + 5) || write(master, &eof, 1) != 1) failed = 1;
    }
    double deadline = now() + 5;
    while (!failed && now() < deadline) {
        ssize_t n = read(output[0], buffer + count, sizeof(buffer) - 1 - count);
        if (n > 0) count += (size_t)n;
        else if (n < 0 && errno != EAGAIN && errno != EINTR) { failed = 1; break; }
        if (count == sizeof(buffer) - 1) { failed = 1; break; }
        pid_t result = waitpid(owner, &status, WNOHANG);
        if (result == owner) { reaped = 1; break; }
        if (result < 0 && errno != EINTR) { failed = 1; break; }
        struct pollfd input = { output[0], POLLIN, 0 };
        (void)poll(&input, 1, 20);
    }
    if (!reaped) {
        failed = 1;
        if (reader.pid > 0) kill(reader.pid, SIGKILL);
        double reap_deadline = now() + 2;
        while (now() < reap_deadline) {
            if (waitpid(owner, &status, WNOHANG) == owner) { reaped = 1; break; }
            usleep(1000);
        }
        if (!reaped) { kill(owner, SIGKILL); while (waitpid(owner, &status, 0) < 0 && errno == EINTR) {} }
    }
    for (;;) {
        ssize_t n = read(output[0], buffer + count, sizeof(buffer) - 1 - count);
        if (n <= 0) break;
        count += (size_t)n;
        if (count == sizeof(buffer) - 1) break;
    }
    buffer[count] = 0;
    close(output[0]); close(master);
    int prompted = strstr(buffer, "\"event\":\"waitingForInput\"") != NULL;
    if (failed || !WIFEXITED(status) || WEXITSTATUS(status) != expected || !strstr(buffer, required) || prompted != expects_prompt ||
        (mode == progress_control && (!strstr(buffer, "closed-pipe-progress-returned-flags-restored") ||
            !strstr(buffer, "empty-blocking-pipe-event-delivered-mode-preserved") ||
            !strstr(buffer, "empty-nonblocking-pipe-event-delivered-mode-preserved")))) {
        fprintf(stderr, "FAIL: native PTY scenario=%d bounded=%d status=%d prompt=%d\n%s\n", mode, !failed, WIFEXITED(status) ? WEXITSTATUS(status) : -1, prompted, buffer);
        return 1;
    }
    printf("PASS: native PTY scenario=%d foreground=%d exit=%d\n", mode, reader.foreground, expected);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2 || getuid() == 0 || geteuid() == 0) return 64;
    if (run(argv[1], progress_control, 0, "full-open-pipe-cleanup-continued-flags-restored", 0) ||
        run(argv[1], background, 77, "\"reason\":\"backgroundTerminal\"", 0) ||
        run(argv[1], foreground, 0, "\"reason\":\"preflight-returned\"", 1) ||
        run(argv[1], typed_ahead, 0, "\"reason\":\"preflight-returned\"", 1) ||
        run(argv[1], cancelled, 130, "\"reason\":\"interrupted-owned-resource-cleanup-complete\"", 0) ||
        run(argv[1], end_of_input, 70, "RootNetworkSpikeFailure.worker", 1) ||
        run(argv[1], acknowledged, 0, "\"event\":\"preflightConfirmed\"", 0) ||
        run(argv[1], background_acknowledged, 0, "\"event\":\"preflightConfirmed\"", 0) ||
        run(argv[1], no_terminal, 0, "\"event\":\"preflightConfirmed\"", 0)) return 1;
    puts("PASS: native terminal preflight controls without root or network operations");
    return 0;
}
