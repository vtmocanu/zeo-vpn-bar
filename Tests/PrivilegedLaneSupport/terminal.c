#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <sys/select.h>

/* macOS poll(2) does not support devices (its BUGS section), so a /dev/tty
 * descriptor reports POLLNVAL. select(2) does support terminals. */
int zeovpn_lane_wait_readable(int descriptor, int milliseconds) {
    if (descriptor < 0 || descriptor >= FD_SETSIZE || milliseconds < 0) { errno = EINVAL; return -1; }
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(descriptor, &readable);
    struct timeval timeout = { .tv_sec = milliseconds / 1000, .tv_usec = (milliseconds % 1000) * 1000 };
    int result = select(descriptor + 1, &readable, 0, 0, &timeout);
    if (result <= 0) return result;
    return FD_ISSET(descriptor, &readable) ? 1 : 0;
}
