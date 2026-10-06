#include "PrivilegedLaneSupport.h"
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int zeovpn_lane_root_parent(int descriptor) {
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; return -1; }
    uid_t uid;
    gid_t gid;
    pid_t pid = 0;
    socklen_t length = sizeof(pid);
    if (getpeereid(descriptor, &uid, &gid) != 0 ||
        getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) != 0) return -1;
    if (length != sizeof(pid) || uid != 0 || gid != 0 || pid <= 1 || pid != getppid()) {
        errno = EPERM;
        return -1;
    }
    return 0;
}
