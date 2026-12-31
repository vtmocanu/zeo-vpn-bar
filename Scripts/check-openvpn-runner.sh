#!/bin/bash
# Proves on a built OpenVPN runner that the library's own macOS tunnel code and
# the commands it would run are not in it: the helper makes the interface, the
# routes and the DNS settings, and the runner only gets a descriptor. It also
# starts no other program.
#
# Usage: check-openvpn-runner.sh /path/to/OpenVPNRunner
set -euo pipefail

fail() {
    printf 'error: check-openvpn-runner: %s\n' "$1" >&2
    exit 1
}

runner="${1:?usage: check-openvpn-runner.sh /path/to/OpenVPNRunner}"
[[ -x "$runner" ]] || fail "no program at $runner"

work="$(mktemp -d "${TMPDIR:-/tmp}/check-openvpn-runner.XXXXXX")"
trap 'rm -rf "$work"' EXIT

for arch in $(lipo -archs "$runner"); do
    xcrun nm -arch "$arch" "$runner" | xcrun c++filt >"$work/symbols"
    xcrun nm -u -arch "$arch" "$runner" >"$work/imports"
    lipo "$runner" -thin "$arch" -output "$work/thin" 2>/dev/null || cp "$runner" "$work/thin"
    strings -a - "$work/thin" >"$work/strings"
    # The searches themselves must work: these are always in the program.
    grep -q 'openvpn::TunBuilderClient::' "$work/symbols" || fail "$arch has no readable symbols"
    grep -q '_recv$' "$work/imports" || fail "$arch has no readable imports"
    grep -q 'the server asks for all traffic' "$work/strings" || fail "$arch has no readable text"
    ! grep 'openvpn::TunMac::' "$work/symbols" >&2 || fail "$arch contains the library's macOS tunnel code"
    ! grep -E '/sbin/(route|ifconfig)|networksetup|scutil|ipconfig' "$work/strings" >&2 \
        || fail "$arch contains a command that changes the network"
    ! grep -E '_(fork|vfork|system|popen|execl|execle|execlp|execv|execve|execvp|execvP|posix_spawn|posix_spawnp)$' "$work/imports" >&2 \
        || fail "$arch can start another program"
    # shellcheck disable=SC2016 # the name has a dollar sign
    ! grep -F '_OBJC_CLASS_$_NSTask' "$work/imports" >&2 || fail "$arch can start another program"
done
printf 'check-openvpn-runner: %s: no tunnel code, no network command, no other program\n' "$(basename "$runner")"
