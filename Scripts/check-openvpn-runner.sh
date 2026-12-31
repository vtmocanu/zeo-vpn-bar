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

# Fails when a line of the file matches, and also when the search itself fails.
refuse() {
    local file="$1" pattern="$2" message="$3" status=0
    grep -E -e "$pattern" "$file" >&2 || status=$?
    case "$status" in
        0) fail "$message" ;;
        1) ;;
        *) fail "the search for \"$pattern\" failed" ;;
    esac
}

archs="$(lipo -archs "$runner" 2>/dev/null)" || fail "$runner is not a Mac program"
[[ "$archs" =~ ^(arm64|x86_64)( (arm64|x86_64))?$ ]] || fail "unexpected architectures: '$archs'"

for arch in $archs; do
    xcrun nm -arch "$arch" "$runner" | xcrun c++filt >"$work/symbols"
    xcrun nm -u -arch "$arch" "$runner" >"$work/imports"
    if [[ "$archs" == *' '* ]]; then
        lipo "$runner" -thin "$arch" -output "$work/thin"
    else
        cp "$runner" "$work/thin"
    fi
    strings -a - "$work/thin" >"$work/strings"
    # The searches themselves must work: these are always in the program.
    grep -q 'openvpn::TunBuilderClient::' "$work/symbols" || fail "$arch has no readable symbols"
    grep -q '_recv$' "$work/imports" || fail "$arch has no readable imports"
    grep -q 'the server asks for all traffic' "$work/strings" || fail "$arch has no readable text"
    refuse "$work/symbols" 'openvpn::TunMac::' "$arch contains the library's macOS tunnel code"
    refuse "$work/strings" '/sbin/(route|ifconfig)|networksetup|scutil|ipconfig' "$arch contains a command that changes the network"
    refuse "$work/imports" '_(fork|vfork|system|popen|execl|execle|execlp|execv|execve|execvp|execvP|posix_spawn|posix_spawnp)$' \
        "$arch can start another program"
    refuse "$work/imports" '_OBJC_CLASS_[$]_NSTask' "$arch can start another program"
done
printf 'check-openvpn-runner: %s: no tunnel code, no network command, no other program\n' "$(basename "$runner")"
