#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $# -eq 0 && "$(id -u)" != 0 ]] || { printf '%s\n' 'Route controls require desktop identity and no arguments.' >&2; exit 1; }
mkdir -p "$root/.build"
fixture="$(mktemp -d "$root/.build/network-spike-route.XXXXXX")"
trap '/bin/rm -rf -- "$fixture"' EXIT
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -I "$root/Tests/PrivilegedLaneSupport/include" "$root/Scripts/check-network-spike-route.c" -o "$fixture/control"
"$fixture/control"
