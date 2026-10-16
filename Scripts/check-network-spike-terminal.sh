#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lane="${1:-$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane}"
[[ $# -le 1 && "$(id -u)" != 0 && -x "$lane" ]] || { printf '%s\n' 'Terminal controls require a built lane and desktop identity.' >&2; exit 1; }
fixture="$(mktemp -d "$root/.build/network-spike-terminal.XXXXXX")"
trap '/bin/rm -rf -- "$fixture"' EXIT
/usr/bin/clang -std=c11 -Wall -Wextra -Werror "$root/Scripts/check-network-spike-terminal.c" -o "$fixture/control"
"$fixture/control" "$lane"
