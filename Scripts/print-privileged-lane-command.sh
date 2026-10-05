#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -x "$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane" ]] \
    || { echo 'Run task privileged:build first.' >&2; exit 1; }
product="$(cd "$root/.build/privileged-lane/debug" && pwd -P)/ZeoVPNPrivilegedLane"
app="$root/DerivedData/Build/Products/Development/ZeoVPNBar.app"
# printf %q preserves literal spaces/metacharacters. This only prints; it
# does not execute sudo and never requests a password or edits sudoers.
printf '%s\n' 'Disconnect other VPN clients before root cases 1-8; the lane compares global routing state.'
printf 'sudo %q --root-cases %q\n' "$product" "$app"
