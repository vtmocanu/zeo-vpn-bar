#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -x "$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane" ]] \
    || { echo 'Run task privileged:build first.' >&2; exit 1; }
product="$(cd "$root/.build/privileged-lane/debug" && pwd -P)/ZeoVPNPrivilegedLane"
fixture="$(dirname "$product")/ZeoVPNPrivilegedGatewayFixture"
app="$root/DerivedData/Build/Products/Development/ZeoVPNBar.app"
runner="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
[[ -x "$fixture" && -x "$runner" ]] || { echo 'Run task privileged:build and task app:build first.' >&2; exit 1; }
# printf %q preserves literal spaces/metacharacters. This only prints; it
# does not execute sudo and never requests a password or edits sudoers.
printf '%s\n' 'Disconnect other VPN clients before root cases 1-8; the lane compares global routing state.'
printf '%s' 'lane_bin=$(sudo /usr/bin/mktemp -d /private/var/run/zeo-vpn-m9-bin.XXXXXX) && sudo /usr/bin/install -o root -g wheel -m 0555 '
printf '%q %q %q ' "$product" "$fixture" "$runner"
printf '%s\n' '"$lane_bin/" && sudo /bin/chmod 0755 "$lane_bin"'
printf 'sudo "$lane_bin/ZeoVPNPrivilegedLane" --root-cases %q\n' "$app"
