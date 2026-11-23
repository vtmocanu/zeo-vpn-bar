#!/bin/bash
set -euo pipefail

role=--root-cases
config=
slots=AB
spike_args=()
if [[ ($# == 2 || $# == 3) && "$1" == --live && "$2" == /* ]]; then
    role=--live
    config="$2"
    if [[ $# == 3 ]]; then slots="$3"; fi
    [[ "$slots" == A || "$slots" == B || "$slots" == AB ]] \
        || { echo 'Slots must be A (GlobalProtect), B (AnyConnect) or AB (both).' >&2; exit 64; }
elif [[ $# == 1 && "$1" == --route-slice-cases ]]; then
    role=--route-slice-cases
elif [[ $# -ge 1 && "$1" == --network-spike ]]; then
    role=--network-spike
    shift
    spike_args=("$@")
elif [[ $# != 0 ]]; then
    echo 'Usage: print-privileged-lane-command.sh [--network-spike [--batches ID,...] | --live /absolute/outside-repository/config.json [A|B|AB] | --route-slice-cases]' >&2
    exit 64
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The S7 route-slice lane is staged only from its own build path; every other
# role only from the normal lane's.
lane_dir="$root/.build/privileged-lane/debug"
build_task='task privileged:build'
if [[ "$role" == --route-slice-cases ]]; then
    lane_dir="$root/.build/privileged-lane-route-slice/debug"
    build_task='task privileged:route-slice:build'
fi
[[ -x "$lane_dir/ZeoVPNPrivilegedLane" ]] \
    || { echo "Run $build_task first." >&2; exit 1; }
product="$(cd "$lane_dir" && pwd -P)/ZeoVPNPrivilegedLane"
if [[ "$role" == --network-spike ]]; then
    if [[ ${#spike_args[@]} -gt 0 ]]; then "$product" --network-spike-plan "${spike_args[@]}";
    else "$product" --network-spike-plan; fi
fi
fixture="$(dirname "$product")/ZeoVPNPrivilegedGatewayFixture"
app="$root/DerivedData/Build/Products/Development/ZeoVPNBar.app"
runner="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
[[ -x "$fixture" && -x "$runner" ]] || { echo 'Run task privileged:build and task app:build first.' >&2; exit 1; }
# printf %q preserves literal spaces/metacharacters. This only prints; it
# does not execute sudo and never requests a password or edits sudoers.
printf '%s\n' 'Disconnect other VPN clients before root cases 1-8; the lane compares global routing state.'
printf '%s' 'sudo /usr/bin/install -d -o root -g wheel -m 0755 "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9" && lane_bin=$(sudo /usr/bin/mktemp -d "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/bin.XXXXXX") && sudo /usr/bin/chgrp wheel "$lane_bin" && sudo /usr/bin/install -o root -g wheel -m 0555 '
printf '%q %q %q ' "$product" "$fixture" "$runner"
printf '%s\n' '"$lane_bin/" && sudo /bin/chmod 0755 "$lane_bin"'
printf '%s' 'sudo "$lane_bin/ZeoVPNPrivilegedLane" '
printf '%q' "$role"
if [[ "$role" == --live ]]; then printf ' %q %q' "$config" "$slots"; fi
if [[ "$role" == --network-spike && ${#spike_args[@]} -gt 0 ]]; then printf ' %q' "${spike_args[@]}"; fi
printf '\n'
