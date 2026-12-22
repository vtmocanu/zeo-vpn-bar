#!/bin/bash
# The standalone route-slice test lane (PRD #4 S7) and the normal lane refuse
# each other's entry roles, and the printer stages each from its own path.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
slice="$root/.build/privileged-lane-route-slice/debug/ZeoVPNPrivilegedLane"
normal="$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane"
fail() { printf '%s\n' "$1" >&2; exit 1; }
[[ "$(id -u)" != 0 ]] || fail 'Self-tests must run as the desktop user.'
[[ -x "$slice" && -x "$normal" ]] || fail 'Build both lanes first (task privileged:build and task privileged:route-slice:build).'
[[ "$(cd "$(dirname "$slice")" && pwd -P)" != "$(cd "$(dirname "$normal")" && pwd -P)" ]] || fail 'The two lanes share a build path.'

expect_refusal() {
    local binary="$1" role="$2" code="$3" reason="$4" output result=0
    output="$("$binary" "$role" "${@:5}")" || result=$?
    [[ "$result" != 0 ]] || fail "Accepted $role in $(basename "$(dirname "$(dirname "$binary")")")"
    [[ "$result" == "$code" && "$output" == *"\"reason\":\"$reason\""* ]] \
        || fail "Unexpected refusal of $role: exit $result, $output"
}

"$slice" --self-test
# The route-slice lane runs only S7: every other entry role is refused before any root check.
for role in --root-cases --live --network-spike --network-spike-plan --network-spike-worker --network-spike-verify \
            --network-spike-cleanup --public-pin --route-stability-probe; do
    expect_refusal "$slice" "$role" 64 role-not-in-route-slice-lane
done
# Its own role still needs root.
expect_refusal "$slice" --route-slice-cases 77 rootRequired
# Measurement 18's batch is refused, before the root check, until its capture lands.
expect_refusal "$slice" --route-slice-cases 69 capture-clock-and-controls-pending production-readiness:getaddrinfo
expect_refusal "$slice" --route-slice-cases 64 invalid-arguments production-readiness:bindBypass
# The normal lane never runs S7.
expect_refusal "$normal" --route-slice-cases 64 route-slice-lane-only

# The build mode is an explicit argument: an inherited flag never turns the
# normal build into the flagged one, and is refused before anything builds.
output="$(env ZEOVPN_ROUTE_SLICE=1 "$root/Scripts/build-privileged-lane.sh" 2>&1)" && fail 'An inherited ZEOVPN_ROUTE_SLICE was accepted.'
[[ "$output" == *'pass --route-slice'* ]] || fail "Unexpected inherited-flag refusal: $output"
output="$("$root/Scripts/build-privileged-lane.sh" --route-slice-cases 2>&1)" && fail 'An unknown build argument was accepted.'
[[ "$output" == *'Usage: build-privileged-lane.sh'* ]] || fail "Unexpected argument refusal: $output"

# Printer selection: each role is staged only from its own lane path. The app
# runner must exist (the gate runs this after app:build).
runner="$root/DerivedData/Build/Products/Development/ZeoVPNBar.app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
[[ -x "$runner" ]] || fail 'Build the app runner first (task app:build); the printer check is required.'
{
    slice_dir="$(cd "$(dirname "$slice")" && pwd -P)"
    normal_dir="$(cd "$(dirname "$normal")" && pwd -P)"
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases)"
    [[ "$printed" == *"$slice_dir/ZeoVPNPrivilegedLane"* && "$printed" != *"$normal_dir/"* ]] || fail 'The S7 printer did not stage the route-slice lane only.'
    [[ "$printed" == *'"$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases'* ]] || fail 'The S7 printer did not run the S7 role.'
    printed="$("$root/Scripts/print-privileged-lane-command.sh")"
    [[ "$printed" == *"$normal_dir/ZeoVPNPrivilegedLane"* && "$printed" != *"$slice_dir/"* ]] || fail 'The normal printer referenced the route-slice lane.'
    printf '%s\n' 'PASS: printer selection'
}
printf '%s\n' 'PASS: route-slice lane self-test and mutual role refusal'
