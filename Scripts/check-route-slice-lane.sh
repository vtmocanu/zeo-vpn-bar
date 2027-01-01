#!/bin/bash
# The lane's cases with routes and names (PRD #4 S7): refusals without root,
# argument checks, and the printed commands.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lane="$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane"
fail() { printf '%s\n' "$1" >&2; exit 1; }
[[ "$(id -u)" != 0 ]] || fail 'Self-tests must run as the desktop user.'
[[ -x "$lane" ]] || fail 'Build the lane first (task privileged:build).'

expect_refusal() {
    local binary="$1" role="$2" code="$3" reason="$4" output result=0
    output="$("$binary" "$role" "${@:5}")" || result=$?
    [[ "$result" != 0 ]] || fail "Accepted $role in $(basename "$(dirname "$(dirname "$binary")")")"
    [[ "$result" == "$code" && "$output" == *"\"reason\":\"$reason\""* ]] \
        || fail "Unexpected refusal of $role: exit $result, $output"
}

# The role needs root.
expect_refusal "$lane" --route-slice-cases 77 rootRequired
expect_refusal "$lane" --route-slice-cases 77 rootRequired dns-pilot
expect_refusal "$lane" --route-slice-cases 77 rootRequired dns-pilot-store-restart
expect_refusal "$lane" --route-slice-cases 77 rootRequired dns-pilot-sleep
expect_refusal "$lane" --route-slice-cases 64 invalid-arguments dns-pilot --quiescence-policy-stdin
# Measurement 18's batch: its arguments are checked before the root check, which it then needs.
expect_refusal "$lane" --route-slice-cases 77 rootRequired production-readiness:getaddrinfo
expect_refusal "$lane" --route-slice-cases 77 rootRequired production-readiness:getaddrinfo --quiescence-policy-stdin
expect_refusal "$lane" --route-slice-cases 64 invalid-arguments production-readiness:bindBypass
# Measurement 18c's drift batch: the same argument and root checks.
expect_refusal "$lane" --route-slice-cases 77 rootRequired invalidation-drift:dscacheutil --quiescence-policy-stdin
expect_refusal "$lane" --route-slice-cases 64 invalid-arguments invalidation-drift:getaddrinfo,getaddrinfo
expect_refusal "$lane" --route-slice-cases 64 invalid-arguments production-readiness:getaddrinfo --quiescence-policy
# PRD #53's bound sockets take the same policy.
expect_refusal "$lane" --route-slice-cases 77 rootRequired network-bound-check --quiescence-policy-stdin
expect_refusal "$lane" --route-slice-cases 64 invalid-arguments network-bound-check:a
expect_refusal "$lane" --route-slice-cases 77 rootRequired network-website-check --quiescence-policy-stdin
expect_refusal "$lane" --route-slice-cases 64 invalid-arguments network-website-check:a
# PRD #4's own cases take none: left-out routes, a later local network,
# another router, a refused removal and a silent gateway.
for case in network-leave-out network-local-range network-router-change network-removal-refused network-silent-vpn network-silent-dns names-while-connected names-approved; do
    expect_refusal "$lane" --route-slice-cases 77 rootRequired "$case"
    expect_refusal "$lane" --route-slice-cases 64 invalid-arguments "$case" --quiescence-policy-stdin
done
# The policy check runs without root and validates exactly its standard input.
printf '%s' '{"filters":[],"agents":[]}' | "$lane" --route-slice-cases production-readiness:getaddrinfo --quiescence-policy-check >/dev/null \
    || fail 'The policy check refused a valid policy.'
printf '%s' '{"filters":[],"agents":[]' | expect_refusal "$lane" --route-slice-cases 65 quiescence-policy-unreadable production-readiness:getaddrinfo --quiescence-policy-check

output="$("$root/Scripts/build-privileged-lane.sh" --route-slice 2>&1)" && fail 'An unknown build argument was accepted.'
[[ "$output" == *'Usage: build-privileged-lane.sh'* ]] || fail "Unexpected argument refusal: $output"

# Printer selection. The app runner must exist (the gate runs this after
# app:build).
runner="$root/DerivedData/Build/Products/Development/ZeoVPNBar.app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
[[ -x "$runner" ]] || fail 'Build the app runner first (task app:build); the printer check is required.'
{
    lane_dir="$(cd "$(dirname "$lane")" && pwd -P)"
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases)"
    [[ "$printed" == *"$lane_dir/ZeoVPNPrivilegedLane"* ]] || fail 'The S7 printer did not stage the lane.'
    [[ "$printed" == *'"$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases'* ]] || fail 'The S7 printer did not run the S7 role.'
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases dns-pilot)"
    [[ "$printed" == *'"$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases dns-pilot' && "$printed" != *policy* ]] \
        || fail 'The DNS pilot printer did not run its batch alone.'
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases dns-pilot-store-restart)"
    [[ "${printed%%sudo*}" == *'restarts macOS'*'(configd) once'* ]] || fail 'The store restart was not disclosed before sudo.'
    # Measurement 18: one bounded snapshot of the private policy is validated
    # and hashed before any sudo, and only those bytes reach the lane.
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases production-readiness:getaddrinfo,multiResolver)"
    snapshot="$(printf '%s\n' "$printed" | grep -m1 '^policy_ok=0; ')" || fail 'The measurement 18 printer printed no policy snapshot.'
    [[ "$snapshot" != *sudo* ]] || fail 'The policy snapshot line uses sudo.'
    while IFS= read -r line; do
        [[ "$line" != *sudo* || "$line" == '[ "$policy_ok" = 1 ] && '* ]] || fail "A sudo line runs without the policy check: $line"
    done <<< "$printed"
    [[ "$(printf '%s\n' "$printed" | grep -n -m1 sudo | cut -d: -f1)" -gt "$(printf '%s\n' "$printed" | grep -n -m1 '^policy_ok=0; ' | cut -d: -f1)" ]] \
        || fail 'A sudo line precedes the policy snapshot.'
    [[ "$printed" == *'/usr/bin/xxd -r -p <<< "$policy_hex" | sudo "$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases production-readiness:getaddrinfo\,multiResolver --quiescence-policy-stdin'* ]] \
        || fail "The measurement 18 printer did not pipe the snapshot: $printed"
    # Run the snapshot line itself against a throwaway home.
    home="$(mktemp -d)"
    trap 'rm -rf "$home"' EXIT
    mkdir -p "$home/.config/zeo-vpn-bar"
    run_snapshot() { HOME="$home" bash -c "{ $snapshot; } >/dev/null 2>&1"'; printf %s "$policy_ok"'; }
    printf '%s' '{"filters":[],"agents":["openconnect"]}' > "$home/.config/zeo-vpn-bar/session-quiescence.json"
    [[ "$(run_snapshot)" == 1 ]] || fail 'A valid policy snapshot did not pass.'
    printf '%s' '{"filters":[]}' > "$home/.config/zeo-vpn-bar/session-quiescence.json"
    [[ "$(run_snapshot)" == 0 ]] || fail 'A malformed policy snapshot passed.'
    # A NUL byte must reach the parser, not vanish in the shell.
    printf '{"filters":[],"agents":[]}\0' > "$home/.config/zeo-vpn-bar/session-quiescence.json"
    [[ "$(run_snapshot)" == 0 ]] || fail 'A policy snapshot with a NUL byte passed.'
    printf '{"filters":[],\0"agents":[]}' > "$home/.config/zeo-vpn-bar/session-quiescence.json"
    [[ "$(run_snapshot)" == 0 ]] || fail 'A policy snapshot with an inner NUL byte passed.'
    # The hex snapshot hands on exactly the file's bytes.
    printf '{"filters":[],"agents":["a"]}\n\n' > "$home/.config/zeo-vpn-bar/session-quiescence.json"
    [[ "$(HOME="$home" bash -c "{ $snapshot; } >/dev/null 2>&1"'; /usr/bin/xxd -r -p <<< "$policy_hex" | /usr/bin/shasum -a 256')" \
        == "$(/usr/bin/shasum -a 256 < "$home/.config/zeo-vpn-bar/session-quiescence.json")" ]] || fail 'The policy snapshot changed the bytes.'
    head -c 65537 /dev/zero | tr '\0' ' ' > "$home/.config/zeo-vpn-bar/session-quiescence.json"
    [[ "$(run_snapshot)" == 0 ]] || fail 'An oversized policy snapshot passed.'
    rm -f "$home/.config/zeo-vpn-bar/session-quiescence.json"
    [[ "$(run_snapshot)" == 0 ]] || fail 'A missing policy passed.'
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases invalidation-drift:getaddrinfo)"
    [[ "$printed" == *'sudo "$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases invalidation-drift:getaddrinfo --quiescence-policy-stdin'* ]] \
        || fail "The measurement 18c printer did not stage the drift batch: $printed"
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases network-bound-check)"
    [[ "$printed" == *'sudo "$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases network-bound-check --quiescence-policy-stdin'* ]] \
        || fail "The bound-socket printer did not stage its case: $printed"
    printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases network-website-check)"
    [[ "$printed" == *'sudo "$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases network-website-check --quiescence-policy-stdin'* ]] \
        || fail "The website printer did not stage its case: $printed"
    for case in network-leave-out network-local-range network-router-change network-removal-refused network-silent-vpn network-silent-dns names-while-connected names-approved; do
        printed="$("$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases "$case")"
        [[ "$printed" == *'"$lane_bin/ZeoVPNPrivilegedLane" --route-slice-cases '"$case" && "$printed" != *policy* ]] \
            || fail "The printer did not stage $case: $printed"
    done
    "$root/Scripts/print-privileged-lane-command.sh" --route-slice-cases production-readiness:bindBypass >/dev/null 2>&1 \
        && fail 'The printer accepted an unknown measurement 18 API.'
    printed="$("$root/Scripts/print-privileged-lane-command.sh")"
    [[ "$printed" == *"$lane_dir/ZeoVPNPrivilegedLane"* && "$printed" == *'"$lane_bin/ZeoVPNPrivilegedLane" --root-cases'* ]] || fail 'The default printer did not run the root cases.'
    printf '%s\n' 'PASS: printer selection'
}
printf '%s\n' 'PASS: refusals and arguments of the cases with routes'
