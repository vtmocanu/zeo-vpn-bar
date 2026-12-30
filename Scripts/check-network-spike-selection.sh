#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lane="${1:-$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane}"
[[ $# -le 1 && "$(id -u)" != 0 && -x "$lane" ]] || { printf '%s\n' 'Selection controls require a built lane and desktop identity.' >&2; exit 1; }
fail() { printf '%s\n' "$1" >&2; exit 1; }
full="$("$lane" --network-spike-plan)"
[[ "$full" == *'"scope":"selection"'* && "$full" == *'"fullMatrix":true'* && "$full" == *'"inferredCases":["overridePrimary"]'* ]] \
    || fail 'Default plan lost the full-matrix selection.'
selected="$("$lane" --network-spike-plan --batches silent,silent)"
[[ "$selected" == *'"batches":["silent"]'* && "$selected" == *'"cases":["serverSilent"]'* && "$selected" == *'"inferredCases":[]'* && "$selected" == *'"fullMatrix":false'* ]] \
    || fail 'Selected plan did not deduplicate or included omitted cases.'
for role in --network-spike-plan --network-spike; do
    for selection in '' ',' 'silent,' ',silent' 'silent,,failure' 'unknown' 'silent,unknown' ' silent' '$(false)'; do
        if output="$("$lane" "$role" --batches "$selection")"; then fail 'Invalid selection accepted.'; else result=$?; fi
        [[ "$result" == 64 && "$output" == *'"reason":"invalid-network-spike-selection"'* ]] \
            || fail 'Invalid selection did not fail before role validation and setup.'
    done
    for flag in --batches --batches=silent --unknown; do
        if output="$("$lane" "$role" "$flag")"; then fail 'Malformed selection accepted.'; else result=$?; fi
        [[ "$result" == 64 && "$output" == *'"reason":"invalid-network-spike-selection"'* ]] \
            || fail 'Malformed CLI did not report its fixed refusal.'
    done
    if output="$("$lane" "$role" --batches silent --batches failure)"; then fail 'Repeated selector flag accepted.'; else result=$?; fi
    [[ "$result" == 64 && "$output" == *'"reason":"invalid-network-spike-selection"'* ]] \
        || fail 'Repeated selector did not report its fixed refusal.'
    for selection in offline-publication empty-default unmatched-default detach,offline-publication; do
        if output="$("$lane" "$role" --batches "$selection" --online-preflight-confirmed)"; then fail 'Disruptive selection accepted online acknowledgement.'; else result=$?; fi
        [[ "$result" == 64 && "$output" == *'"reason":"invalid-network-spike-selection"'* ]] \
            || fail 'Disruptive acknowledgement did not fail before setup.'
    done
    if output="$("$lane" "$role" --online-preflight-confirmed)"; then fail 'Full default accepted online acknowledgement.'; else result=$?; fi
    [[ "$result" == 64 ]] || fail 'Omitted batch acknowledgement did not reject.'
done
acknowledged="$("$lane" --network-spike-plan --batches store-lifetime,detach --online-preflight-confirmed)"
[[ "$acknowledged" == *'"onlinePreflightConfirmed":true'* ]] || fail 'Acknowledged plan omitted its preflight assertion.'
if output="$("$lane" --network-spike --batches silent)"; then fail 'Desktop selected root run accepted.'; else result=$?; fi
[[ "$result" == 77 && "$output" == *'"reason":"rootRequired"'* ]] \
    || fail 'Valid selection bypassed desktop root refusal.'
# Exercise the real printers against a disposable layout, never the frozen lane.
layout="$(mktemp -d "$root/.build/network-spike-selection.XXXXXX")"
trap '/bin/rm -rf -- "$layout"' EXIT
lane="$(cd "$(dirname "$lane")" && pwd -P)/$(basename "$lane")"
mkdir -p "$layout/Scripts" "$layout/.build/privileged-lane/debug" \
    "$layout/DerivedData/Build/Products/Development/ZeoVPNBar.app/Contents/Helpers"
cp "$root/Scripts/print-network-measurement-spike-command.sh" "$root/Scripts/print-privileged-lane-command.sh" "$layout/Scripts/"
cp "$root/Taskfile.yml" "$layout/Taskfile.yml"
ln -s "$lane" "$layout/.build/privileged-lane/debug/ZeoVPNPrivilegedLane"
ln -s "$lane" "$layout/.build/privileged-lane/debug/ZeoVPNPrivilegedGatewayFixture"
ln -s "$lane" "$layout/DerivedData/Build/Products/Development/ZeoVPNBar.app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
printed="$(/bin/bash "$layout/Scripts/print-network-measurement-spike-command.sh" --batches silent)"
[[ "$printed" == *'"cases":["serverSilent"]'* && "$printed" == *'--network-spike --batches silent'* && "$printed" == *'sudo /usr/bin/install'* ]] \
    || fail 'Printer lost the validated selection or staging instructions.'
for selection in '' 'unknown' 'silent;false'; do
    if output="$(/bin/bash "$layout/Scripts/print-network-measurement-spike-command.sh" --batches "$selection")"; then fail 'Printer accepted invalid selection.'; else result=$?; fi
    [[ "$result" == 64 && "$output" == *'"reason":"invalid-network-spike-selection"'* && "$output" != *'sudo '* ]] \
        || fail 'Printer emitted privileged instructions before rejecting selection.'
done
printed="$(/bin/bash "$layout/Scripts/print-network-measurement-spike-command.sh")"
[[ "$printed" == *'"fullMatrix":true'* && "$printed" != *'--batches'* ]] \
    || fail 'Default printer did not preserve the full-matrix invocation.'
printed="$(task --dir "$layout" privileged:network-spike:command BATCHES=silent)"
[[ "$printed" == *'"cases":["serverSilent"]'* && "$printed" == *'--network-spike --batches silent'* ]] \
    || fail 'Named Task selection was not forwarded.'
printed="$(task --dir "$layout" privileged:network-spike:command BATCHES=store-lifetime,detach ONLINE_PREFLIGHT_CONFIRMED=1)"
[[ "$printed" == *'"onlinePreflightConfirmed":true'* && "$printed" == *'--online-preflight-confirmed'* ]] \
    || fail 'Task lost the explicit online-only acknowledgement.'
for selection in '' offline-publication empty-default unmatched-default; do
    if output="$(task --dir "$layout" privileged:network-spike:command "BATCHES=$selection" ONLINE_PREFLIGHT_CONFIRMED=1)"; then fail 'Task printed an unsafe acknowledgement.'; else result=$?; fi
    [[ "$result" != 0 && "$output" != *'sudo '* ]] || fail 'Unsafe acknowledgement emitted staging commands.'
done
if output="$(task --dir "$layout" privileged:network-spike:command BATCHES=detach ONLINE_PREFLIGHT_CONFIRMED=2 2>&1)"; then fail 'Task accepted invalid acknowledgement value.'; else result=$?; fi
[[ "$result" != 0 && "$output" != *'sudo '* ]] || fail 'Invalid acknowledgement emitted staging commands.'
printed="$(task --dir "$layout" privileged:network-spike:command BATCHES=)"
[[ "$printed" == *'"fullMatrix":true'* && "$printed" != *'--batches'* ]] \
    || fail 'Empty Task selection did not use the documented full default.'
if output="$(task --dir "$layout" privileged:network-spike:command -- --batches silent 2>&1)"; then fail 'Task accepted unsupported positional selection.'; else result=$?; fi
[[ "$result" != 0 && "$output" != *'sudo '* && "$output" != *'"scope":"selection"'* ]] \
    || fail 'Unsupported Task arguments reached the printer.'
# Inspect hostile Task values as strings only, never execute rendered shell text.
rendered="$(task --dir "$layout" --dry privileged:network-spike:command 'BATCHES=silent;false' 2>&1)"
[[ "$rendered" == *"Scripts/print-network-measurement-spike-command.sh --batches 'silent;false'"* ]] \
    || fail 'Task did not shell-quote the selector as one literal argument.'
printf '%s\n' 'PASS: default/selected plans, CLI refusals, desktop root guard, printers and named Task selection/quoting'
