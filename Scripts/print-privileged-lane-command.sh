#!/bin/bash
set -euo pipefail

role=--root-cases
config=
slots=AB
spike_args=()
readiness=
pilot=
if [[ ($# == 2 || $# == 3) && "$1" == --live && "$2" == /* ]]; then
    role=--live
    config="$2"
    if [[ $# == 3 ]]; then slots="$3"; fi
    [[ "$slots" == A || "$slots" == B || "$slots" == AB ]] \
        || { echo 'Slots must be A (GlobalProtect), B (AnyConnect) or AB (both).' >&2; exit 64; }
elif [[ ($# == 1 || $# == 2) && "$1" == --route-slice-cases ]]; then
    role=--route-slice-cases
    if [[ $# == 2 ]]; then
        if [[ "$2" == dns-pilot || "$2" == dns-pilot-store-restart || "$2" == dns-pilot-sleep || "$2" == network-leave-out || "$2" == network-local-range || "$2" == network-router-change || "$2" == network-removal-refused || "$2" == network-silent-vpn || "$2" == network-silent-dns || "$2" == names-while-connected || "$2" == names-approved ]]; then pilot="$2"; else readiness="$2"; fi
        [[ -n "$pilot" || "$readiness" =~ ^(production-readiness|invalidation-drift):(getaddrinfo|dscacheutil|multiResolver)(,(getaddrinfo|dscacheutil|multiResolver))*$ || "$readiness" == network-bound-check || "$readiness" == network-website-check ]] \
            || { echo 'The bound-socket case takes network-bound-check, the website case network-website-check, the left-out routes network-leave-out, a later local network network-local-range, another router network-router-change, an old route whose removal is refused network-removal-refused, a silent gateway network-silent-vpn, a silent DNS server network-silent-dns, names approved while connected names-while-connected, an approval over several connections names-approved. Measurement 18 takes production-readiness: or invalidation-drift: with <getaddrinfo|dscacheutil|multiResolver>[,...]; the DNS pilot takes dns-pilot, dns-pilot-store-restart or dns-pilot-sleep.' >&2; exit 64; }
    fi
elif [[ $# -ge 1 && "$1" == --network-spike ]]; then
    role=--network-spike
    shift
    spike_args=("$@")
elif [[ $# != 0 ]]; then
    echo 'Usage: print-privileged-lane-command.sh [--network-spike [--batches ID,...] | --live /absolute/outside-repository/config.json [A|B|AB] | --route-slice-cases [production-readiness:API,... | invalidation-drift:API,... | network-bound-check | network-website-check | network-leave-out | network-local-range | network-router-change | network-removal-refused | network-silent-vpn | network-silent-dns | names-while-connected | names-approved | dns-pilot | dns-pilot-store-restart | dns-pilot-sleep]]' >&2
    exit 64
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lane_dir="$root/.build/privileged-lane/debug"
[[ -x "$lane_dir/ZeoVPNPrivilegedLane" ]] \
    || { echo 'Run task privileged:build first.' >&2; exit 1; }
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
case "$pilot" in
    dns-pilot-store-restart) printf '%s\n' "This batch restarts macOS's network settings service (configd) once. Networking and DNS on this Mac may pause for some seconds, and other VPNs may drop." ;;
    dns-pilot-sleep) printf '%s\n' 'This batch asks you to put this Mac to sleep for 30 seconds and wake it.' ;;
esac
gate=
if [[ -n "$readiness" ]]; then
    # The private allowlist is read once, by the user's own shell, into one
    # bounded snapshot. That snapshot is validated (without root) and
    # hashed before any sudo, and exactly those bytes are piped to the lane.
    # Every later line runs only once the snapshot passed.
    printf '%s\n' 'This batch needs other VPN clients and any local DNS forwarder stopped; the lane refuses otherwise.'
    # The snapshot is held as hex, so every byte (NUL included) survives.
    printf '%s' 'policy_ok=0; policy_hex="$(/usr/bin/head -c 65537 "$HOME/.config/zeo-vpn-bar/session-quiescence.json" | /usr/bin/xxd -p | /usr/bin/tr -d "\n")" && /usr/bin/xxd -r -p <<< "$policy_hex" | '
    printf '%q --route-slice-cases %q --quiescence-policy-check' "$product" "$readiness"
    printf '%s\n' ' && /usr/bin/xxd -r -p <<< "$policy_hex" | /usr/bin/shasum -a 256 && policy_ok=1'
    gate='[ "$policy_ok" = 1 ] && '
fi
printf '%s' "$gate"
printf '%s' 'sudo /usr/bin/install -d -o root -g wheel -m 0755 "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9" && lane_bin=$(sudo /usr/bin/mktemp -d "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/bin.XXXXXX") && sudo /usr/bin/chgrp wheel "$lane_bin" && sudo /usr/bin/install -o root -g wheel -m 0555 '
printf '%q %q %q ' "$product" "$fixture" "$runner"
printf '%s\n' '"$lane_bin/" && sudo /bin/chmod 0755 "$lane_bin"'
if [[ -n "$readiness" ]]; then printf '%s' "$gate"'/usr/bin/xxd -r -p <<< "$policy_hex" | '; fi
printf '%s' 'sudo "$lane_bin/ZeoVPNPrivilegedLane" '
printf '%q' "$role"
if [[ -n "$readiness" ]]; then printf ' %q --quiescence-policy-stdin' "$readiness"; fi
if [[ -n "$pilot" ]]; then printf ' %q' "$pilot"; fi
if [[ "$role" == --live ]]; then printf ' %q %q' "$config" "$slots"; fi
if [[ "$role" == --network-spike && ${#spike_args[@]} -gt 0 ]]; then printf ' %q' "${spike_args[@]}"; fi
printf '\n'
