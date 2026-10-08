#!/bin/bash
set -euo pipefail
[[ $# == 2 && ("$1" == verify || "$1" == cleanup) && "$2" =~ ^[0-9a-f]{16}$ ]] \
    || { echo 'Usage: print-network-measurement-spike-recovery.sh verify|cleanup nonce-hex16' >&2; exit 64; }
printf 'sudo "$lane_bin/ZeoVPNPrivilegedLane" --network-spike-%s %q\n' "$1" "$2"
