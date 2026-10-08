#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $# == 0 ]] || { echo 'No arguments accepted.' >&2; exit 64; }
"$root/Scripts/print-privileged-lane-command.sh" --network-spike
printf '%s\n' 'Retain the lane_bin variable in this terminal for verification and recovery.'
printf '%s\n' 'Use the per-case cleanup and verify commands printed before mutation. A clean run reports owned-state-and-resolver-baseline-restored.'
printf '%s\n' 'After verification, remove only the three staged binaries and their exact bin directory:'
printf '%s\n' 'sudo /bin/rm "$lane_bin/ZeoVPNPrivilegedLane" "$lane_bin/ZeoVPNPrivilegedGatewayFixture" "$lane_bin/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner" && sudo /bin/rmdir "$lane_bin"'
