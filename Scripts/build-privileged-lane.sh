#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(id -u)" != 0 ]] || { echo 'Build the lane as the desktop user.' >&2; exit 77; }
cd "$root"
swift_args=()
if [[ "${ZEOVPN_DISABLE_SWIFT_SANDBOX:-0}" == 1 ]]; then
    swift_args+=(--disable-sandbox)
fi
swift build "${swift_args[@]}" --scratch-path .build/privileged-lane --product ZeoVPNPrivilegedLane
swift build "${swift_args[@]}" --scratch-path .build/accessibility-lane --product ZeoVPNAccessibilityLane
