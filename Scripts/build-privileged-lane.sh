#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(id -u)" != 0 ]] || { echo 'Build the lane as the desktop user.' >&2; exit 77; }
cd "$root"
swift_args=(build)
if [[ "${ZEOVPN_DISABLE_SWIFT_SANDBOX:-0}" == 1 ]]; then
    swift_args+=(--disable-sandbox)
fi
[[ $# == 0 ]] || { echo 'Usage: build-privileged-lane.sh' >&2; exit 64; }
swift "${swift_args[@]}" --scratch-path .build/privileged-lane --product ZeoVPNPrivilegedLane
swift "${swift_args[@]}" --scratch-path .build/privileged-lane --product ZeoVPNSessionBroker
swift "${swift_args[@]}" --package-path Tests/PrivilegedGatewayFixtures \
    --scratch-path "$root/.build/privileged-gateway-fixture" --product ZeoVPNPrivilegedGatewayFixture
fixture_bin="$(swift "${swift_args[@]}" --package-path Tests/PrivilegedGatewayFixtures --scratch-path "$root/.build/privileged-gateway-fixture" --show-bin-path)"
lane_bin="$(swift "${swift_args[@]}" --scratch-path .build/privileged-lane --show-bin-path)"
# Stage the separately built desktop executable beside the lane for fixed-role
# launch controls and the root-owned installation flow. Never build as root.
/usr/bin/install -m 0755 "$fixture_bin/ZeoVPNPrivilegedGatewayFixture" "$lane_bin/ZeoVPNPrivilegedGatewayFixture"
swift "${swift_args[@]}" --scratch-path .build/accessibility-lane --product ZeoVPNAccessibilityLane
