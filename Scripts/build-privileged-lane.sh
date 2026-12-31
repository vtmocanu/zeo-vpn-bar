#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(id -u)" != 0 ]] || { echo 'Build the lane as the desktop user.' >&2; exit 77; }
cd "$root"
swift_args=(build)
if [[ "${ZEOVPN_DISABLE_SWIFT_SANDBOX:-0}" == 1 ]]; then
    swift_args+=(--disable-sandbox)
fi
# --route-slice builds only the standalone route-slice test lane (PRD #4 S7)
# into its own scratch path, with the slice compiled in. The normal lane, its
# path and every other product are untouched in that mode. The mode is an
# explicit argument only: an inherited ZEOVPN_ROUTE_SLICE is refused, so a
# caller promising the normal lane can never get the flagged one instead.
[[ -z "${ZEOVPN_ROUTE_SLICE:-}" ]] \
    || { echo 'ZEOVPN_ROUTE_SLICE is not read here; pass --route-slice for the route-slice lane.' >&2; exit 64; }
case "$*" in
    '') ;;
    --route-slice)
        slice=.build/privileged-lane-route-slice
        Scripts/native-swift/swift "${swift_args[@]}" --scratch-path "$slice" --product ZeoVPNPrivilegedLane -Xswiftc -DZEOVPN_ROUTE_SLICE
        Scripts/native-swift/swift "${swift_args[@]}" --package-path Tests/PrivilegedGatewayFixtures \
            --scratch-path "$root/.build/privileged-gateway-fixture" --product ZeoVPNPrivilegedGatewayFixture
        fixture_bin="$(Scripts/native-swift/swift "${swift_args[@]}" --package-path Tests/PrivilegedGatewayFixtures --scratch-path "$root/.build/privileged-gateway-fixture" --show-bin-path)"
        slice_bin="$(Scripts/native-swift/swift "${swift_args[@]}" --scratch-path "$slice" --show-bin-path -Xswiftc -DZEOVPN_ROUTE_SLICE)"
        /usr/bin/install -m 0755 "$fixture_bin/ZeoVPNPrivilegedGatewayFixture" "$slice_bin/ZeoVPNPrivilegedGatewayFixture"
        exit 0
        ;;
    *) echo 'Usage: build-privileged-lane.sh [--route-slice]' >&2; exit 64 ;;
esac
Scripts/native-swift/swift "${swift_args[@]}" --scratch-path .build/privileged-lane --product ZeoVPNPrivilegedLane
Scripts/native-swift/swift "${swift_args[@]}" --scratch-path .build/privileged-lane --product ZeoVPNSessionBroker
Scripts/native-swift/swift "${swift_args[@]}" --package-path Tests/PrivilegedGatewayFixtures \
    --scratch-path "$root/.build/privileged-gateway-fixture" --product ZeoVPNPrivilegedGatewayFixture
fixture_bin="$(Scripts/native-swift/swift "${swift_args[@]}" --package-path Tests/PrivilegedGatewayFixtures --scratch-path "$root/.build/privileged-gateway-fixture" --show-bin-path)"
lane_bin="$(Scripts/native-swift/swift "${swift_args[@]}" --scratch-path .build/privileged-lane --show-bin-path)"
# Stage the separately built desktop executable beside the lane for fixed-role
# launch controls and the root-owned installation flow. Never build as root.
/usr/bin/install -m 0755 "$fixture_bin/ZeoVPNPrivilegedGatewayFixture" "$lane_bin/ZeoVPNPrivilegedGatewayFixture"
Scripts/native-swift/swift "${swift_args[@]}" --scratch-path .build/accessibility-lane --product ZeoVPNAccessibilityLane
