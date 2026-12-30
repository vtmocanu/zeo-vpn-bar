#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(id -u)" != 0 ]] || { echo 'Build as the desktop user.' >&2; exit 77; }
"$root/Scripts/build-privileged-lane.sh"
# The spike must measure a root process without an entitlement grant. Sign
# only this test executable, with no inherited entitlements or product edits.
lane="$root/.build/privileged-lane/debug/ZeoVPNPrivilegedLane"
/usr/bin/codesign --force --sign - "$lane"
/usr/bin/codesign --verify --strict "$lane"
