#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
derived_data="${1:-$root/DerivedData}"

# The runner links the OpenConnect stack; this is a no-op when it is cached.
"$root/Scripts/build-openconnect.sh"

# The app and helper stay unsigned through Configurations/Development.xcconfig.
# Signing is not overridden here, so the runner target keeps its ad hoc
# signature with the hardened runtime.
exec xcodebuild \
    -project "$root/ZeoVPNBar.xcodeproj" \
    -scheme ZeoVPNBar \
    -configuration Development \
    -destination 'generic/platform=macOS' \
    -derivedDataPath "$derived_data" \
    ARCHS='arm64 x86_64' \
    ONLY_ACTIVE_ARCH=NO \
    build
