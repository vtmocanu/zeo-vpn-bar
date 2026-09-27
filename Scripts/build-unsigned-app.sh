#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
derived_data="${1:-$root/DerivedData}"

# The runner links the OpenConnect stack; this is a no-op when it is cached.
"$root/Scripts/build-openconnect.sh"

# Xcode signs no target in this build: the command line keeps code signing
# off for every target, as Configurations/Development.xcconfig already does.
# The runner the app embeds is the copy that the helper's "Sign OpenConnect
# Runner" phase signs ad hoc with the hardened runtime by calling codesign
# itself, which these settings do not affect. The runner target's own product
# carries only the linker's signature.
exec xcodebuild \
    -project "$root/ZeoVPNBar.xcodeproj" \
    -scheme ZeoVPNBar \
    -configuration Development \
    -destination 'generic/platform=macOS' \
    -derivedDataPath "$derived_data" \
    ARCHS='arm64 x86_64' \
    ONLY_ACTIVE_ARCH=NO \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    build
