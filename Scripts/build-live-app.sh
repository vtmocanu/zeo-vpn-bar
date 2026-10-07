#!/bin/bash
# Host-only signed lane. Sources and products are frozen per SHA and run name.
set -euo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sha="${ZEOVPN_LIVE_SHA:-}"
run="${ZEOVPN_LIVE_RUN:-first}"
fail() { printf 'live app build failed: %s\n' "$1" >&2; exit 1; }
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail 'set ZEOVPN_LIVE_SHA to a full reviewed commit SHA'
[[ "$run" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || fail 'ZEOVPN_LIVE_RUN must be a simple run name'
[[ "$(git -C "$root" rev-parse --verify "${sha}^{commit}")" == "$sha" ]] \
    || fail 'ZEOVPN_LIVE_SHA does not name a commit in this repository'

output="$root/.build/live-app/$sha/$run"
source="$output/source"
app="$output/DerivedData/Build/Products/Integration/ZeoVPNBar.app"
log="$output/build.log"

if [[ "${1:-}" == '--verify' ]]; then
    [[ "$#" -eq 1 ]] || fail 'verify mode accepts no arguments'
    [[ -f "$output/source-sha" && "$(cat "$output/source-sha")" == "$sha" ]] \
        || fail 'build source SHA record is missing or different'
    exec "$source/Scripts/verify-signed-artifacts.sh" --live "$app" "$log"
fi
[[ "$#" -eq 0 ]] || fail 'build mode accepts no arguments'
[[ ! -e "$output" ]] || fail 'this run already exists; choose a fresh ZEOVPN_LIVE_RUN to preserve frozen products'
signing="$root/Configurations/LocalSigning.xcconfig"
[[ -f "$signing" && ! -L "$signing" ]] || fail 'a local signing configuration is required'
git -C "$root" check-ignore -q -- Configurations/LocalSigning.xcconfig \
    || fail 'the local signing configuration must be gitignored'
[[ -z "$(git -C "$root" ls-files -- Configurations/LocalSigning.xcconfig)" ]] \
    || fail 'the local signing configuration must not be tracked'

mkdir -p "$source"
git -C "$root" archive "$sha" | tar -x -C "$source"
[[ -x "$source/Scripts/verify-signed-artifacts.sh" ]] || fail 'reviewed commit lacks the signed verifier'
cp "$signing" "$source/Configurations/LocalSigning.xcconfig"
printf '%s\n' "$sha" >"$output/source-sha"

if ! "$source/Scripts/build-openconnect.sh" >"$output/dependencies.log" 2>&1; then
    fail 'dependency preparation failed; inspect the private dependencies.log in this run'
fi
printf 'Building frozen live app at %s (run %s). Build output stays in the private build.log.\n' "$sha" "$run"
if ! xcodebuild \
    -project "$source/ZeoVPNBar.xcodeproj" \
    -scheme ZeoVPNBar-SignedIntegration \
    -configuration Integration \
    -destination 'generic/platform=macOS' \
    -derivedDataPath "$output/DerivedData" \
    -IDEPackageSupportDisableManifestSandbox=YES \
    -IDEPackageSupportDisablePluginExecutionSandbox=YES \
    ARCHS='arm64 x86_64' ONLY_ACTIVE_ARCH=NO \
    'OTHER_SWIFT_FLAGS=$(inherited) -DZEOVPN_LIVE_XPC -DZEO_SIGNED_INTEGRATION' \
    build >"$log" 2>&1; then
    fail 'signed build failed; inspect the private build.log in this run'
fi
"$source/Scripts/verify-signed-artifacts.sh" --live "$app" "$log" \
    >"$output/verification.log" 2>&1 \
    || fail 'live artifact verification failed; inspect the private verification.log in this run'
printf 'Verified frozen live app at %s (run %s). No install or registration performed.\n' "$sha" "$run"
