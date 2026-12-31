#!/bin/bash
# Host-only signed lane. Sources and products are frozen per SHA and run name.
set -euo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
snapshot="$root/Scripts/check-live-app-snapshot.sh"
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
mode_record="$output/build-mode"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-live-verify.XXXXXX")"
temporary="$(cd "$temporary" && pwd -P)"
trap 'rm -rf "$temporary"' EXIT

# The run's mode, recorded at build time: exactly one of these.
read_mode() {
    [[ -f "$mode_record" && ! -L "$mode_record" ]] || fail 'build mode record is missing or not a regular file'
    mode="$(cat "$mode_record")"
    [[ "$mode" == normal || "$mode" == route-slice || "$mode" == openvpn || "$mode" == openvpn-proof ]] \
        || fail 'build mode record is invalid'
}

verify_run() {
    read_mode
    [[ -f "$output/artifact-seal.txt" && ! -L "$output/artifact-seal.txt" ]] \
        || fail 'build artifact receipt is missing or not a regular file'
    "$snapshot" --tree "$root" "$sha" "$source" || return 1
    mkdir "$temporary/reviewed" || return 1
    git -C "$root" archive "$sha" | tar -x -C "$temporary/reviewed" || return 1
    "$snapshot" --tree "$root" "$sha" "$temporary/reviewed" || return 1
    "$temporary/reviewed/Scripts/verify-signed-artifacts.sh" --live "$app" "$log" "$output/app.provisionprofile" "$source/Configurations/LocalSigning.xcconfig" "$mode" || return 1
    "$snapshot" --seal "$app" "$source/Configurations/LocalSigning.xcconfig" "$output/app.provisionprofile" "$mode" "$log" >"$temporary/seal.txt" || return 1
    cmp -s "$output/artifact-seal.txt" "$temporary/seal.txt" || fail 'built artifact or signing copy differs from its receipt'
}

# PRD #4 route-only slice: ZEOVPN_ROUTE_SLICE=1 compiles the slice into this
# signed run only. Unset or 0 is a normal run; anything else is refused.
case "${ZEOVPN_ROUTE_SLICE:-0}" in
    0) requested=normal ;;
    1) requested=route-slice ;;
    *) fail 'ZEOVPN_ROUTE_SLICE must be 0 or 1' ;;
esac
# PRD #125: ZEOVPN_OPENVPN=1 also builds the OpenVPN engine into this run only,
# and ZEOVPN_OPENVPN=proof its mode for the root proof as well. Such a build is
# for a test, not for an installation.
case "${ZEOVPN_OPENVPN:-0}" in
    0) ;;
    1) openvpn_mode=openvpn ;;
    proof) openvpn_mode=openvpn-proof ;;
    *) fail 'ZEOVPN_OPENVPN must be 0, 1 or proof' ;;
esac
if [[ -n "${openvpn_mode:-}" ]]; then
    [[ "$requested" == route-slice ]] || fail 'ZEOVPN_OPENVPN needs ZEOVPN_ROUTE_SLICE=1'
    requested="$openvpn_mode"
fi

if [[ "${1:-}" == '--verify' ]]; then
    [[ "$#" -eq 1 ]] || fail 'verify mode accepts no arguments'
    [[ -f "$output/source-sha" && "$(cat "$output/source-sha")" == "$sha" ]] \
        || fail 'build source SHA record is missing or different'
    read_mode
    # An explicit request must match the recorded mode; the record decides.
    [[ -z "${ZEOVPN_ROUTE_SLICE:-}${ZEOVPN_OPENVPN:-}" || "$requested" == "$mode" ]] \
        || fail "requested $requested mode, but this run was built in $mode mode"
    printf 'Verifying live app at %s (run %s) in %s mode.\n' "$sha" "$run" "$mode"
    verify_run
    printf 'Verified live app at %s (run %s) in %s mode.\n' "$sha" "$run" "$mode"
    exit 0
fi
mode="$requested"
[[ "$#" -eq 0 ]] || fail 'build mode accepts no arguments'
[[ ! -e "$output" ]] || fail 'this run already exists; choose a fresh ZEOVPN_LIVE_RUN to preserve frozen products'
signing="$root/Configurations/LocalSigning.xcconfig"
[[ ! -L "$root/Configurations" ]] || fail 'signing directory is a symlink'
[[ -f "$signing" && ! -L "$signing" ]] || fail 'a local signing configuration is required'
git -C "$root" check-ignore --no-index -q -- Configurations/LocalSigning.xcconfig \
    || fail 'the local signing configuration must be gitignored'
tracked_signing="$(git -C "$root" ls-files -- Configurations/LocalSigning.xcconfig)" \
    || fail 'could not inspect local signing tracking'
[[ -z "$tracked_signing" ]] \
    || fail 'the local signing configuration must not be tracked'

mkdir -p "$output"
mkdir "$source"
git -C "$root" archive "$sha" | tar -x -C "$source"
"$snapshot" --tree "$root" "$sha" "$source"
[[ -x "$source/Scripts/verify-signed-artifacts.sh" ]] || fail 'reviewed commit lacks the signed verifier'
"$snapshot" --copy-signing "$signing" "$source/Configurations/LocalSigning.xcconfig"
"$snapshot" --copy-profile "$source/Configurations/LocalSigning.xcconfig" "$output/app.provisionprofile"
"$snapshot" --tree "$root" "$sha" "$source"
printf '%s\n' "$sha" >"$output/source-sha"
printf '%s\n' "$mode" >"$mode_record"
swift_flags='$(inherited) -DZEOVPN_LIVE_XPC -DZEO_SIGNED_INTEGRATION'
[[ "$mode" == normal ]] || swift_flags+=' -DZEOVPN_ROUTE_SLICE'
openvpn=()
case "$mode" in
    openvpn) swift_flags+=' -DZEOVPN_OPENVPN'; openvpn=(ZEO_OPENVPN_ENGINE=YES) ;;
    openvpn-proof) swift_flags+=' -DZEOVPN_OPENVPN -DZEOVPN_OPENVPN_PROOF'; openvpn=(ZEO_OPENVPN_ENGINE=YES) ;;
esac

if ! "$source/Scripts/build-openconnect.sh" >"$output/dependencies.log" 2>&1; then
    fail 'dependency preparation failed; inspect the private dependencies.log in this run'
fi
if [[ "${#openvpn[@]}" -gt 0 ]] && ! "$source/Scripts/build-openvpn-runner.sh" >>"$output/dependencies.log" 2>&1; then
    fail 'the OpenVPN runner was not built; inspect the private dependencies.log in this run'
fi
printf 'Building frozen live app at %s (run %s) in %s mode. Build output stays in the private build.log.\n' "$sha" "$run" "$mode"
if ! xcodebuild \
    -project "$source/ZeoVPNBar.xcodeproj" \
    -scheme ZeoVPNBar-SignedIntegration \
    -configuration Integration \
    -destination 'generic/platform=macOS' \
    -derivedDataPath "$output/DerivedData" \
    ARCHS='arm64 x86_64' ONLY_ACTIVE_ARCH=NO \
    "OTHER_SWIFT_FLAGS=$swift_flags" ${openvpn[@]+"${openvpn[@]}"} \
    build >"$log" 2>&1; then
    fail 'signed build failed; inspect the private build.log in this run'
fi
"$snapshot" --tree "$root" "$sha" "$source"
"$snapshot" --seal "$app" "$source/Configurations/LocalSigning.xcconfig" "$output/app.provisionprofile" "$mode" "$log" >"$output/artifact-seal.txt"
verify_run >"$output/verification.log" 2>&1 \
    || fail 'live artifact verification failed; inspect the private verification.log in this run'
printf 'Verified frozen live app at %s (run %s) in %s mode. No install or registration performed.\n' "$sha" "$run" "$mode"
