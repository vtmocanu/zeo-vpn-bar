#!/bin/bash
# The app's side of the OpenVPN root case (PRD #125): a test program in a copy
# of a signed app, for this Mac only. Nothing of it is installed or released,
# and nothing is registered or started here.
#
#   Scripts/build-openvpn-lane.sh compile             compiles the program
#   Scripts/build-openvpn-lane.sh check-runners       offers each runner as the other
#   Scripts/build-openvpn-lane.sh try-signing FOLDER  signs a small file
#   Scripts/build-openvpn-lane.sh assemble FOLDER     makes FOLDER/lane.noindex/ZeoVPNBar.app
#
# check-runners asks the compiled program, which has the app's own check and its
# identities of the two signed runners: each must be accepted as itself and
# refused as the other. It only reads the build.
#
# try-signing shows, before any VPN is ended, that macOS signs without asking.
# Its file has another identifier than the app, and is deleted at once.
#
# All take ZEOVPN_LIVE_SHA and ZEOVPN_LIVE_RUN of a run that build-live-app.sh
# has built with ZEOVPN_OPENVPN=1. The compiled program is not signed with an
# identity, so no helper talks to it. The copy is: a program with the app's
# identifier, which any program of this user could start. So it is made late,
# in a private folder (mode 0700) that the caller deletes.
#
# The copy has no entitlements and no provisioning profile: with the app's
# ones it could read the passwords that Zeo has saved.
set -euo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
sha="${ZEOVPN_LIVE_SHA:-}"
run="${ZEOVPN_LIVE_RUN:-first}"
fail() { printf 'openvpn lane failed: %s\n' "$1" >&2; exit 1; }
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail 'set ZEOVPN_LIVE_SHA to a full reviewed commit SHA'
[[ "$run" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || fail 'ZEOVPN_LIVE_RUN must be a simple run name'
mode="${1:-}"
case "$mode" in
    compile|check-runners) [[ "$#" -eq 1 ]] || fail "$mode takes no arguments" ;;
    assemble) [[ "$#" -eq 2 && "$2" == /* ]] || fail 'assemble takes the absolute path of a folder' ;;
    try-signing) [[ "$#" -eq 2 && "$2" == /* ]] || fail 'try-signing takes the absolute path of a folder' ;;
    *) fail 'expected compile, check-runners, try-signing FOLDER or assemble FOLDER' ;;
esac

name='io.github.vtmocanu.zeo-vpn-bar'
program=ZeoVPNOpenVPNLane
marker='ZEOVPN-OPENVPN-PROOF-BUILD-v1'
adhoc_marker='ZEOVPN-ADHOC-RUNNER-VERIFIER-v1'
built="$root/.build/live-app/$sha/$run"
app="$built/DerivedData/Build/Products/Integration/ZeoVPNBar.app"
output="$root/.build/openvpn-lane.noindex/$sha/$run"
nested=(
    "Contents/Resources/$name.helper"
    "Contents/Helpers/$name.openconnect-runner"
    "Contents/Helpers/$name.openvpn-runner"
    Contents/Helpers/zeovpn
)
temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-openvpn-lane.XXXXXX")"
unfinished=''
finish() {
    rm -rf "$temporary"
    [[ -z "$unfinished" ]] || rm -rf "$unfinished"
}
trap finish EXIT

field() {
    local details="$1" key="$2" line
    while IFS= read -r line; do
        if [[ "$line" == "$key="* ]]; then
            printf '%s' "${line#"$key="}"
            return 0
        fi
    done <<<"$details"
    return 0
}
hashes() {
    (cd "$1" && shasum -a 256 "${nested[@]}")
}

# The build is the reviewed one, unchanged, and has the OpenVPN engine. This
# takes a while, so `assemble` compares it with what was seen here.
if [[ "$mode" == compile ]]; then
    ZEOVPN_OPENVPN=1 "$root/Scripts/build-live-app.sh" --verify >"$temporary/verify.log" 2>&1 \
        || fail 'the signed build with OpenVPN is missing or not as it was built'
fi
codesign --verify --strict --deep "$app" 2>/dev/null || fail 'the signature of the app is not right'
details="$(codesign -d --verbose=4 "$app" 2>&1)" || fail 'the signature of the app cannot be read'
identifier="$(field "$details" Identifier)"
team="$(field "$details" TeamIdentifier)"
[[ "$identifier" == "$name" ]] || fail 'the app has another identifier'
[[ "$team" =~ ^[A-Z0-9]{10}$ ]] || fail 'the app has no team'
app_hash="$(field "$details" CDHash)"
[[ "$app_hash" =~ ^[0-9a-f]{40}$ ]] || fail 'the app has no code hash'

if [[ "$mode" == compile ]]; then
    [[ ! -e "$output" ]] || fail 'the program of this run is there already'
    mkdir -p "$output"
    unfinished="$output"
    source="$output/source"
    mkdir "$source"
    git -C "$root" archive "$sha" | tar -x -C "$source"
    "$source/Scripts/check-live-app-snapshot.sh" --tree "$root" "$sha" "$source"
    # The app's own way: from the signed runners that it will start.
    mkdir "$temporary/identity"
    env SCRIPT_INPUT_FILE_1="$app/Contents/Helpers/$name.openconnect-runner" \
        SCRIPT_OUTPUT_FILE_0="$source/Tests/OpenVPNLane/GeneratedRunnerIdentity.swift" \
        ZEO_OPENVPN_SIGNED_RUNNER="$app/Contents/Helpers/$name.openvpn-runner" \
        ZEO_OPENVPN_ENGINE=YES CONFIGURATION=Integration DEVELOPMENT_TEAM="$team" TEMP_DIR="$temporary/identity" \
        SWIFT_ACTIVE_COMPILATION_CONDITIONS='' OTHER_SWIFT_FLAGS='-DZEOVPN_OPENVPN -DZEO_SIGNED_INTEGRATION' \
        "$source/Scripts/generate-runner-identity.sh" generate
    # A release build, as the app is: a debug one would check the runners by
    # their hashes alone. The program uses inner parts of the app's modules.
    (
        cd "$source"
        Scripts/native-swift/swift build -c release --scratch-path "$output/scratch" --product "$program" -Xswiftc -enable-testing \
            -Xswiftc -DZEOVPN_LIVE_XPC -Xswiftc -DZEO_SIGNED_INTEGRATION \
            -Xswiftc -DZEOVPN_OPENVPN -Xswiftc -DZEOVPN_OPENVPN_LANE
    ) >"$output/build.log" 2>&1 || { unfinished=''; fail "the program was not built; see $output/build.log"; }
    cp "$output/scratch/release/$program" "$output/$program"
    strings -a "$output/$program" >"$temporary/strings"
    grep -qF -- "$marker" "$temporary/strings" || fail 'the program has no marker'
    ! grep -qF -- "$adhoc_marker" "$temporary/strings" || fail 'the program checks the runners as a development build does'
    # The copy loads nothing that is not the system's.
    otool -L "$output/$program" >"$temporary/libraries"
    if sed 1d "$temporary/libraries" | grep -vE '^[[:space:]]+(/usr/lib/|/System/Library/)' >"$temporary/others"; then
        fail "the program needs other libraries; see otool -L $output/$program"
    fi
    (cd "$output" && shasum -a 256 "$program") >"$output/program.sha256"
    printf '%s\n' "$app_hash" >"$output/app.cdhash"
    hashes "$app" >"$output/nested.sha256"
    unfinished=''
    printf 'Compiled the OpenVPN test program for %s (run %s). It is not signed.\n' "$sha" "$run"
    exit 0
fi

# The program is the compiled one, for exactly this app and its nested programs.
check_program() {
    [[ -f "$output/$program" && -f "$output/program.sha256" && -f "$output/nested.sha256" && -f "$output/app.cdhash" ]] \
        || fail 'the program is not compiled'
    [[ "$(cat "$output/app.cdhash")" == "$app_hash" ]] || fail 'the app is not the one that the program was compiled for'
    (cd "$output" && shasum -a 256 -c program.sha256) >/dev/null 2>&1 || fail 'the compiled program was changed'
    hashes "$app" >"$temporary/now.sha256"
    cmp -s "$output/nested.sha256" "$temporary/now.sha256" || fail 'the program was compiled for other runners or another helper'
}
if [[ "$mode" == check-runners ]]; then
    check_program
    "$output/$program" --check-runners "$app/Contents/Helpers" || fail 'a runner was not accepted as itself, or not refused as the other'
    exit 0
fi

folder="$2"
[[ -d "$folder" && ! -L "$folder" ]] || fail 'the folder is not there'
[[ "$(stat -f '%u %Lp' "$folder")" == "$(id -u) 700" ]] || fail 'the folder must belong to you, with mode 0700'

# Exactly the certificate that signed the app, not one with a like name.
codesign -d --extract-certificates="$temporary/leaf" "$app" 2>/dev/null || fail 'the certificate of the app cannot be read'
certificate="$(shasum -a 1 "$temporary/leaf0")"
certificate="${certificate%% *}"
[[ "$certificate" =~ ^[0-9a-f]{40}$ ]] || fail 'the certificate of the app has no hash'
if [[ "$mode" == try-signing ]]; then
    printf 'nothing\n' >"$temporary/file"
    codesign --sign "$certificate" --identifier openvpn-lane-signing-check --timestamp=none "$temporary/file" 2>"$temporary/sign.log" \
        || fail 'macOS does not sign now'
    codesign --verify --strict "$temporary/file" 2>/dev/null || fail 'the signature of the small file is not right'
    printf 'ready\n'
    exit 0
fi

check_program

place="$folder/lane.noindex"
[[ ! -e "$place" && ! -L "$place" && ! -e "$folder/keychain-group" ]] || fail 'the folder has a copy already'
mkdir -m 0700 "$place"
unfinished="$place"
copy="$place/ZeoVPNBar.app"

codesign -d --entitlements - --xml "$app" >"$temporary/app.entitlements" 2>/dev/null || fail 'the entitlements of the app cannot be read'
group="$(plutil -extract keychain-access-groups.0 raw -o - "$temporary/app.entitlements")" || fail 'the app has no Keychain group'
[[ "$group" == *".$name" ]] || fail 'the Keychain group of the app is unexpected'

ditto "$app" "$copy"
rm "$copy/Contents/embedded.provisionprofile"
rm "$copy/Contents/MacOS/ZeoVPNBar"
cp "$output/$program" "$copy/Contents/MacOS/ZeoVPNBar"
chmod 0755 "$copy/Contents/MacOS/ZeoVPNBar"
# Only the outer app. Without --deep the nested programs keep their signatures,
# and without --entitlements and --preserve-metadata it gets none.
codesign --force --sign "$certificate" --identifier "$identifier" --options runtime --timestamp=none "$copy" 2>"$temporary/sign.log" \
    || fail 'macOS did not sign the copy'

# The finished copy, as the helper and the app's side will see it.
codesign --verify --strict --deep "$copy" 2>/dev/null || fail 'the signature of the copy is not right'
details="$(codesign -d --verbose=4 "$copy" 2>&1)" || fail 'the signature of the copy cannot be read'
[[ "$(field "$details" Identifier)" == "$identifier" ]] || fail 'the copy has another identifier'
[[ "$(field "$details" TeamIdentifier)" == "$team" ]] || fail 'the copy has another team'
directory="$(grep '^CodeDirectory ' <<<"$details")" || fail 'the copy has no code directory'
[[ "$directory" == *'(runtime)'* ]] || fail 'the copy does not have exactly the hardened runtime'
entitlements="$(codesign -d --entitlements - --xml "$copy" 2>/dev/null)" || fail 'the entitlements of the copy cannot be read'
[[ -z "$entitlements" ]] || fail 'the copy has entitlements'
[[ ! -e "$copy/Contents/embedded.provisionprofile" ]] || fail 'the copy has a provisioning profile'
# The requirement inside the helper itself, and the app's one for the helper.
helper="$copy/Contents/Resources/$name.helper"
for arch in arm64 x86_64; do
    requirement="$(otool -arch "$arch" -X -P "$helper" | plutil -extract ZeoVPNAuthorizedClientRequirement raw -o - -)" \
        || fail 'the helper does not say whom it talks to'
    codesign --verify --strict -R="$requirement" "$copy" 2>/dev/null || fail 'the copy does not satisfy the requirement of the helper'
done
cmp -s "$app/Contents/Info.plist" "$copy/Contents/Info.plist" || fail 'the Info.plist of the copy is another one'
requirement="$(plutil -extract ZeoVPNAuthorizedHelperRequirement raw -o - "$copy/Contents/Info.plist")" \
    || fail 'the copy does not say which helper it talks to'
codesign --verify --strict -R="$requirement" "$helper" 2>/dev/null || fail 'the helper does not satisfy the requirement of the copy'
hashes "$copy" >"$temporary/copy.sha256"
cmp -s "$output/nested.sha256" "$temporary/copy.sha256" || fail 'the helper or a runner in the copy is not that of the app'

code_hash="$(field "$details" CDHash)"
[[ "$code_hash" =~ ^[0-9a-f]{40}$ ]] || fail 'the copy has no code hash'
printf '%s\n' "$group" >"$folder/keychain-group"
unfinished=''
printf '%s\n' "$code_hash"
