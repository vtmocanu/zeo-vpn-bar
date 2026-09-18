#!/bin/bash
set -euo pipefail

app="${1:?usage: verify-app-bundle.sh /path/to/ZeoVPNBar.app}"
app_id='io.github.vtmocanu.zeo-vpn-bar'
helper_id='io.github.vtmocanu.zeo-vpn-bar.helper'
app_info="$app/Contents/Info.plist"
app_executable="$app/Contents/MacOS/ZeoVPNBar"
helper="$app/Contents/Resources/$helper_id"
daemon_plist="$app/Contents/Library/LaunchDaemons/$helper_id.plist"

fail() {
    printf 'bundle verification failed: %s\n' "$1" >&2
    exit 1
}

plist_value() {
    /usr/libexec/PlistBuddy -c "Print :$1" "$2" 2>/dev/null
}

require_universal() {
    local binary="$1"
    local archs
    local values
    archs="$(lipo -archs "$binary")"
    read -r -a values <<<"$archs"
    [[ "${#values[@]}" -eq 2 ]] || fail "$binary does not contain exactly two architectures"
    [[ " $archs " == *' arm64 '* ]] || fail "$binary is missing arm64"
    [[ " $archs " == *' x86_64 '* ]] || fail "$binary is missing x86_64"
}

require_unsigned_or_adhoc() {
    local binary="$1"
    local details
    if details="$(codesign -dv --verbose=4 "$binary" 2>&1)"; then
        [[ "$details" == *'Signature=adhoc'* ]] || fail "$binary has a non-ad-hoc signature"
        [[ "$details" == *'TeamIdentifier=not set'* ]] || fail "$binary unexpectedly has a Team ID"
    fi
}

[[ -d "$app" ]] || fail "app bundle is missing"
[[ -f "$app_info" ]] || fail "app Info.plist is missing"
[[ -x "$app_executable" ]] || fail "app executable is missing"
[[ -x "$helper" ]] || fail "helper is missing from Contents/Resources"
[[ -f "$daemon_plist" ]] || fail "launch daemon plist is missing"
[[ ! -e "$app/Contents/Library/LaunchServices/$helper_id" ]] || fail "legacy LaunchServices helper location is present"

plutil -lint "$app_info" >/dev/null
plutil -lint "$daemon_plist" >/dev/null

[[ "$(plist_value CFBundleIdentifier "$app_info")" == "$app_id" ]] || fail "app bundle identifier is incorrect"
[[ "$(plist_value CFBundleExecutable "$app_info")" == 'ZeoVPNBar' ]] || fail "app executable name is incorrect"
[[ "$(plist_value Label "$daemon_plist")" == "$helper_id" ]] || fail "launchd label is incorrect"
[[ "$(plist_value BundleProgram "$daemon_plist")" == "Contents/Resources/$helper_id" ]] || fail "BundleProgram is not the fixed relative helper path"
[[ "$(plist_value "MachServices:$helper_id" "$daemon_plist")" == 'true' ]] || fail "Mach service is missing or disabled"
[[ "$(plist_value MachServices "$daemon_plist" | grep -c ' = true')" -eq 1 ]] || fail "launch daemon plist contains an unexpected Mach service"

if plist_value Program "$daemon_plist" >/dev/null; then
    fail "legacy Program key is present"
fi
if plist_value ProgramArguments "$daemon_plist" >/dev/null; then
    fail "ProgramArguments is present"
fi
if plist_value SMPrivilegedExecutables "$app_info" >/dev/null; then
    fail "legacy SMJobBless authorization keys are present"
fi

require_universal "$app_executable"
require_universal "$helper"
require_unsigned_or_adhoc "$app_executable"
require_unsigned_or_adhoc "$helper"

app_requirement="$(plist_value ZeoVPNAuthorizedHelperRequirement "$app_info")"
[[ "$app_requirement" == *"identifier \"$helper_id\""* ]] || fail "app helper requirement has the wrong identifier"
[[ "$app_requirement" == *'certificate leaf[subject.OU]'* ]] || fail "app helper requirement has no Team ID clause"

for entitlement in \
    com.apple.security.get-task-allow \
    com.apple.security.cs.disable-library-validation \
    com.apple.security.cs.allow-dyld-environment-variables \
    com.apple.security.cs.allow-unsigned-executable-memory \
    com.apple.security.cs.disable-executable-page-protection \
    com.apple.security.cs.allow-jit; do
    [[ "$app_requirement" == *"! entitlement[\"$entitlement\"] exists"* ]] || fail "app requirement omits $entitlement"
done

for arch in arm64 x86_64; do
    helper_info="$(otool -arch "$arch" -P "$helper")"
    [[ "$helper_info" == *'<key>CFBundleIdentifier</key>'* ]] || fail "$arch helper has no embedded Info.plist"
    [[ "$helper_info" == *"<string>$helper_id</string>"* ]] || fail "$arch helper embedded identifier is incorrect"
    [[ "$helper_info" == *'<key>ZeoVPNAuthorizedClientRequirement</key>'* ]] || fail "$arch helper client requirement is missing"
    [[ "$helper_info" == *"identifier &quot;$app_id&quot;"* || "$helper_info" == *"identifier \"$app_id\""* ]] || fail "$arch helper client requirement has the wrong identifier"
    for entitlement in \
        com.apple.security.get-task-allow \
        com.apple.security.cs.disable-library-validation \
        com.apple.security.cs.allow-dyld-environment-variables \
        com.apple.security.cs.allow-unsigned-executable-memory \
        com.apple.security.cs.disable-executable-page-protection \
        com.apple.security.cs.allow-jit; do
        [[ "$helper_info" == *"! entitlement[\"$entitlement\"] exists"* ]] || fail "$arch helper requirement omits $entitlement"
    done
done

if otool -L "$app_executable" "$helper" | grep -F 'ServiceManagement.framework' >/dev/null; then
    fail "unsigned products link live daemon registration APIs"
fi

printf '%s\n' 'Bundle verification passed.'
