#!/bin/bash
set -euo pipefail

signature_mode='unsigned'
expected_team_id=''
if [[ "${1:-}" == '--signed' ]]; then
    [[ "$#" -eq 3 ]] || {
        printf '%s\n' 'usage: verify-app-bundle.sh --signed TEAMID /path/to/ZeoVPNBar.app' >&2
        exit 2
    }
    signature_mode='signed'
    expected_team_id="$2"
    app="$3"
else
    app="${1:?usage: verify-app-bundle.sh /path/to/ZeoVPNBar.app}"
fi

app_id='io.github.vtmocanu.zeo-vpn-bar'
helper_id='io.github.vtmocanu.zeo-vpn-bar.helper'
app_info="$app/Contents/Info.plist"
app_executable="$app/Contents/MacOS/ZeoVPNBar"
helper="$app/Contents/Resources/$helper_id"
daemon_plist="$app/Contents/Library/LaunchDaemons/$helper_id.plist"
forbidden_entitlements=(
    com.apple.security.get-task-allow
    com.apple.security.cs.disable-library-validation
    com.apple.security.cs.allow-dyld-environment-variables
    com.apple.security.cs.allow-unsigned-executable-memory
    com.apple.security.cs.disable-executable-page-protection
    com.apple.security.cs.allow-jit
)

fail() {
    printf 'bundle verification failed: %s\n' "$1" >&2
    exit 1
}

if [[ "$signature_mode" == 'signed' && ! "$expected_team_id" =~ ^[A-Z0-9]{10}$ ]]; then
    fail 'signed verification requires a canonical Team ID'
fi

plist_value() {
    /usr/libexec/PlistBuddy -c "Print :$1" "$2" 2>/dev/null
}

requirement_prefix() {
    local identifier="$1"
    printf '%s' "anchor apple generic and identifier \"$identifier\" and certificate leaf[subject.OU] = \""
}

requirement_suffix() {
    printf '%s' '" and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.allow-unsigned-executable-memory"] exists and ! entitlement["com.apple.security.cs.disable-executable-page-protection"] exists and ! entitlement["com.apple.security.cs.allow-jit"] exists'
}

validate_requirement() {
    local value="$1"
    local identifier="$2"
    local label="$3"
    local prefix
    local suffix
    local team_id
    prefix="$(requirement_prefix "$identifier")"
    suffix="$(requirement_suffix)"

    [[ "$value" == "$prefix"*"$suffix" ]] || fail "$label does not match the exact requirement template"
    team_id="${value:${#prefix}:${#value}-${#prefix}-${#suffix}}"
    [[ "$value" == "$prefix$team_id$suffix" ]] || fail "$label contains unexpected requirement text"
    if [[ -n "$team_id" && ! "$team_id" =~ ^[A-Z0-9]{10}$ ]]; then
        fail "$label contains an invalid Team ID"
    fi
    csreq -r="$value" -t >/dev/null || fail "$label does not compile as a Security requirement"
    printf '%s' "$team_id"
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

# Fails when `absent` appears in any architecture slice of `binary`, or when a
# `present` control string is missing from one. `strings -a` reads every
# section, so it still sees Swift type metadata names after symbols are
# stripped; the controls prove the scan reads the slice it claims to.
require_slice_strings() {
    local binary="$1"
    local absent="$2"
    shift 2
    local slices
    local arch
    local slice
    local text
    local control
    slices="$(mktemp -d "${TMPDIR:-/tmp}/zeo-slices.XXXXXX")"
    for arch in $(lipo -archs "$binary"); do
        slice="$slices/$arch"
        lipo -thin "$arch" "$binary" -output "$slice"
        text="$(strings -a "$slice")"
        for control in "$@"; do
            if ! grep -F -- "$control" <<<"$text" >/dev/null; then
                rm -rf "$slices"
                fail "$arch slice of $binary lacks positive control $control"
            fi
        done
        if grep -F -- "$absent" <<<"$text" >/dev/null; then
            rm -rf "$slices"
            fail "$arch slice of $binary contains $absent"
        fi
    done
    rm -rf "$slices"
}

require_unsigned_or_adhoc() {
    local binary="$1"
    local details
    if details="$(codesign -dv --verbose=4 "$binary" 2>&1)"; then
        [[ "$details" == *'Signature=adhoc'* ]] || fail "$binary has a non-ad-hoc signature"
        [[ "$details" == *'TeamIdentifier=not set'* ]] || fail "$binary unexpectedly has a Team ID"
    fi
}

[[ -d "$app" ]] || fail 'app bundle is missing'
[[ -f "$app_info" ]] || fail 'app Info.plist is missing'
[[ -x "$app_executable" ]] || fail 'app executable is missing'
[[ -x "$helper" ]] || fail 'helper is missing from Contents/Resources'
[[ -f "$daemon_plist" ]] || fail 'launch daemon plist is missing'
[[ ! -e "$app/Contents/MacOS/ZeoVPNBar.debug.dylib" ]] || fail 'debug dylib is present'
[[ ! -e "$app/Contents/MacOS/__preview.dylib" ]] || fail 'preview dylib is present'
[[ ! -e "$app/Contents/Library/LaunchServices/$helper_id" ]] || fail 'legacy LaunchServices helper location is present'

plutil -lint "$app_info" >/dev/null
plutil -lint "$daemon_plist" >/dev/null

[[ "$(plist_value CFBundleIdentifier "$app_info")" == "$app_id" ]] || fail 'app bundle identifier is incorrect'
[[ "$(plist_value CFBundleExecutable "$app_info")" == 'ZeoVPNBar' ]] || fail 'app executable name is incorrect'
[[ "$(plist_value Label "$daemon_plist")" == "$helper_id" ]] || fail 'launchd label is incorrect'
[[ "$(plist_value BundleProgram "$daemon_plist")" == "Contents/Resources/$helper_id" ]] || fail 'BundleProgram is not the fixed relative helper path'
[[ "$(plist_value "MachServices:$helper_id" "$daemon_plist")" == 'true' ]] || fail 'Mach service is missing or disabled'
[[ "$(plist_value MachServices "$daemon_plist" | grep -c ' = true')" -eq 1 ]] || fail 'launch daemon plist contains an unexpected Mach service'

if plist_value Program "$daemon_plist" >/dev/null; then
    fail 'legacy Program key is present'
fi
if plist_value ProgramArguments "$daemon_plist" >/dev/null; then
    fail 'ProgramArguments is present'
fi
if plist_value EnvironmentVariables "$daemon_plist" >/dev/null; then
    fail 'launch daemon plist sets EnvironmentVariables'
fi
if plist_value SMPrivilegedExecutables "$app_info" >/dev/null; then
    fail 'legacy SMJobBless authorization keys are present'
fi

require_universal "$app_executable"
require_universal "$helper"
if [[ "$signature_mode" == 'unsigned' ]]; then
    require_unsigned_or_adhoc "$app_executable"
    require_unsigned_or_adhoc "$helper"
fi

app_requirement="$(plist_value ZeoVPNAuthorizedHelperRequirement "$app_info")"
app_team_id="$(validate_requirement "$app_requirement" "$helper_id" 'app helper requirement')"
if [[ "$signature_mode" == 'signed' && "$app_team_id" != "$expected_team_id" ]]; then
    fail 'embedded requirement Team ID differs from the code signature Team ID'
fi

helper_requirement=''
for arch in arm64 x86_64; do
    arch_requirement="$(
        otool -arch "$arch" -X -P "$helper" \
            | plutil -extract ZeoVPNAuthorizedClientRequirement raw -o - -
    )"
    arch_team_id="$(validate_requirement "$arch_requirement" "$app_id" "$arch helper client requirement")"
    [[ "$arch_team_id" == "$app_team_id" ]] || fail "$arch helper Team ID differs from the app requirement"
    if [[ -n "$helper_requirement" ]]; then
        [[ "$arch_requirement" == "$helper_requirement" ]] || fail 'helper architectures embed different client requirements'
    fi
    helper_requirement="$arch_requirement"
done

for entitlement in "${forbidden_entitlements[@]}"; do
    [[ "$app_requirement" == *"! entitlement[\"$entitlement\"] exists"* ]] || fail "app requirement omits $entitlement"
    [[ "$helper_requirement" == *"! entitlement[\"$entitlement\"] exists"* ]] || fail "helper requirement omits $entitlement"
done

if [[ "$signature_mode" == 'unsigned' ]] \
    && otool -L "$app_executable" "$helper" | grep -F 'ServiceManagement.framework' >/dev/null; then
    fail 'unsigned products link live daemon registration APIs'
fi

# The in-memory Keychain double lives in a test-only target; neither product
# may carry it.
require_slice_strings "$app_executable" InMemoryCredentialBackend SystemKeychainBackend PrivilegedHelperClient
require_slice_strings "$helper" InMemoryCredentialBackend LeaseCoordinator

printf '%s\n' 'Bundle verification passed.'
