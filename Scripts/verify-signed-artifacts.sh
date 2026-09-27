#!/bin/bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
forbidden_entitlements=(
    com.apple.security.get-task-allow
    com.apple.security.cs.disable-library-validation
    com.apple.security.cs.allow-dyld-environment-variables
    com.apple.security.cs.allow-unsigned-executable-memory
    com.apple.security.cs.disable-executable-page-protection
    com.apple.security.cs.allow-jit
)

fail() {
    printf 'signed-artifact verification failed: %s\n' "$1" >&2
    exit 1
}

signature_details() {
    codesign -dv --verbose=4 "$1" 2>&1
}

team_identifier() {
    local details="$1"
    local line
    while IFS= read -r line; do
        if [[ "$line" == TeamIdentifier=* ]]; then
            printf '%s' "${line#TeamIdentifier=}"
            return 0
        fi
    done <<<"$details"
    return 0
}

verify_entitlements_data() {
    local label="$1"
    local entitlements="$2"
    local entitlement
    local key_path

    if [[ -z "$entitlements" ]]; then
        return 0
    fi
    printf '%s' "$entitlements" | plutil -lint - >/dev/null

    for entitlement in "${forbidden_entitlements[@]}"; do
        key_path="${entitlement//./\.}"
        if printf '%s' "$entitlements" \
            | plutil -extract "$key_path" raw -o - - >/dev/null 2>&1; then
            fail "$label contains forbidden entitlement $entitlement"
        fi
    done
}

verify_effective_entitlements() {
    local binary="$1"
    local entitlements
    entitlements="$(codesign -d --entitlements - "$binary" 2>/dev/null)"
    verify_entitlements_data "$binary" "$entitlements"
}

if [[ "${1:-}" == '--check-entitlements-plist' ]]; then
    fixture="${2:?usage: verify-signed-artifacts.sh --check-entitlements-plist FILE}"
    [[ "$#" -eq 2 ]] || fail 'entitlement fixture mode accepts exactly one file'
    fixture_data="$(plutil -convert xml1 -o - -- "$fixture")"
    verify_entitlements_data "$fixture" "$fixture_data"
    printf '%s\n' 'Entitlement fixture verification passed.'
    exit 0
fi

# The runner is nested code in Contents/Helpers, so the app's seal records
# the runner's signature. A runner signature that changes after the app was
# signed fails the app's strict verification ("nested code is modified or
# invalid"); this is the signing-order check. Nested code whose bytes change
# without a new signature passes the app's verification and fails only its
# own, so both run.
require_signing_order() {
    local bundle="$1"
    local nested="$2"
    codesign --verify --strict "$nested" 2>/dev/null || fail "$nested does not verify"
    codesign --verify --strict "$bundle" 2>/dev/null \
        || fail "$bundle does not verify; nested code was signed after the bundle or modified"
}

if [[ "${1:-}" == '--check-signing-order' ]]; then
    [[ "$#" -eq 3 ]] || fail 'usage: verify-signed-artifacts.sh --check-signing-order BUNDLE NESTED'
    require_signing_order "$2" "$3"
    printf '%s\n' 'Signing-order verification passed.'
    exit 0
fi

app="${1:?usage: verify-signed-artifacts.sh /path/to/ZeoVPNBar.app}"
helper="$app/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
runner="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"

[[ -d "$app" ]] || fail 'app bundle is missing'
[[ -x "$helper" ]] || fail 'embedded helper is missing'
[[ -x "$runner" ]] || fail 'embedded runner is missing'
codesign --verify --strict "$app"
codesign --verify --strict "$helper"
require_signing_order "$app" "$runner"

app_details="$(signature_details "$app")"
helper_details="$(signature_details "$helper")"
runner_details="$(signature_details "$runner")"
for details in "$app_details" "$helper_details" "$runner_details"; do
    [[ "$details" != *'Signature=adhoc'* ]] || fail 'ad hoc signatures are not accepted'
    [[ "$details" == *'flags='*'runtime'* ]] || fail 'hardened runtime flag is missing'
    [[ "$details" == *'Authority=Apple Development:'* ]] \
        || fail 'the fixture lane requires an Apple Development identity'
done

app_team="$(team_identifier "$app_details")"
helper_team="$(team_identifier "$helper_details")"
[[ "$app_team" =~ ^[A-Z0-9]{10}$ ]] || fail 'app Team ID is missing or invalid'
[[ "$helper_team" == "$app_team" ]] || fail 'app and helper Team IDs differ'
[[ "$(team_identifier "$runner_details")" == "$app_team" ]] || fail 'app and runner Team IDs differ'

"$script_dir/verify-app-bundle.sh" --signed "$app_team" "$app"
verify_effective_entitlements "$app"
verify_effective_entitlements "$helper"
verify_effective_entitlements "$runner"
printf '%s\n' 'Signed-artifact requirements, flags, and entitlements verification passed.'
