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
    printf '%s' "$entitlements" | plutil -lint - >/dev/null \
        || fail "$label entitlement output is not a plist"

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
    local entitlements arch
    # A successful empty result means no entitlement blob. An inspection
    # failure must not be mistaken for that result. Request plist XML because
    # current codesign defaults to a human-readable dictionary representation.
    for arch in arm64 x86_64; do
        entitlements="$(codesign -d --entitlements - --xml --arch "$arch" "$binary" 2>/dev/null)" \
            || fail "$binary entitlement inspection failed"
        verify_entitlements_data "$binary" "$entitlements"
        if [[ "$binary" == "$app" ]]; then
            check_app_entitlements "$entitlements" "$app_team" "$provisioning_temporary"
            codesign -d --arch "$arch" --extract-certificates="$provisioning_temporary/app-leaf-" "$binary" >/dev/null 2>&1 \
                || fail 'app signing leaf extraction failed'
            app_profile_allows_certificate "$provisioning_temporary/app-leaf-0" "$provisioning_temporary" \
                || fail 'actual app signing leaf is not authorized by the profile'
        elif [[ "$binary" == "$helper" && -n "$entitlements" ]]; then
            [[ "$(printf '%s' "$entitlements" | plutil -convert json -o - -)" == '{}' ]] \
                || fail 'helper effective entitlements must remain empty'
        elif [[ "$binary" == "$runner" || "$binary" == "$openvpn_runner" ]]; then
            [[ -z "$entitlements" ]] || fail 'runner must have no entitlement blob'
        fi
    done
}

# Modules that contain route-slice code. RunnerTrust contains none: the
# global define may reach it unused and is not checked there.
route_slice_modules=(HelperClient ZeoVPNBarUI ZeoVPNHelperCore VPNRuntime OpenConnectEngine OpenVPNEngine PrivilegedIPC OpenConnectRunnerCore)
route_slice_marker='ZEOVPN-ROUTE-SLICE-BUILD-v1'
# Modules that contain code for ZEOVPN_OPENVPN (PRD #125).
openvpn_modules=(HelperClient ZeoVPNBarUI ZeoVPNHelperCore PrivilegedIPC)

# Each mode has all of the one before it: openvpn also has the OpenVPN engine,
# openvpn-proof also the mode for its root proof.
require_live_mode() {
    case "$1" in
        normal | route-slice | openvpn | openvpn-proof) ;;
        *) fail "unknown live build mode: $1" ;;
    esac
}
has_openvpn() { [[ "$1" == openvpn || "$1" == openvpn-proof ]]; }

# Every compiler invocation of these modules, in both slices, has the condition.
require_condition() {
    local log="$1" condition="$2" module arch line normalized found
    shift 2
    for module in "$@"; do
        for arch in arm64 x86_64; do
            found=NO
            while IFS= read -r line; do
                [[ "$line" == *'swiftc '* && "$line" == *" -module-name $module "* \
                    && "$line" == *" -target $arch-apple-macos"* ]] || continue
                found=YES
                normalized=" ${line//-D /-D} "
                [[ "$normalized" == *" -D$condition "* ]] \
                    || fail "$module $arch compiler invocation omits $condition"
            done <"$log"
            [[ "$found" == YES ]] || fail "$module $arch compiler invocation is missing"
        done
    done
}

# No compiler invocation of any module has the condition.
refuse_condition() {
    local log="$1" condition="$2" label="$3" line normalized
    while IFS= read -r line; do
        [[ "$line" == *'swiftc '* ]] || continue
        normalized=" ${line//-D /-D} "
        [[ "$normalized" != *" -D$condition "* ]] || fail "a $label live build compiler invocation enables $condition"
    done <"$log"
}

# Read compiler invocations, rather than showBuildSettings: project settings
# alone do not establish which flags reached the package targets.
verify_live_build_log() {
    local log="$1" mode="$2" module arch line normalized found
    require_live_mode "$mode"
    [[ -f "$log" && ! -L "$log" ]] || fail 'live build compiler log is missing'
    for module in HelperClient ZeoVPNBarUI RunnerTrust ZeoVPNHelperCore; do
        for arch in arm64 x86_64; do
            found=NO
            while IFS= read -r line; do
                [[ "$line" == *'swiftc '* && "$line" == *" -module-name $module "* \
                    && "$line" == *" -target $arch-apple-macos"* ]] || continue
                found=YES
                normalized=" ${line//-D /-D} "
                [[ "$normalized" == *' -DZEOVPN_LIVE_XPC '* ]] \
                    || fail "$module $arch compiler invocation omits ZEOVPN_LIVE_XPC"
                [[ "$normalized" == *' -DZEO_SIGNED_INTEGRATION '* ]] \
                    || fail "$module $arch compiler invocation omits ZEO_SIGNED_INTEGRATION"
                [[ "$normalized" != *' -DDEBUG '* && "$normalized" != *' -DZEOVPN_ADHOC_RUNNER '* ]] \
                    || fail "$module $arch compiler invocation enables debug or ad hoc code"
            done <"$log"
            [[ "$found" == YES ]] || fail "$module $arch compiler invocation is missing"
        done
    done
    if [[ "$mode" == normal ]]; then
        refuse_condition "$log" ZEOVPN_ROUTE_SLICE normal
    else
        require_condition "$log" ZEOVPN_ROUTE_SLICE "${route_slice_modules[@]}"
    fi
    if has_openvpn "$mode"; then
        require_condition "$log" ZEOVPN_OPENVPN "${openvpn_modules[@]}"
    else
        refuse_condition "$log" ZEOVPN_OPENVPN "$mode"
    fi
    if [[ "$mode" == openvpn-proof ]]; then
        require_condition "$log" ZEOVPN_OPENVPN_PROOF ZeoVPNBarUI
    else
        refuse_condition "$log" ZEOVPN_OPENVPN_PROOF "$mode"
    fi
}

# The route-slice marker is required in both slices of a run with routes, in its
# app and helper, and rejected in every other build.
verify_route_slice_marker() {
    local executable="$1" label="$2" mode="$3" arch text
    require_live_mode "$mode"
    [[ -f "$executable" ]] || fail "$label executable is missing"
    for arch in arm64 x86_64; do
        text="$(strings -a -arch "$arch" "$executable")" || fail "cannot read $label $arch slice"
        if grep -F "$route_slice_marker" <<<"$text" >/dev/null; then
            [[ "$mode" != normal ]] || fail "$label $arch slice includes the route-slice marker"
        else
            [[ "$mode" == normal ]] || fail "route-slice $label $arch slice omits the route-slice marker"
        fi
    done
}

verify_live_code() {
    local executable="$1" label="$2" arch text marker
    shift 2
    [[ -f "$executable" ]] || fail "live $label executable is missing"
    for arch in arm64 x86_64; do
        # strings -arch reads just that Mach-O slice. The backend is a
        # positive control, also required by the ordinary bundle verifier.
        text="$(strings -a -arch "$arch" "$executable")" || fail "cannot read live $label $arch slice"
        for marker in "$@"; do
            grep -F "$marker" <<<"$text" >/dev/null || fail "live $label $arch slice omits $marker"
        done
        if grep -F 'ZEOVPN-ADHOC-RUNNER-VERIFIER-v1' <<<"$text" >/dev/null; then
            fail "live $label $arch slice includes the ad hoc runner verifier"
        fi
    done
}

if [[ "${1:-}" == '--check-live-build-log' ]]; then
    [[ "$#" -eq 3 ]] || fail 'usage: --check-live-build-log LOG MODE'
    verify_live_build_log "$2" "$3"
    printf '%s\n' "Live package compiler flags verified for both architectures ($3 mode)."
    exit 0
fi
if [[ "${1:-}" == '--check-route-slice-marker' ]]; then
    [[ "$#" -eq 4 ]] || fail 'usage: --check-route-slice-marker EXECUTABLE LABEL MODE'
    verify_route_slice_marker "$2" "$3" "$4"
    printf '%s\n' "Route-slice marker verified for both architectures ($4 mode)."
    exit 0
fi
if [[ "${1:-}" == '--check-live-code' ]]; then
    [[ "$#" -eq 2 ]] || fail 'usage: --check-live-code EXECUTABLE'
    verify_live_code "$2" app SystemKeychainBackend LiveXPCTransport ReopeningTransport LiveHelperStatusSource
    printf '%s\n' 'Live app code presence verified for both architectures.'
    exit 0
fi
if [[ "${1:-}" == '--check-live-helper-code' ]]; then
    [[ "$#" -eq 2 ]] || fail 'usage: --check-live-helper-code EXECUTABLE'
    verify_live_code "$2" helper LeaseCoordinator LiveHelperListener
    printf '%s\n' 'Live helper code presence verified for both architectures.'
    exit 0
fi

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
    codesign --verify --strict --all-architectures "$nested" 2>/dev/null || fail "$nested does not verify"
    codesign --verify --strict --all-architectures "$bundle" 2>/dev/null \
        || fail "$bundle does not verify; nested code was signed after the bundle or modified"
}

if [[ "${1:-}" == '--check-signing-order' ]]; then
    [[ "$#" -eq 3 ]] || fail 'usage: verify-signed-artifacts.sh --check-signing-order BUNDLE NESTED'
    require_signing_order "$2" "$3"
    printf '%s\n' 'Signing-order verification passed.'
    exit 0
fi

live_log=''; selected_profile=''; signing_config=''; live_mode=normal
if [[ "${1:-}" == '--live' ]]; then
    [[ "$#" -eq 6 ]] || fail 'usage: verify-signed-artifacts.sh --live APP BUILD_LOG FROZEN_PROFILE SIGNING_CONFIG MODE'
    app="$2"
    live_log="$3"
    selected_profile="$4"
    signing_config="$5"
    live_mode="$6"
    require_live_mode "$live_mode"
else
    [[ "$#" -eq 1 ]] || fail 'usage: verify-signed-artifacts.sh APP'
    app="$1"
fi
umask 077
provisioning_temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-app-profile.XXXXXX")"
trap 'rm -rf "$provisioning_temporary"' EXIT
source "$script_dir/app-integration-provisioning.sh"
# Without a signing file that names another one, only the project's own app
# identifier is accepted.
if [[ -n "$signing_config" ]]; then
    configured="$("$script_dir/check-live-app-snapshot.sh" --app-identifier "$signing_config")" \
        || fail 'signing file is invalid'
    [[ -z "$configured" ]] || select_app_identifier "$configured"
fi
helper="$app/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
runner="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
openvpn_runner="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner"
cli="$app/Contents/Helpers/zeovpn"

[[ -d "$app" ]] || fail 'app bundle is missing'
[[ -x "$helper" ]] || fail 'embedded helper is missing'
[[ -x "$runner" ]] || fail 'embedded runner is missing'
[[ -x "$cli" ]] || fail 'embedded command-line tool is missing'
programs=("$app" "$helper" "$runner" "$cli")
if has_openvpn "$live_mode"; then
    [[ -x "$openvpn_runner" ]] || fail 'embedded OpenVPN runner is missing'
    programs+=("$openvpn_runner")
fi
codesign --verify --strict --all-architectures "$app"
codesign --verify --strict --all-architectures "$helper"
require_signing_order "$app" "$runner"
require_signing_order "$app" "$cli"
! has_openvpn "$live_mode" || require_signing_order "$app" "$openvpn_runner"

app_details="$(signature_details "$app")"
helper_details="$(signature_details "$helper")"
runner_details="$(signature_details "$runner")"
cli_details="$(signature_details "$cli")"
for details in "$app_details" "$helper_details" "$runner_details" "$cli_details"; do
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
[[ "$(team_identifier "$cli_details")" == "$app_team" ]] || fail 'app and command-line tool Team IDs differ'

for binary in "${programs[@]}"; do
    for arch in arm64 x86_64; do
        details="$(codesign -dv --verbose=4 --arch "$arch" "$binary" 2>&1)" \
            || fail 'per-architecture signature inspection failed'
        [[ "$(team_identifier "$details")" == "$app_team" ]] || fail 'per-architecture signer team differs'
        [[ "$details" != *'Signature=adhoc'* && "$details" == *'flags='*'runtime'* \
            && "$details" == *'Authority=Apple Development:'* ]] \
            || fail 'per-architecture signature is not hardened Apple Development'
    done
done
case "$live_mode" in
    normal) bundle_mode=() ;;
    route-slice) bundle_mode=(--route-slice) ;;
    *) bundle_mode=(--route-slice "--$live_mode") ;;
esac
"$script_dir/verify-app-bundle.sh" ${bundle_mode[@]+"${bundle_mode[@]}"} --signed "$app_team" "$app_bundle_id" "$app"
embedded_profile="$app/Contents/embedded.provisionprofile"
if [[ -n "$selected_profile" ]]; then
    "$script_dir/check-live-app-snapshot.sh" --check-signing "$signing_config"
    expected_team=''; profile_uuid=''
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%//*}"
        if [[ "$line" =~ ^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*([A-Z0-9]{10})[[:space:]]*$ ]]; then
            expected_team="${BASH_REMATCH[1]}"
        elif [[ "$line" =~ ^[[:space:]]*ZEO_APP_PROVISIONING_PROFILE[[:space:]]*=[[:space:]]*([A-Fa-f0-9-]+)[[:space:]]*$ ]]; then
            profile_uuid="${BASH_REMATCH[1]}"
        fi
    done <"$signing_config"
    [[ "$expected_team" == "$app_team" ]] || fail 'app signer differs from frozen configured team'
    [[ -f "$embedded_profile" && ! -L "$embedded_profile" ]] || fail 'embedded app profile is missing or unsafe'
    cmp -s "$selected_profile" "$embedded_profile" || fail 'embedded app profile differs from frozen selected profile'
else
    [[ -f "$embedded_profile" && ! -L "$embedded_profile" ]] || fail 'embedded app profile is missing or unsafe'
    security cms -D -i "$embedded_profile" -o "$provisioning_temporary/selection.plist" >/dev/null 2>&1 \
        || fail 'app provisioning CMS decode failed'
    profile_uuid="$(plutil -extract UUID raw -o - "$provisioning_temporary/selection.plist" 2>/dev/null)" \
        || fail 'app provisioning UUID is missing'
    selected_profile="$embedded_profile"
fi
check_app_profile "$selected_profile" "$app_team" "$profile_uuid" "$provisioning_temporary"
verify_effective_entitlements "$app"
verify_effective_entitlements "$helper"
verify_effective_entitlements "$runner"
verify_effective_entitlements "$cli"
! has_openvpn "$live_mode" || verify_effective_entitlements "$openvpn_runner"
if [[ -n "$live_log" ]]; then
    verify_live_build_log "$live_log" "$live_mode"
    verify_live_code "$app/Contents/MacOS/ZeoVPNBar" app SystemKeychainBackend LiveXPCTransport ReopeningTransport LiveHelperStatusSource
    verify_live_code "$helper" helper LeaseCoordinator LiveHelperListener
fi
# Outside a route-slice live run, live_mode is normal and the marker is refused.
verify_route_slice_marker "$app/Contents/MacOS/ZeoVPNBar" app "$live_mode"
verify_route_slice_marker "$helper" helper "$live_mode"
printf '%s\n' "Signed-artifact requirements, flags, and entitlements verification passed (build mode: $live_mode)."
