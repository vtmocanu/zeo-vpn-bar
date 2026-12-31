#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
project="$root/ZeoVPNBar.xcodeproj"
validator="$root/Scripts/validate-signing-configuration.sh"
fixture_team_id='ABCDE12345'

fail() {
    printf 'build-settings verification failed: %s\n' "$1" >&2
    exit 1
}

setting_value() {
    local settings="$1"
    local key="$2"
    local prefix="    $key = "
    local line

    while IFS= read -r line; do
        if [[ "$line" == "$prefix"* ]]; then
            printf '%s' "${line#"$prefix"}"
            return 0
        fi
    done <<<"$settings"

    return 0
}

validate_target() {
    local target="$1"
    local settings
    settings="$(xcodebuild \
        -project "$project" \
        -target "$target" \
        -configuration Integration \
        -showBuildSettings \
        DEVELOPMENT_TEAM="$fixture_team_id" ZEO_APP_PROVISIONING_PROFILE=11111111-2222-3333-4444-555555555555)"

    [[ "$(setting_value "$settings" ENABLE_USER_SCRIPT_SANDBOXING)" == YES ]] \
        || fail "$target disables script sandboxing"
    if [[ "$target" == ZeoVPNBarApp ]]; then
        [[ "$(setting_value "$settings" ZEO_APP_SIGNING_INPUT)" == "$root/Configurations/LocalSigning.xcconfig" ]] \
            || fail 'app Integration must declare the exact local signing file as an input'
    fi
    env \
        CONFIGURATION="$(setting_value "$settings" CONFIGURATION)" \
        DEVELOPMENT_TEAM="$(setting_value "$settings" DEVELOPMENT_TEAM)" \
        CODE_SIGNING_ALLOWED="$(setting_value "$settings" CODE_SIGNING_ALLOWED)" \
        CODE_SIGNING_REQUIRED="$(setting_value "$settings" CODE_SIGNING_REQUIRED)" \
        CODE_SIGN_STYLE="$(setting_value "$settings" CODE_SIGN_STYLE)" \
        CODE_SIGN_IDENTITY="$(setting_value "$settings" CODE_SIGN_IDENTITY)" \
        CODE_SIGN_ALLOW_ENTITLEMENTS_MODIFICATION="$(setting_value "$settings" CODE_SIGN_ALLOW_ENTITLEMENTS_MODIFICATION)" \
        CODE_SIGN_INJECT_BASE_ENTITLEMENTS="$(setting_value "$settings" CODE_SIGN_INJECT_BASE_ENTITLEMENTS)" \
        ENABLE_DEBUG_DYLIB="$(setting_value "$settings" ENABLE_DEBUG_DYLIB)" \
        ENABLE_HARDENED_RUNTIME="$(setting_value "$settings" ENABLE_HARDENED_RUNTIME)" \
        ENABLE_TESTABILITY="$(setting_value "$settings" ENABLE_TESTABILITY)" \
        OTHER_CODE_SIGN_FLAGS="$(setting_value "$settings" OTHER_CODE_SIGN_FLAGS)" \
        SWIFT_ACTIVE_COMPILATION_CONDITIONS="$(setting_value "$settings" SWIFT_ACTIVE_COMPILATION_CONDITIONS)" \
        PRODUCT_BUNDLE_IDENTIFIER="$(setting_value "$settings" PRODUCT_BUNDLE_IDENTIFIER)" \
        CODE_SIGN_ENTITLEMENTS="$(setting_value "$settings" CODE_SIGN_ENTITLEMENTS)" \
        PROVISIONING_PROFILE_SPECIFIER="$(setting_value "$settings" PROVISIONING_PROFILE_SPECIFIER)" \
        PROVISIONING_PROFILE="$(setting_value "$settings" PROVISIONING_PROFILE)" \
        ZEO_APP_PROVISIONING_PROFILE=11111111-2222-3333-4444-555555555555 \
        ZEO_SKIP_APP_PROFILE_CHECK=YES \
        ZEO_APP_BUNDLE_IDENTIFIER="$(setting_value "$settings" ZEO_APP_BUNDLE_IDENTIFIER)" \
        SRCROOT="$(setting_value "$settings" SRCROOT)" \
        ZEO_SKIP_SIGNING_IDENTITY_CHECK=YES \
        "$validator"

    local release_settings
    local release_conditions
    release_settings="$(xcodebuild \
        -project "$project" \
        -target "$target" \
        -configuration Release \
        -showBuildSettings)"
    [[ "$(setting_value "$release_settings" CODE_SIGN_STYLE)" != Automatic ]] \
        || fail "$target Release configuration enables automatic signing"
    [[ "$(setting_value "$release_settings" CODE_SIGNING_ALLOWED)" == NO ]] \
        || fail "$target Release configuration enables signing"
    release_conditions=" $(setting_value "$release_settings" SWIFT_ACTIVE_COMPILATION_CONDITIONS) "
    [[ "$release_conditions" != *' ZEO_FAKE_HELPER_TRANSPORT '* ]] \
        || fail "$target Release configuration enables fake helper transport"
    [[ "$release_conditions" != *' ZEO_SIGNED_INTEGRATION '* ]] \
        || fail "$target Release configuration enables signed Integration transport"
    [[ "$release_conditions" != *' ZEOVPN_ADHOC_RUNNER '* ]] \
        || fail "$target Release configuration compiles the ad hoc runner verifier"
}

validate_target ZeoVPNBarApp
validate_target ZeoVPNHelperDaemon
app_phases="$(plutil -extract objects.T10000000000000000000001.buildPhases json -o - "$project/project.pbxproj")"
grep -F P1000000000000000000000B <<<"$app_phases" >/dev/null \
    || fail 'app target does not run its signing validator'
app_signing_input="$(plutil -extract objects.P1000000000000000000000B.inputPaths.4 raw -o - "$project/project.pbxproj")"
[[ "$app_signing_input" == '$(ZEO_APP_SIGNING_INPUT)' ]] \
    || fail 'app validation phase must use its exact signing-file input'
app_validator_script="$(plutil -extract objects.P1000000000000000000000B.shellScript raw -o - "$project/project.pbxproj")"
[[ "$app_validator_script" == '"$SRCROOT/Scripts/validate-signing-configuration.sh"' ]] \
    || fail 'app signing validation phase has an unexpected command'

# The runner target never signs its own product: the helper target signs a copy
# (Scripts/generate-runner-identity.sh sign), so the copy the app embeds and the
# constants both come from the one signature.
for configuration in Development Integration Release; do
    runner_settings="$(xcodebuild \
        -project "$project" \
        -target OpenConnectRunner \
        -configuration "$configuration" \
        -showBuildSettings \
        DEVELOPMENT_TEAM="$fixture_team_id" ZEO_APP_PROVISIONING_PROFILE=11111111-2222-3333-4444-555555555555)"
    [[ "$(setting_value "$runner_settings" CODE_SIGN_STYLE)" != Automatic ]] \
        || fail "OpenConnectRunner $configuration configuration enables automatic signing"
    [[ -z "$(setting_value "$runner_settings" PROVISIONING_PROFILE_SPECIFIER)$(setting_value "$runner_settings" PROVISIONING_PROFILE)" ]] \
        || fail "OpenConnectRunner $configuration configuration selects an app profile"
    [[ "$(setting_value "$runner_settings" CODE_SIGNING_ALLOWED)" == 'NO' ]] \
        || fail "OpenConnectRunner $configuration configuration signs its own product"
    # Copy-phase stripping stays off, so no copy phase can rewrite the signed
    # runner the app embeds (whether Xcode would strip a signed binary is not
    # measured).
    app_settings="$(xcodebuild \
        -project "$project" \
        -target ZeoVPNBarApp \
        -configuration "$configuration" \
        -showBuildSettings \
        DEVELOPMENT_TEAM="$fixture_team_id" ZEO_APP_PROVISIONING_PROFILE=11111111-2222-3333-4444-555555555555)"
    # The app and the helper's requirement on it read the same setting. Only
    # Integration lets it change the app.
    own_product="$(setting_value "$(xcodebuild -project "$project" -target ZeoVPNBarApp -configuration "$configuration" \
        -showBuildSettings ZEO_APP_BUNDLE_IDENTIFIER=com.example.my-zeo)" PRODUCT_BUNDLE_IDENTIFIER)"
    if [[ "$configuration" == Integration ]]; then
        [[ "$own_product" == com.example.my-zeo ]] || fail 'Integration ignores the configured app identifier'
    else
        [[ "$own_product" == io.github.vtmocanu.zeo-vpn-bar ]] || fail "$configuration lets the app identifier change"
    fi
    if [[ "$configuration" != Integration ]]; then
        [[ "$(setting_value "$app_settings" ZEO_APP_SIGNING_INPUT)" == "$root/Resources/ZeoVPNBarApp.entitlements" ]] \
            || fail "ZeoVPNBarApp $configuration requires private signing input"
        [[ "$(setting_value "$app_settings" CODE_SIGN_STYLE)" != Automatic ]] \
            || fail "ZeoVPNBarApp $configuration configuration enables automatic signing"
        [[ -z "$(setting_value "$app_settings" PROVISIONING_PROFILE_SPECIFIER)$(setting_value "$app_settings" PROVISIONING_PROFILE)" ]] \
            || fail "ZeoVPNBarApp $configuration configuration selects a profile"
        [[ "$(setting_value "$app_settings" CODE_SIGN_ENTITLEMENTS)" == Resources/ZeoVPNBarApp.entitlements ]] \
            || fail "ZeoVPNBarApp $configuration changed unsigned entitlements"
    fi
    [[ "$(setting_value "$app_settings" COPY_PHASE_STRIP)" == 'NO' ]] \
        || fail "ZeoVPNBarApp $configuration configuration strips copied binaries"
done

# The command-line tool signs with its embedded identifier and no entitlement
# blob. Without an embedded Info.plist codesign names it after the file; with
# ENTITLEMENTS_REQUIRED, Xcode's Development signing adds an
# application-identifier entitlement even with base injection off.
for configuration in Development Integration Release; do
    cli_settings="$(xcodebuild \
        -project "$project" \
        -target ZeoVPNCLI \
        -configuration "$configuration" \
        -showBuildSettings \
        DEVELOPMENT_TEAM="$fixture_team_id" ZEO_APP_PROVISIONING_PROFILE=11111111-2222-3333-4444-555555555555)"
    [[ "$(setting_value "$cli_settings" PRODUCT_BUNDLE_IDENTIFIER)" == io.github.vtmocanu.zeo-vpn-bar.cli ]] \
        || fail "ZeoVPNCLI $configuration has an unexpected bundle identifier"
    [[ "$(setting_value "$cli_settings" CREATE_INFOPLIST_SECTION_IN_BINARY)" == YES \
        && "$(setting_value "$cli_settings" INFOPLIST_FILE)" == Resources/ZeoVPNCLI-Info.plist ]] \
        || fail "ZeoVPNCLI $configuration does not embed its Info.plist"
    [[ "$(setting_value "$cli_settings" ENTITLEMENTS_REQUIRED)" == NO \
        && -z "$(setting_value "$cli_settings" CODE_SIGN_ENTITLEMENTS)" \
        && "$(setting_value "$cli_settings" CODE_SIGN_INJECT_BASE_ENTITLEMENTS)" == NO ]] \
        || fail "ZeoVPNCLI $configuration may sign with entitlements"
done

signed_scheme="$root/ZeoVPNBar.xcodeproj/xcshareddata/xcschemes/ZeoVPNBar-SignedIntegration.xcscheme"
if grep -F 'LLDB' "$signed_scheme" >/dev/null; then
    fail 'signed Integration scheme enables LLDB'
fi
grep -F 'Xcode.IDEFoundation.Launcher.PosixSpawn' "$signed_scheme" >/dev/null \
    || fail 'signed Integration scheme does not use the non-debug launcher'

printf '%s\n' 'Integration and Release build-settings verification passed.'
