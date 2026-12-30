#!/bin/bash
set -euo pipefail

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

require_value() {
    local name="$1"
    local expected="$2"
    local actual="${!name:-}"
    [[ "$actual" == "$expected" ]] || fail "$name must be $expected, found ${actual:-<empty>}"
}

source "${SRCROOT:?SRCROOT is required}/Scripts/app-integration-provisioning.sh"

if [[ "${CONFIGURATION:-}" != "Integration" ]]; then
    [[ "${ZEO_APP_BUNDLE_IDENTIFIER:-$default_app_bundle_id}" == "$default_app_bundle_id" ]] \
        || fail 'only the Integration configuration may use another app identifier'
    exit 0
fi

team_id="${DEVELOPMENT_TEAM:-}"
[[ "$team_id" =~ ^[A-Z0-9]{10}$ ]] \
    || fail 'Integration requires a ten-character DEVELOPMENT_TEAM in Configurations/LocalSigning.xcconfig.'

require_value CODE_SIGNING_ALLOWED YES
require_value CODE_SIGNING_REQUIRED YES
require_value CODE_SIGN_IDENTITY 'Apple Development'
require_value CODE_SIGN_ALLOW_ENTITLEMENTS_MODIFICATION NO
require_value CODE_SIGN_INJECT_BASE_ENTITLEMENTS NO
require_value ENABLE_DEBUG_DYLIB NO
require_value ENABLE_HARDENED_RUNTIME YES
require_value ENABLE_TESTABILITY NO

[[ -z "${OTHER_CODE_SIGN_FLAGS:-}" ]] || fail 'OTHER_CODE_SIGN_FLAGS must be empty.'

conditions=" ${SWIFT_ACTIVE_COMPILATION_CONDITIONS:-} "
[[ "$conditions" == *' ZEO_SIGNED_INTEGRATION '* ]] \
    || fail 'Integration must define ZEO_SIGNED_INTEGRATION.'
[[ "$conditions" != *' ZEO_FAKE_HELPER_TRANSPORT '* ]] \
    || fail 'Integration must not define ZEO_FAKE_HELPER_TRANSPORT.'
[[ "$conditions" != *' ZEOVPN_ADHOC_RUNNER '* ]] \
    || fail 'Integration must not define ZEOVPN_ADHOC_RUNNER.'

temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-signing.XXXXXX")"
chmod 700 "$temporary"
trap 'rm -rf "$temporary"' EXIT
select_app_identifier "${ZEO_APP_BUNDLE_IDENTIFIER:-}"

case "${PRODUCT_BUNDLE_IDENTIFIER:-}" in
    "$app_bundle_id")
        expected_entitlements='Resources/ZeoVPNBarApp-Integration.entitlements'
        require_value CODE_SIGN_STYLE Automatic
        [[ "${ZEO_APP_PROVISIONING_PROFILE:-}" =~ ^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$ ]] \
            || fail 'expected app provisioning profile must be a UUID'
        [[ -z "${PROVISIONING_PROFILE_SPECIFIER:-}${PROVISIONING_PROFILE:-}" ]] \
            || fail 'automatic app signing must not use explicit provisioning selectors'
        app_profile_identifier='$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)'
        ;;
    io.github.vtmocanu.zeo-vpn-bar.helper)
        expected_entitlements='Resources/ZeoVPNHelperDaemon.entitlements'
        require_value CODE_SIGN_STYLE Manual
        [[ -z "${PROVISIONING_PROFILE_SPECIFIER:-}${PROVISIONING_PROFILE:-}" ]] \
            || fail 'helper must not select a provisioning profile'
        ;;
    *)
        fail 'Integration validation received an unexpected product bundle identifier.'
        ;;
esac

require_value CODE_SIGN_ENTITLEMENTS "$expected_entitlements"
entitlements_path="${SRCROOT:?SRCROOT is required}/$expected_entitlements"
plutil -lint "$entitlements_path" >/dev/null
if [[ "$PRODUCT_BUNDLE_IDENTIFIER" == "$app_bundle_id" ]]; then
    check_app_entitlements "$(plutil -convert xml1 -o - -- "$entitlements_path")" '$(DEVELOPMENT_TEAM)' "$temporary"
    if [[ "${ZEO_SKIP_APP_PROFILE_CHECK:-NO}" != YES ]]; then
        "$SRCROOT/Scripts/check-live-app-snapshot.sh" --check-signing "$SRCROOT/Configurations/LocalSigning.xcconfig"
        configured="$("$SRCROOT/Scripts/check-live-app-snapshot.sh" --app-identifier "$SRCROOT/Configurations/LocalSigning.xcconfig")"
        [[ "$app_bundle_id" == "${configured:-$default_app_bundle_id}" ]] \
            || fail 'app identifier differs from the local signing file'
        app_profile_cache_path "${ZEO_APP_PROVISIONING_PROFILE:-}"
        check_app_profile "$app_profile_cached" "$team_id" "$ZEO_APP_PROVISIONING_PROFILE" "$temporary"
        [[ "${AppIdentifierPrefix:-}" == "$app_profile_prefix." ]] \
            || fail 'app build prefix differs from the selected profile'
    fi
else
    [[ "$(plutil -convert json -o - -- "$entitlements_path")" == '{}' ]] \
        || fail "$expected_entitlements must remain empty."
fi

if [[ "${ZEO_SKIP_SIGNING_IDENTITY_CHECK:-NO}" != 'YES' ]]; then
    export_team_identities "$team_id" "$temporary"
    [[ "$team_identity_count" -gt 0 ]] \
        || fail 'no valid Apple Development identity matches the configured certificate subject OU'
    if [[ "$PRODUCT_BUNDLE_IDENTIFIER" == "$app_bundle_id" && "${ZEO_SKIP_APP_PROFILE_CHECK:-NO}" != YES ]]; then
        app_profile_authorizes_team_identity "$temporary" \
            || fail 'no valid Apple Development identity is authorized by the selected app profile'
    fi
fi
