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

if [[ "${CONFIGURATION:-}" != "Integration" ]]; then
    exit 0
fi

team_id="${DEVELOPMENT_TEAM:-}"
[[ "$team_id" =~ ^[A-Z0-9]{10}$ ]] \
    || fail 'Integration requires a ten-character DEVELOPMENT_TEAM in Configurations/LocalSigning.xcconfig.'

require_value CODE_SIGNING_ALLOWED YES
require_value CODE_SIGNING_REQUIRED YES
require_value CODE_SIGN_STYLE Manual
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

case "${PRODUCT_BUNDLE_IDENTIFIER:-}" in
    io.github.vtmocanu.zeo-vpn-bar)
        expected_entitlements='Resources/ZeoVPNBarApp.entitlements'
        ;;
    io.github.vtmocanu.zeo-vpn-bar.helper)
        expected_entitlements='Resources/ZeoVPNHelperDaemon.entitlements'
        ;;
    *)
        fail 'Integration validation received an unexpected product bundle identifier.'
        ;;
esac

require_value CODE_SIGN_ENTITLEMENTS "$expected_entitlements"
entitlements_path="${SRCROOT:?SRCROOT is required}/$expected_entitlements"
plutil -lint "$entitlements_path" >/dev/null
[[ "$(plutil -convert json -o - -- "$entitlements_path")" == '{}' ]] \
    || fail "$expected_entitlements must remain empty."

if [[ "${ZEO_SKIP_SIGNING_IDENTITY_CHECK:-NO}" != 'YES' ]]; then
    security find-identity -v -p codesigning \
        | grep -E '"Apple Development: .+ \('"$team_id"'\)"' >/dev/null \
        || fail "no valid Apple Development identity for Team ID $team_id is installed."
fi
