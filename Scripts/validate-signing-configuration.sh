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
source "${SRCROOT:?SRCROOT is required}/Scripts/app-integration-provisioning.sh"

case "${PRODUCT_BUNDLE_IDENTIFIER:-}" in
    io.github.vtmocanu.zeo-vpn-bar)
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
    # Apple Development display names end in a member identifier, not the
    # certificate's Team ID. Bind exported certificates to valid identities
    # by SHA-1, then inspect the actual subject CN and OU.
    identities="$(security find-identity -v -p codesigning 2>/dev/null)" \
        || fail 'could not enumerate valid code-signing identities'
    identity_hashes=()
    while IFS= read -r line; do
        if [[ "$line" =~ ^[[:space:]]*[0-9]+\)[[:space:]]+([[:xdigit:]]{40})[[:space:]] ]]; then
            identity_hashes+=("$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:lower:]' '[:upper:]')")
        fi
    done <<<"$identities"
    [[ "${#identity_hashes[@]}" -gt 0 ]] || fail 'no valid code-signing identities are installed'
    certificates="$(security find-certificate -a -p 2>/dev/null)" \
        || fail 'could not export certificates for identity verification'
    matched=NO
    team_identity=NO
    pem=''
    while IFS= read -r line; do
        if [[ "$line" == '-----BEGIN CERTIFICATE-----' ]]; then
            pem="$line"$'\n'
            continue
        fi
        [[ -n "$pem" ]] || continue
        pem+="$line"$'\n'
        [[ "$line" == '-----END CERTIFICATE-----' ]] || continue
        fingerprint="$(printf '%s' "$pem" | /usr/bin/openssl x509 -noout -fingerprint -sha1 2>/dev/null)" \
            || fail 'could not parse an exported certificate'
        fingerprint="${fingerprint#*=}"
        fingerprint="$(printf '%s' "${fingerprint//:/}" | tr '[:lower:]' '[:upper:]')"
        [[ "$fingerprint" =~ ^[A-F0-9]{40}$ ]] || fail 'certificate SHA-1 is malformed'
        if [[ " ${identity_hashes[*]} " == *" $fingerprint "* ]]; then
            subject="$(printf '%s' "$pem" | /usr/bin/openssl x509 -noout -subject \
                -nameopt sep_multiline,sname,utf8,esc_ctrl,esc_msb 2>/dev/null)" \
                || fail 'could not inspect a valid identity certificate subject'
            cn='' ou='' cn_count=0 ou_count=0
            while IFS= read -r field; do
                field="${field#"${field%%[![:space:]]*}"}"
                case "$field" in
                    CN=*) cn="${field#CN=}"; cn_count=$((cn_count + 1)) ;;
                    OU=*) ou="${field#OU=}"; ou_count=$((ou_count + 1)) ;;
                esac
            done <<<"$subject"
            if [[ "$cn_count" -eq 1 && "$ou_count" -eq 1 \
                && "$cn" == 'Apple Development: '* && "$ou" == "$team_id" ]]; then
                team_identity=YES
                if [[ "$PRODUCT_BUNDLE_IDENTIFIER" == "$app_bundle_id" && "${ZEO_SKIP_APP_PROFILE_CHECK:-NO}" != YES ]]; then
                    printf '%s' "$pem" | /usr/bin/openssl x509 -outform DER -out "$temporary/identity.der" 2>/dev/null \
                        || fail 'could not inspect identity certificate bytes'
                    app_profile_allows_certificate "$temporary/identity.der" "$temporary" || { pem=''; continue; }
                fi
                matched=YES
                break
            fi
        fi
        pem=''
    done <<<"$certificates"
    if [[ "$matched" != YES ]]; then
        [[ "$team_identity" != YES ]] || fail 'no valid Apple Development identity is authorized by the selected app profile'
        fail 'no valid Apple Development identity matches the configured certificate subject OU'
    fi
fi
