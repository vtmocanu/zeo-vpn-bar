#!/bin/bash
# Real neutral X.509 subjects, mocked keychain enumeration, no installed keys.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/zeo-identity-controls.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT
mkdir "$temp_dir/tools"
cat >"$temp_dir/tools/security" <<'STUB'
#!/bin/bash
case "$1" in
    find-identity) cat "$LH1_IDENTITIES" ;;
    find-certificate) cat "$LH1_CERTIFICATES" ;;
    *) exit 1 ;;
esac
STUB
chmod +x "$temp_dir/tools/security"
export LH1_IDENTITIES="$temp_dir/identities.txt"
export LH1_CERTIFICATES="$temp_dir/certificates.pem"

make_certificate() {
    local label="$1" common_name="$2" ou="$3"
    /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
        -subj "/CN=$common_name/OU=$ou" \
        -keyout "$temp_dir/$label.key" -out "$temp_dir/$label.pem" >/dev/null 2>&1
}
certificate_hash() {
    local fingerprint
    fingerprint="$(/usr/bin/openssl x509 -in "$1" -noout -fingerprint -sha1)"
    fingerprint="${fingerprint#*=}"
    printf '%s' "${fingerprint//:/}"
}
select_certificate() {
    local label="$1" displayed_member="$2"
    printf '  1) %s "Apple Development: Fixture (%s)"\n     1 valid identities found\n' \
        "$(certificate_hash "$temp_dir/$label.pem")" "$displayed_member" >"$LH1_IDENTITIES"
    cp "$temp_dir/$label.pem" "$LH1_CERTIFICATES"
}
validate() {
    env PATH="$temp_dir/tools:$PATH" \
        CONFIGURATION="${ZEO_TEST_CONFIGURATION:-Integration}" DEVELOPMENT_TEAM=ABCDE12345 \
        CODE_SIGNING_ALLOWED=YES CODE_SIGNING_REQUIRED=YES CODE_SIGN_STYLE="${ZEO_TEST_SIGN_STYLE:-Automatic}" \
        CODE_SIGN_IDENTITY='Apple Development' CODE_SIGN_ALLOW_ENTITLEMENTS_MODIFICATION=NO \
        CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO ENABLE_DEBUG_DYLIB=NO ENABLE_HARDENED_RUNTIME=YES \
        ENABLE_TESTABILITY=NO OTHER_CODE_SIGN_FLAGS= SWIFT_ACTIVE_COMPILATION_CONDITIONS=ZEO_SIGNED_INTEGRATION \
        PRODUCT_BUNDLE_IDENTIFIER="${ZEO_TEST_PRODUCT:-io.github.vtmocanu.zeo-vpn-bar}" \
        ZEO_APP_BUNDLE_IDENTIFIER="${ZEO_TEST_APP_IDENTIFIER-io.github.vtmocanu.zeo-vpn-bar}" \
        CODE_SIGN_ENTITLEMENTS="${ZEO_TEST_ENTITLEMENTS:-Resources/ZeoVPNBarApp-Integration.entitlements}" SRCROOT="$root" \
        PROVISIONING_PROFILE_SPECIFIER="${ZEO_TEST_APP_SELECTOR:-}" PROVISIONING_PROFILE="${ZEO_TEST_LEGACY_SELECTOR:-}" \
        ZEO_APP_PROVISIONING_PROFILE=11111111-2222-3333-4444-555555555555 ZEO_SKIP_APP_PROFILE_CHECK=YES \
        ZEO_SKIP_SIGNING_IDENTITY_CHECK=NO "$root/Scripts/validate-signing-configuration.sh"
}
expect_rejected() {
    local diagnosis="$1" control="${2:-$1}"
    if validate >"$temp_dir/result.log" 2>&1; then
        printf 'signing identity control incorrectly passed: %s\n' "$control" >&2
        exit 1
    fi
    grep -F "$diagnosis" "$temp_dir/result.log" >/dev/null
}
expect_accepted() {
    if ! validate >"$temp_dir/result.log" 2>&1; then
        printf 'signing identity control rejected a valid-hash Apple Development certificate with matching OU\n' >&2
        exit 1
    fi
}

make_certificate matching 'Apple Development: Fixture (MEMBER1234)' ABCDE12345
make_certificate wrong-ou 'Apple Development: Fixture (ABCDE12345)' FGHIJ67890
make_certificate wrong-cn 'Developer ID Application: Fixture (ABCDE12345)' ABCDE12345
make_certificate duplicate-ou 'Apple Development: Fixture (MEMBER1234)' 'ABCDE12345/OU=ABCDE12345'
make_certificate duplicate-cn 'Apple Development: Fixture (MEMBER1234)/CN=Apple Development: Duplicate' ABCDE12345

# The certificate OU wins over the display-name parenthetical, in both directions.
select_certificate matching MEMBER1234
expect_accepted
ZEO_TEST_SIGN_STYLE=Manual expect_rejected 'CODE_SIGN_STYLE must be Automatic' 'app rejects Manual managed-profile signing'
ZEO_TEST_APP_SELECTOR=11111111-2222-3333-4444-555555555555 expect_rejected 'must not use explicit provisioning selectors'
ZEO_TEST_LEGACY_SELECTOR=11111111-2222-3333-4444-555555555555 expect_rejected 'must not use explicit provisioning selectors'
ZEO_TEST_PRODUCT=io.github.vtmocanu.zeo-vpn-bar.helper ZEO_TEST_ENTITLEMENTS=Resources/ZeoVPNHelperDaemon.entitlements \
    expect_rejected 'CODE_SIGN_STYLE must be Manual' 'helper rejects Automatic signing'
# A builder's own app identifier: the product must carry it, and only in Integration.
ZEO_TEST_APP_IDENTIFIER=com.example.my-zeo ZEO_TEST_PRODUCT=com.example.my-zeo expect_accepted
ZEO_TEST_APP_IDENTIFIER=com.example.my-zeo expect_rejected 'unexpected product bundle identifier' 'product with the default identifier'
ZEO_TEST_PRODUCT=com.example.my-zeo expect_rejected 'unexpected product bundle identifier' 'product with an unconfigured identifier'
ZEO_TEST_APP_IDENTIFIER='' expect_rejected 'app identifier is invalid' 'missing app identifier'
for configuration in Development Release; do
    ZEO_TEST_CONFIGURATION="$configuration" expect_accepted
    ZEO_TEST_CONFIGURATION="$configuration" ZEO_TEST_APP_IDENTIFIER=com.example.my-zeo \
        expect_rejected 'only the Integration configuration may use another app identifier' "$configuration with another identifier"
done
select_certificate wrong-ou ABCDE12345
expect_rejected 'no valid Apple Development identity matches the configured certificate subject OU' 'displayed team with wrong certificate OU'
printf '     0 valid identities found\n' >"$LH1_IDENTITIES"
cp "$temp_dir/matching.pem" "$LH1_CERTIFICATES"
expect_rejected 'no valid code-signing identities are installed'

# A matching certificate without the enumerated valid identity/private key is insufficient.
select_certificate wrong-ou ABCDE12345
cp "$temp_dir/matching.pem" "$LH1_CERTIFICATES"
expect_rejected 'no valid Apple Development identity matches the configured certificate subject OU' 'certificate absent from valid identity hashes'
# Do not accept another certificate class merely because its OU matches.
select_certificate wrong-cn ABCDE12345
expect_rejected 'no valid Apple Development identity matches the configured certificate subject OU'
for label in duplicate-ou duplicate-cn; do
    select_certificate "$label" MEMBER1234
    expect_rejected 'no valid Apple Development identity matches the configured certificate subject OU' "duplicate certificate subject field ($label)"
done

# Search all valid candidates instead of accepting/rejecting by the first name.
printf '  1) %s "Apple Development: Fixture (ABCDE12345)"\n  2) %s "Apple Development: Fixture (MEMBER1234)"\n     2 valid identities found\n' \
    "$(certificate_hash "$temp_dir/wrong-ou.pem")" "$(certificate_hash "$temp_dir/matching.pem")" >"$LH1_IDENTITIES"
cat "$temp_dir/wrong-ou.pem" "$temp_dir/matching.pem" >"$LH1_CERTIFICATES"
expect_accepted
printf '%s\n' 'Signing identity certificate-OU, class, valid-hash and no-identity controls passed.'
