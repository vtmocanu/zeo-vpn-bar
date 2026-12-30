#!/bin/bash
# Offline app-only provisioning controls. No identity or Keychain item access.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
umask 077
temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-profile-controls.XXXXXX")"
temporary="$(cd "$temporary" && pwd -P)"
trap 'rm -rf "$temporary"' EXIT
fail() { printf 'app provisioning control failed: %s\n' "$1" >&2; exit 1; }
source "$root/Scripts/app-integration-provisioning.sh"
source "$root/Scripts/test-app-provisioning-fixture.sh"
setup_app_profile_fixture "$temporary"
export PATH="$temporary/profile-tools:$PATH"
profile="$temporary/selected.provisionprofile"
printf 'fixture CMS bytes\n' >"$profile"
selector=11111111-2222-3333-4444-555555555555
cp "$APP_PROFILE_FIXTURE" "$temporary/original.plist"
mkdir "$temporary/check"
check_profile() { check_app_profile "$profile" ABCDE12345 "$selector" "$temporary/check"; }
expect_failure() {
    local diagnosis="$1"; shift
    if ( "$@" ) >"$temporary/result.log" 2>&1; then
        cat "$temporary/result.log" >&2; fail "accepted $diagnosis"
    fi
    if [[ -n "$diagnosis" ]] && ! grep -F "$diagnosis" "$temporary/result.log" >/dev/null; then
        cat "$temporary/result.log" >&2; fail "missed $diagnosis"
    fi
}
check_profile
[[ "$app_profile_prefix" == PREFIX1234 && "$app_profile_prefix" != ABCDE12345 ]] || fail 'prefix was inferred from team'
app_profile_allows_certificate "$APP_PROFILE_SIGNER" "$temporary/check" || fail 'authorized leaf rejected'
printf 'wrong leaf' >"$temporary/wrong.der"
expect_failure '' app_profile_allows_certificate "$temporary/wrong.der" "$temporary/check"
for control in decode integrity content trust purpose; do
    case "$control" in
        decode) diagnosis='CMS decode failed' ;;
        integrity) diagnosis='CMS signature integrity failed' ;;
        content) diagnosis='CMS content differs' ;;
        trust) diagnosis='signer system trust failed' ;;
        purpose) diagnosis='signer purpose is missing' ;;
    esac
    export APP_PROFILE_FAIL="$control"
    expect_failure "$diagnosis" check_profile
    unset APP_PROFILE_FAIL
done
mutate_profile() {
    local diagnosis="$1"; shift
    cp "$temporary/original.plist" "$APP_PROFILE_FIXTURE"
    plutil "$@" "$APP_PROFILE_FIXTURE"
    expect_failure "$diagnosis" check_profile
    cp "$temporary/original.plist" "$APP_PROFILE_FIXTURE"
}
mutate_profile 'UUID differs' -replace UUID -string 99999999-2222-3333-4444-555555555555
mutate_profile 'team differs' -replace TeamIdentifier -json '["FGHIJ67890"]'
mutate_profile 'entitlement team differs' -replace 'Entitlements.com\.apple\.developer\.team-identifier' -string FGHIJ67890
mutate_profile 'multiple teams' -insert TeamIdentifier.1 -string ABCDE12345
mutate_profile 'multiple app prefixes' -insert ApplicationIdentifierPrefix.1 -string ABCDE12345
mutate_profile 'exact app identifier' -replace 'Entitlements.com\.apple\.application-identifier' -string 'PREFIX1234.*'
mutate_profile 'authorize macOS' -replace Platform -json '["iOS"]'
mutate_profile 'not currently valid' -replace ExpirationDate -date 2000-01-01T00:00:00Z
mutate_profile 'not currently valid' -replace CreationDate -date 2099-01-01T00:00:00Z
mutate_profile 'validity date is missing or invalid' -replace ExpirationDate -string 2099-01-01T00:00:00Z
mutate_profile 'include the current Mac' -replace ProvisionedDevices -json '["22222222-1111-1111-1111-111111111111"]'
mutate_profile 'private Keychain group' -replace Entitlements.keychain-access-groups -json '["ABCDE12345.*"]'
# A builder's own app identifier: exactly that one name is then demanded.
accept_identifier() { ( check_app_identifier "$1" ) || fail "rejected app identifier: $1"; }
accept_identifier io.github.vtmocanu.zeo-vpn-bar
accept_identifier com.example.my-zeo
accept_identifier "a.$(printf 'b%.0s' {1..153})"
for refused in '' single .com.example com.example. com..example -com.example com-.example com.-example com.example- \
    'com.example.a b' 'com.example.*' 'com.example"' 'com.example" or identifier "com.example.other' \
    $'com.example\nother' com.exämple.zeo com.example_zeo "a.$(printf 'b%.0s' {1..154})"; do
    expect_failure 'app identifier is invalid' check_app_identifier "$refused"
done
for refused in io.github.vtmocanu.zeo-vpn-bar.helper io.github.vtmocanu.zeo-vpn-bar.openconnect-runner \
    io.github.vtmocanu.zeo-vpn-bar.cli io.github.vtmocanu.zeo-vpn-bar.other \
    IO.github.vtmocanu.zeo-vpn-bar IO.GITHUB.vtmocanu.zeo-vpn-bar.helper; do
    expect_failure 'reserved for this project' check_app_identifier "$refused"
done
own_identifier() { select_app_identifier com.example.my-zeo; check_profile; }
expect_failure 'exact app identifier' own_identifier
plutil -replace 'Entitlements.com\.apple\.application-identifier' -string PREFIX1234.com.example.my-zeo "$APP_PROFILE_FIXTURE"
( own_identifier ) || fail 'profile of the configured app identifier was rejected'
expect_failure 'exact app identifier' check_profile
cp "$temporary/original.plist" "$APP_PROFILE_FIXTURE"
mv "$profile" "$temporary/profile.saved"
expect_failure 'profile is not a regular file' check_profile
ln -s "$temporary/profile.saved" "$profile"
expect_failure 'profile is not a regular file' check_profile
rm "$profile"; mv "$temporary/profile.saved" "$profile"

# Effective entitlement allowlist, with a different profile prefix and team.
check_profile
required="$temporary/required.plist"
cp "$root/Resources/ZeoVPNBarApp-Integration.entitlements" "$required"
plutil -replace 'com\.apple\.application-identifier' -string "$app_profile_identifier" "$required"
plutil -replace 'com\.apple\.developer\.team-identifier' -string ABCDE12345 "$required"
plutil -replace keychain-access-groups -json "[\"$app_profile_identifier\"]" "$required"
cp "$required" "$temporary/required.original"
check_entitlements() { check_app_entitlements "$(plutil -convert xml1 -o - "$required")" ABCDE12345 "$temporary/check"; }
check_entitlements
expect_failure 'required entitlements are absent' check_app_entitlements '' ABCDE12345 "$temporary/check"
mutate_entitlements() {
    local diagnosis="$1"; shift
    cp "$temporary/required.original" "$required"
    plutil "$@" "$required"
    expect_failure "$diagnosis" check_entitlements
}
mutate_entitlements 'exactly the three required keys' -remove keychain-access-groups
mutate_entitlements 'exactly the three required keys' -insert 'com\.apple\.security\.get-task-allow' -bool NO
mutate_entitlements 'exactly the three required keys' -insert 'get-task-allow' -bool YES
mutate_entitlements 'exactly the three required keys' -insert unexpected -string value
mutate_entitlements 'identifier differs' -replace 'com\.apple\.application-identifier' -string '$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)'
mutate_entitlements 'entitlement team differs' -replace 'com\.apple\.developer\.team-identifier' -string FGHIJ67890
mutate_entitlements 'private app identifier' -replace keychain-access-groups -json '["PREFIX1234.other"]'
mutate_entitlements 'unexpected Keychain groups' -insert keychain-access-groups.1 -string "$app_profile_identifier"
mutate_entitlements 'must be an array' -replace keychain-access-groups -string "$app_profile_identifier"

# Cache selectors never interpret paths, names or symlinks.
export HOME="$temporary/home"
cache="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
mkdir -p "$cache"
expect_failure 'selector must be a UUID' app_profile_cache_path '../escape'
expect_failure 'profile is missing' app_profile_cache_path "$selector"
cp "$profile" "$cache/$selector.provisionprofile"
app_profile_cache_path "$selector"
rm "$cache/$selector.provisionprofile"
ln -s "$profile" "$cache/$selector.provisionprofile"
expect_failure 'cache path is a symlink' app_profile_cache_path "$selector"
# Exercise actual frozen-profile dispatch, not only the sourced functions.
mkdir -p "$temporary/verifier" "$temporary/dispatch-tools"
cp "$root/Scripts/verify-signed-artifacts.sh" "$root/Scripts/app-integration-provisioning.sh" "$root/Scripts/check-live-app-snapshot.sh" "$temporary/verifier/"
printf '#!/bin/bash\nexit 0\n' >"$temporary/verifier/verify-app-bundle.sh"
app="$temporary/Dispatch.app"
mkdir -p "$app/Contents/Resources" "$app/Contents/Helpers" "$app/Contents/MacOS"
printf 'fixture app\n' >"$app/Contents/MacOS/ZeoVPNBar"
cp "$profile" "$app/Contents/embedded.provisionprofile"
printf 'fixture helper\n' >"$app/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
printf 'fixture runner\n' >"$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
printf 'fixture command-line tool\n' >"$app/Contents/Helpers/zeovpn"
chmod +x "$app/Contents/Resources/"* "$app/Contents/Helpers/"* "$temporary/verifier/"*.sh
export APP_DISPATCH_APP="$app" APP_DISPATCH_ENTITLEMENTS="$temporary/required.original"
cat >"$temporary/dispatch-tools/codesign" <<'STUB'
#!/bin/bash
set -euo pipefail
case " $* " in
    *' --verify '*) exit 0 ;;
    *' --entitlements '*)
        [[ "${!#}" != "$APP_DISPATCH_APP" ]] || cat "$APP_DISPATCH_ENTITLEMENTS"
        exit 0 ;;
    *' --extract-certificates='*)
        for argument in "$@"; do
            if [[ "$argument" == --extract-certificates=* ]]; then cp "$APP_PROFILE_SIGNER" "${argument#*=}0"; fi
        done
        exit 0 ;;
esac
printf '%s\n' 'TeamIdentifier=ABCDE12345' 'CodeDirectory flags=0x10000(runtime)' 'Authority=Apple Development: Fixture'
STUB
cat >"$temporary/dispatch-tools/strings" <<'STUB'
#!/bin/bash
printf '%s\n' SystemKeychainBackend LiveXPCTransport ReopeningTransport LiveHelperStatusSource LeaseCoordinator LiveHelperListener
STUB
chmod +x "$temporary/dispatch-tools/"*
export PATH="$temporary/dispatch-tools:$PATH"
printf 'DEVELOPMENT_TEAM = ABCDE12345\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$temporary/local.xcconfig"
: >"$temporary/build.log"
for module in HelperClient ZeoVPNBarUI RunnerTrust ZeoVPNHelperCore; do
    for arch in arm64 x86_64; do
        printf 'swiftc -module-name %s -DZEOVPN_LIVE_XPC -DZEO_SIGNED_INTEGRATION -target %s-apple-macos14.0 -O\n' "$module" "$arch" >>"$temporary/build.log"
    done
done
verify_frozen() {
    "$temporary/verifier/verify-signed-artifacts.sh" --live "$app" "$temporary/build.log" "$profile" "$temporary/local.xcconfig" normal
}
if ! verify_frozen >"$temporary/result.log" 2>&1; then
    cat "$temporary/result.log" >&2; fail 'valid frozen-dispatch fixture rejected'
fi
# No real issuance cache exists in this synthetic HOME.
rm "$cache/$selector.provisionprofile"
rmdir "$cache"
if ! verify_frozen >"$temporary/result.log" 2>&1; then
    cat "$temporary/result.log" >&2; fail 'valid frozen-dispatch fixture rejected'
fi
plutil -replace ExpirationDate -date 2000-01-01T00:00:00Z "$APP_PROFILE_FIXTURE"
expect_failure 'not currently valid' verify_frozen
cp "$temporary/original.plist" "$APP_PROFILE_FIXTURE"
plutil -replace ProvisionedDevices -json '[]' "$APP_PROFILE_FIXTURE"
expect_failure 'include the current Mac' verify_frozen
cp "$temporary/original.plist" "$APP_PROFILE_FIXTURE"
printf 'wrong leaf' >"$APP_PROFILE_SIGNER"
expect_failure 'actual app signing leaf is not authorized by the profile' verify_frozen
printf 'fixture leaf' >"$APP_PROFILE_SIGNER"
printf 'DEVELOPMENT_TEAM = FGHIJ67890\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$temporary/local.xcconfig"
expect_failure 'app signer differs from frozen configured team' verify_frozen
printf 'DEVELOPMENT_TEAM = ABCDE12345\nZEO_APP_PROVISIONING_PROFILE = 99999999-2222-3333-4444-555555555555\n' >"$temporary/local.xcconfig"
expect_failure 'UUID differs from selector' verify_frozen
printf 'DEVELOPMENT_TEAM = ABCDE12345\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$temporary/local.xcconfig"
# The signing file's identifier reaches the profile and entitlement checks.
cp "$temporary/local.xcconfig" "$temporary/local.original"
printf 'ZEO_APP_BUNDLE_IDENTIFIER = com.example.my-zeo\n' >>"$temporary/local.xcconfig"
expect_failure 'exact app identifier' verify_frozen
plutil -replace 'Entitlements.com\.apple\.application-identifier' -string PREFIX1234.com.example.my-zeo "$APP_PROFILE_FIXTURE"
expect_failure 'app entitlement identifier differs from provisioning' verify_frozen
plutil -replace 'com\.apple\.application-identifier' -string PREFIX1234.com.example.my-zeo "$APP_DISPATCH_ENTITLEMENTS"
plutil -replace keychain-access-groups -json '["PREFIX1234.com.example.my-zeo"]' "$APP_DISPATCH_ENTITLEMENTS"
if ! verify_frozen >"$temporary/result.log" 2>&1; then
    cat "$temporary/result.log" >&2; fail 'valid frozen dispatch with a configured identifier rejected'
fi
cp "$temporary/local.original" "$temporary/local.xcconfig"
expect_failure 'exact app identifier' verify_frozen
cp "$temporary/original.plist" "$APP_PROFILE_FIXTURE"
expect_failure 'app entitlement identifier differs from provisioning' verify_frozen
printf 'ZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >>"$temporary/local.xcconfig"
expect_failure 'invalid local signing grammar' verify_frozen
# Xcode-generated script policies grant declared inputs literally, including
# directories. A parent input is not permission to read its child signing file.
# Use a narrow host sandbox control, without signing or private profile data.
mkdir "$temporary/sandbox-signing"
sandbox_signing="$temporary/sandbox-signing/LocalSigning.xcconfig"
printf 'DEVELOPMENT_TEAM = ABCDE12345\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$sandbox_signing"
cat >"$temporary/signing.sb" <<'SANDBOX'
(version 1)
(allow default)
(deny file-read* (subpath (param "SIGNING_ROOT")))
(allow file-read* (literal (param "SIGNING_ROOT")))
(allow file-read* (literal (param "SIGNING_INPUT")))
SANDBOX
expect_failure 'live snapshot failed:' /usr/bin/sandbox-exec -f "$temporary/signing.sb" \
    -D "SIGNING_ROOT=$temporary/sandbox-signing" -D "SIGNING_INPUT=$temporary/sandbox-signing" \
    "$root/Scripts/check-live-app-snapshot.sh" --check-signing "$sandbox_signing"
/usr/bin/sandbox-exec -f "$temporary/signing.sb" \
    -D "SIGNING_ROOT=$temporary/sandbox-signing" -D "SIGNING_INPUT=$sandbox_signing" \
    "$root/Scripts/check-live-app-snapshot.sh" --check-signing "$sandbox_signing"
printf '%s\n' 'App provisioning applicability, integrity/trust seams, certificate, entitlement, cache, frozen-dispatch and signing-input sandbox controls passed.'
