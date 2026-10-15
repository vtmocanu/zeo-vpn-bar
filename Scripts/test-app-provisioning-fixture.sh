#!/bin/bash
# Offline neutral fixture only. None of these tool claims is signing evidence.
setup_app_profile_fixture() {
    local directory="$1"
    mkdir -p "$directory/profile-tools" "$directory/profile-state"
    export APP_PROFILE_FIXTURE="$directory/profile-state/profile.plist"
    export APP_PROFILE_SIGNER="$directory/profile-state/leaf.der"
    printf 'fixture leaf' >"$APP_PROFILE_SIGNER"
    cat >"$APP_PROFILE_FIXTURE" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>UUID</key><string>11111111-2222-3333-4444-555555555555</string>
<key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
<key>ApplicationIdentifierPrefix</key><array><string>PREFIX1234</string></array>
<key>Platform</key><array><string>OSX</string></array>
<key>CreationDate</key><date>2020-01-01T00:00:00Z</date>
<key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date>
<key>ProvisionedDevices</key><array><string>11111111-1111-1111-1111-111111111111</string></array>
<key>DeveloperCertificates</key><array><data>Zml4dHVyZSBsZWFm</data></array>
<key>Entitlements</key><dict>
<key>com.apple.application-identifier</key><string>PREFIX1234.io.github.vtmocanu.zeo-vpn-bar</string>
<key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>
<key>keychain-access-groups</key><array><string>PREFIX1234.*</string></array>
</dict></dict></plist>
PLIST
    cat >"$directory/profile-tools/security" <<'STUB'
#!/bin/bash
set -euo pipefail
case "$1" in
    cms)
        [[ "${APP_PROFILE_FAIL:-}" != decode ]] || exit 1
        while [[ "$#" -gt 0 ]]; do
            if [[ "$1" == -o ]]; then cp "$APP_PROFILE_FIXTURE" "$2"; exit 0; fi
            shift
        done
        exit 1 ;;
    verify-cert) [[ "${APP_PROFILE_FAIL:-}" != trust ]] ;;
    *) exit 1 ;;
esac
STUB
    cat >"$directory/profile-tools/openssl" <<'STUB'
#!/bin/bash
set -euo pipefail
case "$1" in
    smime)
        [[ "${APP_PROFILE_FAIL:-}" != integrity ]] || exit 1
        while [[ "$#" -gt 0 ]]; do
            case "$1" in
                -signer) printf '%s\n' '-----BEGIN CERTIFICATE-----' fixture '-----END CERTIFICATE-----' >"$2"; shift ;;
                -out) cp "$APP_PROFILE_FIXTURE" "$2"; [[ "${APP_PROFILE_FAIL:-}" != content ]] || printf 'wrong\n' >>"$2"; shift ;;
            esac
            shift
        done ;;
    x509)
        [[ "${APP_PROFILE_FAIL:-}" != purpose ]] || exit 0
        printf '            1.2.840.113635.100.4.11: \n' ;;
    *) exit 1 ;;
esac
STUB
    cat >"$directory/profile-tools/system_profiler" <<'STUB'
#!/bin/bash
printf '%s\n' '{"SPHardwareDataType":[{"provisioning_UDID":"11111111-1111-1111-1111-111111111111"}]}'
STUB
    chmod +x "$directory/profile-tools/"*
}
