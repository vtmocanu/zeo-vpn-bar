#!/bin/bash
# App-only Integration checks. Sourced by the signing validator and verifier.
# The caller supplies fail() and an owner-only temporary directory.
default_app_bundle_id='io.github.vtmocanu.zeo-vpn-bar'
app_bundle_id="$default_app_bundle_id"

# The same rules as PeerCodeSigningRequirements.isAllowedAppIdentifier: ASCII
# letters, digits, hyphens and dots, two parts or more, and no name that this
# project's helper, runner or command-line tool could carry.
check_app_identifier() {
    local LC_ALL=C identifier="$1" part='[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?' lowercased
    [[ "$identifier" != "$default_app_bundle_id" ]] || return 0
    [[ "${#identifier}" -le 155 && "$identifier" =~ ^$part(\.$part)+$ ]] \
        || fail 'app identifier is invalid'
    lowercased="$(printf '%s' "$identifier" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
    [[ "$lowercased" != "$default_app_bundle_id" && "$lowercased" != "$default_app_bundle_id."* ]] \
        || fail 'app identifier is reserved for this project'
}

# Every later check in the calling script then demands exactly this identifier.
select_app_identifier() {
    check_app_identifier "$1"
    app_bundle_id="$1"
}

app_profile_cache_path() {
    local selector="$1" parent
    [[ "$selector" =~ ^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$ ]] \
        || fail 'app provisioning selector must be a UUID'
    app_profile_cached="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/$selector.provisionprofile"
    parent="$app_profile_cached"
    while [[ "$parent" != "$HOME" ]]; do
        [[ ! -L "$parent" ]] || fail 'app provisioning cache path is a symlink'
        parent="${parent%/*}"
    done
    [[ -f "$app_profile_cached" ]] || fail 'selected app provisioning profile is missing'
}

app_profile_value() {
    plutil -extract "$1" raw -o - "$app_profile_plist" 2>/dev/null \
        || fail 'app provisioning profile has a missing or invalid field'
}

check_app_profile() {
    local profile="$1" team="$2" selector="$3" temporary="$4"
    local created expires now index value matched key groups certificate
    [[ -f "$profile" && ! -L "$profile" && ! -L "$(dirname "$profile")" ]] \
        || fail 'app provisioning profile is not a regular file'
    [[ "$team" =~ ^[A-Z0-9]{10}$ ]] || fail 'app provisioning team is invalid'
    [[ "$selector" =~ ^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$ ]] \
        || fail 'app provisioning selector must be a UUID'
    app_profile_plist="$temporary/profile.plist"
    security cms -D -i "$profile" -o "$app_profile_plist" >/dev/null 2>&1 \
        || fail 'app provisioning CMS decode failed'
    # -noverify checks CMS integrity only. Certificate trust is checked separately
    # with the system trust store, not a repository-supplied root.
    openssl smime -verify -inform DER -in "$profile" -noverify \
        -signer "$temporary/profile-signer.pem" -out "$temporary/profile-content.plist" >/dev/null 2>&1 \
        || fail 'app provisioning CMS signature integrity failed'
    cmp -s "$app_profile_plist" "$temporary/profile-content.plist" \
        || fail 'app provisioning CMS content differs from decoded content'
    [[ "$(grep -c -- '-----BEGIN CERTIFICATE-----' "$temporary/profile-signer.pem")" == 1 ]] \
        || fail 'app provisioning CMS must have one signer'
    security verify-cert -p basic -c "$temporary/profile-signer.pem" >/dev/null 2>&1 \
        || fail 'app provisioning signer system trust failed'
    openssl x509 -in "$temporary/profile-signer.pem" -noout -text >"$temporary/profile-signer.txt" 2>/dev/null \
        || fail 'app provisioning signer inspection failed'
    grep -E '^[[:space:]]+1\.2\.840\.113635\.100\.4\.11:' "$temporary/profile-signer.txt" >/dev/null \
        || fail 'app provisioning signer purpose is missing'
    plutil -lint "$app_profile_plist" >/dev/null 2>&1 || fail 'app provisioning content is not a plist'
    for key in TeamIdentifier ApplicationIdentifierPrefix Platform ProvisionedDevices DeveloperCertificates Entitlements.keychain-access-groups; do
        [[ "$(plutil -type "$key" "$app_profile_plist" 2>/dev/null)" == array ]] \
            || fail 'app provisioning field must be an array'
    done
    [[ "$(plutil -type DeveloperCertificates.0 "$app_profile_plist" 2>/dev/null)" == data ]] \
        || fail 'app provisioning authorized certificate is missing or invalid'
    [[ "$(app_profile_value UUID)" == "$selector" ]] || fail 'app provisioning UUID differs from selector'
    [[ "$(app_profile_value TeamIdentifier.0)" == "$team" ]] || fail 'app provisioning team differs'
    ! plutil -extract TeamIdentifier.1 raw -o - "$app_profile_plist" >/dev/null 2>&1 \
        || fail 'app provisioning has multiple teams'
    [[ "$(app_profile_value 'Entitlements.com\.apple\.developer\.team-identifier')" == "$team" ]] \
        || fail 'app provisioning entitlement team differs'
    app_profile_prefix="$(app_profile_value ApplicationIdentifierPrefix.0)"
    [[ "$app_profile_prefix" =~ ^[A-Z0-9]{10}$ ]] || fail 'app provisioning prefix is invalid'
    ! plutil -extract ApplicationIdentifierPrefix.1 raw -o - "$app_profile_plist" >/dev/null 2>&1 \
        || fail 'app provisioning has multiple app prefixes'
    app_profile_identifier="$app_profile_prefix.$app_bundle_id"
    [[ "$(app_profile_value 'Entitlements.com\.apple\.application-identifier')" == "$app_profile_identifier" ]] \
        || fail 'app provisioning does not authorize the exact app identifier'
    matched=NO; index=0
    while value="$(plutil -extract "Platform.$index" raw -o - "$app_profile_plist" 2>/dev/null)"; do
        [[ "$value" != OSX && "$value" != macOS ]] || matched=YES
        index=$((index + 1))
    done
    [[ "$matched" == YES ]] || fail 'app provisioning does not authorize macOS'
    for key in CreationDate ExpirationDate; do
        [[ "$(plutil -type "$key" "$app_profile_plist" 2>/dev/null)" == date ]] \
            || fail 'app provisioning validity date is missing or invalid'
    done
    created="$(date -j -u -f '%Y-%m-%dT%H:%M:%SZ' "$(app_profile_value CreationDate)" '+%s' 2>/dev/null)" \
        || fail 'app provisioning creation date is invalid'
    expires="$(date -j -u -f '%Y-%m-%dT%H:%M:%SZ' "$(app_profile_value ExpirationDate)" '+%s' 2>/dev/null)" \
        || fail 'app provisioning expiry date is invalid'
    now="$(date -u '+%s')"
    [[ "$created" -le "$now" && "$now" -lt "$expires" ]] || fail 'app provisioning is not currently valid'
    system_profiler SPHardwareDataType -json >"$temporary/hardware.json" 2>/dev/null \
        || fail 'could not inspect current Mac provisioning device'
    value="$(plutil -extract SPHardwareDataType.0.provisioning_UDID raw -o - "$temporary/hardware.json" 2>/dev/null)" \
        || fail 'current Mac provisioning device is unavailable'
    [[ "$value" =~ ^[A-Fa-f0-9-]+$ ]] || fail 'current Mac provisioning device is invalid'
    matched=NO; index=0
    while key="$(plutil -extract "ProvisionedDevices.$index" raw -o - "$app_profile_plist" 2>/dev/null)"; do
        [[ "$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')" != "$(printf '%s' "$value" | tr '[:lower:]' '[:upper:]')" ]] || matched=YES
        index=$((index + 1))
    done
    [[ "$matched" == YES ]] || fail 'app provisioning does not include the current Mac'
    matched=NO; index=0
    while groups="$(plutil -extract "Entitlements.keychain-access-groups.$index" raw -o - "$app_profile_plist" 2>/dev/null)"; do
        [[ "$groups" != "$app_profile_identifier" && "$groups" != "$app_profile_prefix.*" ]] || matched=YES
        index=$((index + 1))
    done
    [[ "$matched" == YES ]] || fail 'app provisioning does not authorize the private Keychain group'
    # These checks inspect a signed profile and system certificate trust. They do
    # not replace macOS provisioning enforcement or a real Keychain save journey.
}

app_profile_allows_certificate() {
    local certificate="$1" temporary="$2" index=0 data
    while data="$(plutil -extract "DeveloperCertificates.$index" raw -o - "$app_profile_plist" 2>/dev/null)"; do
        printf '%s' "$data" | base64 -D >"$temporary/authorized-certificate.der" 2>/dev/null || return 1
        cmp -s "$certificate" "$temporary/authorized-certificate.der" && return 0
        index=$((index + 1))
    done
    return 1
}

check_app_entitlements() {
    local entitlements="$1" team="$2" temporary="$3" value
    [[ -n "$entitlements" ]] || fail 'app required entitlements are absent'
    printf '%s' "$entitlements" >"$temporary/app-entitlements.plist"
    plutil -convert xml1 -o "$temporary/app-entitlements.xml" "$temporary/app-entitlements.plist" >/dev/null 2>&1 \
        || fail 'app entitlements are not a plist'
    [[ "$(grep -c '<key>' "$temporary/app-entitlements.xml")" == 3 ]] \
        || fail 'app entitlements must have exactly the three required keys'
    [[ "$(plutil -extract 'com\.apple\.application-identifier' raw -o - "$temporary/app-entitlements.plist" 2>/dev/null)" == "$app_profile_identifier" ]] \
        || fail 'app entitlement identifier differs from provisioning'
    [[ "$(plutil -extract 'com\.apple\.developer\.team-identifier' raw -o - "$temporary/app-entitlements.plist" 2>/dev/null)" == "$team" ]] \
        || fail 'app entitlement team differs from provisioning'
    [[ "$(plutil -type keychain-access-groups "$temporary/app-entitlements.plist" 2>/dev/null)" == array ]] \
        || fail 'app Keychain groups must be an array'
    [[ "$(plutil -extract keychain-access-groups.0 raw -o - "$temporary/app-entitlements.plist" 2>/dev/null)" == "$app_profile_identifier" ]] \
        || fail 'app Keychain group differs from the private app identifier'
    ! plutil -extract keychain-access-groups.1 raw -o - "$temporary/app-entitlements.plist" >/dev/null 2>&1 \
        || fail 'app has unexpected Keychain groups'
}

# Writes the DER certificate of every valid code-signing identity whose
# subject is exactly one `Apple Development:` CN and one OU equal to `team` to
# `temporary/identity-N.der`, and sets team_identity_count. Apple Development
# display names end in a member identifier, not the Team ID, so exported
# certificates are bound to valid identities by SHA-1 and the actual subject
# CN and OU are inspected.
export_team_identities() {
    local team="$1" temporary="$2" identities certificates line pem fingerprint subject field cn ou cn_count ou_count
    local identity_hashes=()
    team_identity_count=0
    identities="$(security find-identity -v -p codesigning 2>/dev/null)" \
        || fail 'could not enumerate valid code-signing identities'
    while IFS= read -r line; do
        if [[ "$line" =~ ^[[:space:]]*[0-9]+\)[[:space:]]+([[:xdigit:]]{40})[[:space:]] ]]; then
            identity_hashes+=("$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:lower:]' '[:upper:]')")
        fi
    done <<<"$identities"
    [[ "${#identity_hashes[@]}" -gt 0 ]] || fail 'no valid code-signing identities are installed'
    certificates="$(security find-certificate -a -p 2>/dev/null)" \
        || fail 'could not export certificates for identity verification'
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
            if [[ "$cn_count" -eq 1 && "$ou_count" -eq 1 && "$cn" == 'Apple Development: '* && "$ou" == "$team" ]]; then
                printf '%s' "$pem" | /usr/bin/openssl x509 -outform DER \
                    -out "$temporary/identity-$team_identity_count.der" 2>/dev/null \
                    || fail 'could not inspect identity certificate bytes'
                team_identity_count=$((team_identity_count + 1))
            fi
        fi
        pem=''
    done <<<"$certificates"
}

# Whether the decoded profile (check_app_profile) authorizes any certificate
# export_team_identities wrote to `temporary`.
app_profile_authorizes_team_identity() {
    local temporary="$1" index=0
    while [[ "$index" -lt "${team_identity_count:-0}" ]]; do
        app_profile_allows_certificate "$temporary/identity-$index.der" "$temporary" && return 0
        index=$((index + 1))
    done
    return 1
}
