#!/bin/bash
# Prints a CycloneDX 1.6 JSON SBOM of the pinned C and C++ libraries to stdout,
# built from the pin files given (default: ThirdParty/openconnect-stack.pins and
# ThirdParty/openvpn/stack.pins, the single source of versions;
# Scripts/scan-deps.sh passes a derived file for its control). The second stack
# is for the OpenVPN runner, which no released app contains yet.
# One component per pin line, carrying the pinned version, the tarball's
# SHA-256, its download URL, and a CPE, so a CPE-matching scanner can find the
# CVEs published against it. The output is deterministic: no timestamp or
# serial number, so the same pins always give the same bytes.
#
# The C libraries have no package ecosystem, so the CPE is what a scanner
# matches. Each vendor:product pair below is the one the NVD CPE dictionary
# uses for that project (checked against the dictionary on 2026-09-27; the
# GNU-looking guesses gnu:gmp and gnu:nettle have no entries there). A pin
# line whose name has no pair here fails the script, so a new component
# cannot silently go unscanned. The pairs of the OpenVPN stack were checked on
# 2026-12-30.
#
# Asio is the exception: the dictionary has no entry for it, so its component
# has no CPE and no scanner can match it. Scripts/scan-deps.sh says so on every
# run. Its releases have to be watched by hand.
#
# Out of scope, and why:
# - The system libxml2 and zlib the runner links dynamically come from macOS,
#   not from a pin. Their upstream version numbers do not reflect Apple's
#   backported fixes, so a CPE match on them would be noise, and an update is
#   a macOS update, not a change in this repository.
# - The libunistring copy GnuTLS builds in (--with-included-unistring) has no
#   pin of its own; a CVE in it is not visible to this SBOM.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ "$#" -gt 0 ] || set -- "$root/ThirdParty/openconnect-stack.pins" "$root/ThirdParty/openvpn/stack.pins"

fail() {
    printf 'SBOM generation failed: %s\n' "$1" >&2
    exit 1
}

cpe_vendor_product() {
    case "$1" in
        gmp) printf 'gmplib:gmp' ;;
        nettle) printf 'nettle_project:nettle' ;;
        libtasn1) printf 'gnu:libtasn1' ;;
        gnutls) printf 'gnu:gnutls' ;;
        openconnect) printf 'infradead:openconnect' ;;
        openssl) printf 'openssl:openssl' ;;
        lz4) printf 'lz4_project:lz4' ;;
        # The NVD says openvpn_3 for the one known CVE; grype's database files it
        # under openvpn, with the versions from 3.0, and knows no openvpn_3.
        openvpn3) printf 'openvpn:openvpn' ;;
        asio) ;;
        *) return 1 ;;
    esac
}

for pins in "$@"; do
    [ -r "$pins" ] || fail "cannot read the pin file $pins"
done

components=()
while read -r name version hash url extra; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    # The OpenVPN stack's pins name the archive's directory before the URL.
    if [[ -n "${extra:-}" && "$url" =~ ^[A-Za-z0-9._-]+$ ]]; then
        url="${extra%% *}"
        extra="${extra#"$url"}"
    fi
    # The same shape rules as Scripts/build-openconnect.sh, so nothing that
    # needs JSON escaping reaches the output.
    [[ -z "${extra:-}" ]] || fail "unexpected field in the pin for $name"
    [[ "$name" =~ ^[a-z0-9]+$ ]] || fail "invalid component name $name"
    [[ "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]] || fail "invalid version for $name"
    [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || fail "invalid SHA-256 for $name"
    [[ "$url" =~ ^https://[A-Za-z0-9./_-]+$ ]] || fail "unexpected URL for $name"
    vendor_product="$(cpe_vendor_product "$name")" \
        || fail "no CPE for component $name; add its NVD vendor:product pair"
    cpe=
    [ -z "$vendor_product" ] || cpe="$(printf '
      "cpe": "cpe:2.3:a:%s:%s:*:*:*:*:*:*:*",' "$vendor_product" "$version")"
    components+=("$(printf '    {
      "type": "library",
      "bom-ref": "%s@%s",
      "name": "%s",
      "version": "%s",%s
      "purl": "pkg:generic/%s@%s",
      "hashes": [{"alg": "SHA-256", "content": "%s"}],
      "externalReferences": [{"type": "distribution", "url": "%s"}]
    }' "$name" "$version" "$name" "$version" "$cpe" \
        "$name" "$version" "$hash" "$url")")
done < <(cat "$@")
[ "${#components[@]}" -gt 0 ] || fail "no components in $*"

printf '{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "component": {"type": "application", "bom-ref": "vpn-libraries", "name": "vpn-libraries"}
  },
  "components": [
'
last=$((${#components[@]} - 1))
for i in "${!components[@]}"; do
    if [ "$i" -lt "$last" ]; then
        printf '%s,\n' "${components[$i]}"
    else
        printf '%s\n' "${components[$i]}"
    fi
done
printf '  ]\n}\n'
