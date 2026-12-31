#!/bin/bash
# Scans the pinned OpenConnect and OpenVPN stacks for published vulnerabilities:
# builds a CycloneDX SBOM from ThirdParty/openconnect-stack.pins and
# ThirdParty/openvpn/stack.pins with Scripts/generate-openconnect-sbom.sh and matches it with grype, which matches
# components by CPE (the C libraries have no package-ecosystem identifier).
# Any match at or above the threshold fails the scan, and the failure names
# each component, version and vulnerability.
#
# A CI job only (.github/workflows/scan-deps.yml): it refuses to run unless
# CI=true, GITHUB_ACTIONS=true and RUNNER_TEMP are set. The refusal is
# advisory, a guard against running it by accident, not a security boundary:
# anyone can set those variables. The vulnerability database is about 3 GB
# unpacked, so it is downloaded on every run into $RUNNER_TEMP/grype-db,
# which is not meant for a contributor's machine. The grype version fixes the
# database schema, and grype checks the download against the checksum in the
# database listing; no database snapshot is pinned, so the verdict changes as
# new CVEs are published against unchanged pins. That is why the scan is not
# in gate. Scripts/test-scan-deps.sh (task test:scan-deps) tests this script's
# own logic offline with a stub grype.
#
# ThirdParty/openconnect-stack.vuln-ignores lists the matches to ignore, each
# scoped to one component, its exact version, and one vulnerability ID, with
# the reason; its header says why the current rules exist. The scan fails on
# a rule that no longer matches, so a version bump or a corrected database
# record brings the rule back for review.
#
# Checks that the scan can be trusted:
# - The grype version must be exactly the pin below.
# - Every GRYPE_* variable from the caller's environment is cleared, and grype
#   reads only the config this script writes (the ignore rules) through
#   --config, so a .grype.yaml in the working directory or the home directory
#   cannot ignore anything.
# - First, a control scans the same pins with every component set to an old
#   release that has a published CVE; each of those CVEs must be reported
#   against its component and the scan must fail. This proves each CPE still
#   matches the database. A component that the database does not know at all
#   (Asio) is named on every run as not covered. The control applies the ignore rules
#   too, and one ignored vulnerability must still be reported against the old
#   GnuTLS, proving the rules are scoped to the pinned version.
# - A threshold control scans only the old release of one component whose
#   worst match is exactly the threshold severity (High, not Critical); the
#   scan must fail, proving the threshold is high rather than critical.
#
# grype comes from PATH: CI installs the pinned release binary. It is not in
# devbox.json, so no contributor pulls it or runs it bare by accident. Bumping
# the version means changing grype_version below and the workflow's
# GRYPE_VERSION and GRYPE_SHA256 together.
# Exit status: 0 clean, 1 vulnerabilities found or the scan could not be
# trusted.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins=("$root/ThirdParty/openconnect-stack.pins" "$root/ThirdParty/openvpn/stack.pins")
ignores="$root/ThirdParty/openconnect-stack.vuln-ignores"

fail() {
    printf 'dependency scan failed: %s\n' "$1" >&2
    exit 1
}

if [ "${CI:-}" != true ] || [ "${GITHUB_ACTIONS:-}" != true ] || [ -z "${RUNNER_TEMP:-}" ]; then
    fail 'scan:deps is a CI job (.github/workflows/scan-deps.yml); it needs CI=true, GITHUB_ACTIONS=true and RUNNER_TEMP, because it downloads a 3 GB database on every run'
fi

temp_dir="$(mktemp -d "$RUNNER_TEMP/zeo-scan-deps.XXXXXX")"
cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

grype_version=0.118.0
# grype's --fail-on value; blocking_matches must rank it.
fail_on=high
# grype's exit status when a match reaches --fail-on.
found_status=2
# An ignored vulnerability the control's old GnuTLS must still report.
scoped_ignore_probe=CVE-2026-33845
# The threshold control's component: at its control release its worst match
# is High (gmp 6.2.1: CVE-2021-43618, its only High or Critical match).
threshold_component=gmp

command -v grype >/dev/null 2>&1 || fail 'grype is not on PATH'
while IFS= read -r variable; do
    unset "$variable"
done < <(compgen -e | grep '^GRYPE_' || true)
installed="$(GRYPE_CHECK_FOR_APP_UPDATE=false grype version | awk '$1 == "Version:" { print $2 }')"
[ "$installed" = "$grype_version" ] \
    || fail "grype $installed is on PATH; this scan requires $grype_version, the CI version"

export GRYPE_DB_CACHE_DIR="$RUNNER_TEMP/grype-db"
export GRYPE_DB_AUTO_UPDATE=true
export GRYPE_DB_REQUIRE_UPDATE_CHECK=true
export GRYPE_DB_VALIDATE_AGE=true
export GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h
export GRYPE_DB_VALIDATE_BY_HASH_ON_START=true
export GRYPE_CHECK_FOR_APP_UPDATE=false

# The ignore rules, as the only content of grype's config. Every field is
# checked against a narrow shape first, so nothing needs YAML escaping.
config="$temp_dir/grype.yaml"
rules="$temp_dir/rules.txt"
printf 'ignore:\n' >"$config"
: >"$rules"
while read -r name version vulnerability reason; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    [[ "$name" =~ ^[a-z0-9]+$ ]] || fail "ignore rule: invalid component name $name"
    [[ "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]] || fail "ignore rule: invalid version for $name"
    [[ "$vulnerability" =~ ^(CVE|GHSA)-[A-Za-z0-9-]+$ ]] \
        || fail "ignore rule: invalid vulnerability ID for $name $version"
    [[ "$reason" =~ ^[A-Za-z0-9][A-Za-z0-9\ .,:/_-]*$ ]] \
        || fail "ignore rule: $name $version $vulnerability needs a reason in plain text"
    printf '  - vulnerability: %s\n    reason: "%s"\n    package:\n      name: %s\n      version: %s\n' \
        "$vulnerability" "$reason" "$name" "$version" >>"$config"
    printf '%s %s %s\n' "$name" "$version" "$vulnerability" >>"$rules"
done <"$ignores"
grep -q -x "gnutls [^ ]* $scoped_ignore_probe" "$rules" \
    || fail "control: $scoped_ignore_probe is no longer ignored; pick another ignored GnuTLS CVE as scoped_ignore_probe"

printf '%s\n' \
    '{{- range .Matches }}match {{ .Vulnerability.Severity }} {{ .Artifact.Name }} {{ .Artifact.Version }} {{ .Vulnerability.ID }}' \
    '{{ end -}}' \
    '{{- range .IgnoredMatches }}ignored {{ .Vulnerability.Severity }} {{ .Artifact.Name }} {{ .Artifact.Version }} {{ .Vulnerability.ID }}' \
    '{{ end -}}' >"$temp_dir/matches.tmpl"

# Scans SBOM $1. Sets scan_status, prints grype's table, and leaves one
# "match|ignored severity name version id" line per match in
# $temp_dir/matches.txt.
run_grype() {
    scan_status=0
    grype "sbom:$1" --config "$config" --quiet --fail-on "$fail_on" \
        --output table --output "template=$temp_dir/matches.txt" --template "$temp_dir/matches.tmpl" \
        || scan_status=$?
}

# Prints the matches at or above the threshold, one per line.
blocking_matches() {
    awk -v threshold="$fail_on" '
        function severity_rank(s) {
            s = tolower(s)
            if (s == "critical") return 4
            if (s == "high") return 3
            if (s == "medium") return 2
            if (s == "low") return 1
            return 0
        }
        $1 == "match" && severity_rank($2) >= severity_rank(threshold) { printf "%s %s: %s (%s)\n", $3, $4, $5, $2 }
    ' "$temp_dir/matches.txt"
}

# Succeeds if matches.txt has a line of kind $1 for name $2, version $3, id $4.
has_match() {
    awk -v k="$1" -v n="$2" -v v="$3" -v c="$4" \
        '$1 == k && $3 == n && $4 == v && $5 == c { found = 1 } END { exit !found }' \
        "$temp_dir/matches.txt"
}

# Control: every component at an old release with a known CVE, which the scan
# must report. At least one is high or critical, so the scan must fail.
control_pins="$temp_dir/control.pins"
control_expected="$temp_dir/control-expected.txt"
: >"$control_pins"
: >"$control_expected"
uncovered=()
while read -r name version hash url extra; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    case "$name" in
        gmp) old=6.2.1 cve=CVE-2021-43618 ;;
        nettle) old=3.7.2 cve=CVE-2021-3580 ;;
        libtasn1) old=4.18.0 cve=CVE-2021-46848 ;;
        gnutls) old=3.6.13 cve=CVE-2020-13777 ;;
        openconnect) old=8.09 cve=CVE-2020-12823 ;;
        openssl) old=3.0.6 cve=CVE-2022-3602 ;;
        lz4) old=1.9.3 cve=CVE-2021-3520 ;;
        openvpn3) old=3.8.3 cve=CVE-2023-6247 ;;
        asio) uncovered+=("$name $version"); continue ;;
        *) fail "control: no known-vulnerable release for $name; add one" ;;
    esac
    # The OpenVPN stack's pins name the archive's directory before the URL.
    url="${extra:-$url}"
    printf '%s %s %s %s\n' "$name" "$old" "$hash" "${url//$version/$old}" >>"$control_pins"
    printf '%s %s %s\n' "$name" "$old" "$cve" >>"$control_expected"
    [ "$name" != gnutls ] || control_gnutls="$old"
    [ "$name" != "$threshold_component" ] \
        || printf '%s %s %s %s\n' "$name" "$old" "$hash" "${url//$version/$old}" >"$temp_dir/threshold.pins"
done < <(cat "${pins[@]}")
[ -s "$temp_dir/threshold.pins" ] || fail "control: no pin named $threshold_component for the threshold control"
"$root/Scripts/generate-openconnect-sbom.sh" "$control_pins" >"$temp_dir/control.json"
run_grype "$temp_dir/control.json" >/dev/null
[ "$scan_status" -eq "$found_status" ] \
    || fail "control: grype did not fail on the known-vulnerable releases (exit $scan_status)"
cat "$temp_dir/matches.txt" | grep -i openvpn || printf 'no openvpn match\n'
grep -n -i -A8 'openvpn' "$temp_dir/control.json" | head -30
grype db status || true
grype db search --vuln CVE-2023-6247 -o json | head -c 6000 || true
grype db search --pkg openvpn_3 || true
grype db search --cpe 'cpe:2.3:a:openvpn:openvpn_3:*:*:*:*:*:*:*:*' || true
grype db search --cpe 'cpe:2.3:a:openvpn:openvpn3:*:*:*:*:*:*:*:*' || true
while read -r name old cve; do
    has_match match "$name" "$old" "$cve" \
        || fail "control: grype did not report $cve against $name $old; check its CPE"
done <"$control_expected"
has_match match gnutls "$control_gnutls" "$scoped_ignore_probe" \
    || fail "control: $scoped_ignore_probe was not reported on gnutls $control_gnutls; either an ignore rule hid it on a version it does not name, or the database now gives that CVE a version range that excludes $control_gnutls (then pick another ignored GnuTLS CVE as scoped_ignore_probe)"

# Threshold control: one component whose worst match is High must still fail.
"$root/Scripts/generate-openconnect-sbom.sh" "$temp_dir/threshold.pins" >"$temp_dir/threshold-control.json"
run_grype "$temp_dir/threshold-control.json" >/dev/null
read -r _ threshold_version _ <"$temp_dir/threshold.pins"
awk '$1 == "match" && tolower($2) == "high" { high = 1 } $1 == "match" && tolower($2) == "critical" { critical = 1 } END { exit !(high && !critical) }' \
    "$temp_dir/matches.txt" \
    || fail "control: $threshold_component $threshold_version no longer has High as its worst match; pick another threshold_component"
[ "$scan_status" -eq "$found_status" ] \
    || fail "control: grype did not fail on a High match with --fail-on $fail_on (exit $scan_status)"
printf 'control passed: each component matched its known CVE at an old release, a High match alone failed the scan, and the ignore rules stayed scoped to their versions\n'

# The pinned stacks.
pin_count="$(cat "${pins[@]}" | grep -c -v -E '^[[:space:]]*(#|$)')"
"$root/Scripts/generate-openconnect-sbom.sh" "${pins[@]}" >"$temp_dir/sbom.json"
component_count="$(grep -c '"type": "library"' "$temp_dir/sbom.json")"
[ "$component_count" -eq "$pin_count" ] \
    || fail "the SBOM has $component_count components for $pin_count pins"
run_grype "$temp_dir/sbom.json"
grype db status
case "$scan_status" in
    0) ;;
    "$found_status")
        printf '\n' >&2
        blocking_matches >&2
        fail "grype found the vulnerabilities above at or above $fail_on severity in the pinned stacks"
        ;;
    *) fail "grype could not complete the scan (exit $scan_status)" ;;
esac
while read -r name version vulnerability; do
    has_match ignored "$name" "$version" "$vulnerability" \
        || fail "ignore rule $name $version $vulnerability no longer matches; review it and remove it from ThirdParty/openconnect-stack.vuln-ignores"
done <"$rules"
printf 'ignored by rule (see ThirdParty/openconnect-stack.vuln-ignores):\n'
awk '$1 == "ignored" { printf "  %s %s: %s (%s)\n", $3, $4, $5, $2 }' "$temp_dir/matches.txt"
for component in ${uncovered[@]+"${uncovered[@]}"}; do
    printf 'not covered: %s has no entry in the vulnerability database; check its releases by hand\n' "$component"
done
printf 'dependency scan passed: %s pinned components, nothing at or above %s\n' "$component_count" "$fail_on"
