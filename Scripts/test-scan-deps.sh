#!/bin/bash
# Tests Scripts/scan-deps.sh's own logic offline: a stub grype on PATH
# answers each of the script's scans (control, threshold control, pinned
# stack) with canned matches and exit statuses, so no vulnerability database
# is needed and the test runs anywhere. It sets CI=true, GITHUB_ACTIONS=true
# and a temporary RUNNER_TEMP for the script under test.
#
# The stub checks nothing grype would; it proves that the script turns each
# grype outcome into the right verdict and message: a clean pass that lists
# the ignored matches, a stale ignore rule, a missing scoped-ignore probe, a
# named High match (and an unnamed Medium one), a missing control CVE, a
# control that does not fail, a threshold control whose worst match is not
# High or that does not fail, a grype error, the wrong grype version, and the
# CI refusal. The clean case also checks the ignore rules reach grype's config
# and that a GRYPE_* variable from the caller does not reach grype.
# Exit status: 0 every case behaved, 1 otherwise.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ignores="$root/ThirdParty/openconnect-stack.vuln-ignores"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-test-scan-deps.XXXXXX")"

cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'scan-deps self-test failed: %s\n' "$1" >&2
    exit 1
}

stub_bin="$temp_dir/bin"
mkdir "$stub_bin"
cat >"$stub_bin/grype" <<'STUB'
#!/bin/bash
# Stub grype for Scripts/test-scan-deps.sh. Answers from $STUB_DIR.
set -euo pipefail
case "${1:-}" in
    version)
        printf 'Application:         grype\nVersion:             %s\n' "$STUB_GRYPE_VERSION"
        exit 0
        ;;
    db)
        printf 'Status:    stub\n'
        exit 0
        ;;
    sbom:*) sbom="${1#sbom:}" ;;
    *) printf 'stub grype: unexpected arguments: %s\n' "$*" >&2; exit 64 ;;
esac
shift
template_out=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --config) cp "$2" "$STUB_DIR/seen-config.yaml"; shift ;;
        --output) case "$2" in template=*) template_out="${2#template=}" ;; esac; shift ;;
    esac
    shift
done
[ -n "$template_out" ] || { printf 'stub grype: no template output\n' >&2; exit 64; }
env | grep '^GRYPE_' >"$STUB_DIR/seen-env.txt" || true
scan="$(basename "$sbom" .json)"
cp "$STUB_DIR/$scan.out" "$template_out"
printf 'stub table for %s\n' "$scan"
exit "$(cat "$STUB_DIR/$scan.rc")"
STUB
chmod +x "$stub_bin/grype"

# The control matches the script expects, one "severity name version id" per
# line, plus the scoped-ignore probe on the old GnuTLS.
control_matches='High gmp 6.2.1 CVE-2021-43618
High nettle 3.7.2 CVE-2021-3580
Critical libtasn1 4.18.0 CVE-2021-46848
High gnutls 3.6.13 CVE-2020-13777
Critical openconnect 8.09 CVE-2020-12823
High openssl 3.0.6 CVE-2022-3602
Critical lz4 1.9.3 CVE-2021-3520
Medium openvpn3 3.8.3 CVE-2023-6247
Critical gnutls 3.6.13 CVE-2026-33845'

# Writes the clean answers for every scan into $1.
write_clean() {
    local dir="$1"
    sed 's/^/match /' <<<"$control_matches" >"$dir/control.out"
    printf '2\n' >"$dir/control.rc"
    printf 'match High gmp 6.2.1 CVE-2021-43618\nmatch Medium gmp 6.2.1 CVE-2099-0001\n' >"$dir/threshold-control.out"
    printf '2\n' >"$dir/threshold-control.rc"
    awk '!/^[[:space:]]*(#|$)/ { printf "ignored High %s %s %s\n", $1, $2, $3 }' "$ignores" >"$dir/sbom.out"
    printf '0\n' >"$dir/sbom.rc"
}

# Runs scan-deps.sh against the stub answers in $1 with the given extra
# environment; leaves its status in case_status and output in $1/output.txt.
run_scan() {
    local dir="$1"
    shift
    mkdir -p "$dir/runner"
    case_status=0
    env CI=true GITHUB_ACTIONS=true RUNNER_TEMP="$dir/runner" PATH="$stub_bin:$PATH" \
        STUB_DIR="$dir" STUB_GRYPE_VERSION=0.118.0 "$@" \
        "$root/Scripts/scan-deps.sh" >"$dir/output.txt" 2>&1 || case_status=$?
}

cases=0
# Sets up case $1 in case_dir with the clean answers, for the caller to mutate.
new_case() {
    case_dir="$temp_dir/$1"
    mkdir "$case_dir"
    write_clean "$case_dir"
    cases=$((cases + 1))
}

expect() {
    local name="$1" status="$2" text="$3"
    [ "$case_status" -eq "$status" ] || {
        cat "$case_dir/output.txt" >&2
        fail "$name: exit $case_status, expected $status"
    }
    grep -q -F -e "$text" -- "$case_dir/output.txt" || {
        cat "$case_dir/output.txt" >&2
        fail "$name: output lacks: $text"
    }
    printf 'ok %s\n' "$name"
}

new_case clean
run_scan "$case_dir" GRYPE_FAIL_ON_SEVERITY=critical
expect clean 0 'dependency scan passed: 9 pinned components, nothing at or above high'
grep -q -F 'not covered: asio 1.24.0' "$case_dir/output.txt" \
    || fail 'clean: the component without a database entry is not named'
grep -q -F 'gnutls 3.8.13: CVE-2025-32989 (High)' "$case_dir/output.txt" \
    || fail 'clean: the ignored matches are not listed'
grep -q -F '  - vulnerability: CVE-2025-32989' "$case_dir/seen-config.yaml" \
    || fail 'clean: the ignore rules did not reach grype'
grep -q -x '      version: 3.8.13' "$case_dir/seen-config.yaml" \
    || fail 'clean: the ignore rules are not version-scoped'
if grep -q '^GRYPE_FAIL_ON_SEVERITY=' "$case_dir/seen-env.txt"; then
    fail 'clean: a GRYPE_* variable from the caller reached grype'
fi

new_case stale-rule
grep -v -F 'CVE-2025-32989' "$case_dir/sbom.out" >"$case_dir/sbom.tmp"
mv "$case_dir/sbom.tmp" "$case_dir/sbom.out"
run_scan "$case_dir"
expect stale-rule 1 'ignore rule gnutls 3.8.13 CVE-2025-32989 no longer matches'

new_case missing-probe
grep -v -F 'CVE-2026-33845' "$case_dir/control.out" >"$case_dir/control.tmp"
mv "$case_dir/control.tmp" "$case_dir/control.out"
run_scan "$case_dir"
expect missing-probe 1 'CVE-2026-33845 was not reported on gnutls 3.6.13'

new_case named-high
printf 'match High openconnect 9.21 CVE-2099-1234\nmatch Medium gmp 6.3.0 CVE-2099-0002\n' >>"$case_dir/sbom.out"
printf '2\n' >"$case_dir/sbom.rc"
run_scan "$case_dir"
expect named-high 1 'openconnect 9.21: CVE-2099-1234 (High)'
if grep -q -F 'CVE-2099-0002' "$case_dir/output.txt"; then
    fail 'named-high: a Medium match was named as blocking'
fi

new_case missing-control-cve
grep -v -F 'CVE-2021-3580' "$case_dir/control.out" >"$case_dir/control.tmp"
mv "$case_dir/control.tmp" "$case_dir/control.out"
run_scan "$case_dir"
expect missing-control-cve 1 'did not report CVE-2021-3580 against nettle 3.7.2; check its CPE'

new_case control-passes
printf '0\n' >"$case_dir/control.rc"
run_scan "$case_dir"
expect control-passes 1 'did not fail on the known-vulnerable releases (exit 0)'

new_case threshold-critical
printf 'match Critical gmp 6.2.1 CVE-2099-0003\n' >>"$case_dir/threshold-control.out"
run_scan "$case_dir"
expect threshold-critical 1 'gmp 6.2.1 no longer has High as its worst match'

new_case threshold-passes
printf '0\n' >"$case_dir/threshold-control.rc"
run_scan "$case_dir"
expect threshold-passes 1 'did not fail on a High match with --fail-on high (exit 0)'

new_case grype-error
printf '1\n' >"$case_dir/sbom.rc"
run_scan "$case_dir"
expect grype-error 1 'grype could not complete the scan (exit 1)'

new_case wrong-version
run_scan "$case_dir" STUB_GRYPE_VERSION=0.117.0
expect wrong-version 1 'grype 0.117.0 is on PATH; this scan requires 0.118.0'

new_case not-ci
run_scan "$case_dir" GITHUB_ACTIONS=
expect not-ci 1 'scan:deps is a CI job'

printf 'scan-deps self-test passed: %s cases\n' "$cases"
