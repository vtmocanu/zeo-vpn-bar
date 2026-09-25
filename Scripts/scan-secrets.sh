#!/bin/bash
# Scans every commit on every ref for secrets with gitleaks, merge resolutions
# included (--log-opts='--all -m'; supplying --log-opts replaces gitleaks' own
# default, so --all must be stated), and checks that the scan can be trusted:
#
# - The default rules are passed explicitly with --config, so a .gitleaks.toml
#   in the scanned tree cannot allowlist anything. gitleaks reads a
#   .gitleaksignore at the root of the scanned tree whatever
#   --gitleaks-ignore-path says, so either file there fails the scan, and
#   --gitleaks-ignore-path points at an empty temporary directory so one in
#   the caller's working directory is not read either.
# - gitleaks normally skips any line carrying its inline allow marker (the
#   word gitleaks, a colon, and the word allow). --ignore-gitleaks-allow turns
#   that off, so the marker hides nothing.
# - The gitleaks version must be exactly the CI pin, so local and CI runs
#   apply the same rules.
# - A shallow clone fails the scan, and gitleaks must report scanning at
#   least as many commits as add text lines on any ref (gitleaks reads
#   git log -p, so empty, binary-only, delete-only, and rename-only commits
#   have nothing for it to count).
# - First, the same invocation must find a fake key planted only in a merge
#   resolution of a temporary repository whose tree carries an allow-all
#   .gitleaks.toml, find a second fake key on a line carrying the allow
#   marker, and count a commit only a non-HEAD branch reaches.
#
# Run locally, it scans every local ref, including unpushed branches and
# branches checked out in other worktrees, so it is stricter than CI, which
# sees only the refs its checkout fetched.
#
# gitleaks comes from PATH: CI installs the pinned release binary, and
# devbox.json pins the same version for contributors. Bumping the version
# means changing gitleaks_version below, the workflow's GITLEAKS_VERSION and
# GITLEAKS_SHA256, and devbox.json together.
# Exit status: 0 clean, 1 leaks found or the scan could not be trusted.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-scan-secrets.XXXXXX")"

cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'secret scan failed: %s\n' "$1" >&2
    exit 1
}

gitleaks_version=8.30.1
command -v gitleaks >/dev/null 2>&1 || fail 'gitleaks is not on PATH'
installed="$(gitleaks version)"
[ "$installed" = "$gitleaks_version" ] \
    || fail "gitleaks $installed is on PATH; this scan requires $gitleaks_version, the CI version"

printf '[extend]\nuseDefault = true\n' >"$temp_dir/gitleaks.toml"
mkdir "$temp_dir/no-ignore"
# Distinct from gitleaks' own error exit (1), so a crash never reads as a find.
leak_status=3

# Runs gitleaks over repository $1. Sets scan_status and scanned_commits and
# leaves the log in $temp_dir/gitleaks.log and the redacted report in
# $temp_dir/report.json.
run_gitleaks() {
    scan_status=0
    gitleaks git --no-banner --no-color --verbose --redact --ignore-gitleaks-allow \
        --log-opts='--all -m' \
        --config "$temp_dir/gitleaks.toml" --gitleaks-ignore-path "$temp_dir/no-ignore" \
        --exit-code "$leak_status" \
        --report-format json --report-path "$temp_dir/report.json" \
        "$1" >"$temp_dir/gitleaks.log" 2>&1 || scan_status=$?
    scanned_commits="$(LC_ALL=C tr -d '\033' <"$temp_dir/gitleaks.log" \
        | grep -o -E '[0-9]+ commits scanned' | head -n 1 | cut -d' ' -f1)" || true
}

# Counts the commits on any ref whose diff against some parent adds a text
# line: the commits gitleaks has something to scan in.
text_commits() {
    git -C "$1" log --all -m --no-renames --format='commit %H' --numstat \
        | awk '$1 == "commit" { h = $2; next } $1 ~ /^[0-9]+$/ && $1 > 0 && !(h in seen) { seen[h] = 1; n++ } END { print n + 0 }'
}


# Control: a fake key that exists only in a merge resolution, under an
# allow-all .gitleaks.toml.
control="$temp_dir/control"
cg() {
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        git -C "$control" -c user.name=Control -c user.email=control@example.invalid \
        -c commit.gpgSign=false -c core.hooksPath=/dev/null -c init.defaultBranch=main "$@"
}
mkdir "$control"
cg init -q
printf '[extend]\nuseDefault = true\n[allowlist]\npaths = ['"'''.*'''"']\n' >"$control/.gitleaks.toml"
printf 'base\n' >"$control/settings.txt"
cg add -- .gitleaks.toml settings.txt
cg commit -q -m 'Control base'
cg checkout -q -b side
printf 'side\n' >"$control/settings.txt"
cg commit -q -a -m 'Control side'
cg checkout -q main
printf 'main\n' >"$control/settings.txt"
cg commit -q -a -m 'Control main'
cg merge -q side >/dev/null 2>&1 || true
# Built at run time so no key-shaped string is ever committed.
printf 'token = "ghp_%s"\n' "$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')" >"$control/settings.txt"
cg commit -q -a -m 'Control merge'
merge_commit="$(cg rev-parse HEAD)"
printf 'clean\n' >"$control/settings.txt"
cg commit -q -a -m 'Control cleanup'
cg branch -q -D side
# A second key on a line carrying the allow marker, which must still count.
printf 'token = "ghp_%s" # gitleaks%sallow\n' "$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')" ':' >"$control/annotated.txt"
cg add -- annotated.txt
cg commit -q -m 'Control annotated'
annotated_commit="$(cg rev-parse HEAD)"
cg rm -q -- annotated.txt
cg commit -q -m 'Control annotated cleanup'
# A commit HEAD cannot reach, so the commit count also proves --all.
cg checkout -q -b parked
printf 'parked\n' >"$control/parked.txt"
cg add -- parked.txt
cg commit -q -m 'Control parked'
cg checkout -q main

run_gitleaks "$control"
[ "$scan_status" -eq "$leak_status" ] \
    || fail "control: gitleaks did not report the key planted in a merge resolution (exit $scan_status)"
grep -q -F -e "$merge_commit" -- "$temp_dir/report.json" \
    || fail 'control: gitleaks did not attribute the planted key to the merge commit'
grep -q -F -e "$annotated_commit" -- "$temp_dir/report.json" \
    || fail 'control: gitleaks honored the inline allow marker'
control_commits="$(text_commits "$control")"
[ "${scanned_commits:-0}" -ge "$control_commits" ] \
    || fail "control: gitleaks scanned '${scanned_commits}' commits, $control_commits add text"

# The repository itself.
[ "$(git -C "$root" rev-parse --is-shallow-repository)" = false ] \
    || fail 'the clone is shallow; fetch the full history (actions/checkout fetch-depth: 0)'
for file in .gitleaksignore .gitleaks.toml; do
    if [ -e "$root/$file" ] || [ -L "$root/$file" ]; then
        fail "$file at the repository root would change what gitleaks reports; remove it"
    fi
done
expected_commits="$(text_commits "$root")"

run_gitleaks "$root"
cat "$temp_dir/gitleaks.log"
case "$scan_status" in
    0) ;;
    "$leak_status") fail 'gitleaks found secrets (redacted above)' ;;
    *) fail "gitleaks could not complete the scan (exit $scan_status)" ;;
esac
[ "${scanned_commits:-0}" -ge "$expected_commits" ] \
    || fail "gitleaks scanned '${scanned_commits}' commits, $expected_commits add text"
printf 'secret scan passed: %s commits scanned, merge resolutions included\n' "$scanned_commits"
