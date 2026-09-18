#!/bin/bash
set -euo pipefail

app="${1:?usage: test-bundle-verifier.sh /path/to/ZeoVPNBar.app}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-bundle-verifier.XXXXXX")"
mutated_app="$temp_dir/Mutated.app"
log="$temp_dir/verifier.log"

cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'bundle verifier control failed: %s\n' "$1" >&2
    exit 1
}

cp -R "$app" "$mutated_app"
/usr/libexec/PlistBuddy \
    -c 'Set :ZeoVPNAuthorizedHelperRequirement anchor apple generic' \
    "$mutated_app/Contents/Info.plist"

if "$root/Scripts/verify-app-bundle.sh" "$mutated_app" >"$log" 2>&1; then
    fail 'weakened embedded helper requirement was accepted'
fi
grep -F 'does not match the exact requirement template' "$log" >/dev/null \
    || fail 'weakened requirement failed outside the exact-match assertion'

printf '%s\n' 'Bundle verifier hostile requirement control passed.'
