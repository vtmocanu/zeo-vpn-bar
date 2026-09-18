#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
verifier="$root/Scripts/verify-signed-artifacts.sh"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-signed-verifier.XXXXXX")"
forbidden_entitlements=(
    com.apple.security.get-task-allow
    com.apple.security.cs.disable-library-validation
    com.apple.security.cs.allow-dyld-environment-variables
    com.apple.security.cs.allow-unsigned-executable-memory
    com.apple.security.cs.disable-executable-page-protection
    com.apple.security.cs.allow-jit
)

cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'signed verifier control failed: %s\n' "$1" >&2
    exit 1
}

empty_fixture="$temp_dir/empty.plist"
plutil -create xml1 "$empty_fixture"
"$verifier" --check-entitlements-plist "$empty_fixture" >/dev/null

for entitlement in "${forbidden_entitlements[@]}"; do
    fixture="$temp_dir/forbidden.plist"
    log="$temp_dir/verifier.log"
    key_path="${entitlement//./\.}"
    plutil -create xml1 "$fixture"
    plutil -insert "$key_path" -bool YES "$fixture"
    [[ "$(plutil -extract "$key_path" raw -o - -- "$fixture")" == 'true' ]] \
        || fail "$entitlement fixture did not reach the top-level key"

    if "$verifier" --check-entitlements-plist "$fixture" >"$log" 2>&1; then
        fail "$entitlement was accepted"
    fi
    grep -F "contains forbidden entitlement $entitlement" "$log" >/dev/null \
        || fail "$entitlement failed outside the extraction assertion"
done

printf '%s\n' 'Signed verifier hostile entitlement controls passed.'
