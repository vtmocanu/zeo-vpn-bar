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

# Signing order, on an ad hoc toy bundle that needs no identity: nested code
# signed before the bundle passes; nested code re-signed afterwards fails.
toy="$temp_dir/Toy.app"
nested="$toy/Contents/Helpers/nested"
mkdir -p "$toy/Contents/MacOS" "$toy/Contents/Helpers"
printf 'int main(void) { return 0; }\n' >"$temp_dir/toy.c"
xcrun clang -o "$toy/Contents/MacOS/Toy" "$temp_dir/toy.c"
xcrun clang -o "$nested" "$temp_dir/toy.c"
plutil -create xml1 "$toy/Contents/Info.plist"
plutil -insert CFBundleExecutable -string Toy "$toy/Contents/Info.plist"
plutil -insert CFBundleIdentifier -string io.example.toy "$toy/Contents/Info.plist"
codesign -f -s - -o runtime -i io.example.nested "$nested" 2>/dev/null
codesign -f -s - -o runtime "$toy" 2>/dev/null
"$verifier" --check-signing-order "$toy" "$nested" >/dev/null \
    || fail 'nested code signed before its bundle was rejected'
codesign -f -s - -o runtime -i io.example.resigned "$nested" 2>/dev/null
log="$temp_dir/verifier.log"
if "$verifier" --check-signing-order "$toy" "$nested" >"$log" 2>&1; then
    fail 'nested code re-signed after its bundle was accepted'
fi
grep -F 'nested code was signed after the bundle or modified' "$log" >/dev/null \
    || fail 'late nested signature failed outside the signing-order assertion'

# Nested code modified after both signatures: the bundle's own verification
# does not catch it (measured by tester-m2), so the nested verification must.
printf '__attribute__((used)) static const char tag[] = "ZeoToyNested";\nint main(void) { return 0; }\n' \
    >"$temp_dir/nested.c"
xcrun clang -o "$nested" "$temp_dir/nested.c"
codesign -f -s - -o runtime -i io.example.nested "$nested" 2>/dev/null
codesign -f -s - -o runtime "$toy" 2>/dev/null
"$verifier" --check-signing-order "$toy" "$nested" >/dev/null \
    || fail 'freshly signed toy bundle was rejected'
FROM=ZeoToyNested TO=ZeoToyNESTED perl -0777 -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/g' "$nested"
if "$verifier" --check-signing-order "$toy" "$nested" >"$log" 2>&1; then
    fail 'nested code modified after signing was accepted'
fi
grep -F "$nested does not verify" "$log" >/dev/null \
    || fail 'modified nested code failed outside the nested verification'

printf '%s\n' 'Signed verifier hostile entitlement and signing-order controls passed.'
