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

# Expects the verifier to reject `$1` with a failure containing `$2`.
expect_rejected() {
    local candidate="$1"
    local message="$2"
    local label="$3"
    if "$root/Scripts/verify-app-bundle.sh" "$candidate" >"$log" 2>&1; then
        fail "$label was accepted"
    fi
    grep -F -- "$message" "$log" >/dev/null \
        || fail "$label failed outside the expected assertion: $(cat "$log")"
}

daemon_plist_path='Contents/Library/LaunchDaemons/io.github.vtmocanu.zeo-vpn-bar.helper.plist'
environment_app="$temp_dir/Environment.app"
cp -R "$app" "$environment_app"
/usr/libexec/PlistBuddy \
    -c 'Add :EnvironmentVariables dict' \
    -c 'Add :EnvironmentVariables:DYLD_INSERT_LIBRARIES string /tmp/example.dylib' \
    "$environment_app/$daemon_plist_path"
expect_rejected "$environment_app" 'launch daemon plist sets EnvironmentVariables' 'daemon EnvironmentVariables'

# Replaces the app executable with a universal binary whose slices hold the
# given strings, so the slice scan is exercised without a rebuild.
planted_executable() {
    local destination="$1"
    local arm64_strings="$2"
    local x86_64_strings="$3"
    local arch
    local words
    for arch in arm64 x86_64; do
        if [[ "$arch" == 'arm64' ]]; then words="$arm64_strings"; else words="$x86_64_strings"; fi
        printf '__attribute__((used)) static const char planted[] = "%s";\nint main(void) { return 0; }\n' "$words" \
            >"$temp_dir/planted-$arch.c"
        xcrun clang -arch "$arch" -o "$temp_dir/planted-$arch" "$temp_dir/planted-$arch.c"
    done
    lipo -create "$temp_dir/planted-arm64" "$temp_dir/planted-x86_64" -output "$destination"
}

controls='SystemKeychainBackend PrivilegedHelperClient'
double_app="$temp_dir/Double.app"
cp -R "$app" "$double_app"
planted_executable "$double_app/Contents/MacOS/ZeoVPNBar" "$controls" "$controls InMemoryCredentialBackend"
expect_rejected "$double_app" 'x86_64 slice of' 'in-memory Keychain double in one slice'
grep -F 'contains InMemoryCredentialBackend' "$log" >/dev/null \
    || fail 'in-memory Keychain double failed outside the absence assertion'

blind_app="$temp_dir/Blind.app"
cp -R "$app" "$blind_app"
planted_executable "$blind_app/Contents/MacOS/ZeoVPNBar" 'PrivilegedHelperClient' 'PrivilegedHelperClient'
expect_rejected "$blind_app" 'lacks positive control SystemKeychainBackend' 'slice without positive controls'

printf '%s\n' 'Bundle verifier hostile requirement, daemon environment, and slice string controls passed.'
