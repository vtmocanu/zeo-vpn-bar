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

# Another app identifier is refused unless the signed mode names it.
other_app="$temp_dir/OtherIdentifier.app"
cp -R "$app" "$other_app"
/usr/libexec/PlistBuddy -c 'Set :CFBundleIdentifier com.example.my-zeo' "$other_app/Contents/Info.plist"
expect_rejected "$other_app" 'app bundle identifier is incorrect' 'an unconfigured app identifier'

# One helper slice whose requirement names another app of the same length.
helper_path='Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper'
for changed_arch in arm64 x86_64; do
    slice_app="$temp_dir/OtherClient-$changed_arch.app"
    cp -R "$app" "$slice_app"
    for arch in arm64 x86_64; do
        lipo -thin "$arch" "$app/$helper_path" -output "$temp_dir/client-$arch"
    done
    perl -0777 -pi -e '$n = s/(identifier (?:"|&quot;)io\.github\.vtmocanu\.zeo-vpn-ba)r(?="|&quot;)/${1}z/g; END { exit($n == 1 ? 0 : 1) }' \
        "$temp_dir/client-$changed_arch" || fail "could not change the $changed_arch helper requirement exactly once"
    lipo -create "$temp_dir/client-arm64" "$temp_dir/client-x86_64" -output "$slice_app/$helper_path"
    expect_rejected "$slice_app" "$changed_arch helper client requirement does not match the exact requirement template" \
        "another app identifier in the $changed_arch helper slice"
done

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

# The positive controls the verifier requires in every app slice: the service
# names, the runner's CDHashes and the ad hoc marker.
built_runner="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
runner_hash_list=''
for arch in arm64 x86_64; do
    runner_hash_list+=" $(codesign -d --verbose=4 --arch "$arch" "$built_runner" 2>&1 | sed -n 's/^CDHash=//p')"
done
controls="SystemKeychainBackend PrivilegedHelperClient$runner_hash_list ZEOVPN-ADHOC-RUNNER-VERIFIER-v1"
double_app="$temp_dir/Double.app"
cp -R "$app" "$double_app"
planted_executable "$double_app/Contents/MacOS/ZeoVPNBar" "$controls" "$controls InMemoryCredentialBackend"
expect_rejected "$double_app" 'x86_64 slice of' 'in-memory Keychain double in one slice'
grep -F 'contains InMemoryCredentialBackend' "$log" >/dev/null \
    || fail 'in-memory Keychain double failed outside the absence assertion'

# Route-slice marker controls. The app executable is planted; the helper keeps
# its real bytes (the verifier reads its embedded Info.plist), with a project
# string of its own replaced, same length, by the marker in chosen slices.
helper_path='Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper'
helper_string='runner identity already installed with a different value'
helper_marker='ZEOVPN-ROUTE-SLICE-BUILD-v1 xxxxxxxxxxxxxxxxxxxxxxxxxxxx'
marked_helper() {
    local destination="$1" slices="$2" arch
    for arch in arm64 x86_64; do
        lipo -thin "$arch" "$app/$helper_path" -output "$temp_dir/helper-$arch"
        if [[ " $slices " == *" $arch "* ]]; then
            [[ "${#helper_string}" -eq "${#helper_marker}" ]] || fail 'helper marker patch differs in length'
            grep -F -- "$helper_string" "$temp_dir/helper-$arch" >/dev/null || fail 'helper patch source is missing'
            FROM="$helper_string" TO="$helper_marker" perl -0777 -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/g' "$temp_dir/helper-$arch"
        fi
    done
    lipo -create "$temp_dir/helper-arm64" "$temp_dir/helper-x86_64" -output "$destination"
}
# The default mode refuses the marker in any app or helper slice.
cp -R "$app" "$temp_dir/RouteSlice-app.app"
planted_executable "$temp_dir/RouteSlice-app.app/Contents/MacOS/ZeoVPNBar" "$controls" "$controls ZEOVPN-ROUTE-SLICE-BUILD-v1"
cp -R "$app" "$temp_dir/RouteSlice-helper.app"
marked_helper "$temp_dir/RouteSlice-helper.app/$helper_path" arm64
for role in app helper; do
    expect_rejected "$temp_dir/RouteSlice-$role.app" 'contains ZEOVPN-ROUTE-SLICE-BUILD-v1' "route-slice marker in the $role"
done
# The real child verifier in its route-slice mode, on the real built bundle:
# the marker is then required in every app and helper slice.
slice_app="$temp_dir/RouteSlice.app"
cp -R "$app" "$slice_app"
planted_executable "$slice_app/Contents/MacOS/ZeoVPNBar" "$controls ZEOVPN-ROUTE-SLICE-BUILD-v1" "$controls ZEOVPN-ROUTE-SLICE-BUILD-v1"
marked_helper "$slice_app/$helper_path" 'arm64 x86_64'
"$root/Scripts/verify-app-bundle.sh" --route-slice "$slice_app" >"$log" 2>&1 \
    || fail "route-slice bundle with every marker was rejected: $(cat "$log")"
grep -Fx 'Bundle verification passed (route slice: YES).' "$log" >/dev/null || fail 'route-slice bundle did not report success'
expect_rejected "$slice_app" 'contains ZEOVPN-ROUTE-SLICE-BUILD-v1' 'route-slice bundle verified in the default mode'
expect_slice_gap() {
    local candidate="$1" label="$2"
    if "$root/Scripts/verify-app-bundle.sh" --route-slice "$candidate" >"$log" 2>&1; then
        fail "route-slice verification accepted $label"
    fi
    grep -F 'lacks positive control ZEOVPN-ROUTE-SLICE-BUILD-v1' "$log" >/dev/null \
        || fail "$label failed outside the marker assertion: $(cat "$log")"
}
expect_slice_gap "$app" 'a bundle without markers'
cp -R "$slice_app" "$temp_dir/RouteSlice-gap-app.app"
planted_executable "$temp_dir/RouteSlice-gap-app.app/Contents/MacOS/ZeoVPNBar" "$controls ZEOVPN-ROUTE-SLICE-BUILD-v1" "$controls"
expect_slice_gap "$temp_dir/RouteSlice-gap-app.app" 'an app x86_64 slice without the marker'
cp -R "$slice_app" "$temp_dir/RouteSlice-gap-helper.app"
marked_helper "$temp_dir/RouteSlice-gap-helper.app/$helper_path" x86_64
expect_slice_gap "$temp_dir/RouteSlice-gap-helper.app" 'a helper arm64 slice without the marker'

blind_app="$temp_dir/Blind.app"
cp -R "$app" "$blind_app"
planted_executable "$blind_app/Contents/MacOS/ZeoVPNBar" 'PrivilegedHelperClient' 'PrivilegedHelperClient'
expect_rejected "$blind_app" 'lacks positive control SystemKeychainBackend' 'slice without positive controls'

# OpenConnect runner controls. Each mutates one property of a copy of the built
# bundle and must fail at that property's assertion.
runner_id='io.github.vtmocanu.zeo-vpn-bar.openconnect-runner'
runner_path="Contents/Helpers/$runner_id"
adhoc_marker='ZEOVPN-ADHOC-RUNNER-VERIFIER-v1'

# A fresh copy of the built bundle for one control.
mutant() {
    local name="$1"
    rm -rf "${temp_dir:?}/$name.app"
    cp -R "$app" "$temp_dir/$name.app"
    printf '%s' "$temp_dir/$name.app"
}

# A universal ad hoc runner with the hardened runtime and the runner's
# identifier that is not the built runner, holding the given string.
planted_runner() {
    local destination="$1"
    local words="$2"
    shift 2
    local arch
    for arch in arm64 x86_64; do
        printf '__attribute__((used)) static const char planted[] = "%s";\nint main(void) { return 0; }\n' "$words" \
            >"$temp_dir/runner-$arch.c"
        xcrun clang -arch "$arch" -o "$temp_dir/runner-$arch" "$temp_dir/runner-$arch.c"
    done
    lipo -create "$temp_dir/runner-arm64" "$temp_dir/runner-x86_64" -output "$destination"
    codesign -f -s - -i "$runner_id" "$@" "$destination" 2>/dev/null
}

# Replaces every occurrence of `from` in a binary with a same-length string,
# in every slice.
patch_bytes() {
    local file="$1"
    local from="$2"
    local to="$3"
    [[ "${#from}" -eq "${#to}" ]] || fail 'patch strings differ in length'
    grep -F -- "$from" "$file" >/dev/null || fail "patch source $from is not in $file"
    FROM="$from" TO="$to" perl -0777 -pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/g' "$file"
}

candidate="$(mutant NoRunner)"
rm "$candidate/$runner_path"
expect_rejected "$candidate" 'OpenConnect runner is missing from Contents/Helpers' 'missing runner'

candidate="$(mutant ExtraHelper)"
cp "$candidate/$runner_path" "$candidate/Contents/Helpers/extra"
expect_rejected "$candidate" 'Contents/Helpers holds something other than the runner and the command-line tool' 'extra file beside the runner'

# The OpenVPN engine in a build without it: its library or its OpenSSL in a
# program of the app, and in a file at any other place, its licence texts, its
# runner, and the mark of its proof mode.
candidate="$(mutant OpenVPNLibrary)"
planted_executable "$candidate/Contents/MacOS/ZeoVPNBar" "$controls" "$controls OpenVPN core"
expect_rejected "$candidate" 'the app contains a part of the OpenVPN engine in another place than expected' 'the OpenVPN library in one slice of the app'
candidate="$(mutant OpenVPNOpenSSL)"
printf 'OpenSSL 3.5.10' >"$candidate/Contents/Resources/extra"
expect_rejected "$candidate" 'the app contains a part of the OpenVPN engine in another place than expected' 'OpenSSL in a resource file'

candidate="$(mutant OpenVPNLicences)"
mkdir "$candidate/Contents/Resources/ThirdPartyLicenses/openvpn"
expect_rejected "$candidate" 'the app has the OpenVPN licence texts but not the engine' 'the OpenVPN licence texts without the engine'
candidate="$(mutant OpenVPNRunnerAlone)"
cp "$candidate/$runner_path" "$candidate/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner"
expect_rejected "$candidate" 'Contents/Helpers holds something other than the runner and the command-line tool' 'an OpenVPN runner in a build without the engine'
candidate="$(mutant OpenVPNProof)"
planted_executable "$candidate/Contents/MacOS/ZeoVPNBar" "$controls" "$controls ZEOVPN-OPENVPN-PROOF-BUILD-v1"
expect_rejected "$candidate" 'contains ZEOVPN-OPENVPN-PROOF-BUILD-v1' 'the proof mode in one slice of a build without the engine'

candidate="$(mutant OpenVPNProofElsewhere)"
planted_executable "$candidate/Contents/Resources/extra" 'nothing' 'nothing ZEOVPN-OPENVPN-PROOF-BUILD-v1'
expect_rejected "$candidate" 'the OpenVPN proof mode is in another place than expected' 'the proof mode in a program that nothing names'

# A bundle with the engine: a second runner, both hashes of it in every slice of
# the app and the helper, its licence texts, and the engine nowhere else.
openvpn_path='Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner'
openvpn_app="$temp_dir/OpenVPN.app"
cp -R "$slice_app" "$openvpn_app"
cp -R "$root/ThirdParty/openvpn" "$openvpn_app/Contents/Resources/ThirdPartyLicenses/openvpn"
runner_id='io.github.vtmocanu.zeo-vpn-bar.openvpn-runner' planted_runner "$openvpn_app/$openvpn_path" 'OpenVPN core OpenSSL 3.5' -o runtime
openvpn_hashes=''
for arch in arm64 x86_64; do
    hash="$(codesign -d --verbose=4 --arch "$arch" "$openvpn_app/$openvpn_path" 2>&1 | sed -n 's/^CDHash=//p')"
    [[ "$hash" =~ ^[0-9a-f]{40}$ ]] || fail "could not read the planted OpenVPN runner's $arch CDHash"
    openvpn_hashes+=" $hash"
done
slice_controls="$controls ZEOVPN-ROUTE-SLICE-BUILD-v1"
planted_executable "$openvpn_app/Contents/MacOS/ZeoVPNBar" "$slice_controls$openvpn_hashes" "$slice_controls$openvpn_hashes"
# The helper keeps its bytes; the hashes take the place of a long text of its own.
for arch in arm64 x86_64; do
    lipo -thin "$arch" "$openvpn_app/$helper_path" -output "$temp_dir/openvpn-helper-$arch"
    victim="$(strings -a "$temp_dir/openvpn-helper-$arch" | grep -E "^[A-Za-z][A-Za-z0-9 ,.;:'()-]{81,}\$" | head -n 1 || true)"
    [[ "${#victim}" -ge 82 ]] || fail "the $arch helper has no text that is long enough"
    patch_bytes "$temp_dir/openvpn-helper-$arch" "${victim:0:82}" "$openvpn_hashes"
done
lipo -create "$temp_dir/openvpn-helper-arm64" "$temp_dir/openvpn-helper-x86_64" -output "$openvpn_app/$helper_path"

# Expects the verifier to accept `$2` in mode `$1`.
expect_openvpn_accepted() {
    "$root/Scripts/verify-app-bundle.sh" --route-slice "$1" "$2" >"$log" 2>&1 || fail "$3 was rejected: $(cat "$log")"
}
expect_openvpn_rejected() {
    if "$root/Scripts/verify-app-bundle.sh" --route-slice "$1" "$2" >"$log" 2>&1; then fail "$4 was accepted"; fi
    grep -F -- "$3" "$log" >/dev/null || fail "$4 failed outside the expected assertion: $(cat "$log")"
}
openvpn_mutant() {
    rm -rf "${temp_dir:?}/$1.app"
    cp -R "$openvpn_app" "$temp_dir/$1.app"
    printf '%s' "$temp_dir/$1.app"
}
expect_openvpn_accepted --openvpn "$openvpn_app" 'a complete OpenVPN bundle'
expect_openvpn_rejected --openvpn-proof "$openvpn_app" 'lacks positive control ZEOVPN-OPENVPN-PROOF-BUILD-v1' 'an OpenVPN bundle without the proof mode'
if "$root/Scripts/verify-app-bundle.sh" --route-slice "$openvpn_app" >"$log" 2>&1; then
    fail 'an OpenVPN bundle was accepted in the route-slice mode'
fi
grep -F 'Contents/Helpers holds something other than' "$log" >/dev/null || fail 'the OpenVPN bundle failed outside the runner assertion'
expect_openvpn_rejected --openvpn "$slice_app" 'OpenVPN runner is missing' 'a bundle without the OpenVPN runner'
if "$root/Scripts/verify-app-bundle.sh" --openvpn "$openvpn_app" >"$log" 2>&1; then fail 'the OpenVPN mode was accepted without routes'; fi
grep -F 'the OpenVPN engine needs --route-slice' "$log" >/dev/null || fail 'the OpenVPN mode without routes failed elsewhere'

candidate="$(openvpn_mutant OpenVPNProofBuild)"
planted_executable "$candidate/Contents/MacOS/ZeoVPNBar" \
    "$slice_controls$openvpn_hashes ZEOVPN-OPENVPN-PROOF-BUILD-v1" "$slice_controls$openvpn_hashes ZEOVPN-OPENVPN-PROOF-BUILD-v1"
expect_openvpn_accepted --openvpn-proof "$candidate" 'a complete proof bundle'
expect_openvpn_rejected --openvpn "$candidate" 'contains ZEOVPN-OPENVPN-PROOF-BUILD-v1' 'the proof mode in an OpenVPN bundle'
planted_executable "$candidate/Contents/Resources/extra" 'nothing' 'nothing ZEOVPN-OPENVPN-PROOF-BUILD-v1'
expect_openvpn_rejected --openvpn-proof "$candidate" 'the OpenVPN proof mode is in another place than expected' 'the proof mode also in another program'
candidate="$(openvpn_mutant OpenVPNNoLicences)"
rm "$candidate/Contents/Resources/ThirdPartyLicenses/openvpn/licenses/openssl/LICENSE.txt"
expect_openvpn_rejected --openvpn "$candidate" 'bundled OpenVPN licence texts are missing or differ' 'an OpenVPN bundle without a licence text'
candidate="$(openvpn_mutant OpenVPNElsewhere)"
printf 'OpenSSL 3.5.10' >"$candidate/Contents/Resources/extra"
expect_openvpn_rejected --openvpn "$candidate" 'in another place than expected' 'OpenSSL outside the OpenVPN runner'
candidate="$(openvpn_mutant OpenVPNEmptyRunner)"
runner_id='io.github.vtmocanu.zeo-vpn-bar.openvpn-runner' planted_runner "$candidate/$openvpn_path" 'nothing' -o runtime
expect_openvpn_rejected --openvpn "$candidate" 'or lacks it' 'an OpenVPN runner without the library'
candidate="$(openvpn_mutant OpenVPNOtherRunner)"
runner_id='io.github.vtmocanu.zeo-vpn-bar.openvpn-runner' planted_runner "$candidate/$openvpn_path" 'OpenVPN core OpenSSL 3.6' -o runtime
expect_openvpn_rejected --openvpn "$candidate" 'lacks positive control' 'an OpenVPN runner that the constants were not made from'
candidate="$(openvpn_mutant OpenVPNWrongName)"
runner_id='io.example.runner' planted_runner "$candidate/$openvpn_path" 'OpenVPN core OpenSSL 3.5' -o runtime
expect_openvpn_rejected --openvpn "$candidate" 'slice has an unexpected identifier' 'an OpenVPN runner with another identifier'

# Command-line tool controls (PRD #8).
cli_path='Contents/Helpers/zeovpn'
# A universal ad hoc binary holding the given strings, standing in for the
# tool. PLANTED_CLI_PLIST, when set, is embedded as its Info.plist section.
planted_cli() {
    local destination="$1"
    shift
    local arch
    local declarations=''
    local index=0
    local value
    for value in "$@"; do
        declarations+="__attribute__((used)) static const char planted_$index[] = \"$value\";"$'\n'
        index=$((index + 1))
    done
    for arch in arm64 x86_64; do
        printf '%s\nint main(void) { return 0; }\n' "$declarations" >"$temp_dir/cli-$arch.c"
        xcrun clang -arch "$arch" -o "$temp_dir/cli-$arch" "$temp_dir/cli-$arch.c" \
            ${PLANTED_CLI_PLIST:+"-Wl,-sectcreate,__TEXT,__info_plist,$PLANTED_CLI_PLIST"}
    done
    lipo -create "$temp_dir/cli-arm64" "$temp_dir/cli-x86_64" -output "$destination"
    codesign -f -s - "$destination" 2>/dev/null
}

candidate="$(mutant NoCLI)"
rm "$candidate/$cli_path"
expect_rejected "$candidate" 'Contents/Helpers holds something other than the runner and the command-line tool' 'missing command-line tool'

candidate="$(mutant ThinCLI)"
lipo -thin arm64 "$app/$cli_path" -output "$candidate/$cli_path"
expect_rejected "$candidate" "$candidate/$cli_path does not contain exactly two architectures" 'single-architecture command-line tool'

candidate="$(mutant HelperClientCLI)"
planted_cli "$candidate/$cli_path" ControlSocketClient PrivilegedHelperClient
expect_rejected "$candidate" "contains PrivilegedHelperClient" 'command-line tool linking the helper client'

candidate="$(mutant KeychainCLI)"
planted_cli "$candidate/$cli_path" ControlSocketClient SystemKeychainBackend
expect_rejected "$candidate" "contains SystemKeychainBackend" 'command-line tool linking the Keychain backend'

candidate="$(mutant UnrelatedCLI)"
planted_cli "$candidate/$cli_path" 'an unrelated tool'
expect_rejected "$candidate" 'lacks positive control ControlSocketClient' 'command-line tool that is not the control client'

candidate="$(mutant EntitledCLI)"
plutil -create xml1 "$temp_dir/cli.entitlements"
plutil -insert 'com\.apple\.security\.cs\.allow-jit' -bool YES "$temp_dir/cli.entitlements"
codesign -f -s - --entitlements "$temp_dir/cli.entitlements" "$candidate/$cli_path" 2>/dev/null
expect_rejected "$candidate" 'command-line tool arm64 slice has entitlements' 'command-line tool with entitlements'

# Without an embedded identifier, codesign names the signature after the file.
candidate="$(mutant UnidentifiedCLI)"
planted_cli "$candidate/$cli_path" ControlSocketClient
expect_rejected "$candidate" 'command-line tool arm64 slice does not embed identifier io.github.vtmocanu.zeo-vpn-bar.cli' 'command-line tool without an embedded identifier'

candidate="$(mutant MisidentifiedCLI)"
plutil -create xml1 "$temp_dir/cli-info.plist"
plutil -insert CFBundleIdentifier -string io.github.vtmocanu.zeo-vpn-bar.other "$temp_dir/cli-info.plist"
PLANTED_CLI_PLIST="$temp_dir/cli-info.plist" planted_cli "$candidate/$cli_path" ControlSocketClient
expect_rejected "$candidate" 'command-line tool arm64 slice does not embed identifier io.github.vtmocanu.zeo-vpn-bar.cli' 'command-line tool embedding another identifier'

# Each slice is checked on its own: a right arm64 identifier does not cover
# a wrong x86_64 one.
candidate="$(mutant MixedIdentifierCLI)"
plutil -create xml1 "$temp_dir/cli-right.plist"
plutil -insert CFBundleIdentifier -string io.github.vtmocanu.zeo-vpn-bar.cli "$temp_dir/cli-right.plist"
printf '__attribute__((used)) static const char planted_0[] = "ControlSocketClient";\nint main(void) { return 0; }\n' >"$temp_dir/cli-mixed.c"
xcrun clang -arch arm64 -o "$temp_dir/cli-mixed-arm64" "$temp_dir/cli-mixed.c" "-Wl,-sectcreate,__TEXT,__info_plist,$temp_dir/cli-right.plist"
xcrun clang -arch x86_64 -o "$temp_dir/cli-mixed-x86_64" "$temp_dir/cli-mixed.c" "-Wl,-sectcreate,__TEXT,__info_plist,$temp_dir/cli-info.plist"
lipo -create "$temp_dir/cli-mixed-arm64" "$temp_dir/cli-mixed-x86_64" -output "$candidate/$cli_path"
codesign -f -s - "$candidate/$cli_path" 2>/dev/null
expect_rejected "$candidate" 'command-line tool x86_64 slice does not embed identifier io.github.vtmocanu.zeo-vpn-bar.cli' 'command-line tool with one misidentified slice'

candidate="$(mutant ThinRunner)"
lipo -thin arm64 "$app/$runner_path" -output "$candidate/$runner_path"
expect_rejected "$candidate" 'does not contain exactly two architectures' 'single-architecture runner'

candidate="$(mutant ModifiedRunner)"
patch_bytes "$candidate/$runner_path" 'OpenConnectRunner' 'OPENCONNECTRUNNER'
expect_rejected "$candidate" 'runner signature does not verify' 'runner modified after signing'

candidate="$(mutant NoRuntime)"
codesign -f -s - -i "$runner_id" "$candidate/$runner_path" 2>/dev/null
expect_rejected "$candidate" 'flags are (adhoc), expected (adhoc,runtime)' 'runner without the hardened runtime'

candidate="$(mutant WrongIdentifier)"
codesign -f -s - -o runtime -i io.example.runner "$candidate/$runner_path" 2>/dev/null
expect_rejected "$candidate" 'slice has an unexpected identifier' 'runner with another identifier'

candidate="$(mutant EntitledRunner)"
plutil -create xml1 "$temp_dir/runner.entitlements"
plutil -insert 'com\.apple\.security\.cs\.allow-jit' -bool YES "$temp_dir/runner.entitlements"
codesign -f -s - -o runtime -i "$runner_id" --entitlements "$temp_dir/runner.entitlements" \
    "$candidate/$runner_path" 2>/dev/null
expect_rejected "$candidate" 'slice has entitlements' 'runner with entitlements'

candidate="$(mutant OtherRunner)"
planted_runner "$candidate/$runner_path" 'an unrelated runner' -o runtime
expect_rejected "$candidate" 'lacks positive control' 'runner the constants were not generated from'
grep -F "slice of $candidate/Contents/MacOS/ZeoVPNBar lacks positive control" "$log" >/dev/null \
    || fail 'unrelated runner failed outside the app hash assertion'

# The first slice of the helper that carries the hash loses it.
arm64_hash="$(codesign -d --verbose=4 --arch arm64 "$app/$runner_path" 2>&1 | sed -n 's/^CDHash=//p')"
[[ "$arm64_hash" =~ ^[0-9a-f]{40}$ ]] || fail 'could not read the built runner arm64 CDHash'
candidate="$(mutant HelperWithoutHash)"
patch_bytes "$candidate/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper" \
    "$arm64_hash" "$(printf '%040d' 0)"
expect_rejected "$candidate" "lacks positive control $arm64_hash" 'helper without the runner hash'

candidate="$(mutant AppWithoutMarker)"
patch_bytes "$candidate/Contents/MacOS/ZeoVPNBar" "$adhoc_marker" 'ZEOVPN-XXXXX-RUNNER-VERIFIER-v1'
expect_rejected "$candidate" "lacks positive control $adhoc_marker" 'unsigned app without the ad hoc marker'
grep -F "slice of $candidate/Contents/MacOS/ZeoVPNBar lacks" "$log" >/dev/null \
    || fail 'app without the marker failed outside the app assertion'

candidate="$(mutant HelperWithoutMarker)"
patch_bytes "$candidate/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper" \
    "$adhoc_marker" 'ZEOVPN-XXXXX-RUNNER-VERIFIER-v1'
expect_rejected "$candidate" "lacks positive control $adhoc_marker" 'unsigned helper without the ad hoc marker'
grep -F "slice of $candidate/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper lacks" "$log" >/dev/null \
    || fail 'helper without the marker failed outside the helper assertion'

# The x86_64 hash is required too, in the app and in the helper.
x86_64_hash="$(codesign -d --verbose=4 --arch x86_64 "$app/$runner_path" 2>&1 | sed -n 's/^CDHash=//p')"
[[ "$x86_64_hash" =~ ^[0-9a-f]{40}$ ]] || fail 'could not read the built runner x86_64 CDHash'
for executable in Contents/MacOS/ZeoVPNBar Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper; do
    candidate="$(mutant WithoutX86Hash)"
    patch_bytes "$candidate/$executable" "$x86_64_hash" "$(printf '%040d' 0)"
    expect_rejected "$candidate" "lacks positive control $x86_64_hash" "$executable without the x86_64 runner hash"
    grep -F "slice of $candidate/$executable lacks" "$log" >/dev/null \
        || fail "$executable without the x86_64 hash failed outside its own assertion"
done

candidate="$(mutant PrefixRunner)"
planted_runner "$candidate/$runner_path" "$HOME/Library/Caches/zeo-vpn-bar/openconnect/stack/lib" -o runtime
expect_rejected "$candidate" 'runner contains a build-machine path (the repository or home directory)' 'runner with a build path'

candidate="$(mutant OptRunner)"
planted_runner "$candidate/$runner_path" '/opt/example/lib/libexample.a' -o runtime
expect_rejected "$candidate" 'runner contains a build-machine path (a non-system directory)' 'runner with a non-system path'

# A debug map lives in the symbol table, which `strings` does not read: an
# object built with -g leaves its absolute path in an N_OSO entry.
candidate="$(mutant DebugMapRunner)"
for arch in arm64 x86_64; do
    printf 'int main(void) { return 0; }\n' >"$temp_dir/debug-map.c"
    xcrun clang -g -arch "$arch" -c -o "$temp_dir/debug-map-$arch.o" "$temp_dir/debug-map.c"
    xcrun clang -arch "$arch" -o "$temp_dir/debug-map-$arch" "$temp_dir/debug-map-$arch.o"
done
lipo -create "$temp_dir/debug-map-arm64" "$temp_dir/debug-map-x86_64" -output "$candidate/$runner_path"
codesign -f -s - -o runtime -i "$runner_id" "$candidate/$runner_path" 2>/dev/null
if strings -a "$candidate/$runner_path" | grep -F "$temp_dir" >/dev/null; then
    fail 'the debug-map control path is visible to strings, so it does not test the symbol table'
fi
expect_rejected "$candidate" 'runner contains a build-machine path' 'runner with a debug map'

candidate="$(mutant ChangedLicenses)"
printf '\n' >>"$candidate/Contents/Resources/ThirdPartyLicenses/licenses/gnutls/COPYING.LESSERv2"
expect_rejected "$candidate" 'bundled licence texts are missing or differ' 'changed licence text'

candidate="$(mutant ChangedInventory)"
printf '\n' >>"$candidate/Contents/Resources/ThirdPartyLicenses/LICENSES.md"
expect_rejected "$candidate" 'bundled LICENSES.md is missing or differs' 'changed licence inventory'

# Release RunnerTrust objects: planted object files stand in for a build, in
# the native per-file layout and the Swift Build single-object layout.
expect_rejected_release() {
    local message="$1"
    local label="$2"
    if "$root/Scripts/verify-app-bundle.sh" --release-package "$temp_dir/release-build" >"$log" 2>&1; then
        fail "$label was accepted"
    fi
    grep -F -- "$message" "$log" >/dev/null || fail "$label failed outside the expected assertion: $(cat "$log")"
}
for layout in native swiftbuild; do
    rm -rf "$temp_dir/release-build"
    mkdir -p "$temp_dir/release-build/release/RunnerTrust.build"
    if [[ "$layout" == native ]]; then
        release_object="$temp_dir/release-build/release/RunnerTrust.build/RunnerVerifier.swift.o"
    else
        rmdir "$temp_dir/release-build/release/RunnerTrust.build"
        release_object="$temp_dir/release-build/release/RunnerTrust.o"
    fi
    planted_object() {
        printf '__attribute__((used)) static const char planted[] = "%s";\n' "$1" >"$temp_dir/object.c"
        xcrun clang -c -o "$release_object" "$temp_dir/object.c"
    }
    expect_rejected_release 'no release RunnerTrust objects' "$layout layout with no objects"
    planted_object 'RunnerVerificationFailure'
    "$root/Scripts/verify-app-bundle.sh" --release-package "$temp_dir/release-build" >/dev/null \
        || fail "clean $layout release objects were rejected"
    planted_object "RunnerVerificationFailure $adhoc_marker"
    expect_rejected_release "contain $adhoc_marker" "$layout release objects with the ad hoc marker"
    planted_object 'RunnerVerifier'
    expect_rejected_release 'lack positive control RunnerVerificationFailure' "$layout release objects without the control"
done
mkdir -p "$temp_dir/release-build/release/RunnerTrust.build"
xcrun clang -c -o "$temp_dir/release-build/release/RunnerTrust.build/RunnerVerifier.swift.o" "$temp_dir/object.c"
expect_rejected_release 'both release RunnerTrust layouts are present' 'both release layouts'

# A failed inspection with no stdout must not look like a runner without an
# entitlement blob. All other signature calls use the real platform tool.
"$root/Scripts/verify-app-bundle.sh" "$app" >"$log" 2>&1 \
    || fail 'baseline bundle failed before entitlement-inspection controls'
mkdir "$temp_dir/tools"
cat >"$temp_dir/tools/codesign" <<'STUB'
#!/bin/bash
if [[ " $* " == *' --entitlements '* && " $* " == *" --arch $LH2_FAILURE_ARCH "* ]]; then
    exit 1
fi
exec /usr/bin/codesign "$@"
STUB
chmod +x "$temp_dir/tools/codesign"
for arch in arm64 x86_64; do
    if env PATH="$temp_dir/tools:$PATH" LH2_FAILURE_ARCH="$arch" \
        "$root/Scripts/verify-app-bundle.sh" "$app" >"$log" 2>&1; then
        fail "$arch runner entitlement-inspection failure was accepted as an absent blob"
    fi
    grep -F "runner $arch entitlement inspection failed" "$log" >/dev/null \
        || fail "$arch inspection failed outside the entitlement-status assertion"
done

# The signed mode with a configured app identifier. codesign's answers about the
# app and the helper are made up here; the bundle, its Info.plists and every
# comparison are real. The custom name is ten characters shorter, which leaves
# room for a Team ID in the helper's embedded requirement. The bundle's runner is
# ad hoc, so a bundle whose identifiers are all accepted stops at its Team ID.
own_id='com.example.my-zeo01'
own_app="$temp_dir/OwnIdentifier.app"
cp -R "$app" "$own_app"
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $own_id" "$own_app/Contents/Info.plist"
own_requirement="$(plutil -extract ZeoVPNAuthorizedHelperRequirement raw -o - "$own_app/Contents/Info.plist")"
no_team='[subject.OU] = ""'
with_team='[subject.OU] = "ABCDE12345"'
plutil -replace ZeoVPNAuthorizedHelperRequirement -string "${own_requirement/"$no_team"/$with_team}" "$own_app/Contents/Info.plist"
for arch in arm64 x86_64; do
    lipo -thin "$arch" "$app/$helper_path" -output "$temp_dir/own-$arch"
    perl -0777 -pi -e '$n = s/(identifier ("|&quot;))io\.github\.vtmocanu\.zeo-vpn-bar(\2 and certificate leaf\[subject\.OU\] = \2)(?=\2)/$1com.example.my-zeo01$3ABCDE12345/g; END { exit($n == 1 ? 0 : 1) }' \
        "$temp_dir/own-$arch" || fail "could not name the app in the $arch helper requirement exactly once"
    cp "$temp_dir/own-$arch" "$temp_dir/other-$arch"
    perl -0777 -pi -e '$n = s/com\.example\.my-zeo01/com.example.my-zeo02/g; END { exit($n == 1 ? 0 : 1) }' \
        "$temp_dir/other-$arch" || fail "could not rename the app in the $arch helper requirement exactly once"
    [[ "$(wc -c <"$temp_dir/client-$arch")" == "$(wc -c <"$temp_dir/own-$arch")" \
        && "$(wc -c <"$temp_dir/own-$arch")" == "$(wc -c <"$temp_dir/other-$arch")" ]] \
        || fail "changing the $arch helper requirement changed the slice length"
done
lipo -create "$temp_dir/own-arm64" "$temp_dir/own-x86_64" -output "$own_app/$helper_path"
mkdir "$temp_dir/signed-tools"
cat >"$temp_dir/signed-tools/codesign" <<'STUB'
#!/bin/bash
target="${!#}"
case "$target" in
    *.app) name=app; identifier=com.example.my-zeo01 ;;
    */io.github.vtmocanu.zeo-vpn-bar.helper) name=helper; identifier=io.github.vtmocanu.zeo-vpn-bar.helper ;;
    *) exec /usr/bin/codesign "$@" ;;
esac
arch=arm64
[[ " $* " != *' --arch x86_64 '* ]] || arch=x86_64
if [[ "$*" == *' -R='* ]]; then
    [[ "$name-$arch" != "${ZEO_TEST_REFUSED:-}" ]]
    exit
fi
[[ "$name-$arch" != "${ZEO_TEST_RENAMED:-}" ]] || identifier=com.example.renamed
printf 'Identifier=%s\nTeamIdentifier=ABCDE12345\n' "$identifier" >&2
STUB
chmod +x "$temp_dir/signed-tools/codesign"
# Runs the signed mode on `$1` with the configured identifier `$2`; it must stop
# with exactly the message `$3`.
expect_signed_stop() {
    if env PATH="$temp_dir/signed-tools:$PATH" \
        "$root/Scripts/verify-app-bundle.sh" --signed ABCDE12345 "$2" "$1" >"$log" 2>&1; then
        fail "signed mode passed instead of: $3"
    fi
    grep -Fx -- "bundle verification failed: $3" "$log" >/dev/null \
        || fail "signed mode failed outside the expected assertion ($3): $(cat "$log")"
}
expect_signed_stop "$own_app" "$own_id" 'runner arm64 slice has an unexpected Team ID'
expect_signed_stop "$own_app" io.github.vtmocanu.zeo-vpn-bar 'app bundle identifier is incorrect'
expect_signed_stop "$own_app" io.github.vtmocanu.zeo-vpn-bar.helper 'app identifier is reserved for this project'
for arch in arm64 x86_64; do
    for name in app helper; do
        ZEO_TEST_RENAMED="$name-$arch" expect_signed_stop "$own_app" "$own_id" "$name $arch slice has an unexpected identifier"
    done
    ZEO_TEST_REFUSED="app-$arch" expect_signed_stop "$own_app" "$own_id" "app $arch slice does not satisfy the helper's requirement"
    ZEO_TEST_REFUSED="helper-$arch" expect_signed_stop "$own_app" "$own_id" "helper $arch slice does not satisfy the app's requirement"
    mismatched_app="$temp_dir/OwnIdentifier-$arch.app"
    cp -R "$own_app" "$mismatched_app"
    if [[ "$arch" == arm64 ]]; then
        lipo -create "$temp_dir/other-arm64" "$temp_dir/own-x86_64" -output "$mismatched_app/$helper_path"
    else
        lipo -create "$temp_dir/own-arm64" "$temp_dir/other-x86_64" -output "$mismatched_app/$helper_path"
    fi
    expect_signed_stop "$mismatched_app" "$own_id" "$arch helper client requirement does not match the exact requirement template"
done

printf '%s\n' 'Bundle verifier hostile requirement, daemon environment, slice string, runner, command-line tool, licence and release marker controls passed.'
