#!/bin/bash
# Offline controls for the live lane. Toy signatures are never live identities.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
verifier="$root/Scripts/verify-signed-artifacts.sh"
temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/zeo-live-controls.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT
fail() { printf 'live verifier control failed: %s\n' "$1" >&2; exit 1; }
expect_failure() {
    local diagnosis="$1"
    shift
    if "$@" >"$temp_dir/failure.log" 2>&1; then
        fail "accepted control: $diagnosis"
    fi
    grep -F "$diagnosis" "$temp_dir/failure.log" >/dev/null \
        || fail "control failed outside assertion: $diagnosis"
}

# LOG_MODE=route-slice writes every module with the route-slice define, as
# build-live-app.sh does in that mode.
write_log() {
    local selected_module="${1:-}" selected_arch="${2:-}" change="${3:-}" module arch flags
    : >"$temp_dir/build.log"
    for module in HelperClient ZeoVPNBarUI RunnerTrust ZeoVPNHelperCore VPNRuntime OpenConnectEngine OpenVPNEngine PrivilegedIPC OpenConnectRunnerCore; do
        for arch in arm64 x86_64; do
            flags='-D ZEOVPN_LIVE_XPC -DZEO_SIGNED_INTEGRATION'
            [[ "${LOG_MODE:-normal}" == normal ]] || flags+=' -D ZEOVPN_ROUTE_SLICE'
            [[ "${LOG_MODE:-normal}" != openvpn* ]] || flags+=' -D ZEOVPN_OPENVPN'
            [[ "${LOG_MODE:-normal}" != openvpn-proof ]] || flags+=' -DZEOVPN_OPENVPN_PROOF'
            if [[ "$module" == "$selected_module" && "$arch" == "$selected_arch" ]]; then
                case "$change" in
                    missing-live) flags='-DZEO_SIGNED_INTEGRATION' ;;
                    missing-signed) flags='-DZEOVPN_LIVE_XPC' ;;
                    missing-slice) flags='-DZEOVPN_LIVE_XPC -DZEO_SIGNED_INTEGRATION' ;;
                    slice) flags+=' -DZEOVPN_ROUTE_SLICE' ;;
                    openvpn) flags+=' -DZEOVPN_OPENVPN' ;;
                    proof) flags+=' -D ZEOVPN_OPENVPN_PROOF' ;;
                    missing-slice-flag) flags="${flags/ -D ZEOVPN_ROUTE_SLICE/}" ;;
                    missing-openvpn) flags="${flags/ -D ZEOVPN_OPENVPN/}" ;;
                    missing-proof) flags="${flags/ -DZEOVPN_OPENVPN_PROOF/}" ;;
                    missing-invocation) continue ;;
                    debug) flags+=' -D DEBUG' ;;
                    adhoc) flags+=' -DZEOVPN_ADHOC_RUNNER' ;;
                esac
            fi
            printf 'builtin-SwiftDriver -- /compiler/swiftc -module-name %s %s -target %s-apple-macos15.0 -O\n' \
                "$module" "$flags" "$arch" >>"$temp_dir/build.log"
        done
    done
}
write_log
"$verifier" --check-live-build-log "$temp_dir/build.log" normal >/dev/null
for module in HelperClient ZeoVPNBarUI RunnerTrust ZeoVPNHelperCore; do
    for arch in arm64 x86_64; do
        write_log "$module" "$arch" missing-live
        expect_failure "$module $arch compiler invocation omits ZEOVPN_LIVE_XPC" \
            "$verifier" --check-live-build-log "$temp_dir/build.log" normal
        write_log "$module" "$arch" missing-signed
        expect_failure "$module $arch compiler invocation omits ZEO_SIGNED_INTEGRATION" \
            "$verifier" --check-live-build-log "$temp_dir/build.log" normal
        write_log "$module" "$arch" missing-invocation
        expect_failure "$module $arch compiler invocation is missing" \
            "$verifier" --check-live-build-log "$temp_dir/build.log" normal
        for change in debug adhoc; do
            write_log "$module" "$arch" "$change"
            expect_failure "$module $arch compiler invocation enables debug or ad hoc code" \
                "$verifier" --check-live-build-log "$temp_dir/build.log" normal
        done
    done
done

# Route-slice mode: the define in every slice module, and in no module of a
# normal build (RunnerTrust included, though slice mode does not require it).
LOG_MODE=route-slice write_log
"$verifier" --check-live-build-log "$temp_dir/build.log" route-slice >/dev/null
expect_failure 'a normal live build compiler invocation enables ZEOVPN_ROUTE_SLICE' \
    "$verifier" --check-live-build-log "$temp_dir/build.log" normal
for module in HelperClient ZeoVPNBarUI ZeoVPNHelperCore VPNRuntime OpenConnectEngine OpenVPNEngine PrivilegedIPC OpenConnectRunnerCore; do
    for arch in arm64 x86_64; do
        LOG_MODE=route-slice write_log "$module" "$arch" missing-slice
        expect_failure "$module $arch compiler invocation omits ZEOVPN_ROUTE_SLICE" \
            "$verifier" --check-live-build-log "$temp_dir/build.log" route-slice
    done
done
LOG_MODE=route-slice write_log VPNRuntime x86_64 missing-invocation
expect_failure 'VPNRuntime x86_64 compiler invocation is missing' \
    "$verifier" --check-live-build-log "$temp_dir/build.log" route-slice
for module in RunnerTrust PrivilegedIPC; do
    write_log "$module" arm64 slice
    expect_failure 'a normal live build compiler invocation enables ZEOVPN_ROUTE_SLICE' \
        "$verifier" --check-live-build-log "$temp_dir/build.log" normal
done
write_log
# The OpenVPN engine and its proof mode: in every module that has code for them,
# and in no module of any other build.
for mode in openvpn openvpn-proof; do
    LOG_MODE="$mode" write_log
    "$verifier" --check-live-build-log "$temp_dir/build.log" "$mode" >/dev/null
    expect_failure 'a route-slice live build compiler invocation enables ZEOVPN_OPENVPN' \
        "$verifier" --check-live-build-log "$temp_dir/build.log" route-slice
    for module in HelperClient ZeoVPNBarUI ZeoVPNHelperCore PrivilegedIPC; do
        for arch in arm64 x86_64; do
            LOG_MODE="$mode" write_log "$module" "$arch" missing-openvpn
            expect_failure "$module $arch compiler invocation omits ZEOVPN_OPENVPN" \
                "$verifier" --check-live-build-log "$temp_dir/build.log" "$mode"
        done
    done
done
for arch in arm64 x86_64; do
    # Without it an OpenVPN connection would leave out the user's own routes.
    for mode in openvpn openvpn-proof; do
        LOG_MODE="$mode" write_log OpenVPNEngine "$arch" missing-slice-flag
        expect_failure "OpenVPNEngine $arch compiler invocation omits ZEOVPN_ROUTE_SLICE" \
            "$verifier" --check-live-build-log "$temp_dir/build.log" "$mode"
    done
    LOG_MODE=openvpn-proof write_log ZeoVPNBarUI "$arch" missing-proof
    expect_failure "ZeoVPNBarUI $arch compiler invocation omits ZEOVPN_OPENVPN_PROOF" \
        "$verifier" --check-live-build-log "$temp_dir/build.log" openvpn-proof
done
LOG_MODE=openvpn write_log RunnerTrust arm64 proof
expect_failure 'a openvpn live build compiler invocation enables ZEOVPN_OPENVPN_PROOF' \
    "$verifier" --check-live-build-log "$temp_dir/build.log" openvpn
for change in openvpn proof; do
    write_log RunnerTrust x86_64 "$change"
    expect_failure 'a normal live build compiler invocation enables ZEOVPN_OPENVPN' \
        "$verifier" --check-live-build-log "$temp_dir/build.log" normal
done
write_log
expect_failure 'unknown live build mode: slice' "$verifier" --check-live-build-log "$temp_dir/build.log" slice

write_code() {
    local omitted="${1:-}" extra="${2:-}" marker
    {
        printf '__attribute__((used)) static const char markers[] = "'
        for marker in SystemKeychainBackend LiveXPCTransport ReopeningTransport LiveHelperStatusSource LeaseCoordinator LiveHelperListener; do
            [[ "$marker" == "$omitted" ]] || printf '%s ' "$marker"
        done
        printf '%s";\nint main(void) { return 0; }\n' "$extra"
    } >"$temp_dir/toy.c"
}
write_code
TMPDIR="$temp_dir" xcrun clang -arch arm64 -arch x86_64 -o "$temp_dir/live" "$temp_dir/toy.c"
"$verifier" --check-live-code "$temp_dir/live" >/dev/null
for marker in SystemKeychainBackend LiveXPCTransport ReopeningTransport LiveHelperStatusSource; do
    write_code "$marker"
    TMPDIR="$temp_dir" xcrun clang -arch arm64 -arch x86_64 -o "$temp_dir/missing" "$temp_dir/toy.c"
    expect_failure "live app arm64 slice omits $marker" "$verifier" --check-live-code "$temp_dir/missing"
done
# A good arm64 slice must not conceal missing live code in x86_64.
lipo "$temp_dir/live" -thin arm64 -output "$temp_dir/good-arm64"
lipo "$temp_dir/missing" -thin x86_64 -output "$temp_dir/bad-x86_64"
lipo -create "$temp_dir/good-arm64" "$temp_dir/bad-x86_64" -output "$temp_dir/mixed"
expect_failure 'live app x86_64 slice omits LiveHelperStatusSource' "$verifier" --check-live-code "$temp_dir/mixed"
write_code LiveHelperListener
TMPDIR="$temp_dir" xcrun clang -arch arm64 -arch x86_64 -o "$temp_dir/no-listener" "$temp_dir/toy.c"
expect_failure 'live helper arm64 slice omits LiveHelperListener' "$verifier" --check-live-helper-code "$temp_dir/no-listener"
write_code LeaseCoordinator
TMPDIR="$temp_dir" xcrun clang -arch arm64 -arch x86_64 -o "$temp_dir/no-coordinator" "$temp_dir/toy.c"
expect_failure 'live helper arm64 slice omits LeaseCoordinator' "$verifier" --check-live-helper-code "$temp_dir/no-coordinator"
lipo "$temp_dir/no-listener" -thin x86_64 -output "$temp_dir/no-listener-x86_64"
lipo -create "$temp_dir/good-arm64" "$temp_dir/no-listener-x86_64" -output "$temp_dir/mixed-helper"
expect_failure 'live helper x86_64 slice omits LiveHelperListener' "$verifier" --check-live-helper-code "$temp_dir/mixed-helper"
write_code '' 'ZEOVPN-ADHOC-RUNNER-VERIFIER-v1'
TMPDIR="$temp_dir" xcrun clang -arch arm64 -arch x86_64 -o "$temp_dir/adhoc-marker" "$temp_dir/toy.c"
expect_failure 'live app arm64 slice includes the ad hoc runner verifier' \
    "$verifier" --check-live-code "$temp_dir/adhoc-marker"

# The route-slice marker: required in both slices of a route-slice run,
# refused in a normal one.
write_code '' 'ZEOVPN-ROUTE-SLICE-BUILD-v1'
TMPDIR="$temp_dir" xcrun clang -arch arm64 -arch x86_64 -o "$temp_dir/slice-live" "$temp_dir/toy.c"
"$verifier" --check-route-slice-marker "$temp_dir/slice-live" helper route-slice >/dev/null
"$verifier" --check-route-slice-marker "$temp_dir/live" helper normal >/dev/null
expect_failure 'helper arm64 slice includes the route-slice marker' \
    "$verifier" --check-route-slice-marker "$temp_dir/slice-live" helper normal
expect_failure 'route-slice app arm64 slice omits the route-slice marker' \
    "$verifier" --check-route-slice-marker "$temp_dir/live" app route-slice
lipo "$temp_dir/slice-live" -thin arm64 -output "$temp_dir/slice-arm64"
lipo "$temp_dir/live" -thin x86_64 -output "$temp_dir/plain-x86_64"
lipo -create "$temp_dir/slice-arm64" "$temp_dir/plain-x86_64" -output "$temp_dir/slice-mixed"
expect_failure 'route-slice helper x86_64 slice omits the route-slice marker' \
    "$verifier" --check-route-slice-marker "$temp_dir/slice-mixed" helper route-slice
expect_failure 'app arm64 slice includes the route-slice marker' \
    "$verifier" --check-route-slice-marker "$temp_dir/slice-mixed" app normal

# Live code and a complete compiler log do not authorize an ad hoc bundle.
toy="$temp_dir/Toy.app"
mkdir -p "$toy/Contents/MacOS" "$toy/Contents/Resources" "$toy/Contents/Helpers"
cp "$temp_dir/live" "$toy/Contents/MacOS/ZeoVPNBar"
cp "$temp_dir/live" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
cp "$temp_dir/live" "$toy/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
cp "$temp_dir/live" "$toy/Contents/Helpers/zeovpn"
plutil -create xml1 "$toy/Contents/Info.plist"
plutil -insert CFBundleExecutable -string ZeoVPNBar "$toy/Contents/Info.plist"
plutil -insert CFBundleIdentifier -string io.example.live-control "$toy/Contents/Info.plist"
for binary in "$toy/Contents/Resources/"* "$toy/Contents/Helpers/"*; do
    codesign -f -s - -o runtime -i "$(basename "$binary")" "$binary" 2>/dev/null
done
codesign -f -s - -o runtime "$toy" 2>/dev/null
write_log
printf 'fixture profile\n' >"$temp_dir/selected.profile"
cp "$temp_dir/selected.profile" "$toy/Contents/embedded.provisionprofile"
codesign -f -s - -o runtime "$toy" 2>/dev/null
printf 'DEVELOPMENT_TEAM = ABCDE12345\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$temp_dir/signing"
expect_failure 'ad hoc signatures are not accepted' "$verifier" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal

# Exercise the full --live dispatch with a signature seam. These synthetic
# claims are not signed-build evidence; real ad hoc rejection is tested above.
# If --live stops calling either live guard, these controls must turn red.
mkdir -p "$temp_dir/verifier" "$temp_dir/tools"
cp "$verifier" "$temp_dir/verifier/verify-signed-artifacts.sh"
cp "$root/Scripts/check-live-app-snapshot.sh" "$temp_dir/verifier/"
cp "$root/Scripts/app-integration-provisioning.sh" "$temp_dir/verifier/"
# Profile crypto/applicability is tested by test-app-provisioning.sh. This
# dispatch fixture bypasses only that boundary, retaining exact entitlements.
cat >>"$temp_dir/verifier/app-integration-provisioning.sh" <<'STUB'
check_app_profile() {
    app_profile_identifier=PREFIX1234.io.github.vtmocanu.zeo-vpn-bar
    app_profile_plist="$APP_PROFILE_FIXTURE"
}
STUB
source "$root/Scripts/test-app-provisioning-fixture.sh"
setup_app_profile_fixture "$temp_dir"
export APP_PROFILE_APP="$toy"
export APP_REQUIRED_ENTITLEMENTS="$temp_dir/app-required.plist"
cp "$root/Resources/ZeoVPNBarApp-Integration.entitlements" "$APP_REQUIRED_ENTITLEMENTS"
plutil -replace 'com\.apple\.application-identifier' -string PREFIX1234.io.github.vtmocanu.zeo-vpn-bar "$APP_REQUIRED_ENTITLEMENTS"
plutil -replace 'com\.apple\.developer\.team-identifier' -string ABCDE12345 "$APP_REQUIRED_ENTITLEMENTS"
plutil -replace keychain-access-groups -json '["PREFIX1234.io.github.vtmocanu.zeo-vpn-bar"]' "$APP_REQUIRED_ENTITLEMENTS"
# The child bundle verifier's own checks run on the real built bundle in
# test-bundle-verifier.sh (both modes). Here it records the mode it was asked
# for, so the dispatch controls prove the parent passes the recorded mode.
cat >"$temp_dir/verifier/verify-app-bundle.sh" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >"$CHILD_ARGS"
[[ "$1" == --route-slice ]] && shift
[[ "$1" == --openvpn || "$1" == --openvpn-proof ]] && shift
[[ "$1" == --signed && "$#" -eq 4 ]]
STUB
export CHILD_ARGS="$temp_dir/child-args"
cat >"$temp_dir/tools/codesign" <<'STUB'
#!/bin/bash
case " $* " in
    *' --verify '*) exit 0 ;;
    *' --extract-certificates='*)
        for argument in "$@"; do
            if [[ "$argument" == --extract-certificates=* ]]; then
                destination="${argument#*=}0"
                cp "$APP_PROFILE_SIGNER" "$destination"
                if [[ " $* " == *" --arch ${APP_WRONG_CERT_ARCH:-none} "* ]]; then
                    printf 'unauthorized leaf' >"$destination"
                fi
            fi
        done
        exit 0 ;;
    *' --entitlements '*)
        # Emulate the current human default unless XML was explicitly requested.
        if [[ " $* " != *' --xml '* ]]; then
            printf '[Dict]\n'
            exit 0
        fi
        mode=baseline
        if [[ -z "${LH2_TARGET:-}" || "${!#}" == "$LH2_TARGET" ]] \
            && [[ -z "${LH2_SLICE:-}" || " $* " == *" --arch $LH2_SLICE "* ]]; then
            mode="${LH2_MODE:-baseline}"
        fi
        case "$mode" in
            baseline) [[ "${!#}" != "$APP_PROFILE_APP" ]] || cat "$APP_REQUIRED_ENTITLEMENTS" ;;
            absent) exit 0 ;;
            xml) cat "$LH2_XML" ;;
            human) printf '[Dict]\n' ;;
            failure) exit 1 ;;
            failure-with-xml) cat "$LH2_XML"; exit 1 ;;
        esac
        exit
        ;;
esac
printf '%s\n' 'TeamIdentifier=ABCDE12345' 'CodeDirectory flags=0x10000(runtime)' 'Authority=Apple Development: Fixture'
STUB
chmod +x "$temp_dir/verifier/"*.sh "$temp_dir/tools/codesign"
entrypoint="$temp_dir/verifier/verify-signed-artifacts.sh"

# Check the platform extraction path for each binary, not only plist fixtures.
plutil -create xml1 "$temp_dir/empty.xml"
cp "$temp_dir/empty.xml" "$temp_dir/forbidden.xml"
plutil -insert 'com\.apple\.security\.get-task-allow' -bool YES "$temp_dir/forbidden.xml"
for mode in xml absent; do
    env PATH="$temp_dir/tools:$PATH" LH2_MODE="$mode" LH2_TARGET="$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper" LH2_XML="$temp_dir/empty.xml" \
        "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal >/dev/null
done
expect_failure 'app required entitlements are absent' \
    env PATH="$temp_dir/tools:$PATH" LH2_MODE=absent LH2_TARGET="$toy" \
    "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
for arch in arm64 x86_64; do
    expect_failure 'app required entitlements are absent' \
        env PATH="$temp_dir/tools:$PATH" LH2_MODE=absent LH2_TARGET="$toy" LH2_SLICE="$arch" \
        "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
    expect_failure 'actual app signing leaf is not authorized by the profile' \
        env PATH="$temp_dir/tools:$PATH" APP_WRONG_CERT_ARCH="$arch" \
        "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
done
expect_failure 'runner must have no entitlement blob' \
    env PATH="$temp_dir/tools:$PATH" LH2_MODE=xml LH2_TARGET="$toy/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner" LH2_XML="$temp_dir/empty.xml" \
    "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
for binary in "$toy" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper" \
    "$toy/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner" "$toy/Contents/Helpers/zeovpn"; do
    expect_failure "$binary entitlement output is not a plist" \
        env PATH="$temp_dir/tools:$PATH" LH2_MODE=human LH2_TARGET="$binary" \
        "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
    expect_failure "$binary contains forbidden entitlement com.apple.security.get-task-allow" \
        env PATH="$temp_dir/tools:$PATH" LH2_MODE=xml LH2_TARGET="$binary" LH2_XML="$temp_dir/forbidden.xml" \
        "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
    for mode in failure failure-with-xml; do
        expect_failure "$binary entitlement inspection failed" \
            env PATH="$temp_dir/tools:$PATH" LH2_MODE="$mode" LH2_TARGET="$binary" LH2_XML="$temp_dir/empty.xml" \
            "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
    done
    for arch in arm64 x86_64; do
        expect_failure "$binary contains forbidden entitlement com.apple.security.get-task-allow" \
            env PATH="$temp_dir/tools:$PATH" LH2_MODE=xml LH2_TARGET="$binary" LH2_SLICE="$arch" LH2_XML="$temp_dir/forbidden.xml" \
            "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
    done
done
PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal >"$temp_dir/pass.log"
grep -Fx 'Signed-artifact requirements, flags, and entitlements verification passed (build mode: normal).' "$temp_dir/pass.log" >/dev/null \
    || fail 'normal dispatch did not report success'
[[ "$(cat "$CHILD_ARGS")" == "--signed ABCDE12345 io.github.vtmocanu.zeo-vpn-bar $toy" ]] || fail 'normal dispatch did not ask the child for the default mode'
write_log HelperClient x86_64 missing-live
expect_failure 'HelperClient x86_64 compiler invocation omits ZEOVPN_LIVE_XPC' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
write_log
cp "$temp_dir/mixed" "$toy/Contents/MacOS/ZeoVPNBar"
expect_failure 'live app x86_64 slice omits LiveHelperStatusSource' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
cp "$temp_dir/live" "$toy/Contents/MacOS/ZeoVPNBar"
cp "$temp_dir/mixed-helper" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
expect_failure 'live helper x86_64 slice omits LiveHelperListener' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal

# Full --live dispatch in each mode. A route-slice run needs the define and
# both markers; a normal run refuses either marker; an unknown mode is refused.
cp "$temp_dir/live" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
cp "$temp_dir/slice-live" "$toy/Contents/MacOS/ZeoVPNBar"
expect_failure 'app arm64 slice includes the route-slice marker' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" normal
LOG_MODE=route-slice write_log
cp "$temp_dir/slice-live" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" route-slice >"$temp_dir/pass.log"
# The positive path must reach its final report, not stop early.
grep -Fx 'Signed-artifact requirements, flags, and entitlements verification passed (build mode: route-slice).' "$temp_dir/pass.log" >/dev/null \
    || fail 'route-slice dispatch did not report success'
[[ "$(cat "$CHILD_ARGS")" == "--route-slice --signed ABCDE12345 io.github.vtmocanu.zeo-vpn-bar $toy" ]] || fail 'route-slice dispatch did not ask the child for route-slice mode'
# The OpenVPN modes also need the second runner, and check its signature too.
openvpn_runner="$toy/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner"
for mode in openvpn openvpn-proof; do
    LOG_MODE="$mode" write_log
    expect_failure 'embedded OpenVPN runner is missing' \
        env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" "$mode"
    cp "$temp_dir/live" "$openvpn_runner"
    PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" "$mode" >/dev/null
    [[ "$(cat "$CHILD_ARGS")" == "--route-slice --$mode --signed ABCDE12345 io.github.vtmocanu.zeo-vpn-bar $toy" ]] || fail "$mode dispatch did not ask the child for its mode"
    expect_failure 'runner must have no entitlement blob' \
        env PATH="$temp_dir/tools:$PATH" LH2_MODE=xml LH2_TARGET="$openvpn_runner" LH2_XML="$temp_dir/empty.xml" \
        "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" "$mode"
    rm "$openvpn_runner"
done
LOG_MODE=route-slice write_log
cp "$temp_dir/live" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
expect_failure 'route-slice helper arm64 slice omits the route-slice marker' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" route-slice
cp "$temp_dir/slice-live" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
cp "$temp_dir/live" "$toy/Contents/MacOS/ZeoVPNBar"
expect_failure 'route-slice app arm64 slice omits the route-slice marker' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" route-slice
cp "$temp_dir/slice-live" "$toy/Contents/MacOS/ZeoVPNBar"
LOG_MODE=route-slice write_log ZeoVPNHelperCore x86_64 missing-slice
expect_failure 'ZeoVPNHelperCore x86_64 compiler invocation omits ZEOVPN_ROUTE_SLICE' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" route-slice
expect_failure 'unknown live build mode: ' \
    env PATH="$temp_dir/tools:$PATH" "$entrypoint" --live "$toy" "$temp_dir/build.log" "$temp_dir/selected.profile" "$temp_dir/signing" ''
cp "$temp_dir/live" "$toy/Contents/MacOS/ZeoVPNBar"
cp "$temp_dir/live" "$toy/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper"
write_log

# The identity generator inspects both real ad hoc toy runner slices. It must
# diagnose an extraction failure and never write identity constants from it.
mkdir "$temp_dir/native-tools" "$temp_dir/generated"
cat >"$temp_dir/native-tools/codesign" <<'STUB'
#!/bin/bash
if [[ " $* " == *' --entitlements '* && " $* " == *" --arch ${LH2_FAILURE_ARCH:-none} "* ]]; then
    exit 1
fi
exec /usr/bin/codesign "$@"
STUB
chmod +x "$temp_dir/native-tools/codesign"
generator_env=(CONFIGURATION=Development SWIFT_ACTIVE_COMPILATION_CONDITIONS=ZEOVPN_ADHOC_RUNNER
    "SCRIPT_INPUT_FILE_1=$toy/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
    "SCRIPT_OUTPUT_FILE_0=$temp_dir/generated/GeneratedRunnerIdentity.swift" "TEMP_DIR=$temp_dir")
env "${generator_env[@]}" "$root/Scripts/generate-runner-identity.sh" generate >/dev/null
for arch in arm64 x86_64; do
    expect_failure "runner $arch entitlement inspection failed" \
        env "${generator_env[@]}" PATH="$temp_dir/native-tools:$PATH" LH2_FAILURE_ARCH="$arch" \
        "$root/Scripts/generate-runner-identity.sh" generate
done
# The second runner: only with the switch, the conditions and a signed copy.
grep -F 'static let openVPN: RunnerCodeIdentity? = nil' "$temp_dir/generated/GeneratedRunnerIdentity.swift" >/dev/null \
    || fail 'a build without the OpenVPN engine has an identity for its runner'
signed_openvpn="$temp_dir/SignedOpenVPNRunner/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner"
mkdir "$temp_dir/SignedOpenVPNRunner"
cp "$temp_dir/slice-live" "$signed_openvpn"
codesign -f -s - -o runtime -i "$(basename "$signed_openvpn")" "$signed_openvpn" 2>/dev/null
openvpn_env=("${generator_env[@]}" ZEO_OPENVPN_ENGINE=YES "ZEO_OPENVPN_SIGNED_RUNNER=$signed_openvpn"
    'OTHER_SWIFT_FLAGS=-DZEOVPN_ROUTE_SLICE -D ZEOVPN_OPENVPN')
env "${openvpn_env[@]}" "$root/Scripts/generate-runner-identity.sh" generate >/dev/null
[[ "$(grep -c 'kind: .openVPN, teamID: nil' "$temp_dir/generated/GeneratedRunnerIdentity.swift")" == 1 ]] || fail 'the OpenVPN identity is missing'
for arch in arm64 x86_64; do
    for runner in "$signed_openvpn" "$toy/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"; do
        hash="$(codesign -d --verbose=4 --arch "$arch" "$runner" 2>&1 | sed -n 's/^CDHash=//p')"
        [[ "$(grep -c "hex: \"$hash\"" "$temp_dir/generated/GeneratedRunnerIdentity.swift")" == 1 ]] || fail "the $arch hash of $(basename "$runner") is not there once"
    done
done
# The identity counts only under the condition, and the next normal build takes it out of the same file.
[[ "$(grep -A1 -Fx '#if ZEOVPN_OPENVPN' "$temp_dir/generated/GeneratedRunnerIdentity.swift" | tail -n 1)" == '    static let openVPN: RunnerCodeIdentity? = {' ]] \
    || fail 'the OpenVPN identity is not under its condition'
[[ "$(grep -A1 -Fx '#else' "$temp_dir/generated/GeneratedRunnerIdentity.swift" | tail -n 1)" == '    static let openVPN: RunnerCodeIdentity? = nil' ]] \
    || fail 'an OpenVPN identity is left without its condition'
env "${generator_env[@]}" "$root/Scripts/generate-runner-identity.sh" generate >/dev/null
if grep -E 'kind: \.openVPN|#else' "$temp_dir/generated/GeneratedRunnerIdentity.swift" >/dev/null; then fail 'a normal build after an OpenVPN build keeps its identity'; fi
[[ "$(grep -A1 -Fx '#if ZEOVPN_OPENVPN' "$temp_dir/generated/GeneratedRunnerIdentity.swift" | tail -n 1)" == '#error("'* ]] \
    || fail 'an OpenVPN build could take the file of a normal one'
expect_failure 'ZEO_OPENVPN_ENGINE needs the conditions' \
    env "${openvpn_env[@]}" OTHER_SWIFT_FLAGS=-DZEOVPN_OPENVPN "$root/Scripts/generate-runner-identity.sh" generate
expect_failure 'ZEOVPN_OPENVPN needs ZEO_OPENVPN_ENGINE = YES' \
    env "${openvpn_env[@]}" ZEO_OPENVPN_ENGINE=NO "$root/Scripts/generate-runner-identity.sh" generate
expect_failure 'ZEO_OPENVPN_ENGINE must be YES or NO' \
    env "${openvpn_env[@]}" ZEO_OPENVPN_ENGINE=yes "$root/Scripts/generate-runner-identity.sh" generate
expect_failure 'runner is missing' \
    env "${openvpn_env[@]}" ZEO_OPENVPN_SIGNED_RUNNER= "$root/Scripts/generate-runner-identity.sh" generate
printf '%s\n' 'Live compiler, per-slice code presence, and signing controls passed.'
