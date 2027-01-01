#!/bin/bash
# Exercise snapshot and overwrite policy with stub signing/build tools.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/zeo-live-builder.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT
fixture="$temp_dir/repo"
mkdir -p "$fixture/Scripts" "$fixture/Configurations" "$temp_dir/tools"
cp "$root/Scripts/build-live-app.sh" "$fixture/Scripts/"
cp "$root/Scripts/check-live-app-snapshot.sh" "$fixture/Scripts/"
cp "$root/Scripts/app-integration-provisioning.sh" "$fixture/Scripts/"
source "$root/Scripts/test-app-provisioning-fixture.sh"
setup_app_profile_fixture "$temp_dir"
export HOME="$temp_dir/home"
profile_cache="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
mkdir -p "$profile_cache"
printf 'fixture CMS bytes\n' >"$profile_cache/11111111-2222-3333-4444-555555555555.provisionprofile"
printf 'Configurations/LocalSigning.xcconfig\n.build/\n' >"$fixture/.gitignore"
printf 'reviewed\n' >"$fixture/snapshot-control"
printf '$Format:H$\n' >"$fixture/format-control"
printf '// fixture\n' >"$fixture/Configurations/Integration.xcconfig"
mkdir "$fixture/ZeoVPNBar.xcodeproj"
printf '// fixture project\n' >"$fixture/ZeoVPNBar.xcodeproj/project.pbxproj"
printf '#!/bin/bash\nexit 0\n' >"$fixture/Scripts/build-openconnect.sh"
printf '#!/bin/bash\nprintf built >"$ZEO_TEST_OPENVPN_RUNNER"\n' >"$fixture/Scripts/build-openvpn-runner.sh"
cat >"$fixture/Scripts/check-openvpn-runner.sh" <<'STUB'
#!/bin/bash
printf '%s\n' "$1" >"$ZEO_TEST_RUNNER_CHECK"
[[ "${ZEO_TEST_BAD_RUNNER:-0}" == 0 ]] || { printf 'stub refused the runner\n' >&2; exit 1; }
STUB
cat >"$fixture/Scripts/verify-signed-artifacts.sh" <<'STUB'
#!/bin/bash
set -euo pipefail
[[ "$1" == --live && -d "$2" && -f "$3" && "$#" -eq 6 ]] || exit 1
[[ "$6" == normal || "$6" == openvpn ]] || exit 1
printf '%s\n' "$6" >"$ZEO_TEST_VERIFIER_MODE"
[[ "$(cat "$(dirname "$0")/../snapshot-control")" == reviewed ]] || exit 1
printf '%s\n' "$(cd "$(dirname "$0")" && pwd -P)" >"$ZEO_TEST_VERIFIER_PATH"
STUB
cat >"$temp_dir/tools/xcodebuild" <<'STUB'
#!/bin/bash
set -euo pipefail
# The defines, and the setting that puts the OpenVPN runner in, are passed
# exactly when the run asks for them.
flags='OTHER_SWIFT_FLAGS=$(inherited) -DZEOVPN_LIVE_XPC -DZEO_SIGNED_INTEGRATION'
if [[ "${ZEOVPN_OPENVPN:-0}" == 1 ]]; then
    [[ " $* " == *" $flags -DZEOVPN_OPENVPN ZEO_OPENVPN_ENGINE=YES "* ]] || exit 1
else
    [[ " $* " == *" $flags "* && " $* " != *OPENVPN* ]] || exit 1
fi
for argument in "$@"; do
    case "$argument" in
        -allowProvisioningUpdates|-allowProvisioningDeviceRegistration)
            printf 'production build enabled provisioning changes\n' >&2; exit 1 ;;
    esac
done
if [[ " $* " == *'DisableManifestSandbox'* || " $* " == *'DisablePluginExecutionSandbox'* ]]; then
    printf 'host lane disabled a package sandbox\n' >&2
    exit 1
fi
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        -project)
            # Mirror the empty, world-writable chain real xcodebuild creates.
            generated="$2/project.xcworkspace/xcshareddata/swiftpm/configuration"
            mkdir -p "$generated"
            chmod 777 "$2/project.xcworkspace" "$2/project.xcworkspace/xcshareddata" \
                "$2/project.xcworkspace/xcshareddata/swiftpm" "$generated"
            ;;
        -derivedDataPath)
            mkdir -p "$2/Build/Products/Integration/ZeoVPNBar.app/Contents"
            cp "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/11111111-2222-3333-4444-555555555555.provisionprofile" "$2/Build/Products/Integration/ZeoVPNBar.app/Contents/embedded.provisionprofile" ;;
    esac
    shift
done
printf 'stub build\n'
STUB
cat >"$temp_dir/tools/codesign" <<'STUB'
#!/bin/bash
printf 'CDHash=%040d\n' "${ZEO_TEST_HASH:-1}"
STUB
cat >"$temp_dir/tools/cp" <<'STUB'
#!/bin/bash
if [[ "${ZEO_TEST_COPY_RACE:-0}" == 1 && "$1" == -P ]]; then
    ln -s "$2" "$3"
    exit 0
fi
exec /bin/cp "$@"
STUB
chmod +x "$fixture/Scripts/"*.sh "$temp_dir/tools/xcodebuild" "$temp_dir/tools/codesign" "$temp_dir/tools/cp"
git init -q "$fixture"
git -C "$fixture" config core.fsmonitor false
git -C "$fixture" add -- .gitignore snapshot-control format-control Configurations/Integration.xcconfig ZeoVPNBar.xcodeproj/project.pbxproj Scripts/build-live-app.sh Scripts/build-openconnect.sh Scripts/build-openvpn-runner.sh Scripts/check-openvpn-runner.sh Scripts/check-live-app-snapshot.sh Scripts/app-integration-provisioning.sh Scripts/verify-signed-artifacts.sh
git -C "$fixture" -c core.hooksPath=/dev/null -c user.name=Fixture -c user.email=fixture@example.invalid \
    commit -qm 'Reviewed builder fixture'
ZEOVPN_LIVE_SHA="$(git -C "$fixture" rev-parse HEAD)"
export ZEOVPN_LIVE_SHA
export ZEOVPN_LIVE_RUN=frozen
export PATH="$temp_dir/tools:$temp_dir/profile-tools:$PATH"
export ZEO_TEST_VERIFIER_PATH="$temp_dir/verifier-path"
export ZEO_TEST_VERIFIER_MODE="$temp_dir/verifier-mode"
export ZEO_TEST_OPENVPN_RUNNER="$temp_dir/openvpn-runner"
export ZEO_TEST_RUNNER_CHECK="$temp_dir/runner-check"
# The uncommitted source and local signing data must have different treatment.
printf 'dirty\n' >"$fixture/snapshot-control"
printf '// LOCAL_SIGNING_SENTINEL\nDEVELOPMENT_TEAM = ABCDE12345\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$fixture/Configurations/LocalSigning.xcconfig"
builder="$fixture/Scripts/build-live-app.sh"
# The bash of macOS goes on after a false [[ ]], also with set -e.
wrong() { printf 'builder control failed at line %s\n' "$1" >&2; exit 1; }
output="$fixture/.build/live-app/$ZEOVPN_LIVE_SHA/frozen"
if ! "$builder" >"$temp_dir/output.log" 2>&1; then
    cat "$temp_dir/output.log" >&2
    for log in "$output/"*.log; do
        [[ ! -f "$log" ]] || cat "$log" >&2
    done
    exit 1
fi
physical_output="$(cd "$output" && pwd -P)"
assert_fresh_verifier() {
    local executed
    executed="$(cat "$ZEO_TEST_VERIFIER_PATH")"
    [[ -n "$executed" ]] || { printf 'verifier execution path was not recorded\n' >&2; exit 1; }
    case "$executed" in
        "$physical_output"|"$physical_output"/*)
            printf 'frozen-source verifier was executed\n' >&2; exit 1 ;;
    esac
}
assert_fresh_verifier
[[ "$(cat "$ZEO_TEST_VERIFIER_MODE")" == normal ]] || wrong "$LINENO"
# The next run has to leave its own records.
rm "$ZEO_TEST_VERIFIER_PATH" "$ZEO_TEST_VERIFIER_MODE"
"$builder" --verify >>"$temp_dir/output.log" 2>&1
assert_fresh_verifier
[[ "$(cat "$output/source/snapshot-control")" == reviewed ]] || wrong "$LINENO"
cmp -s "$fixture/Configurations/LocalSigning.xcconfig" "$output/source/Configurations/LocalSigning.xcconfig"
[[ "$(cat "$output/source-sha")" == "$ZEOVPN_LIVE_SHA" ]] || wrong "$LINENO"
[[ "$(wc -l <"$output/artifact-seal.txt" | tr -d ' ')" == 11 ]] || wrong "$LINENO"
[[ "$(cat "$output/build-mode")" == normal && "$(cat "$ZEO_TEST_VERIFIER_MODE")" == normal ]] || wrong "$LINENO"
grep -Fx 'mode normal' "$output/artifact-seal.txt" >/dev/null
grep -E '^build-log [0-9a-f]{64}$' "$output/artifact-seal.txt" >/dev/null
grep -F 'in normal mode' "$temp_dir/output.log" >/dev/null
for role in app helper runner; do
    for arch in arm64 x86_64; do
        grep -E "^$role $arch [0-9a-f]{40}$" "$output/artifact-seal.txt" >/dev/null
    done
done
if grep -F LOCAL_SIGNING_SENTINEL "$temp_dir/output.log" >/dev/null; then
    printf 'builder printed local signing data\n' >&2
    exit 1
fi
expect_failure() {
    local diagnosis="$1"
    shift
    if "$@" >"$temp_dir/failure.log" 2>&1; then
        printf 'builder accepted control: %s\n' "$diagnosis" >&2
        exit 1
    fi
    if ! grep -F "$diagnosis" "$temp_dir/failure.log" >/dev/null; then
        cat "$temp_dir/failure.log" >&2
        printf 'builder control missed expected diagnosis: %s\n' "$diagnosis" >&2
        exit 1
    fi
}
# The build mode: recorded, sealed with the compiler log, and never taken from
# the environment on reverification.
for value in yes proof; do
    expect_failure 'ZEOVPN_OPENVPN must be 0 or 1' env ZEOVPN_LIVE_RUN=bad-mode ZEOVPN_OPENVPN="$value" "$builder"
done
[[ ! -e "$fixture/.build/live-app/$ZEOVPN_LIVE_SHA/bad-mode" ]] || wrong "$LINENO"
expect_failure 'requested openvpn mode, but this run was built in normal mode' env ZEOVPN_OPENVPN=1 "$builder" --verify
env ZEOVPN_OPENVPN=0 "$builder" --verify >>"$temp_dir/output.log" 2>&1
printf 'openvpn\n' >"$output/build-mode"
expect_failure 'differs from its receipt' env ZEOVPN_OPENVPN=1 "$builder" --verify
# That record had the program looked at. Nothing built it.
rm "$ZEO_TEST_RUNNER_CHECK"
printf 'slice\n' >"$output/build-mode"
expect_failure 'build mode record is invalid' "$builder" --verify
rm "$output/build-mode"
expect_failure 'build mode record is missing' "$builder" --verify
printf 'normal\n' >"$temp_dir/mode.original"
ln -s "$temp_dir/mode.original" "$output/build-mode"
expect_failure 'build mode record is missing or not a regular file' "$builder" --verify
rm "$output/build-mode"
printf 'normal\n' >"$output/build-mode"
cp "$output/build.log" "$temp_dir/build-log.original"
printf 'changed compiler log\n' >>"$output/build.log"
expect_failure 'differs from its receipt' "$builder" --verify
cp "$temp_dir/build-log.original" "$output/build.log"
"$builder" --verify >>"$temp_dir/output.log" 2>&1

# No run so far has built the OpenVPN runner; this one does, and seals it.
[[ ! -e "$ZEO_TEST_OPENVPN_RUNNER" && ! -e "$ZEO_TEST_RUNNER_CHECK" ]] || wrong "$LINENO"
[[ "$(grep -c openvpn "$output/artifact-seal.txt" || true)" == 0 ]] || wrong "$LINENO"
for request in 1:openvpn; do
    value="${request%%:*}"; name="${request#*:}"
    env ZEOVPN_LIVE_RUN="$name" ZEOVPN_OPENVPN="$value" "$builder" >"$temp_dir/$name.log" 2>&1
    [[ "$(cat "$ZEO_TEST_OPENVPN_RUNNER")" == built ]] || wrong "$LINENO"
    rm "$ZEO_TEST_OPENVPN_RUNNER"
    openvpn_output="$fixture/.build/live-app/$ZEOVPN_LIVE_SHA/$name"
    [[ "$(cat "$openvpn_output/build-mode")" == "$name" && "$(cat "$ZEO_TEST_VERIFIER_MODE")" == "$name" ]] || wrong "$LINENO"
    grep -Fx "mode $name" "$openvpn_output/artifact-seal.txt" >/dev/null
    [[ "$(grep -cE '^openvpn-runner (arm64|x86_64) [0-9a-f]{40}$' "$openvpn_output/artifact-seal.txt")" == 2 ]] || wrong "$LINENO"
    grep -F "in $name mode" "$temp_dir/$name.log" >/dev/null
    printf 'none\n' >"$ZEO_TEST_VERIFIER_MODE"
    # The program in the finished app is looked at, in the build and again here.
    checked='/DerivedData/Build/Products/Integration/ZeoVPNBar.app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner'
    [[ "$(cat "$ZEO_TEST_RUNNER_CHECK")" == *"/$name$checked" ]] || wrong "$LINENO"
    rm "$ZEO_TEST_RUNNER_CHECK"
    env ZEOVPN_LIVE_RUN="$name" ZEOVPN_OPENVPN="$value" "$builder" --verify >>"$temp_dir/output.log" 2>&1
    [[ "$(cat "$ZEO_TEST_VERIFIER_MODE")" == "$name" && "$(cat "$ZEO_TEST_RUNNER_CHECK")" == *"/$name$checked" ]] || wrong "$LINENO"
    expect_failure 'stub refused the runner' \
        env ZEOVPN_LIVE_RUN="$name" ZEOVPN_OPENVPN="$value" ZEO_TEST_BAD_RUNNER=1 "$builder" --verify
    rm "$ZEO_TEST_RUNNER_CHECK"
    expect_failure "requested normal mode, but this run was built in $name mode" \
        env ZEOVPN_LIVE_RUN="$name" ZEOVPN_OPENVPN=0 "$builder" --verify
    expect_failure "requested normal mode, but this run was built in $name mode" \
        env ZEOVPN_LIVE_RUN="$name" "$builder" --verify
    # Another valid mode in the record: the receipt has the one it was built in.
    printf 'normal\n' >"$openvpn_output/build-mode"
    expect_failure 'differs from its receipt' env ZEOVPN_LIVE_RUN="$name" "$builder" --verify
    printf '%s\n' "$name" >"$openvpn_output/build-mode"
done

# Frozen verification remains independent of the mutable issuance cache.
mv "$profile_cache" "$temp_dir/cache.saved"
"$builder" --verify >>"$temp_dir/output.log" 2>&1
mv "$temp_dir/cache.saved" "$profile_cache"
printf 'changed profile\n' >>"$output/app.provisionprofile"
expect_failure 'embedded app profile differs from frozen selected profile' "$builder" --verify
printf 'changed profile\n' >>"$output/DerivedData/Build/Products/Integration/ZeoVPNBar.app/Contents/embedded.provisionprofile"
expect_failure 'differs from its receipt' "$builder" --verify
cp "$profile_cache/11111111-2222-3333-4444-555555555555.provisionprofile" "$output/app.provisionprofile"
cp "$output/app.provisionprofile" "$output/DerivedData/Build/Products/Integration/ZeoVPNBar.app/Contents/embedded.provisionprofile"
expect_failure 'this run already exists' "$builder"
expect_failure 'simple run name' env ZEOVPN_LIVE_RUN=../escape "$builder"
expect_failure 'full reviewed commit SHA' env ZEOVPN_LIVE_SHA=HEAD "$builder"
expect_failure 'SHA record is missing or different' env ZEOVPN_LIVE_RUN=absent "$builder" --verify
mv "$output/artifact-seal.txt" "$temp_dir/artifact-seal"
expect_failure 'build artifact receipt is missing' "$builder" --verify
mv "$temp_dir/artifact-seal" "$output/artifact-seal.txt"
# The two local signing policy guards must be independently effective.
printf '.build/\n' >"$fixture/.gitignore"
expect_failure 'must be gitignored' env ZEOVPN_LIVE_RUN=no-ignore "$builder"
git -C "$fixture" show "$ZEOVPN_LIVE_SHA:.gitignore" >"$fixture/.gitignore"
git -C "$fixture" add -f -- Configurations/LocalSigning.xcconfig
expect_failure 'must not be tracked' env ZEOVPN_LIVE_RUN=tracked-signing "$builder"
git -C "$fixture" reset -q HEAD -- Configurations/LocalSigning.xcconfig
# Both archive attribute transformations must fail before any build executes.
printf 'snapshot-control export-ignore\n' >"$fixture/.git/info/attributes"
expect_failure 'tracked file is missing' env ZEOVPN_LIVE_RUN=export-ignore "$builder"
printf 'format-control export-subst\n' >"$fixture/.git/info/attributes"
expect_failure 'tracked file differs' env ZEOVPN_LIVE_RUN=export-subst "$builder"
: >"$fixture/.git/info/attributes"
# Reverify must attest the bytes, not trust source-sha or execute an injected verifier.
printf 'changed\n' >"$output/source/snapshot-control"
expect_failure 'tracked file differs' "$builder" --verify
git -C "$fixture" show "$ZEOVPN_LIVE_SHA:snapshot-control" >"$output/source/snapshot-control"
mv "$output/source/snapshot-control" "$temp_dir/control.original"
expect_failure 'tracked file is missing' "$builder" --verify
ln -s "$temp_dir/control.original" "$output/source/snapshot-control"
expect_failure 'tracked path is a symlink' "$builder" --verify
rm "$output/source/snapshot-control"
mv "$temp_dir/control.original" "$output/source/snapshot-control"
chmod +x "$output/source/snapshot-control"
expect_failure 'tracked file mode differs' "$builder" --verify
chmod -x "$output/source/snapshot-control"
mkdir "$output/source/extra-directory"
expect_failure 'unexpected source entry' "$builder" --verify
rmdir "$output/source/extra-directory"
printf 'injected\n' >"$output/source/injected-file"
expect_failure 'unexpected source entry' "$builder" --verify
rm "$output/source/injected-file"
cp "$output/source/Scripts/verify-signed-artifacts.sh" "$temp_dir/verifier.original"
printf '#!/bin/bash\nexit 0\n' >"$output/source/Scripts/verify-signed-artifacts.sh"
expect_failure 'tracked file differs' "$builder" --verify
cp "$temp_dir/verifier.original" "$output/source/Scripts/verify-signed-artifacts.sh"
expect_failure 'differs from its receipt' env ZEO_TEST_HASH=2 "$builder" --verify
printf 'format-control export-subst\n' >"$fixture/.git/info/attributes"
expect_failure 'tracked file differs' "$builder" --verify
: >"$fixture/.git/info/attributes"
expect_failure 'signing copy is not a regular file' env ZEOVPN_LIVE_RUN=copy-race ZEO_TEST_COPY_RACE=1 "$builder"
printf 'DEVELOPMENT_TEAM = FGHIJ67890\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$output/source/Configurations/LocalSigning.xcconfig"
expect_failure 'differs from its receipt' "$builder" --verify
cp "$fixture/Configurations/LocalSigning.xcconfig" "$output/source/Configurations/LocalSigning.xcconfig"
case_number=0
for setting in '#include "other.xcconfig"' 'CODE_SIGNING_ALLOWED = NO' 'DEVELOPMENT_TEAM = ABCDE12345' 'ZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555' 'PROVISIONING_PROFILE_SPECIFIER = 11111111-2222-3333-4444-555555555555'; do
    case_number=$((case_number + 1))
    cp "$fixture/Configurations/LocalSigning.xcconfig" "$temp_dir/signing.original"
    printf '%s\n' "$setting" >>"$fixture/Configurations/LocalSigning.xcconfig"
    expect_failure 'invalid local signing grammar' env ZEOVPN_LIVE_RUN="invalid-$case_number" "$builder"
    cp "$temp_dir/signing.original" "$fixture/Configurations/LocalSigning.xcconfig"
done
ZEOVPN_LIVE_RUN=frozen
export ZEOVPN_LIVE_RUN
mv "$fixture/Configurations" "$temp_dir/configurations"
ln -s "$temp_dir/configurations" "$fixture/Configurations"
expect_failure 'signing directory is a symlink' env ZEOVPN_LIVE_RUN=linked-configurations "$builder"
rm "$fixture/Configurations"
mv "$temp_dir/configurations" "$fixture/Configurations"
mv "$fixture/Configurations/LocalSigning.xcconfig" "$temp_dir/local-signing"
expect_failure 'a local signing configuration is required' env ZEOVPN_LIVE_RUN=no-signing "$builder"
ln -s "$temp_dir/local-signing" "$fixture/Configurations/LocalSigning.xcconfig"
expect_failure 'a local signing configuration is required' env ZEOVPN_LIVE_RUN=symlink-signing "$builder"
[[ "$(cat "$output/source/snapshot-control")" == reviewed ]] || wrong "$LINENO"
printf '%s\n' 'Live builder reviewed-source, private signing, and frozen-run controls passed.'
