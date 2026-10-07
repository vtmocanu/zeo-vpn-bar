#!/bin/bash
# Exercise snapshot and overwrite policy with stub signing/build tools.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/zeo-live-builder.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT
fixture="$temp_dir/repo"
mkdir -p "$fixture/Scripts" "$fixture/Configurations" "$temp_dir/tools"
cp "$root/Scripts/build-live-app.sh" "$fixture/Scripts/"
printf 'Configurations/LocalSigning.xcconfig\n.build/\n' >"$fixture/.gitignore"
printf 'reviewed\n' >"$fixture/snapshot-control"
printf '// fixture\n' >"$fixture/Configurations/Integration.xcconfig"
printf '#!/bin/bash\nexit 0\n' >"$fixture/Scripts/build-openconnect.sh"
cat >"$fixture/Scripts/verify-signed-artifacts.sh" <<'STUB'
#!/bin/bash
set -euo pipefail
[[ "$1" == --live && -d "$2" && -f "$3" ]]
[[ "$(cat "$(dirname "$0")/../snapshot-control")" == reviewed ]]
[[ -f "$(dirname "$0")/../Configurations/LocalSigning.xcconfig" ]]
STUB
cat >"$temp_dir/tools/xcodebuild" <<'STUB'
#!/bin/bash
set -euo pipefail
[[ " $* " == *' OTHER_SWIFT_FLAGS=$(inherited) -DZEOVPN_LIVE_XPC -DZEO_SIGNED_INTEGRATION '* ]]
while [[ "$#" -gt 0 ]]; do
    if [[ "$1" == -derivedDataPath ]]; then
        mkdir -p "$2/Build/Products/Integration/ZeoVPNBar.app"
        break
    fi
    shift
done
printf 'stub build\n'
STUB
chmod +x "$fixture/Scripts/"*.sh "$temp_dir/tools/xcodebuild"
git init -q "$fixture"
git -C "$fixture" config core.fsmonitor false
git -C "$fixture" add -- .gitignore snapshot-control Configurations/Integration.xcconfig Scripts/build-live-app.sh Scripts/build-openconnect.sh Scripts/verify-signed-artifacts.sh
git -C "$fixture" -c core.hooksPath=/dev/null -c user.name=Fixture -c user.email=fixture@example.invalid \
    commit -qm 'Reviewed builder fixture'
export ZEOVPN_LIVE_SHA="$(git -C "$fixture" rev-parse HEAD)"
export ZEOVPN_LIVE_RUN=frozen
export PATH="$temp_dir/tools:$PATH"
# The uncommitted source and local signing data must have different treatment.
printf 'dirty\n' >"$fixture/snapshot-control"
printf 'LOCAL_SIGNING_SENTINEL\n' >"$fixture/Configurations/LocalSigning.xcconfig"
builder="$fixture/Scripts/build-live-app.sh"
output="$fixture/.build/live-app/$ZEOVPN_LIVE_SHA/frozen"
if ! "$builder" >"$temp_dir/output.log" 2>&1; then
    cat "$temp_dir/output.log" >&2
    for log in "$output/"*.log; do
        [[ ! -f "$log" ]] || cat "$log" >&2
    done
    exit 1
fi
"$builder" --verify >>"$temp_dir/output.log" 2>&1
[[ "$(cat "$output/source/snapshot-control")" == reviewed ]]
[[ "$(cat "$output/source/Configurations/LocalSigning.xcconfig")" == LOCAL_SIGNING_SENTINEL ]]
[[ "$(cat "$output/source-sha")" == "$ZEOVPN_LIVE_SHA" ]]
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
    grep -F "$diagnosis" "$temp_dir/failure.log" >/dev/null
}
expect_failure 'this run already exists' "$builder"
expect_failure 'simple run name' env ZEOVPN_LIVE_RUN=../escape "$builder"
expect_failure 'full reviewed commit SHA' env ZEOVPN_LIVE_SHA=HEAD "$builder"
expect_failure 'SHA record is missing or different' env ZEOVPN_LIVE_RUN=absent "$builder" --verify
mv "$fixture/Configurations/LocalSigning.xcconfig" "$temp_dir/local-signing"
expect_failure 'a local signing configuration is required' env ZEOVPN_LIVE_RUN=no-signing "$builder"
ln -s "$temp_dir/local-signing" "$fixture/Configurations/LocalSigning.xcconfig"
expect_failure 'a local signing configuration is required' env ZEOVPN_LIVE_RUN=symlink-signing "$builder"
[[ "$(cat "$output/source/snapshot-control")" == reviewed ]]
printf '%s\n' 'Live builder reviewed-source, private signing, and frozen-run controls passed.'
