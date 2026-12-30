#!/bin/bash
# Controls for profile renewal with stub Xcode and profile checks. The real
# applicability checks are tested by test-app-provisioning.sh.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/zeo-profile-renewal.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT
fail() { printf 'profile renewal control failed: %s\n' "$1" >&2; exit 1; }
expect_failure() {
    local diagnosis="$1"
    shift
    if "$@" >"$temp_dir/failure.log" 2>&1; then fail "accepted control: $diagnosis"; fi
    grep -F -- "$diagnosis" "$temp_dir/failure.log" >/dev/null \
        || fail "control failed outside assertion: $diagnosis: $(cat "$temp_dir/failure.log")"
}

fixture="$temp_dir/repo"
mkdir -p "$fixture/Scripts" "$fixture/Configurations" "$temp_dir/tools"
cp "$root/Scripts/renew-app-profile.sh" "$root/Scripts/check-live-app-snapshot.sh" "$fixture/Scripts/"
# Stub applicability: a candidate is valid when its first line is "valid"; its
# second line is the expiry the real check would read from the decoded plist;
# its third line says whether it authorizes the local identity.
cat >"$fixture/Scripts/app-integration-provisioning.sh" <<'STUB'
check_app_profile() {
    local profile="$1" team="$2" selector="$3" temporary="$4"
    [[ "$team" == ABCDE12345 ]] || fail 'stub team differs'
    [[ "$(sed -n 1p "$profile")" == valid ]] || fail 'stub profile is not valid'
    plutil -create xml1 "$temporary/profile.plist"
    plutil -insert ExpirationDate -date "$(sed -n 2p "$profile")" "$temporary/profile.plist"
    stub_profile="$profile"
}
export_team_identities() {
    [[ "$1" == ABCDE12345 ]] || fail 'stub identity team differs'
    team_identity_count="${ZEO_TEST_IDENTITIES:-1}"
}
select_app_identifier() { printf '%s\n' "$1" >"$ZEO_TEST_SELECTED"; }
check_app_identifier() { :; }
app_profile_authorizes_team_identity() { [[ "$(sed -n 3p "$stub_profile")" == authorized ]]; }
STUB
printf 'Configurations/LocalSigning.xcconfig\n.build/\n' >"$fixture/.gitignore"
printf '// fixture project\n' >"$fixture/fixture-file"
mkdir "$fixture/ZeoVPNBar.xcodeproj"
printf '// fixture\n' >"$fixture/ZeoVPNBar.xcodeproj/project.pbxproj"
chmod +x "$fixture/Scripts/"*.sh
git init -q "$fixture"
git -C "$fixture" config core.fsmonitor false
git -C "$fixture" add -- .gitignore fixture-file ZeoVPNBar.xcodeproj/project.pbxproj Scripts
git -C "$fixture" -c core.hooksPath=/dev/null -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture

# The stub Xcode records its arguments and the archived source, may add a
# profile to the cache, and always fails as a partial build would.
cat >"$temp_dir/tools/xcodebuild" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >"$ZEO_TEST_XCODE_ARGS"
while [[ "$#" -gt 0 ]]; do
    [[ "$1" != -project ]] || { [[ -f "$(dirname "$2")/fixture-file" && -f "$(dirname "$2")/Configurations/LocalSigning.xcconfig" ]] || exit 3; }
    shift
done
if [[ -n "${ZEO_TEST_NEW_PROFILE:-}" ]]; then
    printf 'valid\n2027-03-01T00:00:00Z\nauthorized\n' >"$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/$ZEO_TEST_NEW_PROFILE.provisionprofile"
fi
[[ -z "${ZEO_TEST_TOUCH:-}" ]] || printf '// touched\n' >>"$ZEO_TEST_TOUCH"
exit 1
STUB
chmod +x "$temp_dir/tools/xcodebuild"
real_git="$(command -v git)"
cat >"$temp_dir/tools/git" <<STUB
#!/bin/bash
for argument in "\$@"; do
    [[ "\$argument" != "\${ZEO_TEST_GIT_FAIL:-none}" ]] || exit 128
done
exec "$real_git" "\$@"
STUB
chmod +x "$temp_dir/tools/git"
export PATH="$temp_dir/tools:$PATH" HOME="$temp_dir/home" ZEO_TEST_XCODE_ARGS="$temp_dir/xcode-args"
cache="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
mkdir -p "$cache"
old='11111111-2222-3333-4444-555555555555'
printf 'valid\n2026-01-01T00:00:00Z\nauthorized\n' >"$cache/22222222-2222-3333-4444-555555555555.provisionprofile"
printf 'valid\n2026-06-01T00:00:00Z\nauthorized\n' >"$cache/33333333-2222-3333-4444-555555555555.provisionprofile"
# Later expiries, but invalid or not authorizing a local identity: never selected.
printf 'expired\n2030-01-01T00:00:00Z\nauthorized\n' >"$cache/44444444-2222-3333-4444-555555555555.provisionprofile"
printf 'valid\n2029-01-01T00:00:00Z\nunauthorized\n' >"$cache/66666666-2222-3333-4444-555555555555.provisionprofile"
signing="$fixture/Configurations/LocalSigning.xcconfig"
# Inline comments on both lines must be accepted and kept byte for byte.
printf '// LOCAL_SENTINEL\nDEVELOPMENT_TEAM = ABCDE12345 // team note\nZEO_APP_PROVISIONING_PROFILE = %s // profile note\n' "$old" >"$signing"
cp "$signing" "$temp_dir/signing.original"
renew="$fixture/Scripts/renew-app-profile.sh"

# Report only: the newest valid profile is named, the file is unchanged.
"$renew" >"$temp_dir/out.log" 2>&1 || fail "report run failed: $(cat "$temp_dir/out.log")"
grep -F 'Valid app profile: 33333333-2222-3333-4444-555555555555 (expires 2026-06-01T00:00:00Z).' "$temp_dir/out.log" >/dev/null \
    || fail "report did not name the newest valid profile: $(cat "$temp_dir/out.log")"
cmp -s "$signing" "$temp_dir/signing.original" || fail 'report run changed local signing'
[[ " $(cat "$ZEO_TEST_XCODE_ARGS") " == *' -allowProvisioningUpdates '* ]] || fail 'Xcode was not asked for provisioning updates'
[[ " $(cat "$ZEO_TEST_XCODE_ARGS") " != *'-allowProvisioningDeviceRegistration'* ]] || fail 'Xcode was asked to register a device'
! grep -F LOCAL_SENTINEL "$temp_dir/out.log" >/dev/null || fail 'local signing contents were printed'

# A profile Xcode creates during the run is found, and --update writes only its UUID.
ZEO_TEST_NEW_PROFILE=55555555-2222-3333-4444-555555555555 "$renew" --update >"$temp_dir/out.log" 2>&1 \
    || fail "update run failed: $(cat "$temp_dir/out.log")"
expected="$(sed "s/$old/55555555-2222-3333-4444-555555555555/" "$temp_dir/signing.original")"
[[ "$(cat "$signing")" == "$expected" ]] || fail "update changed bytes outside the UUID token: $(cat "$signing")"
[[ "$(stat -f %Lp "$signing")" == 600 ]] || fail 'updated local signing is not owner-only'
cp "$temp_dir/signing.original" "$signing"

# A builder's own app identifier reaches the checks, and --update keeps its line.
printf 'ZEO_APP_BUNDLE_IDENTIFIER = com.example.my-zeo // own\n' >>"$signing"
ZEO_TEST_SELECTED="$temp_dir/selected" "$renew" --update >"$temp_dir/out.log" 2>&1 \
    || fail "update with an own identifier failed: $(cat "$temp_dir/out.log")"
[[ "$(cat "$temp_dir/selected")" == com.example.my-zeo ]] || fail 'the own identifier did not reach the profile checks'
[[ "$(tail -1 "$signing")" == 'ZEO_APP_BUNDLE_IDENTIFIER = com.example.my-zeo // own' ]] || fail 'update changed the identifier line'
cp "$temp_dir/signing.original" "$signing"

# No local identity of the team: nothing is selected.
expect_failure 'no valid Apple Development identity of this team is installed' env ZEO_TEST_IDENTITIES=0 "$renew"
# The original changing during renewal refuses the update and keeps the change.
ZEO_TEST_TOUCH="$signing" expect_failure 'the local signing file changed during renewal' "$renew" --update
grep -F 'touched' "$signing" >/dev/null || fail 'a changed local signing file was overwritten'
cp "$temp_dir/signing.original" "$signing"
# Output paths: a symlinked directory or log is refused before anything is written.
mkdir -p "$fixture/.build"
mv "$fixture/.build/profile-renewal" "$temp_dir/renewal.saved"
ln -s "$temp_dir/renewal.saved" "$fixture/.build/profile-renewal"
expect_failure 'the renewal output directory is a symlink' "$renew"
rm "$fixture/.build/profile-renewal"
mv "$temp_dir/renewal.saved" "$fixture/.build/profile-renewal"
rm -f "$fixture/.build/profile-renewal/xcodebuild.log"
ln -s "$temp_dir/elsewhere.log" "$fixture/.build/profile-renewal/xcodebuild.log"
expect_failure 'the renewal log is not a regular file' "$renew"
[[ ! -e "$temp_dir/elsewhere.log" ]] || fail 'the symlinked log target was written'
rm "$fixture/.build/profile-renewal/xcodebuild.log"
# A failed tracking query is a failure, not "untracked".
expect_failure 'could not inspect local signing tracking' env ZEO_TEST_GIT_FAIL=ls-files "$renew"

expect_failure 'usage: renew-app-profile.sh [--update]' "$renew" --force
mkdir "$temp_dir/empty-home"
expect_failure 'the Xcode provisioning profile cache is missing' env HOME="$temp_dir/empty-home" "$renew"
mkdir -p "$temp_dir/invalid-home/Library/Developer/Xcode/UserData/Provisioning Profiles"
cp "$cache/44444444-2222-3333-4444-555555555555.provisionprofile" "$temp_dir/invalid-home/Library/Developer/Xcode/UserData/Provisioning Profiles/"
expect_failure 'no currently valid app profile' env HOME="$temp_dir/invalid-home" "$renew"
cmp -s "$signing" "$temp_dir/signing.original" || fail 'a failed run changed local signing'
mv "$signing" "$temp_dir/signing.saved"
expect_failure 'LocalSigning.xcconfig is required' "$renew"
ln -s "$temp_dir/signing.saved" "$signing"
expect_failure 'LocalSigning.xcconfig is required' "$renew"
rm "$signing"
mv "$temp_dir/signing.saved" "$signing"
printf '.build/\n' >"$fixture/.gitignore"
expect_failure 'must be gitignored' "$renew"
git -C "$fixture" checkout -q -- .gitignore
git -C "$fixture" add -f -- Configurations/LocalSigning.xcconfig
expect_failure 'must not be tracked' "$renew"
git -C "$fixture" reset -q HEAD -- Configurations/LocalSigning.xcconfig
printf 'CODE_SIGNING_ALLOWED = NO\n' >>"$signing"
expect_failure 'invalid local signing grammar' "$renew"
printf '%s\n' 'Profile renewal selection, report-only, update and refusal controls passed.'
