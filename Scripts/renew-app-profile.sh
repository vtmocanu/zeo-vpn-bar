#!/bin/bash
# Renews the app's Mac Development provisioning profile through the Apple
# account Xcode is signed in to. A separate, explicit step: the frozen live
# build never passes provisioning-update flags and never edits the expected
# UUID. This script builds a throwaway copy of HEAD with
# -allowProvisioningUpdates only to make Xcode fetch or create the profile;
# that build may fail afterwards (for example without the OpenConnect stack),
# which does not matter. It then selects the newest cached profile that passes
# the same applicability checks the signing validator uses (app identifier,
# team, macOS, validity dates, this Mac, Keychain group, signer trust), prints
# its UUID and expiry, and writes that UUID into the gitignored local signing
# file only with --update.
set -euo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
script_dir="$root/Scripts"
signing="$root/Configurations/LocalSigning.xcconfig"
fail() { printf 'profile renewal failed: %s\n' "$1" >&2; exit 1; }

update=NO
case "$#:${1:-}" in
    0:) ;;
    1:--update) update=YES ;;
    *) fail 'usage: renew-app-profile.sh [--update]' ;;
esac

[[ ! -L "$root/Configurations" && -f "$signing" && ! -L "$signing" ]] \
    || fail 'Configurations/LocalSigning.xcconfig is required (copy LocalSigning.xcconfig.example)'
git -C "$root" check-ignore --no-index -q -- Configurations/LocalSigning.xcconfig \
    || fail 'the local signing configuration must be gitignored'
tracked="$(git -C "$root" ls-files -- Configurations/LocalSigning.xcconfig)" \
    || fail 'could not inspect local signing tracking'
[[ -z "$tracked" ]] || fail 'the local signing configuration must not be tracked'

# Private output: the Xcode log may hold the team and local paths. No path
# component may be a symlink, before or after creation.
output="$root/.build/profile-renewal"
log="$output/xcodebuild.log"
for path in "$root/.build" "$output"; do
    [[ ! -L "$path" ]] || fail 'the renewal output directory is a symlink'
done
mkdir -p "$output"
for path in "$root/.build" "$output"; do
    [[ -d "$path" && ! -L "$path" ]] || fail 'the renewal output directory is a symlink'
done
chmod 700 "$output"
[[ ! -L "$log" && ( ! -e "$log" || -f "$log" ) ]] || fail 'the renewal log is not a regular file'
rm -f "$log"

temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-profile-renewal.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
# One validated snapshot is used throughout; the original is replaced only if
# it is still byte-identical to it.
snapshot="$temporary/LocalSigning.snapshot"
cp -P "$signing" "$snapshot"
[[ -f "$snapshot" && ! -L "$snapshot" ]] || fail 'the local signing copy is not a regular file'
values="$("$script_dir/check-live-app-snapshot.sh" --signing-values "$snapshot")" || fail 'invalid local signing grammar'
team="$(sed -n 1p <<<"$values")"; current="$(sed -n 2p <<<"$values")"
identifier="$("$script_dir/check-live-app-snapshot.sh" --app-identifier "$snapshot")" || fail 'invalid local app identifier'
[[ "$team" =~ ^[A-Z0-9]{10}$ && -n "$current" ]] || fail 'local signing values are invalid'
mkdir "$temporary/source"
git -C "$root" archive HEAD | tar -x -C "$temporary/source"
mkdir -p "$temporary/source/Configurations"
cp -P "$snapshot" "$temporary/source/Configurations/LocalSigning.xcconfig"

printf '%s\n' 'Asking Xcode to fetch or create the app profile (build output stays in .build/profile-renewal/xcodebuild.log).'
xcodebuild \
    -project "$temporary/source/ZeoVPNBar.xcodeproj" \
    -scheme ZeoVPNBar-SignedIntegration \
    -configuration Integration \
    -destination 'generic/platform=macOS' \
    -derivedDataPath "$temporary/DerivedData" \
    -allowProvisioningUpdates \
    build 2>&1 | (set -C; cat >"$log") || true

source "$script_dir/app-integration-provisioning.sh"
[[ -z "$identifier" ]] || select_app_identifier "$identifier"
# A profile is usable only if it authorizes a valid local Apple Development
# identity of this team, as the signing validator requires.
mkdir "$temporary/identities"
export_team_identities "$team" "$temporary/identities"
[[ "$team_identity_count" -gt 0 ]] || fail 'no valid Apple Development identity of this team is installed'
cache="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
[[ -d "$cache" && ! -L "$cache" ]] || fail 'the Xcode provisioning profile cache is missing'
best=''; best_expiry=0
for profile in "$cache"/*.provisionprofile; do
    [[ -f "$profile" && ! -L "$profile" ]] || continue
    uuid="$(basename "$profile" .provisionprofile)"
    [[ "$uuid" =~ ^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$ ]] || continue
    check="$temporary/check-$uuid"
    mkdir "$check"
    # check_app_profile exits on the first failed check, so each candidate runs
    # in its own subshell and a failure only rules that candidate out.
    if expiry="$(check_app_profile "$profile" "$team" "$uuid" "$check" >/dev/null 2>&1 \
        && app_profile_authorizes_team_identity "$temporary/identities" \
        && date -j -u -f '%Y-%m-%dT%H:%M:%SZ' "$(plutil -extract ExpirationDate raw -o - "$check/profile.plist")" '+%s')"; then
        if [[ "$expiry" -gt "$best_expiry" ]]; then best="$uuid"; best_expiry="$expiry"; fi
    fi
done
[[ -n "$best" ]] || fail 'no currently valid app profile for this team and Mac; check that Xcode is signed in to the account (Xcode > Settings > Accounts) and inspect .build/profile-renewal/xcodebuild.log'
expires_text="$(date -j -u -r "$best_expiry" '+%Y-%m-%dT%H:%M:%SZ')"
printf 'Valid app profile: %s (expires %s).\n' "$best" "$expires_text"

if [[ "$update" == NO ]]; then
    printf '%s\n' 'Local signing unchanged. Rerun with --update (task app:renew-profile UPDATE=1) to set ZEO_APP_PROVISIONING_PROFILE.'
    exit 0
fi
# Replace only the UUID token, in the profile line's uncommented part. Every
# other byte, comments included, is kept, except that a missing final newline
# is added.
updated="$temporary/LocalSigning.xcconfig"
: >"$updated"
while IFS= read -r line || [[ -n "$line" ]]; do
    code="${line%%//*}"
    if [[ "$code" =~ ^[[:space:]]*ZEO_APP_PROVISIONING_PROFILE[[:space:]]*= ]]; then
        line="${code/$current/$best}${line:${#code}}"
    fi
    printf '%s\n' "$line" >>"$updated"
done <"$snapshot"
[[ "$("$script_dir/check-live-app-snapshot.sh" --signing-values "$updated")" == "$team"$'\n'"$best" ]] \
    || fail 'the updated local signing did not validate with the new UUID'
cmp -s "$signing" "$snapshot" || fail 'the local signing file changed during renewal; nothing was written'
chmod 600 "$updated"
mv "$updated" "$signing"
printf 'Updated ZEO_APP_PROVISIONING_PROFILE to %s. Build a fresh live run to use it.\n' "$best"
