#!/bin/bash
# Direct controls for each source/signing guard, independent of signing tools.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
checker="$root/Scripts/check-live-app-snapshot.sh"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-snapshot-controls.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
repo="$temporary/repo"; tree="$temporary/tree"
mkdir "$repo"
git init -q "$repo"
git -C "$repo" config core.fsmonitor false
printf 'reviewed\n' >"$repo/file"
mkdir "$repo/ZeoVPNBar.xcodeproj"
printf '// project\n' >"$repo/ZeoVPNBar.xcodeproj/project.pbxproj"
printf '#!/bin/bash\nexit 0\n' >"$repo/executable"
chmod +x "$repo/executable"
git -C "$repo" add -- file executable ZeoVPNBar.xcodeproj/project.pbxproj
git -C "$repo" -c core.hooksPath=/dev/null -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm 'Snapshot controls'
sha="$(git -C "$repo" rev-parse HEAD)"
fresh() { mkdir "$tree"; git -C "$repo" archive "$sha" | tar -x -C "$tree"; }
expect_rejected() {
    local message="$1"
    if "$checker" --tree "$repo" "$sha" "$tree" >"$temporary/log" 2>&1; then
        printf 'snapshot control accepted: %s\n' "$message" >&2; exit 1
    fi
    grep -F "$message" "$temporary/log" >/dev/null || { cat "$temporary/log" >&2; exit 1; }
    rm -rf "$tree"
}
fresh
"$checker" --tree "$repo" "$sha" "$tree"
printf 'changed\n' >"$tree/file"
expect_rejected 'tracked file differs'
fresh; rm "$tree/file"; expect_rejected 'tracked file is missing'
fresh; chmod +x "$tree/file"; expect_rejected 'tracked file mode differs'
fresh; chmod -x "$tree/executable"; expect_rejected 'tracked file mode differs'
fresh; rm "$tree/file"; ln -s "$repo/file" "$tree/file"; expect_rejected 'tracked path is a symlink'
fresh; printf 'injected\n' >"$tree/injected"; expect_rejected 'unexpected source entry'
fresh; mkdir "$tree/extra"; expect_rejected 'unexpected source entry'
fresh; ln -s "$repo" "$tree/.build"; expect_rejected 'build-output directory is a symlink'
fresh
mkdir "$tree/.build" "$tree/.swiftpm" "$tree/.deps"
printf 'declared output\n' >"$tree/.build/generated"
"$checker" --tree "$repo" "$sha" "$tree"
rm -rf "$tree"
# xcodebuild leaves this exact empty, world-writable directory chain behind.
workspace=ZeoVPNBar.xcodeproj/project.xcworkspace
generated="$workspace/xcshareddata/swiftpm/configuration"
fresh_generated() { fresh; mkdir -p "$tree/$generated"; chmod 777 "$tree/$workspace" "$tree/$workspace/xcshareddata" "$tree/$workspace/xcshareddata/swiftpm" "$tree/$generated"; }
fresh_generated
"$checker" --tree "$repo" "$sha" "$tree"
rm -rf "$tree"
fresh; mkdir "$tree/$workspace"; "$checker" --tree "$repo" "$sha" "$tree"; rm -rf "$tree"
fresh_generated; printf 'injected\n' >"$tree/$generated/injected"; expect_rejected 'unexpected source entry'
fresh_generated; printf 'injected\n' >"$tree/$workspace/contents.xcworkspacedata"; expect_rejected 'unexpected source entry'
fresh_generated; mkdir "$tree/$generated/nested"; expect_rejected 'unexpected source entry'
fresh_generated; mkdir "$tree/$workspace/xcuserdata"; expect_rejected 'unexpected source entry'
fresh_generated; ln -s "$repo/file" "$tree/$generated/linked"; expect_rejected 'unexpected source entry'
fresh; mkdir -p "$tree/Other.xcodeproj/project.xcworkspace"; expect_rejected 'unexpected source entry'
fresh; mkdir -p "$temporary/outside"; ln -s "$temporary/outside" "$tree/$workspace"
expect_rejected 'generated project directory is a symlink'
fresh; mkdir -p "$tree/$workspace/xcshareddata/swiftpm"; ln -s "$temporary/outside" "$tree/$generated"
expect_rejected 'generated project directory is a symlink'
fresh; printf 'not a directory\n' >"$tree/$workspace"; expect_rejected 'generated project path is not a directory'
fresh
glob_tree="$temporary/tree[literal]*?"
mv "$tree" "$glob_tree"
"$checker" --tree "$repo" "$sha" "$glob_tree"
mv "$glob_tree" "$tree"
mkdir "$temporary/config"
printf '// neutral comment\nDEVELOPMENT_TEAM = ABCDE12345\nZEO_APP_PROVISIONING_PROFILE = 11111111-2222-3333-4444-555555555555\n' >"$temporary/config/local"
"$checker" --copy-signing "$temporary/config/local" "$temporary/config/copied"
# Calls of their own: inside [[ ]] a failed one would only be an empty text.
unset_identifier="$("$checker" --app-identifier "$temporary/config/local")"
[[ -z "$unset_identifier" ]] || { printf 'unset app identifier was reported\n' >&2; exit 1; }
cp "$temporary/config/local" "$temporary/config/own"
printf 'ZEO_APP_BUNDLE_IDENTIFIER = com.example.my-zeo // note\n' >>"$temporary/config/own"
[[ "$("$checker" --app-identifier "$temporary/config/own")" == com.example.my-zeo ]] || { printf 'app identifier was not reported\n' >&2; exit 1; }
own_values="$("$checker" --signing-values "$temporary/config/own")"
local_values="$("$checker" --signing-values "$temporary/config/local")"
[[ -n "$local_values" && "$own_values" == "$local_values" ]] || { printf 'the app identifier changed the signing values\n' >&2; exit 1; }
expect_bad_identifier() {
    local diagnosis="$1"; shift
    cp "$temporary/config/local" "$temporary/config/bad-identifier"
    printf 'ZEO_APP_BUNDLE_IDENTIFIER = %s\n' "$@" >>"$temporary/config/bad-identifier"
    if "$checker" --check-signing "$temporary/config/bad-identifier" >"$temporary/log" 2>&1; then
        printf 'app identifier control accepted: %s\n' "$*" >&2; exit 1
    fi
    grep -F "$diagnosis" "$temporary/log" >/dev/null
}
expect_bad_identifier 'invalid local signing grammar' ''
expect_bad_identifier 'invalid local signing grammar' 'com.example.a b'
expect_bad_identifier 'invalid local signing grammar' com.example.one com.example.two
expect_bad_identifier 'app identifier is invalid' '$(DEVELOPMENT_TEAM).zeo'
expect_bad_identifier 'app identifier is reserved' io.github.vtmocanu.zeo-vpn-bar.helper
printf '#include "unexpected.xcconfig"\n' >"$temporary/config/bad"
if "$checker" --copy-signing "$temporary/config/bad" "$temporary/config/bad-copy" >"$temporary/log" 2>&1; then
    printf 'signing grammar control accepted\n' >&2; exit 1
fi
grep -F 'invalid local signing grammar' "$temporary/log" >/dev/null
for contents in '// comment only' $'DEVELOPMENT_TEAM = ABCDE12345\nDEVELOPMENT_TEAM = ABCDE12345'; do
    printf '%s\n' "$contents" >"$temporary/config/count-control"
    if "$checker" --copy-signing "$temporary/config/count-control" "$temporary/config/count-copy" >"$temporary/log" 2>&1; then
        printf 'signing assignment count control accepted\n' >&2; exit 1
    fi
    grep -F 'invalid local signing grammar' "$temporary/log" >/dev/null
    rm "$temporary/config/count-copy"
done
ln -s "$temporary/config/local" "$temporary/config/linked"
if "$checker" --copy-signing "$temporary/config/linked" "$temporary/config/linked-copy" >"$temporary/log" 2>&1; then
    printf 'post-copy symlink control accepted\n' >&2; exit 1
fi
grep -F 'signing copy is not a regular file' "$temporary/log" >/dev/null
"$checker" --commit "$repo" | grep -F 'takes the tree of this commit' >/dev/null
rm -rf "$tree"
ln -s file "$repo/tracked-link"
git -C "$repo" add -- tracked-link
git -C "$repo" -c core.hooksPath=/dev/null -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm 'Unsupported symlink control'
sha="$(git -C "$repo" rev-parse HEAD)"
fresh
expect_rejected 'unsupported tracked object'
if "$checker" --commit "$repo" >"$temporary/log" 2>&1; then
    printf 'commit with a tracked link accepted\n' >&2; exit 1
fi
grep -F 'unsupported tracked object' "$temporary/log" >/dev/null
printf '%s\n' 'Snapshot content, mode, extras, generated-project, symlink and signing-copy controls passed.'
