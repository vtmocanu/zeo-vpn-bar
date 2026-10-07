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
printf '#!/bin/bash\nexit 0\n' >"$repo/executable"
chmod +x "$repo/executable"
git -C "$repo" add -- file executable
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
glob_tree="$temporary/tree[literal]*?"
mv "$tree" "$glob_tree"
"$checker" --tree "$repo" "$sha" "$glob_tree"
mv "$glob_tree" "$tree"
mkdir "$temporary/config"
printf '// neutral comment\nDEVELOPMENT_TEAM = ABCDE12345\n' >"$temporary/config/local"
"$checker" --copy-signing "$temporary/config/local" "$temporary/config/copied"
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
rm -rf "$tree"
ln -s file "$repo/tracked-link"
git -C "$repo" add -- tracked-link
git -C "$repo" -c core.hooksPath=/dev/null -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm 'Unsupported symlink control'
sha="$(git -C "$repo" rev-parse HEAD)"
fresh
expect_rejected 'unsupported tracked object'
printf '%s\n' 'Snapshot content, mode, extras, symlink and signing-copy controls passed.'
