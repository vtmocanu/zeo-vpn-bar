#!/bin/bash
# Controls for check-tracked-objects.sh in a repository made for this.
set -euo pipefail

checker="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-tracked-objects.sh"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-tracked-test.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
repo="$temporary/repo"
originals=(Tests/LiveFixtureGatewayTests/OffCooperativePool.swift)
copies=(Tests/{OpenVPNChannelTests,OpenVPNEngineTests,ProfileStoreTests,VPNRuntimeTests,ZeoVPNBarUITests}/OffCooperativePool.swift)

fresh() {
    rm -rf "$repo"; git init -q "$repo"
    local path
    for path in "${originals[@]}" "${copies[@]}"; do
        mkdir -p "$repo/$(dirname "$path")"; printf '%s\n' "${path##*/}" >"$repo/$path"
    done
    git -C "$repo" add -A
}
expect() { # wanted exit code, text
    local code=0
    "$checker" "$repo" >"$temporary/log" 2>&1 || code=$?
    [[ "$code" -eq "$1" ]] && grep -qF -- "$2" "$temporary/log" && return
    printf 'wanted %s with "%s", got %s:\n' "$1" "$2" "$code" >&2; cat "$temporary/log" >&2; exit 1
}

fresh; expect 0 'Only regular files are tracked'
ln -s nowhere "$repo/a link"; expect 0 'Only regular files are tracked'
git -C "$repo" add -A; expect 1 '(120000), the signed build refuses it: a link'
fresh; git -C "$repo" update-index --add --cacheinfo "160000,$(printf '1%.0s' {1..40}),module"; expect 1 '(160000), the signed build refuses it: module'
for path in "${copies[@]}"; do
    fresh; printf 'other\n' >>"$repo/$path"; git -C "$repo" add -A; expect 1 ": $path"
    fresh; git -C "$repo" rm -q --cached "$path"; expect 1 "missing in the index: $path"
done
rm -rf "$repo"; git init -q "$repo"; expect 1 'the index is empty'
rm -rf "$repo"; mkdir "$repo"; GIT_CEILING_DIRECTORIES="$temporary" expect 1 'could not read the index'
printf 'Link, submodule, changed copy, missing copy and empty index controls passed.\n'
