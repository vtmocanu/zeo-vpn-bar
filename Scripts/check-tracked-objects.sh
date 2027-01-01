#!/bin/bash
# The signed live build refuses a commit that tracks a symbolic link or a
# submodule (check-live-app-snapshot.sh), but it only runs after a merge. This
# finds one in the staged index, before that. Files that several targets need
# are therefore kept as copies, and each copy must equal its original.
set -euo pipefail

root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
fail() { printf 'check-tracked-objects: %s\n' "$1" >&2; exit 1; }

manifest="$(mktemp "${TMPDIR:-/tmp}/zeo-tracked.XXXXXX")"
trap 'rm -f "$manifest"' EXIT
git -C "$root" ls-files -s -z >"$manifest" || fail 'could not read the index'
[[ -s "$manifest" ]] || fail 'the index is empty'

bad=0
while IFS= read -r -d '' entry; do
    read -r mode _ stage <<<"${entry%%$'\t'*}"
    path="${entry#*$'\t'}"
    if [[ "$stage" != 0 ]]; then
        printf 'not merged: %s\n' "$path" >&2; bad=1
    elif [[ "$mode" != 100644 && "$mode" != 100755 ]]; then
        printf 'a link or submodule (%s), the signed build refuses it: %s\n' "$mode" "$path" >&2; bad=1
    fi
done <"$manifest"

object() { git -C "$root" rev-parse --verify --quiet ":$1" || fail "missing in the index: $1"; }
same() {
    local original="$1" expected copy actual; shift
    expected="$(object "$original")"
    for copy in "$@"; do
        actual="$(object "$copy")"
        [[ "$actual" == "$expected" ]] || { printf 'differs from %s: %s\n' "$original" "$copy" >&2; bad=1; }
    done
}
same Tests/LiveFixtureGatewayTests/OffCooperativePool.swift \
    Tests/{OpenVPNChannelTests,OpenVPNEngineTests,ProfileStoreTests,VPNRuntimeTests,ZeoVPNBarUITests}/OffCooperativePool.swift

[[ "$bad" -eq 0 ]] || fail 'see the lines above'
printf 'Only regular files are tracked, and the copies equal their originals.\n'
