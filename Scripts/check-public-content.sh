#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pattern='(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|100\.(6[4-9]|[78][0-9]|9[0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}|127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|169\.254\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|(fc|fd)[0-9A-Fa-f]{2}:|fe[89ABab][0-9A-Fa-f]:|[A-Za-z0-9-]+\.(corp|internal|lan)([^A-Za-z0-9-]|$))'

# Absolute paths that name a local account or a session: a home directory, the
# same path flattened into a directory name, and agent session temp paths.
local_path_pattern='(/Users/[^/]+/|-Users-[^-/]+-|/private/tmp/claude-)'

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

# Controls: each local-path rule must flag a planted line, and a relative or
# placeholder path must not be flagged.
for planted in \
    'see /Users/someone/src/app for details' \
    'cache at ~/.cache/-Users-someone-src-app/state' \
    'log in /private/tmp/claude-123/session/output.txt'; do
    grep -qE -- "$local_path_pattern" <<<"$planted" \
        || fail "control: the local path rule did not flag: $planted"
done
for lookalike in \
    'build into DerivedData/Build/Products' \
    'config at ~/Library/Application Support/Example' \
    'files under /tmp/example and Users/ in prose'; do
    if grep -qE -- "$local_path_pattern" <<<"$lookalike"; then
        fail "control: the local path rule flagged a lookalike: $lookalike"
    fi
done

# Publication checks inspect the index, not unstaged/new files. Stage the exact
# intended snapshot first. Tests/builds elsewhere in the gate use the worktree.
set +e
git -C "$root" grep --cached --null -n -a -i -E "$pattern" -- . \
    | python3 "$root/Scripts/public-content-addresses.py" "$pattern"
scan_status=("${PIPESTATUS[@]}")
set -e
case "${scan_status[0]}:${scan_status[1]}" in
    0:0 | 1:3) ;;
    0:1) fail 'Unapproved private-looking endpoints or routes were found in the index.' ;;
    *) fail 'The index address scan or record filtering could not run.' ;;
esac

# This script names the patterns and plants matching controls, so it is the
# one file the local-path scan skips.
status=0
git -C "$root" grep --cached -qE -e "$local_path_pattern" -- . ':!Scripts/check-public-content.sh' || status=$?
case "$status" in
    0) fail 'Absolute local account or session paths were found in the index.' ;;
    1) ;;
    *) fail 'The index local-path scan could not run.' ;;
esac
