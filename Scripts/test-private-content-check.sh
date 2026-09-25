#!/bin/bash
# Self-test for Scripts/check-private-content.sh. Every pattern here is a fake
# literal written to a temporary pattern file; no real pattern list is read.
#
# Covers: a missing, empty, comment-only, unreadable, or in-repository pattern
# file fails closed; a clean repository passes; literals planted in a
# committed-then-deleted file, a commit message, an author identity, a
# committer identity, and a merge resolution are each found at the right SHA,
# including with one commit per git grep batch; the output never contains a
# matched literal; and a scan whose git grep or grep silently matches nothing
# fails its own control instead of passing.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scanner="$root/Scripts/check-private-content.sh"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-private-content-test.XXXXXX")"

cleanup() {
    chmod -R u+rwx "$temp_dir" 2>/dev/null || true
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'private content self-test failed: %s\n' "$1" >&2
    exit 1
}

literals=(zq-planted-alpha zq-planted-bravo zq-planted-charlie zq-planted-delta zq-planted-echo)
patterns="$temp_dir/patterns.txt"
{
    printf '# fake literals for the self-test\n\n'
    printf '%s\n' "${literals[@]}"
} >"$patterns"

fx() {
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        git -C "$fixture" -c user.name=Fixture -c user.email=fixture@example.invalid \
        -c commit.gpgSign=false -c core.hooksPath=/dev/null -c init.defaultBranch=main "$@"
}

commit_file() {
    printf '%s\n' "$2" >"$fixture/$1"
    fx add -- "$1"
    fx commit -q -m "$3"
}

# Runs the scanner; sets status and leaves its output in $temp_dir/out.
run_scan() {
    status=0
    "$@" >"$temp_dir/out" 2>&1 || status=$?
    if grep -q -i -F -f <(printf '%s\n' "${literals[@]}") -- "$temp_dir/out"; then
        fail "the scanner printed a matched literal"
    fi
}

expect_closed() {
    local label="$1" message="$2"
    shift 2
    run_scan "$@"
    [ "$status" -eq 2 ] || fail "$label: expected exit 2, got $status"
    grep -q -F -e "$message" -- "$temp_dir/out" || fail "$label: expected '$message'"
}

expect_line() {
    grep -q -x -F -e "$1" -- "$temp_dir/out" || fail "missing finding: $1"
}

# Clean fixture: a history that holds none of the literals.
fixture="$temp_dir/clean"
mkdir "$fixture"
fx init -q
commit_file README.md 'An example project.' 'Add readme'
commit_file notes.txt 'Nothing private here.' 'Add notes'

# Fail closed on the pattern file.
expect_closed 'missing pattern file' 'pattern file not found' \
    env ZEOVPN_PRIVATE_PATTERNS="$temp_dir/absent.txt" "$scanner" "$fixture"
: >"$temp_dir/empty.txt"
expect_closed 'empty pattern file' 'has no patterns' \
    env ZEOVPN_PRIVATE_PATTERNS="$temp_dir/empty.txt" "$scanner" "$fixture"
printf '# only a comment\n\n   \n' >"$temp_dir/comments.txt"
expect_closed 'comment-only pattern file' 'has no patterns' \
    env ZEOVPN_PRIVATE_PATTERNS="$temp_dir/comments.txt" "$scanner" "$fixture"
expect_closed 'directory as pattern file' 'not a regular file' \
    env ZEOVPN_PRIVATE_PATTERNS="$temp_dir" "$scanner" "$fixture"
if [ "$(id -u)" -ne 0 ]; then
    cp "$patterns" "$temp_dir/unreadable.txt"
    chmod 000 "$temp_dir/unreadable.txt"
    expect_closed 'unreadable pattern file' 'not readable' \
        env ZEOVPN_PRIVATE_PATTERNS="$temp_dir/unreadable.txt" "$scanner" "$fixture"
fi
cp "$patterns" "$fixture/patterns.txt"
expect_closed 'pattern file inside the repository' 'outside the scanned repository' \
    env ZEOVPN_PRIVATE_PATTERNS="$fixture/patterns.txt" "$scanner" "$fixture"
rm "$fixture/patterns.txt"
expect_closed 'zero batch size' 'positive integer' \
    env ZEOVPN_PRIVATE_PATTERNS="$patterns" ZEOVPN_PRIVATE_SCAN_BATCH=0 "$scanner" "$fixture"

run_scan env ZEOVPN_PRIVATE_PATTERNS="$patterns" "$scanner" "$fixture"
[ "$status" -eq 0 ] || fail "clean repository: expected exit 0, got $status"
grep -q -F -e 'private content check passed: 5 pattern(s), 2 commit(s)' -- "$temp_dir/out" \
    || fail 'clean repository: missing the pass summary'

# Planted fixture: each literal lives in exactly one place, and nowhere in the
# final tree.
fixture="$temp_dir/planted"
mkdir "$fixture"
fx init -q
commit_file README.md 'An example project.' 'Add readme'

commit_file secret.txt "$(printf 'first line\nendpoint ZQ-Planted-ALPHA here')" 'Add a file'
sha_deleted="$(fx rev-parse HEAD)"
fx rm -q -- secret.txt
fx commit -q -m 'Remove the file'

commit_file notes.txt 'Nothing private here.' "$(printf 'Update notes\n\nMentions zq-planted-bravo in the body.')"
sha_message="$(fx rev-parse HEAD)"

printf 'more\n' >>"$fixture/notes.txt"
fx add -- notes.txt
GIT_AUTHOR_NAME='Zq-Planted-Charlie Person' fx commit -q -m 'Extend notes'
sha_author="$(fx rev-parse HEAD)"

printf 'even more\n' >>"$fixture/notes.txt"
fx add -- notes.txt
GIT_COMMITTER_EMAIL='someone@zq-planted-echo.example' fx commit -q -m 'Extend notes again'
sha_committer="$(fx rev-parse HEAD)"

# The literal exists only in the merge commit's resolution of a conflict.
fx checkout -q -b side
commit_file merged.txt 'side version' 'Side change'
fx checkout -q main
commit_file merged.txt 'main version' 'Main change'
fx merge -q side >/dev/null 2>&1 || true
printf 'resolved zq-planted-delta\n' >"$fixture/merged.txt"
fx add -- merged.txt
fx commit -q -m 'Merge side'
sha_merge="$(fx rev-parse HEAD)"
fx rm -q -- merged.txt
fx commit -q -m 'Remove merged file'
fx branch -q -D side

for batch in 100 1; do
    run_scan env ZEOVPN_PRIVATE_PATTERNS="$patterns" ZEOVPN_PRIVATE_SCAN_BATCH="$batch" "$scanner" "$fixture"
    [ "$status" -eq 1 ] || fail "planted repository (batch $batch): expected exit 1, got $status"
    expect_line "pattern 1: tree $sha_deleted:secret.txt:2"
    expect_line "pattern 2: message $sha_message"
    expect_line "pattern 3: author $sha_author"
    expect_line "pattern 4: tree $sha_merge:merged.txt:1"
    expect_line "pattern 5: committer $sha_committer"
    grep -q -F -e 'pattern 3: committer' -- "$temp_dir/out" \
        && fail 'an author-only literal was reported as a committer'
    [ "$(grep -c '^pattern ' "$temp_dir/out")" -eq 5 ] \
        || fail "planted repository (batch $batch): expected exactly 5 findings"
done

# A scan that silently matches nothing must fail its control, never pass.
real_git="$(command -v git)"
mkdir "$temp_dir/git-shim" "$temp_dir/grep-shim"
cat >"$temp_dir/git-shim/git" <<EOF
#!/bin/bash
for arg in "\$@"; do
    [ "\$arg" = grep ] && exit 1
done
exec "$real_git" "\$@"
EOF
printf '#!/bin/bash\nexit 1\n' >"$temp_dir/grep-shim/grep"
chmod +x "$temp_dir/git-shim/git" "$temp_dir/grep-shim/grep"

fixture="$temp_dir/clean"
expect_closed 'git grep that matches nothing' 'control: the scan missed' \
    env PATH="$temp_dir/git-shim:$PATH" ZEOVPN_PRIVATE_PATTERNS="$patterns" "$scanner" "$fixture"
expect_closed 'grep that matches nothing' 'control: the scan missed' \
    env PATH="$temp_dir/grep-shim:$PATH" ZEOVPN_PRIVATE_PATTERNS="$patterns" "$scanner" "$fixture"

printf 'private content self-test passed\n'
