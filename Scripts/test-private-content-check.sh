#!/bin/bash
# Self-test for Scripts/check-private-content.sh. Every pattern here is a fake
# literal written to a temporary pattern file; no real pattern list is read.
#
# Covers: a missing, empty, comment-only, unreadable, or in-repository pattern
# file fails closed, including one reached through a symlink or a hard link;
# a non-ASCII pattern without a UTF-8 locale fails closed; a clean repository
# passes; literals planted in a committed-then-deleted file, a commit message,
# a message on a branch HEAD cannot reach, an author identity, a committer
# identity, a merge resolution, a file whose name holds control characters,
# and a non-ASCII literal in its other case are each found at the right SHA,
# including with one commit per git grep batch; so are one in the target of a
# link and one in a message that the repository's settings would convert; a
# missing or damaged file fails the check by its name, and an unfinished merge
# fails it, too; the output never contains a
# matched literal or a control character; and a scan whose git grep or
# message search silently matches nothing, or that stops ignoring case,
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

# Non-ASCII case folding needs a UTF-8 locale; the scanner refuses to run a
# non-ASCII pattern without one, which one test below checks.
utf8_locale=''
for candidate in C.UTF-8 en_US.UTF-8; do
    if [ "$(LC_ALL="$candidate" locale charmap 2>/dev/null)" = UTF-8 ]; then
        utf8_locale="$candidate"
        break
    fi
done
[ -n "$utf8_locale" ] || fail 'no UTF-8 locale is available'
export LC_ALL="$utf8_locale"

# The non-ASCII literal is built from escapes so this file stays ASCII:
# lowercase a-umlaut in the pattern, uppercase A-umlaut in the fixture.
non_ascii_lower="$(printf 'zq-pl\303\244nted-\303\244rger')"
non_ascii_upper="$(printf 'ZQ-PL\303\204NTED-\303\204RGER')"
literals=(zq-planted-alpha zq-planted-bravo zq-planted-charlie zq-planted-delta zq-planted-echo
    zq-planted-foxtrot "$non_ascii_lower" zq-planted-golf)
patterns="$temp_dir/patterns.txt"
{
    printf '# fake literals for the self-test\n\n'
    printf '%s\n' "${literals[@]}"
} >"$patterns"
# Each scan plants every literal of its list first, which takes most of the
# time. One literal is enough where the case does not depend on the list.
short_list="$temp_dir/short-list.txt"
printf '%s\n' "${literals[0]}" >"$short_list"
# Every form the output must never contain, the other case included.
printf '%s\n' "${literals[@]}" "$non_ascii_upper" >"$temp_dir/forbidden.txt"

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

# Runs the scanner; sets status and leaves its output in $temp_dir/out. git's
# matcher checks for leaks because it folds non-ASCII case where BSD grep
# does not.
run_scan() {
    local rc=0
    status=0
    "$@" >"$temp_dir/out" 2>&1 || status=$?
    git -C "$temp_dir" grep --no-index -q -i -F -f forbidden.txt -- out || rc=$?
    case "$rc" in
        0) fail 'the scanner printed a matched literal' ;;
        1) ;;
        *) fail "the leak check could not run (exit $rc)" ;;
    esac
    if LC_ALL=C grep -q "$(printf '[\001-\011\013-\037\177]')" "$temp_dir/out"; then
        fail 'the scanner printed a control character'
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
# A relative symlink chain outside the repository that ends inside it.
mkdir "$temp_dir/links"
ln -s ../clean/patterns.txt "$temp_dir/links/inner.txt"
ln -s links/inner.txt "$temp_dir/outer.txt"
expect_closed 'symlinked pattern file inside the repository' 'outside the scanned repository' \
    env ZEOVPN_PRIVATE_PATTERNS="$temp_dir/outer.txt" "$scanner" "$fixture"
# A hard link outside the repository to the same file inside it.
ln "$fixture/patterns.txt" "$temp_dir/hard-link.txt"
expect_closed 'hard-linked pattern file' 'hard links' \
    env ZEOVPN_PRIVATE_PATTERNS="$temp_dir/hard-link.txt" "$scanner" "$fixture"
rm "$temp_dir/hard-link.txt"
rm "$fixture/patterns.txt"
expect_closed 'zero batch size' 'positive integer' \
    env ZEOVPN_PRIVATE_PATTERNS="$patterns" ZEOVPN_PRIVATE_SCAN_BATCH=0 "$scanner" "$fixture"
expect_closed 'non-ASCII pattern without a UTF-8 locale' 'not UTF-8' \
    env LC_ALL=C ZEOVPN_PRIVATE_PATTERNS="$patterns" "$scanner" "$fixture"

run_scan env ZEOVPN_PRIVATE_PATTERNS="$patterns" "$scanner" "$fixture"
[ "$status" -eq 0 ] || fail "clean repository: expected exit 0, got $status"
grep -q -F -e 'private content check passed: 8 pattern(s), 2 commit(s)' -- "$temp_dir/out" \
    || fail 'clean repository: missing the pass summary'
# A symlink kept outside the repository to a list outside it is accepted.
ln -s "$short_list" "$temp_dir/link-outside.txt"
run_scan env ZEOVPN_PRIVATE_PATTERNS="$temp_dir/link-outside.txt" "$scanner" "$fixture"
[ "$status" -eq 0 ] || fail "symlinked pattern file outside the repository: expected exit 0, got $status"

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

# The other case of a non-ASCII literal.
commit_file accented.txt "value $non_ascii_upper" 'Add an accented value'
sha_non_ascii="$(fx rev-parse HEAD)"
fx rm -q -- accented.txt
fx commit -q -m 'Remove the accented value'

# A file name with an escape sequence and a newline that would forge a line.
forged_name="$(printf 'evil\033[2K\nforged.txt')"
printf 'zq-planted-golf\n' >"$fixture/$forged_name"
fx add -- "$forged_name"
fx commit -q -m 'Add an oddly named file'
sha_forged="$(fx rev-parse HEAD)"
fx rm -q -- "$forged_name"
fx commit -q -m 'Remove the oddly named file'

# A message on a branch that HEAD cannot reach.
fx checkout -q -b parked
fx commit -q --allow-empty -m 'Parked work on zq-planted-foxtrot'
sha_parked="$(fx rev-parse HEAD)"
fx checkout -q main
fx merge-base --is-ancestor "$sha_parked" HEAD && fail 'the parked commit is reachable from HEAD'

for batch in 100 1; do
    run_scan env ZEOVPN_PRIVATE_PATTERNS="$patterns" ZEOVPN_PRIVATE_SCAN_BATCH="$batch" "$scanner" "$fixture"
    [ "$status" -eq 1 ] || fail "planted repository (batch $batch): expected exit 1, got $status"
    expect_line "pattern 1: tree $sha_deleted:secret.txt:2"
    expect_line "pattern 2: message $sha_message"
    expect_line "pattern 3: author $sha_author"
    expect_line "pattern 4: tree $sha_merge:merged.txt:1"
    expect_line "pattern 5: committer $sha_committer"
    expect_line "pattern 6: message $sha_parked"
    expect_line "pattern 7: tree $sha_non_ascii:accented.txt:1"
    expect_line "pattern 8: tree $sha_forged:evil?[2K?forged.txt:1"
    grep -q -F -e 'pattern 3: committer' -- "$temp_dir/out" \
        && fail 'an author-only literal was reported as a committer'
    [ "$(grep -c '^pattern ' "$temp_dir/out")" -eq 8 ] \
        || fail "planted repository (batch $batch): expected exactly 8 findings"
done

# What git grep leaves out or cannot do: a link's target in a commit that a
# later one undoes, and a message that the repository's own setting would
# convert before the search.
fixture="$temp_dir/left-out"
mkdir "$fixture"
fx init -q
commit_file README.md 'An example project.' 'Add readme'
commit_file notes.txt 'Nothing private here.' 'Add notes'
clean_commit="$(fx rev-parse HEAD)"
fx checkout -q -b linked
ln -s 'target-zq-planted-echo' "$fixture/link"
fx add -- link
fx commit -q -m 'Add a link'
sha_link="$(fx rev-parse HEAD)"
fx rm -q -- link
fx commit -q -m "Remove it, $non_ascii_lower"
sha_converted="$(fx rev-parse HEAD)"
fx config i18n.logOutputEncoding ISO-8859-1

expect_left_out() {
    run_scan env ZEOVPN_PRIVATE_PATTERNS="$patterns" "$scanner" "$@" "$fixture"
    [ "$status" -eq 1 ] || fail "link and setting ($*): expected exit 1, got $status"
    expect_line "pattern 5: link $sha_link"
    expect_line "pattern 7: message $sha_converted"
    [ "$(grep -c '^pattern ' "$temp_dir/out")" -eq 2 ] || fail "link and setting ($*): expected exactly 2 findings"
}
expect_left_out

# A file that git cannot read counts for git grep as one without a match.
unread="$temp_dir/unread"
mkdir "$temp_dir/packs"
fx clone -q --no-local --single-branch --branch main "$fixture" "$unread"
mv "$unread"/.git/objects/pack/* "$temp_dir/packs/"
for pack in "$temp_dir"/packs/*.pack; do
    git -C "$unread" unpack-objects -q <"$pack"
done
object_file() {
    local object
    object="$(git -C "$unread" rev-parse "$1")"
    printf '%s/.git/objects/%s/%s' "$unread" "${object:0:2}" "${object:2}"
}
expect_unread() {
    local label="$1" place="$2"
    shift 2
    expect_closed "$label" "git could not read the file notes.txt in $place" \
        env ZEOVPN_PRIVATE_PATTERNS="$short_list" "$scanner" "$@" "$unread"
}
notes_object="$(object_file HEAD:notes.txt)"
mv "$notes_object" "$temp_dir/notes-object"
expect_unread 'missing file' "commit $clean_commit"
printf 'damaged' >"$notes_object"
expect_unread 'damaged file' "commit $clean_commit"
rm "$notes_object"
mv "$temp_dir/notes-object" "$notes_object"
# A file name that looks like a link's record after a newline is only a name.
fx checkout -q -b odd-name main
odd_name="$(printf 'odd\n120000 blob 0123456789012345678901234567890123456789\tname')"
printf 'harmless\n' >"$fixture/$odd_name"
fx add -- "$odd_name"
fx commit -q -m 'Add an oddly named file'
expect_left_out
fx checkout -q linked
fx branch -q -D odd-name
# git grep leaves the staged files of an unfinished merge out.
{
    printf '100644 %s 2\tconflict.txt\n' "$(printf 'zq-planted-golf\n' | git -C "$unread" hash-object -w --stdin)"
    printf '100644 %s 3\tconflict.txt\n' "$(printf 'harmless\n' | git -C "$unread" hash-object -w --stdin)"
} | git -C "$unread" update-index --index-info
expect_closed 'unfinished merge' 'unfinished merge' \
    env ZEOVPN_PRIVATE_PATTERNS="$short_list" "$scanner" "$unread"
git -C "$unread" reset -q --hard
# The same as above for a file that is only staged.
printf 'staged only\n' >"$unread/notes.txt"
git -C "$unread" add -- notes.txt
staged_object="$(object_file :notes.txt)"
mv "$staged_object" "$temp_dir/staged-object"
expect_unread 'missing staged file' 'the index'
mv "$temp_dir/staged-object" "$staged_object"
git -C "$unread" reset -q --hard
# A file named like another file's object is not taken for that file.
hash_name="$(git -C "$unread" rev-parse HEAD:README.md).txt"
printf 'named like an object\n' >"$unread/$hash_name"
git -C "$unread" add -- "$hash_name"
staged_object="$(object_file ":$hash_name")"
rm -f "$staged_object"
expect_closed 'missing file named like an object' "git could not read the file $hash_name in the index" \
    env ZEOVPN_PRIVATE_PATTERNS="$short_list" "$scanner" "$unread"
git -C "$unread" reset -q --hard

# A scan that silently matches nothing must fail its control, never pass.
real_git="$(command -v git)"
mkdir "$temp_dir/grep-shim" "$temp_dir/message-shim" "$temp_dir/case-shim"
cat >"$temp_dir/grep-shim/git" <<EOF
#!/bin/bash
for arg in "\$@"; do
    [ "\$arg" = grep ] && exit 1
done
exec "$real_git" "\$@"
EOF
cat >"$temp_dir/message-shim/git" <<EOF
#!/bin/bash
for arg in "\$@"; do
    case "\$arg" in --grep=*) exit 0 ;; esac
done
exec "$real_git" "\$@"
EOF
# Drops -i, so only the case-swapped plants can notice.
cat >"$temp_dir/case-shim/git" <<EOF
#!/bin/bash
args=()
for arg in "\$@"; do
    [ "\$arg" = -i ] || args+=("\$arg")
done
exec "$real_git" "\${args[@]}"
EOF
chmod +x "$temp_dir/grep-shim/git" "$temp_dir/message-shim/git" "$temp_dir/case-shim/git"

fixture="$temp_dir/clean"
expect_closed 'git grep that matches nothing' 'control: the scan missed' \
    env PATH="$temp_dir/grep-shim:$PATH" ZEOVPN_PRIVATE_PATTERNS="$short_list" "$scanner" "$fixture"
expect_closed 'message search that matches nothing' 'control: the scan missed a planted message' \
    env PATH="$temp_dir/message-shim:$PATH" ZEOVPN_PRIVATE_PATTERNS="$short_list" "$scanner" "$fixture"
expect_closed 'case-sensitive matching' 'control: the scan missed' \
    env PATH="$temp_dir/case-shim:$PATH" ZEOVPN_PRIVATE_PATTERNS="$short_list" "$scanner" "$fixture"

printf 'private content self-test passed\n'
