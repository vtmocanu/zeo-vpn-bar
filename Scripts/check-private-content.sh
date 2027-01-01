#!/bin/bash
# Scans a repository's whole history for private literals (organization names,
# hosts, and similar deployment details) listed in a pattern file kept outside
# the repository, so the list itself is never committed.
#
# Pattern file: $ZEOVPN_PRIVATE_PATTERNS, default
# $HOME/.config/zeo-vpn-bar/private-patterns.txt. One literal per line, matched
# as a fixed string ignoring case. Surrounding whitespace is trimmed; blank
# lines and lines starting with # are skipped. A missing, unreadable, or empty
# list fails the check, and so does a list whose resolved location (symlinks
# followed) is inside the scanned repository or that has more than one hard
# link. A non-ASCII literal needs a UTF-8 locale, because case folding
# outside ASCII depends on it; without one the check fails rather than miss
# the literal's other-case forms.
#
# Scanned: file contents, targets of symbolic links and path names in every
# commit reachable from any ref or HEAD, the index, commit messages, author and
# committer identities, ref names, and annotated tags. Messages and identities
# are searched as UTF-8, whatever the repository's own settings say. A file that
# git cannot read fails the check, with the file's name, and so does an index
# with an unfinished merge. All matching goes through git's own fixed-string,
# ignore-case matcher. Findings name the pattern by its index and the location
# by SHA and path:line. The matched text is never printed, a path that itself
# matches a pattern is withheld, and control characters in printed paths are
# replaced with ?.
#
# Before scanning, the script plants every literal in a temporary repository
# (a committed-then-deleted file, a commit message, an identity, a path, a tag,
# a ref, the index, a link's target, a commit reachable only from a branch other than HEAD, and
# a case-swapped copy) and requires the same scan to find each one, so a scan
# that silently matches nothing fails instead of passing. That repository holds
# the real literals while the script runs; it lives in a mktemp -d directory
# (mode 0700) that is removed on exit.
#
# Usage: Scripts/check-private-content.sh [repository]  (default: this one)
# Exit status: 0 clean, 1 findings, 2 the scan could not run or its control
# failed. Local only: CI has no pattern file.
set -Eeuo pipefail
# Any unexpected failure means the scan could not run, never a finding.
trap 'exit 2' ERR

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="${1:-$root}"
pattern_file="${ZEOVPN_PRIVATE_PATTERNS:-$HOME/.config/zeo-vpn-bar/private-patterns.txt}"
# Commits per git grep call. The self-test lowers it to exercise batching.
batch_size="${ZEOVPN_PRIVATE_SCAN_BATCH:-100}"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-private-content.XXXXXX")"

cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'private content check failed: %s\n' "$1" >&2
    exit 2
}

case "$batch_size" in
    '' | *[!0-9]* | 0) fail "ZEOVPN_PRIVATE_SCAN_BATCH must be a positive integer" ;;
esac

[ -e "$pattern_file" ] || fail "pattern file not found: $pattern_file"
[ -f "$pattern_file" ] || fail "pattern file is not a regular file: $pattern_file"
[ -r "$pattern_file" ] || fail "pattern file is not readable: $pattern_file"

target_top="$(git -C "$target" rev-parse --show-toplevel 2>/dev/null)" \
    || fail "not a git work tree: $target"
target_top="$(cd "$target_top" && pwd -P)"

# Follow symlinks to the real file, so a link kept outside the repository
# cannot point back into it.
resolved="$pattern_file"
hops=0
while [ -L "$resolved" ]; do
    hops=$((hops + 1))
    [ "$hops" -le 40 ] || fail "pattern file symlinks do not resolve: $pattern_file"
    link="$(readlink "$resolved")"
    case "$link" in
        /*) resolved="$link" ;;
        *) resolved="$(dirname "$resolved")/$link" ;;
    esac
done
pattern_dir="$(cd "$(dirname "$resolved")" && pwd -P)"
case "$pattern_dir/" in
    "$target_top"/*) fail "pattern file must live outside the scanned repository" ;;
esac
# A hard link has no single location, so a second name could sit inside the
# repository while this one sits outside it. GNU stat first: BSD stat rejects
# -c, while GNU stat accepts -f with a different meaning.
links="$(stat -c %h "$resolved" 2>/dev/null || stat -f %l "$resolved")" \
    || fail "cannot read the link count of the pattern file"
[ "$links" -eq 1 ] || fail "pattern file has $links hard links; keep a single copy outside the repository"

patterns=()
while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    case "$line" in
        '' | '#'*) continue ;;
    esac
    patterns+=("$line")
done <"$pattern_file"
[ "${#patterns[@]}" -gt 0 ] || fail "pattern file has no patterns: $pattern_file"
all_patterns="$temp_dir/all-patterns"
printf '%s\n' "${patterns[@]}" >"$all_patterns"

is_ascii() {
    [ -z "$(printf '%s' "$1" | LC_ALL=C tr -d '\000-\177')" ]
}

non_ascii=0
for literal in "${patterns[@]}"; do
    is_ascii "$literal" || non_ascii=1
done
if [ "$non_ascii" -eq 1 ]; then
    charmap="$(locale charmap 2>/dev/null || true)"
    case "$charmap" in
        UTF-8 | utf8 | UTF8 | utf-8) ;;
        *) fail "a pattern is not ASCII and the locale charmap is '$charmap', not UTF-8; set LC_ALL to a UTF-8 locale" ;;
    esac
    command -v perl >/dev/null 2>&1 || fail "perl is required to build the case control for a non-ASCII pattern"
fi

# Per-repository inputs, rebuilt by prepare for the control and the target.
repo=''
rev_count=0
revs="$temp_dir/revs"
paths="$temp_dir/paths"
path_shas="$temp_dir/path-shas"
log_shas="$temp_dir/log-shas"
authors="$temp_dir/authors"
committers="$temp_dir/committers"
ref_names="$temp_dir/ref-names"
ref_objects="$temp_dir/ref-objects"
ref_types="$temp_dir/ref-types"
tag_lines="$temp_dir/tag-lines"
tag_line_objects="$temp_dir/tag-line-objects"
index_paths="$temp_dir/index-paths"
line_numbers="$temp_dir/line-numbers"
link_places="$temp_dir/link-places"
link_lines="$temp_dir/link-lines"
link_blobs="$temp_dir/link-blobs"
grep_errors="$temp_dir/grep-errors"

g() {
    git -C "$repo" -c core.quotePath=false -c color.ui=never -c i18n.logOutputEncoding=UTF-8 "$@" </dev/null
}

line_count() {
    local count
    count="$(wc -l <"$1")"
    printf '%s' "${count//[[:space:]]/}"
}

# Prints "line:text" for each line of $temp_dir/$1 that contains literal $2,
# using git's matcher, the same one git grep applies to history. Returns 1
# when nothing matches.
search_file() {
    local rc=0
    git -C "$temp_dir" -c color.ui=never grep --no-index -h -a -n -i -F -e "$2" -- "$1" </dev/null || rc=$?
    [ "$rc" -le 1 ] || fail "git grep --no-index failed (exit $rc)"
    return "$rc"
}

# Writes the numbers of the lines in $temp_dir/$1 that contain literal $2 to
# $line_numbers.
match_file() {
    search_file "$1" "$2" >"$temp_dir/matched" || true
    cut -d: -f1 "$temp_dir/matched" >"$line_numbers"
    rm -f "$temp_dir/matched"
}

# Prints the lines of $1 whose numbers match_file recorded.
values_at() {
    [ -s "$line_numbers" ] || return 0
    awk 'NR == FNR { wanted[$1]; next } FNR in wanted' "$line_numbers" "$1"
}

# Sets shown_path to $1, withheld when it matches any pattern, with control
# characters replaced so a crafted file name cannot forge report lines. One
# git grep checks every pattern at once.
show_path() {
    local rc=0
    printf '%s\n' "$1" >"$temp_dir/probe"
    git -C "$temp_dir" -c color.ui=never grep --no-index -q -a -i -F -f "$all_patterns" -- probe </dev/null || rc=$?
    case "$rc" in
        0) shown_path='(path withheld)' ;;
        1) shown_path="$(printf '%s' "$1" | LC_ALL=C tr '\001-\037\177' '?')" ;;
        *) fail "git grep --no-index failed (exit $rc)" ;;
    esac
}

# Sets blob_line_list to the comma-separated numbers of the lines in blob $1
# that contain literal $2.
blob_lines() {
    g cat-file blob "$1" >"$temp_dir/blob" || fail "git cat-file failed"
    match_file blob "$2"
    blob_line_list="$(paste -s -d, - <"$line_numbers")"
}

prepare() {
    repo="$1"
    g rev-list --all >"$revs" || fail "git rev-list failed"
    rev_count="$(line_count "$revs")"
    [ "$rev_count" -gt 0 ] || fail "no commits to scan"

    : >"$paths"
    : >"$path_shas"
    : >"$link_places"
    local rev
    while IFS= read -r rev; do
        g ls-tree -r -z --full-tree --name-only "$rev" >"$temp_dir/tree" || fail "git ls-tree failed"
        tr '\0' '\n' <"$temp_dir/tree" >"$temp_dir/tree-lines"
        cat "$temp_dir/tree-lines" >>"$paths"
        awk -v rev="$rev" '{ print rev }' "$temp_dir/tree-lines" >>"$path_shas"
        g ls-tree -r -z --full-tree "$rev" >"$temp_dir/tree" || fail "git ls-tree failed"
        records_of "$temp_dir/tree" \
            | LC_ALL=C awk -v rev="$rev" '$1 == "120000" && $2 == "blob" { print $3, rev }' >>"$link_places"
    done <"$revs"

    g log --all --no-show-signature --format=%H >"$log_shas" || fail "git log failed"
    g log --all --no-show-signature --format='%an <%ae>' >"$authors" || fail "git log failed"
    g log --all --no-show-signature --format='%cn <%ce>' >"$committers" || fail "git log failed"
    [ "$(line_count "$log_shas")" -eq "$rev_count" ] \
        && [ "$(line_count "$authors")" -eq "$rev_count" ] \
        && [ "$(line_count "$committers")" -eq "$rev_count" ] \
        || fail "git log and git rev-list disagree on the commit count"

    g for-each-ref --format='%(refname)' >"$ref_names" || fail "git for-each-ref failed"
    g for-each-ref --format='%(objectname)' >"$ref_objects" || fail "git for-each-ref failed"
    g for-each-ref --format='%(objecttype) %(objectname)' >"$ref_types" || fail "git for-each-ref failed"
    # Every annotated tag's lines, each beside its tag object, so one search
    # per pattern covers all tags.
    : >"$tag_lines"
    : >"$tag_line_objects"
    local type object
    while IFS=' ' read -r type object; do
        [ "$type" = tag ] || continue
        g cat-file tag "$object" >"$temp_dir/tag" || fail "git cat-file failed"
        cat "$temp_dir/tag" >>"$tag_lines"
        awk -v object="$object" '{ print object }' "$temp_dir/tag" >>"$tag_line_objects"
    done <"$ref_types"
    g ls-files -z >"$temp_dir/index" || fail "git ls-files failed"
    tr '\0' '\n' <"$temp_dir/index" >"$index_paths"
    read_links
}

# Prints git's NUL-separated records in $1 one per line. A newline inside a
# file name becomes the control character 1, so that it cannot start a record.
records_of() {
    LC_ALL=C tr '\000\n' '\n\001' <"$1"
}

# Every symbolic link's target, each line beside its object. link_places says
# which commits, or the index, hold the object.
read_links() {
    local object
    g ls-files -u -z >"$temp_dir/index" || fail "git ls-files failed"
    # git grep leaves the files of an unfinished merge out without a word.
    [ ! -s "$temp_dir/index" ] || fail 'the index has an unfinished merge; finish or abort it first'
    g ls-files -s -z >"$temp_dir/index" || fail "git ls-files failed"
    records_of "$temp_dir/index" \
        | LC_ALL=C awk '$1 == "120000" { print $2, "index" }' >>"$link_places"
    : >"$link_lines"
    : >"$link_blobs"
    cut -d ' ' -f 1 "$link_places" | sort -u >"$temp_dir/link-objects"
    while IFS= read -r object; do
        g cat-file blob "$object" >"$temp_dir/link" || fail "git could not read the target of a link: $object"
        printf '\n' >>"$temp_dir/link"
        cat "$temp_dir/link" >>"$link_lines"
        awk -v object="$object" '{ print object }' "$temp_dir/link" >>"$link_blobs"
    done <"$temp_dir/link-objects"
}

# git grep says on stderr that it could not read a file, and then counts it as
# one without a match, or gives up. Fails with the file's name, which is looked
# up by the object that git names at a fixed place in its own message, never by
# something in a file name. $1 is the pattern's index; the rest are the
# commits that were read, or nothing for the index.
refuse_unread() {
    local index="$1" object commit name
    shift
    [ -s "$grep_errors" ] || return 0
    LC_ALL=C sed -n -E \
        -e "s/^error: .*': unable to read ([0-9a-f]{40,64})\$/\1/p" \
        -e 's/^(error|fatal): loose object ([0-9a-f]{40,64}) \(stored in .*/\2/p' \
        "$grep_errors" | sort -u >"$temp_dir/unread-objects"
    while IFS= read -r object; do
        if [ "$#" -eq 0 ]; then
            g ls-files -s -z >"$temp_dir/tree" || fail "git ls-files failed"
            name="$(object_name 2 "$object")"
            [ -z "$name" ] || fail_unread "$name" 'the index'
        fi
        for commit in "$@"; do
            g ls-tree -r -z --full-tree "$commit" >"$temp_dir/tree" || fail "git ls-tree failed"
            name="$(object_name 3 "$object")"
            [ -z "$name" ] || fail_unread "$name" "commit $commit"
        done
    done <"$temp_dir/unread-objects"
    fail "git grep reported a problem while it read the files, so some may be unread (pattern $index)"
}

# Prints the first path in $temp_dir/tree whose object, in field $1, is $2.
object_name() {
    records_of "$temp_dir/tree" | LC_ALL=C awk -v field="$1" -v object="$2" \
        '$field == object && !found { sub(/^[^\t]*\t/, ""); print; found = 1 }'
}

fail_unread() {
    show_path "$1"
    fail "git could not read the file $shown_path in $2"
}

# git grep over one batch of commits. Revisions come before the closing --, so
# none of them is read as a pathspec.
grep_commits() {
    local index="$1" literal="$2" rc=0 hit
    shift 2
    g grep -l -z -i -F -e "$literal" "$@" -- >"$temp_dir/grep-hits" 2>"$grep_errors" || rc=$?
    refuse_unread "$index" "$@"
    [ "$rc" -le 1 ] || fail "git grep failed (exit $rc) for pattern $index"
    cp "$temp_dir/grep-hits" "$temp_dir/grep-batch"
    while IFS= read -r -d '' hit; do
        show_path "${hit#*:}"
        blob_lines "$hit" "$literal"
        printf 'pattern %s: tree %s:%s:%s\n' "$index" "${hit%%:*}" "$shown_path" "$blob_line_list"
    done <"$temp_dir/grep-batch"
}

scan_trees() {
    local index="$1" literal="$2" rev scanned=0
    local batch=()
    while IFS= read -r rev; do
        batch+=("$rev")
        if [ "${#batch[@]}" -ge "$batch_size" ]; then
            grep_commits "$index" "$literal" "${batch[@]}"
            scanned=$((scanned + ${#batch[@]}))
            batch=()
        fi
    done <"$revs"
    if [ "${#batch[@]}" -gt 0 ]; then
        grep_commits "$index" "$literal" "${batch[@]}"
        scanned=$((scanned + ${#batch[@]}))
    fi
    [ "$scanned" -eq "$rev_count" ] || fail "scanned $scanned of $rev_count commits for pattern $index"
}

scan_pattern() {
    local index="$1" literal="$2" rc=0 hit

    scan_trees "$index" "$literal"

    match_file "$(basename "$paths")" "$literal"
    values_at "$path_shas" | sort -u | awk -v i="$index" '{ print "pattern " i ": path " $0 }'

    match_file "$(basename "$link_lines")" "$literal"
    values_at "$link_blobs" | sort -u >"$temp_dir/link-hits"
    awk -v i="$index" 'FILENAME == ARGV[1] { hit[$1]; next } $1 in hit { print "pattern " i ": link " $2 }' \
        "$temp_dir/link-hits" "$link_places" | sort -u

    g log --all --no-show-signature -F -i --grep="$literal" --format=%H >"$temp_dir/messages" \
        || fail "git log --grep failed for pattern $index"
    awk -v i="$index" '{ print "pattern " i ": message " $0 }' "$temp_dir/messages"

    match_file "$(basename "$authors")" "$literal"
    values_at "$log_shas" | awk -v i="$index" '{ print "pattern " i ": author " $0 }'
    match_file "$(basename "$committers")" "$literal"
    values_at "$log_shas" | awk -v i="$index" '{ print "pattern " i ": committer " $0 }'

    match_file "$(basename "$ref_names")" "$literal"
    values_at "$ref_objects" | awk -v i="$index" '{ print "pattern " i ": ref " $0 }'

    match_file "$(basename "$tag_lines")" "$literal"
    values_at "$tag_line_objects" | sort -u | awk -v i="$index" '{ print "pattern " i ": tag " $0 }'

    g grep --cached -l -z -i -F -e "$literal" -- >"$temp_dir/grep-hits" 2>"$grep_errors" || rc=$?
    refuse_unread "$index"
    [ "$rc" -le 1 ] || fail "git grep --cached failed (exit $rc) for pattern $index"
    cp "$temp_dir/grep-hits" "$temp_dir/grep-batch"
    while IFS= read -r -d '' hit; do
        show_path "$hit"
        blob_lines ":$hit" "$literal"
        printf 'pattern %s: index %s:%s\n' "$index" "$shown_path" "$blob_line_list"
    done <"$temp_dir/grep-batch"

    match_file "$(basename "$index_paths")" "$literal"
    if [ -s "$line_numbers" ]; then
        printf 'pattern %s: index path\n' "$index"
    fi
}

scan_repo() {
    local index=0 literal
    prepare "$1"
    for literal in "${patterns[@]}"; do
        index=$((index + 1))
        scan_pattern "$index" "$literal"
    done
}

# Control: plant each literal where the scan must find it, record the finding
# each plant must produce, and require every one of them.
control="$temp_dir/control"
expected="$temp_dir/expected"

cg() {
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        git -C "$control" -c core.quotePath=false -c user.name=Control -c user.email=control@example.invalid \
        -c commit.gpgSign=false -c tag.gpgSign=false -c core.hooksPath=/dev/null "$@"
}

# Swaps the case of every letter. ASCII needs no locale; anything else goes
# through perl's Unicode case mapping (the locale is UTF-8 by then).
swap_case() {
    if is_ascii "$1"; then
        printf '%s' "$1" | LC_ALL=C tr 'A-Za-z' 'a-zA-Z'
    else
        printf '%s' "$1" | perl -CSD -pe '$_ = join "", map { lc($_) eq $_ ? uc($_) : lc($_) } split //'
    fi
}

# A literal the planted path cannot hold verbatim (an empty, . or .. segment
# would be normalized away) cannot appear in any path either.
plant_path() {
    local path="$1"
    case "$path" in
        *//* | */./* | */../*) return 1 ;;
    esac
    mkdir -p "$(dirname "$control/$path")" 2>/dev/null || return 1
    printf 'placeholder\n' >"$control/$path" 2>/dev/null || return 1
    cg add -- ":(literal)$path" >/dev/null 2>&1 || return 1
    [ "$(cg ls-files -z -- ":(literal)$path" | tr '\0' '\n')" = "$path" ]
}

# Commits file $2 holding "left $3 right" with author, committer, and message
# carrying $3, records the findings they must produce for pattern $1, then
# deletes the file so only history holds it. Sets commit to the planting SHA.
plant_commit() {
    local index="$1" file="$2" text="$3" name="Control $3 end" planted
    mkdir -p "$control/ctl"
    printf 'left %s right\n' "$text" >"$control/$file"
    cg add -- "$file" || fail "control: git add failed"
    GIT_AUTHOR_NAME="$name" GIT_COMMITTER_NAME="$name" \
        cg commit -q -m "control $text" >/dev/null 2>&1 \
        || fail "control: could not commit the plant for pattern $index"
    commit="$(cg rev-parse HEAD)"
    planted="$(cg log -1 --format=%B)"
    [ "$planted" = "control $text" ] || fail "control: git rewrote the planted message for pattern $index"
    show_path "$file"
    printf 'pattern %s: tree %s:%s:1\n' "$index" "$commit" "$shown_path" >>"$expected"
    printf 'pattern %s: message %s\n' "$index" "$commit" >>"$expected"
    # git drops characters an identity cannot hold, such as < and >.
    if [ "$(cg log -1 --format=%an)" = "$name" ]; then
        printf 'pattern %s: author %s\n' "$index" "$commit" >>"$expected"
        printf 'pattern %s: committer %s\n' "$index" "$commit" >>"$expected"
    fi
}

build_control() {
    local index=0 literal swapped commit path path_planted blob tree side
    local index_files=() index_paths_planted=()
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git init -q "$control" \
        || fail "control: git init failed"
    : >"$expected"
    for literal in "${patterns[@]}"; do
        index=$((index + 1))

        path="ctl/path-$index-$literal-end.txt"
        path_planted=0
        if plant_path "$path"; then
            path_planted=1
        fi
        plant_commit "$index" "ctl/content-$index.txt" "$literal"
        if [ "$path_planted" -eq 1 ]; then
            printf 'pattern %s: path %s\n' "$index" "$commit" >>"$expected"
        fi

        cg tag -a "ctl-tag-$index" -m "control $literal" "$commit" >/dev/null 2>&1 \
            || fail "control: could not tag the plant for pattern $index"
        printf 'pattern %s: tag %s\n' "$index" "$(cg rev-parse "refs/tags/ctl-tag-$index")" >>"$expected"

        cg rm -q -- "ctl/content-$index.txt" || fail "control: git rm failed"
        if [ "$path_planted" -eq 1 ]; then
            cg rm -q -- ":(literal)$path" || fail "control: git rm failed"
        fi
        cg commit -q -m "control cleanup" || fail "control: could not commit the cleanup"

        # The other-case form must match too.
        swapped="$(swap_case "$literal")"
        [ -n "$swapped" ] || fail "control: could not swap the case of pattern $index"
        plant_commit "$index" "ctl/swapped-$index.txt" "$swapped"
        cg rm -q -- "ctl/swapped-$index.txt" || fail "control: git rm failed"
        cg commit -q -m "control cleanup" || fail "control: could not commit the cleanup"
        commit="$(cg rev-parse HEAD)"

        # A literal that is not a valid ref name cannot appear in one.
        if cg check-ref-format "refs/heads/ctl-$index-$literal" >/dev/null 2>&1; then
            cg branch "ctl-$index-$literal" "$commit" >/dev/null 2>&1 \
                || fail "control: could not create the ref for pattern $index"
            printf 'pattern %s: ref %s\n' "$index" "$commit" >>"$expected"
        fi

        # A root commit reachable only from its own branch, never from HEAD.
        blob="$(printf 'left %s right\n' "$literal" | cg hash-object -w --stdin)" \
            || fail "control: git hash-object failed"
        tree="$(printf '100644 blob %s\tside-%s.txt\n120000 blob %s\tlink-%s\n' \
            "$blob" "$index" "$blob" "$index" | cg mktree)" \
            || fail "control: git mktree failed"
        side="$(cg commit-tree -m "control $literal" "$tree")" \
            || fail "control: git commit-tree failed"
        cg update-ref "refs/heads/ctl-side-$index" "$side" || fail "control: git update-ref failed"
        cg merge-base --is-ancestor "$side" HEAD && fail "control: the side commit is reachable from HEAD"
        show_path "side-$index.txt"
        printf 'pattern %s: tree %s:%s:1\n' "$index" "$side" "$shown_path" >>"$expected"
        printf 'pattern %s: message %s\n' "$index" "$side" >>"$expected"
        printf 'pattern %s: link %s\n' "$index" "$side" >>"$expected"

        mkdir -p "$control/ctl"
        printf 'left %s right\n' "$literal" >"$control/ctl/index-$index.txt"
        index_files+=("ctl/index-$index.txt")
        show_path "ctl/index-$index.txt"
        printf 'pattern %s: index %s:1\n' "$index" "$shown_path" >>"$expected"
        if [ "$path_planted" -eq 1 ]; then
            printf 'pattern %s: index path\n' "$index" >>"$expected"
            index_paths_planted+=("$path")
        fi
    done

    # Staged last so no control commit contains them.
    cg add -- "${index_files[@]}" || fail "control: git add failed"
    for path in ${index_paths_planted[@]+"${index_paths_planted[@]}"}; do
        plant_path "$path" || fail "control: could not stage a path plant"
    done
}

build_control
scan_repo "$control" >"$temp_dir/control-findings"
# awk, not grep, compares the findings. FILENAME, not NR == FNR, marks the
# first file, which may be empty.
missed="$(awk 'FILENAME == ARGV[1] { found[$0]; next } !($0 in found) { print; exit }' \
    "$temp_dir/control-findings" "$expected")"
if [ -n "$missed" ]; then
    kind="${missed#pattern * }"
    fail "control: the scan missed a planted ${kind%% *} for ${missed%%: *}"
fi
control_checks="$(line_count "$expected")"

scan_repo "$target_top" >"$temp_dir/findings"
if [ -s "$temp_dir/findings" ]; then
    cat "$temp_dir/findings"
    printf 'private content check: %s finding(s); the matched text is not shown\n' \
        "$(line_count "$temp_dir/findings")" >&2
    exit 1
fi
printf 'private content check passed: %s pattern(s), %s commit(s), %s control check(s)\n' \
    "${#patterns[@]}" "$rev_count" "$control_checks"
