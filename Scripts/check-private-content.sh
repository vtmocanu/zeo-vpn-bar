#!/bin/bash
# Scans a repository's whole history for private literals (organization names,
# hosts, and similar deployment details) listed in a pattern file kept outside
# the repository, so the list itself is never committed.
#
# Pattern file: $ZEOVPN_PRIVATE_PATTERNS, default
# $HOME/.config/zeo-vpn-bar/private-patterns.txt. One literal per line, matched
# as a fixed string ignoring case. Surrounding whitespace is trimmed; blank
# lines and lines starting with # are skipped. A missing, unreadable, or empty
# list fails the check, and so does a list stored inside the scanned repository.
#
# Scanned: file contents and path names in every commit reachable from any ref
# or HEAD, the index, commit messages, author and committer identities, ref
# names, and annotated tags. Findings name the pattern by its index and the
# location by SHA and path:line. The matched text is never printed, and a path
# that itself matches a pattern is withheld.
#
# Before scanning, the script plants every literal in a temporary repository
# (a committed-then-deleted file, a commit message, an identity, a path, a tag,
# a ref, and the index) and requires the same scan to find each one, so a scan
# that silently matches nothing fails instead of passing.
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
pattern_dir="$(cd "$(dirname "$pattern_file")" && pwd -P)"
case "$pattern_dir/" in
    "$target_top"/*) fail "pattern file must live outside the scanned repository" ;;
esac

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
index_paths="$temp_dir/index-paths"
line_numbers="$temp_dir/line-numbers"

g() {
    git -C "$repo" -c core.quotePath=false -c color.ui=never "$@" </dev/null
}

line_count() {
    local count
    count="$(wc -l <"$1")"
    printf '%s' "${count//[[:space:]]/}"
}

# Writes the numbers of the lines in $1 that contain literal $2 to $line_numbers.
match_file() {
    local rc=0
    grep -n -i -F -e "$2" -- "$1" >"$temp_dir/matched" || rc=$?
    [ "$rc" -le 1 ] || fail "grep failed (exit $rc)"
    cut -d: -f1 "$temp_dir/matched" >"$line_numbers"
    rm -f "$temp_dir/matched"
}

# Prints the lines of $1 whose numbers match_file recorded.
values_at() {
    [ -s "$line_numbers" ] || return 0
    awk 'NR == FNR { wanted[$1]; next } FNR in wanted' "$line_numbers" "$1"
}

contains() {
    grep -q -i -F -e "$2" <<<"$1"
}

show_path() {
    local literal
    for literal in "${patterns[@]}"; do
        if contains "$1" "$literal"; then
            printf '(path withheld)'
            return
        fi
    done
    printf '%s' "$1"
}

# Comma-separated numbers of the lines in blob $1 that contain literal $2.
blob_lines() {
    { g cat-file blob "$1" | grep -a -n -i -F -e "$2" || true; } | cut -d: -f1 | paste -s -d, -
}

prepare() {
    repo="$1"
    g rev-list --all >"$revs" || fail "git rev-list failed"
    rev_count="$(line_count "$revs")"
    [ "$rev_count" -gt 0 ] || fail "no commits to scan"

    : >"$paths"
    : >"$path_shas"
    local rev
    while IFS= read -r rev; do
        g ls-tree -r -z --full-tree --name-only "$rev" >"$temp_dir/tree" || fail "git ls-tree failed"
        tr '\0' '\n' <"$temp_dir/tree" >"$temp_dir/tree-lines"
        cat "$temp_dir/tree-lines" >>"$paths"
        awk -v rev="$rev" '{ print rev }' "$temp_dir/tree-lines" >>"$path_shas"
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
    g ls-files -z >"$temp_dir/index" || fail "git ls-files failed"
    tr '\0' '\n' <"$temp_dir/index" >"$index_paths"
}

# git grep over one batch of commits. Revisions come before the closing --, so
# none of them is read as a pathspec.
grep_commits() {
    local index="$1" literal="$2" rc=0 hit
    shift 2
    g grep -l -z -i -F -e "$literal" "$@" -- >"$temp_dir/grep-hits" 2>/dev/null || rc=$?
    [ "$rc" -le 1 ] || fail "git grep failed (exit $rc) for pattern $index"
    while IFS= read -r -d '' hit; do
        printf 'pattern %s: tree %s:%s:%s\n' "$index" "${hit%%:*}" \
            "$(show_path "${hit#*:}")" "$(blob_lines "$hit" "$literal")"
    done <"$temp_dir/grep-hits"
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
    local index="$1" literal="$2" rc=0 hit type object

    scan_trees "$index" "$literal"

    match_file "$paths" "$literal"
    values_at "$path_shas" | sort -u | awk -v i="$index" '{ print "pattern " i ": path " $0 }'

    g log --all --no-show-signature -F -i --grep="$literal" --format=%H >"$temp_dir/messages" \
        || fail "git log --grep failed for pattern $index"
    awk -v i="$index" '{ print "pattern " i ": message " $0 }' "$temp_dir/messages"

    match_file "$authors" "$literal"
    values_at "$log_shas" | awk -v i="$index" '{ print "pattern " i ": author " $0 }'
    match_file "$committers" "$literal"
    values_at "$log_shas" | awk -v i="$index" '{ print "pattern " i ": committer " $0 }'

    match_file "$ref_names" "$literal"
    values_at "$ref_objects" | awk -v i="$index" '{ print "pattern " i ": ref " $0 }'

    while IFS=' ' read -r type object; do
        [ "$type" = tag ] || continue
        g cat-file tag "$object" >"$temp_dir/tag" || fail "git cat-file failed"
        match_file "$temp_dir/tag" "$literal"
        if [ -s "$line_numbers" ]; then
            printf 'pattern %s: tag %s\n' "$index" "$object"
        fi
    done <"$ref_types"

    g grep --cached -l -z -i -F -e "$literal" -- >"$temp_dir/grep-hits" 2>/dev/null || rc=$?
    [ "$rc" -le 1 ] || fail "git grep --cached failed (exit $rc) for pattern $index"
    while IFS= read -r -d '' hit; do
        printf 'pattern %s: index %s:%s\n' "$index" "$(show_path "$hit")" "$(blob_lines ":$hit" "$literal")"
    done <"$temp_dir/grep-hits"

    match_file "$index_paths" "$literal"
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
        -c commit.gpgSign=false -c tag.gpgSign=false -c core.hooksPath=/dev/null "$@" </dev/null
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

build_control() {
    local index=0 literal name planted commit path path_planted
    local index_files=() index_paths_planted=()
    git init -q "$control" || fail "control: git init failed"
    : >"$expected"
    for literal in "${patterns[@]}"; do
        index=$((index + 1))
        name="Control $literal end"

        mkdir -p "$control/ctl"
        printf 'left %s right\n' "$literal" >"$control/ctl/content-$index.txt"
        cg add -- "ctl/content-$index.txt" || fail "control: git add failed"
        path="ctl/path-$index-$literal-end.txt"
        path_planted=0
        if plant_path "$path"; then
            path_planted=1
        fi
        GIT_AUTHOR_NAME="$name" GIT_COMMITTER_NAME="$name" \
            cg commit -q -m "control $literal" >/dev/null 2>&1 \
            || fail "control: could not commit the plant for pattern $index"
        commit="$(cg rev-parse HEAD)"
        planted="$(cg log -1 --format=%B)"
        [ "$planted" = "control $literal" ] || fail "control: git rewrote the planted message for pattern $index"

        printf 'pattern %s: tree %s:%s:1\n' "$index" "$commit" "$(show_path "ctl/content-$index.txt")" >>"$expected"
        printf 'pattern %s: message %s\n' "$index" "$commit" >>"$expected"
        # git drops characters an identity cannot hold, such as < and >.
        if [ "$(cg log -1 --format=%an)" = "$name" ]; then
            printf 'pattern %s: author %s\n' "$index" "$commit" >>"$expected"
            printf 'pattern %s: committer %s\n' "$index" "$commit" >>"$expected"
        fi
        if [ "$path_planted" -eq 1 ]; then
            printf 'pattern %s: path %s\n' "$index" "$commit" >>"$expected"
        fi

        cg tag -a "ctl-tag-$index" -m "control $literal" "$commit" >/dev/null 2>&1 \
            || fail "control: could not tag the plant for pattern $index"
        printf 'pattern %s: tag %s\n' "$index" "$(cg rev-parse "refs/tags/ctl-tag-$index")" >>"$expected"

        # Delete the planted files so only history holds them.
        cg rm -q -- "ctl/content-$index.txt" || fail "control: git rm failed"
        if [ "$path_planted" -eq 1 ]; then
            cg rm -q -- ":(literal)$path" || fail "control: git rm failed"
        fi
        cg commit -q -m "control cleanup" || fail "control: could not commit the cleanup"
        commit="$(cg rev-parse HEAD)"

        # A literal that is not a valid ref name cannot appear in one.
        if cg check-ref-format "refs/heads/ctl-$index-$literal" >/dev/null 2>&1; then
            cg branch "ctl-$index-$literal" "$commit" >/dev/null 2>&1 \
                || fail "control: could not create the ref for pattern $index"
            printf 'pattern %s: ref %s\n' "$index" "$commit" >>"$expected"
        fi

        mkdir -p "$control/ctl"
        printf 'left %s right\n' "$literal" >"$control/ctl/index-$index.txt"
        index_files+=("ctl/index-$index.txt")
        printf 'pattern %s: index %s:1\n' "$index" "$(show_path "ctl/index-$index.txt")" >>"$expected"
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
# awk, not grep, compares the findings, so a grep that matches nothing cannot
# also hide its own misses. FILENAME, not NR == FNR, marks the first file,
# which may be empty.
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
