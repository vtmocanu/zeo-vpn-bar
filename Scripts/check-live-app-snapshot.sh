#!/bin/bash
# Attest source bytes against Git objects, not archive attributes or a label.
set -euo pipefail
temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-snapshot.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
fail() { printf 'live snapshot failed: %s\n' "$1" >&2; exit 1; }

validate_signing() {
    local file="$1" line stripped count=0
    [[ -f "$file" && ! -L "$file" && ! -L "$(dirname "$file")" ]] || fail 'signing copy is not a regular file'
    while IFS= read -r line || [[ -n "$line" ]]; do
        stripped="${line%%//*}"
        [[ "$stripped" =~ ^[[:space:]]*$ ]] && continue
        [[ "$stripped" =~ ^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*[A-Z0-9]{10}[[:space:]]*$ ]] \
            || fail 'invalid local signing grammar'
        count=$((count + 1))
    done <"$file"
    [[ "$count" -eq 1 ]] || fail 'invalid local signing grammar'
}

check_tree() {
    local repo="$1" sha="$2" tree="$3" entry header path mode kind oid actual parent found relative
    [[ -d "$tree" && ! -L "$tree" ]] || fail 'source root is not a directory'
    git -C "$repo" ls-tree -r -z "$sha" >"$temporary/manifest" || fail 'could not read reviewed tree'
    : >"$temporary/expected"
    while IFS= read -r -d '' entry; do
        header="${entry%%$'\t'*}"; path="${entry#*$'\t'}"
        read -r mode kind oid <<<"$header"
        # This repository tracks no symlinks/submodules. Reject them rather
        # than silently adding a new path-following trust surface.
        [[ "$kind" == blob && ( "$mode" == 100644 || "$mode" == 100755 ) ]] || fail 'unsupported tracked object'
        case "$path" in /*|*$'\n'*|*$'\r'*|*$'\t'*|.build/*|.swiftpm/*|.deps/*|Configurations/LocalSigning.xcconfig) fail 'unsafe tracked path' ;; esac
        [[ "/$path/" != *'/../'* && "/$path/" != *'/.git/'* ]] || fail 'unsafe tracked path'
        parent="$tree/$path"
        while [[ "$parent" != "$tree" ]]; do
            [[ ! -L "$parent" ]] || fail 'tracked path is a symlink'
            parent="${parent%/*}"
        done
        [[ -f "$tree/$path" ]] || fail 'tracked file is missing'
        if [[ "$mode" == 100755 ]]; then
            [[ -x "$tree/$path" ]] || fail 'tracked file mode differs'
        else
            [[ ! -x "$tree/$path" ]] || fail 'tracked file mode differs'
        fi
        actual="$(git -C "$repo" hash-object --no-filters --stdin <"$tree/$path")" || fail 'could not hash tracked file'
        [[ "$actual" == "$oid" ]] || fail 'tracked file differs'
        printf '%s\n' "$path" >>"$temporary/expected"
        parent="$path"
        while [[ "$parent" == */* ]]; do
            parent="${parent%/*}"
            printf '%s\n' "$parent" >>"$temporary/expected"
        done
    done <"$temporary/manifest"
    if [[ -e "$tree/Configurations/LocalSigning.xcconfig" || -L "$tree/Configurations/LocalSigning.xcconfig" ]]; then
        validate_signing "$tree/Configurations/LocalSigning.xcconfig"
        printf '%s\n' Configurations/LocalSigning.xcconfig >>"$temporary/expected"
    fi
    for path in .build .swiftpm .deps; do
        [[ ! -L "$tree/$path" ]] || fail 'build-output directory is a symlink'
        [[ ! -e "$tree/$path" || -d "$tree/$path" ]] || fail 'build-output path is not a directory'
    done
    # xcodebuild creates this exact directory chain inside the project bundle.
    # Only the directories themselves are allowed: any file, symlink or other
    # directory inside them remains an unexpected source entry.
    for path in \
        ZeoVPNBar.xcodeproj/project.xcworkspace \
        ZeoVPNBar.xcodeproj/project.xcworkspace/xcshareddata \
        ZeoVPNBar.xcodeproj/project.xcworkspace/xcshareddata/swiftpm \
        ZeoVPNBar.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/configuration; do
        [[ ! -L "$tree/$path" ]] || fail 'generated project directory is a symlink'
        [[ -e "$tree/$path" ]] || continue
        [[ -d "$tree/$path" ]] || fail 'generated project path is not a directory'
        printf '%s\n' "$path" >>"$temporary/expected"
    done
    # Relative patterns keep literal glob characters in the root pathname out
    # of find's pattern language.
    (cd "$tree" && find . \( -path './.build' -o -path './.swiftpm' -o -path './.deps' \) -prune -o -print0) >"$temporary/actual-entries" \
        || fail 'could not enumerate source tree'
    : >"$temporary/actual"
    while IFS= read -r -d '' found; do
        [[ "$found" != . ]] || continue
        relative="${found#./}"
        case "$relative" in *$'\n'*|*$'\r'*|*$'\t'*) fail 'unexpected source path' ;; esac
        printf '%s\n' "$relative" >>"$temporary/actual"
    done <"$temporary/actual-entries"
    LC_ALL=C sort -u "$temporary/expected" >"$temporary/expected-sorted"
    LC_ALL=C sort -u "$temporary/actual" >"$temporary/actual-sorted"
    cmp -s "$temporary/expected-sorted" "$temporary/actual-sorted" || fail 'unexpected source entry'
}

case "${1:-}" in
    --tree) [[ "$#" -eq 4 ]] || fail 'tree check requires repo, SHA and directory'; check_tree "$2" "$3" "$4" ;;
    --copy-signing)
        [[ "$#" -eq 3 ]] || fail 'signing copy requires source and destination'
        [[ ! -L "$(dirname "$2")" && ! -L "$(dirname "$3")" ]] || fail 'signing directory is a symlink'
        [[ ! -e "$3" && ! -L "$3" ]] || fail 'signing destination already exists'
        cp -P "$2" "$3" || fail 'could not copy local signing'
        validate_signing "$3"
        chmod 600 "$3"
        ;;
    --seal)
        [[ "$#" -eq 3 ]] || fail 'seal requires app and signing copy'
        validate_signing "$3"
        shasum -a 256 "$3" | awk '{print "signing " $1}'
        app="$2"
        for role in app helper runner; do
            case "$role" in
                app) binary="$app/Contents/MacOS/ZeoVPNBar" ;;
                helper) binary="$app/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper" ;;
                runner) binary="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner" ;;
            esac
            for arch in arm64 x86_64; do
                details="$(codesign -d --verbose=4 --arch "$arch" "$binary" 2>&1)" || fail 'could not inspect artifact hash'
                hash="$(awk -F= '$1 == "CDHash" {print $2}' <<<"$details")"
                [[ "$hash" =~ ^[0-9a-f]{40}$ ]] || fail 'artifact code-directory hash is missing or malformed'
                printf '%s %s %s\n' "$role" "$arch" "$hash"
            done
        done
        ;;
    *) fail 'unknown snapshot operation' ;;
esac
