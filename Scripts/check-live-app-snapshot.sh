#!/bin/bash
# Attest source bytes against Git objects, not archive attributes or a label.
set -euo pipefail
temporary="$(mktemp -d "${TMPDIR:-/tmp}/zeo-snapshot.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
fail() { printf 'live snapshot failed: %s\n' "$1" >&2; exit 1; }

validate_signing() {
    local file="$1" line stripped team_count=0 profile_count=0 identifier_count=0
    signing_team=''; signing_profile=''; signing_identifier=''
    [[ -f "$file" && ! -L "$file" && ! -L "$(dirname "$file")" ]] || fail 'signing copy is not a regular file'
    while IFS= read -r line || [[ -n "$line" ]]; do
        stripped="${line%%//*}"
        [[ "$stripped" =~ ^[[:space:]]*$ ]] && continue
        if [[ "$stripped" =~ ^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*([A-Z0-9]{10})[[:space:]]*$ ]]; then
            signing_team="${BASH_REMATCH[1]}"; team_count=$((team_count + 1))
        elif [[ "$stripped" =~ ^[[:space:]]*ZEO_APP_PROVISIONING_PROFILE[[:space:]]*=[[:space:]]*([A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12})[[:space:]]*$ ]]; then
            signing_profile="${BASH_REMATCH[1]}"; profile_count=$((profile_count + 1))
        elif [[ "$stripped" =~ ^[[:space:]]*ZEO_APP_BUNDLE_IDENTIFIER[[:space:]]*=[[:space:]]*([^[:space:]]+)[[:space:]]*$ ]]; then
            signing_identifier="${BASH_REMATCH[1]}"; identifier_count=$((identifier_count + 1))
        else
            fail 'invalid local signing grammar'
        fi
    done <"$file"
    [[ "$team_count" -eq 1 && "$profile_count" -eq 1 && "$identifier_count" -le 1 ]] \
        || fail 'invalid local signing grammar'
    if [[ "$identifier_count" -eq 1 ]]; then
        source "$(dirname "${BASH_SOURCE[0]}")/app-integration-provisioning.sh"
        check_app_identifier "$signing_identifier"
    fi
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
    --check-signing) [[ "$#" -eq 2 ]] || fail 'signing check requires file'; validate_signing "$2" ;;
    # Prints the validated team and profile UUID, one per line.
    --signing-values) [[ "$#" -eq 2 ]] || fail 'signing values require file'; validate_signing "$2"; printf '%s\n%s\n' "$signing_team" "$signing_profile" ;;
    # Prints the app identifier the file names, or nothing for the project's own.
    --app-identifier) [[ "$#" -eq 2 ]] || fail 'app identifier requires file'; validate_signing "$2"; printf '%s' "$signing_identifier" ;;
    --copy-profile)
        [[ "$#" -eq 3 ]] || fail 'profile copy requires signing config and destination'
        validate_signing "$2"
        source "$(dirname "${BASH_SOURCE[0]}")/app-integration-provisioning.sh"
        [[ -z "$signing_identifier" ]] || select_app_identifier "$signing_identifier"
        app_profile_cache_path "$signing_profile"
        [[ ! -e "$3" && ! -L "$3" && ! -L "$(dirname "$3")" ]] || fail 'profile destination is unsafe'
        cp -P "$app_profile_cached" "$3" || fail 'could not freeze app provisioning profile'
        [[ -f "$3" && ! -L "$3" ]] || fail 'profile copy is not a regular file'
        chmod 600 "$3"
        check_app_profile "$3" "$signing_team" "$signing_profile" "$temporary"
        cmp -s "$app_profile_cached" "$3" || fail 'cached app provisioning changed during copy'
        ;;
    --tree) [[ "$#" -eq 4 ]] || fail 'tree check requires repo, SHA and directory'; check_tree "$2" "$3" "$4" ;;
    # The same check on a fresh copy of the last commit, so that the gate finds what would stop a signed build.
    --commit)
        [[ "$#" -eq 2 ]] || fail 'commit check requires repo'
        mkdir "$temporary/commit"
        git -C "$2" archive --format=tar HEAD | tar -x -C "$temporary/commit" || fail 'could not copy the commit'
        check_tree "$2" "$(git -C "$2" rev-parse HEAD)" "$temporary/commit"
        printf 'The signed live build takes the tree of this commit.\n'
        ;;
    --copy-signing)
        [[ "$#" -eq 3 ]] || fail 'signing copy requires source and destination'
        [[ ! -L "$(dirname "$2")" && ! -L "$(dirname "$3")" ]] || fail 'signing directory is a symlink'
        [[ ! -e "$3" && ! -L "$3" ]] || fail 'signing destination already exists'
        cp -P "$2" "$3" || fail 'could not copy local signing'
        validate_signing "$3"
        chmod 600 "$3"
        ;;
    --seal)
        [[ "$#" -eq 6 ]] || fail 'seal requires app, signing copy, frozen profile, build mode and build log'
        roles=(app helper runner)
        case "$5" in
            normal | route-slice) ;;
            openvpn | openvpn-proof) roles+=(openvpn-runner) ;;
            *) fail 'seal build mode is invalid' ;;
        esac
        [[ -f "$6" && ! -L "$6" ]] || fail 'build log is missing or unsafe'
        # The mode and the compiler log the verifier read are bound into the receipt.
        printf 'mode %s\n' "$5"
        shasum -a 256 "$6" | awk '{print "build-log " $1}'
        validate_signing "$3"
        shasum -a 256 "$3" | awk '{print "signing " $1}'
        app="$2"
        [[ -f "$4" && ! -L "$4" && ! -L "$(dirname "$4")" ]] || fail 'frozen app profile is missing or unsafe'
        embedded="$app/Contents/embedded.provisionprofile"
        [[ -f "$embedded" && ! -L "$embedded" ]] || fail 'embedded app profile is missing or unsafe'
        cmp -s "$4" "$embedded" || fail 'embedded app profile differs from frozen selected profile'
        shasum -a 256 "$4" | awk '{print "profile " $1}'
        shasum -a 256 "$embedded" | awk '{print "embedded-profile " $1}'
        for role in "${roles[@]}"; do
            case "$role" in
                app) binary="$app/Contents/MacOS/ZeoVPNBar" ;;
                helper) binary="$app/Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper" ;;
                runner) binary="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner" ;;
                openvpn-runner) binary="$app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner" ;;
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
