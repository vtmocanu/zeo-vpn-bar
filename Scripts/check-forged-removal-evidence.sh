#!/bin/bash
# Pins that another module cannot reach the live unregister paths directly:
# `HelperRegistration.unregister(after:health:)` is internal, and the live
# service seam `LiveHelperServiceUnregistering` is not visible outside
# HelperClient. Each forge fixture makes one such call with forged evidence.
#
# It does not prove forged evidence can never reach the live unregister:
# `HelperRemoval.live(client:)` is public, and a client built over a
# caller-written `PrivilegedIPCTransport` compiles from another module. That
# path is confined by the helper-removal source scan (the live factory only in
# the app composition), not by this check.
#
# Each "cannot find" forge has a positive twin that reaches the same symbol
# through `@testable import HelperClient` and must compile, so the forge's
# failure means the symbol is hidden, not renamed. A new public seam under
# another name is outside what these fixtures can see; the helper-removal
# source scan owns that case.
#
# Each fixture in Scripts/forged-removal-fixtures/ is compiled to SIL against
# the package modules built with -DZEOVPN_LIVE_XPC (the only configuration in
# which the live unregister exists). Its first line is its expectation:
#
#   // expect-error: <diagnostic text>   must fail with that text
#   // expect: compiles                  positive control, must compile
#
# A forge fixture passes only when it fails with its expected diagnostic,
# never merely a nonzero exit. The built-in controls show the harness
# rejecting a fixture that compiles, one that fails for another reason, and a
# positive control that does not compile.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixtures="$root/Scripts/forged-removal-fixtures"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-forged-removal.XXXXXX")"
# A separate scratch path, so the live-flag build never replaces the default
# build's products. `task build:live-xpc` builds into it with the same flags.
scratch="$root/.build/live-xpc"

cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'forged removal evidence check failed: %s\n' "$1" >&2
    exit 1
}

(cd "$root" && Scripts/native-swift/swift build --scratch-path "$scratch" -Xswiftc -DZEOVPN_LIVE_XPC >"$temp_dir/build.log" 2>&1) \
    || fail "live-flag build failed: $(grep -F 'error:' "$temp_dir/build.log" | head -3)"
modules="$(cd "$root" && Scripts/native-swift/swift build --scratch-path "$scratch" --show-bin-path)/Modules"
[[ -d "$modules" ]] || fail "no module directory at $modules"

# Compiles `source` to SIL under the live flag; the log is "$temp_dir/<name>.log".
compile() {
    local source="$1" name="$2"
    xcrun swiftc -emit-sil -o /dev/null -diagnostic-style=llvm -D ZEOVPN_LIVE_XPC \
        -I "$modules" "$source" >"$temp_dir/$name.log" 2>&1
}

# Checks one fixture against its first-line expectation. Prints why and
# returns 1 when it does not hold.
check_fixture() {
    local source="$1"
    local name
    local first
    local expected
    name="$(basename "$source" .swift)"
    first="$(head -n 1 "$source")"
    case "$first" in
        '// expect: compiles')
            if ! compile "$source" "$name"; then
                printf '%s: positive control did not compile: %s\n' "$name" "$(grep -F 'error:' "$temp_dir/$name.log" | head -3)"
                return 1
            fi
            ;;
        '// expect-error: '*)
            expected="${first#// expect-error: }"
            if compile "$source" "$name"; then
                printf '%s: forged evidence compiled\n' "$name"
                return 1
            fi
            if ! grep -F -- "$expected" "$temp_dir/$name.log" >/dev/null; then
                printf '%s: failed without "%s": %s\n' "$name" "$expected" "$(grep -F 'error:' "$temp_dir/$name.log" | head -3)"
                return 1
            fi
            ;;
        *)
            printf '%s: first line is not an expectation\n' "$name"
            return 1
            ;;
    esac
}

# Harness controls, on package API that does not change with the removal
# work: each must be reported, or the harness would pass anything.
controls="$temp_dir/controls"
mkdir -p "$controls"
printf '%s\n' '// expect-error: cannot find' 'import HelperClient' 'func probe(_ client: PrivilegedHelperClient) {}' \
    >"$controls/control-compiles.swift"
printf '%s\n' '// expect-error: is inaccessible due to' 'import HelperClient' 'let probe = NoSuchSymbol()' \
    >"$controls/control-wrong-reason.swift"
printf '%s\n' '// expect: compiles' 'import HelperClient' 'let probe = NoSuchSymbol()' \
    >"$controls/control-broken-positive.swift"
for control in "$controls"/*.swift; do
    if check_fixture "$control" >/dev/null; then
        fail "control: $(basename "$control" .swift) was accepted"
    fi
done
printf '%s\n' '// expect-error: cannot find '"'"'NoSuchSymbol'"'"' in scope' 'import HelperClient' 'let probe = NoSuchSymbol()' \
    >"$controls/control-expected.swift"
printf '%s\n' '// expect: compiles' 'import HelperClient' 'func probe(_ client: PrivilegedHelperClient) {}' \
    >"$controls/control-positive.swift"
for control in "$controls/control-expected.swift" "$controls/control-positive.swift"; do
    reason="$(check_fixture "$control")" || fail "control: $reason"
done

# Fixtures.
negatives=0
positives=0
shopt -s nullglob
for source in "$fixtures"/*.swift; do
    reason="$(check_fixture "$source")" || fail "$reason"
    if [[ "$(head -n 1 "$source")" == '// expect: compiles' ]]; then
        positives=$((positives + 1))
    else
        negatives=$((negatives + 1))
    fi
done
shopt -u nullglob
# A run with no forge or no positive control proves nothing.
[[ "$negatives" -ge 1 ]] || fail "no forge fixtures in $fixtures"
[[ "$positives" -ge 1 ]] || fail "no positive-control fixture in $fixtures"

printf 'Forged removal evidence check passed: %d forge fixtures rejected, %d positive controls compiled, harness controls held.\n' \
    "$negatives" "$positives"
