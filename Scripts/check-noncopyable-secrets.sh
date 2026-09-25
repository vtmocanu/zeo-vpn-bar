#!/bin/bash
# Proves that every move-only secret wrapper stays unprintable and single-use.
#
# 1. Must-not-compile fixtures: for each secret-bearing ~Copyable type, one
#    fixture per forbidden use (String(describing:), interpolation, Mirror,
#    JSONEncoder, double consumption). Each must fail with its expected
#    diagnostic, never merely a nonzero exit. Fixtures are compiled to SIL
#    because move checking runs after type checking: `-typecheck` accepts a
#    double consumption.
# 2. One positive fixture per type that must compile, proving the harness
#    resolves every module and type name.
# 3. A symbol-graph denylist: no production module may declare a diagnostic,
#    reflection, coding, equality, or hashing conformance on these types,
#    including one added from another module. This holds even on a toolchain
#    that lets ~Copyable types adopt those protocols.
#
# Built-in controls show each instrument rejecting a Copyable identifier type
# that does print and encode, so a vacuous pass fails the script.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-noncopyable.XXXXXX")"

cleanup() {
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'noncopyable secret check failed: %s\n' "$1" >&2
    exit 1
}

# Module:Type for every secret-bearing move-only type.
secret_types=(
    VPNCore:SecretBytes
    PrivilegedIPC:LeaseCapability
    PrivilegedIPC:LeaseCreateResult
    PrivilegedIPC:LeaseQueryRequest
    PrivilegedIPC:LeaseRemoveRequest
    CredentialStore:CredentialReadOutcome
    VPNRuntime:AttemptCredentials
    VPNRuntime:LeaseCreateOutcome
)

# Every production module, so a conformance added anywhere is seen.
production_modules=(
    VPNCore
    PrivilegedIPC
    PrivilegedIPCCodec
    ProfileStore
    CredentialStore
    HelperClient
    ZeoVPNHelperCore
    VPNRuntime
    ZeoVPNBarUI
)

denied_protocols=(
    Swift.CustomStringConvertible
    Swift.CustomDebugStringConvertible
    Swift.LosslessStringConvertible
    Swift.TextOutputStreamable
    Swift.CustomReflectable
    Swift.CustomLeafReflectable
    Swift.CustomPlaygroundDisplayConvertible
    Swift.Encodable
    Swift.Decodable
    # Equality and hashing would compare or digest secret bytes outside the
    # owner's control (PRD: the capability is non-Hashable).
    Swift.Equatable
    Swift.Hashable
)

forbidden_uses=(describing interpolation mirror json consume-twice)

(cd "$root" && swift build >/dev/null) || fail 'swift build failed'
modules="$(cd "$root" && swift build --show-bin-path)/Modules"
[[ -d "$modules" ]] || fail "no module directory at $modules"

fixture_body() {
    local use="$1" type="$2"
    case "$use" in
        # Every use goes through a plain local: a borrowing or consuming
        # parameter is never implicitly copied, even of a Copyable type, so a
        # use of the parameter itself would not tell the two apart.
        describing) printf 'func probe(_ value: consuming %s) -> String { let local = value; return String(describing: local) }\n' "$type" ;;
        interpolation) printf 'func probe(_ value: consuming %s) -> String { let local = value; return "\\(local)" }\n' "$type" ;;
        mirror) printf 'func probe(_ value: consuming %s) { let local = value; _ = Mirror(reflecting: local) }\n' "$type" ;;
        json) printf 'func probe(_ value: consuming %s) throws { let local = value; _ = try JSONEncoder().encode(local) }\n' "$type" ;;
        consume-twice)
            printf 'func sink(_ value: consuming %s) {}\n' "$type"
            printf 'func probe(_ value: consuming %s) { let local = value; sink(local); sink(local) }\n' "$type"
            ;;
        allowed)
            printf 'func sink(_ value: consuming %s) {}\n' "$type"
            printf 'func probe(_ value: consuming %s) { sink(value) }\n' "$type"
            ;;
        *) fail "unknown fixture use $use" ;;
    esac
}

expected_diagnostic() {
    local use="$1" type="$2"
    case "$use" in
        describing | interpolation) printf "requires that '%s' conform to 'CustomStringConvertible'" "$type" ;;
        mirror) printf "argument type '%s' does not conform to expected type 'Copyable'" "$type" ;;
        json) printf "requires that '%s' conform to 'Encodable'" "$type" ;;
        consume-twice) printf "'local' consumed more than once" ;;
        *) fail "no expected diagnostic for $use" ;;
    esac
}

# Writes the fixture and compiles it to SIL. Exit status is the compiler's;
# the log is left at "$temp_dir/$name.log".
compile_fixture() {
    local name="$1" module="$2" type="$3" use="$4"
    local source="$temp_dir/$name.swift"
    {
        printf 'import Foundation\nimport %s\n\n' "$module"
        fixture_body "$use" "$type"
    } >"$source"
    xcrun swiftc -emit-sil -o /dev/null -diagnostic-style=llvm -I "$modules" "$source" \
        >"$temp_dir/$name.log" 2>&1
}

# Returns 0 when the fixture failed to compile with the expected diagnostic,
# otherwise prints why and returns 1.
rejected_as_expected() {
    local module="$1" type="$2" use="$3"
    local name="reject-$module-$type-$use"
    local expected
    expected="$(expected_diagnostic "$use" "$type")"
    if compile_fixture "$name" "$module" "$type" "$use"; then
        printf '%s.%s: %s compiled\n' "$module" "$type" "$use"
        return 1
    fi
    if ! grep -F -- "$expected" "$temp_dir/$name.log" >/dev/null; then
        printf '%s.%s: %s failed without "%s":\n' "$module" "$type" "$use" "$expected"
        grep -F 'error:' "$temp_dir/$name.log" || true
        return 1
    fi
    return 0
}

# Prints each denied conformance of `type` found in the graphs in `directory`
# (default: the production graphs). All graphs are read together: a
# conformance declared in another module lands in that module's extension
# graph (`Other@Owner.symbols.json`), which lists the edge but not the type's
# own symbol, so the type's identifier must come from its owner's graph.
denied_conformances() {
    local type="$1"
    local directory="${2:-$temp_dir/graphs}"
    jq -r -s --arg type "$type" --argjson denied "$(printf '%s\n' "${denied_protocols[@]}" | jq -R . | jq -s .)" '
        [.[].symbols[] | select(.pathComponents == [$type]) | .identifier.precise] as $ids
        | .[].relationships[]
        | select(.kind == "conformsTo" and (.source as $s | $ids | index($s)))
        | (.targetFallback // .target)
        | select(. as $t | $denied | index($t))
    ' "$directory"/*.symbols.json | sort -u
}

# Fixtures.
for entry in "${secret_types[@]}"; do
    module="${entry%%:*}"
    type="${entry##*:}"
    compile_fixture "allow-$module-$type" "$module" "$type" allowed \
        || fail "positive fixture for $module.$type did not compile: $(grep -F 'error:' "$temp_dir/allow-$module-$type.log" | head -3)"
    for use in "${forbidden_uses[@]}"; do
        reason="$(rejected_as_expected "$module" "$type" "$use")" || fail "$reason"
    done
done

# Fixture control: every fixture, run against a Copyable, printable, encodable
# identifier, compiles, so the checker must report it. A checker that passed
# here would pass anything.
for use in "${forbidden_uses[@]}"; do
    if rejected_as_expected PrivilegedIPC LeaseID "$use" >/dev/null; then
        fail "control: the $use fixture did not flag a Copyable, printable type"
    fi
done

# Symbol-graph denylist.
mkdir -p "$temp_dir/graphs"
sdk="$(xcrun --show-sdk-path)"
target="$(uname -m)-apple-macosx14.0"
for module in "${production_modules[@]}"; do
    xcrun swift-symbolgraph-extract \
        -module-name "$module" -I "$modules" -sdk "$sdk" -target "$target" \
        -minimum-access-level private -output-dir "$temp_dir/graphs" \
        >"$temp_dir/graph-$module.log" 2>&1 \
        || fail "symbol graph extraction failed for $module: $(head -3 "$temp_dir/graph-$module.log")"
done
for entry in "${secret_types[@]}"; do
    type="${entry##*:}"
    found="$(denied_conformances "$type")"
    [[ -z "$found" ]] || fail "$type declares a denied conformance: $(tr '\n' ' ' <<<"$found")"
done

# Denylist control: the same query must see LeaseID's printable, coding, and
# hashing conformances.
control="$(denied_conformances LeaseID)"
grep -Fx 'Swift.CustomStringConvertible' <<<"$control" >/dev/null \
    || fail 'control: the denylist query did not see LeaseID: CustomStringConvertible'
grep -Fx 'Swift.Encodable' <<<"$control" >/dev/null \
    || fail 'control: the denylist query did not see LeaseID: Encodable'
grep -Fx 'Swift.Hashable' <<<"$control" >/dev/null \
    || fail 'control: the denylist query did not see LeaseID: Hashable'

# Cross-module control: a conformance added by another module is seen. Module
# ZeoProbeOwner declares a plain type; ZeoProbeAdder adds a printable
# conformance to it retroactively, which only its extension graph records.
cross="$temp_dir/cross-module"
mkdir -p "$cross/modules" "$cross/graphs"
printf 'public struct ZeoProbeMarker { public init() {} }\n' >"$cross/Owner.swift"
printf 'import ZeoProbeOwner\nextension ZeoProbeMarker: @retroactive CustomStringConvertible {\n    public var description: String { "marker" }\n}\n' >"$cross/Adder.swift"
xcrun swiftc -emit-module -parse-as-library -module-name ZeoProbeOwner -target "$target" \
    -emit-module-path "$cross/modules/ZeoProbeOwner.swiftmodule" "$cross/Owner.swift" >"$cross/build.log" 2>&1 \
    || fail "cross-module control: owner module did not build: $(head -3 "$cross/build.log")"
xcrun swiftc -emit-module -parse-as-library -module-name ZeoProbeAdder -target "$target" -I "$cross/modules" \
    -emit-module-path "$cross/modules/ZeoProbeAdder.swiftmodule" "$cross/Adder.swift" >>"$cross/build.log" 2>&1 \
    || fail "cross-module control: adder module did not build: $(head -3 "$cross/build.log")"
for module in ZeoProbeOwner ZeoProbeAdder; do
    xcrun swift-symbolgraph-extract \
        -module-name "$module" -I "$cross/modules" -sdk "$sdk" -target "$target" \
        -minimum-access-level private -output-dir "$cross/graphs" >>"$cross/build.log" 2>&1 \
        || fail "cross-module control: symbol graph extraction failed for $module"
done
[[ -f "$cross/graphs/ZeoProbeAdder@ZeoProbeOwner.symbols.json" ]] \
    || fail 'cross-module control: no extension graph was written for the retroactive conformance'
[[ "$(denied_conformances ZeoProbeMarker "$cross/graphs")" == 'Swift.CustomStringConvertible' ]] \
    || fail 'control: the denylist query did not see a conformance added by another module'

printf 'Noncopyable secret check passed: %d types x %d forbidden uses, positive fixtures, denylist, and controls.\n' \
    "${#secret_types[@]}" "${#forbidden_uses[@]}"
