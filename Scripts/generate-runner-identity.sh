#!/bin/bash
# Xcode Run Script phases for the runners, in two modes. The OpenConnect runner
# is in every build. The OpenVPN runner (PRD #125) is there only with
# ZEO_OPENVPN_ENGINE = YES (Configurations/Base.xcconfig); Xcode does not build
# it, Scripts/build-openvpn-runner.sh does. Both are handled the same way.
#
# `sign` (helper target, before the constants): copies the runner target's
# product, which only the linker has signed (arm64 (adhoc,linker-signed),
# x86_64 not signed), to SignedOpenConnectRunner/ and signs the copy, ad hoc in
# Development and with the helper's signing identity in Integration, always
# with the hardened runtime, the runner identifier and no entitlements.
# Release leaves the copy as the linker signed it. The app embeds this copy.
# Xcode lets a dependent target's script phases run as soon as the
# dependency's linked product exists, before that target's own code-signing
# step, so the runner target does not sign itself: this phase is the only
# signer, and both the constants and the embedded copy come from its
# signature.
#
# `generate` (helper and app targets): reads the signed copy's signature and
# writes GeneratedRunnerIdentity.swift, which the target compiles and its
# main.swift installs into RunnerTrust. Never committed.
#
# Declared inputs: this script, then the runner (the linked product for
# `sign`, the signed copy for `generate`). Declared output: the signed copy,
# or the generated Swift file in DERIVED_FILE_DIR. The OpenVPN runner and its
# signed copy are declared after these, by the same settings as read here.
#
# Development: the runner must be ad hoc signed with the hardened runtime and
# no Team ID. Integration: it must carry the build's Team ID and the hardened
# runtime. Both: no entitlements, and one 40-hex CDHash per architecture.
# Release carries no signature to trust, so it gets no identity and every
# runner verification fails closed.
set -euo pipefail

runner_identifier='io.github.vtmocanu.zeo-vpn-bar.openconnect-runner'
openvpn_identifier='io.github.vtmocanu.zeo-vpn-bar.openvpn-runner'
architectures=(arm64 x86_64)

fail() {
    printf 'error: generate-runner-identity: %s\n' "$1" >&2
    exit 1
}

mode="${1:-}"
runner="${SCRIPT_INPUT_FILE_1:?the runner must be the second declared input}"
output="${SCRIPT_OUTPUT_FILE_0:?the phase must declare one output}"
configuration="${CONFIGURATION:?}"
[[ "$(basename "$runner")" == "$runner_identifier" ]] || fail "second input is not the runner: $runner"

# The switch, the condition and the runner belong together: code that offers
# OpenVPN without its runner, or the other way round, must not be built.
conditions=" ${SWIFT_ACTIVE_COMPILATION_CONDITIONS:-} "
swift_flags=" ${OTHER_SWIFT_FLAGS:-} "
swift_flags="${swift_flags//-D /-D}"
has_condition() {
    [[ "$conditions" == *" $1 "* || "$swift_flags" == *" -D$1 "* ]]
}
openvpn="${ZEO_OPENVPN_ENGINE:-NO}"
case "$openvpn" in
    YES)
        has_condition ZEOVPN_OPENVPN && has_condition ZEOVPN_ROUTE_SLICE \
            || fail 'ZEO_OPENVPN_ENGINE needs the conditions ZEOVPN_OPENVPN and ZEOVPN_ROUTE_SLICE'
        ;;
    NO)
        ! has_condition ZEOVPN_OPENVPN && ! has_condition ZEOVPN_OPENVPN_PROOF \
            || fail 'ZEOVPN_OPENVPN needs ZEO_OPENVPN_ENGINE = YES'
        ;;
    *) fail 'ZEO_OPENVPN_ENGINE must be YES or NO' ;;
esac

# Signs a copy of a runner and writes it to a declared output.
sign_copy() {
    local identifier="$1" source="$2" destination="$3" staging staged
    [[ "$(basename "$source")" == "$identifier" && -x "$source" ]] || fail "runner is missing at $source"
    # Signing the declared output in place fails under the script sandbox
    # ("internal error in Code Signing subsystem"). The sandbox allows
    # writes to TEMP_DIR, so the copy is signed there and then copied to
    # the declared output.
    staging="${TEMP_DIR:?}/runner-signing"
    rm -rf "$staging"
    mkdir -p "$staging" "$(dirname "$destination")"
    staged="$staging/$identifier"
    cp "$source" "$staged"
    case "$configuration" in
        Development)
            identity='-'
            ;;
        Integration)
            identity="${EXPANDED_CODE_SIGN_IDENTITY:-}"
            [[ -n "$identity" && "$identity" != '-' ]] \
                || fail 'Integration signs the runner with the helper signing identity, which is not set'
            ;;
        Release)
            cp "$staged" "$destination"
            rm -rf "$staging"
            return 0
            ;;
        *)
            fail "unknown configuration $configuration"
            ;;
    esac
    codesign --force --sign "$identity" --options runtime --identifier "$identifier" \
        --timestamp=none "$staged" \
        || fail 'could not sign the runner'
    cp "$staged" "$destination"
    rm -rf "$staging"
}

case "$mode" in
    sign)
        [[ "$output" == *"/SignedOpenConnectRunner/$runner_identifier" ]] || fail "unexpected output $output"
        sign_copy "$runner_identifier" "$runner" "$output"
        if [[ "$openvpn" == YES ]]; then
            [[ "${ZEO_OPENVPN_SIGNED_RUNNER:-}" == *"/SignedOpenVPNRunner/$openvpn_identifier" ]] \
                || fail 'the setting for the signed OpenVPN runner is unexpected'
            sign_copy "$openvpn_identifier" "${ZEO_OPENVPN_RUNNER:-}" "$ZEO_OPENVPN_SIGNED_RUNNER"
        fi
        exit 0
        ;;
    generate)
        [[ "$(basename "$output")" == 'GeneratedRunnerIdentity.swift' ]] || fail "unexpected output $output"
        ;;
    *)
        fail "unknown mode $mode; expected sign or generate"
        ;;
esac

# One `key=value` line from `codesign -dvvv` for one slice.
signature_field() {
    local details="$1"
    local key="$2"
    local line
    while IFS= read -r line; do
        if [[ "$line" == "$key="* ]]; then
            printf '%s' "${line#"$key="}"
            return 0
        fi
    done <<<"$details"
    return 0
}

# Fills hash_lines with the hash of each slice of a signed runner, after the
# checks that the configuration asks for.
hash_lines=()
team_id=''
read_hashes() {
    local identifier="$1" runner="$2" archs arch details cdhash expected_flags code_directory entitlements
    hash_lines=()
    [[ "$(basename "$runner")" == "$identifier" && -x "$runner" ]] || fail "runner is missing at $runner"
    archs=" $(lipo -archs "$runner") "
    for arch in "${architectures[@]}"; do
        [[ "$archs" == *" $arch "* ]] || fail "runner lacks the $arch slice"
        details="$(codesign -d --verbose=4 --arch "$arch" "$runner" 2>&1)" \
            || fail "runner $arch slice is not signed"
        [[ "$(signature_field "$details" Identifier)" == "$identifier" ]] \
            || fail "runner $arch slice has an unexpected identifier"
        cdhash="$(signature_field "$details" CDHash)"
        [[ "$cdhash" =~ ^[0-9a-f]{40}$ ]] || fail "runner $arch slice has no 40-hex CDHash"
        # Exactly the hardened runtime, plus the ad hoc flag in Development:
        # no linker-only signature and no other flag.
        if [[ "$configuration" == 'Development' ]]; then
            expected_flags='(adhoc,runtime)'
        else
            expected_flags='(runtime)'
        fi
        code_directory="$(grep '^CodeDirectory ' <<<"$details" || true)"
        [[ "$code_directory" =~ flags=0x[0-9a-f]+(\([a-z,-]*\)) ]] \
            || fail "runner $arch slice has no code directory flags"
        [[ "${BASH_REMATCH[1]}" == "$expected_flags" ]] \
            || fail "runner $arch slice flags are ${BASH_REMATCH[1]}, expected $expected_flags"
        if [[ "$configuration" == 'Development' ]]; then
            [[ "$details" == *'Signature=adhoc'* ]] || fail "runner $arch slice is not ad hoc signed"
            [[ "$(signature_field "$details" TeamIdentifier)" == 'not set' ]] \
                || fail "runner $arch slice has a Team ID in Development"
        else
            [[ "$details" != *'Signature=adhoc'* ]] || fail "runner $arch slice is ad hoc signed in Integration"
            [[ "$(signature_field "$details" TeamIdentifier)" == "$team_id" ]] \
                || fail "runner $arch slice Team ID differs from DEVELOPMENT_TEAM"
        fi
        entitlements="$(codesign -d --entitlements - --xml --arch "$arch" "$runner" 2>/dev/null)" \
            || fail "runner $arch entitlement inspection failed"
        [[ -z "$entitlements" ]] || fail "runner $arch slice has entitlements"
        hash_lines+=("$arch" "$cdhash")
    done
}

case "$configuration" in
    Release)
        ;;
    Development | Integration)
        if [[ "$configuration" == 'Development' ]]; then
            has_condition ZEOVPN_ADHOC_RUNNER || fail 'Development must define ZEOVPN_ADHOC_RUNNER'
            ! has_condition ZEO_SIGNED_INTEGRATION || fail 'Development must not define ZEO_SIGNED_INTEGRATION'
        else
            ! has_condition ZEOVPN_ADHOC_RUNNER || fail 'Integration must not define ZEOVPN_ADHOC_RUNNER'
            team_id="${DEVELOPMENT_TEAM:-}"
            [[ "$team_id" =~ ^[A-Z0-9]{10}$ ]] || fail 'Integration requires a ten-character DEVELOPMENT_TEAM'
        fi
        ;;
    *)
        fail "unknown configuration $configuration"
        ;;
esac

# What is written must satisfy RunnerTrust's own rules (RunnerIdentity.swift:
# RunnerCodeDirectoryHash(hex:) takes exactly 40 lowercase hex characters, and
# RunnerCodeIdentity takes a nil Team ID or 10 characters of A-Z and 0-9 and
# needs both architectures). Otherwise the generated `try?` would produce nil,
# the executable would install nothing, and every runner verification would
# fail at run time. Checked here on exactly the values written, so the build
# fails instead.
check_written() {
    [[ "${#hash_lines[@]}" -eq 4 && "${hash_lines[0]}" == 'arm64' && "${hash_lines[2]}" == 'x86_64' ]] \
        || fail 'the generated identity needs exactly one hash for arm64 and one for x86_64'
    [[ "${hash_lines[1]}" =~ ^[0-9a-f]{40}$ && "${hash_lines[3]}" =~ ^[0-9a-f]{40}$ ]] \
        || fail 'a generated hash is not 40 lowercase hex characters'
    [[ -z "$team_id" || "$team_id" =~ ^[A-Z0-9]{10}$ ]] || fail 'the generated Team ID is not 10 of A-Z and 0-9'
}

# One constant of the generated file, from hash_lines.
write_identity() {
    local name="$1" kind="$2" team_literal='nil'
    [[ -z "$team_id" ]] || team_literal="\"$team_id\""
    printf '%s\n' \
        "    static let $name: RunnerCodeIdentity? = {" \
        "        guard let arm64 = RunnerCodeDirectoryHash(hex: \"${hash_lines[1]}\")," \
        "              let x86_64 = RunnerCodeDirectoryHash(hex: \"${hash_lines[3]}\")" \
        '        else {' \
        '            return nil' \
        '        }' \
        "        return try? RunnerCodeIdentity(kind: $kind, teamID: $team_literal, codeDirectoryHashes: [.arm64: arm64, .x86_64: x86_64])" \
        '    }()'
}

# Written in TEMP_DIR: the script sandbox allows writes there and to the
# declared output only.
generated="${TEMP_DIR:?}/GeneratedRunnerIdentity.swift.partial"
{
    printf '%s\n' \
        '// Generated by Scripts/generate-runner-identity.sh from the built runner'"'"'s' \
        '// code signature. A build product; never edit or commit it.' \
        'import RunnerTrust' \
        '' \
        '#if ZEOVPN_ADHOC_RUNNER && ZEO_SIGNED_INTEGRATION' \
        '#error("the ad hoc runner verifier must never be compiled into a signed Integration build")' \
        '#endif' \
        '' \
        'enum GeneratedRunnerIdentity {'
    if [[ "$configuration" == 'Release' ]]; then
        printf '%s\n' \
            '    /// Release builds carry no signature to trust: no identity, so runner verification fails closed.' \
            '    static let identity: RunnerCodeIdentity? = nil' \
            '    static let openVPN: RunnerCodeIdentity? = nil'
    else
        read_hashes "$runner_identifier" "$runner"
        check_written
        write_identity identity .openConnect
        if [[ "$openvpn" == YES ]]; then
            read_hashes "$openvpn_identifier" "${ZEO_OPENVPN_SIGNED_RUNNER:-}"
            check_written
            # Under the condition, so that a file left from such a build gives
            # a normal one nothing.
            printf '%s\n' '#if ZEOVPN_OPENVPN'
            write_identity openVPN .openVPN
            printf '%s\n' '#else' '    static let openVPN: RunnerCodeIdentity? = nil' '#endif'
        else
            printf '%s\n' \
                '#if ZEOVPN_OPENVPN' \
                '#error("this file is from a build without the OpenVPN runner")' \
                '#endif' \
                '    /// This build has no OpenVPN runner, so every start of one is refused.' \
                '    static let openVPN: RunnerCodeIdentity? = nil'
        fi
    fi
    printf '%s\n' '}'
} >"$generated"

# Rewritten only when the content changes, so an unchanged runner does not
# recompile the executable.
if cmp -s "$generated" "$output"; then
    rm -f "$generated"
else
    cp "$generated" "$output"
    rm -f "$generated"
fi
