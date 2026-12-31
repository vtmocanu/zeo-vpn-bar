#!/bin/bash
set -euo pipefail

adhoc_marker='ZEOVPN-ADHOC-RUNNER-VERIFIER-v1'
# Only a route-slice signed live run may carry this; see verify-signed-artifacts.sh.
route_slice_marker='ZEOVPN-ROUTE-SLICE-BUILD-v1'

fail() {
    printf 'bundle verification failed: %s\n' "$1" >&2
    exit 1
}

# `--release-package BUILD_DIR`: after `swift build -c release`, the RunnerTrust
# objects must not carry the ad hoc verifier's marker. The type names are the
# positive control that the scan reads the right objects. The native build
# system leaves per-file objects in `release/RunnerTrust.build/`; Swift Build
# (the default from Swift 6.4) leaves one `release/RunnerTrust.o`. Exactly one
# layout must be present, so a stale tree from the other cannot satisfy it.
if [[ "${1:-}" == '--release-package' ]]; then
    [[ "$#" -eq 2 ]] || fail 'usage: verify-app-bundle.sh --release-package BUILD_DIR'
    native="$2/release/RunnerTrust.build"
    swiftbuild="$2/release/RunnerTrust.o"
    if [[ -f "$native/RunnerVerifier.swift.o" && -f "$swiftbuild" ]]; then
        fail "both release RunnerTrust layouts are present under $2/release"
    elif [[ -f "$native/RunnerVerifier.swift.o" ]]; then
        objects=("$native"/*.o)
    elif [[ -f "$swiftbuild" ]]; then
        objects=("$swiftbuild")
    else
        fail "no release RunnerTrust objects under $2/release"
    fi
    text="$(strings -a "${objects[@]}")"
    grep -F -- 'RunnerVerificationFailure' <<<"$text" >/dev/null \
        || fail 'release RunnerTrust objects lack positive control RunnerVerificationFailure'
    if grep -F -- "$adhoc_marker" <<<"$text" >/dev/null; then
        fail "release RunnerTrust objects contain $adhoc_marker"
    fi
    printf '%s\n' 'Release RunnerTrust marker verification passed.'
    exit 0
fi

# `--route-slice` (first): a PRD #4 route-slice bundle, which must carry the
# route-slice marker in every app and helper slice. Only the signed live
# verifier passes it, for a run recorded in route-slice mode; every other
# caller gets the default, which refuses the marker.
route_slice=NO
if [[ "${1:-}" == '--route-slice' ]]; then
    route_slice=YES
    shift
fi
# `--openvpn` or `--openvpn-proof` (next, only after --route-slice): a bundle
# with the OpenVPN engine (PRD #125), and one that also has the mode for its
# root proof. Every other caller gets the default, which refuses both.
openvpn=NO
proof=NO
case "${1:-}" in
    --openvpn) openvpn=YES; shift ;;
    --openvpn-proof) openvpn=YES; proof=YES; shift ;;
esac
[[ "$openvpn" == NO || "$route_slice" == YES ]] || fail 'the OpenVPN engine needs --route-slice'
proof_marker='ZEOVPN-OPENVPN-PROOF-BUILD-v1'
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/app-integration-provisioning.sh"
signature_mode='unsigned'
expected_team_id=''
if [[ "${1:-}" == '--signed' ]]; then
    [[ "$#" -eq 4 ]] || {
        printf '%s\n' 'usage: verify-app-bundle.sh --signed TEAMID APP_IDENTIFIER /path/to/ZeoVPNBar.app' >&2
        exit 2
    }
    signature_mode='signed'
    expected_team_id="$2"
    select_app_identifier "$3"
    app="$4"
else
    app="${1:?usage: verify-app-bundle.sh /path/to/ZeoVPNBar.app}"
fi

app_id="$app_bundle_id"
helper_id='io.github.vtmocanu.zeo-vpn-bar.helper'
app_info="$app/Contents/Info.plist"
app_executable="$app/Contents/MacOS/ZeoVPNBar"
helper="$app/Contents/Resources/$helper_id"
daemon_plist="$app/Contents/Library/LaunchDaemons/$helper_id.plist"
runner_id='io.github.vtmocanu.zeo-vpn-bar.openconnect-runner'
runner="$app/Contents/Helpers/$runner_id"
openvpn_runner_id='io.github.vtmocanu.zeo-vpn-bar.openvpn-runner'
openvpn_runner="$app/Contents/Helpers/$openvpn_runner_id"
cli_id='io.github.vtmocanu.zeo-vpn-bar.cli'
cli="$app/Contents/Helpers/zeovpn"
forbidden_entitlements=(
    com.apple.security.get-task-allow
    com.apple.security.cs.disable-library-validation
    com.apple.security.cs.allow-dyld-environment-variables
    com.apple.security.cs.allow-unsigned-executable-memory
    com.apple.security.cs.disable-executable-page-protection
    com.apple.security.cs.allow-jit
)

if [[ "$signature_mode" == 'signed' && ! "$expected_team_id" =~ ^[A-Z0-9]{10}$ ]]; then
    fail 'signed verification requires a canonical Team ID'
fi

plist_value() {
    /usr/libexec/PlistBuddy -c "Print :$1" "$2" 2>/dev/null
}

requirement_prefix() {
    local identifier="$1"
    printf '%s' "anchor apple generic and identifier \"$identifier\" and certificate leaf[subject.OU] = \""
}

requirement_suffix() {
    printf '%s' '" and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.allow-unsigned-executable-memory"] exists and ! entitlement["com.apple.security.cs.disable-executable-page-protection"] exists and ! entitlement["com.apple.security.cs.allow-jit"] exists'
}

validate_requirement() {
    local value="$1"
    local identifier="$2"
    local label="$3"
    local prefix
    local suffix
    local team_id
    prefix="$(requirement_prefix "$identifier")"
    suffix="$(requirement_suffix)"

    [[ "$value" == "$prefix"*"$suffix" ]] || fail "$label does not match the exact requirement template"
    team_id="${value:${#prefix}:${#value}-${#prefix}-${#suffix}}"
    [[ "$value" == "$prefix$team_id$suffix" ]] || fail "$label contains unexpected requirement text"
    if [[ -n "$team_id" && ! "$team_id" =~ ^[A-Z0-9]{10}$ ]]; then
        fail "$label contains an invalid Team ID"
    fi
    csreq -r="$value" -t >/dev/null || fail "$label does not compile as a Security requirement"
    printf '%s' "$team_id"
}

require_universal() {
    local binary="$1"
    local archs
    local values
    archs="$(lipo -archs "$binary")"
    read -r -a values <<<"$archs"
    [[ "${#values[@]}" -eq 2 ]] || fail "$binary does not contain exactly two architectures"
    [[ " $archs " == *' arm64 '* ]] || fail "$binary is missing arm64"
    [[ " $archs " == *' x86_64 '* ]] || fail "$binary is missing x86_64"
}

# Fails when `absent` appears in any architecture slice of `binary`, or when a
# `present` control string is missing from one. `strings -a` reads every
# section, so it still sees Swift type metadata names after symbols are
# stripped; the controls prove the scan reads the slice it claims to.
require_slice_strings() {
    local binary="$1"
    local absent="$2"
    shift 2
    local slices
    local arch
    local slice
    local text
    local control
    slices="$(mktemp -d "${TMPDIR:-/tmp}/zeo-slices.XXXXXX")"
    for arch in $(lipo -archs "$binary"); do
        slice="$slices/$arch"
        lipo -thin "$arch" "$binary" -output "$slice"
        text="$(strings -a "$slice")"
        for control in "$@"; do
            if ! grep -F -- "$control" <<<"$text" >/dev/null; then
                rm -rf "$slices"
                fail "$arch slice of $binary lacks positive control $control"
            fi
        done
        if grep -F -- "$absent" <<<"$text" >/dev/null; then
            rm -rf "$slices"
            fail "$arch slice of $binary contains $absent"
        fi
    done
    rm -rf "$slices"
}

require_unsigned_or_adhoc() {
    local binary="$1"
    local details
    if details="$(codesign -dv --verbose=4 "$binary" 2>&1)"; then
        [[ "$details" == *'Signature=adhoc'* ]] || fail "$binary has a non-ad-hoc signature"
        [[ "$details" == *'TeamIdentifier=not set'* ]] || fail "$binary unexpectedly has a Team ID"
    fi
}

[[ -d "$app" ]] || fail 'app bundle is missing'
[[ -f "$app_info" ]] || fail 'app Info.plist is missing'
[[ -x "$app_executable" ]] || fail 'app executable is missing'
[[ -x "$helper" ]] || fail 'helper is missing from Contents/Resources'
[[ -f "$daemon_plist" ]] || fail 'launch daemon plist is missing'
[[ ! -e "$app/Contents/MacOS/ZeoVPNBar.debug.dylib" ]] || fail 'debug dylib is present'
[[ ! -e "$app/Contents/MacOS/__preview.dylib" ]] || fail 'preview dylib is present'
[[ ! -e "$app/Contents/Library/LaunchServices/$helper_id" ]] || fail 'legacy LaunchServices helper location is present'

plutil -lint "$app_info" >/dev/null
plutil -lint "$daemon_plist" >/dev/null

[[ "$(plist_value CFBundleIdentifier "$app_info")" == "$app_id" ]] || fail 'app bundle identifier is incorrect'
[[ "$(plist_value CFBundleExecutable "$app_info")" == 'ZeoVPNBar' ]] || fail 'app executable name is incorrect'
[[ "$(plist_value Label "$daemon_plist")" == "$helper_id" ]] || fail 'launchd label is incorrect'
[[ "$(plist_value BundleProgram "$daemon_plist")" == "Contents/Resources/$helper_id" ]] || fail 'BundleProgram is not the fixed relative helper path'
[[ "$(plist_value "MachServices:$helper_id" "$daemon_plist")" == 'true' ]] || fail 'Mach service is missing or disabled'
[[ "$(plist_value MachServices "$daemon_plist" | grep -c ' = true')" -eq 1 ]] || fail 'launch daemon plist contains an unexpected Mach service'

if plist_value Program "$daemon_plist" >/dev/null; then
    fail 'legacy Program key is present'
fi
if plist_value ProgramArguments "$daemon_plist" >/dev/null; then
    fail 'ProgramArguments is present'
fi
if plist_value EnvironmentVariables "$daemon_plist" >/dev/null; then
    fail 'launch daemon plist sets EnvironmentVariables'
fi
if plist_value SMPrivilegedExecutables "$app_info" >/dev/null; then
    fail 'legacy SMJobBless authorization keys are present'
fi

require_universal "$app_executable"
require_universal "$helper"
if [[ "$signature_mode" == 'unsigned' ]]; then
    require_unsigned_or_adhoc "$app_executable"
    require_unsigned_or_adhoc "$helper"
fi

app_requirement="$(plist_value ZeoVPNAuthorizedHelperRequirement "$app_info")"
app_team_id="$(validate_requirement "$app_requirement" "$helper_id" 'app helper requirement')"
if [[ "$signature_mode" == 'signed' && "$app_team_id" != "$expected_team_id" ]]; then
    fail 'embedded requirement Team ID differs from the code signature Team ID'
fi

helper_requirement=''
for arch in arm64 x86_64; do
    arch_requirement="$(
        otool -arch "$arch" -X -P "$helper" \
            | plutil -extract ZeoVPNAuthorizedClientRequirement raw -o - -
    )"
    arch_team_id="$(validate_requirement "$arch_requirement" "$app_id" "$arch helper client requirement")"
    [[ "$arch_team_id" == "$app_team_id" ]] || fail "$arch helper Team ID differs from the app requirement"
    if [[ -n "$helper_requirement" ]]; then
        [[ "$arch_requirement" == "$helper_requirement" ]] || fail 'helper architectures embed different client requirements'
    fi
    helper_requirement="$arch_requirement"
done

for entitlement in "${forbidden_entitlements[@]}"; do
    [[ "$app_requirement" == *"! entitlement[\"$entitlement\"] exists"* ]] || fail "app requirement omits $entitlement"
    [[ "$helper_requirement" == *"! entitlement[\"$entitlement\"] exists"* ]] || fail "helper requirement omits $entitlement"
done

if [[ "$signature_mode" == 'unsigned' ]] \
    && otool -L "$app_executable" "$helper" | grep -F 'ServiceManagement.framework' >/dev/null; then
    fail 'unsigned products link live daemon registration APIs'
fi

# One `key=value` line of `codesign -d --verbose=4` output.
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

# The signatures carry the identifiers that the two requirements name.
if [[ "$signature_mode" == 'signed' ]]; then
    for arch in arm64 x86_64; do
        details="$(codesign -d --verbose=4 --arch "$arch" "$app" 2>&1)" || fail "app $arch slice is not signed"
        [[ "$(signature_field "$details" Identifier)" == "$app_id" ]] || fail "app $arch slice has an unexpected identifier"
        details="$(codesign -d --verbose=4 --arch "$arch" "$helper" 2>&1)" || fail "helper $arch slice is not signed"
        [[ "$(signature_field "$details" Identifier)" == "$helper_id" ]] || fail "helper $arch slice has an unexpected identifier"
        # The system's own evaluation: each real product must satisfy the
        # requirement that the other one embeds.
        codesign --verify --strict --arch "$arch" -R="$helper_requirement" "$app" 2>/dev/null \
            || fail "app $arch slice does not satisfy the helper's requirement"
        codesign --verify --strict --arch "$arch" -R="$app_requirement" "$helper" 2>/dev/null \
            || fail "helper $arch slice does not satisfy the app's requirement"
    done
fi

[[ -f "$runner" && -x "$runner" && ! -L "$runner" ]] || fail 'OpenConnect runner is missing from Contents/Helpers'
runners=("$runner")
if [[ "$openvpn" == YES ]]; then
    [[ -f "$openvpn_runner" && -x "$openvpn_runner" && ! -L "$openvpn_runner" ]] || fail 'OpenVPN runner is missing from Contents/Helpers'
    runners+=("$openvpn_runner")
fi
# Contents/Helpers holds exactly the runners of this build and the command-line
# tool.
expected_helpers=''
for path in "${runners[@]}"; do expected_helpers+="$(basename "$path") "; done
[[ "$(ls -A "$app/Contents/Helpers" | LC_ALL=C sort | tr '\n' ' ')" == "${expected_helpers}zeovpn " ]] \
    || fail 'Contents/Helpers holds something other than the runner and the command-line tool'
if [[ "$signature_mode" == 'unsigned' ]]; then
    expected_runner_flags='(adhoc,runtime)'
    expected_runner_team='not set'
else
    expected_runner_flags='(runtime)'
    expected_runner_team="$expected_team_id"
fi
repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
runner_hashes=()
# A runner: universal, and per slice signed with the hardened runtime, no
# entitlements and a 40-hex CDHash; ad hoc with no Team ID when unsigned, the
# Team ID when signed.
check_runner() {
    local runner="$1" identifier="$2" arch details code_directory cdhash runner_entitlements fragment
    require_universal "$runner"
    codesign --verify --strict "$runner" 2>/dev/null || fail 'runner signature does not verify'
    for arch in arm64 x86_64; do
        details="$(codesign -d --verbose=4 --arch "$arch" "$runner" 2>&1)" || fail "runner $arch slice is not signed"
        [[ "$(signature_field "$details" Identifier)" == "$identifier" ]] || fail "runner $arch slice has an unexpected identifier"
        [[ "$(signature_field "$details" TeamIdentifier)" == "$expected_runner_team" ]] \
            || fail "runner $arch slice has an unexpected Team ID"
        code_directory="$(grep '^CodeDirectory ' <<<"$details" || true)"
        [[ "$code_directory" =~ flags=0x[0-9a-f]+(\([a-z,-]*\)) ]] || fail "runner $arch slice has no code directory flags"
        [[ "${BASH_REMATCH[1]}" == "$expected_runner_flags" ]] \
            || fail "runner $arch slice flags are ${BASH_REMATCH[1]}, expected $expected_runner_flags"
        cdhash="$(signature_field "$details" CDHash)"
        [[ "$cdhash" =~ ^[0-9a-f]{40}$ ]] || fail "runner $arch slice has no 40-hex CDHash"
        runner_entitlements="$(codesign -d --entitlements - --xml --arch "$arch" "$runner" 2>/dev/null)" \
            || fail "runner $arch entitlement inspection failed"
        [[ -z "$runner_entitlements" ]] \
            || fail "runner $arch slice has entitlements"
        runner_hashes+=("$cdhash")
    done

    # No build-machine path in the runner: not the repository, the home directory
    # (which holds the OpenConnect stack cache), or any root outside the system
    # directories. The search reads the raw bytes, symbol table included, which
    # `strings` does not.
    for fragment in "$repository_root/" "$HOME/"; do
        if LC_ALL=C grep -a -F -q -- "$fragment" "$runner"; then
            fail 'runner contains a build-machine path (the repository or home directory)'
        fi
    done
    if perl -0777 -ne 'exit(m{(?<![A-Za-z0-9._/-])/(?:Users|Volumes|opt|usr/local|nix/store|private/var/folders|var/folders|private/tmp|tmp)/} ? 0 : 1)' "$runner"; then
        fail 'runner contains a build-machine path (a non-system directory)'
    fi
}
for path in "${runners[@]}"; do check_runner "$path" "$(basename "$path")"; done

# The command-line tool (PRD #8): universal, never entitled, and when signed
# carries its own identifier and the app's Team ID with the hardened runtime.
# It talks only to the running app: neither the helper client nor the
# Keychain backend may be linked into it.
[[ -f "$cli" && -x "$cli" && ! -L "$cli" ]] || fail 'command-line tool is missing from Contents/Helpers'
require_universal "$cli"
if [[ "$signature_mode" == 'unsigned' ]]; then
    require_unsigned_or_adhoc "$cli"
else
    codesign --verify --strict "$cli" 2>/dev/null || fail 'command-line tool signature does not verify'
    for arch in arm64 x86_64; do
        details="$(codesign -d --verbose=4 --arch "$arch" "$cli" 2>&1)" || fail "command-line tool $arch slice is not signed"
        [[ "$(signature_field "$details" Identifier)" == "$cli_id" ]] \
            || fail "command-line tool $arch slice has an unexpected identifier"
        [[ "$(signature_field "$details" TeamIdentifier)" == "$expected_team_id" ]] \
            || fail "command-line tool $arch slice has an unexpected Team ID"
        code_directory="$(grep '^CodeDirectory ' <<<"$details" || true)"
        [[ "$code_directory" =~ flags=0x[0-9a-f]+(\([a-z,-]*\)) && "${BASH_REMATCH[1]}" == *runtime* ]] \
            || fail "command-line tool $arch slice lacks the hardened runtime"
    done
fi
# Inspection must succeed for any signed slice; only an unsigned slice in an
# unsigned build has nothing to inspect.
for arch in arm64 x86_64; do
    if cli_entitlements="$(codesign -d --entitlements - --xml --arch "$arch" "$cli" 2>/dev/null)"; then
        [[ -z "$cli_entitlements" ]] || fail "command-line tool $arch slice has entitlements"
    elif [[ "$signature_mode" == 'signed' ]] || codesign -d --arch "$arch" "$cli" >/dev/null 2>&1; then
        fail "command-line tool $arch entitlement inspection failed"
    fi
done
for absent in PrivilegedHelperClient SystemKeychainBackend; do
    require_slice_strings "$cli" "$absent" ControlSocketClient
done
# Every slice embeds its identifier in an Info.plist section: codesign takes
# the identifier from it, and without it names the signature after the file.
# Checked in every mode, so an unsigned build catches its loss.
for arch in arm64 x86_64; do
    embedded_id="$(otool -arch "$arch" -X -P "$cli" 2>/dev/null | plutil -extract CFBundleIdentifier raw -o - - 2>/dev/null)" \
        || embedded_id=''
    [[ "$embedded_id" == "$cli_id" ]] || fail "command-line tool $arch slice does not embed identifier $cli_id"
done

# The licence inventory and texts ship verbatim.
bundled_licenses="$app/Contents/Resources/ThirdPartyLicenses"
cmp -s "$repository_root/ThirdParty/LICENSES.md" "$bundled_licenses/LICENSES.md" \
    || fail 'bundled LICENSES.md is missing or differs from ThirdParty/LICENSES.md'
diff -r "$repository_root/ThirdParty/licenses" "$bundled_licenses/licenses" >/dev/null \
    || fail 'bundled licence texts are missing or differ from ThirdParty/licenses'

# The OpenVPN engine (PRD #125) is in the bundle only when the caller asks for
# it, and then only in its runner. First, nothing that the app is built from may
# link it: the root package, the project and its settings. The project names the
# runner as a file that Scripts/build-openvpn-runner.sh made, and leaves it out
# unless ZEO_OPENVPN_ENGINE is YES, which no settings file may say.
stack_names='\.deps/openvpn|zeo-vpn-bar/openvpn/|Packages/OpenVPNRunner|COpenVPN|openvpn3client'
openssl_names='lib(ssl|crypto)([.0-9]*)\.(a|dylib|tbd)|-l ?"?(ssl|crypto)([^a-z]|$)|linkedLibrary\("(ssl|crypto)"'
grep -qE "$stack_names" "$repository_root/Packages/OpenVPNRunner/Package.swift" \
    || fail 'the search for the OpenVPN stack does not find it in its own package'
status=0
grep -nE "$stack_names|$openssl_names" "$repository_root/Package.swift" "$repository_root/ZeoVPNBar.xcodeproj/project.pbxproj" \
    "$repository_root"/Configurations/*.xcconfig >&2 || status=$?
[[ "$status" -eq 1 ]] || fail 'the app is built with a part of the OpenVPN engine, or its settings cannot be read'
switches="$(grep -hE 'ZEO_OPENVPN_ENGINE[[:space:]]*=' "$repository_root/ZeoVPNBar.xcodeproj/project.pbxproj" "$repository_root"/Configurations/*.xcconfig)" \
    || fail 'the switch of the OpenVPN engine is missing from the settings'
[[ "$switches" == 'ZEO_OPENVPN_ENGINE = NO' ]] || fail 'the settings switch the OpenVPN engine on'
for binary in "$app_executable" "$helper" "${runners[@]}" "$cli"; do
    for arch in arm64 x86_64; do
        # Only the indented lines are libraries; the first line is the program's path.
        libraries="$(otool -arch "$arch" -L "$binary" | sed -n 's/^[[:space:]]\{1,\}//p')" || fail "the libraries of $binary cannot be read"
        grep -qF '/usr/lib/libSystem' <<<"$libraries" || fail "the $arch libraries of $binary cannot be read"
        ! grep -iE 'libssl|libcrypto|openvpn' <<<"$libraries" >&2 || fail "$binary loads a library of the OpenVPN engine"
        # The runner loads only what every Mac has, so nothing can be put in its way.
        [[ "$binary" != "$openvpn_runner" ]] || ! grep -vE '^(/usr/lib/|/System/Library/)' <<<"$libraries" >&2 \
            || fail 'the OpenVPN runner loads a library that is not part of macOS'
    done
done
# Second, two texts that name the library and its OpenSSL. This finds a whole
# copy, not every part of one: Scripts/build-openvpn.sh proves on every build of
# the library only that a program which uses it as the runner does has both. The
# licence texts name them, too; they are compared as a whole below.
openvpn_licenses="$bundled_licenses/openvpn"
openvpn_search() {
    local status=0 found
    found="$(LC_ALL=C grep -r -a -l -F -- "$1" "$app")" || status=$?
    [[ "$status" -le 1 ]] || fail "the search for \"$1\" in the app failed"
    [[ "$openvpn" == NO ]] || found="$(awk -v licenses="$openvpn_licenses/" 'index($0, licenses) != 1' <<<"$found")"
    printf '%s' "$found"
}
[[ "$(openvpn_search SystemKeychainBackend)" == *"$app_executable"* ]] \
    || fail 'the search for the OpenVPN library cannot read the app'
expected_place=''
[[ "$openvpn" == NO ]] || expected_place="$openvpn_runner"
for text in 'OpenVPN core' 'OpenSSL 3.'; do
    found="$(openvpn_search "$text")"
    [[ "$found" == "$expected_place" ]] || fail "the app contains a part of the OpenVPN engine in another place than expected, or lacks it (\"$text\"): $found"
done
if [[ "$openvpn" == YES ]]; then
    diff -r "$repository_root/ThirdParty/openvpn" "$openvpn_licenses" >/dev/null \
        || fail 'bundled OpenVPN licence texts are missing or differ from ThirdParty/openvpn'
else
    [[ ! -e "$openvpn_licenses" && ! -L "$openvpn_licenses" ]] || fail 'the app has the OpenVPN licence texts but not the engine'
fi

# The in-memory Keychain double lives in a test-only target; neither product
# may carry it. Both carry the CDHashes of every runner, compiled in from the
# generated identity, in every slice. The ad hoc verifier's marker is the
# unsigned build's positive control and must be absent from a signed build.
app_controls=(SystemKeychainBackend PrivilegedHelperClient "${runner_hashes[@]}")
helper_controls=(LeaseCoordinator "${runner_hashes[@]}")
if [[ "$signature_mode" == 'unsigned' ]]; then
    app_controls+=("$adhoc_marker")
    helper_controls+=("$adhoc_marker")
else
    require_slice_strings "$app_executable" "$adhoc_marker" SystemKeychainBackend
    require_slice_strings "$helper" "$adhoc_marker" LeaseCoordinator
fi
require_slice_strings "$app_executable" InMemoryCredentialBackend "${app_controls[@]}"
require_slice_strings "$helper" InMemoryCredentialBackend "${helper_controls[@]}"
if [[ "$route_slice" == YES ]]; then
    require_slice_strings "$app_executable" InMemoryCredentialBackend "$route_slice_marker"
    require_slice_strings "$helper" InMemoryCredentialBackend "$route_slice_marker"
else
    require_slice_strings "$app_executable" "$route_slice_marker" SystemKeychainBackend
    require_slice_strings "$helper" "$route_slice_marker" LeaseCoordinator
fi

# The proof mode is in one program of one kind of build.
for binary in "$app_executable" "$helper" "${runners[@]}" "$cli"; do
    if [[ "$proof" == YES && "$binary" == "$app_executable" ]]; then
        require_slice_strings "$binary" InMemoryCredentialBackend "$proof_marker"
    else
        require_slice_strings "$binary" "$proof_marker"
    fi
done
expected_place=''
[[ "$proof" == NO ]] || expected_place="$app_executable"
found="$(openvpn_search "$proof_marker")"
[[ "$found" == "$expected_place" ]] || fail "the OpenVPN proof mode is in another place than expected: $found"

engine=''
[[ "$openvpn" == NO ]] || engine=', OpenVPN engine'
[[ "$proof" == NO ]] || engine+=' with its proof mode'
printf '%s\n' "Bundle verification passed (route slice: $route_slice$engine)."
