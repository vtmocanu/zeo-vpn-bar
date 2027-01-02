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
#    that lets ~Copyable types adopt those protocols. Nested types are matched
#    by their full path (`Outer.Inner`).
# 4. A two-tier stored-field rule over the private symbol graphs (PRD #3 M1):
#    - roots are SecretBytes, SecretBytesBuilder, LeaseCapability and every
#      type in secret_types;
#    - a container is any other type with a stored property or enum payload
#      that names a root among ANY of its type identifiers (so a generic
#      `Holder<SecretBytes>` or a typealias of a root counts);
#    - Rule A: every container is listed in secret_containers, and every
#      listed container still stores a root or, transitively, another listed
#      container (so a type that holds secrets only through a listed container
#      can be listed and checked);
#    - Rule B: every stored property and enum payload of a root or listed
#      container names only permitted types, and none is an array of bytes
#      (`[UInt8]`, `[Int8]`, `[CChar]`, or their Optional elements such as
#      `[UInt8?]`, in the sugar, Array, ContiguousArray or ArraySlice
#      spelling or through a typealias), although a scalar `UInt8` is
#      permitted. This is a text scan of declarations, so its scope is byte
#      arrays in those natural spellings; other integer containers
#      (`[Int: UInt8]`, byte tuples, `[UInt32]`) are out of its scope and
#      left to review and to the move-only types themselves;
#    - owners (types that store a container but no root) need not be listed;
#      an unlisted owner is not checked, so the rule terminates.
#    Every instance property counts as stored except the computed members
#    listed below, each with a reason; a listed member that no longer exists
#    fails the check.
#
# The production module list is kept by hand and must equal the package's
# product targets. C targets are passed to symbol-graph extraction by their
# module maps, since a Swift module that imports one cannot load otherwise.
#
# Built-in controls show each instrument rejecting a Copyable identifier type
# that does print and encode, and a scratch module shows the stored-field rule
# failing on each planted bypass, so a vacuous pass fails the script.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temp_root="${TMPDIR:-/tmp}"
temp_dir="$(mktemp -d "$temp_root/zeo-noncopyable.XXXXXX")"

# Workers finish the job they are on and take no other; the directory goes only
# after the last one has ended.
cleanup() {
    : >"$temp_dir/stop"
    wait
    rm -rf "$temp_dir"
}
trap cleanup EXIT

fail() {
    printf 'noncopyable secret check failed: %s\n' "$1" >&2
    exit 1
}

# Module:Type for every secret-bearing move-only type.
# Nested names are written `Outer.Inner`. Secret types live only in SwiftPM
# library modules.
secret_types=(
    VPNCore:SecretBytes
    VPNCore:SecretBytesBuilder
    VPNCore:ChallengeResponse
    PrivilegedIPC:LeaseCapability
    PrivilegedIPC:LeaseCreateResult
    PrivilegedIPC:LeaseQueryRequest
    PrivilegedIPC:LeaseRemoveRequest
    PrivilegedIPC:EngineClientIdentity
    PrivilegedIPC:EngineStartRequest
    PrivilegedIPC:EngineStartOpenVPNRequest
    PrivilegedIPC:EngineStatusRequest
    PrivilegedIPC:EngineStopRequest
    PrivilegedIPC:EngineReconnectRequest
    PrivilegedIPC:EngineInternetRequest
    PrivilegedIPC:DNSApproveRequest
    PrivilegedIPCCodec:RequestFrameDecodeResult
    PrivilegedIPCCodec:EngineStartFrame
    CredentialStore:CredentialReadOutcome
    VPNRuntime:AttemptCredentials
    VPNRuntime:LeaseCreateOutcome
    VPNRuntime:EngineStartParameters
    EngineRunnerProtocol:AuthStartRequest
    EngineRunnerProtocol:AuthRunnerRequest
    EngineRunnerProtocol:AuthSuccess
    EngineRunnerProtocol:AuthRunnerEvent
    EngineRunnerProtocol:TunnelStartCommand
    EngineRunnerProtocol:TunnelRunnerCommand
)

# Types, Copyable or move-only, that store a root or a listed container: they
# get the stored-field check but no must-not-compile fixtures.
secret_containers=(
    CredentialStore:StagedCandidate
    VPNRuntime:SecretCell
    VPNRuntime:EngineLeaseHandle
    # Private: the lease capability, shared by the handles of one lease.
    VPNRuntime:EngineLeaseHandle.Held
    VPNCore:ChallengeAnswerCell
    ZeoVPNBarUI:SecretHandoff
    ZeoVPNBarUI:ChallengeHandoff
    # PRD #3 M5: holds one engine's start request (cookie, passphrase,
    # PKCS#12) from the starting reply until client.p12 is written and
    # tunnelStart is sent, or teardown; stores only the request and a lock.
    ZeoVPNHelperCore:EngineStartHandoff
    # PRD #125 M3: one start's lease capability, while a worker checks the
    # descriptor that came with it.
    ZeoVPNHelperCore:OpenVPNRequestHandoff
    # Marked: it stores SecretCell, not a root, so it is an owner by
    # definition. The root AttemptCredentials stores it (member `box`), so it
    # is listed to have its own fields checked instead of being trusted as an
    # opaque leaf.
    VPNRuntime:AttemptSecrets
    # Internal, move-only: one request decode's secret paths, local to
    # decodeRequest (PRD #3 M4).
    PrivilegedIPCCodec:RequestSecrets
    # Internal-to-package, move-only: decodes one SecretChunks array into a
    # fixed-capacity builder (PRD #3 M4).
    PrivilegedIPCCodec:SecretChunkAccumulator
    # Internal, move-only: every answers[*].text of one runner frame in one
    # shared builder (PRD #3 M4).
    EngineRunnerProtocol:RunnerAnswerTexts
    # Internal, move-only, listed through the transitive rule: they hold the
    # runner secrets only through the listed SecretChunkAccumulator and
    # RunnerAnswerTexts, and are checked so no String or byte-array field
    # joins them (PRD #3 M4, auditor N2).
    EngineRunnerProtocol:RunnerChunkSlot
    EngineRunnerProtocol:RunnerSecrets
    # The runner's request holder and fixed C-string cell store existing
    # secret roots only; neither widens the permitted stored field types.
    OpenConnectRunnerCore:RunnerSecretHandoff
    OpenConnectRunnerCore:RunnerSecretCell
    # One wipeable runner frame crosses a dedicated I/O thread boundary.
    # Stores only the existing secret root and its single-consumer lock.
    OpenConnectEngine:AuthFrameHandoff
    # Private, move-only: one certificate file and its passphrase in the
    # check process, from standard input until the check ends.
    ProfileStore:ClientIdentityCheckProcess.Request
    # Move-only: the keys of an OpenVPN file from its import until they are in
    # the Keychain. Beside them only public settings and certificates.
    VPNCore:ImportedOpenVPN
    # PRD #125 M3: one import's keys on their way to its runner.
    OpenVPNChannel:OpenVPNStartMessage
    # Internal: carries that message into the thread that sends it.
    OpenVPNEngine:StartHolder
    # Private, move-only: what one attempt signs in with, until no start needs
    # it any more.
    OpenVPNEngine:OpenVPNSession.SignIn
    # Move-only: a question of the server and the state that goes back with it.
    OpenVPNChannel:OpenVPNQuestion
    OpenVPNImport:OpenVPNFile.Parts
    # Private: takes one key out of a closure that returns copyable values only.
    OpenVPNImport:OpenVPNFile.Box
)

# Listed containers that store no root, each with the root member that stores
# it. The check fails when that member no longer stores the marked type.
marked_containers=(
    AttemptSecrets:AttemptCredentials.box
)

# Types a root or container may store. Permitted value types are opaque to
# this check (a permitted type could in principle carry a secret), so keep
# the list minimal and add a type only with a reason.
permitted_types=(
    # Generic plumbing (shown as sugar in declarations).
    Optional Array Dictionary Set
    # Validated identifiers and value types, none secret-bearing.
    ProfileID LeaseID AttemptID RequestID OperationID ClientIdentityID ChallengePromptID
    CredentialSlotID
    # The random name of one OpenVPN import, also part of the names of its
    # Keychain items: a UUID that says nothing about the file and opens nothing.
    OpenVPNImportID
    # Names one proposal of the helper: 64 hex digits, handed back with a yes.
    DNSProposalDigest
    # Internet through a VPN: on or off, and a request's number.
    InternetAction InternetRequestNumber
    # The servers a profile lists and the pins of their keys, both public.
    ProfileGateways
    # The key of CredentialStore.candidates; containers may store it.
    CredentialItemKey
    # Only a fingerprint of a profile's servers and pins; a candidate keeps it
    # until it is saved.
    CredentialBinding
    # What a server shows to everyone before any sign-in: its certificates and
    # the pin of its key. A look sends no secret and gets none.
    ServerKeySighting
    ServerPin EngineConnectURL IPAddressLiteral OpenConnectProtocol GlobalProtectEntry
    # A single number: the deadline of a requested reconnect.
    UInt64
    # A left-out route: only a checked address and its length, no free text.
    IPPrefix
    # A name the user adds to a VPN: only a checked DNS name, sent for the DNS
    # setup, never as part of a sign-in.
    DNSDomain
    # The settings of an OpenVPN file without its keys, and what is public in
    # its certificates.
    OpenVPNSettings OpenVPNRecord ImportedCertificate ImportedCertificateSummary
    # An OpenVPN start: udp or tcp, and a digest of which servers are accepted.
    OpenVPN OpenVPN.Transport OpenVPNTrustDigest
    # The helper's start frame for the OpenVPN runner. It has no key and no
    # password. Its number is random but not what protects the keys: they go
    # only to who holds the runner's end of an unnamed socket pair, and the
    # helper gives that end only to the runner that it checked and started.
    # Still never log the number.
    OpenVPNStartCommand
    OpenConnectAuthGroup VPNUsername VPNEndpoint RunnerFilePath GatewayAuthForm GatewayAuthFieldName
    EngineDiagnosticLine AuthFailureCode PrivilegedIPCTransportErrorCode PrivilegedIPCErrorCode
    FrameOperation HelperFailure
    # Scalars.
    Bool UInt8 UInt16 UInt32 Int Int32
    NSLock
    # The service existential in EngineLeaseHandle.
    HelperEngineService
    # Payload-free enums recording how a secret path appeared or why its
    # encoding was refused; neither carries secret bytes (PRD #3 M4).
    SecretPresence SecretEncodingError
    # Chunk-layout counters and one answer's offsets and presence; no secret
    # bytes (PRD #3 M4).
    SecretChunkLayout RunnerAnswerText
)

# Members exempt from the permitted-type check, each with its reason.
permitted_exceptions=(
    # The storage primitive: a raw pointer and counts, wiped on release.
    SecretBytes.storage
    SecretBytesBuilder.storage
    # Secret-free by construction: decode keeps secret values out of JSONValue.
    RequestFrameDecodeResult.generic
    RequestFrameDecodeResult.refused
    # The question as the user sees it, without the server's state.
    OpenVPNQuestion.text
)

# Computed instance properties. Every other instance property counts as
# stored: accessor blocks in a declaration do not show storage, since
# `private(set)` and observers print them too.
computed_members=(
    SecretBytes.redactedSummary        # constant "<redacted>"
    SecretBytes.count                  # reads the buffer's count
    SecretBytesBuilder.count           # reads the buffer's count
    SecretBytesBuilder.capacity        # reads the buffer's capacity
    SecretBytes.storageIdentity        # ObjectIdentifier of the buffer, for tests
    SecretBytesBuilder.storageIdentity # ObjectIdentifier of the buffer, for tests
    LeaseCapability.redactedSummary    # constant "<redacted>"
    LeaseCapabilityError.localizedDescription  # Error's default description
    AttemptSecrets.slots               # keys of `cells`
    EngineLeaseHandle.isRevoked        # asks `held`
    EngineLeaseHandle.Held.isGone      # reads `capability` under the lock
    ChallengeResponse.answeredFields   # keys of `texts` and `selections`
    SecretChunkAccumulator.failure     # reads `layout.failure`
)

# Every production module, so a conformance added anywhere is seen. Must equal
# the package's product targets.
production_modules=(
    AppControl
    CredentialStore
    EngineRunnerProtocol
    HelperClient
    OpenConnectEngine
    OpenConnectRunnerCore
    OpenVPNChannel
    OpenVPNEngine
    OpenVPNImport
    PrivilegedIPC
    PrivilegedIPCCodec
    ProfileStore
    RunnerTrust
    VPNCore
    VPNRuntime
    ZeoVPNBarUI
    ZeoVPNCLICore
    ZeoVPNHelperCore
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

# How many compiler processes run at once.
workers=4

# Runs `job INDEX` for every index below `count`, `workers` at a time, waits
# for every worker, and returns 1 when one of them ended early. A job records
# its own result; one that never ran leaves none, and the caller must treat
# that as a failure.
in_parallel() {
    local job="$1" count="$2" worker index ended_early=0
    local pids=()
    for (( worker = 0; worker < workers; worker++ )); do
        (
            for (( index = worker; index < count; index += workers )); do
                [[ ! -e "$temp_dir/stop" ]] || exit 1
                "$job" "$index" || exit 1
            done
        ) &
        pids+=("$!")
    done
    for worker in "${pids[@]}"; do wait "$worker" || ended_early=1; done
    return "$ended_early"
}

# Worker controls: a job that fails is reported, only after every worker has
# ended, and a job that never ran has no result to read.
mkdir "$temp_dir/workers"
control_job() {
    [[ "$1" != 1 ]] || return 1
    [[ "$1" != 2 ]] || sleep 1
    : >"$temp_dir/workers/$1"
}
if in_parallel control_job 8; then fail 'control: a worker that ended early was not reported'; fi
[[ -z "$(jobs -rp)" ]] || fail 'control: a worker outlived the wait'
[[ -e "$temp_dir/workers/2" && -e "$temp_dir/workers/6" ]] || fail 'control: the wait did not cover a slow worker'
[[ ! -e "$temp_dir/workers/5" ]] || fail 'control: a worker went on after its job failed'

(cd "$root" && swift build >/dev/null) || fail 'swift build failed'
bin="$(cd "$root" && swift build --show-bin-path)"
# Swift Build puts the Swift modules beside the products and the module maps of
# the C targets with its intermediate files.
modules="$bin"
[[ -d "$modules/VPNCore.swiftmodule" || -f "$modules/VPNCore.swiftmodule" ]] || fail "no Swift modules in $modules"
maps="$bin/../../Intermediates.noindex/GeneratedModuleMaps"

# The hand list must equal the package's product targets.
package="$(cd "$root" && swift package dump-package)"
derived="$(jq -r '[.products[].targets[]] | unique | .[]' <<<"$package")"
listed="$(printf '%s\n' "${production_modules[@]}" | sort -u)"
[[ "$derived" == "$listed" ]] \
    || fail "production_modules differs from the package products: $(diff <(printf '%s\n' "$listed") <(printf '%s\n' "$derived") | grep '^[<>]' | tr '\n' ' ')"

# C targets: non-test targets whose directory has no Swift source. Symbol
# graph extraction for a Swift module that imports one needs its module map.
c_module_flags=()
while IFS=$'\t' read -r target directory; do
    if [[ -z "$(find "$root/$directory" -name '*.swift' -print -quit)" ]]; then
        map="$maps/$target.modulemap"
        [[ -f "$map" ]] || fail "C target $target has no module map at $map"
        c_module_flags+=(-Xcc "-fmodule-map-file=$map")
    fi
done < <(jq -r '.targets[] | select(.type != "test") | [.name, (.path // ("Sources/" + .name))] | @tsv' <<<"$package")
(( ${#c_module_flags[@]} > 0 )) || fail 'no C target found; the module-map handling is untested'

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

# Writes the fixture and compiles it to SIL. The log is left at
# "$temp_dir/$name.log" and the compiler's exit status at
# "$temp_dir/$name.status".
compile_fixture() {
    local name="$1" module="$2" type="$3" use="$4"
    local source="$temp_dir/$name.swift"
    local status=0
    {
        printf 'import Foundation\nimport %s\n\n' "$module"
        fixture_body "$use" "$type"
    } >"$source"
    xcrun swiftc -emit-sil -o /dev/null -diagnostic-style=llvm -I "$modules" "$source" \
        >"$temp_dir/$name.log" 2>&1 || status=$?
    printf '%s\n' "$status" >"$temp_dir/$name.status"
}

# The recorded exit status of a fixture's compile. A missing or malformed one
# means that it was never compiled, which fails the whole check.
compiled() {
    local name="$1" status
    [[ -f "$temp_dir/$name.status" ]] || fail "$name was not compiled"
    status="$(<"$temp_dir/$name.status")"
    [[ "$status" =~ ^[0-9]+$ ]] || fail "$name has no compile status"
    [[ "$status" == 0 ]]
}

# Returns 0 when the compiled fixture was rejected with the expected
# diagnostic, otherwise prints why and returns 1.
rejected_as_expected() {
    local module="$1" type="$2" use="$3"
    local name="reject-$module-$type-$use"
    local expected
    expected="$(expected_diagnostic "$use" "$type")"
    if compiled "$name"; then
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
        [.[].symbols[] | select(.pathComponents == ($type | split("."))) | .identifier.precise] as $ids
        | .[].relationships[]
        | select(.kind == "conformsTo" and (.source as $s | $ids | index($s)))
        | (.targetFallback // .target)
        | select(. as $t | $denied | index($t))
    ' "$directory"/*.symbols.json | sort -u
}

# Every fixture is compiled first, several at once; the results are read in
# order below. LeaseID is the fixture control's type.
fixture_jobs=()
for entry in "${secret_types[@]}"; do
    module="${entry%%:*}"
    type="${entry##*:}"
    fixture_jobs+=("allow-$module-$type $module $type allowed")
    for use in "${forbidden_uses[@]}"; do fixture_jobs+=("reject-$module-$type-$use $module $type $use"); done
done
for use in "${forbidden_uses[@]}"; do fixture_jobs+=("reject-PrivilegedIPC-LeaseID-$use PrivilegedIPC LeaseID $use"); done
compile_job() {
    local name module type use
    read -r name module type use <<<"${fixture_jobs[$1]}"
    compile_fixture "$name" "$module" "$type" "$use"
}
in_parallel compile_job "${#fixture_jobs[@]}" || fail 'a fixture worker ended early'

# Fixtures.
for entry in "${secret_types[@]}"; do
    module="${entry%%:*}"
    type="${entry##*:}"
    compiled "allow-$module-$type" \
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
# Each extractor writes into a directory of its own; `graphs` then holds all of
# them, since the queries read every module together.
mkdir -p "$temp_dir/graphs" "$temp_dir/extracted"
sdk="$(xcrun --show-sdk-path)"
target="$(uname -m)-apple-macosx15.0"
graph_job() {
    local module="${production_modules[$1]}" status=0
    mkdir "$temp_dir/extracted/$module"
    xcrun swift-symbolgraph-extract \
        -module-name "$module" -I "$modules" -sdk "$sdk" -target "$target" \
        -minimum-access-level private -output-dir "$temp_dir/extracted/$module" "${c_module_flags[@]}" \
        >"$temp_dir/graph-$module.log" 2>&1 || status=$?
    printf '%s\n' "$status" >"$temp_dir/graph-$module.status"
}
# Moves one module's graphs from directory $2 to $3. Returns 1 without the
# module's own graph, whatever the extractor's exit status, or when a file of
# that name is already there.
collect_graphs() {
    local module="$1" from="$2" to="$3" file
    [[ -s "$from/$module.symbols.json" ]] || return 1
    for file in "$from"/*.symbols.json; do
        [[ ! -e "$to/${file##*/}" ]] || return 1
        mv "$file" "$to/" || return 1
    done
}
mkdir "$temp_dir/no-graph" "$temp_dir/no-graph/from" "$temp_dir/no-graph/to"
if collect_graphs VPNCore "$temp_dir/no-graph/from" "$temp_dir/no-graph/to"; then
    fail 'control: an extraction that wrote no graph was accepted'
fi
printf '{}\n' >"$temp_dir/no-graph/from/Other@VPNCore.symbols.json"
if collect_graphs VPNCore "$temp_dir/no-graph/from" "$temp_dir/no-graph/to"; then
    fail "control: an extraction without the module's own graph was accepted"
fi
in_parallel graph_job "${#production_modules[@]}" || fail 'a symbol graph worker ended early'
for module in "${production_modules[@]}"; do
    compiled "graph-$module" \
        || fail "symbol graph extraction failed for $module: $(head -3 "$temp_dir/graph-$module.log")"
    collect_graphs "$module" "$temp_dir/extracted/$module" "$temp_dir/graphs" \
        || fail "no symbol graph was written for $module"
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
printf 'public struct ZeoProbeMarker { public init() {} }\npublic enum ZeoProbeOuter { public struct Inner { public init() {} } }\n' >"$cross/Owner.swift"
printf 'import ZeoProbeOwner\nextension ZeoProbeMarker: @retroactive CustomStringConvertible {\n    public var description: String { "marker" }\n}\nextension ZeoProbeOuter.Inner: @retroactive CustomStringConvertible {\n    public var description: String { "inner" }\n}\n' >"$cross/Adder.swift"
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
[[ "$(denied_conformances ZeoProbeOuter.Inner "$cross/graphs")" == 'Swift.CustomStringConvertible' ]] \
    || fail 'control: the denylist query did not see a conformance on a nested type'

# Stored-field rule (header item 4).
#
# members.jq turns symbol graphs into one record per instance property and enum
# case: its owner's full path, the member name, the full names of every type
# identifier in its declaration, with typealiases expanded, and whether the
# declaration (or a typealias it names, to any depth) spells an array of bytes.
cat >"$temp_dir/members.jq" <<'JQ'
[.[].symbols[]] as $syms
| ($syms | map({key: .identifier.precise, value: (.pathComponents | join("."))}) | from_entries) as $names
| def ids: [.declarationFragments[] | select(.kind == "typeIdentifier")
            | ((if .preciseIdentifier then $names[.preciseIdentifier] else null end) // .spelling)];
  ($syms | map(select(.kind.identifier == "swift.typealias") | {key: (.pathComponents | join(".")), value: ids})
   | from_entries) as $aliases
# Expands typealiases to a fixed point within a depth limit (a cycle cannot
# compile). A chain still unexpanded after the last pass fails the gate.
| def expand: reduce range(0; 32) as $_ (.; map(. as $i | ($aliases[$i] // [$i])) | flatten | unique)
  | if any(.[]; $aliases[.] != null) then error("typealias chain deeper than 32 levels") else . end;
  def spelled: [.declarationFragments[].spelling] | join("");
  def bytearray: test("(\\[|Array<|ArraySlice<)\\s*(Swift\\.)?(Optional<\\s*(Swift\\.)?)?(UInt8|Int8|CChar)\\s*\\??\\s*>?\\s*(\\]|>)");
  ($syms | map(select(.kind.identifier == "swift.typealias")
                | {key: (.pathComponents | join(".")), value: {direct: (spelled | bytearray), ids: ids}})
   | from_entries) as $aliasinfo
# Aliases that spell a byte array, directly or through another such alias.
| (reduce range(0; 32) as $_ ($aliasinfo | to_entries | map(select(.value.direct) | .key);
     . as $known | ($known + ($aliasinfo | to_entries
       | map(select(any(.value.ids[]; . as $i | $known | index($i))) | .key))) | unique)) as $bytealiases
| [$syms[]
   | select(.kind.identifier == "swift.property" or .kind.identifier == "swift.enum.case")
   | {owner: (.pathComponents[:-1] | join(".")),
      member: (.pathComponents[-1] | split("(")[0]),
      bytes: ((spelled | bytearray) or any(ids[]; . as $i | $bytealiases | index($i))),
      ids: (ids | expand)}]
| unique
JQ

# rules.jq applies Rules A and B to the member records and prints one line per
# violation.
cat >"$temp_dir/rules.jq" <<'JQ'
def has($x): any(.[]; . == $x);
. as $members
| ($members | map(select((.owner + "." + .member) as $m | $computed | has($m) | not))) as $stored
| ($stored
   | map(select(.ids as $i | any($roots[]; . as $r | $i | has($r))) | .owner)
   | unique
   | map(select(. as $o | $roots | has($o) | not))) as $found
# Listed containers that store a root, then, to a fixed point, those that
# store another valid listed container.
| def storesAny($types): . as $owner | $stored | any(.[]; .owner == $owner and any(.ids[]; . as $i | $types | has($i)));
  ($containers | map(select(storesAny($roots)))) as $direct
| (reduce range(0; 32) as $_ ($direct; . as $valid | ($valid + ($containers | map(select(storesAny($valid))))) | unique))
  as $valid
| ($roots + $containers + $permitted) as $allowed
| ($found[] | select(. as $f | $containers | has($f) | not) | "unlisted container: \(.)"),
  ($containers[] | select(. as $c | ($marked | has($c) | not) and ($valid | has($c) | not))
   | "listed container stores no root: \(.)"),
  ($stored[]
   | select(.owner as $o | ($roots | has($o)) or ($containers | has($o)))
   | select((.owner + "." + .member) as $m | $exceptions | has($m) | not)
   | . as $s
   | (.ids[] | select(. as $i | $allowed | has($i) | not) | "\($s.owner).\($s.member) stores \(.)"),
     (select($s.bytes) | "\($s.owner).\($s.member) stores a byte array"))
JQ

json_list() {
    if (( $# == 0 )); then printf '[]'; else printf '%s\n' "$@" | jq -R . | jq -s -c .; fi
}

# Prints each stored-field violation for the graphs in directory $1, with the
# roots, containers and marked containers given as JSON arrays.
stored_field_violations() {
    local directory="$1" roots="$2" containers="$3" marked="$4"
    if ! jq -s -f "$temp_dir/members.jq" "$directory"/*.symbols.json >"$directory/members.json" 2>"$directory/members.err"; then
        # Printed as a violation, so the caller fails closed.
        printf 'members query failed: %s\n' "$(head -1 "$directory/members.err")"
        return
    fi
    jq -r -f "$temp_dir/rules.jq" "$directory/members.json" \
        --argjson roots "$roots" --argjson containers "$containers" --argjson marked "$marked" \
        --argjson permitted "$(json_list "${permitted_types[@]}")" \
        --argjson exceptions "$(json_list "${permitted_exceptions[@]}")" \
        --argjson computed "$(json_list "${computed_members[@]}")" \
        2>&1 || true
}

base_roots=(SecretBytes SecretBytesBuilder LeaseCapability)
for entry in "${secret_types[@]}"; do base_roots+=("${entry##*:}"); done
container_names=()
for entry in "${secret_containers[@]}"; do container_names+=("${entry##*:}"); done
marked_names=()
for entry in "${marked_containers[@]}"; do marked_names+=("${entry%%:*}"); done

violations="$(stored_field_violations "$temp_dir/graphs" "$(json_list "${base_roots[@]}")" \
    "$(json_list "${container_names[@]}")" "$(json_list "${marked_names[@]}")")"
[[ -z "$violations" ]] || fail "stored-field rule: $(tr '\n' ';' <<<"$violations")"

# The actual response handoff must be classified, even through Optional.
challenge_control_containers=()
for name in "${container_names[@]}"; do
    [[ "$name" == ChallengeHandoff ]] || challenge_control_containers+=("$name")
done
challenge_control="$(stored_field_violations "$temp_dir/graphs" "$(json_list "${base_roots[@]}")" \
    "$(json_list "${challenge_control_containers[@]}")" "$(json_list "${marked_names[@]}")")"
grep -Fx 'unlisted container: ChallengeHandoff' <<<"$challenge_control" >/dev/null \
    || fail 'unlisted ChallengeHandoff control did not fire'

# Prints each computed member that no longer exists in members.json $1; a
# stale entry would exempt a new stored property of the same name.
stale_computed_members() {
    local members="$1"; shift
    local member
    for member in "$@"; do
        jq -e --arg owner "${member%.*}" --arg name "${member##*.}" \
            'any(.[]; .owner == $owner and .member == $name)' "$members" >/dev/null \
            || printf '%s\n' "$member"
    done
}

# Prints each marker (Type:Owner.member) whose root member in members.json $1
# no longer stores the marked type.
stale_markers() {
    local members="$1"; shift
    local entry marked holder
    for entry in "$@"; do
        marked="${entry%%:*}" holder="${entry#*:}"
        jq -e --arg owner "${holder%.*}" --arg name "${holder##*.}" --arg type "$marked" \
            'any(.[]; .owner == $owner and .member == $name and any(.ids[]; . == $type))' "$members" >/dev/null \
            || printf '%s\n' "$entry"
    done
}

stale="$(stale_computed_members "$temp_dir/graphs/members.json" "${computed_members[@]}")"
[[ -z "$stale" ]] || fail "computed member no longer exists: $(tr '\n' ' ' <<<"$stale")"
stale="$(stale_markers "$temp_dir/graphs/members.json" "${marked_containers[@]}")"
[[ -z "$stale" ]] || fail "marker is stale: $(tr '\n' ' ' <<<"$stale")"

# Stored-field controls: a scratch module plants each bypass the rule must
# catch, plus an owner it must not require in any list.
probe="$temp_dir/stored-field"
mkdir -p "$probe/modules" "$probe/graphs"
cat >"$probe/Probe.swift" <<'SWIFT'
import Foundation
import VPNCore

// Roots for this run: a move-only root with a [CChar] field, an enum root with
// a String payload.
public struct ProbeCharsRoot: ~Copyable {
    var secret: SecretBytes
    var raw: [CChar]
}

public enum ProbeEnumRoot: ~Copyable {
    case secret(SecretBytes)
    case text(String)
}

// Unlisted containers.
final class ProbeBoxClass {
    var secret: SecretBytes? = nil
}

public struct ProbeHolder<T: ~Copyable>: ~Copyable {
    var value: T
}

struct ProbeHolderOwner: ~Copyable {
    var held: ProbeHolder<SecretBytes>?
}

enum ProbeOuter {
    final class Box {
        var secret: SecretBytes? = nil
    }
}

public final class ProbePrivateSet {
    public private(set) var secret: SecretBytes? = nil
}

final class ProbeDidSet {
    var secret: SecretBytes? = nil {
        didSet {}
    }
}

public typealias ProbeBlob = SecretBytes

final class ProbeAliasHolder {
    var blob: ProbeBlob? = nil
    var raw: [CChar] = []
}

// A three-level alias chain.
public typealias ProbeBlobA = SecretBytes
public typealias ProbeBlobB = ProbeBlobA
public typealias ProbeBlobC = ProbeBlobB

final class ProbeAliasChainHolder {
    var blob: ProbeBlobC? = nil
    var raw: [CChar] = []
}

// A listed container that also stores a string map.
final class ProbeListedContainer {
    var secret: SecretBytes? = nil
    var labels: [String: String] = [:]
}

// An owner: it stores a listed container, a String and a Task, and must not be
// required in any list.
final class ProbeOwner {
    var box: ProbeListedContainer = ProbeListedContainer()
    var name: String = ""
    var task: Task<Void, Never>? = nil
}

// A listed container with byte arrays in each spelling, which must each be
// reported, and a scalar UInt8, which must not.
public typealias ProbeBytes = [UInt8]
public typealias ProbeBytesAgain = ProbeBytes

final class ProbeByteArrays {
    var secret: SecretBytes? = nil
    var sugared: [UInt8] = []
    var generic: Array<UInt8> = []
    var signed: [Int8]? = nil
    var chars: ContiguousArray<CChar> = []
    var aliased: ProbeBytesAgain = []
    var optionalElements: [UInt8?] = []
    var optionalGeneric: Array<Optional<UInt8>>? = nil
    var scalar: UInt8 = 0
}

// A listed owner: listed through the transitive rule, so its String field
// must be reported, and it must not be reported as storing no root.
final class ProbeListedOwner {
    var box: ProbeListedContainer = ProbeListedContainer()
    var name: String = ""
}
SWIFT
xcrun swiftc -emit-module -parse-as-library -module-name ZeoProbeSecrets -target "$target" -I "$modules" \
    -emit-module-path "$probe/modules/ZeoProbeSecrets.swiftmodule" "$probe/Probe.swift" >"$probe/build.log" 2>&1 \
    || fail "stored-field control: probe module did not build: $(grep -F 'error:' "$probe/build.log" | head -3)"
xcrun swift-symbolgraph-extract \
    -module-name ZeoProbeSecrets -I "$probe/modules" -I "$modules" -sdk "$sdk" -target "$target" \
    -minimum-access-level private -output-dir "$probe/graphs" >>"$probe/build.log" 2>&1 \
    || fail 'stored-field control: symbol graph extraction failed for the probe module'
probe_violations="$(stored_field_violations "$probe/graphs" \
    "$(json_list "${base_roots[@]}" ProbeCharsRoot ProbeEnumRoot)" \
    "$(json_list ProbeListedContainer ProbeListedOwner ProbeByteArrays)" '[]')"
for expected in \
    'ProbeByteArrays.sugared stores a byte array' \
    'ProbeByteArrays.generic stores a byte array' \
    'ProbeByteArrays.signed stores a byte array' \
    'ProbeByteArrays.aliased stores a byte array' \
    'ProbeByteArrays.chars stores a byte array' \
    'ProbeByteArrays.optionalElements stores a byte array' \
    'ProbeByteArrays.optionalGeneric stores a byte array' \
    'ProbeListedOwner.name stores String' \
    'ProbeCharsRoot.raw stores CChar' \
    'ProbeEnumRoot.text stores String' \
    'unlisted container: ProbeBoxClass' \
    'unlisted container: ProbeHolderOwner' \
    'unlisted container: ProbeOuter.Box' \
    'ProbeListedContainer.labels stores String' \
    'unlisted container: ProbePrivateSet' \
    'unlisted container: ProbeDidSet' \
    'unlisted container: ProbeAliasHolder' \
    'unlisted container: ProbeAliasChainHolder'; do
    grep -Fx -- "$expected" <<<"$probe_violations" >/dev/null \
        || fail "stored-field control: missed \"$expected\" (got: $(tr '\n' ';' <<<"$probe_violations"))"
done
! grep -F 'ProbeByteArrays.scalar' <<<"$probe_violations" >/dev/null \
    || fail 'stored-field control: a scalar UInt8 was reported as a byte array'
! grep -Fx 'listed container stores no root: ProbeListedOwner' <<<"$probe_violations" >/dev/null \
    || fail 'stored-field control: the transitive rule rejected a listed owner'
! grep -E '(^|[^A-Za-z])ProbeOwner' <<<"$probe_violations" >/dev/null \
    || fail "stored-field control: an owner was required in a list: $(grep -F ProbeOwner <<<"$probe_violations")"
# The alias expansion fails, rather than stopping quietly, on a chain deeper
# than its depth limit.
deep="$temp_dir/deep-alias"
mkdir -p "$deep/modules" "$deep/graphs"
{
    printf 'import VPNCore\npublic typealias ProbeDeep0 = SecretBytes\n'
    for level in $(seq 1 40); do printf 'public typealias ProbeDeep%d = ProbeDeep%d\n' "$level" "$((level - 1))"; done
    printf 'final class ProbeDeepHolder {\n    var blob: ProbeDeep40? = nil\n}\n'
} >"$deep/Deep.swift"
xcrun swiftc -emit-module -parse-as-library -module-name ZeoProbeDeepAlias -target "$target" -I "$modules" \
    -emit-module-path "$deep/modules/ZeoProbeDeepAlias.swiftmodule" "$deep/Deep.swift" >"$deep/build.log" 2>&1 \
    || fail "deep-alias control: probe module did not build: $(grep -F 'error:' "$deep/build.log" | head -3)"
xcrun swift-symbolgraph-extract \
    -module-name ZeoProbeDeepAlias -I "$deep/modules" -I "$modules" -sdk "$sdk" -target "$target" \
    -minimum-access-level private -output-dir "$deep/graphs" >>"$deep/build.log" 2>&1 \
    || fail 'deep-alias control: symbol graph extraction failed'
grep -F 'members query failed' <<<"$(stored_field_violations "$deep/graphs" "$(json_list "${base_roots[@]}")" '[]' '[]')" >/dev/null \
    || fail 'deep-alias control: an unconverged typealias chain did not fail the query'

# Rule A both ways: a listed type that stores no root fails.
grep -Fx 'listed container stores no root: ProbeNotAContainer' <<<"$(stored_field_violations "$probe/graphs" \
    "$(json_list "${base_roots[@]}")" "$(json_list ProbeNotAContainer)" '[]')" >/dev/null \
    || fail 'stored-field control: a listed type that stores no root was accepted'
# A stale computed entry and a stale marker fail.
[[ "$(stale_computed_members "$temp_dir/graphs/members.json" SecretBytes.noSuchMember)" == 'SecretBytes.noSuchMember' ]] \
    || fail 'stored-field control: a stale computed member was accepted'
[[ "$(stale_markers "$temp_dir/graphs/members.json" AttemptSecrets:AttemptCredentials.slots)" == 'AttemptSecrets:AttemptCredentials.slots' ]] \
    || fail 'stored-field control: a stale marker was accepted'

printf 'Noncopyable secret check passed: %d types x %d forbidden uses, positive fixtures, denylist, %d listed containers, the stored-field rule, and controls.\n' \
    "${#secret_types[@]}" "${#forbidden_uses[@]}" "${#secret_containers[@]}"
