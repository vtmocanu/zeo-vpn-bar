# PRD #3 M1 design-wave reports (verbatim record)

Companion to `prd-3-m1.md`. Reports as received by the team lead on 2026-09-26, all read at `1036972`. The brief's A0 amendment records the decisions taken from them. Citations (`file:line`) are pinned to `1036972`; re-derive before relying on one.

## 1. auditor-m1 (Q5 primary, Q2 security half)

Tree evidence, re-derived (measured): the worktree is on HEAD 1036972 and `status --short` is empty. HEAD~1 is c86fd19. Everything read-only; probes ran in a scratchpad with single-file swiftc. `task scan:secrets` not run (diff is two docs, no code). A grep of the PRD and brief for private company names, prior-art names and `/Users/` returned 0 hits.

### Existing mechanisms (measured)

- SecretBytes: `Sources/VPNCore/CredentialContracts.swift:114` `public struct SecretBytes: ~Copyable, @unchecked Sendable {`; only initializer `:117 public init(copying bytes: borrowing [UInt8])`; wipe `:108 memset(pointer, 0, count)` in `WipeableByteBuffer.deinit`. No in-place or append initializer.
- Strict parser: `StrictJSONParser.swift:45 public static func parse(_ data: Data) throws -> JSONValue`; `:47 let bytes = [UInt8](data)` copies the whole frame, unwiped; `:209 parseString() throws -> String` uses `:211 var out: [UInt8] = []` (growable, no reserve), then `:230 String(bytes: out, encoding: .utf8)`; `JSONValue.swift:12 case string(String)`.
- Decode entry: `WireEnvelopeCodec.swift:68 public static func decodeRequestFrame(_ data: Data) -> RequestFrameResult`; `:6 public enum RequestFrameResult: Sendable` is Copyable; `:22 public let payload: JSONValue`.
- Envelope limits (`WireContract.swift`): `:7 maximumFrameBytes = 65_536` charged on `data.count` (WireEnvelopeCodec.swift:70); `:8` depth 8, `:9` 32 members, `:10` 128 elements, `:11` 1_024 nodes, `:12 maximumStringBytes = 4_096`; `:6 supportedProtocolVersions: [UInt16] = [1]`. 4,096-character chunks and a 4,096-byte cookie sit exactly at the cap (`<=`), accepted.
- Capability is a pre-existing String path: decode `RequestPayloadDecoders.swift:131` (`encoded` is a `String`); encode `PayloadEncoders.swift:40-44` (`Base64URLCodec.encode([UInt8](buffer))`, `.string(capability)`). `Base64URLCodec.decode(_:expectedByteCount:)` is fixed-length only.
- Noncopyable gate (`Scripts/check-noncopyable-secrets.sh`): `:36 secret_types=(` 8 types including `LeaseQueryRequest`, `LeaseRemoveRequest`; `:48 production_modules=(` hand-written list of 9; `:76 forbidden_uses=(describing interpolation mirror json consume-twice)`; denylist query `:156 select(.pathComponents == [$type])`.

### Blocking

- **B1 (High) SecretBytes cannot be built without an unwiped copy.** Only `init(copying: [UInt8])`, no append; M4 must decode each chunk to `[UInt8]` and concatenate up to 30,720 bytes before wrapping. The parser also leaves the whole frame in the `:47` copy plus freed `:211` buffers. PRD:300's residual covers "the Data delivered by XPC, and Swift-internal copies", not the codec's own buffers. Fix: M1 freezes a fixed-capacity initializer (e.g. `init(capacity:initializingWith:)`) or a move-only builder with append; the secret-path scanner decodes straight into it; the frame is parsed in place over `Data.withUnsafeBytes` or its scratch buffer is wiped.
- **B2 (High) secret-path rule covers half the channels.** PRD:197 covers helper XPC decode and helper runner-frame encoder; M4 validation (PRD:338) checks only those. Uncovered: app→auth runner (login password, certificate passphrase, challenge answers); auth runner→app (cookie); helper→tunnel runner decode side in M3; the app's `engine.start` encode. `encodeRequestFrame(payload: JSONValue)` exists and the capability precedent is String-based, so M4's client will build the cookie as a `String` unless M1 freezes otherwise. Fix: the runner-protocol schema freezes a secret-path list per frame type and direction; M1 freezes a client API like `engineStart(_ request: consuming EngineStartRequest)` that never builds a `JSONValue` for secret members.
- **B3 (High) the move-only gate cannot detect a String-typed secret field.** Probe (swiftc 6.3.2, `-swift-version 6`, `-emit-sil`): `public struct ChallengeResponse: ~Copyable { public let formID: String; public let answer: String }` compiled with 0 errors together with `"\(l.answer)"`, `String(describing: l.answer)`, `JSONEncoder().encode(l.answer)`. Whole-value fixtures still reject the type, so it passes. Fix: freeze exact field types (all secrets `SecretBytes`); gate step reading stored properties from symbol-graph `declarationFragments`, rejecting `String`/`Data`/`[UInt8]`/`Substring` unless allowlisted, with a planted String-field control.
- **B4 (Medium-High) gate coverage.** (a) Probe: the denylist query cannot see nested types (`Outer.Inner` conformance returned `[]` for both names; top-level `Flat` returned it). Fix: top-level names or split `$type` on `.`, nested-type control. (b) `production_modules` lacks EngineRunnerProtocol, OpenConnectEngine, the runner; nothing asserts it matches `Package.swift`; derive from `swift package dump-package`. (c) Types in an Xcode-only tool target are invisible to `swift build` and the symbol graph; secret types live only in SwiftPM library modules. (d) PRD:198 names 2 entries; by precedent also the engine.status/stop requests, the frame-decode result enum, the auth result carrying the cookie, each secret-bearing runner frame type, the runtime lease handle if move-only.
- **B5 (High consequence; inferred) truncated pins through a loose runner-protocol type.** OpenConnect matches pins by prefix, 4-character minimum (PRD:316). Pins travel as the auth runner's pin list, the tunnel runner's `serverPin`, the auth result's matched pin; if that type is `String`, a 4-character pin reaches `openconnect_check_peer_cert_hash` (~24 bits). Fix: one `ServerKeyPin` type in VPNCore, validating-only init, no public memberwise init, used everywhere; runner re-checks the exact 55-byte grammar before calling the library.
- **B6 (Medium; inferred) stale-response matching keys on a gateway-chosen identifier.** PRD:264 ties responses to profile, attempt, form identifiers; the form identifier is gateway-chosen and not unique (`_challenge`, reused on retry, PRD:314), so a late response to prompt N is accepted for N+1. PRD:163 gives the form id no bound. Fix: runner-assigned monotonic `promptSequence`; key `ChallengeResponse` on (profileID, attemptID, promptSequence); bound form id (≤64 printable ASCII).
- **B7 (Medium) GatewayAuthForm and ChallengeResponse shapes.** `GatewayAuthForm.Field` has no value/default member (else a later "show autofilled" puts the password in Copyable Equatable UI state). `ChallengeResponse` carries every field value, including text and select answers, as `SecretBytes`. Swift 6.0 has no `[SecretBytes]`; freeze the container now (e.g. private final-class box like `AttemptSecrets.swift:6 SecretCell`), or M7/M8 will reach for `[String: String]`.
- **B8 (Medium) scan allowlist granularity and regex gaps once C is scanned.** Probe on `RepositorySourceScanTests.swift:30` (currently flags `execvpe(` and `execv(`). Misses: `fork ()`, `execve (path, …)`; `__fork()`, `__execve(`, `__posix_spawn(`, `syscall(SYS_execve, …)`; `AuthorizationExecuteWithPrivileges(`, `NSUserUnixTask`, `NSAppleScript`, `dlsym(…"execve")`. Fix: allowlist as (exact repo-relative path, launch rule only, exact token set); `launch.c` allowed `fork` and `execve` only; stays under stdio/logging rules; allow `\s*` before `(`; add tokens, each with a planted control.
- **B9 (Medium; inferred) cross-lease attemptID.** `engine.status`/`engine.stop` verify the capability first, then look up by (leaseID, attemptID); lease B's attemptID with lease A's valid tuple answers `notFound`, byte-identical to unknown. Freeze a fixture; both halves of the predicate pass on obvious fixtures, so it is unpinned today.
- **B10 (Medium-High; inferred) runner-frame streams have no item cap on the app side.** PRD:231's ring and rate limit apply only to helper-side handling. Auth-runner→app has no cap on frame count or form rounds; the 60 s timeout pauses while a prompt waits (PRD:267). Fix: declared-length check (0 < n ≤ 65,536, before allocation), a maximum number of form rounds per attempt, an app-side diagnostics ring.
- **B11 (Low-Medium) the M1 stub must fail closed.** The decode stub returns `invalidRequest` for any frame containing a secret path rather than falling through to the String parser.

### Non-blocking

- N1 (Low) PRD:188 "exactly one encoding" is false as worded: `["<4096>"]` and `["<4096>", ""]` encode the same 3,072-byte file; `[""]` a 0-byte file. Require each chunk to decode to ≥1 byte (≥2 chars), last chunk length not ≡ 1 mod 4, canonical trailing bits.
- N2 (Low) optional `engine.start` fields: absent vs `null` unstated (codec requires exact key sets); co-occurrence unstated (`pkcs12Chunks` iff `certificatePassphrase`, only with `anyConnect`).
- N3 (Low-Medium; probe) PRD:140's username rule is narrower than the existing displayName predicate (`VPNProfile.swift`, `CharacterSet.controlCharacters` = Cc+Cf); probe shows it contains U+200B, U+200D, U+2060, U+FEFF, U+00AD, U+E0001, so `user\u{200B}` passes the PRD wording but fails the existing predicate. PRD:273's display list is narrower than `DisplayText.swift:10-12` (Cc, Cf, Zl, Zp); tag characters slip through. Freeze both by general category.
- N4 (Low) `clientIdentityID` has no uniqueness rule; deleting profile A removes B's identity if shared. Freeze catalog uniqueness; the executor re-checks references.
- N5 (Low; inferred) `connectURL` should reject userinfo, query, fragment; `gatewayAddress` should reject zone IDs.
- N6 (Low) secret paths reject any JSON escape in raw form.
- N7 the lease capability still goes through `String`; predates PRD #3; migrate once B1's initializer exists.
- N8 (Medium; inferred) `HeldLease` (`HeldLease.swift:7`) is internal and not Sendable; the handle given to `makeSession` must not expose capability bytes to OpenConnectEngine and must refuse after `takeCapability` or attempt end; it performs only the three engine operations.
- N9 Swift 6.0 proof not possible on this host (only Swift 6.3.2). On 6.3.2 `-swift-version 6` a `~Copyable` enum with `.transport(Int)`, `.generic(CopyableStruct)`, `.engineStart(~Copyable struct with SecretBytes-like and Optional<~Copyable> fields)` routed with `switch consume` compiled cleanly.

Below the bar: the statically linked OpenConnect's script support calls `exec*`, invisible to the source scan; `RLIMIT_NPROC=1` and the UID sweep are the real controls. For enum secret types the gate's expected diagnostics still match (not a finding).

## 2. fact-checker-m1 (Q7)

SHA read: 1036972 (`git diff --stat c86fd19 1036972` = the brief only). Worktree clean before and after.

### REFUTED / AMBIGUOUS

1. REFUTED (measured). PRD:330 "five compiled test engine doubles". There are 7 compiled `EngineAdapter` conformances (enumerated by conformance, cross-checked against all 7 `makeSession`):
   - `Tests/VPNRuntimeTests/Support/FakeEngineAdapter.swift:8`
   - `Tests/VPNRuntimeTests/Acceptance/Support/AcceptanceDoubles.swift:175` `final class Engine` nested in `enum Acceptance {}` (:9), so `Acceptance.Engine`
   - `Tests/IntegrationTests/Support/IntegrationEngine.swift:9`
   - `Tests/VPNRuntimeTests/PostStartWipeTests.swift:61` `BoxProbeEngine`
   - `Tests/VPNRuntimeTests/SlowStartProbeTests.swift:70` `SlowStartEngine`
   - `Tests/ZeoVPNBarUITests/Support/FakeEngineAdapter.swift:7` (a second, distinct type with the same name)
   - `Tests/ZeoVPNBarUITests/Acceptance/AcceptanceRig.swift:113` `AccEngine` (not listed)
   Other matches are string fixtures (HygieneAcceptanceTests.swift:84, HonestyAndHygieneTests.swift:229/238, ProductionSourceScanAcceptanceTests.swift:81).
2. REFUTED (measured). PRD:365 "a debug app uses its in-process transport": `AppComposition.swift:46-51` returns `LazyLiveTransport()` under `ZEOVPN_LIVE_XPC`, else `UnavailableHelperTransport()`; `InProcessTransport` (`PrivilegedIPCTransport.swift:30`, :38) has no call site in Sources/ or App/. The lane conclusion holds; the reason is wrong. "No build configuration defines ZEOVPN_LIVE_XPC" CONFIRMED (only Taskfile.yml:89 and the forged-removal script pass `-D`).
3. AMBIGUOUS. PRD:330's bare `FakeEngineAdapter`; "five" fits only the one-type reading.
4. INCOMPLETE LIST. `CredentialJourneyAcceptanceTests.swift:213` and `StaleEventTests.swift:144` compare `.engineChallenge` without a payload; Sources matches `ProfileRuntime.swift:400/401/407/439`, `ConnectControl.swift:91` also need touching.

### CONFIRMED (measured unless marked)

- `operationAndErrorAllowlistsAreExact` PrivilegedIPCContractTests.swift:55; protocol-version assertion :13 inside `wireContractFreezesEnvelopeAndLimits` (:10); `profileExtensionsRemainNullOnlyInM1` VPNProfileTests.swift:47; `noEngineShipsInSources` HygieneAcceptanceTests.swift:247 (scans all of `Sources`, :248).
- Protocol version 1 (WireContract.swift:6); envelope v1 (contract test :11).
- Limits WireContract.swift:7-12; nodes charged per value not key (StrictJSONParser.swift:87, :114); string cap inclusive on decoded bytes (:223/:227). Recomputed: engine.start 27 nodes; 49,715 bytes; ceil(1024·4/3)=1,366; pin 55; UUIDs 108; capability 43 (LeaseCapability.swift:9).
- Cleanup manifest v2, legacy v1 (CleanupManifest.swift:147, :150); `CleanupStep` :37 two cases.
- Journal schema v1 (LeaseJournal.swift:12); no migration path (:104 throws `unsupportedSchemaVersion`).
- `AppComposition.swift:39 adapters: .none`; `EngineAdapter.swift:63 static let none`.
- `ProductionHonestyAcceptanceTests.swift` expects every backend not installed (:32ff).
- Source scan: Swift only under `Sources` and `App` (:45, :48); launch rule :28-31; no allowlist (:61-62).
- `decodeRequestFrame` WireEnvelopeCodec.swift:68; `RequestFrameResult` (:6) Copyable `{ transportError, decoded }`; unknown operations → `unknownOperation` (HelperRequestRouter.swift:57/69; codec :101).
- `ConnectControl.failure` :102 exhaustive over 7 cases (ProfileRuntimeState.swift:31-39); `.engineChallenge` payload-less (ProfileRuntimeState.swift:9).
- `HeldLease.swift:7 final class HeldLease`, :20 `takeCapability()`.
- Credentials wiped after start (ProfileRuntime.swift:377-381). Timeouts RuntimeTimeouts.swift:9 (60 s / 15 s). Secret entry limit SecretEntry.swift:11 (4096).
- Profile schema v1; `extensionKeys = ["payload", "schemaVersion"]` (VPNProfile.swift:16); extension carries opaque `Data`, `init` always throws (:34); ProfilesCodec.swift:56-57 writes `null`, :152 rejects non-null.
- Release.xcconfig:3 `CODE_SIGNING_ALLOWED = NO`; Integration.xcconfig:13 `ZEO_SIGNED_INTEGRATION`; Development.xcconfig:5 `ZEO_FAKE_HELPER_TRANSPORT`, no `ZEOVPN_ADHOC_RUNNER`.
- All other M5/M2 paths exist; helper module is `ZeoVPNHelperCore` at `Sources/ZeoVPNHelper`.

### External claims

- Swift 6.0: noncopyable enums with payloads, `switch consume`, borrowing switch, `Optional<~Copyable>` with `take()`/`!= nil`, `~Copyable` generics, `borrowing ~Copyable` protocol-requirement parameter through `any P`, consuming noncopyable argument to an actor method: VERIFIED on `docker run swift:6.0` ("Swift version 6.0.3"), `swiftc -swift-version 6`, probes compiled and ran. Sources: SE-0390, SE-0427, SE-0432, SE-0437. Existing repo code already relies on them (CredentialState.swift:82, Operations.swift:121, WireContract.swift:139/152, ProfileRuntime.swift:342).
- 6.0 limit (measured on 6.0.3): a type with a `deinit` cannot be partially consumed ("cannot partially consume 'r' when it has a deinitializer"); without an aggregate `deinit` it compiles. SE-0437 `map`/`flatMap` still need Copyable; use `take()`/`switch`.
- Swift 6.0 is not pinned by any gate: `swift-tools-version: 6.0` is a minimum; local 6.3.2; CI `macos-latest`.
- `.define(X, .when(configuration: .debug))` under xcodebuild (measured, throwaway worktree): Development ON (`-DDEBUG -DZEOVPN_PROBE -Onone`); Integration OFF (`-O`); Release OFF. xcconfig conditions never reach package targets (confirms PRD:126, Configurations/README.md:3). Custom-name→debug/release mapping is undocumented by Apple; a secondary source says names containing "Debug" or "Development" map to debug; renaming "Development" would flip it. All SwiftPM gate builds are debug (Taskfile.yml:74/79/84/89, check-noncopyable-secrets.sh:78); none breaks from the define (inferred).

### Notes

- N1 no gate compiles package targets in release (`app:build` is Development; integration-settings is `-showBuildSettings`); the signed-path branch would never be type-checked.
- N2 exhaustive switches outside M1's list: UIMessage.swift:227/250 and `CleanupFailureCode` (ProfileRuntimeState.swift:59/69/90) for new error codes; HelperRequestRouter.swift:59, LeaseCoordinator.swift:189 and codec decoders for new operations; AppModel+Store.swift:128-131, ProfileCleanupDriver.swift:105, CleanupManifest.swift:45/52/265 for `removeClientIdentity`.
- N3 `launch.c` binding 0-2 with `STDOUT_FILENO`/`STDERR_FILENO` trips the console rule (RepositorySourceScanTests.swift:22) once C is scanned; the allowlist must be per rule.
- N4 two more engine-conformance scans in Sources/ZeoVPNBar (ProductionSourceScanAcceptanceTests.swift:21, HonestyAndHygieneTests) are fine if the adapter lives in `Sources/OpenConnectEngine`.
- N5 `production_modules` hard-coded (:44-54); new modules must be added.
- N6 golden bytes pin `"supportedProtocolVersions":[1]` (WireCodecGoldenTests.swift:32/91).

## 3. reviewer-m1 (Q4 primary, Q3/Q6 with architect)

Read at 1036972; probe in a detached scratch worktree (removed): added only contract cases/signatures, stubbed each compile error until `swift build --build-tests` passed, ran `swift test` with `[1]` and with `[1,2]`. Toolchain 6.3.2.

### Citations (measured)

Package.swift:1 tools 6.0; RepositorySourceScanTests.swift:30 launch rule, Swift-only under Sources/ and App/ (:45-48), per-file firstMatch, no allowlist (:56-66); `operationAndErrorAllowlistsAreExact` :55, version assertion in `wireContractFreezesEnvelopeAndLimits` :13 (unnamed in the PRD); `profileExtensionsRemainNullOnlyInM1` :47; 7 `makeSession` hits in 3 targets; `noEngineShipsInSources` :247; `CleanupStep` CleanupManifest.swift:37, schema 2 :147, driver switches ProfileCleanupDriver.swift:38, :106; ConnectControl.swift:102; `decodeRequestFrame` WireEnvelopeCodec.swift:68, only production caller HelperRequestRouter.swift:41; HeldLease.swift:7 (internal, not Sendable), :20; limits WireContract.swift:7-12.

### Blocking

- **B1** 7 EngineAdapter doubles, not 5 (missing `AccEngine` and the UI-test `FakeEngineAdapter`). The probe failed to compile until all 7 were patched. There are also 7 EngineSession doubles.
- **B2** Compiler errors outside M1's list once cases are added: `HelperRequestRouter.swift:59` and `LeaseCoordinator.swift:189` "switch must be exhaustive" (M5 files); `AppModel+Store.swift:129` (M8 file; the stub needs a new `PendingCleanupStep.Kind` because `text` (:22) would mislabel the step as "Release helper lease"); `CredentialJourneyAcceptanceTests.swift:213` and `StaleEventTests.swift:144` "member 'engineChallenge' expects argument of type 'GatewayAuthForm'".
- **B3** Protocol-version flip unowned. With `[1, 2]`, 8 unlisted tests fail: EndToEndTests :184-188 (5 expectations), :195, :216; WiringTests :14 (selected 2 != 1); SecretSentinelTests :283 (hardcodes version 1); HelperRouterTests `negotiateSelectsHighestCommonVersion` (:65), `negotiateWithNoCommonVersionFails` (:46); plus `wireContractFreezesEnvelopeAndLimits`. Without the flip only `operationAndErrorAllowlistsAreExact` fails (628 tests, 1 failure). Client and helper share one constant (PrivilegedHelperClient.swift:17; HelperRequestRouter.swift:29-31), so skew is inexpressible. Decide who flips, whether each operation declares its introducing version (today WireEnvelopeCodec.swift:101 maps any known token regardless), and what stubs return meanwhile.
- **B4** Lease handle and challenge API too loose: "borrowed" cannot be a Swift `borrowing` parameter (the session is `AnyObject, Sendable` and calls later; HeldLease is internal, non-Sendable, owned by the ProfileRuntime actor, ProfileRuntime.swift:80, :628) → a Sendable proxy through the runtime; define behaviour after `takeCapability()` (release in `end()` after `session.stop()`, :535-551 then :712). Engine ops have no protocol home: `HelperLeaseService` (HelperLeaseService.swift:54) has 8 conformers (PrivilegedHelperClient, UnavailableHelperLeaseService AppComposition.swift:111, 6 test doubles). Challenge delivery unspecified: `EngineSession` (EngineAdapter.swift:27-38) has no method; adding one breaks 7 session doubles unless defaulted. PRD "ignored" vs precedent `RuntimeError.staleAttempt`; a new RuntimeError case breaks UIMessage.swift:104. Form delivery to `.engineChallenge(GatewayAuthForm)` unspecified (`authenticationChallenge` has no payload). "Structured exit reasons" replace or sit beside `exited(status:)`; replacing breaks 6 test files including HygieneAcceptanceTests `emittedValuesAndFilesAreClean`.
- **B5** Profile-extension shape ambiguous: today `backendExtension: ProfileExtensionEnvelope?` wraps opaque `payload: Data` (VPNProfile.swift:31-45); `stableProfileContainsOnlyFoundationFields` pins `extensionKeys == ["payload", "schemaVersion"]` (VPNProfileTests.swift:42) plus Mirror labels, not in the PRD list. Undecided: type change, stored shape, where grammar errors go (new `VPNProfileValidationError` cases break ProfilesCodec.swift:200 (M6) and ProfileDraft.swift:~54 (M8)).

### Non-blocking

- N1 C scan needs new tokens: misses `fexecve(`, `execveat(`, `syscall(SYS_execve`, `__fork(`, `rfork(`, `daemon(`. Precedent `HelperRemovalScanTests.swift` `Rule(allowedIn:, limit:)`; `launch.c` keeps console/logging/stdio bans; `limit` ≥2 fork sites. At M1 neither allowlisted file exists: decide whether the test asserts existence and who adds it. Upstream openconnect.h v9.21 trips no rule. Planted fixtures are in-memory strings (:140).
- N2 `production_modules` (:48-58) must add new modules; by the `LeaseQueryRequest`/`LeaseRemoveRequest` precedent the engine.status/stop requests are move-only and listed, as are the frame-decode result enum and any runner type carrying the cookie.
- N3 hygiene scans constrain placement: `runtimeSourcesAvoidLoggingEnvironmentAndSecretStringConversion` (top-level VPNRuntime, bans `String(decoding`, `Logger`; allowlists two `with…Bytes` sites in AttemptSecrets.swift); `runtimeSourcesAvoidForbiddenCalls` (recursive; bans `String(data:`, `String(bytes:`, `String(cString`); `helperSourcesExposeNoPathTakingAPI` (LeaseSecretHygieneTests.swift:~172) bans "String", "path", "URL", "root" in public signatures of top-level `Sources/ZeoVPNHelper/*.swift`, non-recursive, so `Engine/**` is unscanned (gap).
- N4 "helper engine module" is not a module: `ZeoVPNHelperCore` has `path: "Sources/ZeoVPNHelper"`.
- N5 (Q6) M1 owns the Package.swift `.define`; M2 owns Development.xcconfig. Every gate compiles package targets in debug; no gate compiles the signed path or builds Integration/Release; `build:live-xpc` type-checks LIVE_XPC+ADHOC, a combination that never ships. Recommend a `swift build -c release` target. In package targets `ZEOVPN_ADHOC_RUNNER` ≡ `DEBUG`; extend the `#if DEBUG` bans to it.
- N6 ProfilesCodec.swift:55-57 writes null unconditionally: a profile saved before M6 silently loses its extension; M6 should reject rather than drop.
- N7 CleanupManifest encoder (:266) must throw for `removeClientIdentity` while schema is 2; `CleanupFailure` has no identity-file case for `ProfileCleanupDriver.failure(for:)` (:106).
- N8 new `PrivilegedIPCErrorCode` cases would hit ProfileRuntimeState.swift:81 / persisted `CleanupFailureCode`, UIMessage.swift:230, `internalFailureIsTheOnlyRetryableCode` (WireCodecGoldenTests.swift:123), HelperStatusTests `otherProtocolErrors`. Freeze "v2 adds no error codes".
- N9 no runtime state or coordinator API carries interfaceName or metadata to the UI.

### Q4 inventory vs the PRD

Missing from the PRD: `AccEngine` and the UI-test `FakeEngineAdapter`; `stableProfileContainsOnlyFoundationFields`; CredentialJourneyAcceptanceTests:213 and StaleEventTests:144; the 8 negotiation tests if M1 flips the version; `emittedValuesAndFilesAreClean` if `exited(status:)` changes; the N3 scans; `production_modules`. Listed but not needed: none. `noEngineShipsInSources` correctly stays with M7 if M1's OpenConnectEngine skeleton declares no conformance.

## 4. architect-m1 (Q1, Q2, Q3, Q6)

Read at 1036972.

### Incident

A heredoc ended an `&&` chain, so a `gsed` meant for a scratch worktree ran in `../zeo-vpn-bar-prd-3` and added one `swiftSettings: [.define("ZEOVPN_ADHOC_RUNNER", ...)]` line to `Package.swift`. Restored with `git checkout -- Package.swift`; re-checked clean at 1036972. Dirty for about 1-2 minutes.

### 1. Evidence (measured)

`Package.swift:1` tools 6.0; `Base.xcconfig` `SWIFT_VERSION = 6.0`; host Swift 6.3.2, CI unpinned. `WireEnvelopeCodec.swift:68`, `:6`, `:22`; `JSONValue.swift:9-15`; `StrictJSONParser.swift:47`, `:211`, `:230`; `WireContract.swift:12`. Capability String path `RequestPayloadDecoders.swift:126`, `:131`. `SecretBytes` copy-only (`CredentialContracts.swift:117`, wipe `:108`). `WireContract.swift:6`; client sends the same constant (`PrivilegedHelperClient.swift:17`). Exhaustive switches outside M1: `HelperRequestRouter.swift:59-69`, `LeaseCoordinator.swift:189-205`. `HeldLease.swift:7`, `:20`; only caller `ProfileRuntime.swift:712`; session created `:365` after `acquireLease` `:362`; teardown `:537` then `:551`. `EngineAdapter.swift:48`, events `:5-11`; prompt `ProfileRuntimeState.swift:9`; failure `:31-39`. 7 doubles (+7 session doubles). `VPNProfile.swift:34-36`, `:55`; `ProfilesCodec.swift:56-57`. `CleanupManifest.swift:147`, `:37-41`; switches `ProfileCleanupDriver.swift:38,106`, `AppModel+Store.swift:130`. `UIMessage.swift:104-`, `:194`. Source scan `:30-32`, `*.swift` only `:52`, console rule `:23`. Gate script `:36-45`, `:48-58`. No release-configuration gate. No layering test.

### 2. Q1 module and file map

- VPNCore (M1): `OpenConnectSettings.swift`, `ServerPin.swift`, `Identifiers.swift` (+`ClientIdentityID`, +`ChallengePromptID`), `CredentialContracts.swift` (+`SecretBytesBuilder`), `GatewayAuthForm.swift`, `ChallengeResponse.swift`, `EngineNetworkMetadata.swift`, `VPNProfile.swift` (typed `backendExtension`).
- PrivilegedIPC (M1): `WireContract.swift` (+3 operations, `[1, 2]`, key lists), `EngineOperations.swift` (requests, results, `EngineState`, `EngineExitReason`, `TunnelInterfaceName`, `EngineConnectURL`, limits).
- PrivilegedIPCCodec: M1 adds `RequestFrameDecodeResult` and the entry-point signature with a stub body; M4 implements.
- New targets: `EngineRunnerProtocol` (deps VPNCore, PrivilegedIPC, PrivilegedIPCCodec; M1 full schema + codec signatures; implementer unassigned, G1); `RunnerTrust` (links Security; injection API, verifier stubs failing closed; only target with the define; M5); `ZeoVPNHelperLaunch` C (stub; M5); `COpenConnect` C (vendored `openconnect.h` v9.21 + progress trampoline stub; no linker settings in M1; M3); `OpenConnectRunnerCore` (`OpenConnectRunnerMain.run() -> Never` stub; M3); `OpenConnectEngine` (deps VPNCore, PrivilegedIPC, VPNRuntime, HelperClient, ProfileStore, EngineRunnerProtocol, RunnerTrust; M7). Edge changes: ZeoVPNHelperCore gains EngineRunnerProtocol, RunnerTrust, ZeoVPNHelperLaunch; ZeoVPNBarUI gains OpenConnectEngine. Product `OpenConnectRunnerCore`. Test targets with one placeholder `@Test` each.
- Xcode: `OpenConnectRunner` tool target with `App/OpenConnectRunner/main.swift`; M1 does not embed or sign it (M2).
- Layering (inferred): runner never depends on VPNRuntime/HelperClient/ProfileStore/CredentialStore; helper never on VPNRuntime/OpenConnectEngine; VPNRuntime never on OpenConnectEngine.
- Measured: `openconnect.h` v9.21 `openconnect_progress_vfn` is C-variadic (lines 767-768), so COpenConnect needs a `.c` trampoline. The header trips no scan rule. A SwiftPM C target compiles with only `-DDEBUG=1 -DSWIFT_PACKAGE=1` (`_DARWIN_C_SOURCE`, `_DARWIN_UNLIMITED_GETGROUPS` undefined; `__DARWIN_UNLIMITED_GETGROUPS` 0), measured with a `#warning` probe under `swift build -v`; Xcode's flags not measured.

### 3. Q2 shapes (compiled on 6.3.2, `-swift-version 6`, tools 6.0; probe `scratchpad/arch-q2`)

```swift
// VPNCore
public struct SecretBytesBuilder: ~Copyable, @unchecked Sendable {
    public init(capacity: Int)
    public var count: Int { get }
    public mutating func append(_ byte: UInt8) throws(SecretBytesBuilderError)
    public mutating func append(contentsOf bytes: UnsafeRawBufferPointer) throws(SecretBytesBuilderError)
    public consuming func finish() -> SecretBytes
}   // wiped with memset_s on drop

// PrivilegedIPC
public struct EngineStartRequest: ~Copyable, @unchecked Sendable {
    public static let operation = PrivilegedIPCOperation.engineStart
    public let profileID: ProfileID; public let leaseID: LeaseID; public let attemptID: AttemptID
    public let engineProtocol: OpenConnectProtocol
    public let connectURL: EngineConnectURL; public let gatewayAddress: IPAddressLiteral; public let serverPin: ServerPin
    public init(profileID:, leaseID:, capability: consuming LeaseCapability, attemptID:, engineProtocol:, connectURL:,
                gatewayAddress:, serverPin:, cookie: consuming SecretBytes, clientIdentity: consuming EngineClientIdentity?) throws
    public borrowing func withCapabilityBytes<R>(_: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
    public borrowing func withCookieBytes<R>(...) rethrows -> R
    public borrowing func withClientIdentity<R>(_: (borrowing EngineClientIdentity) throws -> R) rethrows -> R?
    public consuming func takeSecrets() -> EngineStartSecrets
}
public struct EngineClientIdentity: ~Copyable, @unchecked Sendable { passphrase: SecretBytes; pkcs12: SecretBytes }
public struct EngineStatusRequest / EngineStopRequest: ~Copyable

// PrivilegedIPCCodec
public enum RequestFrameDecodeResult: ~Copyable, Sendable {
    case transportError(PrivilegedIPCTransportErrorCode)
    case generic(DecodedRequestFrame)
    case engineStart(EngineStartFrame)
    case refused(RefusedRequestFrame)
}
public struct EngineStartFrame: ~Copyable, Sendable {
    public let requestID: RequestID; public let protocolVersion: UInt16
    public consuming func takeRequest() -> EngineStartRequest
}
public struct RefusedRequestFrame: Sendable { requestID, protocolVersion, operation: FrameOperation, code: PrivilegedIPCErrorCode }
extension WireEnvelopeCodec { public static func decodeRequest(_ data: Data) -> RequestFrameDecodeResult }
```

Measured: a module cannot partially consume a non-frozen noncopyable type declared in another module ("cannot partially consume 'env' of non-frozen type ... imported from 'Wire'"), so every seam a consumer takes apart needs a `consuming func take...()` in the defining module.

Single-parse rules: a member is a secret path when its decoded key is `cookie`, `certificatePassphrase` or `pkcs12Chunks` in the object that is the top-level `payload` value, for every frame whatever its operation. Secret values never enter `JSONValue`; they go into builders with a presence flag and still count toward limits. After the parse: unknown operation → `.refused(unknownOperation)`; known non-engine.start with a secret path → `.refused(invalidRequest)`; engine.start builds the request or `.refused(invalidRequest)` (shape/type) / `.refused(invalidArgument)` (grammar), matching `RequestPayloadDecoders.swift:7-9`. Builders are local to `decodeRequest`, so they survive only inside `.engineStart`. Escapes in a secret string → `invalidArgument`. Router applies header checks first, then the decode-time code. An engine operation on a v1 session → `unknownOperation`. No new `PrivilegedIPCErrorCode` (`CleanupFailureCode.init` switches exhaustively, persisted values, ProfileRuntimeState.swift:79-91). M1 stub: delegate to `decodeRequestFrame`; engine.* → `.refused(internalFailure)`; M1 switches the router to `decodeRequest`.

### 4. Q3 lease handle, challenge API, events

Measured: a `borrowing LeaseCapability` parameter can be neither stored ("'capability' is borrowed and cannot be consumed") nor captured by an escaping closure. Compiled shape:

```swift
// VPNRuntime
public protocol HelperEngineService: Sendable {
    func engineStart(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability, request: consuming EngineStartParameters) async -> EngineCallOutcome<EngineStartResult>
    func engineStatus(profileID:, leaseID:, capability: borrowing LeaseCapability, attemptID:) async -> EngineCallOutcome<EngineStatusResult>
    func engineStop(profileID:, leaseID:, capability: borrowing LeaseCapability, attemptID:) async -> EngineCallOutcome<EngineStopResult>
}
public final class EngineLeaseHandle: Sendable {
    public let profileID: ProfileID; public let leaseID: LeaseID
    public init(profileID:, leaseID:, capability: consuming LeaseCapability, service: any HelperEngineService)
    public func start(_ request: consuming EngineStartParameters) async -> EngineCallOutcome<EngineStartResult>
    public func status(attemptID: AttemptID) async -> EngineCallOutcome<EngineStatusResult>
    public func stop(attemptID: AttemptID) async -> EngineCallOutcome<EngineStopResult>
}
public enum EngineCallOutcome<R: Sendable>: Sendable { case success(R); case failed(HelperFailure); case leaseReleased }
func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession
```

`HeldLease` owns the handle; `takeCapability()` revokes it under the lock and moves the capability out; later calls return `.leaseReleased` without I/O. Each call copies the capability under the lock (as `PrivilegedHelperClient+Leases.swift:95`) and awaits outside it. Rejected: a `withCapability` borrow closure (cannot `await` under the lock).

Challenge API: `AuthenticationPrompt.engineChallenge(GatewayAuthForm)`; `EngineEventKind.authenticationChallenge(GatewayAuthForm)`; `EngineSession` gains `submitChallengeResponse(_: consuming ChallengeResponse) async -> ChallengeDelivery` and `cancelChallenge(promptID:) async` with no defaults; `RuntimeCoordinator.submitChallengeResponse(profileID:attemptID:promptID:response:)` / `cancelChallenge(...)` (M1 stubs throw `.invalidPhase`). Stale key: runner-assigned `ChallengePromptID` (monotonic `UInt32` per attempt) in `GatewayAuthForm`; wrong attempt → `.staleAttempt`; wrong/old prompt → new `RuntimeError.stalePrompt`; wiped in both. `ChallengeResponse` (VPNCore, `~Copyable`) uses a private final class holding `[fieldName: SecretCell]` plus `[fieldName: UInt8]` for select indices; `init(promptID:)`, `mutating setText(_:_: consuming SecretBytes)`, `mutating setSelection(_:index:)`, borrowing accessors.

Events: add `tunnelUp(interfaceName:)`, `metadataReceived(EngineNetworkMetadata)`, `reconnecting`, `failed(EngineFailureReason)`; keep `.connected` (~32 test call sites) and `.exited(status:)`. M1 writes the total mapping `RuntimeFailureCause.init(_: EngineFailureReason)`. No new `ProfileRuntimeState` case (would break ConnectControl.swift:87-99, ProfileDetailView.swift:100).

Switches that break outside the M1 list: HelperRequestRouter.swift:59; LeaseCoordinator.swift:189; AppModel+Store.swift:130; UIMessage.swift `runtime(_:)` and :194; tests CredentialJourneyAcceptanceTests.swift:212-213, StaleEventTests.swift:87,143-144, HygieneAcceptanceTests.swift:149; all 7 engine and 7 session doubles.

### 5. Q6 build defines (measured)

With the define on ZeoVPNHelperCore in a scratch worktree: `swift build` ON (with DEBUG); `swift build -c release` OFF; xcodebuild Development ON only on the declaring module's compile lines (with `-DDEBUG -Onone`); Release absent (`-O`); Integration (signing overridden to NO) `-O`, no define, then failed at team-ID validation as expected. M1's half is the Package.swift define on the verifier target(s) only; Development.xcconfig and the generated `#error` are M2's. All gate targets compile the ad hoc path; nothing breaks. Gap: no gate compiles the signed path; recommend `swift build -c release` and asserting the define's absence from Integration/Release.

### 6. Loose contracts (G1-G13)

- G1 (blocking) runner-protocol codec has no implementer; recommend M4.
- G2 two verifier modules; recommend one `RunnerTrust`; injection API `RunnerCodeIdentity { teamID: String?; codeDirectoryHashes: [RunnerArchitecture: [UInt8]] }` + write-once lock-protected `RunnerIdentityRegistry.install(_:)`; read before install fails closed.
- G3 Package.swift has no Phase 1 owner; `-l` for a missing library fails the link (inferred); recommend M2 authorized edit limited to COpenConnect linker settings; decide whether `task test` needs the stack.
- G4 wire `exitReason` set never enumerated. Proposed: `runnerUntrusted, interfaceUnavailable, identityUnavailable, identityFileFailed, launchFailed, pinMismatch, gatewayUnreachable, gatewayRouteUnusable, authenticationRejected, invalidMetadata, ipChangedOnReconnect, engineCrashed, engineExited, helperStopped`; null = requested stop. `engineExited` is missing from the PRD's `RuntimeFailureCause` list; a cookie-rejected case has no code. Freeze three enums and two mapping tables.
- G5 `formID` unbounded (propose 1...64 printable ASCII); whether fully autofilled forms reach the app (propose: only if a visible field is unfilled or `formID == "_challenge"`, sending only fields needing input).
- G6 runner-frame secrets: chunked base64url under the `pkcs12Chunks` rule.
- G7 metadata JSON keys (13): `defaultDomain, dnsServers, gatewayAddress, ipv4 {address, netmask}|null, ipv6 {address, prefixLength}|null, ipv4SplitExclude, ipv4SplitInclude, ipv6SplitExclude, ipv6SplitInclude, mtu, overflow, splitDNSDomains`; at least one of ipv4/ipv6; structural grammar in VPNCore, context checks in M5.
- G8 engine.start key list: `attemptID, capability, certificatePassphrase, connectURL, cookie, gatewayAddress, leaseID, pkcs12Chunks, profileID, protocol, serverPin`; the two optional keys always present, both null or both non-null.
- G9 `backendExtension: BackendExtension?` with `enum BackendExtension { case openConnect(OpenConnectSettings) }`; openVPN with an extension refused; openConnect nil allowed but incomplete; `gpEntry` required iff globalProtect; `authGroup`, `clientIdentityID` anyConnect only.
- G10 `RuntimeError.profileIncomplete` thrown by `connect` before credential or helper calls; adds a UIMessage case.
- G11 `removeClientIdentity` encode throws until M6's v3; driver stub records retryable `CleanupFailure.clientIdentity(errno: Int32)` (touches UIMessage.swift:194).
- G12 gate entries for `SecretBytesBuilder, ChallengeResponse, EngineStartRequest, EngineStatusRequest, EngineStopRequest, EngineClientIdentity, EngineStartSecrets, EngineStartParameters, RequestFrameDecodeResult, EngineStartFrame`, runner secret frames; add new modules.
- G13 allowlist per (rule, path), launch rule only, exactly two sites; extend to `*.c`/`*.h`; `launch.c` uses literal 0/1/2; existence assertion deferred to M9 or the owning milestone; the rule also matches comments ("Process" in a doc comment).

### 7. Files M1 must touch missing from the PRD's list

`Sources/ZeoVPNHelper/HelperRequestRouter.swift`, `Sources/ZeoVPNHelper/LeaseCoordinator.swift`, `Sources/ZeoVPNBar/Model/AppModel+Store.swift`, `Sources/ZeoVPNBar/Model/UIMessage.swift`, `App/OpenConnectRunner/main.swift` (new), `Tests/ZeoVPNBarUITests/Acceptance/AcceptanceRig.swift`, `Tests/ZeoVPNBarUITests/Support/FakeEngineAdapter.swift`, `Tests/VPNRuntimeTests/StaleEventTests.swift`, `Tests/VPNRuntimeTests/Acceptance/CredentialJourneyAcceptanceTests.swift`, `Tests/VPNRuntimeTests/Acceptance/HygieneAcceptanceTests.swift` (challenge emit only), placeholder test files.

### 8. M6 risk

`SecImportExport.h:661` `kSecImportToMemoryOnly` is `API_AVAILABLE(macos(15.0))`; deployment target 14.0 (`Package.swift:8`). The notes around lines 709-711 read as saying that without it a macOS PKCS#12 import goes to a keychain (inferred, untested). `SecPKCS12Import` takes the passphrase as `CFString`, an unavoidable String copy to record as a residual.

### Open questions (resolved in A0 D1-D4; the Swift 6.0 question is covered by fact-checker's `swift:6.0.3` run for the construct classes, not yet for these exact shapes)
