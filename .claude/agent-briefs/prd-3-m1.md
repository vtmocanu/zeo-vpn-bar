# Brief: PRD #3 M1 — Reopen and re-freeze contracts

- **Base:** `feature/prd-3-openconnect-engine` @ `c86fd19` (`origin/main` @ `c1b1d4d` plus one agent-sync commit). Branch unpushed.
- **Branch / worktree:** `feature/prd-3-openconnect-engine` in `../zeo-vpn-bar-prd-3`. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. This brief is the run's spec layer: scope, design, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** M1 COMPLETE on the branch at the commit that adds the A7 close-out (code at `da8a25e`; full `task gate` EXIT=0 there). Not pushed.

## Roster

- units: 1 — PRD fixes M1 as a single owner ("M1 is a single owner and freezes contracts before any Phase 1 work starts").
- architect-m1: reported (design wave) at `1036972` — module map, Q2/Q3 shapes (probe `arch-q2`, Swift 6.3.2), gaps G1-G13, missing-file list; incident: one accidental `Package.swift` line in the shared worktree, reverted within ~2 min. Wrote A1 (`b9ac172`), applied A2 (`42d6e3f`) and A3 (`2e8f051`).
- reviewer-m1: reported (design wave) at `1036972` — B1-B5 (7 doubles, files outside M1 list, protocol-version flip unowned, lease handle / challenge API loose, extension shape), N1-N9, Q4 inventory; A1 review at `b9ac172` (B1-B6); A2 verification at `42d6e3f` (holder-closure blocker)
- auditor-m1: reported (design wave) at `1036972` — B1-B11 (SecretBytes copy-only, secret-path channels, gate blind to String fields and nested types, truncated pins, gateway-keyed stale rule, …), N1-N9; A1 audit at `b9ac172` (X1-X7); A2 verification at `42d6e3f` (V1, V2); A3 verification at `2e8f051` (W1, W2 → A4)
- fact-checker-m1: reported (design wave) at `1036972` — PRD:330 REFUTED (7 doubles), PRD:365 REFUTED (debug app uses `UnavailableHelperTransport`), Swift 6.0 constructs VERIFIED on `swift:6.0.3`, `.define(.when(configuration: .debug))` measured ON in Development only; A1 check at `b9ac172` (D1-D3, 6.0.3 probe); A2 Swift-floor check at `42d6e3f` (CONFIRMED)
- Reports: verbatim record in `.claude/agent-briefs/prd-3-m1-design-wave.md`
- coder-m1: reported at `fa094b6` (8 commits; 14 gate targets EXIT=0 individually at `13424f7`, no single full pass yet); A5 at `9836a68`, A6 at `da8a25e`; final full `task gate` EXIT=0 at `da8a25e` (read by the lead from `.logs/gate-final-a6.log`)
- tester-m1: reported at `85ea902` (every stub fails closed; grammars match spec except numeric hosts; committed suite at 85ea902 caught 0/48 mutants, predates the test commits); re-run at `fa094b6`: 9 of 48 mutants survive (4 equivalent, 5 → A6 item 3)
- documenter: closed — M1 changes no user-facing behaviour; docs land in M9
- release / spec-keeper / web-ux / tui-ux: not in roster

## What M1 must deliver

PRD Milestones, Phase 0, row M1, and the paragraph beneath it (`prds/3-openconnect-engine.md`, "### Phase 0: Contract seed"). Read the row in full; it is the deliverable list. Validation: "Contracts compile with stub implementations; existing suites pass with the listed contract-pinning tests updated; profile-settings grammar tests pass."

M1's edits outside contract directories are limited to adding cases, signatures and stubs so the tree compiles; the owning milestones (M2-M8) implement them. Every contract M1 freezes is consumed by a Phase 1 milestone running in parallel on disjoint files, so a contract that is wrong or underspecified here becomes a cross-milestone conflict later.

## Collaborator surfaces (lead-gathered pointers, `starting point`, pinned to `c86fd19`)

- Contracts: `Sources/VPNCore/{VPNProfile,VPNEndpoint,CredentialContracts,Identifiers}.swift`; `Sources/PrivilegedIPC/{Operations,WireContract,LeaseCapability,Identifiers}.swift`; `Sources/VPNRuntime/{EngineAdapter,HeldLease,AttemptSecrets,RuntimeError,ProfileRuntime,RuntimeCoordinator,ProfileRuntimeState}.swift`.
- Codec: `Sources/PrivilegedIPCCodec/{WireEnvelopeCodec,StrictJSONParser,JSONValue,RequestPayloadDecoders,Base64URLCodec}.swift`.
- Cleanup: `Sources/ProfileStore/CleanupManifest.swift`, `Sources/VPNRuntime/ProfileCleanupDriver.swift`.
- UI switch: `Sources/ZeoVPNBar/Model/ConnectControl.swift`.
- Contract-pinning tests: `Tests/PrivilegedIPCTests/PrivilegedIPCContractTests.swift`, `Tests/VPNCoreTests/VPNProfileTests.swift`, `Tests/IntegrationTests/RepositorySourceScanTests.swift`, `Tests/VPNRuntimeTests/Acceptance/HygieneAcceptanceTests.swift`.
- `makeSession` implementations found by `git grep -n makeSession -- Tests` (7 hits in 3 test targets). The PRD names five doubles. Lead's prediction, not a finding: the two in `Tests/ZeoVPNBarUITests/` are missing from the PRD's list.
- Build: `Package.swift`, `ZeoVPNBar.xcodeproj`, `Configurations/*.xcconfig`, `Scripts/check-noncopyable-secrets.sh`, `Taskfile.yml`.
- Secret types: `git grep -ln SecretBytes -- Sources`.

## Design questions (answer the ones assigned to you; attack any others you have evidence on; cite file:line for every mechanism you rely on)

**Deliverable first: for every mechanism this brief or the PRD's M1 row asserts about EXISTING code, name the file that implements it and quote the line.** Attack the design after that.

- **Q1 (architect)** Module and file map. For each contract in the M1 row, which module and file it lives in, its Swift shape (type, cases, signatures), and which Phase 1 milestone consumes it. Include the new targets (`EngineRunnerProtocol`, `OpenConnectEngine`, `OpenConnectRunner`, `COpenConnect`, `ZeoVPNHelperLaunch`, the runner Xcode tool target): which ones M1 creates as skeletons, their dependency edges, and whether any edge breaks an existing layering rule. Flag any contract whose shape the PRD leaves open enough that two Phase 1 owners could implement incompatible halves.
- **Q2 (architect + auditor)** The frame-decode entry point and the move-only engine-start request. Swift 6.0 (tools 6.0, `Package.swift:1`): propose the exact return type (noncopyable enum? two-case result with a `~Copyable` payload?) and prove it compiles under Swift 6.0 language rules, not only the installed toolchain. How does a single parse recognise the three secret paths when `operation` may follow `payload`? Where does the wipe happen on `invalidRequest` / `unknownOperation`? What does M1 freeze vs leave as a stub body for M4?
- **Q3 (architect + reviewer)** `EngineAdapter.makeSession` with a borrowed lease handle, the challenge API (`submitChallengeResponse`, `cancelChallenge`, stale-response rule), the new `EngineEventKind` and `RuntimeFailureCause` cases. How does the borrowed handle coexist with `takeCapability` and `HeldLease`'s ownership today? Which exhaustive switches break, and which of them are outside the M1 file list?
- **Q4 (reviewer)** Contract-pinning test inventory: every existing test that pins a contract M1 reopens (allowlists, protocol version, null-extension, engine-double signatures, source-scan launch ban, hygiene engine scan). Compare against the PRD's list and report differences both ways. For the source scan: how does the current scan work (`RepositorySourceScanTests.swift:30`), how does it become an allowlist of exactly two launch sites, and how does it extend to C sources without matching its own fixtures?
- **Q5 (auditor)** Security of the contracts themselves: the profile-extension grammar (pins, username, authGroup), operation protocol v2 field grammar and budgets, `ChallengeResponse` and the engine-start request as move-only types, the noncopyable-secret gate fixtures (`Scripts/check-noncopyable-secrets.sh`). Which grammar rule, if frozen loosely in M1, lets a later milestone leak a secret or accept a truncated pin? Is any secret-bearing field typed as `String` or `Codable` anywhere in the proposed shapes?
- **Q6 (architect + reviewer)** Build defines. M1 lists "the debug-only `ZEOVPN_ADHOC_RUNNER` define"; the PRD's packaging section puts it in both `Package.swift` and `Configurations/Development.xcconfig`, but M2 owns `Configurations/Development.xcconfig`. Which half belongs to M1? What does `.define(..., .when(configuration: .debug))` do to the existing gate targets that build in debug (`task test`, `task test:tsan`, `task check:move-only-secrets`, `task build:live-xpc`), and does anything break?
- **Q7 (fact-checker)** Every statement in PRD #3 about EXISTING code at `c86fd19` that M1 depends on: file names, test names, type names, current protocol version, cleanup manifest schema versions (v1, v2), journal schema v1, `noEngineShipsInSources`, `AppComposition.swift`, the list of five doubles, limits (65,536-byte frame, 1,024 nodes, 128 elements). Per claim: CONFIRMED / REFUTED / UNVERIFIABLE with file:line. Also verify the external claims M1 relies on: Swift 6.0 support for noncopyable enums and generics as proposed in Q2, and SwiftPM `.define` with `.when(configuration:)` semantics for package dependencies built by `xcodebuild`.

## Quality gates (pasted from `.claude/agent-team.md`)

Every command lives in `Taskfile.yml`; name targets, never command lines. Run the gate on macOS OUTSIDE `devbox run`/`devbox shell`: `devbox install`, then `PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" task <target>`. `task` exits 201 when a target fails.

- whole gate: `task gate` (serial, fail-fast; ~16 min measured)
- format: none (gap, noted)
- lint: none (gap, noted)
- typecheck: `task build`
- test: `task test` (Swift Testing)
- thread sanitizer: `task test:tsan` (red with a ThreadSanitizer report = real race; red without one = known 5 s wait flake)
- live-lane compile: `task build:live-xpc`
- move-only secrets: `task check:move-only-secrets`
- forged removal evidence: `task check:forged-removal`
- product build: `task app:build`
- bundle contract: `task app:verify` (after `app:build`)
- bundle-verifier control: `task app:verifier-controls` (after `app:build`)
- Integration settings: `task check:integration-settings`
- signed-verifier control: `task check:signed-verifier-controls`
- public-content scan: `task check:public-content`
- security scan: `task scan:secrets`
- private-content scan: `task check:private-content` (local only; needs the out-of-repo pattern file)
- dead code: none (gap, noted); coverage: none (gap, noted)

## Rules for every teammate

- The design wave is read-only. If you must build or compile a probe, do it in a detached throwaway worktree (`git worktree add --detach <scratch> c86fd19`, removed after) or your scratchpad, never in `../zeo-vpn-bar-prd-3`.
- Private organization names, private hosts, credentials and local absolute paths never enter a tracked file, a commit message or a report quoted into one. Use `Work VPN`, `Profile A`, `vpn.example.com`.
- Take ideas from prior-art projects, never code; never name them in anything tracked.
- Stage by explicit path. No `git add -A`. No amends after a SHA is dispatched for review.
- Report to the team lead via SendMessage (if `to: main` bounces, reply to the team lead directly). Lead your report with the SHA you read. Label each claim measured or inferred.

## Amendments

### A0 — 2026-09-26 21:20 EEST: design-wave decisions (lead + user)

Reports: `.claude/agent-briefs/prd-3-m1-design-wave.md` (A = architect G/§ numbers, R = reviewer, U = auditor, F = fact-checker).

User decisions (2026-09-26, all the recommended option):

- **D1 runner-protocol codec:** M1 freezes the `EngineRunnerProtocol` schema and codec API (stub bodies); **M4 implements the codec**. M3 and M5 code against M1's API; their frame-exchange validations gate on M4 merging. (A G1)
- **D2 runner trust:** one shared `RunnerTrust` SwiftPM module, owned by **M5**, consumed by the helper and `OpenConnectEngine`. It is the only target carrying the `ZEOVPN_ADHOC_RUNNER` define and the ad hoc marker. M1 freezes `RunnerCodeIdentity`, the write-once injection registry and the verifier signatures (stubs fail closed with `runnerUntrusted`). (A G2)
- **D3 runner-frame secrets:** every secret in a runner frame is chunked unpadded base64url under the `pkcs12Chunks` canonical rule (each chunk decodes on its own; all but the last exactly 4,096 characters). No user-facing limit changes. (A G6)
- **D4 OpenConnect linking:** M1 adds no linker settings. **M2** gets an authorized `Package.swift` edit limited to `COpenConnect` linker settings, and `task test` depends on the locally built, source-hash-cached OpenConnect stack. (A G3)

Lead decisions (converging recommendations; the design must realise each):

- **L1 secret construction:** VPNCore gains a fixed-capacity, move-only secret builder that is filled in place and finishes into `SecretBytes`; its storage is wiped on drop. Secret paths are parsed in place over the frame bytes, never through a growable buffer or `String`. (U B1, A §1/§3)
- **L2 secret channels:** the secret-path rule and move-only types cover every channel: app→helper `engine.start` encode, helper decode, helper↔tunnel runner, app↔auth runner (both directions). The app's client API takes a consuming move-only request and never builds a `JSONValue` for a secret member. (U B2)
- **L3 secret field types:** every secret field (cookie, certificate passphrase, PKCS#12, every challenge answer including text and select-free-text) is `SecretBytes` or the builder; no `String`, `Data`, `[UInt8]`, `Substring` stored property in a secret type. `GatewayAuthForm.Field` carries no value or default member. (U B3, B7)
- **L4 pins:** one validating pin value type in VPNCore, no public memberwise init, used in the profile extension, `engine.start`, every runner frame and the auth result; the runner re-checks the exact grammar immediately before calling the library. (U B5)
- **L5 prompts:** a runner-assigned monotonic prompt ID per attempt keys challenge responses; the gateway form ID stays separate for display/autofill and is bounded (1...64 printable ASCII). Wrong attempt → existing `staleAttempt`; wrong/old prompt → new `RuntimeError.stalePrompt`; the response is wiped in both. (U B6, A §4/G5)
- **L6 lease handle:** "borrowed" means a revocable, Sendable, non-owning handle object held by the session; the capability never leaves VPNRuntime; after `takeCapability` every call returns lease-released without I/O. Engine operations live in a new service protocol, not `HelperLeaseService`. (R B4, A §4, U N8)
- **L7 protocol version:** M1 sets `supportedProtocolVersions = [1, 2]` and updates every test that pins it (R B3 list, golden bytes). Each operation records the version that introduced it; an engine operation on a v1-negotiated session answers `unknownOperation`. v2 adds **no** `PrivilegedIPCErrorCode`. `engine.status`/`engine.stop` check the lease tuple first, then look up by (leaseID, attemptID); a cross-lease attempt ID answers `notFound`, pinned by a fixture. (R B3/N8, A §3, U B9)
- **L8 typed extension:** `backendExtension` becomes a typed enum (`openConnect(OpenConnectSettings)`); `networkPolicyExtension` keeps the null-only envelope. Grammar errors use their own error type so M6/M8 switches do not break. `openConnect` with a nil extension loads and is incomplete; connecting it throws new `RuntimeError.profileIncomplete`. Username and display-text rules are frozen by Unicode general category (Cc, Cf, Zl, Zp), not the PRD's shorter lists. `clientIdentityID` is unique across the catalog. (R B5, A G9/G10, U N3/N4)
- **L9 optional `engine.start` fields:** `certificatePassphrase` and `pkcs12Chunks` are always-present keys, both null or both non-null, and non-null only for `anyConnect`; every chunk decodes to at least 1 byte. `connectURL` rejects userinfo, query and fragment; `gatewayAddress` rejects zone IDs. (A G8, U N1/N2/N5)
- **L10 exits and failures:** the wire `exitReason` set, `EngineFailureReason` and the two total mapping tables (runner→wire, wire→runtime) are frozen in M1, including a code for a gateway-rejected cookie and `engineExited`. `.connected` and `.exited(status:)` stay; new events are added beside them. No new `ProfileRuntimeState` case. (A G4, R B4)
- **L11 stubs fail closed:** the M1 decode stub refuses any frame carrying a secret path; engine operations answer `internalFailure` until M5; `removeClientIdentity` encoding into a v2 manifest throws until M6 lands v3, with a named retryable `CleanupFailure` case. (U B11, A §3/G11, R N7)
- **L12 scans and gates:**
  - Source scan: allowlist keyed by (rule, exact path), launch rule only, for `launch.c` and `AuthRunnerLauncher.swift`; scan extends to `*.c`/`*.h`; add the missed launch tokens with `\s*` before `(`, each with a planted control; `launch.c` keeps console/logging bans (literal 0/1/2 descriptors). File-existence assertion deferred to the owning milestone. (U B8, R N1, A G13, F N3)
  - Move-only gate: entries for every new secret-bearing move-only type; `production_modules` derived from `swift package dump-package` with a mismatch failure; nested-type handling with a control; a stored-property check rejecting byte/string field types in secret types, with a planted control; secret types live only in SwiftPM library modules. (U B3/B4, R N2, A G12)
  - Hygiene: close the non-recursive gap in the helper public-API scan for `Engine/**`; `#if DEBUG` bans extend to `ZEOVPN_ADHOC_RUNNER` with the `RunnerTrust` verifier file allowlisted. (R N3/N5)
  - Release build: M1 adds a `task build:release` (`swift build -c release`) gate target so the signed path is type-checked. (F N1, R N5, A §5)
- **L13 PRD corrections** (M1 lands them): the 7 doubles (PRD:330), PRD:365's transport sentence, M1's file list (A §7 plus R B2), the D1-D4 ownership changes in the milestone tables, and a new M6 risk: on macOS 14 `SecPKCS12Import` without `kSecImportToMemoryOnly` (macOS 15+) may write into the user's keychain; the passphrase `CFString` is a recorded residual. (A §8)

### A1 — 2026-09-26: frozen M1 design (architect-m1, base `56bf7b0`)

This is the coder's contract spec. It realises D1-D4 and L1-L13, and folds in the auditor's and reviewer's shape findings. Revised in place for the A2 review round; A2's closing table records each item. Citations are to `56bf7b0`, whose `Sources/` and `Tests/` are identical to `1036972`. Conventions: follow the repo's idiom, which means untyped `throws` with a named error enum, `init?(rawValue:)` for validated scalars, and no public memberwise inits.

**Sendable rule (A2 N11):** a type uses checked `Sendable` wherever the compiler accepts it. `@unchecked Sendable` is used only where a type stores a mutable or non-Sendable class reference: `SecretBytes`, `SecretBytesBuilder`, `ChallengeResponse` (answer box) and `EngineLeaseHandle` (lock-protected optional). A struct that stores only those and other Sendable values, such as `EngineStartRequest`, is checked `Sendable`. If a Swift 6.3 build rejects checked `Sendable` on a shape below, the coder falls back to `@unchecked Sendable` and names the type in the commit message. The `Sendable` spelling in the shapes follows this rule.

**No `deinit` on any `~Copyable` type**, because a type with a `deinit` cannot be partially consumed (measured on 6.0.3; still true on 6.3.2). **6.0-only diagnostics to avoid** (fact-checker notes for M3/M5/M7): bind a value before `switch consume` (not `switch consume <call>`); a `with…Bytes<R>` closure cannot return a `SecretBytes` (fill an outer builder instead); do not use multi-pattern case labels in a consuming switch. Wherever a consumer module must take a value apart, the defining module provides a `consuming func take…()`, since a module cannot partially consume a non-frozen type imported from another module (measured).

#### A1.1 Module map and `Package.swift` (M1 writes it completely; afterwards only M2's D4 edit is authorized)

Products: the existing 9, plus `EngineRunnerProtocol`, `RunnerTrust`, `OpenConnectRunnerCore` and `OpenConnectEngine`. Only Swift library targets become products; C targets never do.

| target | path | dependencies | notes |
|---|---|---|---|
| VPNCore | Sources/VPNCore | none | |
| PrivilegedIPC | Sources/PrivilegedIPC | VPNCore | |
| PrivilegedIPCCodec | Sources/PrivilegedIPCCodec | VPNCore, PrivilegedIPC | |
| **EngineRunnerProtocol** | Sources/EngineRunnerProtocol | VPNCore, PrivilegedIPC, PrivilegedIPCCodec | reuses `StrictJSONParser`, `CanonicalJSONWriter`, `Base64URLCodec` and the secret-aware parser that M4 adds |
| **RunnerTrust** | Sources/RunnerTrust | none (imports Security, Foundation) | `swiftSettings: [.define("ZEOVPN_ADHOC_RUNNER", .when(configuration: .debug))]`; no other target gets this define |
| **ZeoVPNHelperLaunch** (C) | Sources/ZeoVPNHelperLaunch | none | `launch.c`, `include/zeovpn_launch.h`; no `cSettings` defines |
| **COpenConnect** (C) | Sources/COpenConnect | none | `include/openconnect.h` (verbatim v9.21), `include/copenconnect_shim.h`, `progress_trampoline.c`; **no linkerSettings** (D4) |
| **OpenConnectRunnerCore** | Sources/OpenConnectRunner | VPNCore, EngineRunnerProtocol, COpenConnect | |
| ZeoVPNHelperCore | Sources/ZeoVPNHelper | + EngineRunnerProtocol, RunnerTrust, ZeoVPNHelperLaunch | |
| ProfileStore, CredentialStore, CredentialStoreTestSupport, HelperClient | unchanged | unchanged | |
| VPNRuntime | unchanged | unchanged | |
| **OpenConnectEngine** | Sources/OpenConnectEngine | VPNCore, PrivilegedIPC, HelperClient, ProfileStore, VPNRuntime, EngineRunnerProtocol, RunnerTrust | |
| ZeoVPNBarUI | Sources/ZeoVPNBar | + OpenConnectEngine | |

Test targets. Dependencies are over-declared on purpose, because Phase 1 owners cannot edit `Package.swift`:
- New: `EngineRunnerProtocolTests` [EngineRunnerProtocol, PrivilegedIPCCodec, PrivilegedIPC, VPNCore], `RunnerTrustTests` [RunnerTrust], `OpenConnectRunnerTests` [OpenConnectRunnerCore, EngineRunnerProtocol, VPNCore], `OpenConnectEngineTests` [OpenConnectEngine, VPNRuntime, EngineRunnerProtocol, RunnerTrust, HelperClient, ProfileStore, CredentialStore, CredentialStoreTestSupport, PrivilegedIPC, VPNCore].
- Existing targets gain: `PrivilegedIPCCodecTests` +PrivilegedIPC, VPNCore; `HelperClientTests` +PrivilegedIPC, PrivilegedIPCCodec, VPNCore; `ZeoVPNHelperCoreTests` +EngineRunnerProtocol, RunnerTrust, PrivilegedIPC, PrivilegedIPCCodec, VPNCore; `ProfileStoreTests` +VPNCore; `IntegrationTests` +EngineRunnerProtocol, RunnerTrust, OpenConnectEngine.
- Each new test target ships one placeholder `@Test` that asserts a contract constant, for example `EngineRunnerProtocolContract.frameVersion == 1`.

Layering rules (enforced by `Package.swift` only):
- The runner never depends on VPNRuntime, HelperClient, ProfileStore or CredentialStore.
- The helper never depends on VPNRuntime or OpenConnectEngine.
- VPNRuntime never depends on OpenConnectEngine.

Xcode (`ZeoVPNBar.xcodeproj`):
- M1 adds the tool target `OpenConnectRunner` (source `App/OpenConnectRunner/main.swift`, product name `io.github.vtmocanu.zeo-vpn-bar.openconnect-runner`), linking the `OpenConnectRunnerCore` package product, with Development/Integration/Release using the existing xcconfigs.
- It is listed in the `ZeoVPNBar` scheme's build action so `app:build` compiles it.
- It is **not** a dependency of the app target, not copied into the bundle, and not signed. Placement, signing order, `Contents/Helpers/` and the constants phase belong to M2.

#### A1.2 VPNCore (M1 implements the complete value grammar; these are not stubs)

New `Sources/VPNCore/CredentialContracts.swift` additions (L1):
```swift
public enum SecretBytesBuilderError: Error, Equatable, Sendable { case capacityExceeded }
public struct SecretBytesBuilder: ~Copyable, @unchecked Sendable {
    public init(capacity: Int)                         // one allocation of exactly `capacity` bytes, never grows; capacity 0...65_536
    public var count: Int { get }
    public var capacity: Int { get }
    public mutating func append(_ byte: UInt8) throws  // SecretBytesBuilderError.capacityExceeded
    public mutating func append(contentsOf bytes: UnsafeRawBufferPointer) throws
    public consuming func finish() -> SecretBytes      // hands the same allocation to SecretBytes; no copy
}
extension SecretBytes {
    public var count: Int { get }
    public borrowing func duplicate() -> SecretBytes   // one new allocation filled directly from this buffer; no intermediate
    /// The bytes as a NUL-terminated C string for C APIs that take `const char *` (OpenConnect).
    /// Returns nil, without calling `body`, when the bytes contain an interior NUL.
    public borrowing func withCStringBytes<R>(_ body: (UnsafePointer<CChar>) throws -> R) rethrows -> R?
}
```
- The builder and `SecretBytes` share one buffer class, which wipes with `memset_s` over the whole allocation on release. The existing `WipeableByteBuffer` (plain `memset`, `CredentialContracts.swift:108`) moves to `memset_s` in the same change.
- Every allocation is `capacity + 1` bytes, and the byte after the last written byte is always 0. So `withCStringBytes` needs no copy and M3 never needs a `[CChar]` (A2-6). `init(copying:)` follows the same rule.
- `SecretBytes.init(copying:)` stays.
- No `String`, `Data` or `[UInt8]` intermediate is allowed in either type.

New `Sources/VPNCore/Identifiers.swift` additions:
- `public struct ClientIdentityID`: a canonical lowercase non-nil UUID, the same shape and `Codable` behaviour as `ProfileID`.
- `public struct ChallengePromptID: RawRepresentable, Hashable, Comparable, Sendable { public let rawValue: UInt32; public init?(rawValue: UInt32) }`, with `rawValue >= 1`. The runner assigns these per attempt, starting at 1 and strictly increasing (L5).

New `Sources/VPNCore/ServerPin.swift` (L4):
```swift
public struct ServerPin: RawRepresentable, Hashable, Sendable {
    public static let prefix = "pin-sha256:"          // total length 55 bytes
    public let rawValue: String
    public init?(rawValue: String)                    // exactly prefix + 43 std-base64 chars, 43rd from "AEIMQUYcgkosw048", then "="; decode to 32 bytes and re-encode must equal the input
    public var digest: [UInt8] { get }                // 32 bytes (not secret)
}
```
No other constructor exists. Every pin in the profile extension, `engine.start`, runner frames and the auth result has this type. The runner re-checks `ServerPin(rawValue:)` on the exact string immediately before handing it to `openconnect_check_peer_cert_hash` (M3 obligation).

New `Sources/VPNCore/OpenConnectSettings.swift` (L8):
```swift
public enum OpenConnectProtocol: String, CaseIterable, Sendable { case anyConnect, globalProtect }   // wire and profile tokens
public enum GlobalProtectEntry: String, CaseIterable, Sendable { case portal, gateway }
public struct OpenConnectAuthGroup: RawRepresentable, Hashable, Sendable { public init?(rawValue: String) }
    // 1...64 bytes, each 0x20...0x7E except ':' '"' '\\', no leading or trailing 0x20
public struct VPNUsername: RawRepresentable, Hashable, Sendable { public init?(rawValue: String) }
    // stored NFC; 1...128 UTF-8 bytes after NFC; rejects any scalar whose general category is Cc, Cf, Zl or Zp
public enum OpenConnectSettingsError: Error, Equatable, Sendable {
    case gpEntryRequired, gpEntryNotAllowed, authGroupNotAllowed, clientIdentityNotAllowed, invalidPinCount, duplicatePin
}
public struct OpenConnectSettings: Equatable, Sendable {
    public static let schemaVersion: UInt16 = 1
    public static let payloadKeys = ["authGroup", "clientIdentityID", "gpEntry", "protocol", "serverPins", "username"]  // all always present; optional ones are JSON null
    public static let maximumServerPins = 4
    public let engineProtocol: OpenConnectProtocol
    public let gpEntry: GlobalProtectEntry?            // required iff globalProtect
    public let authGroup: OpenConnectAuthGroup?        // anyConnect only
    public let username: VPNUsername?
    public let serverPins: [ServerPin]                 // 1...4, unique, order kept
    public let clientIdentityID: ClientIdentityID?     // anyConnect only
    public init(engineProtocol:gpEntry:authGroup:username:serverPins:clientIdentityID:) throws   // OpenConnectSettingsError
}
```

`Sources/VPNCore/VPNProfile.swift`:
```swift
public enum BackendExtension: Equatable, Sendable {
    case openConnect(OpenConnectSettings)
    public var schemaVersion: UInt16 { get }           // OpenConnectSettings.schemaVersion
}
// VPNProfile.backendExtension: BackendExtension?     (was ProfileExtensionEnvelope?)
// VPNProfile.networkPolicyExtension: ProfileExtensionEnvelope?  (unchanged, still null-only)
```
- `VPNProfile.init` rules:
  - `.openVPN` with a non-nil `backendExtension` throws the existing `VPNProfileValidationError.unsupportedExtension`.
  - `.openConnect` with `.openConnect(_)` or with nil is accepted; nil means "incomplete".
  - A non-nil `networkPolicyExtension` still throws `unsupportedExtension`.
- `VPNProfileValidationError` gains **no** cases, so `ProfilesCodec.swift:199` and `ProfileDraft.swift:117` keep compiling. Settings grammar errors surface as `OpenConnectSettingsError` or a nil scalar init.
- `ProfileExtensionEnvelope`, `VPNProfileContract.extensionKeys` and `profileKeys` are unchanged. On disk the extension stays `{"payload": {…OpenConnectSettings keys…}, "schemaVersion": 1}` (M6 encodes it).
- `renamed(to:)` carries the typed extension.

New `Sources/VPNCore/EngineValues.swift`:
```swift
public struct IPAddressLiteral: RawRepresentable, Hashable, Sendable {
    public enum Family: Sendable { case ipv4, ipv6 }
    public let rawValue: String; public let family: Family
    public init?(rawValue: String)        // inet_pton accepts it and inet_ntop's output equals the input byte for byte; no '%' zone, no brackets
}
public struct IPPrefix: RawRepresentable, Hashable, Sendable {
    public let rawValue: String; public let address: IPAddressLiteral; public let length: UInt8
    public init?(rawValue: String)        // "<canonical literal>/<len>", len 0...32 or 0...128, no leading zeros, host bits zero
}
public struct DNSDomain: RawRepresentable, Hashable, Sendable { public init?(rawValue: String) }
    // LDH labels of 1...63 bytes, total 1...253 bytes, lowercase ASCII only, no trailing dot (same label rule as VPNEndpoint)
public struct EngineConnectURL: RawRepresentable, Hashable, Sendable {
    public let rawValue: String; public let host: String; public let port: UInt16
    public init?(rawValue: String)
    // 1...2048 bytes, each 0x21...0x7E except '"' and '\\'; scheme exactly "https://"; authority has no '@';
    // host is a VPNEndpoint-valid hostname or IPv4 literal, or a bracketed canonical IPv6 literal without zone; optional ":port" 1...65535 (default 443);
    // path allowed; any '?' or '#' rejects
}
public struct EngineDiagnosticLine: RawRepresentable, Hashable, Sendable { public init?(rawValue: String) }  // 1...256 bytes of 0x20...0x7E
```

New `Sources/VPNCore/EngineNetworkMetadata.swift` (A G7). Structural grammar lives here. Cross-engine checks (another engine's address, another interface's address) are M5's.
```swift
public struct IPv4Assignment: Equatable, Sendable { public let address: IPAddressLiteral; public let netmask: IPAddressLiteral }  // netmask contiguous
public struct IPv6Assignment: Equatable, Sendable { public let address: IPAddressLiteral; public let prefixLength: UInt8 }      // 1...128
public enum EngineNetworkMetadataError: Error, Equatable, Sendable {
    case noAddress, invalidIPv4Assignment, invalidIPv6Assignment, invalidMTU, invalidDNSServer,
         addressEqualsGateway, tooManyEntries, familyMismatch
}
public struct EngineNetworkMetadata: Equatable, Sendable {
    public static let wireKeys = ["defaultDomain", "dnsServers", "gatewayAddress", "ipv4", "ipv4SplitExclude",
                                  "ipv4SplitInclude", "ipv6", "ipv6SplitExclude", "ipv6SplitInclude", "mtu", "overflow", "splitDNSDomains"]
    public static let ipv4Keys = ["address", "netmask"]; public static let ipv6Keys = ["address", "prefixLength"]
    public static let maximumDNSServers = 3, maximumSplitDNSDomains = 32, maximumPrefixesPerList = 64
    public let ipv4: IPv4Assignment?; public let ipv6: IPv6Assignment?        // at least one
    public let mtu: UInt16                                                   // 576...9000; >= 1280 when ipv6 != nil
    public let dnsServers: [IPAddressLiteral]                                // <= 3; not unspecified, multicast or 255.255.255.255
    public let defaultDomain: DNSDomain?; public let splitDNSDomains: [DNSDomain]   // <= 32
    public let ipv4SplitInclude: [IPPrefix], ipv4SplitExclude: [IPPrefix]   // <= 64 each, family-checked, canonical only
    public let ipv6SplitInclude: [IPPrefix], ipv6SplitExclude: [IPPrefix]
    public let gatewayAddress: IPAddressLiteral
    public let overflow: Bool
    public init(ipv4:ipv6:mtu:dnsServers:defaultDomain:splitDNSDomains:ipv4SplitInclude:ipv4SplitExclude:ipv6SplitInclude:ipv6SplitExclude:gatewayAddress:overflow:) throws
}
```
- The structural address rule for `ipv4.address` and `ipv6.address` rejects unspecified, loopback, multicast, limited broadcast, link-local (169.254/16, and the IPv6 fe80 /10 block), class E (240/4) and IPv4-mapped (::ffff:0:0/96) addresses, and any address equal to `gatewayAddress`.
- `0.0.0.0/0` and `0.0.0.0/32` stay legitimate prefixes.
- "Wire" means these exact key names in **both** the `engine.status` result (M4) and the runner `up`/`metadata` frames (M3/M5). The array is sorted by UTF-8 bytes, as `CanonicalJSONWriter` emits it; the node budget is under 360 by PRD arithmetic.

New `Sources/VPNCore/GatewayAuthForm.swift` (L3, L5, A G5):
```swift
public struct GatewayFormID: RawRepresentable, Hashable, Sendable { public init?(rawValue: String) }        // 1...64 bytes of 0x21...0x7E
public struct GatewayAuthFieldName: RawRepresentable, Hashable, Comparable, Sendable { public init?(rawValue: String) } // 1...64 bytes of 0x21...0x7E
public enum GatewayAuthFormError: Error, Equatable, Sendable { case tooManyFields, tooManyOptions, textTooLong, duplicateFieldName, invalidOptionIndex, emptyForm }
public struct GatewayAuthForm: Equatable, Sendable {
    public static let challengeFormID = "_challenge"
    public static let maximumFields = 16, maximumOptionsPerField = 64, maximumOptionsPerForm = 128
    public static let maximumTextBytes = 1_024, maximumLabelBytes = 256, maximumOptionLabelBytes = 128
    public let promptID: ChallengePromptID
    public let formID: GatewayFormID
    public let message: String?, banner: String?, errorText: String?      // each <= 1_024 UTF-8 bytes; wire keys message, banner, error
    public let fields: [Field]                                              // 1...16, unique names
    public var isSecondFactor: Bool { formID.rawValue == Self.challengeFormID }
    public init(promptID:formID:message:banner:errorText:fields:) throws    // GatewayAuthFormError
    public struct Field: Equatable, Sendable {
        public let name: GatewayAuthFieldName
        public let label: String                                            // <= 256 bytes
        public let kind: Kind
        public init(name:label:kind:) throws
        // no value, default or prefill member of any kind (L3)
    }
    public enum Kind: Equatable, Sendable { case text, password, select([Option]) }   // select: 1...64 options, indices unique 0...63
    public struct Option: Equatable, Sendable { public let index: UInt8; public let label: String; public init(index:label:) throws }  // label <= 128 bytes
}
```
- Characters in the text fields are not filtered here. The runner redacts them (M3) and the UI sanitizes them by Cc/Cf/Zl/Zp at display time (M8, `DisplayText.sanitize` precedent).
- **Autofill (decided, A G5):** the runner sends a form only when at least one non-hidden field is not autofilled, or when `formID == "_challenge"`. It includes only the fields that need user input; autofilled and hidden fields never cross.
  - Why: no field value, not even a pre-filled username, ever enters Copyable, Equatable UI state (L3).

New `Sources/VPNCore/ChallengeResponse.swift` (L3):
```swift
public enum ChallengeResponseError: Error, Equatable, Sendable { case duplicateField, tooManyAnswers, answerTooLong, emptyAnswer }
public struct ChallengeResponse: ~Copyable, @unchecked Sendable {
    public static let maximumAnswerBytes = 1_024
    public let promptID: ChallengePromptID
    public init(promptID: ChallengePromptID)
    public mutating func setText(_ value: consuming SecretBytes, for field: GatewayAuthFieldName) throws   // text and password kinds; 1...1_024 bytes
    public mutating func setSelection(_ index: UInt8, for field: GatewayAuthFieldName) throws
    public var answeredFields: [GatewayAuthFieldName] { get }        // sorted
    public borrowing func withText<R>(for field: GatewayAuthFieldName, _ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R?
    public borrowing func selection(for field: GatewayAuthFieldName) -> UInt8?
}
```
- Storage is a private final class holding `[GatewayAuthFieldName: <private secret cell>]` and `[GatewayAuthFieldName: UInt8]`, following the `AttemptSecrets.swift:6` idiom. At most 16 answers.
- Dropping the value releases the box and wipes every cell.

#### A1.3 PrivilegedIPC (M1 implements the contract types and validation; not stubs)

`Sources/PrivilegedIPC/WireContract.swift`:
- `supportedProtocolVersions = [1, 2]` (L7).
- `PrivilegedIPCOperation` gains, before `case error`: `engineStart = "engine.start"`, `engineStatus = "engine.status"`, `engineStop = "engine.stop"`.
- New `public var introducedInProtocolVersion: UInt16`: 2 for the three engine operations, 1 for every other case.
- `PrivilegedIPCErrorCode` gains **no** case.

Key lists (`requestPayloadKeys` / `successResultKeys`):
| operation | request keys | success result keys |
|---|---|---|
| engine.start | `attemptID, capability, certificatePassphrase, connectURL, cookie, gatewayAddress, leaseID, pkcs12Chunks, profileID, protocol, serverPin` | `engineState` |
| engine.status | `attemptID, capability, leaseID, profileID` | `diagnostics, engineState, exitReason, interfaceName, metadata` |
| engine.stop | `attemptID, capability, leaseID, profileID` | `engineState` |

Additional wire rules:
- `certificatePassphrase` and `pkcs12Chunks` are always present: both `null` or both non-null, and non-null only when `protocol` is `anyConnect` (L9).
- `metadata` is `null` or the A1.2 object; `interfaceName` and `exitReason` are `null` or a token.

New `Sources/PrivilegedIPC/EngineOperations.swift`:
```swift
public enum EngineWireLimits {
    public static let cookieMaximumBytes = 4_096               // grammar below
    public static let certificatePassphraseMaximumBytes = 1_024  // unpadded base64url, <= 1_366 chars
    public static let pkcs12MaximumBytes = 30_720
    public static let pkcs12ChunkCharacters = 4_096            // 3_072 bytes
    public static let pkcs12MaximumChunks = 10
    public static let diagnosticsMaximumLines = 16
}
public enum EngineState: String, CaseIterable, Sendable { case starting, up, reconnecting, stopping, exited }
public enum EngineExitReason: String, CaseIterable, Sendable {
    case runnerUntrusted, interfaceUnavailable, identityUnavailable, identityFileFailed, launchFailed,
         pinMismatch, gatewayUnreachable, gatewayRouteUnusable, sessionRejected,
         invalidMetadata, ipChangedOnReconnect, engineCrashed, engineExited, helperStopped
}   // null on the wire = stopped by engine.stop
public struct TunnelInterfaceName: RawRepresentable, Hashable, Sendable { public init?(rawValue: String) }  // "utun256"..."utun1023", no leading zeros
public enum EngineRequestError: Error, Equatable, Sendable { case invalidCookie, invalidCertificatePassphrase, invalidPKCS12, clientIdentityNotAllowed }
public struct EngineClientIdentity: ~Copyable, Sendable {
    public init(passphrase: consuming SecretBytes, pkcs12: consuming SecretBytes) throws   // passphrase 1...1_024, pkcs12 1...30_720 bytes
    public borrowing func withPassphraseBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
    public borrowing func withPKCS12Bytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
}
public struct EngineStartRequest: ~Copyable, Sendable {
    public static let operation = PrivilegedIPCOperation.engineStart
    public let profileID: ProfileID, leaseID: LeaseID, attemptID: AttemptID
    public let engineProtocol: OpenConnectProtocol, connectURL: EngineConnectURL, gatewayAddress: IPAddressLiteral, serverPin: ServerPin
    public init(profileID:leaseID:capability: consuming LeaseCapability, attemptID:engineProtocol:connectURL:gatewayAddress:serverPin:
                cookie: consuming SecretBytes, clientIdentity: consuming EngineClientIdentity?) throws   // EngineRequestError
    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
    public borrowing func withCookieBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
    public borrowing func withClientIdentity<R>(_ body: (borrowing EngineClientIdentity) throws -> R) rethrows -> R?
}
public struct EngineStatusRequest: ~Copyable, Sendable { operation, profileID, leaseID, attemptID; init(profileID:leaseID:capability: consuming LeaseCapability, attemptID:); withCapabilityBytes }
public struct EngineStopRequest:   ~Copyable, Sendable { same shape as EngineStatusRequest }
public struct EngineStartResult: Equatable, Sendable { public let engineState: EngineState; public init(engineState:) throws }      // must be .starting
public struct EngineStopResult:  Equatable, Sendable { public let engineState: EngineState; public init(engineState:) throws }      // .stopping or .exited
public struct EngineStatusResult: Equatable, Sendable {
    public let engineState: EngineState; public let interfaceName: TunnelInterfaceName?; public let metadata: EngineNetworkMetadata?
    public let exitReason: EngineExitReason?; public let diagnostics: [EngineDiagnosticLine]   // <= 16
    public init(engineState:interfaceName:metadata:exitReason:diagnostics:) throws   // exitReason != nil requires .exited; metadata == nil when .starting
}
extension LeaseCapability { public borrowing func duplicate() -> LeaseCapability }   // copies through SecretBytesBuilder; no [UInt8] staging
```
- Cookie grammar: 1...4,096 bytes, each 0x21...0x7E except `"` and `\`. The PRD says "printable ASCII without `"` or `\`"; space is excluded because OpenConnect cookies carry no space and the rule keeps the value token-shaped. This was chosen, not measured: **the privileged lane measures real cookies** (PRD Validation).
- `pkcs12Chunks` grammar (auditor N1): 1...10 unpadded base64url strings; every chunk except the last is exactly 4,096 characters; every chunk decodes to at least 1 byte (at least 2 characters, length mod 4 ≠ 1); trailing bits are canonical; the total is at most 30,720 bytes.
- `certificatePassphrase` grammar: the same canonical unpadded base64url, 2...1,366 characters.
- `connectURL`: `EngineConnectURL`. `gatewayAddress`: `IPAddressLiteral`. `serverPin`: `ServerPin`.
- Every secret value is escape-free; any escape at a secret path is `invalidArgument`.
- **How M5 hands secrets to the tunnel runner (A2 R N2):** there is no `take…()` on `EngineStartRequest`. M5 moves the request into its per-engine record, which holds it **past** the `starting` reply, because journal phase 1, interface creation and identity reservation all run after `engine.start` has returned, and the PRD writes `client.p12` only after them (A3 U: the timing conflict with A2's wording). The record drops the request at the first of two points: after `client.p12` is written **and** `tunnelStart` has been sent, or at teardown on any failure path. Before the drop, M5 builds `TunnelStartCommand` from `withCookieBytes` and `withClientIdentity { $0.withPassphraseBytes }`, copying each into a fresh `SecretBytesBuilder` with `append(contentsOf:)`, and writes `client.p12` from `withPKCS12Bytes`. That second, wiped copy is the only one, and it is accepted. The per-engine record stores a root (`EngineStartRequest?`), so it is a container under A1.14's two-tier rule, and M5 lists it in `secret_containers`. Why not a take: extracting three secrets across a module boundary needs one `take` per field on a non-frozen type, and each extra move-only container would join the gate for no gain.
- **The capability is not a secret path (A2 U N7, declined for M1 and M4):** `payload.capability` keeps its existing `String` path on every operation. Moving it to the builder path would take every v1 lease operation off the generic decode, rewrite the v1 golden bytes and enlarge M4. The capability is 32 random bytes, useful only to a peer on a live connection and invalid once the lease is removed. It stays a recorded residual, to revisit once M4's secret-aware parser exists.

#### A1.4 PrivilegedIPCCodec: the frame-decode entry point (M1 freezes the signature and stub; M4 implements; L1, L2, L11)

```swift
public enum RequestFrameDecodeResult: ~Copyable, Sendable {
    case transportError(PrivilegedIPCTransportErrorCode)
    case generic(DecodedRequestFrame)           // any operation except engine.start, and no secret path present
    case engineStart(EngineStartFrame)          // fully decoded and validated engine.start
    case refused(RefusedRequestFrame)           // well-formed header; semantic code decided during decode; every secret already wiped
}
public struct EngineStartFrame: ~Copyable, Sendable {
    public let requestID: RequestID; public let protocolVersion: UInt16
    public consuming func takeRequest() -> EngineStartRequest
}
public struct RefusedRequestFrame: Sendable {
    public let requestID: RequestID; public let protocolVersion: UInt16
    public let operation: FrameOperation; public let code: PrivilegedIPCErrorCode
}
extension WireEnvelopeCodec {
    public static func decodeRequest(_ data: Data) -> RequestFrameDecodeResult
    // Each returns the complete frame in wipeable storage (A2-9). M1 stubs throw CodecSemanticError(.internalFailure).
    public static func encodeEngineStartRequest(requestID: RequestID, protocolVersion: UInt16,
                                                request: borrowing EngineStartRequest) throws -> SecretBytes
    public static func encodeEngineStatusRequest(requestID:protocolVersion:request: borrowing EngineStatusRequest) throws -> SecretBytes
    public static func encodeEngineStopRequest(requestID:protocolVersion:request: borrowing EngineStopRequest) throws -> SecretBytes
}
```
**Send-side `Data` obligation (A2-9, M4):** `PrivilegedIPCTransport.send(_ request: Data)` (`PrivilegedIPCTransport.swift:13`) forces a `Data`. For the three engine operations the client makes exactly one `var frame = Data(…)` from the `SecretBytes`, awaits `send`, and then wipes `frame` in place with `withUnsafeMutableBytes` and `memset_s` before it goes out of scope, on every path including a throw (`defer`). `frame` must not be captured or stored anywhere else. XPC's own internal copy of the message is a recorded residual (PRD Security model).
Parse rules M4 implements. M1 records them; they are frozen behaviour:
1. The frame is parsed in place over `data.withUnsafeBytes`, with no `[UInt8](data)` copy for frames that reach a secret path. M4 may parse every frame in place.
2. A member is a secret path when its **decoded** key is `cookie`, `certificatePassphrase` or `pkcs12Chunks` in the object that is the value of the top-level `payload` key. This holds for every frame whatever its `operation`, which may come later in the frame.
   - Secret values go straight into `SecretBytesBuilder`s sized from `EngineWireLimits`, never into `JSONValue`.
   - A per-path presence flag (`string`/`array`, `null`, `wrongType`) is kept.
   - These values still count toward the node, member, element and string limits.
3. After the parse:
   - an unknown operation gives `.refused(unknownOperation)`;
   - a known operation other than engine.start with any secret key present (including `null`) gives `.refused(invalidRequest)`;
   - an engine.start with a key-set or JSON-type error gives `.refused(invalidRequest)`; a grammar or domain error gives `.refused(invalidArgument)`; otherwise it gives `.engineStart`.
4. Every builder and `SecretBytes` is local to `decodeRequest`. The only path along which one survives the return is `.engineStart`; a throw or any other return drops, and therefore wipes, them.
5. The transport and semantic split is unchanged: the envelope header rules of `decodeRequestFrame` still apply first, and they map to `.transportError`.

M1 stub body (L11, fails closed):
- Call the existing `decodeRequestFrame`, and map `.transportError` straight through.
- For `.decoded(f)`: if `f.payload` has any of the three secret keys, return `.refused(unknownOperation)` when the operation is unknown and `.refused(invalidRequest)` otherwise.
- Otherwise an `engine.start` gives `.refused(invalidRequest)`, and everything else gives `.generic(f)`.
- The stub never returns `.engineStart`. Because every `engine.start` carries the `cookie` key, the M1 stub always answers `engine.start` with `.refused(invalidRequest)`. A0 L11's "engine operations answer `internalFailure` until M5" therefore applies in M1 to `engine.status` and `engine.stop` only (A2 R N6).
- `decodeRequestFrame` stays public until M4, which makes it `internal` or deletes it: after M4 the router is its only caller, and one entry point avoids a second parse path.
- **Known M1-to-M4 window (A2 R N7):** the stub still runs the existing parser, which copies the whole frame into `[UInt8]` and builds a `String` for each secret-key value before the frame is refused. No production code sends `engine.start` in that window: the client stub sends nothing (A1.8), and M7, the first caller, depends on M4. Only test fixtures reach this path, and they must use sentinel values, never real secrets.

#### A1.5 EngineRunnerProtocol (M1 freezes the whole schema, the constants and the codec API with stub bodies; M4 implements the codec, D1)

`Sources/EngineRunnerProtocol/EngineRunnerProtocolContract.swift`:
```swift
public enum EngineRunnerProtocolContract {
    public static let frameVersion: UInt16 = 1
    public static let lengthPrefixBytes = 4                  // unsigned big-endian N of the JSON body, 1 <= N <= the stream's cap, checked before any allocation (B10)
    public static let maximumFrameBytes = 65_536             // absolute ceiling; every stream cap below is lower
    public static let envelopeKeys = ["body", "frameVersion", "type"]
    public static let maximumFormFrameBytes = 32_768, maximumFormFrameNodes = 512
    public static let maximumFormRoundsPerAttempt = 16       // counted by the runner over EVERY process_auth_form call, autofilled or not (A2-10)
    public static let maximumFramesPerAuthAttempt = 1_024    // exceeding it ends the attempt with engineCrashed (B10)
    public static let diagnosticRetainedLines = 16           // ring buffer at the app (M7) and helper (M5) (B10)
    public static let diagnosticFramesPerSecond = 8, diagnosticBurst = 16   // SENDER obligation (M3): the runner throttles its own diagnostics to this and drops the excess before writing (A3-3); receivers also drop diagnostics above it
    public static let streamFramesPerSecond = 32, streamFrameBurst = 64     // hard budget per receiving stream over ALL frame types, charged when the length prefix is read, before allocation or parse (A3-3); exceeding it is a protocol violation
    public static let maximumReconnectCyclesPerWindow = 16, reconnectWindowSeconds = 600   // a 17th `reconnecting` inside any 10-minute window is a protocol violation (A3 U: windowed, so a healthy multi-day session is never ended by a lifetime count)
    public static let secretChunkCharacters = 4_096, secretChunkBytes = 3_072   // D3, same canonical rule as pkcs12Chunks
    public static let socketDescriptor: Int32 = 3, tunnelDescriptor: Int32 = 4, identityDescriptor: Int32 = 5   // fixed numbers the launch shim moves descriptors to
    public static let executableName = "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
    public static let authModeArgument = "auth", tunnelModeArgument = "tunnel"
}
```
- Envelope: strict JSON `{"body":{…},"frameVersion":1,"type":"<token>"}`, with the same parser limits as the XPC envelope and exact key sets everywhere.
- **SecretChunks** (D3): a JSON array of 1...k unpadded base64url strings under the canonical rule of A1.3 `pkcs12Chunks`, with the per-path byte cap below; escapes are forbidden.

Frame catalogue (keys are exact; "?" means the key is always present and may be `null`):
| stream | type | body keys | secret paths (SecretChunks, byte cap) |
|---|---|---|---|
| app→auth | `authStart` | `authGroup?, certificatePassphrase?, clientCertificatePath?, endpoints, gpEntry?, loginPassword, protocol, serverPins, username?` | `loginPassword` (1...4,096), `certificatePassphrase` (1...1,024) |
| app→auth | `formResponse` | `answers, promptID` | `answers[*].text` (1...1,024) |
| app→auth | `cancel` | (none) | |
| auth→app | `form` | `banner?, error?, fields, formID, message?, promptID` | |
| auth→app | `diagnostic` | `line` | |
| auth→app | `succeeded` | `connectURL, cookie, gatewayAddress, matchedPin` | `cookie` (1...4,096) |
| auth→app | `failed` | `code` | |
| helper→tunnel | `tunnelStart` | `certificatePassphrase?, connectURL, cookie, gatewayAddress, protocol, serverPin` | `cookie` (1...4,096), `certificatePassphrase` (1...1,024) |
| helper→tunnel | `stop` | (none) | |
| tunnel→helper | `tlsConnected`, `reconnecting` | (none) | |
| tunnel→helper | `up`, `metadata` | `metadata` (A1.2 keys) | |
| tunnel→helper | `diagnostic` | `line` | |
| tunnel→helper | `exited` | `code` | |

Sub-objects:
- `endpoints[*]` is `{host, port}` with `VPNEndpoint` grammar, 1...16 entries. `serverPins` has 1...4 `ServerPin` values.
- `clientCertificatePath` is an absolute path of 1...1,024 bytes, with no NUL and no `.` or `..` component. It is non-null iff `certificatePassphrase` is non-null, and only for `anyConnect`.
- `answers[*]` is `{field, selection?, text?}`, with exactly one of `selection` and `text` non-null; at most 16 answers.
- `fields[*]` is `{kind, label, name, options?}`, where `kind` is `text|password|select`, and `options` (a list of `{index, label}`) is non-null iff `kind == select`.
- In `tunnelStart`, a non-null `certificatePassphrase` means the identity descriptor is open at `identityDescriptor`.

Swift shapes (`Sources/EngineRunnerProtocol/RunnerFrames.swift`):
```swift
public enum AuthFailureCode: String, CaseIterable, Sendable {
    case authenticationRejected, pinMismatch, samlRequired, unsupportedForm, gatewayUnreachable, gatewayRouteUnusable, cancelled, engineExited
}
public enum TunnelExitCode: String, CaseIterable, Sendable {
    case pinMismatch, gatewayUnreachable, gatewayRouteUnusable, sessionRejected, identityFileFailed, invalidMetadata, ipChangedOnReconnect, engineExited
}
public struct RunnerFilePath: RawRepresentable, Hashable, Sendable { public init?(rawValue: String) }
public struct AuthStartRequest: ~Copyable, Sendable {
    public let engineProtocol: OpenConnectProtocol, gpEntry: GlobalProtectEntry?, authGroup: OpenConnectAuthGroup?, username: VPNUsername?
    public let endpoints: [VPNEndpoint], serverPins: [ServerPin], clientCertificatePath: RunnerFilePath?
    public init(engineProtocol:gpEntry:authGroup:username:endpoints:serverPins:clientCertificatePath:
                loginPassword: consuming SecretBytes, certificatePassphrase: consuming SecretBytes?) throws   // RunnerProtocolError.invalidBody
    public borrowing func withLoginPasswordBytes<R>(_: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
    public borrowing func withCertificatePassphraseBytes<R>(_: (UnsafeRawBufferPointer) throws -> R) rethrows -> R?
}
public enum AuthRunnerRequest: ~Copyable, Sendable { case authStart(AuthStartRequest), formResponse(ChallengeResponse), cancel }
// AuthSuccess.cookie grammar here is ONLY the SecretChunks encoding plus the 1...4_096 byte cap (A3 R NB1). The
// wire cookie grammar (0x21...0x7E, no '"' or '\\') is checked later by EngineStartParameters.init, so a real
// cookie outside it surfaces as .failed(.invalidAuthResult), not as a frame violation (engineCrashed).
public struct AuthSuccess: ~Copyable, Sendable {
    public let connectURL: EngineConnectURL, gatewayAddress: IPAddressLiteral, matchedPin: ServerPin
    public init(connectURL:gatewayAddress:matchedPin:cookie: consuming SecretBytes) throws
    public borrowing func withCookieBytes<R>(_: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
    public consuming func takeCookie() -> SecretBytes
}
public enum AuthRunnerEvent: ~Copyable, Sendable { case form(GatewayAuthForm), diagnostic(EngineDiagnosticLine), succeeded(AuthSuccess), failed(AuthFailureCode) }
public struct TunnelStartCommand: ~Copyable, Sendable {
    public let engineProtocol: OpenConnectProtocol, connectURL: EngineConnectURL, gatewayAddress: IPAddressLiteral, serverPin: ServerPin
    public let hasClientIdentity: Bool
    public init(engineProtocol:connectURL:gatewayAddress:serverPin:cookie: consuming SecretBytes, certificatePassphrase: consuming SecretBytes?) throws
    public borrowing func withCookieBytes<R>(…) rethrows -> R
    public borrowing func withCertificatePassphraseBytes<R>(…) rethrows -> R?
}
public enum TunnelRunnerCommand: ~Copyable, Sendable { case tunnelStart(TunnelStartCommand), stop }
public enum TunnelRunnerEvent: Equatable, Sendable {
    case tlsConnected, up(EngineNetworkMetadata), metadata(EngineNetworkMetadata), reconnecting, diagnostic(EngineDiagnosticLine), exited(TunnelExitCode)
}
public enum RunnerProtocolError: Error, Equatable, Sendable {
    case frameLengthInvalid, malformedFrame, unsupportedFrameVersion, unknownFrameType, invalidBody, secretEncodingInvalid, limitExceeded,
         endOfStream, ioFailure(errno: Int32)
}
public enum RunnerStream: Sendable {
    case appToAuth, authToApp, helperToTunnel, tunnelToHelper
    public var maximumFrameBytes: Int { get }   // appToAuth 32_768, authToApp 32_768, helperToTunnel 16_384, tunnelToHelper 20_480
}
/// The only code that moves runner frames between a descriptor and memory (A2-8). Every reader of every
/// stream uses it, so no owner writes its own receive buffer.
/// Token bucket for one receiving stream (A3-3). The clock is injected so tests are deterministic.
public struct RunnerStreamBudget: Sendable {
    public init(framesPerSecond: Int = EngineRunnerProtocolContract.streamFramesPerSecond,
                burst: Int = EngineRunnerProtocolContract.streamFrameBurst,
                now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now })
    public mutating func charge() throws        // RunnerProtocolError.limitExceeded when empty
}
public enum RunnerFrameIO {   // M1: stubs throw RunnerProtocolError.malformedFrame; M4 implements
    /// Reads the 4-byte prefix, charges `budget` (throws .limitExceeded), rejects N == 0 or N > stream.maximumFrameBytes,
    /// all BEFORE allocating; then fills one SecretBytesBuilder of capacity N with read(2), retrying EINTR.
    /// Returns the body without the prefix. EOF before a complete frame -> .endOfStream; other read errors -> .ioFailure.
    /// Blocking: M5 and M7 call it only on a dedicated thread per stream, never on Swift's cooperative pool (A3 U).
    public static func readFrame(from descriptor: Int32, stream: RunnerStream, budget: inout RunnerStreamBudget) throws -> SecretBytes
    /// Writes the prefix and the body with write(2), retrying EINTR and partial writes; the body must fit the stream cap.
    public static func writeFrame(_ body: borrowing SecretBytes, to descriptor: Int32, stream: RunnerStream) throws
}
public enum RunnerFrameCodec {   // M1: every body is a stub that throws RunnerProtocolError.malformedFrame
    // encode returns the JSON body only (no length prefix), at most 65_536 bytes, so it fits the builder cap (A2 R N1)
    public static func encode(_ request: borrowing AuthRunnerRequest) throws -> SecretBytes
    public static func decodeAuthRequest(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerRequest
    public static func encode(_ event: borrowing AuthRunnerEvent) throws -> SecretBytes
    public static func decodeAuthEvent(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerEvent
    public static func encode(_ command: borrowing TunnelRunnerCommand) throws -> SecretBytes
    public static func decodeTunnelCommand(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerCommand
    public static func encode(_ event: TunnelRunnerEvent) throws -> SecretBytes
    public static func decodeTunnelEvent(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerEvent
}
```
Stream caps (A2-11; inferred arithmetic, which M4 pins with a maximal-frame test per stream):
- `tunnelToHelper` 20,480 bytes: the worst-case `metadata` body is about 17 KB (2 × 64 IPv4 prefixes at about 21 bytes each, 2 × 64 IPv6 prefixes at about 46 bytes, 33 domains at up to 256 bytes, 3 DNS literals, the keys).
- `helperToTunnel` 16,384 bytes: `tunnelStart` is about 8 KB, with the cookie as 2 chunks.
- `appToAuth` 32,768 bytes: a `formResponse` is 16 answers of up to 1,366 characters.
- `authToApp` 32,768 bytes: the form frame cap.

Autofill limits (A2-10, M3):
- The runner counts every `process_auth_form` call against `maximumFormRoundsPerAttempt`, including fully autofilled rounds that send no frame. A 17th round ends the attempt with `failed(unsupportedForm)`.
- Each credential slot is autofilled at most once per (slot, auth stage) per attempt, where the stage is `portal` or `gateway` for GlobalProtect portal mode, and the single stage `gateway` otherwise (A3 U). M3 derives the stage from the library's form context and pins that derivation with the fixture below. A GlobalProtect portal login followed by a gateway login may legitimately ask for the same password once in each stage. If the gateway asks again for a slot already autofilled in the **same** stage, the attempt ends with `failed(authenticationRejected)`: the stored value was refused, and it is not resubmitted, to avoid an account-lockout loop. The runtime then prompts on the next connect as today.
- M3's fake-gateway suite includes a portal-then-gateway fixture that asks for the password in both stages and must succeed, plus a same-stage re-ask that must end with `authenticationRejected`.

State machines (frozen). A violation takes the crash path: the attempt ends with `engineCrashed` on the auth stream; on the tunnel stream the helper ends the engine with `engineCrashed`, then kills the runner and sweeps its UID (A2-11, the auditor's ruling on A1.17 #6). Violations include a length over the stream cap, an undecodable frame, an out-of-order type, the stream budget being exceeded, and more than `maximumReconnectCyclesPerWindow` reconnect cycles within `reconnectWindowSeconds`.
- **Auth stream:**
  - The app sends `authStart` once, first.
  - The runner then sends any number of `form` and `diagnostic` frames, followed by exactly one terminal `succeeded` or `failed`, and exits.
  - Each `form` carries a `promptID` strictly greater than the previous one.
  - The app answers only the latest prompt, with `formResponse(promptID)`, or sends `cancel` at any time. `cancel` ends the attempt, and the runner answers `failed(cancelled)`.
- **Tunnel stream:**
  - The helper sends `tunnelStart` once, first.
  - The runner sends `tlsConnected` once, then `up` once, then zero or more cycles of `reconnecting` followed by `metadata` (the reconnected record, which the helper compares with the applied address; a difference means `ipChangedOnReconnect`).
  - `diagnostic` frames may come at any time, and a single terminal `exited` ends the stream.
  - The helper may send `stop` at any time.

#### A1.6 RunnerTrust (M1 freezes it with fail-closed stubs; M5 owns and implements it, D2)

`Sources/RunnerTrust/RunnerIdentity.swift`:
```swift
public enum RunnerArchitecture: String, CaseIterable, Sendable { case arm64, x86_64 }
public struct RunnerCodeDirectoryHash: Hashable, Sendable { public init?(hex: String) }   // exactly 40 lowercase hex chars = 20 bytes
public enum RunnerCodeIdentityError: Error, Equatable, Sendable { case missingArchitecture, invalidTeamID }
public struct RunnerCodeIdentity: Equatable, Sendable {
    public static let runnerIdentifier = "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
    public let teamID: String?                                   // nil, or exactly 10 of [A-Z0-9]
    public let codeDirectoryHashes: [RunnerArchitecture: RunnerCodeDirectoryHash]   // both architectures required
    public init(teamID: String?, codeDirectoryHashes: [RunnerArchitecture: RunnerCodeDirectoryHash]) throws
}
public enum RunnerIdentityRegistry {                             // NSLock-protected, write-once (no `import os`: the scan bans it)
    public static func install(_ identity: RunnerCodeIdentity)   // first call wins; a later call with a different value is a preconditionFailure; the same value is a no-op
    public static var installed: RunnerCodeIdentity? { get }
}
```
`Sources/RunnerTrust/RunnerVerifier.swift`. This is the **only** file in the repository that may contain `ZEOVPN_ADHOC_RUNNER`:
```swift
public enum RunnerVerificationPath: Sendable { case signed, adHoc }
public enum RunnerVerificationFailure: Error, Equatable, Sendable {
    case identityNotInstalled, teamIDMissing, requirementInvalid, codeInvalid(status: Int32), hardenedRuntimeMissing, entitlementsPresent, processUnavailable
}
public struct RunnerVerifier: Sendable {
    public static let path: RunnerVerificationPath               // .adHoc iff ZEOVPN_ADHOC_RUNNER
    public init(identity: RunnerCodeIdentity)
    public static func installed() throws -> RunnerVerifier      // throws .identityNotInstalled
    public func verifyRunningProcess(_ processID: pid_t) throws  // SecCodeCopyGuestWithAttributes + SecCodeCheckValidityWithErrors
    public func verifyStagedExecutable(at url: URL) throws       // SecStaticCodeCheckValidityWithErrors
}
```
- M1 stubs:
  - `installed()` throws `.identityNotInstalled` when nothing is installed.
  - Both `verify…` methods always throw `.requirementInvalid`.
  - On the signed path with `teamID == nil`, they throw `.teamIDMissing` first.
- Every `RunnerVerificationFailure` maps to `runnerUntrusted`.
- The ad hoc marker string is M5's, inside the `#if` in this file.
- The two `main.swift` files call `RunnerIdentityRegistry.install(_:)` with M2's generated constants (M2). The privileged-lane harness uses the same call (M9).

#### A1.7 VPNRuntime (L6, L10; contract plus plumbing that M1 implements, marked ★; M7 implements the rest)

`Sources/VPNRuntime/EngineAdapter.swift`:
```swift
public enum EngineFailureReason: String, CaseIterable, Sendable {
    case pinMismatch, samlRequired, unsupportedForm, gatewayUnreachable, gatewayRouteUnusable, runnerUntrusted,
         interfaceUnavailable, identityUnavailable, identityFileFailed, launchFailed, engineCrashed, engineExited,
         helperStopped, invalidMetadata, ipChangedOnReconnect, sessionRejected, invalidAuthResult   // invalidAuthResult: app-side only (A2 U)
}
public enum EngineEventKind: Equatable, Sendable {
    case authenticationChallenge(GatewayAuthForm)
    case authenticated
    case authenticationRejected
    case connected
    case exited(status: Int32?)                          // kept: interface-less engines and every existing double
    case tunnelUp(interfaceName: TunnelInterfaceName)    // the runtime treats it exactly as .connected
    case metadataReceived(EngineNetworkMetadata)
    case reconnecting
    case failed(EngineFailureReason)
}
public enum ChallengeDelivery: Equatable, Sendable { case accepted, stalePrompt }
public enum EngineProfileReadiness: Equatable, Sendable { case ready, incomplete }
public protocol EngineSession: AnyObject, Sendable {
    var events: AsyncStream<EngineEvent> { get }
    func start(credentials: borrowing AttemptCredentials) async
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery   // no default implementation
    func cancelChallenge(promptID: ChallengePromptID) async                                           // no default implementation
    func stop() async
}
public protocol EngineAdapter: Sendable {
    var backend: VPNBackend { get }
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor]
    func readiness(for profile: VPNProfile) -> EngineProfileReadiness                                 // no default implementation
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession
}
```
New `Sources/VPNRuntime/EngineLeaseHandle.swift` ★:
```swift
public enum EngineCallOutcome<Result: Sendable>: Sendable { case success(Result), failed(HelperFailure), leaseReleased }
public protocol HelperEngineService: Sendable {
    func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult>
    func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult>
    func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult>
}   // services never return .leaseReleased; only the handle does
public struct UnavailableHelperEngineService: HelperEngineService { public init() }   // every call: .failed(.unavailable)
public struct EngineStartParameters: ~Copyable, Sendable {
    public init(engineProtocol:connectURL:gatewayAddress:serverPin:cookie: consuming SecretBytes,
                clientIdentity: consuming EngineClientIdentity?) throws        // EngineRequestError; same grammar as EngineStartRequest
}   // no attemptID: the handle supplies its own
public final class EngineLeaseHandle: @unchecked Sendable {   // NSLock around a mutable Optional<LeaseCapability> (A2-1)
    public let profileID: ProfileID, leaseID: LeaseID, attemptID: AttemptID     // bound to one attempt (A2 U)
    public init(profileID: ProfileID, leaseID: LeaseID, attemptID: AttemptID,
                capability: consuming LeaseCapability, service: any HelperEngineService)   // stores `.some(capability)` (A2-1)
    public func start(_ parameters: consuming EngineStartParameters) async -> EngineCallOutcome<EngineStartResult>
    public func status() async -> EngineCallOutcome<EngineStatusResult>
    public func stop() async -> EngineCallOutcome<EngineStopResult>
    public var isRevoked: Bool { get }
    func revoke() -> LeaseCapability?                            // internal; the only exit for the capability
}
```
- ★ The handle builds each request with `capability.duplicate()` under the lock, releases the lock, then awaits the service. Once revoked, every call returns `.leaseReleased` without touching the service.
- ★ **6.0-safe request build (A2-2):** inside `EngineStartParameters` (same module), copy the Copyable fields (`engineProtocol`, `connectURL`, `gatewayAddress`, `serverPin`) into locals first, then `let cookie = parameters.cookie` and `let clientIdentity = parameters.clientIdentity`, and only then call `EngineStartRequest.init`. Accessing a stored Copyable field while a noncopyable sibling is being consumed triggers 6.0.3's "overlapping accesses … deinitialization requires exclusive access". Verified on 6.0.3 by the fact-checker. Put this in a `consuming func makeRequest(profileID:leaseID:attemptID:capability:) throws -> EngineStartRequest` on `EngineStartParameters`.
- ★ The handle is bound to its attempt: `status()` and `stop()` take no attempt ID, and `start` uses `attemptID`. One lease belongs to one attempt (`ProfileRuntime` creates a fresh lease per attempt), so a session can address only its own engine.
- ★ `HeldLease` owns the handle (A3 R NB4). Full init: `init(leaseID: LeaseID, operationID: OperationID, attemptID: AttemptID, capability: consuming LeaseCapability, service: any HelperEngineService)`. It keeps `leaseID` and `operationID` as stored `let`s and stores `let handle: EngineLeaseHandle`, built from the other three. `takeCapability() -> LeaseCapability?` **stays** as a one-line wrapper around `handle.revoke()`, so `ProfileRuntime.releaseLease` and `compensate` keep their call sites. `ProfileRuntime.swift:365` passes `held.handle`. After M1, `HeldLease` stores a container, not a root, so it is an owner (A1.14).
- The capability lives only in `EngineLeaseHandle` and the requests VPNRuntime builds from it: it **never reaches OpenConnectEngine** (A2 U; the earlier wording "never leaves VPNRuntime" was wrong, because requests carry it to HelperClient).
- The `with…Bytes` allowlist in `runtimeSourcesAvoidLoggingEnvironmentAndSecretStringConversion` must stay unchanged, which is why `duplicate()` lives in PrivilegedIPC.
- ★ `RuntimeCoordinator.init` gains `engineService: any HelperEngineService = UnavailableHelperEngineService()` right after `helper:`. `RuntimeDependencies` gains `var engineService: any HelperEngineService = UnavailableHelperEngineService()`, a defaulted `var`, so the direct constructions in `DeletionGateTests.swift:12` and `HelperRemovalGateTests.swift:49/152` compile unchanged (A2 F).
- The `PrivilegedHelperClient: HelperEngineService` conformance and the production wiring are M7's.
- **`EngineRequestError` from `EngineStartParameters.init` (A2 U, M7):** the auth runner produced a result that the wire grammar refuses. M7 ends the attempt with `.failed(.invalidAuthResult)` and records one fixed diagnostic line, `auth result rejected: <case name>`, with no value. See `EngineFailureReason.invalidAuthResult` below.
- **M7 obligation (A2 R, A1.17 #4):** add `RuntimeCoordinator.readiness(profileID:) async throws -> EngineProfileReadiness?` (nil when no adapter is installed), so M8 can show "incomplete".

`Sources/VPNRuntime/ProfileRuntimeState.swift`:
- `AuthenticationPrompt.engineChallenge(GatewayAuthForm)`.
- `RuntimeFailureCause` gains, flat: `pinMismatch, samlRequired, unsupportedForm, gatewayUnreachable, gatewayRouteUnusable, runnerUntrusted, interfaceUnavailable, identityUnavailable, identityFileFailed, launchFailed, engineCrashed, engineExited, helperStopped, invalidMetadata, ipChangedOnReconnect, sessionRejected, invalidAuthResult`, plus ★ `public init(_ reason: EngineFailureReason)`, the identity mapping by name.
- `CleanupFailure` gains `clientIdentity(errno: Int32)`.
- **No new `ProfileRuntimeState` case** (L10). How reconnecting, the interface name and metadata reach the UI is M7's to decide (Open for lead O3).

`Sources/VPNRuntime/RuntimeError.swift`:
- `profileIncomplete`: thrown by `connect` after the `backendNotInstalled` check and before any credential or helper call, when `adapter.readiness(for:) == .incomplete`. ★ M1 implements this guard, because its precedence is the contract, and every double returns `.ready`.
- `stalePrompt`.

`Sources/VPNRuntime/RuntimeCoordinator.swift`:
```swift
public func submitChallengeResponse(profileID: ProfileID, attemptID: AttemptID, promptID: ChallengePromptID,
                                    response: consuming ChallengeResponse) async throws
public func cancelChallenge(profileID: ProfileID, attemptID: AttemptID, promptID: ChallengePromptID) async throws
```
- M1 stubs: no runtime, or not the current attempt, throws `.staleAttempt`; otherwise throws `.invalidPhase`. The response is dropped, which wipes it.
- M7 implements L5: a wrong prompt throws `.stalePrompt`, and so does a `promptID` argument that differs from `response.promptID` (A2 R N9). The connect timer restarts on a submitted answer.

`Sources/VPNRuntime/ProfileRuntime.swift` ★ (only the minimum to compile):
- `.authenticationChallenge(let form)` behaves as today, with `.engineChallenge(form)`.
- `.tunnelUp` behaves exactly as `.connected`.
- `.metadataReceived` and `.reconnecting` are ignored (M7).
- `.failed(let reason)` calls `end(attempt, .failure(RuntimeFailureCause(reason)))`.
- It adds the `submitChallengeResponse` and `cancelChallenge` stubs and passes the lease handle to `makeSession`.

`Sources/VPNRuntime/ProfileCleanupDriver.swift` ★:
- `.removeClientIdentity` performs no filesystem action.
- It marks the step `.failed(retryable: true, code: Int(ENOTSUP))` and reports `.clientIdentity(errno: ENOTSUP)`.
- `failure(for:code:)` maps it to `.clientIdentity(errno: Int32(code))`.

#### A1.8 HelperClient (M1 adds stubs; M4 implements, L2)

New `Sources/HelperClient/PrivilegedHelperClient+Engine.swift`:
```swift
public func startEngine(_ request: consuming EngineStartRequest) async throws -> EngineStartResult
public func engineStatus(_ request: consuming EngineStatusRequest) async throws -> EngineStatusResult
public func stopEngine(_ request: consuming EngineStopRequest) async throws -> EngineStopResult
```
- The M1 stubs send nothing and throw `PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .internalFailure))`.
- M4 rules:
  - never build a `JSONValue` holding a secret member; encode through `WireEnvelopeCodec.encodeEngineStartRequest`;
  - when the negotiated version is below `introducedInProtocolVersion`, throw `protocolError(unknownOperation)` locally without sending.

#### A1.9 ProfileStore (M1 adds the case and switches; M6 implements v3, L11)

`Sources/ProfileStore/CleanupManifest.swift`:
- `CleanupStep` gains `case removeClientIdentity(identity: ClientIdentityID, status: CleanupStepStatus)`.
- The `status` and `withStatus` switches are updated.
- `ManifestContract` gains `stepKindRemoveClientIdentity = "removeClientIdentity"` and the field name `"identityID"`, for M6.
- The step encoder (the `switch step` in the step's `encode(to:)`) throws `EncodingError.invalidValue` for this case while `schemaVersion == 2`. The decoder is unchanged, so an unknown kind still rejects.

M6 rules recorded here:
- v3 writes the step and migrates v1 and v2.
- `clientIdentityID` is unique across the catalog: a second profile referencing the same ID is refused.
- The executor re-checks that no live profile references the file before removing it.
- `ProfilesCodec` rejects, rather than silently nulls, a profile it cannot encode (reviewer N6).

#### A1.10 Helper (M1 changes only what is needed to compile; M5 owns everything after)

`HelperRequestRouter.swift`:
- `handle(_:)` switches to `WireEnvelopeCodec.decodeRequest`.
- **Principle (A2-13):** a frame refused during decode is answered exactly as its operation's own handler would answer a payload that failed decoding with that code. Adding a secret key to a frame therefore never changes which check fires first; it can only change the final payload code.
- **Order of checks, frozen (A2-12, A2-13, R N5):**
  1. **Unknown operation** (`.refused` with `.unknown`, or `.generic` with `.unknown`): answer `unknownOperation`, with response operation `.error` and the current response version, before any negotiation check. This is today's behaviour, pinned by `unknownOperationNeverReflectsAttackerToken`.
  2. **`negotiate` and `health`** (`.refused` with a known native operation): run that handler's own checks in its own order, then answer the refused code where that handler would answer a payload error. For example, `negotiate` with a secret key answers the refused code (`invalidRequest`) with response version 0, after its own version-0 check (A3 F).
  3. **Lease, lifecycle and engine operations** (`.generic`, `.refused` or `.engineStart`):
     - (a) not negotiated gives `notNegotiated`;
     - (b) `frame.protocolVersion != negotiatedVersion` gives `protocolVersionMismatch`;
     - (c) **version gate:** `negotiatedVersion < operation.introducedInProtocolVersion` gives `unknownOperation`, with response operation **`.error`**, byte-identical to a v1 helper's answer to an unknown token;
     - (d) then the refused code, or dispatch.
  4. **Dispatch in M1:** `.engineStart` answers `internalFailure` (unreachable in M1, because the stub never produces it); `.generic` `engine.status` and `engine.stop` answer `internalFailure`; lease and lifecycle operations go to the coordinator as today.
- Skew tests (M1) cover each operation on a v1 session: `engine.start` (well-formed and malformed), `engine.status` and `engine.stop` all answer `unknownOperation` with operation `.error`. An unnegotiated `engine.status` answers `notNegotiated`. Two frames that differ only by an extra `cookie` key get the same answer from `negotiate`, `health` and an unknown operation.

`LeaseCoordinator.swift`: the three new cases join `case .negotiate, .health, .error:` and return `failure(.invalidRequest)`, which is unreachable through the router.

M5 obligations:
- (L7, B9) `engine.status` and `engine.stop` verify the lease tuple first, then look up by (leaseID, attemptID). A different lease's attempt ID answers `notFound`, byte-identical to an unknown one; a fixture pins this.
- (A2 U) Lease removal, recovery and unregister stop the lease's engine in every phase, including a start caught between journal phase 1 (intent) and launch. That start must be abandoned: no interface kept, no process launched afterwards.
- (A2 R N10) `helperSourcesExposeNoPathTakingAPI` now scans `Sources/ZeoVPNHelper` recursively, so `Engine/**` may not use `FileManager`, `ProcessInfo`, `UserDefaults`, `CommandLine`, `getenv`, `#if DEBUG` or `ZEOVPN_ADHOC_RUNNER`, and no public signature there may mention path, URL, root or String. Keep path-taking code internal or put it in `RunnerTrust`.

#### A1.11 UI switches (M1 adds text only)

- `ConnectControl.swift` `RuntimeText.failure`: one fixed lowercase phrase per new cause:
  - `pinMismatch` "server key did not match the pinned key", `samlRequired` "the gateway requires browser sign-in, which is not supported", `unsupportedForm` "the gateway sent a sign-in form this app cannot show", `gatewayUnreachable` "the gateway could not be reached", `gatewayRouteUnusable` "no usable route to the gateway";
  - `runnerUntrusted` "the engine runner failed verification", `interfaceUnavailable` "no tunnel interface was available", `identityUnavailable` "no engine identity was available", `identityFileFailed` "the client certificate could not be used", `launchFailed` "the engine could not be started";
  - `engineCrashed` "the engine stopped unexpectedly", `engineExited` "the engine exited", `helperStopped` "the helper stopped the engine", `invalidMetadata` "the gateway sent invalid network settings", `ipChangedOnReconnect` "the tunnel address changed on reconnect", `sessionRejected` "the gateway ended the session; sign in again", `invalidAuthResult` "the sign-in result could not be used".
- `UIMessage.swift`:
  - `runtime(_:)`: `.profileIncomplete` "The profile is missing its OpenConnect settings." and `.stalePrompt` "That sign-in prompt has already been answered or replaced.".
  - `cleanupFailure(_:)`: `.clientIdentity(let e)` "Client certificate copy: removal failed (error \(e)).".
- `AppModel+Store.swift`:
  - `PendingCleanupStep.Kind` gains `.clientIdentity`.
  - The subject text at `:22` is a ternary today (`kind == .credentials ? … : "Release helper lease"`), which would silently label the new kind "Release helper lease"; the compiler does not catch this. Turn it into an exhaustive `switch kind` with `.clientIdentity` giving "Remove client certificate copy" (A2 F).
  - The failure-cause `switch kind` gains `.clientIdentity` giving `"error \(code)"`.
  - Mapping: `.removeClientIdentity(_, let status)` gives `PendingCleanupStep(kind: .clientIdentity, status: status)`.

#### A1.12 C and runner skeletons (M1 creates stubs only)

- `Sources/ZeoVPNHelperLaunch/include/zeovpn_launch.h` declares `int zeovpn_launch_placeholder(void);` and `launch.c` defines it to `return -1;`. There are no launch calls and no `STDOUT_FILENO` or `STDERR_FILENO` names. M5 replaces both files and owns the C API.
- `Sources/COpenConnect/include/openconnect.h`: v9.21 verbatim (M3 re-checks it against M2's built headers). `include/copenconnect_shim.h` and `progress_trampoline.c` declare and define `void copenconnect_placeholder(void) {}`; no OpenConnect symbol is referenced (D4). M3 writes the variadic progress trampoline, since Swift cannot implement `openconnect_progress_vfn` (variadic, `openconnect.h` lines 767-768).
- `Sources/OpenConnectRunner/OpenConnectRunnerMain.swift`: `public enum OpenConnectRunnerMain { public static func run() -> Never { exit(64) } }`, `EX_USAGE`, with no work.
- `App/OpenConnectRunner/main.swift`: `import OpenConnectRunnerCore` / `OpenConnectRunnerMain.run()`. M1 owns this file and freezes it.
- `Sources/OpenConnectEngine/OpenConnectEngine.swift`: `public enum OpenConnectEngineModule {}`, which declares **no** `EngineAdapter` or `EngineSession` conformance (`noEngineShipsInSources` stays green). `Sources/OpenConnectEngine/AuthRunnerLauncher.swift` is a one-line placeholder comment that contains no scanned token.

#### A1.13 Mapping tables (frozen, total)

| runner `TunnelExitCode` | wire `EngineExitReason` (helper, M5) |
|---|---|
| pinMismatch, gatewayUnreachable, gatewayRouteUnusable, sessionRejected, identityFileFailed, invalidMetadata, ipChangedOnReconnect, engineExited | the same name |

Helper-originated exit reasons with no runner code:
- `runnerUntrusted`: staging or verification failed.
- `interfaceUnavailable`, `identityUnavailable`, `launchFailed`: as named (`launchFailed` covers any shim status).
- `identityFileFailed`: writing `client.p12` failed.
- `invalidMetadata`: helper validation failed.
- `engineCrashed`: the runner died by signal, exited without an `exited` frame, or violated the protocol.
- `helperStopped`: connection invalidation, lease removal, recovery or unregister.
- `null`: stopped by `engine.stop`.

| wire `EngineExitReason` | `EngineFailureReason` (M7) |
|---|---|
| every case | the same name (all 14 exist in `EngineFailureReason`) |
| `null` with `engineState == .exited`, after the session called `stop()` | none: a requested stop, and the runtime is already ending the attempt |
| `null` with `engineState == .exited`, with no `stop()` from the session | `.failed(.engineExited)` (A2 R N4) |

| auth `AuthFailureCode` | app event (M7) |
|---|---|
| authenticationRejected | `.authenticationRejected` |
| cancelled | none; the runtime already ended the attempt as `userCancelled` |
| pinMismatch, samlRequired, unsupportedForm, gatewayUnreachable, gatewayRouteUnusable, engineExited | `.failed(<same name>)` |

App-side only (M7):
- a failed verification of the running auth runner gives `.failed(.runnerUntrusted)`;
- an auth runner protocol violation, a runner exit without a terminal frame, or more than `maximumFramesPerAuthAttempt` frames gives `.failed(.engineCrashed)`;
- more than `maximumFormRoundsPerAttempt` forms gives `.failed(.unsupportedForm)`;
- an `EngineRequestError` while building `EngineStartParameters` from the auth result gives `.failed(.invalidAuthResult)` plus one fixed diagnostic line.

`EngineFailureReason` to `RuntimeFailureCause`: identity by name (★ M1).

#### A1.14 Scans and gates (L12; M1 implements all of this)

`Tests/IntegrationTests/RepositorySourceScanTests.swift`:
- File set: `*.swift`, `*.c` and `*.h` under `Sources` and `App`.
- The target superset check adds `Sources/EngineRunnerProtocol`, `Sources/RunnerTrust`, `Sources/ZeoVPNHelperLaunch`, `Sources/COpenConnect`, `Sources/OpenConnectRunner`, `Sources/OpenConnectEngine` and `App/OpenConnectRunner`, and asserts that at least one `.c` file was scanned.
- The launch rule becomes the union of these patterns; `(?=\s*\()` marks a call position, and the value-position pattern catches identifiers used as values (A3-2):
  - `\b(Process|NSTask|NSWorkspace|NSUserUnixTask|NSAppleScript)\b`
  - `\b_{0,2}posix_spawn\w*` with **no** call lookahead: any mention is a token, including `let spawn = posix_spawnp` and the type names `posix_spawn_file_actions_t` and `posix_spawnattr_t`, which must be allowlisted to appear (A3-2).
  - `\b_{0,2}f?exec(l|lp|le|v|vp|vP|vpe|ve|veat)(?=\s*\()`: `vP` restored, so the existing `execvP(` control stays green (A2-4).
  - `\b_{0,2}(system|popen|v?fork|rfork)(?=\s*\()`
  - `(?<!SMAppService\.)\bdaemon(?=\s*\()`: this excludes exactly the ServiceManagement API used at `Sources/HelperClient/LiveXPCTransport.swift:21` and still catches `daemon(` and `Darwin.daemon(` (A2-3). A per-file allowlist was rejected because it would blind `LiveXPCTransport.swift` to a real `daemon(`.
  - `\bsyscall\s*\(\s*SYS_(execve|fork|vfork|posix_spawn)`
  - `\bAuthorizationExecuteWithPrivileges\b`
  - `\bLSOpen\w*`, with no call lookahead (A3-2)
  - **value position:** `(?<!\w)_{0,2}(f?exec(l|lp|le|v|vp|vP|vpe|ve|veat)|v?fork|rfork|popen)\b(?!\s*\()`: the bare identifier used as a value, for example `let run = execve` or `(fork)`. `system` is deliberately left out of the value pattern: in current sources the word "system" appears only in comments (`LeaseCoordinator.swift:64`, `LeaseFileSystem.swift:70`, measured with `git grep` at `e0ac27d`), and no other bare launch identifier appears anywhere in `Sources/**/*.swift` or `App/**/*.swift`. So this pattern has zero hits on today's tree. A **word** such as "fork" in prose would trip it; rephrase it (for example "process duplication"), because "fork(2)" would trip the call pattern
  - `\bdlsym\s*\([^)]*"(exec\w*|fork|vfork|posix_spawn\w*|system|popen)"`
- The console, stdio and logging rules are unchanged but now also run over C.
- Each new token gets a planted control, as an in-memory string in the parameterized control test: `fork ()`, `execve (p, a, e)`, `execvP(f, s, a)`, `__fork()`, `__execve(`, `__posix_spawn(`, `posix_spawn_file_actions_t()`, `fexecve(`, `execveat(`, `rfork(`, `daemon(0, 0)`, `Darwin.daemon(0, 0)`, `syscall(SYS_execve, p)`, `AuthorizationExecuteWithPrivileges(`, `NSUserUnixTask`, `NSAppleScript`, `dlsym(h, "execve")`, `let spawn = posix_spawnp`, `var fa: posix_spawn_file_actions_t? = nil`, `let run = execve`, `let f = Darwin.fork`, `LSOpenCFURLRef` (A3-2). Look-alike negatives must not fire: `executeQuery(`, `executeQuery`, `processID`, `ProcessInfo`, `forkJoin`, `SMAppService.daemon(plistName: "x")`, and "system" in a comment.
- **Allowlist token semantics (A2-4):** a match's token is the matched identifier with any `\s*\(` stripped, and it is compared **exactly**, never by prefix. The allowlist is keyed by (rule, exact path), for the launch rule only:
  - `Sources/ZeoVPNHelperLaunch/launch.c`: `{fork, execve}`.
  - `Sources/OpenConnectEngine/AuthRunnerLauncher.swift`: `{posix_spawn, posix_spawnattr_t, posix_spawnattr_init, posix_spawnattr_setflags, posix_spawnattr_setsigmask, posix_spawnattr_setsigdefault, posix_spawnattr_destroy, posix_spawn_file_actions_t, posix_spawn_file_actions_addinherit_np, posix_spawn_file_actions_init, posix_spawn_file_actions_adddup2, posix_spawn_file_actions_addopen, posix_spawn_file_actions_addclose, posix_spawn_file_actions_destroy}`. `posix_spawnp` is never allowed.
  - In an allowlisted file, any other launch token, in call or value position, is still a violation, and every other rule still applies to both files. A control proves `posix_spawnp(` and `let s = posix_spawnp` fail in the launcher path and `vfork(` fails in the shim path.
  - The launcher set includes `posix_spawnattr_setsigmask`, `posix_spawnattr_setsigdefault` and `posix_spawn_file_actions_addinherit_np` now (A3 R NB2). The launcher resets the signal mask and defaults, and with `POSIX_SPAWN_CLOEXEC_DEFAULT` it must mark the socket end inheritable. Further additions are an authorized edit for M7, one token at a time, each with a reason.
- **Existence and positive-match assertions are deferred** as authorized edits to this test file: M5 adds them for `launch.c`, M7 for `AuthRunnerLauncher.swift`.
- New rule "debug-only verifier condition": the token `ZEOVPN_ADHOC_RUNNER` may appear only in `Sources/RunnerTrust/RunnerVerifier.swift` among the scanned files, with a planted control.
  - **Note for M2 (A2 F N2):** the generated runner-constants file that carries the `#error` for this condition plus `ZEO_SIGNED_INTEGRATION` must stay a build product (DerivedData), not a committed file under `App/`. If a committed check source is ever needed, M2 adds it to this rule's allowlist as an authorized edit.

Other hygiene scans:
- `Tests/ZeoVPNHelperCoreTests/LeaseSecretHygieneTests.swift` `helperSourcesExposeNoPathTakingAPI`: walk `Sources/ZeoVPNHelper` recursively (FileManager enumerator), so `Engine/**` is covered, and add `ZEOVPN_ADHOC_RUNNER` to `forbiddenAnywhere`.
- `Tests/ZeoVPNBarUITests/HonestyAndHygieneTests.swift` rules: add `token("ZEOVPN_ADHOC_RUNNER")` beside `token("#if DEBUG")`, and add a matching planted line, because the test asserts `planted.count == Self.rules.count` (A2 F N1).

`Scripts/check-noncopyable-secrets.sh`:
- `secret_types` adds: `VPNCore:SecretBytesBuilder VPNCore:ChallengeResponse PrivilegedIPC:EngineClientIdentity PrivilegedIPC:EngineStartRequest PrivilegedIPC:EngineStatusRequest PrivilegedIPC:EngineStopRequest PrivilegedIPCCodec:RequestFrameDecodeResult PrivilegedIPCCodec:EngineStartFrame VPNRuntime:EngineStartParameters EngineRunnerProtocol:AuthStartRequest EngineRunnerProtocol:AuthRunnerRequest EngineRunnerProtocol:AuthSuccess EngineRunnerProtocol:AuthRunnerEvent EngineRunnerProtocol:TunnelStartCommand EngineRunnerProtocol:TunnelRunnerCommand`. Nested type names are allowed (`Outer.Inner`), because the queries split `$type` on `.` (A3-1).
- New `secret_containers` list (renames A2's `secret_holder_classes`): Copyable containers get the denylist and stored-type checks, but no must-not-compile fixtures. Contents: see the two-tier rule below.
- `production_modules`: keep the hand list, adding EngineRunnerProtocol, RunnerTrust, OpenConnectRunnerCore and OpenConnectEngine. Also derive the list as the sorted unique union of `products[].targets` from `swift package dump-package` (jq), and fail on any difference between the two.
- **C modules (A2-5, measured by the reviewer):** `swift-symbolgraph-extract` for a Swift module that imports a C target fails with "missing required module". For every C target, meaning every non-test target in `dump-package` whose directory has no `.swift` file (today `ZeoVPNHelperLaunch` and `COpenConnect`), the script passes `-Xcc -fmodule-map-file=<bin>/<Target>.build/module.modulemap`. It fails if a listed C target's module map is missing.
- Nested types: the denylist query matches by full `pathComponents` (split `$type` on `.`), with a control that plants a denied conformance on a nested type in a scratch module and must be detected.
- **Two-tier secret rule (A3-1; replaces A2's recursive check and transitive closure, which never stopped):**
  - **Inputs.** Read every `swift.property` (instance, **stored only**) and every `swift.enum.case` from the private-level symbol graphs of every module in `production_modules`, for types at any nesting depth. A property is computed, and skipped, when its declaration fragments contain an accessor block (`{ get }`, `{ get set }`). Measured at `e0ac27d`: `SecretBytes.redactedSummary` and `AttemptSecrets.slots` carry `{ get }`, and stored properties carry none. Locals never appear in a symbol graph (for example `CredentialStore.swift:84`'s `let result: SecretBytes?` is a local, not a property).
  - **Tier 1, roots:** `SecretBytes`, `SecretBytesBuilder`, `LeaseCapability` and every type in `secret_types`.
  - **Tier 2, containers:** a type is a container when any stored property or enum payload has a root among **any** of its fragment `typeIdentifier`s, not only after unwrapping. So `var held: Holder<SecretBytes>?` makes its owner a container, because `SecretBytes` is one of its identifiers (U's generic-holder bypass). A type that is a root is not also a container.
  - **Rule A, listing:** every container must appear in `secret_containers`, and every listed container must still be a container. A mismatch either way fails and names the type.
  - **Rule B, permitted types:** for every root and every container, each fragment `typeIdentifier` of each stored property and enum payload must be on the permitted list. Anything else fails, including `String`, `Substring`, `Data`, `Array<UInt8>`, `[CChar]`, `ArraySlice`, `ContiguousArray`, raw pointers and unlisted generic wrappers.
  - **Owners** (types that store a container but no root) are neither listed nor checked; the rule stops there. Examples: `ProfileRuntime.Attempt`, `RuntimeCoordinator` and `CredentialStore`. Their other fields (`VPNProfile`, `any EngineAdapter`, `Task`, `any CredentialBackend`) are therefore never examined.
  - **Permitted identifiers:**
    - generic plumbing: `Optional`, `Array`, `Dictionary`, `Set`;
    - the roots and every listed container;
    - the validated value types `ProfileID, LeaseID, AttemptID, RequestID, OperationID, ClientIdentityID, ChallengePromptID, CredentialSlotID, CredentialItemKey, ServerPin, EngineConnectURL, IPAddressLiteral, OpenConnectProtocol, GlobalProtectEntry, OpenConnectAuthGroup, VPNUsername, VPNEndpoint, RunnerFilePath, GatewayAuthForm, GatewayAuthFieldName, EngineDiagnosticLine, AuthFailureCode, PrivilegedIPCTransportErrorCode, PrivilegedIPCErrorCode, FrameOperation, HelperFailure`;
    - the scalars `Bool, UInt8, UInt16, UInt32, Int, Int32`;
    - `NSLock`;
    - `HelperEngineService` (the service existential in `EngineLeaseHandle`).
    - `CredentialSlotID` is added (A3-1). `CredentialItemKey` is added because it is the key of `CredentialStore.candidates`; the owner is unchecked, but the key type may appear in listed containers.
  - **Script note (U):** permitted value types are opaque to this check. A permitted type such as `EngineDiagnosticLine` could in principle be made to carry a secret. Keep the list minimal, and add a type only with a reason line in the script.
  - **Documented exceptions**, each with its reason in the script:
    - `SecretBytes.storage: WipeableByteBuffer` and the builder's equivalent (the storage primitive: a raw pointer plus counts, wiped on release);
    - `RequestFrameDecodeResult.generic(DecodedRequestFrame)` and `.refused(RefusedRequestFrame)` (secret-free by construction: A1.4 rule 2 keeps secret values out of `JSONValue`).
  - **Container list, re-derived from real symbol graphs at `e0ac27d`** (architect, measured: `swift build`, then `swift-symbolgraph-extract -minimum-access-level private` for all 9 production modules, then a jq query for stored properties and enum cases whose fragments name a root):

    | module | container | root it stores | status |
    |---|---|---|---|
    | CredentialStore | `StagedCandidate` | `var secret: SecretBytes` | list now |
    | VPNRuntime | `SecretCell` | `let secret: SecretBytes` | list now |
    | VPNRuntime | `HeldLease` | `var capability: LeaseCapability?` today; `EngineLeaseHandle` after M1 | list now (after M1 it stores `EngineLeaseHandle`, a container, not a root, so it becomes an owner; M1 removes it from the list in the same change, and Rule A enforces this) |
    | ZeoVPNBarUI | `SecretHandoff` | `var secret: SecretBytes?` | list now |
    | VPNRuntime (new) | `EngineLeaseHandle` | `LeaseCapability?` | list in M1 |
    | VPNCore (new) | `ChallengeResponse`'s private answer cell | `SecretBytes` | list in M1 |

    The other hits are the already-listed roots (`LeaseCapability.bytes`, `LeaseCreateResult.created`, `LeaseQueryRequest.capability`, `LeaseRemoveRequest.capability`, `CredentialReadOutcome.found`, `LeaseCreateOutcome.created`).
  - **Ruling on `AttemptSecrets`:**
    - Measured: its only stored property is `var cells: [CredentialSlotID : SecretCell]`, whose identifiers are `CredentialSlotID` and `SecretCell`; no root appears. By the two-tier definition it is an **owner**, not a container.
    - However, the listed root `AttemptCredentials` stores `let box: AttemptSecrets` (measured), and Rule B checks every root's stored identifiers. So `AttemptSecrets` must be permitted, or `AttemptCredentials` fails.
    - Ruling: `AttemptSecrets` is added to `secret_containers` **explicitly**, as the one listed non-root-storing container, marked in the script with that reason. Rule B then checks its own fields (`CredentialSlotID`, `SecretCell`: both permitted). This is safer than permitting it as an opaque leaf.
    - Rule A's "must still be a container" check exempts only explicitly marked entries, and the marker names the root that stores it (`AttemptCredentials.box`).
  - **Planted controls** in a scratch module:
    - each of these must fail: a `~Copyable` root with a `[CChar]` field; an enum root with a `String` payload; an unlisted Copyable class storing `SecretBytes?`; a generic `Holder<SecretBytes>` stored in an unlisted struct; an unlisted **nested** container (`Outer.Box` storing `SecretBytes`); a listed container that also stores `[String: String]`;
    - this must pass: an **owner** that stores only a listed container plus a `String` and a `Task`, which must not be required in any list.

Build targets:
- `Taskfile.yml`: add a `build:release` target (`swift build -c release`), and add it to `gate` right after `build`.
- `.github/workflows/test.yml`: add a **new job** `swiftpm-release` (`timeout-minutes: 15`) that runs `task build:release`, instead of a step in the `swiftpm` job, whose `timeout-minutes: 10` has no measured headroom for a clean release build (A2 F N3). M2 owns this file and `Taskfile.yml` from here on, including the D4 `test` dependency on the stack.

**Swift floor (user decision, A2; M1 deliverable):**
- Evidence (measured 2026-09-26):
  - The maintainer's gate toolchain is Xcode 26.5 (build 17F42), `Apple Swift version 6.3.2` (`xcodebuild -version`, `swift --version`).
  - `docs/installation.md:6` already says "tested on Xcode 26.5, Swift 6.3.2; no older toolchain has been exercised".
  - GitHub's runner-images README maps `macos-latest` to **macOS 26 arm64**. That image (`macos-26-arm64-Readme.md`, image version 20260907.0351.1) defaults to **Xcode 26.6 (17F113)** and also installs **Xcode 26.5 (17F42)** at `/Applications/Xcode_26.5.app`, the same build as the local gate.
  - The image README does not state the Swift version of Xcode 26.6.
  - A probe package on the local toolchain builds with `// swift-tools-version: 6.3` and fails with `// swift-tools-version: 6.4`, so SwiftPM itself enforces the declared floor.
- Changes:
  - `Package.swift:1` becomes `// swift-tools-version: 6.3`. This declares a floor of Swift **6.3.0**, and SwiftPM refuses older compilers outright. The gate is measured on 6.3.2; any 6.3.x satisfies the manifest (A3 F: the floor is 6.3.0, not 6.3.2).
  - `Configurations/Base.xcconfig` `SWIFT_VERSION = 6.0` **stays**. It is the language mode (Swift 6 mode, which every build uses and every test exercises), not a compiler version. `6.0` is kept rather than `6`. Both select Swift 6 language mode, but only `6.0` also selects the derived `_IN_SWIFT_VERSION_6_0` build-setting defaults (the fact-checker's finding), so changing the spelling would change settings no gate has measured (A3 F: the earlier "no other value names the same mode" was imprecise).
  - CI pins its toolchain: every macOS job in `.github/workflows/test.yml` moves from `runs-on: macos-latest` to `runs-on: macos-26`, and each macOS job (the six existing ones plus the new `swiftpm-release`) gains a job-level `env: DEVELOPER_DIR: /Applications/Xcode_26.5.app/Contents/Developer`. The Linux jobs (`ubuntu-latest`) get no `DEVELOPER_DIR` (A3 F: job-scoped, not workflow-wide). CI then builds with exactly the local gate's Xcode build (17F42), and an image that drops Xcode 26.5 fails loudly instead of silently changing compilers.
  - Docs corrected in the same change: `docs/installation.md` ("Xcode 26.5 or newer with Swift 6.3 or newer; CI builds with Xcode 26.5") and `docs/troubleshooting.md:28` ("requires Swift 6.3 or newer").
  - The 6.0-only workarounds (A1.7 request build, the preamble notes) still land. They cost nothing and keep the code valid if the floor is ever lowered.
- The PRD decision log records this as a "User" row.

#### A1.15 Tests M1 changes or adds

Pinned tests updated:
- `PrivilegedIPCContractTests`:
  - `wireContractFreezesEnvelopeAndLimits` expects `[1, 2]`.
  - `operationAndErrorAllowlistsAreExact` gains the three engine operations before `error`; its error-code list is unchanged.
  - New tests cover the engine key lists, `introducedInProtocolVersion` and the `EngineExitReason` and `EngineState` allowlists.
- `VPNProfileTests`:
  - `profileExtensionsRemainNullOnlyInM1` is replaced by `backendExtensionAcceptsOnlyOpenConnectSettings`: openVPN with an extension throws `unsupportedExtension`; openConnect with settings is accepted; openConnect with nil is accepted; a non-nil network policy throws; `ProfileExtensionEnvelope.init` still throws.
  - Re-check `stableProfileContainsOnlyFoundationFields` and update it only if its Mirror or type assertion fails.
- Negotiation (L7; the reviewer measured 8 failures after the flip):
  - `HelperRouterTests.negotiateSelectsHighestCommonVersion` and `negotiateWithNoCommonVersionFails`;
  - `EndToEndTests` `newerAppIsRefused` and `overlappingAppNegotiatesTheCommonVersion`, plus the other failures the reviewer found in that file;
  - `WiringTests.negotiatesThroughRouter`;
  - the `SecretSentinelTests` version assertion.
  - Policy: "the current version" becomes `PrivilegedIPCWireContract.supportedProtocolVersions.last!`, and "a version the helper lacks" becomes `last! + 1`.
  - Run `swift test` after the flip and fix exactly what fails; do not edit golden bytes that encode an explicit version list.
  - New skew and ordering tests, per A1.10:
    - a client offering only `[1]` negotiates 1, and then `engine.start` (well-formed and malformed), `engine.status` and `engine.stop` answer `unknownOperation` with operation `.error`;
    - at v2, `engine.status` answers `internalFailure` and `engine.start` answers `invalidRequest` (stub);
    - an unnegotiated `engine.status` answers `notNegotiated`;
    - `negotiate`, `health` and an unknown operation give the same answer with and without an extra `cookie` key; `unknownOperationNeverReflectsAttackerToken` stays green unchanged.
- `SecretSentinelTests.heldLeaseKeepsNoReflectableCopy` (:304) constructs `HeldLease(leaseID:operationID:capability:)`, which no longer exists (A2 R N3). It is rewritten against the new init (attempt ID, capability, `UnavailableHelperEngineService()`) with the same intent: `deepDump` of the `HeldLease` and of its `EngineLeaseHandle` shows no capability bytes, and after `takeCapability()` the handle reports `isRevoked` and a `status()` call returns `.leaseReleased`.
- Doubles, all 7 adapters (`VPNRuntimeTests/Support/FakeEngineAdapter`, `Acceptance.Engine`, `IntegrationEngine`, `BoxProbeEngine`, `SlowStartEngine`, `ZeoVPNBarUITests/Support/FakeEngineAdapter`, `AccEngine`) and their 7 sessions:
  - the new `makeSession(profile:attemptID:lease:)`;
  - `readiness` returns `.ready`;
  - `submitChallengeResponse` returns `.stalePrompt`, dropping the response;
  - `cancelChallenge` does nothing.
- Challenge payload: `CredentialJourneyAcceptanceTests` (:212-213), `StaleEventTests` (:87, :143-144) and `HygieneAcceptanceTests` (:149) emit or compare using a `GatewayAuthForm` fixture. Each test target defines its own fixture in `Support/`, with neutral text such as "Enter the code".

New tests:
- The VPNCore grammar suite: `ServerPin` (truncated, 4-character, non-canonical last character, padding, bad prefix), `OpenConnectSettings` (every error case, the key list), `VPNUsername` (Cc, Cf including U+200B, U+FEFF and U+E0001, Zl, Zp, NFC, byte bounds), `OpenConnectAuthGroup`, `IPAddressLiteral` (zone, non-canonical), `IPPrefix` (host bits), `DNSDomain`, `EngineConnectURL` (userinfo, query, fragment, scheme, IPv6 brackets), `EngineNetworkMetadata` (every error and bound), `GatewayAuthForm` bounds, `ChallengeResponse` (bounds, duplicate field), and `SecretBytesBuilder` (capacity, finish without copy, drop).
- PrivilegedIPC: grammar of `EngineStartRequest`, `EngineClientIdentity` and the results.
- The codec stub fails closed: a secret key on `lease.query` gives `invalidRequest`; on an unknown operation it gives `unknownOperation`; `engine.start` gives `invalidRequest`; it never returns `.engineStart`.
- `EngineLeaseHandle`: after `revoke()`, all three calls return `.leaseReleased` and the service records zero calls; a call before revocation reaches the service with the lease tuple and the handle's own attempt ID.
- `SecretBytes`: `withCStringBytes` yields a NUL-terminated view and returns nil on an interior NUL; `duplicate()` gives equal bytes in a distinct allocation.
- `RunnerFrameIO` and `RunnerFrameCodec` stubs throw (M4 replaces them); the `RunnerStream` caps are pinned by value.
- `RuntimeCoordinator`: `profileIncomplete` precedence with an `.incomplete` double (thrown after `backendNotInstalled`, with no credential or helper call); the challenge stubs.
- Scan and gate controls as listed in A1.14.

#### A1.16 M1 file list (PRD row, plus architect §7, plus reviewer B2)

Modify:
- Package: `Package.swift`, `ZeoVPNBar.xcodeproj/project.pbxproj`, `ZeoVPNBar.xcodeproj/xcshareddata/xcschemes/ZeoVPNBar.xcscheme`.
- VPNCore: `Sources/VPNCore/{VPNProfile,CredentialContracts,Identifiers}.swift`.
- PrivilegedIPC: `Sources/PrivilegedIPC/{WireContract,LeaseCapability}.swift`.
- Codec: `Sources/PrivilegedIPCCodec/WireEnvelopeCodec.swift`.
- VPNRuntime: `Sources/VPNRuntime/{EngineAdapter,HeldLease,ProfileRuntimeState,RuntimeError,RuntimeCoordinator,ProfileRuntime,ProfileCleanupDriver}.swift`.
- Other sources: `Sources/ProfileStore/CleanupManifest.swift`, `Sources/ZeoVPNHelper/{HelperRequestRouter,LeaseCoordinator}.swift`, `Sources/ZeoVPNBar/Model/{ConnectControl,UIMessage,AppModel+Store}.swift`.
- Scripts, build and docs: `Scripts/check-noncopyable-secrets.sh`, `Taskfile.yml`, `.github/workflows/test.yml`, `Configurations/Base.xcconfig` (unchanged value, verified only), `docs/installation.md`, `docs/troubleshooting.md`.
- Tests: `Tests/IntegrationTests/{RepositorySourceScanTests,EndToEndTests,WiringTests,SecretSentinelTests}.swift`, `Tests/IntegrationTests/Support/IntegrationEngine.swift`, `Tests/PrivilegedIPCTests/PrivilegedIPCContractTests.swift`, `Tests/VPNCoreTests/VPNProfileTests.swift`, `Tests/ZeoVPNHelperCoreTests/{HelperRouterTests,LeaseSecretHygieneTests}.swift`, `Tests/VPNRuntimeTests/{PostStartWipeTests,SlowStartProbeTests,StaleEventTests}.swift`, `Tests/VPNRuntimeTests/Support/FakeEngineAdapter.swift`, `Tests/VPNRuntimeTests/Acceptance/Support/AcceptanceDoubles.swift`, `Tests/VPNRuntimeTests/Acceptance/{CredentialJourneyAcceptanceTests,HygieneAcceptanceTests}.swift`, `Tests/ZeoVPNBarUITests/Support/FakeEngineAdapter.swift`, `Tests/ZeoVPNBarUITests/Acceptance/AcceptanceRig.swift`, `Tests/ZeoVPNBarUITests/HonestyAndHygieneTests.swift`, `Tests/VPNRuntimeTests/{DeletionGateTests,HelperRemovalGateTests}.swift` (only if the defaulted `engineService` still fails to compile), and any other test the version flip breaks (fix per the A1.15 policy; name each in the commit message).

Create:
- VPNCore: `Sources/VPNCore/{ServerPin,OpenConnectSettings,EngineValues,EngineNetworkMetadata,GatewayAuthForm,ChallengeResponse}.swift`.
- PrivilegedIPC and codec: `Sources/PrivilegedIPC/EngineOperations.swift`, `Sources/PrivilegedIPCCodec/RequestFrameDecodeResult.swift`.
- EngineRunnerProtocol: `Sources/EngineRunnerProtocol/{EngineRunnerProtocolContract,RunnerFrames,RunnerFrameCodec,RunnerFrameIO}.swift`.
- RunnerTrust: `Sources/RunnerTrust/{RunnerIdentity,RunnerVerifier}.swift`.
- VPNRuntime and HelperClient: `Sources/VPNRuntime/EngineLeaseHandle.swift`, `Sources/HelperClient/PrivilegedHelperClient+Engine.swift`.
- C targets: `Sources/ZeoVPNHelperLaunch/{launch.c,include/zeovpn_launch.h}`, `Sources/COpenConnect/{include/openconnect.h,include/copenconnect_shim.h,progress_trampoline.c}`.
- Runner and engine: `Sources/OpenConnectRunner/OpenConnectRunnerMain.swift`, `App/OpenConnectRunner/main.swift`, `Sources/OpenConnectEngine/{OpenConnectEngine,AuthRunnerLauncher}.swift`.
- New test files: `Tests/{EngineRunnerProtocolTests,RunnerTrustTests,OpenConnectRunnerTests,OpenConnectEngineTests}/ContractPlaceholderTests.swift`, the new VPNCore, PrivilegedIPC, codec and VPNRuntime test files from A1.15, and the per-target `GatewayAuthForm` fixture files.

#### A1.17 Choices A0 left open (decided here, with the reason)

1. Secret builder API: `append` plus `finish`, not `init(capacity:initializingWith:)`. A streaming parser appends one byte or one decoded base64 group at a time.
2. `EngineStartSecrets` is dropped. Consumers keep the move-only request and use borrowing accessors: M5 sends the bytes and then drops the request. This avoids cross-module partial consumption and a second secret container.
3. Engine operations take whole move-only requests (`HelperEngineService.engineStart(_: consuming EngineStartRequest)`), and the handle duplicates the capability through `LeaseCapability.duplicate()` (PrivilegedIPC). That keeps VPNRuntime's `with…Bytes` allowlist unchanged and the capability out of OpenConnectEngine.
4. `EngineAdapter.readiness(for:)` decides incompleteness, not a VPNCore rule. A VPNCore rule would fail every existing runtime test, which runs openConnect profiles with a nil extension.
5. A gateway-rejected cookie is `sessionRejected` in all three vocabularies. It is distinct from `authenticationRejected` so the UI can say "sign in again".
6. Protocol violations and over-cap streams map to `engineCrashed` rather than a new code, keeping the enumerations as small as L10 lists.
7. The cookie grammar excludes space (0x21...0x7E). The real-cookie measurement in the privileged lane confirms or reopens this.
8. Autofilled fields never cross to the app (A1.2).
9. `task build:release` also goes into CI now (M1), as its own `swiftpm-release` job (A2 F N3), so the gate and CI stay equal.
10. `ChallengeDelivery` has two cases. The runtime turns `.stalePrompt` into `RuntimeError.stalePrompt`.

#### A1.18 Open for lead

- **O1 (resolved in A2: approved):** M9 gets an authorized `Package.swift` edit to add its privileged-lane harness executable under `Tests/**`. M1 predeclares nothing.
- **O2 (resolved in A2: replaced by the Swift-floor decision, A1.14):** the declared floor becomes Swift 6.3, the version the gate and the pinned CI build with, so a 6.0 compile is no longer a requirement.
- **O5 (new, A2):** the CI pin to `macos-26` plus `Xcode_26.5.app` rests on the image README as of 2026-09-07. That the image's Xcode 26.5 is byte-for-byte the local build rests on the matching build number 17F42; no CI run has measured it, because workflows are skipped while the repository is private. Recommendation: the first CI run of M1 (`workflow_dispatch`) records `swift --version` in its log. If the image has already dropped Xcode 26.5 by then, the fix is to pin the new default and raise the floor only after measuring it.
- **O3:** How `tunnelUp`'s interface name, metadata, reconnecting and diagnostics reach the UI (reviewer N9). M7 decides; the constraint is no new `ProfileRuntimeState` case. Not frozen here because M7 and M8 are sequential.
- **O4:** The `EngineConnectURL` host must be one of the profile's endpoints (PRD). A GlobalProtect portal may hand out a gateway host outside the list. That is a requirement question for the user if the privileged lane hits it; the PRD rule stands until then.

### A2 — 2026-09-26 22:40 EEST: A1 review-round findings (lead worklist)

Round on `b9ac172` by reviewer-m1 (R), auditor-m1 (U), fact-checker-m1 (F). Each item quotes its author's demonstration; `lead's read` lines are the lead's paraphrase, not a finding. The architect revises A1 in place (keep section numbers) and marks each item done/declined-with-reason in A2's closing table. Blocking items must all land; non-blocking items land unless declined with a reason.

**User decision, 2026-09-26 (Swift floor):** raise the declared Swift floor to the oldest compiler the gate actually builds with, and record it. `Package.swift` `swift-tools-version` and `Configurations/Base.xcconfig` `SWIFT_VERSION` state only what is tested. CI uses unpinned `runs-on: macos-latest` (test.yml:25 ff.), so pinning the CI Xcode (or measuring the image's version) is part of the decision. The 6.0-only workaround in 2 below still lands, since it costs nothing. This replaces A1.18 O2.

Rulings on A1.17/A1.18: all ten A1.17 choices kept (R, U). O1 approved: M9 gets an authorized `Package.swift` edit for its harness. O2 replaced by the Swift-floor decision. O3, O4 as written.

#### Blocking

1. **EngineLeaseHandle does not compile.** F: "`Runtime.swift:73:17: error: stored property 'capability' of 'Sendable'-conforming class 'EngineLeaseHandle' is mutable`" on 6.0.3 and 6.3.2; R B6 same. Fix: `@unchecked Sendable`; store with `.some(capability)` (F diagnostic 2).
2. **6.0-only overlapping access in the handle's request build.** F: "`error: overlapping accesses to 'parameters', but deinitialization requires exclusive access`" on 6.0.3 only; fix "copy the Copyable fields into locals first, then `let cookie = parameters.cookie`, `let clientIdentity = parameters.clientIdentity`, then call the init" (verified on 6.0.3). Apply in A1.7.
3. **Launch rule flags existing code.** R B1 / F D1: `\b_{0,2}(...|daemon)\s*\(` matches `Sources/HelperClient/LiveXPCTransport.swift:21` `SMAppService.daemon(plistName: …`; "that line is the only hit". R proposes `(?<![.\w])` plus an `SMAppService.daemon(` negative control; F notes the lookbehind misses `Darwin.daemon(` and prefers an allowlist entry. lead's read: choose one, and cover `Darwin.daemon(` either way with a planted control.
4. **Allowlist token semantics and `execvP`.** U X7: "`execvP(file, searchPath, argv)` is MISSED" by A1.14's exec list (existing control `RepositorySourceScanTests.swift:128` turns red); under exact comparison `AuthRunnerLauncher.swift` cannot call `posix_spawn_file_actions_*`/`posix_spawnattr_*`, under prefix comparison `posix_spawnp` passes. R B2 same. Fix (U): restore `vP`; token = matched identifier with `\s*\(` stripped, compared exactly; launcher set `posix_spawn`, `posix_spawnattr_{init,setflags,destroy}`, `posix_spawn_file_actions_{init,adddup2,addopen,addclose,destroy}`, never `posix_spawnp`; `launch.c` set `{fork, execve}`. Also R: `posix_spawn_file_actions_t(` is a type, not a call; say how the rule treats it.
5. **Move-only gate breaks once a C module is imported.** R B3 (measured): with a Swift target importing a C target, `swift-symbolgraph-extract … -minimum-access-level private` exits 1 "missing required module 'CProbe' … Failed to load the module"; with `-Xcc -fmodule-map-file=<bin>/<CTarget>.build/module.modulemap` per C target, exit 0. M1 lands this fix.
6. **Stored-property check is a denylist and misses holders.** U X1 (measured on a symbol graph): `let cookie: [CChar]` passes; a wrapper struct holding `String` passes; `ChallengeResponse.box :: let box: AnswerBox` passes while `AnswerBox.answers :: [String : String]` is never read; enum secret types have no instance properties, so "the check is vacuous" for 4 listed enums. Fix (U): allowlist of permitted stored and payload types; include `swift.enum.case` fragments; recurse into every production type a secret type stores; planted controls for `[CChar]`, an enum payload, a private box class. Also freeze a NUL-terminated accessor (e.g. `SecretBytes.withCStringBytes`, or builder capacity + 1) so M3 has no reason to reach for `[CChar]`.
7. **No completeness rule for secret holders added later.** U X2: the list is frozen by name; M5 must hand `EngineStartRequest` to an async supervisor and "will build a Copyable box, as `SecretEntry.swift` `SecretHandoff` does … in ZeoVPNHelperCore and unlisted". Fix (U): compute the closure over the symbol graph: any production type with a stored property or enum payload whose type is in the secret set must itself be listed, or the gate fails; key on stored types (`~Copyable` is not visible in fragments).
8. **Runner-socket receive buffers.** U X3: nothing freezes the buffer between `read(2)` and decode for auth→app `succeeded`, app→auth `authStart`/`formResponse`, helper→tunnel `tunnelStart`; three owners, three readers. Fix (U): freeze `RunnerFrameReader.readFrame(fd) throws -> SecretBytes` in EngineRunnerProtocol (prefix, 1...cap check before allocation, fill a builder), implemented by M4. Resolve R N1 at the same time: "`RunnerFrameCodec.encode… -> SecretBytes` returns 'bytes include the length prefix', with N ≤ 65,536, so up to 65,540 bytes", over the builder's 65,536 cap; make the numbers agree.
9. **Client encode returns `Data`.** U X4: `encodeEngineStartRequest(...) -> Data` puts cookie, passphrase, PKCS#12 and capability in a project-owned `Data` nothing wipes; `PrivilegedIPCTransport.send(_ request: Data) async` (`PrivilegedIPCTransport.swift:13`) forces `Data`. R N8 same. Fix (U): encode to `SecretBytes`, make one transient `Data`, wipe it after `send` returns; or keep `Data` and freeze the wipe-after-send obligation. Record XPC's internal copy as the send-side residual in the PRD.
10. **Autofilled rounds escape the round cap.** U X5: with a wrong stored password "every field is autofilled, so no frame crosses and the app counts 0 rounds. The runner resubmits the password until the 60-second connect timeout" (account-lockout path). Fix (U): the runner (M3) counts every `process_auth_form` round against the cap; each credential slot is autofilled at most once per attempt, a second request for that slot is shown to the user or ends with `authenticationRejected`.
11. **Tunnel→helper stream is unbounded.** U X6: excess `diagnostic` frames are "dropped, not fatal" and `reconnecting`/`metadata` cycles are unbounded, so a compromised runner "can therefore write diagnostic frames at socket speed forever and keep root parsing". Fix (U): hard frame budget per stream over all types (exceeding ends the engine with `engineCrashed`, kill and UID sweep); a lower tunnel→helper frame-length cap from the metadata worst case, checked on the prefix before allocation; a reconnect-cycle cap. Protocol violations on this stream take the crash path (U ruling on A1.17 #6).
12. **L7 not realised for engine.start.** R B4: A1.10 gates only `.engineStatus`/`.engineStop`; on a v1 session a well-formed `engine.start` gets `internalFailure` now "and is started after M5", a malformed one `invalidRequest`/`invalidArgument`. Fix (R): gate `.engineStart`, and `.refused` with a known operation, on `introducedInProtocolVersion` before any other code; add an engine.start skew test. Also R N5: freeze the echoed response `operation` for a version-gated op and the order for unnegotiated engine.status/stop.
13. **Unknown-operation behaviour changes.** R B5: today `.unknown` answers `unknownOperation` before any negotiation check (pinned by `unknownOperationNeverReflectsAttackerToken`); under A1.10 `{"operation":"bogus","payload":{"cookie":"x"},"protocolVersion":0,…}` answers `notNegotiated` while the same frame with `payload:{}` answers `unknownOperation`; `negotiate` with a secret key likewise changes. Fix (R): apply the header gate only to `.refused` with a known operation other than `negotiate`.

#### Non-blocking (land unless declined with a reason)

- U: rewrite "the capability never leaves VPNRuntime" as "never reaches OpenConnectEngine"; state M5's obligation that lease removal stops the lease's engine including a start between journal phase 1 and launch.
- U: map `EngineRequestError.invalidCookie` to a named failure reason plus a fixed diagnostic.
- U N7: consider adding `capability` to the secret paths now the builder exists; decide and say why.
- U: bind `EngineLeaseHandle` status/stop to the session's attemptID, or say why not.
- R N2: give `EngineStartRequest` a `consuming takeTunnelSecrets()` (per A1's take…() convention) or state M5's copy explicitly.
- R N3 / F: `SecretSentinelTests.heldLeaseKeepsNoReflectableCopy` (:304, `HeldLease(leaseID:operationID:capability:)`) stops compiling; say how it is rewritten (intent moves to `EngineLeaseHandle`/`revoke()`).
- R N4: add the wire→runtime row for `exitReason == null` with state `exited`.
- R N6: make L11's engine.start stub wording match A1.4/A1.15.
- R N7: record the M1→M4 window in which the decode stub still parses secret keys into `String`.
- R N9: a prompt-ID mismatch between the parameter and `ChallengeResponse.promptID` is `stalePrompt`.
- R N10: tell M5 that the recursive helper scan now covers `Engine/**` (no `FileManager`, no path/URL/root/String public signatures).
- R N11 / F: make the "every ~Copyable type is @unchecked Sendable" preamble agree with the checked-`Sendable` shapes.
- R (A1.17 #4): M7 adds a coordinator readiness query so M8 can show "incomplete".
- F: `AppModel+Store.swift:22` builds the step text with a ternary; the coder must turn it into a switch (the compiler will not force it).
- F: `RuntimeDependencies` is built directly in `DeletionGateTests.swift:12`, `HelperRemovalGateTests.swift:49/152`; the new `engineService` property needs a default or those sites change.
- F N1: `HonestyAndHygieneTests` asserts `planted.count == Self.rules.count`; a new `ZEOVPN_ADHOC_RUNNER` rule needs a planted line.
- F N2: note for M2 that a committed constants-check source under `App/` would trip the "`ZEOVPN_ADHOC_RUNNER` only in RunnerVerifier.swift" rule; keep it generated or allowlist it.
- F N3: `test.yml` `swiftpm` job has `timeout-minutes: 10`; adding `build:release` there needs a measured or raised budget.
- F: `DisplayText.swift` replaces with U+FFFD; the PRD's new display text says "removed". Make them agree.
- F diagnostics 3, 5, 6 as notes for M3/M5/M7: bind before `switch consume <call>`; `with…Bytes<R>` cannot return `SecretBytes` (fill an outer builder); no multi-pattern case labels in a consuming switch.

#### A2 closing table (architect-m1, applied to A1 in place)

| # | item | status | where / reason |
|---|---|---|---|
| user | Swift floor | done | A1.14 "Swift floor": `swift-tools-version: 6.3` (a 6.3 manifest builds and a 6.4 manifest is refused locally, measured); `SWIFT_VERSION = 6.0` kept as the language mode; CI pinned to `macos-26` + Xcode 26.5 (17F42, the same build as the local gate, from the runner-image README); docs corrected; PRD decision-log row (User). A1.18 O5 records the unmeasured CI side |
| 1 | handle not Sendable | done | A1.7: `@unchecked Sendable`, stores `.some(capability)` |
| 2 | 6.0 overlapping access | done | A1.7: locals first, in `EngineStartParameters.makeRequest` |
| 3 | `daemon(` false positive | done | A1.14: `(?<!SMAppService\.)\bdaemon`, controls for `Darwin.daemon(` (positive) and `SMAppService.daemon(` (negative); per-file allowlist rejected |
| 4 | token semantics, `execvP` | done | A1.14: exact identifier tokens, `vP` restored, launcher set frozen, `posix_spawnp` never; type-initializer calls are tokens |
| 5 | symbol graph with C imports | done | A1.14: `-Xcc -fmodule-map-file` per C target |
| 6 | stored-type denylist | done | A1.14: allowlist, enum payloads, recursion, three controls; A1.2 `withCStringBytes` + NUL-terminated storage |
| 7 | holder completeness | done | A1.14 closure rule; existing holders get listed, not exempted |
| 8 | receive buffers, prefix size | done | A1.5 `RunnerFrameIO.readFrame/writeFrame`; `encode` returns the body only (≤ 65,536) |
| 9 | client encode `Data` | done | A1.4: encoders return `SecretBytes`; one `Data` copy wiped after send; PRD residual |
| 10 | autofill escapes round cap | done | A1.5 autofill limits; PRD authentication section |
| 11 | tunnel stream unbounded | done | A1.5: per-stream caps, hard budget, reconnect cap, crash path; PRD helper-output section |
| 12 | L7 for engine.start | done | A1.10 check order (c); skew tests in A1.15 |
| 13 | unknown-op behaviour | done | A1.10 principle and order (1)-(2); tests in A1.15 |
| U | "never leaves VPNRuntime" wording; M5 abandons a start between journal phases | done | A1.7; A1.10 M5 obligations |
| U | `invalidCookie` mapping | done | new `invalidAuthResult` reason and cause (app-side only), fixed diagnostic; A1.7, A1.11, A1.13 |
| U N7 | capability as a secret path | declined | A1.3: moves every v1 lease operation off the generic path and rewrites the v1 golden bytes for a 32-byte, lease-scoped value; recorded as a PRD residual |
| U | bind handle to attemptID | done | A1.7: `attemptID` stored; `status()`/`stop()` take none |
| R N2 | take for tunnel secrets | declined | A1.3: M5's explicit builder copy is specified instead; per-field takes across a module add move-only containers for no gain |
| R N3 | `heldLeaseKeepsNoReflectableCopy` | done | A1.15 rewrite |
| R N4 | `exitReason == null` row | done | A1.13 |
| R N6 | stub wording vs L11 | done | A1.4 |
| R N7 | M1 to M4 String window | done | A1.4 |
| R N9 | promptID mismatch | done | A1.7 |
| R N10 | recursive helper scan for M5 | done | A1.10 M5 obligations |
| R N11 | Sendable preamble | done | A1 preamble rule; shapes respelled |
| R | coordinator readiness query | done | A1.7 M7 obligation |
| F | `AppModel+Store.swift:22` ternary | done | A1.11 |
| F | `RuntimeDependencies` direct construction | done | A1.7 defaulted `var` |
| F N1 | planted-count assertion | done | A1.14 |
| F N2 | M2 constants file vs the define rule | done | A1.14 note for M2 |
| F N3 | `swiftpm` job timeout | done | A1.14: separate `swiftpm-release` job, 15 minutes |
| F | DisplayText U+FFFD vs PRD "removed" | done | PRD Display sanitization now says replaced with U+FFFD, matching the existing code |
| F | diagnostics 3, 5, 6 | done | A1 preamble notes for M3/M5/M7 |
| O1 | M9 harness `Package.swift` edit | done | A1.18; PRD M9 row |

### A3 — 2026-09-26 23:05 EEST: A2 verification-round findings (lead worklist)

Round on `42d6e3f` by R, U, F. Same rules as A2: revise A1 in place, close with a table. All three validators confirmed their other A2 items landed (R: 19 planted launch positives fire, 628 tests pass at tools-version 6.3; U: items 8-11 and the NUL accessor landed; F: CI and Swift-floor evidence CONFIRMED from primary sources, with the notes below).

#### Blocking

1. **The secret-holder closure never stops.** R (symbol graphs at 42d6e3f): `SecretCell.secret :: let secret: SecretBytes` ← `AttemptSecrets.cells` ← `ProfileRuntime.Attempt.secrets`, and `CredentialStore.candidates` → private `StagedCandidate` storing `SecretBytes`; once listed, the allowlist fails on `Attempt.profile: VPNProfile`, `adapter: any EngineAdapter`, `consumer: Task<Void, Never>?`, `CredentialStore.backend: any CredentialBackend`, and on `CredentialSlotID`. U traces the chain to `RuntimeCoordinator.runtimes` and `AppModel.coordinator`, notes `ProfileRuntime.Attempt`/`LeaseSlot` are nested (contradicting "every secret type is top-level"), and demonstrates a second bypass: a production `Holder<T: ~Copyable>` stored as `var held: Holder<SecretBytes>?` has fragment identifiers `Holder, SecretBytes`, which "after unwrapping Optional/Array/Dictionary" never reaches. F reaches the same conclusion (inferred). Fix (U's two tiers, adopted by the lead):
   - roots: `SecretBytes`, `SecretBytesBuilder`, `LeaseCapability`, and the listed move-only secret types;
   - **containers**: any production type whose stored property or enum payload fragment contains a root as ANY `typeIdentifier` (not only after unwrapping). Containers must be listed and get the full permitted-type check. Today: `SecretCell`, `StagedCandidate`, `SecretHandoff`, `HeldLease`, `EngineLeaseHandle` (re-derive the list from the graph; F lists `AttemptSecrets` as a direct holder, U does not, because it stores `SecretCell`, not a root: rule on it);
   - **owners** (store only containers) are neither listed nor checked; the closure stops there;
   - add `CredentialSlotID` to the permitted leaves; exclude computed properties (`swift.property` without storage) and locals (F: `CredentialStore.swift:84 let result: SecretBytes?` is a local);
   - nested names are allowed now that `pathComponents` splitting exists;
   - planted controls: a generic `Holder<SecretBytes>` container, a nested container, and an owner that must NOT be required.
2. **Launch-scan value-position bypass.** U (measured): `import Darwin; let spawn = posix_spawnp; … _ = spawn(&pid, "/usr/bin/true", nil, nil, nil, nil)` typechecks; against A2's union `let spawn = posix_spawnp` and `var fa: posix_spawn_file_actions_t? = nil` are MISSED, while today's rule FLAGS both; `let run = execve` is missed by both. Fix (U): drop the `(?=\s*\()` lookahead on `posix_spawn\w*` and `LSOpen\w*` (any mention is a token); list the type names as launcher tokens (`posix_spawnattr_t`, `posix_spawn_file_actions_t`); add a value-position pattern for the exec/fork/rfork/system/popen/posix_spawn family with an `executeQuery` negative control; planted controls `let spawn = posix_spawnp` and `let run = execve`. Keep the `SMAppService.daemon(` exemption working (R, F measured).
3. **Frame-budget conditions** (U's conditions on accepting the 32/s burst-64 budget; required, not optional): charge the bucket when the length prefix is read, before parsing; freeze a sender-side obligation for M3 to throttle its own diagnostics to `diagnosticFramesPerSecond`, so an honest progress burst is not killed as a violation.

#### Non-blocking (land unless declined with a reason)

- R NB1: freeze `AuthSuccess`'s grammar as chunk encoding plus byte cap only; the wire cookie grammar lives in `EngineStartParameters`, so a real cookie with a space surfaces as `invalidAuthResult`, not `engineCrashed`.
- R NB2: add `posix_spawnattr_setsigmask`, `posix_spawnattr_setsigdefault` (and consider `posix_spawn_file_actions_addinherit_np`) to the launcher set now, or authorize M7 to extend it.
- R NB4 / F: state `HeldLease`'s full init once (it keeps `leaseID`, `operationID` and gains attempt, capability, service) and whether `takeCapability()` remains as a wrapper around `revoke()`.
- U: M3's fake-gateway suite gets a portal-then-gateway fixture; if the gateway re-asks for the same slot after a portal login, key the once-per-slot rule on (slot, auth stage).
- U: resolve the `client.p12` timing conflict with the PRD (keep the PKCS#12 `SecretBytes` in M5's per-engine container until the identity-file step, or journal before writing).
- U: `RunnerFrameIO.readFrame` is a blocking `read(2)`; M5 and M7 run it on a dedicated thread per stream, never on Swift's cooperative pool.
- U: note in the gate script that permitted value types are opaque to the check (e.g. a diagnostic line could carry a secret chunk); keep the permitted list minimal.
- U: consider a windowed reconnect cap instead of a lifetime 1,024.
- F: the floor is 6.3.0 (tools-version 6.3), not 6.3.2; fix any wording that says otherwise.
- F: scope `DEVELOPER_DIR` to the six macOS jobs, not workflow-wide.
- F: reword A1.10's negotiate example to "answers the refused code with response version 0, after its version-0 check".
- F: "no other value names the same mode" for `SWIFT_VERSION` is imprecise (`6` still selects Swift 6 mode but misses the `_IN_SWIFT_VERSION_6_0` derived defaults); keep `6.0` and fix the reason.

#### A3 closing table (architect-m1, applied to A1 in place)

| # | item | status | where / reason |
|---|---|---|---|
| 1 | closure never stops | done | A1.14 two-tier rule: roots, containers found by ANY fragment identifier (catches `Holder<SecretBytes>`), owners unchecked; stored-only (accessor-block test, measured); nested names allowed; `CredentialSlotID` (and `CredentialItemKey`) permitted; six planted controls incl. a must-pass owner. Container list re-derived from real private symbol graphs at `e0ac27d` (scratch worktree, since removed): `StagedCandidate`, `SecretCell`, `HeldLease` (becomes an owner after M1), `SecretHandoff`, plus the M1 additions `EngineLeaseHandle` and the `ChallengeResponse` cell. **`AttemptSecrets` ruling:** measured to store no root (`[CredentialSlotID : SecretCell]`), so it is an owner by definition. Because the root `AttemptCredentials.box` stores it, it is listed explicitly as a marked container, so its fields get checked rather than trusted as an opaque leaf |
| 2 | value-position bypass | done | A1.14: no call lookahead on `posix_spawn\w*` and `LSOpen\w*`; a value-position pattern for the exec/fork/rfork/popen family (`system` left out, with the measured reason: zero non-comment hits today); controls `let spawn = posix_spawnp`, `var fa: posix_spawn_file_actions_t?`, `let run = execve`, `let f = Darwin.fork`, negatives `executeQuery`, `forkJoin`, `SMAppService.daemon(` |
| 3 | budget conditions | done | A1.5: `RunnerStreamBudget` charged in `readFrame` on the prefix, before allocation or parse; M3 sender-side diagnostic throttle frozen as an obligation |
| R NB1 | `AuthSuccess` grammar | done | A1.5 comment: chunk encoding plus cap only; wire grammar in `EngineStartParameters`, so failures surface as `invalidAuthResult` |
| R NB2 | launcher set | done | added `posix_spawnattr_setsigmask`, `posix_spawnattr_setsigdefault`, `posix_spawn_file_actions_addinherit_np`; M7 authorized to add further tokens one at a time with a reason |
| R NB4 / F | `HeldLease` init | done | A1.7: full init stated; `takeCapability()` stays as a wrapper around `revoke()` |
| U | portal-then-gateway | done | A1.5: once per (slot, auth stage); M3 fixture for both stages plus a same-stage re-ask |
| U | `client.p12` timing | done | A1.3: M5's per-engine record holds the request past the `starting` reply until `client.p12` is written and `tunnelStart` is sent (or teardown); the record is a listed container |
| U | blocking `readFrame` | done | A1.5 doc comment: a dedicated thread per stream, never the cooperative pool |
| U | permitted types are opaque | done | A1.14 script note |
| U | windowed reconnect cap | done | A1.5: 16 cycles per rolling 10 minutes replaces the lifetime 1,024; a healthy multi-day session is never ended by a count |
| F | floor 6.3.0 wording | done | A1.14: floor 6.3.0, measured on 6.3.2 |
| F | job-scoped `DEVELOPER_DIR` | done | A1.14: per macOS job (six existing plus `swiftpm-release`), none on Linux jobs |
| F | negotiate example | done | A1.10 reworded |
| F | `SWIFT_VERSION` reason | done | A1.14 reworded; value `6.0` kept |

### A4 — 2026-09-26 23:25 EEST: A3 verification findings, applied by the lead; DESIGN FROZEN

Round on `2e8f051` by U only (items 1-3 were U's rules). U measured the two-tier rule against real private symbol graphs at 2e8f051 (containers `[HeldLease, SecretCell, SecretHandoff, StagedCandidate]`, Rule A/B clean, all six planted controls behave, the instrument reddens when `SecretHandoff` or `CredentialSlotID` is removed), the launch union over the 90 `.swift`/`.c`/`.h` files and `openconnect.h` v9.21 (0 hits, every requested control fires), and item 3 landed. Two narrow bypasses remain; U's fixes are fully specified and each carries planted controls, so the lead writes them here instead of running another design round. **These override A1.14 where they conflict.** The coder's gate run proves them: every control named below must fire.

1. **W1: stored-property detection** (U, measured). These compile and escape the rule: `public private(set) var s: SecretBytes?` (graph prints `{ get }`), `var s: SecretBytes? { didSet { } }` (graph prints `{ get set }`), and `public typealias Blob = SecretBytes; … var b: Blob?; var raw: [CChar] = []` (fragment identifiers `[Blob]`). Fix:
   - do not infer storage from accessor blocks: every instance property counts as stored, except an explicit list of computed members, each with a reason in the script (today: `SecretBytes.redactedSummary`, `LeaseCapability.redactedSummary`, `LeaseCapabilityError.localizedDescription`, `AttemptSecrets.slots`; M1 adds `count`, `capacity`, `isRevoked`, `answeredFields` as they exist). A listed member that no longer exists fails the gate;
   - expand `swift.typealias` symbols (the graph carries the target: `Blob :: typealias Blob = SecretBytes ids=SecretBytes`): an alias whose target is a root is treated as that root;
   - planted controls, each must fail: a `private(set)` container, a `didSet` container, a typealias container.
2. **W2: `system` and `daemon` as C function values** (U, measured): `int (*run)(const char *) = system;` and `int (*bg)(int, int) = daemon;` compile with `clang -c -Wall` and are missed; in Swift both are compile errors. Bare `system` must not join the value pattern (`openconnect.h` v9.21 has "system" in comments at 620 and 684). Fix: add the context-anchored rule `(?:[=,(:?]|\breturn)\s*&?\s*(?:[A-Za-z_]\w*\s*\.\s*)?(system|daemon)\b(?!\s*\()`; planted controls `= system`, `= daemon`, `return system`, `(system`, `= &system` must fire; `openconnect.h`, every tracked Sources/App file and `SMAppService.daemon(` must stay clean (U measured 0 hits).
3. **Marker staleness** (U condition on accepting `AttemptSecrets` as a marked container): the script verifies the marker's named root member (`AttemptCredentials.box`) still stores `AttemptSecrets`; a stale marker fails the gate.
4. **Budget lifetime** (U, non-blocking, adopted): one `RunnerStreamBudget` per stream for the stream's lifetime (a fresh budget per `readFrame` call never trips); M5 and M7 each add a flood test: 65 frames within one second ends the engine or attempt with `engineCrashed`.
5. Wording: A1.5's "about 8 KB" `tunnelStart` estimate is about 9.2 KB (U); still under 16,384.

**Status: DESIGN FROZEN at the commit that adds A4.** After this, a design change is a new amendment and a new wave, not a message.

### A5 — 2026-09-27 08:40 EEST: implementation-round findings (coder worklist)

Round on the coder's commits `85ea902..fa094b6` by R (two reviews), U (two audits), T (tester, at 85ea902). Coder fixes land as NEW commits on top of `fa094b6` (no amends), each staged by explicit path. Validators: nothing Blocking in the contracts, stubs, switches, version skew, CI pin, runner target or docs (R measured 8/9 production mutants caught at 13424f7; U measured every A1.14/A4 control firing; T measured every M1 stub refusing and every grammar matching spec except item 3).

**User decision, 2026-09-27:** tighten numeric-host handling in both `VPNEndpoint` (existing, PRD #1) and `EngineConnectURL` (item 3).

**Lead ruling on the launch scan's scope** (terminates the scan arms race; record it in the scan's doc comment): the scan catches accidental and casual launch paths, named launch APIs, and any mention of the reflective lookup primitives. Deliberate obfuscation a text scan cannot see (C `##` token pasting, names built at runtime) is out of scope; the controls for a launched process are code review, the runner's `RLIMIT_NPROC = 1`, and the UID sweep.

#### Blocking

1. **Alias chains deeper than two** (U G1, measured with the gate's own `members.jq`/`rules.jq`): `BlobA = SecretBytes; BlobB = BlobA; BlobC = BlobB; final class AliasChainHolder { var blob: BlobC? = nil; var raw: [CChar] = [] }` yields `AliasChainHolder.blob ids=["BlobA"]` and no violation, because `members.jq` applies `ids | expand | expand`. Fix: expand aliases to a fixed point with a depth guard for cycles; add a three-level alias container to the planted controls.
2. **Missing launch APIs and reflective primitives** (U G2, measured: a planted `Sources/ZeoVPNHelperLaunch/evade.c` and `Sources/VPNRuntime/Evade.swift` built and `RepositorySourceScanTests` stayed green). Fix, per the lead ruling above:
   - name `wordexp`, `OSAScript`, `NSUserScriptTask`, `NSUserAppleScriptTask`, `NSUserAutomatorTask`, `SMJobSubmit` as launch tokens;
   - ban ANY mention of `dlsym`, `dlopen`, `NSClassFromString`, `NSSelectorFromString`, `objc_getClass`, `objc_msgSend` in production sources (nothing uses them today; a future need becomes an allowlisted edit);
   - planted controls for each (U's evade lines: `wordexp("$(/usr/bin/true)", &w, 0)`, `dlsym(RTLD_DEFAULT, "ex" "ecve")`, `NSClassFromString("NST" + "ask")`, `OSAScript(source: …)`, `NSUserAppleScriptTask(url:)`), and confirm `openconnect.h` v9.21 and every tracked Sources/App file stay clean;
   - state the out-of-scope residual in the scan's doc comment.
3. **Numeric hosts read as IPv4 by the resolver** (T, measured with `ping`: `2130706433`, `127.1`, `0x7f000001` all resolve to the IPv4 loopback address and are accepted by `EngineConnectURL`; `EngineValues.swift:143` treats an all-numeric or hex label as a valid hostname label; `VPNEndpoint` has the same gap). Fix in both types: reject a hostname whose final label is all digits, or any label that starts with `0x`/`0X`; an IPv4 address must be written as a canonical IP literal. Tests with T's inputs plus `0177.0.0.1` (already rejected) and a legitimate digit-leading hostname such as `1password.example.com` that must still pass.
4. **One full-pass gate.** No single `task gate` run has passed end to end yet. At the final SHA: one uninterrupted `task gate` (log + exit code in the same command) and `task check:private-content` (the pattern file is present).

#### Non-blocking (land unless declined with a reason)

- R NB-T1 (measured: mutant `finish()` copying into a new allocation SURVIVED 3/3): pin "finishes without a copy" with an internal storage-identity accessor asserted equal before and after `finish()`; rename or fix `finishHandsOverTheSameAllocation`, which only tests `duplicate()`.
- R NB2: add a `swift --version` and `xcodebuild -version` step to every macOS CI job so O5's evidence is automatic.
- R NB1: `negotiateSelectsHighestCommonVersion` offers literal `[1, 2]` → 2 and `[1]` → 1.
- U: make `HelperRequestRouter.respond(to:)` non-public so `decodeRequest` is the only entry.
- U: `SecretBytesBuilder.init(capacity:)` throws on an out-of-range capacity instead of trapping (a trap in the helper is a root crash).
- R NB3 / T: `ChallengeResponse.setSelection` rejects index ≥ 64.
- R NB4: the unreachable `makeRequest` throw path in `EngineLeaseHandle.start` gets an `assertionFailure` before its return.
- U: consider `package` access for `EngineStartRequest.validateCookie`.
- Coder follow-up: `CONTRIBUTING.md` gate table lists `build:release` and the `swiftpm-release` job (the lead updates `.claude/agent-team.md`).
- T's mutation re-run at fa094b6 (pending) may add test rows; the lead sends those as a separate pointer when they arrive.

Notes for later milestones (no M1 action): M2 sets the runner target's signing explicitly (its Integration configuration would sign it if built directly; R NB3). M6 fixes `ProfileStore.upsert` of a configured OpenConnect profile failing as `writeVerificationFailed` (T; fails closed, misleading code). M4 bounds the builder capacity before calling it even once it throws (T).

### A6 — 2026-09-27 09:30 EEST: A5 verification findings (final coder worklist)

State: one uninterrupted `task gate` PASSED at `ad25b1a` (`.logs/gate-ad25b1a.log`, EXIT=0, 690 tests; lead read the log); `task check:private-content` EXIT=0 at `9836a68`. U: A5 items 1-2 landed (alias chains of 3/10/31 caught; every earlier evade line now flagged; scope ruling in the doc comment). R: item 3 behaves as specified in both types, all three new checks mutation-pinned, every non-blocking item landed. T: the 48-mutant re-run at `fa094b6` against the committed suite leaves the survivors in item 3 below.

#### Blocking

1. **`forkpty`** (U F1, measured, inside the ruled scope): `#include <util.h>` … `pid_t child = forkpty(&master, 0, 0, 0);` in `Sources/ZeoVPNHelperLaunch/` builds and the scan stays green; Swift also accepts `_ = forkpty(&m, nil, nil, nil)`. Fix: add `forkpty` to the call and value alternatives (`v?fork|rfork|forkpty`); planted controls `pid_t c = forkpty(&m, 0, 0, 0);` and `let f = forkpty`.
2. **Prose that A5 item 3 made false** (R B1): `docs/configuration.md:13` ("IPv4 and IPv6 literals normalize to their standard textual form") and `prds/1-secure-application-foundation.md` endpoint bullets (around :221/:223, "Normalize IPv4 and IPv6 literals with `inet_pton` and `inet_ntop`") now contradict `VPNEndpoint`: non-canonical IPv4 literals are refused, not normalized, and hostnames whose final label is all digits or any label starting with `0x` are refused. Fix: correct both, keeping PRD #1's text as history plus a dated note pointing at PRD #3; add a PRD #3 decision-log row dated 2026-09-27, Owner "User": "Refuse numeric host forms the resolver reads as IPv4 (all-digit final label, `0x` labels) in `VPNEndpoint` and `EngineConnectURL`; IPv4 only as a canonical literal", impact "a legitimate label beginning with `0x` is also refused; a canonical IPv4 with a trailing dot is refused".
3. **Mutants the committed suite still misses** (T, measured at `fa094b6`: each mutant built, full suite green). Add tests that turn each red, taking the cases from T's files in the tester's scratchpad `hostile-tests/` directory (absolute path in the lead's dispatch message, never in a tracked file) (the mutation itself is the `.perl` file of the same name under that scratchpad's `mutfa/` directory); show each mutant red at a named line in your report:
   - `user-len-preNFC` and `user-no-NFC`: the username 128-byte limit is applied after NFC and the stored value is NFC (T's cases: 64 NFD "é" = 192 raw bytes accepted; 42x U+0958 = 126 raw bytes, 252 after NFC, rejected);
   - `registry-overwrite`: installing a different `RunnerCodeIdentity` after install traps (T used an exit test, `processExitsWith: .failure`);
   - `manifest-encodes-identity`: encoding `removeClientIdentity` into a v2 manifest throws, and a store delete with that step leaves the profile and an empty manifest;
   - `router-status-dispatch`: a router with a coordinator behind it, so an undispatched `engine.status`/`engine.stop` is caught.
   (T classes `pin-finalchar`, `pin-reencode`, `pin-both`, `url-userinfo` as equivalent mutants; no test needed.)

#### Non-blocking

- U: the alias expansion fails the gate when it has not converged after its last pass, instead of stopping quietly at depth 32 (a cycle cannot compile, so the "cycle guard" comment should say depth limit).
- U: add `SMJobBless`, `SMLoginItemSetEnabled` to the launch list and `objc_lookUpClass`, `objc_getRequiredClass`, `NSProtocolFromString`, `CFBundleGetFunctionPointerForName`, `CFBundleGetFunctionPointersForNames` to the reflective ban, each with a planted control; confirm the tree and `openconnect.h` stay clean.

Finish: one uninterrupted `task gate` at the final SHA (log + exit code in the same command), then report.

### A7 — 2026-09-27 09:55 EEST: close-out (lead)

- Final state: code at `da8a25e`. One uninterrupted `task gate` EXIT=0 there (15 targets, 693 tests, TSan clean, move-only gate with 6 containers, bundle verified); `task check:private-content` EXIT=0 at `9836a68` and re-run by the lead at the close-out commit.
- Final checks at `da8a25e`: U — nothing blocking in scope (forkpty caught in C and Swift; alias chains beyond 32 fail loudly; 93 planted controls fire; tree and `openconnect.h` clean). R — nothing blocking (all five A6 mutants red at named lines; corrected prose re-derived true).
- Lead edits at close-out: `docs/configuration.md:13` wording (R NB1: the `0x` rule is broader than what the resolver reads); `.claude/agent-team.md` Quality gates gain `build:release` and `toolchain:version`.
- Note for M6 (R, measured): under the `manifest-encodes-identity` mutant only the codec assertion (`ClientIdentityStepTests.swift:22`) goes red; the same test's store assertions still pass because a mutant manifest fails elsewhere on write. When M6 lands manifest v3, pin "the store refuses the step" on its own.
- Crossings: `crossed: coder-m1 — pre-warning of a lead brief edit — recovered by standalone confirm` (2026-09-26). The coder also stalled three times waiting on its own background gate runs; each time the lead read `.logs/` and nudged with the evidence.
