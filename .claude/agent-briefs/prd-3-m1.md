# Brief: PRD #3 M1 — Reopen and re-freeze contracts

- **Base:** `feature/prd-3-openconnect-engine` @ `c86fd19` (`origin/main` @ `c1b1d4d` plus one agent-sync commit). Branch unpushed.
- **Branch / worktree:** `feature/prd-3-openconnect-engine` in `../zeo-vpn-bar-prd-3`. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. This brief is the run's spec layer: scope, design, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** DESIGN WAVE (2026-09-26). Nothing is frozen yet. No code.

## Roster

- units: 1 — PRD fixes M1 as a single owner ("M1 is a single owner and freezes contracts before any Phase 1 work starts").
- architect-m1: reported (design wave) at `1036972` — module map, Q2/Q3 shapes (probe `arch-q2`, Swift 6.3.2), gaps G1-G13, missing-file list; incident: one accidental `Package.swift` line in the shared worktree, reverted within ~2 min. Next: writes A1 (frozen design) + PRD edits.
- reviewer-m1: reported (design wave) at `1036972` — B1-B5 (7 doubles, files outside M1 list, protocol-version flip unowned, lease handle / challenge API loose, extension shape), N1-N9, Q4 inventory
- auditor-m1: reported (design wave) at `1036972` — B1-B11 (SecretBytes copy-only, secret-path channels, gate blind to String fields and nested types, truncated pins, gateway-keyed stale rule, …), N1-N9
- fact-checker-m1: reported (design wave) at `1036972` — PRD:330 REFUTED (7 doubles), PRD:365 REFUTED (debug app uses `UnavailableHelperTransport`), Swift 6.0 constructs VERIFIED on `swift:6.0.3`, `.define(.when(configuration: .debug))` measured ON in Development only
- Reports: verbatim record in `.claude/agent-briefs/prd-3-m1-design-wave.md`
- coder-m1: pending — spawns once the design is frozen
- tester-m1: pending — spawns after the coder's first commit (M1 changes contract-pinning tests and adds grammar tests)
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
