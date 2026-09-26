# Brief: PRD #3 M1 — Reopen and re-freeze contracts

- **Base:** `feature/prd-3-openconnect-engine` @ `c86fd19` (`origin/main` @ `c1b1d4d` plus one agent-sync commit). Branch unpushed.
- **Branch / worktree:** `feature/prd-3-openconnect-engine` in `../zeo-vpn-bar-prd-3`. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. This brief is the run's spec layer: scope, design, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** DESIGN WAVE (2026-09-26). Nothing is frozen yet. No code.

## Roster

- units: 1 — PRD fixes M1 as a single owner ("M1 is a single owner and freezes contracts before any Phase 1 work starts").
- architect-m1: dispatched (design wave) at `c86fd19`
- reviewer-m1: dispatched (design wave) at `c86fd19`
- auditor-m1: dispatched (design wave) at `c86fd19`
- fact-checker-m1: dispatched (design wave) at `c86fd19`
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
