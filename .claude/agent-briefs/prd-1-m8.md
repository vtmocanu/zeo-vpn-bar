# Brief: PRD #1 M8 — Security and integration verification, plus helper quiesce and gated unregister

- **Base:** `main` @ `e62a7dc` (M7 complete). Pushed to `origin/main` 2026-09-24 (user decision U4, after gitleaks + public-content + private-name scans of `46c0bd4..e62a7dc` came back clean); CI run `36031925786` never started: both jobs annotated "The job was not started because recent account payments have failed or your spending limit needs to be increased" (GitHub billing; user action). No GitHub CI evidence exists for M2–M8 until that is fixed.
- **Branch / worktree:** integration branch `feature/prd-1-m8` in `../zeo-vpn-bar-m8` (lead-owned). Unit branches: `feature/prd-1-m8-verify` in `../zeo-vpn-bar-m8-verify` (unit B) and `feature/prd-1-m8-removal` in `../zeo-vpn-bar-m8-removal` (unit A).
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, design, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** DESIGN FROZEN 2026-09-24 (see "Frozen design"). A design change after the coders spawn is a new wave, not a message. The "Design questions" section is kept as the record of what the wave answered.

## Roster

- units: 2 — B (verification; owns every `Package.swift` line; goes first) and A (helper removal; starts from B's first commit). File scopes in "Frozen design / Units". Architect Q12; reviewer and auditor raised no objection.
- architect-m8: reported (design wave) at `17c527f` — citations CONFIRMED (H3 Release-binary and H5 probe UNVERIFIABLE); 3 blocking (B1 reinstall comes back paused; B2 unregister code must not link ServiceManagement in unsigned builds; B3 active-profile policy undecided); Q1–Q12 answered; U1–U9 raised; recommends 2 units (B verification first, owns Package.swift; A unregister after).
- reviewer-m8: reported (design wave) at `17c527f` — citations CONFIRMED (H3 Release-binary claim UNVERIFIABLE; H5 probe exists in no ref); 1 blocking (B1: unregister strands the ProfileStore lease-intent ledger); N1–N10; Q4/Q5/Q6 matrices supplied.
- auditor-m8: reported (design wave) at `17c527f` — 3 blocking (S1 public `service()` bypasses the gate and the UI scan; S2 app-side check-then-act race between health and `SMAppService.unregister()`; S3 order relative to active profiles); N1–N7; H3 re-measured (`nm` is invalid after strip, use `strings -a` per slice with positive controls); reconstructed W3 probe does NOT make TSan fire on the mutant, so a plain assertion is required.
- ledger-drain disagreement (reviewer B1 vs architect): both traced at `17c527f` and agree a leftover intent is retryable, not permanent, and a reinstall clears it; neither wants a hard gate. User chose the architect's "stop + Remove Anyway" (U2). Auditor S3's "clearing intents after begin is not possible" is superseded by both traces (recover by operation ID returns `alreadyAbsent` via the tombstone, LeaseCoordinator.swift:337-350).
- fact-checker-m8: reported (design wave) at `17c527f` — REFUTED PRD row "only public path requires permitsServiceUnregistration" (`HelperRegistration.service()` is public under the flag; demonstrated); H3 now MEASURED (45 demangled Release symbols); TSan local 522 tests 111 s, CI UNVERIFIABLE (GitHub CI has not run since 2026-09-18; 104 commits unpushed); SE-0499 (Swift 6.4) ends compiler enforcement of no-diagnostic-conformance on ~Copyable.
- coder-verify (unit B): dispatched at `3f44c71` in `../zeo-vpn-bar-m8-verify`; D5 commit `d603814` (gate green, 523 tests); D5 reviewed by reviewer-m8 at `d603814`: approve, 0 blocking, N1–N2 → A2; tip `18174ae` (D7, D8, D6 non-unit-A; 547 tests, TSan clean 117 s; A2-1 in `1ef085f`, A2-2 in `6362492`, lead verified the lock by `git grep`); D6 (i)–(v) at `28d0ea3` (merged `045ee0c`; 579 tests, TSan clean; 4 own mutants red) — unit B scope complete review findings → A10 (auditor + reviewer) + A11 (tester-m8: 0 blocking)
- coder-removal (unit A): dispatched at `d603814` in `../zeo-vpn-bar-m8-removal`; contract `389d0db` (D1 + D3 in the actor; 550 tests; 15/16 own mutants red, M16 claimed equivalent) merged at `045ee0c`; auditor-m8 audited `389d0db`: 1 blocking (U1 forged-evidence public path) + U2 low → A4; M16 equivalent CONFIRMED; reviewer queued until its unit-B report lands; UI + scan commits `585f57b`, `8461b2d` (566 tests; 15 own UI/scan mutants red); A3-1 and A4 crossed it → A5
- tester-m8: reported at `18174ae` — 0 blocking; name set +24/-0 all executed; 3 own mutants (2 red, C3 maps the dump-scan limit); S4 source-ban gaps → A11
- review wave unit B: reviewer-m8 + auditor-m8 dispatched at `d603814..18174ae`. auditor-m8 reported at `18174ae`: 0 blocking; 7 own mutants all red; F1 (Medium) repo-wide ban misses stderr/fputs/write(2/NSLogv, docstring claim false; F2 (Low) symbol-graph denylist blind to cross-module extensions; F3 (Low) nothing pins "secrets wiped when start returns" (ProfileRuntime.swift:335 mutant stays green). Worklist held for A3 until reviewer and tester report.
- documenter: closed — docs are M9-owned (PRD M9 row); M8 changes no user docs.

## Scope (superseded by "Frozen design / Units"; kept as the draft the wave attacked)

- Helper unregister orchestration: new code in `Sources/HelperClient/**` and/or `Sources/VPNRuntime/**`, UI in `Sources/ZeoVPNBar/**` (target `ZeoVPNBarUI`), tests in the matching test targets.
- Security/integration tests: any `Tests/**` target; new test targets only with a `Package.swift` user decision.
- `.github/workflows/test.yml`: the `--sanitize=thread` lane and any new CI step.
- `Scripts/**`: bundle-verification additions (e.g. a Release-build symbol check).
- `Sources/CredentialStore/InMemoryCredentialBackend.swift`: gating or relocation (H3).
- `Package.swift`: only lines the frozen design names, after a user decision.
- `prds/1-secure-application-foundation.md`: NOT the coder's. The lead records decision-log rows.
- NOT editable without a STOP: Xcode project, `Configurations/**`, `docs/**`, `README.md`, `CONTRIBUTING.md`, M1-frozen contracts in `Sources/VPNCore/**` and `Sources/PrivilegedIPC/**`.

## What M8 must deliver

PRD M8 row (Milestones, Phase 2): "Credential and lease-capability sentinels are absent from copyable adapters, profile files, journals, logs, errors, envelopes, explicit diagnostics, and process arguments; move-only wrappers expose only constant `redactedSummary` and no standard diagnostic conformance; malformed-client, lease-isolation, app/helper skew, crash recovery, and cleanup controls pass in their declared CI, Apple Development fixture, or notarized live daemon lane." Plus helper quiesce, retry-capped `beginUnregister`, `cancelUnregister`, and gated unregister (decision log 2026-09-24, "Move helper unregister orchestration from M7 to M8").

Binding PRD text (read it, do not trust this list): "Foundation helper operations" (items 7 and 8, and the bullets on quiescing, partial state, cancel); "XPC contract and peer trust" (`lifecycle.beginUnregister` / `lifecycle.cancelUnregister` rows); "Security model / Required controls"; "Validation strategy" (all four lanes); "Success criteria"; the decision log rows dated 2026-09-24.

Handoffs into M8 (sources pinned to `e62a7dc`):
- **H1** Unregister orchestration with a `beginUnregister` retry cap, because `internalFailure` is always `retryable: true` even for conditions needing a human (PRD decision log; M5 brief R3 "Recorded, not actioned"; M6 brief :180).
- **H2** End-to-end runtime against the real `LeaseCoordinator` (M6 brief :182, U2), and client → router → coordinator end-to-end (M5 brief F2, needs a `Package.swift` test-dependency edit).
- **H3** The Release app ships the ungated public `InMemoryCredentialBackend` (M6 brief :181, auditor N10, measured with `nm`) → gate or move it.
- **H4** How the Apple Development fixture runs "two fake profile lifecycles" in a signed build when the fake engine is test-only (PRD decision log 2026-09-24; M6 brief :183).
- **H5** A `--sanitize=thread` CI lane with the auditor's lock-free slow-start probe (M6 brief :242, :263); late create replies rely on the helper's 1,024-entry tombstone FIFO.
- **H6** A one-line comment in `HelperUnregistration.swift` that X3's safety depends on the linker dropping unreferenced autolinked frameworks (M5 brief R3).
- **H7** M7 helper status shows `.quiescing` as "paused" with no resume or removal action (M7 brief :112, :115); M8 adds them.

## Collaborator surfaces (lead-gathered pointers, `starting point`, pinned to `e62a7dc`)

- Unregister gate: `Sources/HelperClient/HelperUnregistration.swift` (`requirePermission(result:health:)` :31); `Sources/HelperClient/LiveXPCTransport.swift` (`unregister(after:health:)` :32, whole lane under `#if ZEOVPN_LIVE_XPC` :11).
- Client wrappers: `Sources/HelperClient/PrivilegedHelperClient+Leases.swift` (`beginUnregister` :54, `cancelUnregister` :62).
- Helper side: `Sources/ZeoVPNHelper/` (`LeaseCoordinator.swift`, `LeaseJournal.swift`, `LeaseStore.swift`, `HelperRequestRouter.swift`, `HelperHealthProvider.swift`, `PrivilegedOperationCoordinator.swift`).
- Runtime helper seam: `Sources/VPNRuntime/HelperLeaseService.swift` (`protocol HelperLeaseService` :54).
- UI: `Sources/ZeoVPNBar/Helper/HelperStatus.swift`, `Sources/ZeoVPNBar/Helper/LiveHelperStatusSource.swift` (under `#if ZEOVPN_LIVE_XPC` :4); composition `Sources/ZeoVPNBar/Composition/AppComposition.swift` (:44, :52, :69 live branches).
- Redaction: `redactedSummary` at `Sources/PrivilegedIPC/LeaseCapability.swift:27`, `Sources/VPNCore/CredentialContracts.swift:127`.
- Existing sentinel/hygiene tests: `Tests/CredentialStoreTests/SecretHygieneTests.swift`, `Tests/VPNRuntimeTests/HygieneTests.swift`, `Tests/VPNRuntimeTests/Acceptance/HygieneAcceptanceTests.swift`, `Tests/ZeoVPNHelperCoreTests/LeaseSecretHygieneTests.swift`, `Tests/ZeoVPNBarUITests/HonestyAndHygieneTests.swift`, `Tests/ZeoVPNBarUITests/Acceptance/SecretPathAcceptanceTests.swift`.
- CI: `.github/workflows/test.yml` (jobs `swiftpm`, `xcode-bundle`). CI does NOT compile `-DZEOVPN_LIVE_XPC`; that check is local-only today.
- Build scripts: `Scripts/verify-app-bundle.sh`, `Scripts/verify-integration-build-settings.sh`, `Scripts/verify-signed-artifacts.sh`, `Scripts/build-unsigned-app.sh`.

## Design questions for the design wave (answer each; cite file:line for every mechanism you rely on)

- **Q1 Unregister ownership.** Where does orchestration live: `HelperClient`, `VPNRuntime`, or `ZeoVPNBarUI`? Must it coordinate with the runtime (no new lease while quiescing; active profiles)? What does the user see and do: remove helper, retry, cancel/resume?
- **Q2 Retry cap.** Cap value, what counts as one attempt, reset conditions, and what the UI shows once the cap is hit (the condition needs a human). Is the cap persisted across relaunch?
- **Q3 Gate reachability.** `ZEOVPN_LIVE_XPC` is defined in no configuration. What in M8 is testable in CI through the non-live path, and what is only compiled under `-DZEOVPN_LIVE_XPC`? Should CI compile the live flag (a `test.yml` step)?
- **Q4 Sentinel matrix.** Enumerate each channel in the M8 row (copyable adapters, profile files, journals, logs, errors, envelopes, explicit diagnostics, process arguments) × each secret class (credential, lease capability). For each cell: existing test (cite), new test, or lane-blocked (which lane). "Logs" and "process arguments": what exists in CI to observe them?
- **Q5 Move-only wrappers.** Which types are the move-only secret wrappers? How is "no standard diagnostic conformance" asserted (compile-time negative test is not available in Swift Testing; what instrument can fail)?
- **Q6 Adversarial controls.** Malformed client, lease isolation, app/helper skew, crash recovery, cleanup: which already have CI tests (cite), which are new, which are lane-blocked?
- **Q7 End-to-end (H2).** Exact `Package.swift` test-dependency edits needed for client → router → coordinator and runtime → real `LeaseCoordinator`. Is a non-root harness sufficient (PRD "Required in CI" says non-root)?
- **Q8 InMemoryCredentialBackend (H3).** `#if DEBUG` (reaches SwiftPM targets in Development per M7 fact-checker) vs a test-support target vs `package` access. Which keeps Release clean and is verifiable (an `nm` check in `Scripts/verify-app-bundle.sh`?) Note the Release build is not built in CI today.
- **Q9 Apple Development fixture (H4).** How two fake lifecycles run in a signed build, or record it as a checklist item that cannot be met without a Development-only harness. Decision needed from the user.
- **Q10 TSan lane (H5).** Where is the lock-free slow-start probe today (commit/branch)? Cost and flake risk of `swift test --sanitize=thread` on `macos-latest`.
- **Q11 Lane honesty.** How does M8 record items it cannot pass (Apple Development, live daemon) without claiming them? The PRD marks M4/M5 `[!]` for this; does M8 end `[x]` or `[!]`?
- **Q12 Split.** One unit, or a file-disjoint split? Name file scopes if split, and whether `Package.swift` or `test.yml` is shared.

## Frozen design (2026-09-24)

User decisions (AskUserQuestion, 2026-09-24): **U1** refuse Remove while any profile is not disconnected, naming them; **U2** leftover lease intents stop removal with Retry + confirmed "Remove Anyway"; **U3** `Package.swift`: new `IntegrationTests` test target, new `CredentialStoreTestSupport` target (test-only), `ZeoVPNBarUITests += HelperClient`; **U4** push `main` (done). Every other item below is the design wave's recommendation, adopted by the lead; the user may override any of them.

### D1 Removal orchestration (unit A; architect Q1; auditor S1, S2, N1, N3)
- New `Sources/HelperClient/HelperRemoval.swift`: an `actor` (name is the coder's) that alone owns the sequence and the retry cap. Dependencies are two narrow protocols: lifecycle calls (`negotiate`, `health`, `beginUnregister`, `cancelUnregister`; `PrivilegedHelperClient` already has all four) and a one-requirement service-unregistering seam taking `(BeginUnregisterResult, HealthResult)`. The live conformer calls `HelperRegistration.unregister(after:health:)` (LiveXPCTransport.swift:32) so the platform-side gate still runs.
- The complete `BeginUnregisterResult` never leaves the actor. The actor fetches begin and then a FRESH health itself, immediately before calling the service seam; it never accepts caller-supplied evidence and never caches "quiesced" (auditor N3). It never skips begin because health shows zero leases (auditor N1: degraded health fails open to 0).
- One app-wide critical section from begin through the post-unregister status read: connect, resume/cancel, and a second removal are refused inside it (auditor S2). A second app instance is a recorded residual risk (single-instance enforcement would need a plist/Xcode edit, out of M8 scope).
- Fresh `operationID` per call; renegotiate once on `notNegotiated` (as HelperLeaseService.swift:126).
- `HelperRegistration.service()` (LiveXPCTransport.swift:17) becomes non-public (fact-checker R1, auditor S1). Its only caller is LiveHelperStatusSource.
- Nothing outside `#if ZEOVPN_LIVE_XPC` names `SMAppService` or calls `resolveUnregisterError` in new code; the unsigned app must still pass `verify-app-bundle.sh:155-158` (architect B2). Add the H6 comment to HelperUnregistration.swift.
- Replacement (unregister then register) is out of M8; if any M8 code path re-registers, it uses the async `unregister` variant (fact-checker P1).

### D2 Preconditions and ledger drain (unit A UI layer; U1, U2; reviewer C1–C4; architect ruling)
1. Refuse Remove unless every profile is `disconnected`; the refusal names the connected profiles (U1).
2. Confirmation dialog before starting (architect U9).
3. begin → on `complete`, run the drain (`resumeCleanupIfReady`, AppModel.swift:176 → `RuntimeCoordinator.resumeCleanup`) → read `profileStore.leaseIntents()` (ProfileStore.swift:344).
4. Empty ledger → fresh health → gate → service unregister. Non-empty → state `removalIncomplete`, actions Retry and "Remove Anyway" behind a confirmation naming the affected profiles and saying their cleanup finishes when the helper is reinstalled (U2). "Remove Anyway" never bypasses `requirePermission`; it only skips the app-ledger check.
5. Leftover `cleanupPending` copy says it clears when the helper is reinstalled (reviewer C4).

### D3 Retry cap (architect Q2; auditor N7; reviewer N1)
- No automatic retries. One attempt = one user-triggered begin that got a semantic reply other than `complete` (`partial` or an error envelope). Transport, malformed and requestID-mismatch failures do not count; they show transport status.
- A `partial` whose failures are only `journalInvalid` or `ownershipMismatch` goes straight to "needs attention" without spending the cap.
- Cap 3 in a row, in memory only; reset on `complete`, on cancel returning `active`/`alreadyActive`, and on relaunch.
- At the cap: "Helper removal needs attention"; actions Resume and Check Again only. Never a force-remove path, in any state (architect U7, auditor N7).

### D4 Helper status and actions (unit A; H7; architect B1, Q1; auditor N2)
- `.ready` → "Remove Helper…". `.paused` → "Resume Helper" (cancel) and "Remove Helper…". New states `removing`, `removalIncomplete`, `removalNeedsAttention`. `unreachableOrUntrusted`, `incompatible`, `notIncludedInThisBuild` offer no Remove (begin needs a negotiated session). Incompatible-helper replacement is a live-lane item and a recorded limitation.
- Cancel answered with `quiescing` (degraded helper) → "needs manual recovery", not paused, no retry loop.
- A reinstalled helper comes back paused (persisted mode, LeaseCoordinator.swift:128); Resume is the explicit action. No automatic cancel on register.
- Connect stays disabled outside `.ready` (ConnectControl.swift:52), which covers the new states.
- New `AppDependencies` fields are `var` with not-included defaults (5 memberwise init sites keep compiling). The removal capability is a separate protocol, NOT a new `HelperStatusSource` requirement (keeps `FixedHelperStatusSource`, `AccStatusSource` compiling).

### D5 Package.swift and test support (unit B; U3; architect Q7, Q8)
- Exactly: `CredentialStoreTestSupport` target at `Sources/CredentialStoreTestSupport/**` (moved `InMemoryCredentialBackend`, public API only; depended on by test targets only); `IntegrationTests` test target at `Tests/IntegrationTests/**` depending on HelperClient, ZeoVPNHelperCore, VPNRuntime, ProfileStore, CredentialStore, CredentialStoreTestSupport, PrivilegedIPC, PrivilegedIPCCodec, VPNCore; `ZeoVPNBarUITests += HelperClient`; test targets that use the backend `+= CredentialStoreTestSupport`. Nothing else.
- Fix the DocC links the move orphans (CredentialBackend.swift:8, CredentialStore.swift:10/:46, SystemKeychainBackend.swift:19) and the import lines in the test files that use the backend.

### D6 Integration tests (unit B; H2; architect Q7; reviewer C2, C3)
- `InProcessTransport(responder: router.handle)` over `HelperServiceFactory.makeRouter(sharing:)` and a sandboxed coordinator via `@testable import ZeoVPNHelperCore` `init(root:expectedOwnerUID:random:fileSystem:)` with `getuid()`. Non-root.
- Cover: runtime → client → router → coordinator connect/disconnect for two fake profiles; app/helper version skew through the real router; lease isolation across profiles; the real non-root production path (`makeLeaseCoordinator()` starts degraded → health quiescing → begin `internalFailure`).
- After unit A's contract commit: the removal actor end to end — (i) drain clears intents while the helper is up; (ii) manifest in recovery → `removalIncomplete`, override proceeds; (iii) removal still reaches the fake service seam when the drain fails; (iv) self-heal: unregister, then a new coordinator on the same root recovers leftover intents (`alreadyAbsent`), including a tombstone evicted from the 1,024 FIFO; (v) health (quiescing, 0) + begin `internalFailure` → service seam never called.
- The fake engine here is a minimal new one (a shared fake-support target is out of scope).

### D7 Secret-hygiene controls (unit B; reviewer Q4–Q6; auditor Q4, N4, N5; fact-checker P3)
- Repo-wide source ban over every `Sources/**` target and `App/**`: no Logger/os_log/NSLog/print, no Process/posix_spawn/exec, with a planted-token positive control. Extend the helper scan (LeaseSecretHygieneTests.swift:181) accordingly.
- Must-not-compile script (in `Scripts/`, run in CI): one fixture per secret-bearing `~Copyable` type (SecretBytes, LeaseCapability, AttemptCredentials, CredentialReadOutcome, LeaseCreateResult, LeaseQueryRequest, LeaseRemoveRequest, LeaseCreateOutcome) exercising `String(describing:)`, interpolation, `Mirror`, `JSONEncoder`, and double consumption; each must fail with the expected diagnostic substring, never merely a nonzero exit; plus a positive-control fixture that must compile. It must survive Swift 6.4 (SE-0499). Optionally a symbol-graph `conformsTo` denylist.
- New sentinel cells: capability sentinel in UI scans; `PrivilegedHelperClient` state/errors after create/query over `InProcessTransport`; client error and codec decode error on a malformed capability; credential + capability patterns in `ProfileStore.exportDiagnostic` test. "Envelopes" scans search the base64url form and name the legitimate exceptions (create reply, query/remove requests).
- "Copyable adapters" means any Copyable type that holds or wraps secret-bearing values (reviewer N6); the test names say which types.
- Credential-in-journal and credential-in-envelope are structurally impossible; state that by the existing allowlist tests rather than writing vacuous ones.
- `Scripts/verify-app-bundle.sh`: reject `EnvironmentVariables` in the daemon plist (auditor N4); assert `InMemoryCredentialBackend` absent from each `lipo -thin` slice with `strings -a`, with positive controls `SystemKeychainBackend` and `PrivilegedHelperClient` that must match (auditor Q8; not `nm`, which is blind after strip). Keep the `InProcessTransport` Release-absence as-is (it is `#if DEBUG`, measured 0 in Release).

### D8 Concurrency probe and CI (unit B; H5; auditor Q10; architect Q3)
- Rewrite the W3 slow-start probe as a plain assertion (credential slots at engine start exit equal slots at start entry, engine reading off-actor) and show it RED against the mutant `if !attempt.starting` → `if true` at ProfileRuntime.swift:501 before it counts. TSan alone did not fire on that mutant.
- `.github/workflows/test.yml`: a separate job `swift build --build-tests -Xswiftc -DZEOVPN_LIVE_XPC`; a separate TSan job `swift test --sanitize=thread` (own timeout; a TSan red is a real race, never retried away); the must-not-compile script step. No Release build in CI (D5 makes it unnecessary). CI `gitleaks` stays M9 (decision log 2026-09-20).

### D9 Lane honesty (architect Q11; reviewer N7; fact-checker)
- M8 closes `[!]`: CI scope complete, Apple Development fixture and live daemon lane blocked (0 valid signing identities; no non-daemon XPC fixture). A lane ledger (one row per M8 control: lane, status, CI run ID or blocking reason) is written by the lead into the PRD at close.
- Apple Development "two fake profile lifecycles" (H4) is recorded blocked: `#if DEBUG` cannot reach a signed build (fact-checker P4); a Development-only fixture target is M9 or the distribution PRD.
- Crash-artifact secret leakage, untrusted-desktop-caller rejection, and live log/argv/env inspection are live/manual-lane items; M8 does not claim them.
- The lead corrects the PRD decision-log row "only public path requires `permitsServiceUnregistration`" when D1 lands.

### Units
- **Unit B (verification) — `coder-verify`, first.** `Package.swift`; `Sources/CredentialStoreTestSupport/**`; `Sources/CredentialStore/**` (the move and DocC links only); import/dependency lines in existing `Tests/**` files; `Tests/IntegrationTests/**`; new hygiene/scan test files in any test target; the W3 probe (new file in `Tests/VPNRuntimeTests/`); `Scripts/**`; `.github/workflows/test.yml`. First commit: D5 (targets + move + imports), so unit A can start from it.
- **Unit A (removal) — `coder-removal`, from B's first commit.** `Sources/HelperClient/HelperRemoval.swift` (new), `HelperUnregistration.swift` (H6 comment), `LiveXPCTransport.swift` (`service()` access only); `Sources/ZeoVPNBar/Helper/**`, `Composition/AppComposition.swift`, `Model/AppModel+Helper.swift`, `Model/UIMessage.swift`, helper section of `Views/MainWindowView.swift`, `Views/MenuContentView.swift`; new test files `Tests/HelperClientTests/HelperRemoval*Tests.swift`, `Tests/ZeoVPNBarUITests/HelperRemoval*Tests.swift`, and a scan rule for `.service()`/`unregister(` outside the removal files with a positive control. Must NOT touch `Package.swift`, `UIHarness.swift`, `AcceptanceRig.swift`, or anything in unit B's scope.
- D6 items (i)–(v) are unit B's LAST commit, after unit A's contract commit is merged into the integration branch.
- Both units: no amends after a SHA is dispatched for review; follow-up commits only. Do not edit the PRD or this brief. No VERSION/CHANGELOG edits.

### Quality gate (both units, before every report)
`swift build`; `swift build --build-tests -Xswiftc -DZEOVPN_LIVE_XPC`; `swift test`; `Scripts/build-unsigned-app.sh`; `Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`; `Scripts/test-bundle-verifier.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`; `Scripts/check-public-content.sh`; plus any new script the unit adds. Unit B also runs `swift test --sanitize=thread` once before its final report. format, lint, dead code, coverage: none (gap, noted).

## Amendments


### A1 (2026-09-24, lead) — D4 supersedes the M7 helper-status oracles (coder-removal question at `d603814`)

coder-removal: "Tests/ZeoVPNBarUITests/Acceptance/HelperStatusTableAcceptanceTests.swift `oracleActions` is an exhaustive `switch status` over HelperStatus with no default ... Tests/ZeoVPNBarUITests/HelperStatusTests.swift `table()` assert[s] `.ready.actions == []` and `.paused.actions == []`." Lead verified at `d603814` (:37-39 and :37).
lead's ruling: option (a). The removal states are `HelperStatus` cases and the ready/paused actions live in `HelperStatus.actions`, as D4 says, so Connect is refused through the existing `allowsPrivilegedActions` path and `Model/ConnectControl.swift` stays untouched. Unit A's scope gains exactly those two test files, to update them to the D4 table. Those oracles encode H7 ("no resume or removal action"), which M8 supersedes on purpose. Change only the rows D4 changes, and add rows for the new cases. Unit B does not touch these files.

### A2 (2026-09-24, lead) — D5 review at `d603814` (reviewer-m8: approve, 0 blocking); two items for unit B

- **A2-1 (D7 bundle check).** reviewer-m8 N1: "D7's `strings -a` check names the controls `SystemKeychainBackend` and `PrivilegedHelperClient`. Both measure 0 in the helper binary, because the helper links neither module." Measured: d603814 helper, both slices, 0/0/0.
  lead's read: the check needs a positive control per binary. Use a helper-resident control for the helper executable (e.g. `LeaseCoordinator`, confirm it survives), or scope the absence check to the app executable and say so in the script.
- **A2-2 (D6/D8, before D6 (iv) and before the TSan job lands).** reviewer-m8 N2: "`restart()` writes `router` while the `InProcessTransport` closure reads `self.router`, with no lock ... the new TSan job would flag a restart that overlaps an in-flight request."
  lead's read: guard the swap with a lock, so the TSan lane cannot be made red by test scaffolding.

### A3 (2026-09-24, lead) — unit A contract `389d0db`; stored removal state

- **A3-1 (unit A).** coder-removal: "the removal states that must outlive a status refresh ... need stored main-actor state. Stored properties cannot live in AppModel+Helper.swift (an extension), and AppModel.swift is outside my scope."
  lead's ruling: option (a). Unit A's scope gains `Sources/ZeoVPNBar/Model/AppModel.swift` for exactly two stored properties (the removal phase and the incomplete profile IDs) and nothing else there. Mutable UI state does not go into `AppDependencies`.
- **A3-2 (brief correction).** D1 said `service()`'s "only caller is LiveHelperStatusSource". coder-removal: at `d603814` it had no caller outside `HelperRegistration` itself. Lead verified: at `389d0db` it is `private static func service()`. D1's intent (not reachable outside the lane's own type) holds.

### A4 (2026-09-24, lead) — audit of unit A contract `389d0db` (auditor-m8: 1 blocking; M16 equivalence CONFIRMED)

Follow-up commits on unit A, no amends. A4-1 is **before-close**.
- **A4-1 (blocking).** auditor-m8 U1: "`SMAppService.unregister()` is still reachable through public API with evidence the caller made up ... `HelperRegistration.unregister(after:health:)` (LiveXPCTransport.swift:32, still `public`) ... `public struct LiveHelperServiceUnregistering` with `public init()` (HelperRemoval.swift:25-30) ... `swift build -Xswiftc -DZEOVPN_LIVE_XPC --target ZeoVPNBarUI` finished with 'Build of target: 'ZeoVPNBarUI' complete!'" (forged `BeginUnregisterResult(outcome: .complete, leases: [])` + `HealthResult(mode: .quiescing, ..., activeLeaseCount: 0)` from the UI module). Variant: `HelperRemoval(lifecycle: <fake>, service: LiveHelperServiceUnregistering())`.
  lead's ruling: make `HelperRegistration.unregister(after:health:)` and `LiveHelperServiceUnregistering` internal to HelperClient; expose ONE public live factory under `#if ZEOVPN_LIVE_XPC` that pairs the live service seam only with a real `PrivilegedHelperClient` (auditor's shape: `static func live(client:) -> HelperRemoval`). The public `HelperServiceUnregistering` protocol and `HelperRemoval.init(lifecycle:service:)` stay for tests (unit B's D6 uses them). Pin it: a build-level control that a forged call from another module does NOT compile under `-DZEOVPN_LIVE_XPC` (the auditor's file is the fixture), shown compiling before the fix.
- **A4-2.** auditor-m8 U1 (scan): the promised scan rule must also ban `beginUnregister(`, `cancelUnregister(`, and `unregister(after:` outside `HelperRemoval.swift` (and the client's own definitions), with a positive control. This closes S2's remaining outside-the-actor path (U3a: `PrivilegedHelperClient.cancelUnregister` is public and the runtime shares the client).
- **A4-3.** auditor-m8 U2: "a helper restart between begin and health lets the earlier begin result reach the gate ... calls `begin, drain, health, negotiate, health, service, statusRead`" returns `.removed`.
  lead's ruling: if the fresh health read needs a renegotiation, return `.gateRefused` (the user does Check Again, which re-runs begin). Pin with the auditor's scripted test (health `.error(notNegotiated)` then `.value(quiescing, 0)` → no service call).
- M16: auditor re-derived it as equivalent (attention is set, every later remove returns at :150; only a successful resume clears attention and zeroes the count at :234-235); the non-equivalent forms are pinned by `permanentSkipsTheCap`. Accepted.

### A5 (2026-09-24, lead) — unit A tip `8461b2d`; A3-1 and A4 crossed it

crossed: coder-removal — A3-1 (stored state, option (a)) — landed option (b) at `8461b2d` ("no ruling arrived"); recovered by standalone re-send
crossed: coder-removal — A4 (all three items) — `LiveHelperServiceUnregistering` still `public init()` at `8461b2d`; recovered by standalone re-send

Follow-up commits on unit A, no amends. All items are **before-close**.
- **A5-1.** Apply A3-1: move the removal phase state from `HelperRemovalBoard` on `AppDependencies` into stored properties in `Model/AppModel.swift` (coder-removal: "a mechanical move of three properties"; three is fine, the ruling's "two" was the lead's estimate). Remove `helperRemovalBoard` from `AppDependencies`.
- **A5-2.** Apply A4-1, A4-2 and A4-3 as written in A4. For A4-2, extend the scan landed in `585f57b` (it bans `service()`/`unregister(` outside the two files) with `beginUnregister(`, `cancelUnregister(` and `unregister(after:`.
- **A5-3 (U1 interpretation, confirmed).** coder-removal: "I read 'not disconnected' as 'has an attempt' (`attemptID != nil`, connecting through disconnecting). `failed` and `cleanupPending` do not block removal". Lead: accepted. Those states have no live engine or lease the helper would drop; the drain handles their cleanup.
- **A5-4 (scope widened by one line).** coder-removal: "The per-profile line in ProfileDetailView.swift:132 ('Helper lease records for this profile are outstanding.') is outside my scope". Unit A's scope gains that copy only, so it says the records clear when the helper is reinstalled whenever the helper is not installed (D2.5).
- **Recorded residual (not actioned).** coder-removal: "Keychain-retry or reprompt paths that call `startAttempt` directly bypass `connectControl`." A create after begin is refused by the quiescing helper (LeaseCoordinator.swift:218), so this cannot strand a lease; it may surface a helper-refused error to the user during a removal.

### A6 (2026-09-24, lead) — how A4-1 is pinned (coder-removal questions at `8461b2d`)

- **Fixture.** The auditor removed its scratch worktree, so the file is not preserved. Reconstruct it from A4-1: a Swift file in a module outside HelperClient that builds `try BeginUnregisterResult(outcome: .complete, leases: [])` and a `HealthResult` with `mode: .quiescing` and `activeLeaseCount: 0`. It then calls (1) `HelperRegistration.unregister(after:health:)`, (2) `LiveHelperServiceUnregistering().unregisterService(after:health:)`, and (3) `HelperRemoval(lifecycle: <fake conformer>, service: LiveHelperServiceUnregistering())`, one fixture per call.
- **Pin, ruled.** coder-removal's plan (a) + (b) is accepted for unit A:
  - (a) a source-level pin in `HelperRemovalScanTests.swift`, with a planted-`public` positive control;
  - (b) a by-hand build-level demonstration that each fixture compiles at `8461b2d` and fails after the fix, reported with the diagnostic.
- **(c) goes to unit B.** It is added to unit B's next worklist: a `Scripts/` must-not-compile check under `-Xswiftc -DZEOVPN_LIVE_XPC` for the three fixtures, sharing the D7 harness (expected-diagnostic match plus a positive control), and wired into CI. Unit A hands its fixture files to the lead, who passes them on in unit B's amendment.

### A7 (2026-09-24, lead) — unit A tip `13bb627` (A3-1 and A4 landed)

- A3-1 landed as ONE stored property, `helperRemovalPhase: HelperRemovalPhase?`, with the profile IDs carried in `.incomplete([ProfileID])`. Lead: accepted; the ruling's intent was "stored on AppModel, not in AppDependencies", and one enum holds both pieces.
- A4-1/2/3 landed in `f3e96e1`. By-hand build control: ForgeA and ForgeB compile at `8461b2d` and fail after, with "'unregister' is inaccessible due to 'internal' protection level" and "cannot find 'LiveHelperServiceUnregistering' in scope"; ForgeC (`HelperRemoval.live(client:)` from another module) compiles.
- **A7-1 (before-close, outstanding).** A5-4 is not done: `ProfileDetailView.swift:133` still reads "Helper lease records for this profile are outstanding." at `13bb627`.
crossed: coder-removal — A5-4 — not in `13bb627`; recovered by standalone re-send
- A7-1 done in `634fe3a` (568 tests; mutant red; auditor-m8: no security impact, R1–R3 still open → A8). Unit A tip `634fe3a`. Forge fixtures (A6) are in the session scratchpad `forge/` (ForgeA/B/D must-not-compile, ForgeC control); they go to unit B in its next amendment.

### A8 (2026-09-24, lead) — auditor re-audit of unit A at `13bb627` (U1, U2 CLOSED; R1 blocking)

Follow-up commits on unit A, no amends. All items **before-close**.
- **A8-1 (blocking; user decision U5, 2026-09-24).** auditor-m8 R1: "A Connect that passes its gate before `.removing` is set still has a live attempt when removal reaches the helper ... `RuntimeCoordinator.connect` suspends at `await liveProfile(profileID)` (`RuntimeCoordinator.swift:72`) BEFORE the attempt exists (`ProfileRuntime.swift:150-152`) ... Output: 'AUDITOR entered=9 enteredWithAttempt=9'." The comment at `AppModel+Helper.swift:62-63` ("Connect is already refused, so no new attempt can start while this runs") is FALSE.
  User chose a runtime-level removal gate. Unit A's scope gains `Sources/VPNRuntime/RuntimeCoordinator.swift` and `Sources/VPNRuntime/ProfileRuntime.swift` for this gate only, plus a new test file in `Tests/VPNRuntimeTests/`. The design, from the auditor: `RuntimeCoordinator.beginHelperRemoval()` sets a flag that `ProfileRuntime.connect` checks at its guard (the same place it refuses a `deleting` profile). It also atomically reports the profiles that have an attempt, and the UI refuses and names them. `endHelperRemoval()` clears the flag when the critical section ends, on every exit path. The UI's check uses this answer instead of the per-profile `state(of:)` loop. Fix the false comment. Pin it with the auditor's probe: 40 racing connect+remove iterations, with the spy count of removals entered with a live attempt required to be 0. Show that the probe is red at `13bb627`.
- **A8-2.** auditor-m8 R2: "`HelperRemoval.live(client:)` accepts any `PrivilegedHelperClient`, including one over a transport the caller wrote" (demonstrated compiling under the flag).
  lead's ruling: the auditor's cheaper fix. A scan rule allows `HelperRemoval.live(` only in `Composition/AppComposition.swift`, and `HelperRemoval(` construction only in HelperClient and tests, each with a planted control. The composition keeps one shared client.
- **A8-3.** auditor-m8 R3: evasions stay green (the method reference `let resume = client.cancelUnregister`, a space before the paren, a second `HelperRemoval.live(client:)`). Use the patterns `\b(beginUnregister|cancelUnregister)\b` (no paren) and `\bHelperRemoval\s*\.\s*live\b`, each restricted to its files, each with planted controls that include the three evasions.
- **A8-4.** auditor-m8 R3 (unpinned): with the Remove Anyway re-check mutated to `guard active.isEmpty || ledgerPolicy == .proceedWithOutstanding`, `HelperRemovalUI` stays green. Add a test: `removalIncomplete` plus a live attempt → Remove Anyway is refused and names the profile.
- **Correction of the lead's A5 residual.** A5 recorded "Keychain-retry paths call `startAttempt` directly". auditor-m8: "The only callers of `startAttempt` are `connect()` and `replaceSavedCredential()`, and both check `connectControl` first (`AppModel+Credentials.swift:235-243`)." That residual does not exist; the real one was R1, which A8-1 closes.

### A9 (2026-09-24, lead) — A8-1 error case

coder-removal: "grant `Sources/VPNRuntime/RuntimeError.swift` for exactly one additive case, `helperRemovalInProgress` ... `attemptInProgress` would show 'The profile is already connecting or disconnecting.', which is false." Lead: granted, for that one case only. The lead checked `634fe3a`: no test switches exhaustively over `RuntimeError`. Other `switch error` sites in `ProfileRuntime.swift` (:283, :802, :815) are already in the A8-1 scope, and the compiler flags any exhaustive one.

### A10 (2026-09-24, lead) — unit B worklist from the `d603814..18174ae` wave (auditor-m8 + reviewer-m8; tester-m8 still running, its items come as a later amendment)

Follow-up commits on unit B from its tip `28d0ea3`, no amends. Every item is **before-close**. Each new control must be shown RED before it counts.

- **A10-1 (blocking).** reviewer-m8 B1 and auditor-m8 F2 are the same finding. reviewer-m8: "`denied_conformances` runs jq once per file ... A cross-module conformance ... lands in `HelperClient@PrivilegedIPC.symbols.json`. That file lists only the members ... So `$ids` is empty". It was demonstrated with a two-module repro (`B@A.symbols.json` has the `conformsTo` edge; the script prints `T:` with nothing after it).
  lead's read: the script header ("a conformance added anywhere is seen") and the `e345cbe` claim are false as written. Severity: the reviewer rates it Blocking, the auditor Low (unreachable until SE-0499). The lead rules it before-close, because a sentence was shown false. Fix: slurp all graphs (`jq -s`, with `$ids` collected over every graph; the reviewer verified this on the repro). Add a two-module control that goes RED on the old query.
- **A10-2.** auditor-m8 F1 and reviewer-m8 N1 are the same finding. auditor-m8: "`FileHandle.standardError.write`, `fputs(secret, stderr)`, `write(2, secret, ...)`, and `NSLogv(...)` ... compiles, and `productionSourcesAreClean` stays green". reviewer-m8 adds `@preconcurrency import os` and `NSWorkspace` app launch. Add rules for these, each with planted controls. The test's docstring must claim only what its rules cover.
- **A10-3.** auditor-m8 F3: with "the unconditional post-start wipe at `ProfileRuntime.swift:335` ... replaced by a comment. Full `swift test` still passed: 547/547." Add a test asserting the attempt's secret slots are empty once connect has returned in the connected state. Show it RED on that mutant.
- **A10-4.** reviewer-m8 N2: "`Swift.Hashable` (and `Equatable` ...) are not in `denied_protocols`". Add them to the denylist, or state in the script why they are excluded. The PRD says LeaseCapability is "non-Codable, non-Hashable".
- **A10-5.** reviewer-m8 N3: no isolation probe swaps only the lease ID (`queryLease(profileID: idA, leaseID: leaseB, capability: a.capability)`). Add the probe.
- **A10-6.** reviewer-m8 N4: the adapter-sentinel test named "after a session" dumps during the live session. Check both moments and name the test to match.
- **A10-7.** reviewer-m8 N5: the swiftpm job keeps `timeout-minutes: 10` while also running `check-noncopyable-secrets.sh` (63 s warm). Move the script into its own job.
- **A10-8 (from A6(c)).** Make the forged-evidence build check permanent: a `Scripts/` must-not-compile check under `-Xswiftc -DZEOVPN_LIVE_XPC` for the three forge fixtures, reusing the D7 harness (expected-diagnostic match plus positive control), and wire it into CI. The fixtures and their expected diagnostics came from the lead's scratch copy (now `Scripts/forged-removal-fixtures/`):
  - `Sources/ForgeA/Forge.swift` → "'unregister' is inaccessible due to 'internal' protection level";
  - `Sources/ForgeB/Forge.swift` and `Sources/ForgeD/Forge.swift` → "cannot find 'LiveHelperServiceUnregistering' in scope";
  - `Sources/ForgeC/Control.swift` must compile.

  Copy them into the repo; they currently depend on unit A's tip `634fe3a`. Unit A's A8 work may add constraints (a scan rule restricting `HelperRemoval.live(` to composition). The forge package is outside `Sources/`, so that rule does not apply to it, but verify this against unit A's tip once it lands.
- **A10-9 (nit).** reviewer-m8: `4fcbe96` says the capability is planted "in text" but it never is (0x9C is not UTF-8). Reword the test's own comment wherever it repeats that claim.
- **Ruling, scan equivalence.** reviewer-m8: the repo-wide scan in `026650f` "is a strict superset for the helper" of extending `LeaseSecretHygieneTests.swift:181`. D7's "extend :181" is satisfied by `026650f`; do not edit that file.

### A11 (2026-09-24, lead) — tester-m8 scenario report at `18174ae` (0 blocking) — additions to A10

- tester-m8: the test name set moved from 523 to 547 names, 0 removed, 24 added, all registered and executed in both the plain and TSan runs. `nonRootHelperIsDegraded` ran rather than skipped. The W3 probe goes RED on its named mutant, and two pre-existing tests do too.
- **A11-1 (extends A10-2).** tester-m8 S4: "`NSLogv`: `\bNSLog\b` has no word boundary before the trailing 'v'. `vfork(`: no boundary before 'fork'. `execvP`: the capital P is not in `exec[lv]p?e?\(`. stderr/stdout via FileHandle, fputs, write(2), syslog, NSWorkspace: no rule at all." The positive control `print(text)` in the same planted file went RED, so the file was read. A10-2 must also cover `vfork`, `execvP`, `fwrite` on stdout or stderr, and `asl_log`. Every new token gets a row in the planted-token control table.
- **A11-2.** tester-m8 C3: a HeldLease that appends the bytes to a `nonisolated(unsafe) static var` leaves all five capability suites green. The dump-based sentinel scans cannot see static, global or closure-captured storage. Lead: this is a limit of the instrument, not a defect. State it in the capability-sentinel test's doc comment next to the raw-pointer limit it already states, so "absent from copyable adapters" is read as "reachable stored state".
- Noted for the PRD lane ledger (lead, at close): `helperRestartIsHealedByRenegotiation` swaps the router in-process over the same journal. It is not a process crash. The CI "live XPC" step is a compile check only.

### A12 (2026-09-24, lead) — reviewer-m8 review of unit A at `634fe3a` (2 blocking) — do after A8

Follow-up commits on unit A, no amends. All items **before-close**.
- **A12-1 (blocking).** reviewer-m8 B1: "After a resume is refused as `quiescing`, the UI stays in manual recovery for the rest of the session, even after the helper is repaired." Probe output: after the status is set to `.ready` and the user presses Check Again, the status is still `removalNeedsAttention(…manualRecovery)`, the actions are `[…checkAgain]`, and connect is `unavailable(…helperNotReady)`.
  lead's ruling (this amends D4's manual-recovery row):
  - overlay `.needsAttention(.manualRecovery)` only over a resolved `.paused`;
  - a status refresh (including Check Again) clears a manualRecovery phase whenever the resolved status is anything other than `.paused`;
  - under manualRecovery, offer **Resume** and Check Again. Resume is user-triggered and the actor answers immediately (a still-degraded helper answers `quiescing` again), so there is no automatic retry loop, which is what D4 forbids.

  Pin it with the reviewer's probe: repaired and ready → `.ready`, Connect available; repaired but still paused → Resume offered.
- **A12-2 (blocking).** reviewer-m8 B2: "Check Again runs begin afresh" is false. The comment in `HelperRemoval.swift` before the health read and the A4-3 test comment repeat it. `.checkAgain` only calls `refreshHelperStatus()`. After `.gateRefused` the status resolves to `.paused`, and the user re-runs begin with **Remove Helper…**. Fix both comments. The `helperRemovalNotConfirmed` message must tell the user to choose Remove again. The false line in `f3e96e1`'s commit body cannot be amended; this entry is the correction of record. The lead's A4-3 text had the same phrase and is corrected here.
- **A12-3.** reviewer-m8 N1: `finishRemoval(.busy)` sets the phase to nil instead of restoring `previous`. Restore it, as the active-profile refusal path does.
- **A12-4.** reviewer-m8 N2: a semantic refusal from `negotiate` inside `renegotiatingOnce` is rewritten as `.envelope(.notNegotiated)` and spends a cap attempt although begin never reached the helper. lead's ruling: carry the real code, and do not count a negotiate refusal toward the cap. Fix the comment that claims otherwise.
- **A12-5.** reviewer-m8 N3: an unreadable ledger yields `.incomplete([])` with the copy "some profiles". Say that the lease records could not be read.
- **A12-6.** reviewer-m8 N4: the test "a resume that fails leaves attention and the count in place" never checks the count. Narrow the name or add the assertion.
- **A12-7 (copy nits).** The Remove confirmation says "stops accepting new connections"; it should say new leases, or "connecting stops working until it is installed again". `retryLimitReached` says "cleanup failed 3 times in a row"; it should say "removal failed 3 times in a row".
- reviewer-m8 confirmed that the D4/A1 action table, the oracle-file edits (only D4 rows changed, and rows were added) and the scope all match.

### A13 (2026-09-24, lead) — unit A A8 landed at `4313e7b`

- A8-1 and A8-4 in `e590692`, A8-2 and A8-3 in `4313e7b`; 577 tests. The race probe is RED at `13bb627` ("enteredWithAttempt → 38") and green after the fix. Mutants G1–G7 and S6–S9 are all red; G2 needed a 24-profile race test to go red.
crossed: coder-removal — A9 (the `helperRemovalInProgress` grant) — `4313e7b` still throws `.attemptInProgress` through the `RuntimeError.helperRemovalRefusal` alias; recovered by standalone re-send
- Auditor re-audit of `634fe3a..4313e7b` dispatched.
- A9 in `141b3e7` and A12 in `bfcde3d` (584 tests; mutants R1–R8 red). Unit A tip `bfcde3d`. Reviewer delta review of `4313e7b..bfcde3d`: B1, B2 CLOSED, 0 blocking → A15.

### A14 (2026-09-24, lead) — auditor-m8 re-audit of A8 at `4313e7b` (R1 closed for one removal; 1 blocking)

Follow-up commits on unit A from `bfcde3d`, no amends. A14-1 through A14-3 are **before-close**.
- auditor-m8: R1 is closed for a single removal. Its own 4-profile probe gave "entered=10 enteredWithAttempt=0". All R2/R3 scan evasions are RED, plus the key-path and backtick forms. The gate reopens on every path of one removal.
- **A14-1 (blocking).** auditor-m8 B1: "One removal's end reopens the gate inside the next removal's critical section." `HelperRemovalGate` is one `closed` Bool, and `end` does `open()` whoever closed it. `finishRemoval` resets the phase and awaits the refreshes before `endHelperRemoval()`, so a second Remove can begin in that window. Demonstration: "AUDITOR overlaps=20 connectInsideSecondRemoval=14".
  lead's ruling: both halves.
  - (a) `beginHelperRemoval()` returns an owned token, and `endHelperRemoval(token)` reopens only if that token still owns the gate.
  - (b) End the gate before `finishRemoval` resets the phase, so phase and gate change together.

  Pin it with the auditor's overlap probe; it must end at 0 and be shown RED at `bfcde3d`.
- **A14-2.** auditor-m8 L1: close-before-scan is pinned only by chance. Mutant Gb (close after the scan) went RED, RED, GREEN over 3 runs. Add a deterministic test: park one runtime's `hasAttempt` query, issue a connect on a second profile while the scan is parked, and expect the connect to be refused.
- **A14-3.** auditor-m8 L2: `hasAttempt` reading `current != nil` (mutant Ge) leaves every test green. Add a test: park a disconnect in lease release, then Remove; expect removal refused, naming the profile.
- **Recorded, not actioned.** auditor-m8 L3: `typealias R = HelperRemoval; R.live(client:)` evades the scan. The scan is defence in depth. The residual is a deliberate in-tree evasion by a signed-app author, who is inside the trusted computing base.

### A15 (2026-09-24, lead) — reviewer-m8 delta review at `bfcde3d` (B1, B2 CLOSED; 0 blocking)

- reviewer-m8 re-ran its probe: "REVIEWER-PROBE active: status=ready(activeLeaseCount: 0) actions=[removeHelper] connect=connect", and "REVIEWER-PROBE2 ... paused ... [resumeHelper, checkAgain]" then "resumed: status=ready". A calibrated grep finds no surviving "Check Again runs begin" claim. Every A12 item is as ruled. A9 is the one additive case.
- **A15-1 (with A14, before-close).** reviewer-m8 N1: "One `.unavailable` or `.unreachableOrUntrusted` read (a transport blip) drops the phase ... Remove becomes clickable on a degraded helper. It fails safe".
  lead's ruling, which narrows A12-1: a status refresh clears a manualRecovery phase only when the resolved status is `.ready` or `.notInstalled`. LH3 correction (2026-10-07): `.notFound` resolves to `.notInstalled`; the unused `.missingFromApp` UI state was removed. A transient unreachable read keeps the phase, and the next paused read shows manual recovery again. Pin it: manual recovery, then an unreachable read, then a paused read, and manual recovery must still show.
- Unit B: A10 and A11 are done at `db2496a` (11 commits on `28d0ea3`; 580 tests; TSan clean; each control shown RED). The A10-8 fixtures wait on unit A's final tip. CI job `forged-removal-evidence` is RED by design until they land. The `e345cbe` commit message ("a conformance added anywhere is seen") was false until `ae06bf1`; this entry is the correction of record. Delta review of `28d0ea3..db2496a`: reviewer-m8 done (→ A16); auditor-m8 done (F1–F3 CLOSED → A17).
- Unit A A14 at `b7ef3eb` (590 tests): owned gate token plus end-before-phase-change. The overlap probe is RED at `bfcde3d` ("connectInside → 8") and 0 after the fix. Deterministic close-before-scan and parked-disconnect tests added; mutants T1–T5 red.
NOT a crossing (lead correction): the lead probed `b7ef3eb` while A15-1 was in progress. The probe was EARLY, not stale; A15-1 landed in `916dda8`, and the re-send was redundant.
- Unit A A15-1 at `916dda8` (592 tests; mutants red). Unit A is final pending the auditor's re-audit of `bfcde3d..916dda8`. Merged into integration at `e5e6d4f` (lead ran `swift build --build-tests`: exit 0).

### A16 (2026-09-24, lead) — reviewer-m8 delta review of unit B at `db2496a` (its earlier items CLOSED; 1 blocking)

Follow-up commits on unit B, no amends. All items **before-close**; do them with the A10-8 fixtures.
- **A16-1 (blocking).** reviewer-m8 B1: the header of `check-forged-removal-evidence.sh` ("Proves that code outside the helper-removal path cannot hand forged begin-unregister or health evidence to the live service unregister") is false. `HelperRemoval.live(client:)` over a caller-written `PrivilegedIPCTransport` compiles from another module (demonstrated, and it passed as an `expect: compiles` fixture). That residual is A8-2's, confined by unit A's source scan, not by this check. Narrow the header and the CI step name to what the fixtures pin: the internal unregister and the live seam cannot be reached from another module, and a caller-written transport behind `live(client:)` is confined by the source scan. Keep one call per forge fixture (A6).
- **A16-2.** reviewer-m8 N1: rename the repo-wide scan test to match its narrowed docstring, e.g. "no production source names a listed console, logging, or launch API". Make the "console output" rule name match what it flags; it also flags `fwrite`/`fputs` to any handle.
- **A16-3.** reviewer-m8 N2: `PostStartWipeTests` loads `AttemptSecrets` from `AttemptCredentials` by raw pointer with no layout guard. Add a `#require` on the layout, so that a new stored property fails loudly instead of misreading.
- **A16-4 (nit).** Add a one-line YAML comment in `test.yml` saying `forged-removal-evidence` depends on its fixtures.

### A17 (2026-09-24, lead) — auditor-m8 re-audit of unit B at `db2496a` (F1, F2, F3 CLOSED)

Follow-up commits on unit B, no amends. All items **before-close**. Batch them with A10-8 and A16 if those are not committed yet; otherwise make them follow-ups.
- **A17-1.** auditor-m8 M1: "A fixture expecting 'cannot find 'X' in scope' passes vacuously when X is renamed". Demonstrated: the seam renamed to a public `LiveServiceSeam`, and the harness passed. The remedy the auditor verified: each "cannot find" forge gets a positive twin (`// expect: compiles` + `@testable import HelperClient` + a use of the same symbol). Add the twins. A new public seam under another name stays with unit A's scan; say so in the header, in line with A16-1.
- **A17-2.** auditor-m8 M2: the copyable-adapter sentinel misses a capability kept as the UTF-8 bytes of its wire text (`Array(c.utf8)` and `Data(c.utf8)` mutants stayed GREEN). In `dumpContainsBytes`, also match `Array(form.utf8)` for each textual form, and add a planted control holding `Data(base64url.utf8)`.
- **A17-3.** auditor-m8 L1: `FileHandle(fileDescriptor: 2).write(...)` and `vdprintf(2, ...)` stay GREEN. Add `\bFileHandle\(\s*fileDescriptor:\s*[12]\b` and `\bv?dprintf\(`, each with planted rows.
- **A17-4.** auditor-m8 L2: the end-of-attempt wipe is unpinned. With the mutant `if !attempt.starting {` changed to `if false {` at `ProfileRuntime.swift:501`, all 580 tests stay green. Add a test that ends an attempt in `waitingForAuthentication` with one slot loaded and checks the box is empty, using the `PostStartWipeTests` probe. Show it RED on that mutant.
- **A17-5 (flake).** auditor-m8: `rejectionEndsTheAttemptAndTheNextAttemptsReplacementCommitsOnItsOwnSuccess` (`Tests/VPNRuntimeTests/CredentialFlowTests.swift`, unchanged since before M8) failed 2 of 10 plain `swift test` runs: an `awaitState` timeout at :110, and "Caught error: .attemptInProgress" at :102. A flaky test undermines the new never-retry TSan lane and every gate. Unit B's scope gains that test file. Diagnose first: is it a test that races its own next attempt, or a product race in VPNRuntime? If it is a test bug, fix the test deterministically. If it is a product race, STOP and report with the evidence; do not edit `Sources/`. Either way, report a run count showing it fixed (e.g. 20 of 20).

### A18 (2026-09-24, lead) — auditor-m8 re-audit of unit A at `916dda8` (B1 CLOSED; 0 blocking)

- auditor-m8's overlap probe covered the refused, blocked and busy outcomes: "(overlaps: 20, leaked: 0)" for each, against 14/20 at `4313e7b`. Mutants T1 and T2 show each defence is pinned alone, and T3 (both reverted) leaks 20/20. A token cannot be forged outside VPNRuntime, and the test seams are unreachable from production (each probe failed to compile).
- Lead correction: the auditor's aside "Manual recovery offers only Check Again" predates A12-1. Since `bfcde3d` it offers Resume and Check Again (reviewer-m8 verified). This does not change the finding.
- **A18-1 (before-close, Low).** auditor-m8 L1: "`close()` takes over a gate that is already closed ... 'connect inside outer removal after inner end: true'". It is not reachable from the UI, but the public API does not say it is single-owner. lead's ruling: fail closed. `beginHelperRemoval()` refuses when the gate is already owned: it returns nil or an equivalent busy result, and the UI treats that as `.busy`. Pin it with the auditor's nested-begin test.
- Unit A A18-1 at `2b0458d` (594 tests; mutants N1–N3 red). Unit A is COMPLETE; merged into integration. Its remaining validation is the integrated pass.

### A19 (2026-09-24, lead) — unit B at `b725e63` (A10-8 and A16 done; A17 not yet started)

- A10-8 in `9f52d3a`: 3 forge fixtures rejected, 1 positive control compiled. Each red run was shown with its source mutant. A16-1..4 in `3b71efb`, `b12a601`, `b725e63`. 622 tests; TSan clean. The `318f3cf` commit message's over-claim is superseded by `3b71efb`, and this entry is the correction of record.
- coder-verify correction of its own earlier reports: its gate ran inside `( set -e; … ) || rc=$?`, where bash ignores `set -e`, so EXIT reflected only the last step. It quoted and checked each step's own pass line, so earlier results stand. The gate now uses an `&&` chain.
- **A19-1 (first).** Merge integration `e057708` (unit A's final: `beginHelperRemoval()` now returns an optional) before anything else. Unit B's tip lacks it.
- **Then A17 in full.** coder-verify's flake evidence goes into A17-5: after one gate, 40/40 `swift test --skip-build` runs of that test failed deterministically on leftover build products (`.attemptInProgress` from the second connect right after `failed(.authenticationRejected)`). After a rebuild it passed 20/20 plain, 10/10 TSan and 3/3 in the full suite. auditor-m8 saw 2/10 at `db2496a`, before unit A's gate was merged, so the flake predates unit A. Keep A17-5's STOP rule for a product race.
- Unit B A17 at `5e44036` (merged `e057708` as `2736790`; 625 tests; TSan clean; forged check 3 rejected / 3 compiled). A17-5: a TEST bug, not a product race. The test kept going after its own 5 s `awaitState` timed out during a whole-process stall. Reproduced on demand by blocking the cooperative pool for 6 s; fixed in the test only (`a94352e`), with the same stall injected as the control. coder-verify retracted its 40/40 evidence: those runs were the TSan-built bundle running without the sanitizer runtime (signal 6), reproduced 8/8.
- **Recorded for the PRD (follow-up, not M8):** coder-verify: "The same 5 s awaitState/eventually budget is used across the suites, so other tests can fail the same way under a stall." Treat this as a latent CI-flake class.
- Unit B is COMPLETE and merged into integration. The integrated pass follows.

### A20 (2026-09-24, lead) — integrated pass, reviewer-m8 at `34bb5e5` (2 blocking, both unit A)

Follow-up commits on unit A from `2b0458d`, no amends. Both **before-close**.
- **A20-1 (blocking).** reviewer-m8 B1: after Remove Anyway, the stranded profile is `cleanupPending(.leaseRelease)` with `.unavailable`, so `ProfileDetailView` renders the FIRST branch: "The helper lease of the last connection was not released.", plus "helper unavailable" and "Retry Cleanup". The reinstall note never shows, and the sentence is false: a `complete` begin already removed every helper lease. Probe: "leaseReleaseCleanupShown=true noticeBranchShown=false". The existing test asserts `leaseRecordsNotice`, which is not rendered in that state.
  lead's ruling: unit A's scope gains that first branch of `ProfileDetailView` (and any model text it reads). When the helper is not installed, that branch must not claim the lease was not released. It says the lease records clear when the helper is reinstalled. Pin it on the text the view actually renders in that state, and show the pin RED at `2b0458d`.
- **A20-2 (blocking).** reviewer-m8 B2: the header of `Sources/HelperClient/LiveXPCTransport.swift` says the lane "is compiled out of CI". That is false since the merged `test.yml`: jobs `live-xpc-build` and `forged-removal-evidence` compile it. Change it to "compiled in CI only as a type check (live-xpc-build), never run". The "not exercised by the automated gate" part stays true.
- Routed to M9 (on the STOP list; not M8): `Configurations/README.md:9` has the same stale "only the manual ... gate compiles it". `CONTRIBUTING.md` "Quality gate" lacks `check-noncopyable-secrets.sh`, `check-forged-removal-evidence.sh`, the live-flag build and `swift test --sanitize=thread`.
- Lead-owned, at close: `.claude/agent-team.md` "Quality gates" lacks the same four slots, and its "live daemon integration: blocked until M4 transport exists" is stale.
- Noted, not actioned: reviewer-m8 N2 (D6 re-implements the app's drain; the UI tests cover the real one), N3 (the 5 s wait-budget flake class is confirmed; follow-up), N4 (duplicate live-flag build in CI; later optimisation).
- **A20-3 (unit A, before-close).** auditor-m8 L-I1 (integrated pass): "No scan confines the runtime removal gate to its one caller. Planted ... `_ = await c.beginHelperRemoval()` ... Both `RepositorySourceScanTests` and `HelperRemovalScanTests` stay GREEN." Add a `HelperRemovalScanTests` rule that allows `\b(beginHelperRemoval|endHelperRemoval)\b` only in `Sources/ZeoVPNBar/Model/AppModel+Helper.swift` and `Sources/VPNRuntime/RuntimeCoordinator.swift`, with a planted control.

### A21 (2026-09-24, lead) — integrated pass, auditor-m8 at `34bb5e5` (boundary closed; 0 blocking)

- auditor-m8 re-ran the probes on the merged tree:
  - forged evidence: A/B/C rejected; D (`live(client:)` over a caller-written transport) compiles, and `HelperRemovalScanTests.sourcesAreClean` goes RED on it;
  - race: "entered=8 enteredWithAttempt=0";
  - overlap: "(20, 0)" for refused, blocked and busy.

  gitleaks is clean over the range and the tree. The public-hygiene grep (41 private/prior-art terms plus hosts, IPs and pins, over the tree, the diff and 83 commit messages) found nothing.
- **Public hygiene, lead-owned, fixed in the working brief.** auditor-m8 L-I2: the brief (A10-8, line 231) carried an absolute machine path containing the local account name and session IDs. Added in `3c3a215`, and the only such path in the tree. The lead replaced it. The path remains in the history of `3c3a215`; how M8 lands on `main` (squash or not) is a close decision for the user.
- **A21-1 (unit B, before-close).** auditor-m8 L-I2: `Scripts/check-public-content.sh` has no rule for absolute home or temp paths. Add rules for a macOS home path, the dash-separated home path form used in scratch directory names, and the session scratch temp prefix (the exact patterns live in the script itself), each with a planted control. The scan must pass on the tree after the lead's brief fix.
- Recorded as follow-up (not M8): auditor-m8 coverage note: no single test composes AppModel → runtime gate → HelperRemoval → the real client/router/coordinator. The UI tests use the real gate with a fake lifecycle; D6 uses the real stack with a test copy of the drain; the two drains match today. Closing it needs `IntegrationTests += ZeoVPNBarUI`, a `Package.swift` decision.

### A22 (2026-09-24, lead) — integrated pass, tester-m8 at `34bb5e5` (0 blocking)

- tester-m8: every gate slot is green, plain and TSan (625 tests). The name set grew from 522 to 625: 103 added, 0 removed, and all 103 ran in both lanes. The plain suite passed 11 of 11 runs. Mutants M1–M11 on the gate order, gate predicate and cap counting are all RED, and L2 (public `unregister(after:health:)`) is RED twice. A stall probe with CPU hogs was inconclusive (the load did not slow the scheduler); the 5 s wait-budget class stays latent and unmeasured on 3-core CI.
- **A22-1 (unit B, before-close).** tester-m8 N1 (mutant L3): loosening `HelperRemoval.live(client:)` to `any HelperLifecycleCalls` stays GREEN everywhere, although its doc claims the gate sees only helper results. Add a forge fixture calling `HelperRemoval.live(client: <fake HelperLifecycleCalls>)` from another module, expecting the type-mismatch diagnostic ("cannot convert value of type"). Show it compiling under the L3 mutant.
- For the PRD lane ledger (lead, at close): tester-m8 N2: the platform-side `requirePermission` inside the live `unregister(after:health:)` (mutant L1) runs in no automated lane; it belongs to the live-daemon lane. The tester's full per-channel lane ledger is the source for the PRD's.
- Lead-owned, at close: tester-m8 N3: the brief's gate list omits `Scripts/verify-integration-build-settings.sh` and `Scripts/test-signed-artifact-verifier.sh`, which CI's xcode-bundle job runs. Both pass. Add them, along with the four new slots, to `.claude/agent-team.md` "Quality gates".
- A22-1 at `37fca6e` (628 tests; TSan clean; forged check 4 rejected / 3 compiled; the L3 mutant goes RED). Merged into integration. Both units are final; the fact-checker is checking the PRD close-out (`73e2704`).

### A23 (2026-09-24, lead) — fact-checker-m8 on the close-out `73e2704` (1 REFUTED, the rest VERIFIED)

- **R1 (fixed by the lead).** fact-checker-m8: the TSan wording "a red run is a real race, never retried" is false. On a loaded host, `swift test --sanitize=thread` went red with 0 `ThreadSanitizer` lines; the only failure was `AttemptGatingAcceptanceTests.swift:177`, on the 5 s `eventually` budget, and an immediate re-run passed. The lead corrected `.claude/agent-team.md` and the `test.yml` comment: a red run with a ThreadSanitizer report is a race, never retried; one without is the known 5 s wait-budget flake.
- **N2 (fixed by the lead).** The ledger's move-only row now also cites the `redactedSummary` unit tests, and says only two of the eight types have one.
- VERIFIED: every decision-log row, every Pass in the lane ledger (each maps to a test that ran green), every Blocked reason, and the four CI jobs.
