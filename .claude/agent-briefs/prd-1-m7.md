# Brief: PRD #1 M7 — Foundation profile and helper-status UI plus development credential harness

- **Base:** local `main` @ `0365ea0` (the M6 merge). `origin/main` @ `46c0bd4` is an ancestor (fetched 2026-09-24; nothing new on the remote); local `main` is unpushed.
- **Branch / worktree:** `feature/prd-1-m7-ui` in `../zeo-vpn-bar-m7`.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, design (DRAFT until frozen), roster, dated amendments. It is tracked (not gitignored); sweep it with `git grep`.
- **Status:** DESIGN WAVE. Nothing below "Design questions" is frozen. A design change after the coder spawns is a new wave, not a message.

## Roster

- units: TBD by the design wave (Q11).
- architect-m7: pending (design wave)
- reviewer-m7: pending (design wave)
- auditor-m7: pending (design wave)
- fact-checker-m7: pending (design wave)
- coder-m7: pending (after freeze)
- tester-m7: pending (after the coder's first commit)
- documenter: pending decision (docs are M9-owned per the PRD M9 row)

## Scope (DRAFT, frozen at design freeze)

- `Sources/ZeoVPNBar/**` (target `ZeoVPNBarUI`), `Tests/ZeoVPNBarUITests/**`.
- `App/ZeoVPNBarApp/main.swift` only if the composition root must move (Q1).
- `Package.swift`: NOT editable unless the user approves a specific dependency edit (PRD :164-166 "Later milestones may not edit `Package.swift` ... without stopping for coordination"; M6 precedent: user decision 2026-09-24, deps only).
- `prds/1-secure-application-foundation.md`: NOT the coder's. The lead records decision-log rows.
- NOT editable without a STOP: every other `Sources/**` target (M2–M6 owned), Xcode project, `Configurations/**`, `Scripts/**`, `.github/**`, `docs/**`, `README.md`, `CONTRIBUTING.md` (M9).

## What M7 must deliver

PRD M7 row (Milestones, Phase 2): "Profile CRUD, endpoint validation, corrupt-store recovery, helper denial/version states, and cleanup status are testable; credential fields exist only for adapter-declared slots; production UI does not imply a real backend exists." Dependencies M2, M3, M4, M6. Primary files `Sources/ZeoVPNBar/**`, focused UI tests.

Binding PRD text (read it, do not trust this list): "User journeys" (all eight, especially Create a profile, Remember a credential, Forget credentials or delete a profile, Recover corrupt profile storage, Approve or deny the helper); "Runtime coordination" bullet "Production foundation builds omit Connect actions or display a noninteractive backend-not-installed state"; "Validation strategy / Manual UX" (five bullets); "Credential lifecycle" (Remember defaults off; Forget must not claim success before confirmation; surface Keychain errors); "Secret handling limits" (secrets as `String` only at unavoidable UI boundaries).

Constraints handed to M7 by M6 review (PRD decision log 2026-09-24, "Constraints handed to later milestones by M6 review"):
1. While the manifest is in recovery no path may re-add or reuse a profile ID.
2. Read memory-only credential status from the runtime.
3. Provide a user action for a permanently failed cleanup step or own-intent recover.
4. Decide whether `cleanupPending` also shows the attempt's failure cause.

Also from the 2026-09-24 decision log: "M7/M8 own quiesce, retry, and unregister, with a cap on `beginUnregister` retries"; "how the Apple Development fixture runs two fake lifecycles in a signed build is open for M8/M9; gating or moving `InMemoryCredentialBackend` is an M8/M9 task"; the fake engine lives only in `Tests/VPNRuntimeTests/`.

## Collaborator surfaces (lead-gathered pointers, `starting point`, pinned to `0365ea0`)

- Current UI: `Sources/ZeoVPNBar/ZeoVPNBarApp.swift` (23 lines, `MenuBarExtra` with static text + Quit); entrypoint `App/ZeoVPNBarApp/main.swift`; one test `Tests/ZeoVPNBarUITests/CompositionSeamTests.swift`.
- Package graph `Package.swift`: `ZeoVPNBarUI` depends on `VPNCore`, `ProfileStore`, `CredentialStore`, `VPNRuntime` (NOT `HelperClient`); `ZeoVPNBarUITests` depends on `ZeoVPNBarUI` only.
- Runtime API `Sources/VPNRuntime/RuntimeCoordinator.swift`: `RuntimeStateObserver` :6, `init` :17, `availability` :41, `credentialSlots` :47, `state(of:)` :52, `connect` :65, `submitCredential` :82, `retryCredentialAccess` :94, `retryCredentialPersistence` :100, `disconnect` :107, `deleteProfile` :118, `retryCleanup` :154, `resumeCleanup` :171. States/causes `Sources/VPNRuntime/ProfileRuntimeState.swift`. Adapter registry `Sources/VPNRuntime/EngineAdapter.swift` (`EngineAdapterRegistry.none` :63).
- Helper registration `Sources/HelperClient/LiveXPCTransport.swift:16` (`HelperRegistration`, `SMAppService.daemon`, `status` :42); unregister gate `Sources/HelperClient/HelperUnregistration.swift`.
- Compile conditions: `Configurations/Development.xcconfig:5` defines `ZEO_FAKE_HELPER_TRANSPORT`; `Configurations/README.md:3`. M6 audit (brief `prd-1-m6.md` D3): xcconfig conditions do not reach SwiftPM package targets.
- ProfileStore, CredentialStore: see `Sources/ProfileStore/**`, `Sources/CredentialStore/**` (M6 brief "Collaborator surfaces" lists line anchors at `a71ac75`; re-derive them here).

## Design questions for the design wave (answer each; cite file:line for every mechanism you rely on)

- **Q1 Composition and architecture.** Where is the composition root (who constructs ProfileStore, CredentialStore + backend, helper service, `RuntimeCoordinator`)? Menu bar extra vs. a Settings/profile window. View models: `@MainActor @Observable` (macOS 14) bridging the runtime's actor API and `RuntimeStateObserver`? How are they testable in `ZeoVPNBarUITests` without an app host (Swift Testing)?
- **Q2 Package.swift.** Does M7 need `ZeoVPNBarUI += HelperClient` (helper status/registration), and `ZeoVPNBarUITests +=` direct deps on what it imports? Is there a design that avoids any edit (e.g. a protocol in `ZeoVPNBarUI` with the concrete helper glue elsewhere)? If an edit is needed, state the exact lines for a user decision.
- **Q3 Helper status.** Map `SMAppService.Status` + negotiation/version outcome + transport absence to ONE actionable status each, with the System Settings link (PRD journey "Approve or deny the helper"). What does an unsigned/ad hoc Development or CI build show, given "Daemon registration code is compile-time unavailable" in that mode (PRD "Application and package structure", four verification modes) and that `ZEO_FAKE_HELPER_TRANSPORT` does not reach `ZeoVPNBarUI`? Profile editing stays available in every helper state; privileged controls disabled.
- **Q4 Unregister.** Is quiesce/retry/unregister (with the `beginUnregister` retry cap) in M7 or M8? If M7: the UI flow and where the cap lives.
- **Q5 Development credential harness.** What exactly is it, given the fake engine is test-only and production uses `EngineAdapterRegistry.none`? Proposal to attack: credential UI is driven only by `credentialSlots(profileID:)`; tests inject a fake adapter through the composition seam; production shows no credential fields and no active Connect. Is any development-build affordance required by the PRD, or is a test-target harness sufficient for the M7 row?
- **Q6 Profile CRUD and validation.** Create/rename/edit endpoints/delete. Field-specific errors without losing edits: which ProfileStore validation errors identify a field (display name, endpoint index, host, port, duplicate pair, count)? Rename during an active attempt. Delete routes through `RuntimeCoordinator.deleteProfile`, never ProfileStore directly?
- **Q7 Corrupt-store recovery.** Which ProfileStore APIs exist for restore-from-backup, sanitized diagnostic export, and explicit removal of the corrupt original? What is blocked while in recovery (M6 constraint 1)? What does a future-version (upgrade-required) store show?
- **Q8 Credential UI.** Remember (default off), memory-only, Forget, Replace saved credential, locked Keychain wait (no replacement prompt), persistence warning + retry save, deletion failure visible and retryable. Where does each state come from (CredentialStore vs. runtime, M6 constraint 2)? How does a secret travel from a SwiftUI `SecureField` into `SecretBytes` with the fewest `String` copies (PRD "Secret handling limits")?
- **Q9 Cleanup status.** Display `cleanupPending(CleanupSummary)`; retry; the user action for a permanently failed step or own-intent recover (M6 constraint 3); decide on showing the failure cause (M6 constraint 4). Restart resume (`resumeCleanup`) trigger.
- **Q10 Production vs. fake honesty.** How is "production UI does not imply a real backend exists" made testable (a test asserting no Connect affordance and no credential fields with `.none`)?
- **Q11 Split.** One unit, or a file-disjoint split (e.g. helper-status vs. profile/credential UI) worth parallelising? Name file scopes if split.
- **Q12 Test surface.** What "focused UI tests" means here: view-model tests only, or also view construction? Which PRD Manual UX bullets stay manual, and which become automated?

## Amendments

(none yet)
