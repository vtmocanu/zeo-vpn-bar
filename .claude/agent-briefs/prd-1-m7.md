# Brief: PRD #1 M7 — Foundation profile and helper-status UI plus development credential harness

- **Base:** local `main` @ `0365ea0` (the M6 merge). `origin/main` @ `46c0bd4` is an ancestor (fetched 2026-09-24; nothing new on the remote); local `main` is unpushed.
- **Branch / worktree:** `feature/prd-1-m7-ui` in `../zeo-vpn-bar-m7`.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, design (DRAFT until frozen), roster, dated amendments. It is tracked (not gitignored); sweep it with `git grep`.
- **Status:** DESIGN FROZEN 2026-09-24 (see "Frozen design"). A design change after the coder spawns is a new wave, not a message. The "Design questions" section is kept as the record of what the wave answered.

## Roster

- units: 1 — unregister moved to M8 (U2), so the helper-status slice is too small for a seam (architect Q11, reviewer N13 agree).
- architect-m7: dispatched (design wave) at `6493bd2` — Q1–Q12 answered, F1–F9, U1–U12 raised (folded into Frozen design).
- reviewer-m7: dispatched (design wave) at `6493bd2` — citations CONFIRMED except PRD :164-166 → :386; 4 blocking (manifest restore overwrites original; constraints 2–4 unmet in scope), all resolved by user decisions or D-items.
- auditor-m7: dispatched (design wave) at `6493bd2` — 6 blocking (shared CredentialStore, fail-closed helper stub, deletion confirmed by manifest, recovery mutation block, U+2028/2029 forged rows, production reachability), all folded. Noted: lead's dispatch stated tree state instead of pasting it.
- fact-checker-m7: dispatched (design wave) at `6493bd2` — platform premises VERIFIED; `ZEOVPN_LIVE_XPC` set in no configuration; `DEBUG` (not `ZEO_FAKE_HELPER_TRANSPORT`) reaches package targets in Development; 8 stale docs REFUTED (routed to a separate docs change, U-docs).
- coder-m7: pending (after freeze)
- tester-m7: pending (after the coder's first commit)
- documenter: M7 docs closed — docs are M9-owned; the stale-doc fix is a separate branch (`docs/refresh-post-m6`), not M7.

## Scope (FROZEN 2026-09-24)

- `Sources/ZeoVPNBar/**` (target `ZeoVPNBarUI`), `Tests/ZeoVPNBarUITests/**`.
- `Package.swift`: ONLY the dependency lines in D2 (user decision 2026-09-24).
- `Sources/VPNRuntime/**` + `Tests/VPNRuntimeTests/**`: ONLY the D9 "retry including permanent failures" API and its tests (user decision 2026-09-24).
- `Sources/ProfileStore/**` + `Tests/ProfileStoreTests/**`: ONLY D8 (manifest restore keeps the corrupt original) and its tests (user decision 2026-09-24).
- `Sources/VPNCore/**` + `Tests/VPNCoreTests/**`: ONLY D11.2 (reject U+2028/U+2029 in display names and slot labels) and its tests (user decision 2026-09-24).
- `App/ZeoVPNBarApp/main.swift`: unchanged.
- `prds/1-secure-application-foundation.md`: NOT the coder's. The lead records decision-log rows.
- NOT editable without a STOP: everything else — `Sources/CredentialStore/**`, `Sources/HelperClient/**`, `Sources/ZeoVPNHelper/**`, `Sources/PrivilegedIPC*/**`, Xcode project, `Configurations/**`, `Scripts/**`, `.github/**`, `docs/**`, `README.md`, `CONTRIBUTING.md`.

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

## Frozen design (2026-09-24)

User decisions (AskUserQuestion, 2026-09-24): **U1** Package.swift deps edit; **U2** helper unregister goes to M8; **U3** VPNRuntime "retry including permanent failures" API; reviewer B1 → ProfileStore manifest restore keeps the corrupt original; auditor B5 → VPNCore rejects U+2028/U+2029; **U4–U12** accepted as recommended (below); stale docs fixed on a separate branch now.

Source of each item is named. Where a report is paraphrased, the paraphrase is the lead's. Line anchors are pinned to `6493bd2`; re-derive before relying on them.

### D1 Composition (architect Q1; auditor B1, B2, B6; reviewer N8)
- `App/ZeoVPNBarApp/main.swift` unchanged. `ZeoVPNBarApplication` stays `public` with a no-arg `init()` that does NO I/O (keeps `CompositionSeamTests` off the real Application Support). It holds `@NSApplicationDelegateAdaptor(AppDelegate.self)`; the delegate owns `AppModel` and calls `model.start()` from `applicationDidFinishLaunching`.
- `struct AppDependencies { profileStore, credentialStore, helperLeaseService: any HelperLeaseService, helperStatusSource: any HelperStatusSource, adapters: EngineAdapterRegistry, clock, timeouts }`. `AppComposition.make(profileStorePaths:)` is `internal` (reached by `@testable`); `production()` passes `ProfileStorePaths.production`. No `public` injectable init (auditor B6).
- **ONE `CredentialStore` instance** shared by `RuntimeCoordinator` and every UI Forget/Remember/state read (auditor B1, executed: two instances let a staged remember re-save after a reported Forget). Test asserts identity.
- Production wiring: `CredentialStore()` (SystemKeychainBackend), `adapters: .none`, one `PrivilegedHelperClient` shared by runtime and helper status, whose transport is `#if ZEOVPN_LIVE_XPC` `LiveXPCTransport` `#else` a UI-owned `UnavailableHelperTransport` that always throws.
- **Fail closed (auditor B2, executed):** with no transport, every lease call must yield `.failed(.unavailable)` (never `.alreadyAbsent`/`.removed`), or startup cleanup erases the only record of a prior install's lease. Test calls `leaseCreate`, `leaseRemove`, `leaseRecover` on the production service and asserts `.failed(.unavailable)`.
- `AppModel` is `@MainActor @Observable`. The runtime observer (synchronous, inside the per-profile actor, `ProfileRuntime.swift:796-798`) ONLY yields into one `AsyncStream` (unbounded); one MainActor task drains it into `[ProfileID: ProfileRuntimeState]` (auditor N4, reviewer N8: no `Task {}` per event). Seed from `state(of:)` only for profiles with no event yet.
- `start()` order: `profileStore.load()`; then `resumeCleanup()` ONLY when `state == .ready && manifestState == .ready`, re-run after either recovery completes (reviewer N1, executed resurrection probe); then load profiles + `cleanupEntries()` + `leaseIntents()`; refresh helper status; register the unlock observer.
- Scenes: `MenuBarExtra(.menu)` with one status line per profile, the helper status line, "Open Zeo VPN Bar…", Quit. One `Window(id: "main")` with `NavigationSplitView`: sidebar (profiles + "Pending deletion" section), detail (editor, credentials, status/cleanup), helper banner. Store recovery replaces the window content. Open via `openWindow` + `NSApp.activate` (activation is a Manual UX check, fact-checker F7).

### D2 Package.swift (U1; architect Q2) — exactly these edits, nothing else
```
        .target(
            name: "ZeoVPNBarUI",
            dependencies: ["VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "HelperClient", "VPNRuntime"],
            path: "Sources/ZeoVPNBar"
        ),
        .testTarget(
            name: "ZeoVPNBarUITests",
            dependencies: ["ZeoVPNBarUI", "VPNCore", "PrivilegedIPC", "ProfileStore", "CredentialStore", "VPNRuntime"]
        ),
```
If a test genuinely needs another direct dependency, STOP and report; do not add it.

### D3 Helper status (architect Q3; fact-checker F2–F4; auditor B6; reviewer N6, N7)
- UI-owned closed `HelperStatus` with a pure `resolve(registration: HelperRegistrationObservation?, probe: HelperProbeOutcome?)`; both inputs are UI-owned enums. CI unit-tests every row of the table below.
- Live glue in `Sources/ZeoVPNBar/Helper/LiveHelperStatusSource.swift`, the WHOLE file under `#if ZEOVPN_LIVE_XPC` (converts `SMAppService.Status`, calls `register()` and `SMAppService.openSystemSettingsLoginItems()`, runs negotiate + health). **No `SMAppService`/`ServiceManagement` reference anywhere else in `Sources/ZeoVPNBar`** (unsigned bundle gate `Scripts/verify-app-bundle.sh:156-158`; PRD :144). `@unknown default` maps to `.unavailable` (privileged off). `.enabled` alone never enables privileged actions without a successful negotiate + health.
- `allowsPrivilegedActions == true` only for `.ready`. Profile editing is never gated on helper status. Refresh on start, on app activation, after register, and from "Check again"; no polling.

| Observation | Status | Actions |
|---|---|---|
| live lane not compiled | notIncludedInThisBuild | none; text: helper not part of this build, editing available, connecting not |
| `.notRegistered` | notInstalled | "Install helper…" (explanation, then register) |
| `.requiresApproval` (includes denial / toggled off, `SMAppService.h:244`) | approvalRequired | Open System Settings + Check Again (LH4 correction, 2026-10-07) |
| `.notFound` | notInstalled | Install Helper (LH3 correction, 2026-10-07: the host returns this before first registration) |
| `.enabled` + `helperUnavailableOrUntrusted` | unreachableOrUntrusted (ONE state, PRD :290) | Open System Settings + Check again |
| `.enabled` + `noCommonProtocolVersion` / `protocolVersionMismatch` | incompatible | Open System Settings (replacement is M8 / live lane) |
| `.enabled` + other protocol error; `@unknown` status | unavailable | Check again |
| health `.quiescing` | paused | none in M7 (unregister/resume is M8); text says privileged actions are paused |
| health `.active` | ready(activeLeaseCount) | none |

- Unregister, quiesce, `cancelUnregister` and the `beginUnregister` retry cap: **M8** (U2).

### D4 Development credential harness (U9; architect Q5; reviewer N11)
- Test-target only: `Tests/ZeoVPNBarUITests/Support/{FakeEngineAdapter, ScriptedHelperLeaseService, UIHarness}`. Fresh UI-side doubles of the M6 protocols, NOT copies of `Tests/VPNRuntimeTests` code. The fake declares `login-password` (password), `certificate-passphrase`, `private-key-passphrase` (passphrase), all `.allowed` (PRD :215).
- No development-build affordance, no fake in `Sources/**`. Manual UX bullet "Locked Keychain waits…" is automated-only until M8/M9.

### D5 Profile CRUD and validation (architect Q6; reviewer N10)
- `ProfileDraft` (raw strings, never normalized in place) + `ProfileDraftValidator` → `[ProfileField: FieldError]`, `ProfileField = .displayName | .endpointCount | .host(i) | .port(i) | .duplicate(i)`. Per row `VPNEndpoint(host:port:)`; non-integer port text → `.port(i)`; count 1...16; duplicate `j` = first row whose normalized `VPNEndpoint` equals an earlier row; name checked through `VPNProfile.init` with the validated endpoints, or a fixed neutral `vpn.example.com:443` probe endpoint if a row is invalid.
- **Differential test:** `validator.isValid == ((try? VPNProfile(...)) != nil)` over fixtures, each asserted exercised: 0/1/16/17 rows; `VPN.Example.com.` vs `vpn.example.com`; `2001:db8::1` vs `2001:0db8:0:0:0:0:0:1`; same host different ports; whitespace-only name; 81 graphemes; a control character; the 256-byte boundary; U+2028 (after D11.2). Fixture IPs only from 192.0.2.0/24 and 2001:db8::/32 (`Scripts/check-public-content.sh`).
- The draft survives until save succeeds. Store errors (`profileLimitExceeded`, `profileDeletionPending`, `recoveryRequired`, `ioFailure`, `writeVerificationFailed`) show at form level.
- Create uses `ProfileID()` only; no path accepts a caller ID. Edit/rename = `VPNProfile(id: existing.id, …)` + `upsert`. Rename/edit during an active attempt is allowed with "applies on next connect".
- Delete ONLY via `RuntimeCoordinator.deleteProfile(id:)`, after confirmation.

### D6 Deletion and cleanup status (auditor B3; reviewer N9; architect Q9)
- `deleteProfile` returning is NOT confirmation (auditor B3, executed: returns normally with `cleanupPending` and one manifest entry). Show "deleted" only when the ID is absent from `profileStore.cleanupEntries()`. Every cleanup entry is its own "Pending deletion" row (short ID + a name cached this session, if any) with per-step status, failure codes, and "Retry cleanup" (`retryCleanup`). Test: a Keychain delete failure leaves a visible pending row with no success text; a new `AppModel` over the same temp paths still shows it ("restart").
- Live profile in `cleanupPending(.leaseRelease)`: codes + "Retry cleanup".
- **D9 "Retry anyway"** is offered only when a step is `failed(retryable: false)`, behind an explicit confirmation; nothing else re-runs permanent failures. No "Dismiss".
- Constraint 4 (U5): do NOT show the attempt's failure cause next to `cleanupPending`.

### D7 Recovery (architect Q7; auditor B4, N3; reviewer B1, N2–N5; U6–U8, U11)
- **Profile store in recovery:** full recovery view (store blocks mutation). "Restore from backup" iff `report.backupAvailable`; after success "Remove retained corrupt copy" (same session only, U11: after relaunch the gap is routed to the ProfileStore owner, not fixed in M7). "Export diagnostic…" = NSSavePanel → `exportDiagnostic(to:)` only; the UI adds nothing to the report (auditor N3). Future version (`schemaMismatch(found: v)`, `v > VPNProfileContract.schemaVersion`): "created by a newer version; update the app", Export only, no Restore (U8). Discarding the corrupt primary without a restore (empty store) is NOT offered (U7).
- **Manifest in recovery:** banner with "Restore cleanup records" (D8) and "Discard" behind a destructive confirmation whose text says pending deletions and helper-lease records are lost (U6; reviewer N3, auditor B4). While in manifest recovery: block ALL profile create/edit/rename/delete and connect; label rows "may be pending deletion"; profile-store Restore also waits for manifest recovery (reviewer N2). Test: no `upsert` of an existing ID is reachable from the view model while the manifest is in recovery.

### D8 ProfileStore: manifest restore keeps the corrupt original (reviewer B1; user decision)
- `restoreManifestFromBackup()` must quarantine the corrupt `cleanup-manifest.json` by copy before installing the restored manifest, exactly as `restoreFromValidatedBackup` does for profiles (ProfileStore.swift :367-398), and retain it until explicit removal. Nothing else in ProfileStore changes (no diagnostic export for the manifest; no post-relaunch quarantine API — U11).
- Test: plant a corrupt manifest containing a sentinel, `load()`, `restoreManifestFromBackup()` → a file retaining the corrupt bytes byte-for-byte exists. Positive control: the test must red against the current code (reviewer's probe did: `corruptRetained=false`).
- Also correct the `discardCorruptManifest` doc comment ("low-risk" is false: it drops pending credential sweeps and all lease intents, reviewer N3).

### D9 VPNRuntime: retry including permanent failures (U3; architect Q9; reviewer B2)
- New public `RuntimeCoordinator.retryCleanup(profileID:includingPermanentFailures: Bool)` (or an equivalently named method; keep the existing `retryCleanup(profileID:)` behaviour unchanged). With `true`, the cleanup driver re-runs `failed(retryable: false)` steps once; they are idempotent recover/purge calls. Same actor serialization and deletion gate as `retryCleanup`; same `cleanupUnavailable(.manifestRecovery)` refusal.
- Tests: a permanently failed step is NOT re-run by `retryCleanup`/`resumeCleanup` (pin current behaviour) and IS re-run by the new call; success removes the entry; a still-failing step stays visible.

### D10 Credential UI (architect Q8; auditor N1, N2, N5; reviewer B4, N12; U4, U10, U12)
- Slots: `credentialSlots(profileID:)`. saved/absent/deletionPending/pendingReplacement: `CredentialStore.currentState` on the shared instance.
- Memory-only this attempt (U4): a UI record of each successful `submitCredential(remember: false)`, keyed (profile, attempt, slot), cleared when the observed `attemptID` changes or becomes nil.
- Prompt: `.waitingForAuthentication(_, .credentials(slots))` → one SecureField per slot; Remember defaults off, hidden for `.forbidden` slots.
- Locked Keychain: `.waitingForCredentialAccess` → "Waiting for Keychain" + "Try again" (`retryCredentialAccess`) + Cancel; NO secret fields in this state (test). Unlock hint (U10): the `com.apple.screenIsUnlocked` distributed notification triggers `retryCredentialAccess` only; it is a hint, never evidence (auditor N5).
- Persistence warning: `.connectedWithPersistenceWarning(slots:)` → "Retry save" (`retryCredentialPersistence`).
- Replace (U12): after `failed(.authenticationRejected)`, "Replace saved credential" = `connect(promptingFor:)` the slots whose state is `.saved`, with Remember pre-checked for those slots.
- Forget / Remember-off: "Forgetting…" until `forget` returns; show gone only on `CredentialDeletionOutcome.isConfirmedGone`, else deletionPending with the OSStatus and Retry. OSStatus -34018 → "Keychain access is not entitled in this build" (architect F8; wording corrected by A6 F-1).
- **Secret path (auditor N1):** SecureField binds view-local `@State var entry: String`, never a model property. One allowlisted helper `SecretEntry.take(&entry) -> SecretBytes`: `var b = Array(entry.utf8)`; `SecretBytes(copying: b)`; `memset_s` over `b`; `entry = ""`. Also clear on dismiss and `onDisappear`. No `.textContentType(.password)`. UI input cap 4 KiB for secrets. State best-effort only (PRD :235).

### D11 Rendering and hygiene (auditor B5, B6, N2; architect Q10, Q12)
1. One display sanitizer at the render boundary maps Zl/Zp and any Cc/Cf to U+FFFD (or a space); used for menu items, list rows, window titles, accessibility labels. Names render with `Text(verbatim:)` or the `String` overload, never an interpolated `LocalizedStringKey`.
2. **VPNCore (user decision):** `VPNProfile` display-name validation and `CredentialSlotDescriptor` label validation also reject U+2028 and U+2029. Test both, with a positive control (red against current code).
3. Errors render via exhaustive switches over `RuntimeError`, `ProfileStoreError`, `CredentialStoreError`, `CleanupFailure`; never `"\(error)"` or `localizedDescription` of `any Error`.
4. Source-scan tests over `Sources/ZeoVPNBar/**` fail on: `InMemoryCredentialBackend`, `InProcessTransport`, `#if DEBUG`, any `EngineAdapter` conformance; `SMAppService`/`ServiceManagement` outside `Helper/LiveHelperStatusSource.swift`; `print(`, `Logger`, `os_log`, `NSLog`, `String(decoding`, `UserDefaults`, `@AppStorage`; `cleanupSteps:`, `markCleanupStep`, `removeCleanupEntry`, `recordLeaseIntent`, `clearLeaseIntent`; `.utf8` outside `SecretEntry`. Each scan needs a positive control (planted token reds).
5. Production honesty (Q10): per-profile `ConnectControl` = `.notInstalled(backend) | .connect | .disconnect | .cancel | .unavailable(reason)`. Via `AppComposition.make(profileStorePaths: temp)`: every `VPNBackend.allCases` → `.notInstalled`; slots empty; no prompt model; a direct connect → `backendNotInstalled` with zero helper calls.
6. Sentinel scan: a deep `dump` of every view model after a full fake credential journey contains no sentinel secret.

### D12 Tests and gate
- "Focused UI tests" = Swift Testing `@MainActor` view-model tests (no app host) + a construction smoke test per top-level view. No snapshot testing, no ViewInspector, no third-party dependency. Bounded waits with `.timeLimit`.
- Gate before reporting done (repo root): `swift build`; `swift build -Xswiftc -DZEOVPN_LIVE_XPC` (compiles the live glue); `swift test`; `Scripts/build-unsigned-app.sh`; `Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`; `Scripts/check-public-content.sh`; `gitleaks git --staged --no-banner --redact` before each commit.
- Riskiest first (architect R1): compile the full `~Copyable SecretBytes` path from a MainActor model into `submitCredential` under Swift 6 strict concurrency in the first commit. Run the bundle scripts on the first commit (R2).

### Manual UX (stays manual, recorded for M9)
Window activation from the menu bar (fact-checker F7); unsigned app shows "not included in this build" and no Connect; SecureField undo / AutoFill behaviour (auditor below-bar); field error glance.

## Amendments

### A1 (2026-09-24, lead) — D8 manifest quarantine removal
- coder-m7 (report at `13f05c5`): "ProfileStore has no API that removes a manifest quarantine copy ... I plan to retain the copy indefinitely: no removal API, and the UI does not offer one."
- Ruling: retaining forever with no removal path does not meet PRD "Recover corrupt profile storage" ("retaining the corrupt original until the user explicitly removes it"). D8 therefore INCLUDES a same-session removal for the manifest quarantine copy that mirrors the profile path exactly (`pendingQuarantine` + `discardCorruptOriginal`, ProfileStore.swift :422-433): an in-memory handle set by `restoreManifestFromBackup`, one public removal method, `notInRecovery`-style refusal when there is nothing to remove. The UI offers "Remove retained corrupt copy" for the manifest in the same session, exactly as for profiles. After relaunch the copy has no API, same as profiles (U11: routed to the ProfileStore owner, not fixed in M7). Test: restore → copy exists → remove → copy gone; remove with nothing pending → refusal.

### A2 (2026-09-24, lead) — round-1 worklist at `13f05c5` (reviewer-m7, auditor-m7)
Land as follow-up commits (no amends). Items marked **before-close** must be done before the M7 final report; the rest may ride with the UI feature commits. Each item quotes the finding; "lead" is the lead's ruling.

- **R1-1 (before-close)** reviewer B1: "`git grep -n "transport:" 13f05c5 -- Tests/ZeoVPNBarUITests Sources/ZeoVPNBar` finds only AppComposition.swift:32 ... and :34. No test passes a transport." auditor: same, and "keep the B2 test on the default transport ... a recording transport would stop the test from exercising the production path." Lead: keep the parameter; USE it for the D11.5 "direct connect → `backendNotInstalled` with zero helper calls" test (a recording transport that counts frames). Keep `productionLeaseServiceFailsClosed` on the default transport.
- **R1-2 (before-close)** reviewer B2: "`AppModel.start()` doc says 'Loads the stores and resumes owed cleanup'. The body only runs `try await profileStore.load()`." Lead: make the comment true for the code as it stands now; implement the D1 start order in the cleanup/recovery commit and only then describe it.
- **R1-3 (before-close)** auditor N1 (mutation `.unknown → .ready(activeLeaseCount: 0)`: "6/6 still pass"); reviewer N3 (all nine rows match D3 by reading, none tested). Lead: one test per D3 row, plus `.enabled` with no probe → `.unavailable`, `@unknown` → `.unavailable`, and `allowsPrivilegedActions` true only for `.ready`. Show the auditor's mutation reds.
- **R1-4 (before-close)** auditor N2 (mutation `leaseRecover → .alreadyAbsent`: "6/6 still pass"); reviewer N7 (unreachable today). Lead: keep `UnavailableHelperLeaseService` as defence and test it directly: all three lease calls → `.failed(.unavailable)`.
- **R1-5 (before-close)** reviewer N1: mutation `SecretBytes(copying: [UInt8]())` in `SecretEntry.take` → "✔ ... passed". Lead: the fake compares INSIDE the borrow against the expected sentinel bytes and records one Bool per slot (never a copy); the mutation must red.
- **R1-6 (before-close)** auditor round-1 B1 note + reviewer N2: the `===` check holds by construction. Lead: when Forget lands, add the behavioural probe: stage remember=true through the runtime, Forget through the model, commit, assert `.absent`.
- **R1-7** reviewer N4: memory-only clearing untested. Lead: test that ending/replacing the attempt clears `memoryOnly`.
- **R1-8** auditor N3: no ordering test. Lead: a burst of state changes for one profile ends with the mirror equal to `coordinator.state(of:)`, and two interleaved profiles each end correct (architect R3).
- **R1-9** auditor N4: "`SecretEntry.take` does not enforce [the 4 KiB cap] ... only `enforceLimit` does ... nothing calls `enforceLimit`". Lead: enforce in `take` (refuse over the cap, with a UI message); drop per-Character trimming.
- **R1-10** reviewer N5: a nil submit (no matching prompt) gives no feedback. Lead: the view model surfaces a fixed message; the secret is still dropped (wiped).
- **R1-11** reviewer N6: in the live lane `LiveXPCTransport.init` calls `connection.resume()` at construction. Lead: build the transport lazily in `start()` so construction does no I/O in every lane.
- **R1-12** auditor below-bar: doc `SecretHandoff` "taken once, by the submitting task only"; comment on the production-graph test not to read credentials through `make(...)` (real Keychain).


### A3 (2026-09-24, lead) — round-1b worklist at `13f05c5..bef3c18` (auditor-m7, reviewer-m7) + user decision
Follow-up commits, no amends. **before-close** as in A2.

- **R1b-1 (before-close)** auditor B1: "`discardRetainedCorruptManifest` ... `POSIXFile.remove(quarantine); pendingManifestQuarantine = nil` ... `POSIXFile.remove` returns a Bool ... ignored. Executed: `chmod 0500` the store directory, then discard → `discardThrew=false after=[...corrupt...json] secondDiscardThrew=true`." Lead: on a failed unlink other than ENOENT, throw `ioFailure(code: errno)` and KEEP the handle. Apply the same fix to `discardCorruptOriginal`'s quarantine branch (same pattern, same file; in the D8/A1 widening); also its primary-file branch and `discardCorruptManifest` if cheap. Test a failed removal with a non-writable directory (restore 0700 in `defer`), with a positive control (red on bef3c18) (auditor N3).
- **R1b-2** auditor N2: D9's safety is the helper's cross-profile `conflict` refusal (LeaseCoordinator.swift:324-350), not the app's confirmation. Lead: the `retryCleanup(profileID:includingPermanentFailures:)` docstring says why a re-run is harmless and names that dependency.
- **R1b-3** reviewer N3: "the internal `= false` defaults on `ProfileCleanupDriver.drive` and `ProfileRuntime.driveDeletion` are never used ... Mutation: the driver default set to `true` keeps all 4 D9 tests green." Lead: remove both defaults (keep `finish`'s, which is pinned).
- **R1b-4 (before-close, UI)** reviewer N5: "for a live profile blocked by a `conflict` own-intent (`cleanupPending(.leaseRelease, retryable: false)`), the plain `retryCleanup` already re-runs `recoverOrphanedIntents` ... So the UI must still offer 'Retry cleanup' when `summary.retryable == false` for `.leaseRelease` scope." Lead: D6 amended accordingly: "Retry cleanup" is offered for `.leaseRelease` regardless of `retryable`; "Retry anyway" (the D9 flag) only for `.profileDeletion` entries with a `failed(retryable: false)` step. Test both.
- **R1b-5 (user decision 2026-09-24)** auditor N1 + reviewer N1: a store that was valid v1 but holds U+2028/U+2029 now loads as recovery `validationFailed(invalidDisplayName)`, and with a same-invalid backup and U7 the UI offers only Export. User: accept as a pre-release tightening and log it (PRD decision log row added by the lead). No code change. The recovery view's text for `validationFailed` must not claim a Restore exists when `backupAvailable == false`.
- **Routed, not M7** (reviewer N4): manifest quarantine gaps mirrored from the profile path (second restore overwrites the handle; `.oversize`/`.notRegularFile` branches untested) go with the U11 ProfileStore-owner follow-up.
- Informational (reviewer N2): the manifest-recovery refusal test is guarded downstream too; do not count it as a test of the explicit guard.

### A4 (2026-09-24, lead) — round-2 worklist at `46ac174` (auditor-m7; reviewer-m7 items appended when its report lands)
Follow-up commits, no amends. **before-close** as in A2.

- **R2-1 (before-close)** auditor N1: "Mutation MD: `var lastSubmitted: [UInt8] = []` on AppModel ... `lastSubmitted = secret.withUnsafeBytes { Array($0) }` → `✔ Test run with 44 tests in 8 suites passed`. Both `sentinelScan` and `sourceScan` stay green." Probe at 46ac174: "`reachesBackend=true stringHit=false byteSequenceHit=true`" (the in-memory Keychain double's storage is in the dump). Lead: the D11.6 dump searches for each sentinel as a String AND as its byte sequence (`dump` prints one `- <decimal>` line per byte); the byte search excludes the `dependencies` subtree (or dumps UI-owned properties only); add a source-scan rule for `withUnsafeBytes` outside `Credentials/SecretEntry.swift`; show MD red.
- **R2-2** auditor N2: "Mutation MS: `DisplayText.sanitize(profile.displayName)` → `profile.displayName` at MenuContentView.swift:52. Result: 44/44 green." Lead: a source-scan rule over `Views/**` failing on `displayName`, `.label` or `namesSeen` rendered without `DisplayText.sanitize(` on the same line; the editor's `TextField` binding (ProfileEditorView.swift:15) is the one allowlisted site. Positive control required.
- **R2-3** auditor N3: no scan rule for "no `.textContentType(`" or "`SecureField(text: $` binds only a `@State private var`". Lead: add both rules with positive controls.
- **R2-4** auditor N4: "`readStoreState` (AppModel.swift:160-166) ... assigns `storeStatus = .ready`, then suspends on `await profileStore.manifestState`. During that await, `profileEditingBlock` ... returns nil." Lead: read `manifestState` before publishing `.ready`, or start `manifestInRecovery` fail-closed (true) until read. No demonstration of harm today; fix because it is a gate opened before its input is read.
- **R2-5** auditor below-bar: `restoreProfilesFromBackup` sets `retainedProfilesCopy = true` even when the store kept no copy (`.missing` branch), so "Remove" later shows "Profile storage is not in recovery." Lead: set it only when a copy was actually retained.
- Status per auditor at 46ac174: A2 R1-3 LANDED (round-1 M3 now reds); A2 R1-4 NOT landed (round-1 M2 still green).
- **Reviewer-m7 round 2 at `46ac174` (appended 2026-09-24).** Deviations 1–4 ACCEPTED by the reviewer.
- **R2-6 (before-close)** reviewer B1: "Mutation R-a2: remove the guard [in `AppModel.resumeCleanupIfReady`] entirely. Result: 44/44 green ... `git grep -n "resumeCleanupIfReady" -- Tests` returns nothing." Ready-made test: seed A; `store.deleteProfile(id: a.id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])`; rewrite `profiles.json` and `profiles.backup.json` with the pre-delete catalog; corrupt `profiles.json` with `{`; build the harness; expect `.recovery`, `!manifestInRecovery`, `cleanupEntries() == [a.id]`; `restoreProfilesFromBackup()`; expect A absent. "Under R-a2: ... The deleted profile is resurrected." Lead: add it, plus the manifest half (corrupt manifest + live profile → no `resumeCleanup` refusal message, zero helper calls). Show R-a2 red.
- **R2-7** reviewer N1: "Mutation R-c (`rememberPresets[event.profileID] = nil` → `_ = 0`): 44/44 green." Lead: test replace → cancel → normal connect → every slot `remembersByDefault == false`.
- **R2-8** reviewer N2: "Mutation R-g (`backend: existing.backend` → `draft.backend`): 44/44 green." Lead: model-level test that edit keeps the stored backend.
- **R2-9** reviewer N3: "Mutation R-e (drop `.subtracting(pending)`): 44/44 green." Lead: test the lease-record note (live profile with intent and no attempt shows it; tombstoned profile's intent does not).
- **R2-10** reviewer N4: `isConfirmedGone`'s store/manifest checks untested (mutation R-h green). Lead: test them or state in the doc comment that they are defence in depth behind the earlier blocks.
- **R2-11** reviewer N5: "`storeMessage` is sticky ... one transient `cleanupEntries()` failure suppresses every later 'Deleted' notice." Lead: clear it at the start of `reloadLists()` (fails safe either way; fix the silence).
- **R2-12** reviewer N6: the display-name error text omits the 256-byte limit. Lead: add it.
- **R2-13** reviewer N7: recompute `fieldErrors` on `removeEndpoint`; remove unused UI test support (`ScriptedHelperLeaseService.failCreates`, `FakeEngineSession.stopCount`, `UIHarness.make(installEngine:)` false branch) unless a new test uses it.
- **R2-14** tester-m7 (read, not tested): a Connect during profile-store recovery would render "Profile storage is unavailable, so cleanup cannot run." Lead: the tester checks it at `ab2f54b`; if reachable, Connect must be blocked in recovery or get Connect-specific text.

### A5 (2026-09-24, lead) — round-3 worklist at `e6057c9` (reviewer-m7, auditor-m7)
Follow-up commits, no amends. Both items are before-close.

- **R3-1** reviewer B1: the R2-10 doc on `isConfirmedGone` says "deletion and retry are already refused before they run in either recovery state". Probe `reviewerR3ProbeRetryCleanupDuringProfileRecovery` (R2-6 fixture; store `.recovery`, manifest ready; `await h.model.retryCleanup(a.id)`; `restoreProfilesFromBackup()`): "`R3PROBE entriesBefore=1 entriesAfter=0 message=nil` ... `afterRestore resurrected=true`". Unreachable from any view today (every `retryCleanup` caller renders only when `storeStatus == .ready`), but the sentence is false and the model entry point resurrects. Lead: in `AppModel.retryCleanup` (and the retry-anyway entry point), `guard storeStatus == .ready, !manifestInRecovery` with a fixed message, so the model enforces what the doc says; add the probe as the test; show it red without the guard.
- **R3-2** auditor N1 + reviewer N1: R2-4's fail-closed start value is unpinned ("Mutation `var manifestInRecovery = true` → `false`: ✔ 60/60"). Lead: a test on an unstarted model (`UIHarness.make(start: false)` or equivalent): `profileEditingBlock != nil` and `connectControl(...) != .connect`; show the mutation red.
- Not required (reviewer N2, N3): per-action message scoping; `cleanupResumeMessage` staleness. Leave as is.

### A6 (2026-09-24, lead) — fact-checker-m7 claim sweep of `5dd33e6..e6057c9`
All before-close; they are FALSE statements. Follow-up commit(s), no amends. Fact-checker R1 (retry not refused in store recovery) is the same finding as A5 R3-1.

- **F-1** fact-checker R2: UIMessage.swift:61-62 "Keychain requires a signed build (status -34018)". "-34018 is `errSecMissingEntitlement` ... (SecBase.h:341). TN3137: 'macOS builds the list of data protection keychain access groups ... from its code signing entitlements ... authorized by a provisioning profile.' Resources/ZeoVPNBarApp.entitlements at e6057c9 is an empty `<dict/>`." Lead: the text must not promise that signing fixes it; use e.g. "Keychain access is not entitled in this build (status -34018)." Update CredentialTests.swift:188.
- **F-2** fact-checker R3: DisplayText.swift:3-5 "can never draw a second line or reorder the text around it" is false on "reorder" (strong RTL letters pass through; UAX #9 N1/W7; e.g. `PendingDeletion.title` = name + " (" + shortID + ")"). Lead: reword to what it does ("cannot insert a line break or an explicit direction control"); no behaviour change required in M7.
- **F-3** test names that claim more than they assert (T1–T4). Lead: for each, either add the missing assertion or rename to what it asserts: T1 HelperStatusTests.swift:64 (only `.requiresApproval` exercised; iterate the D3 non-ready statuses or rename); T2 :82 "check again" (call `performHelperAction(.checkAgain)` or rename); T3 CleanupTests.swift:103 (assert the lease-release failures are shown, and fix "no failure cause is shown" to mean the attempt's cause, per D6/U5); T4 ProfileEditingTests.swift:137 "applies on the next connect" (make the next connect and assert the session saw the edited profile, or rename).
- **F-4** ambiguous comments/names: A1 AppModel+Store.swift:288-289 (say "if the flag and the store disagree"); A2 HonestyAndHygieneTests.swift:195 "no ... manifest writes" (the rule bans cleanup-step and lease-intent writers; rename); A3 ScriptedHelperLeaseService.swift:6-7 "per-operation" (say per call kind).
- **F-5** fact-checker N1: CredentialTests.swift:105-107 `awaitState(waitingForCredentialAccess)` passes vacuously (already true before the call). Lead: assert something that could fail (e.g. the retry reached the store) or drop the wait.
- **Tester-m7 at `ab2f54b` (appended 2026-09-24)**, pinned as known issues on `feature/prd-1-m7-tester` (`a9330bf`, UIDefectProbeAcceptanceTests). Reproduce at your tip first; fix only if still present.
- **F-6 (before-close if it reproduces)** tester T1: after a failed "Remove retained corrupt copy" (store dir 0500) and a successful retry, "`(rig.model.storeMessage → .profileStore(ioFailure(code: 13))) == nil`" fails: the banner shows "A file operation failed (error 13)." next to "The damaged copy was removed." (both remove actions). Lead: a successful remove clears the stale failure (R2-11's `reloadLists` clearing may already cover it; confirm with a test).
- **F-7 (before-close)** tester T2: "Replace Saved Credential…" is shown whenever `replaceableSlots` is non-empty, but `replaceSavedCredential` returns silently when `connectControl != .connect`. Lead: show the button only when Connect is available (preferred; no dead control), else set a message. Test both states.
- tester R2-4 window probe ("red 19/20 at ab2f54b") is the fix landed in `ca5ff5c`; the tester re-checks it on the new tip.

### A7 (2026-09-24, lead) — integration and the last false line
- **I-1** Merge the tester's acceptance branch: `git merge --no-ff 78cf7e6` (feature/prd-1-m7-tester; lead-verified it contains `e5a9d86` and changes only `Tests/ZeoVPNBarUITests/Acceptance/**`, 16 files). Then run the FULL gate on the merged tree.
- **I-2** fact-checker-m7 at `e5a9d86`: ScriptedHelperLeaseService.swift:6-7 says the double "answers each call kind (create, remove, recover) from a settable reply". "Create is not settable: `leaseCreate` always returns `.created` ... only `replyToRemove`/`replyToRecover` exist (:24-31)." Lead: reword to "answers remove and recover from a settable reply; create always succeeds".
### Roster log
- coder-m7: dispatched at `5dd33e6`; first commit `13f05c5` (D2, D1 skeleton, R1 proof, 6 UI tests; full gate green, 397 tests).
- reviewer-m7: round 1 at `13f05c5`: 2 blocking (false doc comments), 7 non-blocking → A2. auditor-m7: round 1 at `13f05c5`: 0 blocking, 5 non-blocking → A2; round 1b dispatched on `13f05c5..bef3c18`.
- coder-m7: library commits `75e0f60` (D8), `4872bec` (D11.2), `dffc818` (D9), `bef3c18` (A1); 404 tests.
- reviewer-m7 round 1b at `13f05c5..bef3c18`: 0 blocking, 5 non-blocking → A3. auditor-m7 round 1b: 1 blocking (Low), 3 non-blocking → A3.
- tester-m7: dispatched at `13f05c5`; acceptance suite `0935558` (416 pass, 0 defects; F1–F6 mutation controls red).
- coder-m7: UI commit `46ac174` (442 tests; UI tests 6 → 44), reported as "complete". Lead probe at `46ac174`: A3 R1b-1 not landed (`POSIXFile.remove(quarantine)` result still ignored, ProfileStore.swift:384, :461) and R1b-3 not landed (`includingPermanentFailures: Bool = false` still in ProfileCleanupDriver/ProfileRuntime). Lead's edits to this brief and the PRD row still uncommitted.
- crossed: coder-m7 — A3 pointer (and the request to commit the lead's brief/PRD edits) — recovered by standalone re-send asking for per-item A2/A3 status.
- R1-1 ruling revised (lead, 2026-09-24): coder removed the `transport:` parameter at `46ac174` because D2 gives the test target no HelperClient dependency; the D11.5 zero-helper-calls test wraps the production `helperLeaseService` in a counting service instead. Accepted; `make(profileStorePaths:)` is exactly D1 again.
- auditor-m7 round 2 at `46ac174`: 0 blocking, 4 non-blocking + 1 below-bar → A4 (R2-1 before-close).
- coder-m7: A2/A3 follow-ups `7c4ce04` (library R1b-1..3 + lead's brief/PRD edits) and `ab2f54b` (UI worklist); 448 tests, UI 49. R1-11 deviation accepted (lead): the live transport is built lazily on first send (`LazyLiveTransport`), so construction does no I/O in any lane; the first send happens in `start()`.
- reviewer-m7 round 2 at `46ac174`: 1 blocking (untested resume gate, demonstrated resurrection), 7 non-blocking; coder's 8 controls confirmed → A4 R2-6..R2-13. tester-m7: `19236ba` at `bef3c18` (433 pass; R1b-1 pinned), pointed at `ab2f54b`.
- coder-m7: A4 auditor half (R2-1..R2-5) at `ca5ff5c`; 450 tests, UI 51. R2-5 added two read-only ProfileStore getters (`hasRetainedCorruptProfiles`, `hasRetainedCorruptManifest`) exposing the A1 handles: accepted by the lead as within the D8/A1 widening. Lead's earlier "R1b-1 not landed" probe was EARLY (taken at `46ac174`, before `7c4ce04`), not a coder miss.
- crossed: coder-m7 — A4 reviewer items R2-6..R2-14 (brief text is in `ca5ff5c`, but no R2-6 test: `git grep resumeCleanupIfReady ca5ff5c -- Tests` empty) — recovered by standalone re-send.
- coder-m7: A4 reviewer half R2-6..R2-14 at `e6057c9`; 459 tests, UI 60. (Lead's "not landed" re-send was STALE: probed at `ca5ff5c`, landed at `e6057c9`; also grepped for a symbol the tests reach only indirectly.)
- auditor-m7 round 3 at `46ac174..e6057c9`: 0 blocking, all prior findings closed and bound except R2-4 (unpinned) → A5 R3-2. Auditor closed.
- reviewer-m7 round 3 at `46ac174..e6057c9`: 1 blocking (R2-10 doc false for retry; resurrection via model retry, demonstrated) → A5 R3-1; scope invariant holds.
- fact-checker-m7 sweep of `5dd33e6..e6057c9`: 3 REFUTED (1 = R3-1), 4 over-claiming test names, 3 ambiguous → A6.
- tester-m7 at `ab2f54b` (merged `5902630`, tip `a9330bf`): 507 pass; PRD journeys end to end; 16 folds red; defects T1, T2 (+ R2-4 window, fixed later) → A6 F-6, F-7; Connect in store recovery unreachable (R2-14 closed).
- coder-m7: A5 at `c1c0070`, A6 F-1..F-5 at `5bb05b2` (461 tests, UI 62).
- crossed: coder-m7 — A6 F-6/F-7 (tester defects; brief text is in `5bb05b2` but `ProfileDetailView.swift:106` still shows Replace whenever `replaceableSlots` is non-empty) — recovered by standalone re-send.
- coder-m7: A6 F-6/F-7 at `e5a9d86` (463 tests, UI 64).
- tester-m7 final at `e5a9d86`: branch tip `78cf7e6` (522 pass, only M6 X2 known issue; T1/T2 pins flipped by self-report). Closed.
- fact-checker-m7 A6 confirmation at `e5a9d86`: all fixes VERIFIED (R3-1 mutation red, 3 issues); 1 new false line → A7 I-2. Closed.
