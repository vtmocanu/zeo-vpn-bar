# PRD #1 M9 design-wave reports (verbatim record)

Companion to `prd-1-m9.md`. Reports as received by the team lead on 2026-09-25; the brief's A1/A2 amendments are the decisions taken from them. Unit D's worklist is section 1 (Q1 items 1-24 plus the preserve list) and section 2 (Q2 and Q7).

## 1. fact-checker-m9 (read at `840295f`)

### Q1: false statements at 840295f (documenter worklist)

Root fact behind most items: the shipped app constructs the library stack. `ZeoVPNBarApp.swift:31` builds `AppModel(dependencies: AppComposition.production())`; `AppComposition.swift:32-42` constructs `PrivilegedHelperClient`, `ProfileStore(paths: .production)`, `CredentialStore()` (`CredentialStore.swift:54-55` defaults the backend to `SystemKeychainBackend()`); `AppModel.swift:109` constructs `RuntimeCoordinator`; `AppModel.swift:136-164` runs `profileStore.load()` and `coordinator.resumeCleanup()` (:182) at launch. Profile deletion from the UI drives the manifest cleanup and `credentialStore.purge` (`ProfileCleanupDriver.swift:44`), a real Keychain delete. What the app does NOT construct is `LeaseCoordinator` (helper-side, `Bootstrap.swift:52`, only under `ZEOVPN_LIVE_XPC`). Adapters are `.none` (`AppComposition.swift:39`).

1. README.md:13 "…but the shipped app does not construct or call any of them yet." REFUTED by the root fact. Replacement: the app builds ProfileStore, CredentialStore (real Keychain) and RuntimeCoordinator at launch; it has no engine adapter, so every profile shows "engine not installed", and every build reports the helper as not included.
2. README.md:38 "Profile persistence, Keychain-backed credential storage, and privileged-helper lease bookkeeping are implemented as library modules that the shipped app does not construct or call yet." REFUTED (root fact). Only helper-side `LeaseCoordinator` fits "not constructed".
3. README.md:38 and docs/architecture.md:5 "the test target defines three fake `EngineAdapter` conformances". REFUTED: 8 conformances across 3 test targets (VPNRuntimeTests 5: `Support/FakeEngineAdapter.swift:8`, `Acceptance/Support/AcceptanceDoubles.swift:175`, `PostStartWipeTests.swift:61`, `SlowStartProbeTests.swift:70`, `Acceptance/HygieneAcceptanceTests.swift:84`; IntegrationTests 1: `Support/IntegrationEngine.swift:9`; ZeoVPNBarUITests 2: `Support/FakeEngineAdapter.swift:7`, `Acceptance/AcceptanceRig.swift:113`). "None reaches a shipped build" is TRUE (none under `Sources/**`, guarded by `HygieneAcceptanceTests.swift:246`). Replacement: "test targets define fake `EngineAdapter` conformances; none is in `Sources/**`."
4. docs/usage.md:10 "The menu displays the application version, an explicit backend-not-installed message, and a Quit action." REFUTED by `MenuContentView.swift:12-42`: version; store-state line ("Loading profiles…", "Profile storage needs attention", "No profiles"); per-profile line "<name> · <backend> engine not installed" (:56); "N deletion(s) pending"; helper status line ("Helper: not included in this build" in every current build, `HelperStatus.swift:184`); "Open Zeo VPN Bar…" (main window); Quit (⌘Q). Icon is SF Symbol `network.badge.shield.half.filled` (`ZeoVPNBarApp.swift:14`); "shield icon" is acceptable.
5. docs/usage.md:14 "Connection controls, profile editing, and status reporting have no UI yet, so the menu stays static…" REFUTED: `MainWindowView.swift:32-100` (sidebar, New Profile, status banners); `ProfileEditorView.swift:15-49` (name, host/port rows, Add/Remove Endpoint, Save); `ProfileDetailView.swift` (Edit/Delete :33-34, Connect/Disconnect/Cancel control `ConnectControlView`, credential prompt with SecureField + Remember toggle :200-206, Forget, Replace Saved Credential, Retry Cleanup); `RecoveryViews.swift` (Restore from Backup, Export Diagnostic, Retry Cleanup / Retry Anyway). Connect is never offered at runtime: `ConnectControl.swift:35-36` returns `.notInstalled` whenever there is no adapter.
6. docs/usage.md:14 "…but the shipped app does not construct or call any of them yet". REFUTED (root fact).
7. docs/architecture.md:5 "These are library modules only: the shipped app constructs none of them." REFUTED (root fact); TRUE only for `LeaseCoordinator`.
8. docs/architecture.md:40 "…(`retryCleanup`)… (`resumeCleanup`)…, though the shipped app does not call either one yet." REFUTED: `AppModel.swift:182` (resumeCleanup at launch), `AppModel+Store.swift:219` (retryCleanup), `RecoveryViews.swift:74,81` (Retry Cleanup / Retry Anyway).
9. docs/architecture.md:44 "The shipped app does not construct or call `CredentialStore` yet, so none of this runs today." REFUTED: `AppComposition.swift:36`, `ProfileCleanupDriver.swift:44`. Replacement: the Keychain store is live; remember/read/replace/forget have UI, but no shipped engine declares credential slots, so only profile-deletion purge reaches the Keychain today.
10. docs/architecture.md:48 "The opt-in remember controls … are UI work that does not exist yet, since the application has no profile-editing UI." REFUTED: `ProfileEditorView.swift`, `ProfileDetailView.swift:204` (Remember toggle). The Touch ID half is TRUE (no biometric code).
11. docs/architecture.md:46 "The future settings UI must default Remember to off." STALE: implemented; `remember` initial value from `remembersByDefault`, false unless a replacement pre-checks it (`AppModel+Credentials.swift:114-115`). Keep as a stated rule with the replacement exception (2026-09-24 M7 decision).
12. docs/configuration.md:3 "…but the shipped app does not construct or call `ProfileStore` yet." REFUTED: `AppComposition.swift:35`, `AppModel.swift:154`. Production store lives under Application Support in `io.github.vtmocanu.zeo-vpn-bar` (`ProfileStorePaths.swift:17-27`).
13. docs/credentials.md:7 "…but the shipped app does not construct or call it yet, so none of it runs today." REFUTED (root fact).
14. docs/credentials.md:47 "…the shipped app does not call any of it yet." STALE: replacement UI exists (`ProfileDetailView.swift:102-107`: Retry Save, Replace Saved Credential), but no shipped engine can reach it.
15. docs/credentials.md:55 "…including `RuntimeCoordinator.resumeCleanup` for restart; the shipped app does not call any of it yet." REFUTED: `AppModel.swift:182` and the Delete flow (`ProfileDetailView.swift:45`).
16. CONTRIBUTING.md:34 "Run the complete quality gate below." REFUTED: the list at :43-53 omits `Scripts/check-noncopyable-secrets.sh` (test.yml:40), `Scripts/check-forged-removal-evidence.sh` (:53), `swift build --build-tests -Xswiftc -DZEOVPN_LIVE_XPC` (:64), `swift test --sanitize=thread` (:77). (R1)
17. Configurations/README.md:9 "…so only the manual `swift build -Xswiftc -DZEOVPN_LIVE_XPC` type-check gate compiles it…" REFUTED: CI job `live-xpc-build` (test.yml:55-64) and `Scripts/check-forged-removal-evidence.sh:50` compile it. (R1)
18. docs/troubleshooting.md:11 "Launch the canonical Development product from Terminal to see errors:" followed by `open …`. REFUTED on mechanism: `open` hands launch to LaunchServices and does not attach stdio; and the M8 ledger (PRD line 488) records a repository-wide ban on console/stdio/logging APIs, so the app emits nothing to see. Replacement: drop "to see errors", or state the app writes no logs.
19. CONTRIBUTING.md:55 "…requires implemented helper transport, an appropriately signed and notarized app…" STALE: transport implemented behind `ZEOVPN_LIVE_XPC` (`LiveXPCTransport.swift:12-17`). Use README.md:51's wording: "a build that defines `ZEOVPN_LIVE_XPC` for the package targets".
20. docs/usage.md:12, docs/troubleshooting.md:41, docs/architecture.md:5 "nonfunctional product skeleton" / "product skeleton". STALE: the helper binary is a no-op without the flag (`Bootstrap.swift:16-22`), but router, lease coordinator and journal exist. Replacement: "the helper binary exits immediately unless built with `ZEOVPN_LIVE_XPC`."
21. docs/prd-plan.md:49 "Status: Ready for implementation" for PRD #1. STALE. (Lead-owned file.)
22. docs/troubleshooting.md:45 "VPN connection management is not implemented yet." AMBIGUOUS: lifecycle code and Connect/Disconnect/Cancel UI exist; the ability to connect does not (no engine, `AppComposition.swift:39`). Rewrite: "no engine is installed".
23. docs/credentials.md:5 "It does not implement profile forms, … a remember-toggle UI, …" AMBIGUOUS: true of the CredentialStore module, false of the product (profile editor, Remember toggle exist). Same sentence: "resumed only by an explicit retry" is true of the library, not the app: the unlock notification auto-retries waiting profiles (`AppModel.swift:141-147`, `AppModel+Credentials.swift:189-196`).
24. SECURITY.md:5-10 "Security fixes are applied to the latest release only" with a "Latest release | Yes" table: no releases exist and the repo is private; README.md:6's release badge renders "no releases". A note, not a falsity.

### Q1: verified TRUE, preserve in the rewrite

- Development build is universal (`lipo -archs`: `x86_64 arm64`, app and helper) (README:22, installation.md:25).
- Helper at `Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper`; plist at `Contents/Library/LaunchDaemons/io.github.vtmocanu.zeo-vpn-bar.helper.plist` (installation.md:25).
- Development build is ad hoc: `codesign -dv` `flags=0x20002(adhoc,linker-signed)` on both (README:22, Configurations/README:3, troubleshooting:37; `Development.xcconfig:3-4`).
- Fake `InProcessTransport` compiles into Development but is never constructed (`PrivilegedIPCTransport.swift:30-38` `#if DEBUG`; symbols present; no reference in `Sources/ZeoVPNBar`).
- `ZEO_FAKE_HELPER_TRANSPORT` defined at `Development.xcconfig:5`, read by no Swift source.
- No xcconfig or pbxproj defines `ZEOVPN_LIVE_XPC`; Release defines no conditions; Integration defines only `ZEO_SIGNED_INTEGRATION` (`Integration.xcconfig:13`).
- Helper is a no-op without the flag (`Bootstrap.swift:17-22`).
- No engine is installed (`AppComposition.swift:39` `adapters: .none`).
- Keychain policy matches credentials.md:21-25 (`SystemKeychainBackend.swift:13-15,120-121`).
- Profile contract matches configuration.md:5-13 and README:38 (endpoints 1-16 `VPNProfile.swift:72`; extensions nil `:55`; LDH, <=253 bytes, labels 1-63, lowercased `VPNEndpoint.swift:50-65`; IP literals via inet_pton/ntop `:83-106`).
- Signed scheme does not attach LLDB (`ZeoVPNBar-SignedIntegration.xcscheme:28,34`).
- `verify-signed-artifacts.sh:93` delegates to `verify-app-bundle.sh --signed <team>`; `verify-app-bundle.sh:71` compiles requirements with `csreq -r … -t`.
- Daemon plist rejects `ProgramArguments` and `EnvironmentVariables` (`verify-app-bundle.sh:149-153`).
- Both signed lanes blocked: `security find-identity -v -p codesigning` "0 valid identities found" on 2026-09-25 (refresh the 2026-09-18 date in Configurations/README:9).
- Swift 6 / macOS 14: `Package.swift:1` tools 6.0, `:8` `.macOS(.v14)`; `Base.xcconfig:3,6` deployment 14.0, `SWIFT_VERSION = 6.0`.

### Q8: clean-checkout reproduction

Detached throwaway at 840295f, no ignored files. Xcode 26.5 (17F42), Swift 6.3.2, macOS 26.7 arm64. All exit 0: `swift build` (53s); `swift test` (628 tests in 55 suites, 1 known issue, 82s); `Scripts/build-unsigned-app.sh` (61s); `Scripts/test-bundle-verifier.sh DerivedData/…/ZeoVPNBar.app` (3s); `Scripts/verify-app-bundle.sh …` (1s); `Scripts/verify-integration-build-settings.sh` (53s); `Scripts/test-signed-artifact-verifier.sh` (2s); `Scripts/check-public-content.sh` (2s); `Scripts/check-noncopyable-secrets.sh` (84s); `Scripts/check-forged-removal-evidence.sh` (62s); `swift build --build-tests -Xswiftc -DZEOVPN_LIVE_XPC` (65s). Tree clean afterwards. `swift test --sanitize=thread` not run (~2 min).

- Q8a: `git clone https://github.com/vtmocanu/zeo-vpn-bar.git` fails without GitHub auth while the repo is private; with auth it yields `origin/main`, which may lag local work. Not stated in docs.
- Q8b: `gitleaks` is a gate step with no install or version guidance (8.30.1 here).
- Q8c: "Xcode with Swift 6 or newer" floor UNVERIFIABLE: only Xcode 26.5 / Swift 6.3.2 exercised; CI uses `macos-latest`.
- Q8d: no dependence on `LocalSigning.xcconfig` or pre-existing DerivedData (`build-unsigned-app.sh:13-16`).
- Q8e: Configurations/README:13-25 signed sequence not reproducible (0 identities).

## 2. reviewer-m9 (read at `840295f`)

### Measured facts

- F1 (`strings -a` per slice, controls present): Development app has `InProcessTransport`, no `FakeEngineAdapter`, `InMemoryCredentialBackend`, `LazyLiveTransport`. Release app has none of the four; `verify-app-bundle.sh` passes on Release.
- F2: an ad hoc linker-signed probe with the SystemKeychainBackend query shape got -25300 on copy and -34018 (missing entitlement) on delete; `deleteAll(forProfile:)` maps itemNotFound to 0. In the unsigned build a deletion's credential sweep completes and nothing can ever be saved.
- F3: `AppComposition.swift` `adapters: .none,`; `ConnectControl.swift` checks the adapter before the helper gate, so the helper gate on Connect is unobservable in every current build.
- F4: without `ZEOVPN_LIVE_XPC` the only helper status is "not included" (`AppComposition.swift` `HelperNotIncludedSource()`; `HelperStatus.swift` `.notIncludedInThisBuild`, no actions).

### Q7: Manual UX, five PRD bullets

1. Field-specific validation: RUNNABLE unsigned. Open "Open Zeo VPN Bar…", New Profile. Empty Name, host `https://vpn.example.com`, port `0`, a second endpoint duplicating the first; Save. Expected: sheet stays open, typed values kept, per-field errors "Enter a name of 1 to 80 characters…", "Enter a hostname or an IP address, without a scheme, port, or path.", "Enter a port from 1 to 65535.", "This endpoint repeats an earlier one." (`ProfileDraft.swift` `ProfileFieldError.text`; `ProfileEditor.swift`). Remove all endpoints, Save: "Add between 1 and 16 endpoints." Fix and Save: sheet closes; profile in sidebar and menu.
2. Helper denied/missing/disabled/incompatible: proxy only unsigned. Menu "Helper: not included in this build"; banner "The privileged helper is not part of this build. Profile editing is available; connecting is not."; no helper buttons; New Profile and Edit work. The named states and their actions need a live-flag build (live daemon lane); the "privileged controls disabled" half is masked by F3 even there. Automated coverage: Tests/ZeoVPNBarUITests helper-status oracle and action-table tests.
3. Locked Keychain waits: NOT RUNNABLE in any current build (F3, F2). Automated-only: "a locked Keychain waits with no secret fields; the unlock hint retries, a still-locked Keychain waits again, and no saved value is replaced" (ZeoVPNBarUITests/Acceptance/CredentialJourneyAcceptanceTests). Revisit in the first engine PRD.
4. Failed cleanup visible and retryable after restart: lease half RUNNABLE unsigned with a planted store. Create profile A, quit. In `~/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar/` write `cleanup-manifest.json` as `{"schemaVersion":2,"entries":[],"leaseIntents":[{"profileID":"<A's id from profiles.json>","operationID":"<fresh uuid>"}]}` (keys: `CleanupManifest.swift` `rootKeys`/`leaseIntentKeys`); relaunch. Expected: A's detail shows a lease cleanup section with "Retry Cleanup" (`ProfileDetailView.swift` `LeaseCleanupSection`); pressing it leaves the section (unsigned transport fails `.unavailable`, retryable). Delete A: "Pending deletion" row (`MainWindowView.swift`) persists across quit/relaunch with Retry Cleanup (`RecoveryViews.swift`). Credential half NOT RUNNABLE (F2, F3); automated-only.
5. No active fake Connect action: RUNNABLE, on a Release build (Development embeds InProcessTransport, F1). Menu per profile: "<Name> · OpenConnect engine not installed" (or OpenVPN), no "Connect <Name>" (`MenuContentView.swift` `.notInstalled`). Detail: "The OpenConnect engine is not installed in this build, so this profile cannot connect." Bundle: `verify-app-bundle.sh` passes; per-slice `strings` shows `FakeEngineAdapter` and `InMemoryCredentialBackend` absent. No checked-in script builds Release (`build-unsigned-app.sh` hard-codes Development); the checklist carries the Release `xcodebuild` line.

### Q2: checklists, shape and location

- CI checklist in `CONTRIBUTING.md` "Quality gate" as a 3-column table: command | CI job | PRD "Required in CI" bullet or ledger row. Mark local-only lines.
- Signed local checklist in a new `docs/` page (e.g. `docs/signed-verification.md`) with three sections: Apple Development fixture (PRD bullets plus record fields: date, macOS, build identity, identity class, flags, entitlements, sanitized artifact); live daemon lane (PRD bullets plus record fields); Manual UX (the Q7 table with a lane column).
- `Configurations/README.md` keeps configuration mechanics only (conditions, LocalSigning, signed build commands) and links the new page; its line-7 lane-scope paragraph duplicates.
- Pass/blocked status is not copied; link the PRD "M8 lane ledger".
- CI mapping (job/step names from test.yml): SwiftPM build and unit tests → `swiftpm` (`swift build`/`swift test`), plus `thread-sanitizer` and `live-xpc-build`. Xcode app and helper build → `xcode-bundle` "Build unsigned universal app". Bundle/plist inspection → "Verify app bundle", "Test bundle requirement controls". Profile fixtures, Keychain through the fake, helper lease harness, runtime concurrency → `swift test` (ProfileStoreTests, CredentialStoreTests, ZeoVPNHelperCoreTests, IntegrationTests, VPNRuntimeTests) plus TSan. XPC, requirement grammar, forbidden entitlements → `swift test` plus "Verify Integration build settings", "Test signed verifier entitlement controls". Secret sentinel scan → `swift test` (IntegrationTests SecretSentinelTests), `move-only-secrets`, `forged-removal-evidence`. Repository secret scan → the new gitleaks job (unit C). `check-public-content.sh` maps to the M9 hygiene criterion, not a "Required in CI" bullet.
- Live-lane mechanism gaps: no configuration defines `ZEOVPN_LIVE_XPC` for package targets (xcconfig conditions do not reach SwiftPM package targets, M6 decision row); no non-daemon XPC fixture exists. Mark these "not runnable: <missing mechanism>", not only "blocked".

### Other items for the docs

- Recorded residuals (PRD M8 ledger) and M7 defaults are documented limitations: a second app instance is not prevented; removing a retained corrupt copy works only in the same session; etc.
- The two decision-log items that "release notes must state" (a v2 manifest read as corrupt by older builds; the U+2028/U+2029 compatibility break) go to `CHANGELOG.md` `[Unreleased]`.
- `Configurations/README.md:3` remains true.
