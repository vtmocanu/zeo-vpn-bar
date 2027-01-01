# PRD #1: Secure Application Foundation

- **Issue:** [#1](https://github.com/vtmocanu/zeo-vpn-bar/issues/1)
- **Priority:** High
- **Status:** In Progress (M1 through M3, M6 and M7 complete; M4, M5, M8 and M9 complete in their CI and documentation scope. 2026-10-07: the local live helper lane ran for the first time on an Apple Development signed build: registration, approval, launch, trusted app-helper round trip and one live tunnel passed; see "Live helper lane results". 2026-10-15: concurrent profiles from the signed app and sequential independent teardown passed; the later provisioned combined build has user-reported save/relaunch retrieval/Forget acceptance for one GlobalProtect login credential, not the full credential matrix (see the linked evidence below). 2026-11-20 and 2026-11-27: in an Apple Development signed route-slice build, the installed helper was killed with one IPv4 tunnel up, and its restart left no route, interface, runner or lease; see [the results](../docs/live-helper-verification.md#route-slice-live-result-2026-11-20). 2026-12-31: the matrix was compared with the recorded runs, see "Live daemon matrix". Still open: its unticked lines, a dedicated test account, a notarized app, and macOS 15, the oldest supported version). The remaining live checks are tracked in [#149](https://github.com/vtmocanu/zeo-vpn-bar/issues/149), a condition of the first release. Issue #1 is closed; the requirements below still hold.
- **Target:** Foundation release after 0.0.1

## Summary

Build the secure application foundation that later OpenConnect, OpenVPN, routing, DNS, and product-UX work can depend on. This PRD establishes the production app and helper build, a deliberately small stable profile envelope, versioned persistence, Keychain credential lifecycle, an authenticated privileged-helper boundary, and independent per-profile runtime coordination. It deliberately does not establish real VPN tunnels.

## Problem

The repository is currently a SwiftUI menu bar scaffold with a small domain model. Adding VPN commands directly to the UI would couple secrets, root privileges, process management, and mutable network state in ways that are difficult to test and unsafe to extend.

The foundation must support future concurrent profiles and two separate engine families without giving the root helper arbitrary command execution, storing credentials in configuration, keying state by mutable names, or allowing one profile to clean up another profile's resources.

## Decisions fixed by this PRD

| Decision | Choice |
|---|---|
| Minimum OS | macOS 15 or newer (macOS 14 until 2026-12-31) |
| CPU architectures | Apple Silicon and Intel (`arm64` and `x86_64`) for foundation-owned binaries |
| Production build | Committed Xcode app and launch-daemon targets assemble and sign products; SwiftPM modules remain the reusable-logic and unit-test path |
| Public identifiers | App `io.github.vtmocanu.zeo-vpn-bar`; helper, launchd label, Mach service, and plist stem `io.github.vtmocanu.zeo-vpn-bar.helper`; Keychain service `io.github.vtmocanu.zeo-vpn-bar.credentials` |
| Helper bundle layout | Executable at `Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper`; plist at `Contents/Library/LaunchDaemons/io.github.vtmocanu.zeo-vpn-bar.helper.plist` using relative `BundleProgram` |
| Stable profile fields | Schema version, UUID, display name, backend discriminator, and ordered normalized endpoint candidates |
| Endpoint DNS input | ASCII LDH hostnames only, including pre-encoded `xn--` labels treated as opaque LDH text; Unicode-to-IDNA conversion and A-label semantic validation are deferred |
| Future profile fields | Backend and network-policy payloads live behind separately versioned extension points owned by later PRDs |
| Credential fields | Engine adapters declare generic credential-slot descriptors at runtime; slots are not persisted in the stable profile envelope |
| Unsupported future schema | Reject without modifying the original file; return a recoverable upgrade-required error |
| XPC wire | Bounded `Data` containing strict UTF-8 JSON; immutable `wireEnvelopeVersion = 1` is separate from negotiated operation-protocol versions; no redundant payload-length field |
| XPC peer trust | Public bilateral code-signing requirements installed before activation on `NSXPCListener` and `NSXPCConnection`; no private audit-token, KVC, or PID-to-code lookup |
| Keychain accessibility | Data Protection Keychain, device-local, non-synchronizing, available only while unlocked |
| Signing availability | Unsigned/ad hoc builds support app development only; M4 owns the fake transport; Apple Development can validate a non-daemon fixture but live daemon registration remains blocked until M4 exists and an appropriately signed and notarized app, administrator approval, and a dedicated test account are available |
| Telemetry | None; adding telemetry requires a separate explicit decision |
| Fake engine | Tests and explicit development builds only; never presented as working VPN functionality in production builds |

## Decision log

| Date | Decision | Rationale | Impact | Owner |
|---|---|---|---|---|
| 2026-09-18 | Accept ASCII LDH hostnames, including pre-encoded `xn--` labels as opaque text, in M1 | Avoid an unpinned IDNA implementation or new dependency in the stable foundation contract | Unicode-to-IDNA conversion and semantic A-label validation move to a later explicit feature; endpoint fixtures freeze ASCII behavior | User |
| 2026-09-18 | Use the `io.github.vtmocanu.zeo-vpn-bar` identifier namespace | It is neutral, public, and tied to repository ownership | Fixes app/helper IDs, Mach service, plist stem, and Keychain service | User |
| 2026-09-18 | Defer the live signed lane | No signing identity is installed, a dedicated test account is not confirmed, M4 transport is absent, and the LaunchDaemon-containing app is not appropriately signed and notarized | M1 builds unsigned; Apple Development is limited to a future non-daemon fixture; M4, M5, and M9 live acceptance stays blocked rather than weakened | User |
| 2026-09-18 | Separate the Apple Development fixture from live daemon acceptance | The local SDK requires code signing for `SMAppService` and notarization for apps containing LaunchDaemons | The fixture validates requirements, flags, entitlements, and non-daemon XPC; live acceptance additionally requires implemented transport, appropriate signing and notarization, administrator approval, and the dedicated account | M1 validation |
| 2026-09-18 | Use public bilateral XPC code-signing requirement APIs | They are available at the macOS 14 floor and reject peers without private audit-token access | Replaces stale audit-token/manual-SecCode design; both requirements are installed before activation | M1 design review |
| 2026-09-18 | Separate immutable wire envelope v1 from negotiated operation protocol versions and omit payload length | Peers must parse negotiation before selecting a semantic protocol, and `Data.count` is authoritative | Changes fixed envelope keys, fixtures, error correlation, and version-skew tests | M1 design review |
| 2026-09-18 | Give M4 one shared `PrivilegedIPCCodec` target | One parser must be shared by client and helper while M1 freezes only contracts | Adds explicit target/test ownership without duplicating codec behavior | M1 design review |
| 2026-09-18 | Make unregister a durable quiesce flow and make create replay state-idempotent | New leases must stop before cleanup; verifier-only capability storage cannot replay a lost secret | Adds lifecycle operations, partial/retry states, and lost-create recovery semantics | M1 design review |
| 2026-09-20 | Freeze the M4 wire transport-vs-semantic boundary as an atomic-header decode: a malformed or out-of-`UInt16` envelope-header field (e.g. `protocolVersion`, non-object `payload`) returns transport `unsupportedWireEnvelope` (code 2) even when a valid `requestID` was parsed | The header decodes atomically into `PrivilegedIPCEnvelopeHeader` (its `protocolVersion` is `UInt16`), so a bad header field cannot be salvaged into a semantic reply; reviewer and fact-checker judged this faithful to the wire-error rules in "XPC contract and peer trust" | No behaviour change; reconciled the rationale comment in `WireEnvelopeCodec`; fixes the interpretation for future clients and protocol-version work | User + M4 review |
| 2026-09-20 | M4/M5 helper seam: M4 implements `negotiate` and `health` handlers natively and routes the six lease and lifecycle operations through a `PrivilegedOperationCoordinating` seam that returns `internalFailure` when no coordinator is installed | Keeps all untrusted-byte parsing and bounds-checking in M4 while deferring lease, journal, and recovery behaviour to M5; the seam receives an already-parsed bounded payload tree plus the negotiated version, never raw bytes | M5 implements the coordinator only; the full v1 codec (all eight operations) already ships in M4; M5 must not re-parse wire bytes | M4 design |
| 2026-09-20 | M3 CredentialStore is built on a `CredentialBackend` protocol with separate add and update operations (no upsert); the production `SystemKeychainBackend` is CI-excluded and a public `InMemoryCredentialBackend` fake drives all CI tests | A protocol boundary keeps the update-in-place and never-delete-and-re-add invariant explicit and testable without the real Keychain (which hangs or prompts headless); the fake is public so M6 can reuse it | M6 runtime coordination can inject `InMemoryCredentialBackend`; real-Keychain verification stays a local-only lane | M3 design |
| 2026-09-20 | Defer adding `VPNCore` as a direct `Package.swift` dependency of the `PrivilegedIPCCodec` target | `PrivilegedIPCCodec` needs `ProfileID` (VPNCore) and reaches it transitively today; `Package.swift` is frozen for M2 through M4 and must not be edited without coordination; it builds clean on the current toolchain | A later milestone allowed to edit `Package.swift` should add the direct dependency to remove latent fragility under a stricter future toolchain | M4 review |
| 2026-09-20 | Wire a diff-scoped `gitleaks` scan into CI before the repository is made public | `gitleaks` runs local-only and as a pre-commit hook per repo policy; no CI secret or dependency scan exists; the repository is slated to go public | Adds a CI hardening task tied to M9 public-readiness; no external SwiftPM dependencies exist today, so no dependency-scanner slot is needed yet | User + M4 audit |
| 2026-09-24 | Keep lease capability verifiers in helper memory only | PRD "Foundation helper operations" forbids verifiers in journals; a separate verifier file would be a second secret-bearing artifact needing its own leak scan | After a helper restart every existing capability returns `notFound` and the app cleans up through `lease.recover`; `health` exposes no restart identity, so M6 must treat `notFound` as "try recover" | User |
| 2026-09-24 | Fix the helper's compiled-in root at `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper/` (0700, root) holding `journal.json` and `leases/` | `/private/var/run` is group-writable on the host and its boot-time clearing is undocumented; one persistent root is one verification surface | All helper file operations are descriptor-relative and no-follow; a root or `leases/` that fails owner/mode checks puts the helper in fail-closed degraded mode without repair; the distribution PRD's uninstall must remove this path | User + M5 design |
| 2026-09-24 | Gate service unregistration in M5 and remove the ungated `HelperRegistration.unregister()` | The PRD requires a complete begin-unregister result and zero remaining leases before `SMAppService.unregister()`; the M4 wrapper called it unconditionally | M5 edited `Sources/HelperClient/LiveXPCTransport.swift`; the only public path requires `permitsServiceUnregistration` (complete, zero leases, quiescing); an error is resolved by re-reading service status (`.notRegistered` is success), not by error codes, which vary across macOS versions | User + M5 review |
| 2026-09-24 | A corrupt, future-version, or unverifiable journal is recovered manually only | Matches the ProfileStore rule of never rewriting data the app cannot read | Degraded helper reports quiescing, refuses every lease operation and cancel, keeps the journal byte-identical, and never reports `complete` unregister unless `leases/` is verifiably empty | User |
| 2026-09-24 | Count cleanup-pending leases in `activeLeaseCount` and in the 128-lease capacity | The zero-remaining-leases unregister gate and the 128-entry unregister result both need every tracked lease | Create at capacity returns non-retryable `conflict` | M5 design |
| 2026-09-24 | Map lease mismatches and reuse to fixed codes | Remove must stay idempotent while rejecting mismatched tuples; the signed app is inside the trusted computing base | Query mismatch returns `notFound`; remove of a live lease with a wrong tuple returns `notFound`, of an unknown lease `alreadyAbsent`; a reused create-operation ID after removal or recovery returns `conflict` (IDs retained in a 1,024-entry journal FIFO); single-lease ownership mismatch returns `conflict` | M5 design |
| 2026-09-24 | M5's scope includes lease-specific helper-client files | The M5 milestone row names them; the 2026-09-20 "M5 implements the coordinator only" entry predates that detail | Typed client wrappers and the unregister gate live in `Sources/HelperClient/**` | M5 design |
| 2026-09-24 | `ZEOVPN_LIVE_XPC` is defined in no build configuration | Found during M5 design review | The live listener and transport compile only under the manual `swift build -Xswiftc -DZEOVPN_LIVE_XPC` gate, which M5 added to its quality gate; enabling the live lane must define the condition and confirm it reaches the SwiftPM package targets | M5 review |
| 2026-09-24 | Persist lease create-operation IDs for live profiles in a ProfileStore lease-intent ledger | The cleanup manifest could only be written by `deleteProfile`, so an app crash between `lease.create` and removal orphaned the lease and consumed the helper's 128-lease capacity | Cleanup manifest schema v2 adds `leaseIntents` (`{profileID, operationID}`, at most 128, v1 migrates in memory, future versions rejected byte-identical); the runtime records the intent before every create try, clears it only after the helper confirms the operation gone, and recovers outstanding intents at startup; `upsert` refuses a tombstoned profile ID; M6 scope widened into `Sources/ProfileStore/**` | User |
| 2026-09-24 | Edit `Package.swift` dependencies only for M6 and test the runtime against a scripted helper stub | The runtime and its tests reached `PrivilegedIPC` and other modules only transitively; the PRD requires coordination before any `Package.swift` edit | `VPNRuntime += PrivilegedIPC`; `VPNRuntimeTests` gains direct dependencies on its imports; the deferred `PrivilegedIPCCodec += VPNCore` edge is added; the runtime talks to the helper through a runtime-owned `HelperLeaseService`; an end-to-end runtime test against the real `LeaseCoordinator` moves to M8 | User |
| 2026-09-24 | Keep the fake engine adapter in the test target only | Xcode configuration compilation conditions do not reach SwiftPM package targets (Development passes only `-DDEBUG` to them), and the ungated public `InMemoryCredentialBackend` ships in the Release app today | No fake exists in `Sources/**`; production uses an empty adapter registry and reports `backendNotInstalled` before any credential or helper call; how the Apple Development fixture runs two fake lifecycles in a signed build is open for M8/M9; gating or moving `InMemoryCredentialBackend` is an M8/M9 task | User + M6 audit |
| 2026-09-24 | Move helper unregister orchestration out of M6 | The M6 row does not list it; the M5 brief had assigned it to M6 | M7/M8 own quiesce, retry, and unregister, with a cap on `beginUnregister` retries because `internalFailure` is always flagged retryable | User |
| 2026-09-24 | Before recording a new lease intent, recover the profile's own outstanding intents | With an unavailable or quiescing helper, each failed connect left one intent in the shared 128-entry ledger, so one failing profile could deny every other profile a lease (PRD "Runtime coordination") | A profile holds at most two intents; if its own recover does not confirm them gone the attempt fails without recording a new intent and reports `cleanupPending(.leaseRelease)`; a permanently failed own recover blocks that profile until M7 provides a user action | User + M6 review |
| 2026-09-24 | M6 runtime defaults | Recommended by the M6 design wave | Connect timeout 60 s and disconnect 15 s (anything under 1 s clamps), no timeout while waiting for the user or the Keychain; the app calls `retryCredentialAccess` on Keychain unlock (no polling); a persistence-warning candidate is discarded on disconnect; a non-retryable cleanup failure stays visible with no dismiss action in M6; authentication rejection ends the attempt and the replacement applies to the next attempt; nothing retries automatically | User |
| 2026-09-24 | Constraints handed to later milestones by M6 review | Found during M6 review rounds 1–3 | M7: while the manifest is in recovery no path may re-add or reuse a profile ID; read memory-only credential status from the runtime; provide a user action for a permanently failed cleanup step or own-intent recover; decide whether `cleanupPending` also shows the attempt's failure cause. Engine PRDs: `stop()` must unblock an in-flight `start()` (a hung start keeps secrets resident), and no routing lease is released before the engine process is confirmed gone. M8: a `--sanitize=thread` CI lane with the lock-free slow-start probe; late create replies rely on the helper's 1,024-entry tombstone FIFO. Release notes: an older build reads a v2 cleanup manifest as corrupt | M6 review |
| 2026-09-24 | M7 scope: dependency-only `Package.swift` edit plus three narrow edits outside `Sources/ZeoVPNBar/**` | The UI names `HelperClient` and `PrivilegedIPC` types and must not rely on transitive imports; M6 constraint 3 has no runtime mechanism; manifest restore overwrote the corrupt original (PRD "Recover corrupt profile storage"); display names accepted U+2028/U+2029, which render as a forged second menu row | `ZeoVPNBarUI += PrivilegedIPC, HelperClient`, `ZeoVPNBarUITests` gains direct dependencies (the frozen target map row for `ZeoVPNBarUI` is superseded); VPNRuntime gains an explicit user-triggered retry that re-runs permanently failed cleanup steps (no dismiss action); `restoreManifestFromBackup` quarantines the corrupt manifest by copy; VPNCore rejects U+2028/U+2029 in display names and slot labels | User |
| 2026-09-24 | Move helper unregister orchestration from M7 to M8 | `ZEOVPN_LIVE_XPC` is defined in no configuration, so no build can register or unregister the daemon; in M7 the flow could run only against stubs | M8 owns quiesce, `beginUnregister` with a retry cap, `cancelUnregister`, and gated `SMAppService` unregister; M7 helper status shows a paused helper without resume or removal actions | User |
| 2026-09-24 | M7 UI defaults | Recommended by the M7 design wave | Every current build shows "helper not included in this build"; the credential harness is test-only, so the locked-Keychain Manual UX check is automated-only until M8/M9; memory-only credential status is tracked by the UI per attempt; `cleanupPending` does not show the attempt's failure cause; manifest discard is offered behind a destructive confirmation; a corrupt store is never replaced by an empty one from the UI; a future-version store offers export only; removing a retained corrupt copy works only in the same session (the post-relaunch gap goes to the ProfileStore owner); Keychain unlock uses a manual retry plus a best-effort unlock notification treated only as a hint; "Replace saved credential" pre-checks Remember for the replaced slots | User |
| 2026-09-24 | Accept that rejecting U+2028/U+2029 in display names is a compatibility break inside schema v1 | Found by M7 review: a store that was valid under v1 and holds such a name now loads in recovery as `validationFailed(invalidDisplayName)`; if the backup holds it too, the UI offers only diagnostic export (no empty-store reset, per the M7 defaults). No released build could create such a store | No migration or load-time normalisation; release notes must state it; any later validation tightening needs a migration or an explicit reset path | User |
| 2026-09-24 | Correct the M5 row above: under `ZEOVPN_LIVE_XPC`, the public `HelperRegistration.service()` let any importer call `SMAppService.unregister()` without the gate | Refuted by the M8 design wave with a compiling cross-module call | Since M8 the only public route to the service unregister is `HelperRemoval.live(client:)`, which runs begin, the ledger drain, a fresh health read and `permitsServiceUnregistration`; `service()` is private, and `unregister(after:health:)` and the live seam are internal | M8 design wave |
| 2026-09-24 | M8 runs as two file-disjoint units | Verification owns every `Package.swift` line and lands first; helper removal starts from its first commit | Unit branches merge into one integration branch; per-unit review, then one integrated pass | M8 design wave |
| 2026-09-24 | M8 `Package.swift`: new test-only `CredentialStoreTestSupport` target (holds `InMemoryCredentialBackend`), new `IntegrationTests` target, `ZeoVPNBarUITests += HelperClient` | A Release build measured the in-memory Keychain double inside the app, and a `#if DEBUG` gate could not be checked by CI, which builds only Development | The app bundle check now asserts the double is absent from every architecture slice, with control strings that must be present | User |
| 2026-09-24 | Refuse helper removal while any profile has a connection attempt, enforced by an owned runtime removal gate | Removal drops every profile's leases; a UI-only check was shown racing in-flight connects | `RuntimeCoordinator.beginHelperRemoval()` closes a single-owner gate before listing active attempts; connect refuses with `helperRemovalInProgress` while it is held; only the owning token reopens it. M8 scope widened into `RuntimeCoordinator.swift`, `ProfileRuntime.swift` and `RuntimeError.swift` for this | User |
| 2026-09-24 | Leftover app lease intents stop removal with Retry and a confirmed "Remove Anyway" | Neither a hard gate (blocks removal while profile storage needs repair) nor a silent proceed | "Remove Anyway" skips only the app ledger check, never the helper-side gate; leftover records clear when the helper is reinstalled, and the profile screen says so | User |
| 2026-09-24 | Retry cap of 3 in a row, memory only, with no force-remove path in any state | `internalFailure` is always flagged retryable; failures that need a human must stop offering Retry | Permanent-only partial failures and a refused renegotiation do not spend the cap; reset on complete, on resume, and on relaunch | M8 design wave |
| 2026-09-24 | A reinstalled helper comes back paused, and manual recovery survives transient status reads | The quiescing mode is persisted and unregister does not delete the helper root; a degraded helper reports the same health as a paused one | Resume is an explicit action; manual recovery shows only over a paused status, offers Resume and Check Again, and clears only on ready, not installed, or missing from the app | M8 review |
| 2026-09-24 | M8 file-scope widenings | Found during M8 review rounds | The two M7 helper-status oracle tests (to the new action table); one stored property in `AppModel.swift`; the lease-record lines of `ProfileDetailView.swift`; the pre-existing flaky test in `CredentialFlowTests.swift` (a test bug: it continued after its own 5 s wait timed out) | Lead |
| 2026-09-24 | M8 closes blocked (`[!]`): CI scope complete, Apple Development fixture and live daemon lane blocked | No valid signing identity exists and no notarized build is available; GitHub CI has not run since 2026-09-18 because of an account billing block, so M8's CI-lane evidence is local runs of the same jobs | See the M8 lane ledger under "Validation strategy"; the Apple Development "two fake profile lifecycles" item moves to M9 or the distribution PRD, because `#if DEBUG` cannot reach a signed build | User + M8 validation |
| 2026-09-24 | Items routed from M8 to M9 | M8 does not edit docs or `Configurations/**` | `CONTRIBUTING.md` "Quality gate" gains `Scripts/check-noncopyable-secrets.sh`, `Scripts/check-forged-removal-evidence.sh`, the live-flag build and `swift test --sanitize=thread`; `Configurations/README.md` no longer says only the manual gate compiles the live lane; CI `gitleaks` (per the 2026-09-20 row); whether `.claude/agent-briefs/` ships in the public repository | M8 review |
| 2026-09-25 | Correct the 2026-09-24 "Keep the fake engine adapter in the test target only" row | Its "ungated public `InMemoryCredentialBackend` ships in the Release app today" and "No fake exists in `Sources/**`" became false in M8: the double moved to the `CredentialStoreTestSupport` target under `Sources/`, which `ZeoVPNBarUI` does not depend on | The enforced invariant is linkage, not location: the shipping bundle must not contain a fake, checked by `Scripts/verify-app-bundle.sh` per slice. Fake engine adapters remain test-target only | M9 design wave |
| 2026-09-25 | Add a pinned-binary gitleaks job to CI in M9 | "Repository secret scan" is required in CI and the only existing control, a local pre-commit hook, is unversioned and fails open | gitleaks 8.30.1 from a release binary checked against a sha256 in the workflow, full history including merges (`--log-opts='--all -m'`), `--redact`; no marketplace action. It does not read commit messages or identities | User + M9 audit |
| 2026-09-25 | Add a name-free local private-content scanner in M9 | Private organization names and hosts cannot be committed as scan patterns, and gitleaks cannot see commit messages or identities | `Scripts/check-private-content.sh` reads literal patterns from a file outside the repository, fails closed without it, proves itself on planted controls, and scans every reachable tree plus messages and identities; local only | User + M9 audit |
| 2026-09-25 | Move the Apple Development "two fake profile lifecycles" and real-Keychain bullets to the distribution PRD | The fake engine is test-only and `#if DEBUG` cannot reach a signed build; a hosted test would need `get-task-allow`, which the Integration build must not have; no signing identity exists to verify anything built now | The later design is a separate signed fixture app target with its own bundle ID, sources outside the shipping target, and a bundle check that the shipping app has no fake adapter | User + M9 review |
| 2026-09-25 | Ship `.claude/**` and `prds/**` in the public repository | Both passed the M9 private-content scan; the docs link the M8 lane ledger as the single pass/blocked status source | Private strings found only on unpushed local M8 branches and in one remote branch's commit identity, neither on `main`; their removal is a separate user action before the public flip | User |
| 2026-09-25 | Skip every CI job while the repository is private; run the same jobs locally | Private-repository Actions minutes are billed and GitHub has not started a job since 2026-09-18 for billing reasons | Triggers stay; each job runs only on `workflow_dispatch` or when the repository is public, so the public flip re-enables CI without an edit. `Scripts/ci-local.sh` runs every job's commands and is the "Required in CI" evidence while private | User |
| 2026-09-25 | M9 closes blocked (`[!]`) | The PRD requires the live daemon lane before M4, M5 and M9 complete; no signing identity exists | Documentation, checklists, Taskfile gate, CI secret scan and private-content scanner are complete; a local `task gate` at the M9 tip passed (628 tests, clean Thread Sanitizer run); closing PRD #1 needs a signing identity, the Apple Development fixture, and a notarized live-daemon run | Lead |
| 2026-10-07 | Run the live helper lane locally with an Apple Development signed build, without notarization | The host now has one valid Apple Development identity. Measured on macOS 26.7: `SMAppService` registered the daemon, the user approved it in Login Items, launchd started it, and the app and helper passed bilateral code-requirement checks and health. The SDK header still says apps containing LaunchDaemons must be notarized (`SMAppService.h:55`); a locally built, non-quarantined app is not refused | The 2026-09-18 deferral and "Apple Development alone is insufficient" are superseded for local verification only; notarization stays required for distribution (distribution PRD). The lane is `task app:build-live` / `app:verify-live` (`docs/live-helper-verification.md`); trust checks are unchanged | User + lead + worker (`.claude/agent-briefs/live-helper-lane.md` A1) |
| 2026-10-07 | `SMAppService.Status.notFound` offers Install Helper | Before the first registration the status is `notFound` (no background-task record yet), not a helper missing from the bundle; mapping it to "missing from the app" with no action made first registration unreachable | `notFound` resolves to not installed; the "missing from the app" state is removed. The 2026-09-24 manual-recovery row now clears on ready or not installed | User + lead + worker (live helper lane LH3) |
| 2026-12-30 | A saved credential belongs to the servers and pins it was saved for | A saved password must not go to a server it was not entered for | After a change of a server or a pin, and once for each item saved before this rule, Connect asks again; the question says why and names the servers; Remember is not ticked in advance | User |
| 2026-12-31 | Zeo requires macOS 15 instead of macOS 14 | Nobody tested macOS 14: no host here, and GitHub retired its machines with it on 2026-11-02. GitHub still has machines with macOS 15 | Every supported version has the option that checks a certificate file in memory only, so the refusal of certificate import on macOS 14 is removed. The import has not been tried on macOS 15 since this decision. The open macOS 14 checks move to macOS 15 and stay open until they ran there. The MacBook Air of 2018 and 2019 cannot run Zeo | User |
| 2026-12-31 | A moved or replaced app never uses a helper that it cannot check | The app and the helper check each other's signature on every connection, and a wrong place or an older helper is no reason to weaken that | The app ends no VPN because of it, and its Helper page says how to restart the helper. What macOS does with the registration of a moved app is not known; a small test app has to show it. Issue #29 can later make the restart automatic after an update | Lead |

## Goals

1. Produce a real macOS app bundle with an embedded, separately signed privileged launch daemon.
2. Define stable, versioned profile and helper contracts before engine implementations begin.
3. Persist non-secret profile configuration atomically with stable UUID identity.
4. Store remembered credentials in macOS Keychain with explicit remember, replace, and forget behavior.
5. Authenticate callers at the privileged XPC boundary and expose only structured, allowlisted operations.
6. Coordinate independent profile lifecycles so later engine adapters can run concurrently.
7. Establish tests and security invariants that later PRDs cannot silently weaken.

## Non-goals

- Starting OpenConnect or OpenVPN against real gateways
- Creating tunnel interfaces or changing routes and DNS
- Freezing backend-specific authentication, certificate, route, DNS, or full-tunnel schemas
- Implementing protocol-specific forms, client-certificate import, or browser SSO
- Implementing production Developer ID signing, notarization, release packaging, or automatic updates; because the distribution PRD owns those capabilities, live LaunchDaemon acceptance remains blocked until that prerequisite exists
- Polished connection status, logs, notifications, or reconnect UX
- Migrating any existing deployment configuration

## User journeys

### Create a profile

A user opens profile settings and creates a profile with a display name, backend family, and ordered endpoint candidates. The profile receives an opaque UUID that remains unchanged after rename. Backend-specific and network-policy editors are placeholders owned by later PRDs. No secret is written to profile storage.

### Remember a credential

The foundation defines a generic credential-slot descriptor with a bounded opaque slot ID, secret kind, display label, and persistence capability. An engine adapter declares the slots it needs at runtime; the stable profile does not persist them. The test-only fake engine declares password and passphrase slots so the complete UX can be tested. A production build with no installed engine adapter displays no credential fields.

For a declared slot, a user enters a secret and explicitly checks **Remember**. The app stores a device-local, non-synchronizing Keychain item keyed by profile UUID and slot ID. Leaving Remember unchecked keeps the value in memory only for the current attempt.

A saved credential is used only for the servers and pins it was saved for. After a change of either, and for an item that does not say for which servers it was saved, the app asks again, says why, and names the servers. The old item is neither sent nor shown; it stays until a new one is saved after a successful sign-in, or until Forget.

### Wait for Keychain access

If the Mac is locked, a saved credential read enters `waitingForCredentialAccess`. The attempt pauses until unlock or cancellation. Locked-Keychain status is not treated as authentication rejection, does not trigger a replacement prompt, and never modifies the saved item.

### Replace an expired credential

After a simulated authentication rejection, the user enters a replacement and selects **Replace saved credential**. The candidate is tied to profile UUID, credential-slot ID, and attempt ID. Only a matching authentication-success event may commit it. An unrelated network, helper, or stale-attempt event cannot overwrite the saved value.

If persistence fails after authentication succeeds, connection state and credential-persistence state remain separate: the simulated connection may complete with a visible persistence warning, the previous Keychain value remains intact, and the user may retry saving.

### Forget credentials or delete a profile

Turning Remember off or selecting Forget deletes only the selected profile-purpose item. A deletion failure leaves the remembered state visible and retryable.

Deleting a profile first cancels an active fake attempt and completes its owned cleanup. ProfileStore records a secret-free cleanup manifest and hides the profile from normal use. CredentialStore and the helper return idempotent cleanup outcomes; the runtime coordinator advances the manifest. An application restart resumes cleanup instead of orphaning secrets.

### Recover corrupt profile storage

If profile storage cannot be decoded or validated, the app preserves the corrupt original byte-for-byte and never replaces it with an empty store. It enters a visible recovery state that blocks mutation and offers either restoration from the last validated backup or export of a sanitized diagnostic copy. A restore creates a new validated file while retaining the corrupt original until the user explicitly removes it.

### Approve or deny the helper

The app explains why privileged access will be required and registers its bundled launch daemon through `SMAppService`. Profile editing remains available when approval is denied, the helper is missing, or versions are incompatible. Privileged actions stay disabled with one actionable status and a link to the relevant System Settings pane.

### Run independent profile lifecycles

A test-only engine starts two profiles concurrently. Each advances through its own state machine, receives only its own ephemeral credentials, and stops without affecting the other profile.

## Product requirements

### Application and package structure

- Use a committed Xcode project as the canonical product assembler for the app bundle, embedded helper, entitlements, launch-daemon property list, Mach service, and signing settings.
- Keep domain, persistence, credential, IPC, and runtime logic in independently testable SwiftPM modules consumed by thin Xcode app and helper entrypoints.
- Embed the helper at `Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper` and its plist at `Contents/Library/LaunchDaemons/io.github.vtmocanu.zeo-vpn-bar.helper.plist`. The plist uses a relative `BundleProgram` and fixed Mach service; do not use legacy SMJobBless keys or the legacy LaunchServices helper location.
- Build foundation-owned app and helper binaries for `arm64` and `x86_64`.
- Version the immutable wire envelope separately from negotiated operation-protocol versions and reject incompatible peers with a typed, actionable error.
- M1 preflight records that no valid signing identity is currently installed, dedicated approval-capable test-account availability is unknown, and no notarized app exists. Apple Development may support a future non-daemon fixture only. Live-helper acceptance remains explicitly blocked and M4, M5, and M9 cannot be marked complete until M4 transport exists and an appropriately signed and notarized app, administrator approval, and the dedicated test account are available.
- Commit Development, Integration, and Release build configurations plus an ignored local signing override template. Integration is Release-derived, hardened, and contains no debug trust weakening.
- Define four verification modes:
  - **CI/unsigned development:** build and inspect the bundle and unit-test requirement construction with fixtures. M1 has no helper transport; M4 may add fake transport. Daemon registration code is compile-time unavailable.
  - **Apple Development fixture:** use a future Apple Development identity without debugger attachment to validate expanded requirements, effective flags and entitlements, and a non-daemon XPC fixture. This lane does not claim `SMAppService` LaunchDaemon registration.
  - **Live daemon integration:** exercise registration, administrator approval, bilateral code requirements, XPC, unregister, and replacement only after M4 exists and the app is appropriately signed and notarized on the dedicated test account. The effective artifacts must omit `get-task-allow`, disabled library validation, DYLD environment entitlement, JIT, unsigned executable memory, and debugger weakening.
  - **Release:** reserve implementation of Developer ID signing, notarization, and production signing-key isolation for the distribution PRD. Until that prerequisite lands, live daemon acceptance stays blocked.
- Validate effective Integration settings for both native targets before building. Independently inspect each signed artifact's hardened-runtime flags, identity class, Team ID, and effective entitlements; configuration presence alone is not evidence of an effective signature.
- Do not weaken peer authentication for ad hoc builds. The signed-development lane proves wiring and policy mechanics, not resistance to an attacker who can use the same development signing key. Production same-user resistance requires a distribution signing key absent from the endpoint.

#### Frozen target and product map

| Product | Target | Source path | Dependencies | Owner after M1 |
|---|---|---|---|---|
| `VPNCore` | `VPNCore` | `Sources/VPNCore/**` | None | Frozen by M1 |
| `PrivilegedIPC` | `PrivilegedIPC` | `Sources/PrivilegedIPC/**` | `VPNCore` | Frozen by M1 |
| `PrivilegedIPCCodec` | `PrivilegedIPCCodec` | `Sources/PrivilegedIPCCodec/**` | `PrivilegedIPC` | M4 |
| `ProfileStore` | `ProfileStore` | `Sources/ProfileStore/**` | `VPNCore` | M2 |
| `CredentialStore` | `CredentialStore` | `Sources/CredentialStore/**` | `VPNCore` | M3 |
| `HelperClient` | `HelperClient` | `Sources/HelperClient/**` | `VPNCore`, `PrivilegedIPC`, `PrivilegedIPCCodec` | M4 |
| `ZeoVPNHelperCore` | `ZeoVPNHelperCore` | `Sources/ZeoVPNHelper/**` | `VPNCore`, `PrivilegedIPC`, `PrivilegedIPCCodec` | M4 and M5 sequentially |
| `VPNRuntime` | `VPNRuntime` | `Sources/VPNRuntime/**` | `VPNCore`, `PrivilegedIPC`, `ProfileStore`, `CredentialStore`, `HelperClient` | M6 |
| `ZeoVPNBarUI` | `ZeoVPNBarUI` | `Sources/ZeoVPNBar/**` | `VPNCore`, `PrivilegedIPC`, `ProfileStore`, `CredentialStore`, `HelperClient`, `VPNRuntime` | M7 |

Create one matching test target and directory per package target under `Tests/<TargetName>Tests/**` in M1. Empty later-milestone targets contain only a documented placeholder so M2-M7 never need to edit `Package.swift`.

| Xcode target | Type and product | Thin entrypoint | Linked package product |
|---|---|---|---|
| `ZeoVPNBarApp` | application, `ZeoVPNBar.app` | `App/ZeoVPNBarApp/main.swift` | `ZeoVPNBarUI` |
| `ZeoVPNHelperDaemon` | command-line tool, `io.github.vtmocanu.zeo-vpn-bar.helper` | `App/ZeoVPNHelperDaemon/main.swift` | `ZeoVPNHelperCore` |

The shared schemes are `ZeoVPNBar` and `ZeoVPNBar-SignedIntegration`. Xcode configurations are Development, Integration, and Release. The app target depends on the helper target, copies it to `Contents/Resources`, copies the daemon plist to `Contents/Library/LaunchDaemons`, and signs the helper before signing the outer app. Do not use `codesign --deep`.

### Profile model and persistence

The stable envelope guaranteed by this PRD contains only:

- Schema version
- Stable UUID
- Display name
- Backend discriminator (`openConnect` or `openVPN`)
- Ordered endpoint candidates, each containing its own host and port
- Separately versioned optional extension envelopes for later backend and network-policy PRDs

Persisted schema v1 uses exact keys:

- Root: `schemaVersion`, `profiles`; `schemaVersion` is integer `1`; at most 128 profiles.
- Profile: `id`, `displayName`, `backend`, `endpoints`, `backendExtension`, `networkPolicyExtension`.
- Endpoint: `host`, `port`.
- Extension: either `null` or an object with exact keys `schemaVersion` and `payload`. M1 emits and accepts only `null`; later PRDs activate versioned extensions without changing profile v1 keys.
- Backend raw values: `openConnect` and `openVPN`.

`displayName` is normalized to NFC, has leading and trailing Unicode whitespace removed, contains no control characters, and must contain 1...80 extended grapheme clusters and at most 256 UTF-8 bytes. Duplicate display names are allowed because UUID is identity. A profile contains 1...16 ordered endpoints.

Requirements:

- Do not put routes, DNS policy, certificate references, authentication groups, OpenVPN directives, credential slots, or full-tunnel policy into the stable foundation schema.
- Use UUID as the sole internal identity; rename changes display metadata only.
- An endpoint host is either a DNS name or an IP literal. It contains no scheme, path, query, fragment, userinfo, or port.
- Accept DNS input only as ASCII LDH hostnames. Each label must match `[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?`; lowercase the value, remove exactly one trailing root dot, and limit the full output to 253 bytes. Reject underscores, percent escapes, empty labels, leading or trailing hyphens, extra trailing dots, controls, NUL, whitespace, and non-ASCII input.
- Treat pre-encoded `xn--` labels as opaque LDH text only. M1 does not claim that they decode or satisfy IDNA semantics. Unicode-to-IDNA conversion and semantic A-label validation are deferred.
- Normalize IPv4 and IPv6 literals with `inet_pton` and `inet_ntop`; store IPv6 unbracketed and reject bracketed or zone-qualified input.
  - Superseded 2026-09-27 by PRD #3 (decision log): an IPv4 literal is accepted only in its canonical form, and a hostname whose final label is all digits, or with any label starting with `0x`, is refused, because the system resolver reads those forms as IPv4 addresses.
- Restrict ports to `1...65535`, reject duplicate normalized host-port pairs, and preserve candidate order.
- Confine engine-specific URL paths and selectors to later versioned backend extensions.
- Persist a versioned, non-secret envelope under Application Support using atomic replacement and owner-only permissions.
- Validate names, backend discriminators, endpoints, UUIDs, envelope sizes, and extension versions before persistence.
- Migrate only known older versions with deterministic fixtures.
- Reject unsupported future versions without modifying the original file.
- Retain a recoverable backup until the replacement file has been written, synchronized, and decoded successfully.
- On corruption, preserve the original byte-for-byte, enter recovery state, and require explicit restore from the last validated backup or diagnostic export. Never silently initialize an empty store.

### Credential lifecycle

- Store remembered values as separate `kSecClassGenericPassword` items keyed by a constant service plus opaque profile UUID and validated credential-slot ID.
- `CredentialSlotID` is 1...64 lowercase ASCII bytes matching `[a-z][a-z0-9._-]{0,63}`. Define generic slot kinds for password and passphrase. The fake development adapter declares `login-password`, `certificate-passphrase`, and `private-key-passphrase`; real slot requirements and certificate or key material ownership belong to the engine PRDs.
- `CredentialSlotDescriptor` is immutable and runtime-only, does not conform to Codable, and contains slot ID, kind, persistence policy with exact values `allowed` or `forbidden`, and a label of 1...80 extended grapheme clusters and at most 256 UTF-8 bytes with no control characters.
- M1 freezes a move-only `SecretBytes` boundary with scoped byte access, no public raw `Data` or `String` export, no Codable or Hashable conformance, and best-effort wiping of its owned mutable buffer. It does not conform to `CustomStringConvertible`, `CustomDebugStringConvertible`, or `CustomReflectable`; Swift's standard string and reflection APIs remain compile-time unavailable for the move-only value. An explicit fixed `redactedSummary` may return only a constant and never borrow secret bytes. Safe credential errors use fixed codes and never retain an underlying secret-bearing value.
- Store with every item a SHA-256 fingerprint of the profile's servers (host and port) and pins in `kSecAttrGeneric`, in the same add or update as the value, and read both in one query. A missing, damaged or different fingerprint gives no secret. Name, user name, group and order are not part of it.
- Set `kSecUseDataProtectionKeychain: true`, `kSecAttrSynchronizable: false`, and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
- Use `SecItemUpdate` for replacement and `SecItemAdd` only when the item does not exist. Never delete and re-add during ordinary replacement.
- Default Remember to off for every secret field.
- Model saved, memory-only, pending-replacement, locked, deletion-pending, and persistence-warning states explicitly.
- Tie every credential candidate and success event to profile UUID, credential-slot ID, and attempt ID.
- Turning Remember off or selecting Forget must not claim success until CredentialStore confirms the matching item was removed.
- ProfileStore alone persists the secret-free cleanup manifest used by profile deletion. CredentialStore performs idempotent item deletion and returns outcomes; it never mutates profile storage. The runtime coordinator advances or retries the manifest after restart.
- Never persist OTP values, interactive approval responses, session cookies, or decrypted transient credentials.
- Keep profile rename independent from Keychain identity.
- Surface Keychain errors instead of suppressing them.
- Keep biometric gating out of this PRD. It may be added later as an opt-in policy because it conflicts with unattended reconnect.

### Secret handling limits

- Prefer short-lived mutable byte buffers for non-UI secret handling and release references promptly.
- Avoid converting secrets to `String` outside unavoidable UI boundaries.
- Apply best-effort zeroing to mutable buffers before release where the platform and ownership model make that meaningful.
- Do not claim guaranteed zeroization: Swift, UI controls, serializers, and framework internals may create copies outside application control.
- Never include secrets in profile files, XPC descriptions, errors, logs, process arguments, environment variables, journals, tests, snapshots, or crash diagnostics.

### XPC contract and peer trust

- Expose one Objective-C-compatible XPC method: `perform(_ request: Data, withReply: @escaping (Data?, NSError?) -> Void)`. Exactly one reply value is non-nil. `NSError` is transport/framing only; authorized operation failures use a bounded response envelope.
- Encode strict UTF-8 JSON inside `Data`. Exact top-level keys are `wireEnvelopeVersion`, `protocolVersion`, `operation`, `requestID`, and `payload`. There is no payload-length field because `Data.count` is authoritative.
- Freeze immutable `wireEnvelopeVersion = 1` for framing, strict-JSON grammar, and correlation. A wire change requires a new wire generation and Mach-service generation rather than an operation-protocol bump.
- Reserve `protocolVersion = 0` for `negotiate` request/response and every typed error response emitted before negotiation completes. A known non-negotiate request received before selection returns `notNegotiated` under version `0`. Negotiation under wire v1 selects the highest common nonzero member of bounded discrete operation-protocol versions. Every post-negotiation request and response carries the selected nonzero version.
- Reject payloads above 65,536 bytes before UTF-8 parsing. Disallow BOM, leading or trailing bytes or whitespace, a second document, malformed or overlong UTF-8, floating point and exponent forms, out-of-range integers, duplicate decoded keys, unknown keys, and unknown operations.
- Require canonical emission with compact JSON, lexicographically sorted object keys, integer-only numbers, canonical lowercase UUIDs, and canonical unpadded base64url. This is project-canonical JSON, not a claim of RFC 8785 conformance.
- Enforce nesting depth 8, at most 32 object members, at most 128 generic array elements, at most 1,024 total nodes, and at most 4,096 UTF-8 bytes per generic string before constructing closed request/response enums. Field-specific limits are tighter.

Nominal IDs `ProfileID`, `RequestID`, `OperationID`, `LeaseID`, and `AttemptID` use canonical lowercase 36-byte UUID strings, reject the nil UUID and noncanonical spellings, and are not interchangeable in Swift APIs.

Requests that exceed the byte limit, are not one valid strict-JSON document, or carry an unsupported wire envelope cannot safely use semantic response framing. They return nil Data plus an `NSError` with fixed domain `io.github.vtmocanu.zeo-vpn-bar.xpc.transport`, empty userInfo, and one numeric code: `1` invalid frame, `2` unsupported wire envelope, or `3` response encoding failure. Unauthorized peers are invalidated without a reply.

For a valid wire-v1 envelope, semantic success and failure always return Data and nil `NSError`. A response echoes request ID. Known operations echo their operation; an unknown operation or envelope-valid request that cannot be routed uses reserved response-only operation `error` and never reflects the attacker-controlled token. The response uses protocol version `0` before negotiation and the selected nonzero version afterward.

Every semantic response payload has exact keys `status`, `result`, and `error`. `status` is `ok` or `error`; exactly one of `result` and `error` is non-null. Error objects have exact keys `code` and `retryable`, no free-form text, and one code from: `invalidRequest`, `noCommonProtocolVersion`, `protocolVersionMismatch`, `notNegotiated`, `unknownOperation`, `invalidArgument`, `conflict`, `notFound`, `quiescing`, or `internalFailure`.

Operation protocol v1 freezes these exact payloads:

| Operation | Request payload | Success result |
|---|---|---|
| `negotiate` | `supportedProtocolVersions` containing 1...16 unique, ascending nonzero `UInt16` values | `selectedProtocolVersion` and helper `supportedProtocolVersions`; outer `protocolVersion` remains `0` |
| `health` | empty object | `mode` (`active` or `quiescing`), `buildVersion` matching `[A-Za-z0-9][A-Za-z0-9._+-]{0,63}`, `activeLeaseCount` (`0...128`) |
| `lease.create` | `profileID`, `operationID` | exact keys `outcome`, `leaseID`, `capability`; created returns all values, already-created returns known lease ID and null capability |
| `lease.query` | `profileID`, `leaseID`, `capability` | `state` (`active` or `cleanupPending`) |
| `lease.remove` | `profileID`, `leaseID`, `capability` | `outcome` (`removed` or `alreadyAbsent`) |
| `lease.recover` | `profileID`, originating create `operationID` | `outcome` (`removed` or `alreadyAbsent`) |
| `lifecycle.beginUnregister` | `operationID` | `outcome` (`complete` or `partial`) and `leases`, at most 128 exact objects containing `leaseID`, `outcome` (`removed`, `alreadyAbsent`, or `failed`), and `errorCode`; error code is null for the first two outcomes and exactly `cleanupFailed`, `journalInvalid`, or `ownershipMismatch` for `failed` |
| `lifecycle.cancelUnregister` | `operationID` | `outcome` (`active` or `alreadyActive`) |

All v1 string fields are ASCII and field-grammar constrained. Canonical emission uses UTF-8, sorted keys, no insignificant whitespace, and standard JSON escaping for quote, backslash, and controls; no v1 schema value permits quote, backslash, control, or non-ASCII input. Golden bytes freeze every request, response, result, and error shape.

- `NSXPCListener` installs `setConnectionCodeSigningRequirement(_:)` before activation with exact Apple anchor, Team ID, app identifier, and no trust-weakening entitlements. Nonmatching clients are rejected before delegate dispatch.
- The app's `NSXPCConnection` installs `setCodeSigningRequirement(_:)` before activation with the corresponding helper requirement. Do not use private audit-token access, KVC, PID lookup, or manual PID-to-code verification.
- Embed immutable build-expanded requirements as `ZeoVPNAuthorizedHelperRequirement` in the app Info.plist and `ZeoVPNAuthorizedClientRequirement` in the helper's embedded Info.plist. `INFOPLIST_EXPAND_BUILD_SETTINGS=YES`; `$(DEVELOPMENT_TEAM)` exists only at build time. Integration builds fail when it is empty, while unsigned builds compile out live registration and connection construction.
- The helper's accepted-client requirement is exactly the following template; the app's accepted-helper requirement changes only the identifier to `io.github.vtmocanu.zeo-vpn-bar.helper`:

```text
anchor apple generic
and identifier "io.github.vtmocanu.zeo-vpn-bar"
and certificate leaf[subject.OU] = "$(DEVELOPMENT_TEAM)"
and ! entitlement["com.apple.security.get-task-allow"] exists
and ! entitlement["com.apple.security.cs.disable-library-validation"] exists
and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists
and ! entitlement["com.apple.security.cs.allow-unsigned-executable-memory"] exists
and ! entitlement["com.apple.security.cs.disable-executable-page-protection"] exists
and ! entitlement["com.apple.security.cs.allow-jit"] exists
```

- Validate both expanded strings with `SecRequirementCreateWithString` before calling Objective-C setters, whose malformed-input behavior is an exception. Signed-artifact verification separately inspects Team ID, hardened-runtime flags, library validation, and effective entitlements.
- UID and PID are diagnostic only. Signed-development requirements use a build-time Team ID that is unavailable to request, environment, or runtime configuration.
- Health/version negotiation is compatibility only and must not carry a self-asserted identity field. A pre-health invalidation maps to one actionable `helperUnavailableOrUntrusted` state because public XPC need not distinguish missing registration from requirement mismatch.
- Transfer credential bytes in memory only in later protocol versions. The foundation helper has no secret-bearing operation and the v1 payload union cannot represent a credential.

### Foundation helper operations

The v1 operation allowlist contains only:

1. `negotiate`: select an operation-protocol version inside wire envelope v1
2. `health`: report bounded helper mode and compatible build metadata after negotiation
3. `lease.create`: create from canonical profile and create-operation IDs, returning a helper-generated lease ID and 256-bit capability
4. `lease.query`: query using exact profile ID, lease ID, and capability
5. `lease.remove`: remove idempotently using the same tuple
6. `lease.recover`: remove a lost-capability or stale lease using exact profile ID plus originating create-operation ID through the signed app's explicit recovery authority
7. `lifecycle.beginUnregister`: durably quiesce creation, recover all leases, and report complete or partial cleanup
8. `lifecycle.cancelUnregister`: leave quiescing mode and re-enable creation only after no cleanup operation is running

A lease has a helper-generated canonical UUID lease ID, creates one root-owned runtime directory beneath a single compiled-in parent, and writes an allowlisted, secret-free journal record. Capability bytes come from `SecRandomCopyBytes`; generation failure aborts creation. Encode 32 bytes as exactly 43 unpadded base64url characters. Store only `SHA256("zeovpnbar-lease-capability-v1" || capabilityBytes)` and compare verifiers in constant time; never use Swift `Hasher` or `hashValue`.

`LeaseCapability` is a move-only bearer secret. It uses the same non-Codable, non-Hashable, scoped-access, owned-buffer, and best-effort wiping rules as `SecretBytes`. It does not conform to standard description, debug-description, or reflection protocols; those APIs remain compile-time unavailable. An explicit fixed `redactedSummary` may return only a constant. Capability bytes and verifiers never enter logs, errors, profile files, response diagnostics, copyable mirrors, or journals. The app retains the capability only in memory.

The API accepts parsed UUIDs, not caller-supplied paths. It does not start processes, execute commands, write arbitrary files, or touch routes, DNS, interfaces, certificates, or credentials.

Create is state-idempotent, not response-replayable: reuse of one create-operation ID with an identical create request returns `alreadyCreated` without a capability; reuse of that create-operation ID with a different profile or canonical create payload returns a typed conflict. Query and remove legally reuse the returned lease ID and do not participate in create-operation replay checks. If the original create reply is lost, the app uses `lease.recover` for the exact profile and originating create-operation IDs, then retries with a new create-operation ID. Request ID is correlation only and changes on transport retry.

The capability protects against accidental or stale cross-profile operations. `lease.recover` and unregister are intentional cross-profile authorities granted to the correctly signed app, limited by the connection: while a lease belongs to another live connection, both are refused. A complete unregister also belongs to its connection until that connection resumes the helper or ends. They do not contain a fully compromised signed app, which remains inside the trusted computing base.

Acceptance rules:

- Reject path traversal, oversized payloads, unknown fields or operations, mismatched lease tuples, and cross-profile removal.
- Journal intended mutations before applying them.
- Make query, remove, recover, begin-unregister, and cancel-unregister idempotent.
- Exercise app crash, helper restart, lost create reply, stale lease, cleanup retry, and app/helper version skew.
- Support register, status, denied approval, helper replacement, stale registration, and app move or replacement.
- `lifecycle.beginUnregister` atomically persists quiescing before cleanup and rejects subsequent `lease.create`. The app calls `SMAppService.unregister()` only after a complete response and zero remaining leases.
- A cleanup failure leaves the helper quiesced and returns a visible retryable partial state. Explicit cancel may resume service only when no cleanup operation is active.
- Test unregister with no leases, active leases, stale leases, lost capabilities, and injected cleanup failure.
- Leave production installer uninstall hooks to the distribution PRD.

### Runtime coordination

- Represent lifecycle with explicit states including disconnected, connecting, waiting for authentication, waiting for credential access, finalizing credentials, connected, connected with persistence warning, disconnecting, cleanup pending, and failed.
- Give each profile an independent actor or equivalent serialization boundary.
- Coordinate active profiles by UUID rather than a singleton process or global PID.
- Define an engine-adapter protocol and use a deterministic fake adapter only in tests and explicitly marked development builds.
- Production foundation builds omit Connect actions or display a noninteractive backend-not-installed state.
- Separate user cancellation, locked credential access, authentication rejection, helper denial, timeout, process exit, credential persistence warning, and cleanup failure.
- Carry attempt ID through every asynchronous event and ignore stale events.
- Ensure stopping, deleting, renaming, or failing one fake profile cannot change another profile's state or lease.

## Security model

### Threats in scope

- An untrusted process running as the desktop user attempts to call the root helper.
- A malicious or malformed profile tries to inject arguments, paths, endpoints, or payloads.
- A secret leaks through profile storage, Keychain metadata, XPC diagnostics, logs, errors, tests, or crash artifacts.
- A crash or retry causes stale state or removes resources owned by another profile.
- The app and helper are upgraded independently and disagree about protocol shape.
- A stale asynchronous event updates the wrong attempt or replaces a valid credential.

### Required controls

- Bilateral public XPC code-signing requirements installed before activation
- Fixed launchd Mach service plus wire-envelope and operation-protocol validation
- Bounded structured requests and strict allowlists, with no shell invocation
- Device-local Keychain storage controlled by the unprivileged app
- Secret redaction by construction plus sentinel-based regression tests
- Profile and operation scoped ownership records with idempotent cleanup
- Attempt-scoped credential transactions and ProfileStore-owned secret-free cleanup manifests
- No passwordless `sudoers`, root GUI process, credential temporary file, arbitrary path operation, or unauthenticated loopback control API

## External platform facts resolved

- `SMAppService` on macOS 13 and newer registers bundled login items, launch agents, and launch daemons. Registering a launch daemon is subject to user approval and its state is available through `SMAppService.status`.
- `SMAppService.daemon(plistName:)` expects the launch-daemon plist in `Contents/Library/LaunchDaemons`. Modern `BundleProgram` is relative to the app bundle and may target an executable in `Contents/Resources`; the legacy SMJobBless LaunchServices layout and authorization keys do not apply.
- The local macOS SDK contract requires apps using `SMAppService` to be code signed and apps containing LaunchDaemons to be notarized. Apple Development signing can validate a non-daemon fixture but cannot establish live LaunchDaemon acceptance.
- The public APIs, which every supported macOS has, `NSXPCListener.setConnectionCodeSigningRequirement(_:)` and `NSXPCConnection.setCodeSigningRequirement(_:)` enforce requirements in both directions before application messages. `NSXPCConnection` exposes audit session, PID, UID, and GID but no public peer audit-token property.
- `NSXPCConnection` protocols are Objective-C-compatible; `Data` is suitable as a secure-coding-compatible carrier. This PRD uses a strict UTF-8 JSON envelope with explicit duplicate-key, trailing-data, unknown-key, and size rejection rather than relying on synthesized Codable decoding.
- Keychain generic-password items support in-place value replacement with `SecItemUpdate`; delete and re-add is unnecessary.
- Keychain access control that requires biometric presence prevents unattended background use. The foundation therefore uses unlocked, device-local accessibility and leaves biometric gating for a later explicit policy.

Sources:

- [Apple Service Management: SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice)
- [Apple Service Management: register](https://developer.apple.com/documentation/servicemanagement/smappservice/register())
- [Apple Security: SecItemUpdate](https://developer.apple.com/documentation/security/1401659-secitemupdate)
- [Apple XPC](https://developer.apple.com/documentation/xpc)

## Milestones

### Phase 0: Shared contract seed

| ID | Milestone | Dependencies | Primary files | Validation |
|---|---|---|---|---|
| M1 | [x] Establish canonical production targets, preflight, and shared contracts | None | `Package.swift`, committed Xcode project, `App/**`, `Configurations/**`, `Resources/**`, `Scripts/verify-app-bundle.sh`, `Sources/VPNCore/**`, `Sources/PrivilegedIPC/**`, `.github/workflows/test.yml`, `CONTRIBUTING.md`, `.claude/agent-team.md` | SwiftPM tests pass; unsigned universal app and helper binaries build; bundle layout is inspected; exact endpoint, credential-slot, wire-envelope, operation-protocol, and target ownership contracts compile; contributor/team gates include the canonical Xcode build; unavailable signing identity and unknown test-account availability are recorded |

M1 creates every package target, test target, project reference, shared protocol, and integration seam needed by later milestones. It precreates `ProfileStore`, `CredentialStore`, `PrivilegedIPCCodec`, `HelperClient`, `ZeoVPNHelperCore`, `VPNRuntime`, and `ZeoVPNBarUI` plus corresponding test targets, while freezing production behavior only in `VPNCore` and `PrivilegedIPC`. Exact reserved paths include `Sources/PrivilegedIPCCodec/**`, `Sources/HelperClient/**`, `Tests/PrivilegedIPCCodecTests/**`, and `Tests/HelperClientTests/**`. Later milestones may not edit `Package.swift`, Xcode project files, signing configuration, or M1-frozen contracts without stopping for coordination.

### Phase 1: Parallel implementation

| ID | Milestone | Dependencies | Owned files | Validation |
|---|---|---|---|---|
| M2 | [x] Implement stable profile envelope, versioned persistence, validation, recovery, and cleanup manifests | M1 | `Sources/ProfileStore/**`, `Tests/ProfileStoreTests/**` | Endpoint normalization, round-trip, atomic-write, permissions, rename, corruption recovery, cleanup-manifest persistence, known migration, and future-version rejection tests pass; corrupt and future-version originals remain byte-identical |
| M3 | [x] Implement Keychain credential lifecycle and attempt-scoped replacement | M1 | `Sources/CredentialStore/**`, `Tests/CredentialStoreTests/**` | Fake-store tests cover remember, memory-only, locked, update, forget, stale attempt, pending replacement, persistence warning, deletion outcomes, and error propagation; CredentialStore never writes profile state; explicit real-Keychain tests remain local |
| M4 | [!] Implement helper registration, strict bounded XPC, protocol negotiation, and bilateral peer trust (CI/codec/router/peer-trust implementation merged 2026-09-20; completion blocked on the live daemon lane per "Required live daemon integration") | M1 | `Sources/PrivilegedIPCCodec/**`, `Tests/PrivilegedIPCCodecTests/**`, `Sources/ZeoVPNHelper/**`, `Sources/HelperClient/**`, `Tests/HelperClientTests/**`, helper transport tests and bundle resources | CI covers strict JSON, limits, duplicate and unknown keys, wire/service version skew, and code-requirement fixtures; an Apple Development lane may cover the non-daemon XPC fixture; live registration and approval remain blocked until M4 exists and an appropriately signed and notarized app, administrator approval, and a dedicated test account are available |

M2, M3, and M4 can run concurrently because M1 creates their exact target boundaries and shared contracts first.

### Phase 2: Sequential integration

| ID | Milestone | Dependencies | Primary files | Validation |
|---|---|---|---|---|
| M5 | [!] Implement profile-scoped helper leases, journal, recovery, and safe unregister (CI lease, journal, recovery, and unregister-gate implementation complete 2026-09-24; completion blocked on the live daemon lane per "Required live daemon integration") | M4 | `Sources/ZeoVPNHelper/**`, lease-specific helper-client files, helper lease tests | Create/query/remove tuple and capability checks, traversal rejection, active and stale recovery, cross-profile isolation, helper restart, and unregister success/refusal cases pass; signed local lease run is recorded |
| M6 | [x] Add profile-scoped runtime coordination with a test-only fake engine (complete 2026-09-24; scope widened by user decision to the ProfileStore lease-intent ledger and dependency-only `Package.swift` edits, see the 2026-09-24 decision log) | M2, M3, M5 | `Sources/VPNRuntime/**`, `Tests/VPNRuntimeTests/**`, ledger parts of `Sources/ProfileStore/**` and `Tests/ProfileStoreTests/**`, `Package.swift` dependency lines | Two fake profiles run concurrently; attempt IDs reject stale events; runtime advances ProfileStore cleanup manifests from CredentialStore and helper outcomes; locked credential, persistence warning, deletion, independent failure, and cleanup cases pass |
| M7 | [x] Add foundation profile and helper-status UI plus development credential harness (complete 2026-09-24; scope widened by user decision to the `Package.swift` dependency lines, ProfileStore manifest quarantine and failed-unlink reporting, VPNRuntime retry including permanent failures, and VPNCore separator rejection, see the 2026-09-24 decision log; Manual UX checks remain for M9) | M2, M3, M4, M6 | `Sources/ZeoVPNBar/**`, focused UI tests | Profile CRUD, endpoint validation, corrupt-store recovery, helper denial/version states, and cleanup status are testable; credential fields exist only for adapter-declared slots; production UI does not imply a real backend exists |
| M8 | [!] Complete security and integration verification, plus helper quiesce, retry-capped `beginUnregister`, `cancelUnregister`, and gated unregister (moved from M7 by the 2026-09-24 decision; CI scope complete 2026-09-24, Apple Development fixture and live daemon lane blocked, see "M8 lane ledger") | M6, M7 | security and integration tests, bundle-verification scripts, CI workflow, helper unregister orchestration | Credential and lease-capability sentinels are absent from copyable adapters, profile files, journals, logs, errors, envelopes, explicit diagnostics, and process arguments; move-only wrappers expose only constant `redactedSummary` and no standard diagnostic conformance; malformed-client, lease-isolation, app/helper skew, crash recovery, and cleanup controls pass in their declared CI, Apple Development fixture, or notarized live daemon lane |
| M9 | [!] Complete documentation and foundation completion gate (docs, CI and hygiene scope complete 2026-09-25: docs describe the shipped app, CI and signed checklists in `CONTRIBUTING.md` and `docs/signed-verification.md`, `Taskfile.yml` as the single gate, pinned gitleaks and a private-content scanner; completion blocked on the Apple Development fixture and live daemon lane, see "M8 lane ledger") | M8 | `README.md`, `docs/**`, `CONTRIBUTING.md`, build documentation | Canonical local build is reproducible; required CI and signed local integration checklists are distinct and complete; docs describe only implemented behavior; eventual-public hygiene scan passes without private deployment data |

### Phase 3: Cross-repository work

**No work in this PRD.** Migration of live network configuration and retirement of external local tooling belong to the later split-routing and split-DNS PRD. No orchestrator task or agent phase should be created for Phase 3 here.

## Parallel ownership manifest

| Milestone | Exclusive write scope after M1 |
|---|---|
| M2 | `Sources/ProfileStore/**`, `Tests/ProfileStoreTests/**` |
| M3 | `Sources/CredentialStore/**`, `Tests/CredentialStoreTests/**` |
| M4 | `Sources/PrivilegedIPCCodec/**`, `Tests/PrivilegedIPCCodecTests/**`, `Sources/ZeoVPNHelper/**`, `Sources/HelperClient/**`, `Tests/HelperClientTests/**`, helper transport tests and resources |

ProfileStore owns the durable cleanup manifest. CredentialStore returns only idempotent credential outcomes. The helper returns only lease outcomes. M6 is the first milestone allowed to orchestrate all three.

## Validation strategy

### Required in CI

- SwiftPM build and unit tests
- Xcode app and helper build for the declared architectures
- Bundle-layout and property-list inspection without daemon registration
- Profile endpoint, schema, migration, corrupt-store recovery, cleanup-manifest, and future-version fixtures
- Keychain query and state-machine tests through a fake store
- XPC envelope, size, field validation, wire and protocol versioning, requirement-string grammar, exact identifier/Team substitution, forbidden-entitlement clauses, and negative ad-hoc requirement evidence
- Helper lease ID, CSPRNG failure, domain-separated verifier, constant-time comparison, traversal, cross-profile isolation, lost-capability recovery, and unregister tests in a non-root harness
- Runtime concurrency, stale-event, credential transaction, and independent cleanup tests
- Secret sentinel scan over serialized state, logs, errors, and diagnostic descriptions
- Repository secret scan

### Required Apple Development fixture

This mandatory maintainer fixture validates signed build mechanics without claiming LaunchDaemon registration. It must run without LLDB attachment. Record the test date, macOS version, app/helper build identity, code-signing identity class, effective flags and entitlements, and sanitized result artifact.

What is still open is tracked in [#149](https://github.com/vtmocanu/zeo-vpn-bar/issues/149).

- Confirm the Integration build omits `get-task-allow` and every other debug trust weakening
- Compile both build-expanded requirement strings with the public Security parser
- Exercise a non-daemon bilateral XPC fixture: a wrong app ID or signer never reaches the listener delegate, and a wrong service ID or signer invalidates the client connection before trusted traffic
- Real Keychain remember, locked access, update, forget, profile deletion, and retry behavior, and two fake profile lifecycles stopped or deleted independently, moved to the distribution PRD's signed fixture app (2026-09-25 decision)

### Required live daemon integration

This mandatory lane was written as blocked until the app is appropriately signed and notarized for a dedicated test account with administrator approval. The 2026-10-07 decision superseded "Apple Development alone is insufficient" for local verification (results below); notarization remains required for distribution. M4, M5, and M9 remain incomplete until the remaining cases below pass. Record the test date, macOS version, app/helper signing identity class, approval state, and sanitized result artifact.

What is still open is tracked in [#149](https://github.com/vtmocanu/zeo-vpn-bar/issues/149).

#### Live helper lane results (2026-10-07, macOS 26.7, Apple Development, not notarized)

Build: `task app:build-live` at `cc4d3d4` (run `lh3`), verified by `task app:verify-live`; installed in `/Applications`, no quarantine attribute.

- Pass: first registration from the app (Install Helper; status `notFound` before the first registration, fixed in LH3), approval in System Settings Login Items, launchd started the daemon (running, never exited).
- Pass: the app connected to the helper, both sides passed their code-requirement checks, negotiate and health returned ready with 0 active leases.
- Pass: Data Protection keychain read from the signed app without a provisioning profile (no `-34018`). Saving with Remember is not yet measured.
- Pass: one AnyConnect profile with a client certificate connected from the app: `utun256` up with the pushed MTU and a `/32` address, the runner ran as reserved UID 34000 under the helper; after disconnect no `utun` at 256 or above and no runner remained.
- Found: register reports an error while approval is pending, and approval is not refreshed without app activation (LH4, fixed at `743e712` and `0bd037b`; host rerun pending); a wrong passphrase or password is still reported as sign-in rejected (PRD #3 follow-up).
- Open at that run: concurrent two-profile run (GlobalProtect with a second factor plus AnyConnect), deny, replace and stale registration, unregister with no, active and stale leases, daemon crash, a dedicated test account, macOS 14.

#### Concurrent signed-app run (2026-10-15, macOS 26.7, Apple Development)

Build `947be7cd6893cd31cb56fa90e0f769696985175c`, run `live-20261015-03`: `task app:build-live` and separate `task app:verify-live` passed. The installed bundle matched the frozen build and passed strict signature verification. The user removed the previous helper and quit the app before replacement; launchd confirmed the old service was absent. After installing the new build, the helper ran, the UI showed paused, and the user selected Resume Helper and reported ready.

- Pass: the user connected GlobalProtect and then the AnyConnect client-certificate profile concurrently from the app. Two runners were direct children of the same helper with distinct reserved UIDs 34000 and 34001. `utun256` and `utun257` were UP/RUNNING, each with an IPv4 address; MTUs were 1326 and 1303 respectively.
- Pass: disconnecting GlobalProtect removed its runner and `utun256`; the certificate profile retained the same runner PID, UID 34001, and active `utun257`.
- Pass: disconnecting the certificate profile left no runner and no tunnel interface numbered 256 or above. The helper retained the same PID throughout and launchd recorded no exit.
- Not measured: reverse disconnect order, internal DNS or routed application reachability, Remember/Forget, locked Keychain, the approval-required/Check Again/banner regression, negative/dedicated-account controls, macOS 14, or distribution acceptance. This run does not close those items or the PRD.

#### Provisioned credential follow-up (2026-10-15)

The combined routing/DNS branch at `7782a13` includes the Keychain changes.
Its provisioned signed app, run `live-20261015-06`, has user-reported UI lifecycle
acceptance for one GlobalProtect login credential: Remember, retrieval without a
VPN login-password prompt after quit/reopen, and Forget with the expected login
prompt after another quit/reopen. No independent Keychain item query or OSStatus
was queried. See the canonical [dated evidence and remaining gaps](../docs/live-helper-verification.md#provisioned-login-credential-lifecycle-2026-10-15),
including the passing source gate and frozen/installed checks, profile expiry
and renewal requirement. This supersedes the earlier pending save/Forget claim
only for that journey, not certificate-passphrase saving, locked access,
replacement/update or failure/retry recovery. It does not close this PRD.
At the time of that run, PRD #4's root measurement was pending and production DNS and routes were not implemented; for later root results see [the December runs](../docs/live-helper-verification.md#local-network-silent-gateway-left-out-route-and-bound-check-cases-2026-12-31).

Live daemon matrix, compared with the recorded runs on 2026-12-31. A line is ticked only where a run is recorded; all of them used Apple Development signing, without notarization and without a dedicated test account:

- [x] Register, approve and query the launch daemon: `lh3`, 2026-10-07 (above).
- [ ] Deny the approval.
- [x] Replace the app and register its helper: `live-20261015-03`, 2026-10-15 (above), with the old helper removed first; and [2026-12-31](../docs/live-helper-verification.md#helper-removed-and-installed-again-2026-12-31), with the old helper still registered and then restarted.
- [x] Unregister with no leases: the same two runs.
- [ ] Unregister with active leases, with stale leases, and with a cleanup failure.
- [x] Both public requirement setters accept the right peer: `lh3`, 2026-10-07 (above).
- [ ] Both requirement setters refuse a wrong peer, against the registered daemon.
- [ ] Inspect process arguments, environment, journal, and log output of the installed app and daemon for sentinels. Recorded so far: the automated tests of the auth and tunnel child processes ([sentinel channels](../docs/verification.md#sentinel-channels)), and the number of leases and engine records in the live journal.
- [ ] Move the app; and replace it without restarting its helper, to verify stale registration and version-skew recovery. The state was seen and the app reports it since ([#29](https://github.com/vtmocanu/zeo-vpn-bar/issues/29)); no live check of that report is recorded.

### Manual UX

- Profile validation displays a field-specific error without losing edits.
- Denied, missing, disabled, or incompatible helper leaves profile editing available and privileged controls disabled with one actionable status.
- Locked Keychain waits without prompting for replacement.
- Failed credential or lease cleanup remains visible and retryable after restart.
- Production foundation build contains no active fake Connect action.

### M8 lane ledger (2026-09-24)

CI means the jobs in `.github/workflows/test.yml`, run locally on macOS 26 with Swift 6.3.2. GitHub has not run them (account billing block). Secret classes: credential (C) and lease capability (L).

| Control | Lane | Status | Evidence or blocking reason |
|---|---|---|---|
| Sentinels in copyable adapters (C, L) | CI | Pass | Sentinel tests over the client, router, coordinator, `HeldLease` and the whole app model, during and after a session. They see reachable stored state only, not static, global, closure-captured or raw-pointer storage |
| Sentinels in profile files and the diagnostic export (C, L) | CI | Pass | Five recovery reasons, each form planted |
| Sentinels in journals | CI (L); structural (C) | Pass | Journal allowlist and file scans. A credential cannot be encoded in the journal. A running daemon's journal needs the live daemon lane |
| Sentinels in logs and process arguments | CI, static only | Pass | A repository-wide ban on listed console, stdio, logging and process-launch APIs, with planted controls; the daemon plist rejects `ProgramArguments` and `EnvironmentVariables`. Runtime log, argv and environment inspection: live daemon lane, blocked |
| Sentinels in errors and envelopes | CI | Pass | Client, codec, router and malformed-capability sentinels; the capability appears only in the three wire messages that carry it |
| Move-only wrappers: constant `redactedSummary`, no diagnostic conformance | CI | Pass | Constant `redactedSummary` on the two types that have one (`SecretBytes`, `LeaseCapability`) is pinned by unit tests. No diagnostic conformance on eight secret-bearing move-only types: `Scripts/check-noncopyable-secrets.sh`, must-not-compile fixtures plus a symbol-graph denylist that sees cross-module conformances. Re-verify at Swift 6.4 (SE-0499) |
| Malformed client | CI | Pass | Codec, router and malformed-capability tests. Untrusted-caller rejection needs the Apple Development fixture and the live daemon lane, both blocked |
| Lease isolation | CI | Pass | End to end through the real router and a real coordinator, including a lease-ID-only swap |
| App/helper skew | CI | Pass | Version skew through the real router. App move/replace and stale registration: live daemon lane, blocked. Incompatible-helper replacement: recorded limitation |
| Crash recovery | CI, in process | Pass | Journal and manifest restart tests; the "helper restart" test swaps the router in process and is not a process crash. Live, 2026-11-20 and 2026-11-27: the installed helper was killed with one IPv4 tunnel up, in an Apple Development signed route-slice build, and its restart cleaned up ([results](../docs/live-helper-verification.md#route-slice-live-result-2026-11-20)). Not shown by those runs: that a crash leaves no secret in crash reports or other artifacts; still open |
| Cleanup and gated unregister orchestration | CI | Pass | Removal actor, UI and runtime gate tests, end to end over the real client, router and coordinator; the must-not-compile check for forged unregister evidence |
| Platform-side `requirePermission` inside the live unregister, and `SMAppService` unregister with no, active or stale leases | Live daemon | No leases: pass. Active or stale leases: open | CI compiles the live lane (`live-xpc-build`) but runs it nowhere. Removal with no leases is recorded for 2026-10-15 and 2026-12-31, see "Live daemon matrix" |
| Signed build flags, requirement parser, bilateral XPC fixture, real Keychain, two fake lifecycles in a signed build | Apple Development | Blocked | Originally blocked with 0 valid signing identities; no non-daemon XPC fixture exists and a `#if DEBUG` fake cannot reach a signed build. 2026-10-07: signed build flags, the live bilateral XPC round trip and a real keychain read passed. 2026-10-15: the provisioned app at `7782a13` has user-reported save/relaunch retrieval/Forget acceptance for one GlobalProtect login credential; see [dated evidence and remaining gaps](../docs/live-helper-verification.md#provisioned-login-credential-lifecycle-2026-10-15). The remaining credential matrix and fake lifecycles stay open |

Recorded residuals: a second app instance is not prevented. `HelperRemoval.live(client:)` over a caller-written transport, and an alias of `HelperRemoval`, are confined by source scans, not by the type system. Many suites keep a 5-second wall-clock wait that can flake under a process stall. No single test composes the app model, the runtime gate and the real helper stack; the two halves are each covered.

## Success criteria

- The repository produces a launchable universal app bundle with an embedded helper and repeatable local build.
- Profile persistence is versioned, atomic, validated, contains no credentials, and rejects unsupported future versions without rewrite.
- Remembered password and passphrase items are device-local and independently replaceable or forgettable.
- Authentication-triggered replacement is attempt-scoped and cannot overwrite a saved value from a stale event.
- The helper rejects unauthorized, malformed, oversized, path-traversal, cross-profile, and protocol-incompatible requests.
- Foundation helper operations are limited to negotiation, health, profile-scoped leases, signed-app recovery authority, and unregister quiescing under one fixed root-owned parent.
- Two fake profile lifecycles operate concurrently without shared global process state.
- Required CI gates and the Apple Development fixture pass, and the mandatory live daemon lane has a recorded passing run with an appropriately signed and notarized app, administrator approval, the dedicated test account, and the declared debug-entitlement constraints.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Helper signing differs across CI, local development, and release | Registration or peer validation fails late | Keep CI fixture-based, use Apple Development only for non-daemon signed fixtures, and keep live daemon acceptance blocked until the distribution PRD supplies appropriately signed and notarized artifacts |
| XPC decoding accepts resource-exhaustion payloads | A local caller pressures a root process | Check byte limit before decode; enforce element and string limits; reject unknown versions and operations |
| Keychain integration prompts or hangs CI | Tests become flaky | Use fake store in CI; keep real-Keychain checks explicit and local |
| Profile and Keychain changes cannot be atomic together | Deleted profiles orphan secrets or replacement loses a valid value | Use attempt IDs, state separation, ProfileStore-owned cleanup manifests, retry, and never claim cleanup before confirmation |
| App/helper protocol changes strand an older helper | Privileged work becomes unsafe or unavailable | Negotiate every session, disable privileged actions on mismatch, and provide unregister or replacement recovery |
| Profile schema changes destroy unknown data | User configuration is lost | Migrate known older versions only; reject future versions without rewrite; retain validated backups |
| Swift secret values cannot be guaranteed zeroized | Memory may retain copies | Minimize lifetime and copies, use mutable bytes where practical, zero best-effort, and make no guarantee |
| Parallel milestone work conflicts in shared files | Integration delay | M1 creates frozen contracts and targets; Phase 1 follows exclusive directory ownership |

## Follow-up PRDs

The coordinated sequence after this foundation is tracked in [docs/prd-plan.md](../docs/prd-plan.md). The next PRDs cover OpenConnect, OpenVPN, split routing and split DNS, product UX and resilience, then signed distribution and public-readiness review.
