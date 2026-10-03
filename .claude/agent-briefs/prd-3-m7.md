# Brief: PRD #3 M7 — OpenConnect adapter and runtime challenge support

- **Base:** `main` @ `5d51b0e` (M1, Phase 1 and M3 merged; M3 merge `f8191d9`).
- **Branch / worktree:** `feature/prd-3-m7-adapter` in `../zeo-vpn-bar-p3-m7`. The worker writes only here. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. `.claude/agent-briefs/prd-3-m1.md` (A1 as revised by A2-A7) is the frozen contract; A1.7 (VPNRuntime), A1.8 (HelperClient), A1.13 (mapping tables) and A1.14 (scans) are M7's. `.claude/agent-briefs/prd-3-phase1.md` records what M2, M4, M5 and M6 shipped; `.claude/agent-briefs/prd-3-m3.md` records the runner (A1-A8). This brief is M7's spec layer: scope, carry-ins, design questions, check-in protocol, dated amendments.
- **Roles:** worker = Codex peer `zeo-vpn-bar-a5` (design plan, code, tests). Steerer and reviewer = the lead Claude session (verdicts, lead-run `task` gates, merge, PRD updates). The user approves the plan gate and every merge.
- **Status:** G0 (sandbox probe) and G1 (plan) pending.

## What M7 must deliver

The PRD's Phase 2 row M7: "OpenConnect adapter and runtime challenge support: auth-runner launch and verification, failover, challenge submit and cancel, engine operations through the client, cleanup executor for client identities, production registry wiring."

- **Owned files:** new `Sources/OpenConnectEngine/**`, `Tests/OpenConnectEngineTests/**`, `Sources/VPNRuntime/**` (and its tests under `Tests/VPNRuntimeTests/**`), `Sources/ZeoVPNBar/Composition/AppComposition.swift`, the `noEngineShipsInSources` scan in `Tests/VPNRuntimeTests/Acceptance/HygieneAcceptanceTests.swift`, `Tests/ZeoVPNBarUITests/Acceptance/ProductionHonestyAcceptanceTests.swift`. Anything else needs an authorized edit recorded here as an amendment first.
- **PRD sections it implements:** "Authentication (auth runner)" (the app side: launch, verification, frame exchange, caps, diagnostics ring), "Runtime and adapter" (all of it), "Credentials and client identities" (slot declaration, connect-time identity read, the `removeClientIdentity` executor), the app half of "Stop and teardown".
- **PRD validation column (all must pass in CI, unprivileged):** concurrent profiles; after `cancel`, a runner that sends no terminal frame within a short grace (about 2 s) is killed with SIGKILL and reaped, and the attempt ends as cancelled (M3 A3); runner verification failure; stale-form rejection; failover and its codes; stop during auth and during tunnel; credential wiping; identity cleanup; the engine allowlist and the rewritten honesty test.
- **Frozen obligations from the M1 brief (A1.7, A1.13):**
  - `PrivilegedHelperClient: HelperEngineService` conformance and production wiring (`RuntimeDependencies.engineService`).
  - `EngineRequestError` from `EngineStartParameters.init` ends the attempt with `.failed(.invalidAuthResult)` plus exactly one fixed diagnostic line `auth result rejected: <case name>`, no value.
  - `RuntimeCoordinator.readiness(profileID:) async throws -> EngineProfileReadiness?` (nil when no adapter is installed), for M8.
  - L5: a wrong prompt throws `.stalePrompt`, and so does a `promptID` argument that differs from `response.promptID`; the response is wiped either way; the connect timer restarts on a submitted answer.
  - `ProfileRuntime` stops ignoring `.metadataReceived` and `.reconnecting`.
  - Every row of both A1.13 mapping tables (wire exit reason to `EngineFailureReason`, including the two `null` rows; `AuthFailureCode` to app event) and the four app-side-only rules, each with its own test.
  - One `RunnerStreamBudget` per stream for the stream's lifetime; a flood test: 65 frames within one second ends the attempt with `engineCrashed` (M1 A4 item 4).
  - `RunnerFrameIO.readFrame` is blocking: one dedicated thread per stream, never Swift's cooperative pool (M1 A3 U).

## Carry-ins from earlier rounds (each must be closed or explicitly re-carried with a reason)

1. **M3 A3 (required):** the cancel backstop. After sending `cancel`, `AuthRunnerLauncher` (or the session that owns it) waits a fixed grace constant (about 2 s) for the terminal frame, then sends SIGKILL to the unreaped auth runner, reaps it, and ends the attempt as cancelled. The 60 s automated-phase timeout does the same. Test: a runner stub that never answers is killed within the grace, and no zombie or descriptor remains.
2. **M1 A1.14:** add the existence and positive-match assertion for `Sources/OpenConnectEngine/AuthRunnerLauncher.swift` to `Tests/IntegrationTests/RepositorySourceScanTests.swift` (authorized edit E1). Launcher tokens are the allowlisted set only; any further token is an amendment, one token at a time, with a reason.
3. **Phase 1 A25 item 4 / reviewer-int 2:** re-check the comments on `.removeClientIdentity` in `Sources/VPNRuntime/ProfileCleanupDriver.swift` and on `UnavailableHelperEngineService` in `Sources/VPNRuntime/EngineLeaseHandle.swift`; once M7 implements them, they must describe what the code now does.
4. **Phase 1 A6 / tester-m6 N6:** a pending `removeClientIdentity` step plus a new reference to the same identity ID fails `identityInUse` on every retry. Decide (G1) whether the executor treats "referenced again" as a terminal skip, a retry, or something else, and test it.
5. **Phase 1 R N1 (reviewer-m6):** `Sources/ZeoVPNBar/Model/AppModel+Store.swift` saveDraft `.edit` rebuilds the profile without `existing.backendExtension`, so an edit would drop the extension and the sweep would delete the released identity. The file is M8's. Default: re-carry to M8 with the reason that no M7 path edits a profile. If your plan finds an M7 path that triggers it, propose an amendment instead.
6. **M1 A1.18 O3:** decide how `tunnelUp`'s interface name, metadata, reconnecting and diagnostics reach the UI. Constraint: no new `ProfileRuntimeState` case. M8 consumes the result, so the API must be stable enough for M8 to build on without reopening VPNRuntime.

## Edits outside owned files (authorized)

- **E1:** `Tests/IntegrationTests/RepositorySourceScanTests.swift`, carry-in 2 only.
- Any other edit outside the owned files (`Package.swift`, `Taskfile.yml`, scans, the Xcode project, `Sources/ZeoVPNBar/**` other than `AppComposition.swift`, M5's helper code, M6's ProfileStore) needs an amendment first. Propose it at a check-in with the exact diff and the reason the owned files cannot hold it. A test runner executable or test-support target that needs a `Package.swift` change counts.

## Design questions (answer in the G1 plan; cite file:line at `5d51b0e` for every mechanism you rely on; label each claim measured or inferred)

1. **Launching and verifying the auth runner.** How `AuthRunnerLauncher` spawns the runner (allowlisted `posix_spawn*` tokens only; `POSIX_SPAWN_CLOEXEC_DEFAULT` with the socket end made inheritable; signal mask and defaults reset; descriptors 0-2 to `/dev/null`; empty environment; fixed arguments), where it finds the runner in the bundle, and how `RunnerVerifier.verifyRunningProcess` runs on the unreaped child before the first byte is written. Which seam lets tests run without an installed identity, and why that seam cannot weaken the production path (the verification path is compile-time, owned by `RunnerTrust`; no M7 code may contain `ZEOVPN_ADHOC_RUNNER`).
2. **What CI runs against.** Which auth tests drive the real `OpenConnectRunner` binary against M3's fake gateway (`Tests/OpenConnectRunnerTests/FakeGateway/`), and which drive a scripted runner stub speaking `EngineRunnerProtocol`. How each test binary gets built and located, and whether that needs a `Package.swift` amendment. At least one end-to-end auth test through the real runner is expected unless you show it cannot run unprivileged.
3. **The auth session state machine.** Frame reader thread, budgets, `maximumFramesPerAuthAttempt`, `maximumFormRoundsPerAttempt`, the 16-line diagnostics ring, prompt-ID mapping to `GatewayAuthForm`, how `submitChallengeResponse` / `cancelChallenge` reach the runner, and how every terminal path (success, failure frame, protocol violation, exit without terminal frame, timeout, user cancel, `stop()`) reaps the child exactly once. How this stays race-free under `task test:tsan`.
4. **Timers.** Where the 60 s automated-phase timer lives (`RuntimeTimeouts`, the session, or both), how it pauses while a prompt waits for the user and restarts on an answer, and how it covers several endpoint candidates.
5. **Secrets.** Every path a secret takes on the app side: Keychain slot to `AttemptCredentials`, into the `appToAuth` frame; cookie and passphrase from the auth result into `EngineStartParameters`; the PKCS#12 through M6's bounded connect-time reader into `pkcs12Chunks`; challenge answers from `ChallengeResponse` to the frame. No `String`, `Data` or growable buffer; `task check:move-only-secrets` stays green and gains entries for any new secret-bearing type. Show that `EngineSession.start` returns only after `engine.start` was sent or the attempt ended, so the runtime's wipe on return is correct.
6. **Tunnel phase.** After `engine.start` returns `starting`: how the session learns `up`, metadata, reconnecting and exit (`engine.status` never waits; polling interval and its cost, or another mechanism with its file:line), how wire states map to `EngineEventKind`, and how `stop()` ends the engine within the app's 15 s disconnect timeout (the helper's own stop takes up to 5 s).
7. **Failover and the connect URL.** Failover runs in the runner (M3 A5). What the app adds: candidate list order, the check that the auth result's connect URL host is one of the profile's endpoints, and the failover codes surfaced as events.
8. **O3 (carry-in 6).** The API that carries interface name, metadata, reconnecting and diagnostics to the UI, and how it is cleared when the attempt ends.
9. **Cleanup executor.** `removeClientIdentity` in `ProfileCleanupDriver` through M6's store API, retry semantics, carry-in 4.
10. **Concurrency.** Two profiles authenticating and tunnelling at once: what is per-attempt, what is shared, and what test proves independence (cancel one while the other proceeds).
11. **Sandbox reach (G0).** Before any code: loopback bind, a write to each writable root, `git update-ref` and a commit (staging explicit paths only), `task deps:openconnect` or a confirmed stack cache hit, and a filtered `swift test --disable-sandbox`. Report each result. If something is blocked, say exactly which command you need run; the lead runs it and returns the output. Settings: `.claude/agent-team.md` "Codex worker sandbox".

## Quality gates (from `.claude/agent-team.md`)

Every command lives in `Taskfile.yml`; name targets, never command lines. Run on macOS OUTSIDE `devbox run`/`devbox shell`: `devbox install`, then `PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" task <target>`. `task` exits 201 when a target fails. Inside the Codex sandbox, use `swift build|test --disable-sandbox`; the lead runs the `task` targets outside any sandbox at each gate.

- whole gate: `task gate` (serial, fail-fast; ~16 min measured). Required green before the merge gate.
- inner loop: `task build`, `task test`, `task check:move-only-secrets`, `task test:tsan` (red with a ThreadSanitizer report = real race; red without one = known 5 s wait flake, rerun once and say so)
- bundle: `task app:build`, then `task app:verify`, `task app:verifier-controls`
- content: `task check:public-content`, `task scan:secrets`, `task check:private-content` (local only)

## Check-in protocol (steer and execute)

- Gates where the worker stops and waits for a verdict (blocking `ask` to the lead):
  - **G0 sandbox:** the probe results from design question 11. No code before the lead acknowledges.
  - **G1 plan:** answers to the design questions, the file list, the test list mapped to the validation column and every frozen obligation above, the order of slices (smallest end-to-end slice first; the riskiest assumption checked earliest), and any proposed amendment. No code before APPROVE (probes in a scratch directory are fine).
  - **G2 each slice:** commit SHAs, scoped results with exit codes, what's next.
  - **G3 merge readiness:** every carry-in closed or re-carried, residuals listed, lead-run full `task gate` EXIT=0 at a named SHA.
- Routine check-ins about every 15 minutes of active work (non-blocking `dispatch`, awaited at the next check-in): done (SHAs), next, blockers, questions.
- Every verdict names the SHA it reviewed. A verdict on an older SHA does not cover newer commits.
- The worker never pushes, merges, edits the PRD or edits briefs other than appending a report line under "Reports". The lead does those.

## Rules

- Private organization names, private hosts, credentials, usernames and local absolute paths never enter a tracked file, a commit message, a test fixture or a report quoted into one. Use `Work VPN`, `Profile A`, `vpn.example.com`. Address literals in tests use documentation ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- Take ideas from other projects, never code; never name them in anything tracked.
- Stage by explicit path. No `git add -A`. No amends or force-pushes after a SHA is sent for review.
- Avoid em dashes in commit messages. Commit messages end with the attribution line the worker's environment requires.
- Label every claim measured or inferred; lead every report with the SHA it read.
- Swift 6.0-compatible move-only idioms (M1 brief preamble): bind before `switch consume`, `with…Bytes<R>` cannot return `SecretBytes` (fill an outer builder), no multi-pattern case labels in a consuming switch, no `deinit` on `~Copyable` types.

## Reports

## Amendments

### A1 — 2026-10-03: G1 plan decisions (lead; user approved the plan with C1 and C2)

- **Plan approved** as submitted at `71ce403` (worker G1), with C1 and C2 below. Slices S1-S4 in the submitted order.
- **C1 (identity path):** the adapter does not re-derive `identities/<id>`. ProfileStore exposes the path through one public accessor (E6), so the path is built in one place.
- **C2 (carry-in 4):** when a pending `removeClientIdentity` step finds the identity referenced by a live profile, the step completes without deleting: ownership has moved to that profile, whose own cleanup and the orphan sweep cover the file. No permanent EBUSY failure. Test it, including the reference check and removal being atomic in the store.
- **O3 (carry-in 6):** new `RuntimeConnectionDetails` with a coordinator query and a defaulted observer; `EngineEventKind` gains `diagnosticsUpdated([EngineDiagnosticLine])`. This reopens a frozen M1 contract and is recorded in the PRD decision log at M7 close.
- **Tunnel phase:** one serial `engine.status` poll per live session every 500 ms.
- **App-side identity read failure** before auth maps to `identityFileFailed` (closest frozen reason).
- **Carry-in 5** re-carried to M8: no M7 path edits profile fields.

**Authorized edits (in addition to E1):**
- **E2:** `Package.swift`: test-only `OpenConnectEngineTestDriver` executable target under `Tests/OpenConnectEngineTests/Fixtures/Driver`, and the `OpenConnectEngineTests` dependencies on it and on the FakeGateway `OpenConnectRunnerTestSupport` product, exactly as in the G1 diff.
- **E3:** `Scripts/check-noncopyable-secrets.sh`: the container entry `OpenConnectEngine:AuthFrameHandoff` only.
- **E4:** `Sources/ZeoVPNBar/Model/AppModel.swift`: pass `engineService:` to the `RuntimeCoordinator` initializer only.
- **E5:** `Tests/ZeoVPNBarUITests/CompositionTests.swift`: the production-graph test expects OpenConnect available and OpenVPN not installed.
- **E6:** `Sources/ProfileStore/**`: one public accessor for a client identity's file path (or `ProfileStorePaths.identityFile` made public), plus its test. No other ProfileStore change.

### A2 — 2026-10-03: GlobalProtect portal gateway host (user decision)

- Measured by the worker (S2, real runner): a GlobalProtect portal that returns a gateway whose host is not one of the profile's endpoints is refused with `invalidAuthResult`, with no `authenticated` event and no `engine.start` (`aPortalGatewayHostAbsentFromTheProfileIsRefusedWithoutRelaxingTheHostCheck`).
- **User decision:** keep the PRD rule. Portal-mode users list every gateway host as an endpoint. No code change. M8 (editor hint) and M9 (docs) carry the user-facing explanation; the lead records it in the PRD at M7 close.

### A3 — 2026-10-03: decision authority (user)

- The user delegated M7 decisions to the lead and the worker jointly ("u and buddy decide"). A decision stands only when both agree and is recorded here as an amendment; on disagreement the lead returns both positions to the user. This includes amendments, plan changes and design rulings. The lead still stops for the user before merging into `main` or pushing.

### A4 — 2026-10-03: test load (lead + worker, agreed)

- The four signed-child suites in `Tests/OpenConnectEngineTests/` (`LauncherAndSessionTests`, `RealRunnerGatewayTests`, `AuthPipelineTests`, `RuntimeAuthLifecycleTests`) are `.serialized`: native child startups no longer burst across parameterized cases. Concurrent-profile coverage stays concurrent inside its own test. No existing runtime wait or production timer changes.
- Measured context: zero-report 5 s wait failures in existing acceptance tests (CredentialJourney:94, T3b:177) appeared only in full TSan runs whose wall time doubled (~40 s to ~80 s). The lead's own full gate run in the same worktree overlapped those runs, so part of the load was the lead's.
- Process: the lead runs gates only in a separate detached checkout at the named SHA, and never while the worker runs a full suite; the worker states in each G2 ask that it is not running a suite.

### A5 — 2026-10-03: shared test wait budget (lead + worker, agreed)

- Measured: with the signed-child suites serialized (A4), an isolated full TSan run at `a3dc614` still failed only existing 5 s readiness waits (SharedCredentialStoreAcceptanceTests:20) with zero TSan reports, at host load averages around 60-95 caused by unrelated processes. This is the documented "5 s wait-budget flake" of `.claude/agent-team.md`.
- Decision: the shared test wait helpers default to a finite 30 s instead of 5 s. A condition that never arrives still fails. No production timeout, kill grace, manual-clock step or asserted state changes. One separate commit.
- **E7 (authorized):** `Tests/ZeoVPNBarUITests/Support/UIHarness.swift` and `Tests/ZeoVPNBarUITests/Acceptance/AcceptanceRig.swift`, the wait defaults and the one explicit session-start readiness wait only.
- The worker enumerates every 5 s wait helper and every negative use (a wait expected to time out) across `Tests/**` before editing, so none is missed and no negative wait silently grows to 30 s. The lead updates the gate note in `.claude/agent-team.md` once the change merges.
- **E8 (authorized, A5 scope):** `Tests/IntegrationTests/Support/IntegrationEngine.swift`, the `eventually(timeout:)` default only (5 s to 30 s). Worker audit at `7d8e329`: seven 5 s wait helpers and one explicit 5 s readiness call across `Tests/**`; no wait expected to time out; `Acceptance.holds(for:)` (200 ms) and the 1 s gate watchdog unchanged.

### A6 — 2026-10-03: test driver build order (lead + worker, agreed)

- Measured (lead, fresh detached checkout at `c550c55`): `task build` failed with `ld: library 'openconnect' not found` linking `OpenConnectEngineTestDriver`, because root `swift build` builds every executable target and `build`/`build:release` do not depend on the stack. Library builds must not need the stack (same class as M3 G3).
- **E2 revision (authorized):** root `Package.swift` drops the `OpenConnectEngineTestDriver` executable target and the test target's dependency on it (keeps `exclude: ["Fixtures/Driver"]`). A nested local package at `Tests/OpenConnectEngineTests/Fixtures/Driver/` (own manifest, depends on the root package's `OpenConnectRunnerCore`, `EngineRunnerProtocol`, `VPNCore` products) holds `Sources/main.swift`, unchanged. The root manifest never references it (it imports root modules, so a root dependency would be a cycle).
- **E9 (authorized):** `Taskfile.yml`: new `test:engine-driver` (runs `deps:openconnect`, then `swift build --package-path Tests/OpenConnectEngineTests/Fixtures/Driver --scratch-path .build/engine-test-driver --product OpenConnectEngineTestDriver`); `test` and `test:tsan` call it in place of `deps:openconnect`. `build` and `build:release` unchanged. CI calls `task test` / `task test:tsan` (`.github/workflows/test.yml:99, 222`), so no workflow change.
- The fixture locates the driver at `<repo>/.build/engine-test-driver/debug/OpenConnectEngineTestDriver`, fails with a message naming `task test` when absent, and builds nothing itself. The child is debug and uninstrumented; TSan covers the test process.
- M3 `AnyConnectGatewayTests.swift:1611` EAGAIN under load: inferred to be the fixture's 15 s app-side receive timeout; not reproduced; no M3 edit. Recorded for the PRD at close.

### A7 — 2026-10-03: client certificate import interoperability (lead + worker, agreed)

- Measured (worker, scratch probe, synthetic RSA-2048): M6's structural precheck accepts every file tried. `SecPKCS12Import` (M6 validation) accepts the legacy export form (SHA1 MAC, RC2/3DES bags) and refuses PBES2/AES-256-CBC exports from GnuTLS (the fake gateway's file) and LibreSSL 3.3.6 with `errSecDecode` (-26275), although their MACs verify. An EC export aborted inside `SecPKCS12Import`, consistent with the existing M6 explicit-curve residual.
- No M7 code change. Carry to M9: import the maintainer's real certificate and record the result; if refused, document re-export in the legacy form. Follow-up PRD decides whether validation should use the bundled GnuTLS so the app does not refuse files the engine accepts.

### A8 — 2026-10-03: UI test mirror wait (lead + worker, agreed)

- Measured (worker, full TSan run on the S3 tree): `ProfileEditingTests.swift:149` `editor.appliesOnNextConnect` false, zero TSan reports. The test waits for the coordinator attempt and the fake session, but the assertion reads `AppModel.runtimeStates`, mirrored later on the main actor; nothing waits for the mirror (a pre-existing test race).
- **E10 (authorized):** `Tests/ZeoVPNBarUITests/ProfileEditingTests.swift`, `renameDuringAttempt` only: wait with the existing `eventually` helper until `model.runtimeStates[profile.id]?.attemptID == first` before constructing the editor. No other change.

### A9 — 2026-10-03: S3 approval and the unexplained TSan stall (lead)

- S3 approved at `2da8ed9` (implementation `ec91457`, E10 `2da8ed9`). Lead gates in a fresh detached checkout: build, build:release, move-only, test (1,150 tests) and test:tsan (0 reports) all EXIT=0.
- One full TSan run froze at about 7 s with 17 threads waiting in the sanitizer's slot lock and no M7 launch, kill or wait stack in the sample; the holder was not identified. It did not recur in 6 further worker runs or the lead run. Recorded as an unexplained sanitizer stall, not shown harmless; G3's full `task gate` watches for it, and a recurrence reopens it as a defect.
- **E11 (authorized, S4):** `Tests/ZeoVPNBarUITests/HonestyAndHygieneTests.swift`, `productionIsHonest` and its title only. OpenVPN keeps `.notInstalled`, no slots, `backendNotInstalled`; an incomplete OpenConnect profile expects `.unavailable(.helperNotReady)`, no slots (the adapter declares none without settings; complete-profile slots belong to the owned acceptance rewrite), no prompts, and `profileIncomplete` from a direct connect before any credential or helper call. Counting helpers and no-call assertions stay; no scan or sentinel test changes.

### A10 — 2026-10-03: S4 approval and G3 readiness (lead)

- S4 approved at `b69aa10`. Lead-run full `task gate` in a fresh detached checkout at `b69aa10`: EXIT=0, every member ran (build, build:release, build:live-xpc, test 1,152 tests, test:tsan 1,152 tests with 0 ThreadSanitizer reports and no stall, move-only, forged-removal, app:build/verify/verifier-controls, integration settings, signed-verifier controls, public-content, scan:secrets, scanner and scan-deps self-tests, build-lock). `task check:private-content` EXIT=0.
- Carry-ins: 1-4 and 6 closed; 5 re-carried to M8. Residuals carried at close: A7 certificate import interoperability and the EC abort (M9, follow-up); A2 portal gateway hosts (M8 hint, M9 docs); A6 M3 receive-timeout inference; A9 sanitizer stall (unexplained, no recurrence in the G3 gate).
- **G3: ready to merge.** Merge and push wait for the user.
