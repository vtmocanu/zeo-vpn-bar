# Brief: PRD #1 M6 — Profile-scoped runtime coordination with a test-only fake engine

- **Base:** local `main` @ `a71ac75` (34 commits ahead of `origin/main` @ `46c0bd4`; unpushed; `origin/main` is an ancestor, so the local tip is the branch point).
- **Branch / worktree:** `feature/prd-1-m6-runtime` in `../zeo-vpn-bar-m6`.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, design (DRAFT until frozen), roster, dated amendments. It is tracked (not gitignored); sweep it with `git grep`.
- **Status:** IMPLEMENTATION COMPLETE 2026-09-24 at `eaf0c39` (review rounds 1–3 closed; A1–A5). Design frozen at `cc5b26e`. A design change after the coder spawns is a new wave, not a message. The "Design questions" section below is kept as the record of what the wave answered.

## Roster

- units: 1 — state machine, per-profile actor, lease box, cleanup driver and adapter contract share one contract (architect Q10, reviewer R9 agree). ProfileStore ledger (D7) is in the same unit: the runtime is its only consumer and the two must land together.
- architect-m6: dispatched (design wave) at `38b9ee6` — Q1–Q10 answered, U1–U9 raised, file map + test plan (folded into Frozen design). Shut down (protocol-confirmed) after freeze.
- reviewer-m6: dispatched (design wave) at `38b9ee6` — citations all CONFIRMED; 2 blocking (B1 `pendingCleanups()`, B2 PRD :379 Package.swift rule), both folded. Round 1 at `48d132e`: 2 blocking (W1, W2). Round 2 at `ec8ceaf`: 0 blocking. Round 3 at `579475f` (single, bar armed): 2 prose-FALSE (A5 Y1, Y2).
- auditor-m6: dispatched (design wave) at `38b9ee6` — 4 blocking controls (durable op ID, cleanup resume, attempt gating, fake confinement), all folded; N1–N11 folded or routed. Round 1 at `48d132e`: 1 blocking (W3, TSan). Round 2 at `ec8ceaf`: 0 blocking, K1 closed. Closed after round 2 (round 3 was single-reviewer, test/comment-only).
- fact-checker-m6: dispatched (design wave) at `38b9ee6` — nothing REFUTED; qualifications folded (quiescing branch, `#if DEBUG` transport, transitive imports). Round 1 at `48d132e`: 3 REFUTED (W1, W11, W12). Round 2 at `ec8ceaf`: 4 REFUTED (X1–X3). Closed after round 2.
- coder-m6: dispatched at `cc5b26e`; `a81f7a1` (contracts), `48d132e` (implementation, 307 tests, T3 fold unbound — A2); round 1 `ec8ceaf` (375 tests, TSan clean); round 2 `579475f`; round 3 `eaf0c39` (final: 392 tests, 1 intentional known issue; TSan 127 clean). Lead re-ran the full suite and the Y1 capability-copy fold at `eaf0c39` (red at HygieneTests:162).
- tester-m6: dispatched at `a81f7a1` (own worktree, A1); suite `c13b3c7`; A2 at `48d132e` → `7e7596e` (364 pass; T3b/T3c bind; T1 mutation reds); round 2 at `ec8ceaf` → `f7a0fbf` (391 pass, 0 defects). Final acceptance tip `f7a0fbf`, merged into the runtime branch (`3b30de3`).
- documenter: closed — docs are M9-owned (PRD M9 row); no CHANGELOG exists.

## Scope (HARD boundary, frozen)

- `Sources/VPNRuntime/**` (delete `Placeholder.swift`), `Tests/VPNRuntimeTests/**` (delete placeholder).
- `Sources/ProfileStore/**`, `Tests/ProfileStoreTests/**`: ONLY the live-lease ledger (D7) and the tombstoned-ID `upsert` guard (D7.6). User-approved scope widening 2026-09-24 (U1).
- `Package.swift`: ONLY the dependency edits in D10. User-approved 2026-09-24 (U2), per PRD :379 "stopping for coordination".
- `prds/1-secure-application-foundation.md`: NOT the coder's. The lead records decision-log rows.
- NOT editable: `Sources/CredentialStore/**`, `Sources/HelperClient/**`, `Sources/ZeoVPNHelper/**`, `Sources/PrivilegedIPC*/**`, `Sources/VPNCore/**`, `Sources/ZeoVPNBar/**` (M7), Xcode project, `Configurations/**`, `Scripts/**`, `.github/**`. Anything beyond this scope: STOP and report.

## What M6 must deliver (PRD M6 row + "Runtime coordination" + journeys)

M6 row acceptance: "Two fake profiles run concurrently; attempt IDs reject stale events; runtime advances ProfileStore cleanup manifests from CredentialStore and helper outcomes; locked credential, persistence warning, deletion, independent failure, and cleanup cases pass."

PRD "Runtime coordination" (all mandatory):
- Explicit states incl. disconnected, connecting, waiting for authentication, waiting for credential access, finalizing credentials, connected, connected with persistence warning, disconnecting, cleanup pending, failed.
- Independent actor (or equivalent) per profile; coordinate by UUID, no singleton process or global PID.
- Engine-adapter protocol; deterministic fake adapter only in tests and explicitly marked development builds.
- Production foundation builds omit Connect or show a noninteractive backend-not-installed state (the UI half is M7; M6 must make "no adapter installed" representable).
- Separate failure causes: user cancellation, locked credential access, authentication rejection, helper denial, timeout, process exit, credential persistence warning, cleanup failure.
- Attempt ID through every async event; ignore stale events.
- Stopping, deleting, renaming or failing one fake profile cannot change another's state or lease.

Journeys binding M6 (PRD "User journeys"): Wait for Keychain access, Replace an expired credential, Forget credentials or delete a profile, Run independent profile lifecycles. Fake adapter slot IDs are fixed by PRD "Credential lifecycle": `login-password`, `certificate-passphrase`, `private-key-passphrase`.

Also: PRD "Validation strategy / Required in CI": "Runtime concurrency, stale-event, credential transaction, and independent cleanup tests". Apple Development fixture: "Run two fake profile lifecycles and independently stop or delete each one when M6 exists" (manual lane, not M6 acceptance).

## Collaborator surfaces (lead-gathered pointers, `starting point`, pinned to `a71ac75`)

- ProfileStore actor `Sources/ProfileStore/ProfileStore.swift:29`: `deleteProfile(id:cleanupSteps:)` :218, `markCleanupStep(profileID:index:status:)` :238, `removeCleanupEntry(profileID:)` :254, `pendingCleanups()` :269, `manifestState` :63 (`.recovery` exists).
- Cleanup manifest types `Sources/ProfileStore/CleanupManifest.swift`: `CleanupStep.credentialSweep(slot: CredentialSlotID?, status:)` :39, `.helperLeaseRecover(operation: OperationReference, status:)` :41, `CleanupStepStatus` pending/completed/failed(retryable:code:) :25.
- CredentialStore actor `Sources/CredentialStore/CredentialStore.swift:30`: `init(backend:)` :47, `currentState` :64, `loadSecret` :81 (→ `CredentialReadOutcome` found/absent/waitingForCredentialAccess), `save` :107, `stageCandidate` :134, `commitOnAuthenticationSuccess` :162, `retryPersistence` :174, `discardCandidate` :186, `forget` :208, `purge(profileID:)` :230. Outcomes in `CredentialState.swift` (`CredentialCommitOutcome` incl. `ignoredStaleAttempt`, `persistenceWarning`; `CredentialDeletionOutcome.isConfirmedGone`). Public fake `InMemoryCredentialBackend` (decision log 2026-09-20).
- PrivilegedHelperClient actor `Sources/HelperClient/PrivilegedHelperClient.swift:10` (transport injected, :15); lease wrappers `PrivilegedHelperClient+Leases.swift` :13-62 (create/query/remove/recover/beginUnregister/cancelUnregister); `InProcessTransport` `PrivilegedIPCTransport.swift:38`.
- Decision log 2026-09-24: verifiers are helper-memory-only; after helper restart every capability → `notFound`; "M6 must treat `notFound` as 'try recover'". `lease.recover(profileID, opID)` on unknown opID tombstones it (M5 brief D3).
- VPNCore: `ProfileID`, `AttemptID` (`Identifiers.swift:17`, `:58`); `CredentialSlotDescriptor`, move-only `SecretBytes` (`CredentialContracts.swift:48`, `:106`).

## Design questions for the design wave (answer each; cite file:line for every mechanism you rely on)

- **Q1 Actor topology.** One `ProfileRuntime` actor per profile plus a `RuntimeCoordinator` keyed by `ProfileID`? Who owns the shared ProfileStore/CredentialStore/HelperClient actors; how is reentrancy across `await` handled so an attempt's state cannot be advanced by a stale continuation?
- **Q2 State machine.** Exact state enum, transitions, and which failure causes are terminal vs. retryable. Where does "connected with persistence warning" live relative to `CredentialState.persistenceWarning` (connection vs. credential state kept separate per the Replace journey)?
- **Q3 Engine-adapter protocol.** Shape (async stream of events tagged with attempt ID? callbacks?), how an adapter declares slots, how the fake is scripted deterministically, and how "no adapter installed" is represented. How is the fake confined to tests / explicitly marked development builds (target placement, compile condition)? Must the fake live in `Sources/VPNRuntime` or in the test target?
- **Q4 Secret flow.** How `SecretBytes` (move-only) travels from CredentialStore / user entry to the adapter without copies into state, events, errors, or logs; how a memory-only candidate and a replacement candidate are tied to (profile, slot, attempt).
- **Q5 Lease handling.** When the runtime creates a lease per attempt; where the lease capability lives (memory only?); how the create operation ID is made durable BEFORE `createLease` so a lost reply is recoverable via `lease.recover` after an app crash (is the ProfileStore cleanup manifest the only durable place, and does it fit a live, non-deleted profile?); `notFound` → recover per the 2026-09-24 decision.
- **Q6 Deletion and restart cleanup.** Order: cancel active attempt → complete owned cleanup → `deleteProfile(id:cleanupSteps:)` → drive `credentialSweep` (`purge`/`forget`) and `helperLeaseRecover` steps → `removeCleanupEntry`. Restart resume via `pendingCleanups()`. Behaviour when `manifestState == .recovery`, when a step fails retryable vs. non-retryable, and when the helper is unavailable.
- **Q7 Package.swift / test wiring.** Do runtime tests need the real `ZeoVPNHelperCore` coordinator behind `InProcessTransport` (requires adding it to `VPNRuntimeTests` dependencies), or a runtime-level helper fake? Is `Package.swift` editable in M6 (the 2026-09-20 decision says it was frozen for M2 through M4; the deferred direct `VPNCore` dependency for `PrivilegedIPCCodec` was left for "a later milestone allowed to edit `Package.swift`")?
- **Q8 Time.** Timeouts need a controllable clock; which (`Clock` protocol injection, `ContinuousClock` in prod)?
- **Q9 Rename.** Rename changes display metadata only; confirm the runtime keys everything by `ProfileID` and a rename during an active attempt has no effect on it or on other profiles.
- **Q10 Split.** Is one unit right, or is there a file-disjoint split (e.g. adapter protocol + fake vs. coordinator) worth parallelising?

## Frozen design (2026-09-24)

User decisions (AskUserQuestion, 2026-09-24): **U1** ProfileStore live-lease ledger; **U2** deps-only `Package.swift` edit + scripted helper stub (real-helper end-to-end stays M8); **U9** unregister orchestration OUT of M6 (M7/M8, with a retry cap); **U3–U8** recommended defaults (below).

Source of each item is named. Where a design-wave report is paraphrased, the paraphrase is the lead's.

### D1 Topology (architect Q1)
- `public actor RuntimeCoordinator`: owns the shared `ProfileStore`, `CredentialStore`, `any HelperLeaseService`, `EngineAdapterRegistry`, `any Clock<Duration>`, and `[ProfileID: ProfileRuntime]`. Routes only; holds no per-attempt state.
- `actor ProfileRuntime` per ProfileID: state, current `AttemptID`, attempt secrets box, held-lease box, engine session, and exactly one event-consumer Task per attempt (`for await e in session.events { await runtime.handle(e) }`).
- **Reentrancy rule (auditor B3(i), reviewer R2):** every method captures the AttemptID before its first `await` and re-checks `current?.id == captured` AND the expected phase after EVERY `await`, before any CredentialStore / helper / ProfileStore call or state mutation. On mismatch: return without effect (plus D5.4 compensation for a lease).
  - Reason: `CredentialStore.stageCandidate` overwrites any attempt's candidate unconditionally (`CredentialStore.swift:148`), and `commitOnAuthenticationSuccess` only compares against the staged candidate's own attempt (`:247-248`). Auditor executed: a cancelled attempt's commit returned `saved` and overwrote the stored value; a commit after `purge` resurrected an item.
- **Routing (auditor N3):** a runtime consumes ONLY its own session's stream; never route by any profile field an event carries.

### D2 States (architect Q2; U8)
```
public enum ProfileRuntimeState: Equatable, Sendable {
  case disconnected
  case connecting(AttemptID)
  case waitingForAuthentication(AttemptID, AuthenticationPrompt)   // .credentials([CredentialSlotID]) | .engineChallenge
  case waitingForCredentialAccess(AttemptID)
  case finalizingCredentials(AttemptID)
  case connected(AttemptID)
  case connectedWithPersistenceWarning(AttemptID, slots: [CredentialSlotID])
  case disconnecting(AttemptID)
  case cleanupPending(CleanupSummary)
  case failed(RuntimeFailureCause)
}
```
- `RuntimeFailureCause` cases: `userCancelled`, `authenticationRejected`, `helperDenied(HelperDenial)`, `timedOut(TimedPhase)`, `processExited(status: Int32?)`, `cleanupFailed`, `credentialStoreFailure(status: Int32)`. The other two PRD :328 causes are states, never failures: locked credential access is `waitingForCredentialAccess`; persistence warning is `connectedWithPersistenceWarning`.
- **Closed values only (auditor N7):** associated values are closed enums, IDs, or `Int32` status. No `String`, `any Error`, adapter text. Never cache or emit display names (auditor N8).
- Locked Keychain → `waitingForCredentialAccess`; never mapped to `authenticationRejected`, never prompts for replacement, never touches the saved item. Switch over `CredentialReadOutcome` exhaustively, no `default:`; thrown CredentialStore errors map by typed case, never by catch-all (auditor N2).
- Authentication rejection ends the attempt (U8); the replacement credential applies to the next attempt. It never calls `forget`/`purge`.
- Every `failed` ends the attempt: lease released (D5), `discardCandidate` for every staged slot (auditor B3(ii)), secrets dropped. No automatic reconnect.
- Persistence warning: the candidate is discarded on disconnect (U4); the previous saved value stays. `retryCredentialPersistence` → `retryPersistence` (`CredentialStore.swift:174`) on the current attempt; `.saved` → `connected`.

### D3 Engine adapter (architect Q3; auditor B4; U3)
- `EngineAdapter` (backend, `credentialSlots(for:)`, `makeSession(profile:attemptID:)`), `EngineSession` (`events: AsyncStream<EngineEvent>`, `start(credentials: borrowing AttemptCredentials) async`, `stop() async`), `EngineEvent { attemptID, kind }`, `EngineEventKind { authenticationChallenge, authenticated, authenticationRejected, connected, exited(status: Int32?) }`, `EngineAdapterRegistry` (`.none` in production), `EngineAvailability { available, backendNotInstalled(VPNBackend) }`.
- Production registry is `.none`: `connect` returns `backendNotInstalled` BEFORE any CredentialStore or helper call; `credentialSlots` returns `[]`.
- **The fake engine lives ONLY in `Tests/VPNRuntimeTests/`** (U3). No fake in `Sources/**`. Reason (auditor, executed): xcconfig conditions do not reach SwiftPM targets (Development build passes `-DDEBUG` to `VPNRuntime`, `-DZEO_FAKE_HELPER_TRANSPORT` only to the app), and the ungated public `InMemoryCredentialBackend` ships in the Release app today. A Release `nm` check for the fake is then unnecessary by construction.
- Fake declares `login-password` (password), `certificate-passphrase`, `private-key-passphrase` (passphrase), all `.allowed` (PRD :208). Deterministic: tests drive events explicitly, no timers. It proves "receives only its own credentials" (PRD :123) by comparing INSIDE the borrow against a test-supplied `SecretBytes` (or recording a digest), never by retaining copyable bytes (auditor N1; PRD M8 row).

### D4 Secrets (architect Q4; auditor N1; reviewer R3)
- An `AsyncStream` cannot carry a `~Copyable` element (auditor, `swiftc -typecheck`). Events carry only IDs and fixed-code outcomes; secrets never appear in state, events, errors, `CleanupSummary`, or logs.
- Per-attempt secrets live in a `final class AttemptSecrets` box inside `ProfileRuntime` (pattern: `StagedCandidate`, `CredentialStore.swift:303`). The adapter sees only a borrowing `AttemptCredentials` view with scoped `withSecret(slot) { borrowing }`.
- Saved secret: `loadSecret` `.found` is consumed into the box. User entry: `submitCredential(profileID:attemptID:slotID:secret: consuming SecretBytes, remember:)`, rejected unless the attempt is current and the state is `waitingForAuthentication`.
- `stageCandidate` consumes, and CredentialStore has no borrow API, so the runtime makes ONE best-effort-wiped duplicate for staging (precedent `PrivilegedHelperClient+Leases.swift:95-103`). This is best-effort per PRD :227; state it in a comment at that one site.
- Box dropped (wiped) after engine start completes and on every attempt end.

### D5 Leases (architect Q5; auditor B1, N4, N5; fact-checker quiescing qualification; reviewer R5, G3)
1. One lease per attempt, created after credentials resolve, immediately before engine start. No helper state while paused on the user or the Keychain.
2. **Fresh `OperationID` per create TRY**, never per attempt (a reused op ID after remove/recover returns `conflict`, PRD decision log 2026-09-24).
3. **Write-ahead (D7):** `ProfileStore.recordLeaseIntent` BEFORE `createLease`. If the record write fails: fail the attempt, do not call the helper. Clear the intent only after a confirmed `removed` / `alreadyAbsent` / recover success.
4. `.created` → keep capability in memory only (`HeldLease` class box, `~Copyable` capability). If the attempt was cancelled during the `createLease` await (reentrancy check fails): immediately `removeLease` with the returned capability; on failure fall back to recover by op ID (auditor N4).
5. `.alreadyCreated` or transport / malformed / requestID-mismatch error (possible lost reply) → `recoverLease(profileID, opID)`, then ONE retry with a new op ID; if that fails → `failed(.helperDenied)`.
6. Create returns `conflict` or `quiescing` or another protocol error → `failed(.helperDenied(code))`. `notNegotiated` → the production `HelperLeaseService` conformance runs `negotiate()` and retries once.
7. Release: `removeLease` with the tuple. `notFound` → `recoverLease(profileID, opID)` (decision log 2026-09-24). `removed` / `alreadyAbsent` → done, clear intent. `quiescing` → cleanupPending, retryable (fact-checker: a quiescing/degraded helper answers `quiescing`, not `notFound`). `internalFailure` / unavailable → cleanupPending, retryable, intent kept. `conflict` → cleanupPending, NON-retryable (M5 brief :176: recover `conflict` cannot distinguish cross-profile binding from ownership mismatch; needs a human).
8. **Bounded retries (M5 brief :185; reviewer-m5 non-blocking; reviewer G3):** `internalFailure` is always flagged retryable (`CodecSemanticError.swift:21`) even when permanent (non-lease entry in `leases/`, degraded root). The runtime never loops: no automatic retry in M6; retries are explicit calls (`retryCleanup`, startup resume). Do not treat the retryable flag as "eventually succeeds".
9. `HelperLeaseService` is a runtime-owned protocol in `Sources/VPNRuntime` returning runtime-owned outcomes; `PrivilegedHelperClient` conforms in VPNRuntime. Tests use a scripted stub (per-call reply queue + call log), not a simulation of helper semantics (U2).

### D6 Deletion and restart (architect Q6; reviewer B1, G7; auditor B2, B3(iii))
1. `deleteProfile(id)`: set a per-profile **deletion gate** first (refuses connect / submit / stage for that ID) → cancel the active attempt and await its termination (`stop()`, `discardCandidate` per staged slot, drop secrets) → release the lease (D5.7).
2. Steps = `[.credentialSweep(slot: nil, .pending)]` + `.helperLeaseRecover(opRef, .pending)` for EVERY outstanding lease intent of that profile (D7 ledger, not only the in-memory one). All steps must be known at `deleteProfile` time: `record` replaces the step list wholesale (`CleanupManifest.swift:78-80`).
3. If `cleanupEntries()` already holds an entry for this ID, reuse it; never call `deleteProfile` again (it would reset statuses and throws `profileNotFound` for a tombstoned ID, `ProfileStore.swift:219-222`). If `deleteProfile` throws, re-read `cleanupEntries()` (manifest is written before the catalog) and proceed if an entry exists; otherwise surface the error and keep the profile.
4. Drive every step independently (no stop at first failure): `slot nil` → `purge` (`:230`), `slot s` → `forget` (`:208`), `helperLeaseRecover` → `recoverLease`. Map each to `markCleanupStep(.completed | .failed(retryable:code:))`. `removeCleanupEntry` ONLY when every step is `.completed`.
5. Codes: credential failures store `Int(OSStatus)` (negative), retryable true. Helper failures use a fixed positive `CleanupFailureCode` table: unavailable / malformed / requestID mismatch / internalFailure / quiescing retryable; conflict and other protocol codes non-retryable.
6. **Resume from `cleanupEntries()`, never `pendingCleanups()`** (reviewer B1, auditor B2 executed: `pending=0 all=1` after a `failed(retryable: true)` mark; PRD :455). Resume runs pending and failed-retryable steps, and finishes entries whose steps are all completed. `failed(retryable: false)` stays visible as `cleanupPending` until the user acts; no force-dismiss in M6 (U7).
7. Startup also recovers every outstanding D7 lease intent for LIVE profiles (`recoverLease` per intent; clear on success).
8. `manifestState == .recovery`: deletion, resume and retry are refused with a typed `cleanupUnavailable(.manifestRecovery)`; never `try?` it into "nothing to clean" (auditor B2). Never call `discardCorruptManifest` / `restoreManifestFromBackup` (user actions, M7).
9. Helper unavailable during cleanup: step → `failed(retryable: true, unavailable)`; credential steps still complete.

### D7 ProfileStore live-lease ledger (U1; auditor B1; architect U1(a))
1. Persist in the existing cleanup manifest file (`cleanup-manifest.json`, `ProfileStorePaths.swift:44-45`): bump `ManifestContract.schemaVersion` 1 → 2 and add a root key `leaseIntents`: array of `{profileID, operationID}` (closed grammar, exact keys, canonical UUIDs, no duplicates, secret-free: no capability, lease ID, names, hosts).
2. **Known migration** v1 → v2 (`leaseIntents = []`) with deterministic fixtures; v2 writers never emit v1. Future versions (>2) still rejected with the original byte-identical (PRD "Reject unsupported future versions without modifying the original file"). Existing atomic-write + backup rules apply unchanged.
3. Bound: at most 128 intents total (matches the helper's 128-lease capacity, decision log 2026-09-24); a decode exceeding it is a validation failure (recovery state), never a crash.
4. API (names indicative; the coder may refine but not widen): `recordLeaseIntent(profileID:operation:)` (requires the profile to exist and not be tombstoned; idempotent for an identical pair), `clearLeaseIntent(profileID:operation:)` (idempotent), `leaseIntents() -> [LeaseIntent]`. All require the manifest ready; `.recovery` throws as today.
5. `deleteProfile` does NOT silently absorb intents; the runtime passes them as `helperLeaseRecover` steps (D6.2) and then clears them. Specify and test what happens to an intent whose profile is tombstoned (must remain recoverable until its step completes).
6. **`upsert` refuses a tombstoned ProfileID** (auditor N11: today `removeCleanupEntry` would delete a re-added profile and `purge` its credentials, `ProfileStore.swift:206-212`, `:257-261`). New typed error; test.

### D8 Time (architect Q8; auditor N6; U5)
- Inject `any Clock<Duration>` (`ContinuousClock` in production). Tests use an in-test `ManualClock`. No external dependency.
- Defaults: connect 60s, disconnect 15s. NO timeout on `waitingForAuthentication` / `waitingForCredentialAccess` (PRD :103 "pauses until unlock or cancellation").
- Timeouts fail closed: zero / negative clamps to a minimum, never "no timeout". A timeout during `createLease` is a lost reply → D5.5.
- Keychain unlock: explicit `retryCredentialAccess(profileID:attemptID:)`; M7 wires it to the unlock notification (U6). No polling.

### D9 Rename (architect Q9; reviewer G6; auditor N8)
- Runtime snapshots the `VPNProfile` at attempt start and keys everything by `ProfileID`; it never reads `displayName` after that.

### D10 Package.swift (U2; reviewer B2, G2; fact-checker notes)
Deps-only edit, nothing else:
- `VPNRuntime += PrivilegedIPC`.
- `VPNRuntimeTests += VPNCore, ProfileStore, CredentialStore, HelperClient, PrivilegedIPC`.
- `PrivilegedIPCCodec += VPNCore` (the deferred item, PRD decision log 2026-09-20).
- `ProfileStoreTests` only if the ledger tests need a new direct import. No new targets, no product changes, no `@testable` of `ZeoVPNHelperCore`.

### D11 File map (architect §3)
`Sources/VPNRuntime/`: `RuntimeCoordinator.swift`, `ProfileRuntime.swift`, `ProfileRuntimeState.swift`, `EngineAdapter.swift`, `HelperLeaseService.swift`, `AttemptSecrets.swift`, `HeldLease.swift`, `ProfileCleanupDriver.swift`, `RuntimeError.swift`, `RuntimeTimeouts.swift`. `Tests/VPNRuntimeTests/Support/`: `FakeEngineAdapter`, `ScriptedHelperLeaseService`, `ManualClock`, temp-dir `ProfileStore` (`ProfileStorePaths(baseDirectory:)`, `ProfileStorePaths.swift:12`), `awaitState` helper.

### D12 Required tests (acceptance + controls). Each control test names the fold that must turn it red.
- Two fake profiles concurrently reach `connected`; each session saw only its own sentinel; interleaved events have no cross-effect.
- Stale events: A1 event after cancel + reconnect to A2 ignored; A1 `.authenticated` does not commit (backend `operations` shows no add/update); stale `submitCredential` rejected; phase-invalid events ignored.
- Attempt gating, each half pinned separately (auditor B3): T1 `authenticated(A)` after cancel(A) but before the discard completes (gated backend) → saved bytes unchanged, compared inside `withUnsafeBytes` (fold: remove the runtime attempt check). T2 after cancel(A), `currentState == .saved` (fold: remove the discard). T3 delete while `waitingForAuthentication`, then the fake delivers success → `itemCount == 0` and entry removed (fold: remove the deletion gate).
- Cross-profile routing: A's event pushed through B's session changes nothing (fold: route by event field).
- Manifest advancement: delete with live lease + saved items → sweep + recover steps → completed → entry removed. Credential delete failure → `failed(retryable, OSStatus)`; helper conflict → `failed(non-retryable)`.
- Restart resume (auditor B2 fixture): `setDeleteFailure(-25308)` on the first run, none on the second → `itemCount == 0`, no entry (fold: resume via `pendingCleanups()`). Plus all-completed entry finished; manifest recovery → typed refusal, manifest bytes unchanged; `deleteProfile` catalog-write failure proceeds from the existing entry.
- Durable op ID (auditor B1): scripted create applies the lease then drops the reply; tear down the runtime; new runtime over the same store paths → startup recovers the intent (stub log shows `recoverLease(opID)`; intent cleared) (fold: skip the pre-create record).
- Leases: notFound on remove → recover; lost create reply → recover then new op ID; cancel during create await → immediate remove; quiescing on release → cleanupPending retryable; conflict → non-retryable.
- Locked credential: `setReadLocked(true)` → `waitingForCredentialAccess`, no prompt, backend `operations` has no add/update/delete; unlock + retry → connected; cancel while locked → `userCancelled` (fold: map waiting → absent).
- Persistence warning: `setWriteFailure(-25308)` at commit → `connectedWithPersistenceWarning`, old value intact; retry → connected. Replace after `authenticationRejected` commits only on the same attempt's success. Rejection issues no delete.
- Independent failure: A `exited` / `timedOut` (ManualClock) leaves B connected; `timeout = .zero` still fails, never hangs. Rename A mid-attempt: no effect on A or B.
- No adapter: registry `.none` → `backendNotInstalled`, zero store/helper calls, empty slots.
- Hygiene (auditor N1, N7, N9; mirror `Tests/ZeoVPNHelperCoreTests/LeaseSecretHygieneTests.swift`): deep-dump every emitted state, event, error, `CleanupSummary`, plus manifest and profile files on disk; assert per-profile sentinels, display names, ESC and LF absent (fake fails with `"\u{1b}[2J\nFORGED"`); positive control: a planted copy IS detected. Source scan of `Sources/VPNRuntime` forbids `String(decoding`, `print(`, `Logger`/`os_log` interpolation, `ProcessInfo`, `getenv`, `CommandLine`; allowlist the single staging-duplicate site.
- Ledger (D7): v1 → v2 migration fixture; round-trip; unknown/duplicate keys rejected; >128 intents → recovery with original byte-identical; future version rejected byte-identical; record on tombstoned/missing profile refused; `upsert` of tombstoned ID refused.

### Routed elsewhere (not M6)
- Unregister orchestration (U9) → M7/M8, with a `beginUnregister` retry cap (M5 brief :185).
- Release app ships the ungated `InMemoryCredentialBackend` (auditor N10, measured with `nm`) → M8/M9 list (gate `#if DEBUG` or a test-support target).
- End-to-end runtime against the real `LeaseCoordinator` → M8 (U2).
- Apple Development fixture "two fake profile lifecycles" (PRD :438) needs a decision on how a test-only fake runs in a signed build → M8/M9.
- Stale `Configurations/README.md:3` sentence about `ZEO_FAKE_HELPER_TRANSPORT`, and `PrivilegedIPCTransport.swift:31-32` "gated to development builds" (it is `#if DEBUG`) → M9 doc sweep.

## Coder protocol (binding)

- Work only in `../zeo-vpn-bar-m6` on `feature/prd-1-m6-runtime`. Stage by explicit path; never `git add -A`.
- First commit: contracts only (public types + protocols from D2–D5, D7 API signatures, D10 `Package.swift`, compiling stub coordinator), all gates green. Report its SHA; the tester starts on it.
- No amends once a SHA is reported; fixes land as follow-up commits.
- Quality gate before every report: `swift build`, `swift test`, `swift build -Xswiftc -DZEOVPN_LIVE_XPC`, `Scripts/build-unsigned-app.sh` then `Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`, `Scripts/check-public-content.sh`, `gitleaks git --staged --no-banner --redact` (pre-commit hook runs it). Lead each report with the tip SHA.
- Concurrent-writer guard: if foreign uncommitted changes or unexplained commits appear, STOP writing and report.

## Amendments

### A1 (2026-09-24, after contracts commit `a81f7a1`)
- coder-m6 refinements ACCEPTED as within the frozen design: (1) `HelperDenial = .helper(HelperFailure) | .leaseIntentNotRecorded` for the D5.3 record-write failure; (2) `connect(profileID:promptingFor:)` so the Replace journey can prompt instead of reloading a rejected saved credential; (3) `HelperLeaseService` methods named `leaseCreate` / `leaseRemove` / `leaseRecover` so `PrivilegedHelperClient` conforms without return-type overloading.
- coder-m6 gap (4), OPEN for the review wave, not a coder action: the D7.6 `upsert` tombstone guard reads the in-memory manifest, so while the manifest is in recovery tombstones are unknown and unenforced. Blocking `upsert` in that state would change existing behaviour (needs the user).
- **Tester lane:** tester-m6 works in its OWN worktree `../zeo-vpn-bar-m6-tester` on branch `feature/prd-1-m6-tester` (from `a81f7a1`) and writes ONLY under `Tests/VPNRuntimeTests/Acceptance/**`. coder-m6 must not create or edit anything under that path. The lead merges the tester branch after the coder's implementation lands.

### A2 (2026-09-24, after implementation commit `48d132e`)
- Implementation tip `48d132e` (coder-m6: 307 tests, all gates green; folds F1, F2, F4–F7 bind).
- **OPEN: T3 deletion-gate control does not bind.** coder-m6: "F3 T3 (remove the deletion gate): stays GREEN … The gate is the only guard in one small window: a connect that lands between teardown finishing and the deleteProfile write. I found no deterministic way to force that window with the current fakes." Lead's read: the gate is implemented but untested; either a test construction that forces the window exists (tester-m6 to try; e.g. park the `deleteProfile` manifest write or the catalog write), or the gate is redundant and should be justified or removed. Resolve before merge.
- **tester-m6 tasks at `48d132e`:** (1) merge `48d132e` into `feature/prd-1-m6-tester` in its own worktree and run the full `swift test`; classify every acceptance failure as implementation defect vs. test defect, reading each failing line; (2) attempt a deterministic T3 construction (above) and report whether the gate fold turns it red; (3) the T1 blind-spot mutation it proposed (remove the attempt check, confirm T1 reds) in a detached throwaway worktree.
- coder-m6 settled-in-design points (report of `48d132e`) are recorded there; the review wave checks them against D1–D12.

### A3 (2026-09-24) Round-1 worklist for coder-m6 (review of `48d132e`)

Round-1 inputs: reviewer-m6, auditor-m6, factchecker-m6 at `48d132e`; tester-m6 at `7e7596e` (merge of `48d132e` + acceptance suite: 364 tests pass, no implementation defect from the acceptance suite). User decision 2026-09-24 (AskUserQuestion): **B2 fix = "recover own IDs first"**.

**Step 0 (first):** merge `feature/prd-1-m6-tester` at `7e7596e` into `feature/prd-1-m6-runtime` (verify `git rev-parse feature/prd-1-m6-tester` == `7e7596e` first). It touches only `Tests/VPNRuntimeTests/Acceptance/**`. The acceptance suite is tester-owned: do not edit it; if one of your fixes turns an acceptance test red, report it rather than change the test.

Blocking (each a demonstrated defect; each fix ships with a test that is red on `48d132e` and a fold you ran):

- **W1 Abandoned deletion leaves the profile unconnectable.** reviewer: "`deleteProfile` … throws, `cleanupEntries()` is empty, … observer's last state is `disconnecting(562251af-…)` … reconnect gives … `attemptInProgress`". factchecker (same probe): "`abandonDeletion` (:675-677) lifts the gate but never republishes a state." Lead's read: when deletion is abandoned, publish the ended attempt's final state (`failed(.userCancelled)`, or `cleanupPending(.leaseRelease)` when a release is owed) so the profile is connectable again. Test: reviewer's probe (failureHook fails the first manifest `.beforeRename`).
- **W2 One failing profile exhausts the shared 128-intent ledger (PRD :330).** reviewer: "After 128 connects of A, connecting B gives `stateB=failed(...helperDenied(...leaseIntentNotRecorded))`" (probe P4 with `.unavailable`; P3 with `.protocolError(.quiescing)`). User chose the reviewer's option (a): before recording a new intent, recover the profile's own outstanding intents that no active attempt owns; if that recover does not confirm them gone, fail the attempt WITHOUT recording a new intent. When an attempt ends still owing an intent, surface `cleanupPending(.leaseRelease)` (retryable), not `failed` (PRD :455). Tests: P4 and P3 shapes, asserting B still connects and A's intent count stays bounded (≤2).
- **W3 Data race on `AttemptSecrets` (engine start vs. attempt end).** auditor (TSan, executed): "`WARNING: ThreadSanitizer: Swift access race` … `AttemptSecrets.slots.getter AttemptSecrets.swift:20 … SlowStartSession.start` vs. `AttemptSecrets.wipe() … ProfileRuntime.end(_:_:) ProfileRuntime.swift:464`". Auditor's preferred fix (a): `end()` must not wipe while a start is in flight; the post-start wipe (`:302`) does it after `start` returns. "Wipe on every end" still holds. Test: the auditor's slow-start probe as a regular test; add `swift test --sanitize=thread --filter VPNRuntimeTests` to your gate and report its result.

Required test controls (each red on `48d132e` or under the named fold):

- **W4 T3 binds at the runtime.** reviewer + auditor (executed): with `@testable import VPNRuntime`, `ProfileRuntime` + `await runtime.beginDeletion()` on an IDLE profile, then `connect` → `profileDeletionInProgress`; fold = remove `guard !deleting` in `ProfileRuntime.connect` (`:116`) → auditor saw "`PROCEEDED state=connecting(...) intents=1 creates=1`". Add analogous runtime-level cases for `submitCredential` (`:144`) and `retryCredentialAccess` (`:192`). Keep the coordinator pre-check (`RuntimeCoordinator.swift:66`) with a comment that it is defence in depth and returns the typed error early; the runtime gate is the load-bearing one (tester T3c: removing it leaks 3–8 of 300 races). Retitle/re-comment the existing T3 so it no longer claims to pin the gate.
- **W5 Timeout during `createLease` is a lost reply (D8).** reviewer: "replaced `recoverInFlightCreate: cause == .timedOut(.connecting)` with `false`, and all 307 tests still passed." Test: gated create, advance the clock past the connect timeout, assert `recover(op)` is logged.
- **W6 Hygiene scan misses a retained copyable secret.** auditor (executed): adding `attempt.debugCopy = secret.withUnsafeBytes { Array($0) }` passes all 307 tests. Strengthen the source scan to flag any `withUnsafeBytes` closure building `Array(`, `[UInt8](`, `Data(` or `String(` in `Sources/VPNRuntime`, allowlisting exactly the one staging-duplicate site; show the mutation now reds.
- **W7 Double submit for one slot drops a remembered value.** reviewer (reasoning, NOT executed): two concurrent `submitCredential(remember: true)` for the same slot; the second's re-check fails and `discardCandidate` removes the survivor, so commit returns `.noCandidate`. First write the test; fix only if it reds (mark the slot in flight before the await).

Non-blocking fixes (in scope, small):

- **W8 Hung create pins its op ID.** auditor NB2: if the helper never replies, the op ID stays in `activeOperations` for the process lifetime and `retryCleanup` cannot clear it. On attempt end, once the create is known sent, release the op ID from `activeOperations` so recover-by-op-ID can run (helper recover-then-conflict semantics make a late reply safe).
- **W9 Resume gap for a tombstoned profile's stray intent.** factchecker note 2: `resumeCleanup` skips all intents of tombstoned profiles, so an intent not referenced by that entry's steps is recovered by neither path. Recover any intent not referenced by a step and not owned by an active attempt. Fix the `:162-165` doc to match.
- **W10 Suite time limit.** tester: a hung test stalls the whole run silently. Add a `.timeLimit` trait to the `VPNRuntimeTests` suites you own (not Acceptance; tester-m6 will add its own).

Comment/doc corrections (factchecker REFUTED/AMBIGUOUS; each must state the mechanism, not just drop the false clause):

- **W11** `ProfileStore.upsert` docstring, `ProfileStoreError.profileDeletionPending` doc: the refusal is not enforced while the manifest is in recovery (factchecker R2 demonstrated re-add → restore → removal). State that and point at the M7 constraint below. No behaviour change (reviewer + auditor: Non-blocking; nothing in M6 re-adds an ID).
- **W12** `ProfileRuntime.swift:21-25`: a stale continuation compensates for "work it started: a lease, an intent, or a staged candidate" (factchecker R3); reconcile with the unchecked post-start wipe (after W3).
- **W13** `HelperDenial.leaseIntentNotRecorded` doc (helper may have been called on an earlier try); test name `withNoAdapterConnectReportsBackendNotInstalledBeforeAnyStoreOrHelperCall` (connect reads ProfileStore first: say CredentialStore); `RuntimeTimeouts` doc (anything under 1s clamps); `CleanupFailureCode` "ranges never collide" comment (decoding keys on step kind, say that); `retryCredentialPersistence` treating `.noCandidate`/`.ignoredStaleAttempt` as resolved (reviewer N5, auditor NB3): comment why (Forget removed the candidate).

Routed, not M6 (lead records in the PRD decision log at milestone close):
- M7: while `manifestState == .recovery`, no path may re-add or reuse a profile ID; surface "may be pending deletion" (reviewer + auditor ruling on A1 gap 4). M7 must read memory-only status from the runtime, not CredentialStore (reviewer N4). A permanently failed cleanup step leaves the profile ID blocked forever; M7 needs a user action for it (factchecker note 3; U7).
- Engine PRDs: `stopWithinDeadline` can time out while the engine still runs, and `end()` then releases the lease; real engines must not release routing leases before the process is confirmed gone (reviewer N3).
- Release notes: an older build reads a v2 manifest as corrupt (reviewer N7).
- CI: a `--sanitize=thread` lane (auditor) needs a `.github/**` edit → M8.
- Not actioned: concurrent `deleteProfile(A)` (reviewer N6, idempotent at the store); fake sentinels held as `[UInt8]` fixtures (auditor NB4, fixtures not received bytes).

Report: tip SHA first; per W-item the commit, the test, and the fold you ran with its red line; full gate incl. the TSan run.

### A4 (2026-09-24) Round-2 worklist for coder-m6 (review of `ec8ceaf`)

Round-2 inputs at `ec8ceaf`: reviewer-m6 0 blocking (B1/B2 closed); auditor-m6 0 blocking (K1 closed: its slow-start TSan probe is clean at `ec8ceaf` and reports the race again under the W3 fold); tester-m6 at `f7a0fbf`, 0 implementation defects (391 tests, TSan 126 clean); factchecker-m6 4 REFUTED. All W1–W13 folds bind (reviewer, tester). No behavioural defect was found in round 2, so from here **Blocking requires a demonstration** (a failing execution or a sentence shown FALSE); everything else is Non-blocking.

**Step 0:** merge `feature/prd-1-m6-tester` at `f7a0fbf` (verify the ref first). Acceptance/** stays tester-owned.

- **X1 Byte-access allowlist replaces the copy-maker token scan (W6).** auditor: "`attempt.debugCopy = secret.withUnsafeBytes { $0.map { $0 } }` → passed … `append(contentsOf: $0)` → passed … `copyBytes(to:)` → passed"; reviewer: "`Array<UInt8>(` matches none of the patterns"; factchecker R4: the W6 commit's "flags any … closure" is false. auditor's proposal: `Sources/VPNRuntime` has exactly one `withUnsafeBytes` today (`AttemptSecrets.swift:46`); assert the SET of `withUnsafeBytes` sites (any receiver) equals that allowlist, so any new byte access fails and needs review. Keep the existing positive controls; add the three escaped shapes as controls that now red. Correct the `copyingByteAccesses` doc.
- **X2 The time limit must actually end a stalled gated test (W10).** factchecker R1 (executed): "Probe B, the real shape (stop-gated fake, `let t = Task { await h.coordinator.disconnect(...) }`, gate never opened, `await t.value`): the same issue was recorded at 60 s, but the test was still parked 160 s after parking. The run stalled until I killed it." Every owned gate use is that shape (ConcurrencyTests:126, :166; LeaseTests:86, :111, :134, :238; StaleEventTests:101, :140). Lead's read: cancellation cannot reach a waiter in a runtime-spawned task, so the gate itself needs a bound, e.g. `AsyncGate`/fake gates auto-release after a fixed test deadline and record an issue. Test: factchecker's probe B shape must END (with a recorded failure) within ~2× the bound. Correct the 676c764-era claim in the `AsyncGate.wait` doc.
- **X3 Comment corrections (factchecker R2, R3), each stating the mechanism:**
  - W2 wording ("an attempt that ends still owing an intent reports cleanupPending"): factchecker: "Cancelling during an unanswered create ends the attempt while its intent is still in the ledger … The test asserts `.failed(.userCancelled)`". Use its correction: "an attempt whose own release or recover failed reports cleanupPending; an intent of a still-unanswered create is owned by its compensation, or by retry, startup or the next connect". Behaviour unchanged (see routed item below).
  - `AttemptSecrets.swift:14-16` and the `end()` docstring (`ProfileRuntime.swift:468-469`): the box is emptied "on attempt end, or when an in-flight start returns"; say that a start that never returns keeps it (reviewer N5, auditor residual).
- **X4 W7 coder test is probabilistic.** reviewer: "Red 19 of 20 runs folded"; tester: under the fold "The coder's W7 test stayed green … only my 30-iteration race test fails." Either make it deterministic or state in its doc that it is a probabilistic control and that the acceptance race test is the binding one. Do not weaken it.

Routed, not M6 (added to the A3 routed list; lead records at milestone close):
- M7: a permanently failed own-intent recover (`conflict`) now blocks every later connect of that profile as `cleanupPending(retryable: false)`, with no M6 action to clear it (reviewer N3; W2 consequence) — same M7 item as the permanently failed cleanup step. `cleanupPending` shows the cleanup code, not the attempt's cause (e.g. helper denied) (reviewer N4): M7 decides whether to surface both. A hung create's intent after cancel shows `failed(.userCancelled)`, not owed cleanup (factchecker note on PRD :455): M7 may surface outstanding ledger intents.
- Engine PRDs: `stop()` must unblock an in-flight `start()`; otherwise a hung start keeps the attempt's secrets resident (reviewer N5).
- M8: commit the auditor's lock-free slow-start probe in the `--sanitize=thread` CI lane (auditor; tester: the latched W3 tests cannot make TSan fire). W8 late-reply safety relies on the helper's 1,024-entry tombstone FIFO (auditor, factchecker; not demonstrable with the stub).

Report: tip SHA first; per X-item the commit, the test, and the fold with its red line; full gate incl. the TSan run.

### A5 (2026-09-24) Round-3 worklist for coder-m6 (single reviewer at `579475f`, bar armed)

reviewer-m6 round 3: 0 behavioural defects; 2 Blocking prose-shown-FALSE; X2 watchdog attribution verified (issue lands on the owning test; a stalled awaited test ends RED).

- **Y1 Byte-access scan misses the capability accessor (X1).** reviewer (executed): added `LeaseRemoveRequest(profileID:leaseID:capability: takeCapability()).withCapabilityBytes { Array($0) }` to `Sources/VPNRuntime/HeldLease.swift`; "`runtimeSourcesAvoidLoggingEnvironmentAndSecretStringConversion` and `theByteAccessScanFlagsEveryCopyShape` both stayed GREEN". `PrivilegedIPC` exposes capability bytes via `withCapabilityBytes` (`LeaseRemoveRequest`, `LeaseQueryRequest`, `Operations.swift`). Fix: match every `with…Bytes` accessor (e.g. `with\w*Bytes`), add a `withCapabilityBytes` control, and reword the `byteAccesses` doc and allowlist comment to name the accessor set covered. Fold: the reviewer's injection must now red.
- **Y2 `Attempt.owedCleanup` doc (`ProfileRuntime.swift:74-78`) is false.** reviewer (writer enumeration): set at `:545` when `recoverOwnOutstandingIntents()` fails (earlier intents, not this attempt's), and at `:594`/`:609` for this attempt's refused or lost create; no release path writes it. Reviewer's wording: "Set when recovering this profile's earlier intents, or this attempt's own refused or lost create, did not confirm it gone. A failed release reports through `releaseLease`'s summary instead."
- **Y3 (Non-blocking, cheap) X2 test's `withKnownIssue` has no `matching:` filter.** reviewer (executed): reconnecting to an unknown profile inside it "passed … with 1 known issue" without reaching the gate. Add `matching:` on the "AsyncGate was still closed" comment and assert the gate was reached (`arrivedCount == 1`). Also note in the `AsyncGate` doc that the bound is measured from gate creation, not from park (reviewer N2).

Report: tip SHA first; per Y-item the commit and fold with its red line; `swift test`, TSan `--filter VPNRuntimeTests`, `Scripts/check-public-content.sh`.
