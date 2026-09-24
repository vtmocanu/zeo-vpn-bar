# Brief: PRD #1 M6 — Profile-scoped runtime coordination with a test-only fake engine

- **Base:** local `main` @ `a71ac75` (34 commits ahead of `origin/main` @ `46c0bd4`; unpushed; `origin/main` is an ancestor, so the local tip is the branch point).
- **Branch / worktree:** `feature/prd-1-m6-runtime` in `../zeo-vpn-bar-m6`.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, design (DRAFT until frozen), roster, dated amendments. It is tracked (not gitignored); sweep it with `git grep`.
- **Status:** DRAFT 2026-09-24, out for design critique. Not frozen. No code exists yet.

## Roster

- units: 1 — (proposed) one new module plus its tests; the lifecycle state machine, the per-profile serialization boundary and cleanup-manifest driving share one contract. Design wave may argue for a split.
- architect: pending (design wave)
- reviewer: pending (design wave)
- auditor: pending (design wave)
- fact-checker: pending (design wave)
- coder-m6: not spawned (waits for freeze)
- tester-m6: not spawned (after the coder's first commit)
- documenter: pending decision — docs are M9-owned (PRD M9 row); no CHANGELOG exists.

## Scope (PROPOSED hard boundary)

- `Sources/VPNRuntime/**` (currently one-line `Placeholder.swift`), `Tests/VPNRuntimeTests/**` (placeholder).
- NOT editable (proposed): `Sources/ProfileStore/**`, `Sources/CredentialStore/**`, `Sources/HelperClient/**`, `Sources/ZeoVPNHelper/**`, `Sources/PrivilegedIPC*/**`, `Sources/VPNCore/**`, `Sources/ZeoVPNBar/**` (M7), Xcode project, `Configurations/**`.
- `Package.swift`: OPEN QUESTION Q7. `VPNRuntime` already depends on `VPNCore`, `ProfileStore`, `CredentialStore`, `HelperClient` (`Package.swift:48-51`); `VPNRuntimeTests` depends on `VPNRuntime` only (`Package.swift:85-88`).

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

## Frozen design

(empty until the design wave settles)

## Amendments

(none yet)
