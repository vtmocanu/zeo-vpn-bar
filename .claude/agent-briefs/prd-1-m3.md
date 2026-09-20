# Brief: PRD #1 M3 — Keychain credential lifecycle (CredentialStore)

- **Base:** `main` @ `076cc83` (baseline `swift build` + `swift test` green: 77 tests).
- **Branch / worktree:** `feature/prd-1-m3-credentialstore` in `../zeo-vpn-bar-m3` (this worktree). You own it exclusively.
- **Durable spec:** the PRD (`prds/1-secure-application-foundation.md`) is the authoritative frozen spec. This brief points at it and records the run roster + amendments. Later sweeps over this brief use `git grep`.
- **Mode:** per-worker worktree, run in parallel with M4 (separate worktree/branch, disjoint targets — no interaction).

## Roster (this run, both units)

- units: 2 — M3 (`CredentialStore`) and M4 (`PrivilegedIPCCodec`+`HelperClient`+`ZeoVPNHelper`). This brief is M3.
- coder-m3: round 1 done (`c340bb2`); fixes landed (`9afef4b`); delta re-review CLEARED (reviewer-m3). M3 merge-ready.
- reviewer: dispatched at `c340bb2` (reviewer-m3) — 1 blocking (W1) + non-blocking/nits.
- auditor: dispatched at `c340bb2` (auditor-m3) — 0 blocking; mechanism items (W2 + defense-in-depth note).
- tester: dispatched at `c340bb2` (tester-m3) — PASS, mutation-controlled; 0 blocking.
- fact-checker: dispatched at `c340bb2` (factchecker-m3) — 7/7 claims CONFIRMED, 0 refuted.
- architect: closed — design frozen by the M1-reviewed PRD; M3 stays inside frozen contracts, no boundary moved.
- documenter: closed — no CHANGELOG exists; docs are M9-owned; `docs/credentials.md` is already the M3 spec.

## Scope (HARD boundary — create/edit only here)

- `Sources/CredentialStore/**` (replace `Placeholder.swift`)
- `Tests/CredentialStoreTests/**` (replace `Placeholder.swift`)

Do NOT edit `Package.swift`, the Xcode project, signing config, `Sources/VPNCore/**`, `Sources/PrivilegedIPC/**`, `Sources/ProfileStore/**`, or any other target. `CredentialStore` depends on `VPNCore` only (`Package.swift:35-38`). If the task genuinely needs anything outside this scope, STOP and report.

## Parallel-worktree contract (READ CAREFULLY — overrides the generic "parallel mode → no commit" line in your role body)

You have your OWN dedicated worktree (`../zeo-vpn-bar-m3`) and branch (`feature/prd-1-m3-credentialstore`) that you own exclusively. This is **per-worker-worktree** mode, NOT shared-worktree mode. Therefore:

- **COMMIT normally** on your branch, staging by explicit path (`git add Sources/CredentialStore ... Tests/CredentialStoreTests ...`; never `git add -A`).
- **Run the FULL gate** (below) — you own the whole tree, so the gate covers only code you own.
- Report your **commit SHA(s)** in your report, leading with the tip SHA.
- Do all work from the worktree root `../zeo-vpn-bar-m3`; never touch the lead's worktree or another worktree, never switch branches.

## Quality gate (run before reporting done; report your own failures)

- format: none (gap)
- lint: none (gap)
- typecheck/build: `swift build` (from worktree root)
- test: `swift test` (from worktree root; Swift Testing — `import Testing`, `@Test`, `#expect`, `#require`)
- dead code / coverage: none (gap)
- secret scan: `gitleaks git --staged --no-banner --redact` before commit (hard gate per CONTRIBUTING.md)

Run each gate once to a worktree-local ignored log and read the log; do not re-run to re-read. Existing frozen-contract tests (`Tests/VPNCoreTests`, `Tests/PrivilegedIPCTests`, `Tests/ProfileStoreTests`) are golden guardrails — they must stay green.

## What to build (PRD "Credential lifecycle" :192-208, "Secret handling limits" :210-216, user journeys :78-98, `docs/credentials.md`)

`CredentialStore` persists remembered secrets in the macOS Keychain and models the credential state machine. Requirements:

1. **Keychain items:** `kSecClassGenericPassword`, one item per (constant service `CredentialContract.keychainService` + opaque `ProfileID` + validated `CredentialSlotID`). Set `kSecUseDataProtectionKeychain: true`, `kSecAttrSynchronizable: false`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Rename must not change Keychain identity (keyed by UUID, not name).
2. **Replacement:** `SecItemUpdate` for replace, `SecItemAdd` only when absent; never delete-and-re-add on ordinary replacement.
3. **State machine (model explicitly):** saved, memory-only, pending-replacement, locked (`waitingForCredentialAccess`), deletion-pending, persistence-warning. Remember defaults OFF.
4. **Attempt-scoped replacement:** every candidate + success event tied to `ProfileID` + `CredentialSlotID` + `AttemptID`. Only a matching auth-success commits a replacement; a stale/unrelated event must NOT overwrite a saved value. Ignore stale attempt IDs.
5. **Locked Keychain:** enter waiting-for-access; NOT an auth failure; never modifies the saved item; wait for unlock/cancel.
6. **Forget / Remember-off:** request deletion of ONLY that (profile, slot) item; do NOT claim success until deletion is confirmed; a deletion failure stays visible/retryable.
7. **Persistence-failure-after-auth-success:** keep connection result and persistence result distinct; report a save warning, retain the previous item, offer retry.
8. **Profile-deletion cleanup:** CredentialStore performs **idempotent item deletion and returns outcomes only**. It **NEVER mutates profile storage** — ProfileStore alone owns the cleanup manifest (PRD :204, :373). Do NOT import or write ProfileStore.
9. **Never persist** OTP values, interactive approval responses, session cookies, or transient/decrypted credentials.
10. **Surface Keychain errors** (mapped to safe typed errors); do not suppress. No biometric gating in this PRD.

### Testability (validation row :373)

- CI cannot hit the real Keychain (hangs/flaky). Introduce a **backend abstraction** (e.g. a protocol over the Keychain item operations) so tests drive a deterministic **fake store** in CI. Design that API yourself — VPNCore froze only the slot descriptors + `SecretBytes`, not the CredentialStore API; you have design latitude here.
- Fake-store tests must cover: remember, memory-only, locked, update/replace, forget, stale attempt, pending replacement, persistence warning, deletion outcomes, error propagation.
- Any real-Keychain test must be explicitly gated as local-only (not run in CI). Assert CredentialStore never writes profile state.
- Where you assert a security property (no secret in error/log/description; ignores stale attempt), add a **positive control**: confirm the un-guarded path would fail the check first, so "0 leaks" is not a vacuous pass.

### Secret handling

- Use VPNCore `SecretBytes` (move-only, `~Copyable`) for in-memory secrets; access via `withUnsafeBytes`. Do NOT convert secrets to `String` (M3 is non-UI). Minimize lifetime; best-effort clear; make no zeroization guarantee.
- Errors carry NO secret-bearing value (mirror `CredentialContractError`, which is `{ case invalidLabel }` only). Never put secrets in errors, logs, test snapshots, or diagnostics.

## M1-frozen seams you consume (survey citations — `starting point`, verify at HEAD before use)

All in `Sources/VPNCore/`:

- `CredentialContracts.swift:106-120` — `SecretBytes: ~Copyable, @unchecked Sendable`; `init(copying: borrowing [UInt8])`; `borrowing func withUnsafeBytes<R>(_:) rethrows -> R`; `var redactedSummary: String { "<redacted>" }`. Backing `WipeableByteBuffer` (`:74-104`) `memset`s in `deinit`.
- `CredentialContracts.swift:15-36` — `CredentialSlotID: RawRepresentable, Hashable, Sendable`; failable `init?(rawValue:)` (1…64 bytes, `[a-z][a-z0-9._-]{0,63}`).
- `CredentialContracts.swift:38-46` — `CredentialSlotKind {password, passphrase}`; `CredentialPersistencePolicy {allowed, forbidden}`.
- `CredentialContracts.swift:48-72` — `CredentialSlotDescriptor {id, kind, persistencePolicy, label}`, throwing `init` (label 1…80 chars, ≤256 UTF-8 bytes, no controls).
- `CredentialContracts.swift:4-13` — `CredentialContract.keychainService = "io.github.vtmocanu.zeo-vpn-bar.credentials"` + limits; `CredentialContractError: Error, Equatable, Sendable { case invalidLabel }`.
- `Identifiers.swift` — `ProfileID` (`:17`), `AttemptID` (`:58`): canonical lowercase-UUID nominal IDs, reject nil/noncanonical, not interchangeable.

The fake dev adapter declares slots `login-password`, `certificate-passphrase`, `private-key-passphrase` (PRD :195) — reference for test fixtures.

## Report

SendMessage to `main` with: files changed, commit tip SHA (lead-first), gate output (build/test pass counts), backend-abstraction design summary, any surprises. Missing critical context → put it in the report, do not guess.

## Amendments

### 2026-09-20 — M3 review round 1 (reviewed SHA `c340bb2`) — worklist for coder-m3

Bar: standard (this round produced the implementation; blocking = a demonstrated failure). All four validators verified tree evidence, built/tested in their own detached worktrees, and left the m3 worktree untouched.

**W1 [BLOCKING] — accepted.**
> reviewer-m3: "the success branch of `attemptPersist` (lines ~250-254) does `clearCandidate` + `persistenceWarnings.remove` but omits `deletionPending.remove(key)`. Its sibling write path `save(...)` DOES clear it (line 119). Reachable: save → forget FAILS (`.deletionPending`, item retained) → re-enter → `stageCandidate` → `commitOnAuthenticationSuccess` returns `.saved` and backend holds the new value, but `currentState` returns `.deletionPending`. Probe at pinned SHA: `readBytes=="v2"`, `itemCount==1`, yet `currentState==.deletionPending` (asserted `==.saved`, failed)."
>
> lead's read: real state-machine defect in M3's core deliverable, demonstrated. FIX: add `deletionPending.remove(key)` to the `attemptPersist` success branch (mirror `save()` at :119); `retryPersistence` shares the path. Add a regression test for the failed-forget → re-save sequence (none exists today).

**W2 [HARDEN] — accepted.**
> auditor-m3: "`save` requires `persistencePolicy == .allowed` (:112, allowlist → fails closed). `stageCandidate` blocks only `remember && persistencePolicy == .forbidden` (:141, denylist → fails open for anything not `.forbidden`). Two-case enum today so the paths agree; a third policy case would make `stageCandidate(remember:true)` persist it while `save` refuses. One-line: change :141 to `remember && persistencePolicy != .allowed`."
>
> lead's read: same security gate, divergent fail-direction; make `stageCandidate` fail-closed to match `save`. Apply the one-line change.

**W3 [CLEANUP] — accepted.**
> reviewer-m3: test `deletionReturnsOutcomesOnlyAndCredentialStoreOwnsNoProfileState` over-names — its body only asserts backend itemCount 1→0 (duplicating the purge test); "never writes profile state" is guaranteed STRUCTURALLY (no ProfileStore seam), not by the body.
>
> lead's read: rename the test to what it asserts (backend item deletion), or drop the redundant behavioural half; keep the structural guarantee as the stronger statement.

**Not accepted / no action:**
- auditor #2 (re-assert policy at the write boundary): defense-in-depth that overlaps W2; W2 closes the reachable case. Optional follow-up, not required for M3.
- reviewer nits: #3 reflective leak scan cannot cover the real `~Copyable` read outcome (unavoidable — the non-reflectability IS the guarantee; `loadedSecretRedacts...` exercises the real type); #4 unreachable `persistenceForbidden` branch in `statusCode` (exists for switch exhaustiveness). Won't-fix.
- transient un-wiped `[UInt8]`/`Data` copies at the Security-API boundary (auditor #3 / factchecker note): PRD:215 explicitly permits framework copies / no guaranteed zeroization. Not a defect.

**Carried fact:** after W1, a failed prior deletion no longer leaves `currentState` reporting `.deletionPending` for a subsequently saved credential — any consumer treating `currentState` as authoritative after a successful commit is now correct.

### 2026-09-20 — M3 review round 2 (delta re-review of `9afef4b`) — CLEARED

reviewer-m3 delta-reviewed `git diff 80c42b8..9afef4b` (W1/W2/W3 only). Verdict: all three correctly resolved, round-1 blocking cleared. W1 fix proven NON-VACUOUS (folding the `deletionPending.remove(key)` line back out reds the new regression test at `currentState == .saved`, the stated reason); no sibling state-transition path shares the omission (`git grep deletionPending`: removes at save/forget-success/attemptPersist-success, insert only at forget-failure, filter in purge). No scope creep, no new issues. **M3 is merge-ready at `9afef4b`.**
