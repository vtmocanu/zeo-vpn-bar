# Brief: PRD #1 M3 — Keychain credential lifecycle (CredentialStore)

- **Base:** `main` @ `076cc83` (baseline `swift build` + `swift test` green: 77 tests).
- **Branch / worktree:** `feature/prd-1-m3-credentialstore` in `../zeo-vpn-bar-m3` (this worktree). You own it exclusively.
- **Durable spec:** the PRD (`prds/1-secure-application-foundation.md`) is the authoritative frozen spec. This brief points at it and records the run roster + amendments. Later sweeps over this brief use `git grep`.
- **Mode:** per-worker worktree, run in parallel with M4 (separate worktree/branch, disjoint targets — no interaction).

## Roster (this run, both units)

- units: 2 — M3 (`CredentialStore`) and M4 (`PrivilegedIPCCodec`+`HelperClient`+`ZeoVPNHelper`). This brief is M3.
- coder-m3: dispatched — implements M3.
- reviewer: to dispatch per-unit on the M3 diff.
- auditor: to dispatch per-unit on the M3 diff (secret handling / trust boundary).
- tester: to dispatch after first commit (credential state-machine behaviour via fake store).
- fact-checker: to dispatch in review wave, scoped to redaction / no-secret-leak / never-writes-profile-state invariant claims.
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
