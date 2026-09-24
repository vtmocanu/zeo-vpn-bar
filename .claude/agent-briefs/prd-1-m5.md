# Brief: PRD #1 M5 — Profile-scoped helper leases, journal, recovery, safe unregister

- **Base:** `main` @ `4f0e56d` (local `main` is 24 commits ahead of `origin/main` @ `46c0bd4`, 14 first-parent; unpushed; `origin/main` is an ancestor — the local tip is the branch point).
- **Branch / worktree:** `feature/prd-1-m5-helper-leases` in `../zeo-vpn-bar-m5`.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, FROZEN design, roster, dated amendments. It is tracked (not gitignored).
- **Status:** DESIGN FROZEN 2026-09-24 (see "Frozen design"). A design change after the coder spawns is a new wave, not a message.

## Roster

- units: 1 — helper coordinator + lease-specific client wrappers are small and coupled by one contract; no split.
- architect: dispatched (design wave) at `14d447a` — Q1–Q9 answered; E5 ("SMAppService finds nothing") REFUTED by lead (`LiveXPCTransport.swift:15-29`).
- reviewer: dispatched (design wave) at `14d447a` — 4 blocking (brief defects, all folded below), 9 non-blocking.
- auditor: dispatched (design wave) at `14d447a` — controls folded below; one conflict escalated to user (U1).
- fact-checker: dispatched (design wave) at `14d447a` — Base line REFUTED (fixed), codec attribution fixed, `/var/run` boot-clearing UNVERIFIABLE (moot: not used).
- coder-m5: dispatched at `69a6a37`; `97137d0` (R0), `8c00943` (R1), `68bd45f` (R2, final: 257 tests, all gates green).
- tester-m5: dispatched at `97137d0` (no production defect; G1–G3 gaps) and `8c00943` (G1–G3 closed).
- review wave at `97137d0`: reviewer-m5 (1 blocking), auditor-m5 (2 Low), factchecker-m5 (1 real defect + false comments). architect-m5: closed after design wave — no boundary moved beyond D1–D9.
- documenter: closed — no CHANGELOG exists; docs are M9-owned (PRD M9 row).

## Scope (HARD boundary)

- `Sources/ZeoVPNHelper/**` (target `ZeoVPNHelperCore`): coordinator, lease store, journal, reconciliation, health wiring, live-bootstrap wiring.
- `Tests/ZeoVPNHelperCoreTests/**`.
- `Sources/HelperClient/**` + `Tests/HelperClientTests/**`: new lease-specific files (typed wrappers, unregister predicate), PLUS the user-approved amendment to `Sources/HelperClient/LiveXPCTransport.swift` (D8 only).
- Comments M5 falsifies, in scope files: `HelperHealthProvider.swift:13-15`, `PrivilegedHelperClient.swift:9-11`, `HelperRequestRouter.swift:13-16` and `:141`.

NOT editable: `Package.swift`, Xcode project, `Configurations/**`, signing config, `Sources/VPNCore/**`, `Sources/PrivilegedIPC/**` (M1-frozen, PRD :371); `Sources/PrivilegedIPCCodec/**` (M4-owned, PRD :142; it already has every lease/lifecycle decoder and encoder, and decision log :52 says M5 must not re-parse wire bytes). `ProfileStore` is not a dependency of `ZeoVPNHelperCore`; reimplement atomic write inside the helper (ideas only from `Sources/ProfileStore/POSIXFile.swift`). Anything beyond this scope: STOP and report.

## What M5 must deliver (PRD "Foundation helper operations" :278-311 + M5 row :387)

The six operations behind the seam `Sources/ZeoVPNHelper/PrivilegedOperationCoordinator.swift:19` (synchronous `handle(...) -> ResponseBody`; the router already enforces negotiation and version, `HelperRequestRouter.swift:128-156`). Decode with `RequestPayloadDecoders`, encode with `PayloadEncoders`.

PRD :293 verbatim: "Capability bytes and verifiers never enter logs, errors, profile files, response diagnostics, copyable mirrors, or journals."

PRD acceptance items (all must have a CI test in the non-root harness unless marked blocked):
- :303 reject traversal, oversized payloads, unknown fields/ops, mismatched lease tuples, cross-profile removal.
- :304 journal intended mutations before applying them. :305 query/remove/recover/begin/cancel idempotent.
- :306 app crash, helper restart, lost create reply, stale lease, cleanup retry, app/helper version skew.
- :308 begin persists quiescing before cleanup and rejects later create. :309 cleanup failure leaves the helper quiesced with a visible retryable partial state; cancel only when no cleanup is active.
- :310 unregister with no leases, active leases, stale leases, lost capabilities, injected cleanup failure.
- M5 row: "signed local lease run is recorded" — BLOCKED with the live daemon lane (PRD :434). M5 ends `[!]` like M4.

Definition: a **stale lease** is a lease the helper still tracks whose capability the app no longer holds (app crash, lost create reply, helper restart — verifiers are memory-only, D5) or whose directory state disagrees with its record (crash windows, D5). Stale leases are removed through `lease.recover` or `lifecycle.beginUnregister`.

## Frozen design (2026-09-24)

User decisions (AskUserQuestion, 2026-09-24): **U1** verifiers memory-only; **root** = Application Support; **unregister** gated in M5; **U2** bad journal is manual-recovery only.

### D1 Storage root (architect Q1 + auditor Q1; user chose path)
- One compiled-in root: `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper/`, mode 0700, owner root. Holds `journal.json` and `leases/<leaseID>/` (0700).
- Open the root once with `O_DIRECTORY|O_NOFOLLOW_ANY`, keep the fd; every later op is `*at()` relative (`mkdirat`, `openat` + `O_NOFOLLOW`, `fstatat` + `AT_SYMLINK_NOFOLLOW`, `renameat`, `unlinkat`). No path-string or `FileManager` mutation.
- At startup `fstat` the root and `leases/`: owner == expected UID, `mode & 0o077 == 0`, `S_ISDIR`. Create missing dirs with 0700; NEVER chmod/chown a pre-existing path to "repair" it — a failed check is fail-closed degraded mode (D6).
- `public init()` takes no parameters: hardcoded path, expected UID 0, production seams; if `geteuid() != 0` → degraded. `internal init(root:expectedOwnerUID:random:fileSystem:)` is reachable only via `@testable import`. No public API in `Sources/ZeoVPNHelper` takes a path/URL/String root, env var, argv, plist key, or UserDefaults (add a test or grep gate). No `#if DEBUG` hooks.
- Tests: `realpath` the temp root (`/var` and `/tmp` are symlinks; `O_NOFOLLOW_ANY` rejects them).

### D2 Mismatch mapping (reviewer + architect Q2; auditor's all-`notFound` remove ruled against, see Rulings)
- `lease.query`: any non-matching tuple (unknown lease, wrong profile, wrong capability, verifier lost after restart) → `notFound`.
- `lease.remove`: exact tuple on a live lease → `removed` (or `alreadyAbsent` if its dir was already gone); live lease with wrong profile or capability → `notFound`, lease untouched; no lease with that ID (incl. tombstoned) → `alreadyAbsent`.
- Compute the verifier before lookup; evaluate profile match AND constant-time compare (`timingsafe_bcmp`) without short-circuiting; absent path compares against a fixed dummy.
- Verifier type: raw 32 bytes, no `Equatable`/`Hashable`/`CustomStringConvertible`/`CustomDebugStringConvertible` conformance, empty `CustomReflectable`, only `matches(_:)`. Do NOT store `SHA256.Digest` (its description/dump prints hex). Hash incrementally: `update(domain)`, `update(bytes)`. Wipe the `SecRandomCopyBytes` staging array best-effort.
- Tests pin each half of the predicate separately: right lease+capability with wrong profile; right profile+lease with wrong capability.

### D3 Create-operation IDs (architect Q3)
- Create op ID is single-use. Live lease with same op ID + same profile → `alreadyCreated(leaseID)`; same op ID + different profile → `conflict`; op ID in tombstones → `conflict`.
- `lease.recover(profileID, opID)`: live + matching profile → remove, `removed`/`alreadyAbsent` per dir; tombstoned + same profile → `alreadyAbsent`; bound to another profile → `conflict` (never touches the other lease); unknown → add tombstone `{opID, profileID}` then `alreadyAbsent` (burns the op ID so a delayed create cannot resurrect an orphan).
- Tombstones hold `{createOperationID, profileID}` only, persisted in the journal snapshot, FIFO-evicted at 1,024.
- Lifecycle (begin/cancel) op IDs: state-idempotent, not persisted.

### D4 Capacity (architect + auditor Q4)
- Tracked leases = active + cleanupPending. At ≥128 → `conflict` (non-retryable). Check order: quiescing → op-ID replay/conflict/tombstone → capacity → CSPRNG → journal → mkdir.
- A journal with >128 leases or >1,024 tombstones is `journalInvalid` (degraded), never a crash. No `try!` on count-dependent constructors (`Operations.swift:101`, `:261`).

### D5 Journal (architect Q5 + auditor controls)
- Verifiers are memory-only (U1). After helper restart restored leases have no verifier: query/remove → `notFound`; the app uses `lease.recover`.
- One versioned whole-state snapshot `journal.json`: `{schemaVersion: 1, mode: active|quiescing, leases: [{leaseID, profileID, createOperationID, phase: active|removing}], tombstones: [{createOperationID, profileID}]}`. Codable DTOs with explicit CodingKeys (allowlist by construction), sorted-key encoding. No capability, verifier, requestID, names, hosts.
- Bounded read: read at most 1 MiB in a bounded loop counting bytes actually read; larger → `journalInvalid`. Check `schemaVersion` first; strict post-decode validation (canonical UUIDs, no duplicate lease or op IDs, counts within D4 bounds).
- Atomic write: temp via `openat(O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600)` in the root fd → write → `fcntl(F_FULLFSYNC)` (fallback `fsync` only on `ENOTSUP`) → `renameat` → fsync the root dir fd. Write failure aborts the mutation before it is applied.
- Write-ahead order. Create: insert record (phase active) + write → `mkdirat(leasesFD, leaseID, 0700)`; on mkdir failure roll the record back and return `internalFailure` (op ID not consumed) → only then build and return the capability. Remove/recover/unregister: phase removing + write → `unlinkat(AT_REMOVEDIR)` (non-recursive; non-empty → `cleanupFailed`) → drop record + add tombstone + write.
- Query returns `cleanupPending` iff phase == removing.
- Crash windows on startup: record without dir → stays; recover/unregister report `alreadyAbsent`. Phase removing → finish the removal. Stray temp files → delete. `active` records → untouched.
- Ownership check (`fstatat(leasesFD, leaseID, AT_SYMLINK_NOFOLLOW)`): `S_ISDIR`, uid == expected UID, `mode & 07777 == 0700`, name from a parsed `LeaseID`. Fails → `ownershipMismatch`, never removed. A UUID-named entry with no record (orphan) → reported as `ownershipMismatch` in unregister, never removed.
- `cleanupFailed`: rmdir error, journal-intent I/O failure, injected fault. Lease stays in phase removing (`cleanupPending`); a repeated `beginUnregister` retries it.
- A single-lease remove/recover cleanup failure returns error `internalFailure` (retryable; the frozen result types cannot express `cleanupFailed` there) with the lease left `cleanupPending`.

### D6 Degraded mode (U2: manual recovery only)
- Triggers: journal unreadable, schema-invalid, future `schemaVersion`, over the D4/D5 bounds; journal missing while `leases/` is non-empty; root/leases fails D1 verification; `geteuid() != 0` in production.
- Never rewrite or delete the journal (byte-identical). Health: `mode = quiescing`, count = UUID entries (clamped to 128). Every lease op and cancel → `quiescing`. `beginUnregister` → each UUID entry `failed(journalInvalid)`, or `complete` if none; unverifiable root → `internalFailure` (never `complete` on unknown state).

### D7 Concurrency and health (architect Q6/Q7)
- One shared `final class … @unchecked Sendable` coordinator; all state behind one `NSLock`; whole operation under the lock, including the unregister cleanup loop. Lock order router → coordinator; coordinator never calls into a router.
- Coordinator conforms to `HelperHealthProviding`; `activeLeaseCount` = active + cleanupPending (U3, lead ruling: the PRD :308 "zero remaining leases" gate needs pending counted). Keep `FoundationHealthProvider` as the nil-coordinator default.
- `beginUnregister`: set quiescing in memory first, then persist; persist failure → `internalFailure`, no cleanup, stay quiesced. Cancel after restart: nothing is running, allowed unless degraded.
- Construction + reconciliation live in a CI-visible factory; only the listener stays inside `#if ZEOVPN_LIVE_XPC`. Live wiring (`Bootstrap.swift:72`): one coordinator built before `listener.resume()`, passed as both `coordinator` and `healthProvider` to each per-connection router.
- Logging: no capability, verifier, or profile ID in unified logging (omit, or `.private`).

### D8 Client + safe unregister (reviewer Q8 + user decision)
- New files: typed wrappers on `PrivilegedHelperClient` (`createLease`, `queryLease`, `removeLease`, `recoverLease`, `beginUnregister`, `cancelUnregister`) over `perform(operation:payload:)`, mapping to typed results or the existing `protocolError`.
- Pure tested predicate `permitsServiceUnregistration(result:health:)`: `outcome == .complete` AND `activeLeaseCount == 0` AND `mode == .quiescing`.
- Amend `LiveXPCTransport.swift`: remove the ungated `public static func unregister()`; the only public unregister path requires the predicate's evidence (e.g. takes the `BeginUnregisterResult` + `HealthResult` and throws when the predicate is false). Treat `kSMErrorJobNotFound` as idempotent success. Orchestration (quiesce → retry → unregister) stays M6's.

### D9 Fault injection and tests (architect Q9 + auditor)
- Internal protocols injected only via the D1 internal init: `CapabilityRandomSource` (prod: `SecRandomCopyBytes`), `LeaseFileSystem` (prod: POSIX `*at`; test wrapper delegates to the real temp root and fails on a chosen op/call number).
- Crash = golden journal fixtures per window (record without dir, removing with dir, orphan dir, future `schemaVersion`, corrupt bytes, missing journal with non-empty `leases/`, >128 leases) + a fresh coordinator on that root. No process kill.
- Committed fixtures use obviously synthetic values (not gitleaks-shaped 43-char base64url literals).
- Required tests: canonical lease ID; CSPRNG failure → root byte-identical, no fallback RNG; verifier == SHA256(domain‖bytes) on a known vector; D2 matrix with split halves; cross-profile remove → `notFound`, dir survives; D3 recover cases incl. burning an unknown op ID; capacity at 128; each crash fixture; unregister none/active/stale/lost capability/injected failure → partial → retry → complete; cancel blocked in degraded mode; concurrent begin + cancel serialize; sentinel scan of journal bytes, every response body, and error output for injected capability (base64url + hex) and verifier (hex + base64); `permitsServiceUnregistration` truth table; no public path-taking API.

## Rulings on validator disagreements

- **Remove mismatch (D2):** auditor: "Wrong capability, wrong profile for a leaseID, or unknown leaseID all return notFound … remove returns alreadyAbsent ONLY when the exact tuple matches a tombstone". reviewer + architect: unknown → `alreadyAbsent`, live mismatch → `notFound`. lead's read: PRD :305 requires idempotent remove, and tombstones cannot authenticate a tuple once verifiers are memory-only (U1); the resulting lease-ID existence signal reaches only the signed app inside the TCB (PRD :299) over 122-bit random IDs. Adopted reviewer/architect. The auditor's false-cleanup concern (both mapped to `alreadyAbsent`) does not arise: live mismatches return `notFound`.
- **Reused create op ID (D3):** auditor: "notFound for the same profile and conflict for a different profile". architect + reviewer: `conflict`. lead's read: `conflict` tells the app to mint a new op ID, which PRD :297 prescribes. Adopted `conflict`.
- **Create crash ordering (D5):** auditor: journal "creating" → mkdir → journal "active", roll back "creating" on restart. architect: journal active → mkdir. lead's read: a crash after "active" but before the reply also leaves an undelivered capability; both cases resolve through `lease.recover` (the PRD's lost-reply path), and verifiers do not survive a restart anyway. Adopted the single write.
- **Orphan directory (D5):** auditor: remove if it passes ownership checks. architect: report, never remove. lead's read: without a record there is no proof of ownership (docs/architecture.md:38 "Recovery must remove only resources whose ownership can be verified"). Adopted report-only.
- **Ownership inode/dev match:** auditor proposed journaling `st_ino`/`st_dev`. Not adopted: `leases/` is under a verified root-owned 0700 root, so only root can substitute an entry.

## Follow-ups outside M5 (for the decision log / later milestones)

- F1 `ZEOVPN_LIVE_XPC` is defined in no xcconfig, pbxproj, or `Package.swift` (`git grep` at `14d447a`: only `Bootstrap.swift` and `LiveXPCTransport.swift` reference it; `Configurations/Development.xcconfig:5` defines `ZEO_FAKE_HELPER_TRANSPORT`, `Integration.xcconfig:13` defines `ZEO_SIGNED_INTEGRATION`). The live lane compiles in no configuration. Unverified: whether Xcode's `SWIFT_ACTIVE_COMPILATION_CONDITIONS` reaches a SwiftPM package target. Owner: the live-lane enablement work (frozen config files).
- F2 End-to-end client → router → coordinator test needs a `Package.swift` test-target dependency edit → M8.
- F3 `health` exposes no helper instance/boot identity; the app cannot detect a helper restart and must treat `notFound` as "try recover" → M6.
- F4 `LiveXPCTransport` has no reply timeout → M4-owned follow-up.
- F5 Decision log :52 "M5 implements the coordinator only" vs M5 row "lease-specific helper-client files": the row is more specific and governs; record it.

## Quality gate (run before reporting done)

- format / lint / dead code / coverage: none (gap)
- typecheck: `swift build` AND `swift build -Xswiftc -DZEOVPN_LIVE_XPC` (worktree root; the second is the only thing compiling the live lane, F1)
- test: `swift test` (worktree root; Swift Testing)
- product build: `Scripts/build-unsigned-app.sh`; bundle contract: `Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`
- public-content scan: `Scripts/check-public-content.sh`
- security scan: `gitleaks git --staged --no-banner --redact` (local, hard gate before commit)
- live daemon integration: blocked; never substitute ad hoc signing

## Amendments

### 2026-09-24 R1 — review round 1 at `97137d0` (worklist for coder-m5)

Land as follow-up commits on top of `97137d0` (no amends). Each item quotes its finding's author; the lead's read is on its own line.

**D5 correction (supersedes the D5 bullet "`cleanupFailed`: rmdir error, journal-intent I/O failure, …"):** in-memory state mirrors only what the journal has COMMITTED, with one fail-safe exception: `beginUnregister` sets quiescing in memory before persisting and keeps it when that persist fails (D7). Otherwise a journal write that fails before `renameat` changes nothing in memory or on disk; a write whose `renameat` succeeded is committed even if the following directory sync fails.

- **W1 [blocking] unregister on macOS 14 / unknown codes.** reviewer-m5: "`jobNotFoundDomains` returns `[]` when not `#available(macOS 15.0, *)`, so `isAlreadyUnregistered` is always false there and an already-unregistered job throws." factchecker-m5: third-party reports show macOS returning code 1 or 113, not `kSMErrorJobNotFound` (6), for an unknown job — primary source UNVERIFIABLE.
  lead's read: stop matching error domains/codes. After ANY `SMAppService.unregister()` error, re-read `status`; `.notRegistered` → success, otherwise rethrow the original error. Put the decision in a pure function (inputs: the thrown error, the status read afterwards) tested in CI; keep only the SMAppService calls behind `ZEOVPN_LIVE_XPC`.
- **W2 [blocking] degraded helper can approve unregister.** factchecker-m5 probe: no journal + `leases/` holding one non-UUID entry → "`mode=quiescing count=0 outcome=complete leases=0`, and `HelperUnregistration.permitsServiceUnregistration` = true." tester-m5 O1 found the same.
  lead's read (clarifies D6): the degrade trigger and the unregister report must examine the SAME entry set. In degraded mode, if `leases/` contains ANY entry that does not parse as a `LeaseID`, `beginUnregister` returns `internalFailure` (never `complete`). UUID entries stay `failed(journalInvalid)`. `complete` is allowed only when `leases/` is verifiably empty. Rename `corruptJournalWithNoLeasesStillRefusesService` (LeaseJournalRecoveryTests.swift ~:175) to match what it asserts, and add the non-UUID-entry fixture.
- **W3 [Low] post-rename rollback.** auditor-m5 L1 probe: directory-sync failure after `renameat` on create → "internalFailure, memory count 0, journal leases 1 … Restarting from disk gives activeLeaseCount 1".
  lead's read: per the D5 correction, treat a write as committed once `renameat` succeeds; do not roll memory back. Apply at every caller (create, recover, remove final write, cancel). Test with the fault injected on the post-rename sync.
- **W4 [Low] failed remove intent mutates memory.** auditor-m5 L2 probe: remove-intent write failure → "internalFailure; query now reports cleanupPending; journal phase is still active".
  lead's read: per the D5 correction, revert `phase` when the intent write fails; the lease stays `active`. In `beginUnregister`, a lease whose intent write fails is reported `failed(cleanupFailed)` and stays `active` (retry re-attempts it). Test both.
- **W5 single-lease ownership mismatch is permanent.** reviewer-m5 N1: returns `internalFailure`, which "CodecErrorCatalog marks `retryable: true`, for a permanent condition … M6 would retry forever." factchecker-m5: comment at LeaseCoordinator.swift:427 is false for this path (lease stays `active`).
  lead's read: single `lease.remove`/`lease.recover` hitting `ownershipMismatch` → `conflict` (non-retryable); lease stays `active`, directory untouched. Other single-lease cleanup failures stay `internalFailure` + `cleanupPending`. Fix the :427 comment.
- **W6 test gaps.** tester-m5 (each mutant survived all 244 tests; its probe tests at `<scratchpad>/TesterProbeTests.swift` catch them — ideas only, write your own):
  - G1: startup discarding tombstones (`tombstones = []` at LeaseCoordinator.swift:125) survives. Add restart cases: create op1 → remove → restart → create op1 = `conflict`; recover(unknown op9) → restart → create op9 = `conflict`.
  - G2: capacity counting only active leases (:223) survives. Add a cleanup-pending lease to `capacityIsEnforcedAt128TrackedLeases`.
  - G3: the coordinator dump in `capabilityAndVerifierNeverLeaveTheCreateReply` runs after every lease is removed, so it pins nothing. Dump while a lease is live.
- **W7 lease dir mode.** reviewer-m5 N4: `mkdirat(0700)` has no `fchmod`, and ownership requires exactly 0700, so a non-default umask makes every lease `.foreign`. lead's read: set 0700 explicitly after `mkdirat` (fd-relative, no-follow).
- **W8 FIFO at journal path.** auditor-m5 + reviewer-m5 N7: journal open has no `O_NONBLOCK`; a FIFO blocks startup. lead's read: open with `O_NONBLOCK`, `fstat`, require `S_ISREG`, otherwise degraded (`journalInvalid`).
- **W9 comments that are false or overstate** (factchecker-m5, reviewer-m5, auditor-m5): LeaseCoordinator.swift:19-22 (degraded never reports complete — true only after W2), :427 (W5), :337-338 (burned op ID holds only while the tombstone survives the 1,024 FIFO); LeaseStore.swift:7-8 ("resolved exactly once" — not on the create-if-missing branch); LeaseJournal.swift:15 (read bound can overshoot by one chunk — fix the comment or the loop) and :92 ("strictly validates" — decoding tolerates unknown keys); LiveXPCTransport.swift:25-28 ("proof" → "evidence"; the inputs are constructible by any caller); the sentinel test's "reaches every stored verifier"; the stale M5 label on `perform` in PrivilegedHelperClient.swift (lead ruling: in scope, the file is already being edited). HelperUnregistration: say the caller must supply a health reply obtained after the begin result.
- **W10 dead code** (reviewer-m5 N5): remove `LeaseJournalError.oversized` handling in `LeaseJournalCodec.decode` if it is unreachable from production (the store rejects oversized reads first). Keep `CapabilityVerifier.init?(digestBytes:)` (internal, known-vector test).

Accepted without change: coder deviations 2, 3 (as corrected above), 5 (decode ignores unknown keys: only root can write the root; lead ruling), 6. Remove's lease-ID existence signal stays by design (Rulings, D2). Not actioned: reviewer N3 (unregister fsync cost; perf follow-up with F4), N8/N9 (redundant tests, harmless).

Report correction: coder-m5 reported "60 new tests"; factchecker-m5 counted 70 (`@Test` 174 → 244). Its four mutation counts did not reproduce (every guard was still caught). In the R1 report, give counts from the tool output, and quote the exact mutation diff for any mutation claim.

Gate for R1: the full Quality gate (section above), plus each W item's new test shown red under the matching mutation.

### 2026-09-24 R2 — delta review at `8c00943` (worklist for coder-m5)

R1 verified: reviewer-m5, auditor-m5 and tester-m5 each re-ran gates (256 tests) and mutations at `8c00943`; W1–W10 landed and bind; auditor L1/L2 closed; tester G1–G3 now caught. Lead rulings: both coder judgment calls ACCEPTED (W3 success after a post-rename sync failure; W7 0700 on helper-created root and `leases/` only). Amended above: the D5 correction now states the D7 quiescing exception.

- **X1 [Low, same class as W2] operational unregister ignores non-lease entries.** auditor-m5 probe: valid journal + one live lease + `mkdir leases/not-a-lease` → "`outcome=complete leases=1 mode=quiescing count=0 remaining=["not-a-lease"]`", so `permitsServiceUnregistration` is true. reviewer-m5 N3 found the same.
  lead's read: W2's rule applies in every mode. In operational `beginUnregister`, any `leases/` entry that does not parse as a `LeaseID` → `internalFailure`, never `complete`. Add the fixture; show it red under the mutation that drops the check.
- **X2 [blocking, prose] false header comment.** reviewer-m5: the new LeaseCoordinator header says "Memory mirrors only what the journal has committed: a write that fails before its rename changes nothing"; `unregisterPersistFailureStaysQuiescedAndCleansNothing` pins the opposite for quiescing.
  lead's read: add the quiescing exception to the header, matching the amended D5 correction.
- **X3 [minor] W1 input type.** reviewer-m5 N2: `resolveUnregisterError(_:serviceIsNotRegistered:)` takes a `Bool`, so the `.notRegistered` mapping is untested. lead's read: take the status read afterwards as `SMAppService.Status` if `ServiceManagement` can be imported outside `ZEOVPN_LIVE_XPC` without a `Package.swift` edit, and test `.notRegistered` against the other cases; otherwise leave it and say why.

Follow-ups recorded (not M5): recover returns `conflict` for both "op ID bound to another profile" and "ownership mismatch", so M6 cannot tell them apart; both are non-retryable and need a human (reviewer-m5 N1 → M6). The post-rename directory sync failure is silent (`try?`); add a secret-free diagnostic when unified logging lands (reviewer-m5).

Gate for R2: the full Quality gate; X1 red under its mutation.

### 2026-09-24 R3 — closing review at `68bd45f`

reviewer-m5 (sole validator, small diff): no blocking findings. Gates re-run at `68bd45f`: both builds, `swift test` 257 passed, `build-unsigned-app.sh`, `verify-app-bundle.sh`, public-content scan. X1 red under its mutation. X2 re-derived at every writer. X3: the unsigned app executables do not link ServiceManagement (`otool -L`), and `verify-app-bundle.sh` guards against that.

Recorded, not actioned (M6 follow-ups, together with the R2 notes):
- The `leases/` non-lease entry (X1/W2) and the degraded-root case both return `internalFailure`, which is `retryable: true`, for a condition that needs manual intervention. M6 must cap `beginUnregister` retries, or a later change should move these to `conflict`.
- X3's safety depends on the linker dropping unreferenced autolinked frameworks. Add a one-line comment in HelperUnregistration.swift the next time that file is touched.

M5 status: CI-testable scope complete. The "signed local lease run" stays BLOCKED with the live daemon lane (PRD :434), so M5 is marked `[!]`.
