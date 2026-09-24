# Brief: PRD #1 M5 — Profile-scoped helper leases, journal, recovery, safe unregister

- **Base:** `main` @ `4f0e56d` (local `main` is 10 commits ahead of `origin/main` @ `46c0bd4`; unpushed, `origin/main` is an ancestor — the local tip is the branch point).
- **Branch / worktree:** `feature/prd-1-m5-helper-leases` in `../zeo-vpn-bar-m5`.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, open design questions, roster, dated amendments. It is tracked (not gitignored); sweeps may use plain `grep`.
- **Status:** DESIGN CRITIQUE (Task #0). No code exists yet. The design freezes when the coder spawns.

## Roster

- units: 1 — helper coordinator + lease-specific client wrappers are small and coupled by one contract; no split.
- architect: dispatched (design wave) — propose answers to Q1–Q9.
- reviewer: dispatched (design wave) — citation pass + attack.
- auditor: dispatched (design wave) — threat pass on Q1–Q5.
- fact-checker: dispatched (design wave) — verify this brief's claims about the PRD and the code at `4f0e56d`.
- coder: pending — spawns after the design freezes.
- tester: pending — spawns after the coder's first commit.
- documenter: closed — no CHANGELOG exists; docs are M9-owned (PRD M9 row).

## Scope (proposed HARD boundary)

- `Sources/ZeoVPNHelper/**` (target `ZeoVPNHelperCore`): the coordinator implementing `PrivilegedOperationCoordinating`, lease store, journal, recovery, lifecycle state, health wiring, live-bootstrap wiring (inside `#if ZEOVPN_LIVE_XPC`).
- `Tests/ZeoVPNHelperCoreTests/**`: lease and lifecycle tests in a non-root harness.
- Lease-specific files in `Sources/HelperClient/**` + `Tests/HelperClientTests/**`: typed wrappers over the existing generic `perform(operation:payload:)` (`Sources/HelperClient/PrivilegedHelperClient.swift:72`).

NOT editable (M1-frozen, PRD M1 paragraph): `Package.swift`, Xcode project, signing config, `Sources/VPNCore/**`, `Sources/PrivilegedIPC/**`, `Sources/PrivilegedIPCCodec/**` (M4-owned codec; M5 must not re-parse wire bytes — decision log 2026-09-20).

## What M5 must deliver (PRD "Foundation helper operations" + M5 row)

The six operations routed through the seam at `Sources/ZeoVPNHelper/PrivilegedOperationCoordinator.swift:19` (synchronous `handle(operation:payload:requestID:negotiatedVersion:) -> ResponseBody`; the router already enforces negotiation and version, `HelperRequestRouter.swift:128-156`):

1. `lease.create` — helper-generated canonical UUID lease ID; one root-owned runtime directory beneath a single compiled-in parent; 32 bytes from `SecRandomCopyBytes` (failure aborts); store only `SHA256("zeovpnbar-lease-capability-v1" || bytes)`; state-idempotent create (same op ID + identical request → `alreadyCreated` without capability; same op ID + different request → typed `conflict`).
2. `lease.query` / 3. `lease.remove` — exact tuple (profile ID, lease ID, capability), constant-time verifier compare; remove idempotent (`removed` / `alreadyAbsent`).
4. `lease.recover` — by exact profile ID + originating create-operation ID; the signed app's recovery authority.
5. `lifecycle.beginUnregister` — atomically persist quiescing BEFORE cleanup; reject later `lease.create` (`quiescing`); recover all leases; `complete` or `partial` with per-lease results (`BeginUnregisterResult` invariants, `Operations.swift` ~:257).
6. `lifecycle.cancelUnregister` — leave quiescing only when no cleanup is running (`active` / `alreadyActive`).

Cross-cutting: journal intended mutations before applying them; journal is allowlisted and secret-free (no capability bytes or verifiers in logs/errors/diagnostics — verifiers are persisted only where needed to authorize; see Q5); query/remove/recover/begin/cancel idempotent; reject traversal (API takes parsed UUIDs, never caller paths); cross-profile isolation; recovery after helper restart; `health` reports real `mode` + `activeLeaseCount` (currently hardcoded in `HelperHealthProvider.swift:27-37`). No process execution, no routes/DNS/interfaces/certs/credentials.

Live daemon lane stays BLOCKED (PRD "Required live daemon integration"); M5 will end `[!]` like M4. CI must cover: lease ID, CSPRNG failure, domain-separated verifier, constant-time compare, traversal, cross-profile isolation, lost-capability recovery, unregister — in a **non-root harness** (PRD "Required in CI").

## Open design questions (the design wave answers these; the lead freezes)

- **Q1 Storage roots.** Production "single compiled-in parent" path(s) for runtime dirs and for the journal. Runtime dirs under a reboot-cleared location vs journal under a persistent location? How does the non-root CI harness inject a temp root without creating a production escape hatch (e.g. injection only via an internal/testing initializer)?
- **Q2 Capability mismatch mapping.** The frozen error set (`WireContract.swift` ~:97-107) has no "unauthorized". Wrong capability, wrong profile for a lease ID, or unknown lease ID → which code? Goal: no existence oracle across profiles.
- **Q3 Create-operation ID retention.** After a lease is removed or recovered, does a reused create-op ID return `alreadyCreated`, `conflict`, or `notFound`? Tombstones: bounded how, persisted where?
- **Q4 Capacity.** `maximumActiveLeases = 128` (`WireContract.swift:14`). Create at capacity → which code?
- **Q5 Journal design.** Format (versioned JSON?), atomic write (temp + rename + fsync of file and dir), what each record holds (allowlist), how the verifier is persisted, crash windows (journaled-not-applied, applied-not-journaled), startup reconciliation, and when `journalInvalid` / `ownershipMismatch` / `cleanupFailed` fire. What "ownership can be verified" means for a runtime dir (owner uid, not a symlink, exact name == lease ID, direct child of the parent — `lstat`/`O_NOFOLLOW`).
- **Q6 Concurrency.** Routers are per-connection (`Bootstrap.swift:72`); the coordinator must be one shared instance. Serialization mechanism given the synchronous seam signature; "cancel only when no cleanup is running".
- **Q7 Health wiring.** Coordinator supplies `HelperHealthProviding`, or a separate provider reads coordinator state?
- **Q8 App-side safe unregister.** PRD: the app calls `SMAppService.unregister()` only after a `complete` response and zero remaining leases. Does that orchestration belong in M5's `HelperClient` lease files, or in M6 runtime / M7 UI?
- **Q9 Fault injection.** How tests inject CSPRNG failure, cleanup failure, and crash-between-journal-and-apply without production-reachable hooks.

## Quality gate (for the coder, later)

- format / lint / dead code / coverage: none (gap)
- typecheck: `swift build` (worktree root)
- test: `swift test` (worktree root; Swift Testing)
- product build: `Scripts/build-unsigned-app.sh`; bundle contract: `Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`
- public-content scan: `Scripts/check-public-content.sh`
- security scan: `gitleaks git --staged --no-banner --redact` (local, hard gate before commit)
- live daemon integration: blocked; never substitute ad hoc signing

## Amendments

(none yet)
