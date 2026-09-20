# Brief: PRD #1 M4 — Helper registration, strict bounded XPC, negotiation, bilateral peer trust

- **Base:** `main` @ `076cc83` (baseline `swift build` + `swift test` green: 77 tests).
- **Branch / worktree:** `feature/prd-1-m4-helper-xpc` in `../zeo-vpn-bar-m4` (this worktree). You own it exclusively.
- **Durable spec:** the PRD (`prds/1-secure-application-foundation.md`) is the authoritative frozen spec. This brief points at it and records the run roster + amendments. Later sweeps over this brief use `git grep`.
- **Mode:** per-worker worktree, run in parallel with M3 (separate worktree/branch, disjoint targets — no interaction).

## Roster (this run, both units)

- units: 2 — M3 (`CredentialStore`) and M4 (`PrivilegedIPCCodec`+`HelperClient`+`ZeoVPNHelper`). This brief is M4.
- coder-m4: dispatched — implements M4.
- coder-m4: round 1 done at `0ad337b`; no blocking findings (see Amendments 2026-09-20). Optional micro-hardening pending user go/no-go.
- reviewer: dispatched at `0ad337b` (reviewer-m4) — 0 blocking; non-blocking (transitive import, boundary question) + nits.
- auditor: dispatched at `0ad337b` (auditor-m4) — 0 blocking; 12 adversarial probes pass; N1/N2/N3 non-blocking.
- tester: dispatched at `0ad337b` (tester-m4) — PASS, mutation-controlled golden bytes; base64 coverage-floor note.
- fact-checker: dispatched at `0ad337b` (factchecker-m4) — 8/8 claims CONFIRMED, 0 refuted.
- architect: closed — design frozen by the M1-reviewed PRD; M4 stays inside frozen contracts, no boundary moved.
- documenter: closed — no CHANGELOG exists; docs are M9-owned.

## Scope (HARD boundary — create/edit only here)

- `Sources/PrivilegedIPCCodec/**` (replace `Placeholder.swift`)
- `Tests/PrivilegedIPCCodecTests/**` (replace `Placeholder.swift`)
- `Sources/HelperClient/**` (replace `Placeholder.swift`)
- `Tests/HelperClientTests/**` (replace `Placeholder.swift`)
- `Sources/ZeoVPNHelper/**` (has an inert `Bootstrap.swift` seam — you own listener construction behind it; target name `ZeoVPNHelperCore`)

Do NOT edit `Package.swift`, the Xcode project, signing config, `Sources/VPNCore/**`, `Sources/PrivilegedIPC/**`, or `Sources/ProfileStore/**`. `PrivilegedIPCCodec` depends on `PrivilegedIPC` only — it **cannot import `ProfileStore`** (`Package.swift:31-34`). If the task needs anything outside this scope, STOP and report.

## 🔴 M4 vs M5 boundary (derived from PRD :141, :374, :382 — respect it or you will collide with M5)

- **M4 (this milestone):** registration wiring, the strict bounded XPC **transport**, protocol **negotiation**, bilateral **peer trust**, and the shared **codec**.
- **M5 (NOT this milestone):** the actual `lease.*` and `lifecycle.*` behaviour, journal, recovery, safe unregister.

Therefore:

- **`PrivilegedIPCCodec` implements the FULL v1 codec** — encode/decode every operation's request/result envelope (negotiate, health, lease.create/query/remove/recover, lifecycle.beginUnregister/cancelUnregister). It is the one shared parser for client + helper, so it must handle all payloads even though the helper's lease *handlers* are M5.
- **Helper (`ZeoVPNHelper`) implements only `negotiate` + `health` handlers** now. Route `lease.*`/`lifecycle.*` through a **coordinator seam** (a protocol) that M4 leaves unimplemented/stubbed for M5 — mirror the existing inert-seam pattern (`Sources/ZeoVPNHelper/Bootstrap.swift:3` "M4 owns listener construction behind this seam"). Do NOT implement lease logic.
- **`HelperClient`** is fully M4-owned: NSXPCConnection with `setCodeSigningRequirement` installed before activation, a **fake transport** (dev/test compile condition) so tests run without a live daemon, and client call methods (negotiate/health live; lease methods may call through the codec but their live behaviour is M5).

## What to build (PRD "XPC contract and peer trust" :218-272, "Foundation helper operations" :273-306)

1. **Codec (`PrivilegedIPCCodec`):** strict UTF-8 JSON inside `Data`. Reject **before** UTF-8 parse if > `maximumFrameBytes` (65536). Reject: BOM, leading/trailing bytes or whitespace, a second document, malformed/overlong UTF-8, floats/exponents, out-of-range integers, duplicate decoded keys, unknown keys, unknown operations. Enforce nesting depth 8, ≤32 object members, ≤128 array elements, ≤1024 total nodes, ≤4096 UTF-8 bytes/generic string. **Canonical emission:** compact, lexicographically sorted keys, integer-only numbers, canonical lowercase UUIDs, canonical unpadded base64url (project-canonical, NOT RFC 8785). Freeze **golden bytes** for every request/response/result/error shape.
2. **Transport framing:** invalid frame / unsupported wire envelope / response-encoding failure → nil `Data` + `NSError` in domain `PrivilegedIPCWireContract.transportErrorDomain`, empty userInfo, numeric code 1/2/3 (`PrivilegedIPCTransportErrorCode`). Valid wire-v1 envelope → semantic success/failure always returns `Data` + nil `NSError`. Response echoes request ID; known ops echo their operation; unrouteable → reserved response-only operation `error`, never reflecting the attacker token. Version 0 before negotiation, selected nonzero version after.
3. **Negotiation:** `protocolVersion = 0` for negotiate + all pre-negotiation errors. A known non-negotiate request before selection → `notNegotiated` under version 0. Select highest common nonzero version from bounded lists (helper supports `[1]`).
4. **Semantic error envelope:** exact keys `status`, `result`, `error`; `status` ∈ {ok, error}; exactly one of result/error non-null; error `{code, retryable}`, code from the frozen `PrivilegedIPCErrorCode` set, no free-form text.
5. **Bilateral peer trust:** `NSXPCListener.setConnectionCodeSigningRequirement(_:)` before activation (helper accepts app requirement); app's `NSXPCConnection.setCodeSigningRequirement(_:)` before activation (accepts helper requirement). Use the frozen `PeerCodeSigningRequirements` (`Sources/PrivilegedIPC/CodeSigningRequirements.swift`). Validate both expanded strings with `SecRequirementCreateWithString` **before** the Obj-C setters (malformed input throws). No private audit-token/KVC/PID-to-code lookup. `helperUnavailableOrUntrusted` is the single pre-health actionable state.
6. **Registration & fake transport behind compile conditions:** live `SMAppService` daemon registration is **compile-time unavailable** in unsigned builds (PRD :124); the fake transport is a dev/test compile condition (`docs/architecture.md:54`). **Live daemon registration/approval stays BLOCKED** — M4 cannot claim the live lane. Deliver the CI-testable portion: codec, requirement-string grammar + identifier/Team substitution + forbidden-entitlement clauses, negotiate/health, non-daemon XPC fixture.

Canonical-JSON **ideas only** may be taken from `Sources/ProfileStore/CanonicalEncoder.swift` and `Sources/ProfileStore/JSON.swift` (reference prior art) — but reimplement inside `PrivilegedIPCCodec`; you cannot import ProfileStore.

## M1-frozen seams you consume (survey citations — `starting point`, verify at HEAD before use)

`Sources/PrivilegedIPC/`:

- `WireContract.swift:3-26` — `PrivilegedIPCWireContract`: `wireEnvelopeVersion=1`, `negotiationProtocolVersion=0`, `supportedProtocolVersions=[1]`; all `maximum*` limits; `envelopeKeys`, `responsePayloadKeys`, `errorKeys`, `lifecycleLeaseResultKeys`, `transportErrorDomain`.
- `WireContract.swift:28-40` — `PrivilegedIPCTransportErrorCode {invalidFrame=1, unsupportedWireEnvelope=2, responseEncodingFailure=3}` + `.error: NSError`.
- `WireContract.swift:42-90` — `PrivilegedIPCOperation` (raw values incl. `lease.create` etc.); `isRequestOperation`, `requestPayloadKeys`, `successResultKeys` per-op frozen key lists.
- `WireContract.swift:92-118` — `PrivilegedIPCResponseStatus`, `PrivilegedIPCErrorCode` (10 cases), `PrivilegedIPCErrorPayload {code, retryable}`.
- `WireContract.swift:120-184` — `PrivilegedIPCEnvelopeHeader`, `PrivilegedIPCRequestEnvelope<Payload>`, `PrivilegedIPCResponsePayload<Result>`, `PrivilegedIPCResponseEnvelope<Result>` (all `~Copyable` generics); `@objc protocol PrivilegedIPCService { func perform(_ request: Data, withReply: @escaping (Data?, NSError?) -> Void) }`.
- `Operations.swift` — `SupportedProtocolVersions` (`:12`, 1…16/nonzero/sorted/unique), `NegotiateRequest`/`NegotiateResult`, `HelperBuildVersion` (`:27`, `[a-z0-9._+-]`), `HealthRequest`/`HelperMode`/`HealthResult`, and every lease/lifecycle request+result struct (`:110`-`:295`) with per-op frozen shapes and consistency checks. `PrivilegedIPCContractValidationError` (`:4`).
- `Identifiers.swift` — `RequestID` (`:17`), `OperationID` (`:51`), `LeaseID` (`:85`): canonical lowercase-UUID nominal IDs. (`ProfileID`/`AttemptID` in `VPNCore/Identifiers.swift`.)
- `LeaseCapability.swift` — `LeaseCapability: ~Copyable` wrapping `SecretBytes`; `byteCount=32`, `encodedCharacterCount=43`, `verifierDomain="zeovpnbar-lease-capability-v1"`; base64url-43; verifier `SHA256(domain ‖ bytes)`, constant-time compare, never `Hasher`. (Codec must encode/decode the capability field; lease verifier *logic* is M5.)
- `CodeSigningRequirements.swift:19` — `PeerCodeSigningRequirements` with app/helper identifiers, `machServiceName`, authorized-client/helper templates, forbidden-entitlement list, `authorizedHelper(in:)`/`authorizedClient(in:)`.

Existing `Tests/PrivilegedIPCTests/PrivilegedIPCContractTests.swift` (320 lines) is a golden guardrail — keep it green.

## Parallel-worktree contract (overrides the generic "parallel mode → no commit" line in your role body)

You own `../zeo-vpn-bar-m4` and branch `feature/prd-1-m4-helper-xpc` exclusively — **per-worker-worktree** mode, NOT shared-worktree. So: **COMMIT normally** on your branch (stage by explicit path; never `git add -A`); **run the FULL gate**; report your **tip SHA** (lead-first). Work only from this worktree root; never touch other worktrees or switch branches.

## Quality gate (run before reporting done; report your own failures)

- format / lint / dead code / coverage: none (gap)
- typecheck/build: `swift build` (worktree root)
- test: `swift test` (worktree root; Swift Testing — `@Test`/`#expect`/`#require`)
- secret scan: `gitleaks git --staged --no-banner --redact` before commit (hard gate)

Run each gate once to a worktree-local ignored log and read it; do not re-run to re-read. When you assert a rejection (e.g. "duplicate keys rejected"), add a **positive control** proving the accept-path succeeds on the valid input, so a rejection test is not vacuously green.

## Report

SendMessage to `main` with: files changed, commit tip SHA (lead-first), gate output, the M4/M5 coordinator-seam design summary, which parts are behind compile conditions, and any surprises. Missing critical context → put it in the report, do not guess.

## Amendments

### 2026-09-20 — M4 review round 1 (reviewed SHA `0ad337b`) — NO BLOCKING FINDINGS

Bar: standard. Four validators (reviewer/auditor/tester/fact-checker) each verified tree evidence, built/tested in their own detached worktrees, and confirmed scope + hygiene. Gate green: `swift build` (0 warnings), `swift test` 142, live lane type-checks under `-DZEOVPN_LIVE_XPC`. All 5 frozen codec decisions and 8 fact-check claims CONFIRMED; peer trust type-guaranteed; token never reflected; parser limits enforced pre-parse with no amplification.

**Proposed disposition (awaiting user go/no-go on the optional items — none blocks merge):**

**H1 [optional hardening, in M4 scope] — base64 coverage floor.**
> tester-m4: "the shipped `roundTripsArbitraryCapabilityBytes` (bytes 0..31) never produces sextets 62/63, so it does NOT exercise the `-`/`_` alphabet positions and did NOT red under the alphabet-swap mutation." auditor/reviewer confirmed the alphabet is correct; the *test* just doesn't cover it.
>
> lead's read: cheap, worth doing — add a high-sextet vector (e.g. `FB FF FF …`) to the round-trip test so the url-safe alphabet is a bound assertion. Security-critical codec; the fix is one fixture.

**H2 [optional hardening, in M4 scope] — reject `-0`.**
> reviewer-m4 + auditor-m4 (N1): `parseInteger` accepts negative zero (`-0` → integer 0). Harmless today (the version sink rejects 0), but a deviation from strict canonical integers.
>
> lead's read: cheap strictness tightening in a security parser; reject `-0`. Flagged independently by two validators.

**H3 [optional, in M4 scope, marginal] — per-token number byte cap.**
> auditor-m4 (N2): number tokens have no per-token byte cap (strings cap at 4096); bounded only by the 64KB frame, `Int()` parse is linear, no DoS.
>
> lead's read: marginal; asymmetry only. Do only if H1/H2 are being done anyway.

**S1 [spec-owner decision — user] — transport-vs-semantic boundary.**
> reviewer-m4: an out-of-`UInt16` `protocolVersion` (or non-object `payload`) with an otherwise-valid `requestID` maps to transport `unsupportedWireEnvelope` (code 2), not a semantic `protocolVersionMismatch`. Internally consistent (the header decodes atomically into `PrivilegedIPCEnvelopeHeader` whose `protocolVersion` is `UInt16`) and harmless (real clients send only 0 or the negotiated 1). factchecker-m4 independently judged the current reading FAITHFUL to PRD :230. reviewer notes PRD :232 could be read to want the semantic path, and it slightly contradicts the code's own rationale comment at `WireEnvelopeCodec.swift:55-56`.
>
> lead's read: current behaviour is defensible and safe; needs the spec owner to confirm the intended boundary (no code change if the atomic-header reading is intended). At minimum, reconcile the rationale comment.

**D1 [deferred — needs frozen `Package.swift`, not M4's to edit] — transitive VPNCore import.**
> reviewer-m4: `PrivilegedIPCCodec` uses `ProfileID` (VPNCore) via a transitive import; `Package.swift` declares only `PrivilegedIPC` as its dependency. Builds clean today; latent fragility under a stricter future toolchain.
>
> lead's read: correct to leave `Package.swift` untouched in M4. Record for the next milestone allowed to edit it (add `VPNCore` as a direct dep of the `PrivilegedIPCCodec` target). Belongs in the decision log.

**D2 [repo infra, out of M4 scope] — CI secret scan before publishing.**
> auditor-m4 (N3): gitleaks is local-only by repo policy; no CI secret/dep scan. NOTED state, not a finding. Given the repo is slated to go public, wire diff-scoped gitleaks into CI before publishing.

**No action:** transport code 3 (`responseEncodingFailure`) unreachable in M4 (canonical writer is total) — expected, matches the frozen contract; the unwiped transient capability wire-copy is PRD-permitted (:215) and an M5 secret-review note; router holds `NSLock` across the coordinator call — an M5 seam-contract note.

### 2026-09-20 — M4 round 2 worklist for coder-m4 (user-approved)

User approved H1 + H2 + H3, and "keep current" for S1 (reconcile the comment, no behaviour change). Land as NEW follow-up commits on `feature/prd-1-m4-helper-xpc` (do NOT amend `0ad337b`). All within M4 scope. Then re-run the full gate.

- **W-H1 [test]:** add a high-sextet base64url round-trip vector (bytes forcing sextets 62/63, e.g. `FB FF FF …`) to `Base64URLTests`, so the `-`/`_` alphabet positions are a BOUND assertion (today's `roundTripsArbitraryCapabilityBytes` on bytes 0..31 never exercises them). Keep it non-vacuous (the encode must equal an independent oracle and round-trip).
- **W-H2 [code+test]:** make `StrictJSONParser.parseInteger` reject `-0` (a leading `-` before a lone `0` with no nonzero magnitude) as `.invalidNumber`, matching the existing leading-zero rejection. Add a rejection test with a positive control (a valid negative integer, and `0`, still parse).
- **W-H3 [code+test]:** add a per-token byte cap on number tokens (mirror the 4096-byte string cap; a sane number-token limit), so numbers are not bounded only by the 64 KB frame. Add a boundary test (at-limit parses, one-over rejected).
- **W-S1 [comment only]:** reconcile the rationale comment at `WireEnvelopeCodec.swift:55-56` with the actual, intended behaviour — a malformed/out-of-range header field (e.g. out-of-`UInt16` `protocolVersion`, non-object `payload`) decodes atomically and maps to transport `unsupportedWireEnvelope` (code 2) EVEN WHEN a valid `requestID` was parsed. No behaviour change; the comment must stop implying "transport error only when there is no correlatable requestID."

Do NOT touch `Package.swift` (D1 is deferred to a later milestone) or CI config (D2). Not-accepted items above stay untouched. Finish the loop: `swift build`, `swift test`, `gitleaks git --staged --no-banner --redact`, commit by explicit path, report the new tip SHA (lead-first).
