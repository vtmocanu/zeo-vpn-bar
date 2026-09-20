# Brief: PRD #1 M4 — Helper registration, strict bounded XPC, negotiation, bilateral peer trust

- **Base:** `main` @ `076cc83` (baseline `swift build` + `swift test` green: 77 tests).
- **Branch / worktree:** `feature/prd-1-m4-helper-xpc` in `../zeo-vpn-bar-m4` (this worktree). You own it exclusively.
- **Durable spec:** the PRD (`prds/1-secure-application-foundation.md`) is the authoritative frozen spec. This brief points at it and records the run roster + amendments. Later sweeps over this brief use `git grep`.
- **Mode:** per-worker worktree, run in parallel with M3 (separate worktree/branch, disjoint targets — no interaction).

## Roster (this run, both units)

- units: 2 — M3 (`CredentialStore`) and M4 (`PrivilegedIPCCodec`+`HelperClient`+`ZeoVPNHelper`). This brief is M4.
- coder-m4: dispatched — implements M4.
- reviewer: to dispatch per-unit on the M4 diff.
- auditor: to dispatch per-unit on the M4 diff (trust boundary: untrusted-input parser feeding a root helper, bilateral peer trust).
- tester: to dispatch after first commit (strict-JSON limit/rejection behaviour, negotiation, peer-trust requirement strings).
- fact-checker: to dispatch in review wave, scoped to canonical-JSON / peer-trust / M4-vs-M5-boundary invariant claims.
- architect: closed — design frozen by the M1-reviewed PRD; M4 stays inside frozen contracts. (Re-open only if review finds the M4/M5 seam needs a boundary decision.)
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
