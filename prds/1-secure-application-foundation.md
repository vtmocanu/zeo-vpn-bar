# PRD #1: Secure Application Foundation

- **Issue:** [#1](https://github.com/vtmocanu/zeo-vpn-bar/issues/1)
- **Priority:** High
- **Status:** Ready
- **Target:** Foundation release after 0.0.1

## Summary

Build the secure application foundation that later OpenConnect, OpenVPN, routing, DNS, and product-UX work can depend on. This PRD establishes the production app and helper build, a deliberately small stable profile envelope, versioned persistence, Keychain credential lifecycle, an authenticated privileged-helper boundary, and independent per-profile runtime coordination. It deliberately does not establish real VPN tunnels.

## Problem

The repository is currently a SwiftUI menu bar scaffold with a small domain model. Adding VPN commands directly to the UI would couple secrets, root privileges, process management, and mutable network state in ways that are difficult to test and unsafe to extend.

The foundation must support future concurrent profiles and two separate engine families without giving the root helper arbitrary command execution, storing credentials in configuration, keying state by mutable names, or allowing one profile to clean up another profile's resources.

## Decisions fixed by this PRD

| Decision | Choice |
|---|---|
| Minimum OS | macOS 14 or newer |
| CPU architectures | Apple Silicon and Intel (`arm64` and `x86_64`) for foundation-owned binaries |
| Production build | Committed Xcode app and launch-daemon targets; SwiftPM modules remain the unit-test and reusable-logic path |
| Stable profile fields | Schema version, UUID, display name, backend discriminator, and ordered normalized endpoint candidates |
| Future profile fields | Backend and network-policy payloads live behind separately versioned extension points owned by later PRDs |
| Credential fields | Engine adapters declare generic credential-slot descriptors at runtime; slots are not persisted in the stable profile envelope |
| Unsupported future schema | Reject without modifying the original file; return a recoverable upgrade-required error |
| XPC payload | Bounded `Data` containing strict UTF-8 JSON with explicit protocol version, operation, request ID, exact key sets, and payload length |
| Keychain accessibility | Data Protection Keychain, device-local, non-synchronizing, available only while unlocked |
| Telemetry | None; adding telemetry requires a separate explicit decision |
| Fake engine | Tests and explicit development builds only; never presented as working VPN functionality in production builds |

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
- Production Developer ID signing, notarization, release packaging, or automatic updates
- Polished connection status, logs, notifications, or reconnect UX
- Migrating any existing deployment configuration

## User journeys

### Create a profile

A user opens profile settings and creates a profile with a display name, backend family, and ordered endpoint candidates. The profile receives an opaque UUID that remains unchanged after rename. Backend-specific and network-policy editors are placeholders owned by later PRDs. No secret is written to profile storage.

### Remember a credential

The foundation defines a generic credential-slot descriptor with a bounded opaque slot ID, secret kind, display label, and persistence capability. An engine adapter declares the slots it needs at runtime; the stable profile does not persist them. The test-only fake engine declares password and passphrase slots so the complete UX can be tested. A production build with no installed engine adapter displays no credential fields.

For a declared slot, a user enters a secret and explicitly checks **Remember**. The app stores a device-local, non-synchronizing Keychain item keyed by profile UUID and slot ID. Leaving Remember unchecked keeps the value in memory only for the current attempt.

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

- Use a committed Xcode project as the canonical production build for the app bundle, embedded helper, entitlements, launch-daemon property list, Mach service, and signing settings.
- Keep domain, persistence, credential, IPC, and runtime logic in independently testable SwiftPM modules consumed by the Xcode targets.
- Bundle the launch-daemon property list and helper executable in the locations required by `SMAppService.daemon(plistName:)`.
- Build foundation-owned app and helper binaries for `arm64` and `x86_64`.
- Version the app-to-helper protocol and reject incompatible peers with a typed, actionable error.
- M1 preflight must confirm both a suitable Apple Development code-signing identity and a dedicated test Mac account where launch-daemon approval is allowed. If either is unavailable, signed-helper acceptance remains explicitly blocked and M4, M5, and M9 cannot be marked complete.
- Define three verification modes:
  - **CI:** build and inspect the bundle; unit-test peer-verifier logic with fixtures; do not register a daemon.
  - **Local signed integration:** use the confirmed Apple Development identity and exercise real registration, approval, XPC, unregister, and replacement. The integration configuration must omit `get-task-allow` and every debug entitlement that weakens the code-signature trust boundary.
  - **Release:** reserve Developer ID, Team ID, notarization, and release requirement pinning for the distribution PRD.
- Do not weaken peer authentication for ad hoc builds. Developers without a suitable signing identity use the fake helper boundary and CI-verifier tests rather than an unauthenticated root daemon.

### Profile model and persistence

The stable envelope guaranteed by this PRD contains only:

- Schema version
- Stable UUID
- Display name
- Backend discriminator (`openConnect` or `openVPN`)
- Ordered endpoint candidates, each containing its own host and port
- Separately versioned optional extension envelopes for later backend and network-policy PRDs

Requirements:

- Do not put routes, DNS policy, certificate references, authentication groups, OpenVPN directives, credential slots, or full-tunnel policy into the stable foundation schema.
- Use UUID as the sole internal identity; rename changes display metadata only.
- An endpoint host is either a DNS name or an IP literal. It contains no scheme, path, query, fragment, userinfo, or port.
- Normalize DNS names to lowercase ASCII IDNA A-labels, remove one trailing root dot, and validate label and total lengths. Normalize IPv4 and IPv6 literals with system address parsers and store IPv6 without brackets.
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
- Define generic slot kinds for password and passphrase. The fake development adapter declares login-password, certificate-passphrase, and private-key-passphrase slots; real slot requirements and certificate or key material ownership belong to the engine PRDs.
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

- Expose an Objective-C-compatible XPC protocol whose methods accept and return `Data` plus an error channel.
- Encode strict UTF-8 JSON inside `Data`, with a top-level protocol version, operation, request UUID, and operation-specific payload. Responses use the same envelope shape.
- Reject payloads above 64 KiB before parsing. Disallow floating-point values and require canonical emission with sorted keys.
- Use a strict parser or validation layer that detects duplicate keys, trailing bytes, malformed UTF-8, unknown keys at every object level, and unknown operations. Synthesized Codable decoding alone is not sufficient because it normally ignores unknown keys.
- Enforce maximum string, array, endpoint, and journal sizes before constructing request objects.
- The helper validates the client's audit token and designated code requirement before handling a request. UID, PID, socket ownership, or possession of a token is insufficient.
- The app connects only to the fixed launchd-registered Mach service and validates helper protocol identity and version. Do not claim cryptographic mutual authentication where the chosen client API exposes no trustworthy server audit identity.
- Transfer credential bytes in memory. The helper never persists them and the foundation helper has no operation that needs credential bytes.

### Foundation helper operations

The helper exposes only:

1. Health and protocol-version negotiation
2. Create a lease using parsed profile UUID and operation UUID, returning a helper-generated 256-bit opaque lease capability
3. Query that lease using the exact profile UUID, operation UUID, and capability
4. Idempotently remove that lease using the same tuple
5. Enumerate and recover stale leases owned by this app through a separate recovery operation

A lease creates one root-owned runtime directory beneath a single compiled-in parent and writes an allowlisted, secret-free journal record. The helper stores only a verifier for the capability, never the raw capability. The app keeps the capability in memory. The API accepts parsed UUIDs, not caller-supplied paths. It does not start processes, execute commands, write arbitrary files, or touch routes, DNS, interfaces, certificates, or credentials.

The capability protects against accidental or stale cross-profile operations. It is not claimed to contain a fully compromised, correctly signed app, which remains inside the trusted computing base.

Acceptance rules:

- Reject path traversal, oversized payloads, unknown fields or operations, mismatched lease tuples, and cross-profile removal.
- Journal intended mutations before applying them.
- Make create, query, remove, and recovery idempotent.
- Exercise app crash, helper restart, stale lease, cleanup retry, and app/helper version skew.
- Support register, status, denied approval, helper replacement, stale registration, and app move or replacement.
- Unregister first disables new lease creation, recovers every active or stale owned lease, and proceeds only when no lease remains. A cleanup failure refuses unregister and returns a visible retryable cleanup state.
- Test unregister with no leases, active leases, stale leases, and injected cleanup failure.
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

- Helper-side audit-token and designated-requirement validation
- Fixed launchd Mach service plus app/helper protocol-version validation
- Bounded structured requests and strict allowlists, with no shell invocation
- Device-local Keychain storage controlled by the unprivileged app
- Secret redaction by construction plus sentinel-based regression tests
- Profile and operation scoped ownership records with idempotent cleanup
- Attempt-scoped credential transactions and ProfileStore-owned secret-free cleanup manifests
- No passwordless `sudoers`, root GUI process, credential temporary file, arbitrary path operation, or unauthenticated loopback control API

## External platform facts resolved

- `SMAppService` on macOS 13 and newer registers bundled login items, launch agents, and launch daemons. Registering a launch daemon is subject to user approval and its state is available through `SMAppService.status`.
- `SMAppService.daemon(plistName:)` expects the launch-daemon property list inside the app bundle. Bundle, property-list, and Mach-service identities must agree.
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
| M1 | [ ] Establish canonical production targets, preflight, and shared contracts | None | `Package.swift`, committed Xcode project, `Sources/VPNCore/**`, `Sources/PrivilegedIPC/**`, `.github/workflows/test.yml` | SwiftPM tests pass; universal app and helper binaries build; bundle layout is inspected; exact endpoint, credential-slot, strict-JSON, protocol-version, and target ownership contracts compile; Apple Development identity and dedicated test account availability are recorded |

M1 creates every target, test target, project reference, shared protocol, and integration seam needed by Phase 1. It reserves exact paths including `Sources/HelperClient/**` and `Tests/HelperClientTests/**`. Phase 1 milestones may not edit `Package.swift`, Xcode project files, signing configuration, or shared contracts without stopping for coordination.

### Phase 1: Parallel implementation

| ID | Milestone | Dependencies | Owned files | Validation |
|---|---|---|---|---|
| M2 | [ ] Implement stable profile envelope, versioned persistence, validation, recovery, and cleanup manifests | M1 | `Sources/ProfileStore/**`, `Tests/ProfileStoreTests/**` | Endpoint normalization, round-trip, atomic-write, permissions, rename, corruption recovery, cleanup-manifest persistence, known migration, and future-version rejection tests pass; corrupt and future-version originals remain byte-identical |
| M3 | [ ] Implement Keychain credential lifecycle and attempt-scoped replacement | M1 | `Sources/CredentialStore/**`, `Tests/CredentialStoreTests/**` | Fake-store tests cover remember, memory-only, locked, update, forget, stale attempt, pending replacement, persistence warning, deletion outcomes, and error propagation; CredentialStore never writes profile state; explicit real-Keychain tests remain local |
| M4 | [ ] Implement helper registration, strict bounded XPC, protocol negotiation, and peer trust | M1 | `Sources/ZeoVPNHelper/**`, `Sources/HelperClient/**`, `Tests/HelperClientTests/**`, helper transport tests and bundle resources | CI covers strict JSON, limits, duplicate and unknown keys, verifier fixtures, and version skew; recorded local signed integration covers register, approval, allowed app, unauthorized peer, replacement, and connection teardown without debug trust weakening |

M2, M3, and M4 can run concurrently because M1 creates their exact target boundaries and shared contracts first.

### Phase 2: Sequential integration

| ID | Milestone | Dependencies | Primary files | Validation |
|---|---|---|---|---|
| M5 | [ ] Implement profile-scoped helper leases, journal, recovery, and safe unregister | M4 | `Sources/ZeoVPNHelper/**`, lease-specific helper-client files, helper lease tests | Create/query/remove tuple and capability checks, traversal rejection, active and stale recovery, cross-profile isolation, helper restart, and unregister success/refusal cases pass; signed local lease run is recorded |
| M6 | [ ] Add profile-scoped runtime coordination with a test-only fake engine | M2, M3, M5 | `Sources/VPNRuntime/**`, `Tests/VPNRuntimeTests/**` | Two fake profiles run concurrently; attempt IDs reject stale events; runtime advances ProfileStore cleanup manifests from CredentialStore and helper outcomes; locked credential, persistence warning, deletion, independent failure, and cleanup cases pass |
| M7 | [ ] Add foundation profile and helper-status UI plus development credential harness | M2, M3, M4, M6 | `Sources/ZeoVPNBar/**`, focused UI tests | Profile CRUD, endpoint validation, corrupt-store recovery, helper denial/version states, and cleanup status are testable; credential fields exist only for adapter-declared slots; production UI does not imply a real backend exists |
| M8 | [ ] Complete security and integration verification | M6, M7 | security and integration tests, bundle-verification scripts, CI workflow | Sentinel scans prove profile files, journals, logs, errors, XPC descriptions, and process arguments contain no secrets; malformed-client, lease-isolation, app/helper skew, crash recovery, and cleanup controls pass in their declared CI or recorded signed-local lane |
| M9 | [ ] Complete documentation and foundation completion gate | M8 | `README.md`, `docs/**`, `CONTRIBUTING.md`, build documentation | Canonical local build is reproducible; required CI and signed local integration checklists are distinct and complete; docs describe only implemented behavior; eventual-public hygiene scan passes without private deployment data |

### Phase 3: Cross-repository work

**No work in this PRD.** Migration of live network configuration and retirement of external local tooling belong to the later split-routing and split-DNS PRD. No orchestrator task or agent phase should be created for Phase 3 here.

## Parallel ownership manifest

| Milestone | Exclusive write scope after M1 |
|---|---|
| M2 | `Sources/ProfileStore/**`, `Tests/ProfileStoreTests/**` |
| M3 | `Sources/CredentialStore/**`, `Tests/CredentialStoreTests/**` |
| M4 | `Sources/ZeoVPNHelper/**`, `Sources/HelperClient/**`, `Tests/HelperClientTests/**`, helper transport tests and resources |

ProfileStore owns the durable cleanup manifest. CredentialStore returns only idempotent credential outcomes. The helper returns only lease outcomes. M6 is the first milestone allowed to orchestrate all three.

## Validation strategy

### Required in CI

- SwiftPM build and unit tests
- Xcode app and helper build for the declared architectures
- Bundle-layout and property-list inspection without daemon registration
- Profile endpoint, schema, migration, corrupt-store recovery, cleanup-manifest, and future-version fixtures
- Keychain query and state-machine tests through a fake store
- XPC envelope, size, field validation, versioning, and peer-verifier fixture tests
- Helper lease, traversal, cross-profile isolation, and recovery tests in a non-root test harness
- Runtime concurrency, stale-event, credential transaction, and independent cleanup tests
- Secret sentinel scan over serialized state, logs, errors, and diagnostic descriptions
- Repository secret scan

### Required local signed integration

This is a mandatory maintainer lane, not an optional test category. Record the test date, macOS version, app/helper build identity, code-signing identity class, and sanitized result artifact. M4, M5, and M9 remain incomplete until this lane has passed with an Apple Development identity on the designated test account.

- Confirm the integration build omits `get-task-allow` and other debug trust weakening
- Register, approve, deny, query, replace, and unregister the launch daemon
- Verify an allowed app connects and an unauthorized peer is rejected
- Verify real Keychain remember, locked access, update, forget, profile deletion, and retry behavior
- Inspect process arguments, environment, journal, and log output for sentinels
- Move or replace the app and verify stale registration and version-skew recovery
- Exercise unregister with no leases, active leases, stale leases, and cleanup failure
- Run two fake profile lifecycles and independently stop or delete each one

### Manual UX

- Profile validation displays a field-specific error without losing edits.
- Denied, missing, disabled, or incompatible helper leaves profile editing available and privileged controls disabled with one actionable status.
- Locked Keychain waits without prompting for replacement.
- Failed credential or lease cleanup remains visible and retryable after restart.
- Production foundation build contains no active fake Connect action.

## Success criteria

- The repository produces a launchable universal app bundle with an embedded helper and repeatable local build.
- Profile persistence is versioned, atomic, validated, contains no credentials, and rejects unsupported future versions without rewrite.
- Remembered password and passphrase items are device-local and independently replaceable or forgettable.
- Authentication-triggered replacement is attempt-scoped and cannot overwrite a saved value from a stale event.
- The helper rejects unauthorized, malformed, oversized, path-traversal, cross-profile, and protocol-incompatible requests.
- Foundation helper operations are limited to health, versioning, and profile-scoped leases under one fixed root-owned parent.
- Two fake profile lifecycles operate concurrently without shared global process state.
- Required CI gates pass, and the mandatory signed-local lane has a recorded passing run with the declared identity and debug-entitlement constraints.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Helper signing differs across CI, local development, and release | Registration or peer validation fails late | Keep CI fixture-based, require Apple Development identity for live local integration, and defer Developer ID rules to distribution |
| XPC decoding accepts resource-exhaustion payloads | A local caller pressures a root process | Check byte limit before decode; enforce element and string limits; reject unknown versions and operations |
| Keychain integration prompts or hangs CI | Tests become flaky | Use fake store in CI; keep real-Keychain checks explicit and local |
| Profile and Keychain changes cannot be atomic together | Deleted profiles orphan secrets or replacement loses a valid value | Use operation IDs, state separation, durable tombstones, retry, and never claim cleanup before confirmation |
| App/helper protocol changes strand an older helper | Privileged work becomes unsafe or unavailable | Negotiate every session, disable privileged actions on mismatch, and provide unregister or replacement recovery |
| Profile schema changes destroy unknown data | User configuration is lost | Migrate known older versions only; reject future versions without rewrite; retain validated backups |
| Swift secret values cannot be guaranteed zeroized | Memory may retain copies | Minimize lifetime and copies, use mutable bytes where practical, zero best-effort, and make no guarantee |
| Parallel milestone work conflicts in shared files | Integration delay | M1 creates frozen contracts and targets; Phase 1 follows exclusive directory ownership |

## Follow-up PRDs

The coordinated sequence after this foundation is tracked in [docs/prd-plan.md](../docs/prd-plan.md). The next PRDs cover OpenConnect, OpenVPN, split routing and split DNS, product UX and resilience, then signed distribution and public-readiness review.
