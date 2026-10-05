# Brief: PRD #3 M8 — OpenConnect UI

- **Base:** `main` @ `0fe3e47` (M1-M7 merged; M7 merge `d394142`).
- **Branch / worktree:** `feature/prd-3-m8-ui` in `../zeo-vpn-bar-p3-m8`. The worker writes only here. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. `.claude/agent-briefs/prd-3-m1.md` (A1 as revised by A2-A7) is the frozen contract; `.claude/agent-briefs/prd-3-m7.md` (A1-A10) records the runtime API M8 consumes. This brief is M8's spec layer: scope, carry-ins, design questions, check-in protocol, dated amendments.
- **Roles:** worker = Codex peer `zeo-vpn-bar-5c` (`01a107ae`) (design plan, code, tests). Steerer and reviewer = the lead Claude session `zeo-vpn-bar-5c` (verdicts, lead-run `task` gates, independent review arrangement, merge, PRD updates).
- **Decision authority (user, standing since M7 A3):** the lead and the worker decide design, plan and amendment questions jointly; a decision stands only when both agree and is recorded here as an amendment. On disagreement the lead returns both positions to the user. The lead stops for the user before merging into `main` or pushing.
- **Status:** G3 ready to merge at `8bf1838` (A12); merge and push wait for the user.

## What M8 must deliver

The PRD's Phase 2 row M8: "UI: OpenConnect profile editor, identity import, challenge prompt, interface and metadata display, diagnostics view", plus the carry-ins below.

- **Owned files:** `Sources/ZeoVPNBar/**` except `Composition/AppComposition.swift`; focused UI tests under `Tests/ZeoVPNBarUITests/**` (new tests and focused extensions of existing tests are allowed; change an existing assertion only when an M8 behaviour change makes it wrong; list every existing test-file edit and its reason in G1; preserve existing checks and controls). Anything else needs an authorized edit recorded here as an amendment first.
- **PRD sections it implements (UI side):**
  - "User journeys": configure a GlobalProtect gateway profile; configure an AnyConnect profile with a client certificate; connect with a second factor (prompt, interface, pushed address, "received, not applied" metadata); run two profiles (independent UI state).
  - "Profile extension": the editor accepts exactly the VPNCore grammar (`OpenConnectSettings` and its scalar types); a profile with backend `openConnect` and a null extension is shown as incomplete and cannot connect.
  - "Credentials and client identities": the `login-password` slot always, the `certificate-passphrase` slot only with a `clientIdentityID`, each with an optional Remember; certificate import through `ProfileStore.importClientIdentity` (macOS 15 only, its own refusal message on macOS 14); the passphrase entry limit of 1,024 bytes; second-factor answers never touch a slot.
  - "Runtime and adapter" (consumer side): `AuthenticationPrompt.engineChallenge(GatewayAuthForm)` rendered as a structured prompt; `RuntimeCoordinator.submitChallengeResponse` and `cancelChallenge`; `stalePrompt` and `staleAttempt` handled; every new `RuntimeFailureCause` case has user text.
  - "Display sanitization": every gateway-derived string (form message, banner, error, field labels, option labels, diagnostics, domains) goes through the existing sanitizer (`Sources/ZeoVPNBar/Model/DisplayText.swift`), is length-capped, and is rendered as verbatim text, never Markdown.
  - "Network metadata": the latest record per attempt shown read-only and labelled as received, not applied.
- **PRD validation column (all must pass in CI, unprivileged):** editor validation; prompt flows; sanitization of hostile text; no secret in view-state snapshots.

## Carry-ins (each must be closed or explicitly re-carried with a reason)

1. **M7 carry-in 5 / Phase 1 R N1 (required, data loss):** `Sources/ZeoVPNBar/Model/AppModel+Store.swift` `save(_:mode:)` `.edit` rebuilds the profile without `existing.backendExtension` (measured at `0fe3e47`: lines 168-178 pass only id, displayName, backend, endpoints). An edit therefore drops the OpenConnect settings, and the unreferenced-identity sweep would then delete the released client certificate copy. Fix so an edit carries the extension the editor produced (or the existing one when the editor did not touch it). Test: edit a profile with a `clientIdentityID`, then run the sweep; the identity file and the extension survive. Positive control: the test fails on the unfixed code.
2. **M7 A2 (required):** the editor explains, next to GlobalProtect portal entry, that every gateway the portal may hand over must be listed as an endpoint, because a gateway whose host is not an endpoint is refused.
3. **M7 O3 (required):** the UI consumes `RuntimeCoordinator.connectionDetails(profileID:)` and `RuntimeDetailsObserver` (`Sources/VPNRuntime/RuntimeConnectionDetails.swift`) for interface name, metadata, reconnecting and diagnostics. The observer runs in the profile runtime and must not block it; details clear when the attempt ends. No VPNRuntime change is expected; if one is needed, propose an amendment.
4. **PRD "Stop and teardown" (helper mismatch records):** the PRD carries "surfacing the record" of a partially matching journaled PID "to the diagnostics view, M8 and M9". Measured in `.claude/agent-briefs/prd-3-phase1-reviews.md:154`: the records live in helper memory (cap 16) and are not on the wire. Surfacing them needs a helper and wire change outside M8's files. Default: re-carry to M9 or a follow-up with that reason, unless G1 finds an existing channel.
5. **A7 residual awareness:** certificate import refuses PBES2/AES-256 PKCS#12 exports with `errSecDecode`. The import error text must not claim the passphrase is wrong when the store reports a decode or format failure; check what `ClientIdentityError` distinguishes and map each case to accurate text. The re-export documentation itself is M9's. Map `ClientIdentityError` from profile save as well as import: `AppModel+Store.swift` `save(_:mode:)` catches `ProfileStoreError` and maps every other error to `.invalid` (measured at `0fe3e47`; carried by the Phase 1 review, `prd-3-phase1-reviews.md:35`). In particular, `identityInUse` must produce an accurate explanation rather than `.invalid`. Test that refusal preserves the existing profile and identity reference.

## Edits outside owned files (authorized)

- None yet. Any edit outside the owned files (`Package.swift`, `Taskfile.yml`, scans, the Xcode project, `Sources/ZeoVPNBar/Composition/AppComposition.swift`, `Sources/VPNRuntime/**`, `Sources/VPNCore/**`, `Sources/ProfileStore/**`, scripts) needs an amendment first. Propose it at a check-in with the exact diff and the reason the owned files cannot hold it. A new secret-bearing type that needs an entry in `Scripts/check-noncopyable-secrets.sh` counts.

## Design questions (answer in the G1 plan; cite file:line at `0fe3e47` for every mechanism you rely on; label each claim measured or inferred)

1. **Draft and validation.** How `ProfileDraft` and `ProfileDraftValidator` grow to carry the OpenConnect settings (protocol, GlobalProtect entry, auth group, username, server pins, client identity) while keeping the rule that values stay exactly as typed and the form accepts exactly what VPNCore accepts. Which field errors are new, and which VPNCore validator decides each one (no second grammar in the UI). Pins: one per row or a list field; how a truncated pin and a 4-character prefix are refused with a specific message. What happens to the extension when the backend is OpenVPN, and whether backend can change on edit (today `.edit` keeps `existing.backend`).
2. **Incomplete profiles.** How a profile with backend `openConnect` and a null extension (or an extension the adapter's `readiness` reports incomplete) is shown, and how Connect is disabled or explained, using `RuntimeCoordinator.readiness(profileID:)` and `availability`. No credential or helper call before the runtime's own `profileIncomplete` check.
3. **Identity import.** The file picker flow, the passphrase entry (secret-entry contract below), the 1,024-byte limit, the macOS 14 refusal, the Remember choice for the passphrase slot, the error mapping (carry-in 5), what happens to an imported but unsaved identity when the editor is cancelled (`unsavedImports`, the orphan sweep), and replacing or removing a profile's certificate (the old copy's cleanup path). How import runs without blocking the main actor.
4. **Challenge prompt.** Rendering `GatewayAuthForm` (message, banner, error, up to 16 fields of text, password and select kinds; hidden fields are never sent), building a move-only `ChallengeResponse` from the entries under the secret-entry contract below, submit and cancel through the coordinator, the paused connect timer (runtime-owned), `stalePrompt` and `staleAttempt` handling, a second `_challenge` round on retry, and two profiles prompting at once. Where the prompt lives (menu, window, sheet) and why.
5. **Connection details.** How `RuntimeConnectionDetails` reaches views: the observer hop to the main actor, ordering against `runtimeStates` updates (M7 A8 measured a mirror race in tests), clearing on attempt end, and what is shown: interface name, IPv4 and IPv6 addresses, MTU, DNS servers, default and split domains, split include and exclude prefixes, gateway address, overflow, reconnecting. All labelled "received, not applied" except the host address and MTU, which are applied.
6. **Diagnostics view.** Where the 16 bounded diagnostic lines appear, how they are sanitized and capped, how failure causes and diagnostics relate in the UI, and whether lines persist after the attempt ends (they are memory-only today; say what the runtime does).
7. **Sanitization channels.** Enumerate every channel gateway-derived text reaches: view text, accessibility labels and values, help tooltips, window titles, pasteboard copies if any. For each, the test that proves the sanitizer runs there, with a positive assertion that the hostile value actually reaches the channel (the agent-team "An assertion defines its CHANNEL" rule) and a mutation control at each call site, not only in the shared helper.
8. **No secret in view state.** Which observable model types could hold a secret (draft, editor, prompt state, import state), and the snapshot test that proves none does: sentinel values for the login password, certificate passphrase and challenge answer, checked across every `@Observable` model and `Mirror` dump after each flow.
9. **Failure text.** Every `RuntimeFailureCause` and `RuntimeError` case added since PRD #1 has user text; which exist already (`ConnectControl.swift` measured at 114-129) and which are missing; a test that walks every case so a future case without text fails to compile or fails the test.
10. **Existing tests.** Which existing UI tests change and why (each one listed, no blanket rewrite), and that hygiene and source scans (`HonestyAndHygieneTests`, `ProductionSourceScanAcceptanceTests`, `RenderBoundaryAcceptanceTests`, `HelperRemovalViewTextScanTests`) still hold or are extended rather than weakened.
11. **Sandbox reach (G0).** Before any code: loopback bind, a write to each writable root, `git update-ref` and a commit (staging explicit paths only), `task deps:openconnect` or a confirmed stack cache hit, and a filtered `swift test --disable-sandbox` over `ZeoVPNBarUITests`. Report each result. If something is blocked, say exactly which command you need run; the lead runs it only if the user authorized that action, and returns the output. Settings: `.claude/agent-team.md` "Codex worker sandbox".

## Quality gates (from `.claude/agent-team.md`)

Every command lives in `Taskfile.yml`; name targets, never command lines. Run on macOS OUTSIDE `devbox run`/`devbox shell`: `devbox install`, then `PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" task <target>`. `task` exits 201 when a target fails. Inside the Codex sandbox, use `swift build|test --disable-sandbox`; the lead runs the `task` targets outside any sandbox at each gate, in a separate detached checkout at the named SHA, never while the worker runs a full suite (M7 A4).

- whole gate: `task gate` (serial, fail-fast; ~16 min measured). Required green before the merge gate.
- inner loop: `task build`, `task test`, `task check:move-only-secrets`, `task test:tsan` (red with a ThreadSanitizer report = real race, fix it; red without one = a 30 s readiness wait timed out under host load: investigate, one rerun at most, say so)
- bundle: `task app:build`, then `task app:verify`, `task app:verifier-controls`
- content: `task check:public-content`, `task scan:secrets`, `task check:private-content` (local only)

## Check-in protocol (steer and execute)

- Gates where the worker stops and waits for a verdict (blocking `ask` to the lead):
  - **G0 sandbox:** the probe results from design question 11. No code before the lead acknowledges.
  - **G1 plan:** answers to the design questions, the file list, the test list mapped to the validation column and each carry-in, the order of slices (smallest end-to-end slice first; the riskiest assumption checked earliest: carry-in 1 and the challenge prompt's move-only answer path are the first candidates), and any proposed amendment. No code before APPROVE (probes in a scratch directory are fine).
  - **G2 each slice:** commit SHAs, scoped results with exit codes, whether a suite is running, what's next.
  - **G3 merge readiness:** every carry-in closed or re-carried, residuals listed, lead-run full `task gate` EXIT=0 at a named SHA, independent review findings resolved.
- Routine check-ins about every 15 minutes of active work (non-blocking `dispatch`, awaited at the next check-in): done (SHAs), next, blockers, questions.
- Every verdict names the SHA it reviewed. A verdict on an older SHA does not cover newer commits.
- The worker's own review never counts as independent review; the lead reviews each slice's diff and arranges an independent reviewer and auditor before G3; the worker verifies their findings.
- The worker never pushes, merges, edits the PRD or edits briefs other than appending a report line under "Reports". The lead does those.

## Rules

- Private organization names, private hosts, credentials, usernames and local absolute paths never enter a tracked file, a commit message, a test fixture, a screenshot or a report quoted into one. Use `Work VPN`, `Profile A`, `vpn.example.com`. Address literals in tests use documentation ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- Take ideas from other projects, never code; never name them in anything tracked.
- Stage by explicit path. No `git add -A`. No amends or force-pushes after a SHA is sent for review.
- Avoid em dashes in commit messages. Commit messages end with the attribution line the worker's environment requires.
- Label every claim measured or inferred; lead every report with the SHA it read.
- Swift 6.0-compatible move-only idioms (M1 brief preamble): bind before `switch consume`, `with…Bytes<R>` cannot return `SecretBytes` (fill an outer builder), no multi-pattern case labels in a consuming switch, no `deinit` on `~Copyable` types.
- **Secret-entry contract** (login password, certificate passphrase, challenge answers): secret text may exist only in view-local text-control state, following `Sources/ZeoVPNBar/Credentials/SecretEntry.swift`; it never enters an observable model. Convert it to move-only `SecretBytes` at submission, clear the entry on submission and dismissal, and create no additional `String` copy when building the import request or `ChallengeResponse`. Preserve the documented text-control and Security-framework residuals.
- Keep in view (no M8 action unless a slice touches them): M7 A7's EC-import abort inside `SecPKCS12Import`, and M7 A9's unexplained ThreadSanitizer stall (a recurrence reopens it as a defect).
- A hostile fixture must reach the sink it targets (agent-team "A hostile fixture that cannot reach the sink"): run a positive control that the unsanitized path fails the check.

## Reports

## Amendments

### A1 — 2026-10-04: brief review (worker REVISE: 3 at `2a7d33c`, lead + worker, agreed)

- Secret entry follows `SecretEntry` (view-local `String` in the text control only, converted to `SecretBytes` at submission); the earlier "never a `String`" wording contradicted `SecretEntry.swift:4-8` (measured). Contract now in Rules; design questions 3 and 4 point to it.
- Carry-in 5 also covers `ClientIdentityError` from profile save, `identityInUse` in particular (measured: `save(_:mode:)` maps every non-`ProfileStoreError` to `.invalid`).
- Existing UI tests may gain focused extensions; existing assertions change only when M8 behaviour makes them wrong; every existing test-file edit is listed in G1.
- Worker sandbox (permission profile, not write probes): the worktree, the main `.git` and the build caches are not writable; network restricted. The worker relaunches from a shell with the documented flags before G0.

### A2 — 2026-10-04: engine-neutral shared UI (lead proposal, worker AGREE in G1; user delegated: "u and buddy decide pls")

- OpenConnect-specific: the protocol settings section of the editor (selected by backend) and client-certificate import. Everything else is engine-neutral, with no OpenConnect type or wording: connection details, diagnostics, failure text, Connect / credential-slot / Remember flows, and the challenge prompt (renders VPNCore's `GatewayAuthForm`).
- `UIMessage` text for `RuntimeError.profileIncomplete` becomes "The profile is missing settings required by its engine."
- No OpenVPN code or placeholder UI in M8. Shared-view source tests assert the absence of OpenConnect wording and imports.

### A3 — 2026-10-04: typed-channel sanitization controls (worker proposal, lead agreed)

- `EngineDiagnosticLine` and `DNSDomain` cannot hold a sanitizer-replaced scalar by construction (`EngineValues.swift:73-86, 167-180` at `0fe3e47`), so a bypass-sanitize mutant on those channels is not killable at runtime. For them: keep the sanitizer call, test grammar refusal plus distinctive positive rendering and literal Markdown text, and add source-boundary assertions with planted controls proving the sanitizer calls cannot be removed. Untyped form strings (message, banner, error, labels, options) still need a per-call-site runtime mutation control.

### A4 — 2026-10-04: noncopyable gate entry (authorized edit)

- **E1:** `Scripts/check-noncopyable-secrets.sh`, add `ZeoVPNBarUI:ChallengeHandoff` to the secret containers immediately after `ZeoVPNBarUI:SecretHandoff`, plus an unlisted-container control proving the line is required. Any further entry is its own amendment.

### A5 — 2026-10-04: G1 plan decisions (lead + worker)

- **G1 approved** at `e74e8ae` (plan `eb47e3a2`), slices S1-S4 in the submitted order.
- **Incomplete profiles (agreed):** VPNCore's null extension stays valid; an OpenConnect profile may be saved without settings, is shown "Connection settings are incomplete" with a Configure action, and cannot connect. Once configured, the settings form must validate before Save. Backend stays fixed on edit.
- **Remember for the certificate passphrase (agreed):** import validates with the passphrase and drops it; the `certificate-passphrase` slot and its Remember choice appear in the existing credential prompt at Connect, next to `login-password`. No Keychain write before the profile exists, no secret in editor state. PRD wording in "Configure an AnyConnect profile" (Remember at configure time) is updated at M8 close.
- **Replacing or removing a persisted identity (lead counter, worker to confirm at S3):** after a successful save, Forget the old `certificate-passphrase` slot; on failure show the error with Retry. No Connect gate: a stale passphrase travels the same verified path as any wrong passphrase, and the existing rejection flow re-prompts, so the gate adds state without a security gain. If the worker disagrees, both positions go to the user before S3 implements it.
- **Carry-in 4** re-carried to M9 / follow-up: helper mismatch records have no wire channel.

### A6 — 2026-10-04: render-channel instrument (lead proposal, worker AGREE)

- Measured (worker, scratch, compiled): an `NSHostingView` hosting SwiftUI text, a labelled field and a picker exposed no SwiftUI accessibility descendants, both laid out alone and attached to a hidden window with 0.2 s of run loop. A failed positive control; hosted accessibility assertions are not counted as coverage.
- A bounded scratch investigation (about 30 minutes) checks whether a running application, a visible window or an assistive-client flag populates the tree.
- Kept in any case: one `GatewayDisplayText` type whose only initializer sanitizes and caps; every gateway-derived parameter of the shared views takes it; views render it with `Text(verbatim:)` and use the same value for accessibility labels. Tests cover the type, the descriptor builders and per-call-site mutations of untyped form strings (A3); a source contract with planted controls covers the verbatim and accessibility sinks and the absence of help, title and pasteboard uses.
- If the investigation finds no reliable unprivileged path, hosted accessibility verification moves to M9's local app lane and M8 does not claim it.

### A7 — 2026-10-04: production honesty expectations (authorized edit, lead + worker)

- **E2:** `Tests/ZeoVPNBarUITests/Acceptance/ProductionHonestyAcceptanceTests.swift` lines 48 and 74 (at `68b5148`): an incomplete OpenConnect profile's connect control expects `.unavailable(.profileIncomplete)` instead of `.unavailable(.helperNotReady)`, because the approved readiness-first UI (A5) explains missing settings before a missing helper. Every other assertion stays, including zero helper and Keychain calls, empty slots and the coordinator's own `profileIncomplete`. Missed from the G1 existing-test list; measured as the only two failures in the S1 UI run (160 tests).
- Carry-in 1 positive control measured on unfixed code: `editPreservesIdentity` failed with four named assertions (extension nil, identity reference lost, sweep removed the ID, file missing).

### A8 — 2026-10-04: S1 gates and S2/S3 decisions (lead + worker, agreed)

- **S1 gates (lead, fresh detached checkout at `38875a6`):** `task build` EXIT=0, `task check:move-only-secrets` EXIT=0, `task test` EXIT=0 (1,159 tests, the one known issue is the pre-existing deliberate `ConcurrencyTests.swift:190`), `task test:tsan` EXIT=0 (1,159 tests, 0 ThreadSanitizer reports). The S1 conditional approval stands.
- **S2 display naming:** the sanitized challenge DTO members are `GatewayChallengeDisplay.Field.displayLabel` and `.Option.displayLabel` (type `GatewayDisplayText`), so the existing lexical stored-text rule in `HonestyAndHygieneTests` stays unchanged and does not fire on a value that is sanitized by type. Condition: a new source contract with a planted control asserts that every `displayLabel` declaration under `Sources/ZeoVPNBar` is typed `GatewayDisplayText`, so the name cannot later carry a raw `String` past the old scan.
- **A5 correction (identity replace/remove):** measured by the worker: a failed Forget leaves the slot `deletionPending` (`CredentialStore.swift:209-219`), `loadSecret` still returns the saved item (`:82-95`), and `replaceableSlots` offers only `.saved` (`AppModel+Credentials.swift:215-220`), so the lead's "the existing rejection flow re-prompts" was wrong for that case. Decision: after a successful identity replace or remove, Forget the old `certificate-passphrase` slot; show a failed removal with Retry; no Connect gate and no new AppModel gate state. `replaceableSlots` also offers live `deletionPending` slots after `authenticationRejected` (an engine-neutral change that also gives any failed-Forget slot a replacement path). Test: failed old-certificate Forget, then rejection, then the replacement prompt, then a memory-only correct value. Profile deletion stays gated by `ConnectUnavailableReason.deletionPending`.

### A9 — 2026-10-04: client identity lifetime during an attempt (worker proposal, lead agreed)

- Measured (worker; lead re-read): the session reads the identity before the auth launch (`OpenConnectSession.swift:90-98`) and again after auth succeeds for the helper handoff (`:155-160`, by the `clientIdentityID` captured at session start); `RuntimeCoordinator` sweeps unreferenced identities on profile deletion and cleanup resume (`RuntimeCoordinator.swift:235, 298`). So an attempt does not own its identity bytes, and removing a released copy while the profile's attempt runs can delete a file that attempt still needs. G1's "active attempts own their already-read bytes" was wrong.
- Decision: changing a profile's `clientIdentityID` (replace or remove) requires the profile to be idle. AppModel tracks per-profile connection starts from before the coordinator call, holds a short per-profile marker while an identity-changing save runs (Connect checks it independently of readiness reloads), and queries the coordinator's state before `upsert`; an active or starting attempt refuses the change with an explanation. The refused save keeps the imported copy and the draft for retry. Other edits keep the existing applies-on-next-connect behaviour. After an allowed save, the released copy is removed and A8's Forget and failed-Forget recovery apply.
- No runtime, store, helper or wire change; no identity-reference lease. Invariant: production starts and saves go through the AppModel methods. Tests: refusal while waiting for credentials, during auth and while connected; a start in flight before its state is mirrored; idle replace and remove; copy retention on refusal; a rename during an attempt still allowed.

### A10 — 2026-10-05: S2-S4 gates and G3 path (lead)

- **S2** approved at `90ae337`; lead gates in a detached checkout: build, check:move-only-secrets, test (1,172 tests), test:tsan (1,172 tests, 0 ThreadSanitizer reports), all EXIT=0.
- **S3** approved at `26973bc`; same gates: all EXIT=0 (1,185 tests; TSan 0 reports). Lead notes R1 (one named certificate-passphrase slot constant) addressed in S4; R2 kept: the idle rule also covers adding a first identity, so the active prompt's declared slots stay stable (documented at the guard); R3 wording only.
- **S4** delivered at `e98d7a1`: settings section, portal endpoint hint (carry-in 2), ordered state and details stream with query seed (carry-in 3), engine-neutral details and diagnostics views, failure-text coverage. Worker: UI target 197 tests and filtered UI TSan, EXIT=0.
- Carry-ins: 1, 2, 3, 5 closed; 4 re-carried to M9 or a follow-up (helper mismatch records have no wire channel). Hosted accessibility verification stays in M9 (A6). A7 EC abort and PBES2 interoperability stay M9 or follow-up.
- The worker's planned post-S4 full suite and TSan round is replaced by the lead's full `task gate` in the detached checkout at `e98d7a1`, which runs both; no duplicate run.
- Independent reviewer and auditor (lead-arranged Claude subagents) review `0fe3e47..e98d7a1`; the worker verifies their findings before G3.

### A11 — 2026-10-05: pre-G3 findings (independent reviewer and auditor at `e98d7a1`; lead + worker)

- Lead full gate at `e98d7a1` (detached checkout): `task gate` EXIT=0 (every member ran; test and test:tsan 1,193 tests, 0 ThreadSanitizer reports); `task check:private-content` EXIT=0.
- Auditor APPROVE with one Low (gateway prompt provenance: label the gateway block as server-requested). Reviewer REVISE: 5 should-fix plus nits; both reports' items and dispositions are in the lead's findings message (`72d44010`).
- **R1, confirmed (worker and lead, measured):** `AtomicFileWriter` renames the new primary before the directory fsync and backup install, and `ProfileStore.upsert` updates the catalog and `unsavedImports` only after `persistProfiles` returns, so a late throw leaves disk ahead of memory. M8 fix: after a `ProfileStoreError` from save, the editor retains its imported IDs for the rest of the process (they stay in `unsavedImports`; the startup sweep decides from the on-disk catalog); pre-write refusals still discard after cancellation. The store's memory-versus-disk divergence is pre-existing PRD #1 behaviour, recorded as a residual for a follow-up.
- **E3 (authorized):** `Sources/ProfileStore/AtomicFileWriter.swift`: add `Phase.afterRename` and `try failureHook?(.afterRename)` immediately after the primary rename in `writeAtomically` (not `installFile`); correct the type doc to: "Atomically replaces a file. A fault before rename leaves the previous primary intact; a fault afterward may leave the new primary installed even though the write throws." The hook is internal and nil in production. Nothing else in ProfileStore.
- **R2:** `seedConnectionDetails` takes an optional per-call async query closure (default: the coordinator query; nothing stored); after the generation and profile guard it assigns directly, so removing the generation check fails a test in which a newer observer event lands during the suspended query.
- **R3 (A2 exception, agreed):** the named certificate-passphrase slot constant may appear in shared code at exactly `SecretEntry.maximumBytes(for:)` and the shared save's old-passphrase Forget, and SecretEntry may use `ClientIdentityContract.maximumPassphraseBytes`; reason: the frozen `CredentialSlotDescriptor` has no per-slot byte limit. A generic descriptor limit is parked for the OpenVPN PRD. The A2 source checks extend to the credential views and SecretEntry with that exact allowlist and real checker controls.

### A12 — 2026-10-05: G3 merge readiness (lead)

- Fix commits on top of `e98d7a1`: `baa2ea2` (R1 retention after an indeterminate write, E3 seam, R5 tests), `1c2f09c` (A1 server-prompt label, R2 seed test, R3 exception and scan, R4, N6, N7, N8, N10), `8bf1838` (the reviewer's re-review item: clear only the stale checking message once readiness publishes).
- Independent re-review at `1c2f09c`: every earlier should-fix closed (R1-R5, N7, N8, N10, A1), one new item, closed at `8bf1838` (lead read the 3-line change). Auditor at `e98d7a1`: APPROVE.
- Lead full gate in a fresh detached checkout at `8bf1838`: `task gate` EXIT=0 (313 s; all 19 members ran; test and test:tsan 1,197 tests each, 0 ThreadSanitizer reports; the one known issue is the pre-existing `ConcurrencyTests.swift:190`); `task check:private-content` EXIT=0.
- Carry-ins: 1, 2, 3, 5 closed; 4 re-carried (helper mismatch records need a wire channel: M9 or follow-up).
- Residuals for the PRD at close: hosted accessibility verification moves to M9's local lane (A6), together with the auditor's combining-mark overdraw check; the A2 exception for the certificate-passphrase slot constant until VPNCore carries per-slot limits (OpenVPN PRD); ProfileStore memory-versus-disk divergence after a post-rename write failure (pre-existing, follow-up); imports retained until restart after any ProfileStoreError from save; the A7 PBES2 and EC import residuals (M9 or follow-up).
- PRD updates owed at close: the "Configure an AnyConnect profile" journey (Remember at Connect, A5); the identity idle rule (A9); the failed-Forget replacement path (A8).
- **G3: ready to merge.** Merge and push wait for the user.
