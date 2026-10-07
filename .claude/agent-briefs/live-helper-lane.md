# Brief: Live helper lane (Apple Development signed, local)

- **Base:** `main` @ `2df962c` (PRD #3 M9 merged at `964561e`).
- **Branch / worktree:** `feature/live-helper-lane` in `../zeo-vpn-bar-live-helper`. The worker writes only here. Nobody works in the `main` worktree.
- **Roles:** worker = Codex buddy (investigation, design plan, code, tests, docs). Steerer and reviewer = lead Claude (verdicts, signed builds and `task` gates outside any sandbox, independent review arrangement, PRD edits, merge). User = System Settings approval, real secrets, Connect from the app.
- **Decision authority (user, standing):** lead and worker decide design and plan jointly; a decision stands only when both agree and is recorded here as an amendment. On disagreement the lead returns both positions to the user. The lead stops for the user before merging into `main` or pushing.
- **User request (2026-10-07, verbatim):** "yes, go ahead with the buddy, buddy does the heavy lifting, u steer and review pls". Approved scope: (1) gitignored local signing file, (2) a signed build lane with the live helper compiled in, (3) a live run: build, install, register, approve, connect both profiles concurrently from the app.

## Why this is possible now (measured 2026-10-07 by the lead)

- One valid code-signing identity: `Apple Development`, issuer Apple WWDR G3, certificate OU (Team ID) in the gitignored `Configurations/LocalSigning.xcconfig`, valid until 2027-10-07. The G3 intermediate was missing and is now installed in the login keychain.
- `Configurations/LocalSigning.xcconfig` exists in this worktree (gitignored, `DEVELOPMENT_TEAM`). Never commit it, never quote the Team ID into a tracked file.
- Both entitlements files are empty and Integration signs manually, so no provisioning profile is needed (inferred: the free-team 7-day profile limit does not apply; verify at G1).
- Inferred, verify at G1: a locally built app carries no quarantine attribute, so Gatekeeper does not require notarization, and `SMAppService.daemon(plistName:)` registration works with an Apple Development signed app after administrator approval in Login Items. PRD #1 records the opposite ("Apple Development alone is insufficient", `prds/1-secure-application-foundation.md:470`, decision 2026-09-18, and `Configurations/README.md:3`). If G1 measurement confirms the inference, the lead amends those records; if not, the lane stops and the finding goes to the user.

## Current state (pointers)

- `ZEOVPN_LIVE_XPC` gates `LiveXPCTransport`, `HelperRegistration` and `LazyLiveTransport` (`Sources/ZeoVPNBar/Composition/AppComposition.swift:87`). No build configuration defines it; `task build:live-xpc` compiles it as a type check only.
- `Configurations/Integration.xcconfig`: Release + `LocalSigning.xcconfig`, manual signing, `CODE_SIGN_IDENTITY = Apple Development`, hardened runtime, `ZEO_SIGNED_INTEGRATION`. Documented as the non-daemon signed fixture (`docs/signed-verification.md`).
- Helper: `Resources/io.github.vtmocanu.zeo-vpn-bar.helper.plist`, `Sources/ZeoVPNHelper/**`, `Sources/ZeoVPNHelperLaunch/**`. Peer trust: `Sources/PrivilegedIPC/CodeSigningRequirements.swift` (`anchor apple generic and certificate leaf[subject.OU] = <team>`). Runner trust signed path: `Sources/RunnerTrust/RunnerVerifier.swift` (Team ID plus per-architecture code-directory hashes).
- Bundle and signing checks: `Scripts/verify-integration-build-settings.sh`, `Scripts/validate-signing-configuration.sh`, `Scripts/verify-signed-artifacts.sh`, `Scripts/verify-app-bundle.sh`.
- Open PRD #3 items this lane closes: first success criterion "from the app" (`prds/3-openconnect-engine.md:487`). PRD #1 live daemon lane items it may close: M4, M5, M8 rows marked blocked on the live daemon lane (`prds/1-secure-application-foundation.md:416-428, 470, 495-504`).

## Design questions (answer at G1, measured or inferred labelled)

1. Lane shape: a new configuration (for example `LiveHelper` = Integration + `ZEOVPN_LIVE_XPC`), or `ZEOVPN_LIVE_XPC` added to Integration? Keep the non-daemon fixture meaning intact or explain why merging is better. Name every script, check and CI job that enumerates configurations and must learn the new one.
2. How do SwiftPM package targets see `ZEOVPN_LIVE_XPC` in the Xcode build (the `ZEOVPN_ADHOC_RUNNER` precedent in `Package.swift`)? Which targets need it?
3. Does any `#if DEBUG` fake path, `ZEO_SIGNED_INTEGRATION` guard or compile-time `#error` conflict with the live flag in a signed release-configuration build?
4. Registration UX: what does the app do today on first launch with the live lane (register call site, status observation, `openSystemSettingsLoginItems`)? What does the user see before and after approval?
5. Install location: does registration require `/Applications`? What happens on app move or rebuild (code identity changes per build: re-approval needed?).
6. Runner trust with a signed build: does `RunnerIdentity` generation (`Scripts/generate-runner-identity.sh`) produce the Team ID and hashes for the signed runner, and in what build order?
7. Keychain: the signed app's credential store versus items written by the unsigned Development app. Does the user re-enter secrets? Any access group or entitlement needed (avoid anything that requires a provisioning profile)?
8. Signing inside the Codex sandbox: can `codesign` reach the login keychain? If not, the worker hands the exact `task` target to the lead, who builds outside the sandbox.
9. Unregister and cleanup: how the user removes the helper after the run (the gated unregister path) and how a stale registration from an earlier build is handled.
10. Which PRD #1 blocked rows this run can honestly close, and which stay blocked (macOS 14 host, dedicated test account, notarization for distribution).

## Rules

- Private organization names, private hosts, credentials, usernames, certificate pins, Team IDs, local absolute paths never enter a tracked file, commit message, fixture, screenshot or quoted report. Use `Work VPN`, `Profile A`, `vpn.example.com`.
- Trust checks are never relaxed: no ad hoc signing in this lane, no weakened code requirements, no new trust path. A lane failure is a finding, routed through an amendment.
- Take ideas from other projects, never code; never name them in anything tracked.
- Stage by explicit path. No `git add -A`. No amends or force-pushes after a SHA is sent for review.
- Avoid em dashes in commit messages and user-facing docs.
- Docs describe only implemented, verified behaviour.
- Every command lives in `Taskfile.yml`; name targets. Inside the Codex sandbox use `swift build|test --disable-sandbox`; the lead runs `task` targets outside any sandbox (`.claude/agent-team.md` "Codex worker sandbox").

## Check-in protocol (steer and execute)

- Blocking `ask` to the lead at each gate:
  - **Brief review:** `APPROVE` or `REVISE: N items` on this brief.
  - **G0 sandbox:** loopback bind, a write to each writable root, `git update-ref`, a commit (explicit paths), `task deps:openconnect` or a confirmed cache hit, one filtered `swift test --disable-sandbox`, and whether `codesign` can see the identity. Report each result.
  - **G1 plan:** answers to the design questions, file list, tests and checks, slice order (riskiest first: does a signed live build register and connect to the helper at all), the user step list, proposed amendments. No code before APPROVE (scratch probes fine).
  - **G2 each slice:** SHAs, scoped results with exit codes, what's next.
  - **G3 merge readiness:** live run recorded (sanitized), lead-run `task gate` EXIT=0 at a named SHA, independent review findings resolved, docs and PRD amendments listed.
- Routine check-ins about every 20 minutes of active work via non-blocking `dispatch`, led by `Lane: NN%` (inferred), then current slice, done SHAs, next, blockers.
- Every verdict names the SHA it reviewed. The worker's own review never counts as independent review.
- The worker never pushes, merges, edits PRDs or edits this brief except by appending under "Reports".

## Amendments

- **2026-10-07 A1 G1 joint plan (lead + worker agreed, at `8b0d6fe`):**
  - G0 accepted: signing works only on the host (`codesign` inside the sandbox fails `errSecInternalComponent`); the lead runs every signed build. Pinned Task 3.53.1 runs from the devbox Nix store path; commits use approval-escalated explicit-path staging.
  - Measured from the SDK: `SMAppService.h:55` says apps containing LaunchDaemons must be notarized; `:60-62` re-register (unregister first) after an executable change; `:129` recommends `/Applications`. Whether notarization is enforced for a local, non-quarantined Apple Development app is unmeasured; the Apple Development claim in PRD #1 stays until the host run decides it.
  - Data Protection keychain with empty entitlements is unverified (Apple TN3137: access groups come from provisioning-authorized entitlements). No backend downgrade on `-34018`.
  - Lane shape: a Taskfile lane reusing Integration with global compiler flags (`ZEOVPN_LIVE_XPC`, `ZEO_SIGNED_INTEGRATION`); no new named configuration; default Integration keeps its non-daemon fixture meaning. Builds run from an isolated scratch checkout at a named SHA, separate product path, so the installed build stays frozen. The first build proves from actual compile invocations that the flags reached `HelperClient`, `ZeoVPNBarUI` and `RunnerTrust`, that live types exist in the signed app and that the ad hoc marker is absent; propagation failure stops the lane.
  - No probe fixture: the real app measures both risks. Registration through Install Helper and the status flow; the collapsed registration error is read on the host from unified logs, `sfltool dumpbtm` and `launchctl print`. The keychain status through Connect with a neutral profile. Correction (worker): Remember only stages credentials (`ProfileRuntime.swift:229-242`) and commits after authentication succeeds (`:472`), so the neutral profile measures the copy/query status only; `-34018` settles the blocker, `-25300` leaves add and persistence unproven until a real authenticated Remember run or a jointly approved narrow probe.
  - Slice 1: `Scripts/build-live-app.sh`, a narrow extension of the existing signed-artifact verifier, Taskfile targets, `docs/live-helper-verification.md`, offline controls (missing live flag or missing signing fails verification), and a dated correction of `docs/signed-verification.md:26`. Slice 2: the user run (install, register, approve, keychain status, both real profiles concurrently, independent stops, gated removal).
  - Failure options (none chosen by default): free-team Mac provisioning profile (measure expiry; changes the empty-entitlement contract, needs a joint plan and user confirmation), paid Developer Program, or stop. A legacy `/Library/LaunchDaemons` install is a user design decision only. Any failure of the app/helper code requirement or runner hash checks is investigated and fixed at its cause, never by broadening trust.

## Reports

- **2026-10-07 G0 worker report at `8b0d6fe`:** loopback bind/listen and write/unlink probes passed for every configured writable root. Ref updates passed; normal worktree index locking was denied by the sandbox, then the authorized escalated explicit-path ordinary commit-and-drop probe passed and restored the clean branch. Pinned Task 3.53.1 reused the verified OpenConnect cache. Swift 6.3.2 with Xcode 26.5 built the fresh test graph; the filtered server-pin grammar test ran and passed (one Swift Testing test, exit 0). The sandbox sees one valid signing identity, but signing a scratch executable failed with `errSecInternalComponent`; seeing the identity is not evidence of successful signing. Probe files and refs were removed. G0 accepted by lead; G1 approved under A1 before implementation.
- **2026-10-07 slice 1 worker checks:** the frozen signed-live builder and existing verifier's live mode are implemented. Offline compiler-flag, per-architecture code-presence, actual ad hoc rejection, committed-source selection, private signing-file and no-overwrite controls passed. Removing either full live-verifier call site in isolated scratch copies compiled as shell and made its named entrypoint control fail. A release build of `ZeoVPNBarUI` with both live and signed flags passed; its objects contain the live transport/status/composition types, and the release RunnerTrust marker check passed. These are compile and offline-control results only. The signed Xcode app build, package flag propagation under Xcode, registration, approval, trusted XPC and real Keychain behavior still need the lead's host run at the reviewed slice SHA.
- **2026-10-07 LH1 follow-up:** the lead's first host build at `44dd818` stopped at the pre-existing identity-name check: an Apple Development member identifier was incorrectly treated as the certificate Team ID. The validator now binds exported certificate SHA-1 to an enumerated valid code-signing identity and requires the Apple Development subject CN and configured subject OU. Neutral certificate controls cover misleading name parentheticals, missing valid identities, mismatched hashes, wrong certificate class and multiple candidates. Removing the OU or hash comparison in isolated shell-valid mutants made the corresponding control fail. The actual installed certificate passed the updated identity check without printing private metadata (exit 0); this does not establish successful signing. Other signing scripts use `TeamIdentifier` or explicit subject-OU requirements and did not share the defect. The failed frozen run is retained; the lead must use pinned Task 3.53.1 and a fresh run name for the next host build.
- **2026-10-07 LH2 follow-up:** the lead's pinned host build at `9bf78e0` succeeded and its signed bundle passed verification, but effective-entitlement extraction received human-readable `[Dict]` instead of a plist. The signed verifier now requests XML and explicitly rejects extraction errors. Successful empty output still means no blob. The runner's existing XML inspections also diagnose nonzero status; the bundle verifier previously accepted a failed empty-output inspection inside its condition. Controls cover XML empty dictionaries, genuine absent blobs, human output, forbidden keys and failures with or without XML output for each app/helper/runner call, plus generator failures on each architecture. Read-only verification with the fixed script passed against the unchanged signed host product and compiler log; forced runner-inspection failures were accepted by the old bundle verifier and rejected by the fix on both architectures. This cross-version diagnostic is not the final named-SHA run; the lead will build a fresh `lh2` run with source, product and verifier at the next reviewed SHA. Registration, approval, trusted XPC and Keychain acceptance remain unmeasured.
