# Brief: docs refresh after M6 (branch `docs/refresh-post-m6`)

- **Base:** `main` @ `0365ea0`. User decision 2026-09-24: fix the stale M1-era docs now, separately from M7 (docs are otherwise M9-owned).
- **Writer:** documenter-docs. **Verifier:** fact-checker-m7.
- **Scope:** `README.md`, `Configurations/README.md`, `docs/*.md`. No code, no `prds/**`, no `CONTRIBUTING.md`.

## Roster

- documenter-docs: dispatched at `0365ea0`; commit `e816622`.
- fact-checker-m7: fact-check at `e816622`: 2 REFUTED, 4 AMBIGUOUS, 2 hygiene, remaining stale sections (worklist W below).

## Worklist W (2026-09-24, from fact-checker-m7 at `e816622`)

Each item quotes the fact-checker's demonstration; "lead's read" is the lead's paraphrase. Fix as a follow-up commit (no amend). The governing fact behind W2, W6, W7, W8: **the shipped app constructs none of ProfileStore, CredentialStore, RuntimeCoordinator or any helper transport** (`App/ZeoVPNBarApp/main.swift` only calls `ZeoVPNBarApplication.main()`; `Sources/ZeoVPNBar/ZeoVPNBarApp.swift` is a static MenuBarExtra). Every sentence implying those run in the app is false, whether or not it names them.

- **W1** Configurations/README.md:9. fact-checker: "'have never been built or exercised'. REFUTED on 'built': the manual gate `swift build -Xswiftc -DZEOVPN_LIVE_XPC` builds it (PRD :63; I just built it: 'Build complete!')." Lead's read: say no build configuration compiles it, only the manual type-check gate, and it has never run.
- **W2** README.md:13 (and the requirement lists at README.md:51, docs/installation.md:27, docs/architecture.md:58). fact-checker: "the helper is a no-op because `ZeoVPNHelperBootstrap.run()` compiles to an empty body without `ZEOVPN_LIVE_XPC` (Bootstrap.swift:17-22). Signing, notarization and approval do not change the compiled code ... The lane also needs the condition defined somewhere that reaches the package targets. An xcconfig `SWIFT_ACTIVE_COMPILATION_CONDITIONS` does not do that." Lead's read: the live lane's prerequisites must include defining `ZEOVPN_LIVE_XPC` for the package targets, alongside signing, notarization, approval, and the test account.
- **W3** README.md:51, docs/installation.md:27. fact-checker: "'none of which are available yet' contradicts Configurations/README.md:9 'Availability of a dedicated approval-capable test account is unknown'." Lead's read: match the sibling's "unknown".
- **W4** docs/architecture.md:40. fact-checker: "'drives that manifest to completion on demand and at startup' ... `git grep resumeCleanup -- Sources App` finds only the definition ... 'to completion' also over-asserts, since steps can fail permanently." Lead's read: it exposes on-demand retry and a startup-resume entry point that the app does not yet call.
- **W5** docs/credentials.md:5. fact-checker: "'wait-for-unlock reads' ... reads as 'the read waits until unlock'. False. Nothing observes unlock ... resuming is an explicit `retryCredentialAccess`." Lead's read: a locked read reports a waiting state; resuming is an explicit retry.
- **W6** README.md:22, docs/installation.md:27. fact-checker: "'Only the debug-only fake in-process transport is reachable from this build' ... `git grep InProcessTransport -- Sources App` finds no use outside its definition." Lead's read: compiled into Development builds, not used by the app.
- **W7** README.md:13, docs/usage.md:14. fact-checker: "the shipped app constructs none of ProfileStore, CredentialStore or RuntimeCoordinator ... Nothing runs underneath the menu." Lead's read: implemented as library modules; the app does not use them yet.
- **W8** docs/credentials.md:21. fact-checker: "attributes VERIFIED (SystemKeychainBackend.swift:13-15, :116-121) but no build creates items." Lead's read: attribute it to `SystemKeychainBackend`, not to "items" the app creates.
- **W9** Configurations/README.md:3. fact-checker: "'so no current build compiles or registers the daemon': 'registers' VERIFIED; 'compiles' ambiguous (the helper binary is compiled in every build)." Lead's read: no build configuration compiles the live code.
- **W10** docs/architecture.md:5. fact-checker: "there are three test adapters ... not one 'deterministic fake engine'." Lead's read: minor; say test-only fake adapters.
- **W11** docs/credentials.md:7 ("sections below define required future behavior"), its "Planned replacement" (:37-45) and "Planned forgetting and deletion" (:47-51), and docs/architecture.md:44 "Planned credentials": fact-checker: "describe behaviour now implemented in CredentialStore and ProfileStore ... conflicts with the new :5 and :21." Lead's read: reframe as implemented library behaviour (still not used by the app), keeping the policy text.

Re-derive each fix from the code at `0365ea0`; no em dashes; `Scripts/check-public-content.sh` and `gitleaks git --staged --no-banner --redact` before committing; stage by explicit path, including this brief.

## Worklist W, amendment (2026-09-24, lead)

- **W12** README.md:38. documenter-docs (report at `86d4f69`): "still reads 'the runtime coordinator only ever drives a deterministic fake engine reserved for tests,' which now both understates the adapter count ... and implies the coordinator runs 'underneath' the app the way README.md:13 ... now explicitly denies." Lead: in scope; it is the W7 governing fact. Fix it, and sweep all 7 files once more for any other sentence implying the library modules run in the app.

## Roster log
- documenter-docs: follow-up `86d4f69` (W1-W11).
