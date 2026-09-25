# Brief: PRD #1 M9 — Documentation and foundation completion gate

- **Base:** local `main` @ `840295f` (M8 CI scope complete). `origin/main` is `e62a7dc`; `4f61d3f` and `840295f` are unpushed (user has not approved a push). GitHub CI has not run since 2026-09-18 (account billing block), so CI evidence is local runs of `.github/workflows/test.yml` jobs.
- **Branch / worktree:** `feature/prd-1-m9` in `../zeo-vpn-bar-m9`. Nobody works in the `main` worktree.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, design, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** DESIGN WAVE (2026-09-25). Nothing is frozen yet.

## Roster

- units: TBD by the design wave. Draft: 2 — D (docs: `README.md`, `docs/**`, `CONTRIBUTING.md`, `Configurations/README.md`; documenter) and C (CI: `.github/workflows/test.yml` gitleaks job; coder). File-disjoint.
- reviewer: design wave — pending
- fact-checker: design wave — pending
- auditor: design wave — pending
- architect: closed — no new component, contract, or boundary; M9 documents what exists.
- documenter: implementation unit D — not yet spawned (after freeze)
- coder: implementation unit C — not yet spawned (after freeze; only if the wave keeps CI gitleaks in M9)
- tester: after the first docs commit — clean-checkout reproduction of the canonical build strictly from the docs, plus the full local gate

## What M9 must deliver

PRD M9 row (Milestones, Phase 2): "Canonical local build is reproducible; required CI and signed local integration checklists are distinct and complete; docs describe only implemented behavior; eventual-public hygiene scan passes without private deployment data." Owned files: `README.md`, `docs/**`, `CONTRIBUTING.md`, build documentation.

Completion rule (PRD "Required live daemon integration"): "M4, M5, and M9 remain incomplete until this lane passes." The lane is blocked (0 valid signing identities, measured 2026-09-25 with `security find-identity -v -p codesigning`). **M9 therefore closes `[!]`: docs scope complete, gate blocked.** Nobody marks it `[x]`.

## Inputs routed into M9 (read the sources, do not trust this list)

- **R1** PRD decision log 2026-09-24 "Items routed from M8 to M9": `CONTRIBUTING.md` "Quality gate" gains `Scripts/check-noncopyable-secrets.sh`, `Scripts/check-forged-removal-evidence.sh`, the live-flag build, and `swift test --sanitize=thread`; `Configurations/README.md` no longer says only the manual gate compiles the live lane; CI `gitleaks` (per the 2026-09-20 row); whether `.claude/agent-briefs/` ships in the public repository.
- **R2** PRD decision log 2026-09-24 "Keep the fake engine adapter in the test target only": how the Apple Development fixture runs "two fake profile lifecycles" in a signed build is open for M8/M9. The M8 close row says it "moves to M9 or the distribution PRD".
- **R3** M7 row: "Manual UX checks remain for M9" (PRD "Validation strategy / Manual UX", five bullets). M7 decision log row: locked-Keychain Manual UX check is automated-only until M8/M9.
- **R4** Docs predate M7. Lead's starting-point observation (verify, do not trust): `docs/usage.md`, `README.md`, `docs/architecture.md`, `docs/configuration.md`, `docs/credentials.md` say the shipped app constructs or calls none of the library modules and that the menu shows only version, a backend-not-installed message, and Quit; M7 added `Sources/ZeoVPNBar/**` profile editing, helper status, recovery views, and composition.
- **R5** PRD "M8 lane ledger" — the source of truth for which controls pass in CI and which are blocked; the signed checklists must match it.
- **R6** `README.md` hero-screenshot TODO comment and `docs/img/` (empty). Images need visual review before publish.

## Collaborator surfaces (lead-gathered pointers, `starting point`, pinned to `840295f`)

- Docs: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `docs/{architecture,configuration,credentials,installation,troubleshooting,usage,prd-plan}.md`, `Configurations/README.md`.
- UI actually shipped: `Sources/ZeoVPNBar/ZeoVPNBarApp.swift`, `Sources/ZeoVPNBar/Composition/AppComposition.swift`, `Sources/ZeoVPNBar/Views/*.swift`, `Sources/ZeoVPNBar/Model/*.swift`, `Sources/ZeoVPNBar/Helper/*.swift`.
- Build and verification: `Scripts/*.sh`, `Configurations/*.xcconfig`, `ZeoVPNBar.xcodeproj`, `.github/workflows/test.yml` (jobs `swiftpm`, `move-only-secrets`, `forged-removal-evidence`, `live-xpc-build`, `thread-sanitizer`, `xcode-bundle`).
- Hygiene: `Scripts/check-public-content.sh` (IP ranges, `.corp/.internal/.lan`, absolute home/scratch paths). It cannot list private organization names without leaking them.

## Design questions for the design wave (answer each; cite file:line for every mechanism you rely on)

- **Q1** Inventory every statement in the docs surfaces above that is false at `840295f`. Per statement: file:line, the quoted sentence, the code that refutes it (file:line), and the true replacement fact. This inventory is the documenter's worklist.
- **Q2** What is the minimal, correct shape of the two checklists (CI; signed local = Apple Development fixture + live daemon lane)? Where should they live (a new `docs/` page vs `CONTRIBUTING.md` vs `Configurations/README.md`) so they are distinct and not duplicated? Each item must map to a PRD "Validation strategy" bullet or the M8 lane ledger row.
- **Q3** R2: can "two fake profile lifecycles in a signed build" be satisfied at all without shipping a fake in `Sources/**`? Options: record it as moved to the distribution PRD; a separate signed test-host target; other. Recommend one, with the cost.
- **Q4** R1 CI gitleaks: in M9 (a coder unit editing `.github/workflows/test.yml`) or deferred to the distribution/public-readiness PRD? If in M9: pinned binary with checksum vs a marketplace action pinned by SHA; diff-scoped vs full history; what it scans on `push` vs `pull_request`.
- **Q5** R1 `.claude/agent-briefs/`: does anything in the tracked briefs, `.claude/agents/**`, `.claude/agent-team.md`, or `prds/**` violate the public-hygiene bar (private names, hosts, local paths, credentials)? Recommend ship / scrub / remove-from-tree; this is a user decision, the wave supplies evidence only.
- **Q6** Hygiene scan design: how do we run a private-name scan (organization names, private hosts) over the full tree AND history without committing the names? (e.g. an ignored local pattern file read by the existing script, or `gitleaks` with a local config.) Include the history question: are any private strings in past commits?
- **Q7** R3 Manual UX: which of the five bullets can the unsigned Development build exercise today, and which need the signed or live lane? Output: a checklist a human runs, with expected observations.
- **Q8** "Canonical local build is reproducible": what exact command sequence from a clean clone reproduces it, and does any doc step fail or depend on unstated state (Xcode version, `DerivedData`, `LocalSigning.xcconfig`)?

## Quality gates (pasted from `.claude/agent-team.md`)

- format: none (gap)
- lint: none (gap)
- typecheck: `swift build`
- test: `swift test`
- product build: `Scripts/build-unsigned-app.sh`
- bundle contract: `Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`
- bundle-verifier control: `Scripts/test-bundle-verifier.sh DerivedData/Build/Products/Development/ZeoVPNBar.app`
- Integration settings: `Scripts/verify-integration-build-settings.sh`
- signed-verifier control: `Scripts/test-signed-artifact-verifier.sh`
- live-lane compile: `swift build --build-tests -Xswiftc -DZEOVPN_LIVE_XPC`
- move-only secrets: `Scripts/check-noncopyable-secrets.sh`
- forged removal evidence: `Scripts/check-forged-removal-evidence.sh`
- thread sanitizer: `swift test --sanitize=thread` (about 2 min; red with a TSan report = real race; red without = known 5 s wait flake)
- public-content scan: `Scripts/check-public-content.sh`
- dead code: none (gap); coverage: none (gap)
- security scan: `gitleaks git --staged --no-banner --redact` (local only; not CI)
- live daemon integration: blocked; never substitute ad hoc signing

## Rules for every teammate

- All work in `../zeo-vpn-bar-m9`. Never touch the `main` worktree or switch its branch.
- The design wave is read-only. Build in a detached throwaway worktree if you must build: `git worktree add --detach <scratch> 840295f`, removed after.
- Private organization names, private hosts, credentials, and local absolute paths never enter a tracked file, a commit message, or a report quoted into one. Refer to a private string by category and location only ("an organization name at `<file>:<line>`").
- Stage by explicit path. No `git add -A`. No amends after a SHA is dispatched for review.
- Report to the team lead via SendMessage; lead your report with the SHA you read.

## Amendments

(none yet)
