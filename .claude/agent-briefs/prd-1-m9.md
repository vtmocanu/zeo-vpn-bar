# Brief: PRD #1 M9 — Documentation and foundation completion gate

- **Base:** local `main` @ `840295f` (M8 CI scope complete). `origin/main` is `e62a7dc`; `4f61d3f` and `840295f` are unpushed (user has not approved a push). GitHub CI has not run since 2026-09-18 (account billing block), so CI evidence is local runs of `.github/workflows/test.yml` jobs.
- **Branch / worktree:** `feature/prd-1-m9` in `../zeo-vpn-bar-m9`. Nobody works in the `main` worktree.
- **Durable spec:** `prds/1-secure-application-foundation.md` is authoritative. This brief is the run's spec layer: scope, design, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** DESIGN WAVE (2026-09-25). Nothing is frozen yet.

## Roster

- units: TBD by the design wave. Draft: 2 — D (docs: `README.md`, `docs/**`, `CONTRIBUTING.md`, `Configurations/README.md`; documenter) and C (CI: `.github/workflows/test.yml` gitleaks job; coder). File-disjoint.
- reviewer-m9: reported (design wave) at `840295f` — Q2 checklist homes (CI table in `CONTRIBUTING.md`; new signed-verification page; `Configurations/README.md` mechanics only; status stays in the PRD M8 ledger); Q3 recommend move to distribution PRD, signed fixture app recorded as the later design; Q7 bullets 1, 5, lease half of 4 runnable unsigned (5 on Release); 2 needs live lane; 3 and credential half of 4 runnable in no lane; gaps G1–G5 (see A1).
- fact-checker-m9: reported (design wave) at `840295f` — Q1 inventory: 24 items (17 REFUTED, 5 STALE, 2 AMBIGUOUS/UNVERIFIABLE) plus a preserve list; Q8 clean-worktree run of every documented gate exit 0 (628 tests), unstated-state items Q8a–Q8c.
- auditor-m9: reported (design wave) at `9822e31` — HEAD and `main`/`origin/main` history clean of private strings (controlled scan); Hit A local-only m8 branches, Hit B `origin/renovate/configure` commit identity; Q4 recommend CI gitleaks in M9 (pinned binary + hard-coded sha256, `fetch-depth: 0`, `--redact --log-opts='--all -m'`); Q5 ship-as-is on hygiene grounds; Q6 name-free `Scripts/check-private-content.sh` reading an out-of-repo literal pattern file, fail closed, self-controlled, trees + messages + identities.
- architect: closed — no new component, contract, or boundary; M9 documents what exists.
- documenter-docs (unit D): dispatched at `e32be7b`; reported `28f4007` (24 Q1 items + G2; new `docs/signed-verification.md`, `CHANGELOG.md`; CI rows for unit C left as TODO). Review wave dispatched at `28f4007`.
- coder-ci (unit C): dispatched at `e32be7b` in `../zeo-vpn-bar-m9-ci` — pending
- tester-m9: dispatched at `28f4007` — reproduce the build and gate strictly from the docs; run the runnable Manual UX recipes that need no GUI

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

### A1 (2026-09-25) — design-wave synthesis; pending user decisions U1–U4

Documenter worklist (unit D) is fact-checker-m9's Q1 inventory, items 1–24, plus its preserve list. Root fact, fact-checker: "the shipped app constructs the library stack" (`ZeoVPNBarApp.swift:31`, `AppComposition.swift:32-42`, `AppModel.swift:109,136-164,182`); only helper-side `LeaseCoordinator` is not constructed; adapters are `.none` (`AppComposition.swift:39`).

Accepted without a user decision:
- G1 (reviewer) Unit order: C lands before D writes the CI table row for any job C adds.
- G2 (reviewer) `SECURITY.md` joins unit D's scope (fact-checker item 24: no releases exist; repo private).
- G3 (reviewer) Recorded residuals and M7 defaults become documented limitations; the two "release notes must state" items go to a new `CHANGELOG.md` `[Unreleased]` section owned by the documenter.
- G4 (reviewer) Signed checklist marks mechanism gaps as "not runnable: <missing mechanism>" (no config defines `ZEOVPN_LIVE_XPC` for package targets; no non-daemon XPC fixture), not only "blocked".
- G5 (reviewer + fact-checker) Lead owns every `prds/**` edit: M9 closes `[!]`; correct PRD :66 ("No fake exists in `Sources/**`"; "InMemoryCredentialBackend ships in the Release app today") — fact-checker: now in `CredentialStoreTestSupport` (`Package.swift:40`), not a `ZeoVPNBarUI` dependency (`Package.swift:58`); reviewer: "the enforced invariant is linkage", `verify-app-bundle.sh` `require_slice_strings`.
- G6 (reviewer Q7) Manual UX bullet 5 runs on a Release build; the checklist carries the Release `xcodebuild` line (no script builds Release). Bullet 3 and the credential half of 4 are documented as automated-only with the test names.
- G7 (auditor Low) The documented local `gitleaks --staged` scans 0 commits at a clean tree; docs add the history command with `-m` and state gitleaks does not read commit messages or identities.
- G8 (fact-checker Q8a–c) Docs state the clone needs repository access while private; `gitleaks` install/version guidance; the Swift 6 / Xcode floor is stated as tested-on (Xcode 26.5, Swift 6.3.2) since no older toolchain was exercised.

Pending user decisions: U1 CI gitleaks in M9; U2 private-content scan script in M9; U3 fixture "two fake lifecycles" + real-Keychain bullet → distribution PRD; U4 `.claude/**` and `prds/**` ship publicly.

### A2 (2026-09-25) — user decisions; DESIGN FROZEN

- U1 CI gitleaks: IN M9, pinned binary. auditor-m9: "download `gitleaks_8.30.1_…tar.gz`, verify it against a sha256 hard-coded in the workflow (taken from the release's checksums file, not fetched at run time next to the tarball)"; checkout pinned by SHA, `persist-credentials: false`, `fetch-depth: 0`; run `gitleaks git --no-banner --redact --log-opts='--all -m' .` on push and pull_request; no `${{ github.event.* }}` in `run:`; `permissions: contents: read` unchanged.
- U2 Private-content scanner: IN M9. auditor-m9 Q6 design: committed name-free `Scripts/check-private-content.sh`; literal patterns, case-insensitive `-F -i`, from `${ZEOVPN_PRIVATE_PATTERNS:-$HOME/.config/zeo-vpn-bar/private-patterns.txt}`; fails closed when missing, empty or unreadable; builds its own positive control in a temp repo (each literal found in a committed-then-deleted file and in a commit message); scans every `git rev-list --all` tree plus `git log --all` messages and author/committer identities; prints only pattern index, SHA and path:line, never the match. Local-only; not a CI job. Lead's read: auditor's own instrument had two silent-no-op bugs (BSD grep has no `-P`; `xargs` placed revs after `--`), so the self-control is load-bearing.
- U3 Apple Development "two fake profile lifecycles" and real-Keychain bullets move to the distribution PRD; a separate signed fixture app target is recorded as the later design (reviewer-m9 Q3 option c). Lead edits `prds/**` and `docs/prd-plan.md` scope line for the distribution PRD.
- U4 `.claude/**` and `prds/**` ship publicly. Docs may link the PRD "M8 lane ledger" as the single pass/blocked status source.

Units (frozen):
- **C** — coder-ci in `../zeo-vpn-bar-m9-ci`, branch `feature/prd-1-m9-ci` from `9ac1221`. Owns `.github/workflows/test.yml` and `Scripts/check-private-content.sh` (plus any `Scripts/` fixture it needs). Nothing else. Commits on its branch; reports SHAs.
- **D** — documenter-docs in `../zeo-vpn-bar-m9`, branch `feature/prd-1-m9`. Owns `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md` (new), `docs/**` except `docs/prd-plan.md`, `Configurations/README.md`, and a new signed-verification page under `docs/`. Writes the CI checklist rows for the gitleaks job and the private-content scanner only after the lead merges C and names that SHA.
- **Lead** — `prds/**`, `docs/prd-plan.md`, this brief, merges.

not a crossing: documenter-docs's "waiting for paste" idle notice predated its absorption of the GO (0c03481); it had already committed 28f4007; the re-send at bb9b2d1 was redundant (EARLY, not stale).

### A3 (2026-09-25) — unit D review round 1 worklist (docs at `28f4007`/`9caacb4`)

Sources: reviewer-m9 (R), auditor-m9 (A), fact-checker-m9 (F), all read at `28f4007`. Items name the author's finding; re-derive each fact from code at your working SHA. Lead's read is labelled.

Blocking:
- D1 CI checklist completeness. R-B1: "CONTRIBUTING.md 'Quality gate' table, searched at 28f4007: 'Profile endpoint' 0 hits, 'Keychain query' 0, 'XPC envelope' 0, 'Helper lease ID' 0". Every PRD "Required in CI" bullet (PRD "Validation strategy / Required in CI") must appear against the command that runs it; the `swift test` row carries the four missing bullets and the ledger sentinel rows.
- D2 Mapping precision (same table). A-2 / F-N1 / R-N4: `check-noncopyable-secrets.sh` maps to ledger row "Move-only wrappers: constant `redactedSummary`, no diagnostic conformance", not the sentinel-scan bullet (sentinels run in `swift test`). F-B7 / R-N4: `verify-integration-build-settings.sh` checks signing settings, empty entitlement files, compilation conditions per configuration, and no LLDB in the signed scheme; it "never parses or substitutes a requirement string"; requirement grammar and substitution are `swift test`, the negative requirement control is `test-bundle-verifier.sh`.
- D3 Deletion order, `docs/usage.md`. R-B2 / A-1 / F-B5: "the profile leaves the catalog first and becomes a pending-deletion tombstone; cleanup runs after" (`ProfileStore.swift:242-257`, `RuntimeCoordinator.swift:156-188`). Auditor's security point: saved credentials can outlive the listed profile until the pending deletion finishes; say so.
- D4 Manual UX intro, `docs/signed-verification.md`. R-B3 / F-B4: the "Row 1 through the lease half of row 4" range includes row 3; row 3 and the credential half of 4 are automated-only in every lane (no engine), not waiting on a blocked lane; row 5 needs Release, which is not blocked. List rows explicitly.
- D5 `Configurations/README.md` says the signed-verification page holds current pass/blocked status; the page says it does not (R-B4). Ledger is the single source (A2 U4). Also R-N3: README and `docs/installation.md` "see Signing configurations … for current availability" now point at a page that states no availability; repoint to the ledger or signed-verification.
- D6 `docs/architecture.md` "The profile editor and credential prompts already implement the opt-in remember controls": the editor half is false (`ProfileEditorView.swift:13-57`; the only `Toggle("Remember")` is in `ProfileDetailView.swift`). R-B5 / F-B6.
- D7 Documented limitations (A1 G3 undelivered, R-B6): a second app instance is not prevented; removing a retained damaged-file copy works only in the same session (PRD M7 defaults row); plus the ledger "Recorded residuals" that affect users. `docs/usage.md` states the retained-copy removal without its limit.
- D8 Row 1 procedure. F-B1: "`ProfileDraft.swift:107` runs the duplicate check only `if rowsValid`"; a new row defaults to host "" port "443" (`ProfileDraft.swift:10`). Split into two steps: invalid fields first, then two valid identical rows for the duplicate error.
- D9 Row 4 UUID case. F-B2: `canonicalUUID` (`ProfileStore.swift:598-603`) accepts lowercase only; `uuidgen` emits uppercase; an uppercase ID lands in "Cleanup records are damaged". With lowercase the row passes as written. Use `uuidgen | tr A-F a-f`.
- D10 Row 3 mechanism. F-B3 / R-N1: an ad hoc binary's Data Protection read got `-25300` (not found), not a fail-closed status; delete got `-34018`. The only valid reason is "no shipped engine declares a slot" (`AppComposition.swift:39`). Drop the "unsigned binary … fail closed" clause.
- D11 Row 5 control. A (below-bar, promoted by lead because it names a mechanism) and R-N2: `FakeEngineAdapter` and `InMemoryCredentialBackend` cannot appear in ANY app build, so the check "also passes on the Development build". The discriminating type is `InProcessTransport` (present in Development, absent in Release per F-V7). Use per-slice `strings -a -arch arm64|x86_64` with a positive control (`SystemKeychainBackend` present) and assert `InProcessTransport` absent.

Non-blocking (fix unless you disagree, say which):
- R-N5 CHANGELOG "Added" lines for credential UI and helper actions: qualify that no current build reaches them.
- R-N6 `CONTRIBUTING.md` "Development setup": tested-on toolchain and private-clone note (G8) appear only in `docs/installation.md`; link or state once.
- R-N7 README repeats "no engine / app builds the stack" within 25 lines; CONTRIBUTING setup repeats table commands.
- R nit / F-N3: fixture item 4 drops "retry behavior".
- F-N2 `docs/usage.md`: engine is chosen at creation only (`ProfileEditorView.swift:22` `.disabled(editor.mode != .create)`).
- F-N4 stale "unit C SHA" TODO comments in `CHANGELOG.md`/`CONTRIBUTING.md` if any survive `9caacb4`.

### A4 (2026-09-25) — unit C review worklist (at `45d8a61`/`e904fdc`), user decision U5, tester result

- U5 (user): run `Scripts/test-private-content-check.sh` as a CI job on `ubuntu-latest` (fake literals only, no pattern file). The real scan stays local-only.
- tester-m9 at `28f4007`: every documented command reproduces on a cold tree (628 tests; TSan clean, 66 s; Release build 120 s). Its finding 1 duplicates A3 D11. Its finding 4: an untracked `DerivedData-dev-check/` in the m9 worktree is not ignored.

Unit C (coder-ci), follow-up commits on `feature/prd-1-m9-ci`. Sources: reviewer-m9 (R), auditor-m9 (A).
- C1 (A, Medium): "under `LC_ALL=C` the same scan prints 'private content check passed' and exits 0" for a non-ASCII literal whose case variant is present; the control plants only the original case. Fix both ways: exit 2 when any pattern is non-ASCII and the charmap is not UTF-8, and plant a case-swapped copy in the control and require it be found. Self-test gains a non-ASCII fixture (fake literal).
- C2 (R, demonstrated mutant): dropping `--all` from the message `git log --grep` leaves the self-test and control green; a message on a non-HEAD branch then goes unreported. Plant a control message commit (and a self-test fixture) on a ref not reachable from HEAD.
- C3 (A, Low): gitleaks auto-reads `.gitleaks.toml` / `.gitleaksignore` from the scanned tree; a committed allowlist silenced a planted key. Pass explicit `--config` (runner-temp file with only `[extend] useDefault = true`) and `--gitleaks-ignore-path` to a nonexistent path, or fail the step if either file exists.
- C4 (R, N2): the job has no proof it scanned anything; a shallow checkout also prints "no leaks found". Add a commit-count floor and/or a run over a temp repo with a planted fake key expecting exit 1.
- C5 (A, Low): printed paths are raw; a filename with ESC and newline forged a report row. Replace control characters or C-quote printed paths.
- C6 (A, Low): a symlinked pattern file pointing into the repo passes the outside-the-repo rule; resolve the target or refuse symlinks.
- C7 (U5): new CI job running the self-test on `ubuntu-latest`, same checkout pinning and permissions conventions; it must not need a pattern file.
- C8 (R, N4, optional): the control writes real literals to a temp repo; note it in the header (mktemp -d is 0700).
- Correction for the record (R): `--all` in the CI gitleaks `--log-opts` is load-bearing (supplying log-opts replaces gitleaks' default `--all`; `-m` alone scanned 112 of 219 commits). Keep it.

Unit D addendum: after C lands, the CONTRIBUTING table gains the self-test CI job row (C7). Remove the untracked `DerivedData-dev-check/` if it is yours.

### A5 (2026-09-25) — unit D review round 2 (fact-checker-m9 at `0d26733`)

Bar armed: only demonstrated false statements or missing required items block. Round 2 fixes:
- E1 (F-BL1) `docs/signed-verification.md:30,:66`: the credential half of row 4 is not "for the same reason as row 3". Fact-checker: "deletion's credential sweep uses `slotID: null` and calls `CredentialStore.purge` → `SystemKeychainBackend.deleteAll` (`ProfileCleanupDriver.swift:44`)"; a planted failed credentialSweep step "was retried and cleared by the launch-time `resumeCleanup` (`AppModel.swift:182`)". True reason: the purge runs and succeeds; a human cannot force it to fail, and a planted failure is cleared at launch.
- E2 (F-BL2) Trigger wording in `CHANGELOG.md` and `CONTRIBUTING.md` must match the workflow's actual `on:` block at the SHA you work on (at `0d26733`: push to `main` only, plus pull_request). A pending user decision (U6) may change the triggers; re-derive after unit C's next merge.
- E3 (F-AM1, lead ruling: blocking under D1) Name the "Secret sentinel scan over serialized state, logs, errors, and diagnostic descriptions" bullet explicitly in the `swift test` row, as every other bullet is named.
- E4 (F-N1) Drop "briefly" from the usage.md deletion sentence; a failed purge keeps the tombstone until a retry succeeds (`CredentialStore.swift:240-241`).
- Optional: F-N2 (cite ad-hoc evidence on the `verify-app-bundle.sh` row), F-N3 (README "(above)").

### A6 (2026-09-25) — user decision U6: CI skips while the repository is private; local CI script

- U6 (user): keep the `push`/`pull_request` triggers, add `workflow_dispatch`, and give EVERY job `if: github.event_name == 'workflow_dispatch' || !github.event.repository.private`, so jobs are skipped while the repo is private and run automatically once it is public. Add `Scripts/ci-local.sh` that runs each CI job's commands in workflow order, records each job's result, and exits non-zero if any failed. Reason: private-repo Actions minutes are billed (macOS at a multiplier) and CI has been billing-blocked since 2026-09-18.
- Unit C additions (coder-ci), on top of A4 C1-C8:
  - C9 the trigger/`if:` change above on every job, including the gitleaks and self-test jobs. Verify from GitHub's own documentation (quote it) that `github.event.repository.private` is populated for `push`, `pull_request` and `workflow_dispatch` events, and whether skipped jobs consume billed minutes; report UNVERIFIABLE rather than assume.
  - C10 `Scripts/ci-local.sh`: one entry per CI job, the same commands the job runs (the gitleaks job may use a locally installed `gitleaks` at the pinned version and say so; the private-content self-test runs as-is). Do not duplicate command text that can drift: derive or document how it stays in sync with `test.yml`. Must fail closed when a required tool is missing. Capture each job's exit status in one run; do not rerun to learn a result.
- Unit D addendum: after C merges, CONTRIBUTING and CHANGELOG describe CI as "skipped while private; run `Scripts/ci-local.sh`" and re-derive trigger wording (A5 E2) from the merged `test.yml`.
- Lead: PRD decision-log row for U6.

### A7 (2026-09-25) — C10 replaced: a self-contained `Taskfile.yml` is the local CI, following the uzi repository's pattern (user instruction)

User: "see uzi repo how we have taskfiles". Reference (read, do not copy prose): `~/stuff/gitrepos/orca/uzi/Taskfile.yml` header and targets, `~/stuff/gitrepos/orca/uzi/.gitlab-ci.yml` task install fragment. Carry over these properties, re-derived for this repo:
- One `Taskfile.yml` at the root is the SINGLE SOURCE OF TRUTH for every gate recipe. CI jobs call `task <target>`; `CONTRIBUTING.md`, `.claude/agent-team.md` and agent tails name targets and never restate command lines (a stale target name fails loudly; a stale pasted command still runs green).
- Self-contained: no `includes:` (no shared or remote task library; this repository is going public and must not reference private task hosts).
- Banned: `sources:`/`generates:`/`status:` (a fingerprinted target prints "up to date" and runs nothing), `dotenv:`, dynamic root `vars: {sh: …}`, and unquoted variable splicing into `cmds:`.
- `version: '3'`, `output: prefixed` (streams; per-target prefixes), a `default` target running `task --list`, `desc:` on every public target. Composed targets call members through `cmds:` (serial), not `deps:` (the suites share CPU-sensitive 5 s waits; the thread-sanitizer flake note is evidence).
- Targets: one per CI job step (e.g. `build`, `test`, `test:tsan`, `build:live-xpc`, `check:move-only-secrets`, `check:forged-removal`, `app:build`, `app:verify`, `app:verifier-controls`, `check:integration-settings`, `check:signed-verifier-controls`, `check:public-content`, `scan:secrets`, `test:private-content-scanner`, plus `check:private-content` which is local-only and not in `gate`), composed `gate` (everything CI runs, cheap repo-wide checks first) and any per-job groups the workflow needs. Names are coder-ci's call; keep one name per CI step.
- Each CI job installs `task` from a pinned release binary checked against an arch-specific sha256 literal derived from the artifact itself, ends the install with `task --version` as a positive control, then runs its target. Same checkout pinning and the A6 `if:` condition.
- Tool pins for contributors: add a `devbox.json` pinning `go-task` and `gitleaks` at the CI versions (Xcode and Swift stay system tools). Targets call tools from `PATH` and stay indifferent to how they got there.
- Record the non-obvious decisions in the Taskfile header (why serial, why no fingerprinting, `task` exits 201 on a failed target), briefly.
- Unit D addendum (after merge): the `CONTRIBUTING.md` table becomes target | CI job | PRD bullet, and `.claude/agent-team.md` Quality gates name targets. The lead owns `.claude/agent-team.md`.

### A8 (2026-09-25) — unit C round 3 worklist (reviews of `92dcba0`)

Both validators: no blocking findings; C1-C9 and A7 verified by execution and mutation. Remaining, as follow-up commits on `feature/prd-1-m9-ci`:
- C11 (auditor Low, reviewer N5): an inline `gitleaks:allow` comment silences `Scripts/scan-secrets.sh` ("secret scan passed: 1 commits scanned" with the marker; exit 1 without). Fail when history contains the marker (auditor: `git log --all -m -p -G 'gitleaks:allow'`), with a planted control.
- C12 (auditor Low): a hard link outside the repo to an in-repo pattern file passes the outside-the-repo rule. Refuse a link count above 1 (`stat -f %l` / `stat -c %h`).
- C13 (auditor, below bar, cheap): a `.gitleaksignore` in the caller's working directory suppresses findings; pass `--gitleaks-ignore-path` pointing at the script's temp dir.
- C14 (reviewer N2): `scan-secrets.sh` checks gitleaks presence but not version; require exactly the CI version so local and CI rules match.
- C15 (reviewer N1, lead ruling): `task gate` is fail-fast (stops at the first failing member). Keep fail-fast, as the reference Taskfile does, and say so in the header; A6's "report every job in one run" is superseded by A7.
- C16 (reviewer N7): a local `scan:secrets` scans every local ref, including unpushed branches in other worktrees; state that it is stricter than CI in the header.
- C17 (reviewer N3, optional): the self-test went from 27 s to 3:00, likely one `git grep --no-index` per path per pattern in `show_path`; batch it or note the cost.
- C18 (lead, from `.logs/gate-log.rB6dQi`): `devbox run task gate` failed at `check:integration-settings` with "error: tool 'xcodebuild' not found" (exit 201). Diagnose; either make the devbox path work or document that the gate runs outside devbox with the pinned tools on `PATH`, and why.
- Record, not a change: the C9 GitHub-docs quotes (reviewer's fetch): skipped jobs "report its status as 'Success'" and do not block a required check; whether skipped jobs consume billed minutes is UNVERIFIABLE from the docs.

- 2026-09-25: user pushed `main` to `840295f`; the push-triggered run (36108206661) was refused for billing. Workflow `test` disabled on GitHub (`gh workflow disable test.yml`). RE-ENABLE after M9 merges: `gh workflow enable test.yml -R vtmocanu/zeo-vpn-bar`.

- C11 amended 2026-09-25 (coder-ci found the history grep fails on this brief's own A8 text, d1f83a5): use gitleaks `--ignore-gitleaks-allow` plus a control planting a run-time fake key on a marked line that must still be reported. No history grep; no history rewrite.

## Final roster (2026-09-25)

- units: 2 — C (CI and scanner, coder-ci) and D (docs, documenter-docs); file-disjoint, C merged into D's branch twice.
- coder-ci: `45d8a61`, `e904fdc`, `78de92a`..`74592f1`; merged at `47311aa`, `da74993`, `4fe3c22`. Reviewed by reviewer-m9 (45d8a61, e904fdc, 92dcba0) and audited by auditor-m9 (45d8a61, 92dcba0, 74592f1); 0 blocking open.
- documenter-docs: `28f4007`, `9caacb4`, `0d26733`, `1e6d501`, `554f659`. Fact-checked at 28f4007, 0d26733, 554f659; lead fixes for the last round at `14bc7ae`.
- tester-m9: reproduction at `28f4007`; integrated `task gate` at `554f659` EXIT 0 in 938 s (628 tests, TSan clean); `task check:private-content` with the user's 3-literal file: 0 findings (the two known history hits use strings not in that file).
- lead: PRD rows, agent-team gate block and tails (`d75f428`, `14bc7ae`), M9 closed `[!]` at `d42ce55`.
- architect: closed at kickoff (no new component).
- Open for the user: merge `feature/prd-1-m9` to `main`; re-enable the `test` workflow after the merge; pattern-file additions (a private infrastructure domain and the local account name); delete `origin/renovate/configure` and local `feature/prd-1-m8*` before the public flip; `/agent-team update` (four role files behind the library).
