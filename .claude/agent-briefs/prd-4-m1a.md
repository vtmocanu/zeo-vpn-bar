# Brief: PRD #4 M1a, measurement spike

- **Base:** `main` @ `0e21274`, plus the lead's PRD split commit on this branch.
- **Branch / worktree:** `feature/prd-4-split-routing-and-scoped-dns` in `../zeo-vpn-bar-prd-4`. The worker writes only here. Nobody works in the `main` worktree.
- **Roles:** worker = Codex buddy (harness design, code, tests, result write-up). Steerer and reviewer = lead Claude (verdicts, `task` gates outside any sandbox, builds handed to the user, PRD edits, independent review arrangement, merge). User = runs the root session, any packet capture, and accepts brief local network disruption.
- **Decision authority (user, standing):** lead and worker decide design jointly; a decision stands only when both agree and is recorded here as an amendment. On disagreement the lead returns both positions to the user. The lead stops for the user before merging into `main` or pushing.
- **User request (2026-10-08, verbatim):** "yes, split M1 and go with buddy, buddy does the heavy lifting, u steer/review".

## Goal

Answer measurements 1-8 in `prds/4-split-routing-and-scoped-dns.md` ("Measured in M1a's spike") on this Mac (macOS 26.x) with reproducible root-lane runs, either the full matrix or independently restored selected batches, so M1b can freeze the resolver, journal v3 and recovery contracts. Deliverables:

1. A spike harness in the privileged lane (test code, never shipped in the app or helper), driven by a `task` target, that performs each measurement and prints a sanitized, structured result per measurement.
2. Baseline capture and restore: helper-marked routes (`RTF_PROTO1`) and the spike's own `State:` keys are compared before and after; the session ends at baseline even on failure or interrupt.
3. A results write-up the lead folds into the PRD's External facts, with method, macOS build, result and confidence (measured or inferred) per item, and the decisions each result confirms or contradicts.

M1a does not implement the planner, applier, journal v3, protocol v3 or any product code path.

## Current state (pointers)

- Privileged lane: `Tests/PrivilegedLane`, `Tests/PrivilegedLaneSupport`, `Tests/PrivilegedLaneProtocol`, `Tests/PrivilegedGatewayFixtures`; `Scripts/build-privileged-lane.sh`, `Scripts/print-privileged-lane-command.sh`, `Scripts/check-privileged-lane.sh`; `Taskfile.yml` `privileged:*` targets (including `privileged:route-stability`).
- Tunnel interface creation and host address: `Sources/ZeoVPNHelper/**` (`interface.c`), PRD #3 M9 A20 (scoped route refused on an address-less utun).
- Source-scan rules: `RepositorySourceScanTests`. The spike's route and dynamic-store writes live in lane test code only; if the scan needs an allowance, propose it at G1.

## Design questions (answer at G1, measured or inferred labelled)

1. Harness shape: a new mode of the existing lane executable or a separate spike executable? How it gets a tunnel interface with an address it owns (reuse the helper's utun code or the lane's), and how it answers DNS on that tunnel (needed for 2, 3, 4 and the later `network-resolver-silent` case).
2. For each measurement 1-8: exact steps, observation method (`scutil --dns`, `dscacheutil`/`getaddrinfo`, `res_query`, `netstat -rn`, routing-socket dump, packet capture), expected result if the PRD's decision holds, and what result would contradict it.
3. Measurement 2 needs a capture on the physical interface. Who runs it (a second user terminal with an exact `tcpdump` filter the lane prints, or the lane itself), and how the result is recorded without capturing unrelated traffic.
4. Measurements 6 and 7 (helper kill, LAN equal to a tunnel prefix): can a fake Ethernet pair (`feth`) or a loopback alias simulate the LAN without touching the real primary interface? If the real interface must change, state the exact disruption and its restore step.
5. Measurement 8 (PRD #5): which candidates can be tried without changing the default route or primary service, and how the harness proves both stayed unchanged.
6. Interrupt and crash safety: what the harness leaves if it is killed at each step, and the exact manual cleanup it prints.
7. Which existing scripts, checks and CI jobs need to learn the new target; nothing root runs in `task gate`.

## Rules

- Private organization names, private hosts, credentials, usernames, certificate pins, Team IDs, local absolute paths never enter a tracked file, commit message, fixture or quoted report. Use documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and `.test` domains only.
- Never modify `Setup:` keys, `State:/Network/Global/*`, `/etc/resolv.conf`, any physical service's DNS, or any route or key the harness did not create. Foreign state is observed only.
- Take ideas from other projects, never code; never name them in anything tracked.
- Stage by explicit path. No `git add -A`. No amends or force-pushes after a SHA is sent for review.
- Avoid em dashes in commit messages and user-facing docs.
- Every command lives in `Taskfile.yml`; name targets. Inside the Codex sandbox use `swift build|test --disable-sandbox`; the lead runs `task` targets outside any sandbox (`.claude/agent-team.md` "Codex worker sandbox").
- Freeze what the user runs: once the lead hands a lane build to the user, the worker builds only in a scratch path until the lead says the run finished.

## Check-in protocol (steer and execute)

- Blocking `ask` to the lead at each gate:
  - **Brief review:** `APPROVE` or `REVISE: N items` on this brief.
  - **G0 sandbox:** writes to this worktree and each writable root, `git update-ref`, a commit (explicit paths), loopback bind, one filtered `swift test --disable-sandbox`, `swift build --disable-sandbox` of the lane products. Report each result. If the worktree is not writable, send the exact relaunch command (`.claude/agent-team.md` "Codex worker sandbox") for the user.
  - **G1 plan:** answers to the design questions, file list, tests, the user's step list for the root session (with expected disruption), proposed amendments. No code before APPROVE (scratch probes fine).
  - **G2 each slice:** SHAs, scoped results with exit codes, what's next.
  - **G3 run readiness:** harness at a named SHA, lead-run `task gate` EXIT=0, the exact user command list. The lead hands it to the user.
  - **G4 results:** sanitized results per measurement, decisions confirmed or contradicted, proposed PRD amendments. The lead edits the PRD.
- Routine check-ins about every 20 minutes of active work via non-blocking `dispatch`, led by `M1a: NN%` (inferred), then current slice, done SHAs, next, blockers. Each restates the task, its constraints and the last approved SHA.
- Every verdict names the SHA it reviewed. The worker's own review never counts as independent review.
- The worker never pushes, merges, edits PRDs or edits this brief except by appending under "Reports".

## Amendments

- **2026-10-08 A1 G1 joint plan (lead + worker agreed, at `c813183`; worker APPROVE-REVISIONS at `d229663`):**
  - Shape: a spike mode of the existing privileged lane executable; a supervising parent keeps the ledger and baselines; disposable workers own store sessions and tunnel descriptors; the parent holds no tunnel descriptor during detach tests. Measurement 6 extends the helper-kill fixture; measurement 7 uses an owned `feth` pair, never a physical interface. Reports carry fixed case ids, outcome enums, counts, timings, macOS build and confidence only.
  - DNS fixture answers UDP only (positive A/AAAA/SOA, NXDOMAIN with SOA, SERVFAIL, silence, TC=1). TCP is observed at SYN level on the owned utun and never answered; no userspace TCP stack, no reassembly.
  - Capture: lane-owned in-memory libpcap on each physical egress interface, `port 53`, nothing written to disk, per-case counts only. UDP matched on the per-run nonce in the question; a physical TCP SYN to port 53, pcap drops or an interface-set change make the case inconclusive. Replaces "without capturing unrelated traffic" with "unrelated packets are inspected in memory only and never stored or reported".
  - The no-leak claim is stated per API (`getaddrinfo`, `dscacheutil`, the multi-resolver API). `res_query` is a labelled bypass control, never evidence about those APIs.
  - Disruptive phases (measurement 1 offline, measurement 8 default-DNS windows) wait for a keypress and can be skipped (recorded as not run); the user confirms them at handoff.
  - Crash boundary: a manifest written before each mutation (`feth` names, store keys with value digests, route identities); a guarded cleanup mode removes only entries that still verify and reports the rest; recovery instructions printed before the first mutation. Automatic restoration after killing the whole process group is not promised.
  - Measurement 8: `OverridePrimary` not executed under the no-primary-change constraint; disqualification labelled inferred.
  - PRD wording for tunnel route purge changed to pending measurement 6 (`3f5e2bd`).

- **2026-10-08 A2 G3 revisions (lead + worker agreed; approved at `4514819`):**
  - Measurement 2: the unmatched physical control runs first and must be seen on a physical interface; a non-positive outcome with zero fixture receipts and zero matched physical count is inconclusive; a plain-DNS preflight asks the user to disable Private Relay, encrypted-DNS profiles and other VPN egress.
  - Measurement 3: the nested resolver gets the worse order so specificity and order oppose; a variant varies only `SupplementalMatchOrders`.
  - Baseline: the full resolver digest is kept; baseline interface identity is projected to default-route interfaces (capture coverage unchanged); 30 s post-offline settle. In any phase, owned residue (manifest entry not absent, a spike server address, owned utun token or nonce in `scutil --dns`) or a protected-field change is a hard failure with recovery; a foreign-only resolver difference emits a session-level `resolverBaselineChanged` and ends inconclusive with exit 69, keeping manifests; the retry/skip/stop prompt applies only at offline restoration.
  - Read-only tools run as allowlisted `posix_spawn` children with a 5 s bound in their own process group; `dscacheutil` is the direct desktop child.
  - Gates: G3 reviews at `67ec7fc` (REVISE 16), `4eacb8b` (REVISE 3), `4514819` (APPROVE: reviewer, auditor, `task gate` EXIT=0, 1291 tests).
  - Paused 2026-10-08 by the user before the root run. Deferred nits: `unchanged` after the settle deadline counts as restored; doc note that routed `serverUnreachable` should match `serverSilent`.

- **2026-10-15 A3 user-approved batching (lead + worker agreed on base `b748011`):**
  - User approved selectable measurement batches to permit VPN work between completed runs. An optional fixed-ID `--batches` selector chooses complete cases in canonical order; omitted selection retains the full matrix. Each failure case remains independently selectable with its required controls and retries intact.
  - Every invocation captures a fresh full baseline and retains the existing ownership, recovery, protected-state and foreign-resolver-drift checks. Connecting a VPN during a run invalidates measurements; VPN work is allowed only after the run exits and cleanup/restoration is verified. There is no checkpoint/resume mechanism.
  - Selection and case identities are reported explicitly. Partial runs do not complete M1a; all required measurement evidence must still be gathered. Offline/default-DNS prompts remain explicit for selected phases. Root runs and live network changes remain user-operated and have not been authorized by the batching request.
  - The prior ready build is superseded while batching is implemented. Independent review, audit, the lead's full gate and a named-commit rebuild are required before a new handoff. Batch timing is a conservative lookup-budget estimate, not measured runtime or a hard wall-clock bound.

- **2026-10-16 A4 user-approved launcher usability follow-up:**
  - The user requested that future approved runs require only administrator password input, not another `r` acknowledgement, and requested visible progress. Persisted in `docs/network-measurement-spike.md`.
  - Preflight remains mandatory. A caller acknowledgement is not a measurement of encrypted-DNS absence. Automatic acknowledgement is limited to explicitly selected, already-approved online-only batches; full/offline/default-DNS selections must not gain implicit consent.
  - Keep the old root-staged executables and manifest available for verification. Do not replace an executable in a registered/running helper or mutate working VPN/DNS configuration during preparation. A new candidate needs desktop regression evidence, independent review/audit, the full gate and a named-commit rebuild before retry.

## Reports

### 2026-10-20 route acknowledgement fix validated, detach retry ready

- Supersedes the 2026-10-17 readiness bullets below. Named validation of
  `410d04f` passed after that report was written.
- User-operated detach-only retry with the logged launcher: batch exit 70;
  `normalDetach` failed at `routeAdd`, POSIX errno 60, not forced. Per-case
  cleanup complete; independent overall verification exit 0 (manifest
  resources absent, baseline restored). No detach measurement.
- `7d36080`: routing socket opened with protocol 0 so the RTM_ADD echo is
  received; acknowledgement guards unchanged; desktop-only native route controls
  added. Independently reviewed and approved. Same commit serializes the
  launch-shim suite after a sampled TSan fork/Objective-C runtime lock deadlock.
- Gate on that tree: steps through `test` passed (1,306 / 154). A low-priority
  TSan attempt starved under host load (time limits, no sanitizer reports) and
  was stopped; normal-priority rerun passed `test:tsan` (14 / 1, then 1,292 /
  154), `app:build`, `app:verifier-controls`, `app:verify`. Spike self-test
  79 / 9 plus route controls; private scan passed. Named `privileged:self-test`
  and `privileged:network-spike:build` passed; strict signature verified.
- Next only: user-operated `--batches detach --online-preflight-confirmed`
  after fresh downtime and preflight. Do not rebuild lane products before it.
  No push or merge.

### 2026-10-17 partial root results and detach-only checkpoint

- This report supersedes historical pending-measurement/readiness statements
  below. The user-operated first root batch at `f5eba78`, macOS build `25G229`,
  measured item 5: `sameSessionReplacement` → `keyRemoved`;
  `otherSessionReplacement` → `keyPersisted` for primary and `writerClosed`.
  Entitlement-free root writes succeeded on this build. Same-session lifetime
  and the different-session ownership boundary are supported by these results.
- `normalDetach` failed in the parent with `LaneMessageError.truncated` before
  measurement. The actual cause is unknown; no item 6 result is established.
  Per-case cleanup passed and independent overall verification passed with
  `manifest-resources-absent-and-baseline-restored`. Items 1-4 and 6-8 remain
  unresolved; all 8 milestone boxes remain open and M1a is incomplete.
- New source commit `410d04f` contains the logged single-command launcher and
  bounded allowlisted worker diagnostics. Independent launcher review approved
  15 offline controls; independent static diagnostic review approved. Complete
  gate passed: 1,306 tests / 154 suites normally in 68.955 seconds; TSan phases
  14 tests / 1 suite in 1.242 seconds, then 1,292 tests / 154 suites in 114.920
  seconds. Existing intentional known issue and exclusions are unchanged;
  framework suite counts are not summed across phases.
- Public staged scan passed. The private scan initially hit its 20-second
  timeout and was terminated; the unchanged 120-second retry passed with
  6 patterns, 637 commits and 90 controls. Private logs, recovery nonces, runtime
  paths and network details remain untracked.
- Named `privileged:self-test` and `privileged:network-spike:build` are in
  progress, not claimed passing. The lead records results after notification
  and verifies frozen products/signature before root handoff. No push or merge.
- Next only: a user-operated `detach` retry using the new launcher with
  `--batches detach --online-preflight-confirmed` (Task equivalent:
  `task privileged:network-spike:run BATCHES=detach ONLINE_PREFLIGHT_CONFIRMED=1`),
  after named validation and explicit fresh prerequisites/downtime approval.
  No implicit repeat of store-lifetime or other batches. Private logs are
  retained and directly readable without console paste. Keep fresh baselines,
  guarded cleanup and independent overall verification; never interrupt the
  user's working VPN/DNS or start root automatically.

### 2026-10-16 close-session checkpoint, resume planned for 2026-10-17

- User requested session closure with all repository work committed. Validated
  harness candidate remains `f5eba7877abf5fa212d52c4961e2918c5d389061`; later
  commits are documentation receipts. Complete gate, named build/signature and
  private launcher activation reviews passed as recorded below.
- At this checkpoint no lane, Swift test or test-helper process was observed;
  no replacement-launcher retry log was found. No completed measurement result
  is recorded. The earlier stopped attempt's independent baseline verification
  passed. No test or VPN interruption is scheduled for overnight or next session.
- Resume in the existing PRD worktree, preserving the primary worktree on main.
  Read this brief, the PRD's latest dated checkpoint, the network-spike runbook
  and applicable machine-local instructions (the primary checkout's ignored
  `CLAUDE.local.md` if absent from the worktree). Recheck git state and actual
  artifacts before using the candidate; do not assume yesterday's live state.
- Private logs, nonce-bearing recovery records, exact product digests and the
  machine-specific launcher stay out of git. Scratch files/build products may
  disappear. If necessary, regenerate the private launcher from committed
  canonical commands and reverify its actual product hashes/signature, retaining
  password-only interaction, preflight, progress and final guarded verification.
- Next batch remains `store-lifetime,detach`, using
  `ONLINE_PREFLIGHT_CONFIRMED=1` only after a fresh approved downtime window and
  verified prerequisites. Keep the user's working VPN/DNS unchanged until then;
  after VPN work capture a fresh baseline, never reuse the historical snapshot.
  All milestone boxes remain open. No push/main merge or installed-app change.

### 2026-10-16 first root attempt stopped before cases

- User approved the first `store-lifetime,detach` batch after user-operated VPN
  disconnection, DNS-watcher pause and helper removal/app quit. The launcher
  authenticated in a real terminal, staged the existing validated test products
  and created the overall baseline manifest.
- The run remained at the plain-DNS confirmation prompt after repeated user
  input. No per-case recovery output or case result was emitted. Source ordering
  places mutation-bearing case work after that prompt and flushed recovery
  output. Process inspection showed the reader outside its terminal foreground
  group; the exact origin of that group mismatch is not yet established.
- User interrupted the attempt. The private log records batch/capture exits 130;
  subsequent process inspection found all observed launcher/lane processes gone.
  No mutation-bearing case is established as run and no measurement result is
  claimed. Later user-operated read-only overall verification passed:
  `manifest-resources-absent-and-baseline-restored`, verification/capture exits
  both 0. Staged files and manifests remain preserved.
- User needs VPN work; root measurements are paused. They may reconnect VPNs and
  restart their DNS watcher after that verified restoration. The lead will tell
  them when a validated replacement is ready; obtain a fresh downtime window
  and preflight before any new root batch. Do not rerun the old launcher or
  mark M1a complete.

### 2026-10-16 terminal/progress fixes validated, full gate blocked

- Explicit online-only preflight acknowledgement avoids redundant launcher
  input without waiving prerequisites or permitting full/offline/default-DNS
  consent. Interactive background-terminal input fails promptly. Progress uses
  fixed identifiers, drops stalled-pipe writes rather than blocking cleanup,
  and reports successful completion only after successful verification.
- Restored focused validation passed: 76 tests / 8 suites, selection/printer/
  named-Task controls and 8 native scenarios, including real terminal job
  control, acknowledged no-input behavior, full/closed pipes and exact event
  delivery on fresh blocking/nonblocking pipes. Negative mutations compiled
  and failed the intended regressions before restoration. Independent final
  code review and static security audit found no remaining findings.
- The lead's full gate passed source/privacy/security checks, debug/release and
  live-XPC builds, and 1,303 normal tests / 153 suites with the existing
  intentional AsyncGate known issue. ThreadSanitizer then stalled without an
  aggregate result; later app build/bundle checks did not run in this attempt.
  This gate is not green. The lead stopped only the owned gate task and
  confirmed its observed test processes exited; private log/stack are retained.
- A sampled existing fork-launch test was waiting in fork-atfork/corecrypto/
  ThreadSanitizer locks while concurrent UUID paths waited in sanitizer locks.
  This supports a runtime lock-order stall, not a proven complete ownership
  cycle. The implicated production launch code and tests were unchanged by
  this follow-up. Bounded isolated sanitized reproductions are permitted;
  production changes, skipped tests or disabled sanitizer coverage are not.
- A local checkpoint is not root-ready approval. Full gate resolution, remaining
  bundle controls, a named-commit rebuild/signature check and replacement
  launcher activation remain pending. The replacement stays disabled meanwhile.

### 2026-10-16 isolated sanitizer diagnostics, runner change approved

- Unchanged-source, sanitized exact sweeper reproduction passed 1 test; the
  isolated launch-shim suite passed 14 tests, including its two pre-existing
  disabled exit tests unchanged. A 120-second complementary attempt timed out
  without a result; that is inconclusive, not an assertion failure or proof of
  the original deadlock.
- The unchanged complementary run with a 300-second diagnostic bound passed
  1,289 tests in 158.812 seconds with the existing intentional known issue.
  A live sample around 70 seconds showed active sentinel scanning/instrumentation
  rather than the original fork-atfork wait. Owned-process checks found no
  leftovers. No production, assertion or sanitizer-exclusion changes were made.
- Original sanitized discovery contained 1,303 unique canonical IDs: 14 shim
  IDs plus 1,289 complementary IDs, with no duplicates, overlap, missing or
  extra IDs. Actual shim completion IDs matched its set; the complement used
  the exact namespaced selector and matched the expected aggregate. No xUnit
  file was produced despite the CLI option, so per-ID XML equality is not
  claimed. Framework suite counts are not summed across processes.
- User explicitly approved two sequential sanitized runner phases. The worker
  may update the existing `test:tsan` recipe and minimal regression controls,
  with one shared selector, both phases sanitized, fail-fast behavior and no
  new exclusions. This approval does not authorize new root measurements or
  VPN disruption. A fresh complete gate and named-build checks remain required.

### 2026-10-16 approved runner implemented, complete gate passed

- `test:tsan` now uses one exact namespaced selector for two sequential
  instrumented runs: the launch-shim filter, then its `--skip-build` complement.
  Engine-driver preparation and fail-fast behavior remain intact. CI still
  invokes the same Task target. No production code, existing assertions or
  disabled sanitizer traits were changed by the runner correction.
- Focused network-spike tests passed 77 tests / 8 suites. Actual valid-YAML
  recipe mutations removing sanitizer instrumentation, deleting the second
  phase and diverging its selector each failed the named source guard. The
  restored dry-render/named guard passed. Independent code review and static
  security audit found no remaining findings.
- The fresh complete gate passed EXIT=0. Normal: 1,304 tests / 153 suites in
  79.780 seconds. Sanitized phases: 14 tests / 1 suite in 2.274 seconds, then
  1,290 tests / 153 suites in 127.480 seconds. Do not sum framework suite counts
  across phases. The existing intentional AsyncGate known issue and two
  pre-existing sanitizer-disabled exit tests are unchanged. No sanitizer race
  report was emitted. Source/privacy/security checks, debug/release/live-XPC
  builds and the unsigned app build/bundle controls all passed.
- The historical diagnostic partition of 1,303 IDs predates the new recipe
  regression; it is not the final inventory count. The complete gate supersedes
  the earlier stopped attempt as validation evidence, without erasing that
  failure or implying immunity from future runtime stalls.
- Committed runner/final-validation candidate:
  `f5eba7877abf5fa212d52c4961e2918c5d389061`. Subsequent `privileged:self-test`
  and `privileged:network-spike:build` passed EXIT=0, including all 8 native
  scenarios, role refusals, CLI/printer controls and test-lane signing. Strict
  signature verification passed. Canonical printing for
  `BATCHES=store-lifetime,detach ONLINE_PREFLIGHT_CONFIRMED=1` selected exactly
  the three intended cases and retained the explicit acknowledgement flag.
- The private replacement launcher is bound to that source candidate and the
  exact three verified product digests. It checks prerequisites before/after
  password authentication, stages a new root-owned directory, runs only the
  acknowledged online batch, then independently verifies its new whole baseline.
  No extra `r` input is required. It does not compare the old resolver snapshot
  after user VPN work: that stopped attempt was already independently verified.
- Root measurements remain paused until the user chooses a fresh downtime
  window. Readiness notification is not permission to disconnect their VPN or
  start another root run automatically. No measurement-bearing case has yet
  completed; all M1a evidence requirements remain in force. Later documentation
  receipts do not supersede the named tested/built harness candidate.

### 2026-10-15 selectable batches, desktop validation complete

- Added 17 fixed-ID complete-case batches with canonical union and unchanged
  full-matrix default. Each invocation keeps a fresh baseline, all in-case
  controls/retries, guarded cleanup, recovery and foreign-drift exit 69.
  Selected-only phase prompts and explicit selection metadata prevent omitted
  cases being presented as measured or user-skipped.
- Named Task `BATCHES` is shell-quoted; omitted/empty Task values select the
  full matrix, while direct empty CLI selection is rejected before setup.
  The desktop plan role prints fixed-ID selection only and refuses root.
- Expanded real-printer controls caught a Bash 3.2 empty-array/nounset failure
  (EXIT=201). The corrected explicit empty/nonempty branch passed. Owned
  disposable printer layouts now have EXIT cleanup.
- Actual-site mutations replacing selected online dispatch and removing the
  offline prompt short-circuit each compiled successfully, then failed the
  named source regression (two issues and one issue respectively). Source was
  restored before final validation. Dependency guards retain per-case physical
  and positive controls and the atomic negative-cache sequence.
- Restored focused run passed EXIT=0: 73 tests / 8 suites plus desktop CLI,
  real default/selected printers and named-Task controls. Independent final
  code review and static security audit found no remaining findings.
- Lead full `task gate` passed EXIT=0: 1,300 tests / 153 suites normally and
  under ThreadSanitizer, each with the existing intentional AsyncGate known
  issue. Repository/privacy/security checks, debug/release/live-XPC builds,
  unsigned staging app build and bundle controls passed. Compiler warnings
  remain in existing source/test paths; no unrelated cleanup was performed.
- Committed as `0c7e95b0d5bba108666feab32554008c67a19933`. Subsequent
  `privileged:self-test` and `privileged:network-spike:build` passed EXIT=0;
  strict signature verification passed. The selected `store-lifetime,detach`
  staging/run/recovery commands printed successfully; none was executed.
- No root session, packet capture, live VPN/network mutation, installed-app or
  helper operation occurred. Root measurements remain pending. User paused on
  2026-10-15 and plans a fresh session on 2026-10-16. No unattended run or VPN
  interruption is authorized. Read the PRD's dated checkpoint, verify artifacts
  and recheck live prerequisites before an explicitly approved downtime window.
  Resume with the suggested `store-lifetime,detach` batch, preserving verified
  cleanup and fresh baselines between subsequent VPN work. No push/main merge.

### 2026-10-15 independent-review correction, desktop checks passed

- Independent review found a blocker in the initial preparation patch: its
  catch-all post-wait fallback could swallow a baseline observation failure
  and accept a subsequent unchanged or foreign-only classification. The initial
  green results below do not establish correctness of that superseded source.
- A new regression reproduced both masked-observation paths with four assertion
  failures, focused target EXIT=201. The corrected wait returns an explicit
  restored/settleExpired outcome; only genuine expiry invokes classification.
  Observation failures propagate without calling the classifier. Recovery and
  helper-kill cleanup still fail baseline verification on expiry. Owned residue,
  protected fields and unchanged-after-genuine-expiry rules are unchanged.
- Corrected focused target EXIT=0, 68 tests / 8 suites. The corrected full
  gate ran once and completed EXIT=0: 1295 tests / 153 suites in both normal
  and TSan runs, each with the deliberate never-opened AsyncGate known issue;
  unsigned staging app build and bundle controls passed. Corrected
  `privileged:self-test` and `privileged:network-spike:build` both completed
  EXIT=0, including desktop refusals/linkage and test-lane signing/strict
  verification. There is a benign redundant-try warning in the added genuine
  expiry test; no test or harness code was changed during or after this gate.
- The lead reported independent corrected-source re-review with no remaining
  correctness findings; that review did not execute tests. Lead commit and a
  named-commit rebuild/freeze remain required before root handoff.
- No root or live operations were performed; all original safety boundaries
  and the complete measurement matrix remain in force.

### 2026-10-15 non-root preparation, patch pending lead review

- Scope: uncommitted preparation patch on combined branch base `546ed52`.
  No root session, live measurement, packet capture, installed-app operation,
  helper lifecycle operation, credential/profile change or VPN/network mutation
  was performed. Production split routing and scoped DNS remain unimplemented.
- This report supersedes A2's historical deferred-nit note for the preparation
  patch; lead review/commit is still pending. Deferred-nit review: the
  post-deadline follow-up could already be unchanged,
  but the Boolean foreign-only check rejected it. The patch preserves the
  ownership/resolver-residue/protected-field guards and uses the existing
  three-way classification at offline restoration, retry and final restoration.
  Fresh unchanged state succeeds; protected changes still fail; foreign-only
  drift still reports inconclusive/exit 69. Two desktop regressions cover the
  post-deadline classification and unchanged-resolver guard cases.
- The routed `serverUnreachable` second endpoint is intentionally silent.
  Documentation now states its expected equivalence to routed `serverSilent`,
  without claiming transport unreachability; the route-withdrawn variant is
  unchanged. No matrix cases or evidence requirements were removed.
- Measured desktop results using the pinned host Task tool outside devbox:
  focused spike self-test EXIT=0 (67 tests / 8 suites); complete `task gate`
  EXIT=0 (1294 tests / 153 suites in both normal and TSan runs, each with the
  deliberate never-opened AsyncGate known issue); `privileged:self-test`
  EXIT=0 (lane/desktop fixture builds, role refusals and linkage controls);
  `privileged:network-spike:build` EXIT=0 (entitlement-free test-lane signing
  and strict signature verification). Toolchain: Swift 6.3.2, Xcode 26.5.
  The local private-content scan passed. No separate format/lint/dead-code/
  coverage targets exist.
- Staging mechanics checked: the printer needs the root lane, adjacent desktop
  gateway fixture and the unsigned Development app's OpenConnect runner for
  the helper-kill case. The existing runner verified strictly and was universal;
  no standalone app rebuild was needed. The required full gate rebuilt only
  the unsigned staging bundle, never the installed/provisioned app. Subsequent
  test-lane build completed without rebuilding the app.
- The staging/run/removal printer and synthetic-nonce cleanup/verify printers
  all returned EXIT=0; none of their printed privileged commands was executed.
  Private command output and gate logs stay untracked. The root checklist is
  in `docs/network-measurement-spike.md`; exact recovery nonces will exist only
  when the user runs the root lane.
- Handoff is not root-ready approval: lead review/commit and a named-commit
  rebuild remain; the user must schedule VPN downtime and satisfy the no-helper,
  unoccupied-reserved-identities and plain-DNS preconditions. Preparation did
  not check or change the live installed helper or working VPN. Online matrix
  remains complete; offline/default-DNS phases require explicit run/skip choices
  and skipped measurements remain unresolved. M1a root results remain pending.

## G4 results template (worker draft, 2026-10-08)


Status: G3 approved at 4514819; user paused before the root run. No measurement result is filled in.
Candidate: 4514819, F1-F3 revisions over 4eacb8b; R1/R2 separately at e4b44b6. Lead owns PRD edits.

### Run metadata and integrity

- Approved harness commit: 4514819cbf8bbbe39a47e991239fae801ff0f56c. Handoff app and lane builds passed; rebuild for the future root session using the PRD pick-up commands.
- macOS product version and reported build: [pending; preserve each record's macOSBuild]
- Full task gate: EXIT=0 at 4514819, 1291 tests / 153 suites, TSan/app/verifier passed; reviewer and auditor approved.
- User run exit and final baseline-restoration report: [pending]
- Offline/default-DNS phases run or skipped: [pending]
- Any capture invalidation, fixture rejection, deadline, failed positive control or preserved cleanup entry: [pending]
- Per-case and overall recovery/verification outcomes: [pending]

Keep the public write-up to fixed case/method/variant/outcome identifiers, counts, durations, OS metadata and confidence. Exclude runtime paths, recovery nonces, interface names, service names and process identities from the public report. Do not copy unrelated console diagnostics blindly.

### Evidence extraction

Select schemaVersion=1 NetworkSpikeRecord JSON lines for measurements; retain scope=session restoration events separately, without assigning a measurement or default-candidate case. Group by measurement, caseID, method and variant. Extract confidence, disposition, observation, macOSBuild, elapsedMilliseconds and resolverBaselineChanged. The flag records a foreign-resolver difference during the offline transition. Exit 69 does not establish full restoration. For every lookup retain lookup.outcome, lookup.fixtureReceiptCount and lookup.matchedPhysicalCount together with capture and fixture quality counters. Compare these with fixture.udpQueries and capture.matchedPhysicalUDPQueries; they must agree. A missing or invalid pairing is not evidence.

Capture fields: matchedPhysicalUDPQueries, controlPhysicalUDPQueries, otherPhysicalUDPQueries, physicalTCPSYNs, ownedTunnelTCPSYNs, droppedPackets, uninspectablePackets, interfaceSetChanged. Fixture fields: udpQueries, tcpSYNs, criticalFixtureRejects and every ignored reason.

Interpret system APIs separately: getaddrinfo, dscacheutil and multiResolver. bindBypass is a labelled res_query control, never evidence about system API routing. Control/other physical UDP packets cannot be called matched leaks. A positive matched count remains a reported packet fact even when other quality problems make the case inconclusive. A physical SYN is ambiguous and cannot prove a matched-query leak. Zero counts support only the observed valid window, not behavior after its deadline. Native failure outcomes alone never establish a public-DNS answer or query destination. A deadline is distinct from temporaryFailure and is inconclusive. No cache flush occurs.

### Measurement table to fill after the run

| Item | Cases and evidence | Result/confidence | Decision consequence |
| --- | --- | --- | --- |
| 1 | dnsOnlyOnline/dnsWithIPv4Online and offline counterparts; resolver presence, own fixture receipts/API outcome; routes/default/primary comparisons; final baseline | [pending] | Resolver decision: DNS alone versus DNS plus minimal IPv4. A required IPv4 entity must retain no Router/OverridePrimary. A route or primary change contradicts the proposed safe minimal entity and requires revision before M1b. Offline skips leave that part unresolved. |
| 2 | serverPositive seed/control; silent, failure, negative, unreachable and TC per API; physicalControl prerequisite, primary/repeatCached/withoutServerRoute records; paired outcomes/receipts/matched counts and quality; separate owned SYN observation | [pending] | Acceptance example 6, failure mode 2 and scoped-DNS milestone: valid matched physical UDP contradicts the no-physical-query claim for that API. Failed receipt controls or deadlines cannot establish the guarantee. SERVFAIL/NXDOMAIN/native failure labels are interpreted using each adapter's reachable set. TCP evidence is SYN-only. |
| 3 | implicitSearch/emptySearch scutil reduction and short lookup; dnsInterfaceScope omitted/present; nestedDomains first/second receipt+answer; nested resolver worse order than base; equalDomainOrder primary/reversed with only SupplementalMatchOrders changing | [pending] | Default policy has no search domains. Run 1 (2026-11-19, build 26B131) showed both omitted and explicit empty SearchDomains leave the match domain in the search list, so an explicit empty array does not prevent it; the decision is reopened for M3. InterfaceName behavior informs whether to omit it. Nested specificity and match-order tie behavior affect Profile overlap and exact Resolver members. |
| 4 | cachedNegative seed, repeatCached and moreSpecific for the same name; negative receipt seed, receipt-free repeat, outcome and subsequent positive fixture receipt; disposition | [pending] | Resolver installation/cache contract: a confirmed cached negative that survives installation requires explicit handling or a documented limitation. A positive result after installation confirms replacement only when the seed/repeat actually proved caching. Failure to establish the cached seed is inconclusive. This tests a controlled parent resolver followed by a more-specific entry, not every source of public cached negatives. |
| 5 | entitlement-free signature precondition; sameSessionReplacement and otherSessionReplacement keyRemoved/keyPersisted; creator close and writerClosed variant; cleanup verification | [pending] | Resolver seam and temporary-store lifetime: same-session persistence after close would contradict relying on temporary SetValue and require remove/add or explicit removal. Different-session control tests the documented ownership transfer boundary. Root success without entitlements answers the spike's privilege question on this build only. |
| 6 | normalDetach and helperKill with ipv4Host/ipv4Network/ipv6Host/ipv6Network; exact route-state observation and restored baseline; actual attested helper/runner departure | [pending] | Tunnel route ownership is deliberately pending measurement 6. Purged routes support live-only ownership after descriptor release. Remaining owned routes contradict it and require journal/recovery changes. Changed/unavailable observations are inconclusive. Do not generalize an observed detach to an unreleased descriptor. |
| 7 | equalLANPrefix addressAssigned/addressRejected; connected route beforeRemoval/afterRemoval; global and scoped selection variants; exact own-delete acknowledgement; final baseline | [pending] | Local network precedence and reconcile behavior during a roam. If the connected route does not return after own removal, automatic restore assumptions need amendment. A rejected address leaves route-selection interpretation inconclusive. Never infer ownership of a remaining foreign connected route. |
| 8 | emptyMatchDefault and unmatchedDefault, per API; resolver publication, paired receipt/answer/control traffic; primary/default invariants throughout windows; skipped records; OverridePrimary inferred exclusion | [pending] | Future PRD #5 default-DNS choice. Fixture receipts with matching answers and stable primary/default routes support a candidate on this build. A cached failure or missing receipt does not disqualify it by itself. Any primary/default change contradicts the candidate constraint. OverridePrimary remains inferred, not measured. |

### Proposed amendments, after evidence

For each confirmed contradiction: name the existing decision-table row, quote its current choice briefly, propose the precise replacement and its evidence window/API/build. Separate unresolved or skipped measurements from confirmed contradictions. Do not freeze M1b contracts while a required result is unresolved. The worker proposes; the lead applies PRD decision/external-fact/progress edits.

### Revision integrity notes

The embedded-dot label comparison issue is fixed at 4eacb8b with a synthetic regression. Measurement 2 requires a visible unmatched physical UDP control before interpretation; absent receipts plus absent matched packets remain inconclusive even if the control passed. Private Relay/encrypted DNS and excluded VPN egress are outside this capture's claim. Detach must verify interface absence. Targeted question/transport rejection invalidates zero-receipt reasoning. After a foreign resolver difference, remaining records are flagged; the full original resolver baseline must return for exit 0. If only the foreign difference persists, exit 69 retains manifests and does not satisfy the full restoration acceptance condition.


F1-F3 integrity additions: the routed unreachable second endpoint has a silent fixture dispatched by the same tunnel reader, so arrivals count without a response. Foreign-only classification rejects any spike server address, owned tunnel token, changed manifest state or nonce resolver. Final foreign-only classification is phase-independent, including online-only runs; unresolved foreign drift exits 69 and retains manifests.
