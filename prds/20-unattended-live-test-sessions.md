# PRD #20: One-Command Unattended Live Test Sessions

> **Umbrella: unattended live test sessions (#21).** Two PRDs, in order:
> 1. **PRD #19:** local fixture gateways the live app can connect to, their one-time setup, `zeovpn profile show` and `zeovpn quit`.
> 2. **PRD #20 (this one):** a session broker, a one-command runner and unattended checks. Blocked by PRD #19.

- **Issue:** [#20](https://github.com/vtmocanu/zeo-vpn-bar/issues/20)
- **Priority:** Medium
- **Status:** Draft. Not started.
- **Depends on:**
  - PRD #19 (not started): fixture gateways, their setup and `zeovpn quit`.
  - PRD #17 (done; its re-approval measurement is pending and is recorded by this PRD's first run).
  - PRD #14 (done).
  - PRD #4 (in progress) adds the route-slice and network-measurement lanes. The runner works without them and runs them when the reviewed build includes them.

## Problem

Every combined live session today is a hand-run script that stops to ask the person to:
- remove, quit and install the helper in the app;
- confirm what the window shows;
- re-enter the password for every root step that outlasts the cached sudo ticket.

The 2026-12-02 sessions ran three scripts with about ten operator prompts each, and needed the person at the keyboard for 30 to 60 minutes.

The project decision (2026-12-02) is that a future session needs only this from the person:
- stop their own VPN and DNS scripts;
- run one command;
- type the sudo password once.

Passwordless sudo was declined: the lane runs binaries built from a user-writable tree, so a standing sudoers rule would give root to any process running as the user. Real gateways that need a phone push stay rare, manual and optional.

PRD #17 (`zeovpn helper install|remove`), PRD #14 (`zeovpn profile add`) and PRD #19 (fixture gateways and `zeovpn quit`) provide every step as a command. What is missing is a root entry that lasts the whole session from one password, and a runner that puts the steps in order, checks the results and reports.

## Outcome

`Scripts/run-live-session` runs one combined live session against a reviewed commit, as the desktop user. It asks for the sudo password once. The one exception: when macOS needs helper approval in System Settings, it asks for that click, at most once per session (see example 2). Otherwise, it:
1. stages and runs the root lanes the build includes;
2. installs the reviewed live app and launches it;
3. installs the helper through `zeovpn`;
4. runs the unattended checks against PRD #19's fixture gateways;
5. leaves the helper installed;
6. writes one private evidence folder and prints one summary.

Lane invocations that still need a person are skipped by design: each is reported as SKIPPED with its reason (see "Lane invocations"), and a skip by design never changes the exit status.

Acceptance examples:

1. **One sudo password, no further input (apart from a System Settings approval click when macOS asks).** On a machine where PRD #19's setup has run, the person stops their VPN and DNS scripts and runs `Scripts/run-live-session --sha <reviewed SHA> --run <name>`. They type the sudo password once and touch nothing else. The runner prints one summary and exits 0:
   - every root lane PASS;
   - helper install exit 0 with no click;
   - every fixture check PASS.

   The evidence folder (mode 0700) holds every command's exit status, `--json` output and snapshots, and no secret. The helper is still installed and ready afterwards.
2. **A stop that needs a person is one clear message.** When `zeovpn helper install --no-wait` exits 4, the runner prints "Approve Zeo VPN Bar in System Settings" once and waits up to 15 minutes. If approval comes, it continues by itself. If not, it ends with a PARTIAL summary and exit 3.
3. **Root safety stops are final.** If a root lane exits 69 (unrestored state), the runner runs no app step. It keeps the staged binaries, prints the lane's recovery output and the evidence path, and exits 9.

## Out of scope

- The fixture gateways, their setup and `zeovpn quit` (PRD #19).
- Answering in-app prompts by UI automation (Decision Log).
- Passwordless sudo, sudoers changes, and LaunchDaemons for the runner or broker.
- Quiescing third-party VPN agents or DNS proxies. The person's own pre-session scripts do it; the runner checks the result and fails closed.
- Building and signing the app. The runner consumes `task app:build-live` and `task app:verify-live` output for the reviewed SHA.
- Removing the helper at the end of the session (Decision Log).
- Real-gateway checks as part of a green session. An opt-in manual step is included, and it never affects exit 0.

## Building blocks (research)

Verified at `aea2bb4` unless marked otherwise.

- **Helper commands (PRD #17).**
  - `CLIExit` is in `Sources/ZeoVPNCLI/Command.swift:18-48`; helper results map in `Command.exit(for:)` (`Command.swift:440-448`):
    - 0: ready or removed;
    - 2: failed;
    - 3: lease records left, helper paused;
    - 4: approval required, after `--no-wait`, or a timeout whose last fresh state is `approvalRequired`;
    - 5: refused;
    - 75: other timeouts, or the app quit.
  - `--timeout` defaults to 300 s, with a 3600 s ceiling (`Command.swift:121-128`).
  - `remove` is refused while any profile has an attempt (`profilesBlockingHelperRemoval`, `Sources/ZeoVPNBar/Model/AppModel+Helper.swift:156`).
  - Whether macOS keeps the approval across a removal or a rebuild is not yet measured (PRD #17's pending live check).
- **Lane roles** (`Tests/PrivilegedLane/main.swift:16-36` on the PRD #4 branch, `16-26` on main): `--root-cases`, `--live` and the desktop roles on main; `--network-spike`, `--network-spike-verify`, `--network-spike-cleanup` and `--route-slice-cases` added by PRD #4. Only `--live` reads `/dev/tty` (`LiveTerminal.swift`), by search.
- **Prior session scripts (local, not in the repository).** Their patterns are reused; their content is not:
  - root-owned staging under `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/bin.XXXXXX` with mode 0555 binaries and digest checks before running (also printed by `Scripts/print-privileged-lane-command.sh`);
  - `/usr/bin/script`-logged `sudo` lane runs;
  - an interception preflight plus a per-run window check;
  - independent verification after each lane;
  - bounded operator prompts and per-child watchdogs;
  - a secret-pattern scan of the evidence.
- **Re-prompting.** The prior scripts and `Scripts/run-network-measurement-spike.py` (on the PRD #4 branch) use one `sudo -v` and then individual `sudo` commands, which re-prompts once a step outlasts the cached ticket.
- **Lane exit statuses** used by the prior combined session: 0 pass, 75 inconclusive, 69 blocked or unrestored, 70 failure. To confirm against each lane's documentation when M1 wires them.
- **The root lanes refuse a registered helper**, so the helper is removed before the root phase and installed after it.
- **The Keychain blocks a locked screen.** The fixture profiles' saved password is readable only while the screen is unlocked (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `Sources/CredentialStore/SystemKeychainBackend.swift:59`). The runner keeps the display awake.

## What the one sudo trusts

The single `sudo` trusts the reviewed build tree as it is at that moment: the same trust as today's manual sessions, where the person runs root commands on binaries built in a user-writable tree. Nothing in this PRD makes a bad build safe.

- **Before the password.** The runner checks that HEAD is the reviewed SHA and the worktree is clean. It writes a manifest from the build products for that SHA: the path, size and SHA-256 of the broker, every lane binary and their runtime dependencies (the gateway fixture binary the lanes start, and the runner helper they stage). It shows the manifest's own digest and the SHA, and asks for the password only after that.
- **The sudo.** It starts the broker from the build tree, as root: `sudo <absolute broker path>` with no other argument. The manifest is the first framed message on the broker's standard input (below).
- **Staging.** The broker's first act is to copy itself, every manifest entry and the manifest into a fresh root-owned staging directory (as today: `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/bin.XXXXXX`, files 0555, directory 0755). It checks each copy against the manifest, then re-executes its own staged copy. From then on nothing runs from the build tree.
- **What the digests prove:** copy integrity only. A same-user process that changes the build tree, or the staging source, after the copy cannot change what root runs.
- **What they do not prove:** that the build matches the reviewed source, or that the source is safe. Those rest on the review, on HEAD being the reviewed SHA in a clean tree, and on the person running the session on their own machine.
- **Accepted exposure (user decision, 2026-12-02).** The first root execution is the broker binary in the checkout's build tree. A same-user process that tampers with the build, the manifest or the runner before the password is typed is not stopped; root then runs what it planted. This is the same exposure as today's manual sessions, and it was accepted explicitly. A pre-installed trusted launcher (root-owned, installed once, checking artifacts before running them) was rejected as low gain: everything it could check is produced by the same user, so it could not tell a good build from a planted one. This exposure is also why passwordless sudo was declined: with a password, it exists only at the moment the person chooses to start a session.

### Launch environment and descriptors

- **Environment.** The broker relies on nothing from its environment. sudo's `env_reset` (on by default) leaves a minimal environment; the broker then sets its own (`PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LC_ALL=C`, umask 022 for staging), uses absolute paths for every tool, and passes each lane a fixed environment it builds.
- **Descriptors.** sudo closes every descriptor above standard error before running the command (its `closefrom` default is 3), so a private pipe cannot simply be inherited on a higher descriptor. So the broker's standard input and standard output are the pipe pair: the runner starts `sudo` with stdin and stdout connected to two pipes it created, and stderr to a third that it logs. sudo reads the password from the terminal (`/dev/tty`), not from standard input. The first stdin message is the manifest (at most 64 KiB), then commands. The broker closes any other inherited descriptor at start.
- **Verified on macOS in M1, before the design is relied on** (each recorded with the macOS and sudo versions):
  - the `closefrom` default, and that `env_reset` is on;
  - whether `secure_path` is set;
  - that sudo reads the password from `/dev/tty` with stdin and stdout on pipes;
  - with `use_pty` (the default in recent sudo), that piped stdin and stdout pass through unchanged and EOF reaches the broker;
  - the timestamp behaviour: the `timestamp_type` default (per terminal or global), the timeout, and that `sudo -k` right after the launch leaves no ticket that another process, in this terminal or another, can use without a password.

## Lane invocations

Run unattended by the broker, in this order, when the reviewed build includes them:

| Invocation | Source | Unattended | Needs filter-free | Notes |
|---|---|---|---|---|
| `ZeoVPNPrivilegedLane --root-cases` | main | Yes, to confirm in M1: no terminal read found by search; the printed command only asks that other VPN clients be disconnected | No, to confirm in M1: route, interface and process cases, no DNS or packet observation found by search | Needs the helper unregistered |
| `ZeoVPNPrivilegedLane --route-slice-cases` (route-slice build) | PRD #4 | Yes: ran with no prompts under `script(1)` on 2026-12-02 | No, to confirm in M1 (route and interface state) | Needs the helper unregistered |
| `ZeoVPNPrivilegedLane --network-spike --batches <online batches> --online-preflight-confirmed`, then `--network-spike-verify <id>` | PRD #4 | Yes for the online batches: ran with no prompts on 2026-12-02. `--online-preflight-confirmed` is passed only after the runner's preflight. To confirm in M1: the lane does not require a terminal when its parent is the broker | Per batch, fixed in M1: a batch whose DNS or packet results have path-specific positive controls runs and is graded under them; any other batch that observes DNS or packets needs filter-free | The verify step must pass before the next lane |

Skipped and recorded with their reason:

| Invocation | Reason |
|---|---|
| Network-spike offline batches (`offline-publication`, `empty-default`, `unmatched-default`) | The person turns physical networking off and on, and answers each candidate |
| `ZeoVPNPrivilegedLane --live <config> A|B|AB` | Real gateways with real credentials through `/dev/tty` (`Tests/PrivilegedLane/LiveTerminal.swift`); covered only by the manual real-gateway step |
| The accessibility lane (`Scripts/print-accessibility-lane-command.sh`) | Needs an Accessibility grant and visual inspection |

Desktop-user roles (`--self-test`, `--route-stability-probe`) need no root. The runner may run them as the user; they are not broker steps.

**Broker allowlist.** The broker compiles in the exact argument lists it may run: `--root-cases`; `--route-slice-cases`; and `--network-spike --batches <list> --online-preflight-confirmed` only for batches in a compiled-in set of online batches (today's online set, kept in step with the lane's own `ONLINE` list by a test), plus `--network-spike-verify <id>` with the id read from that run's output. The manifest only says which of these the build includes. A batch or role outside the allowlist cannot be requested, and an offline batch is refused even if the manifest names it.

**Skips by design.** The skipped invocations above are reported as SKIPPED (by design) with their reason. They never make a session PARTIAL. A lane that the build should include but could not run (missing from the manifest unexpectedly, or refused by its own preflight) is not a skip by design: it is PARTIAL or FAIL.

## Modules and seams

- **Session broker (`ZeoVPNSessionBroker`, a new debug executable in the privileged lane package).**
  - The runner's only root entry, started once with `sudo`. The runner then runs `sudo -k` at once, so no cached sudo ticket remains while user-level code runs. Staging and digests are as described in "What the one sudo trusts".
  - **Authority: an inherited private pipe only.** The broker reads commands on its standard input and answers on its standard output, two pipes the runner created and connected when it started `sudo` (see "Launch environment and descriptors"). It opens no listener, accepts no reconnect, and exits when its standard input closes.
    - A same-UID check or a 0700 socket is not enough. The threat is another process running as the same user, which passes both checks, and a socket path can be reached by anyone holding that UID for the whole session. An inherited descriptor exists only in the runner's process.
    - The pipe holder can still be subverted (a same-user process that can inject into the runner gets the pipe). So the pipe grants only the next approved step, never a choice of steps.
  - **A fixed itinerary, enforced by the broker.** At staging it builds the session's ordered root steps from the manifest and the allowlist:
    1. the quiescence check (see the runner's preflight), then the root-lane baseline R, taken with the helper unregistered and the app quit;
    2. each included lane in the table's order, with its verify step;
    3. a post-lane snapshot, compared with R;
    4. a wait point, during which the runner installs the app and the helper;
    5. the quiescence check again, then the app baseline F, taken with the helper installed and ready and no profile connected;
    6. a wait point, during which the runner runs the fixture checks (omitted when the manifest's phases are `root,helper`);
    7. the quiescence check again, and the final snapshot, compared with F;
    8. verified cleanup and unstage.

    Commands are newline-framed lines of at most 256 bytes: `next <step-token>` and `abort`. A `next` runs only if its token names the next step in the itinerary. A step never runs twice, steps cannot be reordered or skipped, and no command carries a path, argument or lane option. `abort` moves straight to cleanup. Anything else (an unknown token, the wrong step, an oversize line, a second command while one runs) is treated as `abort`.
  - **Running a step.** The broker re-verifies each staged copy against the manifest before running it, and runs it with a fixed argument list it builds itself. Each lane gets:
    - a fixed root-owned working directory (a `work` directory in staging, mode 0700);
    - standard input from `/dev/null`;
    - standard output and error on broker-owned pipes, never the broker's own standard input or output;
    - every other descriptor closed (`posix_spawn` file actions with `POSIX_SPAWN_CLOEXEC_DEFAULT`), and its own process group.

    The broker relays the lane's output to the runner, at most 64 MiB per lane.
  - **EOF, timeout or overflow.** On pipe EOF, a step deadline, the 8-hour session lifetime or output past 64 MiB, the broker:
    1. cancels the running lane (SIGINT, a 30 s grace for the lane's own cleanup, then SIGTERM and SIGKILL), and reaps it and its process group;
    2. verifies restoration independently: the lane's own verify role where it has one (`--network-spike-verify`), then a snapshot compared with the baseline that applies to the phase (R during the root phase, F during the app phase).
  - **Unstaging happens only after verified cleanup.** The broker keeps a recovery bundle, and does not unstage, when a lane exits 69, when restoration is unknown or fails, or when cleanup itself fails. The bundle is the staged binaries, the lane logs, recovery manifests and a root-owned note naming the commands to run. Its path is printed to the pipe when the runner is still there, and always written to a fixed root-owned file in the staging parent directory.
- **Cleanup baselines.** Each comparison is against the baseline for its phase.
  - **R, root lanes.** Helper unregistered, app quit. A lane passes verification only when routes, utun interfaces, resolver state and the helper's service state all match R.
  - **F, app checks.** Taken after the helper is installed and ready. The intended installed-and-ready helper is part of F, not a difference. The final snapshot must show, against F:
    - no route to either fixture network (192.0.2.0/24, 198.51.100.0/24) and no other added route;
    - no extra utun;
    - resolver state unchanged;
    - the helper still installed and ready with zero leases in its journal;
    - `status --json` with no cleanup owed on any profile.
- **Runner (`Scripts/run-live-session`, user level, Python 3 standard library).** It follows `run-network-measurement-spike.py`'s private run directory and recorder.
  - **Arguments:** `--sha`, `--run`, optional `--real-gateways`, and optional `--phases root,helper|all` (default `all`). `--phases root,helper` runs preflight, the root lanes, the app install, the helper install, baseline F, the final snapshot against F and cleanup, with no fixture phase. It needs only PRD #19's `zeovpn quit`, and it is how M1 is accepted. The chosen phases go into the manifest, so the broker builds its itinerary without the fixture wait point.
  - **Refusals:** it refuses root and needs a foreground terminal for the one password.
  - **Preflight, failing closed:**
    - HEAD and the build products' digests match the SHA;
    - no `openconnect` or `openvpn` process;
    - no foreign utun with routes beyond the baseline;
    - **no third-party traffic interception, by an independent quiescence check** (the broker's first itinerary step, repeated before baseline F and with the final snapshot). It fails closed if anything below is present or cannot be read:
      - no network extension is activated or enabled other than the system's own and an allowlisted firewall filter (below): `systemextensionsctl list`, parsed for extensions in an active or enabled state;
      - no DNS proxy, transparent proxy or app proxy configuration is enabled, and no content filter except an allowlisted one: read as root from the Network Extension configuration store (the exact reader, the configuration plist or a system tool, is confirmed in M1);
      - no known VPN-agent or filter-agent process is running, apart from the allowlisted filter's own: a generic list of process-name patterns in the repository, plus machine-specific ones from an optional private file outside the repository, read as data, never executed.
      - **The allowlisted firewall filter, the one narrow exception.**
        - Each entry in the private local file (data only) gives an exact bundle ID and the exact signing team ID. An active configuration matches only when both match, and only when it is classified as a content filter.
        - Every DNS proxy, transparent proxy and app proxy configuration blocks the run, even from the same vendor or team. So does any configuration that cannot be read or classified.
        - When a matching filter is active, the run summary records its bundle ID, team ID and a fingerprint of its configuration (the classified configuration's settings, hashed). The fingerprint is taken at each quiescence step and at every lane boundary. Any change during the run makes every result observed since the previous fingerprint inconclusive. The evidence is scoped to these sampled boundaries: matching fingerprints can miss a change between checks, and the fingerprint does not cover the filter's private rules.
        - With the filter active, DNS and packet observations (in the lanes and in the fixture checks) are graded only when the lane's path-specific positive controls passed under the same filter fingerprint. A failed control makes the results on that path inconclusive.
        - The checks that need a filter-free environment are listed in the lane table's "Needs filter-free" column. When a filter is present they are skipped by design: recorded with the filter's identity, without affecting the exit status.

      The log-based look for an intercepted flow stays as supporting evidence only. Its reader is checked first with a `logger` marker carrying a fresh nonce, but a visible marker only proves the reader works, not that it would see a third-party flow, so an empty log never makes a session clean on its own;
    - free disk space;
    - an unlocked screen, then `caffeinate -d -i` for the session.
  - **Order:**
    1. If the app runs: `zeovpn helper remove --json` (exit 5 means a profile has an attempt: stop and report), then `zeovpn quit`.
    2. Start the broker (the one password), then step it through the baseline snapshot and each lane in the itinerary, with a safety stop on 69.
    3. Install the reviewed app, verify its signature, launch it, and wait for `zeovpn status`.
    4. Run `zeovpn helper install --no-wait --json`. On exit 4, print the single approval message and run `zeovpn helper install --timeout 900`. This also records PRD #17's re-approval measurement.
    5. Step the broker to baseline F.
    6. Fixture phase (skipped with `--phases root,helper`). Read PRD #19's state file (two profile IDs; at most 4 KiB, strict keys; a missing or invalid file stops the phase as FAIL). Start PRD #19's fixture. Revalidate both fixture profiles before any connect: `zeovpn profile show --json` for each recorded ID must match the approved slot settings exactly (name, protocol, the IPv4 loopback address and the slot's port, `fixture-user`, and only the pin the fixture just reported). A mismatch or a missing profile stops the check phase as FAIL with the differences named; the runner never connects a profile it has not just verified.
    7. Run the unattended checks.
    8. Stop the fixture.
    9. Step the broker to the final snapshot (compared with F).
    10. Step it to verified cleanup and unstage; it then exits.

    The helper stays installed.
  - **Watchdogs:** every child has one from launch, and every external call is recorded with its exit status.
  - **Before the summary:** the evidence folder is scanned for secret-like patterns.
  - **Exits:** 0 when every item that runs is PASS (skips by design are listed and do not count); 1 any FAIL; 3 PARTIAL (an inconclusive item, a lane that should have run but could not, or an unanswered approval); 9 stopped by preflight or a root-lane safety stop.
  - **Bounds on untrusted input:**
    - `zeovpn --json` output: at most 1 MiB per command;
    - the broker pipe: line-framed, at most 64 MiB per lane;
    - PRD #19's state file: at most 4 KiB, strict keys;
    - fixture readiness lines: fixed JSON, at most 1 KiB each.
- **Unattended checks** (all through `zeovpn`, against the fixture profiles):
  - **A:** `connect --json` exits 0 with no input, and `status --json` shows connected. `disconnect` exits 0, with no utun or route left (snapshot diff).
  - **B needs input:** connect waits, `status` shows `waitingForChallenge` and the needs-input notice is on stderr. `zeovpn disconnect` cancels it, and connect exits 2 with `userCancelled`.
  - **Two at once:** A connected while B waits; both end clean.
  - **Quit while waiting:** B connecting and `logs --follow` running, then `zeovpn quit`. Connect exits 75 and follow exits 0. After relaunch, B is disconnected with no cleanup owed and no utun left.
  - **Leases:** `status --json` shows no cleanup owed at the end, and the broker's final snapshot matches F.
- **Real-gateway step (`--real-gateways`, manual).** After the unattended checks, the runner lists the person's own real-gateway profiles by ID from a private file outside the repository. It runs each connect with bounded prompts ("approve the push on your phone") and records exit statuses only. It never affects exit 0.

## Testing decisions

- Broker:
  - itinerary tests: only the next step's token runs; replaying, reordering, skipping and unknown tokens all abort into cleanup; a second command while a step runs aborts; oversize lines abort;
  - EOF, step deadline, lifetime (injected clock) and output overflow each cancel and reap a stub lane (one that ignores SIGINT included), run verification, and unstage only when verification passes;
  - a stub lane exiting 69, or a failed verification, keeps the recovery bundle and the note;
  - staging: a manifest mismatch refuses before anything runs; a staged file swapped after staging is refused at re-verification; the broker re-executes from staging and never runs from the source path;
  - it opens no listener (checked by its file descriptors in the self-test role);
  - the allowlist: a role, batch or argument outside the compiled-in lists, and an offline batch named in the manifest, are refused before anything runs; a test keeps the compiled-in online set equal to the lane's `ONLINE` list;
  - descriptors and environment: the manifest and commands arrive on stdin and output leaves on stdout; any other inherited descriptor is closed at start; the lane sees only the broker's fixed environment;
  - lane isolation: a stub lane that reads its standard input gets EOF at once (it is `/dev/null`) and cannot read or write the broker's command pipe on any descriptor; it runs in the fixed working directory; its output arrives only through the broker's relay;
  - a self-test role for its guards, as the lanes have.

  Its root behaviour is exercised in the first live run.
- Runner: unit tests with stub `zeovpn`, broker, fixture and lane executables (fake binaries that print recorded output) cover:
  - the order;
  - each stop condition (preflight, a dirty worktree or a wrong HEAD, lane exit 69, helper remove 5, install 4 then timeout);
  - the manifest written from the reviewed SHA's products and shown before the password;
  - each skipped lane recorded with its reason, and skips by design leaving exit 0;
  - a lane the build should include but could not run giving PARTIAL;
  - fixture revalidation: a recorded profile whose endpoint, username or pin differs from the slot or from the fixture's current pin stops the check phase with no connect;
  - quiescence: an active or enabled third-party system extension, an enabled filter or proxy configuration, a matching agent process, or an unreadable state each stop the session;
  - the filter allowlist:
    - an allowlisted content filter (bundle ID and team ID both match) passes and is recorded in the summary with its fingerprint;
    - a DNS, transparent or app proxy from the same vendor and team blocks;
    - a matching bundle ID with a different team ID blocks;
    - an unclassifiable configuration blocks;
    - a fingerprint change between two lane boundaries makes the results since the previous fingerprint inconclusive;
    - with the filter active, a failed path-specific control makes that path's results inconclusive, and a filter-free-only check is recorded as skipped by design with exit 0 unaffected;
  - the marker is visible but the flow observer is blind (stub log reader that shows the marker and never a flow) while a filter extension is active: the session still stops, because the quiescence check decides, not the empty log;
  - a blind log reader (the marker never found) records the supporting evidence as inconclusive without making the session clean;
  - baselines: a lane that leaves a difference against R fails verification; the installed helper is not a difference against F; a leftover fixture route, utun, resolver change or owed cleanup against F fails;
  - each check's pass and fail;
  - the summary and exit mapping;
  - the secret scan;
  - strict parsing of the state file and of zeovpn output.

  `task gate` runs them.
- Live: the first real run is the acceptance, recorded in the session's acceptance issue with its summary and exit status, including the re-approval measurement.

## Milestones

### M1: The broker and the runner's root and helper phases

Blocked by: PRD #19 M2 (`zeovpn quit`).

The broker and its tests. In the runner: preflight, staging with digests, the one-password start and `sudo -k`, lanes in order with the safety stop, snapshots, the helper remove and install steps, the evidence folder, the summary and the exit mapping. Also the stub tests for these.

Acceptance:
- Against stubs: the order, every stop condition and the exit mapping (tested).
- The two "to confirm" items in the lane table are settled and the table updated, and the Network Extension configuration reader for the quiescence check is confirmed on macOS.
- The sudo behaviour in "Launch environment and descriptors" is verified on macOS and recorded; if any point differs, the launch design is revised before the broker is relied on.
- Live: one `--phases root,helper` run (the available root lanes, the app install, helper remove and install, baseline F and the final comparison), with one password typed and no other input when approval persists, recorded. When macOS asks for approval, it is asked exactly once. Skipped lanes appear in the summary with their reasons.
- `task gate` passes.

### M2: Unattended checks and the one-command session

Blocked by: M1, and PRD #19 M1 (fixture gateways, their setup and `zeovpn profile show`).

The fixture phase (state file read, fixture start, profile revalidation), the unattended checks wired into the runner, the optional real-gateway step, `docs/verification.md` (how to run a session, what it needs from the person, the evidence layout) and the stub tests for the check phase.

Acceptance:
- Acceptance examples 1, 2 and 3 pass live and are recorded.
- `task gate` passes.

## Decision Log

| Decision | Reason | Rejected |
|---|---|---|
| One root broker with a closed command set, started by one `sudo`, then `sudo -k` (user decision, 2026-12-02) | Root lasts the whole session from one password, but only for named steps on digest-verified staged binaries, and no reusable sudo ticket exists while user-level code runs | Passwordless sudo (declined: standing root for any same-user process); one `sudo -v` plus a keep-alive loop (a cached ticket for the whole session that any process on the terminal can use for any command); running the whole runner as root (GUI launch, the app's same-user control socket and the Keychain would need privilege dropping, and far more code runs as root) |
| Accepted exposure: the first root execution is the broker in the checkout's build tree, so tampering before the password is not stopped (user decision, 2026-12-02) | Same exposure as today's manual sessions, and it exists only when the person starts a session | A pre-installed trusted launcher (low gain: it could only check artifacts produced by the same user); passwordless sudo |
| The broker's stdin and stdout are the private pipe pair | sudo closes descriptors above standard error by default, so a pipe on a higher descriptor would not survive; stdio does, and the password still comes from `/dev/tty` | Passing a descriptor number (closed by sudo); asking sudo to keep descriptors (`-C`, which needs a sudoers change) |
| An explicit compiled-in allowlist of unattended lane invocations | The manifest comes from the user-writable tree; what root may run must not | Trusting the manifest's lane list |
| Two cleanup baselines: R with the helper unregistered for the root lanes, F with the helper installed and ready for the app checks | Each phase is judged against its own intended state, so the installed helper is never reported as a leftover | One baseline for the whole session |
| Skips by design do not affect the exit status | Otherwise every healthy session would be PARTIAL | Treating every skip as PARTIAL |
| Interception is ruled out by an independent quiescence check (no third-party extension active, no filter or proxy configuration enabled, no agent process), failing closed; the log search is supporting evidence only | A real positive control for a third-party flow observer would need the very interception it guards against, or a synthetic filter extension installed for tests; a `logger` marker only proves the log reader works, not that it sees a flow | A positive control that installs a test filter extension; treating an empty log (even with a visible marker) as clean |
| A narrow exception for one allowlisted firewall content filter (exact bundle ID and team ID from the private file), graded only under path-specific positive controls with an unchanged configuration fingerprint (agreed with the buddy, 2026-12-02) | Some machines keep a managed or personal firewall filter running; blocking every session on it would make unattended runs impossible there, while a content filter cannot redirect DNS the way a proxy can, and the controls prove each graded path under the same configuration | Blocking every content filter; allowing by bundle ID alone (spoofable without the team ID); allowing any configuration from an allowlisted vendor, proxies included |
| `--phases root,helper`, with fixture state and pin checks only in the fixture phase | M1 must be acceptable with only PRD #19's quit, before the fixture exists | Requiring the fixture state in every preflight |
| Lanes run in a fixed root-owned working directory with stdin from `/dev/null`, output on broker-owned pipes and all other descriptors closed | A lane must never see the broker's command pipe or a user-writable directory | Inheriting the broker's stdio or working directory |
| Fixture profiles are revalidated with `profile show` before any connect | A profile edited since setup, or a fixture with a new key, must not be connected on trust | Trusting the state file's IDs |
| The single sudo trusts the reviewed tree at that moment; digests give copy integrity only; the manifest comes from the reviewed SHA's products in a clean tree and is shown before the password | Honest scope: nothing here can make a bad build safe, but nothing changed after the copy can reach root | Claiming the digests prove the build; signing the lanes (no stable signing for debug products) |
| A private pipe pair inherited as the broker's stdin and stdout, no listener and no reconnect | A same-UID check or a 0700 socket admits every same-user process for the whole session; the pipes exist only in the runner and the broker | A Unix socket with peer-credential checks; a named FIFO |
| A fixed itinerary inside the broker | Even the pipe holder can only advance to the next approved step, so a subverted runner cannot replay, reorder or broaden root steps | Accepting a closed set of commands in any order |
| On EOF, timeout or overflow: cancel and reap, verify independently, unstage only after verified cleanup, keep the recovery bundle otherwise | A runner crash must never leave a lane half-run with its evidence deleted | Unstaging on EOF regardless |
| Lanes that still need a person are skipped and recorded, never run | An unattended session must not block on a prompt nobody sees, and a skip must be visible | Running them and waiting for input; omitting them silently |
| The broker runs only staged root-owned copies, re-verified before each run | Same trust model as today's lane sessions: the build tree is user-writable, so root never executes from it | Running lane binaries in place |
| One System Settings approval per session is acceptable until PRD #17's re-approval measurement says otherwise; the runner pauses with one clear message on exit 4 (lead default, 2026-12-02) | macOS policy decides whether approval persists; the commands make each case detectable | Failing the session on exit 4; assuming approval persists |
| The session leaves the helper installed (user decision, 2026-12-02) | The person's normal use continues after the session; the root lanes remove it themselves at the next session's start | Removing the helper at the end |
| VPN and DNS quiescing stays in the person's own scripts; the runner only checks and fails closed (lead default, 2026-12-02) | Machine-specific labels and vendors must not enter the repository, and a root step that disables launchd jobs named in a user-writable file is too much power | Broker commands that disable configured launchd jobs |
| UI automation that answers prompts is out of scope, with no follow-up PRD now (lead default, 2026-12-02) | PRD #19's checks observe and cancel prompts without typing; an Accessibility grant can drive every app as the user | An Accessibility-driven driver; granting Terminal Accessibility |
| Real gateways are an opt-in step that never affects exit 0 | Phone pushes need a person; a green session must not depend on an account or the network | Mandatory real-gateway checks |
| The runner keeps the display awake for the session | The saved fixture password is readable only while the screen is unlocked | Asking the person to keep the screen unlocked |
| Runner in Python standard library | Watchdogs, JSON and bounded reads are clearer than in Bash; matches the measurement runner | Bash (the prior scripts show how much shell watchdogs need); a Swift runner (another build product to stage) |
| Two PRDs: PRD #19 (fixture, setup, quit) before this one (user decision, 2026-12-02) | PRD #19's pieces are useful to manual sessions at once, and this runner depends on both | One PRD with four milestones |
