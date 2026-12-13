# PRD #20: One-Command Unattended Live Test Sessions

> **Umbrella: unattended live test sessions (#21).** Two PRDs, in order:
> 1. **PRD #19:** local fixture gateways the live app can connect to, their one-time setup, `zeovpn profile show` and `zeovpn quit`.
> 2. **PRD #20 (this one):** a session broker, a one-command runner and unattended checks. Blocked by PRD #19.

- **Issue:** [#20](https://github.com/vtmocanu/zeo-vpn-bar/issues/20)
- **Priority:** Medium
- **Status:** In progress (M1).
- **Depends on:**
  - PRD #19 (done, merged in PR #23): fixture gateways, their setup, `zeovpn profile show` and `zeovpn quit`. Its live checks are tracked in issue #22.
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

1. **One sudo password, no further input (apart from a System Settings approval click when macOS asks).** On a machine where PRD #19's setup has run, the person stops their VPN and DNS scripts, disables every enabled VPN configuration in System Settings, and runs `Scripts/run-live-session --sha <reviewed SHA> --run <name>`. They type the sudo password once and touch nothing else. The runner prints one summary and exits 0:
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
- **Lane roles** (`Tests/PrivilegedLane/main.swift:16-36` on the PRD #4 branch, `16-26` on main): `--root-cases`, `--live` and the desktop roles on main; `--network-spike`, `--network-spike-verify`, `--network-spike-cleanup` and `--route-slice-cases` added by PRD #4, which is not merged to main. Only `--live` reads `/dev/tty` (`LiveTerminal.swift`), by search.
- **The lane removes its own staging directory** (`Tests/PrivilegedLane/RootInstalledProducts.swift`, at `cd46969`). A root role requires its executable to be in `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/bin.<6 to 32 letters or digits>`: a root:wheel 0755 directory in which `ZeoVPNPrivilegedLane`, `ZeoVPNPrivilegedGatewayFixture` and the runner are each root:wheel 0555 with one link. The lane validates only those three names; it does not refuse other entries in the directory, so only the broker can enforce that a per-run directory holds exactly those three files. When it finishes it empties and removes that directory, whatever else it holds. So the broker gives each lane run its own fresh copy (see "Running a step").
- **The lane takes the invoking user from `SUDO_UID` and `SUDO_GID`** (`main.swift`, `InvokingIdentity.validate`), checked against the account database; it refuses root, the reserved engine range and a group that does not match.
- **Prior session scripts (local, not in the repository).** Their patterns are reused; their content is not:
  - root-owned staging under `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/bin.XXXXXX` with mode 0555 binaries and digest checks before running (also printed by `Scripts/print-privileged-lane-command.sh`);
  - `/usr/bin/script`-logged `sudo` lane runs;
  - an interception preflight plus a per-run window check;
  - independent verification after each lane;
  - bounded operator prompts and per-child watchdogs;
  - a secret-pattern scan of the evidence.
- **Re-prompting.** The prior scripts and `Scripts/run-network-measurement-spike.py` (on the PRD #4 branch) use one `sudo -v` and then individual `sudo` commands, which re-prompts once a step outlasts the cached ticket.
- **Lane exit statuses differ per invocation**, so the runner maps them with a table keyed by invocation (settled in M1 from `Tests/PrivilegedLane/main.swift` at `cd46969`; lead decision, 2026-12-05). The prior combined session's single mapping (0 pass, 75 inconclusive, 69 blocked or unrestored, 70 failure) does not hold for `--root-cases`. For `--root-cases`:

  | Lane result | Session result |
  |---|---|
  | exit 0 | PASS |
  | exit 69, or any `root-cleanup` `fail` or `installed-products` `fail` report line, whatever the exit | Safety stop: runner exit 9, the recovery bundle is kept, no app step runs |
  | exit 70 (a case failed; the lane reports it cleaned up) | FAIL, once the broker's restoration check passes |
  | exit 130 (interrupted; the lane reports it cleaned up) | PARTIAL, once the broker's restoration check passes |
  | exit 77 (a guard refused before any change) | FAIL, reason "lane refused", once the broker's restoration check passes |
  | exit 64, or any other status | FAIL, once the broker's restoration check passes |

  The table grades the lane's result; it never proves the host was restored. An exit of 70 or 77 without a cleanup fail line is the lane's own claim. After every lane run, whatever its exit, the broker's independent restoration check (the lane's verify step, see "Running a step") must pass before any app step runs and before any staging remnant is deleted. When that check fails or cannot decide, the session takes the safety stop (runner exit 9, recovery bundle kept), whatever the table says.

  The lane prints an informational `macos-14` `blocked` `no-host` line on every host that is not macOS 14; it is ignored. Exit 69 comes from the lane only for a role whose cases are not implemented; `--root-cases` itself does not use it today, and it stays a safety stop in case it does.
- **The root lanes refuse a registered helper**, so the helper is removed before the root phase and installed after it.
- **The Keychain blocks a locked screen.** The fixture profiles' saved password is readable only while the screen is unlocked (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `Sources/CredentialStore/SystemKeychainBackend.swift:59`). The runner keeps the display awake.

## What the one sudo trusts

The single `sudo` trusts the reviewed build tree as it is at that moment: the same trust as today's manual sessions, where the person runs root commands on binaries built in a user-writable tree. Nothing in this PRD makes a bad build safe.

- **Before the password.** The runner checks that HEAD is the reviewed SHA and the worktree is clean. It writes a manifest from the build products for that SHA: the path, size and SHA-256 of the broker, every lane binary and their runtime dependencies (the gateway fixture binary the lanes start, and the runner helper they stage). It also embeds the private quiescence data, when the private file exists (see the preflight's quiescence check). It shows the manifest's own digest and the SHA, and asks for the password only after that.
- **The sudo.** It starts the broker from the build tree, as root: `sudo <absolute broker path>` with no other argument. The manifest is the first framed message on the broker's standard input (below).
- **Staging.** The broker's first act is to copy itself, every manifest entry and the manifest into a fresh root-owned staging directory, `/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/session.XXXXXXXXXXXX` (files 0555, directory 0755). It is named `session.*`, never `bin.*`, because the lane accepts any `bin.*` directory holding its three files and empties the one it runs from (lead decision, 2026-12-05); the broker refuses a staging directory with any other name. It checks each copy against the manifest, then re-executes its own staged copy. The digest is always computed over the staged destination copy, the exact bytes root will execute, never only over the source; each file is opened without following a symlink and without blocking (so a FIFO cannot stall the broker), and anything but a regular file is refused. From then on nothing runs from the build tree.
- **What the digests prove:** copy integrity only. A same-user process that changes the build tree, or the staging source, after the copy cannot change what root runs.
- **What they do not prove:** that the build matches the reviewed source, or that the source is safe. Those rest on the review, on HEAD being the reviewed SHA in a clean tree, and on the person running the session on their own machine.
- **Accepted exposure (user decision, 2026-12-02).** The first root execution is the broker binary in the checkout's build tree. A same-user process that tampers with the build, the manifest or the runner before the password is typed is not stopped; root then runs what it planted. This is the same exposure as today's manual sessions, and it was accepted explicitly. A pre-installed trusted launcher (root-owned, installed once, checking artifacts before running them) was rejected as low gain: everything it could check is produced by the same user, so it could not tell a good build from a planted one. This exposure is also why passwordless sudo was declined: with a password, it exists only at the moment the person chooses to start a session.

### Launch environment and descriptors

- **Environment.** The broker relies on nothing from its environment. sudo's `env_reset` (on by default) leaves a minimal environment; the broker then sets its own (`PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LC_ALL=C`, umask 022 for staging), uses absolute paths for every tool, and passes each lane a fixed environment it builds.
- **Descriptors.** sudo closes every descriptor above standard error before running the command (its `closefrom` default is 3), so a private pipe cannot simply be inherited on a higher descriptor. So the broker's standard input and standard output are the pipe pair: the runner starts `sudo` with stdin and stdout connected to two pipes it created, and stderr to a third that it logs. sudo reads the password from the terminal (`/dev/tty`), not from standard input. The first stdin message is the manifest (at most 64 KiB), then commands. The broker closes any other inherited descriptor at start.
- **Terminal signals.** The broker may share the person's terminal and the runner's process group (with or without a sudo pseudo-terminal, see `use_pty` below), so a Ctrl-C, a hangup or a job-control stop would otherwise kill or freeze root mid-lane without unstaging. The broker ignores SIGINT, SIGQUIT, SIGHUP, SIGTSTP, SIGTTIN and SIGTTOU first thing in both stages, and ends only on the runner's `abort`, end of input or its own deadlines. Lanes are unaffected: they start in their own process group with every signal back at its default. The broker's `--self-test` checks both (a child started the way lanes are is killed by its own SIGINT). The runner turns SIGINT and SIGTERM into one `abort`, reports later ones while the session ends, and waits for the terminal `session-ended` event.
- **Verified on macOS in M1, before the design is relied on** (each recorded with the macOS and sudo versions):
  - the `closefrom` default, and that `env_reset` is on;
  - whether `secure_path` is set;
  - that sudo reads the password from `/dev/tty` with stdin and stdout on pipes;
  - with `use_pty` (the default in recent sudo), that piped stdin and stdout pass through unchanged and EOF reaches the broker;
  - the timestamp behaviour: the `timestamp_type` default (per terminal or global), the timeout, and that `sudo -k` right after the launch leaves no ticket that another process, in this terminal or another, can use without a password.
- **Desk evidence, 2026-12-05** (macOS 27.2.1, build 26B131; sudo 1.9.17p2, sudoers grammar 50). Without root:
  - `/etc/sudoers` is root:wheel 0440, not readable as the user, and the host has files in `/etc/sudoers.d`. `sudo -V` as the user prints only versions, so the compiled and configured defaults are not visible without root.
  - The host's `sudoers(5)` states: `closefrom` closes every descriptor other than 0, 1 and 2 before running the command; `env_reset` runs the command with a minimal environment (`TERM`, `PATH`, `HOME`, `MAIL`, `SHELL`, `LOGNAME`, `USER` and the `SUDO_*` variables); `use_pty` runs the command in a new pseudo-terminal only "if sudo is running in a terminal" and has no effect otherwise; time stamps are per user, with a separate record per terminal by default (`timestamp_type`).
  - Consequence for the design, measured in the live checks tracked in issue #28: with stdin and stdout on pipes but stderr and the controlling terminal still the person's terminal, sudo may count as "running in a terminal", so whether `use_pty` interposes on the piped stdin and stdout, and whether EOF on stdin reaches the broker, needs the live probe below.
- **Needs root, for the combined live session** (not verifiable at the desk; tracked with their results in issue #28):
  1. `sudo -V` as root: the compiled defaults, and whether `env_reset`, `closefrom`, `use_pty`, `secure_path`, `timestamp_type` and `timestamp_timeout` are set by the configuration.
  2. A probe started exactly as the runner starts the broker (stdin and stdout on pipes, stderr on a third pipe, password on `/dev/tty`): it records its descriptors, environment, whether stdin is a pipe or a pseudo-terminal, a 64 KiB message round trip, and that closing its stdin gives it EOF.
  3. `sudo -k` right after the launch, then `sudo -n true` from the same terminal and from a second terminal: both must fail.
  4. `--root-cases` started by the broker with the fixed environment (no terminal, stdin from `/dev/null`), to confirm it runs unattended.
  5. The quiescence reader against the host's store as root, compared with `systemextensionsctl list` and System Settings: every enabled filter, proxy and on-demand configuration is classified, none is unreadable, the allowlisted filter (if any) is matched by bundle and team ID against both the stored configuration and the installed, signed system extension (including where its bundle lives on disk), and an enabled non-on-demand packet tunnel's inactive state and utun attribution can be read. The broker's reader makes these provisional assumptions, each to be confirmed here: an installed system extension's bundle is the single `/Library/SystemExtensions/<UUID>/*.systemextension` whose `Info.plist` names its bundle ID (none or several blocks); a disconnected service's `scutil --nc status` names no `InterfaceName`; an enabled filter's provider always stores `FilterSockets` and `FilterPackets` (missing blocks); `systemextensionsctl list` keeps its tab-separated layout with a matching total; and every live process lists at least one descriptor (a live process that lists none is treated as unreadable).
  6. The broker's snapshot noise rules on a real host, as root: two snapshots taken a few minutes apart with no session activity (and across a Wi-Fi reconnect) must match. The rules are provisional: routing rows flagged `W` (cloned) or `L` (link-layer) are dropped unless they are static (`S`), and in `scutil --dns` the `reach` and `flags` lines are dropped, `if_index` keeps only the interface name and the `resolver #N` numbering is ignored. Everything else counts: routes and resolver blocks are compared as multisets (a duplicate is a difference), nameserver and search order within a block is kept, and an incomplete routing table (a missing family section or header, a section without rows, or output without its final newline) fails the snapshot. The helper's `launchctl print` status 113 for "not registered" is the value measured on the development host.
  7. A Ctrl-C in the session's terminal during a lane: sudo and the broker keep running, the runner sends `abort`, and the session ends with its final event.
  8. The timestamp behaviour as the runner leaves it: after its post-ready `sudo -k` (run in the invoking terminal's own session, inheriting the terminal, with its exit checked), `sudo -n true` from that terminal fails while the broker keeps running; likewise after a start that fails before ready (a refusal, a digest mismatch, a Ctrl-C), where the runner clears and checks the ticket the same way.

## Lane invocations

Run unattended by the broker, in this order, when the reviewed build includes them:

| Invocation | Source | Unattended | Needs filter-free | Notes |
|---|---|---|---|---|
| `ZeoVPNPrivilegedLane --root-cases` | main | Yes (settled in M1 from source at `cd46969`; confirmed live in the first run): no root case reads standard input or a terminal (only `LiveTerminal.swift`, used by `--live`, opens `/dev/tty`); the printed command only asks that other VPN clients be disconnected, which the runner's preflight checks | No (settled in M1 from source): its cases check routes, interfaces, processes, files and its own loopback flows to the local fixture; none observes DNS or packets (the only "packet" in `route.c` is a routing-socket message). A filter that interfered with its own flows would make a case fail, never pass falsely | Needs the helper unregistered |
| `ZeoVPNPrivilegedLane --route-slice-cases` (route-slice build) | PRD #4 | Ran with no prompts under `script(1)` on 2026-12-02 | Settled by PRD #4 | Not allowlisted in M1; PRD #4 adds its entry (below) |
| `ZeoVPNPrivilegedLane --network-spike --batches <online batches> --online-preflight-confirmed`, then `--network-spike-verify <id>` | PRD #4 | Online batches ran with no prompts on 2026-12-02 | Per batch, settled by PRD #4 | Not allowlisted in M1; PRD #4 adds its entry (below) |

Skipped and recorded with their reason:

| Invocation | Reason |
|---|---|
| Network-spike offline batches (`offline-publication`, `empty-default`, `unmatched-default`) | The person turns physical networking off and on, and answers each candidate |
| `ZeoVPNPrivilegedLane --live <config> A|B|AB` | Real gateways with real credentials through `/dev/tty` (`Tests/PrivilegedLane/LiveTerminal.swift`); covered only by the manual real-gateway step |
| The accessibility lane (`Scripts/print-accessibility-lane-command.sh`) | Needs an Accessibility grant and visual inspection |

Desktop-user roles (`--self-test`, `--route-stability-probe`) need no root. The runner may run them as the user; they are not broker steps.

**Broker allowlist.** The broker compiles in the exact argument lists it may run, each with its own exit table. In M1 the allowlist is `--root-cases` alone (lead decision, 2026-12-05). The manifest only says which allowlisted invocations the build includes; a role or argument outside the allowlist cannot be requested.

**PRD #4 follow-up.** PRD #4 adds its own allowlist entries in the pull request that merges it to main, each with its exit table: `--route-slice-cases`; and `--network-spike --batches <list> --online-preflight-confirmed` only for batches in a compiled-in set of online batches, plus `--network-spike-verify <id>` with the id read from that run's output, with a test that keeps the compiled-in online set equal to the lane's own `ONLINE` list. An offline batch is refused even if the manifest names it. Nothing is copied from the unmerged branch before then.

**Skips by design.** The skipped invocations above are reported as SKIPPED (by design) with their reason. They never make a session PARTIAL. A lane that the build should include but could not run (missing from the manifest unexpectedly, or refused by its own preflight) is not a skip by design: it is PARTIAL or FAIL.

## Modules and seams

- **`zeovpn status --refresh` (app and tool; added for this PRD, user decision 2026-12-11).** A `refresh: true` field on the `status` request (protocol version unchanged, like `follow`; any other value, operation or companion field is malformed). The app awaits its existing serialized helper read (joining one under way; a read started before a phase change does not count), then answers the usual status with `app.helperFresh: true`. It only reads: no registration, install or removal in any state. A read that finds the helper unreachable or unavailable answers that state; one the app cannot finish within 20 s (`ControlContract.freshStatusAnswerSeconds`; the read's XPC exchange has no deadline of its own, so the plain 5 s request deadline would be too tight) is answered `timedOut` (exit 75), never with the earlier reading; the tool waits 30 s and the runner's call 60 s. An app built before the field ignores it and answers without `helperFresh`; the tool reports that as a different version (exit 76). The runner uses it for every helper read its grades depend on. The next live session needs an app built with it (`task app:build-live` at a SHA that has it).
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
    5. the quiescence check again, then the app baseline F, taken with the app side settled (the helper installed and ready) or its failure recorded (see "App-side failures" below), and no profile connected;
    6. a wait point, during which the runner runs the fixture checks (omitted when the manifest's phases are `root,helper`);
    7. the quiescence check again, and the final snapshot, compared with F;
    8. verified cleanup and unstage.

    Step deadlines (lead approval, 2026-12-05); the session lifetime is 8 hours:

    | Step | Deadline |
    |---|---|
    | quiescence check, baseline capture, snapshot | 2 minutes each |
    | lane `--root-cases` | 2 hours |
    | lane verify (restoration check) | 5 minutes |
    | app and helper install wait point | 1 hour (the helper approval wait is 900 s) |
    | fixture-checks wait point | 2 hours |
    | cleanup and unstage | 5 minutes |
    | the first command after `ready`, and the next command after any other step (the runner sends it automatically) | 5 minutes; on expiry the session ends as on `abort` (lead decision, 2026-12-05) |

    The wait-point deadlines run from the end of the wait step to the next command, since a command that arrives while a step runs aborts the session.

    Commands are newline-framed lines of at most 256 bytes: `next <step-token>`, `abort` and `abort keep-evidence <code>` (the code has the token alphabet and length, `a-z`, `0-9` and `-`, 1 to 64). A `next` runs only if its token names the next step in the itinerary. A step never runs twice, steps cannot be reordered or skipped, and no command carries a path, argument or lane option. `abort` moves straight to cleanup. `abort keep-evidence <code>` does the same, also while a step runs, and then ends as a safety stop that keeps the bundle and appends the recovery note ("runner safety stop: <code>") even when the broker's own restoration check passes; a failed or unknown check of its own still gives its own reason. The runner sends it for every exit-9 stop while the broker runs: a difference only the runner can see (the helper state between F and the final snapshot) or an app-side outcome it could not confirm. Anything else (an unknown token, the wrong step, an oversize line, a second command while one runs) is treated as `abort`.
  - **Running a step.** The lane removes the directory it runs from when it finishes (see "Building blocks"), so each lane run gets its own copy: the broker creates a fresh `bin.XXXXXX` under the `.m9` directory, copies the lane, the gateway fixture and the runner into it from its staging (root:wheel 0555, directory 0755), verifies each copy against the manifest there, and runs the lane from it. The lane's own cleanup then removes that copy. Only the broker can enforce that the copy holds exactly those three files (the lane validates only the three it needs), so it creates the directory itself and writes nothing else into it. It runs the lane with a fixed argument list it builds itself and a fixed environment that includes `SUDO_UID` and `SUDO_GID`, taken from the broker's own sudo-set values after the same validation the lane applies. Each lane gets:
    - a fixed root-owned working directory (a `work` directory in staging, mode 0700);
    - standard input from `/dev/null`;
    - standard output and error on broker-owned pipes, never the broker's own standard input or output;
    - every other descriptor closed (`posix_spawn` file actions with `POSIX_SPAWN_CLOEXEC_DEFAULT`), and its own process group.

    The broker relays the lane's output to the runner, at most 64 MiB per lane.
  - **Restoration check after every lane run (the lane's verify step).** Whatever the lane's exit, and before any app step or any deletion of a staging remnant, the broker checks independently:
    - a snapshot compared with R: routes, utun interfaces, resolver state and the helper's launchd state;
    - the per-run `bin.XXXXXX` is gone;
    - no lane, gateway fixture or runner process is left (by executable path under the staging parent, and by the lane's process group).

    Any difference, a remnant, or a check that cannot complete makes restoration unknown or failed: the broker keeps the recovery bundle (the remnant included, not deleted), refuses every later step, and the session ends in the safety stop (runner exit 9). Only a passing check lets the exit table's grade stand.
  - **Restoration unknown between R and F.** While the runner installs the app and the helper (the install wait point) and during the quiescence check before F, neither baseline applies: R no longer holds once the helper may be installed, and F is not yet taken. Any failure the broker sees there, an `abort` or EOF makes restoration unknown: the broker keeps the recovery bundle and the session ends in the safety stop (runner exit 9). The app phases still require F to be taken and the final snapshot compared with it before cleanup and unstage.
  - **App-side failures.** F is captured only after a known app-side outcome. An outcome is known when an install exit with a documented meaning, and its `--json` answer, agree with a fresh read of the helper state and the launchd job. Each answer is checked before anything else is asked of the app: strict keys, the outcome documented for that call and exit (first call: 0 `ready`, 4 `approvalRequired`, 2 `failed`, 5 `refused`; the wait: 0 `ready`, 4 `timedOut`, 2 `failed`, 5 `refused`), a known helper token, `ready` with 0 and `approvalRequired` with 4; only such a first answer leads to the approval wait. "Fresh" means `zeovpn status --refresh --json` (the app reads the helper again before it answers, and marks the answer `helperFresh`; it never registers anything) plus `launchctl print`; the token it reads must equal the answer's:
    - exit 0 with the helper `ready` and the job present;
    - exit 2 or 5 with a state the app does not leave by itself (`notInstalled` with no job, or `incompatible`, `paused`, `removalIncomplete`, `removalNeedsAttention`, `notIncludedInThisBuild`);
    - a verified pending approval: the 900 s wait exits 4 and the helper reads `approvalRequired` (the job's presence is recorded; how launchd shows a job awaiting approval is measured in the first live run, issue #28);
    - an app that exited without answering: `status` exits 69 and `pgrep` finds no process.

    Anything else is unconfirmed, because the app can finish a registration it already submitted after the command goes away: a command that timed out or lost its answer, any other exit, a state that cannot be read or does not agree, or an app still running but silent. An unconfirmed outcome is exit 9 with `abort keep-evidence app-side-unconfirmed`, before F. The subprocess bound for the approval wait is 60 s longer than the command's own, so the command's answer decides.

    A known failure (an approval timeout, a refusal or failure, an exited app) is a failure of the app side, not of restoration, so the runner does not abort for it. It records the item, finishes the install wait step, lets the broker take F (which then describes whatever the app side left), runs no further lane, and steps on to the final snapshot and verified cleanup. The run then ends PARTIAL (exit 3) for the approval timeout and FAIL (exit 1) for the others, with restoration verified; the original app's backup is kept. The graded state, the state just before F, the state at F and the state at the final snapshot are one observation, read fresh each time: the app's helper state, or that the app is not running and whether its process runs, plus whether launchd has the helper job. All four must be equal: graded to before F to F to final. An exited app is graded too (not running, no process, and the launchd job), so an app that comes back, answering or only as a process, is a change at any of those points; an app, launchd job or process that cannot be read is never accepted as a baseline. A change, such as an approval given after the outcome was graded, or a state that cannot be read, is exit 9, sent as `abort keep-evidence helper-state-changed` so the bundle is kept even when launchd's view did not change; it never becomes a new baseline. So PARTIAL (exit 3) needs the validated `timedOut` answer with `approvalRequired` and a fresh `approvalRequired` that still holds at the final snapshot. The other preconditions for F stay: the installed executable is the reviewed build and no profile has an attempt or owes cleanup. Signals, protocol errors and broker stops still abort.
  - **A baseline counts only once captured.** R and F become the reference only when their capture step completes successfully. While either is being captured, or after its capture fails or EOF arrives during it, restoration is unknown: the bundle is kept and the session ends in the safety stop (runner exit 9). Before R only read-only checks have run, so there is nothing to restore (lead decision, 2026-12-05), on one condition: unstage verifies that the broker's staging directory is gone, and a removal that fails or cannot be verified is the safety stop (runner exit 9, bundle kept). The same unstage check applies at the end of every session. Once captured, F stays the reference through the final snapshot and cleanup.
  - **EOF, timeout or overflow.** On pipe EOF, a step deadline, the 8-hour session lifetime or output past 64 MiB, the broker:
    1. cancels the running lane (SIGINT, a 30 s grace for the lane's own cleanup, then SIGTERM and SIGKILL), and reaps it and its process group;
    2. verifies restoration independently: the lane's own verify role where it has one (`--network-spike-verify`), then a snapshot compared with the baseline that applies to the phase (R during the root phase, F once F is taken; between them restoration is unknown, above).
  - **Unstaging happens only after verified cleanup.** The broker keeps a recovery bundle, and does not unstage, when a lane exits 69, when restoration is unknown or fails, or when cleanup itself fails. The bundle is the staged binaries, the lane logs, recovery manifests and a root-owned note naming the commands to run. Its path is printed to the pipe when the runner is still there, and always appended to a fixed root-owned file in the staging parent directory, `recovery-notes.txt`. The safety stops before the session starts (a staging rollback that failed, a failed re-exec whose staging could not be removed, a staged copy that fails verification) append to the same file through the same code; if the staging parent itself cannot be verified, no note can be written and the pipe message says so.
  - **Grades and exit statuses (lead decision, 2026-12-05).** A lane's grade from its exit table is published only in its verify step's `step-finished` event, after the restoration check passed; the lane step's own event carries its exit status but no grade. The broker's exit status describes the session, not the grades; the runner applies its own exit table to the reported grades:

    | Exit | Meaning |
    |---|---|
    | 0 | Itinerary completed, every restoration check passed, staging removed and shown gone (whatever the lanes' grades) |
    | 1 | Ended early (`abort`, EOF, a bad command, a step or idle deadline, a failed step) with restoration verified, or nothing to restore, and staging removed; also a refusal before anything was staged |
    | 9 | Safety stop: restoration unknown or failed, cleanup failed, or the runner asked to keep the evidence; the recovery bundle is kept |
    | 64 | Invalid arguments |
    | 70 | The self-test failed |
    | 77 | Refused: not root (or root for the self-test), an invalid `SUDO_UID`/`SUDO_GID`, or the staged role not running from its staging directory |
  - **Bounds inside the broker.** The command mailbox holds at most one pending command: another arriving before it is taken ends the session like a second command while a step runs. Lane output reaches the disk log through a bounded queue and its own writer thread, so the relay and the overflow cancel never wait on the disk; dropped lines are counted at the end of the log. Startup I/O is bounded too: one monotonic 30 s deadline covers the whole manifest read (the broker polls with the time left before each byte), so a writer that leaves a partial frame on an open pipe cannot hold the root broker, and expiry is a refusal with exit 1 before anything is staged. Each message written before the session's output queue exists waits at most 5 s for the reader (the descriptor is non-blocking for the write, and its flags are restored). A cancel (EOF, deadline) is latched before a lane is launched, so a lane started after it is cancelled at once and one not yet started is never spawned. The latch is checked again right before the spawn, after the per-run copy is made: a cancel seen there removes the unused copy (identity-checked) and the step reports "cancelled before launch"; a copy that cannot be removed is a safety stop. A lane log is complete (`logComplete`) only when its file was opened, every write succeeded, no line was dropped and its writer finished (`logDropped` still gives the count); otherwise the step names the reason in `logError`, and after a failed write nothing more is written to it. The restoration check's process scan passes over only the staged broker's own pid, and only while that pid's executable is the staged broker; a process list that cannot be read, or is empty, makes restoration unknown.
- **Cleanup baselines.** Each comparison is against the baseline for its phase.
  - **R, root lanes.** Helper unregistered, app quit. A lane passes verification only when routes, utun interfaces, resolver state and the helper's service state all match R.
  - **F, app checks.** Taken after the helper is installed and ready. The intended installed-and-ready helper is part of F, not a difference. The final snapshot must show, against F:
    - no route to either fixture network (192.0.2.0/24, 198.51.100.0/24) and no other added route;
    - no extra utun;
    - resolver state unchanged;
    - the helper still installed and ready with zero leases in its journal;
    - `status --json` with no cleanup owed on any profile.
- **Runner (`Scripts/run-live-session`, user level, Python 3 standard library).** It follows `run-network-measurement-spike.py`'s private run directory and recorder.
  - **Arguments:** `--sha`, `--run`, `--app-run` (the run name given to `task app:build-live` for the same SHA), optional `--real-gateways`, and optional `--phases root,helper|all` (default `root,helper` in M1, which refuses `all` and `--real-gateways`; `all` once M2 lands). `task live:session` passes them as `ZEOVPN_LIVE_SHA`, `ZEOVPN_LIVE_RUN`, `ZEOVPN_SESSION_RUN` and `ZEOVPN_SESSION_PHASES`. Its stub tests run with `task test:live-session-runner`, which `task test` and so the gate run: they are hermetic (a stub broker and a fake host in temporary folders; no sudo, app, network, `/Applications` or terminal) and take about 15 seconds. `--phases root,helper` runs preflight, the root lanes, the app install, the helper install, baseline F, the final snapshot against F and cleanup, with no fixture phase. It needs only PRD #19's `zeovpn quit`, and it is how M1 is accepted. The chosen phases go into the manifest, so the broker builds its itinerary without the fixture wait point.
  - **Refusals:** it refuses root and needs a foreground terminal for the one password.
  - **Preflight, failing closed:**
    - HEAD and the build products' digests match the SHA;
    - no `openconnect` or `openvpn` process;
    - no foreign utun with routes beyond the baseline;
    - **no third-party traffic interception, by an independent quiescence check** (the broker's first itinerary step, repeated before baseline F and with the final snapshot). It fails closed if anything below is present or cannot be read:
      - no network extension is activated or enabled other than the system's own and an allowlisted firewall filter (below): `systemextensionsctl list`, parsed for extensions in an active or enabled state;
      - no DNS proxy, transparent proxy or app proxy configuration is enabled, and no content filter except an allowlisted one: read from the Network Extension configuration store. **Reader, confirmed at the desk on 2026-12-05 (macOS 27.2.1, structure only):** `/Library/Preferences/com.apple.networkextension.plist`, root:wheel 0644, an `NSKeyedArchiver` property list read without a system tool. Each `NEConfiguration` object may hold:
        - `ContentFilter` (`NEContentFilter`: `Enabled`, `FilterGrade`, `Provider`, an `NEFilterProviderConfiguration` with the data and packet provider bundle identifiers and designated requirements);
        - `DNSProxy` (`NEDNSProxy`: `Enabled`, `Protocol`, an `NEDNSProxyProviderProtocol` with `ProviderBundleIdentifier` and `ProviderDesignatedRequirement`);
        - `VPN` (`NEVPN`: `Enabled`, `OnDemandEnabled`, `TunnelType`, `Protocol`; with `NETunnelProviderProtocol` the provider is in `NEProviderBundleIdentifier` and `DesignatedRequirement`), and the `AppVPN` and `AlwaysOnVPN` keys;
        - `Relay`, `URLFilter`, `DNSSettings`, `PathController` and others.

        The team ID is read from a designated requirement's `certificate leaf[subject.OU]` clause. On the development host's store, packet tunnels have `TunnelType` 1 and an app-layer tunnel provider (an app or transparent proxy) has `TunnelType` 2. **Classification, provisional until the live session (item 5 below):**
        - block: an enabled `DNSProxy`; an enabled `VPN` with `TunnelType` 2; any `AppVPN`, `AlwaysOnVPN`, `Relay` or `URLFilter` configuration that is enabled; an enabled `ContentFilter` that is not allowlisted or whose active identity does not match (below);
        - block: an enabled `DNSSettings` configuration. It applies system-wide DNS settings (encrypted DNS servers, per Apple's NetworkExtension DNS settings documentation), so plain-DNS checks would not observe the resolver path the session assumes; the R and F resolver comparisons are such checks, so it blocks the session rather than individual checks;
        - an enabled packet tunnel `VPN` blocks, with or without `OnDemandEnabled`, until M1 establishes a reliable utun and route attribution check (buddy review, 2026-12-05). **The person disables every enabled VPN configuration before a session.** The target rule, once attribution is reliable: without `OnDemandEnabled` it passes only on positive evidence that it is inactive (its connection reported as not connected, no utun attributed to it and no route through such a utun; absence of a match is not evidence, and a state or attribution that cannot be read blocks); with `OnDemandEnabled` it always blocks. Its protocol must be recognized: a tunnel provider (`NETunnelProviderProtocol`) or one of the built-in classes known on the development host (`NEVPNProtocolIKEv2`, `NEVPNProtocolIPSec`); any other class blocks;
        - ignored: `PathController`, the system's own;
        - block: any configuration whose kind, `Enabled` value or provider cannot be read.

        Whether a transparent proxy can also appear with another `TunnelType`, and how a utun is attributed to a configuration, are confirmed in the live session. This archive is not every interception mechanism: iCloud Private Relay and any other mechanism stored outside it (for example configuration-profile proxy or DNS payloads) are not covered by this reader, and must be verified separately before PRD #4 relies on `--online-preflight-confirmed`;
      - no known VPN-agent or filter-agent process is running, apart from the allowlisted filter's own (a process inside its verified extension bundle): matched by exact executable name against a generic list in the repository (the open-source engines only: `openconnect`, `openvpn`, `wireguard-go`) plus machine-specific names from the private file below, read as data, never executed. A live process whose path cannot be read blocks;
      - no process holds a TCP or UDP socket on local port 53, read from the kernel's per-process socket list; anything unreadable blocks;
      - **The private quiescence data (lead decision, 2026-12-05).** The runner reads `~/.config/zeo-vpn-bar/session-quiescence.json` (refusing a symlink or a file not owned by the user, mode 0600 or 0644, bounded size) and embeds it in the manifest as the optional key `quiescence`: `{"filters":[{"bundle":…,"team":…}],"agents":[…]}`, so it is covered by the manifest digest shown before the password and the broker never opens a path in the user's home as root. The broker validates it strictly: both keys present, at most 16 filters and 64 agents, a bundle ID of 1 to 255 letters, digits, dots and hyphens with no empty part, a team ID of exactly ten uppercase letters and digits, an agent as a plain process name (1 to 255 bytes, no slash or control byte), no duplicates. An absent key is an empty allowlist: any active content filter then blocks.
      - **The allowlisted firewall filter, the one narrow exception.**
        - Each entry in the private local file (data only) gives an exact bundle ID and the exact signing team ID. An active configuration matches only when both match, and only when it is classified as a content filter.
        - The stored designated requirement describes the configured provider, not what is running. So before the allowlist applies, each active data or packet filter provider is matched against the installed system extension: `systemextensionsctl list` must show the same bundle ID and team ID in the activated, enabled state, and a code-signature check of that extension's bundle must pass with the same team ID and bundle ID. Any mismatch, or an identity that cannot be read, blocks.
        - Every DNS proxy, transparent proxy and app proxy configuration blocks the run, even from the same vendor or team. So does any configuration that cannot be read or classified.
        - The code-signature check is `codesign --verify --strict -R '=anchor apple generic and identifier "<bundle>" and certificate leaf[subject.OU] = "<team>"'` on that bundle, with the bundle and team IDs validated first.
        - The evidence read today for an enabled packet tunnel, recorded in its blocking reason but not yet a pass: `scutil --nc list` showing its configuration `Disconnected` and `scutil --nc status <id>` reporting `Disconnected` with no interface.
        - When a matching filter is active, the run summary records its bundle ID, team ID and a fingerprint of its configuration (SHA-256 over a canonical encoding of the stored filter configuration: sorted keys, references followed, class names in place of references; bounded at 65,536 nodes visited and 1 MiB of output, since shared references are followed each time they appear, and a configuration past either bound blocks). The broker publishes each matched filter's configuration ID, providers and fingerprint in the quiescence step's `step-finished` event (`filters`). The fingerprint is taken at each quiescence step and at every lane boundary (the lane-boundary fingerprint is pending: it lands with the lane step, not with the quiescence reader). Any change during the run makes every result observed since the previous fingerprint inconclusive. The evidence is scoped to these sampled boundaries: matching fingerprints can miss a change between checks, and the fingerprint does not cover the filter's private rules.
        - With the filter active, DNS and packet observations (in the lanes and in the fixture checks) are graded only when the lane's path-specific positive controls passed under the same filter fingerprint. A failed control makes the results on that path inconclusive.
        - The checks that need a filter-free environment are listed in the lane table's "Needs filter-free" column. When a filter is present they are skipped by design: recorded with the filter's identity, without affecting the exit status.

      The log-based look for an intercepted flow stays as supporting evidence only. Its reader is checked first with a `logger` marker carrying a fresh nonce, but a visible marker only proves the reader works, not that it would see a third-party flow, so an empty log never makes a session clean on its own;
    - free disk space;
    - an unlocked screen, read as the one six-space `"IOConsoleLocked" = Yes|No` property line of `ioreg -n Root -d1` (text mode; the archive mode `-a` failed on a reviewer's Mac), anything else counting as unreadable, then `caffeinate -d -i` for the session.
  - **Order:**
    1. If the app runs: `zeovpn helper remove --json` (exit 5 means a profile has an attempt: stop and report), then `zeovpn quit`.
    2. Start the broker (the one password), then step it through the baseline snapshot and each lane in the itinerary with its restoration check, taking the safety stop on 69, a cleanup fail line, or a restoration check that fails or cannot decide.
    3. Install the reviewed app, verify its signature, launch it, and wait for `zeovpn status`.
    4. Run `zeovpn helper install --no-wait --json`. The removal in step 1 leaves the helper registered and paused (issue #31), so the expected answer is exit 5, `refused`, helper `paused`: the runner then runs `zeovpn helper resume --json`, validates its answer against its exit (0 `resumed` with helper `ready`, 5 `refused`, 2 `failed`; anything else, or a malformed answer, is unconfirmed, exit 9) and grades it like an install outcome, on a fresh `status --refresh` read and the launchd job (0 needs `ready` with the job present; 5 or 2 needs a settled state and is FAIL). Only `paused` leads to a resume. The approval wait below can end the same way (exit 5, `refused`, helper `paused`: the approval came, then the helper restored the paused mode the removal left); that leads to the same resume, and the `helper approval` item still records the prompt and its wait. On exit 4, print the single approval message and run `zeovpn helper install --timeout 900`. This also records PRD #17's re-approval measurement: the summary's `helper approval` item reads "approval asked: no", "approval asked: yes, granted after N s" or "approval asked: yes, timed out after 15 minutes", next to an `app install` item (the installed executable's SHA-256 and that the app answered) and a `helper install` item.
    5. Step the broker to baseline F, recording the helper state at F; after an app-side failure, skip to the final snapshot and cleanup (steps 9 and 10).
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

- Quiescence (provisional classifier, fixture archives): an enabled `DNSSettings` blocks; an enabled non-on-demand packet tunnel blocks unless it is positively shown inactive; an allowlisted filter whose installed system extension's team ID, bundle ID, state or signature does not match, or cannot be read, blocks.
- Broker:
  - itinerary tests: only the next step's token runs; replaying, reordering, skipping and unknown tokens all abort into cleanup; a second command while a step runs aborts; oversize lines abort;
  - EOF, step deadline, lifetime (injected clock) and output overflow each cancel and reap a stub lane (one that ignores SIGINT included), run verification, and unstage only when verification passes;
  - a stub lane exiting 69, or a failed verification, keeps the recovery bundle and the note;
  - staging: a manifest mismatch refuses before anything runs; a staged file swapped after staging is refused at re-verification; the broker re-executes from staging and never runs from the source path;
  - it opens no listener (checked by its file descriptors in the self-test role);
  - the allowlist: a role or argument outside the compiled-in list is refused before anything runs (in M1 only `--root-cases` is allowed; PRD #4 adds its own entries with the online-set equality test and the offline-batch refusal);
  - the per-invocation exit table for `--root-cases`: each row above, including a cleanup fail line with exit 70 or 77 giving the safety stop, and the `macos-14` line ignored;
  - per-run lane copies: a fresh `bin.XXXXXX` per lane step holding exactly the three files, verified there; a copy the lane leaves behind is a failed restoration (bundle kept, safety stop), never deleted first;
  - restoration after every lane run: a stub lane exiting 0, 70, 77 or 130 whose snapshot differs from R, or that leaves a process or its `bin.XXXXXX`, gives the safety stop; the grade from the exit table stands only when the check passes;
  - restoration unknown between R and F: a broker-side failure, `abort` or EOF during the install wait or the quiescence check before F keeps the bundle and gives the safety stop; a known app-side failure (an exited app, a verified approval timeout, a confirmed refusal or failure) does not abort, and the run ends 3 or 1 with restoration verified against F; an unconfirmed outcome (a command timeout or lost answer, an undocumented exit, an unreadable or disagreeing state, a silent but running app) and a helper state that changes between F and the final snapshot are exit 9 with `abort keep-evidence`, which the broker turns into a safety stop that keeps the bundle even when its own check passes;
  - baseline capture: while R or F is being captured restoration is unknown; a failed capture, or EOF during it, keeps the bundle and gives the safety stop; a captured F stays the reference through cleanup;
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
    - an allowlisted content filter (bundle ID and team ID both match, in the stored configuration and in the activated, enabled, signature-checked system extension) passes and is recorded in the summary with its fingerprint;
    - a DNS, transparent or app proxy from the same vendor and team blocks;
    - a matching bundle ID with a different team ID blocks;
    - a stored configuration that matches while the installed system extension differs (team ID, bundle ID, state or signature) or cannot be read blocks;
    - an unclassifiable configuration blocks;
    - a fingerprint change between two lane boundaries makes the results since the previous fingerprint inconclusive;
    - with the filter active, a failed path-specific control makes that path's results inconclusive, and a filter-free-only check is recorded as skipped by design with exit 0 unaffected;
  - the marker is visible but the flow observer is blind (stub log reader that shows the marker and never a flow) while a filter extension is active: the session still stops, because the quiescence check decides, not the empty log;
  - a blind log reader (the marker never found) records the supporting evidence as inconclusive without making the session clean;
  - baselines: a lane that leaves a difference against R fails verification; the installed helper is not a difference against F; a leftover fixture route, utun, resolver change or owed cleanup against F fails;
  - each check's pass and fail;
  - the summary and exit mapping;
  - the secret scan;
  - strict parsing of the state file and of zeovpn output, including each `helper install --json` answer against its exit;
  - fresh helper reads: the fake host keeps the app's published reading apart from the helper's actual state, so an approval the app has not read yet is seen by `status --refresh` and not by plain `status`; that approval arriving at grading, before F, at F or at the final snapshot is exit 9, never PARTIAL or a new baseline; an app whose answer is not marked fresh, or a fresh read that times out, leaves the outcome unconfirmed.
  - the one observation at grading, before F, at F and at the final snapshot: a launchd job that disappears with the helper token unchanged, and an exited app that answers or starts a silent process again, are exit 9 wherever they happen; an unreadable process or launchd job is never accepted as a baseline; a paused refusal that ends the approval wait leads to one resume, with one approval prompt and its wait recorded.
- App: `status --refresh` reads exactly once (concurrent refreshes join one read), never registers in any state (`notInstalled` included), sees an approval plain `status` does not, reports a failed read's state, and a read the server stops waiting for is `timedOut` over the real socket.

  `task gate` runs them.
- Live: the first real run is the acceptance, recorded in the session's acceptance issue with its summary and exit status, including the re-approval measurement.

## Milestones

### M1: The broker and the runner's root and helper phases

Blocked by: PRD #19 M2 (`zeovpn quit`).

The broker and its tests. In the runner (it refuses `--phases all` until M2 adds the fixture phase): preflight, staging with digests, the one-password start and `sudo -k`, lanes in order with the safety stop, snapshots, the helper remove and install steps, the evidence folder, the summary and the exit mapping. Also the stub tests for these.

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
| Lane exits are mapped by a table per allowlisted invocation; for `--root-cases`, 69 or a cleanup fail line is the safety stop, 70 FAIL, 130 PARTIAL, 77 FAIL ("lane refused"), anything else FAIL (lead decision, 2026-12-05) | The lanes use different codes, and `--root-cases` reports a failed cleanup as 70 with a fail line rather than 69 | One global mapping (the prior session's) |
| The M1 allowlist is `--root-cases` only; PRD #4 adds its entries, exit tables and the online-set test when it merges (lead decision, 2026-12-05) | The route-slice and network-spike roles and the online list exist only on an unmerged branch; copying them would freeze a moving list | Copying the online list and role entries from the PRD #4 branch now |
| Each lane run gets a fresh per-run `bin.XXXXXX` copy, verified against the manifest; the broker runs from its own `session.XXXXXXXXXXXX` staging (lead approval, 2026-12-05) | The lane requires its three files in such a directory (it does not refuse others, so the broker enforces exactly three) and removes it when it finishes | Running lanes from the broker's staging (the lane would delete it) |
| The broker passes the lane `SUDO_UID` and `SUDO_GID` from its own sudo-set values after validating them (lead approval, 2026-12-05) | The lane takes the invoking user only from them; the broker's fixed environment must still carry them | Letting the lane inherit the broker's environment |
| After every lane run, whatever its exit, the broker's own restoration check (snapshot against R, per-run copy gone, no lane, fixture or runner process left) must pass before any app step or remnant deletion; otherwise the safety stop (buddy review, 2026-12-05) | A lane's exit 70 or 77 is its own claim; only an independent check shows the host is restored | Trusting exits without a cleanup fail line |
| Restoration is unknown between R and F (install wait, quiescence before F): any failure, abort or EOF there is the safety stop (lead decision, 2026-12-05; narrowed by the app-side failures row below) | Neither baseline describes the host while the helper is being installed | Comparing with R (the helper may be installed) or with an F not yet taken |
| The Network Extension classification stays provisional until the live session; enabled `DNSSettings` blocks; an enabled non-on-demand packet tunnel needs positive evidence that it is inactive (superseded by the later row: an enabled packet tunnel blocks even when reported disconnected); Private Relay and other mechanisms outside the archive are verified separately before PRD #4 relies on `--online-preflight-confirmed` (buddy review, 2026-12-05) | The structure was read at the desk without root; a missing match proves nothing | Treating the desk reading as final; passing a non-on-demand tunnel because no utun matched |
| An allowlisted filter's identity is checked against the installed, signed system extension, not only the stored designated requirement (buddy review, 2026-12-05) | The stored requirement describes the configured provider, not what is running | Trusting the stored requirement alone |
| The Network Extension store is read from `/Library/Preferences/com.apple.networkextension.plist` (desk-confirmed 2026-12-05) | In the desk review it held the filter, proxy and VPN configurations observed on the development host, each with its enabled state, provider and designated requirement; whether it holds every such configuration is not claimed (other mechanisms are verified separately, above); root can read it without a system tool | Parsing `scutil --nc list` (VPN services only); a system tool whose output format is undocumented |
| The runner builds the broker and lanes itself from the pinned clean tree, but takes the live app (and the runner helper inside it) from `task app:build-live` for the same `--sha`, re-verified with `Scripts/build-live-app.sh --verify` and `codesign --verify --deep --strict`; every artifact check finishes before the helper is removed (lead decision and buddy review, 2026-12-05) | Products already in `.build` cannot be tied to the reviewed SHA, while the live app has its own frozen, sealed build per SHA and run; nothing on the host changes until every artifact is known good | Taking prebuilt broker and lane products; building the live app inside the runner |
| The broker's `ready` event carries the manifest digest and the itinerary tokens; the runner refuses a `ready` that does not match the exact digest it sent and its expected itinerary, and each `step-finished` must name the outstanding token (lead decision and buddy review, 2026-12-05) | One source of truth for the step order, checked against what the runner asked for; any other event is a protocol error that aborts | A step list duplicated in Python with a cross-language test |
| The live app is replaced recoverably: the original app and helper state are recorded first, the helper removal and app quit are verified before the root lane, the replacement is staged next to `/Applications`, verified, then renamed into place with each state recorded and an inode check after each rename; baseline F is captured only after the installed executable's SHA-256, a ready helper and no outstanding lease or cleanup are verified (buddy review, 2026-12-05) | An interruption at any point leaves either the original or the verified replacement, and the record says which | Removing the installed app and copying the new one in place |
| The whole sudo and startup handshake (including the manifest writer) has a deadline; on expiry the runner closes stdin and reports. Broker events are read throughout the app and helper install, so a broker safety stop halts every further host change. After an abort or EOF, cleanup is reported verified only on a terminal `session-ended` event (buddy review, 2026-12-05) | A stuck password prompt or broker must not hang the runner, and a root safety stop must win over user-level steps | Waiting on the broker without a bound; reading its events only between steps |
| Runner exits stay distinct: 0 PASS, 1 verified FAIL, 3 verified PARTIAL, 9 safety stop or unverified restoration; lanes are graded only after their restoration check passed (buddy review, 2026-12-05) | A grade is only meaningful once the host is known restored | Grading from the lane exit alone |
| The evidence keeps the sent manifest bytes and digest exactly; the secret-pattern scan never edits evidence in place and writes a redacted `summary-share.txt` instead; dropped output or a lane log failure marks the affected checks as incomplete evidence, never PASS (buddy review, 2026-12-05) | The manifest digest must stay checkable against what was shown before the password; a check with missing output cannot be a pass | Redacting evidence files in place; grading with dropped output |
| The runner's stub test target exists but is not added to `task test` or the gate until the user decides (lead decision, 2026-12-05; superseded by the user decision below) | Changing the gate's composition is the user's call | Adding it to the gate now |
| An enabled packet tunnel blocks even when reported disconnected, until M1 establishes a reliable utun and route attribution check; the person disables enabled VPN configurations before a session. A VPN protocol class outside the tunnel provider and the known built-in classes blocks. The filter fingerprint's canonical encoding is bounded (65,536 nodes, 1 MiB). A lane log is complete only with zero drops (buddy review, 2026-12-05) | A "disconnected" report without attribution is not positive evidence; an unknown protocol cannot be classified; shared references could otherwise expand without bound; a log with drops is not complete evidence | Passing a reported-disconnected tunnel; accepting any protocol class; an unbounded encoding; counting drops but calling the log complete |
| The broker ignores terminal signals (INT, QUIT, HUP, TSTP, TTIN, TTOU); the runner turns SIGINT and SIGTERM into one `abort` (lead decision, 2026-12-05) | The broker shares the terminal and process group, so the default action would kill or stop root mid-lane without unstaging; lanes reset every signal and run in their own group | Handling SIGINT in the broker as an abort (a second path that ends the session); a separate session for sudo (it could not read the password from the terminal) |
| `task test` (and so the gate) runs the runner's stub tests, `task test:live-session-runner` (user decision, 2026-12-05) | They are hermetic and take seconds, so a runner regression fails the gate | Keeping them a separate, manual target |
| The console-lock preflight reads `ioreg -n Root -d1` in text mode, exactly one Root property line, else unreadable (buddy review, 2026-12-05) | The archive mode failed on one Mac while text mode worked; the test fixture is real output, trimmed | Parsing the `-a` property list |
| Every runner wait watches for a signal and a broker stop; the interrupted call's process group is killed and reaped before any rollback; an interrupted app-side operation (helper install or removal, quit) is followed by a status read recorded in the summary (buddy review, 2026-12-05) | A child left running could race the rollback, and the app can finish an operation its CLI no longer waits for | Waiting out each call's own timeout |
| The app replacement records each directory's device and inode and renames or deletes only matching entries; any incomplete rollback is exit 9, with unexpected entries preserved and reported (buddy review, 2026-12-05) | A path the runner did not create is never its to move or delete | Trusting names alone; exit 1 after an incomplete rollback |
| Both `sudo -k` calls run in the invoking terminal's session and their exit is checked; a failure stops the run, and after ready aborts the broker (buddy review, 2026-12-05) | sudo keeps a ticket per terminal by default, so a reset from a detached session clears nothing | Ignoring the result; running it from a detached session |
| Every launched-but-not-reset path (a refusal, a digest mismatch, an interrupt before ready) runs `sudo -k` and then `sudo -n true` in the invoking terminal; the ticket counts as cleared only when `sudo -n true` exits 1, otherwise the summary records it as unknown and the run exits 9 (buddy review, 2026-12-05) | sudo can authenticate before the broker refuses, so only the check shows whether a ticket survived | Resetting only after ready; trusting the exit of `sudo -k` alone |
| Every external call polls the broker once more after its child exits, and the runner polls again immediately before deleting the backup of the original app (buddy review, 2026-12-05) | A status read can return while a broker stop is queued; the backup is the only way back | Polling only while the child runs |
| Helper removal and quit are confirmed by their end state, polled up to 30 times 2 s apart: removal needs the app answering with the helper `notInstalled` and launchd reporting no job (exit 113); quit needs `status` exit 69 and no `ZeoVPNBar` process. Exit 69, a timeout and malformed output are told apart; an end state not reached or unreadable, including after an interrupted call, is exit 9 with the state marked unverified (buddy review, 2026-12-05) | The app can finish, or not, an operation its CLI no longer waits for | Trusting the CLI exit; a note without a verdict |
| After a failed start the launched sudo is shut down before the ticket is touched: end of input, a bounded wait (60 s, the broker unstages), then SIGTERM (relayed to the broker), then SIGKILL, signalling only that process since it shares the terminal's foreground group with the runner. The ticket counts as cleared only if it exited and `sudo -n true` is then refused; otherwise the ticket is unknown and the run exits 9. Launching sudo is covered by the signal deferral (buddy review, 2026-12-05) | A sudo still waiting for the password could authenticate after an early probe and leave a ticket the summary called cleared | Probing while the launched sudo may still run; signalling its process group |
| The ticket is unknown from the moment sudo may launch and returns to cleared only after the launched sudo has exited and `sudo -n true` is refused. The failed-start cleanup enters the ending state first, so a later SIGINT or SIGTERM is only recorded. Every session field exists before the launch and the process is registered before any setup, so cleanup works on a partial session. Each cleanup step, there and in the final cleanup, runs even if an earlier one fails; a failed step is exit 9, and an unforeseen error is exit 9 with the summary still written (buddy review, 2026-12-05) | A signal or an exception during cleanup must not skip the shutdown, the ticket probe or the summary | Setting ending only in the final cleanup; trusting the pre-launch reset |
| App-side failures (no answer after launch, approval timeout, helper install exit) do not abort: the runner records the item, the broker takes F, no further lane runs, and the final snapshot and cleanup run, so the run ends 3 (timeout) or 1 with restoration verified and the original app's backup kept. The helper state and launchd job recorded at F must match at the final snapshot, or it is exit 9 (lead decision, 2026-12-05; refined by the row below: only a known outcome) | Example 2 and the Outcome promise PARTIAL for an approval timeout; aborting during the install wait made it a safety stop with a kept recovery bundle, overstating a slow click | Keeping exit 9 and rewording example 2 |
| F is captured only after a known app-side outcome: a documented install exit confirmed by the helper state and the launchd job, a verified pending approval, or an exited app (status 69 and no process). A command timeout, a lost answer, any other exit, an unreadable or disagreeing state, or a silent running app is unconfirmed: exit 9 before F. Every exit-9 stop while the broker runs sends `abort keep-evidence <code>`, which the broker ends as a safety stop that keeps the bundle and the note whatever its own check says (buddy review, 2026-12-06) | The app can finish a submitted registration after the command goes away, so only a confirmed state may become F; the broker compares only launchd presence, so a runner-detected change (approvalRequired to ready with the job present) would otherwise unstage and lose the evidence | Treating every non-zero exit as a definitive failure; a free-text reason in the command; leaving the broker's decision to its own comparison |
| The runner's helper reads are fresh: `zeovpn status --refresh`, a read-only request flag added to the app and tool, plus `launchctl print`, at grading, before F, at F and at the final snapshot, all required equal; PARTIAL needs the validated `timedOut`/`approvalRequired` answer and a fresh `approvalRequired` (user decision, 2026-12-11) | Plain `status` answers the app's last reading, so an approval given after it could be graded PARTIAL and then become F; no existing interface read the helper afresh without registering | Treating every non-ready state as a stop (rejected by the user: it gives up the PARTIAL the Outcome promises); reading only launchd; a new baseline after a change |
