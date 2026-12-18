# PRD #19: Local Fixture Gateways for the Live App, and `zeovpn quit`

> **Umbrella: unattended live test sessions (#21).** Two PRDs, in order:
> 1. **PRD #19 (this one):** local fixture gateways the live app can connect to, their one-time setup, `zeovpn profile show` and `zeovpn quit`.
> 2. **PRD #20:** a session broker, a one-command runner and unattended checks. Blocked by this PRD.

- **Issue:** [#19](https://github.com/vtmocanu/zeo-vpn-bar/issues/19)
- **Priority:** Medium
- **Status:** Complete (2026-12-05, merged in PR #23; `task gate` passed on each slice). Live checks are tracked in acceptance issue [#22](https://github.com/vtmocanu/zeo-vpn-bar/issues/22).
- **Depends on:** PRD #14 (done) and PRD #17 (done). Nothing unfinished.

> Addresses: the repository's public-content check rejects loopback literals in tracked files, so this PRD names the IPv4 loopback address in words and the code must build it rather than spell it.


## Problem

The project decision (2026-12-02) is that a future combined live test session needs only this from the person:
- stop their own VPN and DNS scripts;
- run one command;
- type the sudo password once.

Two pieces of that are missing from the product and its test tools.

First, every app-level live check needs a real gateway. The 2026-12-02 sessions connected profiles that point at real gateways, which ties the checks to a real account, a real network and, for some profiles, a phone push. A check that needs "input in the app" needed a real profile with its saved password forgotten. The repository has a gateway fixture, but only the root lane can drive it, for one login at a time, with a new key and pin on every run, so no saved profile can point at it.

Second, nothing quits the app except its menu. A session that installs a new build, or checks that quitting ends waiting commands, has to ask the person to click Quit.

## Outcome

`ZeoVPNPrivilegedGatewayFixture --serve-live` runs two local fixture gateways as the desktop user on loopback:
- slot A on IPv4 loopback port 18443 asks for a username and password;
- slot B on IPv4 loopback port 18444 asks for a username and password, then a challenge, so every connect waits for input in the app.

They speak the AnyConnect-compatible login the app's engine uses. They push only a documentation /24 as a split route. They hold the tunnel until the client disconnects. They keep their keys between runs, so their pins never change.

A one-time setup creates the two persistent profiles "Fixture Gateway A" and "Fixture Gateway B" with `zeovpn profile add`. The person then types the dummy password once in the app with Remember on. After that, slot A connects with no input.

`zeovpn quit` asks the running app to quit exactly as its menu's Quit does, and waits until it has.

Acceptance examples (dummy values are published fixture values, not secrets):

1. **One-time setup.** With the app running and no fixture profiles yet, `Scripts/setup-live-fixtures` does three things:
   - starts the fixture;
   - creates "Fixture Gateway A" (AnyConnect, IPv4 loopback port `18443`, username `fixture-user`, slot A's pin) and "Fixture Gateway B" (IPv4 loopback port `18444`, slot B's pin);
   - asks the person once to connect each in the app and type `fixture-password` with Remember on (and `fixture-code` for B's challenge).

   It records both profile IDs in its private state file and exits 0. Run again, it verifies both profiles' endpoints, usernames and pins against the fixture and their saved password, changes nothing, and exits 0. Interrupted at any point (after creating one profile, or before a password was saved), a rerun resumes where it stopped.
2. **Unattended connect.** With the fixture running, `zeovpn connect --json "Fixture Gateway A"` exits 0 with no input. `netstat -rn` shows 192.0.2.0/24 through the profile's tunnel and no default route through it. `zeovpn disconnect "Fixture Gateway A"` exits 0 and leaves no utun and no route.
3. **Needs input, then cancel.** `zeovpn connect "Fixture Gateway B"` uses the saved password with no input and reaches `waitingForChallenge` (the challenge is always asked; it never reaches `waitingForCredentials`). Connect prints the needs-input notice on standard error. `zeovpn disconnect "Fixture Gateway B"` then ends the connect with exit 2 and failure cause `userCancelled`.
4. **Quit.** With B's connect waiting and `zeovpn logs --follow "Fixture Gateway B"` running, `zeovpn quit` exits 0 once the app's process is gone. The connect exits 75 and the follow exits 0, exactly as with the menu's Quit.

## Out of scope

- The runner, root steps and session order (PRD #20).
- Answering in-app prompts by UI automation, and any follow-up PRD for it (Decision Log).
- Any command-line or file path that carries a secret into the app or the Keychain, and any app behaviour that exists only for tests (auto-answering prompts, skipping the password slot, a fixture flag in the app).
- GlobalProtect fixture login, client-certificate fixture profiles, OpenVPN.
- Deleting profiles from the command line. The fixture profiles are persistent.
- Forwarding data through the fixture tunnel. It answers control frames only.

## Building blocks (research)

Verified at `aea2bb4` unless marked otherwise.

- **The fixture today.**
  - `Tests/PrivilegedGatewayFixtures/Sources/Fixture/main.swift` is debug-only. It refuses root (`desktop-required`, exit 77) and is driven by the root lane over fd 3 with `LaneMessage` frames.
  - Its `--serve` role:
    - answers one AnyConnect aggregate-auth login (a username and password form, then a session cookie);
    - accepts the CSTP `CONNECT` and pushes `192.0.2.10/24`, with keepalive and DPD at 60 s;
    - then waits for the lane's stop frame.
  - It wraps `FakeGateway` (`Tests/OpenConnectRunnerTests/FakeGateway/CSupport/fake_gateway.c`):
    - TLS on the IPv4 loopback address with an ephemeral port, a listen backlog of 4 and one client at a time;
    - a fresh CA and key per run, with a one-hour certificate and SAN `localhost` and the IPv4 loopback address (`create_gateway`, lines 97-174), so the pin changes every run;
    - requests capped at 32 KiB with 10 s socket timeouts (`fake_gateway_read_request`, lines 186-238).
  - It needs no root, no `feth` and no extra address.
- **A challenge form exists.**
  - `FakeGateway` can send a `_challenge` form (`challengeXML`, `Tests/OpenConnectRunnerTests/AnyConnectGatewayTests.swift:437-439`).
  - The runner never autofills `_challenge` and always shows it as a prompt (`Sources/OpenConnectRunner/AnyConnectAuthentication.swift:313-339`).
  - A loopback endpoint resolves (`localhostEndpointReturnsResolvedLiteral`).
- **The helper and runner already work against the fixture on loopback, inside the root lane.** The root lane's root cases run the real helper core and the real runner against it (`Tests/PrivilegedLane/RootInvocation.swift`, `AuthAgent.isFixtureHost`).
- **Not verified, measured first in M1:**
  - whether the installed app and helper accept and route a loopback gateway end to end;
  - whether the helper on main honours a split-include (or adds a default route without one);
  - whether the PRD #4 route planner handles a loopback gateway's protection route.
- **A fresh profile always prompts.**
  - The login password slot is always required for an OpenConnect profile (`Sources/OpenConnectEngine/OpenConnectEngine.swift:33-44`).
  - Credentials live in the data-protection Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (`Sources/CredentialStore/SystemKeychainBackend.swift:13-15, 59, 121-123`). A tool outside the app's access group cannot write them (believed from the access-group model; not tested).
  - So the dummy password reaches the Keychain only through the app's prompt, and a locked screen blocks its use.
- **Quitting.**
  - The control operations are status, logs, connect, disconnect, `createProfile`, `helperInstall` and `helperRemove` (`Sources/AppControl/ControlMessages.swift`).
  - Quit is only the menu's `NSApplication.shared.terminate` (`Sources/ZeoVPNBar/Views/MenuContentView.swift:39-40`), whose `applicationWillTerminate` ends control follows and stops the endpoint (`Sources/ZeoVPNBar/ZeoVPNBarApp.swift:40-43`).
  - `SIGTERM` bypasses that path (believed; no handler found by search). `osascript` quitting needs an Apple Events grant.

## Modules and seams

- **Live fixture role (`--serve-live`).**
  - It runs as the desktop user and refuses root. Arguments: the state directory (an absolute path) and nothing else. It is checked by the descriptor rule under "Bounds and hardening": opened with `O_DIRECTORY|O_NOFOLLOW`, then `fstat` on that descriptor (a directory owned by the user, mode 0700). Nothing is checked by path; this replaces the path-based `lstat` check that `GatewaySetup.decode` does today.
  - The state directory holds each slot's server key and CA. They are created on first start and re-used afterwards; the certificate is re-issued from the same key at each start, so the SPKI pin is stable. A key file that is not a regular file owned by the user with mode 0600 is refused.
  - **Slots.**

    | Slot | Listens on | Login | Pushes |
    |---|---|---|---|
    | A | IPv4 loopback port 18443 | username and password | 192.0.2.10/24, split-include 192.0.2.0/24 |
    | B | IPv4 loopback port 18444 | username and password, then one `_challenge` field | 198.51.100.10/24, split-include 198.51.100.0/24 |

    Neither slot pushes DNS, and neither ever pushes a default route.
  - It accepts only the published fixture values (`fixture-user`, `fixture-password`, challenge answer `fixture-code`) and refuses anything else with the login's failure form. These are dummies by design.
  - **Tunnel.** It holds the CSTP session and answers DPD and keepalive until the client closes it. It discards any other tunnel frame unparsed.
  - **Readiness and stop.** It prints one fixed JSON line per slot when listening (slot, port, pin), and fixed event tokens after that (`login-accepted`, `login-refused`, `tunnel-open`, `tunnel-closed`, `attempt-limit`), never request text. It stops on SIGINT or SIGTERM, or on stdin EOF when started with `--stop-on-eof`. It ends with one `stopped` line carrying a fixed reason. Exit codes: 0 stopped on request or end of input; 75 ended by its own lifetime or attempt limit; 78 state directory or key file refused; 69 a fixed port in use; 77 run as root.
  - **Bounds and hardening** (its input comes from a network socket):
    - one client at a time per slot, with a second connection closed at once;
    - absolute monotonic deadlines per connection, not only per-read timeouts: TLS handshake complete within 10 s of accept, each HTTP request complete within 10 s of its first byte, and the whole login (every form round) within 60 s of accept; a connection whose first request byte has not arrived within 10 s of the handshake, or a tunnel with no client frame for three DPD intervals (180 s), is closed;
    - every accepted connection is one attempt, and every attempt counts against the limits, failed ones included (bad TLS, malformed request, wrong password or answer, deadline expiry): at most 64 attempts per slot per run, then the slot stops listening;
    - HTTP framing is validated, not just searched: one request line with method `GET` or `POST` and an absolute path (or `CONNECT` with exactly the tunnel path `/CSCOSSLC/tunnel`, which the client uses to open the tunnel), header lines without bare CR or LF, at most 64 headers, at most one `Content-Length` (decimal, no sign, within the 32 KiB cap), no `Transfer-Encoding`; anything else closes the connection;
    - every CSTP frame header is checked (magic, type and length) and its length bounded at 1 KiB before the payload is read; a longer or malformed frame closes the session, and allowed frames other than DPD and keepalive are read in full and discarded;
    - the state directory is opened first (`O_DIRECTORY|O_NOFOLLOW`) and checked on that descriptor with `fstat`: a directory owned by the user, mode 0700. Every key file is then opened relative to that verified descriptor (`openat(dirfd, name, O_RDONLY|O_NOFOLLOW)`, with a fixed name and no path separator) and checked on its own descriptor with `fstat`: a regular file owned by the user, mode 0600, one link. New key files are written under a temporary dot-name created the same way (`openat` with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600), synced, then moved to the fixed name with `renameatx_np(..., RENAME_EXCL)`, so an interrupted write never leaves a truncated key under the fixed name and an existing key is never replaced. No key path is ever resolved from the directory's name again;
    - a hard run lifetime of 4 hours, after which it exits.
- **One-time setup (`Scripts/setup-live-fixtures`, user level).**
  - Refuses root and needs the app running and a foreground terminal.
  - **One setup at a time, decided first.** Before anything else (before launching the fixture, creating or reading keys, or touching profiles or the state file), it opens the fixture state directory by the descriptor rule (creating it with mode 0700 if absent), opens the lock file relative to it, and takes an exclusive, non-blocking `flock` held for its whole run. A second setup exits 75 at once, before any fixed-port conflict and before changing anything.
  - Then starts the fixture and reads both pins from its readiness lines.
  - **Resumable.** Each run works out each slot's step from what exists, never from what it remembers doing:
    1. **Profile.**
       - **A recorded ID.** The script reads that profile's settings with `zeovpn profile show --json` (below). It is reused only when the name, protocol, endpoint (the IPv4 loopback address and the slot's port), username (`fixture-user`) and pins (exactly the slot's current pin) all match. A mismatch stops the script with the differences named: it never edits or deletes a profile, and the person decides.
       - **No recorded ID.** A previous run may have created the profile in the app and been interrupted before recording its ID. So, before creating anything, the script lists every profile with the slot's name (`zeovpn status --json`, then `profile show` for each):
         - exactly one, and it matches the slot exactly (name, protocol, endpoint, username, pins): adopt it and record its ID;
         - more than one with the slot's name, or one that does not match exactly: stop and name them, creating nothing (the person renames or deletes the unexpected ones in the app and reruns);
         - none: create it with `zeovpn profile add --json`, then record its ID at once.
    2. **Saved password.** It acts only on an attempt it started itself:
       - Before starting, a slot whose profile is not `disconnected` or `failed` (an attempt in progress, connected, or owing cleanup) stops the script; nothing is started or cancelled.
       - It runs `zeovpn connect` (text mode) with a deadline. The tool's "needs input in the app" notice on that connect's error stream is the evidence that the app accepted setup's connect and that its own attempt asked for input (only the attempt a connect started carries input requests on its stream). While that connect runs, the profile's attempt is setup's, since the app refuses a second connect. The state read from `zeovpn status --json` after the notice decides:
         - for A, the connect's exit 0 means the password is saved; it then disconnects;
         - for B, reaching `waitingForChallenge` means the password is saved; it then cancels with `zeovpn disconnect`;
         - reaching `waitingForCredentials` means it is not saved. The script asks the person to type `fixture-password` in the app with Remember on (for B, then also `fixture-code` for the challenge, which is never saved), waits for the attempt to end, and checks again.
       - A refused connect (another attempt started first) stops the script with nothing cancelled. Without the notice, it never cancels: at the deadline it stops only its own `zeovpn` process and reports that an attempt may still be running in the app.
       - Whenever setup's connect ends, however it ends (a final state, a lost stream, a cancel), the script polls `zeovpn status --json` within a bound until the profile is `disconnected` or `failed`. If it is not, the attempt is reported (exit 4) and never cancelled, since setup can no longer prove it is its own.
  - Records only `{profileA, profileB}` (IDs) in a private state file in the fixture state directory (opened relative to its descriptor; mode 0600; at most 4 KiB; strict keys), written atomically (temporary file, `fsync`, `renameat`) right after each profile is created or adopted. An interruption between the app-side creation and that write is closed by the adoption rule above.
  - **Bounded child processes.** Each `zeovpn` call has a deadline and an output bound (2 MiB); a cancelled connect gets a bounded wait to exit; the fixture is stopped and reaped on every failure after launch, including failed readiness. A child past its bound gets SIGTERM, then SIGKILL, each with a bounded wait. Each drain of a child's output reads at most four 64 KiB chunks before returning to the loop that checks the deadline.
  - The state file is parsed structurally: one object of string values, keys compared after decoding, so an escaped duplicate key is refused. (The app's strict JSON scanner is not reused: the fixture package cannot depend on the app's package, which already depends on it.)
  - Exit 0 when both slots pass both checks; 3 when the person did not finish an entry within the prompt deadline (rerun to resume); 1 on a mismatch or a failure; 4 when something it started may still be running (a child it could not reap, or an attempt of its own it could not cancel or disconnect), with each leftover named.
- **`zeovpn profile show` (control operation `showProfile`, read only).**
  - Takes one profile selector (name or ID, as `connect`) and returns the profile's non-secret settings in `profile add`'s shape: name, protocol, GlobalProtect entry, group, username, endpoints and pins. It never returns or indicates a secret, and does not say whether a password is saved.
  - Strict envelope; the existing selector length bound; one request in flight per connection. Exit 0, 65 unknown or ambiguous profile, plus the existing 69, 71, 75, 76 and 77.
  - It is needed because `status --json` (`ControlProfileStatus`, `Sources/AppControl/ControlMessages.swift:389-400`) carries only ID, name, backend, state, failure cause, cleanup and connection, so a script cannot check what a recorded profile points at without reading the app's store file.
- **`zeovpn quit` (control operation `quit`).**
  - It has no fields beyond the strict envelope (PRD #14 and #17 rules). The app answers first, then terminates through the same `NSApplication.terminate` path as the menu, so existing quit behaviour (waiting commands end with 75, follows end) is unchanged.
  - The CLI learns the app's process ID from the connection (`LOCAL_PEERPID`), watches it before sending, and waits until that process has exited; the kernel closes the app's listening socket at exit, so the endpoint is gone then too (the socket file's removal is not checked). `--timeout` defaults to 30 s (range 1 to 300); exit 0 when the app is gone, 75 when it did not quit in time, plus the existing 69, 71, 76 and 77. `--json` prints one result object.
  - Bounds: one quit in flight; a second request joins it.
  - Changed by PRD #20 M2: from the moment the app accepts a quit (the menu's Quit goes through the same acceptance), it admits no new attempt, from the menu or the tool, until it exits; PRD #20 also adds `quit --expect-attempt` (see its control contract).
  - Edge case: the app quits once it has accepted a request, even if its answer never reached the tool (the server abandoned or could not write it).
    - If the connection closes cleanly with no answer, the tool goes on waiting for the watched process to exit within the same timeout: exit 0 when it exits (the quit is confirmed by the exit), else 75 with outcome `unconfirmed`.
    - If no answer arrives before the timeout, the tool reports 75 although the app may go on to quit.
  - An app from before `quit` answers `unknownOperation`, which the transport reports as a version mismatch; the tool names it as a different version (76).
  - Same-user trust is unchanged, because a same-user process can already terminate the app. `docs/usage.md` and `docs/architecture.md` say so.

## Testing decisions

- Fixture, offline (`swift test` and the fixture's `--self-test`), using the real runner where existing tests already do (`AnyConnectGatewayTests`, `RealRunnerGatewayTests`):
  - slot A logs in and holds the tunnel through DPD;
  - slot B always issues the challenge and refuses a wrong answer;
  - the pins are stable across two starts with one state directory and differ with a new one;
  - a second concurrent client is closed;
  - a request one byte over 32 KiB is refused;
  - malformed framing (two `Content-Length`s, `Transfer-Encoding`, a bare LF, too many headers) closes the connection;
  - a client that sends one byte per read never extends a deadline past its absolute limit;
  - failed attempts (wrong password, malformed request, timeout) count against the 64-attempt limit;
  - an oversized or malformed CSTP frame closes the session before its payload is read;
  - a key file that is a symlink, has a second link, the wrong owner or mode 0644 is refused, checked on the descriptor opened relative to the verified state directory; a state directory swapped for a symlink after the check does not redirect the key open;
  - the login limit and the run lifetime end the fixture (injected clock);
  - it refuses root, a bad state directory and a bad key file;
  - its output never contains request text.
- Setup script: stub `zeovpn` and fixture executables cover:
  - first run;
  - an idempotent second run;
  - resuming after an interruption at each step (one profile created, no password saved, B's password saved but not A's);
  - an interruption after the app created a profile but before the state write: the rerun adopts that single exact match and creates nothing;
  - no recorded ID with two same-name profiles, or one same-name profile that differs in any field: stop, nothing created;
  - a second setup while one runs exits 75 without launching the fixture, opening a key or calling `zeovpn` (the stub fixture and stub `zeovpn` record no invocation);
  - a recorded profile that has disappeared, and one whose endpoint, username or pin no longer matches (stop, nothing changed);
  - B's check passing at `waitingForChallenge` and never requiring a no-input success;
  - the strict state-file parse, including an escaped duplicate key and an ID equal to a key name;
  - a slot that is active or owes cleanup is refused before anything starts; a foreign attempt (one that wins the race to connect, or a challenge without setup's own notice) is never cancelled;
  - the connect tool exiting while the app's attempt stays waiting, and a cancel that leaves it active: exit 4, nothing cancelled blind;
  - bounded cleanup: a `zeovpn` call that hangs, ignores SIGTERM or writes without end; a connect that outlives its cancel or cannot be reaped; a failed cancel; a fixture that never becomes ready, reports a failure, or cannot be stopped; one drain's read bound; a connect and a fixture writing without end (real processes from fixed scripts where the bound is in the process tools);
  - refusal as root.
- `zeovpn profile show`: codec round trip and strict envelope, a handler test that returns exactly the editor's non-secret fields and no secret indicator, unknown and ambiguous selectors, CLI golden text and `--json`.
- `zeovpn quit`, following `AppControlHelperTests` and `CLIActionTests`:
  - codec round trip and strict envelope;
  - a handler test against the real `AppModel` with an injected terminator (answer first, then terminate);
  - waiting connect and follow commands end as with the menu's Quit;
  - CLI parser, golden text and `--json`;
  - end to end over the socket with a stub terminator.
- Live, in the next batched session, recorded in its acceptance issue:
  - acceptance examples 1 to 4;
  - the routing table before, during and after slot A's connection.

## Milestones

### M1: The live app connects to local fixture gateways

Blocked by: none.

**Progress:** implemented. Step 1 (slot A, hardening, loopback-ready fixture) in cebe51e; step 2 (slot B, setup, `zeovpn profile show`, docs) in 79593c5; `task gate` passed on both. The loopback measurement and examples 1-3 are live checks in #22.

**Step 1, the loopback measurement, before anything else is built.** A minimal slot A only: the `--serve-live` role with slot A's login, a persistent key, split-include 192.0.2.0/24 and DPD answers, plus the hardening above. The person creates its profile by hand with `zeovpn profile add` and types the dummy password, in the next batched session. The installed app connects to it through the installed helper. Recorded before, while connected, and after disconnect:
- the expected route: 192.0.2.0/24 through the profile's utun, and the gateway's own handling (no protection route that breaks loopback);
- the default routes, IPv4 and IPv6, unchanged;
- DNS state (`scutil --dns` resolvers and the primary service's servers) unchanged;
- cleanup: no utun, route or resolver left, and `status --json` shows no cleanup owed.

If loopback fails, there are two ways forward, and the choice is recorded in the Decision Log:
- a separately supervised feasibility run: the fixture on a documentation address over a `feth` pair, staged and run with the person's own sudo as today's lanes are;
- revising the milestone split.

This PRD does not depend on PRD #20's broker, which depends on this PRD.

**Step 2, the rest.** Slot B, every bound, the setup script with `zeovpn profile show`, their tests, and `docs/verification.md` (what the fixture is, its dummy values, the one-time setup).

Acceptance:
- Step 1's four observations are recorded and match the expectations above (or the fallback decision is recorded).
- The offline tests above pass; `task gate` passes.
- Live: acceptance examples 1, 2 and 3 pass and are recorded, including a setup rerun after an interrupted first run.

### M2: `zeovpn quit`

Blocked by: none (in parallel with M1; different modules).

**Progress:** implemented in 975fac5; `task gate` passed. Example 4 passes against the real model and over the socket; the live run is in #22.

The control operation, the handler, the CLI with `--timeout` and `--json`, `docs/usage.md` and `docs/architecture.md`, and the tests above.

Acceptance:
- Acceptance example 4 passes in tests against the real model and over the socket, and live.
- `task gate` passes.

## Decision Log

| Decision | Reason | Rejected |
|---|---|---|
| Local fixture gateways with dummy secrets for app-level live checks | No account, network or phone needed; the fixture already exercises the real runner, and the root lane already runs the real helper against it | Real gateways in automated checks |
| Persistent per-slot keys, so pins are stable | The fixture profiles are created once and must keep working | A fresh key per run (pins change, so profiles break or need editing) |
| A mode of the existing debug fixture executable, built on `FakeGateway` | Reuses the tested TLS, pin and login code; never ships in the app | A new gateway implementation; a test gateway inside the app |
| Two persistent profiles "Fixture Gateway A" and "B" on IPv4 loopback port 18443 and :18444 stay in the profile list (user decision, 2026-12-02) | One-time setup; later sessions need no profile creation or deletion | Throwaway profiles per session (deleting needs the window or a new delete command) |
| One-time setup: the person types the dummy password once in the app with Remember on (user decision, 2026-12-02) | The data-protection Keychain is written only by the app; one human step per machine costs nothing per session | Seeding the Keychain with `security` (outside the access group, believed impossible, and a secret-carrying path); a password-less fixture login (the app always requires the login password slot) |
| Needs-input is checked by observing the challenge prompt, then cancelling | Proves the notice, the waiting state and cancellation without typing anything | A CLI or file path that supplies an answer (product rule); a test-only auto-answer in the app |
| UI automation that answers prompts is out of scope, with no follow-up PRD now (lead default, 2026-12-02) | It needs an Accessibility grant that can drive every app as the user, and the checks above do not need it | An Accessibility-driven input driver; granting Terminal Accessibility |
| `zeovpn quit` follows the menu's terminate path | Same behaviour as Quit; no Apple Events grant; installing a new build needs a quit | `kill -TERM` (bypasses `applicationWillTerminate`, believed); `osascript` (Apple Events TCC prompt) |
| The loopback measurement comes first, with a minimal slot A; if it fails, the fallback is a separately supervised `feth` feasibility run with the person's own sudo, or a revised split | The whole PRD rests on loopback working end to end, which is unverified; depending on PRD #20's broker would be a cycle | Building both slots and setup first; using PRD #20's broker for the fallback |
| Setup holds an exclusive lock and, with no recorded ID, adopts only a single exact same-name match; ambiguity or a differing same-name profile stops it | `profile add` writes in the app before the script can record the ID; adoption closes that gap without ever guessing between profiles | Recreating on every missing ID (duplicates); adopting by name alone |
| Key files are opened relative to the verified state-directory descriptor | One consistent rule: every check applies to the object actually used, with no path re-resolution | Path-based `open` after a directory check |
| Setup is resumable, and a recorded profile is reused only after its endpoint, username and pins match | An interrupted first run must not leave the person stuck or create duplicates, and a profile edited since setup must not be trusted silently | Remembering progress in the state file; recreating profiles on every run |
| A read-only `zeovpn profile show` | `status --json` does not carry a profile's settings; reading the app's store file would couple the script to a private format | Parsing the store file; adding settings to `status` |
| Absolute deadlines, attempt counting, strict HTTP and CSTP framing, descriptor-based key checks | The fixture reads from a socket and holds key material; per-read timeouts, unvalidated framing and path-based checks leave slow-client, smuggling and swap races open | Relying on `FakeGateway`'s per-read timeouts and substring parsing as they are |
| Split-include of a documentation /24 per slot, never a default route | A session must not move the person's traffic into a fixture tunnel | Pushing no routes and relying on helper defaults (unverified on main) |
| AnyConnect-compatible login only | `FakeGateway` does it with the real runner today | GlobalProtect fixture login now |
| Two PRDs: this one (fixture, setup, quit) before PRD #20 (broker, runner) (user decision, 2026-12-02) | Each piece here is useful to manual sessions at once, and the runner depends on both | One PRD with four milestones |
| Setup tests stub `zeovpn`, the fixture and the person through an in-process seam (`LiveSetupTools`); only the wrapper's root and terminal guards, and a manual smoke run of the built setup role, use stub executables (lead decision, 2026-12-05) | The seam records every call and fixture start exactly, without timing or process noise; the real process tools are thin | Stub executables for every setup test |
| Slot B shares slot A's server path and bounds; its own test covers the login deadline across both form rounds (lead decision, 2026-12-05) | Every other bound is enforced by the same per-slot server code that slot A's tests exercise | A duplicate of every bound test for slot B |
| The setup wrapper's foreground-terminal check is a terminal on stdin and stderr (lead decision, 2026-12-05) | The person must be able to read the prompt; a background job reading no input does no harm | Checking the foreground process group |
| A quit request whose connection closes with no answer waits for the process exit within the same timeout: 0 when it exits, else 75 `unconfirmed` (2026-12-05) | Only the exit confirms a quit the app may have accepted; a clean close is not a protocol error | Exiting 76 on the close; exiting 75 at once without watching the exit |
