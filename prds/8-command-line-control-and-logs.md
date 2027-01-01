# PRD #8: Command-Line Control and Logs

- **Issue:** [#8](https://github.com/vtmocanu/zeo-vpn-bar/issues/8)
- **Priority:** Medium
- **Status:** Implementation complete. M1 (d8a5c0d) and M2 (f5ef6a2) implemented; live acceptance in #10 (sessions of 2026-12-01 and 2026-12-02) is partial: every asserted check passed; the helper job's state after quit was recorded for review, not asserted (inconclusive); quit while `disconnect` waits is untested, since a disconnect ends too fast to quit during it.
- **Depends on:** nothing unfinished for M1. Route and DNS fields in `status` follow whatever PRD #4 has shipped when this starts.

## Problem

Every action and observation goes through the menu bar UI. A terminal user, a script or a coding agent cannot connect or disconnect a profile, read whether it is connected, see its connection details (interface, pushed settings, the route and DNS report), or read the diagnostics that explain a failure. Live verification runs today need a person to click and read the window, and failures are hard to capture exactly.

## Outcome

A `zeovpn` command, shipped inside the app bundle, controls and observes the running app from a terminal. Everything it can do, the UI can already do; it adds no new privilege.

Acceptance examples (neutral profile names):

1. `zeovpn status --json` with the app running prints every profile with its runtime state (for example `connected`, `failed` with its cause, `cleanupPending`). For a connected profile it includes the interface, the pushed settings and, when present, the route report. It prints no secret.
2. `zeovpn connect "Profile A"` starts the attempt. When the profile needs input (a password the Keychain lacks, or a gateway challenge such as a second factor), the command says so and the user answers in the app's own prompt; the CLI never reads or prints a secret. `zeovpn disconnect "Profile A"` ends it, and the command exits once the state is final (disconnected, failed or cleanup pending), with a distinct exit status for each.
3. `zeovpn logs --follow "Profile A"` prints the attempt's bounded, redacted diagnostics as they arrive (app, engine and helper lines, as the details view shows them). `zeovpn logs` without `--follow` prints what is retained and exits.
4. With the app not running, every command fails fast with a clear message and its own exit status. It never starts the helper or talks to it directly.

## Out of scope

- Talking to the privileged helper directly. The helper trusts only the signed app by code requirement, and that stays so.
- Entering or printing secrets on the command line (passwords, passphrases, challenge answers, cookies).
- Creating, editing, importing or deleting profiles; helper install, removal or resume. These may be later additions once control and status exist.
- Remote control (another user or another machine), and an HTTP API.
- Persistent log files. Logs stay the app's bounded in-memory diagnostics; writing them to disk is a separate decision with its own retention and redaction rules.

## Modules and seams

- **App control endpoint**: the running app listens on a same-user local channel: an XPC Mach service in the user's session, or a Unix socket in the app's private container, owner-only. The decision is in M1. It accepts a closed set of requests (`status`, `connect`, `disconnect`, `logs`) as bounded, versioned frames, and refuses unknown operations. A peer is accepted only if it runs as the same user and, for XPC, only if its code requirement names the bundled CLI. Each request maps to the existing `RuntimeCoordinator` and `AppModel` calls the UI uses, so the CLI cannot reach a state the UI cannot. Resource bounds: one in-flight request per connection, a frame size cap, a small connection cap, and a bounded follow queue that drops with a marker instead of growing.
- **CLI (`zeovpn`)**: a small executable in `Contents/MacOS` or `Contents/Helpers`, signed with the app. It holds no business logic: argument parsing, the request, rendering as text or `--json`, and exit statuses.
- **Display text**: CLI text reuses the UI's fixed strings (`RuntimeText`, `UIText`, `RouteReportDisplay`), so wording stays consistent and gateway text is sanitized the same way.

## Testing decisions

- Control endpoint: in-process tests with a fake coordinator for every request, refusals (unknown operation, oversized frame, wrong user or code identity where testable), and follow-queue overflow. Follow the existing helper codec and router tests.
- CLI: argument and exit-status tests against a fake endpoint, plus golden `--json` output.
- Live: a signed-lane check that `zeovpn status` and `connect`/`disconnect` work against the installed app. It is recorded like the other live results, outside CI.

## Milestones

### M1: Read-only status and logs from the terminal
Blocked by: none.
The control endpoint (transport chosen and recorded) plus `zeovpn status [--json]` and `zeovpn logs [--follow] [PROFILE]`, in both the unsigned Development and the signed live builds, with docs (`docs/usage.md`) and the tests above. Acceptance: examples 1, 3 and 4.

- [x] Implementation: control endpoint (Unix socket, decision below), `zeovpn status [--json]`, `zeovpn logs [--follow] [--json] [PROFILE]`, Xcode tool target embedded at `Contents/Helpers/zeovpn`, bundle and signed verifiers, docs and tests (d8a5c0d). Gate green on the committed tree.
- Live check against the installed signed app: tracked in #10. Exact helper-line follow is a follow-up (#11): every current build can follow them by the helper's count of its lines. Without that count, or once it has reached its highest value, following is best-effort as before. Not tried yet in an installed build.

### M2: Connect and disconnect
Blocked by: M1.
`zeovpn connect` and `zeovpn disconnect`, including the "input needed in the app" path and final-state exit statuses, with docs and tests. Acceptance: example 2.

- [x] Implementation: `zeovpn connect|disconnect [--json] PROFILE` through the menu's own gates, owned-attempt progress, input-needed notices, the deletion hold, cleanup summaries in results, exit statuses 0/2/3/4/5/6 (75 when the app stopped first), docs and tests (f5ef6a2). Gate green on the committed tree.
- Live check against the installed signed app: tracked in #10.

## Decision Log

| Decision | Reason | Rejected alternative |
|---|---|---|
| The CLI talks to the app, not to the helper | The helper's bilateral code requirement admits only the app; the app already owns the leases, Keychain access and the runtime state machine | A second helper client, which would widen the helper's trust boundary and duplicate the runtime |
| No secrets on the command line | Arguments and terminals leak to history, process listings and logs; secrets are Keychain-only by project rule | `--password` flags or stdin prompts in the CLI |
| Logs are the existing bounded, redacted diagnostics | They are already redacted and capped; a new log store needs its own retention and privacy design | Writing unified-log or file logs in this PRD |
| One PRD, one PR per milestone; no split | M2 is a thin layer on M1's control endpoint and cannot ship without it, so splitting yields no independently valuable piece | Separate PRDs for read-only control and connect/disconnect |
| M1 transport: a same-user Unix stream socket, `control.sock` in a `0700` directory under `confstr(_CS_DARWIN_USER_DIR)` | An unsandboxed app cannot vend a Mach service without a launchd job; a LaunchAgent would need registration and approval and would start the app on demand, contradicting "app not running fails fast". The per-user Darwin directory is not purged and its path length does not depend on the user name (`sun_path` is 104 bytes) | An XPC Mach service through `SMAppService.agent`; a socket in Application Support (path length) or the temporary directory (purged) |
| Endpoint ownership: an exclusive nonblocking `flock` on `control.lock`, held from before stale-socket inspection until shutdown; only an `lstat`-verified socket owned by this user is unlinked | A connect probe cannot tell a stale socket from one between `bind` and `listen`, and two launches can race between probe and unlink | Unlinking after an `ECONNREFUSED` probe |
| Peers: `getpeereid` must match on both ends, before any byte is sent; code identity of the peer is not checked in M1 | M1 is read-only, Development builds are unsigned, and any same-user process can already read the profile store. Documented plainly: any process running as the user can read status and diagnostics. Mutating operations (M2) need a decision on signed and Development authorization first | Requiring the bundled tool's code signature in M1 |
| Bounded I/O: 4-byte length frames, request cap 4 KiB, per-frame response cap 1 MiB, absolute deadlines on the request read and every write, `SO_NOSIGPIPE`, at most 4 connections of which at most 3 follow | A stalled or slow peer holds only its own slot, and `status` always has one | Per-call socket timeouts; a single shared slot pool |
| Answers are chunked: a begin frame, one frame per profile, an end frame with the count, all from one main-actor snapshot | 128 profiles with full split-DNS lists can exceed any fixed single-frame cap | One status document per frame |
| `logs --follow`: lines produced in the app are followed exactly through a per-attempt append counter carried with the engine's diagnostics; helper lines are best-effort, by aligning consecutive polled windows, with an explicit "helper lines may be missing" marker when a changed window has no overlap (user ruling 2026-11-28) | The helper's `engine.status` has an exact-key codec and no counter; adding one is a privileged wire change needing a protocol version bump, and PRD #4 is changing the same contracts. Follow-up: a helper append counter after PRD #4 merges | Changing `engine.status` in this PRD; snapshot diffing for app-side lines too (loses repeated identical lines) |
| Route and DNS reports are not in `status` until PRD #4 merges | PRD #4's route report is not on `main`; this PRD does not pull it in | A placeholder field |
| The tool writes to the terminal only from `App/ZeoVPNCLI/main.swift`, allowlisted by exact path and token in the repository source scan; all text passes a renderer that replaces C0/C1 controls | The repository bans stdio APIs in production sources; one audited sink keeps that ban meaningful, and terminal escapes in profile names or gateway text cannot reach the terminal | Exempting the tool's whole directory |
| M2 authorization: same-user only, no peer code-signing check, for connect and disconnect too (user ruling 2026-11-28) | Any process that can run as the user can exec the bundled `zeovpn`, so a code requirement on the socket peer proves only which binary spoke, not who drove it; that process can already quit or kill the app. Documented: same-user processes can start or stop saved profiles | A signed-peer requirement with an unsigned-build refusal path; an opt-in setting; per-action confirmation in the app |
| An action follows only the attempt it owns: a connect passes its own `AttemptID` to the runtime, so the attempt is known before any engine work runs; a disconnect names the attempt from the mirror and the runtime refuses it as stale unless that attempt is current or its own teardown is under way | A profile-wide subscription could claim a concurrent UI or CLI attempt, and a stale mirror could end a newer attempt | Watching the profile's state; reading the shared UI message for the result |
| The final result is held outside the bounded stream queue and sent last, then `followEnd`; exit statuses come from the observed final state (`failed(.userCancelled)` is a failure), with `deleted` its own status | A lossy progress queue must never drop the one frame that ends the exchange; the PRD asks for a distinct status per final state | One status for every non-success |
| A deletion in the app holds an action's first final state: the action ends `deleted` as soon as a delete returns with the profile gone from the catalog; while it stays listed, the held result goes out only after every outstanding delete of that profile has returned | A successful delete first publishes `disconnected`, which would read as `endedDisconnected`; a later state must not overwrite a reached connect | Ending the actions before the delete starts (wrong when the delete fails) |
