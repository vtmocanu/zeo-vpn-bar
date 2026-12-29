# PRD #47: Automatic Reconnect

- **Issue:** [#47](https://github.com/vtmocanu/zeo-vpn-bar/issues/47)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Not started
- **Depends on:** Nothing unfinished. Works with today's menu, window and editor form.
- **Design mock:** the "If the connection drops" group of `prds/mockups/40-ux-redesign/editor-general.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference for the option's wording. Small deviations for consistency with the app are expected; a larger one is listed in the PR body under `Mock deviations` with its reason.
- **The retry state has no mock.** The Reconnecting rows in `popover-states.html` and `window-states.html` show the engine's own in-tunnel recovery (with Disconnect and no counter), which is a different state. This PRD's text defines the retry state; it uses the same "working" tone as connecting.
- Live behaviour (sleep, network change) goes on the live acceptance issue #52.

## Problem

The VPN engine recovers a brief drop by itself. When it cannot, the attempt ends, the lease is released, and the profile stays down until the user notices and connects again. After sleep or a network change this is routine.

## Outcome

A per-profile option, "Start a new connection automatically if this one ends". When an established connection ends because the gateway became unreachable, the app starts a fresh attempt: bounded, visible and cancellable. It stops and says why whenever the user is needed or the cause is not clearly the network.

Acceptance examples:

1. Option on, connected, then the gateway becomes unreachable and the attempt ends: the profile shows "Reconnecting, try 1 of 5" with Cancel, waits 2 seconds, and starts a new attempt once the ended attempt's cleanup is confirmed. If that try also cannot reach the gateway, try 2 follows after 5 seconds. When the gateway answers, the profile is connected.
2. A retry needs a password or a second factor: retries stop, the profile shows the sign-in prompt as a manual connect would, and no further automatic attempt starts whatever the user does next.
3. Five tries fail: the profile shows failed with "Gave up after 5 tries" and stays down.
4. The user presses Disconnect or Cancel (in the app or with `zeovpn disconnect`), presses Connect, edits or deletes the profile, quits, or starts helper removal while a retry is waiting: the queued retry never starts. A manual Connect starts its own attempt at once.
5. A connection that drops within 10 minutes of an automatic reconnect continues the same count; a tunnel that connects and drops repeatedly reaches "Gave up" instead of looping.
6. A first manual connect that fails with the gateway unreachable does not retry: only an established connection starts a sequence.
7. Option off: behaviour is exactly today's.

## Out of scope

- Changing the engine's own in-tunnel recovery. The option does not turn that off, and its label says so.
- Connect at login (PRD #54).
- Notifications for retries and giving up (tracked in #55, needs PRD #49).
- Retrying after a timeout, an engine exit or crash, or a session the gateway ended. See the Decision Log.

## Modules and seams

- **`ReconnectPolicy` (new, pure, in `VPNRuntime`).** Decides from: the ended attempt's `RuntimeFailureCause`, whether that attempt had reached connected, whether it was started by the supervisor, the tries used, and how long the last connection lasted. Output: retry after a delay, or stop with a reason. It takes no clock.
  - Eligible causes (exhaustive): `gatewayUnreachable`, `gatewayRouteUnusable`, `ipChangedOnReconnect`. Each is a classified transport or address-change failure. They can occur before sign-in or during tunnel setup after sign-in, and a fresh retry may sign in again; the bounds below are what limit that.
  - Never eligible: every other case, namely `userCancelled`, `authenticationRejected`, `pinMismatch`, `samlRequired`, `unsupportedForm`, `invalidAuthResult`, `sessionRejected`, `timedOut` (both phases), `engineExited`, `engineCrashed`, `processExited`, `runnerUntrusted`, `helperDenied`, `helperStopped`, `cleanupFailed`, `credentialStoreFailure`, `identityUnavailable`, `identityFileFailed`, `interfaceUnavailable`, `launchFailed`, `invalidMetadata`. A cause added later is not eligible until listed; the classification is a `switch` with no default.
  - Start rule: an attempt that had reached connected ends with an eligible cause.
  - Continue rule: a supervisor-started try ends with an eligible cause before reaching connected.
  - Bounds: 5 tries per sequence, delays 2, 5, 15, 30, 60 seconds. The count resets only after a connection has stayed up for 10 minutes. At most 10 automatic tries per profile in any rolling hour. One sequence per profile.
- **Attempt end report (new runtime fact).** Terminal states carry no attempt identity and a lease release can return unconfirmed. The runtime reports, per ended attempt: its `AttemptID`, cause, whether it reached connected, and a cleanup result that is "confirmed" only when no lease was created or its release or recovery was confirmed, with no create still outstanding and no unresolved lease intent. The supervisor acts on this report, never on `disconnected` or `failed` alone.
- **`ReconnectSupervisor` (new, in the app model layer).** Owns one sequence per profile, identified by a token.
  - Starts a try only through the existing `connect`, so every existing check applies, and only after a confirmed cleanup report. Immediately before calling `connect`, including after any suspension, it rechecks the token and that the profile still offers Connect.
  - Stops on: any waiting-for-user state in a try, an ineligible cause, an unconfirmed cleanup, Connect unavailable, the try or hourly limit.
  - Cancel triggers, which invalidate the token: Disconnect or Cancel from any surface, a manual Connect (which supersedes the sequence), profile edit or deletion, storage recovery, quit accepted, helper removal started, the option turned off.
  - Command line: today a plain `zeovpn disconnect` returns at once for a `failed` profile, which is the state a waiting retry is in, and reaches the coordinator directly for a live attempt. The retry invalidation is therefore placed before that state-specific early return. `disconnectAttempt` keeps its expected-attempt guard, so a stale request cannot cancel a newer sequence.
  - Restoring profiles from a backup and entering storage recovery invalidate every sequence before the restored catalog becomes visible.
  - Delays use the system's continuous clock; after wake, a pending delay starts again from zero.
- **`LocalPreferences` store (new, in `ProfileStore`). This PRD owns it; PRD #46, #49 and #54 add keys.**
  - A separate file beside the profile file, with its own schema version: an app section and a per-profile section keyed by `ProfileID`. The profile file and its schema are not changed, so older builds keep reading profiles.
  - Written with the store's atomic writer. Missing file: defaults. Unreadable file: defaults, the file is kept aside for diagnostics, and profile storage is unaffected. A newer schema version: defaults, file untouched, changes refused with a message. Bounded to 256 KiB and one entry per existing profile; entries for unknown profiles are dropped at load.
  - Restoring profiles from a backup clears every profile's automatic-action flags (this PRD's option, and later connect at login), so a restored profile never regains an old automatic action silently. Order: the flags are cleared and that write is confirmed before the restored catalog is written or shown. If the clearing write fails, the restore is refused. If the app stops between the two writes, the flags are already cleared and the old catalog is still in place, which is safe.
  - Read-modify-write keeps keys this build does not know, inside a version it does know, so a later key survives an edit made by an earlier milestone's code.
  - Values that conflict on read are resolved without failing the file; each PRD that adds a key states its rule.
  - The app's sources do not use `UserDefaults` (a source-scan test forbids it); this store is the replacement.
- **Profile option `reconnectAutomatically`** (default off), stored in `LocalPreferences`. The editor option goes in the General tab when PRD #43 has landed, otherwise in today's form.
- **Retry state.** Not a `ProfileRuntimeState`: the profile's runtime state stays `failed` while a retry waits, and the supervisor publishes "try n of 5, next in s" beside it. `ConnectControl` keeps offering Connect, which supersedes the retry.

## Testing decisions

- `ReconnectPolicy`: a table over every `RuntimeFailureCause` (compile failure when a new cause is unclassified), start and continue rules, the schedule, the 10-minute reset and the hourly cap. In `Tests/VPNRuntimeTests`.
- Attempt end report: confirmed and unconfirmed cleanup for no lease, released lease, create being compensated, and a leftover lease intent. In `Tests/VPNRuntimeTests`.
- Supervisor: each stop condition and each cancel trigger, the recheck before `connect` after a suspension, manual Connect superseding, wake restarting the delay, with an injected clock. In `Tests/ZeoVPNBarUITests` against the real `AppModel` with a stub runtime, following `AppControlAttemptTests`.
- `LocalPreferences`: round trip, missing, unreadable, newer version, size bound, orphan pruning, unknown keys preserved through an edit, flags cleared on restore, a failed clearing write refusing the restore, and a stop between the two writes. In `Tests/ProfileStoreTests`.
- Command line: in `Tests/AppControlTests`.

## Milestones

### M1: Retry after an eligible drop, bounded and cancellable

Blocked by: none.

- `ReconnectPolicy`, the attempt end report, `ReconnectSupervisor` with every stop and cancel trigger (including a plain `zeovpn disconnect` cancelling a queued retry), `LocalPreferences` with the option, the editor option, and the retry state shown in the menu (or popover) and on the profile page with Cancel.
- `docs/usage.md`, `docs/configuration.md` and `docs/troubleshooting.md` updated, including that brief drops are recovered by the engine with or without the option, and which causes are retried.
- Acceptance: examples 1 to 7 in the app.

### M2: The command line shows and controls retries

Blocked by: M1.

- `zeovpn status` text shows the retry state; `--json` gains a `reconnect` field (try, limit, seconds to next, or null), so a script that saw a failure can tell a retry is queued. `zeovpn disconnect` on a failed profile with a queued retry (cancelled since M1) now says that it cancelled one. A `connect` waiting on an attempt still reports that attempt's own result; an automatic retry is a new attempt with its own token.
- `docs/usage.md` command line section updated.
- Acceptance: the three behaviours above, by test in `Tests/AppControlTests`.

## Decision Log

- **Fresh attempts only, labelled as such.** The engine already recovers a live tunnel; this option covers what happens after the attempt ends. Rejected: one switch that also disables engine recovery.
- **Three eligible causes, everything else stops.** `sessionRejected` includes a rejected cookie and can mean another device took the session, so retrying could make two Macs evict each other. `engineExited` also covers sign-in setup errors. A timeout can follow a push the user did not answer, so retrying could send repeated pushes or lock an account; `timedOut(.disconnecting)` follows a user Disconnect. `gatewayRouteUnusable` is eligible because it is a local route failure that follows a network change. Eligible causes can also arise during tunnel setup after sign-in, so a retry may sign in again; the try, reset and hourly bounds are the protection, and tests cover both the pre-sign-in and the tunnel-stage form of each.
- **The count resets only after 10 minutes up, with an hourly cap.** Resetting on every connect would let a flapping tunnel log in without end.
- **Acts on an attempt-scoped cleanup report.** A terminal state alone does not prove that the helper released what the attempt held. A manual connect in that state stays allowed, as today.
- **Retries go through `connect`,** rechecked at the last moment. No second path around the app's checks.
- **A side preferences file, not a profile schema step.** A schema step would make older builds refuse the whole profile store, which PRD #4 also avoided. Default off, so existing profiles behave as before.
