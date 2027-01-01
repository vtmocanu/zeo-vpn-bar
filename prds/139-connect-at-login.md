# PRD #139: Connect at Login

- **Issue:** [#139](https://github.com/vtmocanu/zeo-vpn-bar/issues/139)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** Waits for the measurement of the launch signal; see [Progress](#progress). It was the second milestone of [PRD #54](54-open-and-connect-at-login.md) until 2026-12-31.
- **Depends on:** PRD #54 (open at login) and PRD #47 (the `LocalPreferences` store). Both are merged.
- **Design mock:** "Connect when I log in to this Mac" in `prds/mockups/40-ux-redesign/editor-general.html` (static HTML; open in a browser, or start at `index.html`). The mock contract of PRD #54 applies.

## Problem

Zeo can open at login, but every VPN still has to be connected by hand.

## Outcome

Per profile, an option to connect after a confirmed login launch.

**It is offered only on the exact macOS builds where the login signal was measured** with a signed build of the app. On any other build the option is hidden, a saved choice does nothing, and nothing connects at login. No build has been measured so far.

Acceptance examples (numbers 2 to 5 of PRD #54):

1. One profile set to connect at login: after a login launch, once the helper is ready, storage and cleanup records are ready, and that profile offers Connect, the app connects it through the normal connect path. If it needs a password, the usual prompt appears.
2. Opening the app by hand connects nothing automatically.
3. After a login launch, VPNs that are ready start one at a time, in profile order; the next one once the current one is connected, has ended or waits for input. A profile whose conditions in example 1 are not met within 2 minutes of waiting is not started and shows "Did not connect at login" with the reason. No new start happens later than 10 minutes after the launch, sleep included; an attempt already under way may finish.
4. The user connects, disconnects, edits or deletes that profile, quits, or starts helper removal before its login connect starts: the queued start is dropped.

## Out of scope

- Connecting on any launch that is not a confirmed login launch.
- Reconnecting after a drop (PRD #47).
- Notifications about login connects (existing kinds from PRD #49 apply: a profile that needs sign-in notifies as usual).

## Modules and seams

- **Login launch signal (the unknown this PRD must settle first).** The app must tell a launch by the login item from a launch by the user. No signal is assumed here. The feature needs a recorded measurement of a candidate signal for every launch path (login item, Finder, Dock, `open`, the command line tool, relaunch after a crash or update). It ships only if one signal identifies the login launch with no false positive across those paths, and then only for the macOS builds it was measured on (see the Decision Log). If none does, this PRD is closed as not feasible; the per-profile option is not shown.
- **`LoginConnectPlan` (new, pure).** Input: whether the launch is a confirmed login launch, the flagged profiles in list order, and per profile whether it offers Connect. Output: one batch per login launch, which starts one profile at a time.
  - A profile starts only when the helper is ready, storage and cleanup records are ready, and its `ConnectControl` is `connect`. The batch waits up to 2 minutes for that, counted again after each profile before it, then expires for whatever has not started; no start is later than 10 minutes after the launch.
  - Among the ready ones, profiles start in list order. The next starts once the current one connects, ends or pauses for input, so one that waits for the user does not hold back the next.
  - A queued start is dropped on: manual connect or disconnect of that profile, edit, delete, quit accepted, helper removal started, the flag turned off. The whole batch is dropped when the login item is turned off (in the app or in System Settings), storage enters recovery, or profiles are restored from a backup.
  - Immediately before each `connect`, the batch token, the system's current login-item state and the profile's flag are rechecked.
  - Starts go through the existing `connect`. Fails closed: any doubt about the launch kind means no batch.
- **Flag storage.** `connectAtLogin` per profile in `LocalPreferences` (default off). It is cleared for every profile when profiles are restored from a backup, as PRD #47 defines, so a restored profile never regains a login action silently.
- **Editor option.** In the General tab (PRD #43 has landed by the time this PRD is startable, or the option goes in today's form), disabled with a note while open at login is off. Hidden on a macOS build that was not measured.
- **What the user is told.** The option's note says that connecting at login can prompt for sign-in, can send a second-factor request, and, once PRD #4 has landed, changes this Mac's routes and DNS for that VPN without anyone at the keyboard.

## Testing decisions

- `LoginConnectPlan`: confirmed and unconfirmed launch; readiness reached, reached late, never reached; order; one profile waiting for the user; every drop trigger, including the login item turned off and profiles restored while the batch waits for readiness. With an injected clock, in `Tests/ZeoVPNBarUITests`.
- `LocalPreferences`: the flag round-trips and is cleared on restore. In `Tests/ProfileStoreTests`.
- The launch signal measurement is recorded in the PR; live login on #52.

## Milestones

### M1: Connect at login

Blocked by: the measurement of the launch signal.

- The launch signal measurement, then `LoginConnectPlan`, the flag, and the editor option with its note.
- `docs/usage.md` and `docs/configuration.md` updated.
- Acceptance: examples 1 to 4; or, if no reliable signal exists, the recorded measurement and this PRD closed as not feasible.

## Decision Log

- **Its own PRD** (2026-12-31). Open at login is done and does not wait for the signal.
- **No connect without a confirmed login launch.** A misread launch kind would connect on every start. Rejected: "connect on first launch after boot" heuristics.
- **The launch signal is measured before anything is built on it.** It is the one fact this PRD cannot take from the code.
- **Readiness means the profile offers Connect,** not only that the helper status is known.
- **Flags live in the side preferences file and are cleared on restore.** The flag is about this Mac's login, not the connection, and must not come back with an old backup.
- **Only on measured macOS builds** (maintainer, 2026-12-30; the exact build decided 2027-01-01 under the maintainer's delegation). The app has a list of the builds where the signal was measured with a signed build of the app. On any other build the option is hidden for every profile, a saved choice does nothing, and nothing connects at login. "Open at login" is not affected. Rejected: major and minor version, because an update that nobody measured could then connect, sign in and change routes unattended.
- **`LoginConnectPlan` stays off `main` until the signal is measured,** and so does everything else that connects at login. If no signal is reliable, it would be dead code. It merges together with the first entry of the list.
- **The app reports the signal before it uses it.** `zeovpn status --json` has `app.openedAtLogin`, so the signed app itself can be measured. Rejected: a log line. The app writes no log by design, and an exception for a measurement would weaken that rule.
- **No restart for a measurement** (maintainer, 2026-12-30). The planned measurement with separate apps, a logout and a restart does not run unless the maintainer asks for it. The signed app gives the proof when somebody restarts for their own reasons:
  - After that login, and before the app quits, somebody reads `app.openedAtLogin` with `zeovpn status --json`, and the start time of that same process and the time of the login from macOS. The result goes here by hand, with the exact builds of macOS and the app, whether the login item and "Reopen windows" were on, and whether the user opened the app first. An unclear login or a clock that changed makes it inconclusive.
  - Ordinary starts with the login item on, from Finder, the Dock, a launcher, `open`, after a crash and after an update, must say `false`. They need no logout.
  - The app keeps no history of its starts. That would be a log by another name.
  - One marked login does not add a build to the list. It does not show what the mark says when macOS reopens the app with the login item off, or when the user starts the app in the first minutes after the login. A logout without a restart, fast user switching and other patch versions stay open too. The list stays empty until the maintainer has decided, with the results and these gaps in view.
  - To decide then: whether a start must also come soon after the login, and at most once for each login. Both would limit a wrong mark, not prevent it. The mark stays required in any case.
- **A start at login needs its own path to the runtime.** The withdrawal and the 2 minutes must be checked in the step that creates the attempt; a check right before `connect` is too early. It is written on `feature/139-connect-at-login`, off on every version, and does not go to `main` before the measurement.
- **One VPN after the other** (decided 2027-01-01 under the maintainer's delegation). A phone then gets one sign-in request at a time. Rejected: all at once, which is faster. To change it: `loginProgress` in `AppModel+LoginConnect.swift`, where a profile that is connecting would count as settled.
- **Nothing starts later than 10 minutes after the launch** (decided 2027-01-01 under the maintainer's delegation). Without this bound, a Mac that sleeps while the first VPN signs in could start the next one hours later. To change it: `LoginConnectPlan.overallLimit`.
- **The app looks every 2 seconds while a profile waits,** for at most 10 minutes. Neither the helper nor owed cleanup tells the app when it is ready. Rejected: a wakeup from every place that can change something, which is easy to miss one of.
- **Owed cleanup is asked for again while a profile waits,** every 10 seconds, one request at a time, until the deadline. The first recover can fail with a healthy helper, because it only begins the teardown. A failure that a retry cannot fix ends the asking for that profile. The cleanup of a deleted profile is waited for, not driven from here.
- **A connection that the helper refuses as `routeSliceBusy` is not tried again.** That is a real attempt that failed, and its page says so.

## Progress

- [x] `LoginConnectPlan` with tests, on the branch `feature/prd-54-login-connect-plan`
- [x] the app reports the candidate signal, the login item mark of the event that opens it, and does nothing with it
- [ ] launch signal measured with the signed app, at a restart that happens anyway and at ordinary starts (see the Decision Log). Waits for such a restart; nobody is asked for one.
- [ ] the start itself, the flag, the editor option and its docs: written on `feature/139-connect-at-login`, not built or tested. Or this PRD closed as not feasible
