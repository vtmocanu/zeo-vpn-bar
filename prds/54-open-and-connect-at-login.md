# PRD #54: Open and Connect at Login

- **Issue:** [#54](https://github.com/vtmocanu/zeo-vpn-bar/issues/54)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** M1 is merged (#78). M2 waits for the launch signal measurement; see [Progress](#progress).
- **Depends on:** PRD #49 (the Settings page), which itself needs PRD #47 (the `LocalPreferences` store). Both are merged.
- **Design mock:** the "Open Zeo VPN Bar when I log in" row of `prds/mockups/40-ux-redesign/window-settings.html`, and "Connect when I log in to this Mac" in `editor-general.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference for the two options' wording and placement. Small deviations for consistency with the app are expected; a larger one is listed in the PR body under `Mock deviations` with its reason.
- Login behaviour can only be shown live; it goes on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

Nothing starts at login, so every session begins with opening the app and connecting by hand.

## Outcome

An option to open the app at login and, per profile, to connect after a login launch.

Acceptance examples:

1. "Open Zeo VPN Bar when I log in" on: after the next login the app is running in the menu bar with no window. Turning the login item off in System Settings turns the option off in the app.
2. One profile set to connect at login: after a login launch, once the helper is ready, storage and cleanup records are ready, and that profile offers Connect, the app connects it through the normal connect path. If it needs a password, the usual prompt appears.
3. Opening the app by hand connects nothing automatically.
4. After a login launch, if the conditions in example 2 are not met within 2 minutes, nothing is started and the profile shows "Did not connect at login" with the reason.
5. The user connects, disconnects, edits or deletes that profile, quits, or starts helper removal before its login connect starts: the queued start is dropped.

## Out of scope

- Connecting on any launch that is not a confirmed login launch.
- Reconnecting after a drop (PRD #47).
- Notifications about login connects (existing kinds from PRD #49 apply: a profile that needs sign-in notifies as usual).

## Modules and seams

- **Open at login.** Registers the app as a login item through the system service-management interface. The option reflects the system's real state, not a stored wish. A source-scan test currently allows that interface only in the helper status source; the new adapter's file is added to that allowlist in the same change, and the test names both.
- **Login launch signal (the unknown this PRD must settle first).** The app must tell a launch by the login item from a launch by the user. No signal is assumed here. M2 starts with a recorded measurement on the supported macOS versions of a candidate signal for every launch path (login item, Finder, Dock, `open`, the command line tool, relaunch after a crash or update). M2 ships only if one signal identifies the login launch with no false positive across those paths, and then only for the macOS versions it was measured on (see the Decision Log). If none does, M2 is closed as not feasible and this PRD ends with M1; the per-profile option is not shown.
- **`LoginConnectPlan` (new, pure).** Input: whether the launch is a confirmed login launch, the flagged profiles in list order, and per profile whether it offers Connect. Output: one batch per login launch.
  - A profile starts only when the helper is ready, storage and cleanup records are ready, and its `ConnectControl` is `connect`. The batch waits up to 2 minutes for that, then expires for whatever has not started. The 2 minutes start again once the profile started before has settled, and nothing starts later than 10 minutes after the launch.
  - It also needs a usable network path, and no owed cleanup of any profile, also a deleted one: the helper can refuse every new connection until it is done. A profile with an attempt also has a lease record and does not count. If the runtime refuses a start for owed cleanup, the profile waits again for the rest of its time.
  - Profiles start in list order, one after the other: the next when the one before is connected, has ended, or waits for something to type. A phone then never gets two sign-in requests from here at once.
  - A queued start is dropped on: manual connect or disconnect of that profile, edit, delete, quit accepted, helper removal started, the flag turned off. The whole batch is dropped when the login item is turned off (in the app or in System Settings), storage enters recovery, or profiles are restored from a backup.
  - Immediately before each `connect`, the batch token, the system's current login-item state and the profile's flag are rechecked.
  - Starts go through the existing `startAttempt`, with their own permit and the deadline, both checked in the step that creates the attempt. Fails closed: any doubt about the launch kind means no batch.
- **Flag storage.** `connectAtLogin` per profile in `LocalPreferences` (default off). It is cleared for every profile when profiles are restored from a backup, as PRD #47 defines, so a restored profile never regains a login action silently.
- **Editor option.** In the General tab (PRD #43 has landed by the time this PRD is startable, or the option goes in today's form), disabled with a note while open at login is off. Hidden on a macOS version that was not measured.
- **What the user is told.** The option's note says that connecting at login can prompt for sign-in, can send a second-factor request, and, once PRD #4 has landed, changes this Mac's routes and DNS for that VPN without anyone at the keyboard.

## Testing decisions

- `LoginConnectPlan`: confirmed and unconfirmed launch; readiness reached, reached late, never reached; order; one profile waiting for the user; every drop trigger, including the login item turned off and profiles restored while the batch waits for readiness. With an injected clock, in `Tests/ZeoVPNBarUITests`.
- Login item adapter: the option mirrors the system state, including a change made in System Settings.
- `LocalPreferences`: the flag round-trips and is cleared on restore. In `Tests/ProfileStoreTests`.
- The launch signal measurement is recorded in the PR; live login on #52.

## Milestones

### M1: Open at login

Blocked by: none inside this PRD (the PRD is blocked by #49).

- The login item adapter and the Settings row.
- `docs/usage.md` and `docs/installation.md` updated.
- Acceptance: example 1 (live on #52; the mirror behaviour by test); mock parity with the row in `window-settings.html`.

### M2: Connect at login

Blocked by: M1.

- The launch signal measurement, then `LoginConnectPlan`, the flag, and the editor option with its note.
- `docs/usage.md` and `docs/configuration.md` updated.
- Acceptance: examples 2 to 5; or, if no reliable signal exists, the recorded measurement and the milestone closed as not feasible.

## Decision Log

- **No connect without a confirmed login launch.** A misread launch kind would connect on every start. Rejected: "connect on first launch after boot" heuristics.
- **The launch signal is measured before anything is built on it.** It is the one fact this PRD cannot take from the code.
- **Readiness means the profile offers Connect,** not only that the helper status is known.
- **Flags live in the side preferences file and are cleared on restore.** The flag is about this Mac's login, not the connection, and must not come back with an old backup.
- **The system is the source of truth for the login item.** A stored flag can drift when the user changes Login Items in System Settings.
- **The login item has no stored error.** After every request the app reads the state again, and that decides what it shows. "Approval needed" covers both an item that was never approved and one turned off in System Settings, because macOS reports them alike.
- **Only on measured macOS versions** (maintainer, 2026-12-30). The app has a list of the versions where the signal was measured with a signed build. On any other version the option is hidden for every profile, a saved choice does nothing, and nothing connects at login. "Open at login" is not affected.
- **A measured version is a major and minor version, such as 27.2** (for now; the maintainer is asked). Objection from the review: one entry then also covers patches of 27.2 that nobody measured, and a patch could change the mark. Reason for the choice: with the exact build, the option would disappear after every macOS update until someone measures again with a logout and a restart. No version is added to the list before the maintainer has answered. To change it: `LaunchMark.isMeasured`.
- **One VPN after the other** (for now; the maintainer is asked). A phone then gets one sign-in request at a time. Rejected: all at once, which is faster. To change it: `loginProgress` in `AppModel+LoginConnect.swift`, where a profile that is connecting would count as settled.
- **Nothing starts later than 10 minutes after the launch** (for now; the maintainer is asked). Without this bound, a Mac that sleeps while the first VPN signs in could start the next one hours later. To change it: `LoginConnectPlan.overallLimit`.
- **`LoginConnectPlan` stays off `main` until the signal is measured,** and so does everything else that connects at login. If no signal is reliable, it would be dead code. It merges together with the first entry of the list.
- **The app reports the signal before it uses it.** `zeovpn status --json` has `app.openedAtLogin`, so the measurement covers the signed app itself in the same logout and restart. Rejected: a log line. The app writes no log by design, and an exception for a measurement would weaken that rule.
- **A start at login needs its own path to the runtime.** The withdrawal and the 2 minutes must be checked in the step that creates the attempt; a check right before `connect` is too early. It is written on a branch before the measurement, with the list of measured versions empty.
- **The app looks every 2 seconds while a profile waits,** for at most 10 minutes. Neither the helper nor owed cleanup tells the app when it is ready. Rejected: a wakeup from every place that can change something, which is easy to miss one of.
- **Owed cleanup is asked for again while a profile waits,** every 10 seconds, one request at a time, until the deadline. The first recover can fail with a healthy helper, because it only begins the teardown. A failure that a retry cannot fix ends the asking for that profile. The cleanup of a deleted profile is waited for, not driven from here.
- **A connection that the helper refuses as `routeSliceBusy` is not tried again.** That is a real attempt that failed, and its page says so.

## Progress

- [x] M1: login item adapter, Settings row, tests, user docs
- [x] M1: gate and merge, after PRD #49 (#78)
- [ ] M1: example 1 live on #52, with and without a window open at the last logout
- [x] M2: `LoginConnectPlan` with tests, on the branch `feature/prd-54-login-connect-plan`
- [x] M2: the app reports the candidate signal, the login item mark of the event that opens it, and does nothing with it
- [ ] M2: launch signal measured, by separate measuring apps for every launch path and by the signed app at the same logout and restart. Fast user switching is not measured.
- [ ] M2: the start itself, the flag, the editor option and its docs, on the branch `feature/prd-54-connect-at-login`: written, not built or tested. Or M2 closed as not feasible
