# PRD #49: Settings and Notifications

- **Issue:** [#49](https://github.com/vtmocanu/zeo-vpn-bar/issues/49)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** Implementation complete: M1 and M2 are in one pull request. Checks with real notifications and a displayed window are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #41 (the window selection hand-off and the icon's attention mark) and PRD #47 (the `LocalPreferences` store). Not startable until both are merged.
- **Design mock:** `prds/mockups/40-ux-redesign/window-settings.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected. A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence; delivered notifications go on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

The app has no settings and sends no notifications. A profile that drops, fails, or waits for a sign-in answer goes unnoticed unless the menu is open.

## Outcome

A Settings page in the main window, and notifications for the events that need the user.

Acceptance examples:

1. A profile starts waiting for a gateway answer while the app is in the background: a notification "A VPN needs you" appears. Clicking it opens the app on that profile's current state. It contains no profile name, host or address.
2. With "Show profile names in notifications" on, the same notification reads "`<profile>` needs you".
3. The prompt ends (answered, cancelled, or the attempt ended) before the user looks: the notification is withdrawn.
4. With "A VPN drops or fails to connect" off, a failure produces no notification, and the menu bar attention mark still shows.
5. Notification permission denied in System Settings: the Settings page says so and links to the system pane; nothing else changes.
6. Quit from the menu while a profile is connected, with the confirmation on, asks first and names what will disconnect. `zeovpn quit` behaves as documented today.

## Out of scope

- Open at login (PRD #54) and connect at login (PRD #139).
- Password or code entry inside a notification. Sounds, badges, a notification history.
- Known `Mock deviations`, each added by a follow-up tracked in #55 once both sides exist: "A check starts failing", the reconnect notifications and the last three notification examples, the checks schedule default, the menu bar letters toggle. Also omitted: "A VPN connects or reconnects" (not an event that needs the user; not scheduled) and "Copy the link command" (not scheduled). The general group shows only the quit confirmation until PRD #54.
- Further `Mock deviations`, found while building:
  - One more checkbox, "Show profile names in notifications", which this PRD asks for.
  - A row in the notification group says what macOS allows, with a button to System Settings after a refusal.
  - A notification has no buttons: a click on it opens the profile. Its text is generic, without the server's question or the number of tries.
  - The page ends with the version. The mock's link to Helper is left out, because Helper is beside Settings in the sidebar.

## Modules and seams

- **Settings in `LocalPreferences`** (PRD #47's store, app section): one toggle per notification kind, show profile names (default off), confirm quit while connected (default on). No `UserDefaults`.
- **`NotificationPlanner` (new, pure).** Decides from: a profile's runtime state transition with its attempt and prompt identity; which profile and prompt, if any, are visible in a frontmost window; the identities of notifications already posted; settings. Output: post, replace, withdraw, or nothing.
  - Kinds are a closed list here: needs sign-in; dropped or failed.
  - At most one live notification per profile and kind. Nothing is posted for a prompt the user is looking at.
  - A needs-sign-in notification lives as long as its prompt: withdrawn when the prompt ends or is replaced, or its attempt ends.
  - A dropped-or-failed notification is created because an attempt ended, so it stays until a new attempt starts for that profile or a newer terminal event replaces it. The tries of automatic reconnect do not count as a new attempt until one connects or asks the user something.
  - Both are withdrawn when the profile is deleted or the kind is turned off.
  - Each post has a generation. If a post completes after its reason ended, that generation is withdrawn at once; withdrawing an old generation never removes its replacement.
  - Terminal identity: the `failed` state carries no attempt, so the planner takes the ended attempt's identity from the transition (the previous state's attempt), or from PRD #47's attempt end report.
  - Text is authored by the app from a closed set of sentences. The only variable part is the profile's display name, included only when the user turned that on (a user can name a profile after a host). Never gateway text, hosts, addresses or diagnostics.
- **Notification delivery.** A thin adapter over the system notification centre; permission is requested the first time a notification would be sent. A notification's action only navigates: it uses PRD #41's selection hand-off to open the profile's current state, and never submits, cancels, connects, or acts on a stored prompt identity. If a source-scan test restricts the notification interface to named files, the adapter's file is added to that allowlist in the same change.
- **Quit confirmation.** Applies to the menu's Quit only.

## Testing decisions

- `NotificationPlanner`: a table over transitions, visibility, settings; replace and withdraw, including the late-post case; a test that every app-authored sentence is from the closed set and that the name appears only with the setting on. In `Tests/ZeoVPNBarUITests`.
- Action: a notification response only sets the requested selection; a model test asserts no other model call.
- Settings: defaults, round trip through `LocalPreferences`.
- Quit: the confirmation appears only with a connected profile and the setting on; `AppControlQuitTests` keep passing unchanged.

## Milestones

### M1: Settings page and notifications that need the user

Blocked by: none inside this PRD (the PRD is blocked by #41 and #47).

- The Settings page (sidebar entry, notification group with permission state, command line section listing the tool's real commands), `NotificationPlanner`, delivery, and both kinds.
- `docs/usage.md` updated; the statement that notifications are not implemented is removed.
- Acceptance: examples 1 to 5; mock parity with `window-settings.html` minus the listed deviations.

### M2: Confirm before quitting while connected

Blocked by: M1 (the Settings page holds the toggle).

- The general group with the toggle, and the confirmation.
- `docs/usage.md` updated.
- Acceptance: example 6.

## Decision Log

- **A pure planner decides, an adapter delivers.** The rules (dedupe, withdrawal, wording) are testable without the notification centre.
- **No profile names by default.** Notifications show on the lock screen and in screen shares, and sanitizing a name is not redacting it.
- **Actions only navigate.** A notification can outlive the prompt it was about.
- **Closed list of kinds; integrations tracked separately (#55).** Each later kind gets one owner once both of its sides have landed.
- **Login behaviour split out to PRD #54.** It is a separate outcome with its own unknown (how a login launch is recognised).
- **During automatic reconnect there is one notification, at the first drop.** It says "disconnected", which stays true during the tries and after they have given up. Exception: a try that asked the user something and then failed posts "could not connect", because the question had already withdrawn the first notification. PRD #85 adds a second one for when the tries have given up.
- **A locked Keychain counts as "needs me to sign in", with its own sentence.** The user must unlock the Keychain, not sign in.
- **A failure the user is looking at is not posted, like a prompt.** Only the profile's own page counts: its window is in front, no sheet covers it, the whole status card is in view and has drawn that state. In every other case the notification is posted. The check waits half a second, so that the window can draw first.
- **The planner keeps the identity of a prompt, never the gateway's form.**
- **An end that can follow the user's own Cancel or Disconnect is not posted.**
- **The question before quitting takes the place of the popover's footer,** not an alert. A second Command-Q leaves it open.
- **Command-Q in the main window asks too,** in a bar at the bottom of the window. A dialog would not do: macOS does not end an app that shows one, so it could hold up a logout. Return does not quit there, because it can belong to a password field. A logout, a restart, a shutdown and `zeovpn quit` never ask.
- **M1 and M2 in one pull request.** The page holds the options of both, and no notification may reach `main` without its option.
