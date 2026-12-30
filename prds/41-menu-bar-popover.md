# PRD #41: Menu Bar Popover

- **Issue:** [#41](https://github.com/vtmocanu/zeo-vpn-bar/issues/41)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** High
- **Status:** Implementation complete: M1 and M2 are in one pull request. Checks that need the real menu bar item or a usable helper are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** Nothing unfinished.
- **Design mock:** `prds/mockups/40-ux-redesign/popover.html`, `popover-states.html`, and the shield rows of `menubar-states.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, colour roles, wording. Implement it, not only this text.
- Small deviations for consistency with the app (native controls, system colours, spacing, existing wording) are expected.
- A larger deviation (a dropped element, a different layout or information) only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence (screenshots of the app next to the mock) for every state the Development build can reach; states that need a usable helper are added to the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

The menu bar item opens a plain text menu: one status line and one action per profile. States look alike, a profile that waits for a password or a sign-in answer is one grey line among others, and the icon never changes, so with several profiles you cannot tell at a glance what is up or what needs you.

## Outcome

Clicking the menu bar icon opens a popover with one row per profile: a status mark that differs by shape as well as colour, the profile name, a plain-language state line, and the action the app allows right now. The icon shows a mark when any profile needs the user or has failed.

Acceptance examples:

1. With one profile connected and one disconnected, the header reads "1 of 2 connected". The first row shows a filled mark, "Connected" with its interface and address, and a switch that is on; the second an outline mark, "Disconnected" and a switch that is off. Flipping the second switch starts a connection exactly as today's Connect item does.
2. A profile waiting for a gateway sign-in answer shows "Server asks a question" with Answer and a secondary Cancel. Answer opens the main window with that profile selected and today's prompt visible. The header adds "1 needs you".
3. A profile whose engine is not installed shows a disabled switch and today's "not installed" text for that engine. A profile whose Connect is `unavailable(reason)` shows a disabled switch and that reason's own text.
4. With profile storage in recovery, the popover shows "Profile storage needs attention" with an Open button and no profile rows, as the menu does today.
5. A failed profile shows its failure line, a switch that is off, and a Details link that opens the main window on that profile.

## Out of scope

- Typing passwords or sign-in answers in the popover (PRD #45). Here Enter, Answer and Details open the main window.
- Letters on the icon, including the struck letter for a failed profile (PRD #46).
- Known `Mock deviations`: the checks summary line (tracked in #55), the "3 routes" fact on a connected row (the model has no applied-route count before PRD #4), elapsed connection time.
- Any change to what Connect, Cancel, Disconnect or Quit do.

## Modules and seams

- **`ProfileStatusDisplay` (new, pure).** The shared mark and state line for a profile, used by the popover here and by the window sidebar in PRD #42. Input: `ProfileRuntimeState` and the connection details' reconnecting flag. Output: mark kind (off, working, needs user, connected, recovering, failed) and a state line. Covers the ten runtime states: `disconnected`, `connecting`, `waitingForAuthentication` (credentials and engine challenge), `waitingForCredentialAccess`, `finalizingCredentials`, `connected`, `connectedWithPersistenceWarning`, `disconnecting`, `cleanupPending`, `failed`.
- **`PopoverRowDisplay` (new, pure).** Adds actions to the status display.
  - Primary action comes only from `ConnectControl`: `connect` (switch off), `disconnect` (switch on), `cancel` (Cancel button), `notInstalled(backend)` and `unavailable(reason)` (disabled switch with text).
  - Navigation and recovery actions are modelled separately and never replace the primary: Enter (local credentials), Answer (gateway challenge), Try again (Keychain), Retry (cleanup owed), Details (failed, and connected with a save warning). In the three waiting states the row shows the navigation or recovery action first and Cancel as secondary, so Cancel is never lost.
  - Invariant: the popover never offers an action the window would refuse.
- **`MenuBarIconDisplay` (new, pure).** Input: all row displays plus store status. Output: one of idle, connected, needs attention, failed; the header counts; and a VoiceOver summary sentence. Attention outranks failed, failed outranks connected.
- **Popover view.** `MenuBarExtra` switches from `.menu` to `.window` style. Real buttons and switches with accessibility labels that include the profile name.
- **Window selection hand-off.** Enter, Answer and Details set a requested selection on `AppModel` that the profile list consumes once, then open and activate the main window. "Add a VPN" in the empty state opens the main window with the editor in create mode.
- Display text passes through the existing `DisplayText.sanitize`. No new input is accepted.

## Testing decisions

- `ProfileStatusDisplay` and `PopoverRowDisplay`: one test per runtime state, per `ConnectControl` case and per `ConnectUnavailableReason`, asserting mark, state line, primary and secondary actions. Follow `ConnectionDetailsUITests` in `Tests/ZeoVPNBarUITests`.
- `MenuBarIconDisplay`: precedence, header counts and the summary sentence for mixed sets.
- Honesty: extend `HonestyAndHygieneTests` so the popover makes no claim the model cannot back (no elapsed time, no route count, no "applied").
- Selection hand-off: a model test that Answer selects the profile and the request is consumed once.
- Accessibility: the lane (`Tests/AccessibilityLane`) mounts fixed views and is run by hand; this PRD adds the popover content to its host. It is not gate coverage. The status item itself cannot be hosted there: its summary sentence is tested on the display model, and VoiceOver on the real icon goes on #52.

## Milestones

### M1: The popover replaces the menu, with a row per profile

Blocked by: none.

- `MenuBarExtra` uses the `.window` style and shows rows for every runtime state and `ConnectControl` case, plus the header counts, loading, empty (with Add a VPN), storage-needs-attention, the pending-deletion count, the helper status line, Open and Quit (with its shortcut).
- Switches and buttons call the existing `connect` and `disconnect`; Try again and Retry call the existing retry actions.
- Enter, Answer and Details open the main window on the right profile (the selection hand-off).
- Every row exposes name, state and action to assistive technology, so the change from a native menu loses nothing.
- `docs/usage.md` describes the popover instead of the menu.
- Acceptance: examples 1 to 5; mock parity with `popover.html` and `popover-states.html` for the states the Development build reaches, minus the listed deviations.

### M2: The icon shows what needs you

Blocked by: M1.

- The menu bar label renders idle, connected, needs attention and failed as a monochrome template image, legible in light, dark and tinted menu bars. Failed is a mark on the shield.
- The status item's accessibility label is the summary sentence.
- Acceptance: with one profile waiting for the user the icon shows the attention mark and clears it when the prompt ends; with one failed and none waiting it shows the failed mark; with one connected and nothing else it shows connected. Mock parity with the shield rows of `menubar-states.html`.

## Decision Log

- **`MenuBarExtra` `.window` style, not a custom `NSPopover`.** It is the smallest change from today's scene and keeps SwiftUI ownership of the view. Rejected: a custom status item with `NSPopover`, which adds AppKit lifecycle code with no demonstrated need.
- **Primary action from `ConnectControl`, navigation and recovery modelled beside it.** The window and the command line already use `ConnectControl`, so the surfaces cannot disagree. Rejected: "exactly one action per row", which would have dropped Cancel from the waiting states that today's menu offers.
- **`ProfileStatusDisplay` is owned here** and reused by PRD #42, which is why #42 depends on this PRD.
- **A switch for connect and disconnect, buttons for everything else.** A switch reads as on or off at a glance; Cancel, Answer and Retry are not on or off states.
- **No secrets in the popover in this PRD.** Focus and dismissal behaviour of a menu bar window with secure fields needs its own verification (PRD #45).
- **The popover is 320 points wide, not 372 as in the mock** (user, 2026-12-30). Longer texts wrap. In a row with two controls (Enter, Answer, Try again or Retry beside Cancel or the switch) both are below the text, because beside it they cut off longer names.
- **State is carried by shape as well as colour** so it survives the monochrome menu bar and colour-blind users.
- **A cancelled attempt is not shown as a failure** (2026-12-29, agreed by lead, reviewer and the umbrella's coordinator). The runtime publishes `failed(.userCancelled)` after Cancel. That one cause shows "Cancelled" with the off mark, no Details link and no failed icon; every other cause keeps the failed presentation. The rule is in `ProfileStatusDisplay`, so PRD #42 inherits it.
- **A reconnecting profile is not counted as connected** and shows no address, because the tunnel is down. Its switch stays on, as `ConnectControl` offers Disconnect. If nothing else is connected, the icon is idle.
- **Details are used only for the attempt they belong to.** States and connection details arrive as separate events, so an interface, address or reconnecting flag from an earlier attempt is ignored.
- **Wording claims only what the state backs.** "Connection failed" replaces the mock's "Couldn't connect" (the state does not say whether the tunnel had been up), and "Needs credentials" replaces "Needs your password" (it can be a certificate passphrase).
- **A refused popover action says why on its row**, until the profile's state changes. Only the popover's own refusals show there; the window's messages stay in the window.
- **A window request waits for an open editor to close,** so a draft is never replaced and the requested prompt is never hidden behind the sheet. A request for a new profile is dropped instead.
- **The row has room for one warning line that does not depend on the runtime state.** PRD #4's route-cleanup warning uses it when that PRD merges.
