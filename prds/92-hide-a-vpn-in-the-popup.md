# PRD #92: Hide a VPN in the Menu Bar Popup

- **Issue:** [#92](https://github.com/vtmocanu/zeo-vpn-bar/issues/92)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: one pull request (#97).
- **Depends on:** PRD #41 (the popup) and PRD #47 (the local preferences). Both are merged.
- **Design mock:** none. The popup's pending deletions line is the pattern for the new line.

## Problem

The popup lists every VPN. With many profiles, the few in daily use are hard to find.

## Outcome

A switch per profile, "Show in menu bar popup", on by default. Off takes the VPN out of the popup while nothing is going on with it.

Acceptance examples:

1. Four profiles, three switched off, nothing connected: the popup shows one row, "0 of 1 connected" and the line "3 hidden".
2. One of the three is connected from the main window: its row appears as soon as it connects, the header says "1 of 2 connected" and the line "2 hidden". After Disconnect has finished, the row goes away again.
3. A hidden VPN fails to connect: its row stays with the failure until the next attempt ends without one, or the app is started again.
4. All profiles are switched off and nothing is connected: the popup says "All VPNs are hidden" with the button "Open Zeo VPN Bar".
5. The main window lists every profile, also the hidden ones.

## What the user sees

- **The switch** is on the profile's page in the main window, below the status card, and is saved at once, also while the VPN is connected. Its note: "When off, this VPN is hidden from the popup while it is idle."
- **The line "3 hidden"** is below the rows and is a button. It opens the main window on the page that was open there. It counts the VPNs that are left out right now, so a hidden VPN that is connected is not counted. Without hidden VPNs there is no line.
- **The count in the header** is about the VPNs that the popup shows: "2 of 2 connected" with "3 hidden" below. A hidden VPN that is shown because it is connected or needs the user is counted. With all hidden there is no count.
- **The icon's accessibility label** uses the same count, so VoiceOver and the popup agree. With all hidden it says "nothing connected".
- **The icon and its letters** look the same as without the setting. A VPN that has a letter or a mark there is never left out of the popup. A hidden profile keeps its letter, so no letter moves to another VPN when the switch changes.
- **All hidden** (example 4) replaces the line "3 hidden". "No VPNs yet" stays for a Mac without profiles.
- **A new profile** is shown.

## Rules

- A hidden profile is left out only when its row has the mark "off" (disconnected or cancelled), no automatic retry waits or runs, and no route cleanup warning is open. Every other row is shown, also "Disconnecting…" and "Cleanup still owed".
- A certificate that will expire does not bring a hidden VPN back. The notification of PRD #82 and the profile's page tell the user.
- Hiding changes nothing else: notifications, automatic reconnect, `zeovpn` and the quit question treat the profile as before.
- **Stored** in the local preferences, in the profile's entry, as `hiddenInPopup`; absent or of another type means shown. It is not part of the profile and stays on this Mac.
- **Delete:** the entry goes with the profile, as the menu bar letter does. A restore of profiles from the backup keeps the setting of the profiles that are still there.
- When the preferences cannot be read, every VPN is shown. When a change is refused or cannot be confirmed, the page says so and the switch shows the stored value, as on the Settings page.

## Out of scope

- Hiding a profile in the main window or in `zeovpn status`.
- Order and groups of profiles. A switch in the popup itself.

## Testing decisions

- Popover display: a table over every row mark, retry and cleanup warning with the switch off; the count; the header and the accessibility label with and without hidden VPNs; all hidden; the icon and its letters unchanged by the switch.
- Store: default, round trip, wrong type, pruned with the profile, kept by a restore, refused for a newer file.
- Pictures of the popup with the line and with all hidden, light and dark, and of the profile page.
- On a screen, for #52: the row appears and goes away in an open popup, and the line opens the window.

## Decision Log

- **On the profile's page, not in Settings or in the editor (2026-12-30).** Settings would need a second list of all profiles. The editor would need Edit and Save for one switch, and its Save writes several things.
- **The header counts the VPNs that are shown (2026-12-30).** The switch is for profiles that are not in use. "2 of 5 connected" would still count what the user took out; "3 hidden" below tells that there are more.
