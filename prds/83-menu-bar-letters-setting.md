# PRD #83: Setting for the Menu Bar Letters

- **Issue:** [#83](https://github.com/vtmocanu/zeo-vpn-bar/issues/83)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** Implementation complete: one pull request (#88).
- **Depends on:** PRD #46 (the letters) and PRD #49 (the Settings page). Both are merged.
- **Design mock:** the "Show a letter for each connected VPN in the menu bar" row of `prds/mockups/40-ux-redesign/window-settings.html`.

## Problem

The letters beside the shield make the icon wider while VPNs are connected. In a full menu bar macOS can then hide it, and nothing makes it narrow again.

## Outcome

A checkbox on the Settings page, on by default. Off shows the shield alone.

Acceptance examples:

1. With the setting off and two profiles connected, the icon is the shield with its check mark and nothing beside it. Its accessibility label still names both profiles.
2. Turning it on again shows the same letters as before, also the ones chosen in the editor.
3. Changing it while a profile is connected changes the icon at once.

## Out of scope

- Hiding the letters automatically when the menu bar is full: no public interface tells the app about it.
- The letter field in the profile editor stays, also with the setting off.

## Design

- One more `AppPreference`, `showMenuBarLetters`, default on, in the general group between open at login and the question before Quit, as in the mock.
- `MenuBarIconDisplay` leaves the letters out; the kind, the counts and the accessibility label do not depend on the setting.
- Preferences that were not read yet, or cannot be read, count as the default.

## Testing decisions

- Display and model: letters gone and back, summary and kind unchanged, image as wide as the shield alone.
- The existing tables over every `AppPreference` cover the default, the round trip and the checkbox.
- On a screen: the icon changes while a profile is connected. It goes on the live acceptance issue #52.
