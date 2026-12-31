# PRD #100: Schedule for New Checks

- **Issue:** [#100](https://github.com/vtmocanu/zeo-vpn-bar/issues/100)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40), the last item of [#55](https://github.com/vtmocanu/zeo-vpn-bar/issues/55)
- **Priority:** Low
- **Status:** Implementation complete: one pull request (#114).
- **Depends on:** PRD #48 (checks) and PRD #49 (the Settings page). Both are merged.
- **Design mock:** the "Checks" group of `prds/mockups/40-ux-redesign/window-settings.html`.

## Problem

A new check always starts with "Only when I ask". Whoever wants every check on a schedule has to choose it each time.

## Outcome

Acceptance examples:

1. "Schedule for new checks" is set to "Every 15 minutes": the form of the next new check starts with "Every 15 minutes", and the user can change it there.
2. Checks that exist keep their schedule, also the ones that run only when asked.
3. Without a choice a new check starts with "Every minute" (changed on 2026-12-30, see the Decision Log; before, "Only when I ask").

## Design

- **A starting value, not a live default.** The mock says "Default schedule for checks, a check can set its own", which can mean that one change moves many checks. Here every check stores its own schedule, as before, so a change in Settings never starts traffic for a check that exists. The label says "new checks" for that reason. This is the one difference from the mock.
- The checks file and its format do not change.
- The local preferences keep the minutes under `app.newCheckSchedule`, and 0 for "Only when I ask". Without the key it is every minute; while the preferences cannot be read, only when asked. A value that this build does not know reads as "Only when I ask" and stays in the file until the user chooses another.
- A form with the starting schedule alone has no unsaved changes, so closing or quitting asks nothing.
- The text of the empty Checks page names the schedule a new check starts with.

## Out of scope

- A default for "Notify me when this starts failing".
- Changing the schedule of several checks at once.

## Testing decisions

- Store: default, every value, back to the default, an unknown value and a wrong type, unknown keys kept.
- Model: the setting reaches the new form; a saved check keeps its schedule when the setting changes.
- Pictures: the Settings page with the new group.

## Decision Log

- **Every minute is the default** (the user, 2026-12-30), for checks of a VPN and of this Mac. They decided it knowing that a check of this Mac then sends its name to whatever network the Mac is on. The form therefore says so before saving. Checks that exist and a schedule chosen in Settings stay as they are. "Only when I ask" used to be stored as no choice at all, so somebody who had gone back to it before this change gets the new default; the two cannot be told apart.
