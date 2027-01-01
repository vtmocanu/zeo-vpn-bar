# PRD #54: Open and Connect at Login

- **Issue:** [#54](https://github.com/vtmocanu/zeo-vpn-bar/issues/54)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** M1, open at login, is merged (#78). Its live check is open; see [Progress](#progress). Connect at login is now [PRD #139](139-connect-at-login.md) (2026-12-31).
- **Depends on:** PRD #49 (the Settings page), which itself needs PRD #47 (the `LocalPreferences` store). Both are merged.
- **Design mock:** the "Open Zeo VPN Bar when I log in" row of `prds/mockups/40-ux-redesign/window-settings.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference for the option's wording and placement. Small deviations for consistency with the app are expected; a larger one is listed in the PR body under `Mock deviations` with its reason.
- Login behaviour can only be shown live; it goes on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

Nothing starts at login, so every session begins with opening the app and connecting by hand.

## Outcome

An option to open the app at login. Connecting after a login launch moved to [PRD #139](139-connect-at-login.md).

Acceptance examples:

1. "Open Zeo VPN Bar when I log in" on: after the next login the app is running in the menu bar with no window. Turning the login item off in System Settings turns the option off in the app.

Examples 2 to 5 moved to [PRD #139](139-connect-at-login.md).

## Out of scope

- Connecting at login ([PRD #139](139-connect-at-login.md)).

## Modules and seams

- **Open at login.** Registers the app as a login item through the system service-management interface. The option reflects the system's real state, not a stored wish. A source-scan test currently allows that interface only in the helper status source; the new adapter's file is added to that allowlist in the same change, and the test names both.
- The login launch signal, `LoginConnectPlan`, the flag and the editor option moved to [PRD #139](139-connect-at-login.md).

## Testing decisions

- Login item adapter: the option mirrors the system state, including a change made in System Settings.
- Live login on #52.

## Milestones

### M1: Open at login

Blocked by: none inside this PRD (the PRD is blocked by #49).

- The login item adapter and the Settings row.
- `docs/usage.md` and `docs/installation.md` updated.
- Acceptance: example 1 (live on #52; the mirror behaviour by test); mock parity with the row in `window-settings.html`.

### M2: Connect at login

Moved to [PRD #139](139-connect-at-login.md).

## Decision Log

- **Connect at login has its own PRD** (2026-12-31): [#139](https://github.com/vtmocanu/zeo-vpn-bar/issues/139), with its examples and decisions. Open at login does not wait for the signal. Nothing was dropped.
- **The system is the source of truth for the login item.** A stored flag can drift when the user changes Login Items in System Settings.
- **The login item has no stored error.** After every request the app reads the state again, and that decides what it shows. "Approval needed" covers both an item that was never approved and one turned off in System Settings, because macOS reports them alike.

## Progress

- [x] M1: login item adapter, Settings row, tests, user docs
- [x] M1: gate and merge, after PRD #49 (#78)
- [ ] M1: example 1 live on #52, with and without a window open at the last logout
- M2 moved to [PRD #139](139-connect-at-login.md)
