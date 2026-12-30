# PRD #44: First-Run Setup

- **Issue:** [#44](https://github.com/vtmocanu/zeo-vpn-bar/issues/44)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: one pull request. Checks that need the real app and the helper approval are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #42 (the main window and `settledSidebar`) and PRD #46 (step 3 names its letters). Both must be merged first.
- **Design mock:** `prds/mockups/40-ux-redesign/window-setup.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, colour roles, wording. Implement it, not only this text.
- Small deviations for consistency with the app (native controls, system colours, spacing, existing wording) are expected.
- A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence (screenshots of the app next to the mock) for every state the Development build can reach; states that need a usable helper are added to the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

A new user opens a window that says "Create a profile to get started." above a helper line with buttons. Nothing says that the helper comes first, which VPN types exist, or that connecting happens from the menu bar.

## Outcome

With no profiles, the main window shows a setup page with three steps: install the helper, add your first VPN, connect from the menu bar. Each step shows its real state. The page goes away once a profile exists.

Acceptance examples:

1. Helper not installed: step 1 is current and offers Install helper; steps 2 and 3 are visible but not current. After the user approves it in System Settings and returns to the app (or presses Check again), step 1 shows Ready and step 2 becomes current. (Live: on #52.)
2. Step 2 offers GlobalProtect and AnyConnect compatible; choosing one opens the editor with that protocol preset. OpenVPN file is shown as "Not available yet" and cannot be chosen.
3. In a build without a helper, step 1 says the helper is not included in this build and offers no action, and step 2 can still be used to create a profile.
4. After the first profile is saved, the window shows the normal profile list.
5. With no profiles but a deletion still pending, the normal window is shown, so the pending deletion stays visible.

## Out of scope

- Importing OpenVPN profiles.
- Helper states beyond what step 1 needs; the full helper page is PRD #51. Step 1 uses the existing `HelperStatus` summary and actions.
- Any guided tour after the first profile exists.
- A new way to observe helper approval. Status refreshes as today: at start, when the app becomes active, after a helper action, and on Check again.
- Known `Mock deviations`, each restored by the PRD named when it lands:
  - Step 3 names the popover's switches (#41) and the letters (#46). Sign-in in the popover is added by PRD #45.
  - The introduction leaves out "each one only touches its own routes and domains", which is not true before PRD #4.
  - The finished step 1 keeps a small Remove Helper button.
  - On macOS 14 the AnyConnect choice says that importing a client certificate needs macOS 15.
  - "See checks" is omitted (#48).
  - Step 1 describes the helper as what creates the VPN's network interface. "Routes and DNS rules" is added when PRD #4 lands.

## Modules and seams

- **`SetupDisplay` (new, pure).** Input: `HelperStatus`, profile count, pending-deletion count, store status, and whether both lists were read (`settledSidebar`). Output: whether the setup page applies (store ready, both lists read successfully, zero profiles, zero pending deletions), and per step a state (done, current, upcoming, unavailable), text, and actions taken from `HelperStatus.actions`. Invariant: it never offers a helper action the status does not offer. Tested directly.
- **Type chooser.** `ProfileEditor` takes an optional protocol preset, used only for a new profile; the chooser opens the editor with it. It adds no profile fields.
- **The editor sheet belongs to the container** around the setup page and the profile list, so it stays open when the first save replaces the page.
- **Banners stay.** The existing status banners (cleanup records, retained copy) render above the setup page. The helper banner does not: step 1 shows the same status, actions, questions and errors through the shared `HelperControls`.
- Copy states what is true today: passwords and passphrases can be saved in the Keychain; an imported client certificate is kept in a private folder of the app.

## Testing decisions

- `SetupDisplay`: one test per helper status; zero and non-zero profile counts; pending deletions; store not ready. In `Tests/ZeoVPNBarUITests`.
- Editor: create mode with a preset starts with that protocol selected.
- Recovery states still replace the whole window.
- Accessibility lane (run by hand, not gate coverage): this PRD adds the setup page to its host.

## Milestones

### M1: The setup page with three live steps

Blocked by: none.

- The page, `SetupDisplay`, the type chooser with its preset, and the hand-over to the normal window after the first save.
- `docs/installation.md` and `docs/usage.md` describe the first run.
- Acceptance: examples 2 to 5 in the Development build, example 1 on #52; mock parity with `window-setup.html` minus the listed deviations.

## Decision Log

- **Shown only while there are no profiles and no pending deletions.** It cannot get in the way later, hides nothing that needs attention, and needs no "do not show again" state. Rejected: a wizard with its own stored progress.
- **Steps reflect state, they do not gate.** A user can create a profile before the helper is ready, as today.
- **OpenVPN shown but unavailable.** It tells the truth about what exists and what is coming.
- **Copy names only features that have landed.** The page must not promise a popover switch or letters before they exist.
- **Step 3 names the switches and the letters now,** because PRD #41 and #46 merge before this one. Written first as "added by those PRDs".
- **The preset is a parameter of `ProfileEditor`, not of its mode.** The mode says what a save does; the preset matters only while the editor opens.
- **An empty list counts only when it was read.** The store is ready before its lists are read, and a failed read leaves the old lists. The page would otherwise flash at every start, or hide a read error.
- **Remove Helper stays in the finished step 1.** Someone who deleted every profile must still be able to remove the helper here, as before.
