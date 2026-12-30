# PRD #51: Helper Page and Storage Recovery

- **Issue:** [#51](https://github.com/vtmocanu/zeo-vpn-bar/issues/51)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: M1 and M2 are in one pull request. Checks that need a usable helper or a displayed window are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #42 (the main window) and PRD #44 (`HelperControls`). Both must be merged first.
- **Design mock:** `prds/mockups/40-ux-redesign/window-helper.html`, `window-recovery.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected. A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence for the states the Development build can reach; helper states that need a usable helper go on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

The helper appears as a line of text with a row of buttons above every profile, and storage trouble as paragraphs with buttons. In both, it is hard to tell which state the app is in, whether it is a problem, and which single step fixes it.

## Outcome

A Helper page in the sidebar shows the current helper state as a card with its next step, for every state the app knows. Storage recovery keeps today's actions with one block per problem. Nothing about what the actions do changes.

Acceptance examples:

1. Helper waiting for approval: the page shows "Waiting for your approval", where to approve it in System Settings, Open System Settings and Check again. After approval, the page updates when the user returns to the app or presses Check again.
2. Remove helper with a profile mid sign-in is refused and names the profile, as today.
3. Removal that leaves lease records shows "Removal did not finish", names the profiles, and offers Retry and Remove anyway, with today's warning before Remove anyway.
4. Profile storage that could not be read at all shows the unreadable block with Try Again, as today.
5. Profile storage in recovery with a valid backup offers Restore from Backup and Export Diagnostic; with no valid backup it says so and offers Export Diagnostic only; while cleanup records need recovery, or the file is from a newer version, Restore is not offered and the block says why, as today.
6. Damaged cleanup records offer Restore and Discard, with today's separate confirmation and warning before Discard.

## Out of scope

- Any change to helper install, removal, resume or recovery behaviour, or to the command line's helper commands.
- A new way to observe helper approval. Status refreshes as today: at start, when the app becomes active, after a helper action, and on Check again.
- "Start empty" for unreadable storage. It has no defined workflow for existing credentials, identities, pending deletions and leases.
- A new "different version" diagnosis. `incompatible` keeps its existing action.
- Known `Mock deviations`:
  - The ready card's "Version matches this app" and "for Work VPN": the ready status carries only a count of active leases, which is what the card shows.
  - "How to restart it": there is no such target. The card offers the status's own actions.
  - "Show file in Finder", and "Try reading again" as a new action: the unreadable block keeps the existing Try Again only.
  - "A backup from yesterday with 4 profiles", unless the store already exposes the backup's time and count.
  - `unavailable` has no card in the mock; it uses the neutral card style with its own text and actions.
  - The ready card has no "Check again", and some states show more buttons than the mock: the buttons are exactly `HelperStatus.actions`, with their titles of today.
  - "This page updates when you return to the app" instead of "updates by itself".
  - "Paused" names no cause, and "Removal needs attention" has one text for each of its three causes. The status does not say more.
  - "Not responding" keeps today's instructions for a restart and the warning about tunnels.
  - The install dialog keeps today's words, because the setup page shows the same dialog.

## Modules and seams

- **`HelperPageDisplay` (new, pure).** Input: `HelperStatus`, the profiles blocking removal, lease-record profiles. Output: tone, title, body, and actions taken only from `HelperStatus.actions`. One value for each status: `notIncludedInThisBuild`, `notInstalled`, `approvalRequired`, `unreachableOrUntrusted`, `notResponding`, `incompatible`, `unavailable`, `paused`, `ready`, `removing`, `removalIncomplete`, `removalNeedsAttention`. Invariant: the page never offers an action the status does not.
- **Sidebar entry and notice.** The sidebar gains a Helper item with a short state. The profile page keeps a one-line helper notice only when the helper state blocks connecting, linking to the Helper page.
- **Recovery views.** `RecoveryView`, `UnreadableStoreView`, `CleanupRecordsBanner` and `RetainedCopyBanner` are restyled as blocks. Their actions, confirmations and warnings are unchanged, including the newer-format refusal and the rule that a retained copy can be removed only in the same session. These views sit in `MainWindowView.swift` beside the helper banner, so M2 follows M1.
- No new input is accepted.

## Testing decisions

- `HelperPageDisplay`: one test per `HelperStatus`, asserting title and that actions equal the status's own, in `Tests/ZeoVPNBarUITests` next to `AppControlHelperTests`.
- Recovery: the existing recovery and cleanup tests keep passing unchanged; a display test covers unreadable, backup available, no valid backup, cleanup records blocking restore, and newer format.
- Accessibility lane (run by hand, not gate coverage): this PRD adds the Helper page to its host.
- The command line's helper wording tests keep passing: the page and `zeovpn helper` describe the same states.

## Milestones

### M1: The Helper page for every helper state

Blocked by: none.

- `HelperPageDisplay`, the sidebar item, the page, the install and removal dialogs, and the reduced notice on profile pages.
- `docs/usage.md` and `docs/troubleshooting.md` updated.
- Acceptance: examples 1 to 3; mock parity with `window-helper.html` minus the listed deviations.

### M2: Storage recovery as one block per problem

Blocked by: M1 (same file).

- Restyled blocks for unreadable storage, recovery with and without a valid backup, damaged cleanup records, newer format, and the retained copy notice.
- `docs/troubleshooting.md` updated.
- Acceptance: examples 4 to 6; mock parity with `window-recovery.html` minus the listed deviations.

## Decision Log

- **Actions come only from `HelperStatus.actions`.** The window, this page and the command line stay in agreement by construction.
- **Restyle recovery, change no behaviour and add no action.** These paths protect user data and are already tested; the outcome here is clarity.
- **"Start empty" dropped.** An escape hatch that abandons credentials and leases needs its own design.
- **Split from PRD #42** to keep both PRs reviewable.
- **The page reuses `HelperControls` from PRD #44** for the buttons, questions and errors, so the setup page and this page cannot differ. Only this page makes the next step the main button and draws removal in red.
- **An error of the last helper action marks the sidebar item in every state.** A ready helper can have one too, and the page may not be open.
- **M1 and M2 in one pull request.** Both edit the same file, and the recovery blocks are small.
