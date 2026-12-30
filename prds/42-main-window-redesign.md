# PRD #42: Main Window Redesign

- **Issue:** [#42](https://github.com/vtmocanu/zeo-vpn-bar/issues/42)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** High
- **Status:** Implementation complete: all three milestones are in one pull request. Checks that need a displayed window or a usable helper are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #41 (it owns `ProfileStatusDisplay`, the shared mark and state line), merged. PRD #47 is merged too; its automatic retry states are part of this page.
- **Design mock:** `prds/mockups/40-ux-redesign/window.html`, `window-states.html`, `window-failed.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, colour roles, wording. Implement it, not only this text.
- Small deviations for consistency with the app (native controls, system colours, spacing, existing wording) are expected.
- A larger deviation (a dropped element, a different layout or information) only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence (screenshots of the app next to the mock) for every state the Development build can reach; states that need a usable helper are added to the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

A profile's page is a column of text lines: name, engine, state, a button, then sections that appear and disappear. Nothing separates what is happening from why, or from what to do next, and the sidebar shows names only, so you must click each profile to learn its state.

## Outcome

The sidebar shows each profile with its status mark and state. A profile's page opens with a status card that answers three things for every runtime state: what is happening, why, and what to do next. Below it, cards group what the tunnel reports and saved credentials. A failed connection gets cause-specific copy and its next steps.

Acceptance examples:

1. A profile waiting for the Keychain shows a card titled "Waiting for the Keychain" with Try again and Cancel, and text saying this does not mean the saved credential is wrong. No secret field is shown.
2. A profile that failed with a server key mismatch shows "Connection failed", says the server's public key failed this profile's pin check and that this attempt was stopped, and offers Try again; Edit is in the page header. The copy contains none of the banned phrases listed in the honesty test (no guessed reason for the key change, no claim about when in the attempt it happened).
3. A connected profile shows interface, address and MTU when the engine reported them, and routes and DNS under "Reported by the VPN gateway" with today's statement that they do not configure this Mac.
4. A connected profile whose password could not be saved shows the save warning with Retry Save, as today.
5. Deleting a profile asks for confirmation, then the profile moves to "Pending deletion" in the sidebar with each cleanup step's outcome and Retry.

## Out of scope

- Helper page and storage recovery (PRD #51). The existing banners keep working. Sidebar entries for Checks, Helper and Settings are added by PRD #48, #51 and #49.
- Routes and DNS shown as applied (PRD #4, restyled by PRD #50).
- Any change to runtime behaviour, credentials or deletion logic.
- Known `Mock deviations`, because the model does not hold these facts or the feature belongs elsewhere:
  - "Endpoint in use", "the first server did not answer, so this is the backup", a per-server attempt list, elapsed time, "2 minutes ago", "last tried 20 s ago".
  - Diagnostics on a failed page: the runtime clears connection details when an attempt ends. The failed page shows the cause copy only.
  - The "Copy" affordance for failure details.
  - "Cleanup finished" on the failed page is shown only when the attempt reports an explicit cleanup outcome; otherwise the line is omitted.
  - The "3 applied" badges, the checks card, and the "automatic reconnect waits" line (PRD #47 adds its own state).
  - The delete dialog says saved credentials and the helper lease are cleaned up; it does not mention checks until PRD #53 exists.

## Modules and seams

- **`StatusCardDisplay` (new, pure).** Input: `ProfileRuntimeState`, `ConnectControl`, the profile message if any, the details' reconnecting flag. Output: tone (neutral, working, needs user, good, bad), title, body, and actions. One value for each of the ten runtime states, each `RuntimeFailureCause`, `ConnectControl.notInstalled`, and each `ConnectUnavailableReason`. The ordinary action comes from `ConnectControl`; Try again, Retry Save and Replace Saved Credential map to existing model calls and are modelled beside it. The prompts and `LeaseCleanupSection` (Retry Cleanup) own their buttons inside the card; Edit is in the page header. Tested directly.
- **`FailureCopy` (new, pure).** Maps `RuntimeFailureCause` to a title, an explanation scoped to the attempt, and next steps.
- **Sidebar rows** use `ProfileStatusDisplay` from PRD #41.
- **Existing views kept behind the new layout:** `CredentialPromptView`, `GatewayChallengeView` (with "Requested by the VPN server" and literal, sanitized gateway text), `CredentialsSection`, `LeaseCleanupSection`, `PendingDeletionView`, and the Retry Save and Replace Saved Credential actions of the attempt section. Their behaviour and bounds do not change.

## Testing decisions

- `StatusCardDisplay` and `FailureCopy`: table tests over every state, `ConnectControl` case and failure cause in `Tests/ZeoVPNBarUITests`, following `ConnectionDetailsUITests`. The failure table fails to compile when a new cause is unmapped.
- Honesty: `HonestyAndHygieneTests` gains a banned-phrase table applied to all failure copy (cause guesses, attempt-phase claims, "released everything").
- Accessibility lane (run by hand, not gate coverage): this PRD adds the status card to its host.
- Existing credential, challenge, cleanup and deletion tests keep passing unchanged.
- Several PRDs edit `MainWindowView.swift` (#42, #44, #48, #49, #51); they run one after another, not in parallel.

## Milestones

### M1: Sidebar status and the status card for every state

Blocked by: none inside this PRD (the PRD is blocked by #41).

- Sidebar rows show mark, name and state. The profile page opens with the status card; credential prompts and gateway challenges render inside it.
- Covers the ten runtime states, the reconnecting flag, `notInstalled`, and every unavailable reason, with Retry Save and Replace Saved Credential where today's page offers them.
- `docs/usage.md` updated for the new page.
- Acceptance: examples 1 and 4; mock parity with the cards of `window-states.html`, minus the listed deviations.

### M2: Connection and credentials cards, and the failed view

Blocked by: M1.

- Cards for reported host settings, gateway-reported routes and DNS, and saved credentials with Forget.
- Failure copy per cause from `FailureCopy`, with next steps.
- `docs/troubleshooting.md` updated.
- Acceptance: examples 2 and 3; mock parity with `window.html` and `window-failed.html`, minus the listed deviations.

### M3: Delete confirmation and the pending deletion page

Blocked by: M1.

- The delete dialog and the pending deletion page with per-step outcomes and the existing Retry and Retry Anyway actions.
- Acceptance: example 5; mock parity with the dialog and pending-deletion blocks of `window-states.html`, minus the listed deviations.

## Decision Log

- **Pure display models carry all copy and action choice.** They are testable without a window and keep views thin. Rejected: branching inside views, as today.
- **Routes and DNS stay labelled as gateway-reported.** Showing them as applied would be false until PRD #4 lands and the helper reports what it installed.
- **No per-server attempt list, elapsed time, or failed-page diagnostics.** They need new runtime facts; adding them belongs with the runtime, not a presentation PRD.
- **Depends on #41 for the status display.** One owner for the shared model. Rejected: "either order works", which would have two runs create the same type.
- **"Connection failed" instead of the mock's "Couldn't connect".** The failure state does not say whether a tunnel had been up, and several causes can end one that was: the engine checks the server key again when it reconnects by itself. The popover already says "Connection failed". Exceptions: "Sign-in rejected" and "Cancelled". The popover keeps "Connection failed" with the cause behind it for a rejected sign-in, and `zeovpn status` keeps its "Failed: …" text, because scripts read it.
- **The key mismatch text says "failed this profile's pin check".** Sign-in checks every saved pin, the tunnel only the one that matched at sign-in, so "matches no saved pin" would not always be true.
- **One place for the actions: the status card.** The mock shows the main button in the page header on one page and in the card on another. Edit is in the header, Delete at the end of the page.
- **A question from the server keeps two Cancel buttons.** The prompt's own Cancel is refused once its answer is on the way; the attempt's Cancel still works then. A credential prompt has one, because both did the same.
- **No "Cleanup finished" line.** A confirmed cleanup reaches only the reconnect supervisor (`AttemptEndReport`), after the state changed. Showing it needs a runtime fact on the failed state.
- **After a delete the selection follows the profile** to its pending deletion, if it has one. Otherwise nothing is selected; never another profile.
- **Helper and recovery split out to PRD #51** to keep this PR reviewable.
