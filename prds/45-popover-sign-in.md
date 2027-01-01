# PRD #45: Sign-In Inside the Popover

- **Issue:** [#45](https://github.com/vtmocanu/zeo-vpn-bar/issues/45)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** In progress. M1 (#121) and M2 are on `main` and switched off. What is missing is the check on a real screen; see [State of the work](#state-of-the-work).
- **Depends on:** PRD #41 (the popover), merged.
- **Design mock:** `prds/mockups/40-ux-redesign/popover-password.html`, `popover-signin.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, colour roles, wording. Implement it, not only this text.
- Small deviations for consistency with the app (native controls, system colours, spacing, existing wording) are expected.
- A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity.
- The PR carries side-by-side evidence (screenshots of the app next to the mock); live prompt states are added to the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

A connection started from the menu bar that needs a password or a second factor sends the user to the main window to answer, then back. With several profiles this is the most frequent interruption in the app.

## Outcome

Enter and Answer in a popover row open the prompt inside the popover: local credential slots with Remember, or the gateway's own form. The fields, wording and choices are exactly what the app or the server asked for. What is typed is sent only to the prompt it was typed for, and the popover's fields are emptied whenever that prompt is no longer on screen. The main window keeps a half-typed answer while the user is in another app.

Acceptance examples:

1. A profile needing a login password shows one secure field labelled for that slot, Remember unticked (ticked only when replacing a saved value), Connect and Cancel connection. Submitting continues the attempt.
2. A gateway form with a choice field and a text field renders those two controls with the server's labels as literal text under "Requested by the VPN server", plus the app's own profile heading above it. Submit sends the answer for that prompt only.
3. Typing half a code, clicking another app, and reopening the popover shows the same prompt with empty fields, as long as the attempt still waits. If the attempt ended meanwhile, the row shows its new state and no prompt.
4. A second prompt from the server replaces the first; nothing typed for the first is sent with the second.
5. A password is typed for an attempt that then ends, and a new attempt for the same profile asks for the same slot: pressing the old Connect sends nothing and shows "That sign-in prompt has already ended. Nothing was sent."

## Out of scope

- Invented progress steps ("step 2 of 3") or fixed method menus. Only what the server form contains is shown.
- Saving second-factor answers.
- Browser-based sign-in.
- Any promise about other profiles' connections on this screen; the footer shows their current state only.
- A zeroization claim. As `docs/credentials.md` says, clearing is best effort: this PRD promises emptied fields and refused stale submissions, not that no copy remains in memory.

## Modules and seams

- **Submission bound to the displayed attempt.** For both surfaces (window and popover):
  - the fields belong to one `PromptIdentity`: profile and attempt for credentials, where the prompt may show several slots, and profile, attempt and prompt for the server's question;
  - Connect ends in `AppModel.answerCredentialPrompt`, which takes the displayed attempt and the displayed slots and holds the prompt until the submission is over, so that no other surface can answer it in between; Submit ends in `AppModel.submitAnswers`, which takes the key that the view was made with. Each asks `PromptSession.maySend` once more right before the first value is sent;
  - `cancelCredentialPrompt` takes the displayed attempt too. A mismatch is refused with the existing "prompt no longer active" message, and a late completion never writes its message into a newer prompt.
- **`PromptSession` (new, testable seam).** One value per open prompt: its identity and a generation number. Secret text stays in view `@State` (the source rule for secure fields), and views are keyed by identity and generation, so a generation step discards the typed text. Each clearing trigger steps the generation, ends editing so the native field editor drops its contents, and invalidates pending submit callbacks for the old generation.
- **Clearing triggers, popover:** submit, cancel, prompt replacement, attempt end or prompt withdrawn (the other surface answered, command-line disconnect, timeout), popover dismissal, switching to another row, app deactivation, screen lock and sleep, profile deletion.
- **Clearing triggers, main window:** the same, except that app deactivation does not empty the fields: a half-typed password stays while the user switches to another app and back. Popover dismissal does not apply. Selecting another profile empties them, as it does today.
- **Visibility signal.** A menu bar window can keep its view alive while hidden, so dismissal is detected by an explicit signal, not by `onDisappear` alone. M1 does not ship inline entry until that signal is shown to fire on every dismissal path (click outside, Escape, another status item, Mission Control, app switch); the evidence is recorded in the PR.
- **Untrusted input and bounds.** Gateway text is untrusted. The popover draws the server's text and fields with the same `GatewayChallengeFields` as the window, because "literal, no links" is enforced there (`Text(verbatim:)`), on top of `GatewayChallengeDisplay`'s sanitizing and bounds. Answers go through `ChallengeEntry.take` and `SecretEntry.take` with their existing byte limits. A form can carry up to 16 fields, 64 options per field and 128 per form, and a message, banner and error of up to 1,024 UTF-8 bytes each, so the prompt area scrolls within a fixed maximum height while the profile heading, the "Requested by the VPN server" line, and Cancel stay pinned and visible.
- **Two surfaces.** The window follows the same identity rules while it shows the same prompt, and its own clearing triggers above. Whichever surface submits first wins; the other shows the prompt as ended.

## Testing decisions

- Binding: a stale submit and a stale cancel are refused for a newer attempt asking for the same slot; two profiles waiting on the same slot never share text; two surfaces submitting the same slot. In `Tests/ZeoVPNBarUITests`, following `CredentialTests`.
- `PromptSession`: each clearing trigger of a surface steps the generation; app deactivation leaves the main window's fields and generation alone; a callback queued before a dismissal or replacement is dropped.
- Rendering: gateway text containing markup or a link is shown verbatim in the popover. A form at every maximum stays within the fixed height, scrolls, and keeps the heading, provenance line and Cancel visible.
- Accessibility lane (run by hand, not gate coverage): fields carry the server's label text and the provenance line.
- Manual, before merge: keyboard focus lands in the first field when the prompt opens; the click-away-to-fetch-a-code flow returns to an empty, working prompt. Recorded in the PR. The same checks against a live gateway go on #52.

## Milestones

### M1: Local credential prompts in the popover

Blocked by: none inside this PRD (the PRD is blocked by #41).

- The attempt binding for local credentials (both surfaces), `PromptSession`, the verified visibility signal, every clearing trigger, and the popover prompt with slot fields, Remember, Connect, Cancel connection, and the "Asked by Zeo VPN Bar on this Mac" line.
- `docs/usage.md` and `docs/credentials.md` updated for entering a password in the popover.
- Acceptance: examples 1, 3 and 5; mock parity with `popover-password.html`.

### M2: Gateway questions in the popover

Blocked by: M1 (shares `PromptSession` and the clearing triggers).

- Answer opens the server form with provenance, literal text, the fields the form declares, and the scroll bound with pinned heading and Cancel.
- `docs/usage.md` updated for answering a server question in the popover.
- Acceptance: examples 2, 3 and 4; mock parity with `popover-signin.html`.

## Decision Log

- **Bind submission to the displayed attempt, at the model boundary.** Emptying fields alone cannot stop a stale button from sending to a newer attempt. Rejected: relying on view lifecycle.
- **An explicit, verified visibility signal.** `onDisappear` is not reliable for a retained menu bar window. Rejected: shipping before the signal is proven.
- **The same view as the window for gateway text.** One rendering path for untrusted text. Rejected: a popover-specific renderer.
- **The window keeps working as a second surface.** The command line already tells users to answer in the app; nothing there changes.
- **Empty fields on reopen.** Keeping a half-typed secret across a dismissal trades a small convenience for a secret held in hidden view state.
- **"Emptied", not "erased".** The promise matches what the app can show.
- **Sleep means system sleep, and the popover depends on being told about it.** If the app cannot register for sleep messages at its start, the popover takes no sign-in text, and Enter and Answer open the main window as before. The main window then stays usable, but keeps a half-typed answer through sleep unless the screen locks, as it does today. A display that turns off without a lock empties nothing.
- **The main window keeps a half-typed answer across an app switch (user, 2026-12-29).** The window stays on screen, and emptying it would break copying a password in two steps, for example from a password manager. It is still emptied on submit, cancel, a replaced or ended prompt, screen lock and sleep. The popover is always emptied. Rejected: the same triggers on both surfaces, as this PRD first said.

## State of the work

Both milestones are built, tested and on `main`. Nothing in the app sets `popoverSignInIsProven`, so Enter and Answer open the main window.

Before it is set, the check on a real screen must pass: [`--sign-in-check`](../docs/verification.md) in all its forms, on the stand-in. It proves for every way of closing that editing ended, that the old field was empty at that moment, that a queued press sends nothing, and that the prompt comes back empty and with the cursor. An open list of choices must not count as closing. Not proven yet: another app coming to the front by Command-Tab, and Mission Control. An earlier trial with a stand-in showed that Mission Control does not take the keyboard from the popover and only changes whether its window is visible, which is why both signals are watched.

Then one change switches it on:

- `popoverSignInIsProven` goes, with the texts that say "switched off" in `docs/credentials.md`, and `docs/usage.md` describes both prompts.
- The live steps `popover-answer` and `popover-answer-keeps-draft`, which expect Answer to open the main window, and their stand-in change with it.
- The live checks of both prompts go on #52.
