# PRD #45: Sign-In Inside the Popover

- **Issue:** [#45](https://github.com/vtmocanu/zeo-vpn-bar/issues/45)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** In progress. M1 is on `main` (#121) and switched off, until a check on a real screen that includes Command-Tab and Mission Control. M2 is open.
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

- **Submission bound to the displayed attempt.** Today the gateway form is keyed by profile, attempt and prompt, but the local credential field is keyed by slot only, and `submitCredential` takes the attempt from the current runtime state. This PRD requires, for both surfaces (window and popover):
  - the local field's identity is (profile, attempt, slot), and the gateway form's stays (profile, attempt, prompt);
  - `submitCredential` and its cancel take the displayed `AttemptID` and refuse a mismatch with the existing "prompt no longer active" message; a late completion never writes its message into a newer prompt.
  - A fix for the window (the prompt keyed by profile and attempt, and `submitCredential` taking the displayed attempt) is in review on the PRD #4 branch and reaches `main` with it. If it has landed when this PRD starts, M1 reuses that identity for the popover and verifies it with the tests below. If it has not, M1 adds the same binding, coordinated with that branch to avoid a second, different implementation.
- **`PromptSession` (new, testable seam).** One value per open prompt: its identity and a generation number. Secret text stays in view `@State` (the source rule for secure fields), and views are keyed by identity and generation, so a generation step discards the typed text. Each clearing trigger steps the generation, ends editing so the native field editor drops its contents, and invalidates pending submit callbacks for the old generation.
- **Clearing triggers, popover:** submit, cancel, prompt replacement, attempt end or prompt withdrawn (the other surface answered, command-line disconnect, timeout), popover dismissal, switching to another row, app deactivation, screen lock and sleep, profile deletion.
- **Clearing triggers, main window:** the same, except that app deactivation does not empty the fields: a half-typed password stays while the user switches to another app and back. Popover dismissal does not apply. Selecting another profile empties them, as it does today.
- **Visibility signal.** A menu bar window can keep its view alive while hidden, so dismissal is detected by an explicit signal, not by `onDisappear` alone. M1 does not ship inline entry until that signal is shown to fire on every dismissal path (click outside, Escape, another status item, Mission Control, app switch); the evidence is recorded in the PR.
- **Untrusted input and bounds.** Gateway text is untrusted. The popover uses the same `GatewayChallengeView` as the window, because "literal, no links" is enforced there (`Text(verbatim:)`), on top of `GatewayChallengeDisplay`'s sanitizing and bounds. Answers go through `ChallengeEntry.take` and `SecretEntry.take` with their existing byte limits. A form can carry up to 16 fields, 64 options per field and 128 per form, and a message, banner and error of up to 1,024 UTF-8 bytes each, so the prompt area scrolls within a fixed maximum height while the profile heading, the "Requested by the VPN server" line, and Cancel stay pinned and visible.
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

## State of the work and next step

**Now (2026-12-31):** M1 is merged (#121): compiled, tested, used by the popover and the main window, and switched off in the popover. Still to do for M1: the check on a real screen, which must include Command-Tab and Mission Control. M2 is written with its tests, not compiled yet: `PopoverQuestionView` around `GatewayChallengeFields`, which draws the server's text for both surfaces, and `submitAnswers`, which sends for both. With it the main window also empties the answers to a server's question on a screen lock and on sleep, as this PRD says; before, it did so for passwords only. M2 stays behind the same switch, and its real-screen check adds that an open list of choices does not count as closing the popover. Everything below this paragraph is the history of the work up to the merge and is kept for its reasons; where it says that code is not compiled, is used by no view, or waits for the first probe, that was true at the time only.

Remove this section before the PR is merged. Written on 2026-12-29.

**Done on this branch, built and tested, used by no view yet**

| Part | Where |
|---|---|
| One submission at a time holds the displayed prompt; released when it ends, fails or is cancelled | `VPNRuntime`: `answeringPrompt`, `PromptClaim`, `cancelCredentialPrompt` |
| Answering several slots in one go, with refusals returned to the surface that asked | `AppModel+CredentialAnswer.swift` |
| When typed text is emptied, which press still counts, which result is shown | `PromptSession.swift` |
| Which prompt an attempt shows, registering a surface, emptying all surfaces | `AppModel+Prompts.swift` |
| Screen lock and system sleep; without sleep messages `offersPopoverSignIn` is false | `SystemPauseObserver.swift` |
| User documentation of the finished feature | `docs/usage.md`, `docs/credentials.md` |

**Update of 2026-12-30.** The probe ran. Seven ways of closing gave the keyboard signal; Mission Control gave only a change of the window's occlusion. Steps 1 to 4 below are written, not compiled yet. Step 5, the main window, is its own pull request from `feature/window-sign-in-emptying`. The gate now also needs `popoverSignInIsProven`, which nothing in the app sets, and an attached `PopoverWindowWatcher` for the session shown. Before it is set, the real popover must show for every way of closing in "Visibility signal", and for a click on the app's own window and another app coming to the front without a click: editing ended, the old field empty at that moment, a queued press sends nothing, and an empty field with the cursor on reopening. Command-Tab needs a person.

**Waiting for: the observed popover probe.** A throwaway program, not in this repository, opens a popover like ours, types into its field and closes it in every way we know, with a person watching. It answers one question: does a popover window lose the keyboard (`NSWindow.didResignKeyNotification`) every time it closes?

How to read it. The run counts only if both `click-opens-the-popover` and `closed-before-the-tests` are `PASS`. Each way of closing then prints one line, and one for reopening. A verdict is a summary; the events on the same line say what happened. Read those before choosing a fix.

| Line | What it proves | What to do |
|---|---|---|
| `CLOSED AND CLEARED`, reopening `PASS` | The window went away, the keyboard signal came, editing ended, the text was gone, and the next field was empty and had the cursor | This way of closing is proven |
| `FAIL` with `closed not-cleared` | At least one of three things is missing | No `key=0`: no signal; look whether `visible=0` or `will-close` came and could be a second one. `editing-ended=0`: the system's text editor did not let go. The last `text` is not 0: emptying did not work. Fix that one and repeat the probe |
| `CLEARED, NOT CLOSED` | It was emptied, and the window stayed on screen | Check that a click into the field brings the keyboard back |
| `NO EFFECT` | Only that the window stayed and that not everything was cleared. Not that the action worked, nor that nothing changed | Find out from the events and the person watching. Unexplained means not proven |
| Reopening `FAIL` | The field was not empty, had no cursor, or took no letter | Not proven. For a missing cursor, set the focus when the window gets the keyboard, not when the view appears |
| `BLOCKED` | Nothing | Repeat that case |
| `pop-up-menu-…` `FAIL` | While the list was open or after it, the keyboard was lost, the window went away, or the text changed | Look which. If only the keyboard signal is the cause, it alone must not empty the fields while a menu of our own is open. A real dismissal must still empty them, also during that time. Needed for M2 |
| `accessibility-press-on-the-icon` | Nothing; for information | Nothing |

The exit status is 0 only if everything passed; 2 means that something was not tested or needs a person's judgement. The person must have pressed Command-Tab. The lines go into the PR as evidence.

**The gate for sign-in inside the popover.** `offersPopoverSignIn(in:)` needs sleep messages, a watcher on the window that shows this very session, and `popoverSignInIsProven`. Until every way of closing is proven, Enter and Answer keep opening the main window; `BLOCKED`, an unexplained `NO EFFECT` or a failed reopening keep it that way. The probe only chooses the signal, on a stand-in: emptying and focus are checked again in the finished app before this ships.

**Then build, in this order**

1. Merge `main`, with the fix that brings the main window to the front, because the fallback uses it, and with PRD #56, which changes the popover row. If `ProfileRuntime` has a new `warnings` dictionary next to `claim`, keep both.
2. M1, the popover's window observer: it turns the proven signal into `clear(.dismissed)`, reports that it is attached, and is part of the gate above. The session follows `show(model.promptIdentity(id))` on every state change and is registered with `model.watch`. `endEditing` is `makeFirstResponder(nil)` on that window. A deleted profile ends its prompt.
3. M1, `PopoverPromptView` for passwords and passphrases, after `popover-password.html`: it replaces the rows, for one profile at a time. The fields are view `@State`, and the view has `.id(session.key)`. What Connect does; steps 1 to 3 run in one go on the main actor:
   1. Take the key that the view was made with. If `session.accepts(key)` is false, call `begin(key)` only to get its notice, and stop.
   2. Check that every slot that was shown is filled, also if the button is disabled otherwise: `takeAll` skips empty ones and would send only a part. Then `SecretEntry.takeAll`: checks the lengths and moves the values out. If it refuses, show why, leave the fields as they are, and stop.
   3. `session.begin(key)`. It steps the generation, so the view and its fields are replaced; that is why the values must have been taken before. If it returns nothing, drop them.
   4. `answerCredentialPrompt`, with every slot that was shown as `displayed` and `session.maySend(submission)` as `maySend`, then `session.finish`.

   Cancel calls `clear(.cancelled)` and `cancelCredentialPrompt`.
4. M1, Enter opens this prompt when the gate is open. Answer still opens the main window.
5. M1, the main window uses the same functions: a `PromptSession(surface: .window)`, one slot per submission, the text of the other slots kept. Then remove the old `submitCredential` and `secretTooLong` in `AppModel` if nothing else calls them.
6. M1, check the real popover: every way of closing, focus, clicking away to look up a code, a choice of Remember, both surfaces. Tests from "Testing decisions", images next to the mock.
7. M2, `GatewayChallengeView` in both surfaces with a `PromptSession`, after `popover-signin.html`. Message, banner, error and fields scroll within a fixed height; profile name, "Requested by the VPN server" and Cancel stay in view. Its fields and lists get their own check of closing and focus. Only then Answer opens it in the popover.
8. M2, the live steps `popover-answer` and `popover-answer-keeps-draft` expect Answer to open the main window; they and their stand-in change with this, once the live check is on `main`. Accessibility lane: the new controls.
9. Read the docs once more against the finished views. Full gate, TSan, review, PR with `Mock deviations`, the probe's lines, and the live checks for #52.

**Not to be lost**

- The source scan refuses `NSWorkspace`, `Process` and `print(` in `Sources` and `App`.
- Text typed into a field may be copied by the system's text editor. The promise is "emptied", never "erased".
- A second question in a row and a question with a choice list need the fixture slots C and D, on the branch `feature/fixture-two-questions`, not merged yet. Slots A and B ask at most for one code.
