---
name: mac-ui-checks
description: Rules for tests that control this Mac's screen - scripted clicks, keys, drags and window checks on the menu bar icon, the popover, the main window and the profile editor. Use before writing or running such a test (the live check, a rehearsal on a stand-in app, a comparison of two builds), when one reports "blocked" or a popover that did not open, and when deciding whether a person must watch.
---

# UI checks on a real Mac screen

Use this only for what a unit test cannot show: the real menu bar, window order,
keyboard focus, the system's file dialog. The program is
`ZeoVPNAccessibilityLane` (`docs/verification.md`, "Live popover check").
Practise on its stand-in, which it starts itself, before touching an installed
app. The folder is optional, private (mode 0700) and outside the repository:

```bash
Scripts/native-swift/swift build --scratch-path .build/accessibility-lane --product ZeoVPNAccessibilityLane
.build/accessibility-lane/debug/ZeoVPNAccessibilityLane --live-permissions
.build/accessibility-lane/debug/ZeoVPNAccessibilityLane --live-rehearsal /absolute/private/folder
```

Seen on macOS 27.2. **[proven]**: measured several times, on this app or a plain
test app. **[seen once]**: one run. **[suspected]**: fits what was seen, not tested.

## Before a run

Read these again right before the start. What cannot be read counts as no.

Every run:

- The terminal app that starts the program has the Accessibility permission.
  `--live-permissions` tells; exit 77 means it has not.
- The screen is unlocked and stays awake.
- The load is below 15. No build, test or gate runs.
- No test app is left from an earlier run.
- A menu bar manager is off. It can hide a new icon or keep it from being
  placed. **[proven]** Its owner quits and restarts it, not the test.
- The VPN state is recorded, to compare it after every part. If it changed:
  stop, report it, reconnect nothing.
- The start script compares the SHA-256 of every program and script with the
  reviewed one and stops if one differs. A new build gets a new name, and a note
  of its commit or git tree, written by the build itself. Otherwise a rebuilt file
  runs without review, or a result is credited to the wrong build.

An unattended run on a stand-in, also:

- The user agreed to unattended runs. A message from another session is not the
  user's agreement.
- Nobody has used the keyboard or pointer for 5 minutes.
- No window of the installed app is open.

A run on the installed app, also:

- The user is at the Mac, hands off, with other windows closed or hidden.
- No window of the app but the main one is open, and no profile editor.

## What works

| Goal | Do this | Not this |
|---|---|---|
| Open the popover | A real click on the icon | An accessibility press: it reports success and opens nothing **[proven]** |
| Bring the app forward | A real click on the control that opens the window | An accessibility press there: the app stayed behind, also with the build that waits until it is active **[proven]** |
| Know which app is in front | Ask our app AND the app behind it: ours yes, the other no | `AXFrontmost` of one app: with a popover open, both say yes **[proven]** |
| Put a test window in front after its start | Ask for it again until it reads back | Asking once: right after the start it has no effect **[proven]** |
| Send keys | Post them to the app's process only | Posting them to whatever is in front |
| Find a result | Wait for the window or text itself | Trusting a return code |
| Press a button that closes its own question | Look whether the question closed and its work is done | Stopping at the error: the press can work and still answer -25205 **[seen once]** |
| Read the unified log | `/usr/bin/log` | `log`, which is a zsh builtin |

- An accessibility press is fine for controls that only change something inside a
  window.
- A new app can be clicked 1 second after its start. **[proven]**
- Keep "opened", "is in front", "is on top" and "has the keyboard" apart, each
  with its own reason when it fails.
- An unreadable window list or element is "blocked", never "nothing there".

## Every real click

1. Our own element, or a part of it, is on top at that point.
2. No input but ours since our last event: keys, clicks and pointer moves. If
   there was, the run is void.
3. The left mouse button is not held.
4. Click at once, and put the pointer back.

Before Return or typed text, check that the focused element is the expected one.
Never click the icon while a popover is open: that closes it.

Two limits stay, so say them when you ask for a run:

- Input within 0.3 seconds of our own event is not noticed.
- A window that appears between the look and the click can get the click. In 500
  measured reads the gap was 0.2 ms on average and 19 ms at most, which is no
  promise. The button is down for 60 ms.

## A click that opens nothing

- Some clicks on the icon opened nothing: 6 of 12 in one series, none of 64 in
  later rounds. A plain test app had such clicks too. **[proven]** For those 6,
  the app's log has no sign of a click, but it does for the ones that worked.
  Where they went is not known. **[suspected]** An earlier test app that ended
  with its popover open plays a part.
- So close every popover before its app ends.
- One more click is allowed after the app confirms that it has no window. Report
  that it was needed.
- If the popover never opens, stop. Do not report the later steps as failures.

## File dialog and drag

- Have the app in front before the dialog opens. The dialog had the keyboard in the
  one run where it was. **[seen once]** Whether that was the cause is not tested.
- The dialog belongs to another process, so the app's own tree may not show all of
  it. **[suspected]** Never record the file names it lists.
- Neither Command-Shift-G nor "/" gave the check a path field inside the dialog.
  **[seen once]** each. The keyboard stayed in the dialog's file list or sidebar.
  So choosing a file is done by hand for now.
- For a drag, hold, move slowly and rest on the target. The system's drag
  pasteboard changed then: a hint that a drag started, not a proof. **[seen once]**

## Typing

- After typing, wait until the field shows the whole text before the next press.
  The app reads keys in its own time. **[suspected]** In two reorder steps that
  failed, the press may have come before the last characters. The cause is open.
- Before calling such a failure an app fault, mount the real view in a window that
  is never shown and compare the fields, the model and what is saved. Its buttons
  cannot be found there; call what they call. Such a window drops the focus within
  20 ms, so act right after typing, without a wait. **[proven]**

## Comparing two builds

- Write down what counts as proof before the run, and have it reviewed.
- Use the real popover and window. A simplified test app did not show a fault that
  the real one showed 5 times out of 5. **[proven]**
- Take turns between the builds, a fresh app each time, the same start for both.
- The old build must fail at least once; otherwise the test proves nothing.
- A trial that was disturbed or could not be read counts as neither pass nor fail.
- Know what each build contains: the git tree of its sources, compared with the
  reviewed one, and a build that records it from a clean worktree. Dates are not
  enough.

## Limits and clean-up

- Every program has a time limit, and ends its test apps with itself.
- Clean-up and the last look at the state have their own time inside that limit.
- Stop only processes you started and that still run. Delete only what you
  created, by its ID and its name; if the ID is lost, delete nothing and say so.
- Detected input by a person voids the whole run, also after the last step.
- Screenshots and saved window trees hold profile names. Keep them in a private
  folder (mode 0700) outside the repository.

## Reporting

- `pass`, `fail` (the app did something wrong) and `blocked` (it could not be
  tested) are three answers. Name the reason, and never turn `blocked` into either
  of the others.
- Read the exit status with the table in `docs/verification.md`: 69 and 75 say
  nothing about the app, and 2 means that something may be left over.
- Never weaken a check to make a step pass.
- Test the detector while the thing is known to be there, so that "closed" is not
  reported for an open popover.
- Text on the screen and in the terminal must say the same to the person there.

## When a person must be there

- For any run on the installed app.
- For anything that asks for a password, a sign-in or a system permission.

Whoever learns something new updates this skill in the same pull request.
