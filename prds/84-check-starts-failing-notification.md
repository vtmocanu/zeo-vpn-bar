# PRD #84: Notification When a Check Starts Failing

- **Issue:** [#84](https://github.com/vtmocanu/zeo-vpn-bar/issues/84)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40), listed in [#55](https://github.com/vtmocanu/zeo-vpn-bar/issues/55)
- **Priority:** Low
- **Status:** Implementation complete: one pull request (#90). Checks that need a delivered notification are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #48 (checks), PRD #49 (notifications and the Settings page) and PRD #82 (the shared parts of the planner and the page probe).
- **Design mock:** `prds/mockups/40-ux-redesign/editor-checks.html` (the option in the form) and `window-settings.html` (the checkbox).

## Problem

A check with a schedule runs in the background, but its result shows only on the Checks page. Someone who does not look there does not learn that a service stopped answering.

## Outcome

The user can ask, per check, to be told when it starts failing.

Acceptance examples:

1. A check that runs every 5 minutes with "Notify me when this starts failing" passes, then fails twice in a row. After the second failure a notification "A check is failing" / "Open Zeo VPN Bar for details." appears.
2. It fails once and passes at the next run: nothing is posted.
3. It keeps failing: nothing more is posted for it.
4. A second check reaches two failures in a row while the first still fails: "2 checks are failing" takes the notification's place and alerts again, also when the user had dismissed the first one.
5. Three checks that run at the same time reach their second failure together: one notification, "3 checks are failing".
6. The failing check passes once and then fails again, once or more often: nothing new is posted, and the notification stays.
7. It passes twice in a row: the notification goes away without an alert. Two new failures in a row then notify again.
8. The user presses Run: the row on the page shows the result. For the notification that run counts as nothing, whether it passed or failed.
9. A check's second failure comes while its row is in full view on the Checks page in front: nothing is posted for it, also not after the user scrolls away. Another check that then fails out of view notifies: "2 checks are failing".
10. A click opens the Checks page. With an editor or a check form open, it waits until that is closed.
11. With "A check starts failing" off in Settings, nothing is posted. Turning it on posts at once if a check is failing that the user has neither been notified of nor seen as in example 9.

## Out of scope

- The check's title, host, address or result in the text.
- An extra run to confirm a failure, or a setting for how many failures it takes.
- A notification when a check passes again, and a new text when only some of the failing checks have recovered.
- Skipping a check while its VPN is off (#53). Until then a check of a host behind a VPN also fails, and notifies, after the user disconnected that VPN.
- The summary line in the popover and the dot on the icon, which are other items of #55.

## Modules and seams

- **`CheckDefinition`** gets the option. It is valid only with a schedule and an expectation, because without an expectation no run fails. The form shows the checkbox for such a check only, and saving a check that lost either one drops the option.
- **`ChecksModel`** keeps, in memory and for each check with the option, whether it is failing:
  - Two failed scheduled runs in a row make it failing. Two passed scheduled runs in a row end that. One of the other kind in between starts the row again.
  - Only scheduled runs count. A run that the schedule and the user asked for together is a scheduled one. A busy or cancelled run counts as nothing, and a trial run of the form is never a scheduled one.
  - The checks that are due when the schedule's timer fires are one round. The results are counted when the whole round has ended, so that several failures give one notification. Rounds are handed to the runner, and counted, in the order in which the timer fired. The page still shows each result at once. With nothing else running, a round of 16 checks with the longest timeout takes about 40 seconds.
  - Two rounds that overlap can share one run and get the same result. Each result counts once, by its number. This is separate from the page's rule, which shows the newest result.
  - Each time a check becomes failing is a failure of its own, known by the number of the result that confirmed it.
  - Only the saved version counts. Editing the check starts from nothing.
  - A result counts only when the Mac had a network during the whole run, as far as the system told the app, and did not sleep during it. After a sleep, what is due waits 30 seconds, as in the VPN health check, and then counts: so a short wake starts nothing new (a round that already runs goes on, and does not count), and a check of every hour still counts on a Mac that sleeps between its runs. What was counted before the sleep stays.
- **`CheckRunner`** does not change: the schedule waits for its own answer, also in a run it shares.
- **`NotificationPlanner`** gets a fourth kind, with one notification for the whole app and not one per profile. Input: the checks that are failing now.
  - It keeps which failures the user was notified of or has seen: the failure, not the check, so an answer of the system that comes late cannot count for a newer failure of the same check.
  - A failure that is not among them posts a notification with the number of all checks failing now. Before it goes to the system, it is asked again which failures are still there and unseen. If none of them is left, it is given up and the earlier notification stays. Once the system has taken it, the failures it was posted for count as notified.
  - The earlier notification is removed when the system has taken the new one, so it also stays if the system refuses that. For a moment both can be in the list. That is accepted: every notification keeps an identifier of its own, so a late removal cannot hit its replacement.
  - While the app is active, the system asks how to show a notification, and can do so after it has taken it. If its failures have ended or are in full view by then, and it has replaced an earlier one, it goes to Notification Center without a banner: nothing else is left of the earlier one.
  - Nothing is posted before the settings were read. The checks run and count meanwhile.
  - The number is the one at the moment of the alert. It is not changed when some checks recover, because a new text would have to be posted again.
  - No failing check left withdraws the notification without an alert. A deleted or edited check, and a checks file that cannot be read, count as not failing. Turning the option in Settings off withdraws it too.
- **`NotificationDispatcher`** and the window request get a new destination, the Checks page.
- **Visibility.** The rows get a probe with the conditions of the status card. A failure counts as seen when it would be posted and its row, which has drawn a failed result, is in full view. It is kept for each check, so it never hides the failure of another one.
- **Storage: the checks file.** The option is a field of the check, written only when it is on. The file is version 2 while any check has it, and version 1 otherwise. Both are read strictly: the field in a version 1 file is not understood, like any unknown field.
- **Settings:** "A check starts failing", on by default.

## Testing decisions

- `CheckDefinition` and the checks file: the option needs a schedule and an expectation; round trip in both versions; back to version 1 when the last option is turned off; the field in a version 1 file and an unknown version are refused.
- `ChecksModel`, with its own clock: two failures in a row; one failure and a pass; one pass and another failure; two passes and two new failures; a manual pass and a manual failure in between; a run shared with the user; two rounds that get the same result, which counts once; several checks in one round; a round that ends after the next one began; an edit and a deletion during a run.
- `NotificationPlanner`: first and second failing check; the second after the first was dismissed, which the app is not told; a seen one followed by an unseen one; a replacement that the system refuses, or whose failures all end or come on screen meanwhile, which leaves the earlier one; a late answer after the check recovered and failed again; the last one recovers; option off and on; permission denied; quit.
- The dispatcher's destination, and the window request while a form is open.
- A delivered notification goes on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).

## Milestones

### M1: The option, the notification and its checkbox

Everything above in one pull request, with `docs/usage.md`.

## Decision Log

- **Off by default for each check, on in Settings** (user, 2026-12-30). The mock shows the option per check turned on; this is a `Mock deviation`.
- **Two failed scheduled runs in a row** (user, 2026-12-30). One lost packet or a run right after wake is not worth a notification. The price is that it comes 5, 15 or 60 minutes after the first failure.
- **Each check alerts for itself, in one notification** (user, 2026-12-30). A second failing check must not stay silent because the first one still fails or its notification was dismissed.
- **Two passed scheduled runs in a row before a check can alert again** (user, 2026-12-30). A check that goes up and down does not notify each time. A manual pass does not count.
- **The failure lasts just as long.** If one pass already withdrew the notification, a check that goes up and down could keep failing with no notification left and none to come. The price is that the notification stays for one more run after the check has recovered.
- **The text names no check** (user, 2026-12-30). A check's title is what it tests, so it contains a host or an address, which would show on the lock screen. The Checks page has every result.
- **The option is stored with the check, as version 2 of the file** (user, 2026-12-30). Saving the form stays one write. The price is that an older app version runs no checks while any check uses the option; it keeps the file and says that it is from a newer version. No version with checks has been released yet.
- **The count does not survive a restart.** After a launch, a check that still fails notifies once more, after two scheduled runs.
