# PRD #82: Notification Before a Client Certificate Expires

- **Issue:** [#82](https://github.com/vtmocanu/zeo-vpn-bar/issues/82)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40), listed in [#55](https://github.com/vtmocanu/zeo-vpn-bar/issues/55)
- **Priority:** Low
- **Status:** Implementation complete: one pull request (#89). Checks that need a delivered notification are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #49 (notifications and the Settings page) and PRD #56 (the expiry date and the warning). Both are merged.
- **Design mock:** none. The checkbox follows the notification group of `prds/mockups/40-ux-redesign/window-settings.html`, which does not show it.

## Problem

The app warns about a client certificate that will expire only on the profile's page and in the popover. Someone who opens neither learns about it when the gateway rejects the sign-in, and a new certificate can take days to get.

## Outcome

One notification when the warning starts, and one shortly before the expiry.

Acceptance examples:

1. On the day the profile's page first says "Client certificate expires in 45 days", a notification "A VPN's client certificate expires soon" appears. At 7 days, "A VPN's client certificate expires within 7 days" takes its place.
2. Neither comes again after a restart of the app, or after the user dismissed it.
3. A certificate that is first seen with 5 days left gives only the second one. On the day of the expiry none is new, and at the expiry one that still shows is withdrawn.
4. Replacing the certificate withdraws the notification. The new certificate gets its own when it is due.
5. With the profile's page in front and its certificate warning in full view, nothing is posted, and that notice counts as given.
6. With "A client certificate expires soon" off, nothing is posted. Turning it on posts at once what is due.

## Out of scope

- A notification at or after the expiry. Connect is not blocked, and a rejected sign-in already notifies.
- The date, the number of days or the certificate's name in the text.
- Notices for the gateway's own certificate. Reminders at other times, or a setting for the times.

## Modules and seams

- **`ClientIdentityExpiry`** says which notice fits a moment: from 45 days (its `warningDays`), from 7 days, or none. The days are the ones the page shows.
- **`NotificationPlanner`** gets a third kind, with at most one notification per profile. Input: every notice that fits now, and what was told in earlier runs. It is asked whenever the date or the certificates were read (`refreshCertificateExpiry`: midnight, wake, a clock change, the app becoming active, a saved profile) and when the option is turned on. No new timer. After the question for the permission, the date is read again.
- **Told.** A notice counts as given when the system took it while it was still current, or when it was due and the user had the warning in full view. A denied permission or a refusal by the system gives nothing, and the next look at the date tries again.
- **Storage: the local preferences**, per profile: the certificate's ID and the last notice. An import makes a new ID, so a new certificate starts from nothing.
  - Written only while that certificate is the profile's saved one, and never back to an earlier notice.
  - While a save replaces the certificate, or the profile is being deleted, no notice is due for that profile.
  - The app writes this by itself, so it never replaces a preferences file that it could not read or that a newer version wrote. In those cases, and after a failed write, the notice can come once more after a restart, but not in the same run.
- **Visibility.** The page's warning line gets a probe like the status card's, with the same conditions. It counts only when it has drawn the current warning of the certificate the profile has now.
- **Settings:** "A client certificate expires soon", on by default.

## Testing decisions

- `ClientIdentityExpiry`: the boundaries of both notices.
- `NotificationPlanner`: stages, told before, denied, seen, replaced, option off and on, deletion and quit.
- `ProfileStore`: round trip, never backwards, another certificate, an unreadable and a newer file.
- Through the real model and store: the dates, the restart, a refusal, the option.
- A delivered notification goes on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).

## Milestones

### M1: Both notices with their option

Everything above in one pull request, with `docs/usage.md`.

## Decision Log

- **Two notices, at 45 and at 7 days** (user, 2026-12-30). The first is when the app itself starts to warn; the second is for someone who put it off.
- **None on the day of the expiry** (user, 2026-12-30). One that still waits for the permission or the system when that day begins is given up; one the user got stays until the expiry.
- **On by default** (user, 2026-12-30). The first notice can come right after the update, together with the question of macOS for permission.
- **The text gives no number that changes.** A notification can stay for weeks, and "in 45 days" would be wrong on the next day.
- **Visibility is looked at only when a notice is due,** as in PRD #49. Looking at the page at any other time is not tracked, so someone who saw the warning with the option off gets the notice after turning it on.
- **The notification does not survive a restart of the app.** PRD #49 clears all of them at launch, and the warning in the popover and on the page remains.
