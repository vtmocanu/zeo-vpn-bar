# PRD #94: Failed Checks in the Menu Bar Icon and the Popup

- **Issue:** [#94](https://github.com/vtmocanu/zeo-vpn-bar/issues/94)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40), two of the items of [#55](https://github.com/vtmocanu/zeo-vpn-bar/issues/55)
- **Priority:** Medium
- **Status:** Implementation complete: one pull request (#99). The user chose the place of the badge from three drawings.
- **Depends on:** PRD #41 (the popup), PRD #46 (the icon) and PRD #48 (checks). All are merged.
- **Design mock:** none for the mark.

## Problem

A check that failed shows only on the Checks page. The menu bar icon and the popup say nothing about it.

## Outcome

Acceptance examples:

1. A check fails while two VPNs are connected: the shield keeps its check mark, the badge appears on its lower corner, and the letters stay. The popup says "1 check failed".
2. A VPN fails too: the shield gets its cross, and the badge stays. Both are readable at once.
3. The check passes on its next run, or is deleted: the badge and the line go away.
4. "2 checks failed" in the popup opens the Checks page.
5. VoiceOver reads "Zeo VPN Bar, 1 connected: Work VPN; 2 checks failed".

## Design

- **One rule for all places:** a check counts when its last result is "failed", runs by hand included. That is `ChecksModel.failedChecks`. The sidebar already counts this way.
- **The notification is different:** it waits for two failed scheduled runs in a row. The badge can therefore show without a notification. The documentation says so.
- **The badge** is a filled circle with a cross cut out: a shape, not a colour, because the menu bar draws the icon in one colour. The shield with a cross already means a VPN that failed, so the badge has its own place: the lower corner of the shield. It hangs 5 points over the side and 1 point below, with a clear ring of 1 point, so that the check mark, "!" and cross inside the shield stay whole.
- **Width:** at most 130 points as before. When the badge and the widest letters do not fit together, the last letters move into the count.
- **An unreadable checks file** gives no badge, because no check failed. The sidebar shows it.
- The counts in the popup's header stay about the VPNs.

## Out of scope

- A setting to turn the badge off.
- Which checks failed: the Checks page lists them.

## Testing decisions

- Model: the set follows new results, a pass, and a deletion; the popup, the icon and the sidebar agree; also without profiles.
- Icon: the badge with and without letters, the shield unchanged outside the badge and its ring, the width limit with the widest letters.
- Pictures: every state of the letters with and without the badge, light and dark.
- On a screen, for #52: the badge appears and goes in the real menu bar.
