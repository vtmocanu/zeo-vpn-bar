# PRD #46: Menu Bar Letters for Connected Profiles

- **Issue:** [#46](https://github.com/vtmocanu/zeo-vpn-bar/issues/46)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: M1 and M2 are in one pull request. Checks that need the real app are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #41 (the icon display model). M2 also needs PRD #47 (the `LocalPreferences` store). Not startable until #41 is merged; if #47 is not merged when M1 is done, M2 moves to its own PRD instead of waiting inside this one.
- **Design mock:** `prds/mockups/40-ux-redesign/menubar-states.html`, and the Menu bar letter field of `editor-general.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected.
- A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence (screenshots of the menu bar in light, dark and tinted appearances next to the mock); connected states are added to the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

With several profiles, the menu bar icon says that something is connected but not what. Checking means opening the popover.

## Outcome

Next to the shield, each connected profile shows a label of one or two characters. A solid label means the tunnel is up; a dashed one means that profile is connecting. Labels are unique, can be set in the profile editor, and default to a sensible value.

Acceptance examples:

1. Profiles "Work VPN" and "Lab" connected show `W` and `L` in profile-list order. Disconnecting Lab removes `L`.
2. A new profile "Web" while "Work VPN" exists defaults to `WE`, because `W` is taken.
3. "Work VPN" has the label `W` set by the user; saving "Web" with the label `W` is refused with a field error naming Work VPN.
4. With five profiles connected, the icon shows the first three labels and `+2`; the popover lists all names.
5. The status item's accessibility label is "Zeo VPN Bar, 2 connected: Work VPN, Lab", never the letters.

## Out of scope

- A setting to turn letters off (tracked in #55, needs PRD #49).
- Colours or custom icons per profile.
- Showing the label in the command line tool's output.
- Known `Mock deviations`:
  - The check-failed dot (tracked in #55, needs PRD #48).
  - The struck letter for a failed profile that stays "until you open the popover": it needs a seen-or-unseen fact per failure. A failed profile shows PRD #41's failed mark on the shield.
  - Fitting labels to the free menu bar width, and the shield-only fallback on a narrow bar. No public interface reports that width, so the cap is fixed at three labels.
  - The gaps are 4 points after the shield and 2 between letters, not 5, so that the icon stays narrow.
  - The editor's letter field is empty with the default as placeholder, not filled in. See the Decision Log.

## Modules and seams

- **`MenuBarLabels` (new, pure).** Input: profiles in list order, each with its state and its stored label if any; a capacity (3). Output: the ordered labels to draw with solid or dashed style, and an overflow count.
  - Effective label: the stored label when present; otherwise a derived default. Stored labels are reserved first; then defaults are assigned in list order: first character of the name, else the first two, else none (that profile shows only in the overflow count and the popover).
  - Uniqueness is over stored labels. A stored label that equals another profile's derived default is allowed, and that profile's default moves on by the rule above.
- **Stored label.** `menuBarLabel` per profile in `LocalPreferences` (PRD #47). The profile file is not changed.
  - Untrusted on read: normalized and validated at decode as well as in the editor. Normalization: trim, uppercase, keep letters and digits, then truncate to two extended grapheme clusters and at most 16 bytes (uppercasing can lengthen a string). An invalid stored value is treated as absent.
  - Uniqueness of stored labels is enforced where `LocalPreferences` is written, so two saves cannot both win, and in the editor as a field error.
  - Data that already conflicts on read (two profiles whose stored labels normalize to the same value): the first profile in list order keeps the label and the others are treated as absent, so they get derived defaults. The file is not rejected.
- **Rendering.** The shield and labels are drawn as one monochrome template image at menu bar size. `MenuBarIconDisplay` (PRD #41) gains the label list; its attention and failed marks keep priority and stay visible when a profile's label is in overflow.
- **Editor field.** In the General tab when PRD #43 has landed, otherwise in today's form.

## Testing decisions

- `MenuBarLabels`: defaults, reserved stored labels, collisions, odd input (emoji, combining marks, whitespace, a character that lengthens when uppercased), ordering, capacity and overflow. In `Tests/ZeoVPNBarUITests`.
- `LocalPreferences`: the label round-trips; an invalid stored value reads as absent; a duplicate stored label is refused at the write boundary. In `Tests/ProfileStoreTests`.
- The summary sentence is tested on `MenuBarIconDisplay`. The accessibility lane cannot host a status item; VoiceOver on the real icon goes on #52.

## Milestones

### M1: Labels on the icon with defaults

Blocked by: none inside this PRD (the PRD is blocked by #41).

- `MenuBarLabels`, the template image with solid and dashed labels, the cap of three with `+N`, the summary sentence. Labels are derived defaults only.
- `docs/usage.md` updated.
- Acceptance: examples 1, 2, 4 and 5; mock parity with `menubar-states.html` minus the listed deviations.

### M2: The label is editable and stored

Blocked by: M1, and PRD #47 merged (see Depends on).

- The stored label, its decode validation, conflict rule on read and write-boundary uniqueness, and the editor field with preview and field error.
- `docs/configuration.md` updated.
- Acceptance: example 3; an invalid stored label does not break the icon; mock parity with the letter field of `editor-general.html`.

## Decision Log

- **Defaults first, storage second.** M1 delivers the value with nothing stored; M2 adds the choice.
- **Stored in the side preferences file, not the profile file.** A profile schema step would make older builds refuse the whole store. Rejected: a new profile key.
- **Unique stored labels, enforced at the write boundary.** An editor-only check would miss concurrent saves. Derived defaults yield to stored labels, so a user's choice is never refused because of a default.
- **Fixed cap of three.** The free width of the menu bar cannot be read. Rejected: fitting to width.
- **Monochrome template image.** It follows the menu bar's appearance and tint; state is carried by solid versus dashed, not colour.
- **Dashed also for reconnecting (2026-12-29).** It covers a recovery by the engine and an automatic retry that waits or runs, as well as connecting and waiting for a sign-in. Disconnecting and owed cleanup show no letter: nothing is on its way up.
- **Letters are assigned over all profiles, connected or not (2026-12-29).** Otherwise a letter would change when another profile connects.
- **The editor field shows the default as a placeholder (2026-12-29).** A filled default, as in the mock, would be stored by the next Save and then be kept from every other profile.
- **Some characters are dropped although Unicode counts them as letters (2026-12-29).** Characters that start with an invisible scalar, and emoji such as the boxed A, would draw an empty box or a filled square.
- **The spoken sentence goes on after the names (2026-12-29).** "; 1 needs you; 1 failed; 1 connecting; 1 reconnecting", each profile in one part only. With nothing connected it stays "Zeo VPN Bar: 0 of 2 connected".
- **At most 130 points wide (2026-12-29).** A wider icon is more easily hidden by a full menu bar, and no public interface tells the app about it. A letter wider than its box is drawn smaller. With nothing connected or connecting, the icon is as wide as before.
