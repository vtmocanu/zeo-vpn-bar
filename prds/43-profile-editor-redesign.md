# PRD #43: Profile Editor Redesign

- **Issue:** [#43](https://github.com/vtmocanu/zeo-vpn-bar/issues/43)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: M1 and M2 are in one pull request. Checks that need the real app are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** Nothing unfinished.
- **Design mock:** `prds/mockups/40-ux-redesign/editor-general.html`, `editor-signin.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, colour roles, wording. Implement it, not only this text.
- Small deviations for consistency with the app (native controls, system colours, spacing, existing wording) are expected.
- A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence (screenshots of the app next to the mock) for every state the Development build can reach.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

Creating or editing a profile is one long form: name, engine, servers, protocol, username, group, pins and the client certificate, in one column. Server order matters for failover but cannot be changed without retyping, and nothing explains which fields a given VPN type needs.

## Outcome

The editor has two tabs. General holds the name, the protocol (AnyConnect compatible or GlobalProtect), the GlobalProtect entry (gateway or portal), the ordered server list where each server has its own port and can be moved, and the username. Sign-in and trust holds the authentication group, the client certificate and the server pins. Field errors appear next to the field and the footer counts them. Save and connect saves and starts a connection in one step.

Acceptance examples:

1. Adding a second server and moving it above the first changes the saved order; the first row is labelled First and the others Backup.
2. Typing port 84430 marks that field, shows the app's existing port error ("Enter a port from 1 to 65535.") under it and "1 field needs fixing" in the footer; Save keeps the draft open.
3. Choosing Portal shows that every gateway the portal may hand over must be listed as a server.
4. Save and connect on a valid new profile closes the editor; when the settings check that follows a save finishes, the profile starts connecting. If Connect is then unavailable, the profile stays saved and the status shows the app's own reason.
5. Editing a profile that has an active attempt (connecting, signing in, connected or tearing down) offers Save only, and its client certificate cannot be changed, as today.
6. With a certificate file chosen but not imported, Save (and Save and connect) imports it first. A wrong passphrase saves nothing, keeps the editor open on Sign-in and trust with the error, and keeps the file, so only the passphrase is typed again. Return in the passphrase field imports the file without saving.

## Out of scope

- The menu bar letter field (PRD #46), the "if the connection drops" options (PRD #47), connect at login (PRD #139), and the Routes and DNS and Checks tabs (PRD #50, PRD #53).
- Any change to validation rules, limits, error text, or what is stored.
- Known `Mock deviations`:
  - "Observe server key" and its result panel. It needs a new credential-free network probe with its own review; it is not scheduled.
  - Certificate subject, issuer and expiry. The identity store does not keep that metadata; PRD #56 adds it.
  - The saved-credentials list in the editor. Forget stays on the profile page.
  - The engine and protocol pickers are locked while a chosen certificate file waits to be imported or cancelled.
  - The GlobalProtect entry is a native radio choice with an explanation below it, not two cards.
  - The "change type" link. The engine stays fixed after creation; the protocol picker stays editable as today.
  - Username appears on the General tab only.
  - "Up to 4 pins" is replaced by the app's real pin limit.

## Modules and seams

- **`ProfileEditor` (existing).** Gains `moveEndpoint(from:to:)` and `saveAndConnect()`.
  - `saveAndConnect` saves, then waits for the profile readiness check that a save restarts (a save clears readiness, so an immediate `connect` would be refused as "checking settings"), then calls the existing `connect`. It adds no connect path. The wait is bounded by the readiness check's own completion; if readiness ends unavailable, nothing is started and the reason is shown.
  - Field errors keep their `ProfileField` keys through a reorder.
- **Editor views.** `ProfileEditorView` becomes a tab container; `OpenConnectSettingsSection` and `ClientIdentityImportView` are regrouped, not rewritten. An incomplete OpenConnect configuration keeps today's "Configure OpenConnect" notice, shown in the footer with the tab that needs attention.
- No new input types. Existing bounds (16 servers, pin count and format, field lengths) are unchanged and still enforced in the editor model.

## Testing decisions

- Editor model: reorder keeps field errors attached to the right rows; `saveAndConnect` calls `connect` only after a successful save and a finished readiness check, and reports the unavailable reason otherwise; with an active attempt it is not offered. Follow the existing editor tests in `Tests/ZeoVPNBarUITests`.
- Error count in the footer equals the number of field errors.
- Accessibility lane (run by hand, not gate coverage): this PRD adds the editor to its host; tabs, each server row and its remove and move controls are reachable and named.
- Existing create, edit and client identity tests keep passing unchanged.

## Milestones

### M1: Tabbed editor with reorderable servers

Blocked by: none.

- Both tabs with every existing field regrouped: name, protocol, GlobalProtect entry with the portal note, ordered servers with move and remove, username; authentication group, client certificate card with Replace and Remove (existing import flow), pin list with the full-pin note. Field errors in place, footer count, Save.
- `docs/usage.md` and `docs/configuration.md` updated.
- Acceptance: examples 1, 2, 3, 5 and 6; importing, replacing and removing a certificate and adding and removing pins behave as today; mock parity with `editor-general.html` and `editor-signin.html` minus the listed deviations.

### M2: Save and connect

Blocked by: M1.

- The Save and connect button and `saveAndConnect` with its readiness wait.
- Acceptance: example 4, including the unavailable case.

## Decision Log

- **Regroup existing fields, change no rules or wording.** The outcome is clarity, and validation is already tested. Rejected: a new draft model.
- **Move controls plus drag.** Buttons keep reordering reachable by keyboard and VoiceOver; drag is an addition.
- **Save and connect waits for readiness, then reuses `connect`.** One connect path keeps the same checks everywhere. Rejected: bypassing the readiness gate.
- **A save imports a chosen certificate file first (2026-12-29).** The chosen file and its passphrase lived only in the import view, so Save closed the editor, kept the old certificate and said nothing; a user failed twice to replace a certificate this way. Now the editor knows the chosen file, the passphrase stays in the secure field until one import takes it, and a failed import saves nothing. Field errors and an active attempt are checked before the passphrase is taken. The card says whether a certificate is chosen, imported or saved, and never that it is in use. Rejected: warning on Save, which keeps the extra step that was missed.
- **Return saves and connects.** It triggers the mock's primary button: Save and connect, or Save during an active attempt. While a chosen file waits on Sign-in and trust, Return imports it instead.
- **Observe server key left out.** A probe that contacts a server before trust is established has security questions (what it sends, redirects, how the result is labelled) that deserve their own PRD.
