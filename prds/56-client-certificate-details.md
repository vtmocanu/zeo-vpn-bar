# PRD #56: Client Certificate Details and Expiry Warning

- **Issue:** [#56](https://github.com/vtmocanu/zeo-vpn-bar/issues/56)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: M1 and M2 are in one pull request. Checks that need the real app are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #41 M1 (the popover row) and PRD #43 M1 (the editor's certificate card, with its one-step import). Both PRs must be merged. PRD #42 is not a dependency; see Warnings under Modules and seams.
- **Design mock:** `prds/mockups/40-ux-redesign/editor-signin.html`, the client certificate card (static HTML; open in a browser, or start at `index.html`). It shows only the state with 41 days left; the other states, the profile page and the popover are specified in this text.

Mock contract:

- The mock is the presentation reference: layout, order, marks, colour roles, wording. Implement it, not only this text.
- Small deviations for consistency with the app (native controls, system colours, spacing, existing wording) are expected.
- A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence for the card with 41 days left, and rendered images of the other states and of the profile page and popover row, checked against this text.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

After a client certificate is imported, the app says only that a copy is selected. It does not say which certificate it is or when it expires. When the certificate expires, connecting fails like any other rejected sign-in, so the user checks the password, not the certificate. A user can also replace a certificate and have no way to see that the new one is in place.

## Outcome

The app keeps the certificate's name and expiry date when it is imported and shows them in the editor. A certificate that has expired or expires within 45 days is also flagged on the profile page and in the popover. For a certificate imported by an earlier version, the user can enter its passphrase once to show its details, without finding the file again.

Acceptance examples:

1. Importing a certificate for `alex@example.com` that expires in 200 days shows that name and "Expires on" with the date in the editor card. The profile page and the popover show no warning.
2. With 41 days left, the card, the profile page and the popover row show "Expires in 41 days" with the date, in the attention colour. The last day reads "Expires today".
3. From the moment of expiry, with the app left open, all three show "Expired on" with the date. The warning changes nothing about whether Connect is offered. If sign-in is then rejected, the profile page and the popover row show both the failure and the expiry warning.
4. Replacing an expired certificate and saving the profile removes the warning in all three places, with no restart. Cancelling the edit instead leaves the old certificate's details and warning.
5. A certificate imported by an earlier version shows "Details not available" and a "Show details" action. The right passphrase shows its name and date, also after a restart. A wrong passphrase shows the app's existing message and changes nothing.

## Out of scope

- Blocking Connect because of the date. The gateway decides, and this Mac's clock can be wrong.
- Notifications about expiry. They need PRD #49 and are tracked in #55.
- Expiry in the command line's output, and expiry of the gateway's own certificate.
- Renewing or requesting certificates.
- The message for a certificate that cannot be unlocked when connecting. It is handled with PRD #4.
- Reading details during a connect, or using a remembered passphrase to fill them in. See the Decision Log.
- Known `Mock deviations`: "Issued by" is not shown. The request is for name and expiry, and the issuer would be one more value to extract and store.

## Modules and seams

- **`ClientIdentityDetails` (new, in `ProfileStore`).** The certificate's display name and expiry date. The PKCS#12 validation, which already opens the file in memory during import, returns them instead of nothing.
  - Read from the leaf certificate of the identity (`SecIdentityCopyCertificate`): its subject summary, and its expiry through `SecCertificateCopyNotValidAfterDate`. Both the import and `Show details` need macOS 15, as import does today.
  - Only returned entries that hold an identity are counted, not the certificates of a chain. More than one identity gives no details, because the app cannot say which one the engine will use. With exactly one, the details are those of the identity the system reports; the app does not claim to prove that the engine presents the same certificate.
  - A missing name or date is reported as missing, never guessed. With a date and no name, the card shows "Client certificate" and the date. With a name and no date, it shows the name and "Expiry date not available", and nothing warns. After a successful validation that yields no details, the card says that this file's details cannot be read, and `Show details` is not offered again for that attempt.
  - None of this makes an import fail that succeeds today.
- **Storage: an extended attribute on the identity copy.** Written through the new file's own descriptor before that file is flushed, so the details and the copy share one lifetime: removing or sweeping the copy removes the details.
  - The profile file, the cleanup manifest and their schemas do not change. Older builds ignore the attribute.
  - Versioned format, at most 4 KiB, name at most 256 Unicode scalars. Reading opens the copy with the existing no-follow and regular-file checks and passes the cap to the read call itself, so a value that grows in between is still refused. An absent, oversize, malformed or newer-version value reads as "details not available" and never blocks loading, connecting or removal.
  - A failed attribute write is kept apart from file creation and flush errors, which fail the import as today. It does not fail the import; the card then shows "Details not available".
  - The attribute holds no secret, but the name is personal: it is not logged and not part of the diagnostic export.
- **`ClientIdentityExpiry` (new, pure, in the app model).** Input: details, today's date, calendar. Output: unknown, valid until, expires in n days, expires today, expired. Warns from 45 days before expiry. Expired is decided by the exact time, "in n days" by calendar days. Used by all three places, so they cannot disagree.
- **Warnings.** The profile page and the popover show the warning for the saved certificate; the editor card shows the draft's certificate.
  - Popover: one optional warning line on the row, independent of the runtime state. PRD #41's implementation is expected to leave a place for it; if the merged row has none, this PRD adds it. When a route cleanup warning (PRD #4) also applies, it takes the line and the expiry warning is not shown there; the profile page still shows it.
  - Profile page: a small view of its own, placed in whichever page is on main (`ProfileDetailView`, or PRD #42's page). If this PRD lands first, PRD #42 must keep the warning.
  - The warning does not change the menu bar icon or `ConnectControl`.
- **Refresh.** The state is recomputed when a profile is saved, at launch, when the app becomes active, when the calendar day changes, and when the system clock or time zone changes. One timer covers the next local midnight or the next exact expiry, whichever is first, including the certificate of an open editor's draft. It counts sleep, so it is due right after a wake, and it is set again at each of these events, so "Expires today" does not outlive the expiry.
- **`Show details` action (editor).** Reads the stored copy with the existing bounded, no-follow reader, validates it with the typed passphrase, and writes the attribute. The passphrase follows the import field's rules: secure field, bounded, cleared after use, never stored. It writes only the attribute, in place, and never replaces or rewrites the file, so it is allowed during an active attempt and takes effect without Save.
  - It holds one checked descriptor from the read, through validation, to the write, so the details always go to the file that was validated.
  - After validation it checks again that the store is ready and that the copy is still the one the draft refers to. If the copy was removed or replaced meanwhile, nothing is published.
  - If the write fails, the card shows the details for this editing session and says that they could not be saved. The other two places are not updated.
- The displayed name passes through the existing `DisplayText.sanitize`.

## Testing decisions

- Validation: name and date for an RSA and an EC identity, one identity with a certificate chain, an already expired certificate, a certificate without a usable name, and a real file with two identities, which must still import. In `Tests/ProfileStoreTests` with `ClientIdentityFixtures`; the existing hostile-input tests keep passing unchanged.
- Store: details survive a reload; a copy without the attribute, and with an oversize, malformed or newer one; a failed attribute write; removal and the unreferenced sweep; no name or date in the diagnostic export.
- Expiry: 46, 45, 1 and 0 days, the moment of expiry, a daylight saving change and a time zone change, with injected date and calendar.
- App model: each refresh trigger, the timer at the expiry time and its reset after a clock change, replace and save, replace and cancel, the warning order in the popover row, a warning beside a sign-in failure, and `ConnectControl` unchanged by any expiry state. In `Tests/ZeoVPNBarUITests`.
- Rendering: the card, the profile page warning and the popover row in each expiry state, with their accessibility labels.
- `Show details`: right and wrong passphrase, missing copy, a failed write, removal and replacement of the copy during validation, and an active attempt. The copy's bytes are identical before and after, and the attempt continues.
- Accessibility lane (run by hand, not gate coverage): the card's details, warning and action are named and reachable.

## Milestones

Both milestones ship in the same PR. A release with M1 alone would leave certificates that are already imported without a warning.

### M1: Imported certificates show their name and expiry, with warnings

Blocked by: PRD #41 M1 and PRD #43 M1.

- Details read at import and stored with the copy; the editor card; the warnings on the profile page and in the popover; refresh.
- `docs/usage.md`, `docs/credentials.md` (what is stored and where) and `docs/troubleshooting.md` (rejected sign-in with an expired certificate) updated.
- Acceptance: examples 1 to 4; an earlier copy shows "Details not available"; mock parity with the certificate card in `editor-signin.html` minus the listed deviation.

### M2: Details for certificates imported earlier

Blocked by: M1.

- The `Show details` action with its passphrase entry.
- `docs/usage.md` updated.
- Acceptance: example 5.

## Decision Log

- **Details stored on the identity copy, not in the profile.** They describe the copy and must disappear with it, and umbrella #40 allows no profile schema change. Rejected: a separate details file, which needs its own removal, sweep and orphan handling, and which an older build would leave behind; the local preferences file (PRD #47), which is keyed by profile and holds options. Accepted cost: a tool that copies files without extended attributes loses the details, and `Show details` brings them back.
- **Read at import or on request, never at connect.** Reading them during a connect would put certificate parsing and a store write into the sign-in path for a display value.
- **45 days.** Leaves time to get a new certificate from an administrator, and matches the mock, which warns at 41 days.
- **Warn, never block.** A wrong clock must not stop a connection the gateway would accept.
- **`Show details` instead of asking for a new import.** The user may no longer have the file, and a certificate imported just before this ships would otherwise show no expiry until it is next replaced.
- **No wake notice (2026-12-29).** It needs an API that the repository's source scan forbids. The timer counts sleep, and the system posts the day change on wake, so the warning is still updated after a wake.
- **Outside the card, the warning names the certificate (2026-12-29).** "Client certificate expires in 41 days, on 8 February 2027": on the profile page and in the popover nothing else says what expires.
- **The name's limit counts Unicode scalars (2026-12-29).** One character can hold any number of them, so a limit in characters would not keep the value under 4 KiB. A longer name is cut before it is stored, and sanitized when it is shown.
- **What `Show details` guarantees (2026-12-29).** The details go to the file that was validated, and a removal or replacement of the copy meanwhile is noticed. Bytes that another program changes in place are not. If only the flush fails, the details are read back: when they are visible they count as saved, because a reload would show them too.
- **Two identities in one file (2026-12-29).** The system returns one entry for each, measured on macOS 27.2, so the rule above works as written.
