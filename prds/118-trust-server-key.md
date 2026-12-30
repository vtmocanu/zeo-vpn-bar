# PRD #118: Trust a Server's Key Without Pasting It

- **Issue:** [#118](https://github.com/vtmocanu/zeo-vpn-bar/issues/118)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** High
- **Status:** Not started
- **Depends on:** PRD #3 (OpenConnect engine) and PRD #43 (profile editor). Both are on `main`.
- **Design mock:** none for the new window; its content is specified below. The line in `prds/mockups/40-ux-redesign/editor-signin.html` that Zeo never adds a pin by itself still holds: nothing is added without the user's approval.

## Problem

A profile cannot be saved without the server's full public-key pin. The user has to get that text from an administrator and paste it. Most people do not have it and do not know how to ask for it. When a server gets a new key, the connection fails, and the user has to do the same again.

## Outcome

For a profile with one server, the app gets the server's key when the user saves, shows what it found, and asks once whether to trust it. After that the pin works exactly as a pasted one.

Two hard limits:

1. The look at the server sends no credentials: no user name, password, client certificate or cookie, and no HTTP request.
2. The connection that follows is a new one and accepts exactly the approved pin.

Acceptance examples:

1. A new profile has one server and no pin. "Save and connect" shows the server, the issuer, the validity, the pin, and that macOS trusts this certificate for this name. "Trust and Connect" saves the profile with that pin, starts a new connection, and only then asks for the password.
2. The same, but macOS does not trust the certificate. The window warns, "Copy Pin" is there, Cancel is the default button, and "Trust and Save" works only after the user ticked "I compared this pin with my IT team or another trusted source".
3. The server cannot be reached. The editor stays open with everything that was typed, says why, and a typed pin still works.
4. The server of a saved profile has a new key. The connection stops as today and nothing repeats. "Review Server Key" shows the old and the new pin. If macOS trusts the new certificate for this name, the user can approve it, and the saved password is asked again. If not, the window has no button to trust it and points to the editor.
5. The server gets a new certificate with the same key. Nothing is asked.

## Out of scope

- **Profiles with several servers, and GlobalProtect portal profiles.** They need typed pins, as today. The profile has one flat list of pins for all its servers, so a key approved for one server would also be accepted at another. In portal mode the gateway's certificate is seen only after the portal has received the password. The next step is a PRD of its own: **keys stored per server**.
- Fetching a key from the command line. `zeovpn profile add` needs `--pin`, as today.
- Any trust without a person: automatic reconnect, connect at login and the command line never look, ask or accept.
- System trust in the auth runner, the tunnel runner or the helper. They accept pins only, as today.
- A change of the profile file, of the credential binding, or of the helper's protocol.

## Modules and seams

- **The look (auth runner, new mode).** The existing unprivileged auth runner gets a second first message beside `authStart`. It carries host, port and protocol, and nothing else, so no secret is in that process.
  - It opens one TLS connection. In openconnect's certificate callback it copies the full pin and the certificate chain, and always refuses the connection there. The callback runs inside the handshake, before any HTTP request. No client certificate is configured, so none can be sent, also when the server asks for one.
  - It answers with one message: pin, certificate, chain, or a failure (server not reachable, no usable route, cancelled, or no usable certificate), and exits. A runner takes one first message only and refuses a second one.
  - **The hash trap.** If openconnect cannot calculate the hash of the key, it only logs that and goes on with an empty hash. The runner uses a fresh library handle for each look and treats a missing or all-zero hash as a failure, never as a pin.
  - Bounds, enforced in the runner and again when the app decodes: one server; certificate up to 8 KiB, chain up to 20 KiB in total and 10 certificates, within the existing 32 KiB frame. A certificate over its bound is a failure. A chain over its bound is left out, and macOS's opinion is then "could not be checked". The whole look ends after 20 seconds; the app then stops the runner. One look at a time in the whole app.
- **`ServerKeyReport` (app, pure input for the window).** Host, port, pin, name, issuer, validity, and macOS's opinion. Names from the certificate are untrusted text: shown literally, without links, cleaned and shortened like gateway text.
- **macOS's opinion.** The app, not the runner, evaluates the chain with the system's TLS policy for this host name, away from the main thread and without network access. The result is trusted or not trusted; a check that could not be made counts as not trusted. It decides which way the window offers. It never replaces the pin, and no runner sees it.
  - The text is one plain line: "macOS trusts this certificate for vpn.example.com." It does not say that the server is the right one. A company can install its own issuer on a Mac, and revocation is not checked.
- **When the editor looks.** Only for a profile that has never had a pin, with one server, not in portal mode, and with every pin row empty. Everything else in the draft must be valid first. With any pin typed, Save works as today. A saved profile whose pins were removed needs a typed pin, so that emptying the list is no way around the rules for a changed key. The pin group says which case applies.
  - The look comes before a chosen client certificate is imported. A failed or cancelled look, and Cancel in the window, keep the draft with everything in it.
  - The editor cannot be changed while the window is open. The approval is valid only for the host, port, protocol and entry mode that were looked at. If one differs when it is given, nothing is saved.
- **The window.** Host and port, certificate name, issuer, validity, the full pin, "Copy Pin", macOS's opinion, Cancel, and the approval button. It is named after what the user pressed: "Trust and Save" or "Trust and Connect". Cancel is always the default button, so Return never approves.
- **Save, then connect.** The approved pin goes into the draft, and the ordinary save writes it. A failed save says so and connects nothing. The connection starts from the stored profile, as after any save. Both runners enforce the pin. If the key changed in between, the connection ends as `pinMismatch`, before a password, cookie or client certificate leaves.
- **Key changed.** `pinMismatch` stays as it is: the attempt ends, no other server is tried, and nothing repeats. New is "Review Server Key" on the profile's page, for a profile with one server, one pin and no portal mode. Others keep the text of today, which leads to the editor.
  - It starts a new look, because the failed attempt does not report the key it saw. The old pin stays until the user approves.
  - Title "Server key changed", with the old and the new pin. The text says that a trusted certificate does not prove that the change was intended.
  - macOS trusts the new certificate: "Trust and Connect" replaces the old pin, if the stored profile is still the one that was looked at. It does not: no approval button, only "Edit Profile".
  - The server shows the saved key: the window says so and changes nothing. The refused key then came from somewhere else, for example another server that the gateway sent the connection to. Such a server is never offered for trust.
- **Saved passwords.** No new rule. A password belongs to the servers and pins it was saved for. After an approved change it is asked again, and Remember is not ticked. A DNS approval that names the old pin no longer applies either.
- **Without a person.** The command line reports `pinMismatch` as today, in the status and in the text, and adds that the server's trust needs a review in the app. It has no option to accept a key.

## Testing decisions

With the TLS fixture and the real runners, in `Tests/OpenConnectRunnerTests` and the privileged lane's fixture:

- The look: the server asks for a client certificate and gets none; it receives no HTTP request; the pin is the one the fixture has.
- The key is swapped after the approval: the auth runner refuses before the password or the client certificate, and the tunnel runner before the cookie or the client certificate.
- A server that answers slowly, not at all, or without TLS; cancel during the look.
- A redirect to another authority: refused, and the review does not offer its key.

Without a network:

- Messages: exact keys, every bound, no secret member in the first message, a second first message refused.
- The hash trap: an all-zero hash is a failure, for the runner's own seam and for the decoder.
- macOS's opinion, with certificates made for the test and a test anchor: trusted, wrong host, expired, unknown issuer, chain left out.
- The editor: when it looks and when not (several servers, portal, a typed pin, pins removed from a saved profile, other errors in the draft); the draft after a failure and after Cancel; an approval that no longer fits; a failed save connects nothing.
- The window: Return cancels; the box is needed when macOS does not trust; no approval button for a changed key that macOS does not trust. Pictures of every case, light and dark.
- The review: the old pin stays until the approval; not offered with several servers, several pins or portal mode; a profile that changed meanwhile is not overwritten; the saved password is asked again and Remember is not ticked.
- Reconnect and the command line start no look.
- Existing profiles: the file is byte for byte the same after a load and a save, and connects as before.

A real gateway is checked on the live acceptance issue #52: first trust with a certificate that macOS trusts, and with one that it does not.

## Milestones

### M1: A new profile without a pasted pin

Blocked by: none.

- The runner's look, macOS's opinion, the window, and the way through the editor for Save and for "Save and connect".
- `docs/usage.md`, `docs/configuration.md` (which says today that trust on first use is refused), `docs/troubleshooting.md`, and the server trust row and success criteria of PRD #3.
- Acceptance: examples 1, 2, 3 and 5.

### M2: Review a changed key

Blocked by: M1 (the look and the window).

- "Review Server Key", the comparison of old and new, and the added line of the command line tool.
- `docs/usage.md` and `docs/troubleshooting.md`.
- Acceptance: example 4.

## Decision Log

- **Trust on first use, with an explicit approval** (maintainer, 2026-12-30). This changes the rule in `docs/configuration.md` and in PRD #3 that only pins from the user are trusted. Those texts change together with the code, not before. What stays: a key is never accepted silently, and the runners and the helper accept pins only.
- **The look happens while saving, not at the first connection.** A saved profile then always has a pin. The file, the credential binding and the connect path do not change, and an older version of the app can still read the file. Rejected: a profile saved without a pin. An older version would put the whole profile file into recovery.
- **One server only in this PRD.** A window that shows a key beside each server promises pairs that the flat list cannot enforce. Rejected for now: looking at every server.
- **A separate message without secrets, not a flag on `authStart`.** `authStart` always carries the password. A process that never gets a secret cannot leak it.
- **The connection after the approval is a new one.** Rejected: continuing the connection of the look. Two uses of one connection are harder to reason about, and the enforcement would be another code path.
- **macOS's opinion decides which way is offered, never whether a server is accepted.** For a first key that macOS does not trust, a person can still approve after an independent comparison, because many gateways use a certificate of their own company. For a changed key that is too weak: a wrong key and a renewed one look the same, so the user has to type it.
- **Cancel is the default button in every case,** also when macOS trusts the certificate.
- **A saved profile with its pins removed gets no guided way.** Otherwise a changed key that macOS does not trust could be approved by first emptying the list.
- **The failed attempt does not report the key it saw.** The review looks again. This needs no change in the tunnel runner's or the helper's messages, and an old answer is never shown as the current one.

## Progress

- [ ] M1: a new profile without a pasted pin
- [ ] M2: review a changed key
