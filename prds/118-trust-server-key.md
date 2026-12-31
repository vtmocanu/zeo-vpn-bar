# PRD #118: Trust a Server's Key Without Pasting It

- **Issue:** [#118](https://github.com/vtmocanu/zeo-vpn-bar/issues/118)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** High
- **Status:** Implementation complete: M1 and M2 are on `main` (#128, #129). The checks with a real gateway are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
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

- **The look (auth runner, new mode).** The existing unprivileged auth runner gets a second first message beside `authStart`. It carries host and port, and nothing else, so no secret is in that process.
  - **It speaks TLS only.** The look does not use openconnect. It is a small piece of code that opens one connection with the GnuTLS library that the runner already contains, does the handshake, and closes. It has no code that sends or reads application data, so it cannot send an HTTP request, whatever the certificate check says. The runner starts as it does today, with an empty environment and only its own socket.
  - In GnuTLS's own certificate callback, which runs for every certificate, it copies the chain and always refuses. The handshake ends there, before a client certificate could be sent. None is configured either. If a handshake is ever completed, the look closes the connection and reports a failure.
  - It uses openconnect's TLS settings (versions, ciphers and server name), so that a server with two certificates shows the same one to the look and to the connection that follows. If it still shows another, that connection is refused, as for any wrong key.
  - It answers with one message: the pin and the chain, or a failure (server not reachable, no usable route, cancelled, or no usable certificate), and exits. A runner takes one first message only and refuses a second one.
  - The runner calculates the pin from the server's public key in the same way as openconnect. Any error on the way is a failure, never a pin.
  - Bounds, enforced in the runner and again when the app decodes: one server; the chain starts with the server's own certificate, which is sent only there. That certificate is at most 8 KiB, the whole chain at most 20 KiB and 10 certificates. In base64 this is about 27 KiB, so it fits the existing 32 KiB frame, whose limit is checked on the encoded message. A server certificate over its bound is a failure. If the chain is over its bound, only the server's certificate is sent, and macOS's opinion is then "could not be checked". The whole look ends after 20 seconds; the app then stops the runner. If the app itself dies during a look, the runner ends by its own limits (10 seconds for each address and for the handshake, plus the name lookup); it holds no secret. One look at a time in the whole app.
- **`ServerKeyReport` (app, pure input for the window).** Host, port, pin, name, issuer, validity, and macOS's opinion. Names from the certificate are untrusted text: shown literally, without links, cleaned and shortened like gateway text.
- **The pin and the certificate belong together.** The app calculates the pin again from the public key of the first certificate, the one that the window describes and macOS evaluates. If that certificate cannot be read, or its pin is not the reported one, the look has failed and nothing can be approved, also not after a comparison.
- **macOS's opinion.** The app, not the runner, evaluates the chain with the system's TLS policy for this host name, with the first certificate as the server's and the others only as intermediates, never as anchors. It runs away from the main thread and without network access. The result is trusted or not trusted; a check that could not be made counts as not trusted. It decides which way the window offers. It never replaces the pin, and no runner sees it.
  - The text is one plain line: "macOS trusts this certificate for vpn.example.com." It does not say that the server is the right one. A company can install its own issuer on a Mac, and revocation is not checked.
  - If the certificate is trusted only because of an issuer or certificate that was added to this Mac, the line says so: "macOS trusts this certificate for vpn.example.com, but only because of an issuer or certificate that was added to this Mac." Two things together show it: the chain that macOS trusts ends at a certificate that did not come with macOS, and a second evaluation with nothing but the issuers that came with macOS does not trust it. This is information only: the window offers the same as for any trusted certificate. Both evaluations use the same date. If one of the two cannot be found out, the line stays the plain one.
- **When the editor looks.** Only for a profile that has never had a pin, with one server, not in portal mode, and with every pin row empty. Everything else in the draft must be valid first. With any pin typed, Save works as today. A saved profile whose pins were removed needs a typed pin, so that emptying the list is no way around the rules for a changed key. The pin group says which case applies.
  - The look comes before a chosen client certificate is imported. A failed or cancelled look, and Cancel in the window, keep the draft with everything in it.
  - The editor cannot be changed while the window is open. The approval is valid only for the host, port, protocol and entry mode that were looked at. If one differs when it is given, nothing is saved. An approval is used once: a failed save, or a second attempt, needs a new look.
- **The window.** Host and port, certificate name, issuer, validity, the full pin, "Copy Pin", macOS's opinion, Cancel, and the approval button. One line says how far the approval goes: "Other servers and services that use the same key can also receive your sign-in, if this server sends the connection to them." It is named after what the user pressed: "Trust and Save" or "Trust and Connect". Cancel is always the default button, so Return never approves.
- **Save, then connect.** The approved pin is handed to that one save and never enters the editor's fields before the save has succeeded. A failed save says so, connects nothing, and leaves the pin rows empty, so the next Save looks again and cannot take the way of a typed pin. For a profile that is already stored, the save is conditional: in one step the store compares what it holds with the profile that the editor or the review started from, and refuses if they differ. Compared is the whole stored profile except its display name, not a list of fields, so routes and every later field count too.
  - The connection is bound to the approved settings. Today the app compares the stored profile with the saved one, and the runtime then reads it again; an edit can fall between the two. The connect request therefore carries the expected settings, and the runtime compares them with the profile it has read, before the attempt exists. If they differ, nothing starts. The comparison is the same: the whole profile except its display name. Every "Save and connect" gets this check.
  - Both runners enforce the pin. If the key changed in between, the connection ends as `pinMismatch`, before a password, cookie or client certificate leaves.
- **Key changed.** `pinMismatch` stays as it is: the attempt ends, no other server is tried, and nothing repeats. New is "Review Server Key" on the profile's page, for a profile with one server, one pin and no portal mode. Others keep the text of today, which leads to the editor.
  - It starts a new look, because the failed attempt does not report the key it saw. The old pin stays until the user approves.
  - Title "Server key changed", with the old and the new pin. The text says that a trusted certificate does not prove that the change was intended.
  - macOS trusts the new certificate: "Trust and Connect" replaces the old pin and nothing else, with the same conditional save. It does not: no approval button, only "Edit Profile".
  - The server shows the saved key: the window says only that the key seen now is the saved one, and changes nothing. It gives no cause, because the failed attempt may have reached another server behind the same name, one that the gateway sent it to, or a key that has been changed back since. A server that is not in the profile is never offered for trust.
- **Redirects.** No new rule. A gateway can send the connection on to another host, for example within a group of gateways. The pin is checked there too, before anything is sent, so only a holder of the approved key gets the password. A host with another key is refused. When the sign-in is done, the app starts no tunnel unless the final host is one of the profile's servers. Both checks stay as they are.
- **Saved passwords.** No new rule. A password belongs to the servers and pins it was saved for. After an approved change it is asked again, and Remember is not ticked. A DNS approval that names the old pin no longer applies either, so the review says before the approval: "VPN DNS may need your approval again."
- **Without a person.** The command line reports `pinMismatch` as today, in the status and in the text, and adds that the server's trust needs a review in the app. It has no option to accept a key.

## Testing decisions

With the TLS fixture and the real runners, in `Tests/OpenConnectRunnerTests` and the privileged lane's fixture:

- The look: the server asks for a client certificate and gets none; it receives no HTTP request; the pin is the one the fixture has, and both runners accept it.
- **No HTTP by construction.** Through a seam that only tests can reach, the certificate callback accepts, so the handshake is completed. The fixture must still count zero requests and zero bytes of application data, and the look must end as a failure. A second test reads the sources of the look and fails if they use openconnect or a function that sends or reads application data.
- A fixture with an RSA and an ECDSA certificate: the look and the auth runner get the same key.
- The key is swapped after the approval: the auth runner refuses before the password or the client certificate, and the tunnel runner before the cookie or the client certificate. The fixture asks for a client certificate and records on its side that none came.
- A server that answers slowly, not at all, or without TLS; cancel during the look.
- Redirects: every TLS connection of a sign-in must match the approved pin before a password, a cookie or a client certificate is sent. A host with another key is refused there, and the review does not offer that key. A host with the approved key passes the pin check. In both cases no tunnel starts if the final host is not one of the profile's servers.

Without a network:

- Messages: exact keys, every bound, a message with the largest allowed chain that fits the frame and one byte more that is refused, no secret member in the first message, a second first message refused.
- A pin that cannot be calculated is a failure, for the runner's own seam and for the decoder, which also refuses an all-zero pin.
- A certificate that macOS trusts, reported with another pin: the look fails, and no approval is offered. The same for a certificate that cannot be read.
- macOS's opinion, with certificates made for the test and a test anchor: trusted, wrong host, expired, unknown issuer, chain left out.
- The editor: when it looks and when not (several servers, portal, a typed pin, pins removed from a saved profile, other errors in the draft); the draft after a failure and after Cancel; an approval that no longer fits, or is used twice; a failed save connects nothing, leaves the pin rows empty, and the next Save looks again.
- Edits from elsewhere: while the window is open (the store refuses the save), and after the save but before the attempt starts (the runtime refuses the connection). One case changes only the routes. A changed name stops neither.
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
- **The look does not use openconnect.** Rejected: openconnect with a refusal in its certificate callback. The library calls that callback only when its own verification finds a problem. If it ever accepted a certificate itself, it would send an HTTP request before the runner gets control back. Rejected too: the system's own TLS, which can agree on other settings and then be shown another certificate than the connection.
- **The connection after the approval is a new one.** Rejected: continuing the connection of the look. Two uses of one connection are harder to reason about, and the enforcement would be another code path.
- **macOS's opinion decides which way is offered, never whether a server is accepted.** For a first key that macOS does not trust, a person can still approve after an independent comparison, because many gateways use a certificate of their own company. For a changed key that is too weak: a wrong key and a renewed one look the same, so the user has to type it.
- **Redirects to a host with the same key stay allowed.** Rejected: refusing every change of host. The pin names the holder of the key, not a host name, and it is checked before anything is sent. The profile does not record how its pin was added, so the rule would change existing profiles too, and a mark for it would change the file. The final host is checked against the profile's servers in any case. The window says that services with the same key can receive the sign-in.
- **The runtime checks the expected settings, not only the app.** The app's own check leaves a gap before the runtime reads the profile.
- **Cancel is the default button in every case,** also when macOS trusts the certificate.
- **A saved profile with its pins removed gets no guided way.** Otherwise a changed key that macOS does not trust could be approved by first emptying the list.
- **The failed attempt does not report the key it saw.** The review looks again. This needs no change in the tunnel runner's or the helper's messages, and an old answer is never shown as the current one.
- **Demo mode shows an invented certificate.** Otherwise a new example without a pin would end with an error. The demo model gets its own answer in place of the look, so it opens no connection.

## Progress

- [x] M1: a new profile without a pasted pin
- [x] M2: review a changed key
