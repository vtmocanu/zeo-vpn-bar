# Credential Storage

## Current foundation status

`CredentialStore` and `SystemKeychainBackend` implement macOS Keychain access and credential persistence: attempt-scoped replacement, update-in-place, a persistence-warning state distinct from authentication failure, and a locked-Keychain read that reports a waiting state, all against Data Protection Keychain items keyed by profile UUID and credential-slot ID. `CredentialStore` itself does not implement biometric protection, VPN engine authentication, or a live privileged-helper connection.

The OpenConnect adapter declares a login-password slot and, for a certificate profile, a certificate-passphrase slot. The app edits those profiles, imports encrypted identities and offers Remember at Connect. Default builds lack the live helper, so they cannot complete a real app connection; the signed local build can. A locked-Keychain read waits for explicit retry or a best-effort unlock hint. Login passwords, passphrases, cookies and challenge answers never belong in profile JSON, `UserDefaults`, process arguments, environment, logs or journals. The encrypted PKCS#12 copies in the app store and temporary helper-owned identity file are the explicit persistent exceptions.

## Remembering

The Connect prompt provides an opt-in control for each required slot:

- Login password
- Certificate or PKCS#12 passphrase

Each prompted slot has its own **Remember** toggle.

Remember must default to off, except that prompting to replace a saved credential pre-checks it for the slots being replaced. When it is disabled, the value may remain in memory only for the current connection attempt. One-time codes, interactive approval responses, browser state, and session cookies must never be remembered.

Remembered values must be separate generic-password items. Each item must be keyed by a constant service plus an opaque profile UUID and credential-slot ID rather than a profile name. Renaming a profile must not change its Keychain identity.

### Saved for its servers

Each item also stores a fingerprint of the servers (host and port) and pins it
was saved for. The app uses a saved value only while the profile has the same
servers and pins. If you add, remove or change one, Connect asks for the
password again and says why. If you did not change them yourself, cancel. A new
name, user name or order asks nothing.

The old value is not sent and not shown. It stays in the Keychain until you
sign in with a new one and Remember ticked, or choose Forget. Items saved
before this rule have no fingerprint, so the app asks for each of them once.

Every question names the servers of the profile. Such a server can pass the
sign-in on to another one, as a GlobalProtect portal does, but every server
must match one of the profile's pins.

`SystemKeychainBackend` already applies this fixed Data Protection Keychain policy:

- `kSecAttrSynchronizable: false`
- `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
- Device-local storage

A new attempt that needs an unread saved credential waits for unlock rather
than weakening Keychain protection or treating the lock as an authentication
failure. An active tunnel's in-session reconnect uses its existing cookie and
identity; it does not read a new password from Keychain.

## Typed text

Text typed into a sign-in belongs to one prompt: the profile, the attempt and, for a server's question, that question. It is never sent to another one. If the window and the popover show the same prompt, only one submission at a time is accepted.

Signing in from the popover is built but switched off for now: Enter and Answer open the main window. The popover column says what applies once it is on.

| What happens | Popover | Main window |
|---|---|---|
| A submission starts | All fields are emptied | What was submitted is emptied |
| Cancel, or the prompt ends or is replaced | Emptied | Emptied |
| Another profile is chosen | Emptied | Emptied |
| The popover closes | Emptied | Not affected |
| Switching to another app | Emptied | Kept |
| Screen lock or system sleep | Emptied | Password and passphrase emptied; answers to a server's question kept |

A display that turns off without a lock empties nothing in the main window; in the popover it may. Mission Control, and another window that covers the popover completely, empty the popover too. If macOS does not accept the app's request to be told about sleep, the popover takes no sign-in text, and the main window empties its password and passphrase fields on a screen lock, but not on sleep alone; everything else in the table still applies.

A press that is refused before anything is sent, for example because an entry is too long, leaves the fields as they are.

Emptied means that the fields are empty, and that a button press which has not started sending is withdrawn. A submission that has started can continue. It does not mean that no copy remains in memory; see the limits below.

## Reading and transport

The unprivileged app owns Keychain access. The helper does not query the user's Keychain.

Login passwords and challenge answers go only to the unprivileged auth runner.
The helper receives the tunnel cookie and, for a certificate profile, the
encrypted PKCS#12 bytes and passphrase over the validated in-memory protocol.
It supplies them to the verified tunnel runner through its socket and an
inherited descriptor for the engine-owned 0400 identity file. The helper unlinks
it once the tunnel reports `tlsConnected`; the runner keeps the open descriptor
for reconnects. Stop or startup recovery removes files left by failures before
that event. Gateways may ask for further
text, password or select fields; `_challenge` forms are always shown as a
second factor and are never autofilled or remembered.

Secret handling must minimize lifetime and copies, use mutable byte buffers where practical, and apply best-effort clearing. It must not claim guaranteed zeroization because Swift, UI controls, serialization, and framework internals may create copies outside application control.

## Replacement

A replacement candidate must be tied to profile UUID, credential-slot ID, and connection-attempt ID.

After authentication rejection, the app can offer **Replace Saved Credential**. Only matching authentication success replaces the item; stale events, transport failures and helper errors do not overwrite it.

Replacement must use `SecItemUpdate`; `SecItemAdd` may be used only when no matching item exists. Ordinary updates must not delete and re-add the item.

If authentication succeeds but Keychain persistence fails, connection and persistence results must remain distinct. The app must report a visible save warning, retain the previous item, and offer retry.

The detail view offers Retry Save and Replace Saved Credential. Integration
journeys verify the attempt-scoped commit and persistence-warning behavior;
real connections need the signed local build, where one GlobalProtect login
was reported saved, reused and forgotten; Retry Save was not tested live.

## Forgetting and deletion

Leaving Remember off uses the submitted candidate only for that attempt and
does not delete a previously saved value. **Forget** deletes only that profile
and slot item; the UI reports a failed deletion as still saved and offers
Retry Forget.

Deleting a profile must first stop its active attempt and owned resources. The profile must remain as a cleanup tombstone until every saved credential and privileged resource has been removed. Cleanup must resume after restart when necessary.

`CredentialStore`'s `forget`/`purge` and `ProfileStore`'s tombstone-first deletion already implement this flow. The app calls `RuntimeCoordinator.resumeCleanup` at launch and drives deletion through the profile detail view's Delete action.

## Biometrics

Remembering and biometric protection are separate choices. Biometric access control prevents unattended reconnect, so it is not part of the foundation. A later UX decision may add **Require Touch ID** as an explicit opt-in policy with that tradeoff clearly stated.

## Client certificate import

On macOS 15 or newer, edit an idle AnyConnect profile and choose
**Import…** under Client certificate on the Sign-in and trust tab. Select the encrypted `.p12` outside the repository, enter
its passphrase, and choose Import (or press Return), then save the profile.
Saving with a chosen file imports it first; if the import fails, nothing is
saved and the file stays chosen, so only the passphrase is typed again. The passphrase here validates
the file; Connect requests it again and offers Remember. The app stores an
encrypted copy under an opaque identity ID, without adding the identity to a
Keychain. GlobalProtect profiles do not accept client certificates. Replacing
or removing one requires no active attempt, lease or pending cleanup.

The certificate's name and expiry date are stored with the encrypted copy, as
an extended attribute of that file, and disappear with it. They are not
secret, but the name can identify a person: it is not logged and not part of a
diagnostic export. A tool that copies files without extended attributes loses
them; **Show details** on the certificate card reads them again from the copy.
Its passphrase is used once for that and is not stored. A file that holds
several certificates with private keys imports without these details, because
the app cannot tell which one the engine will use.

Import distinguishes missing/nonregular/oversized files, unsupported
protection, excessive visible iteration counts, no certificate/private-key
identity and decode failure. A wrong passphrase and a damaged file share a
Security-framework status and cannot be distinguished.
Synthetic PBES2/AES-256 exports were refused by `SecPKCS12Import` in an earlier
test, while six made with OpenSSL 4.1 were accepted on macOS 27.2.1; other
macOS versions were not tested with those files. Synthetic
SHA1/3DES legacy exports imported and worked in the real runner. A real-file
result remains on the user session list. An EC key with explicit curve
parameters makes the framework fail, so such a file cannot be imported; obtain
a named-curve export from the issuer. The check runs in a separate short-lived
process, so a file that makes it fail or hang ends only that import.

If the system refuses an otherwise valid modern export, prefer requesting a
compatible encrypted export from its issuer. If you control the certificate
and key, OpenSSL 3 can create the measured legacy form. Keep all input/output
outside the repository, protect the output with a strong new passphrase, and
answer the tool's prompts rather than putting passphrases in arguments or
environment variables:

```sh
umask 077
openssl pkcs12 -export -legacy -in certificate.pem -inkey encrypted-key.pem \
  -certfile chain.pem -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES \
  -macalg sha1 -out client-legacy.p12
```

Omit `-certfile chain.pem` only when no chain file is needed. This is a
compatibility fallback with older protection algorithms. Keep the original
encrypted export and record only whether the re-export imported; do not
publish either file. The options and interactive passphrase behavior are
documented in the [OpenSSL PKCS#12 reference](https://docs.openssl.org/3.3/man1/openssl-pkcs12/).
