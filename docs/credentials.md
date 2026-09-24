# Credential Storage

## Current foundation status

`CredentialStore` and `SystemKeychainBackend` implement macOS Keychain access and credential persistence: attempt-scoped replacement, update-in-place, a persistence-warning state distinct from authentication failure, and a locked-Keychain read that reports a waiting state rather than failing (resumed only by an explicit retry), all against Data Protection Keychain items keyed by profile UUID and credential-slot ID. It does not implement profile forms, biometric protection, a remember-toggle UI, VPN engine authentication, or a live privileged-helper connection.

The sections below define the required behavior. `CredentialStore` already implements most of it as a library, but the shipped app does not construct or call it yet, so none of it runs today. Secrets must never be stored in profile JSON, `UserDefaults`, command-line arguments, environment variables, temporary files, journals, logs, test snapshots, or crash diagnostics.

## Planned remembering behavior

Each future secret field will have its own opt-in control:

- Remember password
- Remember certificate or PKCS#12 passphrase
- Remember private-key passphrase

Remember must default to off. When it is disabled, the value may remain in memory only for the current connection attempt. One-time codes, interactive approval responses, browser state, and session cookies must never be remembered.

Remembered values must be separate generic-password items. Each item must be keyed by a constant service plus an opaque profile UUID and credential-slot ID rather than a profile name. Renaming a profile must not change its Keychain identity.

`SystemKeychainBackend` already applies this fixed Data Protection Keychain policy:

- `kSecAttrSynchronizable: false`
- `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
- Device-local storage

Automatic reconnection while the Mac is locked must wait for unlock rather than weakening credential protection or treating the locked Keychain as an authentication failure.

## Planned reading and transport

The unprivileged menu bar application will own Keychain access. The privileged helper must not query or persist the user's Keychain items.

A future app may pass a short-lived secret to an authenticated helper in memory. The helper must supply it to a VPN engine through standard input or a protocol management channel, never through process arguments, environment variables, files, or logs.

Secret handling must minimize lifetime and copies, use mutable byte buffers where practical, and apply best-effort clearing. It must not claim guaranteed zeroization because Swift, UI controls, serialization, and framework internals may create copies outside application control.

## Planned replacement behavior

A replacement candidate must be tied to profile UUID, credential-slot ID, and connection-attempt ID.

After an authentication rejection, the future app may prompt for a replacement and offer **Replace saved credential**. Only a matching authentication-success event may replace the Keychain item. A stale event, network failure, helper error, or typing mistake must not overwrite the known value.

Replacement must use `SecItemUpdate`; `SecItemAdd` may be used only when no matching item exists. Ordinary updates must not delete and re-add the item.

If authentication succeeds but Keychain persistence fails, connection and persistence results must remain distinct. The app must report a visible save warning, retain the previous item, and offer retry.

`CredentialStore` already implements this replacement flow, including the attempt-scoped commit, update-in-place persistence, and the persistence-warning outcome; the shipped app does not call any of it yet.

## Planned forgetting and deletion

Turning Remember off or selecting **Forget saved credential** must request deletion of only that profile and slot item. The UI must not claim success when deletion fails.

Deleting a profile must first stop its active attempt and owned resources. The profile must remain as a cleanup tombstone until every saved credential and privileged resource has been removed. Cleanup must resume after restart when necessary.

`CredentialStore`'s `forget`/`purge` and `ProfileStore`'s tombstone-first deletion already implement this flow, including `RuntimeCoordinator.resumeCleanup` for restart; the shipped app does not call any of it yet.

## Biometrics

Remembering and biometric protection are separate choices. Biometric access control prevents unattended reconnect, so it is not part of the foundation. A later UX decision may add **Require Touch ID** as an explicit opt-in policy with that tradeoff clearly stated.
