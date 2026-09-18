# Credential Storage

Zeo VPN Bar uses macOS Keychain Services through the Security framework. Secrets must never be stored in profile JSON, `UserDefaults`, command-line arguments, environment variables, temporary files, journals, logs, test snapshots, or crash diagnostics.

## Remembering credentials

Each secret field has its own opt-in control:

- Remember password
- Remember certificate or PKCS#12 passphrase
- Remember private-key passphrase

Remember defaults to off. When it is disabled, the value remains in memory only for the current connection attempt. One-time codes, interactive approval responses, browser state, and session cookies are never remembered.

Remembered values are separate generic-password items. Each item is keyed by a constant service plus an opaque profile UUID and credential purpose rather than a profile name. Renaming a profile therefore does not change its Keychain identity.

Items use the Data Protection Keychain with:

- `kSecAttrSynchronizable: false`
- `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
- Device-local storage

Automatic reconnection while the Mac is locked waits for unlock rather than weakening credential protection or treating the locked Keychain as an authentication failure.

## Reading and transporting credentials

The unprivileged menu bar application owns Keychain access. The privileged helper does not query or persist the user's Keychain items.

The app passes a short-lived secret to the authenticated helper in memory. The helper supplies it to a VPN engine through standard input or a protocol management channel, never through process arguments, environment variables, files, or logs.

Secret handling minimizes lifetime and copies, uses mutable byte buffers where practical, and applies best-effort clearing. It does not claim guaranteed zeroization because Swift, UI controls, serialization, and framework internals may create copies outside application control.

## Replacing expired credentials

A replacement candidate is tied to profile UUID, credential purpose, and connection-attempt ID.

After an authentication rejection, the app may prompt for a replacement and offer **Replace saved credential**. The new value is used for that attempt. Only a matching authentication-success event may replace the Keychain item. A stale event, network failure, helper error, or typing mistake cannot overwrite the known value.

Replacement uses `SecItemUpdate`; `SecItemAdd` is used only when no matching item exists. Delete and re-add is not used for ordinary updates.

If authentication succeeds but Keychain persistence fails, the connection and persistence results remain distinct. The app reports a visible save warning, retains the previous item, and offers retry.

## Forgetting and deleting

Turning Remember off or selecting **Forget saved credential** requests deletion of only that profile and purpose item. The UI does not claim success when deletion fails.

Deleting a profile first stops its active attempt and owned resources. The profile remains as a cleanup tombstone until every saved credential and privileged resource has been removed. Cleanup resumes after restart when necessary.

## Biometrics

Remembering and biometric protection are separate choices. Biometric access control prevents unattended reconnect, so it is not part of the foundation. A later UX decision may add **Require Touch ID** as an explicit opt-in policy with that tradeoff clearly stated.

## Prior-art findings incorporated

A survey of existing macOS VPN menu applications found recurring weaknesses that this design avoids:

- Always saving every password with no memory-only choice
- Keying items by mutable profile name or username
- Updating Keychain while a user is still editing or before authentication succeeds
- Deleting and re-adding items while ignoring Keychain errors
- Leaving saved values behind when Remember is disabled
- Persisting one-time seeds, cookies, or temporary plaintext credential files
- Sending secrets through unauthenticated local HTTP or UID-only helper boundaries
- Treating a mutable timestamp as biometric protection

The useful recurring patterns were opaque profile identifiers, separate item purposes, update-or-add semantics, explicit forget actions, stdin or management-channel delivery, and authenticated XPC. Zeo VPN Bar combines those patterns without copying source code from another project.
