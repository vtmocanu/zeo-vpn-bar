# Architecture

## Current foundation status

The current foundation provides a universal app and embedded-helper product; stable `VPNCore` and `PrivilegedIPC` contracts; atomic, versioned profile persistence (`ProfileStore`); Keychain-backed credential storage (`SystemKeychainBackend`); a privileged-helper lease coordinator with a write-ahead journal (`LeaseCoordinator`); and a profile-scoped runtime coordinator (`RuntimeCoordinator`) that drives connection attempts through an engine-adapter abstraction. The shipped app constructs `ProfileStore`, `CredentialStore`, and `RuntimeCoordinator` at launch; only the helper-side `LeaseCoordinator`, which runs inside the privileged helper process, is not constructed by the app. Production installs one engine adapter, OpenConnect (`OpenConnectEngine`): it launches and verifies an unprivileged auth runner, relays sign-in challenges, and drives a tunnel through the helper's engine operations. The fake `EngineAdapter` conformances stay in test targets. Profiles cannot yet be given OpenConnect settings in the app, and no current build includes the live helper, so no shipped build connects. It does not implement routes, DNS, a signed and notarized live daemon, or an OpenVPN engine.

The sections below describe required future architecture beyond what is implemented today. Where a foundation already exists, it is noted inline; the rest are not statements of current behavior.

## Goals

Zeo VPN Bar must eventually manage multiple concurrent VPN profiles without taking ownership of unrelated network traffic.

Each implemented profile will own:

- An OpenConnect or OpenVPN backend
- An independently managed process and tunnel interface
- Explicit destination routes
- Domain-scoped DNS rules and resolvers
- Independent connection state, logs, and cleanup ownership
- Credentials stored in macOS Keychain

## Planned routing

Only routes declared by a profile may be installed through its tunnel. The existing default route and local network routes must remain untouched so normal internet access and LAN resources continue to work.

Route installation must detect conflicting or overlapping declarations across active profiles. Disconnecting one profile must remove only routes owned by that profile.

## Planned split DNS

A profile may map private DNS domains to resolvers reachable through its tunnel. Queries outside those domains must continue through the existing macOS resolver configuration.

Gateway names must be resolved through the pre-connection system resolver before tunnel-specific DNS state is installed. A VPN must never depend on a resolver that is reachable only after that same VPN connects.

The application must eventually manage domain-scoped resolver state directly so no separate local DNS forwarder is required. Disconnect, failed connection, application crash, sleep, wake, and network changes must not leave stale resolver state behind.

## Planned lifecycle ownership

Network mutations must be journaled before they are applied. Recovery must remove only resources whose ownership can be verified. A failed or interrupted profile must not remove another profile's routes, DNS state, interface, or process.

This pattern already exists for privileged-helper leases and for profile deletion: `LeaseCoordinator` journals a lease-removal intent before touching its lease directory, refuses to remove a directory it does not recognize as owned, and resumes an interrupted removal from the journal. `ProfileStore` records a deletion's cleanup manifest entry, fsynced, before removing the profile from the catalog, and `RuntimeCoordinator` exposes an on-demand retry (`retryCleanup`) and a startup-resume entry point (`resumeCleanup`) to drive that manifest. The app calls `resumeCleanup` at launch and offers `retryCleanup` from the recovery views ("Retry Cleanup" / "Retry Anyway"). The helper owns each engine's tunnel interface and runner process and removes them when the engine stops; routes and DNS state are not implemented, so ownership-scoped recovery for them remains future.

## Planned credentials

`CredentialStore` and `SystemKeychainBackend` already implement Keychain interaction as a library: device-local, non-synchronizing items keyed by an opaque profile identifier and validated credential-slot ID, an explicit per-call remember choice, attempt-scoped replacement, and a persistence-warning state distinct from authentication failure. The app constructs `CredentialStore` at launch, and profile deletion already purges its Keychain items, and the OpenConnect adapter declares a login-password slot (plus a certificate-passphrase slot for a profile with a client certificate) once a profile has OpenConnect settings; the app cannot set those settings yet, so remember, read, and replacement never run against a real attempt today.

Remember defaults to off, except that a credential replacement pre-checks it for the slots being replaced. One-time codes and interactive approval responses must never be persisted. A replacement for an expired saved credential may be committed to Keychain only after successful authentication. The privileged helper will receive secrets in memory and must never store them.

The credential prompt in the profile detail view already implements the opt-in remember control; the profile editor itself has no credential fields. Touch ID policy is a later UX decision that does not exist yet. See [Credential Storage](credentials.md) for the full lifecycle and user experience.

## Planned privileged helper

The menu bar application must remain unprivileged. A future bundled launch daemon may perform operations that require root access, including starting VPN engines, managing tunnel interfaces, installing routes, and managing scoped DNS state.

The future app and daemon will communicate through the narrow XPC contract. Before either side activates a connection, the daemon listener must require the exact signed app identity and the app connection must require the exact signed helper identity through public macOS code-signing requirement APIs. The helper must accept structured, validated requests only and must not expose arbitrary command execution, arbitrary file writes, user-selected executable paths, or shell interpolation.

The fake in-process transport is implemented, gated by `#if DEBUG` rather than a milestone-specific compilation condition. Live transport and daemon registration are implemented behind `ZEOVPN_LIVE_XPC`, which no configuration currently defines, so the running helper binary is a no-op and the live lane stays blocked. Release enables neither condition and fails closed the same way.

Apple Development signing can validate requirement construction and a future non-daemon XPC fixture. It is insufficient to claim live `SMAppService` LaunchDaemon registration. Live registration additionally requires a build that defines `ZEOVPN_LIVE_XPC` for the package targets, an appropriately signed and notarized app, administrator approval, and a dedicated test account.

Credentials and session cookies must travel in memory and be supplied to VPN processes through standard input or another non-command-line channel. They must never appear in process arguments, configuration files, journals, or logs.

The future daemon must own child-process and network-state lifecycles. It must journal intended mutations before applying them and clean up only resources associated with the requesting profile. Passwordless `sudoers` rules and user-writable privileged scripts are not acceptable substitutes.

## Future acceptance criteria

- Two or more profiles can remain connected simultaneously.
- Each profile's declared private destinations use its own tunnel.
- Each profile's private domains resolve through its own DNS servers.
- Public DNS, internet traffic, and LAN resources remain reachable.
- Disconnecting one profile leaves every other profile operational.
- Unclean termination can recover without stale routes, stale DNS, or leaked processes.
