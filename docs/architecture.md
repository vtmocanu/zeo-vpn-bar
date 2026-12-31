# Architecture

## Current foundation status

The current foundation provides a universal app and embedded-helper product; stable `VPNCore` and `PrivilegedIPC` contracts; atomic, versioned profile persistence (`ProfileStore`); Keychain-backed credential storage (`SystemKeychainBackend`); a privileged-helper lease coordinator with a write-ahead journal (`LeaseCoordinator`); and a profile-scoped runtime coordinator (`RuntimeCoordinator`) that drives connection attempts through an engine-adapter abstraction. The app constructs the stores and runtime at launch. Every build installs the OpenConnect adapter (`OpenConnectEngine`): it launches and verifies an unprivileged auth runner, relays sign-in challenges, and drives a separate tunnel runner through the helper's engine operations. The app edits OpenConnect settings and imports AnyConnect client certificates. Default builds omit live transport; the explicit signed local task enables it, and trusted helper health, Keychain read/query and one AnyConnect client-certificate tunnel with teardown have been measured. Two concurrent tunnels, torn down one after the other, were measured later, and the user reported that one saved GlobalProtect login was used again and forgotten. A separate route build (`ZEOVPN_ROUTE_SLICE`) also applies the VPN's routes and, after the user's [approval](approve-names.md), its DNS. OpenVPN has an engine only in a test build made for it: the app gives the settings and secrets of an imported file to a runner of its own over a private channel, which the helper passes on without reading it; see [PRD #125](../prds/125-openvpn-engine.md). A same-user Unix socket control endpoint (`AppControl`) lets the bundled `zeovpn` tool read status and diagnostics from the running app's model, connect and disconnect through the menu's own gates, create profiles through the editor's Save, install and remove the helper through the Helper page's own registration and gated removal, and quit the app through the same terminate path as the menu's Quit, after answering; the tool never reaches the helper itself, and these helper operations are the control operations that change system-wide state. Quit adds nothing to the same-user trust boundary: any process running as the user could already quit the app.

The sections below describe the architecture that is required in the end. Much of it exists by now: the privileged helper and its XPC contract in signed builds, and routing and split DNS only in route builds. A section marked "planned" is a requirement, not a statement that every build behaves so.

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

This pattern already exists for privileged-helper leases and for profile deletion: `LeaseCoordinator` journals a lease-removal intent before touching its lease directory, refuses to remove a directory it does not recognize as owned, and resumes an interrupted removal from the journal. `ProfileStore` records a deletion's cleanup manifest entry, fsynced, before removing the profile from the catalog, and `RuntimeCoordinator` exposes an on-demand retry (`retryCleanup`) and a startup-resume entry point (`resumeCleanup`) to drive that manifest. The app calls `resumeCleanup` at launch and offers `retryCleanup` from the recovery views ("Retry Cleanup" / "Retry Anyway"). The helper owns each engine's tunnel interface and runner process and removes them when the engine stops. In a route build it also journals the routes and the DNS state it adds, and removes only those.

## Credentials

`CredentialStore` and `SystemKeychainBackend` implement device-local, non-synchronizing items keyed by profile UUID and credential-slot ID, opt-in remembering, attempt-scoped replacement, and persistence warnings separate from authentication failure. The OpenConnect adapter declares a login-password slot and, for a certificate profile, a certificate-passphrase slot. The editor configures those profiles; Connect prompts for missing credentials when a usable helper is available. Unsigned builds have no live helper.

Remember defaults to off, except that a credential replacement pre-checks it for the slots being replaced. One-time codes and challenge answers are never persisted. A replacement is committed only after matching authentication success. Login passwords and challenge answers stay on the unprivileged auth side; the helper receives only the tunnel cookie and, when needed, the encrypted PKCS#12 bytes and its passphrase in memory. The helper unlinks its 0400 encrypted identity file on `tlsConnected`; the runner keeps the open descriptor for reconnects. Stop and startup recovery remove files left by failures before TLS success.

The credential prompt in the profile detail view already implements the opt-in remember control; the profile editor itself has no credential fields. Touch ID policy is a later UX decision that does not exist yet. See [Credential Storage](credentials.md) for the full lifecycle and user experience.

## Planned privileged helper

The menu bar application must remain unprivileged. Only the bundled launch daemon performs operations that require root access: starting VPN engines, managing tunnel interfaces and, in a route build, installing routes and managing scoped DNS state.

The app and the daemon communicate through the narrow XPC contract. Before either side activates a connection, the daemon listener must require the exact signed app identity and the app connection must require the exact signed helper identity through public macOS code-signing requirement APIs. The helper must accept structured, validated requests only and must not expose arbitrary command execution, arbitrary file writes, user-selected executable paths, or shell interpolation.

The fake in-process transport is implemented, gated by `#if DEBUG` rather than a milestone-specific compilation condition. Live transport and daemon registration are implemented behind `ZEOVPN_LIVE_XPC`; the explicit signed local task supplies this flag to package targets and checks the resulting artifacts. Default configurations omit it and fail closed without live transport.

The local Apple Development signed, non-quarantined app recorded `SMAppService` daemon registration and launched after administrator approval on macOS 26.7. The same run passed bilateral negotiation/health, Keychain read/query without provisioning, and one AnyConnect connection with interface/runner teardown. It does not establish Keychain saves, concurrent profiles, the full negative/dedicated-account matrix, macOS 14 or distribution acceptance. See [local verification](live-helper-verification.md) for the recorded scope and remaining controls.

Credentials and session cookies must travel in memory and be supplied to VPN processes through standard input or another non-command-line channel. They must never appear in process arguments, configuration files, journals, or logs.

The daemon must own child-process and network-state lifecycles. It must journal intended mutations before applying them and clean up only resources associated with the requesting profile. Passwordless `sudoers` rules and user-writable privileged scripts are not acceptable substitutes.

## Future acceptance criteria

- Two or more profiles can remain connected simultaneously.
- Each profile's declared private destinations use its own tunnel.
- Each profile's private domains resolve through its own DNS servers.
- Public DNS, internet traffic, and LAN resources remain reachable.
- Disconnecting one profile leaves every other profile operational.
- Unclean termination can recover without stale routes, stale DNS, or leaked processes.
