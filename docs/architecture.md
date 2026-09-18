# Architecture

## Current foundation status

M1 provides a universal app and embedded-helper product skeleton, stable `VPNCore` and `PrivilegedIPC` contracts, and package-owned composition seams. It does not implement profile persistence, Keychain access, helper transport, VPN engines, routes, DNS, or live daemon registration.

The sections below describe required future architecture. They are not statements of current behavior.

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

## Planned credentials

The unprivileged application will own all Keychain interaction. Remembering each password or passphrase will be an explicit per-field choice. Saved credentials must use device-local, non-synchronizing Keychain items keyed by an opaque profile identifier and validated credential-slot ID.

One-time codes and interactive approval responses must never be persisted. A replacement for an expired saved credential may be committed to Keychain only after successful authentication. The privileged helper will receive secrets in memory and must never store them.

See [Credential Storage](credentials.md) for the planned lifecycle and user experience.

## Planned privileged helper

The menu bar application must remain unprivileged. A future bundled launch daemon may perform operations that require root access, including starting VPN engines, managing tunnel interfaces, installing routes, and managing scoped DNS state.

The future app and daemon will communicate through the narrow XPC contract. Before either side activates a connection, the daemon listener must require the exact signed app identity and the app connection must require the exact signed helper identity through public macOS code-signing requirement APIs. The helper must accept structured, validated requests only and must not expose arbitrary command execution, arbitrary file writes, user-selected executable paths, or shell interpolation.

M1 does not implement fake or live transport. Development reserves a fake-transport compilation condition for M4. Release enables no transport and fails closed.

Apple Development signing can validate requirement construction and a future non-daemon XPC fixture. It is insufficient to claim live `SMAppService` LaunchDaemon registration. Live registration requires implemented M4 code, an appropriately signed and notarized app, administrator approval, and a dedicated test account.

Credentials and session cookies must travel in memory and be supplied to VPN processes through standard input or another non-command-line channel. They must never appear in process arguments, configuration files, journals, or logs.

The future daemon must own child-process and network-state lifecycles. It must journal intended mutations before applying them and clean up only resources associated with the requesting profile. Passwordless `sudoers` rules and user-writable privileged scripts are not acceptable substitutes.

## Future acceptance criteria

- Two or more profiles can remain connected simultaneously.
- Each profile's declared private destinations use its own tunnel.
- Each profile's private domains resolve through its own DNS servers.
- Public DNS, internet traffic, and LAN resources remain reachable.
- Disconnecting one profile leaves every other profile operational.
- Unclean termination can recover without stale routes, stale DNS, or leaked processes.
