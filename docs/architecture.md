# Architecture

## Goals

Zeo VPN Bar must manage multiple concurrent VPN profiles without taking ownership of unrelated network traffic.

Each profile has:

- An OpenConnect or OpenVPN backend
- An independently managed process and tunnel interface
- Explicit destination routes
- Domain-scoped DNS rules and resolvers
- Independent connection state, logs, and cleanup ownership
- Credentials stored in macOS Keychain

## Routing

Only routes declared by a profile are installed through its tunnel. The existing default route and local network routes remain untouched, so normal internet access and LAN resources continue to work.

Route installation must detect conflicting or overlapping declarations across active profiles. Disconnecting one profile removes only routes owned by that profile.

## Split DNS

Each profile may map private DNS domains to resolvers reachable through its tunnel. Queries outside those domains continue through the existing macOS resolver configuration.

Gateway names must be resolved through the pre-connection system resolver before tunnel-specific DNS state is installed. A VPN must never depend on a resolver that is reachable only after that same VPN connects.

The application must manage domain-scoped resolver state directly so no separate local DNS forwarder is required. Disconnect, failed connection, application crash, sleep, wake, and network changes must not leave stale resolver state behind.

## Lifecycle ownership

Network mutations must be journaled before they are applied. Recovery removes only resources whose ownership can be verified. A failed or interrupted profile must not remove another profile's routes, DNS state, interface, or process.

## Credentials

The unprivileged application owns all Keychain interaction. Remembering each password or passphrase is an explicit per-field choice. Saved credentials use device-local, non-synchronizing Keychain items keyed by an opaque profile identifier and validated credential-slot ID.

One-time codes and interactive approval responses are never persisted. A replacement for an expired saved credential is committed to Keychain only after successful authentication. The privileged helper receives secrets in memory and never stores them.

See [Credential Storage](credentials.md) for the lifecycle and user experience.

## Privileged helper

The menu bar application remains unprivileged. A bundled launch daemon registered through `SMAppService` performs operations that require root access, including starting VPN engines, managing tunnel interfaces, installing routes, and managing scoped DNS state. Registration requires explicit user approval through macOS System Settings.

The application communicates with the daemon through a narrow XPC interface. Before either side activates its connection, the daemon listener requires the exact signed app identity and the app connection requires the exact signed helper identity through the public macOS code-signing requirement APIs. Unsigned builds use a fake transport and cannot register the live daemon. The helper accepts structured, validated requests only and must not expose arbitrary command execution, arbitrary file writes, user-selected executable paths, or shell interpolation.

Credentials and session cookies travel in memory and are supplied to VPN processes through standard input or another non-command-line channel. They must never appear in process arguments, configuration files, journals, or logs.

The daemon owns the child process and network-state lifecycle. It journals intended mutations before applying them and cleans up only resources associated with the requesting profile. Passwordless `sudoers` rules and user-writable privileged scripts are not acceptable substitutes.

## Acceptance criteria

- Two or more profiles can remain connected simultaneously.
- Each profile's declared private destinations use its own tunnel.
- Each profile's private domains resolve through its own DNS servers.
- Public DNS, internet traffic, and LAN resources remain reachable.
- Disconnecting one profile leaves every other profile operational.
- Unclean termination can recover without stale routes, stale DNS, or leaked processes.
