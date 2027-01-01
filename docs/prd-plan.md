# PRD Plan

This file tracks major product areas that still need a focused PRD. It is not a substitute for those PRDs. Each item becomes a GitHub issue plus a detailed file under `prds/` before implementation begins.

## Dependency map

```text
Secure application foundation (#1)
  ├── OpenConnect authentication and process lifecycle ─┐
  ├── OpenVPN authentication and process lifecycle ─────┤
  └── Split routing/DNS policy and engine event contract ┤
                                                        ├── Engine networking integration
                                                        ├── Product UX and resilience
                                                        └── Distribution and public readiness
```

PRD authoring for OpenConnect, OpenVPN, and networking may run in parallel after foundation M1 fixes the shared target and envelope vocabulary. Implementation follows the exact foundation gates below. Engine authentication and process-lifecycle work may proceed alongside networking. The networking PRD must freeze the engine-to-network metadata and policy contract before either engine implements pushed-route or pushed-DNS integration.

Product UX and resilience may begin once networking plus at least one production engine work end to end. Distribution and public readiness require both engines and every preceding PRD.

## Decision ownership

| Decision | Owning PRD | Deadline |
|---|---|---|
| Minimum macOS, foundation architectures, profile compatibility, app/helper protocol compatibility, telemetry default | #1 Secure application foundation | Before M1 completes |
| OpenConnect acquisition or bundling, protocol options, client-certificate ownership, session-cookie lifecycle | OpenConnect engine | Before its first implementation milestone |
| OpenVPN acquisition or bundling, imported certificate/key ownership, allowed directive and script policy | OpenVPN engine | Before its first implementation milestone |
| Split-only versus optional full tunnel, route overlap policy, DNS-domain conflict policy, local-network precedence | Split routing and split DNS | Before its profile-policy milestone |
| Optional biometric policy, import/export UX, reconnect controls | Product UX and resilience | Before its profile-settings milestone |
| Developer ID, notarization, validation and packaging of engine license inventories, updater, release artifacts | Distribution and public readiness | Before release automation |

## Foundation implementation gates

| Downstream work | Earliest foundation gate |
|---|---|
| Author any engine or networking PRD | M1 contracts complete |
| Persist engine-neutral profiles and endpoint candidates | M2 complete |
| Integrate remembered engine credentials | M3 complete |
| Use authenticated helper transport | M4 complete |
| Allocate privileged profile-scoped runtime state | M5 complete |
| Implement an engine adapter or networking coordinator | M6 complete |
| Integrate engine-pushed routes or DNS | Networking PRD has frozen the shared metadata and policy contract, plus the relevant engine and foundation gates |
| Claim full end-to-end integration | Foundation PRD complete and every participating downstream milestone complete |

## Planned PRDs

### 1. Secure application foundation

- **Status:** In progress; CI and documentation scope complete through M9, with partial signed/live helper evidence. Remaining live cases and macOS 15 verification are listed in the PRD and tracked in [#149](https://github.com/vtmocanu/zeo-vpn-bar/issues/149).
- **Issue:** [#1](https://github.com/vtmocanu/zeo-vpn-bar/issues/1)
- **PRD:** [prds/1-secure-application-foundation.md](../prds/1-secure-application-foundation.md)
- **Scope:** Canonical app and helper build, stable profile envelope, versioned persistence, Keychain lifecycle, authenticated and bounded XPC, profile-scoped helper leases, test-only fake engine, independent runtime state.

### 2. OpenConnect engine

- **Status:** Implementation milestones M1-M9 complete and merged; macOS 15 verification, tracked in [#149](https://github.com/vtmocanu/zeo-vpn-bar/issues/149), and the PRD's recorded residuals remain open.
- **Issue:** [#3](https://github.com/vtmocanu/zeo-vpn-bar/issues/3)
- **PRD:** [prds/3-openconnect-engine.md](../prds/3-openconnect-engine.md)
- **Dependencies:** Foundation M2 profile, M3 credential, M4 helper transport, M5 leases, and M6 runtime interfaces; networking contract before pushed network metadata integration
- **Scope:**
  - AnyConnect-compatible and GlobalProtect modes
  - Structured endpoint candidates with per-endpoint ports
  - Portal versus gateway selection and authentication-group options
  - Server-certificate pinning
  - Username/password forms and interactive challenge handling
  - Client certificate and PKCS#12 identity ownership
  - Password and certificate-passphrase retrieval from Keychain
  - MFA and one-time responses that remain memory-only
  - Session cookie handling without disk persistence
  - Concurrent profile processes, graceful disconnect, and redacted diagnostics
  - Engine acquisition or bundled-binary policy and license obligations
  - Fake gateway fixtures and protocol-level integration tests

### 3. OpenVPN engine

- **Status:** In progress. The engine is only in test builds made for it; no real VPN server has been tried
- **Issue:** [#125](https://github.com/vtmocanu/zeo-vpn-bar/issues/125)
- **PRD:** [prds/125-openvpn-engine.md](../prds/125-openvpn-engine.md)
- **Dependencies:** Foundation M2 profile, M3 credential, M4 helper transport, M5 leases, and M6 runtime interfaces; networking contract before pushed network metadata integration
- **Scope:**
  - Import and validation of `.ovpn` profiles
  - Safe ownership of embedded and referenced certificates, keys, and PKCS#12 identities
  - Username/password and private-key passphrase mapping to Keychain purposes
  - A private channel from the app to the runner for settings and credentials, and a clean shutdown
  - Prevention of unsafe script hooks and arbitrary path execution
  - Route suppression so the application remains the owner of declared split routes
  - Concurrent profiles and isolated runtime directories
  - Engine acquisition or bundled-binary policy and license obligations
  - Sanitized export and troubleshooting diagnostics

### 4. Split routing and split DNS

- **Status:** Split into two PRDs under umbrella [#6](https://github.com/vtmocanu/zeo-vpn-bar/issues/6). Split-only versus full tunnel is decided: split routing is the default, and the second PRD adds one optional choice for the whole app, internet traffic through one VPN, and later all names through one VPN.
- **Issues:** [#4](https://github.com/vtmocanu/zeo-vpn-bar/issues/4) split routing and scoped DNS; [#5](https://github.com/vtmocanu/zeo-vpn-bar/issues/5) optional full-tunnel routing and VPN-wide DNS (blocked by #4)
- **PRDs:** [prds/4-split-routing-and-scoped-dns.md](../prds/4-split-routing-and-scoped-dns.md), [prds/5-full-tunnel-and-vpn-wide-dns.md](../prds/5-full-tunnel-and-vpn-wide-dns.md)
- **Dependencies:** Foundation M2 profile, M4 helper transport, M5 lease journal, and M6 runtime interfaces; its engine-to-network metadata and policy contract gates engine networking integration
- **Scope:**
  - Profile-owned destination routes and resolver rules
  - Domain-scoped DNS without a separate local forwarding daemon
  - Continued use of the normal system or LAN resolver for unrelated names
  - Preservation of default internet and local LAN routes
  - DNS-server reachability through the owning profile
  - Gateway bootstrap resolution before tunnel-specific DNS changes
  - Conflict and overlap policy across simultaneous profiles
  - Explicit decision on split-only versus optional full-tunnel profiles
  - Transactional apply, rollback, disconnect cleanup, and crash recovery
  - Sleep, wake, interface changes, and network roaming
  - Health checks that distinguish connection setup from stale network state
  - Migration and rollback plan for retiring an existing external DNS setup

### 5. Product UX and resilience

- **Status:** PRD needed after networking plus at least one engine work end to end
- **Dependencies:** #1, networking, and one production engine; completion requires both engines
- **Scope:**
  - Menu bar status for every profile
  - Connect, disconnect, reconnect, and connect-all actions
  - Authentication and certificate prompts
  - Remember, replace, and forget credential UX
  - Optional biometric policy with explicit reconnect tradeoff
  - Import/export UX with secrets excluded by construction
  - Per-profile redacted logs and actionable errors
  - Notifications and connection-duration reporting
  - Auto-reconnect policy, backoff, and user-intent tracking
  - Sleep, wake, and network-change behavior
  - Launch at login
  - Accessibility, keyboard navigation, and localization readiness

### 6. Distribution and public readiness

- **Status:** Final pre-release PRD
- **Dependencies:** Both engines, networking, product UX, and stable configuration contracts
- **Scope:**
  - Developer ID signing and notarization
  - Signed helper installation, upgrade, and uninstall behavior
  - Reproducible application packaging and release automation
  - Validate and package each engine PRD's fixed acquisition mode and license/redistribution inventory without reopening those decisions
  - App icon, screenshots, and end-user installation documentation
  - Update strategy and rollback behavior
  - Threat-model review, dependency audit, secret scan, and public-history audit
  - Removal of development-only fixtures, private data, and machine-specific assumptions
  - A separate signed fixture app that runs real Keychain remember, locked access, update, forget, and deletion checks and two fake profile lifecycles in a signed hardened process (moved from foundation M9)
  - First usability test and release-readiness checklist

## Public-readiness gate

The source code becomes public before there is a release for users (decided 2026-12-30). So there are two lists.

### Before the repository is public

- No credentials, private endpoints, private routes, organization names, or machine-specific details exist in the working tree or Git history, replaced commits that the forge still serves included.
- Forge metadata has been reviewed, including issues, comments, pull requests, workflow logs, workflow artifacts, releases, packages, and repository descriptions.
- Every screenshot and binary visual asset has been inspected for private hostnames, profile names, routes, usernames, tokens, or unrelated desktop content.
- Retained logs and artifacts hold no secret-bearing development output.
- The repository carries its own licence and the licences and notices of the third-party code that its build downloads.
- The documentation says that there is no release yet and how to report a security problem.

### Before the first release for users

- Packaged app contents, property lists, entitlements, embedded binaries, symbols, resource files, and third-party notices have been extracted and inspected.
- Every bundled binary has a compatible licence, and its redistribution terms are met.
- Keychain metadata uses opaque identifiers and reveals no private profile or organization names.
- The helper trust boundary and network-state cleanup have received focused security review.
- Installation, uninstall, recovery, helper removal, profile deletion, and credential deletion have been tested on a clean Mac.
- The release workflow restores no cache of the test workflow.
- CI, signing, notarization, release artifacts, end-user documentation, and screenshots are complete.
