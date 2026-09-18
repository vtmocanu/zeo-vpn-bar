# Configuration

Profile persistence and connection configuration are not implemented in version 0.0.1.

The domain model is designed to keep VPN engines explicit:

- OpenConnect profiles select an OpenConnect-compatible protocol such as AnyConnect or GlobalProtect.
- OpenVPN profiles use the separate OpenVPN backend.
- Each profile owns its endpoint, split routes, split DNS rules, credentials, runtime state, and process lifecycle.
- Multiple profiles may be active concurrently.

A split DNS rule maps one or more private domains to the DNS servers reachable through that profile. Names outside those domains continue to use the existing macOS resolver configuration.

A profile installs only its declared routes. It must not replace the default route, local network routes, or the resolver used for unrelated names. DNS server addresses required by a profile must themselves be reachable through that profile.

Password and passphrase fields provide an independent **Remember** checkbox. Remembered values are stored in macOS Keychain; unchecked values remain in memory only for the connection attempt and active session. Saved values can be replaced or forgotten from profile settings. One-time authentication responses are never remembered. See [Credential Storage](credentials.md).

Committed examples must use neutral hosts and routes and must never contain real credentials or private network details.
