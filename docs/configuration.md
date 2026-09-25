# Configuration

Profile persistence is implemented by `ProfileStore` as atomic, versioned JSON with a separate cleanup manifest. The app constructs `ProfileStore` and loads it at launch, storing profiles under `~/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar/ProfileStore/`. Full connection configuration, routes, and DNS policy are not implemented yet.

The frozen foundation profile contract contains only:

- A stable, opaque UUID
- A normalized display name
- An `openConnect` or `openVPN` backend discriminator
- One to sixteen ordered, normalized endpoint candidates
- Null backend and network-policy extension points reserved for later PRDs

Each endpoint owns its host and port. DNS names use ASCII LDH syntax and normalize to lowercase without one trailing root dot. IPv4 and IPv6 literals normalize to their standard textual form. Schemes, paths, user information, embedded ports, zone identifiers, and bracketed IPv6 are rejected.

Routes, DNS policy, certificates, authentication groups, engine directives, credential slots, and full-tunnel policy do not belong in the stable foundation profile. Later PRDs own those versioned payloads.

Credentials are not profile fields. Future engine adapters declare validated credential slots at runtime, and remembered values will be stored separately in macOS Keychain. See [Credential Storage](credentials.md).

Committed examples must use neutral hosts and routes and must never contain real credentials or private network details.
