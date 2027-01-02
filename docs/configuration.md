# Configuration

Profile persistence uses atomic, versioned JSON and a separate cleanup manifest. The app loads profiles under `~/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar/ProfileStore/`. The editor supports OpenConnect settings and AnyConnect client-certificate import. Zeo applies a VPN's routes that pass its checks, and its DNS once you [approved its names and servers](approve-names.md).

Automatic reconnect and connecting at login are set for each profile, but they are not part of the profile: they are kept on this Mac only, in `local-preferences.json` in the same folder. A menu bar letter you chose for a profile is kept in the same file, as `menuBarLabel`. Without that file both options are off for every profile, and every profile has its default letter. With a damaged file they are off too, and it is kept aside at the next change. A file with a newer schema version than the app knows is left untouched: the options count as off, and changing them or restoring profiles from a backup is refused until the app is updated. The same holds for the letters.

A letter read from the file is reduced to at most two uppercase letters or digits and 16 bytes, and one with nothing left counts as not set. If two profiles have the same letter in the file, the first one in the profile list keeps it and the other gets its default.

The file with all profiles can be up to 2 MiB. A save that would make it larger is refused, and nothing is written. Only very many profiles with long lists of routes and names get there.

Each profile contains:

- A stable, opaque UUID
- A normalized display name
- An `openConnect` or `openVPN` backend discriminator
- One to sixteen ordered, normalized endpoint candidates
- A versioned OpenConnect backend extension when configured
- A versioned network policy when the user leaves out reported routes, adds routes or names, sets DNS servers, or switches off the gateway's routes or names, otherwise null. Version 1 holds only `routes.exclude`: 1 to 64 different canonical prefixes. Version 2 has `routes.include` too, up to 64 prefixes that the user added. Version 3 has both route lists and `dns`: `extraDomains`, up to 32 names that the user added, and `servers`, up to 3 IPv4 addresses that are used in place of the gateway's DNS servers. Version 4 adds `routes.usePushed` and `dns.usePushedDomains`, at least one of them false: this VPN then asks for none of the routes, or answers none of the names, that its gateway reports. The app writes the oldest version that can hold the policy. A profile whose policy has a newer version than the app knows is kept as it is, and is neither connected nor changed. A version of the app from before that rule refuses the whole file, and never rewrites it

Each endpoint owns its host and port. DNS names use ASCII LDH syntax and normalize to lowercase without one trailing root dot. IPv6 literals normalize to their standard textual form. An IPv4 address is accepted only in its canonical dotted-decimal form (no leading zeros). A host name whose last label is all digits, or with any label starting with `0x`, is rejected: the system resolver reads numeric forms such as `2130706433`, `127.1` and `0x7f000001` as IPv4 addresses, and any `0x` label is refused to stay clear of hex forms, including names the resolver would not read as addresses. Schemes, paths, user information, embedded ports, zone identifiers, and bracketed IPv6 are rejected.

## OpenConnect settings

Choose AnyConnect compatible or GlobalProtect. GlobalProtect requires gateway
or portal entry mode; client certificates and authentication groups are
AnyConnect-only. A profile can hold an optional username, an optional
AnyConnect authentication group, and one to four unique full `pin-sha256:`
server public-key pins. Pins must contain the complete base64 SHA-256 digest;
prefixes and truncated values are refused. For a new profile with one server
and no portal mode, the editor can get the pin itself: leave it empty, and the
app looks at the server when you save, shows its certificate and pin, and asks
once whether to trust it. A key is never trusted without that approval. In
every other case obtain the pins through a trusted channel. A public CA
certificate does not override a wrong pin.

GlobalProtect sends the VPN's data through HTTPS only, not through ESP. A
broken connection then reconnects more reliably, but it can be slower; that
was not measured. There is no setting for it.

Endpoints are ordered candidates. The engine tries the next candidate only
after a transport failure before a certificate decision; pin rejection,
authentication rejection and unsupported forms are terminal for that attempt.
For portal mode, list every gateway the portal may return as a server.
The editor's General tab sets the order; the first server is tried first.
A returned gateway whose host is absent is refused with `invalidAuthResult`.

AnyConnect profiles can refer to an imported encrypted client identity by
opaque ID. Certificate bytes and passphrases are not stored in profile JSON.
See [Credential storage](credentials.md). Changing or removing the selected
certificate requires an idle profile with no outstanding lease or cleanup.

The routes, DNS servers and domains that a gateway sends are checked first. The
helper sets host addresses (/32 IPv4 and /128 IPv6) and the MTU, installs the
routes that its checks allow, and applies the VPN's DNS settings once you have
[approved them](approve-names.md). The helper reports how many routes and names are in use, not
which ones, so the lists on the profile's page show what was asked for and what
was left out. See [Usage](usage.md#profiles). SAML/browser login,
HIP/CSD, other OpenConnect protocols and arbitrary engine directives are
unsupported. Only a test build with the OpenVPN engine has an adapter for
OpenVPN; its profiles come from a file. See [OpenVPN](openvpn.md).

Credentials are not profile fields. The OpenConnect adapter declares login-password and, for a certificate profile, certificate-passphrase slots. The Connect prompt offers opt-in remembering in macOS Keychain. See [Credential Storage](credentials.md).

Committed examples must use neutral hosts and routes and must never contain real credentials or private network details.
