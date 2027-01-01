# PRD #125: OpenVPN Engine

- **Issue:** [#125](https://github.com/vtmocanu/zeo-vpn-bar/issues/125)
- **Priority:** High
- **Status:** Ready. The user accepted the three recommendations in "Decisions for the user" on 2026-12-30.
- **Depends on:** PRD #1 (profiles, credentials, helper), PRD #3 (runner and engine pattern) and PRD #4 (routes and DNS from an engine's report). What this PRD needs from them is on `main`.
- **Related:** PRD #5 (all traffic through one VPN) stays separate.

## Problem

Zeo connects only to OpenConnect servers. A VPN that comes as an `.ovpn` file still needs another app, which changes routes and DNS in its own way beside Zeo.

## Outcome

The user imports an `.ovpn` file, signs in if the server asks for it, and connects and disconnects beside other VPNs. Routes and DNS go through the same helper code as today.

Acceptance examples:

1. A file with an embedded certificate and key and no user name. Import shows the server, the certificate and what Zeo changed or left out. After Connect the profile's routes are there, its names resolve, and an OpenConnect profile stays connected. After Disconnect nothing of it is left.
2. A server that wants a user name, a password and a one-time code. Zeo asks, the password can be remembered, the code never is.
3. A file with an `up` script. Import refuses it, names the option and its line, and saves nothing.
4. An old file with `ns-cert-type server`, `cipher AES-128-CBC` and `comp-lzo`. Import says in plain words which two of these are weak, and the user can go on.

## Out of scope

- **All traffic through the VPN.** A server that sends `redirect-gateway` gets only its own narrower routes, and Zeo says so. PRD #5 adds the rest.
- Sign-in in a browser, a push that the server announces with `AUTH_PENDING`, smart cards, and codes that the server asks for inside a running session.
- Servers that can be reached only over IPv6. See "One address for each start".
- Bridged networks (`dev tap`), static-key mode, `fragment`, and connecting through an HTTP or SOCKS proxy.
- Export of a profile back to an `.ovpn` file, and import from the command line.
- Data channel offload. macOS has none that this library uses.

## Decisions fixed by this PRD

| Decision | Choice | Why, and what was rejected |
|---|---|---|
| Engine | The OpenVPN 3 Core library, release 3.11.9, inside a runner program of our own | It hands addresses, routes and DNS to its host through `TunBuilderBase` and takes a finished tunnel descriptor back, which is exactly how the helper works. The classic `openvpn` program 2.x opens its own `utun`, for which macOS needs root, and takes a descriptor from outside only on Android |
| License | The library's MPL-2.0 option | It is offered as "AGPL-3.0-only or MPL-2.0". MPL-2.0 covers its own files only, so Zeo stays MIT. Classic 2.x is GPL-2.0 only |
| TLS library | OpenSSL 3.5 (long-term support, Apache-2.0), linked statically into this runner only | It is the library's default. The OpenConnect runner keeps GnuTLS |
| Build | A script like `Scripts/build-openconnect.sh`: pinned archives and SHA-256, universal, no Homebrew copy | Same rules as PRD #3 |
| Process | One runner per connection, started by the helper under its own unprivileged user ID, with the helper's `utun` | OpenVPN signs in and carries traffic in one session, so the two-runner split of OpenConnect does not fit |
| Who reads the file | The app, as the user. It turns the file into typed settings. The runner writes a fresh configuration from those settings | No text of the file reaches the helper or the library. The helper parses no configuration |
| Options | A list of allowed options. Everything else is refused | See "Allowed options" |
| Secrets | Keychain at rest. In transit only a private channel from the app to the runner. The helper passes the channel's end on and never reads from it | Password, one-time code, private key and TLS key never enter the helper, so the promise of PRD #3 holds here, too. Rejected: secrets inside the helper's messages. Never in arguments, environment, files or logs. The library's management interface is not used |
| Routes and DNS | Only the helper sets them, from the runner's report | The library must be built with `USE_TUN_BUILDER`. Its normal macOS build takes its own tunnel code, which runs `route` and changes DNS itself |
| Until it works | All code behind a build switch, `ZEOVPN_OPENVPN`, off by default | Every milestone can be merged alone. Without the switch "OpenVPN file" stays "Not available yet" |

### License duties

The app and the public repository need:

- The MPL-2.0 text, the library's copyright notices, and a line that says where to get the exact source, including our patches if there are any.
- The licenses of OpenSSL (Apache-2.0), Asio (BSL-1.0), LZ4 (BSD-2-Clause) and the small third-party parts inside the library and inside OpenSSL. The library's `getopt` and its code from Apple's network sample are not compiled into the runner.
- An entry for each part in `ThirdParty/openvpn/LICENSES.md`, and for each pinned archive in the software bill of materials. The first build that contains the runner also puts that file, `licenses/` and `notices/` into the app, and `Scripts/verify-app-bundle.sh` then demands them, as it does for the other runner.
- "OpenVPN" is a trademark. Zeo uses it only to name the protocol and the file type, and says that it is not affiliated.

By reading, these licenses fit an app under MIT that is given to other people: none of them asks that Zeo's own code gets another license, and each part keeps its own. Apache-2.0 and GPL-2.0-only code cannot be combined in one program without an exception. No GPL code is in this runner, and the OpenConnect runner is a separate program without OpenSSL. A lawyer has not read this. PRD #3 has the same open point for its LGPL parts.

Questions for the user, before the first release that contains the runner:

1. **The library's source.** The duty is fixed: MPL-2.0 (section 3.2) asks that the exact source of the library's files is available, with our changes if there are any, and that the app tells people how to get it. How is open. While we change nothing, a link to exactly this version can be enough as long as it works. Does every Zeo release also carry a copy of the pinned archive? Recommended: yes, because the link can stop working and the duty stays with Zeo.
2. **A lawyer.** Does one read the license lists of both runners before that release? Recommended: yes.

## Decisions for the user

The user accepted all three recommendations on 2026-12-30.

1. **Old profiles.** Recommended: accept weak but working options with a warning that names them, and refuse broken ones. See the table "Old options".
2. **Server check.** A file that does not say how to tell a server's certificate from a client's allows any holder of a client certificate to play the server. Recommended: Zeo then demands a server certificate. A server whose certificate is not marked as one cannot be used until its administrator fixes it.
3. **All traffic.** Many OpenVPN servers send `redirect-gateway`. Recommended: connect with the server's own routes and show "This server wants to carry all your traffic. Zeo does not do that yet." If the server sends no other route, the VPN is connected and carries nothing but its own network, and the message says that the server sends no other route that Zeo can use. Changed on 2027-01-01: when the server offers only IPv4 or only IPv6, the message says "all your IPv4 traffic" or "all your IPv6 traffic", because the Mac can have the other kind beside the VPN.

## Allowed options

An option is matched by its exact name and number of arguments. An unknown one refuses the whole file. A refusal shows the line, and the name only if it is a known option of the format: in a wrong file, any word could be a part of a key or a password. It never shows a value. A certificate or key outside its block ends the reading at once. The values are limited, too: `none` is refused for `cipher` and `auth`, and `auth` must be SHA1 or better. `peer-fingerprint` replaces the check of the authority in the library, so a file has either `peer-fingerprint` or `ca`, and one with both is refused. `auth-nocache` keeps its meaning: password and code are not kept for a renewal of the keys.

| Group | Options | What Zeo does |
|---|---|---|
| Used | `client`, `tls-client`, `pull`, `dev tun`, `proto` (udp, tcp, also with 4), `remote`, `port`, `<connection>` (only with the options of this group), `remote-random`, `cipher`, `data-ciphers`, `data-ciphers-fallback`, `ncp-ciphers`, `auth`, `tun-mtu`, `mssfix`, `reneg-sec`, `ping`, `ping-restart`, `keepalive`, `tls-version-min`, `key-direction`, `remote-cert-tls server`, `remote-cert-eku`, `verify-x509-name`, `peer-fingerprint`, `static-challenge`, `route`, `route-ipv6`, `dhcp-option DNS`, `DOMAIN` and `DOMAIN-SEARCH`, `auth-nocache` | Becomes a typed setting with its own limits. The library ignores `keepalive` and the cipher lists in a file: Zeo turns `keepalive` into `ping` and `ping-restart`, and reads the lists only to see whether AES-CBC is needed. A list does not choose among the newer ciphers (AES-GCM, ChaCha20-Poly1305): the library offers all of them, each is strong, and the server picks one |
| Certificates and keys | `ca`, `cert`, `key`, `pkcs12`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`, embedded or as a file name | Embedded: read. A file name: Zeo asks the user to choose that file and never opens a path by itself |
| Sign-in | `auth-user-pass` | Zeo asks. A file named there is not opened, and an embedded user name and password are not taken over |
| Old | `ns-cert-type server`, `comp-lzo`, `compress` | See below |
| Without effect here | `nobind`, `persist-key`, `persist-tun`, `resolv-retry`, `verb`, `mute`, `disable-dco`, `explicit-exit-notify`, `user`, `group`, `connect-retry`, `connect-timeout`, `replay-window`, `float` | Left out. Import lists them under "Not needed" |
| Shown, not applied | `redirect-gateway`, `block-outside-dns`, `register-dns` | Import says that Zeo does not do it |
| Always refused | `up`, `down`, `route-up`, `route-pre-down`, `ipchange`, `tls-verify`, `auth-user-pass-verify`, `client-connect`, `learn-address`, `script-security`, `plugin`, `setenv`, `config`, `cd`, `chroot`, `daemon`, `log`, `log-append`, `status`, `writepid`, `management` and its variants, `dev-node`, `engine`, `providers`, `iproute`, `http-proxy`, `socks-proxy`, `secret`, `dev tap`, `fragment`, `proto` with 6, and everything not in this table | The file is refused |

### What the server may push

The library applies a pushed cipher, `auth` and compression before Zeo sees the routes and DNS. So the limits have to be inside the runner, not in Zeo's network report:

- **Cipher and `auth`:** the newer ciphers and SHA1 or better, for every profile. AES-CBC is possible only if the file needed it and the user accepted the warning. Anything else ends the attempt with "no common cipher".
- **Compression:** if the file does not have it, the runner's own push filter refuses it, except for the empty frame type `stub-v2`. The older empty types (`comp-lzo no`, `compress stub`) also need the user's yes: the library accepts them only in the mode that can unpack as well. The attempt ends with "This server wants to use compression", and the user can allow it for this profile.
- **Routes, DNS, addresses, MTU:** as data to the helper, by the rules of PRD #4.
- **Everything else** is ignored or ends the attempt. A pushed option cannot start a program, because the library has no script or plugin support.

After the connection the runner reports the cipher, `auth` and compression in use, and refuses to go on if they are outside these limits.

`setenv opt NAME` means "use this if you know it": Zeo treats NAME like any other option, except that an unknown one is listed with its line and left out instead of refused. A stricter check that Zeo does not have, such as `crl-verify` or `tls-cipher`, is refused there as well: the author wanted it, and Zeo would connect without it. It is never a way around the last row.

### Old options

Checked in the sources of OpenVPN 2.7 and of the library's release 3.11.9:

| Option | OpenVPN 2.7 | Library 3.11.9 | Zeo |
|---|---|---|---|
| `ns-cert-type server` | Deprecated, still works with OpenSSL | Works with OpenSSL: it asks whether the certificate may be used as a TLS server | Kept as it is, no warning. It does the job of point 2. It is not turned into `remote-cert-tls server`, because an old certificate may carry only the old mark |
| `cipher AES-128-CBC` (also 192 and 256) without negotiation | The defaults no longer connect to servers of version 2.3 or older. `--data-ciphers` or `--compat-mode` allows it | Refused unless the host sets `enableNonPreferredDCAlgorithms` | Allowed for this profile only, with a warning. AES-CBC with HMAC is old, not broken. A server that can negotiate still picks a modern cipher, if its own list prefers one |
| `comp-lzo`, `compress lzo`, `compress lz4` | Never compresses what it sends, still unpacks what it receives | The same with the mode `asym`. Its own LZO unpacking is part of the library, so no GPL library is needed | Allowed with a warning, `asym` only. What the server compresses can still leak something about the content. |
| `BF-CBC`, `DES`, or no `cipher` line with a server that needs `BF-CBC` | Off by default | Refused unless `enableLegacyAlgorithms` is set | Refused, with "Ask the administrator for a modern cipher". `enableLegacyAlgorithms` is never set. When neither the file nor the server names a cipher, the connection ends with the same message before it is up. When the file names a newer cipher and an old server that names none uses another one, Zeo cannot see that: it shows the VPN as connected, and nothing comes through. If the server sets a time for silence, the library also connects again each time it is over (by reading, not tried) |
| TLS 1.0 and 1.1, certificates signed with MD5 | Off by default | Can be allowed by the host | Refused. The error says that the server is too old |

The warning is one sentence at import and one line on the profile's page: "This server uses old settings: AES-CBC without negotiation, compression. Ask its administrator to update it." When the file allows only AES-CBC but names no AES-CBC cipher for a server that does not negotiate, it says just "AES-CBC".

## Modules and seams

- **`OpenVPNProfileImporter` (app, pure).** Bytes in, typed result out: settings, secrets, a list of notes, or the first refusals with their lines. It opens no path and starts nothing.
  - Bounds, checked before parsing: file 64 KiB, 2,000 lines, 1,024 bytes a line outside embedded blocks, 16 servers, 64 routes, 8 certificates in the authority, 32 KiB for all certificates and keys together. Over a bound the file is refused.
  - Certificates and keys are parsed for their type only and written out again. Text around them is dropped. A certificate and key that do not belong together are refused.
- **`OpenVPNSettings` (VPNCore) in a file of its own.** The typed, public part: servers with their transport, the authority and client certificate, cipher settings and server check. No free text that is passed on. The notes about what is not needed or not applied are shown at the import and not stored.
  - It is not stored in the shared profile file. One extension there that an older Zeo does not know makes the whole file unreadable for it, and all profiles would go into recovery (`ProfilesCodec.mapEnvelope`). The shared file gets only what every version already accepts: the profile with `backend: openVPN` and an empty extension. The settings lie beside it in one file per profile, named by the profile's ID, with today's rules for private files and atomic writes.
  - An older Zeo, or one built without the switch, then shows the profile as "OpenVPN engine not installed", and every other profile works. It can rename and delete it.
  - **Who owns the servers.** The settings file does. The servers in the shared file are a copy for older versions and for lists: each host and port once, in order, because that file refuses duplicates and knows no transport. The copy is derived from the settings file, so Zeo can compare the two at any time. If an older version changed the servers, the two differ: the profile is then incomplete, and the user chooses "Use Imported Servers" or "Import New File…". A new name alone changes nothing.
  - **What belongs together.** Each import has a random ID, which is in the settings file and in the Keychain item. The two are used only if it is the same. Otherwise, or if one is missing or damaged, this one profile is incomplete, with "Import New File…".
  - **Import** writes and reads back the settings file and the Keychain item first, and publishes the profile last. After a break in between, or a failed save, no profile points to them, and they are removed as leftovers.
  - **A new import for an existing profile.** There is always one settings file, and the import ID in it names the active import. Zeo writes the new key under the new ID, reads it back, and then replaces the settings file in one step. That replacement is the switch. If it reports a failure, Zeo reads the file again and goes by the ID that is there. Only then the key of the other ID is removed. The copy of the servers in the shared file is written last. If Zeo stops before that and the servers have changed, the new import is active and its key stays, but the two copies differ: Connect is blocked, and the user sees the choice above. "Use Imported Servers" writes the copy again and completes the profile.
  - **An abandoned import** is a key whose ID is not the one in the settings file of its profile. It is removed at the next start, if that settings file was read without a fault and no import is running.
  - **Delete** removes the profile, its settings file and its keys. The list of clean-up steps gets no new kind, because an older version would not understand it. The step that exists removes all Keychain items of a profile, so the new kind of item uses the same key scheme, and an older version deletes it, too.
  - **Leftovers** of an older version's delete or of a broken import are removed at a start only if the profile's ID is neither in the profile file nor in its backup, both files were read without a fault, and no clean-up is open.
  - **After a restore** of the profile file from its backup, a deleted profile can come back without its keys. It is then incomplete, as above. Keys are never kept for a possible restore. If the profile exists and was imported again since that backup, the restore does not touch it: the latest import stays in use, because the shared file only holds a copy of the servers. If those differ, the choice above appears.
- **Secrets.** The private key and the TLS key go straight into the Keychain at import, as one new kind of item bound to the profile. The user name is part of the settings. Password and key passphrase use today's Remember choices. One-time codes and session tokens live in memory only. The imported file is not copied. Import ends with: "Zeo has stored the key in your Keychain. The file still contains it; delete the file if you do not need it." Zeo does not delete it.
- **`OpenVPNRunner` (new program).** It links the library through a small C interface. It gets a private socket and the tunnel descriptor, has an empty environment, and runs under an engine user ID.
  - It builds the configuration from the typed settings with one function per option, so a value cannot add a line.
  - Its `TunBuilderBase` collects addresses, routes, exclusions, DNS and MTU into today's `EngineNetworkMetadata`, with the same limits. It returns a copy of the helper's descriptor and changes nothing on the Mac.
  - A pushed default route is reported and not applied. Proxy settings, WINS, DNS over TLS or HTTPS and DNS servers on another port are left out and counted.
  - The library copies the password into ordinary C++ strings. Zeo wipes its own buffers; it cannot promise that for the library's. The runner disables core dumps and ends with the connection.
- **The private channel.** The app makes a pair of connected sockets, keeps one end, and sends the other with the start (see "Helper protocol"). The connection to the helper (`NSXPCConnection`) can carry an open descriptor as a `FileHandle`, so this is one new method beside today's `perform`. In the launch of a runner the descriptor gets a field and a number of its own. Number 5 stays with the certificate file of OpenConnect and its checks.
  - The new method goes through the same request, ownership and admission checks as every engine operation.
  - The helper makes one copy of its own that no other program inherits, and closes the received `FileHandle` at once, so the channel does not stay open for as long as the message lives. It checks the copy: exactly one connected Unix stream socket, not a listening or unconnected one. It gives the copy to the runner that it has staged and verified, and closes it.
  - Copying, checking and closing never happen under a lock of the router, the coordinator or the network section. A caller may send a file on a dead network drive, and there even these calls can wait. For the same reason they do not run in the method that the connection calls, but on one worker of their own with a time limit of 2 seconds. While it is busy, another OpenVPN start is refused as busy. Status, stop and every other request of the same connection go on.
  - Until then the start is pending. The time limit, a stop for this attempt or the end of the connection cancels it. Cancelling and admitting exclude each other under the lock of the router. The worker owns the copy until the admission, then the engine; a time limit never closes it from outside.
  - The helper never reads from it, writes to it or waits for it. A source check forbids any other use of that value.
  - **When the app may send.** Two things must have arrived: the helper's answer, and the runner's greeting on the channel. The answer comes at once and holds a random number for this start. The helper gives the number to the runner only after it has verified, started and journaled it, so a greeting with this number, the lease and the attempt proves all of that. A greeting on its own proves only that somebody holds the other end.
  - The helper never waits for a state that needs the secrets, so neither side waits for the other.
  - The app then sends one start message with the settings, the certificates and the secrets, and nothing before the greeting matches. The greeting has a fixed length: version, lease, attempt and the number. The start has a fixed header with its version and the lengths of three parts, then the parts: the settings and certificates, the client key and the control key. The lengths are checked against fixed limits before anything is read, and the buffers with keys are wiped. The runner accepts one start, and only if all of it is there in time.
  - The start names exactly one server. The runner refuses it when its host, port or transport is not the one that the helper gave, or when its settings give another trust digest.
  - **Who closes what.** The app closes its copy of the runner's end when the helper has answered or the connection is lost. The helper closes its copy on every path: after the start, a refusal, a stop during the start, a failed launch and a lost connection. The runner inherits only its own end. So each side sees the end of the channel as soon as the other is gone.
  - **When it goes wrong.** A lost answer, a cancel before the secrets were sent, a runner that never greets, and a message cut in the middle all end in the same way: the channel is closed and exactly this attempt is torn down, within a time limit.
  - What this does and does not protect: the secrets never lie in the memory, messages or logs of a program that runs as root. A helper that was itself taken over could still read them, because root can read any process. The app therefore keeps checking the helper's signature, as today.
  - Whether a socket sent this way works between the real app and the real helper is proven in two steps: between two ordinary programs by the trial at the start of M1, before anything is built on it, and with the signed app and the root helper in M3. If it does not, the work stops and the question of secrets through the helper goes to the user.
- **Helper protocol, a new version.** The start of an OpenVPN runner is an operation of its own, with its own fixed keys: server address, port, transport, the name of the server as configured, the trust digest, all servers of the profile, and the user's left-out and added routes, names and DNS servers, with no secret and no certificate. The helper does not look the name up. Status and stop are shared with OpenConnect.
  - The version is a flavour of the base number, base + 0x80. A build with the switch offers both, any other only the base. The highest common one is used.
  - **The trust digest** (`OpenVPNTrustDigest`) stands for the check of the server: authority, mark and name, or the fingerprints. The runner gets it and the name from the helper and refuses settings from the app that differ. The approval of the VPN's DNS is bound to both, as it is bound to the pin with OpenConnect. It is not a pin: an authority can stand for more than one key. OpenVPN's DNS is not published before the user approves it, in the app only: the administrator's command knows only pins. The start also carries all servers of the profile with this digest, so that one yes holds for each of them. A yes for a pin never covers a digest, nor the other way round, and a new file with another digest ends the yes at its next start.
  - The new method accepts only this operation, and today's method refuses it. Both go through the same router, checks and limits.
  - **A helper without the method is never asked.** A helper offers the new version only if its build contains the method, so an older helper and one built with the switch off look the same to the app. The app decides from the negotiated version and then does not call the method at all. A method that the helper does not know ends the whole connection on the helper's side (seen in the trial of M1), and that stops every VPN that was started over it. The app says that the helper must be updated.
- **One address for each start.** The helper gives address, port and transport to the runner on its own control channel, and they are the only ones that the runner uses, also when it reconnects. The helper also gives the server's name as configured. It serves only for comparing it with the app's start message. The runner has no list of servers, looks up no names and does not follow a server to another address: `float` has no effect. Another address always needs a new start.
  - The helper compares the gateway in the runner's report with the one of the start, as today, also after a reconnect. The protection of the route goes by address alone; transport and port do not matter.
  - This is a promise of our own runner, not a barrier. A runner that was taken over could connect elsewhere, as with OpenConnect today.
  - **IPv4 addresses of servers only, for now.** The helper protects an IPv6 gateway at the start with the same code as IPv4, but that has been tested only without a real network. When the Mac changes its network, a protection route for IPv6 is not moved to the new router (`NetworkOwnership`, `Repoint.executable`). So Zeo uses only the IPv4 addresses of a server's name, and a file with an IPv6 address or with `udp6` or `tcp6` is refused with that reason. IPv6 inside the tunnel is not affected.
- **Nobody is waited for while a runner runs.** Zeo asks for user name, password, key passphrase and an announced code before the start. A question from the server ends the attempt, so the runner, its user ID, the interface and the protection route are gone while the user looks for a code. The helper has its own time limit, not only the app: 60 seconds from the registration of the attempt to "connected", so it also covers staging the runner and the check of the gateway. So no state "waiting for a person" is needed, and other VPNs can connect and disconnect meanwhile.
- **Two runner programs.** The helper has a fixed list of two kinds. The app cannot name a program or a path. Each kind has its own source, staging folder, generations and code identity. These places know only one runner today and need the kind:
  - `BundledRunnerLocation` and `EngineEnvironment.production`: a source and a stager for each kind.
  - `RunnerStager`: the current generation and the names of its files.
  - `RunnerVerifier.installed()`: one identity for each kind.
  - `POSIXEngineProcesses.launchTunnel`: the program's name and mode.
  - `EngineSupervisor.signalJournaledProcess`: after a crash of the helper it stops only a process from a known staging folder. It must ask both, or an OpenVPN runner would be left running.
  - `removeUnreferencedGenerations` and the start of the helper: clean both folders.
  - `EngineStartHandoff.makeTunnelStart` builds a command with a cookie, so OpenVPN gets a hand-over of its own, without secrets.
- **Name lookup.** The app looks up the server's name before the start, as for a protected gateway today, and tries one address per start. A server that does not answer leads to the next one: first the first address of each `remote`, in the file's order or shuffled, then their further addresses.
  - The runner ends after 10 seconds without any answer. A server that answers has 30 seconds, and the whole connect stays within the app's 60 seconds, so about five silent servers are tried in one connect. A name has 10 seconds to be found when there are other servers, and 30 when there is only one.
  - The lookup is the one that the app's own checks use. It ends with its time or with a stop, so a name that gets no answer leaves nothing behind. Addresses that came before the time was up are used. When no server was tried and some name got no answer, the app says "The name of the server could not be looked up in time."; a name that does not exist still counts as one without an address. Once a server was tried, its end stays the reason. Not proven: what this lookup says on a Mac without any network. If it says nothing, the user hears only after the limit that there is no connection.
  - Zeo goes on only when the runner says that nothing at all came back in its run, and the helper has proven that nothing of it is left. Then no server has got the password or the code, and the next one gets the same. After any other end, such as a rejected sign-in or a wrong certificate, no other server is tried. An answer to a server's question goes to no other server.
- **One-time codes.** `static-challenge`: the prompt has a field for the code before the connection starts. A challenge that the server sends after the password (`CRV1`) ends the attempt with a typed answer. The runner leaves the question for the app in the private channel, where the helper does not read, and ends. Zeo shows it, and a second runner sends the answer once, to the same address and without the password.
  - The answer holds the question, the server's opaque state and the user name that the server gave. The state is a secret in memory with a size limit; the question is untrusted text and is cleaned and shortened like gateway text.
  - It is valid once, only for the same address, port, transport and settings, and only until the prompt closes. The new start goes to exactly the address that asked, without a new name lookup and without the next server of the list, because only that server may know the state. If it does not answer any more, the sign-in begins again from the start.
  - Zeo asks only after the helper has proven that nothing of the first runner is left: process, interface, routes, DNS and record. The status says so in a field of its own, on sessions with OpenVPN only, because a line of the runner could not be told from the helper's. Without that proof the attempt fails.
  - The second runner has the same lease but an attempt ID of its own. The helper keeps what it knows about an engine by that ID, so nothing of the first, nor a late stop, counts for the second.
  - The new start sends the state and the response, not the password and not an earlier code. A failure of any kind drops both, and the next attempt begins with a fresh sign-in.
  - A stop closes the channel, which ends the reading of a question, and waits until what was read is dropped and wiped. It waits at most 5 seconds. If the reading has not ended by then, the stop returns, and the question is dropped when it comes.
- **Keeping the connection.** The library reconnects by itself, within the limits that the OpenConnect runner has. A reconnect never sends an earlier one-time code or challenge response. After a code, only a session token of the server may follow, also when the keys are renewed; otherwise the run ends and says that a new sign-in is needed. A password without a code is sent again at a reconnect, unless the file has `auth-nocache`. If it comes back with another address, the attempt ends and starts again. If the server wants a new code, the attempt ends and Zeo asks.
- **Failures** are fixed codes with one plain sentence each (the helper keeps the exit codes that all runners share, and the runner adds one fixed diagnostic line that the app reads back as a type; the line refines the code and never replaces it): server not reachable, server certificate not accepted, sign-in rejected, client certificate rejected or expired, no common cipher, server too old, invalid network settings. The library's log lines pass today's redaction before they are shown.

## Testing decisions

- **Importer:** a table with one test per allowed option, one per refused option, every bound, mixed line ends, wrong nesting, control characters, and generated random files. All certificates are made by the tests.
- **A fixture server on this Mac, without root.** Client and server run in the test over the loopback address. Two candidates, decided in M1 by a trial:
  1. the server half of the same library, in a test-only program;
  2. classic OpenVPN 2.x with `--dev null`, built from pinned source for tests only and never shipped, because it is GPL.
- **The old server:** the fixture can play a server without cipher negotiation, with `AES-128-CBC`, LZO and a certificate that has only the old server mark. A server that uses the same library on both sides would hide faults that both share, so the old server should be candidate 2.
- **The tunnel without root:** in unprivileged tests the runner gets one end of a socket pair instead of a `utun`, and the test sends and reads packets there.
- **Root lane, added to the existing one:** `openvpn-connect`, `openvpn-beside-openconnect`, `openvpn-crash`, `openvpn-old-server`. Each compares routes, DNS, interfaces and processes with the state before.
- **Checks on the program itself:** no `route`, `networksetup` or `scutil` text in the runner, no script or plugin code path, the symbols of the library's macOS tunnel code absent, and the software bill of materials scanned like the other one.

### What only a real server can show

- That a server of unknown age and settings accepts this library, above all one that is configured for an old client.
- Real packet sizes, loss, and a change of network under UDP.
- The exact text and order of a real one-time-code sign-in.

One live test with the user's own connection, called "Profile C", comes last. Nothing from it enters the repository, an issue or a log.

### What the tests do not show

- No sanitizer run covers the prebuilt OpenVPN library.
- Over TCP the server may notice the end of a connection late.
- That the library changes nothing inside before it says RECONNECTING. One test with the runner and the test server sees that after a restart of the server the next event is RECONNECTING. Everything else is by reading the source.
- One gap in the check that a start reaches the helper that was asked before: the helper can end after the comparison and before the system tells the app. A start could then reach another helper. The VPNs of the old one are ending at that moment; a runner can live a little longer, until it notices or the next helper cleans up.

## Milestones

Every milestone is safe to merge alone, with the switch off.

### M1: The runner reaches a server

**Blocked by:** none

- [x] First of all, a small trial, because it decides the design. It ran on 2026-12-30 without root, without the installed app and without its helper: a test program with an XPC service inside its own bundle, connected with `NSXPCConnection`, and a child program that gets only the socket.
  - It answers: does a connected socket arrive as a `FileHandle`; are a file, a pipe, a network socket, a listening socket, an unconnected socket and no descriptor refused; when does each side see the end of the channel; does a copy stay open in the service; what does an unknown method do to the connection.
  - Nothing is registered: no login item, no background item, no launch agent. macOS starts such a service for its program only and ends it with it. The trial code is not merged.
  - Result: a connected socket arrives and carries data both ways, the child has no other descriptor, each side sees the end of the other, and the service keeps no copy. Every wrong kind is refused.
  - Result: after a method that the service does not know, the service sees that connection end. A second connection beside it stays.
  - Found on the way: macOS does not answer `SO_ACCEPTCONN` for these sockets. `getpeername` refuses both a listening and an unconnected one.
  - It does not show the signed app with the root helper. M3 does.
- [ ] The library, OpenSSL, Asio and LZ4 are pinned, their signatures checked once, and built by script for both processor types with macOS 15 as the oldest version (macOS 14 until 2026-12-31). It is recorded which of the library's Asio patches are needed. Done: pins, both processor types, and the patches: none is needed to build and to pass the tests. The one for NAT64 addresses is left out, so such networks are untested. Open: only the library and OpenSSL are checked by signature, Asio and LZ4 by published sums.
- [ ] The descriptor from outside works in the form that a real `utun` needs, with its four-byte header before each packet. The finished program contains neither the library's macOS tunnel class nor its `route` and DNS commands; a check on the program proves it. Done for the library: the descriptor carries packets with that header, and the build script checks a program that it links with the library. Open: the same check on the finished runner, which M3 makes.
- [x] The runner connects to the fixture server with a certificate, carries packets both ways over a socket pair, and reports addresses, routes, DNS and MTU as typed data.
- [x] The old server works with exactly the settings of "Old options", and `BF-CBC` is refused.
- [x] A server that pushes a cipher, `auth` or compression outside the profile's limits is refused.
- [x] A wrong server certificate, a client certificate used as a server, and a wrong TLS key each end with a fixed code. A server drops packets with a wrong TLS key and never answers, so that case shares the code "no answer" with a silent server, and the text for the user names both causes.
- [ ] The pull request that brings in the library also brings every notice that must ship with it, and lists them.
- [ ] License files, bill of materials and dependency scan include the new parts. The app bundle does not contain the runner while the switch is off.

### M2: Import an `.ovpn` file

**Blocked by:** none

- [x] "OpenVPN file" in the first-run window and "New VPN" opens a file dialog, then a window with the servers, the certificate, the networks and names of the file, the warnings, what is not needed and what is not applied.
- [x] Save stores the settings, and the keys only in the Keychain. Deleting the profile deletes them. A failed save leaves neither.
- [x] A refused file saves nothing and names each option with its line.
- [ ] The profile's page and the editor show the server, the user name, the certificate's expiry and the old-settings line. Connect says that the engine is not included yet.
- [ ] The last version without this PRD, and a build without the switch, open a profile file with an OpenVPN profile: all profiles are there, it can be renamed and deleted, and nothing goes into recovery. This is tested before the app can write such a profile. A delete there also removes the keys, and the new version later removes the settings file. Done with the stores of the last version: all profiles listed, one renamed, one deleted with its keys. Open: a build without the switch.
- [x] Tested with an older version in between: changed servers, a new name, a delete. Tested with a restore: a deleted profile that comes back, a profile that is newer than the backup, and a profile imported again since the backup with another certificate but the same servers (the latest import stays in use).
- [x] An import that is stopped after each of its writes, and a save that fails after the profile was published, leave either a complete profile or nothing that stays. The same for a new import of an existing profile: afterwards exactly one import is active, the old or the new one, and the other key is gone, also if the switch reports a failure but took place. If the new import has other servers and Zeo stops between the settings file and the shared file, the new key is still there, Connect is blocked, and "Use Imported Servers" makes the profile work without another import.
- [x] The same host and port with UDP and TCP in one file works.
- [x] `pkcs12`: the user chooses the file and enters its passphrase. A process of its own opens it and returns its certificates and its key over a private socket; the import then reads them like any other part. Without `ca` in the OpenVPN file, the other certificates in the PKCS#12 file are the authority, as in OpenVPN, and the review names them as a warning. With `ca`, an intermediate certificate that `ca` does not have refuses the file, because the runner cannot send it yet. A PKCS#12 file inside the OpenVPN file is refused. Measured on 2026-12-31 with test keys: macOS hands out the private key of an identity that is only in memory, for RSA and for elliptic curves, so the import can store the key like any other.
- [ ] A build without the switch offers neither import nor Connect.

### M3: Connect with a certificate

**Blocked by:** M1, M2

- [ ] The socket from the signed app reaches the runner through the real helper, at the first normal installation of a build that has this code. Until then the switch stays off.
- [ ] With another VPN connected, once with an older helper and once with a current one built with the switch off: choosing OpenVPN shows that this helper cannot do it, and the other VPN stays connected.
- [ ] While the check of a descriptor hangs, status and stop of another VPN over the same connection still answer, and the hanging start ends at its time limit.
- [ ] The helper has as many open descriptors after each of these as before: a refusal, a stop during the start, a failed launch, a lost connection, a normal end. A wrong descriptor is refused as in the trial.
- [ ] A helper that crashed stops a left-over runner of either kind at its next start and cleans both folders.
- [ ] The helper itself ends an attempt that is not connected 60 seconds after its registration. A late "connected" does not revive it.
- [ ] After "connected" the helper ends an attempt whose interface is gone, also one without routes.
- [ ] Settings with another server name or another check of the server than the helper named are refused, also when two servers share an authority.
- [ ] Two starts at once with swapped greetings, and an old greeting after a cancel, get no secret.
- [ ] A lost answer, a cancel before the secrets, a silent runner and a cut message leave no process, no open channel and no route. When the app or the runner ends, the other side notices at once.
- [ ] The runner connects only to the address of its start, also after a reconnect and with a server that answers from another address.
- [ ] The largest possible start message, with all certificates, keys, settings and secrets in their encoded form, fits the channel's limit, and one byte more is refused.
- [ ] Connect and disconnect work through the helper with the runner under its own user ID, routes and DNS by the existing code, also with an OpenConnect profile connected.
- [ ] Left-out routes, the overlap card, checks, status and the command line's `status`, `connect` and `disconnect` work as for OpenConnect.
- [ ] Quit, a crash of the app, the runner or the helper, and a stop during the start leave no route, resolver, interface or process.
- [ ] A server that wants all traffic connects with its other routes and shows the message.
- [ ] An OpenVPN profile without the settings of its import offers no Connect and takes no lease.
- [ ] When a route of the server could not be read, the app says "A route of the server could not be read" where the user sees it without opening the details. It does not say which way the traffic goes: for an included range it stays outside the VPN, for an excluded one it goes into it, if a route that the user added covers it. An excluded range that could not be read ends the connection when the server also sent a route of the same kind (IPv4 or IPv6) that is applied: see "Routes that cannot be read". OpenVPN is not switched on before this is there.

### M4: Password and one-time code

**Blocked by:** M3

- [ ] User name and password, with the Remember choices of today; an encrypted private key asks for its passphrase.
- [ ] A code that the file announces and a code that the server asks for after the password.
- [ ] While Zeo asks for a password or a code, no runner, interface or route of this VPN exists, and another VPN connects and disconnects.
- [ ] The answer to a server's question goes to the address that asked, also when the name now has another address and the file has more servers. If that server is gone, Zeo starts the sign-in again.
- [ ] The fixture server records what it receives: after a challenge, a retry and a reconnect it never sees an earlier code again, nor the password that went with it. A password without a code may come again at a reconnect.
- [ ] A rejected sign-in forgets nothing by itself, tries no other server and does not repeat.
- [ ] No secret is in arguments, environment, files, logs, crash reports or anything that the helper receives, shown by a test that searches for marker values.
- [ ] A remembered password and key passphrase are bound to the user name, the servers, the way the server is recognised, and the same encryption settings as the keys, with a label of their own and without the import ID. A changed file that weakens the encryption gives no saved password, also for a profile without a key. The same server with another authority gives no saved password; a new import of the same file keeps it.

### M5: Staying connected

**Blocked by:** M3

- [ ] Several servers in order, or shuffled when the file says so; UDP and TCP. The app's part passed on 2027-01-01 with stand-ins for the helper and the servers, and the runner's over UDP and TCP with one test server. Not tried: a change between two real servers.
- [ ] Sleep, wake, a change of network and a server restart lead back to a working connection or to a clear failure, within the time limits of today.
  - From the loss of a connection the runner has 60 seconds for all tries together. Time asleep does not count, so a Mac that wakes for a moment without a network does not use it up. After that the connection ends as "lost", also when the server answered and the handshake was not finished, and automatic reconnect takes over where it is on. A server that refuses the sign-in, its certificate or the settings ends it with that reason, and nothing is repeated.
  - The library is built without its own watch for sleep and network changes. It notices a loss when sending or receiving fails, when the server says that it starts over, or by the server's silence, after the time that the file or the server sets for it. When neither does, the library's own 40 seconds are switched off and only the runner's watch below applies.
  - Passed on 2027-01-01 with the test server: tests with a server that starts over (UDP and TCP), one that is silent for a while, one that stays away, and one that answers without finishing. Only a real Mac shows sleep and a change of network.
- [ ] A long session renews its keys without a new code when the server gave a session token, and asks when it did not.
  - Without a token the connection ends and Zeo says to sign in again; the next Connect asks. Nothing is asked while the runner runs.
  - Passed on 2027-01-01 with the test server: several renewals and a lost connection with a token, and a renewal and a restart without one. When a server says that it starts over and that takes the token away, a sign-in with a code has to be made again. The kind of announcement that keeps the token was not tried.

### M6: Switched on

**Blocked by:** M4, M5, and a passed root lane

- [ ] First, before the root lane, which needs it: a build with the switch holds the runner, signed, with its identity in the app and the helper, and the bundle check knows it. A build without the switch stays as it is.
- [ ] The switch is on in every build that can connect, and the runner is signed and checked like the first one.
- [ ] README, usage, configuration, troubleshooting, architecture and the plan in `docs/prd-plan.md` describe what works and what does not.
- [ ] An `acceptance` issue lists the live test with Profile C and what it cannot show.

M1 and M2 share no files except `Package.swift` and can run side by side. M4 and M5 both change the runner and the adapter, so they run one after the other.

## Risks

| Risk | Answer |
|---|---|
| An older helper cannot read a DNS approval that has an OpenVPN entry, and then holds back the DNS of that VPN | It fails closed, and only for that profile, because each has a file of its own. An older helper cannot connect it anyway |
| The library is C++17, made of headers, and slow to build | One small C++ file behind a C interface; the result is cached by source hash like the OpenConnect stack |
| A fault in the library or OpenSSL | The runner has no root, its own user ID and no secret but its own profile's. The dependency scan covers both. A new release changes one line of pins |
| A server pushes hostile network settings | Same rules and limits as for any gateway (PRD #4) |
| The user expects all traffic to be protected | The message at import and while connected; PRD #5 |
| A file is refused that other apps accept | The refusal names the option, so the table can be extended on evidence |

## Open points

- **More than 64 routes.** The report to the helper holds 64 routes of each kind. With more, no route is applied and the app says so. M3 keeps this. Raising the limit changes the message format that the OpenConnect engine shares, so it is a change of its own, if a real server needs it.
- **The way back to an older helper.** It ends a left-over OpenVPN runner by its user ID, but the folder with the copies of that runner stays until a newer helper runs. It reports that runner as a mismatch. So the first build that ships OpenVPN brings a check to the installer: no OpenVPN runner may be left before it goes back to an older version.
- **Routes that cannot be read**, such as one with a name in place of an address, are left out and counted; the others are applied. M3 has an item for how the app says so. An excluded range is different: without it the wider route would carry traffic into the VPN that the server wants outside, and a warning does not stop that. So the connection ends, names the range in the server's words and does not start again by itself. It stays a warning in three cases. The server sent no route that is applied but the one to the VPN's own network: then nothing is there to exclude from. Or the range is the server of this attempt itself, by its name in the settings or by its address: the helper keeps the way to it outside the VPN anyway. Or the profile does not use the routes that the VPN reports: the app tells the runner so at the start, and the helper then applies none of them. That is the user's way out of this end, and the text at the end names it. In all three cases the warning is for a range that comes with the first connection. In these three cases, one that first comes with a reconnect changes the settings, so the connection ends for that reason, and the next one gets them from the start. The settings hold only the number of routes that cannot be read. So if, in these cases, such a range takes the place of another unreadable route, and nothing else changes, the connection goes on with the same warning. In all other cases the excluded range ends the connection also at a reconnect, whatever the number. One gap stays: the runner does not know the routes that the user added. If one of them covers the excluded range, and the server sent none of its own or the profile does not use the server's, the traffic goes into the VPN, and the app shows only the warning. The same is true for a range inside the VPN's own network. In one case the end is stricter than needed. A server name longer than 64 characters is not recognised as the server's own, because the library cuts it in the line that the runner reads. In one case it is less strict. The server's own name counts as the server itself, but a name can have several addresses, and the helper keeps only the one in use outside the VPN. If an applied route covers another address of that name, its traffic goes into the VPN, and the app shows only the warning. And the library's line does not mark a bracket inside a word, so a server can write one that looks like the server itself with a mask. Then its unreadable exclusion is only a warning. It gains nothing by that, because it could leave the exclusion out just as well.
- **A file or server that switches the watch for silence off** (`ping-restart 0`), makes it very long or does not set it. The library alone would wait up to seven days. The runner has a limit of its own: 10 minutes in which packets went into the tunnel and nothing came from the server, no ping either. It then connects again, once, and not a second time before something came out of the tunnel. This watch leaves a tunnel alone that nobody uses, also when its server is dead; that is noticed at the next use. A time that the file or the server sets still counts without use, because such a server sends pings. The time that the Mac sleeps does not count. The app's own monitor cannot take this over: it watches only VPNs whose names use the VPN's DNS, and the runner has no command to connect again.
- **A one-time code after a changed connection.** When a reconnect brings other settings the run ends. The app starts again by itself if it has all it needs, and otherwise says that it needs a code (M4 and M5).
- **After a delete** the settings file, with the servers' names and certificates but no key, stays until the profile is also out of the backup and Zeo starts again.

- **Old certificates, for the user to decide if it comes up.** The runner uses OpenSSL's normal level 2 for certificates. The library alone would lower it to 1; the runner sets it back. Two kinds that old VPNs may have are then refused, for the server and for the user's own certificate:
  - An RSA key of 1024 bits. Level 1 would accept it.
  - A certificate signed with SHA-1, except the authority's own. OpenSSL 3 refuses it at level 1, too, and the library is built without the level below.
  - The user sees "server certificate not accepted" or "client certificate rejected". The administrator has to issue new certificates.
- The signature of the library's release tag is good. It was made on 2026-12-22 with the signing subkey `9F29547C78504DBD031DD3788876DD803369EF14` of the key `690DB606E838182FA8F9018C755A3AB945307622`, fetched from keys.openpgp.org. The GitHub account of the release's tagger lists the same key ID, `755A3AB945307622`. OpenVPN's own signature page names only another key, the one for its 2.x source packages, so there is no official page that confirms this one. The contents of GitHub's archive for this tag are the same as the signed commit. Sources for the pin file, downloaded on 2026-12-30:

  | Part | Version | SHA-256 of the archive | Checked against |
  |---|---|---|---|
  | OpenVPN 3 Core | 3.11.9 | `18cff8ea50407d0c48aa4826d118ac6bd9a5a932bf21aff8874ecf769b395bbe` | The signed tag, file by file |
  | OpenSSL | 3.5.10 | `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03` | Its signature. The key `B146647E45A7B33947AB226B2A2C87D161692D40` is on the project's own list and page |
  | Asio | 1.24.0 | `cbcaaba0f66722787b1a7c33afe1befb3a012b5af3ad7da7ff0f6b8c9b7a8a5b` | The SHA-512 that the OpenVPN library itself names for it |
  | LZ4 | 1.12.0 | `90da509d3f0e5d4c6457ab1046a32c986a8e0785ab899086df1cffbcc2220954` | The project's published sum only; its Sigstore signature is not checked |

- The library brings seven patches for Asio 1.24.0. From reading, one matters for Apple systems (NAT64 addresses), one for a socket class that only its web code uses, and one for the kernel offload of another system. M1 built with none of them, and its tests pass. JsonCpp and xxHash are optional and left out, if the build confirms it.

## Decision log

| Date | Decision | Reason | Owner |
|---|---|---|---|
| 2026-12-30 | OpenVPN 3 Core under MPL-2.0 instead of the classic program | Root is not needed for the engine, routes and DNS stay with the helper, and no GPL code is shipped | Lead; on the page that the user accepted |
| 2026-12-30 | One runner, started by the helper | Sign-in and traffic are one session | Lead; the helper reads no secret |
| 2026-12-30 | Secrets go from the app to the runner over their own channel | Keeps passwords, codes and private keys out of the helper, needs no larger helper message, and the user has one decision less | Lead, asked for by the coordinator |
| 2026-12-30 | An operation of its own for the start, never tried on a helper without it | One fixed set of keys for each operation; an unknown method could end the connection and with it other VPNs | vpn1's review |
| 2026-12-30 | No runner while a person is asked | No limit or state for waiting in the helper, and nothing blocks another VPN | Lead, from vpn1's review |
| 2026-12-30 | Servers over IPv4 only at first | The protection route for IPv6 is not moved when the network changes | Lead, from vpn1's review |
| 2026-12-30 | The socket trial comes first, in M1 | It costs little and decides the design | vpn1's review |
| 2026-12-30 | OpenVPN settings in files of their own, not in the shared profile file | An older version keeps working with all its profiles. The settings file owns the servers; the shared file has a copy | Lead, from the buddy's review |
| 2026-12-30 | A list of allowed options, unknown ones refuse the file | A file is instructions from someone else; scripts and paths must have no way in | Lead, from the user's order |
| 2026-12-30 | `ns-cert-type server` stays as it is | Same check in the library; translating it could refuse a working old server | Lead |
| 2026-12-30 | AES-CBC and received compression with a warning; `BF-CBC` and old TLS refused | Old against broken | The user, decision 1 |
| 2026-12-30 | A server certificate is always demanded; no all-traffic mode yet | Decisions 2 and 3 as recommended | The user |

## Sources

Read on 2026-12-30:

- OpenVPN 3 Core, tag `release/3.11.9` (commit `268396ca6762d0fbc29f3a5fa619765c3a664fa1`): `LICENSE.md`, `client/ovpncli.hpp`, `openvpn/tun/builder/base.hpp`, `openvpn/client/cliopt.hpp`, `openvpn/ssl/proto.hpp`, `openvpn/ssl/nscert.hpp`, `openvpn/openssl/ssl/sslctx.hpp`, `openvpn/crypto/cryptoalgs.hpp`, `openvpn/compress/`, `openvpn/auth/cr.hpp`.
- OpenVPN 2.x, commit `6124831c9b482ba7d3f7b5151277d7ea7a6d2644`: `COPYING`, `Changes.md`, `doc/man-sections/protocol-options.rst`, `src/openvpn/tun.c`, `src/openvpn/options.c`, `src/openvpn/ssl_verify_openssl.c`, `tests/t_server_null_default.rc`.
- <https://openssl-library.org/source/> for the supported OpenSSL releases.
