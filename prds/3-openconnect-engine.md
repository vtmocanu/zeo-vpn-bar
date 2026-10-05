# PRD #3: OpenConnect Engine

- **Issue:** [#3](https://github.com/vtmocanu/zeo-vpn-bar/issues/3)
- **Priority:** High
- **Status:** In Progress (M1 and Phase 1 (M2-M6) complete 2026-09-27; M3 complete 2026-10-02; M7 complete 2026-10-03; M8 complete 2026-10-05; M9 next)
- **Depends on:** PRD #1 M2, M3, M4, M5 and M6 (CI scope complete); the signed and live lanes inherit PRD #1's blocked status
- **Hands off to:** the split routing and split DNS PRD, which applies the network metadata this PRD captures

## Summary

Add the first production VPN engine: OpenConnect sessions in AnyConnect-compatible and GlobalProtect modes, several profiles at once, each connected and disconnected independently. Authentication runs unprivileged in the user's session and ends with a memory-only session cookie. The privileged helper creates a dedicated tunnel interface per profile and launches a per-engine tunnel process that is already running under its own unprivileged user ID when its first instruction executes. This PRD brings a tunnel interface up with its pushed host address and MTU and records pushed routes, DNS servers and domains as typed metadata. It does not apply routes or DNS.

## Problem

PRD #1 built profiles, credentials, an authenticated helper and per-profile runtime coordination, but production builds install no engine and every Connect action reports that no backend exists. The maintainer's current workflow runs the `openconnect` command line as root through `sudo` for two concurrent profiles. That workflow passes the login password, certificate passphrase and second-factor answers through a root process, keeps a certificate passphrase and password in a plaintext script, depends on a user-writable Homebrew binary, and hand-picks interface numbers to avoid units leaked by vendor VPN clients.

The engine must reproduce what that workflow achieves while keeping login passwords and second-factor answers out of root, keeping every secret out of process arguments, environment variables and logs, and without widening the helper into a general command runner.

## Decisions fixed by this PRD

| Decision | Choice |
|---|---|
| Engine | OpenConnect 9.21 library (`libopenconnect`), driven by a project-owned runner executable; the `openconnect` command line is not shipped or executed |
| Acquisition | Built from source by a committed script with GnuTLS and the minimal dependency set, universal (`arm64` and `x86_64`), statically linked into the runner, signed inside the app bundle; no system or Homebrew copy is ever executed |
| Protocols | AnyConnect-compatible (`anyconnect`) and GlobalProtect (`gp`) only |
| Process model | An **auth runner** spawned by the app as the desktop user and verified before it receives any secret; a **tunnel runner** launched by the helper per engine, with the privilege drop performed before `execve` |
| Root and secrets | Login passwords and second-factor answers never reach root. The session cookie, certificate passphrase and encrypted PKCS#12 pass through the helper as opaque bytes that it never parses into strings, logs or journals |
| Tunnel interface | Helper-created `utun` with unit 256...1023, held open by the helper for the engine's life and shared with the tunnel runner by descriptor |
| Session cookie | Memory only; never persisted; re-authentication (including second factor) after app restart or cookie expiry |
| Client certificate | PKCS#12 imported as an app-owned copy (import requires macOS 15); passphrase in Keychain; the tunnel runner reads a helper-written file, owned by the engine's UID with mode 0400 inside the root-only lease directory, through an inherited descriptor |
| Server trust | Only the profile's full-length public-key pins; system trust disabled in both runners |
| Network metadata | Captured and reported; only the host address (`/32`, `/128`) and MTU are applied |
| App exit | The helper stops every engine started over an XPC connection when that connection is invalidated (quit, crash, logout) |
| Host integrity (HIP/CSD) | Not supported; no wrapper is shipped |
| SAML / browser sign-in | Not supported; detected and reported with a specific code |
| Endpoint failover | Ordered candidates, each with its own host and port, tried on transport failure |
| Diagnostics | Fixed codes drive behaviour; engine text is redacted in the runner, then validated and bounded by the helper and sanitized again for display |
| Wire | Envelope v1 unchanged; operation protocol v2 adds the engine operations within v1 limits |

## Decision log

| Date | Decision | Rationale | Impact | Owner |
|---|---|---|---|---|
| 2026-09-26 | Split runner process model | Keeps passwords and second-factor answers out of root; structured auth forms from the library instead of scraping command-line prompts; no root shell hook | New runner executable, new helper engine operations, new runtime challenge API | User |
| 2026-09-26 | Bundle OpenConnect built from source with GnuTLS | Root must never execute a user-writable binary (the local Homebrew prefix is owned by the desktop user); GnuTLS avoids the open question of OpenSSL's Apache-2.0 against OpenConnect's LGPL-2.1-only | Build script, licence inventory, signed nested code, universal build work | User |
| 2026-09-26 | Import a PKCS#12 copy into app-owned storage; passphrase in Keychain | OpenConnect loads client certificates only from a path; a copy survives the original moving and is removed with the profile | New identity store and a cleanup-manifest step | User |
| 2026-09-26 | Capture network metadata; apply only the host address and MTU | Route and DNS ownership belong to the split routing and DNS PRD; the default OpenConnect script rewrites global DNS and is unsafe with concurrent tunnels | No usable split tunnel until that PRD lands; it is authored next | User |
| 2026-09-26 | Tear engines down when the starting app connection goes away | The menu bar app is the single source of truth; no invisible tunnels | Helper binds each engine to its XPC connection | User |
| 2026-09-26 | Cookies memory only | Matches PRD #1's rule for session cookies and one-time values | Full re-authentication after restart | User |
| 2026-09-26 | Stale gateway host route removal moves to the split routing PRD | Deleting a route the app did not create breaks ownership-scoped cleanup | PRD #3 reports the condition with `gatewayRouteUnusable` | User |
| 2026-09-26 | Codes plus redacted engine text | Gateway problems must be diagnosable without leaking secrets | Redaction in the runner, validation in the helper, sanitization in the UI | User |
| 2026-09-26 | A distinct unprivileged UID per running engine, from a reserved range with no directory record | Tunnels cannot signal or trace each other and share no identity with other daemons | Must be verified on macOS 14 and newer; fallback is a dedicated system user | User |
| 2026-09-26 | Reopen PRD #1 frozen contracts explicitly | The engine needs a profile extension, secret-bearing helper operations and a structured challenge | One Phase 0 owner reopens and re-freezes them | User |
| 2026-09-26 | Scope: AnyConnect and GlobalProtect, failover included, no HIP, no SAML | Matches the maintainer's two profiles | Other protocols and sign-in methods are later additions | User |
| 2026-09-26 | The tunnel runner receives the encrypted PKCS#12 as bytes; the helper writes it to a root-owned file and passes an open descriptor | The unprivileged runner cannot read the app-owned copy, and root must not open a user-controlled path or clean up a directory a compromised runner controls | Supersedes "the tunnel runner receives the PKCS#12 path" | User |
| 2026-09-26 | The app verifies the running auth runner's code signature before sending any secret | A user-writable bundle would otherwise let a swapped runner receive Keychain secrets from the genuine app | One process per attempt keeps concurrent sign-ins independent | User |
| 2026-09-26 | Narrow the root promise: cookie, certificate passphrase and encrypted PKCS#12 transit the helper as opaque bytes | The tunnel runner needs them and only the helper can launch it; descriptor passing over XPC would need a new wire generation | Secret-aware parse path in the codec | User |
| 2026-09-26 | The helper drops privileges before `execve` | GnuTLS library constructors read a configuration file before `main`, so a runner that drops privileges itself still executes code as root | A small C launch shim in the helper | User |
| 2026-09-26 | Development builds verify the runner without a signing identity; signed builds by requirement plus per-architecture code-directory hashes | The privileged local lane must run without a signing identity, and the check must stay exact | Only Development compiles the unsigned path, asserted by the bundle check | User |
| 2026-09-26 | The Development check signs the runner ad hoc and compares the kernel-recorded code-directory hash of the running process, not a hash of the file | A file hash of a running child is defeated by swapping the file back after launch; the bundle is always user-writable in Development | Same comparison on both paths; Release fails closed until the distribution PRD signs it | Lead, security review (refines the previous row) |
| 2026-09-26 | M1 freezes the runner-protocol schema and codec API; M4 implements the codec | One implementation of the length-prefixed frame codec and its secret-aware parse, owned by the codec milestone | M3 and M5 code against M1's API; their frame-exchange validations run after M4 merges | User |
| 2026-09-26 | One shared `RunnerTrust` module, owned by M5, verifies the runner for both the app and the helper | A second verifier implementation of the same requirement rule would drift | M7 depends on M5; `RunnerTrust` is the only target carrying `ZEOVPN_ADHOC_RUNNER` and the ad hoc marker | User |
| 2026-09-26 | Every secret in a runner frame is chunked unpadded base64url under the `pkcs12Chunks` canonical rule | Escape-free, fits the 4,096-byte string cap, one parser path; no user-facing limit changes | Login password, passphrase, cookie and challenge answers travel as chunk arrays between runner and app or helper | User |
| 2026-09-26 | M1 adds no linker settings; M2 gets an authorized `Package.swift` edit limited to `COpenConnect` linker settings; `task test` depends on the locally built, source-hash-cached OpenConnect stack | Linking a library that does not exist yet fails; `Package.swift` otherwise has no Phase 1 owner | Local test runs need the stack build once per source-hash change | User |
| 2026-09-26 | VPNCore gains a fixed-capacity, move-only secret builder; secret paths are parsed in place, never through a growable buffer or `String`; the rule covers every secret channel (app to helper, helper decode, helper to tunnel runner, app to and from the auth runner) | The existing `SecretBytes` could only be built from an unwiped array, and the PRD's rule covered two of five channels | New builder type in VPNCore; the app's client takes a consuming move-only request | Lead, design wave |
| 2026-09-26 | One validating pin type everywhere; challenge responses keyed by a runner-assigned monotonic prompt ID, not the gateway form ID | A loose pin type could pass a truncated pin to a prefix-matching library; gateways reuse `_challenge` on retry | New `RuntimeError.stalePrompt`; bounded gateway form ID | Lead, design wave |
| 2026-09-26 | "Borrowed lease handle" is a revocable, Sendable, non-owning object; engine operations get their own service protocol | A Swift `borrowing` parameter cannot be stored or captured by a session that calls later | The capability never leaves VPNRuntime; calls after release return lease-released without I/O | Lead, design wave |
| 2026-09-26 | Operation protocol v2 is `[1, 2]`; each operation records its introducing version; an engine operation on a v1 session answers `unknownOperation`; v2 adds no error code | Client and helper share one version constant; new error codes would change persisted cleanup codes | M1 updates the negotiation tests | Lead, design wave |
| 2026-09-26 | `backendExtension` becomes a typed enum; settings grammar errors have their own type; an incomplete profile throws `RuntimeError.profileIncomplete`; username and display text are filtered by Unicode general category (Cc, Cf, Zl, Zp); `clientIdentityID` is unique across the catalog | Keeps ProfileStore and UI switches compiling; the character lists in this PRD were narrower than the repo's existing predicate | Adapter readiness decides incompleteness | Lead, design wave |
| 2026-09-26 | Wire exit reasons, `EngineFailureReason` and both mapping tables are frozen in M1, including `sessionRejected` (gateway-rejected cookie) and `engineExited`; existing events stay and new ones sit beside them; no new runtime state | The PRD left the exit set open and had no code for a rejected cookie | Three enumerations with total mappings | Lead, design wave |
| 2026-09-26 | M1 stubs fail closed; scans allowlist exactly two launch sites per rule and path and cover C; the move-only gate checks stored field types, nested types and a module list derived from the package; a release-configuration build joins the gate | A stub that fell through to the string parser, or a gate blind to `String` fields, would pass silently | New gate target `build:release` | Lead, design wave |
| 2026-09-26 | The declared Swift floor is the oldest compiler the gate builds with: `swift-tools-version: 6.3`; language mode stays Swift 6 (`SWIFT_VERSION = 6.0`); CI pins `runs-on: macos-26` with Xcode 26.5 (build 17F42, Swift 6.3.2), the same build as the local gate | The manifest claimed 6.0, which no gate ever compiled; `macos-latest` changes image and default Xcode without notice | `Package.swift`, CI runner and `DEVELOPER_DIR`, and the install docs change in M1; toolchains older than Swift 6.3 are refused by SwiftPM | User |
| 2026-09-26 | Design review round (A2): the stored-type gate is an allowlist over two tiers, secret roots and the containers that store them (owners of containers are not checked, so the rule terminates); runner frames are read and written only through one frame I/O API with per-stream caps checked before allocation and a hard frame budget; every autofill round counts against the form cap and a slot is autofilled at most once; version-gated and unknown operations keep today's check order; the engine client frame is encoded into wipeable storage and its one `Data` copy wiped after send | Review found a denylist that missed `[CChar]`, enum payloads and boxes; unowned receive buffers; an autofill loop that escaped the round cap; a stream a compromised runner could flood | Brief A1 revised in place; A2 closing table | Lead, design wave |
| 2026-09-27 | Refuse numeric host forms the resolver reads as IPv4 (all-digit final label, `0x` labels) in `VPNEndpoint` and `EngineConnectURL`; IPv4 only as a canonical literal | `2130706433`, `127.1` and `0x7f000001` resolve to a loopback address, and a leading-zero octet reads as octal to the resolver but decimal to `inet_pton` | A legitimate label beginning with `0x` is also refused; a canonical IPv4 with a trailing dot is refused | User |
| 2026-09-27 | Client-certificate import requires macOS 15; on macOS 14 it is refused with its own error | `SecPKCS12Import` without `kSecImportToMemoryOnly` (macOS 15+) writes into the user's keychain, and no gate host runs macOS 14, so a macOS 14 branch would ship unobserved | The rest of the app keeps the macOS 14 floor; certificate profiles need macOS 15 | User |
| 2026-09-27 | Certificate import refuses a visible MAC or encryption iteration count above 1,000,000 and validates off the profile store | A crafted file made import run 98 s at 50,000,000 MAC iterations (measured) while blocking every profile-store call; the cap bounds every wrong-passphrase attempt | A nested key-bag count hidden by encryption stays a residual until validation moves out of process | User |
| 2026-09-27 | The helper writes `client.p12` owned by the engine's UID with mode 0400, inside the root-only lease directory | Opening `/dev/fd/N` re-checks the file's owner and mode, so the dropped runner cannot read a root-owned 0600 file even through its inherited descriptor (measured on the host; XNU `fdesc_attr`) | Supersedes "root-owned (0600)"; the runner reaches the file only through the descriptor, since it cannot traverse the lease directory | User |
| 2026-09-27 | Lease removal, recovery and unregister with a live engine start the stop and answer a retryable failure; nothing waits under the coordinator lock | Stopping takes up to 5 seconds and every lease operation runs under one lock | New retry path for removal of a lease that owns an engine | User |
| 2026-09-27 | The staged runner lives in its own root-owned directory, traversable by every user, outside the helper's private store root | `execve` needs search permission on every path component for the already-dropped UID, macOS has no `fexecve`, and the store root must stay 0700 | A second helper-owned directory, checked component by component | Lead, design wave |
| 2026-09-27 | Structurally invalid metadata in a runner frame ends the engine with `engineCrashed`; `invalidMetadata` comes from the helper's cross-engine checks and from a runner-reported exit | The frozen `EngineNetworkMetadata` rejects structural violations at decode, where a malformed frame is a protocol violation | Wording only; no contract change | Lead, design wave |
| 2026-09-27 | OpenConnect stack: GnuTLS 3.8.13, nettle 3.10.2, gmp 6.3.0 (x86_64 without assembly), libtasn1 4.21.0; a shared per-user build cache keyed by source and toolchain | nettle 4.0 changed its API; x86_64 gmp assembly fails to link and fails self-tests under Rosetta; the stack build takes about 10 minutes | `pkg-config` joins `devbox.json`; `task test` and the app build depend on the cached stack | Lead, design wave |
| 2026-09-27 | Each staging generation of the runner gets its own name, and an engine executes exactly the name that was verified | Re-staging over one fixed name let a later stage replace a copy another engine had already verified (integrated audit, demonstrated) | Old generations are removed once no live engine references them | Lead, integrated audit |
| 2026-09-27 | The helper keeps the gateway `engine.start` pinned and checks runner metadata against it and against every live engine's gateway | The runner-reported gateway could differ from the pinned one, letting a compromised runner apply the real gateway address locally (integrated audit, demonstrated) | A mismatched reported gateway is a protocol violation | Lead, integrated audit |
| 2026-10-02 | Auth-path network waits are cancelled inside the runner (command pipe plus shutdown of a duplicate of the library's TCP socket); synchronous name resolution, certificate reads and PKCS#12 work are residuals, and the app kills a runner that does not answer a cancel within a short grace | GnuTLS waits on the socket alone during a blocking handshake (OpenConnect gnutls.c, GnuTLS record.c and buffers.c), so cancel was ignored there; an app-side kill covers every blocking call | M7 adds the kill backstop | Lead and worker, M3 A3 |
| 2026-10-02 | Every TCP socket the runner opens gets `TCP_CONNECTIONTIMEOUT` of 15 s; the tunnel reconnect interval is the library minimum of 10 s | OpenConnect connects once with no timeout, so a gateway that drops SYNs waited the kernel's 75 s, longer than the 60 s phase, and failover never happened | Failover on timeout now works within the phase | Lead and worker, M3 A5 and A7 |
| 2026-10-02 | GlobalProtect DNS suffixes: every suffix validated, the first becomes `defaultDomain`, more than one sets `overflow` | The library joins suffixes into one string and the frozen metadata has one default domain | The split routing and DNS PRD decides on a search-domain list | Lead and worker, M3 A4 |
| 2026-10-02 | Only the C shim creates and frees OpenConnect instances, and it sets up the command pipe first | `openconnect_vpninfo_free` closes descriptor 0 for an instance without a command pipe (library.c:53, 190-198, 778-780) | No direct library new or free in Swift | Lead and worker, M3 A6 |
| 2026-09-27 | The source scan covers named launch APIs (call and value position) and any mention of the reflective lookup primitives; deliberate obfuscation a text scan cannot see (C token pasting, names built at runtime) is out of scope | Each review round found a new evasion spelling; a text scan cannot close obfuscation, and chasing it made the rule unmaintainable | The controls for a launched process are code review, the runner's `RLIMIT_NPROC = 1` and the UID sweep; the scan's doc comment states the residual | Lead, implementation |
| 2026-10-03 | Connection details reach the UI through `RuntimeConnectionDetails` (a coordinator query plus a defaulted observer), and `EngineEventKind` gains `diagnosticsUpdated`; no new `ProfileRuntimeState` case | Interface name, metadata, reconnecting and diagnostics are not lifecycle states; M8 needs a stable read model (M1 O3) | Reopens the frozen M1 event enum by one case; details clear when the attempt ends | Lead and worker, M7 A1 |
| 2026-10-03 | The session polls `engine.status` serially every 500 ms per live engine and, after a stop, until the engine reports `exited` or the lease is released | `engine.status` never waits, and the helper has no push channel | Two status requests per profile per second; a stuck stop ends when the runtime's 15 s disconnect deadline releases the lease | Lead and worker, M7 A1 |
| 2026-10-03 | A pending `removeClientIdentity` step completes without deleting when a live profile references the identity | Ownership has moved; a permanent failure would leave the deleted profile's cleanup stuck while the other profile lives | The reference check and the unlink run without suspension inside the store actor | User, M7 A1 C2 |
| 2026-10-03 | A GlobalProtect portal that hands over a gateway whose host is not one of the profile's endpoints is refused with `invalidAuthResult` | The tunnel only reaches hosts the user configured (measured with the real runner) | Portal-mode users list every gateway host as an endpoint; M8 and M9 explain it | User, M7 A2 |
| 2026-10-03 | The test-only auth runner is a nested package built by `task test:engine-driver`; `build` and `build:release` never need the OpenConnect stack | A root executable target made every library build link the stack (measured in a fresh checkout) | `test` and `test:tsan` run `test:engine-driver`; the child runs uninstrumented | Lead and worker, M7 A6 |
| 2026-10-03 | The shared test readiness waits default to 30 s instead of 5 s, and the signed-child suites run serialized | Zero-report timeouts appeared only under host load averages of 60-95; a condition that never arrives still fails | Replaces the "known 5 s wait-budget flake" rule in CI and contributor docs | Lead and worker, M7 A4, A5 |
| 2026-10-04 | The UI is engine-neutral except the OpenConnect settings section and certificate import; one exception names the certificate-passphrase slot in shared code for its 1,024-byte limit | OpenVPN will reuse the shared prompt, details, diagnostics and failure views; the frozen `CredentialSlotDescriptor` carries no per-slot byte limit | The OpenVPN PRD adds a generic per-slot limit and removes the exception | Lead and worker, M8 A2, A11 |
| 2026-10-04 | Certificate import validates with the passphrase and drops it; the passphrase slot and its Remember choice appear at Connect | No Keychain write before the profile exists and no secret in editor state | The configure-time journey changes; the user types the passphrase twice on first use | Lead and worker, M8 A5 |
| 2026-10-04 | After a sign-in rejection, the replacement prompt also offers a credential whose Forget failed (`deletionPending`) | A failed Forget leaves the old item loadable, and the replacement offer covered only saved slots, so the user had no way out | Changes PRD #1's replacement predicate for every engine | Lead and worker, M8 A8 |
| 2026-10-04 | A profile's client certificate can be replaced or removed only while that profile is idle | A running attempt reads the identity file again after authentication, so removing a released copy mid-attempt broke it | AppModel tracks starts in flight and holds a per-profile marker during an identity save; no runtime or store change | Lead and worker, M8 A9 |
| 2026-10-04 | Gateway text reaches shared views only as a type whose sole initializer sanitizes and caps it; hosted accessibility checks move to M9 | In-process SwiftUI hosting exposed no accessibility tree to tests (measured) | Compiler-enforced sanitization at every gateway-text parameter; actual screen-reader channels are verified in the local app lane | Lead and worker, M8 A6 |
| 2026-10-05 | After a profile store error on save, the editor keeps its imported certificate copies until restart | The writer renames the new profiles file before its directory fsync, so a later throw leaves disk ahead of memory and deleting the import could lose both copies (measured) | The startup sweep decides from the on-disk catalog; the writer gains a test-only after-rename fault point | Lead and worker, M8 A11 |

## Goals

1. Connect and disconnect OpenConnect profiles in AnyConnect-compatible and GlobalProtect gateway or portal modes, concurrently and independently.
2. Keep login passwords and second-factor answers out of root, and every secret out of process arguments, environment variables, logs, journals and persistent files other than the encrypted PKCS#12 copy.
3. Keep the helper's privileged surface to typed, bounded operations: create an interface, launch one fixed verified executable under a dropped identity, apply a host address and MTU, and stop what it started.
4. Present interactive authentication, including second-factor challenges, as structured prompts in the app.
5. Capture pushed network configuration in a typed, bounded form that the split routing and DNS PRD can apply.
6. Leave no interface, process or file behind after disconnect, failure, app exit, helper restart or crash.

## Non-goals

- Applying routes, DNS resolvers, search domains or proxy settings; removing stale routes
- HIP or CSD reporting, SAML or browser sign-in, hardware tokens and PKCS#11
- Protocols other than `anyconnect` and `gp`
- Reconnect policy beyond OpenConnect's own in-session reconnect, and connect-all, notifications or polished status UX
- Developer ID signing, notarization and release packaging (distribution PRD)
- Preventing a second app instance or a second user session from stopping engines through the signed app's existing cross-profile authorities (recorded residual, see Security model)
- Migrating existing deployment configuration

## User journeys

### Configure a GlobalProtect gateway profile

A user creates an OpenConnect profile, chooses GlobalProtect, selects **gateway** entry, enters a username, one or more endpoints each with its own host and port, and the full server public-key pin. The login password slot appears with an optional Remember checkbox. No second-factor field appears in settings because second-factor answers are never stored.

### Configure an AnyConnect profile with a client certificate

A user creates an OpenConnect profile, chooses AnyConnect, and imports a `.p12` file, entering its passphrase once to validate the file; the app keeps no copy of that passphrase. At Connect, the app asks for the certificate passphrase and the login password, each with an optional Remember checkbox. The app stores its own copy of the encrypted file; moving or deleting the original does not affect the profile. The certificate can be replaced or removed only while the profile is disconnected.

### Connect with a second factor

The user selects Connect. The app starts and verifies an auth runner, which tries the first endpoint, checks the server pin, and fills the login form from the attempt's credentials. The gateway answers with a challenge. The app shows the gateway's prompt text (sanitized) and a single secret field. The user approves the push or types a code. Authentication succeeds, the helper brings up a tunnel interface, and the profile shows its interface and the pushed address. Captured routes and DNS are visible in profile details as "received, not applied".

### Run two profiles

The user connects both profiles. Each has its own interface, tunnel process, UID and state. Disconnecting, failing or deleting one never changes the other.

### Endpoint unreachable

The first endpoint times out. The auth runner tries the next candidate. A pin mismatch, an authentication rejection or a SAML requirement never triggers failover. If every candidate fails and at least one failed because the kernel could not assign a source address, the attempt ends with `gatewayRouteUnusable`.

### Quit or crash

Quitting the app, or the app crashing, invalidates its helper connection. The helper stops every engine that connection started and releases their interfaces. After relaunch every profile is disconnected and the user signs in again.

## Product requirements

### Packaging and build

- Add `Scripts/build-openconnect.sh`, which builds OpenConnect 9.21 and its dependencies from pinned source archives verified by SHA-256, for `arm64` and `x86_64`, and combines them with `lipo`.
- Dependencies are what a GnuTLS build requires: GnuTLS, nettle and hogweed, gmp, libtasn1, and GnuTLS's bundled libunistring (`--with-included-unistring`). The script re-checks these against the pinned GnuTLS release's `configure`.
- GnuTLS is configured `--with-system-priority-file=` (empty), `--without-p11-kit`, `--without-idn`, `--without-tpm`, `--without-tpm2` and `--disable-nls`. OpenConnect is configured `--without-stoken`, `--without-libproxy`, `--without-libpskc`, `--without-libpcsclite`, `--without-gssapi`, `--without-lz4` and `--disable-nls`; PKCS#11 is disabled through GnuTLS's `--without-p11-kit`, since OpenConnect has no switch of its own. System `libxml2` and `zlib` are used; the script supplies their compiler and linker flags because the macOS SDK ships no pkg-config files for them. GnuTLS's bundled libtasn1 and nettle's mini-gmp are acceptable alternatives if they simplify the universal build.
- Pinned releases (Phase 1 design wave, 2026-09-27): OpenConnect 9.21, GnuTLS 3.8.13, nettle 3.10.2 (not 4.0, which changed its API), gmp 6.3.0, libtasn1 4.21.0. Upstreams publish OpenPGP signatures, not SHA-256; the pinned SHA-256 values are computed from signature-verified tarballs and recorded under `ThirdParty/`.
- Configure also needs, beyond the flags above: `pkg-config` (from `devbox.json`) with `PKG_CONFIG_LIBDIR` set to the script's own prefix so no host copy is found; GnuTLS `--without-zlib --without-brotli --without-zstd --disable-libdane --disable-tools --disable-doc --disable-tests --disable-cxx`; OpenConnect `--without-gnutls-tss2 --with-builtin-json` and a placeholder `--with-vpnc-script=` (the script path is used only by the command-line tool, which is not built: only `libopenconnect.la` is). x86_64 gmp is built with `--disable-assembly`, since its assembly fails to link as static non-PIC code and fails self-tests under Rosetta.
- Record a licence inventory under `ThirdParty/` listing every bundled component, its version, source URL, SHA-256 and licence, and copy the licence texts into the app bundle's resources.
- Link the runner statically against the OpenConnect stack. The repository is MIT-licensed and public, and the build script reproduces the linked objects, which is the intended LGPL-2.1 section 6 compliance path. A legal read of this path, and of hardened-runtime library validation against the relink right, is required before any release (distribution PRD); if it fails, switch to signed dynamic libraries without changing any contract in this PRD.
- Add an Xcode tool target that produces the runner at `Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner`, hardened, with no entitlements, signed before the helper and the outer app.
- **Runner signing.** In Integration (and later distribution) builds the runner is signed with the build's identity. In Development builds, which have no signing identity, a build step signs the runner ad hoc (`codesign -s -`) for both slices, so every build's runner has a per-architecture code directory.
- **Runner identity constants.** After the runner is signed, a script phase (declaring its input and output files, as user-script sandboxing requires) generates a Swift source file for the app and helper executable targets, never read from an Info.plist or any other bundle file. It holds the set of per-architecture CDHashes (the 20-byte value `codesign -dvvv --arch <arch>` prints as `CDHash=`, which is the value the kernel records for a running process), plus the Team ID in signed builds. Each executable's `main.swift` passes the constants into the verifier in the shared `RunnerTrust` SwiftPM library, which cannot reference symbols from an executable target, through an injection API that M1 freezes as a stub. Any re-signing path, including the distribution PRD's, regenerates the constants and rebuilds both executables.
- **Runner verification** (used by the app for the running auth runner and by the helper for its staged copy) builds one requirement from the compiled-in constants and checks it with strict validation:
  - for the running auth runner, `SecCodeCheckValidityWithErrors` on the running-code reference (`SecCodeCopyGuestWithAttributes` on the unreaped child's process ID). This is the call that compares the kernel-recorded CDHash of the running process with the file and fails when they differ; `kSecCodeInfoUnique` alone reports the file's hash and is not used as the check;
  - for the staged copy, `SecStaticCodeCheckValidityWithErrors` on that root-owned file, which is exactly what the helper executes.
  - Signed path requirement: Apple anchor, the compiled-in Team ID, the runner identifier, and `cdhash H"<arm64>" or cdhash H"<x86_64>"` from the compiled-in set. The requirement language cannot express "hardened runtime" or "no entitlements"; the pinned CDHash binds both, because the code directory records the signature flags and the entitlements hash. The verifier additionally reads the flags (`kSecCodeInfoFlags`) and the entitlements dictionary from the same validated code object and requires the runtime flag and no entitlements (an absent dictionary counts as empty), alongside the build-time bundle check.
  - Ad hoc path requirement: the `cdhash` clauses only.
  - A verifier with no Team ID on the signed path refuses outright; it never builds a requirement with an empty Team ID.
  - Tests include a spawned child whose file is swapped back to the genuine runner after launch; it must fail.
  - On the ad hoc path the whole Development bundle, including the app executable, is user-writable and an unsigned app has no Keychain protection, so this check guards correctness there, not a security boundary. It is compiled only when `ZEOVPN_ADHOC_RUNNER` is defined. Because Xcode compilation conditions do not reach SwiftPM package targets, `Package.swift` defines it on the `RunnerTrust` target only, for the debug configuration only (`.define("ZEOVPN_ADHOC_RUNNER", .when(configuration: .debug))`) and `Configurations/Development.xcconfig` defines it for the executable targets. Development and `swift build`/`swift test` debug builds therefore compile the ad hoc path; Integration and Release, which build package targets in release configuration, compile the signed path. The generated constants file in the executable targets, where both conditions are visible, makes defining it together with `ZEO_SIGNED_INTEGRATION` a compile-time `#error`; inside the package library that condition is invisible, so the enforcement there is the bundle check on the marker string. The ad hoc path carries a marker string retained in the constant data section so stripping cannot remove it.
- Release builds are unsigned today (`CODE_SIGNING_ALLOWED = NO`), so they compile the signed path with no Team ID, and every runner verification fails closed with `runnerUntrusted`. Release has no working engine until the distribution PRD signs it; the UI reports this as it reports any `runnerUntrusted` failure.
- Extend `Scripts/verify-app-bundle.sh` to assert the runner's presence, both architectures, signing order, absent entitlements, the compiled-in hashes matching the built runner's slices, the ad hoc marker string absent from Integration and Release executables and present in the Development build (the positive control), and that the runner contains no absolute path under the build prefix or any non-system directory.
- CI builds the OpenConnect stack from pinned sources and caches it by source hashes.

### Profile extension

Activate `backendExtension` for `openConnect`, extension `schemaVersion` 1. The payload is stored as a nested JSON object in the profile file, with exact keys:

| Key | Type and grammar |
|---|---|
| `protocol` | `anyConnect` or `globalProtect` |
| `gpEntry` | `portal` or `gateway` for `globalProtect` (passed to OpenConnect as the usergroup); null for `anyConnect` |
| `authGroup` | optional, `anyConnect` only; 1...64 bytes of printable ASCII (0x20...0x7E) without `:`, `"` or `\`, no leading or trailing space |
| `username` | optional; 1...128 UTF-8 bytes after NFC normalization, no scalar of general category Cc, Cf, Zl or Zp |
| `serverPins` | 1...4 unique values, each exactly `pin-sha256:` followed by the canonical standard-base64 encoding of 32 bytes (43 characters, the last from `AEIMQUYcgkosw048`, then `=`), checked by decoding and re-encoding: a full SHA-256 of the SubjectPublicKeyInfo |
| `clientIdentityID` | optional canonical UUID referencing an imported PKCS#12 copy; `anyConnect` only; unique across the profile catalog |

- VPNCore defines the value type and implements the complete grammar in M1. ProfileStore encodes and decodes it in M6.
- Reject truncated pins even though OpenConnect accepts a four-character prefix.
- The profile file stays at `schemaVersion` 1; only the extension is versioned. OpenVPN profiles keep a null `backendExtension`.
- A profile with backend `openConnect` and a null extension loads, is shown as incomplete, and cannot connect.

### Credentials and client identities

- The OpenConnect adapter declares, per profile: `login-password` (password, allowed); `certificate-passphrase` (passphrase, allowed) only when `clientIdentityID` is set. Entry and import reject a certificate passphrase longer than 1,024 bytes (the `engine.start` limit), below the app's general 4,096-byte secret entry limit.
- Second-factor answers never use a credential slot. They travel through the challenge API as a move-only `ChallengeResponse`, are held only for the prompt they answer, and are never persisted.
- Imported PKCS#12 copies live in the app's Application Support directory under `identities/` (0700), each file 0600, named by its UUID, at most 30,720 bytes. Import requires macOS 15 (validation uses `kSecImportToMemoryOnly`); on macOS 14 it is refused with its own error. Import opens the source with `O_NOFOLLOW | O_NONBLOCK`, requires a regular file, caps reading on bytes read, validates that it parses as PKCS#12 with the given passphrase, and never writes decrypted material. Reading at connect uses the same rules.
- The encrypted copy is readable by any process running as the desktop user; its protection is the Keychain-held passphrase. The documentation says so.
- Profile deletion removes the identity file through a new cleanup step (`removeClientIdentity`, cleanup manifest schema v3, migrating v1 and v2 in memory). The same cleanup pass removes any identity file referenced by no profile.

### Authentication (auth runner)

- The app spawns the runner in auth mode, from `Sources/OpenConnectEngine/AuthRunnerLauncher.swift` only, as the desktop user with fixed arguments (the executable name and `auth`), an empty environment, descriptors 0-2 bound to `/dev/null`, and a connected socket pair as the only other inherited descriptor.
- Before writing anything to the socket, the app verifies the running child with the runner verification rules above. The child is unreaped at that point, so its process ID cannot be reused. A failed check kills the child and ends the attempt with `runnerUntrusted`.
- All frames use `EngineRunnerProtocol`: length-prefixed strict JSON, at most 65,536 bytes per frame, with the same parser limits as the XPC envelope, versioned separately. Every secret in a runner frame (login password, certificate passphrase, cookie, challenge answers) is an array of unpadded base64url chunks under the `pkcs12Chunks` canonical rule. Readers check the declared length (1...65,536) before allocating; the app caps form rounds and frames per attempt and keeps a bounded diagnostics ring.
- Library setup: `openconnect_set_protocol`, `openconnect_parse_url` for the endpoint, `openconnect_set_system_trust(vpninfo, 0)`, no CA file, and a peer-certificate callback that accepts the server only when `openconnect_check_peer_cert_hash` matches one of the profile's full pins. For certificate profiles, `openconnect_set_client_cert` with the app-owned copy's path and `openconnect_set_key_password`. `openconnect_setup_cmd_pipe` for cancellation. Then `openconnect_obtain_cookie`.
- Each `process_auth_form` call becomes a structured `GatewayAuthForm` sent to the app: form identifier, sanitized message, banner and error text (at most 1,024 bytes each), and at most 16 fields of kind text, password or select. Field names are at most 64 bytes and labels at most 256 bytes. Select fields carry at most 64 options each and at most 128 options per form in total, each option sent as a label of at most 128 bytes plus its index; option values stay in the runner. A form's encoded frame must stay under 32,768 bytes and 512 nodes (16 fields at about 6 nodes each, plus 128 options at 3 nodes, plus fixed parts under 32). A form beyond any bound ends the attempt with `unsupportedForm`. Hidden fields keep their server values and are not shown.
- Autofill uses an explicit table of (protocol, form identifier, field name) to credential slot, defined in M3 from the pinned library source and fake-gateway fixtures (no real forms were captured; M9's live runs check the table against real gateways). A form with identifier `_challenge` is never autofilled and is always presented as a second-factor prompt. The `certificate-passphrase` slot is never used to fill a form field; it reaches OpenConnect only through `openconnect_set_key_password`. Every `process_auth_form` round counts against the form-round cap, including fully autofilled rounds. Each slot is autofilled at most once per (slot, auth stage) per attempt, where the stage is `portal` or `gateway` for GlobalProtect portal mode and `gateway` otherwise; a second request for the same slot in the same stage ends the attempt with `authenticationRejected` rather than resubmitting the stored value. Only fields that need user input are sent to the app.
- A form field of kind SSO token, or a GlobalProtect prelogin that requires SAML, ends the attempt with `samlRequired`.
- While the runner waits on the app inside `process_auth_form`, a cancel from the app makes the callback return the cancelled result. Otherwise a watcher thread relays cancel frames and socket closure to the library command pipe.
- Try endpoint candidates in order. Fail over only on name resolution failure, connection failure, timeout, or a TLS transport error before a certificate decision. A pin mismatch, authentication rejection, cancelled form or SAML requirement ends the attempt with its own code.
- OpenConnect discards the errno of a failed connect, so after a connection failure the runner probes the candidate's resolved addresses with an unconnected UDP socket `connect()`, which sends no packets. An `EADDRNOTAVAIL` result marks that candidate as route-unusable, which feeds `gatewayRouteUnusable`. The tunnel runner runs the same probe when its tunnel connection fails.
- On success the runner returns the cookie, the connect URL, the resolved gateway address (from `openconnect_get_hostname`) and the matched pin, then exits. The app holds them only in memory until `engine.start`.

### Helper operations (operation protocol v2)

Operation protocol v2 adds three operations under wire envelope v1, within its existing limits. Each carries the lease tuple (`profileID`, `leaseID`, `capability`), so an engine is always owned by a live lease.

| Operation | Request payload | Success result |
|---|---|---|
| `engine.start` | lease tuple, `attemptID`, `protocol`, `connectURL`, `gatewayAddress`, `serverPin`, `cookie`, optional `certificatePassphrase`, optional `pkcs12Chunks` | `engineState` (`starting`) |
| `engine.status` | lease tuple, `attemptID` | `engineState`, `interfaceName`, `metadata`, `exitReason`, `diagnostics` |
| `engine.stop` | lease tuple, `attemptID` | `engineState` (`stopping` or `exited`) |

Field rules:

- `connectURL`: at most 2,048 bytes of printable ASCII without `"`, `\` or space; scheme `https`. The app checks that its host is one of the profile's endpoints before sending; the helper, which does not know the profile, checks only the grammar.
- `gatewayAddress`: a canonical IPv4 or IPv6 literal.
- `serverPin`: the profile pin grammar, and one of the profile's pins as sent by the app.
- `cookie`: 1...4,096 bytes of printable ASCII without `"` or `\`, so its encoded size equals its length.
- `certificatePassphrase`: unpadded base64url of 1...1,024 bytes (at most 1,366 characters).
- `pkcs12Chunks`: 1...10 strings of canonical unpadded base64url. Every chunk except the last is exactly 4,096 characters (3,072 bytes), each chunk decodes on its own to at least 1 byte, and trailing bits are canonical, so a given file has exactly one encoding. The chunks decode to at most 30,720 bytes in total.
- `certificatePassphrase` and `pkcs12Chunks` are always-present keys: both `null` or both non-null, and non-null only for `anyConnect`. `connectURL` rejects userinfo, query and fragment; `gatewayAddress` rejects zone identifiers.
- `engineState`: `starting`, `up`, `reconnecting`, `stopping` or `exited`. `interfaceName` matches `utun(25[6-9]|2[6-9][0-9]|[3-9][0-9]{2}|10[01][0-9]|102[0-3])` or is null.
- `exitReason`: null (stopped by `engine.stop`) or one of `runnerUntrusted`, `interfaceUnavailable`, `identityUnavailable`, `identityFileFailed`, `launchFailed`, `pinMismatch`, `gatewayUnreachable`, `gatewayRouteUnusable`, `sessionRejected`, `invalidMetadata`, `ipChangedOnReconnect`, `engineCrashed`, `engineExited`, `helperStopped`.
- Each operation records the protocol version that introduced it; an engine operation on a session negotiated at v1 answers `unknownOperation`. v2 adds no error code. `engine.status` and `engine.stop` verify the lease tuple first and then look up by (lease, attempt), so another lease's attempt ID answers `notFound`.
- `diagnostics`: at most 16 strings of at most 256 bytes of printable ASCII.

Envelope budget for `engine.start` (encoded bytes): chunks 40,960 + passphrase 1,366 + cookie 4,096 + URL 2,048 + gateway 39 + pin 55 + three UUIDs 108 + capability 43 + keys, quotes and envelope under 1,000, a total under 50,000 of the 65,536-byte frame. Every value is escape-free by grammar. Node count is under 40, and the chunk array holds at most 10 elements.

Budget for an `engine.status` result: the metadata record below is at most 64 elements per array and 360 nodes in total, diagnostics add 16, and the envelope under 30, within the 1,024-node and 128-element limits.

- The codec parses the string values at the three secret paths (`payload.cookie`, `payload.certificatePassphrase`, `payload.pkcs12Chunks[*]`) directly into move-only `SecretBytes` without creating an intermediate Swift `String`; the chunks are decoded and concatenated into one `SecretBytes` during the parse. Because the generic `JSONValue` tree cannot hold move-only values, and JSON key order is free so `operation` may follow `payload`, M1 freezes one frame-decode entry point that decodes any request frame and returns either the existing generic frame or a move-only engine-start request, valid under Swift 6.0. Secret paths are recognized by path during the single parse; a frame whose known operation is not `engine.start` but which carries any secret path is `invalidRequest`, an unknown operation stays `unknownOperation` as today, and in both cases the secret bytes are wiped. The router dispatches on the returned shape. The same rule covers every secret channel: the app's `engine.start` encoder (its client API takes a consuming move-only request), the helper's decode, both directions between the helper and the tunnel runner, and both directions between the app and the auth runner. Secret fields are parsed in place into a fixed-capacity move-only builder and written from `SecretBytes` into the frame buffer, never through a growable buffer or a `String`. The `Data` that XPC delivers cannot be wiped; this residual is documented.
- `Scripts/check-noncopyable-secrets.sh` gains entries and must-not-compile fixtures for every new secret-bearing move-only type (including `ChallengeResponse`, the engine requests, the frame-decode result and each secret-bearing runner frame), checks that no secret type stores a `String`, `Data` or byte-array field, and derives its module list from the package manifest.
- `engine.status` and `engine.stop` never wait. `engine.stop` returns `stopping` at once; the helper finishes the stop asynchronously and `engine.status` reports `exited`. Waiting, staging and signature checks never run under the router or lease-coordinator lock.
- One engine per lease and at most one live engine per profile; a second `engine.start` on the same lease returns `conflict`.
- Unknown attempt IDs return `notFound`.

### Tunnel launch

- **Staging.** Before the first launch after helper start, the helper opens the runner in its own bundle with `O_NOFOLLOW | O_NONBLOCK`, requires a regular file, and copies at most 64 MiB, counted on bytes read, into its own staging directory. That directory is not inside the helper's private store root (which stays 0700), because `execve` needs search permission on every path component for the already-dropped UID and macOS has no `fexecve`: every component is root-owned and not group- or other-writable, the leaf is 0755, and the copy is 0555 root:wheel, written with `O_EXCL` under a temporary name and renamed with `RENAME_EXCL` to a new, uniquely named generation, so no rename ever replaces a name already handed out. It then verifies that generation at its final path with the runner verification rules, and an engine executes exactly the generation it was handed after verification. A refused verification retires only that generation; generations no live or journaled engine holds are removed at a clean helper start or once the last journaled engine is cleared.
- **Journal, phase 1.** The helper journals the engine intent in the lease record (journal schema v2, migrating v1): the candidate unit, UID and GID, before creating anything. Each retry after `EBUSY` rewrites the intent before the next connect. The allocation loop runs outside the lease-coordinator lock and takes it only for each single journal write; the directory lookup for a candidate UID happens before taking the lock; inside the single locked write the helper re-checks that the unit and UID are unused by any live engine and records them, so two concurrent starts can never hold the same unit or UID and no lookup waits under the lock.
- **Interface.** The helper connects a kernel control socket to `com.apple.net.utun_control` with an explicit unit (`sc_unit` = N + 1 creates `utunN`), taking the lowest free N in 256...1023. It keeps this descriptor for the engine's whole life and runs every address operation only while holding it, after reading the name back with `UTUN_OPT_IFNAME`.
- **Identity file.** For certificate profiles the helper writes the decoded PKCS#12 to `client.p12` inside the lease directory using descriptor-relative, no-follow operations, sets its owner to the engine's UID and GID with mode 0400 (opening `/dev/fd/N` re-checks the file's owner and mode, so a root-owned file is unreadable to the runner even through its descriptor), then opens it afresh read-only (offset 0) for the runner and never reads from that descriptor itself. The runner cannot traverse the root-only lease directory, so the descriptor is its only way to the file.
- **Launch.** A C launch shim at `Sources/ZeoVPNHelperLaunch/launch.c`, compiled without `_DARWIN_C_SOURCE` and `_DARWIN_UNLIMITED_GETGROUPS` so `getgroups` reports the list set by `setgroups`, forks. In the child it uses only direct system-call wrappers, with no allocation or locks:
  - moves the interface duplicate, one socket-pair end and the optional identity descriptor to fixed numbers (first duplicating each above the highest target with `F_DUPFD`, then `dup2` down, so no move overwrites another), binds descriptors 0-2 to `/dev/null`, and closes every other descriptor in a loop up to the descriptor-table size;
  - sets `RLIMIT_CORE` to 0, `RLIMIT_NPROC` to 1 (soft and hard) and bounds `RLIMIT_FSIZE`, checking each result;
  - calls `setgroups` with the single GID, then `setgid`, then `setuid`;
  - verifies that `getgroups` returns exactly that GID, that real and effective IDs match, and that `setuid(0)` fails;
  - `execve`s the staged copy with fixed arguments (the executable name and `tunnel`) and an empty environment.
  Any failure exits the child with a fixed status. OpenConnect without a script never forks, so the process limit costs nothing. The limit stops the runner forking; a process launched on its behalf by a root service is not bound by it, which is why teardown sweeps the whole UID.
- **Journal, phase 2.** After the fork the helper journals the process ID and start time. A crash between phases leaves nothing running: the runner exits when its socket pair closes, and the interface disappears with the helper's descriptor.
- **Identities.** UIDs and GIDs come from the reserved range 34000...34127, one pair per live engine, recorded in the journal and unique among live engines. Before each launch the helper confirms, through lookups that report errors directly (`getpwuid_r` and `getgrgid_r`, whose return value separates "not found" from "error"; the non-reentrant forms need errno cleared beforehand), that neither a user nor a group record exists for the number. A number with a record, or any lookup error, is skipped. Exhaustion ends the engine with `identityUnavailable`.
- **Secrets.** The helper sends the cookie and certificate passphrase over the socket pair, then drops its copies. The helper unlinks `client.p12` when the runner reports its first TLS connection complete, and at teardown in any case.
- **Start failures.** `engine.start` has already returned `starting`, so failures after it surface as `exitReason`: `runnerUntrusted` (staging or verification), `interfaceUnavailable` (no free unit), `identityUnavailable`, `identityFileFailed` and `launchFailed` (the shim's fixed status).

### Tunnel runner

- Library setup mirrors auth mode, including `openconnect_set_system_trust(vpninfo, 0)` and the full-pin callback, which applies to the tunnel connection and every reconnect. The client certificate path is `/dev/fd/N` for the inherited identity descriptor. The runner also calls `openconnect_parse_url` with the connect URL, `openconnect_override_getaddrinfo` pinned to the gateway address, `openconnect_set_cookie`, and `openconnect_setup_cmd_pipe`.
- The `openconnect_override_getaddrinfo` callback returns memory from `getaddrinfo()` called on the gateway literal with `AI_NUMERICHOST`, because the library frees it with `freeaddrinfo`. Server name indication and the HTTP host still use the URL's host name.
- Sequence: `openconnect_make_cstp_connection`, report "TLS connected", `openconnect_setup_dtls`, then `openconnect_mainloop`. The interface descriptor is attached with `openconnect_setup_tun_fd` inside the handler set by `openconnect_set_setup_tun_handler`, which OpenConnect calls once DTLS or ESP has connected or given up, so the MTU is final. The runner deep-copies `openconnect_get_ip_info` inside that handler and inside the handler set by `openconnect_set_reconnected_handler`, and reports `up` or `metadata` frames from there. No script is configured.
- A watcher thread relays stop frames and socket closure to the command pipe. The runner exits if its socket pair closes.
- The runner redacts its own log output before sending it: an allowlist of message classes, removal of the cookie, form values, username, passphrase and certificate data it holds, and a 256-byte line cap. Distinguishing `ipChangedOnReconnect` and `samlRequired` from other failures that share a return code uses the message class; an unrecognized failure maps to `engineExited`.

### Helper handling of runner output

- The helper treats every runner frame as hostile: frame length capped on bytes read, strict parse, character and length rules for every field, a 16-line diagnostics ring buffer, and a rate limit. The tunnel-to-helper stream has its own frame-length cap, checked on the length prefix before allocation; a hard frame budget over all frame types, charged when the prefix is read; and a cap on reconnect cycles within a rolling window. The runner throttles its own diagnostics below the budget so an honest burst is never a violation. Any violation ends the engine with `engineCrashed`, then kills the runner and sweeps its UID.
- It validates metadata before use or reporting. A frame whose metadata breaks a structural rule below (address class, mask, MTU, domain grammar, address equal to the gateway) fails to decode and is a protocol violation, ending the engine with `engineCrashed`; `invalidMetadata` comes from the helper's cross-engine checks (an address already used by another interface or engine) and from a runner that reports it as its exit reason. The rules:
  - The interface addresses it applies must not be unspecified, loopback, multicast, broadcast, link-local, class E or IPv4-mapped, and must not equal this engine's gateway address (the one `engine.start` pinned, never a value the runner reports), any other live engine's gateway address, or an address of another interface or engine. A runner-reported gateway address that differs from the pinned one is a protocol violation.
  - DNS servers must not be unspecified, multicast or broadcast.
  - Split-include and split-exclude prefixes are only checked for canonical form (host bits zero, valid length). Values such as `0.0.0.0/32` (the local-LAN signal) and `0.0.0.0/0` (full tunnel) are legitimate metadata and are reported unchanged for the split routing PRD to interpret.
  - Masks must be contiguous. MTU is 576...9000, and at least 1280 when an IPv6 address is present. Domains follow the LDH hostname rules and are at most 253 bytes.
- It applies the IPv4 address as a point-to-point `/32` and the IPv6 address as `/128`, never the pushed netmask or prefix, so no route is installed. Pushed masks and prefixes stay in the metadata only.
- Metadata is applied once per `up`. A reconnect whose address differs ends the engine with `ipChangedOnReconnect`; other metadata changes after reconnect are reported, not applied.

### Stop and teardown

- Stop: the helper sends a stop frame, waits up to 5 seconds (a helper constant below the app's 15-second disconnect timeout), then sends `SIGKILL` and reaps the child.
- **UID sweep.** After reaping, the helper sweeps the engine's UID: it forks a sweeper (through the launch shim's drop sequence, without `execve`) that becomes that UID and calls `kill(-1, SIGKILL)`, which reaches every other process running under that UID and nothing else. After reaping the sweeper, the helper lists processes under the UID (`proc_listpids` filtered by UID) only to confirm none survived. If the sweeper dies by a signal or the check finds survivors, the helper re-reads each listed process's UID and sends `SIGKILL` from its own context to those still under the engine UID, then checks again. A UID with any remaining survivor stays out of the pool until a later sweep succeeds.
- It then removes the addresses it applied, closes its interface descriptor (the interface detaches once no process holds it), unlinks `client.p12` by its fixed name, and clears the engine record from the journal.
- The helper records the XPC connection that started each engine and stops those engines when that connection is invalidated.
- Lease removal, recovery and unregister stop the lease's engine and verify it is gone. None of them waits under the coordinator lock: while the engine is still stopping, the operation starts the stop and answers a retryable failure, and the caller retries until the engine is gone. The helper signals the journaled process ID from its own context only if the process ID, start time, a UID inside the reserved range and a path naming a staged runner generation all match; a process ID that matches only some of them is not signalled and is recorded in the helper (surfacing the record needs a helper-to-app channel the wire does not have; carried to M9 or a follow-up, M8 A5). Independently, the UID sweep above runs for every journaled engine UID, and at helper start for every reserved UID that has no user or group record (by the same error-reporting lookup as allocation; a lookup error skips the UID), so any process under an engine UID is killed whatever its process ID, and an account that legitimately owns a number in the range is never touched. They then remove the known files and the lease directory.

### Network metadata

`EngineNetworkMetadata` is a bounded, typed record:

- IPv4 address, netmask and MTU; IPv6 address and prefix length
- Up to 3 DNS server literals of either family
- A default domain and up to 32 split-DNS domains
- Up to 64 prefixes in each of: IPv4 split include, IPv4 split exclude, IPv6 split include, IPv6 split exclude, each a canonical CIDR string
- The gateway address
- An `overflow` flag set when the gateway pushed more entries than a list holds

The app keeps the latest record per attempt in memory and shows it read-only. The split routing and DNS PRD consumes this record; this PRD freezes its shape.

### Runtime and adapter

- `EngineAdapter.makeSession` receives a borrowed lease handle so the session can call engine operations repeatedly: a revocable, non-owning object through which the capability never leaves the runtime. `takeCapability` remains the path for final removal only; after it, every handle call reports the lease released without I/O.
- `AuthenticationPrompt.engineChallenge` carries a `GatewayAuthForm` (no secret values, no field values). `RuntimeCoordinator` gains `submitChallengeResponse` and `cancelChallenge`, tied to profile, attempt and a runner-assigned prompt ID (the gateway form identifier is not unique); a response for another attempt fails with `staleAttempt`, one for an old prompt with `stalePrompt`, and is wiped either way.
- `EngineEventKind` gains `tunnelUp(interfaceName:)`, `metadataReceived`, `reconnecting` and structured failure reasons beside the existing events. `RuntimeFailureCause` gains matching cases: `pinMismatch`, `samlRequired`, `unsupportedForm`, `gatewayUnreachable`, `gatewayRouteUnusable`, `runnerUntrusted`, `interfaceUnavailable`, `identityUnavailable`, `identityFileFailed`, `launchFailed`, `engineCrashed`, `engineExited`, `helperStopped`, `invalidMetadata`, `ipChangedOnReconnect`, `sessionRejected` (the gateway rejected the session cookie). The wire `exitReason` set and both mapping tables are frozen in M1.
- Connecting an OpenConnect profile without its settings fails with `RuntimeError.profileIncomplete` before any credential or helper call.
- `EngineSession.start` returns only after `engine.start` has been sent or the attempt has ended, so the certificate passphrase is still in the attempt's credentials when it is needed; the runtime wipes the credentials when `start` returns, as today.
- The connect timeout (60 seconds) covers each automated phase, including trying several endpoint candidates. It pauses while a prompt waits for the user and restarts when the user answers.
- If OpenConnect gives no signal before a reconnect attempt, `reconnecting` is reported from the progress message class, and an engine without that signal stays `up` until it reconnects or exits.
- The production registry in `Sources/ZeoVPNBar/Composition/AppComposition.swift` installs the OpenConnect adapter; the fake adapter stays test-only. The hygiene scan that forbids any engine conformance under `Sources/` (`noEngineShipsInSources`) becomes an allowlist of exactly the OpenConnect adapter and session, and the production-honesty acceptance test is rewritten to expect OpenConnect installed and OpenVPN still not installed. All three changes belong to M7.

### Display sanitization

Every gateway-derived string shown in the app (form messages, banners, labels, options, diagnostics, domains) has every scalar of general category Cc, Cf, Zl or Zp replaced with U+FFFD, as the app's existing display sanitizer does (this covers C0 and C1 controls, DEL, bidi controls, U+2028, U+2029, zero-width and tag characters). It is length-capped and rendered as verbatim text, never as Markdown.

## Security model

### Threats in scope

- A local process running as the desktop user tries to make the helper execute other code, touch another profile's interface or process, or read secrets.
- A process running as the desktop user swaps the auth runner in a user-writable bundle to receive secrets from the app.
- A malicious gateway sends oversized or hostile forms, metadata, messages or certificates.
- A compromised tunnel runner (after gateway exploitation) tries to reach other profiles, the helper or root, or to make root act on files it controls.
- A crash of the app, helper or runner leaves interfaces, processes or secret-bearing files behind.
- A publicly trusted certificate, or a truncated or wrong pin, is accepted for a pinned gateway.

### Required controls

- Root executes no runner code: the privilege drop happens between `fork` and `execve`, and only a size-bounded, verified root-owned copy is executed. Verification constants are compiled into the verifying executables, never read from bundle files.
- A runner cannot fork, and no process survives under an engine's UID before that UID is reused.
- The app sends no secret to an auth runner whose running code has not been verified.
- Each tunnel runner has its own UID and GID with no directory record and a single supplementary group.
- No shell, script hook, command-line argument or environment variable carries configuration or secrets.
- System trust is disabled; only full-length pins are accepted, on every TLS connection including reconnects; failover never crosses a pin, authentication or SAML failure.
- All gateway- and runner-derived data is bounded and validated before display or use, and only host-length addresses are applied as root.
- Every helper engine action is scoped by the lease tuple and journaled in two phases, intent before creation and process identity right after launch.
- The helper never follows a path or traverses a directory the runner can write.

### Recorded residuals

- The request `Data` delivered by XPC, and Swift-internal copies, cannot be wiped. On the send side the app wipes its own single `Data` copy of an engine frame after the send returns, but XPC's internal copy of the message cannot be wiped.
- The lease capability still travels through a `String` in the codec on every operation; it is 32 random bytes that are useless once the lease is removed.
- The encrypted PKCS#12 copy is readable by same-user processes; its passphrase is exposed to offline guessing if the file is copied.
- Another signed app connection (a second instance, or the app in another user session) can stop engines through `lease.recover` and unregister, which PRD #1 defines as cross-profile authorities of the signed app.
- A compromised runner keeps its UID's reach: world-readable files, shared temporary directories and the network. A sandbox profile is a follow-up.
- Import passes the passphrase to `SecPKCS12Import` as a `CFString`, and Security holds the decrypted key and a `CFData` copy of the file in its own heap; none of these can be wiped.
- Import refuses a `.p12` whose visible MAC or encryption iteration count exceeds 1,000,000, and runs off the profile store, but key bags nested inside an encrypted section hide both their iteration counts and their number until the passphrase is applied, so a crafted file plus the attacker's passphrase can still make one import slow. The follow-up validates the file out of process.
- Importing a `.p12` whose EC key carries explicit curve parameters crashes the app inside `SecPKCS12Import` (an uncaught Objective-C exception, measured on macOS 26), which also stops every engine through connection-bound teardown. Accepted for this PRD; the follow-up validates the file out of process.
- The helper can signal a process by PID only (macOS has no process descriptor), so a PID reused between the helper's last check of a journaled or listed process and `kill(2)` could receive a SIGKILL from root. Every such kill re-checks the process identity immediately before signalling; the window is two system calls.
- A stop that arrives between the supervisor's last pre-send check and sending `tunnelStart` still lets the start go out; the stop follows at once. The secrets reach only the verified runner that attempt launched, which is then stopped and swept.
- The ad hoc marker is retained by a store in `RunnerIdentityRegistry.install`, which no gate checks under optimisation with dead stripping; Development builds retain it regardless.
- The generated identity file's `#error` sees the executables' compilation conditions, not `RunnerTrust`'s package-debug define, so only the signed lane's marker-absence check would catch a future mapping of a signed configuration to the package debug build.
- The gateway exclusion is one-directional: an engine whose pinned gateway equals an address another engine has already applied is not refused at start. Its connection to that gateway then ends locally and its full-pin TLS check refuses whatever answers, so it fails without leaking anything (denial of service to that engine only). A pre-launch check of the pinned gateway against applied addresses would close it.
- Downgrading to a helper that only understands journal schema v1 puts that helper in degraded mode; downgrade is unsupported and release notes say so.
- The auth runner cannot interrupt synchronous name resolution, certificate file reads or PKCS#12 MAC and decryption through the public OpenConnect API; their duration depends on the system resolver and the disk, and the app's kill after a cancel grace bounds them (M3 A3).
- OpenConnect keeps at most three GlobalProtect DNS servers and discards the rest without a signal, and only the first GlobalProtect search suffix is kept (M3 A4).
- Libopenconnect keeps internal copies of submitted answers, passwords and the cookie that its public API cannot wipe (M3 A1).
- If the command pipe cannot be created, the incomplete OpenConnect instance is leaked until the single-attempt runner exits; the library constructor's own error path can still close descriptor 0, which is `/dev/null` in the deployed runner (M3 A6).
- `SecPKCS12Import`, which validates an imported certificate, refuses PBES2/AES-256 PKCS#12 exports from GnuTLS and LibreSSL with `errSecDecode` even though their MACs verify and the engine could read them; the legacy SHA1/3DES/RC2 form imports (measured, synthetic keys). M9 checks the maintainer's real file; a follow-up decides whether to validate with the bundled GnuTLS instead (M7 A7).
- One full ThreadSanitizer run froze with every sampled thread waiting in the sanitizer's slot lock and no launch, kill or wait stack; it did not recur in nine later full runs, including the M7 merge gate. Unexplained, not shown harmless (M7 A9).
- An M3 runner test (`aResolutionFailureTriesTheNextCandidate`) once failed with EAGAIN, inferred to be its fixture's 15 s receive timeout under host load; not reproduced (M7 A6).
- `ProfileStore.upsert` updates its in-memory catalog only after the profiles file is renamed, fsynced and backed up, so a fault after the rename leaves memory behind disk until the next load. Pre-existing PRD #1 behaviour; the M8 UI keeps imported copies until restart in that case, and a follow-up reconciles the store (M8 A11).
- Sanitized gateway text can still carry unlimited combining marks per character, which may draw over neighbouring rows; checked in M9's local app lane (M8 audit).

## External facts resolved

Source reading at OpenConnect master `70d1e79` and tag `v9.21` (`8b702bf`, released 2026-06-16), GnuTLS master, and XNU `main` as fetched 2026-09-26. Nothing below has been run against a live gateway yet.

- `openconnect_setup_tun_fd` accepts an externally created descriptor and handles the 4-byte address-family header used by `utun` on macOS. The main loop delays the setup-tun handler until DTLS MTU detection or GlobalProtect ESP has settled.
- XNU checks for root only when the `utun` control socket connects, not on reads and writes, and destroys the interface when its last socket reference closes. An explicit unit is attempted once and returns `EBUSY` if taken; `sc_unit` N + 1 creates `utunN`. The 65,536 limit bounds only automatic allocation.
- With no script configured OpenConnect executes nothing and does not close a caller-owned descriptor. `openconnect_get_ip_info` exposes addresses, up to 3 DNS servers, domains and split routes; the header says its pointers are no longer valid once the main loop starts and that calling it from another thread is unsafe, so the runner copies them inside the synchronous callbacks.
- System trust is enabled by default in the library, and the peer-certificate callback runs only when normal verification fails. The command line disables system trust when `--servercert` is given; library users must do so themselves.
- GlobalProtect gateway mode goes straight to the gateway prelogin and login. A second factor arrives as a second auth-form callback with form identifier `_challenge`, reusing the password field object. The cookie obtained by authentication can be used to connect. A missing HIP report only logs a warning. A gateway that requires SAML fails before the password form with a generic error code.
- For AnyConnect with a client certificate, the tunnel connection and every reconnect present the certificate again; the DTLS channel does not need it. Loaded credentials persist until the session object is freed. The certificate must be a file path or PKCS#11 URL; no API loads it from memory. There is no macOS Keychain identity support.
- The pin is base64 of the SHA-256 of the SubjectPublicKeyInfo and is matched by prefix with a four-character minimum.
- GnuTLS library constructors stat and read the compiled-in system configuration file before `main`.
- OpenConnect is LGPL-2.1-only; GnuTLS is LGPL-2.1-or-later; nettle and gmp are dual LGPL-3.0-or-later / GPL-2.0-or-later; libxml2 (system) is MIT.
- `Contents/Helpers/` is Apple's documented location for a helper tool in a macOS bundle.
- A universal Mach-O has one code directory, and so one code-directory hash, per architecture slice.

## Milestones

### Phase 0: Contract seed

| ID | Milestone | Dependencies | Primary files | Validation |
|---|---|---|---|---|
| M1 | [x] Reopen and re-freeze contracts (complete 2026-09-27 at `da8a25e`; design frozen in `.claude/agent-briefs/prd-3-m1.md` A1-A6): OpenConnect profile settings with full grammar; operation protocol v2 operation, payload and error types including the parsed engine-request seam; `EngineNetworkMetadata`; `GatewayAuthForm` and `ChallengeResponse`; runtime lease handle, challenge API, event and failure cases; `CleanupStep.removeClientIdentity` with a driver stub; the move-only engine-start request type and its frame-decode entry point; the runner-constants injection API and verifier signatures (stubs in the shared `RunnerTrust` module); the debug-only `ZEOVPN_ADHOC_RUNNER` define on `RunnerTrust`; the `EngineRunnerProtocol` schema and codec API (stub bodies); the move-only secret builder; the lease handle and engine service protocol; the source-scan spawn allowlist; the noncopyable-secret gate entries and checks; the `build:release` gate target; the Swift floor (`swift-tools-version: 6.3`) and the CI toolchain pin; `Package.swift` (every target and test target Phase 1 needs) and Xcode target skeletons | PRD #1 M6 | `Sources/VPNCore/**`, `Sources/PrivilegedIPC/**`, contract files, the lease handle and the exhaustive switches in `Sources/VPNRuntime/**`, the `CleanupStep` definition and its switches in `Sources/ProfileStore/CleanupManifest.swift`, the frame-decode entry point and engine encoders in `Sources/PrivilegedIPCCodec/` (stub bodies), engine client stubs in `Sources/HelperClient/PrivilegedHelperClient+Engine.swift`, the operation switches in `Sources/ZeoVPNHelper/HelperRequestRouter.swift` and `LeaseCoordinator.swift`, the switches in `Sources/ZeoVPNBar/Model/{ConnectControl,UIMessage,AppModel+Store}.swift`, new `Sources/EngineRunnerProtocol/**`, `Sources/RunnerTrust/**`, `Sources/ZeoVPNHelperLaunch/**`, `Sources/COpenConnect/**`, `Sources/OpenConnectRunner/**` and `Sources/OpenConnectEngine/**` (skeletons), `App/OpenConnectRunner/main.swift`, `Package.swift`, `ZeoVPNBar.xcodeproj`, `Scripts/check-noncopyable-secrets.sh`, `Taskfile.yml` and `.github/workflows/test.yml` (the `build:release` target and job, and the CI toolchain pin), the Swift floor in `Package.swift` with `docs/installation.md` and `docs/troubleshooting.md`, `Tests/IntegrationTests/RepositorySourceScanTests.swift`, the hygiene scans, the contract-pinning and negotiation tests and test engine doubles listed below; exact list in the M1 brief, amendment A1 | Contracts compile with stub implementations that fail closed; existing suites pass with the listed tests updated; profile-settings and value grammar tests pass; `task build:release` passes |

M1 updates these existing tests, which pin the contracts it reopens:
- `operationAndErrorAllowlistsAreExact` and the protocol-version assertion in `wireContractFreezesEnvelopeAndLimits` (`Tests/PrivilegedIPCTests/PrivilegedIPCContractTests.swift`);
- `profileExtensionsRemainNullOnlyInM1` in `Tests/VPNCoreTests/VPNProfileTests.swift`;
- the negotiation tests that assume version 1 is the helper's highest (in `HelperRouterTests`, `EndToEndTests`, `WiringTests` and `SecretSentinelTests`);
- the tests that emit or compare the payload-less engine challenge (`CredentialJourneyAcceptanceTests`, `StaleEventTests`, `HygieneAcceptanceTests`);
- the helper and UI hygiene scans that gain the `ZEOVPN_ADHOC_RUNNER` ban;
- the seven compiled test engine doubles, and their seven sessions, whose `makeSession` signature and protocol requirements change. Two classes are named `FakeEngineAdapter`: one in `Tests/VPNRuntimeTests/Support/` and one in `Tests/ZeoVPNBarUITests/Support/`. The other five are `Acceptance.Engine`, `IntegrationEngine`, `BoxProbeEngine`, `SlowStartEngine` and `AccEngine`.

M1 also replaces the repository-wide process-launch ban with an allowlist keyed by rule and exact path, for exactly two launch sites: `Sources/ZeoVPNHelperLaunch/launch.c` and `Sources/OpenConnectEngine/AuthRunnerLauncher.swift`. It extends the forbidden-API scan to C sources and adds the missed launch tokens, matched in both call and value position (an identifier assigned or passed as a function value counts). M5 and M7 each add the existence and positive-match assertion for their own launch site as an authorized edit to `Tests/IntegrationTests/RepositorySourceScanTests.swift`. M1's edits outside contract directories are limited to adding cases, signatures and stubs so the tree compiles; the owning milestones implement them.

### Phase 1: Parallel implementation

| ID | Milestone | Dependencies | Owned files | Validation |
|---|---|---|---|---|
| M2 | [x] OpenConnect artifact (complete 2026-09-27; the CI stack job has not run while the repository is private, and the signed-path checks wait for the signed lane): pinned universal build, licence inventory, runner tool target, ad hoc runner signing in Development, identity-constants generation and hand-off, bundle checks, CI build and cache | M1 | `Scripts/build-openconnect.sh`, `ThirdParty/**`, the runner target, licence resources and the constants script phase on the app and helper targets in `ZeoVPNBar.xcodeproj`, `App/ZeoVPNBarApp/main.swift`, `App/ZeoVPNHelperDaemon/main.swift`, `Configurations/Development.xcconfig`, `Scripts/verify-app-bundle.sh`, `.github/workflows/test.yml`, `Taskfile.yml`, and an authorized `Package.swift` edit limited to `COpenConnect` linker settings | Both architectures build from pinned hashes; `task test` depends on the locally built OpenConnect stack, cached by source hash; the constants step generates per-architecture hashes for signed and ad hoc builds; the bundle check asserts placement, signing order, no entitlements, hashes matching the runner slices, no ad hoc marker in Integration or Release, and no build-prefix paths |
| M3 | [x] Runner (complete 2026-10-02; brief `.claude/agent-briefs/prd-3-m3.md`, amendments A1-A8): auth and tunnel modes, trust and pin enforcement, form mapping and autofill table, metadata and redaction | M1, M2 (may start against the headers before M2 lands); frame-exchange validation after M4 | `Sources/OpenConnectRunner/**`, `Sources/COpenConnect/**`, `Tests/OpenConnectRunnerTests/**` | Auth mode against a local fake gateway: AnyConnect password, AnyConnect certificate, GlobalProtect gateway with challenge, CA-trusted certificate with the wrong pin rejected, SAML-required, SSO field, oversized form, failover-eligible and ineligible errors, the route-unusable probe; redaction sentinels |
| M4 | [x] Codec and client (complete 2026-09-27) for operation protocol v2, including the secret-aware parse path and v2 golden bytes; implementation of the `EngineRunnerProtocol` codec frozen by M1 | M1 | `Sources/PrivilegedIPCCodec/**`, `Sources/HelperClient/**`, `Sources/EngineRunnerProtocol/**`, `Tests/PrivilegedIPCCodecTests/**`, `Tests/HelperClientTests/**`, `Tests/EngineRunnerProtocolTests/**` | Golden bytes for every v2 request and response and every runner frame type; grammar, canonical chunking and budget limits; no `String` or growable buffer created for any secret path in parsing or encoding, on every channel; declared-length checks before allocation; v1/v2 negotiation and skew |
| M5 | [x] Helper engine supervisor (complete 2026-09-27 for everything a non-root harness can prove; the root-only behaviour is proven in M9's privileged local lane): staging and verification, interface allocation, C launch shim, identity reservation, identity file, metadata validation and host-address application, journal v2, asynchronous stop, connection-bound teardown, recovery | M1; frame-exchange validation after M4 | `Sources/ZeoVPNHelper/Engine/**`, `Sources/ZeoVPNHelperLaunch/**` (C shim), `Sources/RunnerTrust/**` and `Tests/RunnerTrustTests/**` (the shared runner verifier), and in `Sources/ZeoVPNHelper/**`: the router's operation switch (`HelperRequestRouter.swift`), the coordinator seam, `LeaseCoordinator.swift`, the connection bootstrap and `HelperServiceFactory.swift`, the lease journal, lease store and lease file system; their tests | Non-root harness with injected spawn, control-socket, process-list and directory seams: staging size and symlink rejection, signature and hash rejection, `conflict`, non-blocking status and stop, identity reservation with user and group records and lookup errors, the UID-wide process sweep and quarantine, connection-invalidation teardown, metadata rejection cases, a cross-lease attempt ID answering `notFound`, two-phase journal recovery after a simulated crash, journal v2 migration; `RunnerTrust` controls including the swapped-file child |
| M6 | [x] Profile extension persistence and client identity store (complete 2026-09-27; certificate import requires macOS 15) | M1 | `Sources/ProfileStore/**`, `Tests/ProfileStoreTests/**` | Extension round-trip and rejection fixtures; identity import limits, permissions, no-follow and size rejection; removal and orphan sweep; cleanup manifest v3 migration from v1 and v2; a test pins on its own that the store refuses the `removeClientIdentity` step before v3, not only through the manifest encoder (M1 review finding) |

Before the Phase 1 worktrees are cut, a small seam commit on the PRD branch (2026-09-27 design wave) adds fail-closed stubs for the codec functions M5 consumes from M4 (engine status and stop payload decoders, and the three engine result encoders and decoders) and freezes the ad hoc marker string M2's bundle check asserts. M4 implements those stubs. M5 merges after M4, because M4's real decode changes what two M5-owned router tests observe.

### Phase 2: Sequential integration

| ID | Milestone | Dependencies | Primary files | Validation |
|---|---|---|---|---|
| M7 | [x] OpenConnect adapter and runtime challenge support (complete 2026-10-03, merge `d394142`; brief `.claude/agent-briefs/prd-3-m7.md`, amendments A1-A10): auth-runner launch and verification, failover, challenge submit and cancel, engine operations through the client, cleanup executor for client identities, production registry wiring | M3, M4, M5 (`RunnerTrust`), M6 | new `Sources/OpenConnectEngine/**`, `Tests/OpenConnectEngineTests/**`, `Sources/VPNRuntime/**`, `Sources/ZeoVPNBar/Composition/AppComposition.swift`, the `noEngineShipsInSources` scan in `Tests/VPNRuntimeTests/Acceptance/HygieneAcceptanceTests.swift`, `Tests/ZeoVPNBarUITests/Acceptance/ProductionHonestyAcceptanceTests.swift`, tests | Concurrent profiles; after `cancel`, a runner that sends no terminal frame within a short grace (about 2 s) is killed with SIGKILL and reaped, and the attempt ends as cancelled (M3 A3); runner verification failure, stale-form rejection, failover and its codes, stop during auth and tunnel, credential wiping, identity cleanup, the engine allowlist and the rewritten honesty test |
| M8 | [x] (complete 2026-10-05, merge `5583a83`; brief `.claude/agent-briefs/prd-3-m8.md`, amendments A1-A12) UI: OpenConnect profile editor, identity import, challenge prompt, interface and metadata display, diagnostics view; carried from M7: `AppModel+Store.swift` saveDraft `.edit` must keep `backendExtension` (an edit now drops it, and the sweep would delete the released identity), the editor explains that GlobalProtect portal-mode gateways must be listed as endpoints (M7 A2), and the UI consumes `RuntimeCoordinator.connectionDetails` and its observer (M7 O3) | M7 | `Sources/ZeoVPNBar/**` except `Composition/AppComposition.swift`, focused UI tests | Editor validation, prompt flows, sanitization of hostile text, no secret in view-state snapshots |
| M9 | [ ] End-to-end verification, privileged local lane, documentation | M2, M5, M8 | integration tests, scripts, `docs/**`, `CONTRIBUTING.md`, `README.md`, and an authorized `Package.swift` edit adding the privileged-lane harness executable under `Tests/**` | Client-to-helper engine integration in process; carried from M3: the degraded-start reserved-UID sweep with a corrupt journal and a planted survivor (Phase 1 auditor item 10), a natural kernel EADDRNOTAVAIL for the route probe, and the identity descriptor read as the dropped UID; sentinels across every channel; root lane results recorded; carried from M7: import the maintainer's real client certificate and record the result, documenting re-export in the legacy PKCS#12 form if import refuses it (M7 A7); carried from M8: hosted accessibility verification of the gateway prompt, details and diagnostics views with a trusted-host accessibility client (A6), the combining-mark overdraw check, the portal-mode endpoint explanation in the docs (M7 A2), and the helper's partial-PID-match records if a channel is added (A5); docs describe only implemented behaviour |

M1 is a single owner and freezes contracts before any Phase 1 work starts. Phase 1 milestones own disjoint files. The app-to-helper engine path first runs end to end in M9, because M7 exercises the helper through the client against a scripted helper, as PRD #1 M6 did.

## Validation strategy

### Required in CI

- Everything PRD #1 requires, still passing
- The OpenConnect build from pinned sources, both architectures
- Auth runner against a local fake gateway (unprivileged), including the wrong-pin case with a CA-trusted certificate
- Helper supervisor with injected spawn, control-socket and address seams
- v2 golden bytes, grammar and budget limits, skew, and secret sentinels
- The source-scan launch allowlist, covering Swift and C sources

### Privileged local lane (root, unsigned development build)

No build configuration defines `ZEOVPN_LIVE_XPC`, so a debug app composes an unavailable helper transport (`UnavailableHelperTransport`) and cannot reach any helper; this lane therefore runs as a root in-process harness (a debug test executable under `Tests/**`, built as the desktop user into its own build path and then only the built product run with `sudo`, so no root-owned build directory is left behind) that links the helper engine supervisor and the helper codec path, against the Development-built, ad hoc signed runner. The auth side stays unprivileged: the OpenConnect adapter and its auth runner run in a separate process as the desktop user, which hands the harness the auth result over a local socket pair, so no gateway traffic is parsed as root even in the lane. The harness passes the runner's per-architecture hashes to both verifiers through the same injection used by the two `main.swift` files. That injection selects no verification path of its own; the path is fixed by the compile-time rule above.

- Create interfaces at units 256 and above with a real control socket, share them with a runner, and confirm each interface disappears after the runner is reaped and the helper closes its descriptor, including after `SIGKILL`
- Confirm the drop before `execve` on macOS 14 and on the current release: a UID and GID with no directory record, a single group, `setuid(0)` failing, a runner unable to signal a sibling runner, and the fallback path
- Run a test runner that tries to fork: the fork fails under the process limit, and a survivor planted under the engine's UID is killed by the sweep before the UID is reused
- Confirm that setting an IPv6 `/128` and an IPv4 point-to-point `/32` installs no route beyond the host route, and that removal leaves nothing
- Confirm `/dev/fd/N` works as OpenConnect's certificate path for the engine-owned 0400 `client.p12`, including an in-session reconnect and a wrong-passphrase attempt; if not, switch to the fallback in Open questions
- Run two tunnels against the maintainer's real gateways and record sanitized results (dates, macOS version, pass or fail per profile, measured cookie length and whether each cookie matches the `cookie` grammar, no hosts or names)

### Live daemon lane

Inherits PRD #1's blocked lane: the same checks through the registered, signed and notarized helper.

## Success criteria

- A GlobalProtect gateway profile with a second factor and an AnyConnect profile with a client certificate each reach `up` with the pushed host address and MTU, concurrently, from the app.
- No login password or second-factor answer reaches the helper, and no secret appears in any process argument, environment, log, journal, diagnostic or persistent file other than the encrypted PKCS#12 copy, proven by sentinel tests.
- Killing the app or a runner leaves no interface, process or identity file behind. Killing the helper leaves no interface or process, and any identity file is removed when the helper next starts and recovers.
- A server presenting a publicly trusted certificate that does not match the pin is rejected.
- Captured routes, DNS servers and domains are available as validated metadata for the split routing and DNS PRD.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| The universal static build of gmp and nettle fails on one architecture | M2 slips | Build per architecture and combine; disable assembly if needed |
| LGPL review rejects static linking or hardened library validation | Release blocked | Keep the dynamic-library fallback free of contract changes; legal read before the distribution PRD |
| Setting an unrecorded UID and GID fails on some macOS version | Isolation weaker | The privileged local lane verifies it; fallback to one dedicated system user |
| A future macOS or a bound directory assigns a number in 34000...34127 | ID collision | Directory check for user and group records before every launch; skipped numbers |
| The gateway requires the client certificate in ways the source reading missed | Certificate profile fails | The privileged local lane runs the real certificate profile before M9 closes |
| A gateway starts enforcing HIP | GlobalProtect profile drops shortly after connect | Report the drop with a specific code; HIP support is a follow-up PRD |
| On macOS 14, `SecPKCS12Import` without `kSecImportToMemoryOnly` (available from macOS 15) writes the imported identity into the user's keychain; the passphrase must also be passed as a `CFString` | An identity copy lands in the keychain; an unwipeable string copy of the passphrase | Certificate import requires macOS 15 and is refused on macOS 14 (2026-09-27 decision); M6 records the `CFString` copy as a residual |
| A real cookie exceeds 4,096 bytes | Connect fails | Measured in the privileged lane; raising the limit needs a chunked field like `pkcs12Chunks` |
| Without routes and DNS the tunnel is not yet useful | Delayed user value | The split routing and DNS PRD is authored next |

## Open questions

- Does launchd re-validate the helper's code signature at each launch? This decides whether the helper itself should follow the runner's staging rule; answering it does not change this PRD's contracts.
- If `/dev/fd/N` does not work as OpenConnect's certificate path, the fallback is a root-owned, traverse-only (0711) directory outside the lease store, holding one file per engine named by lease ID, owned by the runner's UID with mode 0400. The runner cannot write the directory, so it cannot swap entries; the helper removes exactly that name, descriptor-relative and no-follow.
