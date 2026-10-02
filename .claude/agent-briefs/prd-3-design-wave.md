# PRD #2 design wave: OpenConnect engine

Durable brief for authoring `prds/2-openconnect-engine.md`. Tracked path (not
gitignored). Work branch `feature/prd-2-openconnect-engine`, worktree
`../zeo-vpn-bar-prd-2`, base `origin/main` @ `4bf69ce`.

**Public repository rule:** no private company names, hosts, users, pins, routes,
or credentials in this file, the PRD, or any report quoted into either. Use
`Work VPN`, `Profile A`, `vpn.example.com`.

## Goal of this wave

No code. Produce the facts and options the lead needs to run a design
discussion with the user, then write the PRD. Scope from `docs/prd-plan.md`
§"2. OpenConnect engine". Foundation context: `prds/1-secure-application-foundation.md`.

## Required behaviour (from the maintainer's current workflow, name-free)

The PRD must replace an existing shell workflow that runs two OpenConnect
tunnels concurrently:

- **Profile A, GlobalProtect gateway mode:** `--protocol=gp --usergroup=gateway`
  (the portal endpoint fails on `getconfig.esp`, so auth goes straight to the
  gateway). Username + password typed interactively, then an interactive
  second-factor challenge (push/passcode prompt answered on the form). Not
  browser SAML even though prelogin advertises it. HIP enforced but currently
  accepted without a report (no `--csd-wrapper`). Primary endpoint plus a
  fallback endpoint, each with its own host and port.
- **Profile B, AnyConnect-compatible mode (default protocol):** PKCS#12 client
  certificate file + its passphrase + a login password (fed on stdin today).
  All three must move to Keychain / app-owned storage.
- Both pin the server certificate (`--servercert pin-sha256:...`).
- Each tunnel forces an explicit `--interface=utunN` with N above 255, because
  macOS vendor NetworkExtension clients leak utun units and OpenConnect only
  scans utun0-255. Our helper must own and release its interfaces.
- Before connect, a stale /32 host route to the gateway pinned to an interface
  with no IPv4 address is removed (it causes EADDRNOTAVAIL after roaming).
- Runs as root via sudo today; background mode uses `--background` + pidfile;
  stop = SIGTERM by pidfile.
- Routes/DNS are currently applied by OpenConnect's default script plus an
  external DNS fix-up; the app will own split routing/DNS in PRD #4. PRD #2
  must not freeze route/DNS policy, but must say how engine-pushed network
  metadata is captured and handed off.

## Questions for the wave

A. **Process model / privilege boundary** (architect). Today the helper only
   negotiates, reports health, and manages profile-scoped leases. How does an
   OpenConnect session get root-only resources (utun, routes) without the helper
   becoming "run arbitrary commands as root"? Options to evaluate at least:
   1. Helper spawns the `openconnect` CLI as root with an allowlisted argv built
      from a typed request; secrets over a pipe; `--script` pointing at a
      helper-owned script (or `--script-tun`/no script) to capture config.
   2. Helper creates the utun and passes the fd to an UNPRIVILEGED engine
      process (app-owned XPC service or child) that links libopenconnect and
      uses its tun-fd API; the helper later applies routes/DNS from structured
      metadata.
   3. Any better option you find.
   Compare on: root attack surface, secret exposure (argv/env/files), interactive
   auth (forms, second factor), crash/cleanup ownership per profile, concurrency,
   packaging/signing, testability in CI without root.

B. **Acquisition and licensing** (fact-checker + architect). Bundle vs
   system-installed OpenConnect (e.g. Homebrew under a user-writable prefix run
   by a root helper). License of openconnect and its crypto/XML deps as relevant
   to bundling in a signed app. Universal (arm64+x86_64) build feasibility.

C. **Auth flow mechanics** (fact-checker). What OpenConnect exposes for:
   non-interactive form filling (stdin, `--passwd-on-stdin`, `--non-inter`,
   `--form-entry`), libopenconnect `process_auth_form` callbacks, the
   `--authenticate` / `--cookie-on-stdin` split and whether it works for `gp`
   gateway mode, PKCS#12 with passphrase without writing a decrypted key to disk,
   server-cert pinning, `--interface` on macOS, script environment variables
   carrying routes/DNS (`CISCO_SPLIT_INC`, `INTERNAL_IP4_DNS`, etc.).

D. **Codebase seams** (architect). Which existing types the engine plugs into:
   the engine adapter protocol and credential-slot descriptors in
   `Sources/VPNRuntime/**` / `Sources/VPNCore/**`, the helper operation set in
   `Sources/PrivilegedIPC/**` + `Sources/ZeoVPNHelper/**`, the lease model, and
   what must change (new helper operations, protocol version bump, new targets,
   `Package.swift`, Xcode project).

## Roster

- units: 0 — design wave, no implementation
- architect: dispatched at 4bf69ce (A, B-design, D) — REPORTED 2026-09-26: recommends 3b
  (project-owned runner linking bundled libopenconnect; unprivileged auth mode spawned by
  the app, tunnel mode spawned by the helper with an inherited utun fd, then privilege drop).
  Open facts F1-F9 handed to fact-checker; 11 user decisions listed (see §Architect report).
- fact-checker: dispatched at 4bf69ce (B-facts, C) — REPORTED 2026-09-26 incl. F1-F9 follow-up
- reviewer: closed for this wave — no draft exists yet; dispatched on the PRD draft
- auditor: closed for this wave — dispatched on the PRD draft (privilege boundary review)
- coder, tester, documenter: closed — PRD authoring only, no code

## Architect open facts F1-F9 (added 2026-09-26, for fact-checker)

- F1. gp gateway mode: does obtain_cookie / `--authenticate` yield a cookie that set_cookie / `--cookie-on-stdin` can connect with, including HIP with no csd-wrapper?
- F2. AnyConnect with client cert: does CSTP/DTLS handshake or reconnect need the client cert again after cookie handoff? (If yes, tunnel mode needs the PKCS#12 + passphrase.)
- F3. Can openconnect_set_client_cert load PKCS#12 from memory or `/dev/fd/N` without a decrypted key on disk?
- F4. Does mainloop survive a privilege drop after setup_tun_fd + CSTP connect (DTLS/ESP rekey, reconnect after roaming, gp ESP)?
- F5. Maximum cookie length for gp and AnyConnect vs the 4,096-byte wire string limit.
- F6. setup_tun_fd / `--interface utunN` for N>255 on macOS 14+; is the utun destroyed when the last fd closes?
- F7. Does a gp push/passcode challenge arrive as a second process_auth_form call with structured fields?
- F8. Does launchd/BTM re-validate an SMAppService BundleProgram signature at launch?
- F9. Licences: OpenConnect, GnuTLS vs OpenSSL, nettle/gmp, libxml2, p11-kit when bundled as signed dylibs.

## Architect report (2026-09-26, summary; full text in the lead's session)

Recommended 3b. Seams: EngineAdapter has no network-metadata event and makeSession gets no lease
handle; CredentialSlotKind lacks blob/one-time kinds; engineChallenge carries no payload and there
is no submit-response API; profile backendExtension is inert (always throws); PrivilegedIPCService
is Data-only request/response (no fd transfer, no push); journal schema v1 has no pid/utun fields;
lease dirs are removed non-recursively. Homebrew prefix is user-writable, so root exec of it is
rejected. Draft phases: Phase 0 contracts -> Phase 1 parallel {artifact build, runner, codec v2,
helper supervisor, app adapter, profile persistence} -> Phase 2 {runtime challenge, UI, integration}.

## Fact-checker report (2026-09-26, summary; citations at openconnect master @70d1e79, v9.21 = 8b702bf)

- setup_tun_fd accepts an external utun fd; XNU checks root only at utun connect; kernel detaches
  the utun when the last fd closes; units > 255 valid (ctl_maxunit 65536). Explicit `--interface`
  makes one attempt, no fallback; auto scan covers utun0-253.
- No script -> nothing executed, caller owns the fd; `openconnect_get_ip_info` gives structured
  addr/dns/domain/split includes/excludes.
- GP gateway mode goes straight to prelogin/login; second factor = second process_auth_form call
  with auth_id `_challenge`, PASSWORD field. `--authenticate` / cookie split works for gp (source +
  docs, untested). Missing HIP only warns. If the gateway prelogin advertises SAML, openconnect
  fails before the password form (operator check with -vv).
- F2: the tunnel (CSTP) connect and every reconnect present the client cert when one is set; the
  tunnel process must get the PKCS#12 path + passphrase. DTLS needs no cert.
- F3: cert must be a file path (or pkcs11: URL); no in-memory API; stays encrypted on disk.
  Passphrase via openconnect_set_key_password (never argv). No macOS Keychain identity support.
- F4: mainloop needs no root after the tun fd exists (NetworkManager runs it unprivileged).
  No attempt-reconnect callback without a script (verify before designing around it).
- F5: no client cookie limit beyond the CLI's 4096-char stdin cap; measure per profile.
- Pin: prefix match with 4-char minimum; app must require the full 44-char value.
- `--background`/pidfile unsuitable for supervision. Default vpnc-script changes global DNS.
- Licences: openconnect LGPL-2.1-only; GnuTLS path avoids OpenSSL question; hardened-runtime vs
  LGPL §6(b) relink right needs a legal opinion. Universal build untested.
- F8 (launchd re-validation of BundleProgram signature): UNVERIFIED.

## User decisions (2026-09-26, verbatim choices)

1. Process model: split runner (3b) — project-owned runner linking bundled libopenconnect; unprivileged
   auth mode spawned by the app; tunnel mode spawned by the helper with inherited utun fd, then drop.
   Per F2, tunnel mode also receives the PKCS#12 path + passphrase (never argv/env).
2. Acquisition: bundle OpenConnect 9.21 built from source with GnuTLS, universal, signed in the app.
   LGPL notice/source obligation; hardened-runtime vs LGPL relink needs a legal read before release.
3. PKCS#12: app imports a copy into app-owned storage (0600, opaque name), passphrase in Keychain.
4. Networking: capture only (address + MTU applied; pushed routes/DNS/domains recorded as typed
   metadata for PRD #4). Author PRD #4 next.
5. App quit/crash: helper tears the profile's tunnel down.
6. Cookies: memory only.
7. Stale gateway /32 cleanup: moves to PRD #4; PRD #2 surfaces the connect failure clearly.
8. Diagnostics: fixed codes + allowlisted, redacted engine text per profile.
9. Privilege drop: per-profile UID from a reserved range, no directory record; verify on macOS 14+,
   fallback to a dedicated system user.
10. Reopen VPNCore, PrivilegedIPC (op protocol v2, wire v1), VPNRuntime, helper journal v2,
    Package.swift, Xcode project — explicitly, Phase 0 single owner re-freezes.
11. Scope: AnyConnect + GlobalProtect only; endpoint failover included; no HIP/CSD; no SAML.

## PRD authoring (2026-09-26)

- Issue is #3 (not #2: #2 is a Renovate PR). PRD file: `prds/3-openconnect-engine.md` in the MAIN
  worktree, untracked until review lands; commit straight to main per prd-create.
- Review round 1 against snapshot sha256 ce83618c (scratchpad copy, not the live file).
- Lead design choice beyond the user decisions (flag to user): runner drops to the per-profile UID
  BEFORE reading any input (not after CSTP connect), so the encrypted PKCS#12 reaches it as bytes via
  engine.start and a short-lived 0600 file in a per-lease dir it owns; runner statically linked.

## Roster (PRD review round 1)

- reviewer: dispatched on snapshot ce83618c — REPORTED: B1 AuthenticationPrompt name clash; B2 M1 breaks contract-pinning tests; B3 v2 goldens belong to M4; B4 new CleanupStep breaks VPNRuntime from M6; B5 source-scan bans spawn APIs; B6 metadata bounds exceed wire array/node limits; B7 encoded size can exceed 65,536; B8 journal-before-spawn impossible, needs two-phase; B9 stale-route code missing; N1-N14 (router lock, stop timing, secret lifetime across challenge, runner cannot traverse lease dir, UID/GID range and exhaustion, parser exception mechanism, oneTimeResponse unused, extension encoding, bounds, unvalidated reqs, coupling, RuntimeFailureCause, user-decision-1 deviation)
- auditor: dispatched on snapshot ce83618c — REPORTED: B1 pin bypass (system trust); B2 GnuTLS ctor reads config as root pre-main; B3 swapped auth runner gets secrets; B4 unbounded staging copy; B5 IPv6 prefix installs route, address validation; B6 utun reuse race; B7 per-lease dir unusable + dangerous cleanup; B8 secrets transit root, codec parses to String; N1-N12
- fact-checker: re-dispatched on snapshot ce83618c — REPORTED: no blocking; fixes FC1 UID range (Apple uses 400,441), FC2 system trust must be off + validate callback in both runners, FC3 attach fd and report up/MTU inside setup-tun handler, re-read metadata on reconnect, sc_unit=N+1, helper closes its fd copy, cancel relayed by runner watcher thread, samlRequired/ipChanged need message-class matching, SSO_TOKEN form kind, build-script GnuTLS switches
- architect: idle; not re-dispatched (its design is what is being reviewed; reviewer covers fit)

## User decisions round 2 (2026-09-26, after review round 1)

12. Cert to tunnel: encrypted .p12 bytes in engine.start; helper writes a root-owned file and passes an
    open descriptor (/dev/fd/N); fallback per-engine 0700 dir owned by runner UID under a traverse-only
    parent. Supersedes "tunnel runner receives the PKCS#12 path" in decision 1.
13. Auth runner trust: app verifies the running (unreaped) child's code signature before sending secrets.
14. Root secrets: narrowed promise. Login password and second-factor answers never reach root; cookie,
    certificate passphrase and encrypted .p12 transit the helper as opaque bytes (secret-aware parse path).
15. Launch: helper C shim forks, drops UID/GID, verifies, then execs; no runner code runs as root.

Round 1 disposition: all reviewer B1-B9, auditor B1-B8, fact-checker FC1-FC3 accepted into revision r2.

## Review round 2 (snapshot eac1a8ed)

- auditor: REPORTED. Round-1 B1-B8 fixed. New Blocking: R1 runner fork survives teardown (RLIMIT_NPROC=1,
  UID-wide sweep before reuse, forking-runner lane test); R2 app Info.plist cdhash/Team ID is an unsigned
  on-disk file (use source constants in the app executable). Non-blocking N-a fallback dir contradicts
  control + LeaseStore mode checks; N-b helper re-encodes secrets into runner frames as String; N-c
  directory check must fail closed; N-d per-arch cdhash; N-e metadata address rules scoped to applied
  fields; N-f helper can't know endpoints.
- reviewer: REPORTED. Round-1 all fixed (six→five doubles). New Blocking: B-new-1 Development build unsigned so lane cannot launch runner; B-new-2 GatewayAuthForm maxima exceed frame/node limits; B-new-3 M1 must also edit ConnectControl.swift (RuntimeFailureCause switch) and ProfileStore CleanupManifest.swift; B-new-4 noEngineShipsInSources + production-honesty tests + AppComposition need one owner; helper-killed identity-file sentence false. NB: LeaseCoordinator.swift + HelperServiceFactory.swift missing from M5; launcher paths fixed in M1; check-noncopyable-secrets.sh entries; JSONValue/Array cannot hold SecretBytes (M1 freezes decode API, chunk container, Swift 6.0); canonical chunking; fds 0-2 to /dev/null, /dev/fd offset; passphrase cap vs SecretEntry 4096; async start exit codes; cdhash kind; EBUSY retry vs intent; tunnel-runner stale route.
- fact-checker: REPORTED. FC1-FC3 fixed. Blocking: single cdhash for universal binary (per-slice). NB: async-signal-safe wording, getgroups flags, gatewayRouteUnusable needs UDP probe, --without-libpcsclite/gssapi/lz4, pin last-char set, override_getaddrinfo allocation, ip_info deep copy, AnyConnect cookie grammar unverified.

16. (2026-09-26) Unsigned builds verify the runner by a build-generated file SHA-256 compiled into the
    app and helper binaries; signed builds use requirement + per-arch cdhash; bundle check asserts
    Integration/Release use only the signature path.

## Review round 3 (snapshot 16f16b14, raised bar: Blocking needs a demonstration)

- All round-2 findings from the three validators applied in r3.
- reviewer: REPORTED. All r2 items fixed. Blocking NEW-B1 Release unsigned cannot meet signed-only rule; NEW-B2 UID sweep vs all-fields-match recovery rule. NB: lane is an in-process root harness (no ZEOVPN_LIVE_XPC) needing a constants injection seam; constants passed from main.swift, build phase ownership, script sandbox in/out files; decode entry point before operation known; EBUSY journal writes lock.
- auditor: REPORTED. R1,R2,N-a..N-f fixed. Blocking U1: unsigned file-hash check of a running child is defeated by swap-and-restore (fix: ad-hoc sign runner in Development, compare kernel cdhash of running child). NB U2 Release is unsigned today: explicit Development-only condition, #error with ZEO_SIGNED_INTEGRATION, marker symbol; U3 reword "cannot fork", sweep carries guarantee; U4 sweep via kill(-1) from a sweeper at that UID; U5 dup2 clobbering, F_DUPFD above targets first.
- fact-checker: closed for round 3 — r3's new factual content is the fact-checker's own round-2 corrections, applied verbatim

16a. (2026-09-26, lead, security review) Decision 16 refined: Development signs the runner ad hoc and
     both verifiers compare the kernel-recorded cdhash of the code that runs, not a file hash. Release
     fails closed (runnerUntrusted) until the distribution PRD signs it. Tell the user.

## Review round 4 (snapshot r4, delta r3→r4, raised bar)
- reviewer: dispatched
- auditor: dispatched
- fact-checker: closed — no new external-fact claims beyond SecCodeCopyGuestWithAttributes/kSecCodeInfoUnique, which the auditor proposed and will re-check
- auditor r5: SIGN-OFF YES (snapshot ba14b607); W1 #error placement + W2 hardened-runtime clause folded into live draft.
- reviewer r6: SIGN-OFF YES (02f57802); nit (absent entitlements dict = empty) applied.
- Committed and pushed: c1b1d4d on main (prds/3-openconnect-engine.md, docs/prd-plan.md).
  Private-content scan passed (244 commits); gitleaks clean.
- Shutdown requested: architect, fact-checker, reviewer, auditor.
