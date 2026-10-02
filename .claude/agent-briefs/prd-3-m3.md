# Brief: PRD #3 M3 — OpenConnect runner (auth and tunnel modes)

- **Base:** `main` @ `e585e15` (M1 and Phase 1 merged; Phase 1 integration at `fdb028b`).
- **Branch / worktree:** `feature/prd-3-m3-runner` in `../zeo-vpn-bar-p3-m3`. The worker writes only here. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. `.claude/agent-briefs/prd-3-m1.md` (A1 as revised by A2-A7) is the frozen contract every unit codes against. `.claude/agent-briefs/prd-3-phase1.md` records what M2, M4, M5 and M6 shipped. This brief is M3's spec layer: scope, carry-ins, design questions, check-in protocol, dated amendments.
- **Roles:** worker = Codex peer `vpn-buddy` (design plan, code, tests). Steerer and reviewer = the lead Claude session (verdicts, merge, PRD updates). The user approves the plan gate and every merge.
- **Status:** G1 plan received; A1 recorded; sandbox resolved. Next: G1 verdict (lead APPROVE pending user approval).

## What M3 must deliver

The PRD's Phase 1 row M3: "Runner: auth and tunnel modes, trust and pin enforcement, form mapping and autofill table, metadata and redaction."

- **Owned files:** `Sources/OpenConnectRunner/**`, `Sources/COpenConnect/**`, `Tests/OpenConnectRunnerTests/**`. Anything else needs an authorized edit recorded here as an amendment first (see "Edits outside owned files").
- **PRD sections it implements:** "Authentication (auth runner)", "Tunnel runner", the runner half of "Stop and teardown" (stop frame, exit on socket closure), the runner-side route-unusable probe, redaction.
- **Frozen contracts it codes against (M1 brief):** A1.2 (`SecretBytes`, the move-only builder, `ServerPin`, `EngineNetworkMetadata`, `GatewayAuthForm`, `ChallengeResponse`), A1.5 (`EngineRunnerProtocol` schema, constants, state machines, autofill limits, sender-side diagnostic throttle), A1.12 (C and runner skeletons), A1.13 (mapping tables), A1.14 (scans and gates). M4 implemented the codec and `RunnerFrameIO`; M3 uses them and never writes its own framing.
- **PRD validation column (all must pass in CI, unprivileged):** auth mode against a local fake gateway for AnyConnect password, AnyConnect client certificate, GlobalProtect gateway with challenge, a CA-trusted certificate with the wrong pin rejected, SAML-required, an SSO field, an oversized form, failover-eligible and ineligible errors, the route-unusable probe; redaction sentinels.
- **Plus the A1.5 autofill fixtures:** a GlobalProtect portal-then-gateway fixture that asks for the password in both stages and succeeds, and a same-stage re-ask that ends with `authenticationRejected`. A 17th form round ends with `unsupportedForm`.

## Carry-ins from earlier rounds (each must be closed or explicitly re-carried with a reason)

1. The runner never exits with statuses 200...211 (reserved for the launch shim's fixed failure statuses, so the helper can tell a shim failure from a runner exit). Pin with a test over every exit path.
2. The `tunnelToHelper` stream cap is 20,480 bytes; the worst-case `up`/`metadata` frame must fit. Add a maximal-metadata encode test on the sender side.
3. Sender-side diagnostic throttle: the runner drops diagnostics above `diagnosticFramesPerSecond` / `diagnosticBurst` before writing, so an honest burst never trips the helper's budget (A1.5, A3-3).
4. `ThirdParty/LICENSES.md`: remove the sentence "Until the runner calls into OpenConnect (PRD #3 M3)…" once the runner links the stack, and say "the embedded runner" rather than "the runner target" (Phase 1 A17). Out of owned files: authorized edit E1 below.
5. Re-check `Sources/COpenConnect/include/openconnect.h` against M2's built v9.21 headers (A1.12) and record the result.
6. M2's link and no-build-path bundle checks only become meaningful once the runner references stack symbols (Phase 1 note at line 289): run `task app:build app:verify app:verifier-controls` and report them.
7. The runner re-checks `ServerPin(rawValue:)` on the exact string immediately before `openconnect_check_peer_cert_hash` (A1.2).
8. Swift 6.0-compatible move-only idioms (A1 preamble, F notes 3, 5, 6): bind before `switch consume`, `with…Bytes<R>` cannot return `SecretBytes` (fill an outer builder), no multi-pattern case labels in a consuming switch, no `deinit` on `~Copyable` types.
9. Phase 1 auditor item 10 (degraded-start UID sweep with a corrupt journal) is helper code (`Sources/ZeoVPNHelper/**`, M5-owned), not runner work. **Re-carried to M9** (A1 D2): M9 proves the degraded-start sweep with a corrupt journal and a real reserved-UID survivor, per-record teardown still skipped. The worker does not implement it.

## Edits outside owned files (authorized)

- **E1:** `ThirdParty/LICENSES.md`, carry-in 4 only.
- **E2 (A1):** `Package.swift`: a C target `OpenConnectRunnerTestSupport` at `Tests/OpenConnectRunnerTests/CSupport` (the GnuTLS fake gateway), with the stack include path as its only `unsafeFlags`; `OpenConnectRunnerTests` gains `COpenConnect` and that target as dependencies and excludes `CSupport`. Exactly the diff in the G1 plan.
- **E3 (A1):** `Scripts/check-noncopyable-secrets.sh`: add `OpenConnectRunnerCore:RunnerSecretHandoff` and `OpenConnectRunnerCore:RunnerSecretCell` to the checked secret types, without widening the permitted field types.
- Any other edit outside the owned files (`Package.swift`, `Taskfile.yml`, scans, `devbox.json`, Xcode project) needs an amendment first. Propose it at a check-in with the exact diff and the reason the owned files cannot hold it.

## Design questions (answer in the G1 plan; cite file:line at `e585e15` for every mechanism you rely on; label each claim measured or inferred)

1. **Fake gateway.** What serves AnyConnect and GlobalProtect auth XML over TLS in a SwiftPM test, unprivileged, with a test-generated key whose pin the test computes? Options to weigh: a Swift test server over Network.framework (needs a `SecIdentity` without touching the login keychain), a GnuTLS server built from the same cached stack (C test support target, which is a `Package.swift` edit), or a devbox-pinned tool. Pick one, give the reason, and name the cost. The wrong-pin case needs a server cert that some CA trusts; system trust is disabled, so show the pin callback is what rejects it.
2. **Library seam.** Which parts are tested against the real `libopenconnect` (through the fake gateway) and which through a protocol seam over the library calls? Redaction, autofill table, form mapping and bounds should be unit-testable without TLS.
3. **Callbacks and threads.** How the C callbacks (`process_auth_form`, peer-cert validation, progress, setup-tun, reconnected) reach Swift state without `String` copies of secrets; who owns `vpninfo`; how the watcher thread relays cancel/stop and socket closure to the command pipe; how this stays race-free under `task test:tsan`.
4. **Progress trampoline.** The variadic `openconnect_progress_vfn` in C (`progress_trampoline.c`): format into a fixed buffer, classify into the allowlisted message classes, redact, then hand to Swift. Which classes, and how `ipChangedOnReconnect`, `samlRequired` and `reconnecting` are derived from them (PRD "Tunnel runner", "Runtime and adapter").
5. **Autofill table.** The (protocol, form identifier, field name) → slot table, built from fixtures and the library source; the (slot, auth stage) derivation for GlobalProtect portal mode; how the stage is read from the library's form context.
6. **Tunnel mode test reach.** What of tunnel mode can CI exercise without root (e.g. a socket pair standing in for the `utun` descriptor, the fake gateway answering CSTP CONNECT, cookie rejection → `sessionRejected`), and what stays for M9's privileged lane. Say which.
7. **Endpoint failover and the probe.** How failover-eligible errors are told apart given OpenConnect returns generic codes; the unconnected-UDP `connect()` probe for `EADDRNOTAVAIL`, and how a test makes a candidate route-unusable without root.
8. **Secrets.** Every path a secret takes inside the runner (frame decode → library → wipe), with no `String`, `Data` or growable buffer; how the cookie returned by `openconnect_get_cookie` is copied into `SecretBytes` and the library copy wiped or left as a recorded residual. `task check:move-only-secrets` must stay green.
9. **Sandbox reach.** Whether your environment can run `swift build`, `xcodebuild`, write `~/Library/Caches/zeo-vpn-bar/` (the stack cache) and bind loopback sockets. If not, say exactly which commands you need run; the lead runs them and returns the output.

## Quality gates (from `.claude/agent-team.md`)

Every command lives in `Taskfile.yml`; name targets, never command lines. Run on macOS OUTSIDE `devbox run`/`devbox shell`: `devbox install`, then `PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" task <target>`. `task` exits 201 when a target fails.

- whole gate: `task gate` (serial, fail-fast; ~16 min measured). Required green before the merge gate.
- inner loop: `task build`, `task test`, `task check:move-only-secrets`, `task test:tsan` (red with a ThreadSanitizer report = real race; red without one = known 5 s wait flake, rerun once and say so)
- bundle: `task app:build`, then `task app:verify`, `task app:verifier-controls`
- content: `task check:public-content`, `task scan:secrets`, `task check:private-content` (local only)

## Check-in protocol (steer and execute)

- Gates where the worker stops and waits for a verdict (use a blocking request):
  - **G1 plan:** answers to the design questions, the file list, the test list mapped to the validation column, the order of slices, and any proposed amendment. No code before APPROVE (probes in a scratch directory are fine).
  - **G2 each slice:** commit SHAs, scoped gate results with exit codes, what's next.
  - **G3 merge readiness:** full `task gate` EXIT=0 at a named SHA, carry-ins closed or re-carried, residuals listed.
- Routine check-ins about every 15 minutes of active work (non-blocking): done (SHAs), next, blockers, questions.
- Every verdict names the SHA it reviewed. A verdict on an older SHA does not cover newer commits.
- The worker never pushes, merges, edits the PRD or edits briefs other than appending a report line under "Reports". The lead does those.

## Rules

- Private organization names, private hosts, credentials, usernames and local absolute paths never enter a tracked file, a commit message, a test fixture or a report quoted into one. Use `Work VPN`, `Profile A`, `vpn.example.com`. Address literals in tests use documentation ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32); `task check:public-content` rejects RFC 1918 and similar literals (Phase 1 A16 item 14).
- Take ideas from other projects, never code; never name them in anything tracked. Captured real gateway forms, if any, are rewritten to neutral values before they become fixtures.
- Stage by explicit path. No `git add -A`. No amends or force-pushes after a SHA is sent for review.
- Avoid em dashes in commit messages. Commit messages end with the attribution line the worker's environment requires.
- Label every claim measured or inferred; lead every report with the SHA it read.

## Reports

- 2026-10-02, worker slice 1 based on `3c22349`: measured real GnuTLS TLS and libopenconnect AnyConnect password authentication through an encoded socket-pair success frame; 5 runner tests pass, including same-stage rejection, wrong pin before HTTP and initial cancel. `swift test --disable-sandbox` EXIT=0 (994 tests, 122 suites, 1 existing known issue); header byte comparison EXIT=0; diff whitespace check EXIT=0. E1, E2 and E3 implemented. Inferred next: slice 2 adds the command watcher, interactive forms, certificate authentication and the CA-trusted wrong-pin fixture. Progress text is discarded in this slice; tunnel mode, other auth modes and failover remain refused. Task and bundle gates are lead-run at G2.

- 2026-10-02, worker G2 initialization fix based on `45937c5`: measured focused TSan EXIT=0 (6 runner tests, including two real gateway sessions released concurrently); full `swift test --disable-sandbox` EXIT=0 (995 tests, 122 suites, 1 existing known issue). The first full run found the source scan matching a capitalized API token in the new header comment; wording corrected, then the full run passed. Added checked `openconnect_init_ssl` and explicit `xmlInitParser` under one C `pthread_once`, called before auth library use. Measured scratch replay of the new concurrent test against `2835e9a` passed 6 times under TSan; therefore the earlier crash's attribution to missing libxml2 initialization remains inferred, not independently reproduced. Lead-run full TSan at the fix SHA is still required for B2. N1-N4 remain for slice 2; N5 is recorded by the lead in `45937c5`.

- 2026-10-02, worker E4 fix based on `e084b70`: measured `aChannelEndThatCannotBeConfiguredThrows` now expects `EBADF` from descriptor `-1`, never a reusable closed number. A sweep of Swift and C test close sites found no other closed-number error assertion; the launch-shim free-number target fixture is intentionally isolated in an exit-test child, and frame-I/O EOF tests keep the used peer open. Full `swift test --disable-sandbox --sanitize=thread`: run 1 EXIT=0, run 2 EXIT=1 (existing 5-second wait-budget failure in `aConnectTimeoutDuringCreateRecoversTheOperation`, no TSan report or SEGV), permitted one rerun EXIT=0. Each run covered 995 tests in 122 suites with 1 existing known issue; both the concurrent runner regression and E4 test passed in all three runs. Only the E4 test and this report changed.

- 2026-10-02, worker slice 2 core based on `7c3a39f`: measured focused runner suite EXIT=0 (16 tests), including generated encrypted PKCS#12 mutual TLS, private-CA-trusted wrong-pin rejection before HTTP, localhost resolved literal, interior NUL rejection, command-pipe cancellation during HTTP wait and prompt, EOF, stale-prompt crash, select/hidden mapping and credential redaction. N2 uses the full `EngineConnectURL.maximumBytes` and boundary tests; pinned library.c:953-974 returns a root URL for AnyConnect/GP, so long authentication paths cannot exercise that bound through the real library. The lead accepted this helper-boundary test and requested a separate core commit before bounds/races. Displayed prompt IDs start at 1 independently of the counted callbacks. Full gates and repeated focused TSan remain pending; GP, auth-group configuration, failover, progress classification and tunnel mode remain later work.

- 2026-10-02, worker slice 2 bounds/races on top of `1c39b6c`: measured seventeenth callback rejection (first round autofilled, later rounds hidden-only), option boundaries 64/65 and 128/129, label 256/257, message 1024/1025 even on an autofilled form, and encoded form overflow before any form frame. Known schema tokens remain public constants when a credential happens to equal one; wrong PKCS#12 passphrase ends with authentication rejection instead of exposing a library-local key-unlock form. Six focused runner TSan runs passed (five with 24 tests, final with 25, each with eight answer/cancel race cases); full TSan and normal suites both EXIT=0 (1014 tests, 122 suites, 1 existing known issue). `swift build --disable-sandbox` EXIT=0; staged whitespace check pending before commit. The green core and this bounds/races change are separate commits as the lead requested. G2 and lead-run gates remain pending.

- 2026-10-02, worker slice 3 core based on `e316e8a`: measured focused TSan EXIT=0 (49 tests), real GP portal/gateway and challenge fixtures, SAML/SSO, exact auth-group choice, pre-certificate DNS/TCP/TLS failover, one-second kernel TCP timeout fixture, ineligible failures with zero recorded next-gateway connections, and route-probe errno/no-datagram and precedence cases. Failover retries only candidates without a certificate decision, before any gateway form/autofill; post-form TLS failure is terminal. Each candidate uses fresh vpninfo, with its pipe detached under the watcher lock before free. Fixed-buffer C progress emits only allowlisted classes. GP invalid credentials use HTTP 512 to EACCES (pinned http.c:989-992); 401/403 stay terminal. The unused stored-slot/password-typed `_challenge` case uses a direct C-form callback fixture because the attempted preceding TOKEN fixture is not generated with token mode disabled; real GP challenge coverage is retained. Prompt cancellation drops pending answers; redaction cap derives from contract bounds. Full gates and repeated TSan remain pending at G2.

- 2026-10-02, worker cancellation fix based on lead A3 commit `7000362`: measured normal 200-iteration stress reproduced 3 hangs before the fix; lead reproduced 2/200 and sampled the library in GnuTLS's socket-only handshake poll. OpenConnect gnutls.c:2362 omits GNUTLS_NONBLOCK and :2468-2470 sets the handshake timeout; GnuTLS record.c:1288-1305 and buffers.c:320-324 explain why the command pipe is not polled. The public protect-socket hook now retains one F_DUPFD_CLOEXEC TCP duplicate, under the watcher lock; cancellation writes the command and shuts down that owned socket, re-arming the pipe for sockets captured after cancel. Checked SO_NOSIGPIPE prevents the SIGPIPE found in the first shutdown prototype. Final stress: 0/200 normal and 0/200 TSan; never-answering second handshake returns cancelled within the 2-second assertion; cancel between form return/connect records zero visits to the next candidate; descriptor count returns to baseline after five candidate-churn attempts. Full normal and TSan both EXIT=0 (1042 tests, 122 suites, 1 known issue). Fixed-label tracing and stress are test-visible/opt-in; no secrets recorded. Non-socket resolver, certificate-file and PKCS#12 waits are the accepted A3 residuals with required M7 SIGKILL/reap backstop. No watchdog or second terminal writer.

- 2026-10-02, worker slice 4 based on `77963e5`: measured real AnyConnect CSTP and GlobalProtect config/HIP-check/TLS tunnels attach the external descriptor and send `tlsConnected` before `up`; incoming packets have macOS family framing. Reconnect fixtures cover same-address metadata, changed-address reason precedence and a fresh TLS key rejected before a cookie request. Stop/EOF, stop during an unanswered reconnect handshake (under 2 s), protocol crash on a second start, invalid descriptor preflight with zero monitored connections, encrypted PKCS#12 through an open descriptor after unlink and wrong-passphrase rejection pass. Initial and exhausted-reconnect connection failures use the route probe. Metadata tests cover IPv6, every list cap, AnyConnect DNS overflow, pinned gateway equality and A4 suffix mapping; sender reconnect tests pin 16 cycles and the 600-second boundary. Carry-in 2: measured documentation-range fixture sizes `up` 17,306 / `metadata` 17,312 bytes; the tested upper bounds, accounting for longer canonical addresses and `false`, are 17,569 / 17,575 bytes, below 20,480 (supersedes the earlier 17,288-byte "worst case" wording). Five focused TSan runs passed before the final route delta; the final 78-test runner TSan and route-focused TSan pass. Final full normal and TSan both EXIT=0 (1,067 tests, 122 suites, 1 existing known issue); build, header comparison and whitespace check EXIT=0. Earlier probes found and fixed a missing reconnect progress format and a refusal fixture that still accepted connections after shutdown; one auth fixture timed out in that red run, with no TSan report, and its cause remains inferred. One TSan build was invalidated by editing a compiling test and restarted. Only owned code/tests and this report changed. Inferred next: slice 5 closes diagnostics throttling, redaction and exit-path coverage. M9 retains real utun/address teardown, reserved-UID isolation, identity-descriptor reads as the dropped UID and live DTLS/ESP; A1/A3/A4 residuals remain recorded. Lead-run G2 gates are pending.

## Amendments

### A1 — 2026-10-02: G1 plan decisions (lead + worker; user delegated D1 and D2 to both)

- **D1 (agreed):** the lead commits this brief and the Phase 1 status correction on `feature/prd-3-m3-runner` before any code commit. This does not authorize implementation.
- **D2 (agreed):** Phase 1 auditor item 10 moves to M9 (carry-in 9).
- **Autofill stage rule (agreed):** the frozen rule is once per (slot, auth stage) (M1 brief A1.5, A3 U). The PRD's "once per attempt" sentence was stale and is corrected in the same commit series.
- **Route-probe fixture (lead ruling):** fault injection at the `connect` boundary (returning `EADDRNOTAVAIL`) satisfies the CI validation item, together with a real-call test that a host UDP `connect()` succeeds and sends nothing. A natural kernel `EADDRNOTAVAIL` case moves to M9's privileged local lane.
- **E2, E3:** authorized as listed under "Edits outside owned files".
- **Library residual (accepted):** libopenconnect's internal copies of submitted answers, passwords and the cookie (growable HTTP/XML buffers, option and key-password copies) cannot be wiped through the public API. The no-growable-buffer rule covers runner-owned code only; the residual is recorded in the PRD at M3 close.
- **S (resolved 2026-10-02):** the worker relaunched under the settings now recorded in `.claude/agent-team.md` "Codex worker sandbox"; its re-probe passed every check at `b63c56a` (measured by the worker). Task targets stay lead-run outside the sandbox.

### A2 — 2026-10-02: slice 1 G2 findings (lead)

- **E4 (authorized):** `Tests/ZeoVPNHelperCoreTests/EngineSystemSeamTests.swift`, test `aChannelEndThatCannotBeConfiguredThrows` only. It closes a socket pair and then configures the closed descriptor number; another test opening a descriptor in between reuses that number, so no error is thrown. M3's concurrent gateway tests made that likely: lead-run `task test:tsan` at `d6afb68` failed exactly there (EngineSystemSeamTests.swift:314, "an error was expected but none was thrown"); `task test` passed. Fix: use a descriptor number that can never be allocated (for example `-1`, which still yields `EBADF`) instead of a closed one. Sweep the other test targets for the same close-then-use pattern and report any found; fix only this one under E4.
- B1 (missing library initialization) closed at `d6afb68`: `task test:tsan` there shows no SEGV and no ThreadSanitizer report.

### A3 — 2026-10-02: auth cancellation bound (lead + worker, joint decision)

- Network waits on the auth path are cancellable inside the runner: the cancel byte on the command pipe plus shutdown of a duplicate of the library's current TCP socket (taken through `openconnect_set_protect_socket_handler`), re-armed for sockets created after cancel. One terminal writer stays the library thread.
- Accepted residuals, no runner watchdog: synchronous `getaddrinfo` (host resolution and the route probe), client-certificate file reads and PKCS#12 MAC/decryption cannot be interrupted through the public library API. Their duration depends on the system resolver and the disk.
- **Carry to M7 (required):** the app is the backstop. After sending `cancel`, `AuthRunnerLauncher` waits a short grace (a constant, about 2 s) for the terminal frame, then sends SIGKILL to the unreaped auth runner, reaps it and ends the attempt as cancelled. The 60 s automated-phase timeout does the same. Test: a runner stub that never answers is killed within the grace.

### A4 — 2026-10-02: GlobalProtect DNS metadata mapping (lead + worker, joint decision)

- OpenConnect 9.21 joins all GlobalProtect DNS suffixes with spaces into `ip_info.domain` (gpst.c:509-518), and its GlobalProtect DNS parser keeps at most three servers, dropping the rest before any public API sees them (gpst.c:489-502). `EngineNetworkMetadata` (frozen in M1) has one LDH `defaultDomain`.
- Mapping: every suffix is validated with the domain grammar (any invalid suffix ends the engine with `invalidMetadata`); the first becomes `defaultDomain`; more than one sets `overflow`. Search suffixes are not split-DNS domains and are not moved into that list.
- Residuals: the dropped extra suffixes, and GlobalProtect DNS servers beyond three, which the library discards without a signal (AnyConnect's excess `X-CSTP-DNS` headers are detected and set `overflow`).
- **For the split routing and DNS PRD:** decide whether `EngineNetworkMetadata` needs a search-domain list (a contract change), since a multi-suffix GlobalProtect gateway currently loses all but its first suffix.

### A5 — 2026-10-02: per-candidate connect timeout (lead + worker, joint decision)

- OpenConnect connects once and then selects with no timeout (ssl.c:87-156), so an endpoint that drops SYNs waits for the kernel's connect-establishment timer (`net.inet.tcp.keepinit` 75,000 ms on the development host, measured), longer than the 60 s automated phase. Failover on timeout could never happen.
- The shared TCP protect-socket hook sets `TCP_CONNECTIONTIMEOUT` to a fixed runner constant of 15 s on every TCP socket, auth and tunnel (reconnects included), checked; a failure takes the protocol crash path like `SO_NOSIGPIPE`. UDP is untouched. Production has no shorter override; tests may lower it through the existing socket-setup seam only after asserting the hook installed 15 s.
- The option bounds connection establishment only: XNU stores it as `t_keepinit` and applies it in SYN_SENT/SYN_RECEIVED (tcp_usrreq.c:2317-2333, tcp_timer.c:1401-1402, apple-oss-distributions/xnu main), and an idle established socket survived past a 1 s value on the host (worker-measured). A stalled TLS handshake on an established connection stays governed by A3, not by this timer.
- Fixture note: a bound, non-listening TCP port on macOS loopback times out (measured 7.8 s) instead of refusing; the connection-refused fixture uses a closed port in a reserved low range instead.

### A6 — 2026-10-02: library descriptor-0 defect and its workaround (lead + worker)

- OpenConnect 9.21 never initializes `cmd_fd_write` (calloc at library.c:53; the constructor sets `cmd_fd = -1` but not `cmd_fd_write`, library.c:190-198), and `openconnect_vpninfo_free` closes both when `cmd_fd_write >= 0` (library.c:778-780). Freeing an instance that never had `openconnect_setup_cmd_pipe` therefore closes descriptor 0. In the test process that closed whatever unrelated listener or socket held descriptor 0 (a slice 5 test helper triggered it), producing scattered EBADF, unreachable and EOF results.
- Workaround, structural: the C shim alone creates and frees instances. `copenconnect_new` sets up the command pipe before any caller sees the instance and returns NULL on failure; `copenconnect_free` frees only complete instances; an owned test forbids direct `openconnect_vpninfo_new`/`openconnect_vpninfo_free` in the runner's Swift sources.
- Residuals (fault paths only): when pipe creation fails the incomplete instance is leaked deliberately until the single-attempt process ends; the library constructor's own internal error path also calls the unsafe destructor and cannot be intercepted. The deployed runner's descriptor 0 is `/dev/null` and the process ends on these paths, so no real resource is closed.

### A7 — 2026-10-02: tunnel reconnect interval (lead + worker, joint decision)

- The tunnel runner passes OpenConnect's own `RECONNECT_INTERVAL_MIN` (10 s, openconnect.h:376) as the `openconnect_mainloop` reconnect interval in production; the library adds it after each failed attempt up to 100 s (ssl.c:1204-1238). Tests may lower it through a seam. The earlier value of 1 was a slice 4 fixture convenience.
- With A5's 15 s connect timeout per attempt, a dead gateway costs at most about 25 s per reconnect attempt before the next, within the reconnect window; the 600 s reconnect-cycle cap counts completed cycles, not attempts.
