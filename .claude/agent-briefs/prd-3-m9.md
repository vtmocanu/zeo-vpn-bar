# Brief: PRD #3 M9 — End-to-end verification, privileged local lane, documentation

- **Base:** `main` @ `03d02de` (M1-M8 merged; M8 merge `5583a83`).
- **Branch / worktree:** `feature/prd-3-m9-verification` in `../zeo-vpn-bar-p3-m9`. The worker writes only here. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative (M9 row, "Validation strategy", "Success criteria", "Recorded residuals"). `.claude/agent-briefs/prd-3-m1.md` (A1 as revised by A2-A7) is the frozen contract; `prd-3-m7.md` and `prd-3-m8.md` record the runtime and UI M9 verifies; `prd-3-phase1.md` and `prd-3-phase1-reviews.md` record what M5 left for root. This brief is M9's spec layer: scope, carry-ins, design questions, check-in protocol, dated amendments.
- **Roles:** worker = Codex peer `01a10a60` (thread in `../zeo-vpn-bar-p3-m9`) (design plan, code, tests, docs). Steerer and reviewer = the lead Claude session `zeo-vpn-bar-5c` (verdicts, lead-run `task` gates, independent review arrangement, merge, PRD updates).
- **Decision authority (user, standing since M7 A3):** the lead and the worker decide design, plan and amendment questions jointly; a decision stands only when both agree and is recorded here as an amendment. On disagreement the lead returns both positions to the user. The lead stops for the user before merging into `main` or pushing.
- **User availability (2026-10-05):** "do as much possible without me … i will help u later". Everything that needs the user (root, real gateways, real secrets, macOS privacy grants) is batched into one **user session list** (below), prepared so the user only runs commands and answers prompts. Nothing else waits on the user.
- **Status:** G0 and G1 complete; S1 and S2 final-approved (A5, A7); S3 checkpoints `903e2b3` and `0950d3a` approved (A8); S3 root cases in progress.

## What M9 must deliver

The PRD's Phase 2 row M9: "End-to-end verification, privileged local lane, documentation", plus the carry-ins below.

- **Owned files:** integration tests (`Tests/IntegrationTests/**`), a new privileged-lane harness under `Tests/**` (its own executable target), scripts (`Scripts/**`, new files only unless an amendment authorizes an edit), `docs/**`, `CONTRIBUTING.md`, `README.md`, and an authorized `Package.swift` edit limited to adding the harness executable target (and its test-support dependencies) under `Tests/**` (M1 O1). A `Taskfile.yml` edit adding the harness build and run targets is authorized (E1 below). Anything else needs an amendment first.
- **Product code is out of scope by default.** M9 verifies; it does not redesign. A defect the lane or the integration tests find gets a minimal fix under its own amendment (exact diff, reason, regression test with a positive control on the unfixed code).

## Workstreams

### W1 — In-process client-to-helper engine integration (CI, unprivileged)

PRD: "The app-to-helper engine path first runs end to end in M9, because M7 exercises the helper through the client against a scripted helper." Build on `Tests/IntegrationTests/Support/{HelperSandbox,RuntimeStack}.swift`.

- The real `RuntimeCoordinator` + `OpenConnectEngine` adapter + real auth runner (the `test:engine-driver` build) against the FakeGateway package, through the real `HelperClient` and `PrivilegedIPCCodec`, into the real helper router, `LeaseCoordinator` and `EngineSupervisor`, with only the root-only seams injected (spawn, control socket, address ioctls, process list, directory lookup). The tunnel side runs the real runner in tunnel mode where an unprivileged stand-in descriptor (socket pair) suffices (M3 Q6 measured what CI can reach); say exactly which seam each test injects.
- Journeys: AnyConnect password; AnyConnect client certificate; GlobalProtect gateway with `_challenge`; two profiles concurrently and independently; stop during auth and during tunnel; app connection invalidation tears the engine down; failover to a second endpoint; wrong pin with a CA-trusted certificate; `sessionRejected`.
- **Sentinels across every channel** (PRD success criterion 2): distinct sentinels for login password, certificate passphrase, PKCS#12 bytes, cookie and challenge answer, checked in every wire exchange the client sends to the helper (login password and challenge answer must be absent from every helper-bound frame), the helper journal and lease files, helper and app logs captured by the test, diagnostics, runtime events, view state, process arguments and environment of every launched child (auth runner and the tunnel runner's spawn request), and persistent files other than the encrypted PKCS#12 copy. Each sentinel needs a positive control proving the scan sees it on the channel where it legitimately travels (agent-team "An assertion defines its CHANNEL").

### W2 — Privileged local lane harness (built and controls proven without root; executed by the user)

The PRD "Privileged local lane" section is the spec: a debug test executable under `Tests/**`, built as the desktop user into its own build path, only the built product run with `sudo`; links the helper engine supervisor and codec path; uses the Development-built, ad hoc signed runner from `task app:build`; the auth side stays unprivileged in a separate desktop-user process that hands over the auth result through a local socket pair; runner hashes injected through `RunnerIdentityRegistry.install(_:)` (M1, line 644), selecting no verification path of its own.

Checks (each a named case with pass/fail output, sanitized, no hosts, names or secrets in output):

1. `utun` at units 256+ with a real control socket; `EBUSY` on a taken unit; the interface disappears after the runner is reaped and the descriptor closed, including after `SIGKILL`.
2. Drop before `execve`: UID and GID with no directory record, a single group, `setuid(0)` fails, a runner cannot signal a sibling runner; the fallback path (dedicated system user) exercised or explained.
3. Fork attempt fails under `RLIMIT_NPROC = 1`; a survivor planted under the engine's UID is killed by the sweep before the UID is reused; `setuid` to an engine UID with survivors present (phase1 M5 worklist 3).
4. **Degraded-start sweep (M3 carry-in 9, Phase 1 auditor item 10):** corrupt journal plus a planted reserved-UID survivor; the startup range sweep kills it (`LeaseCoordinator.degrade` → `sweepReservedRangeWhileDegraded`), per-record teardown still skipped. Also the `.unverifiableStore` branch (phase1 A14 item 14).
5. `/32` IPv4 point-to-point and `/128` IPv6 install no route beyond the host route; removal leaves nothing (compare `netstat -rn` / routing-socket dumps before and after, restricted to the test interface).
6. `/dev/fd/N` as OpenConnect's certificate path for the engine-owned 0400 `client.p12`, read as the dropped UID (M3 carry-in), including an in-session reconnect and a wrong-passphrase attempt. If it fails, the PRD Open questions fallback applies, under its own amendment.
7. Natural kernel `EADDRNOTAVAIL` for the route probe (M3 A ruling): a real gateway-route-unusable condition produced without fault injection, or a measured explanation why the kernel cannot produce it locally.
8. `proc_pidpath` equality and the helper's own-context fallback kill (phase1-reviews:134); staging under a root-owned directory (component walk, traversable runner directory, generation names).
9. Live: two tunnels against the maintainer's real gateways (one GlobalProtect gateway with second factor, one AnyConnect with client certificate), concurrently; record date, macOS version, pass/fail per profile, measured cookie length and whether each cookie matches the `cookie` grammar, autofill table hits against real forms (PRD:206), no hosts or names. Real endpoints, pins and usernames come from a local, untracked config file outside the repository whose path the harness takes as an argument; never committed, never echoed.

The worker proves everything that does not need root: the harness builds, refuses to run without root and without the expected build product, its non-root self-test mode exercises the parsing, reporting and sanitization, and each check's failure branch has a control where one can be produced unprivileged. The user runs the root cases in the user session.

### W3 — Real client certificate and local app lane (user-assisted)

- **M7 A7:** import the maintainer's real client certificate through the app (macOS 15) and record the result. If `SecPKCS12Import` refuses it, document re-export in the legacy SHA1/3DES/RC2 PKCS#12 form (generic `openssl pkcs12 -legacy` style instructions, no private names) and record it.
- **M8 A6:** hosted accessibility verification of the gateway prompt, connection details and diagnostics views with a trusted-host accessibility client (the running Development app, granted Accessibility permission by the user); assert the sanitized text reaches the accessibility channel and hostile fixture text does not. Prepare it as a script or test executable the user runs after one grant.
- **M8 audit:** combining-mark overdraw check: a gateway string with many combining marks per character; record whether it draws over neighbouring rows, with a screenshot reviewed visually and not committed if it shows anything private.

### W4 — Documentation (docs describe only implemented behaviour)

- `README.md`, `docs/usage.md`, `docs/configuration.md`, `docs/credentials.md`, `docs/troubleshooting.md`, `docs/architecture.md`, `docs/installation.md`, `CONTRIBUTING.md`: OpenConnect profiles (AnyConnect-compatible and GlobalProtect gateway and portal), endpoints and failover, server pins, client certificate import (macOS 15 only, legacy PKCS#12 re-export if needed), Remember at Connect (M8 A5), second-factor prompts, connection details "received, not applied", diagnostics, failure texts, the idle rule for changing a certificate (M8 A9), what is not supported (SAML, HIP/CSD, other protocols, routes and DNS not applied yet).
- **M7 A2:** portal mode: every gateway the portal may hand over must be listed as an endpoint.
- The privileged local lane: how to build and run it (`CONTRIBUTING.md`), what it proves, where results are recorded.
- Phase 1 docs note: `swift test` needs the OpenConnect stack first (`task deps:openconnect`); verify it is already stated (M2 was authorized to fix it) and fix only if not.
- Correct any doc found stale. Generic hosts only (`vpn.example.com`), documentation address ranges only.

## Carry-ins (each must be closed or explicitly re-carried with a reason)

1. M3 carry-in 9 / Phase 1 auditor item 10: degraded-start sweep with a corrupt journal and a planted survivor (W2 check 4).
2. M3: natural kernel `EADDRNOTAVAIL` for the route probe (W2 check 7).
3. M3: identity descriptor read as the dropped UID (W2 check 6).
4. Phase 1 M5 worklist 3: the sweep's effect, and `setuid` with survivors under `RLIMIT_NPROC=1` (W2 check 3).
5. Phase 1 reviews:134: real utun/ioctls, `kill(-1)` and the fallback kill, `proc_pidpath` equality, `/dev/fd` owner re-check, staging (W2 checks 1, 3, 6, 8).
6. M7 A7: real certificate import and PBES2 / EC residuals (W3).
7. M8 A6 and audit: hosted accessibility and combining-mark overdraw (W3).
8. M7 A2: portal-mode endpoint docs (W4).
9. M8 carry-in 4 / M5 L3: helper partial-PID-match records. Default: **re-carry to a follow-up** with the reason that surfacing them needs a new helper-to-app wire channel, which is a frozen-contract change (envelope v1, operation protocol v2) outside a verification milestone, unless G1 finds an existing channel.
10. Phase 1 M2 carries that need the signed lane (Integration Sign phase keychain access, signed-mode verifier controls, the `#error` guard, Release marker absence, codesign `--entitlements` error path) and design-wave N7 (process group under launchd): **stay blocked with PRD #1's signed and live daemon lanes**; record them as such, no M9 action.

## Edits outside owned files (authorized)

- **E1:** `Taskfile.yml`: add targets to build the privileged-lane harness as the desktop user and to print the exact `sudo` command for the built product (the target itself never calls `sudo`). Not added to `gate`.
- Any other edit outside the owned files needs an amendment first: propose it at a check-in with the exact diff and the reason the owned files cannot hold it.

## Design questions (answer in the G1 plan; cite file:line at `03d02de` for every mechanism you rely on; label each claim measured or inferred)

1. **W1 seams.** Which helper seams the in-process integration injects and which run real; how the real auth runner and FakeGateway are reached from `IntegrationTests` (the M7 A6 nested package); how the tunnel runner runs (or why a scripted runner is used for a given case), and what that leaves to W2.
2. **Sentinel channels.** The full channel list with, for each, the capture mechanism, the positive control, and the sentinel that must be absent versus the one that must be present.
3. **Harness shape.** Target name and location, how it links the helper core and codec without exposing new public API from product modules (prefer `package` access or `@testable` builds; say which works for an executable), how it finds the Development app's runner, the desktop-user auth process and the socket-pair handoff, the non-root self-test mode, output format, and how a failed check leaves the host clean (interfaces, processes, UIDs, files, addresses).
4. **Host safety.** The lane runs as root on the maintainer's machine. List every system change each check makes and its undo; prove cleanup runs on every exit path including `SIGINT`; never touch routes, DNS or interfaces the harness did not create; unit range 256+ only.
5. **Live run config.** Format and location of the untracked local config (outside the repo), how secrets reach the auth side (Keychain via the existing credential path or typed at a prompt; never arguments, environment or files), and how output is sanitized before it is pasted into the PRD.
6. **Accessibility instrument.** How a trusted-host client reads the running app's tree (AX API from a separate signed or ad hoc process the user grants), how hostile text is injected into the running app without a real gateway (FakeGateway via a Development-only path, or the W2 harness), and the positive control.
7. **Docs plan.** Per file: sections added or changed, and the source (code path or PRD line) each statement is verified against.
8. **Sandbox reach (G0).** Before any code: loopback bind, a write to each writable root, `git update-ref` and a commit (explicit paths only), `task deps:openconnect` or a confirmed stack cache hit, a filtered `swift test --disable-sandbox` over `IntegrationTests`, and whether the `test:engine-driver` nested package builds. Report each result. If something is blocked, say exactly which command you need run; the lead runs it only if the user authorized that action, and returns the output. Settings: `.claude/agent-team.md` "Codex worker sandbox".

## User session list (prepared by the worker, run by the user later)

Kept current at each check-in; the lead presents it to the user once everything unprivileged is done.

- `sudo` run of the harness root cases (W2 checks 1-8), with the exact command.
- Live two-tunnel run (W2 check 9): fill in the local config, enter credentials and the second factor.
- Real certificate import through the app (W3).
- Accessibility permission grant and the accessibility and overdraw runs (W3).

## Quality gates (from `.claude/agent-team.md`)

Every command lives in `Taskfile.yml`; name targets, never command lines. Run on macOS OUTSIDE `devbox run`/`devbox shell`: `devbox install`, then `PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" task <target>`. `task` exits 201 when a target fails. Inside the Codex sandbox, use `swift build|test --disable-sandbox`; the lead runs the `task` targets outside any sandbox at each gate, in a separate detached checkout at the named SHA, never while the worker runs a full suite (M7 A4).

- whole gate: `task gate` (serial, fail-fast; ~16 min measured). Required green before the merge gate.
- inner loop: `task build`, `task test`, `task check:move-only-secrets`, `task test:tsan` (red with a ThreadSanitizer report = real race, fix it; red without one = a 30 s readiness wait timed out under host load: investigate, one rerun at most, say so)
- bundle: `task app:build`, then `task app:verify`, `task app:verifier-controls`
- content: `task check:public-content`, `task scan:secrets`, `task check:private-content` (local only; required before G3 because W2 and W3 handle real hosts locally)

## Check-in protocol (steer and execute)

- Gates where the worker stops and waits for a verdict (blocking `ask` to the lead):
  - **Brief review:** `APPROVE` or `REVISE: N items` on this brief before G0.
  - **G0 sandbox:** the probe results from design question 8. No code before the lead acknowledges.
  - **G1 plan:** answers to the design questions, the file list, the test and check list mapped to the PRD validation items and each carry-in, the order of slices (smallest end-to-end W1 slice first; the riskiest assumption checked earliest: whether the harness can link the helper core as an executable, and whether the real tunnel runner can run unprivileged against a stand-in descriptor), the user session list draft, and any proposed amendment. No code before APPROVE (probes in a scratch directory are fine).
  - **G2 each slice:** commit SHAs, scoped results with exit codes, whether a suite is running, what's next.
  - **G3 merge readiness:** every carry-in closed or re-carried; user-session results recorded (sanitized); residuals listed; lead-run full `task gate` EXIT=0 at a named SHA; independent review findings resolved.
- Routine check-ins about every 20 minutes of active work via non-blocking `dispatch`, led by `M9: NN%` and `Unattended: NN%` estimates labelled inferred (weights in A6), followed by current slice, done SHAs, next, and blockers. No reply needed unless a decision is requested. (User request, A6.)
- Every verdict names the SHA it reviewed. A verdict on an older SHA does not cover newer commits.
- The worker's own review never counts as independent review; the lead reviews each slice's diff and arranges an independent reviewer and auditor before G3; the worker verifies their findings.
- The worker never pushes, merges, edits the PRD or edits briefs other than appending a report line under "Reports". The lead does those.

## Rules

- Private organization names, private hosts, credentials, usernames, certificate pins of real gateways and local absolute paths never enter a tracked file, a commit message, a test fixture, a screenshot or a report quoted into one. Use `Work VPN`, `Profile A`, `vpn.example.com`. Address literals in tests use documentation ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- Take ideas from other projects, never code; never name them in anything tracked.
- Stage by explicit path. No `git add -A`. No amends or force-pushes after a SHA is sent for review.
- Avoid em dashes in commit messages and user-facing docs. Commit messages end with the attribution line the worker's environment requires.
- Label every claim measured or inferred; lead every report with the SHA it read. Exception: routine progress check-ins lead with the two percentage estimates (A6); gate reports stay SHA-first.
- Swift 6.0-compatible move-only idioms (M1 brief preamble): bind before `switch consume`, `with…Bytes<R>` cannot return `SecretBytes` (fill an outer builder), no multi-pattern case labels in a consuming switch, no `deinit` on `~Copyable` types.
- The harness never weakens a product check to make a case pass; a lane failure is a finding, recorded and routed through an amendment.
- A hostile fixture must reach the sink it targets: run a positive control that the unsanitized path fails the check.
- Docs describe only implemented, verified behaviour; anything blocked (signed lane, live daemon lane, routes and DNS) is described as not yet available.

## Reports

- **2026-10-05 S3 synthetic parent checkpoint, worker, read `f1a0ebd` (measured):** password/certificate parent orchestration builds, using native desktop launch, the real router/coordinator and production root environment. Its assertions require kernel UID/path/CDHash equality, cooperative agent disconnect, supervisor reaping and interface disappearance before registry cleanup; none has executed as root. Cleanup waits for the relay thread to finish before deleting its store. Gateway setup controls prove loopback/pin/identity-file restrictions and refusal of unknown fields. Default `privileged:self-test` outside the sandbox passes (inside Codex, the nested Swift manifest sandbox refuses); TSan harness self-test passes with no parent sanitizer report; Release build passes and refusal exits 77; public/private content checks pass (518 commits, 45 controls). R4 documents and reports that pins trust the Development bundle as found at startup, without proving provenance or the signed path. Root entry/interruption handling, reconnect/wrong-passphrase, natural route errno and remaining case 8 bodies still need completion. No product code changed.

- **2026-10-05 S3 root-body checkpoint, worker, read `5c24450` (measured):** root isolation and survivor sweep/reuse bodies, both degraded-start bodies, an ownership/cleanup ledger, production-kernel environment recorders, the Development identity installer and parent helper relay compile. The parent relay control performs real client negotiation/health through the production codec/router as the desktop user; malformed helper data and a trailing byte after terminal progress are refused. Default unprivileged lane self-test and debug/Release builds pass; scoped TSan self-test passes with no report observed in the parent output. Actual root bodies remain unexecuted. Root entry stays blocked pending synthetic journey orchestration, remaining cases and final cleanup integration. The degraded bodies explicitly use real process/drop/directory seams with other unused seams unavailable, and preserve the corrupt journal and planted record file. No product code changed.

- **2026-10-05 S3 probe/readiness checkpoint, worker, read `81a9887` (measured):** the old forced-control branch at `841a848` (`RelayControls.swift:71-79`) intermittently exited with SIGTERM before the force. A fixed readiness event now follows signal-source registration, and the parent checks it under an absolute deadline before cooperative signalling. Missing/malformed readiness uses direct SIGKILL/reap; stage failures emit fixed identifiers. The corrected handler/registration path passed 200 ordinary and 20 TSan self-test repetitions (parent output had no sanitizer reports; native child stdio remains `/dev/null`). Default `privileged:self-test` with the sandbox-disable variable unset passes with the new root-file, readiness, survivor and whole-frame deadline controls; debug and Release builds pass. A9's no-follow probe copy/hash comparison and production-shim probe/survivor launch wrapper build; actual root launches are unexecuted. Core/file-size observations added, sample schema fits the progress cap. R1/R2 now compare whole route tables, reject added stable routes elsewhere and removed/changed rows, and compare again after detach; narrow expiring-neighbour exclusions have planted controls. R3 is in the printed-command preamble and verification docs. Root parent orchestration, root case bodies and cleanup registry remain pending; the entry remains blocked. No product code changed.

- **2026-10-05 S3 relay checkpoint, worker, read `a68c53c` (measured):** the fixed native auth-agent wrapper, real desktop runtime graph, helper-byte relay and bounded owned-child teardown build. Unprivileged controls cover empty/max-size RPCs interleaved with progress, malformed reply closure and refusal of a later send, malformed-input child exit, forced SIGKILL/reap and repeated teardown preserving the recorded outcome. Root preflight policy and route-parser controls are additive; root process/interface/route code remains unexecuted and the root entry stays blocked pending orchestration and cleanup. Release entry refuses with exit 77. This is partial S3 infrastructure, not a root journey or a clean disconnect measurement; no product code changed.

- **S3 relay checkpoint checks (measured):** default `privileged:self-test` with the sandbox-disable variable unset passes, exit 0; the same harness self-test built with ThreadSanitizer passes, exit 0 with no sanitizer report. The content gate initially refused a literal loopback address; the setup guard now uses the platform's loopback constant through binary address parsing, preserving exact-host validation, and its valid/refusal controls pass. Public-content and private-content checks pass; the latter reports 514 commits and 45 planted controls before this checkpoint commit. No full suite is running.

- **2026-10-05 S3 isolation-probe scaffolding, worker, read `903e2b3` (measured):** the reserved-UID probe role and native observation function build; default `privileged:self-test` passes the actual non-reserved-UID refusal without a fork or root run. The probe can report real/effective IDs, actual supplementary groups, RLIMIT_NPROC, root-regain/fork and sibling signal-zero permission errno over the bounded handoff. No reserved-UID execution has been measured and no root-case pass is claimed. Parent root-case orchestration remains unfinished.

- **2026-10-05 S3 infrastructure checkpoint, worker, read `c058b87` (measured):** A3 desktop gateway executable and A7 shared package-access handoff target build; the shared protocol rejects malformed/unknown/oversize/truncated/trailing frames through memory and actual socket controls, plus a valid round trip. Default `privileged:self-test` outside sandbox passes, including real legacy identity import, native same-user child exec and malformed-frame refusal/reaping, non-root role refusal and root-no-crypto symbol control. Desktop fixture Release build passes and its entry refuses with exit 77. No root drop, interface mutation, account change or real-gateway run performed. Root cases and auth-agent/helper relay remain unfinished; this is an infrastructure checkpoint, not S3 completion.

- **2026-10-05 N4/N5, worker, read `11b48b1` (measured):** timing the old concurrent-profile TSan case reproduced fixture ETIMEDOUT at 57.8 seconds; audits consumed 29.2 and 26.0 seconds, both disconnects together under 0.3 seconds. The per-test limit is now three minutes and the gateway hold is derived from it plus 30 seconds; readiness and teardown assertions are unchanged. The fixed filtered TSan run passed 17 tests in two suites, exit 0, no sanitizer report; slowest test concurrentProfiles 46.1 seconds. Plain-text base64/base64url controls cover prefix offsets 0/1/2 and trailing byte remainders; offset 1/2 controls contain no standalone marker encoding. No product code changed; S3 remains pending.

- **2026-10-05 S2, worker, read `33abe98` (measured):** all 10 real engine journeys and six instrument controls pass; filtered IntegrationTests pass, 45 tests in 14 suites (exit 0). Certificate import uses the real validator with an additive legacy GnuTLS export and matching key/leaf localKeyID; the PBES2 path and refusal control remain unchanged. Distinct per-profile passwords and cookies exercise concurrent isolation. Captures cover owned pre-wipe helper frames, tunnel commands/validated events, kernel child argv/environment, runtime events, app view-state mirrors, diagnostics, persistence, and password/challenge/certificate stdout/stderr. Each absence scan has planted controls; legitimate secret travel is positively required. The borrowed-buffer wipe control caught and fixed a blind recorder. N1/N2 are corrected; N3 default Bash build is fixed and the real self-test task passes. Wrong-pin fixture coverage is CA-verified only, not system/public trust. Root, real certificate/gateways and AX/overdraw remain on the user list. No product code changed.

- **2026-10-05 S1, worker, read `5503cf8` (measured):** the first real password journey reaches connected through the client, codec, router and supervisor, then reaps the tunnel child and closes its stand-in interface on disconnect. Filtered IntegrationTests: 30 tests in 13 suites passed (exit 0). Both debug executable targets build; role/identity/ownership self-tests, non-root refusal, and root-no-crypto symbol scan with a real-runner positive control pass. Both Release targets build and use refusal-only entry points. Root and AX case implementations remain pending; macOS 14 is blocked, no host. No product code changed. A fixture HTTP-header terminator error was corrected before the passing run.

- **2026-10-05 G0, worker, read `a33d946` (measured):** loopback bind/listen and write/fsync/remove in all seven configured writable roots passed; temporary ref create/delete and commit-object creation passed. Explicit-path staging failed creating the worktree index lock inside the sandbox and passed with host permission. `task deps:openconnect` reused the pinned stack (exit 0); the nested auth-driver build with manifest sandbox disabled passed (exit 0); filtered `IntegrationTests` passed, 29 tests in 12 suites (exit 0). No suite remains running. Product code unchanged; root, live gateway and privacy-grant cases remain on the user session list.

## Amendments

### A1 — 2026-10-05: brief review (worker REVISE: 1 at `b46c541`; user ruling)

- **Review rule (user):** the worker found the brief's lead slice verdicts contradicted `.claude/agent-team.md` ("the lead never reviews"). User ruling: the lead approves each slice and issues gate verdicts, as in M7 and M8; independent reviewer and auditor review of the whole milestone diff remains mandatory before G3. `agent-team.md` gains the steer-and-execute exception in the same commit.
- **IntegrationTests FakeGateway dependency (agreed):** W1 likely needs `IntegrationTests` to depend on the FakeGateway test-support product; the worker proposes the exact `Package.swift` diff as an amendment at G1.

### A2 — 2026-10-05: G1 plan (worker plan at `981414a`; lead APPROVE with conditions C1-C3)

- **W1:** real coordinator, OpenConnect adapter, verified out-of-process auth runner, client, codec, router, `LeaseCoordinator`, `EngineSupervisor` and socket tunnel channels; injected only: interfaces (datagram socket pair, metadata application recorded), address table, directory lookup, process operations (desktop-user spawn with a virtual reserved UID), staging anchor. Sentinels: five distinct patterns, raw and chunk-encoded scans, a planted control in each captured channel, nonempty-channel requirement, legitimate travel as positive controls.
- **Harness:** executable `ZeoVPNPrivilegedLane` (`Tests/PrivilegedLane`) and C target `PrivilegedLaneSupport` (`Tests/PrivilegedLaneSupport`); `@testable` imports under `#if DEBUG`, Release compiles a refusal-only entry point. Desktop auth agent re-executed under the invoking user's IDs through a native launcher; root parses no gateway traffic. Allowlisted JSON output; no pass for an unexecuted case. Fail-closed preflight (lock, no live helper, no reserved-UID survivors, no account records, no address overlap) and idempotent teardown on every catchable exit; harness `SIGKILL` reported as its own guarantee (runner EOF exit, restart recovery).
- **C1:** accessibility roles in a separate executable `ZeoVPNAccessibilityLane` (`Tests/AccessibilityLane`) that links no helper core, launch shim or FakeGateway; `ZeoVPNPrivilegedLane` links no UI. The Accessibility grant goes to a binary never run as root.
- **C2:** fixed role enum. Root roles require euid 0 and valid `SUDO_UID`/`SUDO_GID` of a real non-system account; desktop and accessibility roles refuse euid 0; the root run refuses an executable not owned by root or `SUDO_UID`, or group/other writable. Self-test covers each refusal.
- **C3:** macOS 14 root results: blocked, no host; recorded in the lane report, `docs/verification.md` and the PRD at close.
- **W3 accessibility (amends the running-app wording):** the actual production prompt, details and diagnostics views mounted with hostile and combining-mark fixtures in a separate desktop process with a real window, read by an external AX client; plus a reachability read of the running Development app, reported separately. Reason: the Development app cannot reach a helper (PRD:436), so hostile gateway text cannot reach it without a product change.
- **Authorized edits:** `Package.swift`: `IntegrationTests` gains `ZeoVPNBarUI`, `OpenConnectRunnerTestSupport` (FakeGateway) and, if needed, `PrivilegedLaneSupport`; the two lane executables and the support target as above. No product, public API, wire or version change. **E1 widened:** `privileged:build`, `privileged:command` (prints the `sudo` command, never runs it), `privileged:self-test`, `privileged:accessibility`; none in `gate`. New `docs/verification.md` for dated, sanitized lane evidence and the blocked ledger.
- **Slices:** S1 first password journey plus harness target linkage, Release refusal and non-root refusal skeleton; S2 remaining W1 journeys and sentinels; S3 root cases and self-test controls; S4 accessibility instrument, overdraw fixture, real-certificate instructions, docs and fact sweep. G3 only after the user session, independent review and audit, and a lead full gate.
- **Carry-ins:** 1-5 root cases; 6-7 user session; 8 docs; 9 re-carried (measured: no wire operation surfaces partial PID matches, `EngineSupervisor.swift:803`); 10 stays with PRD #1's blocked lanes, including the launchd process-group case.

### A3 — 2026-10-05: no crypto stack in the root binary (worker proposal during S1, lead agreed)

- Measured (worker): linking FakeGateway into `ZeoVPNPrivilegedLane` fails on undefined `copenconnect_progress` and GnuTLS symbols; the link fix would load GnuTLS constructors and fixture parsing into the root binary.
- Decision: `ZeoVPNPrivilegedLane` drops the `OpenConnectRunnerTestSupport` dependency. Synthetic gateways for S3 run in a new desktop-only executable `ZeoVPNPrivilegedGatewayFixture` (`Tests/PrivilegedGatewayFixtures`; FakeGateway, COpenConnect and what it needs), refusing euid 0, launched through the native pre-exec drop to the invoking user with a bounded local socket handoff; `#if DEBUG` with a Release refusal entry point. `Package.swift` amendment widened accordingly.
- Control: a symbol check proves the built root binary has no `openconnect_`, `copenconnect_`, `gnutls_`, `nettle_` or `__gmp` symbols, defined or undefined, with a planted control (the same check finds them in the runner). Reported at the S1 G2 and repeated by the self-test or a Taskfile check.

### A4 — 2026-10-05: S1 findings and the identity-owner seam (lead + worker)

- **Identity-owner seam (worker proposal, lead agreed):** measured `LeaseStore.swift:234` calls `LeaseFileSystem.changeOwner` with the reserved UID and GID through a real `fchown`, which a desktop test cannot perform. W1 certificate journeys inject a test-only `LaneIdentityFileSystem` through an optional `HelperSandbox` parameter (default POSIX, existing journeys unchanged). It forwards every method except `changeOwner`, which throws for any UID or GID outside 34000...34127 or a UID different from the GID, records an accepted request, and applies the desktop owner. Tests assert the recorded reserved request and the actual ownership separately; dropped-UID enforcement of the 0400 file stays W2 case 6.
- **S1 lead review at `f22c6e4`:** N1 the lane process double reports `.signaled(0)` for an untracked PID; it must return nil or record unknown-PID polls, asserted zero per journey. N2 W1 runs only the sweep fallback (no sweeper launch, `EngineSupervisor.swift:732-767`); `docs/verification.md` and the test say so, and the sweeper path is proven in W2 case 3. Both folded into S2.

### A5 — 2026-10-05: legacy PKCS#12 fixture and S1 gates (lead + worker)

- **E2 (authorized):** `Tests/OpenConnectRunnerTests/FakeGateway/CSupport/**`, limited to an additive legacy export variant (`GNUTLS_PKCS_PKCS12_3DES` bag encryption, SHA-1 MAC); the PBES2 path and its callers stay unchanged. Measured (worker): the initial scratch export returned status 0 and one item, but real validation reported `noIdentity` until S2 added matching key and leaf `localKeyID` attributes (legacy path only); after that the real import and both TLS runner modes passed. W1 certificate journeys use it through the real import validator; one PBES2 case keeps the documented refusal pinned. The worker's alternative (re-export through the host `openssl`) is dropped: no third launch site, no passphrase to an external tool.
- **S1 lead gates at `f22c6e4`** (fresh detached checkout): build, build:release, check:move-only-secrets, test and test:tsan EXIT=0 (1,198 tests, 0 ThreadSanitizer reports; the known issue is the pre-existing `ConcurrencyTests.swift:191`). `privileged:self-test` EXIT=201: **N3** `Scripts/build-privileged-lane.sh:11` fails with an unbound `swift_args[@]` under `/bin/bash` 3.2 `set -u` when `ZEOVPN_DISABLE_SWIFT_SANDBOX` is unset (the worker's runs always set it). S1 final approval waits for the fix and a lead rerun of `privileged:self-test`.

### A6 — 2026-10-05: progress reporting (user request; lead + worker)

- User, verbatim: "give me an prercetange estimate every 20m pls - ask buddy to do the same do u are kept up2date". Routine check-ins move from 15 to about 20 minutes and lead with `M9: NN%` and `Unattended: NN%`, labelled inferred; gate reports stay SHA-first.
- Weights (inferred estimates, anchored on measured completed cases): S1 10, S2 20, S3 25, S4 15, user session 10, independent review and fixes 15, G3 5. `Unattended` covers S1-S4 plus review and fixes (85 points), normalised to 100.
- S2 delivered at `5eab93d` (conditional approval pending lead gates); worker post-commit secret scan EXIT=0.

### A7 — 2026-10-05: S2 final and the lane protocol target (lead + worker)

- **S2 final approval at `1c9d3cf`:** lead gates (detached checkout) test and test:tsan EXIT=0 (1,214 tests, 0 ThreadSanitizer reports); at `5eab93d` build, build:release, check:move-only-secrets, privileged:self-test and check:public-content EXIT=0. N5 measured cause: two sentinel audits of about 26-29 s each under ThreadSanitizer outran the fixture's fixed 40 s hold; fixed by a 3-minute journey limit and a finish-signalled hold capped at 210 s, assertions unchanged. N4: base64 scans cover all three byte alignments, with controls.
- **Package amendment (worker proposal, lead agreed):** test-only target `PrivilegedLaneProtocol` (`Tests/PrivilegedLaneProtocol`; Foundation, VPNCore, PrivilegedIPC, PrivilegedIPCCodec; no crypto or UI), a dependency of `ZeoVPNPrivilegedLane` and `ZeoVPNPrivilegedGatewayFixture`: bounded length-prefixed local socket messages for setup, verbatim helper request and reply bytes, fixed progress codes and stop. Root treats every frame as untrusted: per-type cap checked before allocation, fixed type enum, fail-closed on unknown, oversize, truncated or trailing bytes; helper request bytes reach the real codec and router unchanged. Self-test controls for each refusal and one valid round trip; the A3 symbol check still passes.

### A8 — 2026-10-05: S3 checkpoints and the auth-agent relay (lead + worker)

- **S3 infrastructure checkpoint approved at `903e2b3`:** lead gates (detached checkout) build, build:release, test (1,214 tests), privileged:self-test and check:public-content EXIT=0; lead read of the lane framing, the desktop launcher and `Package.swift`: no findings. Isolation probe at `0950d3a` read, no findings; the root parent counts only `EPERM` as a sibling-signal pass after confirming the sibling alive before and after, and asserts one group equal to the reserved GID, a process limit of 1, `EAGAIN` on fork and `EPERM` on regaining root.
- **Relay (worker proposal, lead agreed):** no message multiplexer. The desktop auth agent's fd3 carries only serialized verbatim helper requests and replies plus fixed progress events (one reader, a writer lock); the gateway fixture has its own channel. Root stops the agent with `SIGTERM` to its own unreaped child; the agent's handler runs the real `RuntimeCoordinator.disconnect`. After a bounded grace, `SIGKILL` and reap, reported with its own fixed code. Root verifies teardown itself (engine exited, interface gone, UID swept) rather than trusting the agent's report. Interruption teardown sweeps only test-owned UIDs; case 4 alone runs the production full-range degraded sweep, after the preflight proves the range holds no foreign process.

### A9 — 2026-10-05: production drop for the isolation probe and survivor (worker proposal, lead agreed)

- S3 relay and preflight checkpoint at `841a848` (worker measured: default `privileged:self-test` EXIT=0, Release refusal EXIT=77, TSan harness self-test with no report, content and secret scans EXIT=0); lead gates pending.
- The isolation probe and a fixed test-only survivor role launch through the production `zeovpn_launch_tunnel` drop (`zeovpn_launch.h:73-79`, `launch.c:175, 217`) with fixed role arguments through the existing request struct; no new privileged launcher and no product edit. The executable is a no-follow copy of the lane binary in the lane's root-owned directory (root-owned components, mode 0555), hash-compared to the build product before each launch. Reported as "production drop sequence with a test executable"; runner signature verification stays the real-runner case.
- The survivor waits on fd3 with a deadline and exits on EOF; the case records it alive under the UID before the sweep, gone after, and the UID reused only afterwards. What macOS does when the drop's `setuid` targets a UID that already has a survivor under `RLIMIT_NPROC` 1 is measured and recorded whatever the outcome (Phase 1 M5 worklist 3). The probe reports only over fd3 (`RLIMIT_FSIZE` 0).
