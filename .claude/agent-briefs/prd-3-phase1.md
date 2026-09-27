# Brief: PRD #3 Phase 1 — M2, M4, M5, M6 in parallel

- **Base:** `feature/prd-3-openconnect-engine` @ `5c5b005` (M1 complete; code at `da8a25e`; `origin/main` @ `c1b1d4d`). Branch unpushed.
- **Integration branch / worktree:** `feature/prd-3-openconnect-engine` in `../zeo-vpn-bar-prd-3`. Only the lead writes there during the design wave. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. The M1 brief `.claude/agent-briefs/prd-3-m1.md` (amendment A1, as revised by A2-A7) is the frozen contract spec every unit codes against. This brief is the Phase 1 run's spec layer: scope, seams, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** PHASE 1 COMPLETE on the integration branch at `fdb028b` (M2, M4, M5, M6, the seam and the integrated fixes merged; not pushed, not on `main`). Next: user decisions on merging to `main` and pushing; then M3.

## Roster

- units: 4 — M2 (OpenConnect artifact), M4 (codec and client v2), M5 (helper engine supervisor), M6 (profile extension persistence and identity store). The PRD gives them disjoint owned files and a single dependency, M1. M3 is excluded: it needs M2's headers and M4's codec; it runs next.
- parallel mode: per-worker worktrees and branches (see "Implementation layout"). Each coder commits on its own branch; the lead merges each unit into the integration branch after its per-unit review, then runs an integrated pass.
- architect-p1: reported (design wave) at `5c5b005` — B1 codec seam for engine status/stop/results unfrozen (= R B2); B2 M2 positive control needs M5 marker; B3 pkg-config required, devbox unowned; B4 move-only gate unowned (= R B3); N1-N10; per-unit plans and file lists; stack cost measured (arm64 397 s, x86_64 221 s)
- reviewer-p1: reported (design wave) at `5c5b005` — B1 flood-test sentence false (budget 32/s burst 64); B2 no codec API for engine status/stop payloads and results; B3 move-only gate script unowned; B4 M4 decode reddens two M5-owned router tests; B5 making `decodeRequestFrame` internal needs IntegrationTests edits; B6 invalidMetadata vs structural metadata rules; N1-N9
- auditor-p1: reported (design wave) at `d4ccf80` — B1 staged runner not executable after the drop (0700 root dir); N1-N14; connection-bound teardown proven in no lane; macOS 14 PKCS#12 validation needs a user decision (N12)
- fact-checker-p1: reported (design wave) at `d4ccf80` — F1 runner cannot open root 0600 `client.p12` via `/dev/fd/N` (permission re-checked; offset shared); F2 OpenConnect configure needs pkg-config and a `--with-vpnc-script` placeholder; F3 gmp x86_64 needs `--with-pic`, and asm fails 3 self-tests under Rosetta (`--disable-assembly` passes); F4 getpwuid wording refuted; pins, SHA-256s and licence gaps recorded
- coder-seam: reported at `49cff79` (S; 7 files; scoped gates EXIT=0; full gate red once at test:tsan with no TSan report, retry green)
- reviewer-p1 (S review): reported at `49cff79` — stubs fail closed on every reachable path (client rejects null result), marker absent from release, retention claim holds (all measured); B1 one false doc sentence (fixed by the lead in A3); N1-N5
- coder-m2 / coder-m4 / coder-m5 / coder-m6: dispatched at `49cff79` (worktrees `../zeo-vpn-bar-p3-m{2,4,5,6}`)
- tester-m4: dispatched at `e4869df`
- tester-m5: dispatched at `dfd4de3`
- auditor-p1 (M5 slices 1-2): reported at `dfd4de3` — nothing Blocking; N-A pin single `execve`, N-B make `zeovpn_move_descriptors` static; M9 notes (see `prd-3-phase1-reviews.md`)
- tester-m6: reported at `07ae60c` — nothing Blocking; 38/41 mutants killed with its proposed tests; items in A6
- **M6 MERGED** at `9fe0c3f` (branch tip `e17737f` verified as ancestor; full `task gate` EXIT=0 at `e17737f`, lead read the log); coder-m6 retired
- **M2 MERGED** at `0cdb6a7` (branch tip `115462e` verified as ancestor; full `task gate` EXIT=0 at `115462e`, lead read the log); coder-m2 retired
- **M4 MERGED** at `919923a` (branch tip `3b4a98b` verified as ancestor; gate members at `4e94861` all EXIT=0 except test and test:tsan, whose only failures are the two routing tests M5 flips, full-suite TSan clean, lead read the logs; `3b4a98b` script-only, move-only EXIT=0); coder-m4, reviewer-m4, auditor-m4 retired. The integration branch carries the two expected routing reds until M5 merges.
- **M5 MERGED** at `4ba910f` (branch tip `e83e9ab` verified as ancestor; full `task gate` EXIT=0 at `c017884`, 974 tests, TSan clean, lead read the log; `7957729` and `e83e9ab` add the checked channel setup and tests, `task test` EXIT=0 with 977 tests); coder-m5 retired. All four units are in.
- integrated pass: DONE — full `task gate` EXIT=0 on the merged branch at `db21667` (977 tests, TSan clean, lead-run) and `check:private-content` EXIT=0; reviewer-int nothing Blocking; auditor-int B1 (staged-runner swap) and B2 (runner-supplied gateway) Medium, fixed in the A25 round by coder-int, re-audited CLOSED; **fix round MERGED** at `fdb028b` (tip `716be9b`, full `task gate` EXIT=0, 990 tests, TSan clean; no code difference between `716be9b` and the merge). reviewer-int, auditor-int, coder-int retired.
- auditor-m6: reported at `07ae60c` — HIGH unbounded PKCS#12 iteration work (98 s measured; user ruling in A5); rest held
- reviewer-m6: reported at `07ae60c` — nothing Blocking; N1 (M7/M8: saveDraft edit drops the extension) , N2 untested replacement-path uniqueness, N3 symlinked `identities/` followed by read/remove, N4-N6 docs
- reviewer-m2, auditor-m2, tester-m2: dispatched at `1b8a446` (M2 complete as reported; range `49cff79..1b8a446`); coder-m2 holds the gate token
- documenter: closed — Phase 1 changes no user-facing behaviour except M2's licence resources and build docs, which M2 owns; user docs land in M9
- release / spec-keeper / web-ux / tui-ux: not in roster

## What each unit must deliver

The PRD's "Phase 1: Parallel implementation" table rows M2, M4, M5, M6 (owned files and validation column), plus the product requirements each row implements:

| Unit | PRD sections it implements | Frozen contract sections (M1 brief) |
|---|---|---|
| M2 | "Packaging and build" | A1.1 (Xcode tool target, D4), A1.12, A1.14 (`build:release`, bundle check), A1.17 item 9, A1.18 O5 |
| M4 | "Helper operations (operation protocol v2)" wire rules and budgets; "Authentication (auth runner)" frame rules | A1.3, A1.4, A1.5, A1.8, A4 item 4 (budget lifetime) |
| M5 | "Tunnel launch", "Helper handling of runner output", "Stop and teardown", runner verification rules in "Packaging and build" | A1.6, A1.10, A1.13, A1.14 (launch allowlist), A4 item 4 (flood test) |
| M6 | "Profile extension", "Credentials and client identities" (identity store and cleanup) | A1.2 (extension value type), A1.9 |

Notes carried from M1 (M1 brief A5 and A7, no M1 action):
- M2 sets the runner target's signing explicitly (its Integration configuration would sign it if built directly).
- M4 bounds the secret builder's capacity before calling it, even though the builder now throws.
- M6 fixes `ProfileStore.upsert` of a configured OpenConnect profile failing as `writeVerificationFailed` (fails closed, misleading code).
- M6 pins on its own that the store refuses the `removeClientIdentity` step before manifest v3 (only the codec assertion reddens today).
- M5 adds the flood test: 65 frames within one second ends the engine with `engineCrashed` (A4 item 4).
- O5: the first CI run records `swift --version` (M1 added the step; CI runs only by manual dispatch while the repository is private).

## Collaborator surfaces (lead-gathered pointers, `starting point`, pinned to `5c5b005`)

- M2: `Scripts/verify-app-bundle.sh`, `Scripts/build-unsigned-app.sh`, `Configurations/{Base,Development,Integration,Release}.xcconfig`, `ZeoVPNBar.xcodeproj`, `App/{ZeoVPNBarApp,ZeoVPNHelperDaemon,OpenConnectRunner}/main.swift`, `Sources/COpenConnect/**` (header v9.21 and shim, owned by M3), `Taskfile.yml` targets `test`, `app:build`, `app:verify`, `app:verifier-controls`, `.github/workflows/test.yml`, `devbox.json` (today: `go-task`, `gitleaks` only). No `ThirdParty/` and no `Scripts/build-openconnect.sh` exist yet.
- M4: `Sources/PrivilegedIPCCodec/**`, `Sources/HelperClient/PrivilegedHelperClient+Engine.swift` and siblings, `Sources/EngineRunnerProtocol/{EngineRunnerProtocolContract,RunnerFrameCodec,RunnerFrameIO,RunnerFrames}.swift`, `Tests/PrivilegedIPCCodecTests/**`, `Tests/HelperClientTests/**`, `Tests/EngineRunnerProtocolTests/**`.
- M5: `Sources/RunnerTrust/{RunnerIdentity,RunnerVerifier}.swift`, `Sources/ZeoVPNHelperLaunch/{launch.c,include/zeovpn_launch.h}`, `Sources/ZeoVPNHelper/{HelperRequestRouter,LeaseCoordinator,LeaseJournal,LeaseStore,LeaseFileSystem,HelperServiceFactory,Bootstrap,PrivilegedOperationCoordinator}.swift`, `Tests/ZeoVPNHelperCoreTests/**`, `Tests/RunnerTrustTests/**`, `Tests/IntegrationTests/RepositorySourceScanTests.swift` (M5 adds only the launch-site existence assertion for `launch.c`).
- M6: `Sources/ProfileStore/**` (notably `CleanupManifest.swift`), `Sources/VPNCore/` OpenConnect settings types (read-only for M6), `Tests/ProfileStoreTests/**`.

## Design questions (answer the ones assigned to you; attack any others you have evidence on; cite file:line at `5c5b005` for every mechanism you rely on)

**Deliverable first: for every mechanism this brief or the PRD's Phase 1 rows assert about EXISTING code or frozen contracts, name the file that implements it and quote the line.** Attack the design after that. The M1 contracts are frozen: a finding that a contract is wrong is a Blocking item for the lead (a new amendment and wave), never a unit-local change.

- **P1 (architect)** Per-unit implementation plan for M2, M4, M5 and M6: modules and files each creates or edits, the order of commits that makes each unit reviewable in slices, and which frozen M1 API each consumes. Confirm the owned-file sets are genuinely disjoint by listing every file each unit must touch, including tests, scripts, Taskfile targets, CI jobs and `devbox.json`. Any file two units need, or one no unit owns, is a finding with a proposed owner.
- **P2 (architect + auditor)** The M2↔M5 seam: M2 generates the runner identity constants (per-architecture CDHashes, Team ID) and wires them through `App/*/main.swift` into `RunnerTrust`'s injection API; M5 implements the verifier. Specify the generated file's exact shape, where it is written (inputs and outputs for user-script sandboxing), how a Development build without the M2 script phase behaves (M5's branch will not have it), and how M5's tests obtain an ad hoc signed child to verify, including the swapped-file-after-launch child, without depending on M2's build.
- **P3 (architect + reviewer)** The `task test` dependency on the OpenConnect stack (D4): after M2 merges, every later `task test` builds or restores the stack. What does that cost on this host (first build, cached build), where is the cache kept, and what happens on M4/M5/M6 branches that merge after M2? Does any existing gate target (TSan, `build:live-xpc`, `check:move-only-secrets`) start linking `COpenConnect` and therefore need the stack?
- **P4 (auditor)** M5 security design: staging copy and verification, `utun` allocation with an explicit unit, the C launch shim's descriptor moves and drop sequence, the reserved UID/GID range with a directory lookup that reports errors, the UID sweep, connection-bound teardown, two-phase journal v2 and its v1 migration, and how all of it is testable as non-root with injected seams (the PRD's validation column). Which of these can only be proven in the privileged local lane (M9), and does the non-root harness risk proving a seam rather than the behaviour?
- **P5 (auditor + reviewer)** M6: identity import (`O_NOFOLLOW`, regular file, byte-counted cap 30,720, PKCS#12 validation without a keychain side effect on macOS 14, no decrypted material written), file modes, the orphan sweep, cleanup manifest v3 migrating v1 and v2, and the upsert fix. Which module performs PKCS#12 validation (ProfileStore may not own Security-framework secret handling today), and where does the passphrase come from without ProfileStore touching CredentialStore?
- **P6 (reviewer)** M4 readiness: are A1.4 and A1.5 complete enough that M4 implements bodies without reopening a signature? List every stub M4 replaces, every golden-bytes fixture it must add, and every place the secret-aware parse must avoid `String` or a growable buffer. Which M1 tests pin stub behaviour ("fails closed") that M4 must now flip, and are those M4's to edit?
- **P7 (fact-checker)** External facts M2 and M5 rest on, at the pinned versions: OpenConnect 9.21, the current GnuTLS, nettle, gmp and libtasn1 releases (versions, source URLs, SHA-256 published by upstream, licences), whether GnuTLS's configure accepts the PRD's flag set and `--with-included-unistring`, whether a universal static build is known to work on macOS (assembly on arm64 vs x86_64 for gmp and nettle), build tools the script needs beyond Xcode (pkg-config, m4, GNU make) and whether devbox provides them; `codesign -s -` per-arch CDHash output format; `SecCodeCopyGuestWithAttributes` with a PID and `SecCodeCheckValidityWithErrors` semantics; `com.apple.net.utun_control` with `sc_unit` and `UTUN_OPT_IFNAME`; `proc_listpids` UID filtering; the directory API that reports lookup errors (OpenDirectory / `getpwuid_r` return value); `SecPKCS12Import` and `kSecImportToMemoryOnly` availability. Per claim: CONFIRMED / REFUTED / UNVERIFIABLE with source.

## Implementation layout (after design freeze)

- Worktrees and branches, created by the lead from the integration branch tip at freeze:
  - `coder-m2` in `../zeo-vpn-bar-p3-m2` on `feature/prd-3-m2-openconnect-artifact`
  - `coder-m4` in `../zeo-vpn-bar-p3-m4` on `feature/prd-3-m4-codec-v2`
  - `coder-m5` in `../zeo-vpn-bar-p3-m5` on `feature/prd-3-m5-engine-supervisor`
  - `coder-m6` in `../zeo-vpn-bar-p3-m6` on `feature/prd-3-m6-identity-store`
- A coder works only in its own worktree, never touches another worktree, and never switches a branch.
- No coder edits `CHANGELOG.md`, the PRD, this brief or `.claude/**`; the lead does those once after merging.
- **Host contention:** 10 cores, one machine, `task gate` ~16 min serial. Coders run scoped targets freely (`task build`, `task test`, the `check:*` targets their unit affects). A full `task gate` needs the **gate token** from the lead: ask, run it with log and exit code captured in one command into a gitignored worktree-local `.logs/`, report, release. Report every red-then-green-on-retry.
- Disk: about 23 GiB free; each worktree with its build products is about 1.1 GB. Put OpenConnect build intermediates inside the worktree or the cache path the design sets, never in `/tmp`.

## Quality gates (pasted from `.claude/agent-team.md`)

Every command lives in `Taskfile.yml`; name targets, never command lines. Run the gate on macOS OUTSIDE `devbox run`/`devbox shell`: `devbox install`, then `PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" task <target>`. `task` exits 201 when a target fails.

- whole gate: `task gate` (serial, fail-fast; ~16 min measured)
- format: none (gap, noted); lint: none (gap, noted)
- typecheck: `task build`
- release build: `task build:release`
- toolchain record: `task toolchain:version`
- test: `task test` (Swift Testing)
- thread sanitizer: `task test:tsan` (red with a ThreadSanitizer report = real race; red without one = known 5 s wait flake)
- live-lane compile: `task build:live-xpc`
- move-only secrets: `task check:move-only-secrets`
- forged removal evidence: `task check:forged-removal`
- product build: `task app:build`
- bundle contract: `task app:verify` (after `app:build`)
- bundle-verifier control: `task app:verifier-controls` (after `app:build`)
- Integration settings: `task check:integration-settings`
- signed-verifier control: `task check:signed-verifier-controls`
- public-content scan: `task check:public-content`
- security scan: `task scan:secrets`
- private-content scanner self-test: `task test:private-content-scanner`
- private-content scan: `task check:private-content` (local only; needs the out-of-repo pattern file)
- dead code: none (gap, noted); coverage: none (gap, noted)

## Rules for every teammate

- The design wave is read-only. To build or compile a probe, use a detached throwaway worktree (`git worktree add --detach <scratch> 5c5b005`, removed after) or your scratchpad, never `../zeo-vpn-bar-prd-3`. Mind disk: remove probe build products when done.
- Private organization names, private hosts, credentials and local absolute paths never enter a tracked file, a commit message or a report quoted into one. Use `Work VPN`, `Profile A`, `vpn.example.com`.
- Take ideas from prior-art projects, never code; never name them in anything tracked.
- Stage by explicit path. No `git add -A`. No amends after a SHA is dispatched for review.
- Report to the team lead via SendMessage (if `to: main` bounces, reply to the team lead directly). Lead your report with the SHA you read. Label each claim measured or inferred.

## Amendments

### A1 — 2026-09-27 11:15 EEST: design-wave decisions (lead + user); DESIGN FROZEN

Reports: `.claude/agent-briefs/prd-3-phase1-design-wave.md` (U = auditor-p1, R = reviewer-p1, A = architect-p1, F = fact-checker-p1). The PRD is amended in the same commit (decision-log rows dated 2026-09-27 and the body sections they name). Where this amendment and the M1 brief conflict, this amendment wins.

**User decisions (2026-09-27, each the recommended option):**

- **D1 macOS 14 certificate import:** client-certificate import requires macOS 15. M6 validates with `SecPKCS12Import` plus `kSecImportToMemoryOnly` behind `if #available(macOS 15, *)`; on macOS 14 import is refused with its own `ClientIdentityError` case and no Security call is made. The app's deployment target stays macOS 14. (U N12, F 17)
- **D2 `client.p12`:** the helper `fchown`s the file to the engine's UID and GID, mode 0400, inside the root-only 0700 lease directory; the runner reaches it only through the inherited descriptor. (F 1)
- **D3 removal with a live engine:** lease removal, recovery and unregister start the stop and answer a retryable failure while the engine is stopping; nothing waits under the coordinator or router lock. M5 picks the retryable code from the existing error set (no new `PrivilegedIPCErrorCode`, per the M1 freeze) and states it in its report. (U N2)
- **D4 seam commit first:** before the worktrees are cut, one coder (`coder-seam`) lands the seam commit S below on the integration branch; the four units start from its tip.

**S — the seam commit (coder-seam, on `feature/prd-3-openconnect-engine`; the only writer there until it reports):**

1. Codec seam stubs in `Sources/PrivilegedIPCCodec/` (A B1 = R B2), following the module's existing naming and error types (confirm the exact names at the tip and report any rename):
   - `RequestPayloadDecoders.decodeEngineStatus(_ payload: JSONValue) throws -> EngineStatusRequest` and `decodeEngineStop(_:) throws -> EngineStopRequest`;
   - `PayloadEncoders.engineStartResultPayload(_: EngineStartResult) -> JSONValue`, `engineStatusResultPayload(_: EngineStatusResult) -> JSONValue`, `engineStopResultPayload(_: EngineStopResult) -> JSONValue`;
   - `ResultPayloadDecoders.decodeEngineStart(_:)`, `decodeEngineStatus(_:)`, `decodeEngineStop(_:) throws -> …Result`.
   - Decoder stubs throw the codec's internal-failure semantic error; encoder stubs return `.null`, which the router's result check rejects (fail closed). One test per stub pins the fail-closed behaviour; M4 flips those tests.
2. The ad hoc marker (A B2): freeze its literal value (`ZEOVPN-ADHOC-RUNNER-VERIFIER-v1`) in `Sources/RunnerTrust/`, compiled only under `ZEOVPN_ADHOC_RUNNER`, retained so dead stripping and `strip` cannot remove it once `RunnerIdentityRegistry.install` is linked (reference it from `install`, or an equivalent retention the coder proves). Proof: in a throwaway detached worktree only, add an `install` call to both `main.swift` files, run `task app:build`, and show `strings -a` finds the marker in both slices of the app and helper executables; then show it is absent from a `swift build -c release` RunnerTrust object. Nothing from that probe is committed.
3. No other change. The gate: `task build`, `task test`, `task check:move-only-secrets`, `task build:release`, then one full `task gate` with the gate token.

**Merge order:** S, then the four units. M4 merges before M5 (R B4 = A N1): M5 rebases onto the integration branch with M4 and then flips `EngineOperationRoutingTests.swift:81,96` itself. M2 and M6 merge whenever ready. After M2 merges, the lead warms the shared stack cache before asking anyone to rebase.

**Authorized edits outside owned lists:**

- `Scripts/check-noncopyable-secrets.sh`: M4, M5 and M6 may append to `secret_types`, `secret_containers`, `permitted_types` and `computed_members` only, one reason line per entry (R B3 = A B4). The lead resolves adjacent-line conflicts at merge. M5 keeps `EngineStartRequest?` in a small dedicated container (request plus lock) so its engine record needs no `permitted_types` change.
- M2 owns: `devbox.json` and `devbox.lock` (add `pkg-config`), `.gitignore` (the stack cache symlink), `Scripts/test-bundle-verifier.sh`, `Scripts/build-unsigned-app.sh`, `Scripts/verify-integration-build-settings.sh`, `Scripts/validate-signing-configuration.sh`, `Scripts/verify-signed-artifacts.sh` and `Scripts/test-signed-artifact-verifier.sh` (runner in signed artifacts and signing order, A N8), new `Scripts/generate-runner-identity.sh`, and the setup and gate text of `CONTRIBUTING.md` (A N9, R N2).
- M4 makes `decodeRequestFrame` `package`, not internal (A N2), so `Tests/IntegrationTests` keeps compiling unedited (resolves R B5).

**Corrections to the M1 brief and this brief:**

- The flood test (M1 brief A4 item 4) is "65 frames with no clock advance (injected clock) end the engine or attempt with `engineCrashed`"; frames spread over one second do not trip the frozen budget (R B1, measured: 96 evenly spaced frames are the fewest that trip).
- "A single dependency, M1" is false for M5: M5 consumes the S seam that M4 implements.
- Structurally invalid metadata in a runner frame ends the engine with `engineCrashed`; `invalidMetadata` comes from M5's cross-engine checks and a runner-reported exit (R B6; PRD reworded).

**Per-unit rulings** (each item lands unless the owner shows it wrong; cite the item in the commit):

- **M2** (A §3-§5 P2/P3/P1, F 2-11, R N1/N9):
  - Pins, URLs and SHA-256 exactly as in F's table (nettle 3.10.2, not 4.0), in one `ThirdParty/` pin file the script reads; licence inventory adds F 7's components.
  - `Scripts/build-openconnect.sh`: signature-verified tarballs are not re-verified at build time; the script checks SHA-256 only. `PKG_CONFIG_LIBDIR` isolation (first probe: the devbox `pkg-config` wrapper honours it); F 5's extra configure flags; `--with-vpnc-script=` placeholder; build only `libopenconnect.la`; x86_64 gmp `--with-pic --disable-assembly`; arm64 with assembly; `-ffile-prefix-map` so no build prefix survives; re-check the dependency set against GnuTLS's `configure --help`; link and run a C self-test (`openconnect_get_version`, `openconnect_vpninfo_new`) per architecture with exactly the `Package.swift` flags.
  - Cache: shared per-user cache keyed by script, pin file, `xcodebuild -version`, SDK and deployment target, built to a temporary name and renamed atomically, reached through a gitignored repo-local symlink; the `Package.swift` linker settings compute the path from `Context.packageDirectory`. New `task deps:openconnect`, called first by `test`, `test:tsan`, `build:live-xpc` and `app:build`.
  - Signing: native Xcode ad hoc signing on the runner target in Development (`CODE_SIGN_IDENTITY=-`, hardened runtime, no entitlements) with `build-unsigned-app.sh` no longer overriding it for the runner; if that proves impossible, the `codesign -f -s - -o runtime` script phase, with the reason in the commit. Integration signs with the build identity.
  - Constants: `Scripts/generate-runner-identity.sh` in a Run Script phase on the app and helper targets, output `$(DERIVED_FILE_DIR)/GeneratedRunnerIdentity.swift`, never committed, shape as in A §3; `main.swift` installs only `if let` (no `try!`, U P2.4); first probe: Xcode compiles a script-phase `.swift` output.
  - Bundle check: runner path, both slices, no entitlements, adhoc+runtime flags in Development, CDHashes present in both app and helper executables, the S marker present in Development, no build-prefix path; each with a planted control in `test-bundle-verifier.sh`. Marker absence in Release is checked after `build:release` on the RunnerTrust release objects (A N7 option a). Signing order goes into the signed-artifact verifier (blocked lane).
  - CI: an `openconnect-stack` job (pinned `actions/cache`), with `needs:` from the four jobs that link the stack.
- **M4** (R N3-N6, A §5): implement the S stubs; flip `RequestDecodeStubTests` and `RunnerProtocolStubTests`, and rename `engineStartIsAlwaysRefused`; golden fixtures per R N4; every String/growable-buffer site in R N5 is avoided on secret paths (in-place parse, keys matched after unescaping, wrong-typed secret values skipped without materialising a String, streaming base64url into the builder, prefix and body written separately); bound the builder capacity before calling it; the client's single `Data` copy is wiped after send, and a test with a transport double that retains the `Data` asserts the base address is unchanged across the wipe (R N6).
- **M5** (U B1, P2, P4, N1-N9; A N4-N6; F 12-16):
  - Staging directory per PRD "Tunnel launch" as amended, plus a non-root test walking every component and the file for root ownership, no group/other write and other-execute.
  - RunnerTrust: requirement builder and flags/entitlements check compiled in both configurations and unit-tested in debug; only path selection under `#if`; static check adds `kSecCSCheckAllArchitectures`; tests use `RunnerVerifier(identity:)` and clang-built universal ad hoc children (A §3 recipe), asserting the exact statuses A 0 / B -67050 / C,D -67034 / deleted executable → `processUnavailable`; swap only by `rename(2)`; the verifier is resolved lazily per engine.
  - Launch shim: `#error` if `_DARWIN_C_SOURCE` or `_DARWIN_UNLIMITED_GETGROUPS` is defined; `_exit` on failure; reset the signal mask and dispositions; `chdir("/")`; `RLIMIT_FSIZE` 0; no `setsid` (runners stay in the helper's process group); descriptor moves as a separate C function tested in a forked child, including a source already at its target number; no "skip drop" flag in the shipped entry point.
  - Sweep: the sweeper refuses in C any UID or GID outside 34000...34127 and checks `getuid() == geteuid() == target` just before `kill(-1, SIGKILL)`; no test ever runs a real `kill(-1)`; survivors checked with both `PROC_UID_ONLY` and `PROC_RUID_ONLY`; a UID stays reserved until the sweep confirms zero processes and the record is cleared; zero processes under the UID is an allocation precondition; the root-context fallback kill re-reads UID and start time just before the kill.
  - Journal v2 validation checks ranges and uniqueness; `LeaseJournalRecoveryTests` uses v3 as the future version.
  - Connection binding lives in always-compiled code, per router instance, registered before `starting` is returned, with an in-process CI test over a real `NSXPCListener.anonymous()` connection; `HelperServiceFactory` stays source-compatible (defaulted parameters only).
  - Removal per D3; `client.p12` per D2 and unlinked before the lease directory is removed; the staging directory is not inside `leases/`.
  - Fixtures: cross-lease stop answers `notFound` with the other lease's engine still running; two leases with the same attempt ID both succeed.
  - The flood test uses the corrected wording above.
- **M6** (U N10, N11, N13, N14; R N7; A N3; D1):
  - No new `ProfileStoreError` case; new `ClientIdentityError`.
  - One bounded reader (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat` regular file, reads at most 30,721 bytes counted on bytes read, refuses above 30,720) that fills a `SecretBytesBuilder`, exposed for M7's connect-time read; `POSIXFile.read` is not reused for identities.
  - The passphrase arrives as a non-stored `borrowing SecretBytes`; ProfileStore does not depend on CredentialStore.
  - Orphan sweep only after `requireLoaded`, `requireReady` and `requireManifestReady`; deletes only canonical `ClientIdentityID` regular files (`lstat`), never recurses; an imported identity not yet referenced survives; ENOENT is success.
  - Manifest v3: `identityID` accepted only in v3, parsed through `ClientIdentityID`; a v1 or v2 file carrying the step decodes as `manifestCorrupt`; `"../x"` is refused; the store refuses the step before v3 on its own test.
  - Modes 0700/0600 via `fchmod` after an `O_EXCL` create; the removal API re-checks that no live profile references the file; the upsert `writeVerificationFailed` fix.

**Status: DESIGN FROZEN at the commit that adds A1.** After this, a design change is a new amendment and a new wave, not a message.

### A2 — 2026-09-27 11:35 EEST: S landed (lead)

- S is `49cff79`: the seven A1 functions with no renames; the marker is `RunnerVerifier.adHocBuildMarker: StaticString?` (internal, in `RunnerVerifier.swift` because the source scan allows the flag name only there), stored by `RunnerIdentityRegistry.install` into a write-only field. coder-seam measured: at `-O` with dead stripping the store is what retains the marker; today's Development app link retains it anyway (`-rdynamic` keeps it despite `-dead_strip`; reviewer-p1 N1); absent from release RunnerTrust objects.
- **Correction to A1 S item 1** (coder-seam, measured): there is no router result check. The router sends `.success(.null)` unchanged; the fail-closed point is the client, `WireEnvelopeCodec.decodeResponseBody`, which rejects status ok with a null result as `ResponseDecodeError.malformed`. M4's real result decoders throw `ResponseDecodeError.malformed` like the existing ones, not `CodecSemanticError`.
- Stub-pinning tests M4 flips: `Tests/PrivilegedIPCCodecTests/EnginePayloadStubTests.swift` (8 tests). `Tests/RunnerTrustTests/AdHocBuildMarkerTests.swift` pins the literal and stays.
- Gate observation: `test:tsan` red once at `ProfileEditingTests.swift:149` (`renameDuringAttempt`, `appliesOnNextConnect` false) with no ThreadSanitizer report, green on retry. That is an expectation failure, not the documented 5 s wait flake. Every unit reports any recurrence with the log path; nobody edits that test.
- **Gate token:** a unit asks the lead before a full `task gate`; one full gate runs on the host at a time.

### A3 — 2026-09-27 12:00 EEST: S review and the PKCS#12 import crash

**S review** (reviewer-p1 at `49cff79`, measured): nothing Blocking in behaviour. B1, the false sentence "The bundle check searches executables for these exact bytes" in `AdHocBuildMarkerTests.swift`, is fixed by the lead on the integration branch (it becomes true when M2's check lands). Carried forward:
- **M5:** the router must not rely on an encoder stub to fail closed. A helper that answered through a stub would send `.success(.null)` after acting (an engine running while the client reports malformed); only the M4-before-M5 merge order prevents that, so M5's router tests use M4's real encoders after the rebase. (R N3)
- **Residual, accepted:** nothing gates the store in `RunnerIdentityRegistry.install` that retains the marker, because no gate builds `-O` with dead stripping and the ad hoc define; Development retains the marker without it. The store is belt-and-braces. (R N2)

**User decision (2026-09-27): the PKCS#12 import crash is a recorded residual for Phase 1.** coder-m6 measured on this host that `SecPKCS12Import` with `kSecImportToMemoryOnly`, given a `.p12` whose EC key carries explicit curve parameters and the correct passphrase, raises an uncaught `NSInvalidArgumentException` inside Security (`SecKeyCopyExternalRepresentation called with NULL SecKeyRef`) and aborts the process; a wrong passphrase returns -25293 without crashing; RSA and named-curve EC import cleanly. Swift cannot catch it. The consequence is a user-triggered app crash that, through connection-bound teardown, also stops every running engine. M6 keeps in-app validation, tests with RSA and named-curve fixtures only, and states the residual in its report; the PRD records it under "Recorded residuals". The follow-up moves validation out of process (a validate mode in the unprivileged runner, which loads the file through GnuTLS anyway); that changes a frozen contract and becomes its own amendment.

### Crossings

- crossed: coder-m6 — gate-token grant (sent with an FYI line) — recovered by standalone re-send
- crossed: coder-m5 — "A4/A8 items open" nudge written against `8f34e2b` while `1bb00ac` already closed them — coder re-verified live HEAD and answered with evidence; no rework
- crossed: tester-m5 — redirects to `8f34e2b`, `1bb00ac`, `73dbc31` arrived after it had started on `9aeec3a`; it reported at `9aeec3a` and asked for the next tip

### A4 — 2026-09-27 12:20 EEST: host load, first unit findings (M4, M5)

Reports: `.claude/agent-briefs/prd-3-phase1-reviews.md`.

**Host load rule (all teammates, now):** load average measured 141 on 10 cores at 12:13 EEST with four coders and five validators compiling at once; timing tests turn flaky and gate results stop meaning anything under that. From now: run direct SwiftPM commands with `--jobs 3`; mutation work runs `swift test --jobs 3 --filter <the unit's suites>`, with at most one full `task test` per SHA; remove build products of throwaway worktrees when done; the full `task gate` still needs the gate token.

**Known flake, second sighting:** `ProfileEditingTests.swift:149` `renameDuringAttempt` (`appliesOnNextConnect` false). tester-m4's reading (inferred): the test waits on the engine session while `appliesOnNextConnect` reads runtime state that updates asynchronously. Outside Phase 1's files (UI, M8). Report each recurrence; nobody edits it in Phase 1.

**M4 worklist** (tester-m4 at `e4869df`; add as new commits, cite the item):
1. Blocking test gaps (code correct, suite does not pin it): S4/S5 distinct profileID, leaseID and attemptID in the status/stop request fixtures with per-field asserts; S7 an extra-key case for the stop result decoder; S14/S15 extra-key cases for `ipv4Assignment` and `ipv6Assignment`, directly and through `decodeEngineStatus`.
2. Non-blocking: two distinct entries per list with wire-order asserts (diagnostics, dnsServers, splitDNSDomains, split prefixes).
3. For `4ceae14` (tester's prediction, to confirm): trailing-bit cases "AC", "AI", "AAC"; the "…BeforeWriting" test asserts the builder count is unchanged after the throw; `SecretChunks.write` refuses 0 bytes or documents that callers guarantee ≥1.
4. Ruling: status/stop request errors keep the existing lease-operation convention (wrong-typed ID → `invalidArgument`); A1.4 rule 3 governs engine.start only.

**M5 worklist** (auditor-p1 at `dfd4de3`, nothing Blocking):
1. N-A: pin that `execve(` occurs exactly once in `launch.c`, inside `zeovpn_launch_tunnel` (scan assertion or source-reading test).
2. N-B: make `zeovpn_move_descriptors` `static`; test invalid moves through the probe.
3. Carried to M9 (no M5 action): the sweep's effect, and `setuid` to an engine UID with survivors present under `RLIMIT_NPROC=1`.

### A5 — 2026-09-27 12:45 EEST: M6 review round, M4 chunk findings

Reports: `.claude/agent-briefs/prd-3-phase1-reviews.md` (reviewer-m6, auditor-m6, tester-m4 at `4ceae14`). The PRD gains a decision-log row and two residuals in the same commit.

**User decision (2026-09-27): bound PKCS#12 import work.** auditor-m6 measured a crafted `.p12` (MAC iteration count rewritten to 50,000,000) holding `importClientIdentity` for 98 s on the ProfileStore actor, any passphrase. Ruling: M6 walks the PFX DER before calling Security and refuses any visible MAC or PBES2/PBKDF2/PKCS#12-PBE iteration count above 1,000,000 (a count it cannot parse is a refusal, not a pass), and runs the Security call off the ProfileStore actor so the store keeps serving. Residual: a key bag nested inside an encrypted SafeContents hides its count until the passphrase is applied; recorded in the PRD and joined to the out-of-process follow-up.

**M6 worklist** (add as new commits, cite the item):
1. **U-m6 HIGH:** the DER pre-walk and iteration cap above, with a planted file per count location (MAC, EncryptedData algorithm, shrouded key bag in plain SafeContents) just above and at the cap; and validation off the actor, with a test that another store call completes while a validation is held (use an injected validator that blocks, never a real slow file in CI).
2. R N3: `readClientIdentity` and `removeClientIdentity` must not follow a symlinked `identities/` directory: open it `O_DIRECTORY | O_NOFOLLOW` and use `openat`/`unlinkat`, like the sweep; a test per operation.
3. R N2: a test that editing profile B to reference A's identity fails `identityInUse` and leaves the file unchanged.
4. R N4-N6: docs: add the explicit-EC crash and the nested-count residual to `PKCS12Validation`'s residual list; `wrongPassphrase` also covers a damaged container; `mapBackendExtension` wording.
5. Optional (nits): the two unreachable catches in `ClientIdentityFileReader`; fsync the store directory after creating `identities/`.
6. Re-run the scoped gates after the fixes; the full gate needs the token.

**Carried to M7/M8 (no M6 action):** R N1: `AppModel+Store.swift` saveDraft `.edit` rebuilds the profile without `existing.backendExtension`; once the UI configures extensions, an edit drops the extension and the sweep deletes the released identity. Also: callers of `upsert` must catch `ClientIdentityError`.

**M4 worklist, continued** (tester-m4 at `4ceae14`; A4's M4 items still stand):
5. Blocking test gaps: C1 "AC", "AE", "AI" and C2 "AAC" → `nonCanonicalTrailingBits`; C18 `[full, 4,092 × "A", full]` → `invalidLength`.
6. Non-blocking: C8 `poison` keeps the first failure (test); C3 the "…BeforeWriting" test asserts the builder count is unchanged.
7. `4ceae14` alone fails `check:move-only-secrets` (fixed in `563eef4`); no action, since commits are not amended; the unit merges as a whole.

**Rulings on coder-m4's reported deviations (at `bed5765`):** (1) wiping through the storage from `withUnsafeBytes` instead of `withUnsafeMutableBytes` supersedes A1.4's wording, because the mutable form copies when the transport retains the `Data` (R N6), and the tests pin it; (2) `StrictJSONParser` delegating to the new in-place parser is accepted pending review (one grammar); (3) error classes per field match A4 item 4.

### A6 — 2026-09-27 12:55 EEST: tester-m6 findings; M6 gate green

- M6 full `task gate` at `07ae60c`: EXIT=0 first run, every step present, no ThreadSanitizer report (lead read `.logs/gate-07ae60c.log` in the M6 worktree).
- **M6 worklist, continued** (tester-m6 at `07ae60c`, nothing Blocking; A5 items stand):
  7. Adopt the tester's proposed file (path in the lead's dispatch message) or equivalent tests: `isAvailable` matches `ProcessInfo.isOperatingSystemAtLeast(15)` (a false answer silently skips the PKCS#12 suite); replace-path uniqueness (same as A5 item 3); import refused in profile recovery with a healthy manifest, nothing swept; the pre-existing 0755 `identities/` tightened; a connect-time FIFO read refused.
  8. Turn the FIFO test's hang into a clean red: a watchdog that opens the FIFO for writing after 3 s (tester measured "(→ 3.0016) < 2.0" with O_NONBLOCK removed).
  9. Guard `kSecImportToMemoryOnly` against removal: a source-reading test that the option is passed on the import call (its removal would write the login keychain and no behavioural test can safely observe it).
- Carried to M7: tester-m6 N6 (a pending `removeClientIdentity` step plus a new reference to the same ID fails `identityInUse` on every retry).

### A7 — 2026-09-27 13:05 EEST: M4 findings at `bed5765`

**M4 worklist, continued** (tester-m4 at `bed5765`; earlier items stand; each kill input is in `prd-3-phase1-reviews.md`):
8. Blocking test gaps (code correct, suite blind): R7 an escaped chunk element after a valid chunk poisons the identity (`[full, "AA"]`, `["AA","AA"]` → invalidArgument); R8 chunk elements are charged as nodes (128 chunks + 7 × 128 padding → invalidFrame); R9/R10/R11 the element, member and depth limits on skipped wrong-typed secret values (`[0 × 129]`, 33 members, 8 nested arrays → invalidFrame); R12/R13 the per-string limit counts decoded escape bytes (2,049 × `é`, 1,366 × `€`, 1,025 surrogate pairs → invalidFrame; 2,048 × `é` passes).
9. Non-blocking: R15 a response echoing another operation → malformedResponse; K01 as a committed test (a transport that bridges the frame to `NSData` and keeps it sees zeros after the call).

### A8 — 2026-09-27 13:15 EEST: M5 tester findings at `dfd4de3`

**M5 worklist, continued** (tester-m5 at `dfd4de3`, nothing Blocking; A4 items stand; details in `prd-3-phase1-reviews.md`):
3. Adopt the tester's proposed patch (path in the lead's dispatch message) or equivalent tests, EXCEPT its `invalidMovesAreRefused` hunk: A4 item 2 (N-B) makes `zeovpn_move_descriptors` static, so invalid moves (incl. count -1 and nil) are tested through the probe, which validates before forking and returns -1/EINVAL with no child (tester-m5 correction, 13:20). The rest: added arm64e slice; trailing bytes fail the staged check (-67010); running child with entitlements; self-move invalid-move cases incl. count -1 and nil; lowest-free targets; signal reset and parent mask restore under a known mask; launch with an invalid descriptor refused without a child; range cases (34000, 33999) and (34128, 34000) for launch and sweeper.
4. Test `zeovpn_launch_tunnel`'s own move table: build its moves in one static function shared with a probe entry that takes a `zeovpn_tunnel_launch`.
5. The probe checks every signal's disposition (1..NSIG except KILL and STOP), not only SIGPIPE.
6. Close descriptors up to the hard `RLIMIT_NOFILE` (or enumerate open descriptors), and bound the probe the same way (tester measured an fd above a lowered soft limit surviving).
7. Unrelated flakes to report, not fix: `CleanupAcceptanceTests.swift:59` (timeout) and `ConcurrencyTests.swift:210` (7.08 s vs 4 s) under load.

### A9 — 2026-09-27 13:30 EEST: M6 delta round (`0ec424d`)

auditor-m6 and reviewer-m6 at `0ec424d`: nothing Blocking; the A5 HIGH is closed for every visible count (50M-MAC file refused in 0.004 s, was 98 s); reviewer N2-N6 closed, each fix pinned by a test that reds when the fix is undone. Details in `prd-3-phase1-reviews.md`.

**M6 worklist, continued** (lead rulings):
10. **PBMAC1 (reviewer D1, promoted: a demonstrated false claim naming a mechanism):** allow-list the MacData digest algorithm (SHA-1 and the SHA-2 family); anything else, PBMAC1 included, is `unsupportedProtection`. Add a PBMAC1 fixture test. The walker's type doc must then be true as written.
11. **Total work (auditor delta 1 = reviewer D2):** besides the per-count cap, refuse a file with more than 4 password-protected items (shrouded key bags plus EncryptedData contents, counted across nesting) as `unsupportedProtection`; a normal export has one of each. Test at 4 and 5.
12. The post-await `requireLoaded`/`requireReady` re-check: add a test only if it is cheap (a validation held while `load()` enters recovery); otherwise leave it, it is defensive.
13. Doc nit (reviewer D3): `maximumElementDepth` bounds indefinite-length and constructed-OCTET-STRING nesting, not all structure.
**Residual, accepted deliberately (auditor delta 2):** the count of a key bag inside encrypted content needs only the passphrase, which an attacker supplies with the file; one import can stall off the actor. Already in the PRD residuals; joins the out-of-process follow-up.
tester-m6's delta report, when it lands, may add items.

### A10 — 2026-09-27 13:40 EEST: M2 reported complete

- coder-m2 at `1b8a446` (7 commits). Measured scoped gates EXIT=0 except one `task test` red at load ~180 (timing waits: `CredentialJourneyAcceptanceTests:94`, `AttemptGatingAcceptanceTests:177,189`, a 60 s time limit). Deviations to rule after review: signing by a helper-target script phase on a copy of the runner (native Xcode ad hoc signing measured unfit), slices 4-6 in one commit, `-Wl,-S` on the runner, the release-marker check as a `verify-app-bundle.sh` mode.
- For M9 or the lead: `docs/installation.md` must say `swift test` needs the OpenConnect stack first (`task deps:openconnect`); M2 does not own that page.
- Note: the runner pulls no stack member until M3 references OpenConnect symbols, so M2's link and no-build-path checks become meaningful at M3.

### A11 — 2026-09-27 13:50 EEST: M4 runner-frame findings (`e1964b2`), M2 audit

**M4 worklist, continued** (tester-m4 at `e1964b2`; details and kill inputs in `prd-3-phase1-reviews.md`):
10. **Defect (Low, measured):** `RunnerFrameCodec.swift:326` compares the username with canonical-equivalence `==`; compare UTF-8 bytes, with the non-NFC authStart frame as the regression test.
11. Blocking test gaps: T3 secret keys on frame types that carry none; T10 an escaped later chunk poisons on all four runner secret paths; T8 the canonical endpoint-host check; T15 EINTR retried in `readSome` (a signal-interrupted read must not end the engine); T22 `answers` object members never become Strings.
12. Non-blocking: T24 make the oversized-write test fail fast (peer reads or O_NONBLOCK) instead of hanging; T16 a partial-write test if cheap.
13. **Ruling (L2 parity):** make `RunnerSecrets` (and anything else holding a runner secret accumulator) `~Copyable`, as `RequestSecrets` is on the XPC side; the PRD asks for move-only secret-bearing runner frames, and a Copyable owner lets copies share in-flight secret cells.

**M2 audit** (auditor-m2 at `1b8a446`, nothing Blocking): the M2 worklist waits for reviewer-m2 and tester-m2. Items already known: the build lock's pid is written after `mkdir`, so an interrupted build can leave a lock every later build waits on forever (Low, measured).

### A12 — 2026-09-27 14:00 EEST: M5 slices 3-7 audit

**M5 worklist, continued** (auditor-m5 at `8f34e2b`, holds at `1bb00ac`; nothing Blocking; demos in `prd-3-phase1-reviews.md`):
8. M1 (Medium): reserve an engine's host addresses under the supervisor lock at check time (release on apply failure or teardown), with the auditor's two-engine interleaving as the test.
9. M2 (Medium): an `invalidated` latch in the router, set under its lock by `connectionInvalidated()`; `startEngine` refuses a start on an invalidated connection. Test: invalidate, then start → no engine left running.
10. M3 (Medium): run the reserved-range sweep at helper start in degraded mode too (a corrupt journal); per-record teardown stays skipped. Test: corrupt journal + planted survivor → swept.
11. L1: a `getifaddrs` failure fails the address check (end the engine), not "no addresses".
12. L2: fix or remove the dead `.engineStart` branch and its false comment in the router.
13. L3: report a partial PID match (a diagnostic the helper can surface), as the PRD says.
Do these now, before the M4 rebase.

### A13 — 2026-09-27 14:10 EEST: M2 review round (`1b8a446`)

reviewer-m2, auditor-m2 and tester-m2 at `1b8a446`: nothing Blocking in behaviour; M2 full gate EXIT=0 (lead read the log). Deviations accepted: script-phase signing of a runner copy, merged slices 4-6, `-Wl,-S`, the `--release-package` mode. Details in `prd-3-phase1-reviews.md`.

**Lead ruling on docs outside M2's list (reviewer B2):** M2 is authorized to correct the build and test instructions in `README.md` (Quick Start, Development), `docs/installation.md` (Build from source and the SwiftPM test note) and `Configurations/README.md` (the Integration recipe): `task deps:openconnect` before `swift test`, and the pkg-config/devbox and Rosetta 2 requirements. Setup facts only; no other doc changes (M9 owns the rest of `docs/`).

**M2 worklist** (new commits; cite the item):
1. R B1: the false `build-unsigned-app.sh` comment (the runner target's product is linker-signed without the runtime; only the helper's Sign-phase copy is (adhoc,runtime)); restore the removed `CODE_SIGNING_ALLOWED/REQUIRED=NO` override or state why it is gone.
2. R B2: the doc corrections authorized above.
3. Build lock (auditor Low 1-2, reviewer N6): write the pid atomically (temp dir then rename) or treat a pid-less lock older than a bound as stale; a test for the pid-less lock (auditor's demo) and the two-waiter case if cheap.
4. Tester S1-S4: a planted control for each (helper marker, x86_64 hash in app and helper, bundled LICENSES.md, nested verify in `--check-signing-order`); then CONTRIBUTING's "a planted control for each OpenConnect runner assertion" is true.
5. Generated identity (auditor b = reviewer N3): the generator fails the build if the values it writes would make `RunnerCodeIdentity(...)` throw, so a silently nil identity cannot pass app:verify.
6. `stack_is_complete` rejects a zero-byte library (tester N5); `cache_key` fails when `xcodebuild -version` fails (tester N4); the cold build uses a bounded `make -j` (tester N6).
7. CI (reviewer N5): a preflight step in the stack job that checks pkg-config, Rosetta 2 (x86_64 self-test) and jq before the build.
8. Integration strip (reviewer N1): set `COPY_PHASE_STRIP = NO` on the app target so an embedded signed runner is never stripped.
9. Overclaiming prose (reviewer): the `build-openconnect.sh` "bundle check scans the runner for any build path" comment and `LICENSES.md`'s "is linked against … as static libraries" state what holds today (the runner references no stack code until M3). The "unsigned product" wording in `generate-runner-identity.sh` becomes "linker-signed".
**Carried to M9 (no M2 action):** the Integration Sign phase's keychain access from the user-script sandbox; signed-mode verifier controls; the `#error` guard not covering RunnerTrust's package-debug define (only the signed lane's marker check guards a future mis-mapping); the Xcode Release app's marker absence; the codesign `--entitlements` error-as-empty path.

### A14 — 2026-09-27 14:25 EEST: M5 delta audit (`73dbc31`)

auditor-m5: M1-M3, L1, L2 closed, each re-demonstrated. **M5 worklist, continued:**
14. Run the reserved-range sweep on the `.unverifiableStore` branch too (a root helper whose store fails to open currently skips it), with a test through the non-root seams.
**Ruling on L3:** the in-memory partial-match reports satisfy Phase 1; surfacing them (a diagnostic over the wire or a log) is carried to M8/M9 with the diagnostics view.

### A15 — 2026-09-27 14:40 EEST: M6 delta test; M4 gate note

- **M6 worklist, continued** (tester-m6 at `0ec424d`, nothing Blocking): 14. adopt the proposed delta tests (path in the lead's dispatch; they kill B15-B23, A2, A3: trailing bytes, high tag, primitive indefinite, length-byte count, length within parent, safe-contents and segment depth, the element-depth guard whose removal crashes the process with SIGBUS on a nested 30 KB file, and the post-validation re-check). G3 (a decoy comment defeats the memory-only source guard) is accepted as the floor of a presence check.
- **M4 gate at `0a200b9` (lead read the member logs):** `check:public-content` EXIT=201 — M4 tests use private-network literals (RFC 1918 addresses and routes in `EnginePayloadCodecTests.swift` ~:391-395, and a link-local IPv6 literal with an interface zone in `RequestDecodeTests.swift:227`). The M4 worklist gets: use documentation ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32; a zone-identifier case must be expressed without a private-looking literal).

### A16 — 2026-09-27 14:50 EEST: M4 review round (`0a200b9`)

reviewer-m4 and auditor-m4 at `0a200b9`: no behavioural Blocking. Details in `prd-3-phase1-reviews.md`. **M4 worklist, continued** (new commits; cite the item):
14. **Public-content red (lead, measured):** replace private-network literals in tests with documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32); `task check:public-content` must pass.
15. **SIGPIPE (auditor N1 = reviewer N2, Medium):** `RunnerFrameIO` sets SO_NOSIGPIPE on the descriptor itself before writing (checking setsockopt's result, refusing to write if it fails), so every caller is covered; test with a closed peer and no option preset.
16. **Partial writes (reviewer B1/N1):** add the signal-interrupted partial-write test (reviewer's recipe), in one `.serialized` suite with `aSignalDuringReadIsRetried`, stopping signals once the writer exits; the file header's claim then holds.
17. **Doc (reviewer B2):** `RequestSecrets` (and the runner slots) say a refused chunk poisons the accumulator and is wiped when the sink drops, not "at once". Reviewer N7: `readFrame` doc names the scratch buffer.
18. **Unnegotiated session (reviewer N3):** version 0 maps to `notNegotiated`, not `unknownOperation`.
19. **Grammar (reviewer N4, auditor B1):** one duplicate-key rule — compare keys by bytes after unescaping everywhere (plain objects and skipped values); pin the leading-U+FEFF behaviour of the new parser with a test.
20. **Gate (auditor N2, authorized edit):** extend `Scripts/check-noncopyable-secrets.sh` Rule A transitively so a type storing a listed container can itself be listed and checked; list `RunnerChunkSlot` and `RunnerSecrets`; add a planted control (a `String` field in a listed owner must fail). Fix the `secret_containers` heading (entries are no longer all Copyable).
22. **Answer offsets (tester-m4 L2, Blocking test gap):** a formResponse with distinct texts ["first-answer", "2", 1,024 × "z", "fourth"] plus a selection, asserting each `withText(for:)`; the offset-folding mutant must red.
21. **Dead path (reviewer N6):** `decodeRequestFrame` stays `package` (A1), but add a source-scan assertion that nothing under `Sources/` or `App/` calls it.
**Carried:** auditor B2 (wiping XPC's delivered `Data` in the helper) to M5 as a note, no action required in Phase 1.

### A17 — 2026-09-27 15:05 EEST: M2 delta round (`b075133`)

**M2 worklist, continued** (auditor-m2 at `b075133`):
10. **Build lock (Low, measured by replay):** replace the pid-file lock with a kernel-released lock, `/usr/bin/lockf -k` around the build (flock semantics; released when the process dies), and drop the pid files, staleness checks, reaping and the 60 s bound. When the install rename finds a complete stack already in place, discard your own work and succeed. Correct the "costs only a duplicate build" comment. Update `test:openconnect-build-lock` to cover a killed holder and three concurrent waiters (one build, all succeed).
reviewer-m2 and tester-m2 delta reports may add items.

### A18 — 2026-09-27 15:15 EEST: M5 tester findings (`9aeec3a`)

**M5 worklist, continued** (tester-m5; nothing Blocking):
15. Adopt the tester's proposed patch (path in the lead's dispatch; merge the conflicting hunk by hand at your tip): 17 mutants it kills.
16. A stop that arrives after launch and before `tunnelStart` must not send the cookie and passphrase: check for a requested stop before building `tunnelStart` (the tester's S3 test asserts no `tunnelStart` was sent).
17. The root-context fallback kill re-reads the start time too (capture it in the listing and compare just before the kill), as A1 ruled.
18. `ConnectionBindingTests.swift:79`: make the first-reply wait robust under load (a generous bound or an event, not a 5 s race); it failed at load ~120.
19. After the M4 rebase: the routing flip goes through `router.handle` over the bound connection (engine.start registers under that connection's token; engine.status dispatches), killing B2/B3; plus the flood test (already owed).
**Integration note (lead):** after M5 merges, every worktree with an older `.build` must run `swift package clean` (the umbrella modulemap does not pick up the new C header incrementally).

### A19 — 2026-09-27 15:20 EEST: M6 final delta (`aba5d2f`)

reviewer-m6: D1 and D2 closed; every legitimate single-identity export tried passes, including a macOS Keychain export. **Lead ruling on N2:** keep the 4-item cap. A profile uses one client identity, so a multi-identity file is ambiguous anyway; M8's error text for `unsupportedProtection` tells the user to export only the one certificate. **M6 worklist, last items:** 15. `ClientIdentityError.unsupportedProtection` doc names both new triggers (MAC digest outside the allow-list; more than `maximumProtectedItems` protected items, e.g. a multi-identity export). 16. Residual lines say the nested key bags' count and number are hidden. Then M6 takes the gate token (after M4 releases it).
- A17 addendum (reviewer-m2 delta): B1, B2 closed (docs followed on a clean PATH, all steps exit 0). Its D1/D2 lock findings are covered by item 10's `lockf` rework. **Carried to M3's brief:** remove the `ThirdParty/LICENSES.md` sentence "Until the runner calls into OpenConnect (PRD #3 M3)…" when M3 links the stack, and say "the embedded runner" rather than "the runner target".

### A20 — 2026-09-27 16:05 EEST: usage-limit pause; M4 TSan hang

- A usage limit stopped several teammates at ~14:18 EEST (tester-m5, tester-m2, coder-m2 reported it); all were resumed at 16:05 by standalone messages.
- **M4 `test:tsan` at `0a200b9` hung ~2 h** (log unchanged from 13:55; the stack sample shows a thread stuck in TSan's `ThreadCreateCallback` → `ThreadRegistry::CreateThread`; sample kept in the lead's scratchpad as `m4-tsan-hang.sample.txt`). The lead killed exactly its three PIDs (task, swift-test, swiftpm-testing-helper; cwd verified as the M4 worktree). Not yet attributed: the next `test:tsan` on M4's post-A16 tip decides; a recurrence is a finding to investigate (which test creates threads at that point), not a flake.
- Gate order from here: M4 finishes its remaining members and releases the token → M6 full gate on `e17737f` → M2 after A17 item 10 → M4 after A16 → M5 after the M4 merge and rebase.
- A20 addendum: auditor-m2 at `115462e`: the `lockf` rework closes the two-holder finding (live-process replays). The remaining Low (a daemonising build child would hold fd 9) is accepted: no current build command daemonises (measured). **M2 is review-complete**; it takes the gate token after M6.

### A21 — 2026-09-27 16:15 EEST: M5 tester at `80184d4`

tester-m5: nothing Blocking; all earlier kills hold; A12/A14/A18 fixes pinned. **M5 worklist, continued:** 20. adopt the tester's `80184d4` patch (path in the lead's dispatch): the live-invalidation tail kills R3 (engine.start registered under a fresh token), and moving the lowest-free-descriptor test into an exit test restores the C6 kill, which a parallel neighbour made inert. **Residuals accepted:** a stop between the pre-send check and the send; PID reuse between the fallback's re-read and `kill(2)`. Both go into the M5 report's residual list.

### A22 — 2026-09-27 16:55 EEST: M4 delta audit

auditor-m4 at `5f45dbb`: N1 (SIGPIPE) closed; N2 closed for `String`. **M4 worklist, last item (authorized script edit, as A16 item 20):** 23. `Scripts/check-noncopyable-secrets.sh` forbids an Array whose element is `UInt8`, `Int8` or `CChar` as a stored field of any root or listed container (a scalar `UInt8` stays allowed), with a planted control; today a `[UInt8]` field passes in `RequestSecrets` and `RunnerChunkSlot` (measured). Land it after the running gate finishes; it is a script-only change, so re-run `task check:move-only-secrets` (and its controls) on the new tip instead of a second full gate.
- A22 addendum (tester-m4 final recheck at `5f45dbb`): L2 and T16 closed. **M4 item 24 (Blocking test gap):** pin that secret members count toward the 32-member limit (32 plain + "cookie" → invalidFrame; 31 + "cookie" → invalidRequest; 32 plain → generic). Test-only; land with item 23 after the gate, then re-run the codec suites.
- A22 addendum 2 (reviewer-m4 delta at `5f45dbb`): B1, B2, N1-N7 closed. **M4 item 25 (test robustness):** the signalled-write test asserts a partial write is in progress (FIONREAD on the peer > 0) before the first signal, and the writer thread waits for the test to finish signalling before it exits (no `pthread_kill` on an exited thread). Test-only; lands with items 23-24.

### A23 — 2026-09-27 17:25 EEST: M4 TSan "hang" is a crash in the in-place parser (BLOCKING)

- M4's `test:tsan` at `5f45dbb` stalled again; coder-m4's watchdog stopped it and saved `.logs/gate-5f45dbb-tsan-sample-879.txt` in the M4 worktree. The lead read the sample: one thread took a **deadly signal inside `InPlaceJSONParser.parse` (+832)**, under `__tsan::ExternalAccess`, reached from `semanticErrorSurfacesAsProtocolError` (`PrivilegedHelperClientTests.swift:103-105`) → `WireEnvelopeCodec.decodeRequestFrame` → `StrictJSONParser.parse` → `Data.withUnsafeBytes`. TSan's crash reporter then deadlocked while symbolizing (`HandleDeadlySignal` → `ReportDeadlySignal` → `Symbolizer` → dyld lock → `TraceSwitchPartImpl` → `os_unfair_lock`), and every other thread blocked on TSan's slot lock. So the run never finished and never printed the report. The first "hang" at `0a200b9` fits the same pattern (every thread in TSan internals) but was not diagnosed.
- **Inferred, not yet proven:** a memory-access fault in the parser (an out-of-bounds or dangling pointer read) that an uninstrumented build tolerates silently. The parser reads attacker-controlled input in the root helper, so this is Blocking until explained.
- **M4 worklist, item 26 (Blocking, before anything else):** reproduce and root-cause. Suggested instruments, cheapest first: (a) `swift test --sanitize=address --filter` on the codec, runner and client suites (ASan names an out-of-bounds or use-after-free precisely, and does not deadlock the same way); (b) `swift test --sanitize=thread --filter semanticErrorSurfacesAsProtocolError` alone, with `TSAN_OPTIONS=symbolize=0` so the report prints instead of deadlocking; (c) read `InPlaceJSONParser.parse` around its unsafe-buffer access and every pointer that outlives its `withUnsafeBytes` closure. Report the mechanism, the fix, and a regression test that fails without the fix (under ASan if that is the only instrument that sees it). Items 23-25 follow.
- A23 update (coder-m4, measured): ASan over the codec/client/runner suites is clean (189 tests, no report); TSan with `symbolize=0` reproduces 3/3 as a "Swift access race" (sometimes "SEGV on unknown address 0x255554020000") at `InPlaceJSONParser.swift:106` (`parseValue(..., sink: &sink)`) on the `decodeRequestFrame` path, with a different non-stack "variable" address each run. Inferred mechanism: the inout `sink` there is the empty struct `NoSecretPaths`; Swift may pass an arbitrary non-stack address for an inout of a zero-sized type, which TSan records as a shared write and faults on when computing its shadow. The `decodeRequest` path (sinks with storage) never appears. Not an out-of-bounds read as far as ASan can see. Approved fix: give `NoSecretPaths` one stored byte, regression test parsing concurrently through `StrictJSONParser`, proven red without the fix and clean 5/5 with it under focused TSan.
- A23 resolution (coder-m4 at `4e94861`, measured): `24ac90f` gives `NoSecretPaths` one stored byte; the new `ConcurrentParseTests` (2,000 concurrent parses) fail 2/2 under TSan without it (reports at the `sink: &sink` sites, one fixed non-stack address shared by all threads) and the focused TSan suites run clean 5/5 with it; ASan clean. The fix exposed a real data race in the coder's own signal-test handler, fixed in `28dbc9f` (handler writes to a non-blocking pipe). Items 23 (`5c610a5`, byte-array fields refused in all spellings, planted controls), 24 (`4e94861`) and 25 (`28dbc9f`, partial write proven in progress via SO_NREAD before signalling) done. Mechanism of the TSan artefact remains inferred. Next: all gate members at `4e94861` (full-suite `test:tsan`), tester-m4 recheck.
- A23 addendum (tester-m4 at `4e94861`): the A23 red/green reproduces independently; DK3 killed. **Lead ruling on the byte-array rule's holes:** the move-only gate is a text scan and cannot close every way to store bytes, as the launch-scan ruling (A5) already found; its scope is byte arrays in their natural spellings. **M4 item 27:** add Optional elements (`[UInt8?]`, `Array<UInt8?>`) to the rule, with a planted control (tester B08, which is a byte array under the rule's own wording). Record in the rule's comment that other integer containers (`[Int: UInt8]`, byte tuples, `[UInt32]`) are out of the scan's scope and left to review and the move-only types. Land after the running gate members finish; re-run `task check:move-only-secrets`.

### A24 — 2026-09-27 18:50 EEST: M5 final delta audit

auditor-m5 at `1aac121`: nothing Blocking; A3 holds and the connection binding is pinned (mutation). **M5 last items (after the running gate reports):** 21. fix the false comment at `ConnectionBindingTests.swift:172-173` (the codec is real since the M4 merge; say the engine checks are asserted before the reply is decoded). 22. `makeChannel` checks the results of `fcntl(FD_CLOEXEC)` and `setsockopt(SO_NOSIGPIPE)` and throws (ending the engine `launchFailed`) instead of relying on the shim and `writeFrame`; a test through the seam if one reaches it. Re-run `task build`, `task test` and `check:move-only-secrets` on the new tip; the integrated gate after the M5 merge covers the rest.
- A24 addendum (tester-m5 final at `1aac121`): router and flood work confirmed by mutation. **M5 item 23:** adopt the tester's `1aac121` patch (a frame violation kills the runner at once rather than waiting for the reap timeout; kills FB2). Test-only; re-run the helper suites and `task test`.

### A25 — 2026-09-27 19:20 EEST: integrated pass findings (fix round)

Integrated gate at `db21667`: full `task gate` EXIT=0 (977 tests, TSan clean; lead-run, log in the integration worktree `.logs/gate-integrated-db21667.log`); `check:private-content` EXIT=0. reviewer-int: nothing Blocking. auditor-int: two Blocking (Medium). The PRD is amended in the same commit (two decision rows, the gateway rule, the reporting wording, four residuals).

Fix round on branch `feature/prd-3-phase1-int-fixes` in `../zeo-vpn-bar-p3-int`, cut from the integration tip; one coder (`coder-int`); merged after re-check. **Worklist:**
1. **B1 (Blocking):** each staging generation of the runner gets a unique name in the staging directory; the verifier's result is bound to that name; an engine executes exactly the name it was handed after verification; a name that has been handed out is never renamed over or reused. Remove old generations once no live engine (and no journaled engine) references them, including at helper start. Regression test: auditor-int's interleaving (probe in the lead's scratchpad) must fail on the old code and pass on the new.
2. **B2 (Blocking):** `SupervisedEngine` keeps the `engine.start` gateway address; runner metadata whose `gatewayAddress` differs is a protocol violation (engineCrashed, immediate kill); the cross-engine check also refuses any address equal to another live engine's gateway. Tests: the auditor's demo (mismatched reported gateway) and a second engine applying the first engine's gateway.
3. reviewer-int 1: a test in IntegrationTests that `ClientIdentityContract.maximumFileBytes == EngineWireLimits.pkcs12MaximumBytes` and the two passphrase maxima are equal.
4. reviewer-int 2: correct the two comments made false by the merge (`ProfileCleanupDriver.swift` `.removeClientIdentity`; `EngineLeaseHandle.swift` `UnavailableHelperEngineService`): name M7's executor/adapter as the trigger.
5. reviewer-int 3-4: remove `SupervisedEngine.launchedProcessID`; state in the docs of `EngineSupervisor.hasActiveEngines` and `EngineStartHandoff.isHeld` that they exist for tests.
6. Gate: `task build`, `task test`, `task test:tsan`, `task check:move-only-secrets`, `task check:public-content`, then one full `task gate` with the token.
**Proposals to the user (not in this round):** auditor-int N1, a dependency-vulnerability gate for the vendored C stack. **Carry to M3:** the runner never exits 200...211; the 20,480-byte `up` cap; remove the `ThirdParty/LICENSES.md` "until M3" sentence.
