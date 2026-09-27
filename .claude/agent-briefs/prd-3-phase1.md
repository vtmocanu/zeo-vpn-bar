# Brief: PRD #3 Phase 1 — M2, M4, M5, M6 in parallel

- **Base:** `feature/prd-3-openconnect-engine` @ `5c5b005` (M1 complete; code at `da8a25e`; `origin/main` @ `c1b1d4d`). Branch unpushed.
- **Integration branch / worktree:** `feature/prd-3-openconnect-engine` in `../zeo-vpn-bar-prd-3`. Only the lead writes there during the design wave. Nobody works in the `main` worktree.
- **Durable spec:** `prds/3-openconnect-engine.md` is authoritative. The M1 brief `.claude/agent-briefs/prd-3-m1.md` (amendment A1, as revised by A2-A7) is the frozen contract spec every unit codes against. This brief is the Phase 1 run's spec layer: scope, seams, roster, dated amendments. It is tracked; sweep it with `git grep`.
- **Status:** design wave (read-only). No implementation worktree exists yet.

## Roster

- units: 4 — M2 (OpenConnect artifact), M4 (codec and client v2), M5 (helper engine supervisor), M6 (profile extension persistence and identity store). The PRD gives them disjoint owned files and a single dependency, M1. M3 is excluded: it needs M2's headers and M4's codec; it runs next.
- parallel mode: per-worker worktrees and branches (see "Implementation layout"). Each coder commits on its own branch; the lead merges each unit into the integration branch after its per-unit review, then runs an integrated pass.
- architect-p1: reported (design wave) at `5c5b005` — B1 codec seam for engine status/stop/results unfrozen (= R B2); B2 M2 positive control needs M5 marker; B3 pkg-config required, devbox unowned; B4 move-only gate unowned (= R B3); N1-N10; per-unit plans and file lists; stack cost measured (arm64 397 s, x86_64 221 s)
- reviewer-p1: reported (design wave) at `5c5b005` — B1 flood-test sentence false (budget 32/s burst 64); B2 no codec API for engine status/stop payloads and results; B3 move-only gate script unowned; B4 M4 decode reddens two M5-owned router tests; B5 making `decodeRequestFrame` internal needs IntegrationTests edits; B6 invalidMetadata vs structural metadata rules; N1-N9
- auditor-p1: reported (design wave) at `d4ccf80` — B1 staged runner not executable after the drop (0700 root dir); N1-N14; connection-bound teardown proven in no lane; macOS 14 PKCS#12 validation needs a user decision (N12)
- fact-checker-p1: reported (design wave) at `d4ccf80` — F1 runner cannot open root 0600 `client.p12` via `/dev/fd/N` (permission re-checked; offset shared); F2 OpenConnect configure needs pkg-config and a `--with-vpnc-script` placeholder; F3 gmp x86_64 needs `--with-pic`, and asm fails 3 self-tests under Rosetta (`--disable-assembly` passes); F4 getpwuid wording refuted; pins, SHA-256s and licence gaps recorded
- coder-m2 / coder-m4 / coder-m5 / coder-m6: not spawned (after design freeze)
- tester: pending — dispatched per unit after that unit's first commit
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

(none yet)
