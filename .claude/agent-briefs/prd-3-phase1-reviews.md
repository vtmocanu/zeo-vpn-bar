# PRD #3 Phase 1 per-unit validation reports

Record of each per-unit validator report, as received by the lead. Amendments in `prd-3-phase1.md` cite these by author and item.

## auditor-p1 — M5 slices 1-2 at `dfd4de3` (range `49cff79..dfd4de3`): nothing Blocking

Measured in a detached worktree (removed): `swift test --filter 'RunnerTrustTests|LaunchShimTests|helperLaunchShimMatchesItsAllowlist'` 31 tests / 7 suites pass; `task scan:secrets` EXIT=0 (287 commits).

Mutants: M1 drop `kSecCSCheckAllArchitectures` → red `RunnerVerifierTests.swift:202`; M2 drop `kSecCSRequirementInformation` → survives, equivalent on macOS 26 (entitlements returned with `kSecCSSigningInformation` alone; keep both); M3 dynamic check always succeeds → red :128, :110, :175; M4 skip close loop → probe exit 4 at `LaunchShimTests.swift:67`; M5 skip signal reset → probe exit 6; M6 moves without duplicate-above step → probe exit 2.

Claims checked against code: signed requirement `RunnerVerifier.swift:137-138`, `teamIDMissing` :134-135 (tests :59-69), values from validated types (`RunnerIdentity.swift:13-21,40-48`), only path selection under `#if` (:32-41), path init internal (:52), signed text unit-tested in debug (closes design P2.2); `:107` strict + all architectures (closes N8); runtime flag + no entitlements `:92`, `:115` (no running-process test with an entitled child; Low, the hash binds entitlements); statuses A 0 / B -67050 / C -67034 (rename, :124) / deleted and reaped `processUnavailable` (:135, :147). Range enforced in parent (`launch.c:182`, `:220`; tests :116, :140 incl. own UID and 0:0), child (`:155`), before the kill (`:240`). Statuses 200-211 (`zeovpn_launch.h:29-42`); every child failure `_exit`s. Signals blocked across child creation (`:199-207`, `:224-232`, `:281-289`), child resets handlers then empties the mask (`:91-105`). `#error` guard (:15-17), `chdir("/")` (:132), `RLIMIT_FSIZE`/`CORE` 0, `NPROC` 1 (:152), no `setsid`, drop check (:167-176).

Ruling 1: `zeovpn_probe_child_setup` is acceptable (not a skip-drop flag: launch and sweeper take no drop-altering parameter; the probe runs the real `prepare_child` then only queries and `_exit`, no exec or kill; M4-M6 prove it tests the real code). Conditions:
- **N-A:** `execve` is allowlisted anywhere in `launch.c`; pin that `execve(` occurs exactly once, inside `zeovpn_launch_tunnel` (scan assertion or a source-reading test).
- **N-B:** `zeovpn_move_descriptors` is exported (`zeovpn_launch.h:75`) and would `dup2` over the helper's own descriptors if called in-process; make it `static` and test invalid moves through the probe (`moves_valid`, :265-267).

Ruling 2: the sweeper meets N1 (range in parent, child, and `identity_in_range && getuid()==geteuid()==uid` immediately before `kill(-1)`, :240-242; ESRCH success; out-of-range gets no child; non-root ends at `setgroups` status 206). Residual: the pre-kill check is unobservable without root and masked by the earlier checks. For M9: prove the sweep (planted survivor under 34xxx dies, sibling runner survives) and that `setuid` to an engine UID succeeds while survivors exist under `RLIMIT_NPROC=1` (inferred risk: `drop_identity` sets the limit before `setuid`).

Low: probe does not assert `FD_CLOEXEC` clear on targets (`dup2` clears it); close loop bounded by `getdtablesize()` (fine while nothing lowers `RLIMIT_NOFILE`); test fixture uses Foundation `Process` in Tests only.

## tester-m4 — M4 seam slice at `e4869df`

Env: detached worktree, Swift 6.3.2, host load average ~67 on 10 cores.
- Gates: `task build` EXIT=0; `task test` EXIT=201 (708 tests; 1 known issue `ConcurrencyTests.swift:191`; 1 failure outside M4 `ProfileEditingTests.swift:149` `renameDuringAttempt` "(editor).appliesOnNextConnect → false"; inferred race: the test waits on `h.engine.session(first)` while `appliesOnNextConnect` reads `model.runtimeStates[id]` (`ProfileEditor.swift:28`), updated asynchronously; not recurring in 11 later runs); `check:move-only-secrets` EXIT=0; `build:release` EXIT=0.
- Hostile probes (9, all pass): status/stop request field rules; `operation` after `payload`; escaped non-secret key accepted; duplicate key → `transportError(invalidFrame)`; integer edges no trap; interface-name and diagnostics bounds; maximal status result round-trips through the real frame parser (21,044-byte response, metadata 16,634 bytes < 20,480 cap). Note: wrong-typed ID → `invalidArgument`, wrong-typed capability → `invalidRequest` (existing lease convention; A1.4 rule 3 is engine.start only).
- Mutation (25 mutants, compiled before reading, restored): killed S1, S2, S6, S8, S9, S11, S16-S21, S23 (by a trap only), S25.
- **Survivors (Blocking test gaps):** S4/S5 status/stop decoders build leaseID from profileID (fixture uses one UUID for both, `EnginePayloadCodecTests.swift:12,21-22`) → distinct profileID/leaseID/attemptID and per-field asserts; S7 exact keys dropped in `ResultPayloadDecoders.decodeEngineStop` → extra-key case must throw malformed; S14/S15 exact-keys guards in `ipv4Assignment`/`ipv6Assignment` (`EngineMetadataCodec.swift`, also the helper's parser for untrusted runner frames) → extra key returns nil and `decodeEngineStatus` → malformed.
- Non-blocking: S12/S12b/S13/S13b/S26 list order reversed (diagnostics, dnsServers, splitDNSDomains, ipv4SplitInclude) → two distinct entries per list plus wire order; S10 diagnostics pre-check equivalent (defence in depth).
- Predicted for `4ceae14` (inferred): trailing-bit masks narrowed to the fixture bit survive ("AC"/"AI"/"AAC" kill); capacity check before writing is equivalent on the code and the "…BeforeWriting" test does not assert builder count unchanged; `SecretChunks.write` of 0 bytes emits `[""]` (callers guarantee ≥1 byte).
