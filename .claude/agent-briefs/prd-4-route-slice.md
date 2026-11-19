# PRD #4 route-only slice: plan (draft for peer review)

Authority: PRD #4 "Approved sequencing exception (2026-11-19)". Lead implements and tests; peer brainstorms and reviews only. DNS publication, DNS-server host routes, DNS health and the DNS parts of `NetworkPolicy`, journal v3, protocol v3 and `engine.status.network` are out of scope.

## Starting point (code map at f445efa)

- Pure planning exists and is unit-tested but unused: `Sources/ZeoVPNHelper/Networking/` (`RoutePrefixArithmetic*`, `RoutePreprocessing`, `ProtectedRouteModel`, `RequestedNetworkComposition`, `RequestedApplySimulation`).
- No production routing-socket code; `interface.c` only opens utun and sets host addresses and MTU.
- `POSIXInterfaceAddressTable` returns addresses only (no netmasks or flags); no production read of `State:/Network/Global/DNS`; `ZeoVPNHelperCore` does not link SystemConfiguration.
- Hook points: `EngineSupervisor.runEventStream` between host-address apply (:579) and `markUp` (:588); rollback in `tearDown` before interface close (:689); startup after `recoverAtStartup` (LeaseCoordinator.swift:164).
- `engine.status` keys are exact (WireContract.swift:111); the lease journal is v2, readable versions {1, 2}; its decoders ignore unknown keys; nothing enforces one profile.

## Decisions (revised after peer review bb55c116)

1. **Activation: opt-in, negotiated.** A routing-test build setting (`ZEOVPN_ROUTE_SLICE`, set only by an explicit `ROUTE_SLICE=1` build of app and helper, never by plain Development, never in Integration or Release; the bundle verifier asserts absence) compiles in a helper capability `routeSlice` that the helper advertises in protocol negotiation. The app sends a route-slice `engine.start` only when the negotiated helper advertises it, and refuses otherwise; a flagged app against an unflagged or older helper, and the reverse, are mismatch-tested. Without the setting behaviour is exactly today's.
2. **Unsupported policy.** Only pushed IPv4/IPv6 split includes are applied (pushed excludes subtracted). Pushed DNS servers and domains are never applied and are reported as "DNS not applied in this build" with counts. `networkPolicyExtension` stays refused. Metadata without includes reports "No split routes received".
3. **One active route-slice engine.** Admission is reserved atomically under the supervisor lock before launch; any further `engine.start` in route-slice mode is refused with a new failure (`routeSliceBusy`) until the first engine's teardown and route cleanup have completed. Rationale: skipping a second profile's routes would not protect its gateway from the first profile's routes; that needs M2's global protection.
4. **Apply failure.** A non-`EEXIST` route error or a protection failure rolls back the attempt's routes and ends it with `networkApplyFailed`. `EEXIST` on a tunnel route becomes `foreignRoute` skipped. Apply bounded at 10 s; `markUp` only after commit; late completions for an ended attempt are discarded and rolled back.
5. **One versioned journal.** `LeaseJournal` gains a provisional route-only version 3: each engine record may carry `network.protectionRoutes` (exact identity, phase `intent`/`applied`/`removing`) and nothing DNS-related. An older v2-only helper refuses the v3 file by its version number and enters degraded mode: it still sweeps reserved engine UIDs, but leaves protection routes untouched because their ownership is unproven, so they are never silently deleted or forgotten. The full DNS contract becomes a later version with explicit migration from this one.
6. **Recovery proves teardown first (peer design d8910981).**
   - The engine record is kept until its protection routes are cleaned: no flat retained list. `clearEngine`, lease removal and route-slice admission release are refused while `Engine.network` still holds routes. Teardown returns a structured outcome (reaped, swept, interface absent) instead of clearing unconditionally; protections are cleaned with the record still present, then the record is cleared and the slot released. The same order applies to normal teardown and rollback.
   - Route phases: `intent` (before RTM_ADD), `applied` (after a verified add), `removing` (journaled before RTM_DELETE). The live operation that has just persisted `applied` to `removing` may perform its guarded delete. At helper startup only a trusted `applied` record may begin a guarded removal (persist `removing`, then delete); a persisted `intent` or `removing` record is ambiguous, because a crash may have happened after the add or delete and a matching route could be a replacement, so it is preserved and reported unless the route is proven absent, which prunes it. Exact identity (prefix, scope, gateway, interface, helper flags) is checked via an exact-prefix RTM_GET; a covering or fallback route returned by RTM_GET is neither absence nor authority. Tests cover crashes before and after the add and the delete, with a matching replacement present and with the route absent.
   - Interface absence: `if_nametoindex` returning 0 is read together with errno immediately; absence is distinguished from a read failure. A present or reused name holds conservatively. Absence is retried within the existing teardown deadline.
   - Pending cleanup puts the helper in the existing `quiescing` mode with an internal reason "trusted cleanup pending", distinct from invalid-journal degradation: diagnostics and verified recovery continue, new engines are refused, `cancelUnregister` does not reactivate it, and unregister does not report completion while network state remains. Every later helper startup retries.
   - Version gating: only `ZEOVPN_ROUTE_SLICE` builds read {1, 2, 3} and write 3; unflagged builds keep {1, 2}/2 and refuse a v3 file before interpreting it, preserve its bytes, and keep the degraded UID sweep. v3-only keys in a v1/v2 file are invalid even when null or wrongly typed. No recovery, unregister or downgrade path may overwrite retained state with an empty v2 journal.
   - A new gate step builds and tests with `-DZEOVPN_ROUTE_SLICE` (like `build:live-xpc`), so flagged code is compiled and tested on every gate.
7. **System resolvers beyond the eighth.** Any route covering a system resolver the planner cannot protect (beyond the first eight, or with no usable underlying route) is skipped `unprotectable`, never installed.
8. **Wire and UI.** Under the capability, `engine.status` carries a `network` report `{ installedRouteCount, protectionRouteCount, skipped <= 32 {item, reason}, skippedOverflow, dnsNotApplied {servers, domains} }`; connection details show "Routes applied", "Skipped" with reasons and "DNS not applied in this build".

## Steps (each: code + tests + gate + peer review + commit; S5 lands before S4 mutates anything)

| # | Step | Tests |
|---|---|---|
| S1 | C routing-socket client beside `interface.c`: `RTM_GET/ADD/DELETE/CHANGE`, bounded `NET_RT_DUMP`, replies filtered by pid and seq; `RouteTable` seam in `EngineEnvironment`; fake in EngineDoubles; source-scan rule confining `RTM_*` (and banning `State:/Network/Global/` and `Setup:` writes) | pure message build/parse tests; scan rule tests |
| S2 | System snapshot adapters: interface table with netmasks and flags (local subnets per the PRD's eligibility rule; bridges included, point-to-point and loopback excluded), system resolvers (first 8) via SystemConfiguration (link into `ZeoVPNHelperCore`), kernel route dump into `ProtectedRouteModel.Snapshot` excluding helper-owned rows and helper tunnel interfaces | fixture-driven adapter tests |
| S3 | Single-lease plan: metadata → `RoutePreprocessing` → `ProtectedRouteModel.evaluate` (own gateway and covered system resolvers) → plan with skip reasons, caps 512 | table tests over both families and every reason |
| S4 | (after S5) Network actor (serial, attempt-scoped, drops queued work for ended attempts) and applier (protection first, then tunnel routes; reverse on rollback; `EEXIST` skip; foreign host route reuse; `RTM_GET`-verified delete); supervisor hook and teardown rollback; `networkApplyFailed` | supervisor tests with fakes: success, partial skip, mid-apply failure, timeout, stop during apply |
| S5 | Journal v3 (route-only) + startup recovery with proven teardown | crash points between phases; ambiguous `intent`; persistent descriptor; failed reap or delete; v2 helper refusing v3; degraded journal reports only |
| S6 | Wire key, codec, client, `RuntimeConnectionDetails`, UI section | golden at the maximal report; UI tests with accessibility identifiers |
| S7 | Privileged lane: `network-apply-remove`, `network-crash-recovery`, `network-lan-precedence` with documentation prefixes; then a supervised app run on the user's machine (one real profile, routes visible in `netstat -rn`, removed on disconnect and helper kill) | root lane results recorded separately from CI |

Root lane runs and installed-helper app runs use separate downtime windows. Each step lands on the PRD #4 branch.

## Open for review

- None blocking; S1 in progress on `feature/prd-4-route-slice` (worktree `../zeo-vpn-bar-route-slice`).
