# PRD #4 route-only slice: plan (draft for peer review)

Authority: PRD #4 "Approved sequencing exception (2026-11-19)". Lead implements and tests; peer brainstorms and reviews only. DNS publication, DNS-server host routes, DNS health and the DNS parts of `NetworkPolicy`, journal v3, protocol v3 and `engine.status.network` are out of scope.

## Starting point (code map at f445efa)

- Pure planning exists and is unit-tested but unused: `Sources/ZeoVPNHelper/Networking/` (`RoutePrefixArithmetic*`, `RoutePreprocessing`, `ProtectedRouteModel`, `RequestedNetworkComposition`, `RequestedApplySimulation`).
- No production routing-socket code; `interface.c` only opens utun and sets host addresses and MTU.
- `POSIXInterfaceAddressTable` returns addresses only (no netmasks or flags); no production read of `State:/Network/Global/DNS`; `ZeoVPNHelperCore` does not link SystemConfiguration.
- Hook points: `EngineSupervisor.runEventStream` between host-address apply (:579) and `markUp` (:588); rollback in `tearDown` before interface close (:689); startup after `recoverAtStartup` (LeaseCoordinator.swift:164).
- `engine.status` keys are exact (WireContract.swift:111); journal is v2 with key allowlists; nothing enforces one profile.

## Decisions proposed

1. **Activation: Development-only compile condition `ZEOVPN_ROUTE_SLICE`.** Set in the Development configuration for app, helper and package builds used by the lane; absent from Integration and Release (bundle verifier asserts absence, as for `ZEOVPN_ADHOC_RUNNER`). Without the flag behaviour is exactly today's. Rationale: no frozen wire or journal version is needed for a dev-only slice, and a release build can never apply routes from unfrozen contracts.
2. **Unsupported policy.** The slice applies pushed IPv4/IPv6 split includes only (pushed excludes are subtracted, as `RoutePreprocessing` already does). Pushed DNS servers and domains are never applied; the report lists them as "DNS not applied in this build" with counts. `networkPolicyExtension` stays refused by the codec (no policy editing in the slice). Any metadata without includes reports "No split routes received" and applies nothing.
3. **One profile.** Enforced in the helper: the first engine that reaches `.up` while no other lease holds applied routes becomes the slice's route owner. Any other concurrent engine connects normally (tunnel up, host address) and reports every route as skipped `sliceSingleProfile`. Ownership is released on disconnect, exit or teardown; there is no takeover in the slice (a later profile must reconnect). Rationale: honest, no connect failure, no cross-lease planner.
4. **Apply failure.** A non-`EEXIST` route error or a protection failure rolls back the attempt's routes and ends the attempt with a new exit reason `networkApplyFailed` (flag-gated). `EEXIST` on a tunnel route becomes `foreignRoute` skipped, never replaced. Apply is bounded at 10 s; `markUp` only after commit.
5. **Slice journal, separate file.** Protection routes are journaled in a new root-owned `network-slice.json` (own schema version 1, explicit key allowlist, intent/applied phases, attempt ID, exact route identity). `LeaseJournal` stays v2 and untouched. Startup: after `recoverAtStartup` has reaped engines (so tunnel routes are gone with their interfaces), delete only `applied` records that verify field by field via `RTM_GET`; leave and report `intent` records. Delete the file when the real journal v3 lands. Tunnel routes are not journaled (measurement 6).
6. **Wire.** Flag-gated optional `network` key on `engine.status` (decoder accepts it only under the flag): `{ installedRouteCount, protectionRouteCount, skipped ≤ 32 {item, reason}, skippedOverflow, dnsNotApplied {servers, domains} }`. Both ends are built from one revision in this mode; no protocol version change.
7. **UI.** Connection details: "Routes applied" and "Skipped" with reasons, plus "DNS not applied in this build". The existing "Received, not applied" section keeps DNS rows only.

## Steps (each: code + tests + gate + peer review + commit)

| # | Step | Tests |
|---|---|---|
| S1 | C routing-socket client beside `interface.c`: `RTM_GET/ADD/DELETE/CHANGE`, bounded `NET_RT_DUMP`, replies filtered by pid and seq; `RouteTable` seam in `EngineEnvironment`; fake in EngineDoubles; source-scan rule confining `RTM_*` (and banning `State:/Network/Global/` and `Setup:` writes) | pure message build/parse tests; scan rule tests |
| S2 | System snapshot adapters: interface table with netmasks and flags (local subnets per the PRD's eligibility rule; bridges included, point-to-point and loopback excluded), system resolvers (first 8) via SystemConfiguration (link into `ZeoVPNHelperCore`), kernel route dump into `ProtectedRouteModel.Snapshot` excluding helper-owned rows and helper tunnel interfaces | fixture-driven adapter tests |
| S3 | Single-lease plan: metadata → `RoutePreprocessing` → `ProtectedRouteModel.evaluate` (own gateway and covered system resolvers) → plan with skip reasons, caps 512 | table tests over both families and every reason |
| S4 | Network actor (serial, attempt-scoped, drops queued work for ended attempts) and applier (protection first, then tunnel routes; reverse on rollback; `EEXIST` skip; foreign host route reuse; `RTM_GET`-verified delete); supervisor hook and teardown rollback; `networkApplyFailed` | supervisor tests with fakes: success, partial skip, mid-apply failure, timeout, stop during apply |
| S5 | Slice journal + startup recovery | crash points between phases; ambiguous `intent`; degraded journal reports only |
| S6 | Wire key, codec, client, `RuntimeConnectionDetails`, UI section | golden at the maximal report; UI tests with accessibility identifiers |
| S7 | Privileged lane: `network-apply-remove`, `network-crash-recovery`, `network-lan-precedence` with documentation prefixes; then a supervised app run on the user's machine (one real profile, routes visible in `netstat -rn`, removed on disconnect and helper kill) | root lane results recorded separately from CI |

Root lane runs and installed-helper app runs use separate downtime windows. Each step lands on the PRD #4 branch.

## Open for review

- Flag vs. a dev-only protocol/journal version.
- Single-owner rule vs. refusing the second profile.
- Separate slice journal vs. extending `LeaseJournal`.
