# PRD #5: Optional Full-Tunnel Routing and VPN-Wide DNS

- **Issue:** [#5](https://github.com/vtmocanu/zeo-vpn-bar/issues/5)
- **Umbrella:** [#6](https://github.com/vtmocanu/zeo-vpn-bar/issues/6) (networking for connected profiles)
- **Priority:** Medium
- **Status:** Draft; blocked by PRD #4 (review rounds 1 and 2 folded in: buddy and architect)
- **Depends on:** PRD #4 (policy, planner, network actor, applier, protection routes, journal v3, monitor) and its M1a measurement of the default-resolver mechanism. Do not start until PRD #4 has merged.

## Summary

Two optional, default-off profile settings: send all traffic through one profile (`routingScope: all`), and answer every name with one profile's resolvers (`dnsScope: all`). They are independent. At most one connected profile holds each. Split profiles connected at the same time keep their more specific routes and domains. Everything is owned, verified and removed as in PRD #4.

## Problem

Some networks require that all traffic, or all name resolution, goes through the VPN (compliance, egress filtering, an internal resolver that must see every query). With PRD #4 a profile is split only: a pushed default route is skipped as "requires full tunnel", and only the profile's own domains use its resolvers.

## Outcome

Guarantee, stated precisely: while a routing holder is connected, traffic to a destination with no more specific route goes through the holder's tunnel; destinations covered by a more specific route go where that route points. The allowed exceptions are local networks, other profiles' split routes, protection host routes (gateways and system resolvers), and foreign more-specific routes present before or after connect, which are listed in the details view. This is not a kill switch: when the holder disconnects or its engine exits, traffic returns to the normal default route.

Acceptance examples (documentation prefixes and `.test` domains):

1. **All traffic.** Profile A has `routingScope: all` and an IPv4-only tunnel. After connect, `0.0.0.0/1` and `128.0.0.0/1` point at A's interface; the original default route is untouched; `::/1` and `8000::/1` are reject routes, so new IPv6 connections to destinations without a more specific route fail fast instead of leaving through the physical interface; protection routes keep every live gateway on the physical path; the local network, link-local and multicast keep working. A controlled traffic check to a lane-owned endpoint arrives through the tunnel. Disconnecting returns the helper-marked routing state to baseline, and killing the helper with a missing-family reject installed removes it before the helper accepts requests.
2. **Mixed.** A holds `routingScope: all`; B is split with `203.0.113.0/24` and `b.test`. Traffic to `203.0.113.0/24` and names in `b.test` go through B; other traffic goes through A.
3. **VPN-wide DNS without full tunnel.** C has `dnsScope: all` and split routes. Names outside other profiles' domains resolve through C's servers over C's tunnel; traffic follows C's split routes only; the default route and primary interface are unchanged. Disconnecting C returns resolution to the system resolver with no residue.
4. **One holder.** With A holding `routingScope: all`, connecting D with `routingScope: all` is refused before any network change with `scopeHeldByOtherProfile`, naming A. Two simultaneous connects requesting the same scope: exactly one succeeds.

## Out of scope

- Kill switch, captive portal handling, per-application routing, proxy settings.
- Sending local networks through the tunnel.
- More than one holder of either scope.
- Guarantees for connections established before the holder connected, or during apply and roam transitions, beyond what the routing table provides at each moment.

## Decisions fixed by this PRD

| Decision | Choice |
|---|---|
| Settings | `routingScope: split \| all` and `dnsScope: scoped \| all`, default split and scoped; policy extension version 2 with a migrator from 1. Unknown extension versions and scope values are refused |
| Wire | Operation protocol v4. The app sends a non-default scope only to a v4 helper and refuses otherwise; a v3 helper never sees the widened values |
| Scope reservation | Reserved in the helper's ownership table when `engine.start` is accepted, before any asynchronous work, and released on stop, exit or failure |
| Full routing | Half-default routes (`0.0.0.0/1`, `128.0.0.0/1`; `::/1`, `8000::/1`) on the holder's interface; the default route is never replaced or deleted |
| Missing family | Reject routes (`RTF_REJECT` to the loopback interface) for the halves of a family the tunnel has no address for; reject, not blackhole, so clients fall back fast |
| Excludes in full mode | Excludes become owned host or network routes on the physical path, with next hops cloned like PRD #4's protection routes, instead of subtraction (one `/32` from a `/1` would produce 31 routes) |
| Physical next hop | Obtained from the kernel route for each destination before the half-defaults are installed and kept independent of them on re-point |
| Gateways and system resolvers | PRD #4 protection routes for every live gateway and every off-link system resolver while a routing holder exists |
| Pushed default route | In a profile with `routingScope: all`, a pushed `0.0.0.0/0` or `::/0` is satisfied by the half-defaults; in a split profile it stays skipped |
| VPN-wide DNS | The holder's resolver entry becomes the default resolver using the mechanism PRD #4's M1a measured; other profiles' supplemental entries keep precedence for their domains. **Open until that measurement is recorded** |
| DNS holder while the tunnel is down | **Open** (see Open questions) |

## Decision log

| Date | Decision | Rationale | Impact | Owner |
|---|---|---|---|---|
| 2026-10-07 | Optional and default off | Most profiles are split; full tunnel is a per-network requirement | No change for existing profiles | User |
| 2026-10-07 | Separate PRD, blocked by #4 | Independently valuable; must not delay replacing the external DNS setup | — | User |
| 2026-10-07 | Two independent switches | Some networks require all DNS but route only their subnets, and the reverse | Four combinations tested | Lead and buddy |
| 2026-10-07 | Half-default routes, never replace the default | Removing ours restores the previous state; no interaction with primary-service routing | Protection routes required | Lead |
| 2026-10-07 | Reject routes for a missing family | Otherwise that family bypasses the tunnel; reject gives fast fallback | IPv6-only destinations fail while connected | Lead, architect review |
| 2026-10-07 | Excludes as physical-path routes in full mode | Subtraction from `/1` exceeds the 512-route cap with realistic exclude lists | Re-pointed on roam like protection routes | Lead, architect review |
| 2026-10-07 | Protocol v4 for widened scopes | Fail closed with a clear refusal instead of `invalidArgument` from a v3 helper | Negotiation tests | Lead, architect review |
| 2026-10-07 | Reject routes and physical-path excludes journaled like protection routes | They outlive the tunnel interface | Startup and degraded-journal rules from PRD #4 apply | Lead and buddy |
| 2026-10-07 | Guarantee scoped to the routing table | More specific routes override `/1` routes by design | Exceptions listed in details | Lead and buddy |

## Modules and seams

All are PRD #4's; this PRD extends them.

- **Policy:** extension version 2 with both switches frozen in M1; migrator 1 → 2; editor explains each switch's tradeoffs.
- **Planner:** half-defaults, reject routes, physical-path excludes and protection routes for a routing holder; scope ownership in the ownership table. PRD #4 caps carry over: every route kind, including half-defaults, rejects and physical-path excludes, counts toward 512 per lease and 2,048 helper-wide (pushed and policy excludes total ≤ 128); the 8-system-resolver limit and underlying-route selection (which also ignores half-default, reject and physical-exclude routes) apply unchanged.
- **Applier and journal:** route kinds `halfDefault` (on the tunnel interface, gone with it), `reject` and `physicalExclude`. Reject routes (loopback interface, `RTF_REJECT`, `RTF_STATIC`, `RTF_PROTO1`) and physical-path excludes outlive the tunnel interface, so both are journaled exactly like PRD #4 protection routes: kind, flags, gateway, interface and `intent`/`applied` phases; removed in startup step 3 only when `applied` and every field verifies; an ambiguous `intent` record or a degraded journal leaves the route and reports it. Resolver entry variant for the DNS holder, removed by the same digest-checked sweep.
- **Monitor:** on a primary change, every physical-path route is re-pointed from a fresh kernel lookup that ignores the helper's half-defaults.
- **Wire and runtime:** protocol v4; `scopeHeldByOtherProfile`; `engine.status.network` reports held scopes; the menu shows which profile holds each scope.
- **Tests:** planner tables for all four combinations; privileged lane cases `network-full-tunnel`, `network-mixed`, `network-dns-all`, `network-one-holder`, each comparing helper-marked state with the baseline; controlled traffic checks to lane-owned endpoints on both families, plus link-local, multicast and Bonjour checks; a leak check that a new connection to a public documentation address selects the tunnel or fails, and a recorded note that it does not cover pre-existing connections.

## Testing decisions

As PRD #4, plus the traffic and leak checks above. Lane, manual and live results are recorded separately from CI gates.

## Milestones

| # | Milestone | Blocked by | Acceptance |
|---|---|---|---|
| M1 | [ ] **All traffic through one profile.** Policy v2 with both switches frozen; protocol v4; scope reservation; half-defaults, reject routes, physical-path excludes, protection routes for all gateways and system resolvers; details and menu show the holder | PRD #4 | Acceptance examples 1, 2 and 4 (routing); traffic and leak checks; helper-marked state returns to baseline after disconnect and helper kill |
| M2 | [ ] **All names through one profile.** Default-resolver entry using the measured mechanism; DNS scope reservation; the Open question decided and implemented | M1 | Acceptance examples 3 and 4 (DNS); default route and primary interface unchanged; `scutil --dns` returns to baseline after disconnect and helper kill |

M2 depends on M1 for the frozen policy and protocol only; if PRD #4's measurement shows no mechanism that leaves routing unchanged, M2 is re-scoped by the lead and buddy before M1 starts.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| No resolver mechanism leaves routing unchanged | DNS switch cannot ship as specified | Measured in PRD #4 M1a; decision before this PRD starts |
| Roam while a holder exists | Gateway traffic loops into the tunnel | Re-point physical-path routes from a lookup independent of the half-defaults |
| A new profile's auth runner reaches its gateway through the holder's tunnel | Authentication depends on the holder's network | Documented; protection route added once the lease starts its engine |
| Off-link system resolvers go through the holder's tunnel | System DNS breaks | Protection routes for system resolvers |
| Reject routes break IPv6-only services | User surprise | Shown in details; documented |

## Where to pick up

After PRD #4 merges and its M1a measurement is recorded, run `/prd-start 5`.

## Open questions

1. **DNS holder while its tunnel is down** (gates M2 implementation). With `dnsScope: all`, a dead tunnel would make its resolver the only resolver until disconnect, reproducing PRD #4's failure mode 1. Options: withdraw the default-resolver entry while the engine is reconnecting and restore it when up (names briefly use the system resolver, which may conflict with a network's all-DNS policy), or keep it and accept the outage until the engine exits. To decide before M2.
